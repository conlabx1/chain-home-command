use crate::{
    config::{state_dir_path, EngineConfig},
    contracts::MAX_BOOST_SLOTS,
    ledger, runner, status,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, io, path::Path};

#[cfg(test)]
mod tests;

pub const DEFAULT_BOOST_SCORE: f64 = 80.0;
pub const MAX_BOOST_SCORE: f64 = 200.0;
pub const DEFAULT_BOOST_MAX_SLOTS: usize = 8;
pub const DEFAULT_BOOST_DURATION_SEC: i64 = 14_400;
pub const MIN_BOOST_DURATION_SEC: i64 = 60;
pub const MAX_BOOST_DURATION_SEC: i64 = 30 * 86_400;
pub const MAX_BOOST_ENTRIES: usize = 64;
pub const MAX_BOOST_NOTE_LEN: usize = 160;
pub const STANDARD_POOLS: [&str; 5] = [
    "openai",
    "agy-gemini",
    "agy-3p",
    "anthropic",
    "anthropic-mythos",
];

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum BoostScope {
    Pool,
    Engine,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeBoost {
    pub scope: BoostScope,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    pub score_bonus: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_slots: Option<usize>,
    pub created_at: i64,
    pub expires_at: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BoostStore {
    #[serde(default)]
    pub boosts: Vec<RuntimeBoost>,
}

#[derive(Default, Debug, PartialEq)]
pub struct EffectiveBoost {
    pub active: bool,
    pub score_bonus: f64,
    pub max_slots: Option<usize>,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn valid_target(value: &str) -> io::Result<&str> {
    let target = value.trim();
    if target.is_empty()
        || target.len() > 64
        || !target
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
    {
        return Err(invalid("invalid boost target"));
    }
    Ok(target)
}

struct Resolved {
    scope: BoostScope,
    target: String,
    pool: String,
}

fn resolve_engine(
    entries: &BTreeMap<String, EngineConfig>,
    target: &str,
) -> io::Result<Option<Resolved>> {
    // Prefer an exact spelling (including aliases) before folding ASCII case.
    for exact in [true, false] {
        let same = |s: &str| {
            if exact {
                s == target
            } else {
                s.eq_ignore_ascii_case(target)
            }
        };
        let mut found = entries
            .iter()
            .filter(|(name, e)| same(name) || e.aliases.iter().any(|a| same(a)));
        if let Some((name, engine)) = found.next() {
            if found.next().is_some() {
                return Err(invalid("ambiguous boost engine"));
            }
            return Ok(Some(Resolved {
                scope: BoostScope::Engine,
                target: valid_target(name)?.into(),
                pool: engine.effective_pool(name),
            }));
        }
    }
    Ok(None)
}

fn pool_members(entries: &BTreeMap<String, EngineConfig>, target: &str) -> usize {
    entries
        .iter()
        .filter(|(n, e)| e.effective_pool(n).eq_ignore_ascii_case(target))
        .count()
}

fn resolve(
    entries: &BTreeMap<String, EngineConfig>,
    scope: Option<BoostScope>,
    value: &str,
) -> io::Result<Resolved> {
    let target = valid_target(value)?;
    let matches = pool_members(entries, target);
    let known_pool = matches > 0 || STANDARD_POOLS.contains(&target.to_ascii_lowercase().as_str());
    let pool = || Resolved {
        scope: BoostScope::Pool,
        target: target.to_ascii_lowercase(),
        pool: target.to_ascii_lowercase(),
    };
    if scope == Some(BoostScope::Pool) {
        return known_pool
            .then(pool)
            .ok_or_else(|| invalid("unknown boost pool"));
    }
    if scope.is_none() && matches > 1 {
        return Ok(pool());
    }
    if let Some(engine) = resolve_engine(entries, target)? {
        return Ok(engine);
    }
    if scope.is_none() && known_pool {
        return Ok(pool());
    }
    Err(invalid("unknown boost target"))
}

fn preset(score: Option<f64>, slots: Option<usize>) -> io::Result<(f64, Option<usize>)> {
    if score.is_none() && slots.is_none() {
        return Ok((DEFAULT_BOOST_SCORE, Some(DEFAULT_BOOST_MAX_SLOTS)));
    }
    let score = score.unwrap_or_default();
    if !score.is_finite()
        || !(0.0..=MAX_BOOST_SCORE).contains(&score)
        || (score == 0.0 && slots.is_none())
    {
        return Err(invalid("invalid boost score or empty boost"));
    }
    if slots.is_some_and(|n| !(1..=MAX_BOOST_SLOTS).contains(&n)) {
        return Err(invalid("invalid boost slot count"));
    }
    Ok((score, slots))
}

fn parse_relative_duration(s: &str) -> io::Result<i64> {
    let bad = || invalid("invalid boost expiration");
    let mut chars = s.chars();
    let unit = match chars.next_back() {
        Some('m' | 'M') => 60,
        Some('h' | 'H') => 3600,
        Some('d' | 'D') => 86400,
        _ => return Err(bad()),
    };
    let digits = chars.as_str();
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    digits
        .parse::<i64>()
        .ok()
        .and_then(|n| n.checked_mul(unit))
        .filter(|d| (MIN_BOOST_DURATION_SEC..=MAX_BOOST_DURATION_SEC).contains(d))
        .ok_or_else(bad)
}

fn expiration(now: i64, until: Option<&str>, duration: Option<i64>) -> io::Result<i64> {
    extended_expiration(now, now, until, duration)
}

fn extended_expiration(
    now: i64,
    current_expires_at: i64,
    until: Option<&str>,
    duration: Option<i64>,
) -> io::Result<i64> {
    let bad = || invalid("invalid boost expiration");
    let base = current_expires_at.max(now);
    let range = MIN_BOOST_DURATION_SEC..=MAX_BOOST_DURATION_SEC;
    let delta = match (until.map(str::trim), duration) {
        (Some(_), Some(_)) => return Err(invalid("specify only one boost expiration")),
        (None, d) => {
            let seconds = d.unwrap_or(DEFAULT_BOOST_DURATION_SEC);
            if !range.contains(&seconds) {
                return Err(bad());
            }
            seconds
        }
        (Some(s), None) => {
            if let Some(ts) = ledger::parse_timestamp(s) {
                return ts
                    .checked_sub(now)
                    .filter(|d| ts > base && range.contains(d))
                    .map(|_| ts)
                    .ok_or_else(bad);
            }
            parse_relative_duration(s)?
        }
    };
    let next = base.checked_add(delta).ok_or_else(bad)?;
    next.checked_sub(now)
        .filter(|d| range.contains(d))
        .map(|_| next)
        .ok_or_else(bad)
}

fn checked_note(note: &str) -> io::Result<&str> {
    if note.chars().any(char::is_control) || note.trim().chars().count() > MAX_BOOST_NOTE_LEN {
        return Err(invalid("invalid boost note"));
    }
    Ok(note.trim())
}

fn invalid_data(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn valid_lifetime(created_at: i64, expires_at: i64) -> bool {
    created_at > 0
        && expires_at
            .checked_sub(created_at)
            .is_some_and(|d| (MIN_BOOST_DURATION_SEC..=MAX_BOOST_DURATION_SEC).contains(&d))
}

fn validate_record(b: &RuntimeBoost) -> io::Result<()> {
    let validate_target = |s: &str| {
        if valid_target(s).map_err(invalid_data)? != s {
            return Err(invalid_data("invalid stored boost target"));
        }
        Ok(())
    };
    validate_target(&b.target)?;
    b.pool.as_deref().map_or(Ok(()), validate_target)?;
    preset(Some(b.score_bonus), b.max_slots).map_err(invalid_data)?;
    if !valid_lifetime(b.created_at, b.expires_at) {
        return Err(invalid_data("invalid stored boost duration"));
    }
    checked_note(&b.note).map_err(invalid_data)?;
    Ok(())
}

fn extend_record(
    old: &RuntimeBoost,
    pool: Option<String>,
    now: i64,
    until: Option<&str>,
    duration_sec: Option<i64>,
) -> io::Result<RuntimeBoost> {
    let expires_at = extended_expiration(now, old.expires_at, until, duration_sec)?;
    let mut next = old.clone();
    next.expires_at = expires_at;
    if pool.is_some() {
        next.pool = pool;
    }
    if !valid_lifetime(old.created_at, expires_at) {
        next.created_at = now;
    }
    validate_record(&next)?;
    Ok(next)
}

impl BoostStore {
    fn sort(&mut self) {
        self.boosts
            .sort_by(|a, b| (a.scope, &a.target).cmp(&(b.scope, &b.target)));
    }

    pub fn load(state_dir: &Path, now: i64) -> io::Result<Self> {
        let mut store: Self = match fs::read(state_dir.join("boosts.json")) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(invalid_data)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e),
        };
        for b in &store.boosts {
            validate_record(b)?;
        }
        store.boosts.retain(|b| b.expires_at > now);
        if store.boosts.len() > MAX_BOOST_ENTRIES {
            return Err(invalid_data("active boost limit exceeded"));
        }
        store.sort();
        Ok(store)
    }

    fn upsert(&mut self, boost: RuntimeBoost) -> io::Result<()> {
        if let Some(old) = self
            .boosts
            .iter_mut()
            .find(|b| b.scope == boost.scope && b.target == boost.target)
        {
            *old = boost;
        } else if self.boosts.len() >= MAX_BOOST_ENTRIES {
            return Err(invalid("active boost limit reached"));
        } else {
            self.boosts.push(boost);
        }
        Ok(())
    }

    pub fn effective_for_engine(&self, engine: &str, pool: &str) -> EffectiveBoost {
        let mut result = EffectiveBoost::default();
        for b in &self.boosts {
            let name = match b.scope {
                BoostScope::Pool => pool,
                BoostScope::Engine => engine,
            };
            if b.target.eq_ignore_ascii_case(name) {
                result.active = true;
                result.score_bonus =
                    (result.score_bonus + b.score_bonus).clamp(0.0, MAX_BOOST_SCORE);
                result.max_slots = result.max_slots.max(b.max_slots);
            }
        }
        result
    }

    pub fn pool_slot_boost(&self, pool: &str, active_engines: &[(&str, &str)]) -> Option<usize> {
        self.boosts
            .iter()
            .filter(|b| match b.scope {
                BoostScope::Pool => b.target.eq_ignore_ascii_case(pool),
                BoostScope::Engine => active_engines.iter().any(|(name, eng_pool)| {
                    eng_pool.eq_ignore_ascii_case(pool) && name.eq_ignore_ascii_case(&b.target)
                }),
            })
            .filter_map(|b| b.max_slots)
            .max()
    }

    pub fn effective_for_engine_if_fresh(
        &self,
        engine: &str,
        pool: &str,
        stale: bool,
    ) -> EffectiveBoost {
        if stale {
            EffectiveBoost::default()
        } else {
            self.effective_for_engine(engine, pool)
        }
    }

    pub fn pool_slot_boost_if_fresh(
        &self,
        pool: &str,
        stale: bool,
        active_engines: &[(&str, &str)],
    ) -> Option<usize> {
        if stale {
            None
        } else {
            self.pool_slot_boost(pool, active_engines)
        }
    }

    pub(crate) fn filter_out_stale(
        &self,
        pools: &BTreeMap<String, crate::quota::PoolStatus>,
        candidates: &[(&str, &EngineConfig)],
    ) -> Self {
        let is_stale_pool = |pool: &str| {
            pools
                .iter()
                .any(|(name, status)| status.stale && name.eq_ignore_ascii_case(pool))
        };
        let stale_engines: Vec<&str> = candidates
            .iter()
            .filter(|(name, cfg)| is_stale_pool(&cfg.effective_pool(name)))
            .map(|(name, _)| *name)
            .collect();
        let boosts = self
            .boosts
            .iter()
            .filter(|b| match b.scope {
                BoostScope::Pool => !is_stale_pool(&b.target),
                BoostScope::Engine => !stale_engines
                    .iter()
                    .any(|e| e.eq_ignore_ascii_case(&b.target)),
            })
            .cloned()
            .collect();
        Self { boosts }
    }
}

fn update(
    state_dir: &Path,
    now: i64,
    change: impl FnOnce(&mut BoostStore) -> io::Result<()>,
) -> io::Result<Vec<RuntimeBoost>> {
    crate::fs_util::ensure_private_dir(state_dir)?;
    ledger::with_lock(&state_dir.join("boosts.lock"), || {
        let mut store = BoostStore::load(state_dir, now)?;
        change(&mut store)?;
        store.sort();
        ledger::atomic_json(&state_dir.join("boosts.json"), &store)?;
        Ok(store.boosts)
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "Shared CLI and dashboard boost parameters"
)]
pub fn set_boost(
    state_dir: &Path,
    scope: Option<BoostScope>,
    target: &str,
    score: Option<f64>,
    max_slots: Option<usize>,
    until: Option<&str>,
    duration_sec: Option<i64>,
    note: Option<&str>,
    now: i64,
) -> io::Result<Vec<RuntimeBoost>> {
    let resolved = resolve(&runner::engine_entries()?, scope, target)?;
    let (score_bonus, max_slots) = preset(score, max_slots)?;
    let boost = RuntimeBoost {
        scope: resolved.scope,
        target: resolved.target,
        pool: Some(resolved.pool),
        score_bonus,
        max_slots,
        created_at: now,
        expires_at: expiration(now, until, duration_sec)?,
        note: checked_note(note.unwrap_or_default())?.into(),
    };
    validate_record(&boost)?;
    update(state_dir, now, |s| s.upsert(boost))
}

pub fn extend_boost(
    state_dir: &Path,
    scope: Option<BoostScope>,
    target: &str,
    until: Option<&str>,
    duration_sec: Option<i64>,
    now: i64,
) -> io::Result<Vec<RuntimeBoost>> {
    let resolved = resolve(&runner::engine_entries()?, scope, target)?;
    update(state_dir, now, |s| {
        if let Some(existing) = s
            .boosts
            .iter_mut()
            .find(|b| b.scope == resolved.scope && b.target == resolved.target)
        {
            *existing = extend_record(existing, Some(resolved.pool), now, until, duration_sec)?;
            return Ok(());
        }

        // The boost may have expired since the dashboard last refreshed.
        let (score_bonus, max_slots) = preset(None, None)?;
        let boost = RuntimeBoost {
            scope: resolved.scope,
            target: resolved.target,
            pool: Some(resolved.pool),
            score_bonus,
            max_slots,
            created_at: now,
            expires_at: expiration(now, until, duration_sec)?,
            note: String::new(),
        };
        validate_record(&boost)?;
        s.upsert(boost)
    })
}

pub fn extend_all_boosts(
    state_dir: &Path,
    scope: Option<BoostScope>,
    until: Option<&str>,
    duration_sec: Option<i64>,
    now: i64,
) -> io::Result<Vec<RuntimeBoost>> {
    let _ = expiration(now, until, duration_sec)?;
    update(state_dir, now, |s| {
        let mut updated = Vec::with_capacity(s.boosts.len());
        for b in &s.boosts {
            updated.push(if scope.is_none_or(|wanted| wanted == b.scope) {
                extend_record(b, None, now, until, duration_sec)?
            } else {
                b.clone()
            });
        }
        s.boosts = updated;
        Ok(())
    })
}

pub fn clear_boost(
    state_dir: &Path,
    scope: Option<BoostScope>,
    target: &str,
    now: i64,
) -> io::Result<Vec<RuntimeBoost>> {
    let target = valid_target(target)?;
    let entries = runner::engine_entries()?;
    let engine = if scope == Some(BoostScope::Pool) {
        None
    } else {
        resolve_engine(&entries, target)?.map(|r| r.target)
    };
    let known_pool = scope != Some(BoostScope::Engine)
        && (STANDARD_POOLS.contains(&target.to_ascii_lowercase().as_str())
            || pool_members(&entries, target) > 0);
    // A removed engine must still be clearable by its stored name.
    update(state_dir, now, |s| {
        let count = s.boosts.len();
        s.boosts.retain(|b| {
            let name = match b.scope {
                BoostScope::Pool => target,
                BoostScope::Engine => engine.as_deref().unwrap_or(target),
            };
            !(scope.is_none_or(|v| v == b.scope) && b.target.eq_ignore_ascii_case(name))
        });
        if count == s.boosts.len() && !known_pool && engine.is_none() {
            return Err(invalid("unknown boost target"));
        }
        Ok(())
    })
}

pub fn clear_all_boosts(state_dir: &Path, now: i64) -> io::Result<Vec<RuntimeBoost>> {
    update(state_dir, now, |s| {
        s.boosts.clear();
        Ok(())
    })
}

pub(crate) fn summary(boosts: &[RuntimeBoost]) {
    for b in boosts {
        let expiry = chrono::DateTime::from_timestamp(b.expires_at, 0)
            .map(|ts| ts.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
            .unwrap_or_else(|| b.expires_at.to_string());
        let slots = b
            .max_slots
            .map(|n| format!(" 슬롯 {n}"))
            .unwrap_or_default();
        println!(
            "부스트 {:?} {} +{}{} 만료 {} {}",
            b.scope, b.target, b.score_bonus, slots, expiry, b.note
        );
    }
}

#[derive(clap::Args)]
pub struct BoostArgs {
    pub target: Option<String>,
    #[arg(long, value_enum)]
    pub scope: Option<BoostScope>,
    #[arg(
        long,
        value_name = "SCORE",
        requires = "target",
        conflicts_with = "extend"
    )]
    pub score: Option<f64>,
    #[arg(long, value_name = "N", requires = "target", conflicts_with = "extend")]
    pub max_slots: Option<usize>,
    #[arg(long, value_name = "DURATION_OR_TIME")]
    pub until: Option<String>,
    #[arg(
        long,
        value_name = "TEXT",
        requires = "target",
        conflicts_with = "extend"
    )]
    pub note: Option<String>,
    #[arg(long, conflicts_with_all = ["clear", "clear_all", "score", "max_slots", "note"])]
    pub extend: bool,
    #[arg(long, value_name = "POOL_OR_ENGINE",
        conflicts_with_all = ["target", "clear_all", "score", "max_slots", "until", "note", "extend"])]
    pub clear: Option<String>,
    #[arg(long, conflicts_with_all = ["target", "clear", "score", "max_slots", "until", "note", "extend"])]
    pub clear_all: bool,
}

pub fn run_quota_boost(args: BoostArgs, json: bool) -> io::Result<()> {
    if args.until.is_some() && args.target.is_none() && !args.extend {
        return Err(invalid("--until requires a target or --extend"));
    }
    let dir = state_dir_path();
    let now = ledger::now();
    let boosts = if args.extend {
        if let Some(target) = args.target {
            extend_boost(&dir, args.scope, &target, args.until.as_deref(), None, now)?
        } else {
            extend_all_boosts(&dir, args.scope, args.until.as_deref(), None, now)?
        }
    } else if args.clear_all {
        clear_all_boosts(&dir, now)?
    } else if let Some(target) = args.clear {
        clear_boost(&dir, args.scope, &target, now)?
    } else if let Some(target) = args.target {
        set_boost(
            &dir,
            args.scope,
            &target,
            args.score,
            args.max_slots,
            args.until.as_deref(),
            None,
            args.note.as_deref(),
            now,
        )?
    } else {
        let mut store = BoostStore::load(&dir, now)?;
        store
            .boosts
            .retain(|b| args.scope.is_none_or(|s| s == b.scope));
        store.boosts
    };
    if json {
        return status::print_json(&BoostStore { boosts });
    }
    if boosts.is_empty() {
        println!("활성 부스트 없음");
    }
    summary(&boosts);
    Ok(())
}

#[cfg(test)]
mod stale_tests {
    use super::*;

    #[test]
    fn stale_pool_disables_score_and_slot_boosts() {
        let store = BoostStore {
            boosts: vec![
                RuntimeBoost {
                    scope: BoostScope::Pool,
                    target: "openai".into(),
                    pool: Some("openai".into()),
                    score_bonus: 80.0,
                    max_slots: Some(8),
                    created_at: 1,
                    expires_at: 3600,
                    note: String::new(),
                },
                RuntimeBoost {
                    scope: BoostScope::Engine,
                    target: "claude".into(),
                    pool: Some("anthropic".into()),
                    score_bonus: 80.0,
                    max_slots: Some(8),
                    created_at: 1,
                    expires_at: 3600,
                    note: String::new(),
                },
            ],
        };
        let active = [("claude", "anthropic")];
        let eff_openai = store.effective_for_engine_if_fresh("codex", "openai", true);
        assert_eq!(eff_openai, EffectiveBoost::default());
        let slots_openai = store.pool_slot_boost_if_fresh("openai", true, &active);
        assert_eq!(slots_openai, None);
        let eff_claude = store.effective_for_engine_if_fresh("claude", "anthropic", true);
        assert_eq!(eff_claude, EffectiveBoost::default());
        let slots_anth = store.pool_slot_boost_if_fresh("anthropic", true, &active);
        assert_eq!(slots_anth, None);
        let fresh = store.effective_for_engine_if_fresh("codex", "openai", false);
        assert!(fresh.active);
        let fresh_slots = store.pool_slot_boost_if_fresh("openai", false, &active);
        assert_eq!(fresh_slots, Some(8));
    }
}
