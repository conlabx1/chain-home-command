mod cli;
mod codex_probe;
mod probes;
mod routing;

pub use crate::runner::process::ClaudeRateLimitEvent;
use crate::{
    config::EngineConfig,
    ledger::{atomic_json, now, read_events, with_lock},
};
#[cfg(test)]
use cli::{clear_quota_in, pace_summary};
pub(crate) use cli::{display_pool, percent};
pub use cli::{run_quota_clear, run_quota_set, run_quota_status, run_quota_status_with_options};
use codex_probe::{probe_codex_app_server_usage, CODEX_CACHE_TTL_SEC};
pub use probes::record_claude_stream_events;
use probes::{
    probe_agy_usage, probe_claude_sessions, probe_codex_sessions, probe_orca_claude_usage,
};
pub(crate) use routing::{compute_pool_pace, load_penalty, validate_tier};
pub use routing::{select_tier_candidates, PoolPace, TierCandidate};
#[cfg(test)]
use routing::{select_tier_candidates_with_penalty, window_pace};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

pub const STALE_PROBE_SEC: i64 = 1800;
pub const PROBE_FAILURE_BACKOFF_SEC: i64 = 45;
pub const AGY_CACHE_TTL_SEC: i64 = 300;
pub const AGY_PROBE_TIMEOUT_SEC: u64 = 12;
pub const ORCA_CACHE_TTL_SEC: i64 = 300;
pub const ORCA_RECHECK_SEC: i64 = 60;
pub const ORCA_PROBE_TIMEOUT_SEC: u64 = 8;
const SESSION_PROBE_TTL_SEC: i64 = 30;
const SESSION_CACHE_LIMIT: usize = 8;
pub const DEFAULT_COOLDOWN_SEC: i64 = 1800;
pub const DEFAULT_QUOTA_THRESHOLD: u8 = 80;
pub const FIVE_HOUR_WINDOW_SEC: i64 = 18_000;
pub const WEEKLY_WINDOW_SEC: i64 = 604_800;
pub const FIVE_HOUR_MIN_ELAPSED_SEC: i64 = 1_800;
pub const WEEKLY_MIN_ELAPSED_SEC: i64 = 21_600;
pub const PACE_SCORE_CAP: f64 = 15.0;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuotaStore {
    #[serde(default)]
    pub pools: BTreeMap<String, PoolCache>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub probe_backoff_until: BTreeMap<String, i64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub probe_checked_at: BTreeMap<String, i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PoolCache {
    pub remaining_percent: Option<f64>,
    pub five_hour_remaining: Option<f64>,
    pub weekly_remaining: Option<f64>,
    pub five_hour_resets_at: Option<i64>,
    pub weekly_resets_at: Option<i64>,
    pub five_hour_window_sec: Option<i64>,
    pub weekly_window_sec: Option<i64>,
    pub resets_at: Option<i64>,
    pub cooldown_until: Option<i64>,
    pub source: String,
    pub updated_at: i64,
    pub note: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolStatus {
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub active_workers: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub reserved_slots: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_slots: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_slots: Option<usize>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub stale: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_backoff_until: Option<i64>,
    pub pool: String,
    pub remaining_percent: Option<f64>,
    pub used_percent: Option<f64>,
    pub five_hour_remaining: Option<f64>,
    pub weekly_remaining: Option<f64>,
    pub five_hour_resets_at: Option<i64>,
    pub weekly_resets_at: Option<i64>,
    #[serde(default)]
    pub pace: PoolPace,
    pub resets_at: Option<i64>,
    pub cooldown_until: Option<i64>,
    pub in_cooldown: bool,
    pub runs_5h: usize,
    pub runs_7d: usize,
    pub source: String,
    pub updated_at: i64,
    pub note: String,
}

impl PoolCache {
    fn new(source: &str, updated_at: i64) -> Self {
        Self {
            source: source.into(),
            updated_at,
            ..Default::default()
        }
    }

    fn active_manual(&self, time: i64) -> bool {
        self.source == "manual"
            && (self.cooldown_until.is_some_and(|t| t > time)
                || self.resets_at.is_some_and(|t| t > time)
                || (self.cooldown_until.is_none()
                    && self.resets_at.is_none()
                    && self.remaining_percent.is_some()))
    }

    fn cool_if_empty(&mut self) {
        if self.remaining_percent == Some(0.0) {
            self.cooldown_until = self.resets_at;
        }
    }

    fn expire(&mut self, time: i64) {
        let cooled = self.cooldown_until.is_some_and(|t| t <= time);
        if cooled {
            self.cooldown_until = None;
        }
        let had_five = self.five_hour_resets_at.is_some();
        let had_weekly = self.weekly_resets_at.is_some();
        let five_expired = self.five_hour_resets_at.is_some_and(|t| t <= time);
        let weekly_expired = self.weekly_resets_at.is_some_and(|t| t <= time);
        if five_expired {
            self.five_hour_remaining = None;
            self.five_hour_resets_at = None;
            self.five_hour_window_sec = None;
        }
        if weekly_expired {
            self.weekly_remaining = None;
            self.weekly_resets_at = None;
            self.weekly_window_sec = None;
        }
        let surviving_reset = earliest(self.five_hour_resets_at, self.weekly_resets_at);
        let surviving_remaining = [
            if self.five_hour_resets_at.is_some() || !had_five {
                self.five_hour_remaining
            } else {
                None
            },
            if self.weekly_resets_at.is_some() || !had_weekly {
                self.weekly_remaining
            } else {
                None
            },
        ]
        .into_iter()
        .flatten()
        .min_by(f64::total_cmp);

        let expired = surviving_reset.is_none()
            && (self.resets_at.is_some_and(|t| t <= time)
                || (cooled
                    && self.resets_at.is_none()
                    && (self.source == "manual" || self.remaining_percent == Some(0.0))));
        if expired {
            self.remaining_percent = None;
            self.five_hour_remaining = None;
            self.weekly_remaining = None;
            self.five_hour_resets_at = None;
            self.weekly_resets_at = None;
            self.five_hour_window_sec = None;
            self.weekly_window_sec = None;
            self.resets_at = None;
            return;
        }
        if five_expired || weekly_expired {
            if self.cooldown_until.is_none() {
                self.remaining_percent = surviving_remaining;
            }
            if self.resets_at.is_some_and(|t| t <= time) {
                self.resets_at = surviving_reset;
            }
        }
    }

    pub(crate) fn window_with_reset(
        &mut self,
        window: &str,
        remaining: f64,
        reset: Option<i64>,
        window_sec: Option<i64>,
    ) {
        let min = |prev: Option<f64>| Some(prev.map_or(remaining, |r| r.min(remaining)));
        match window {
            "5h" | "five_hour" => {
                self.five_hour_remaining = min(self.five_hour_remaining);
                self.five_hour_resets_at = earliest(self.five_hour_resets_at, reset);
                self.five_hour_window_sec = window_sec.or(self.five_hour_window_sec);
            }
            "weekly" | "seven_day" => {
                self.weekly_remaining = min(self.weekly_remaining);
                self.weekly_resets_at = earliest(self.weekly_resets_at, reset);
                self.weekly_window_sec = window_sec.or(self.weekly_window_sec);
            }
            _ => (),
        }
        self.remaining_percent = min(self.remaining_percent);
    }

    fn status(mut self, pool: String, time: i64) -> PoolStatus {
        self.expire(time);
        PoolStatus {
            pace: compute_pool_pace(&pool, &self, time),
            pool,
            remaining_percent: self.remaining_percent,
            used_percent: self.remaining_percent.map(|r| 100.0 - r),
            five_hour_remaining: self.five_hour_remaining,
            weekly_remaining: self.weekly_remaining,
            five_hour_resets_at: self.five_hour_resets_at,
            weekly_resets_at: self.weekly_resets_at,
            resets_at: self.resets_at,
            cooldown_until: self.cooldown_until,
            in_cooldown: self.cooldown_until.is_some(),
            source: self.source,
            updated_at: self.updated_at,
            note: self.note,
            ..Default::default()
        }
    }
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

pub(super) fn is_false(v: &bool) -> bool {
    !*v
}

impl QuotaStore {
    pub(crate) fn load(dir: &Path) -> io::Result<Self> {
        match fs::read(dir.join("quota.json")) {
            Ok(data) => Ok(serde_json::from_slice(&data)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    fn update(dir: &Path, edit: impl FnOnce(&mut Self)) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        with_lock(&dir.join("quota.lock"), || {
            let mut store = Self::load(dir)?;
            edit(&mut store);
            atomic_json(&dir.join("quota.json"), &store)?;
            Ok(store)
        })
    }

    fn merge_session(&mut self, pool: String, reading: PoolCache, time: i64) {
        if let Some(saved) = self.pools.get_mut(&pool) {
            saved.expire(time);
            if saved.active_manual(time)
                || (saved.updated_at >= reading.updated_at
                    && (saved.remaining_percent.is_some() || saved.cooldown_until.is_some()))
            {
                return;
            }
        }
        self.pools.insert(pool, reading);
    }

    fn merge_codex_session(
        &mut self,
        mut reading: PoolCache,
        time: i64,
        orca_quota_disabled: bool,
    ) {
        if orca_quota_disabled {
            reading.expire(time);
            let valid_reading =
                reading.remaining_percent.is_some() || reading.cooldown_until.is_some();
            let replace_stale_orca = valid_reading
                && self.pools.get("openai").is_some_and(|saved| {
                    saved.source == "orca-codex"
                        && time.saturating_sub(saved.updated_at) > STALE_PROBE_SEC
                        && !saved.active_manual(time)
                });
            if replace_stale_orca {
                self.pools.insert("openai".into(), reading);
                return;
            }
        }
        self.merge_session("openai".into(), reading, time);
    }

    pub(crate) fn statuses(
        self,
        engines: &BTreeMap<String, EngineConfig>,
        dir: &Path,
        time: i64,
    ) -> io::Result<BTreeMap<String, PoolStatus>> {
        let backoffs = self.probe_backoff_until;
        let mut pools = self.pools;
        for name in ["openai", "agy-gemini", "agy-3p", "anthropic"] {
            pools.entry(name.into()).or_default();
        }
        for (name, engine) in engines {
            pools.entry(engine.effective_pool(name)).or_default();
        }
        let mut result: BTreeMap<_, _> = pools
            .into_iter()
            .map(|(name, cache)| (name.clone(), cache.status(name, time)))
            .collect();
        for (pool, status) in &mut result {
            let probe_key = match pool.as_str() {
                "agy-gemini" | "agy-3p" if status.source != "orca-antigravity" => Some("agy-usage"),
                "agy-gemini" | "agy-3p" | "anthropic" | "anthropic-mythos" => Some("orca-claude"),
                "openai" if status.source == "orca-codex" => Some("orca-claude"),
                "openai" if status.source == "codex-app-server" => Some("codex-probe"),
                _ => None,
            };
            status.probe_backoff_until = probe_key
                .and_then(|k| backoffs.get(k).copied())
                .filter(|&u| u > time);
            let probed = matches!(
                status.source.as_str(),
                "agy-usage"
                    | "orca-claude"
                    | "orca-codex"
                    | "orca-antigravity"
                    | "codex-app-server"
            );
            let age = time.saturating_sub(status.updated_at);
            let ttl = match status.source.as_str() {
                "agy-usage" => AGY_CACHE_TTL_SEC,
                "codex-app-server" => CODEX_CACHE_TTL_SEC,
                _ => ORCA_CACHE_TTL_SEC,
            };
            status.stale = probed
                && status.updated_at > 0
                && (age > STALE_PROBE_SEC || (status.probe_backoff_until.is_some() && age > ttl));
            if status.stale {
                status.pace.routing_adjustment = 0.0;
            }
        }
        for event in read_events(dir)? {
            let worker = &event.worker;
            let age = time.saturating_sub(worker.timestamp);
            if !event.is_completion()
                || !(0..=WEEKLY_WINDOW_SEC).contains(&age)
                || worker.engine.is_empty()
            {
                continue;
            }
            let find = |m: &dyn Fn(&str, &EngineConfig) -> bool| {
                engines
                    .iter()
                    .find(|(k, e)| m(k, e))
                    .map(|(k, e)| e.effective_pool(k))
            };
            let pool = engines
                .get(&worker.engine)
                .map(|e| e.effective_pool(&worker.engine))
                .or_else(|| find(&|_, e| e.aliases.iter().any(|a| a == &worker.engine)))
                .or_else(|| find(&|k, _| k.eq_ignore_ascii_case(&worker.engine)))
                .or_else(|| {
                    find(&|_, e| {
                        e.aliases
                            .iter()
                            .any(|a| a.eq_ignore_ascii_case(&worker.engine))
                    })
                })
                .unwrap_or_else(|| worker.engine.clone());
            let status = result
                .entry(pool.clone())
                .or_insert_with(|| PoolCache::default().status(pool, time));
            status.runs_7d += 1;
            status.runs_5h += usize::from(age <= FIVE_HOUR_WINDOW_SEC);
        }
        Ok(result)
    }
}

fn earliest(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    a.into_iter().chain(b).min()
}

pub fn record_limit_hit(
    state_dir: &Path,
    pool: &str,
    resets_at: Option<i64>,
    note: &str,
) -> io::Result<()> {
    QuotaStore::update(state_dir, |store| {
        let time = now();
        let cache = store.pools.entry(pool.into()).or_default();
        cache.expire(time);
        cache.cooldown_until = Some(resets_at.unwrap_or(time.saturating_add(DEFAULT_COOLDOWN_SEC)));
        if cache.remaining_percent.is_none() || resets_at.is_some() {
            cache.remaining_percent = Some(0.0);
        }
        if let Some(reset) = resets_at {
            let mut matched = false;
            if cache.five_hour_resets_at == Some(reset) {
                cache.five_hour_remaining = Some(0.0);
                matched = true;
            }
            if cache.weekly_resets_at == Some(reset) {
                cache.weekly_remaining = Some(0.0);
                matched = true;
            }
            if !matched && reset > time {
                let is_weekly = reset.saturating_sub(time) > FIVE_HOUR_WINDOW_SEC;
                let near = |t: Option<i64>| t.map(|v| v.abs_diff(reset)).filter(|&d| d <= 120);
                let (d5, dw) = (
                    near(cache.five_hour_resets_at),
                    near(cache.weekly_resets_at),
                );
                let target_weekly = match (d5, dw) {
                    (Some(a), Some(b)) => b < a || (b == a && is_weekly),
                    (Some(_), None) => false,
                    (None, Some(_)) => true,
                    (None, None) => is_weekly,
                };
                if target_weekly && (dw.is_some() || cache.weekly_remaining.is_some()) {
                    cache.weekly_remaining = Some(0.0);
                    cache.weekly_resets_at = Some(reset);
                } else if !target_weekly && (d5.is_some() || cache.five_hour_remaining.is_some()) {
                    cache.five_hour_remaining = Some(0.0);
                    cache.five_hour_resets_at = Some(reset);
                }
            }
        }
        cache.resets_at = resets_at.or(cache.resets_at);
        cache.source = "limit-fallback".into();
        cache.note = note.into();
        cache.updated_at = time;
    })?;
    Ok(())
}

pub fn inspect_pools(
    state_dir: &Path,
    dir: &Path,
    engines: &BTreeMap<String, EngineConfig>,
    refresh: bool,
) -> io::Result<BTreeMap<String, PoolStatus>> {
    inspect_pools_with_orca(state_dir, dir, engines, refresh, true)
}

type SessionHomes = (PathBuf, PathBuf);
type ClaudeReadings = Vec<(String, PoolCache)>;
type SessionCache = BTreeMap<SessionHomes, (Instant, Option<PoolCache>, Option<ClaudeReadings>)>;
static SESSION_CACHE: OnceLock<Mutex<SessionCache>> = OnceLock::new();

fn prune_session_cache(entries: &mut SessionCache) {
    if entries.len() > SESSION_CACHE_LIMIT {
        if let Some(oldest) = entries
            .iter()
            .min_by_key(|(_, entry)| entry.0)
            .map(|(k, _)| k.clone())
        {
            entries.remove(&oldest);
        }
    }
}

fn session_readings(
    cache: &Mutex<SessionCache>,
    homes: SessionHomes,
    time: i64,
    refresh: bool,
) -> (Option<PoolCache>, ClaudeReadings) {
    let mut cached_codex: Option<(Instant, Option<PoolCache>)> = None;
    if !refresh {
        let entries = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, codex, claude)) = entries.get(&homes) {
            if at.elapsed() < Duration::from_secs(SESSION_PROBE_TTL_SEC as u64) {
                if let Some(claude) = claude {
                    return (codex.clone(), claude.clone());
                }
                cached_codex = Some((*at, codex.clone()));
            }
        }
    }
    let (codex_at, codex) =
        cached_codex.unwrap_or_else(|| (Instant::now(), probe_codex_sessions(&homes.0, time)));
    let claude = probe_claude_sessions(&homes.1, time);
    let mut entries = cache.lock().unwrap_or_else(|e| e.into_inner());
    entries.insert(homes, (codex_at, codex.clone(), Some(claude.clone())));
    prune_session_cache(&mut entries);
    (codex, claude)
}

fn merge_probe_key(
    current: &mut BTreeMap<String, i64>,
    before: &BTreeMap<String, i64>,
    next: &BTreeMap<String, i64>,
    key: &str,
) {
    let old = before.get(key);
    let new = next.get(key);
    if old != new && current.get(key) == old {
        if let Some(&ts) = new {
            current.insert(key.into(), ts);
        } else {
            current.remove(key);
        }
    }
}

fn codex_session_reading(
    cache: &Mutex<SessionCache>,
    homes: &SessionHomes,
    time: i64,
    refresh: bool,
) -> Option<PoolCache> {
    if !refresh {
        let entries = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, codex, _)) = entries.get(homes) {
            if at.elapsed() < Duration::from_secs(SESSION_PROBE_TTL_SEC as u64) {
                return codex.clone();
            }
        }
    }
    let codex = probe_codex_sessions(&homes.0, time);
    let mut entries = cache.lock().unwrap_or_else(|e| e.into_inner());
    entries.insert(homes.clone(), (Instant::now(), codex.clone(), None));
    prune_session_cache(&mut entries);
    codex
}

pub(crate) fn probe_flags_with(
    quota_cfg: &crate::config::QuotaConfig,
    env_var: impl Fn(&str) -> Option<String>,
) -> (bool, bool, bool) {
    let claude_disabled = quota_cfg.disable_claude_probe
        || env_var("CHAIN_HOME_DISABLE_CLAUDE_QUOTA_PROBE").as_deref() == Some("1");
    let orca_quota_disabled = claude_disabled
        || quota_cfg.disable_orca_quota_probe
        || env_var("CHAIN_HOME_DISABLE_ORCA_QUOTA_PROBE").as_deref() == Some("1");
    let codex_disabled = quota_cfg.disable_codex_probe
        || env_var("CHAIN_HOME_DISABLE_CODEX_QUOTA_PROBE").as_deref() == Some("1");
    (claude_disabled, orca_quota_disabled, codex_disabled)
}

struct ProbeOptions {
    refresh: bool,
    probe_orca: bool,
    claude_disabled: bool,
    orca_quota_disabled: bool,
    codex_disabled: bool,
    homes: SessionHomes,
}

fn inspect_pools_with_flags(
    state_dir: &Path,
    dir: &Path,
    engines: &BTreeMap<String, EngineConfig>,
    opts: ProbeOptions,
) -> io::Result<BTreeMap<String, PoolStatus>> {
    let mut store = QuotaStore::load(state_dir)?;
    let time = now();
    let before = store.clone();
    let agy_changed = probe_agy_usage(dir, &mut store, time, opts.refresh);
    let orca_changed = probe_orca_claude_usage(
        dir,
        &mut store,
        time,
        opts.refresh,
        opts.probe_orca && !opts.orca_quota_disabled,
    );
    let codex_changed = probe_codex_app_server_usage(
        dir,
        &opts.homes.0,
        &mut store,
        time,
        opts.refresh,
        !opts.codex_disabled,
    );
    let has_future_checked = store
        .probe_checked_at
        .values()
        .any(|&checked| checked > time);
    if agy_changed || orca_changed || codex_changed || has_future_checked {
        // Do not hold the lock while waiting for the CLI or replace concurrent user edits.
        let checked_ttl = ORCA_CACHE_TTL_SEC
            .max(AGY_CACHE_TTL_SEC)
            .max(CODEX_CACHE_TTL_SEC);
        store = QuotaStore::update(state_dir, |current| {
            for key in ["orca-claude", "agy-usage", "codex-probe"] {
                merge_probe_key(
                    &mut current.probe_backoff_until,
                    &before.probe_backoff_until,
                    &store.probe_backoff_until,
                    key,
                );
                merge_probe_key(
                    &mut current.probe_checked_at,
                    &before.probe_checked_at,
                    &store.probe_checked_at,
                    key,
                );
            }
            current.probe_backoff_until.retain(|_, until| *until > time);
            current.probe_checked_at.retain(|_, checked| {
                *checked <= time && time.saturating_sub(*checked) < checked_ttl
            });
            for (name, cache) in store.pools {
                if before.pools.get(&name) != Some(&cache)
                    && current.pools.get(&name) == before.pools.get(&name)
                {
                    current.pools.insert(name, cache);
                }
            }
        })?;
    }
    let cache = SESSION_CACHE.get_or_init(Mutex::default);
    if opts.claude_disabled {
        if let Some(reading) = codex_session_reading(cache, &opts.homes, time, opts.refresh) {
            store.merge_codex_session(reading, time, opts.orca_quota_disabled);
        }
        for pool in ["anthropic", "anthropic-mythos"] {
            if store.pools.get(pool).is_some_and(|c| {
                matches!(
                    c.source.as_str(),
                    "orca-claude" | "claude-session" | "claude-stream"
                )
            }) {
                store.pools.remove(pool);
            }
        }
    } else {
        let (codex, claude) = session_readings(cache, opts.homes, time, opts.refresh);
        if let Some(reading) = codex {
            store.merge_codex_session(reading, time, opts.orca_quota_disabled);
        }
        for (name, reading) in claude {
            store.merge_session(name, reading, time);
        }
    }
    store.statuses(engines, state_dir, now())
}

pub fn inspect_pools_with_orca(
    state_dir: &Path,
    dir: &Path,
    engines: &BTreeMap<String, EngineConfig>,
    refresh: bool,
    probe_orca: bool,
) -> io::Result<BTreeMap<String, PoolStatus>> {
    let quota_cfg = match crate::config::load_global_config() {
        Ok(cfg) => cfg.quota,
        Err(e) => {
            eprintln!("chain-home: failed to load global config for quota policy: {e}");
            return Err(e);
        }
    };
    let (claude_disabled, orca_quota_disabled, codex_disabled) =
        probe_flags_with(&quota_cfg, |k| std::env::var(k).ok());
    let home = |var: &str, name: &str| {
        crate::config::env_path(var).unwrap_or_else(|| crate::paths::home_dir().join(name))
    };
    let homes = (
        home("CHAIN_HOME_CODEX_HOME", ".codex"),
        home("CHAIN_HOME_CLAUDE_HOME", ".claude"),
    );
    inspect_pools_with_flags(
        state_dir,
        dir,
        engines,
        ProbeOptions {
            refresh,
            probe_orca,
            claude_disabled,
            orca_quota_disabled,
            codex_disabled,
            homes,
        },
    )
}

pub(crate) fn select_tier_candidates_with_boosts(
    tier: &str,
    candidates: &[(&str, &EngineConfig)],
    pools: &BTreeMap<String, PoolStatus>,
    active_load_penalty: u8,
    boosts: &crate::boost::BoostStore,
) -> io::Result<Vec<TierCandidate>> {
    let fresh_boosts = boosts.filter_out_stale(pools, candidates);
    routing::select_tier_candidates_with_boosts(
        tier,
        candidates,
        pools,
        active_load_penalty,
        &fresh_boosts,
    )
}

#[cfg(test)]
mod stale_boost_tests {
    use super::*;
    use crate::boost::{BoostScope, BoostStore, RuntimeBoost};

    #[test]
    fn stale_pool_ignores_active_pool_and_engine_boosts() -> io::Result<()> {
        let stale_eng = EngineConfig {
            tier: "deep".into(),
            provider_pool: "stale-pool".into(),
            priority: 100,
            ..Default::default()
        };
        let fresh_eng = EngineConfig {
            tier: "deep".into(),
            provider_pool: "fresh-pool".into(),
            priority: 0,
            ..Default::default()
        };
        let pools = BTreeMap::from([
            (
                "stale-pool".into(),
                PoolStatus {
                    pool: "stale-pool".into(),
                    remaining_percent: Some(90.0),
                    stale: true,
                    ..Default::default()
                },
            ),
            (
                "fresh-pool".into(),
                PoolStatus {
                    pool: "fresh-pool".into(),
                    remaining_percent: Some(60.0),
                    stale: false,
                    ..Default::default()
                },
            ),
        ]);
        let boosts = BoostStore {
            boosts: vec![
                RuntimeBoost {
                    scope: BoostScope::Pool,
                    target: "stale-pool".into(),
                    pool: Some("stale-pool".into()),
                    score_bonus: 80.0,
                    max_slots: Some(8),
                    created_at: 1,
                    expires_at: 3600,
                    note: String::new(),
                },
                RuntimeBoost {
                    scope: BoostScope::Engine,
                    target: "stale-eng".into(),
                    pool: Some("stale-pool".into()),
                    score_bonus: 80.0,
                    max_slots: Some(8),
                    created_at: 1,
                    expires_at: 3600,
                    note: String::new(),
                },
            ],
        };
        let ranked = select_tier_candidates_with_boosts(
            "deep",
            &[("stale-eng", &stale_eng), ("fresh-eng", &fresh_eng)],
            &pools,
            12,
            &boosts,
        )?;
        assert_eq!(ranked[0].engine, "fresh-eng");
        assert_eq!(ranked[1].engine, "stale-eng");
        assert!(!ranked[1].boosted);
        assert_eq!(ranked[1].boost_bonus, 0.0);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
