mod probes;

pub use crate::runner::process::ClaudeRateLimitEvent;
use crate::{
    config::{state_dir_path, EngineConfig, TIERS},
    ledger::{atomic_json, now, read_events, with_lock},
    runner,
    status::print_json,
};
use probes::{
    probe_agy_usage, probe_claude_sessions, probe_codex_sessions, probe_orca_claude_usage,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    env, fs, io,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

pub const STALE_PROBE_SEC: i64 = 1800;
pub const PROBE_FAILURE_BACKOFF_SEC: i64 = 45;
pub const AGY_CACHE_TTL_SEC: i64 = 300;
pub const AGY_PROBE_TIMEOUT_SEC: u64 = 12;
pub const ORCA_CACHE_TTL_SEC: i64 = 300;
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

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PoolPace {
    pub window: String,
    pub status: String,
    pub burn_rate: Option<f64>,
    pub slack_percent: Option<f64>,
    pub remaining_time_percent: Option<f64>,
    pub routing_adjustment: f64,
    pub weekly_protected: bool,
}

impl Default for PoolPace {
    fn default() -> Self {
        Self {
            window: String::new(),
            status: "unknown".into(),
            burn_rate: None,
            slack_percent: None,
            remaining_time_percent: None,
            routing_adjustment: 0.0,
            weekly_protected: false,
        }
    }
}

struct WindowPace<'a> {
    kind: &'a str,
    status: &'static str,
    left_sec: i64,
    burn_rate: f64,
    slack_pct: f64,
    remaining_time_pct: f64,
}

fn window_pace(
    kind: &str,
    remaining_pct: Option<f64>,
    resets_at: Option<i64>,
    window_sec: i64,
    now_ts: i64,
) -> Option<WindowPace<'_>> {
    let remaining = remaining_pct?;
    let left_sec = resets_at?.checked_sub(now_ts)?;
    if left_sec <= 0 || left_sec > window_sec {
        return None;
    }
    let elapsed_sec = window_sec - left_sec;
    let min_elapsed = match kind {
        "5h" => (window_sec / 10).clamp(1, FIVE_HOUR_MIN_ELAPSED_SEC),
        _ => (window_sec / 28).clamp(1, WEEKLY_MIN_ELAPSED_SEC),
    };
    if elapsed_sec < min_elapsed {
        return None;
    }
    let remaining_time_pct = left_sec as f64 / window_sec as f64 * 100.0;
    let elapsed_ratio = elapsed_sec as f64 / window_sec as f64;
    let used_ratio = ((100.0 - remaining) / 100.0).clamp(0.0, 1.0);
    let slack_pct = remaining - remaining_time_pct;
    let status = if slack_pct >= 12.0 {
        "surplus"
    } else if slack_pct <= -8.0 {
        "fast"
    } else {
        "balanced"
    };
    Some(WindowPace {
        kind,
        status,
        left_sec,
        burn_rate: used_ratio / elapsed_ratio,
        slack_pct,
        remaining_time_pct,
    })
}

pub(crate) fn compute_pool_pace(pool: &str, cache: &PoolCache, now_ts: i64) -> PoolPace {
    if cache.cooldown_until.is_some() || matches!(cache.remaining_percent, None | Some(0.0)) {
        return PoolPace::default();
    }
    let w5 = window_pace(
        "5h",
        cache.five_hour_remaining,
        cache.five_hour_resets_at,
        cache.five_hour_window_sec.unwrap_or(FIVE_HOUR_WINDOW_SEC),
        now_ts,
    );
    let w7 = window_pace(
        "weekly",
        cache.weekly_remaining,
        cache.weekly_resets_at,
        cache.weekly_window_sec.unwrap_or(WEEKLY_WINDOW_SEC),
        now_ts,
    );
    let weekly_protected = cache.weekly_remaining.is_some_and(|r| r <= 20.0)
        || w7.as_ref().is_some_and(|p| p.status == "fast");
    let governing = if weekly_protected {
        w7
    } else {
        // A weekly deficit larger than a fast short-window deficit already triggers protection.
        match w5 {
            Some(short) if short.status != "balanced" => Some(short),
            _ => w7.or(w5),
        }
    };
    let Some(p) = governing else {
        return PoolPace {
            weekly_protected,
            ..Default::default()
        };
    };
    let adjustment = match p.status {
        _ if pool == "anthropic-mythos" => 0.0,
        "fast" => p.slack_pct * 0.45,
        "surplus" if weekly_protected => 0.0,
        "surplus" if p.kind == "5h" => {
            let urgency = (1.0 - p.left_sec as f64 / 7200.0).max(0.0) * 4.0;
            p.slack_pct * 0.30 + urgency
        }
        "surplus" => p.slack_pct * 0.25 + if p.left_sec <= 86_400 { 3.0 } else { 0.0 },
        _ => 0.0,
    };
    let tenth = |v: f64| (v * 10.0).round() / 10.0;
    PoolPace {
        window: p.kind.into(),
        status: p.status.into(),
        burn_rate: Some((p.burn_rate * 100.0).round() / 100.0),
        slack_percent: Some(tenth(p.slack_pct)),
        remaining_time_percent: Some(tenth(p.remaining_time_pct)),
        routing_adjustment: tenth(adjustment.clamp(-PACE_SCORE_CAP, PACE_SCORE_CAP)),
        weekly_protected,
    }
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

fn is_false(v: &bool) -> bool {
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
                "agy-gemini" | "agy-3p" => Some("agy-usage"),
                "anthropic" | "anthropic-mythos" => Some("orca-claude"),
                _ => None,
            };
            status.probe_backoff_until = probe_key
                .and_then(|k| backoffs.get(k).copied())
                .filter(|&u| u > time);
            let probed = matches!(status.source.as_str(), "agy-usage" | "orca-claude");
            let age = time.saturating_sub(status.updated_at);
            let ttl = if status.source == "orca-claude" {
                ORCA_CACHE_TTL_SEC
            } else {
                AGY_CACHE_TTL_SEC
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

pub fn record_claude_stream_events(
    state_dir: &Path,
    pool: &str,
    events: &[ClaudeRateLimitEvent],
) -> io::Result<()> {
    if events.is_empty() {
        return Ok(());
    }
    let time = now();
    let mut cache = PoolCache::new("claude-stream", time);
    let mut rejected = false;
    let mut rejected_reset = None;
    for event in events {
        if event.resets_at.is_some_and(|t| t <= time) {
            continue;
        }
        if let Some(u) = event.utilization {
            cache.window_with_reset(
                &event.rate_limit_type,
                ((1.0 - u) * 100.0).clamp(0.0, 100.0),
                event.resets_at,
                None,
            );
        }
        cache.resets_at = earliest(cache.resets_at, event.resets_at);
        if event.rejected() {
            rejected = true;
            rejected_reset = rejected_reset.max(event.resets_at);
        }
    }
    if rejected {
        cache.remaining_percent = Some(0.0);
        cache.resets_at = rejected_reset.or(cache.resets_at);
        cache.cooldown_until = cache.resets_at.or(Some(time + DEFAULT_COOLDOWN_SEC));
    }
    if cache.remaining_percent.is_some() || cache.resets_at.is_some() {
        QuotaStore::update(state_dir, |store| {
            if let Some(previous) = store
                .pools
                .get_mut(pool)
                .filter(|p| p.source == "claude-stream")
            {
                previous.expire(time);
                for (kind, value, reset, duration, missing) in [
                    (
                        "five_hour",
                        previous.five_hour_remaining,
                        previous.five_hour_resets_at,
                        previous.five_hour_window_sec,
                        cache.five_hour_remaining.is_none(),
                    ),
                    (
                        "seven_day",
                        previous.weekly_remaining,
                        previous.weekly_resets_at,
                        previous.weekly_window_sec,
                        cache.weekly_remaining.is_none(),
                    ),
                ] {
                    if let Some(remaining) = value.filter(|_| missing) {
                        cache.window_with_reset(kind, remaining, reset, duration);
                        if !rejected {
                            cache.resets_at =
                                earliest(cache.resets_at, reset.or(previous.resets_at));
                        }
                    }
                }
            }
            store.pools.insert(pool.into(), cache);
        })?;
    }
    Ok(())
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
        cache.cooldown_until = Some(resets_at.unwrap_or(time + DEFAULT_COOLDOWN_SEC));
        if cache.remaining_percent.is_none() || resets_at.is_some() {
            cache.remaining_percent = Some(0.0);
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
type SessionCache = BTreeMap<SessionHomes, (Instant, Option<PoolCache>, ClaudeReadings)>;
static SESSION_CACHE: OnceLock<Mutex<SessionCache>> = OnceLock::new();

fn session_readings(
    cache: &Mutex<SessionCache>,
    homes: SessionHomes,
    time: i64,
    refresh: bool,
) -> (Option<PoolCache>, ClaudeReadings) {
    if !refresh {
        let entries = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, codex, claude)) = entries.get(&homes) {
            if at.elapsed() < Duration::from_secs(SESSION_PROBE_TTL_SEC as u64) {
                return (codex.clone(), claude.clone());
            }
        }
    }
    let codex = probe_codex_sessions(&homes.0, time);
    let claude = probe_claude_sessions(&homes.1, time);
    let mut entries = cache.lock().unwrap_or_else(|e| e.into_inner());
    entries.insert(homes, (Instant::now(), codex.clone(), claude.clone()));
    if entries.len() > SESSION_CACHE_LIMIT {
        if let Some(oldest) = entries
            .iter()
            .min_by_key(|(_, entry)| entry.0)
            .map(|(k, _)| k.clone())
        {
            entries.remove(&oldest);
        }
    }
    (codex, claude)
}

pub fn inspect_pools_with_orca(
    state_dir: &Path,
    dir: &Path,
    engines: &BTreeMap<String, EngineConfig>,
    refresh: bool,
    probe_orca: bool,
) -> io::Result<BTreeMap<String, PoolStatus>> {
    let mut store = QuotaStore::load(state_dir)?;
    let time = now();
    let before = store.clone();
    let agy_changed = probe_agy_usage(dir, &mut store, time, refresh);
    let orca_changed = probe_orca_claude_usage(dir, &mut store, time, refresh, probe_orca);
    if agy_changed || orca_changed {
        // Do not hold the lock while waiting for the CLI or replace concurrent user edits.
        store = QuotaStore::update(state_dir, |current| {
            for key in ["orca-claude", "agy-usage"] {
                let old = before.probe_backoff_until.get(key);
                let new = store.probe_backoff_until.get(key);
                if old != new && current.probe_backoff_until.get(key) == old {
                    if let Some(&until) = new {
                        current.probe_backoff_until.insert(key.into(), until);
                    } else {
                        current.probe_backoff_until.remove(key);
                    }
                }
            }
            current.probe_backoff_until.retain(|_, until| *until > time);
            for (name, cache) in store.pools {
                if before.pools.get(&name) != Some(&cache)
                    && current.pools.get(&name) == before.pools.get(&name)
                {
                    current.pools.insert(name, cache);
                }
            }
        })?;
    }
    let home = |var: &str, name: &str| {
        crate::config::env_path(var).unwrap_or_else(|| crate::paths::home_dir().join(name))
    };
    let homes = (
        home("CHAIN_HOME_CODEX_HOME", ".codex"),
        home("CHAIN_HOME_CLAUDE_HOME", ".claude"),
    );
    let (codex, claude) = session_readings(
        SESSION_CACHE.get_or_init(Mutex::default),
        homes,
        time,
        refresh,
    );
    if let Some(reading) = codex {
        store.merge_session("openai".into(), reading, time);
    }
    for (name, reading) in claude {
        store.merge_session(name, reading, time);
    }
    store.statuses(engines, state_dir, now())
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TierCandidate {
    pub engine: String,
    pub pool: String,
    pub remaining_percent: Option<f64>,
    pub in_cooldown: bool,
    pub pace_status: String,
    pub pace_adjustment: f64,
}

impl TierCandidate {
    pub(crate) fn from_engine(
        name: &str,
        engine: &EngineConfig,
        pools: &BTreeMap<String, PoolStatus>,
    ) -> Self {
        let pool = engine.effective_pool(name);
        let status = pools.get(&pool);
        let effective_remaining = status
            .filter(|s| !s.stale || s.in_cooldown)
            .and_then(|s| s.remaining_percent);
        let in_cooldown = status.is_some_and(|s| s.in_cooldown);
        let pace_adjustment =
            if engine.tier == "security" || effective_remaining.is_none() || in_cooldown {
                0.0
            } else {
                status.map_or(0.0, |s| s.pace.routing_adjustment)
            };
        Self {
            engine: name.into(),
            pool,
            remaining_percent: effective_remaining,
            in_cooldown,
            pace_status: status.map_or("unknown", |s| &s.pace.status).into(),
            pace_adjustment,
        }
    }
}

pub(crate) fn validate_tier(tier: &str) -> io::Result<()> {
    if TIERS.contains(&tier) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown tier: {tier}"),
        ))
    }
}

pub fn select_tier_candidates(
    tier: &str,
    mode: &str,
    apply_patch: bool,
    candidates: &[(&str, &EngineConfig)],
    pools: &BTreeMap<String, PoolStatus>,
) -> io::Result<Vec<TierCandidate>> {
    validate_tier(tier)?;
    let mut ranked = Vec::new();
    let mut blocked = BTreeMap::new();
    for &(name, e) in candidates {
        if e.tier != tier || !e.supports_mode(mode, apply_patch) {
            continue;
        }
        let candidate = TierCandidate::from_engine(name, e, pools);
        let status = pools.get(&candidate.pool);
        let remaining = candidate.remaining_percent;
        if candidate.in_cooldown || remaining == Some(0.0) {
            let until = status.and_then(|s| s.cooldown_until.or(s.resets_at));
            blocked.insert(candidate.pool, until);
            continue;
        }
        let runs = status.map_or(0, |s| s.runs_5h) as f64;
        let threshold = f64::from(e.quota_threshold.unwrap_or(DEFAULT_QUOTA_THRESHOLD));
        let degraded = remaining.is_some_and(|r| r <= 100.0 - threshold);
        let score = match remaining {
            Some(r) => r - (runs * 2.5).min(20.0) + candidate.pace_adjustment,
            None => 50.0 - (runs * 4.0).min(35.0),
        } - f64::from(e.priority);
        ranked.push((degraded, score, candidate));
    }
    if ranked.is_empty() && !blocked.is_empty() {
        let details = blocked
            .into_iter()
            .map(|(pool, t)| format!("{pool} until {}", display_time(t)))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(io::Error::other(format!(
            "all {tier} tier pools unavailable: {details}"
        )));
    }
    ranked.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| b.1.total_cmp(&a.1))
            .then_with(|| a.2.engine.cmp(&b.2.engine))
    });
    Ok(ranked.into_iter().map(|(_, _, c)| c).collect())
}

pub(crate) fn display_pool(pool: &str) -> &str {
    match pool {
        "anthropic-mythos" => "Fable/Mythos",
        _ => pool,
    }
}

pub(crate) fn percent(value: Option<f64>) -> String {
    value.map_or_else(|| "unknown".into(), |r| format!("{r:.0}%"))
}

fn display_time(value: Option<i64>) -> String {
    value.map_or_else(|| "unknown".into(), |t| t.to_string())
}

fn pace_summary(pace: &PoolPace) -> String {
    let label = match pace.status.as_str() {
        "surplus" => "잉여",
        "balanced" => "적정",
        "fast" => "빠름",
        _ => return String::new(),
    };
    let window = if pace.window == "5h" {
        "5시간"
    } else {
        "주간"
    };
    let protection = if pace.weekly_protected {
        " [주간 보호]"
    } else {
        ""
    };
    match (pace.burn_rate, pace.slack_percent) {
        (Some(rate), Some(slack)) => {
            format!("  페이스 {label}({rate:.2}x, 여유 {slack:+.1}%p, {window}){protection}")
        }
        _ => String::new(),
    }
}

pub fn run_quota_status(json: bool, refresh: bool) -> io::Result<()> {
    run_quota_status_with_options(json, refresh, true)
}

pub fn run_quota_status_with_options(
    json: bool,
    refresh: bool,
    probe_orca: bool,
) -> io::Result<()> {
    let engines = runner::engine_entries()?;
    let pools = inspect_pools_with_orca(
        &state_dir_path(),
        &env::current_dir()?,
        &engines,
        refresh,
        probe_orca,
    )?;
    if json {
        return print_json(&pools);
    }
    for (name, s) in pools {
        let updated = if s.updated_at > 0 {
            format!("  조회 {}", s.updated_at)
        } else {
            String::new()
        };
        let stale = if s.stale { " [오래됨]" } else { "" };
        println!(
            "{}  잔여 {}  5시간 {}회  7일 {}회  초기화 {}  대기 종료 {}  {} {}{}{updated}{stale}",
            display_pool(&name),
            percent(s.remaining_percent),
            s.runs_5h,
            s.runs_7d,
            display_time(s.resets_at),
            display_time(s.cooldown_until),
            s.source,
            s.note,
            pace_summary(&s.pace)
        );
    }
    Ok(())
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

pub fn run_quota_set(
    pool: &str,
    remaining_percent: f64,
    until: Option<&str>,
    note: Option<&str>,
) -> io::Result<()> {
    if pool.trim().is_empty() || !(0.0..=100.0).contains(&remaining_percent) {
        return Err(invalid(
            "provide a pool and remaining percent between 0 and 100",
        ));
    }
    let resets_at = until
        .map(|s| {
            crate::ledger::parse_timestamp(s)
                .ok_or_else(|| invalid("expected Unix seconds or RFC3339 for --until"))
        })
        .transpose()?;
    let mut cache = PoolCache::new("manual", now());
    cache.remaining_percent = Some(remaining_percent);
    cache.resets_at = resets_at;
    cache.cool_if_empty();
    cache.note = note.unwrap_or_default().into();
    QuotaStore::update(&state_dir_path(), |store| {
        store.pools.insert(pool.into(), cache);
    })?;
    Ok(())
}

pub fn run_quota_clear(pool: Option<&str>, all: bool) -> io::Result<()> {
    if pool.is_some() == all || pool.is_some_and(|s| s.trim().is_empty()) {
        return Err(invalid("specify a pool or --all"));
    }
    QuotaStore::update(&state_dir_path(), |store| {
        if let Some(pool) = pool {
            store.pools.remove(pool);
            match pool {
                "agy-gemini" | "agy-3p" => store.probe_backoff_until.remove("agy-usage"),
                "anthropic" | "anthropic-mythos" => store.probe_backoff_until.remove("orca-claude"),
                _ => None,
            };
        } else {
            store.pools.clear();
            store.probe_backoff_until.clear();
        }
    })?;
    Ok(())
}

#[cfg(test)]
mod freshness_tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn probe_age_and_shared_backoff_boundaries() {
        let tmp = TempDir::new();
        let time = 5000;
        for (name, source) in [
            ("agy-gemini", "agy-usage"),
            ("agy-3p", "agy-usage"),
            ("anthropic", "orca-claude"),
            ("anthropic-mythos", "orca-claude"),
        ] {
            for (age, backoff, stale) in [
                (1800, false, false),
                (1801, false, true),
                (300, true, false),
                (301, true, true),
            ] {
                let mut store = QuotaStore::default();
                store.pools.insert(
                    name.into(),
                    PoolCache {
                        remaining_percent: Some(95.0),
                        five_hour_remaining: Some(95.0),
                        five_hour_resets_at: Some(time + 3600),
                        ..PoolCache::new(source, time - age)
                    },
                );
                store
                    .probe_backoff_until
                    .insert(source.into(), time + i64::from(backoff));
                let statuses = store.statuses(&BTreeMap::new(), &tmp.0, time).unwrap();
                let s = &statuses[name];
                assert_eq!(s.stale, stale);
                assert_eq!(s.probe_backoff_until, backoff.then_some(time + 1));
                assert_eq!(s.remaining_percent, Some(95.0));
                let json = serde_json::to_value(s).unwrap();
                assert_eq!(json["updatedAt"], time - age);
                assert_eq!(json.get("stale").is_some(), stale);
                if stale {
                    assert_eq!(s.pace.routing_adjustment, 0.0);
                }
            }
        }
    }

    #[test]
    fn stale_values_are_unknown_unless_cooling() {
        let engine = EngineConfig {
            tier: "deep".into(),
            ..Default::default()
        };
        for remaining in [0.0, 95.0] {
            for cooling in [false, true] {
                let mut old = PoolStatus {
                    stale: true,
                    in_cooldown: cooling,
                    remaining_percent: Some(remaining),
                    ..Default::default()
                };
                old.pace.routing_adjustment = 15.0;
                let fresh = PoolStatus {
                    remaining_percent: Some(70.0),
                    ..Default::default()
                };
                let pools = BTreeMap::from([("old".into(), old), ("fresh".into(), fresh)]);
                let ranked = select_tier_candidates(
                    "deep",
                    "write",
                    false,
                    &[("old", &engine), ("fresh", &engine)],
                    &pools,
                )
                .unwrap();
                assert_eq!(ranked[0].engine, "fresh");
                assert_eq!(ranked.len(), if cooling { 1 } else { 2 });
                if !cooling {
                    assert_eq!(ranked[1].remaining_percent, None);
                    assert_eq!(ranked[1].pace_adjustment, 0.0);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
