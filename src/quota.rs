mod probes;

pub use crate::runner::process::ClaudeRateLimitEvent;
use crate::{
    config::{state_dir_path, EngineConfig, TIERS},
    ledger::{atomic_json, now, read_events, with_lock},
    runner,
    status::print_json,
};
use probes::{probe_agy_usage, probe_claude_sessions, probe_codex_sessions};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, env, fs, io, path::Path};

pub const AGY_CACHE_TTL_SEC: i64 = 300;
pub const AGY_PROBE_TIMEOUT_SEC: u64 = 5;
pub const DEFAULT_COOLDOWN_SEC: i64 = 1800;
pub const DEFAULT_QUOTA_THRESHOLD: u8 = 80;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuotaStore {
    #[serde(default)]
    pub pools: BTreeMap<String, PoolCache>,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PoolCache {
    pub remaining_percent: Option<f64>,
    pub five_hour_remaining: Option<f64>,
    pub weekly_remaining: Option<f64>,
    pub resets_at: Option<i64>,
    pub cooldown_until: Option<i64>,
    pub source: String,
    pub updated_at: i64,
    pub note: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolStatus {
    pub pool: String,
    pub remaining_percent: Option<f64>,
    pub used_percent: Option<f64>,
    pub five_hour_remaining: Option<f64>,
    pub weekly_remaining: Option<f64>,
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
        if self.resets_at.is_some_and(|t| t <= time)
            || (cooled
                && self.resets_at.is_none()
                && (self.source == "manual" || self.remaining_percent == Some(0.0)))
        {
            self.remaining_percent = None;
            self.five_hour_remaining = None;
            self.weekly_remaining = None;
            self.resets_at = None;
        }
    }

    fn window(&mut self, window: &str, remaining: f64) {
        let min = |prev: Option<f64>| Some(prev.map_or(remaining, |r| r.min(remaining)));
        match window {
            "5h" | "five_hour" => self.five_hour_remaining = min(self.five_hour_remaining),
            "weekly" | "seven_day" => self.weekly_remaining = min(self.weekly_remaining),
            _ => (),
        }
        self.remaining_percent = min(self.remaining_percent);
    }

    fn status(mut self, pool: String, time: i64) -> PoolStatus {
        self.expire(time);
        PoolStatus {
            pool,
            remaining_percent: self.remaining_percent,
            used_percent: self.remaining_percent.map(|r| 100.0 - r),
            five_hour_remaining: self.five_hour_remaining,
            weekly_remaining: self.weekly_remaining,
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
        for event in read_events(dir)? {
            let worker = &event.worker;
            let age = time.saturating_sub(worker.timestamp);
            if !event.is_completion() || !(0..=604_800).contains(&age) || worker.engine.is_empty() {
                continue;
            }
            let pool = engines.get(&worker.engine).map_or_else(
                || worker.engine.clone(),
                |e| e.effective_pool(&worker.engine),
            );
            let status = result
                .entry(pool.clone())
                .or_insert_with(|| PoolCache::default().status(pool, time));
            status.runs_7d += 1;
            status.runs_5h += usize::from(age <= 18_000);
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
            cache.window(
                &event.rate_limit_type,
                ((1.0 - u) * 100.0).clamp(0.0, 100.0),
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
                for (kind, value, missing) in [
                    (
                        "five_hour",
                        previous.five_hour_remaining,
                        cache.five_hour_remaining.is_none(),
                    ),
                    (
                        "seven_day",
                        previous.weekly_remaining,
                        cache.weekly_remaining.is_none(),
                    ),
                ] {
                    if let Some(remaining) = value.filter(|_| missing) {
                        cache.window(kind, remaining);
                        if !rejected {
                            cache.resets_at = earliest(cache.resets_at, previous.resets_at);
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
    let mut store = QuotaStore::load(state_dir)?;
    let time = now();
    let before = store.clone();
    if probe_agy_usage(dir, &mut store, time, refresh) {
        // Do not hold the lock while waiting for the CLI or replace concurrent user edits.
        store = QuotaStore::update(state_dir, |current| {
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
    if let Some(reading) = probe_codex_sessions(&home("CHAIN_HOME_CODEX_HOME", ".codex"), time) {
        store.merge_session("openai".into(), reading, time);
    }
    for (name, reading) in probe_claude_sessions(&home("CHAIN_HOME_CLAUDE_HOME", ".claude"), time) {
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
}

impl TierCandidate {
    pub(crate) fn from_engine(
        name: &str,
        engine: &EngineConfig,
        pools: &BTreeMap<String, PoolStatus>,
    ) -> Self {
        let pool = engine.effective_pool(name);
        let status = pools.get(&pool);
        Self {
            engine: name.into(),
            pool,
            remaining_percent: status.and_then(|s| s.remaining_percent),
            in_cooldown: status.is_some_and(|s| s.in_cooldown),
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
            Some(r) => r - (runs * 2.5).min(20.0),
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

pub(crate) fn percent(value: Option<f64>) -> String {
    value.map_or_else(|| "unknown".into(), |r| format!("{r:.0}%"))
}

fn display_time(value: Option<i64>) -> String {
    value.map_or_else(|| "unknown".into(), |t| t.to_string())
}

pub fn run_quota_status(json: bool, refresh: bool) -> io::Result<()> {
    let engines = runner::engine_entries()?;
    let pools = inspect_pools(&state_dir_path(), &env::current_dir()?, &engines, refresh)?;
    if json {
        return print_json(&pools);
    }
    for (name, s) in pools {
        println!(
            "{name}  잔여 {}  5시간 {}회  7일 {}회  초기화 {}  대기 종료 {}  {} {}",
            percent(s.remaining_percent),
            s.runs_5h,
            s.runs_7d,
            display_time(s.resets_at),
            display_time(s.cooldown_until),
            s.source,
            s.note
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
        } else {
            store.pools.clear();
        }
    })?;
    Ok(())
}

#[cfg(test)]
mod tests;
