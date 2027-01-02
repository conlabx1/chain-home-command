mod cli;
mod codex_probe;
mod probes;
mod routing;
mod sessions;
use sessions::SessionHomes;

pub use crate::runner::process::ClaudeRateLimitEvent;
use crate::{
    config::EngineConfig,
    fs_util::{ensure_private_dir, write_private_json},
    ledger::{now, read_events, with_lock},
};
#[cfg(test)]
use cli::{clear_quota_in, pace_summary};
pub(crate) use cli::{display_pool, percent};
pub use cli::{run_quota_clear, run_quota_set, run_quota_status, run_quota_status_with_options};
use codex_probe::{probe_codex_app_server_usage, CODEX_CACHE_TTL_SEC};
pub use probes::record_claude_stream_events;
use probes::{probe_agy_usage, probe_orca_claude_usage};
#[cfg(test)]
use routing::window_pace;
pub(crate) use routing::{
    compute_pool_pace, load_penalty, select_tier_candidates_with_boosts, validate_tier,
};
pub use routing::{select_tier_candidates, PoolPace, TierCandidate};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, io, path::Path};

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
    #[serde(default, skip_serializing_if = "is_default")]
    pub active_workers: usize,
    #[serde(default, skip_serializing_if = "is_default")]
    pub reserved_slots: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_slots: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_slots: Option<usize>,
    #[serde(default, skip_serializing_if = "is_default")]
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

type Window = (&'static str, Option<f64>, Option<i64>, Option<i64>);

impl PoolCache {
    fn windows(&self) -> [Window; 2] {
        let short = (self.five_hour_remaining, self.five_hour_resets_at);
        let week = (self.weekly_remaining, self.weekly_resets_at);
        [
            ("5h", short.0, short.1, self.five_hour_window_sec),
            ("weekly", week.0, week.1, self.weekly_window_sec),
        ]
    }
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

    fn has_quota(&self) -> bool {
        self.remaining_percent.is_some() || self.cooldown_until.is_some()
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
        let expired = surviving_reset.is_none()
            && (self.resets_at.is_some_and(|t| t <= time)
                || (cooled
                    && self.resets_at.is_none()
                    && (self.source == "manual" || self.remaining_percent == Some(0.0))));
        if expired {
            *self = Self {
                source: std::mem::take(&mut self.source),
                note: std::mem::take(&mut self.note),
                updated_at: self.updated_at,
                cooldown_until: self.cooldown_until,
                ..Default::default()
            };
            return;
        }
        if five_expired || weekly_expired {
            if self.cooldown_until.is_none() {
                self.remaining_percent = [self.five_hour_remaining, self.weekly_remaining]
                    .into_iter()
                    .flatten()
                    .min_by(f64::total_cmp);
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

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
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
        ensure_private_dir(dir)?;
        with_lock(&dir.join("quota.lock"), || {
            let mut store = Self::load(dir)?;
            edit(&mut store);
            write_private_json(&dir.join("quota.json"), &store)?;
            Ok(store)
        })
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
            let age = time.saturating_sub(status.updated_at);
            let ttl = match status.source.as_str() {
                "agy-usage" => AGY_CACHE_TTL_SEC,
                "codex-app-server" => CODEX_CACHE_TTL_SEC,
                "orca-claude" | "orca-codex" | "orca-antigravity" => ORCA_CACHE_TTL_SEC,
                _ => continue,
            };
            status.stale = status.updated_at > 0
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
            let name = &worker.engine;
            let find = |matches: &dyn Fn(&str, &EngineConfig) -> bool| {
                engines
                    .iter()
                    .find(|(k, e)| matches(k, e))
                    .map(|(k, e)| e.effective_pool(k))
            };
            let pool = engines
                .get(name)
                .map(|e| e.effective_pool(name))
                .or_else(|| find(&|_, e| e.aliases.contains(name)))
                .or_else(|| find(&|k, _| k.eq_ignore_ascii_case(name)))
                .or_else(|| find(&|_, e| e.aliases.iter().any(|a| a.eq_ignore_ascii_case(name))))
                .unwrap_or_else(|| name.clone());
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
            let short = cache.five_hour_resets_at == Some(reset);
            let week = cache.weekly_resets_at == Some(reset);
            if short {
                cache.five_hour_remaining = Some(0.);
            }
            if week {
                cache.weekly_remaining = Some(0.);
            }
            if !short && !week && reset > time {
                let is_weekly = reset.saturating_sub(time) > FIVE_HOUR_WINDOW_SEC;
                let near = |t: Option<i64>| t.map(|v| v.abs_diff(reset)).filter(|&d| d <= 120);
                let d5 = near(cache.five_hour_resets_at);
                let dw = near(cache.weekly_resets_at);
                let target_weekly = match (d5, dw) {
                    (a, b) if a == b => is_weekly,
                    (Some(a), Some(b)) => b < a,
                    _ => dw.is_some(),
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

fn merge_probe_times(
    current: &mut BTreeMap<String, i64>,
    before: &BTreeMap<String, i64>,
    next: &BTreeMap<String, i64>,
) {
    for key in ["orca-claude", "agy-usage", "codex-probe"] {
        let (old, new) = (before.get(key), next.get(key));
        if old != new && current.get(key) == old {
            if let Some(&ts) = new {
                current.insert(key.into(), ts);
            } else {
                current.remove(key);
            }
        }
    }
}

pub(crate) fn probe_flags_with(
    quota_cfg: &crate::config::QuotaConfig,
    env_var: impl Fn(&str) -> Option<String>,
) -> (bool, bool, bool) {
    let off =
        |key| env_var(&format!("CHAIN_HOME_DISABLE_{key}_QUOTA_PROBE")).as_deref() == Some("1");
    let claude = quota_cfg.disable_claude_probe || off("CLAUDE");
    let orca = claude || quota_cfg.disable_orca_quota_probe || off("ORCA");
    (claude, orca, quota_cfg.disable_codex_probe || off("CODEX"))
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
    let refresh = opts.refresh;
    let orca = opts.probe_orca && !opts.orca_quota_disabled;
    let home = &opts.homes.0;
    let mut changed = probe_agy_usage(dir, &mut store, time, refresh);
    changed |= probe_orca_claude_usage(dir, &mut store, time, refresh, orca);
    changed |=
        probe_codex_app_server_usage(dir, home, &mut store, time, refresh, !opts.codex_disabled);
    if changed || store.probe_checked_at.values().any(|&t| t > time) {
        // Do not hold the lock while waiting for the CLI or replace concurrent user edits.
        let checked_ttl = ORCA_CACHE_TTL_SEC
            .max(AGY_CACHE_TTL_SEC)
            .max(CODEX_CACHE_TTL_SEC);
        store = QuotaStore::update(state_dir, |current| {
            merge_probe_times(
                &mut current.probe_backoff_until,
                &before.probe_backoff_until,
                &store.probe_backoff_until,
            );
            merge_probe_times(
                &mut current.probe_checked_at,
                &before.probe_checked_at,
                &store.probe_checked_at,
            );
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
    store.merge_sessions(&opts, time);
    store.statuses(engines, state_dir, now())
}

pub fn inspect_pools_with_orca(
    state_dir: &Path,
    dir: &Path,
    engines: &BTreeMap<String, EngineConfig>,
    refresh: bool,
    probe_orca: bool,
) -> io::Result<BTreeMap<String, PoolStatus>> {
    let quota_cfg = crate::config::load_global_config()
        .inspect_err(|e| {
            eprintln!("chain-home: failed to load global config for quota policy: {e}")
        })?
        .quota;
    let (claude_disabled, orca_quota_disabled, codex_disabled) =
        probe_flags_with(&quota_cfg, |k| std::env::var(k).ok());
    let home = |var: &str, name: &str| {
        crate::config::env_path(var).unwrap_or_else(|| crate::paths::home_dir().join(name))
    };
    let homes = (
        home("CHAIN_HOME_CODEX_HOME", ".codex"),
        home("CHAIN_HOME_CLAUDE_HOME", ".claude"),
    );
    let opts = ProbeOptions {
        refresh,
        probe_orca,
        claude_disabled,
        orca_quota_disabled,
        codex_disabled,
        homes,
    };
    inspect_pools_with_flags(state_dir, dir, engines, opts)
}

#[cfg(test)]
mod tests;
