use super::{
    earliest, ClaudeRateLimitEvent, PoolCache, QuotaStore, AGY_CACHE_TTL_SEC,
    AGY_PROBE_TIMEOUT_SEC, DEFAULT_COOLDOWN_SEC, ORCA_CACHE_TTL_SEC, ORCA_PROBE_TIMEOUT_SEC,
    ORCA_RECHECK_SEC,
};
use crate::{child_env::clean_with_credentials, runner};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    env, io,
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ProbeOutcome {
    Updated,
    Unchanged,
    Failed,
}

#[derive(Default)]
struct Usage {
    cache: PoolCache,
    earliest: Option<i64>,
}

impl Usage {
    fn add(&mut self, bucket: &Value, time: i64) {
        let Some(fraction) = bucket["remaining_fraction"].as_f64() else {
            return;
        };
        let reset = bucket["reset_time"]
            .as_str()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|t| t.timestamp());
        if reset.is_some_and(|t| t <= time) {
            return;
        }
        let remaining = fraction.clamp(0.0, 1.0) * 100.0;
        self.earliest = earliest(self.earliest, reset);
        match self.cache.remaining_percent {
            Some(r) if remaining > r => (),
            Some(r) if remaining == r => {
                self.cache.resets_at = earliest(self.cache.resets_at, reset)
            }
            _ => self.cache.resets_at = reset,
        }
        let kind = bucket["window"].as_str().unwrap_or_default();
        self.cache.window_with_reset(kind, remaining, reset, None);
    }
}

fn agy_pool(group: &Value, bucket: &Value) -> Option<&'static str> {
    let id = bucket["id"]
        .as_str()
        .or(bucket["bucket_id"].as_str())
        .unwrap_or("");
    let name = group["name"]
        .as_str()
        .or(group["group_name"].as_str())
        .unwrap_or("");
    if id.starts_with("gemini-") {
        Some("agy-gemini")
    } else if id.starts_with("3p-") || name.contains("Claude") || name.contains("GPT") {
        Some("agy-3p")
    } else if name.contains("Gemini") {
        Some("agy-gemini")
    } else {
        None
    }
}

pub(super) fn should_keep_saved(saved: &PoolCache, source_updated_at: i64, now_ts: i64) -> bool {
    let mut saved = saved.clone();
    saved.expire(now_ts);
    if saved.active_manual(now_ts) {
        return true;
    }
    if saved.source == "limit-fallback" && saved.cooldown_until.is_some_and(|t| t > now_ts) {
        return source_updated_at == 0 || saved.updated_at >= source_updated_at;
    }
    matches!(
        saved.source.as_str(),
        "claude-stream" | "codex-session" | "claude-session"
    ) && source_updated_at > 0
        && saved.updated_at >= source_updated_at
        && saved.has_quota()
}

pub(super) fn apply_usage_outcome(
    data: &Value,
    store: &mut QuotaStore,
    time: i64,
    force_refresh: bool,
) -> ProbeOutcome {
    let mut readings = BTreeMap::<_, Usage>::new();
    let groups = &data["command"]["data"]["groups"];
    for group in groups.as_array().into_iter().flatten() {
        for bucket in group["buckets"].as_array().into_iter().flatten() {
            if let Some(pool) = agy_pool(group, bucket).filter(|_| bucket["disabled"] != true) {
                readings.entry(pool).or_default().add(bucket, time);
            }
        }
    }
    let mut valid = 0usize;
    let mut updated = 0usize;
    let mut kept_any = false;
    for (pool, usage) in readings {
        let mut cache = usage.cache;
        if cache.remaining_percent.is_none() {
            continue;
        }
        valid += 1;
        if let Some(mut saved) = store.pools.get(pool).cloned() {
            saved.expire(time);
            let recent = saved.source == "limit-fallback"
                && saved.cooldown_until.is_some()
                && time.saturating_sub(saved.updated_at) < ORCA_RECHECK_SEC;
            if saved.active_manual(time)
                || (recent && cache.remaining_percent != Some(0.) && !force_refresh)
            {
                kept_any = true;
                continue;
            }
        }
        cache.source = "agy-usage".into();
        cache.updated_at = time;
        cache.resets_at = cache.resets_at.or(usage.earliest);
        cache.cool_if_empty();
        store.pools.insert(pool.into(), cache);
        updated += 1;
    }
    outcome(store, "agy-usage", time, valid, updated, kept_any)
}

fn outcome(
    store: &mut QuotaStore,
    key: &str,
    time: i64,
    valid: usize,
    updated: usize,
    throttle: bool,
) -> ProbeOutcome {
    if valid == 0 {
        return ProbeOutcome::Failed;
    }
    if updated == 0 {
        return ProbeOutcome::Unchanged;
    }
    if throttle {
        store.probe_checked_at.insert(key.into(), time);
    } else {
        store.probe_checked_at.remove(key);
    }
    ProbeOutcome::Updated
}

fn agy_json(dir: &Path) -> Option<Value> {
    let mut cmd = Command::new(runner::executable("agy", dir)?);
    clean_with_credentials(&mut cmd, &[], &[]);
    runner::process_group(&mut cmd);
    let mut child = cmd
        .current_dir(dir)
        .args(["usage", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let timeout = Duration::from_secs(AGY_PROBE_TIMEOUT_SEC);
    let (0, stdout, _) = runner::collect_output(&mut child, None, Some(timeout)).ok()? else {
        return None;
    };
    serde_json::from_slice(&stdout).ok()
}

fn throttled(store: &QuotaStore, key: &str, time: i64) -> bool {
    let Some(&at) = store.probe_checked_at.get(key) else {
        return false;
    };
    if !(0..ORCA_RECHECK_SEC).contains(&time.saturating_sub(at)) {
        return false;
    }
    // A newly expired window invalidates a previous successful check.
    !store.pools.iter().any(|(pool, c)| {
        let applies = match (key, pool.as_str()) {
            ("agy-usage", "agy-gemini" | "agy-3p") | ("codex-probe", "openai") => true,
            ("orca-claude", "anthropic" | "anthropic-mythos" | "openai") => true,
            ("orca-claude", "agy-gemini" | "agy-3p") => c.source == "orca-antigravity",
            _ => false,
        };
        applies
            && [c.resets_at, c.cooldown_until]
                .into_iter()
                .flatten()
                .any(|t| at < t && t <= time)
    })
}

pub(super) fn probe_with_backoff_outcome(
    store: &mut QuotaStore,
    key: &str,
    now_ts: i64,
    force_refresh: bool,
    apply: impl FnOnce(&mut QuotaStore) -> ProbeOutcome,
) -> bool {
    if !force_refresh
        && (store
            .probe_backoff_until
            .get(key)
            .is_some_and(|&until| until > now_ts)
            || throttled(store, key, now_ts))
    {
        return false;
    }
    match apply(store) {
        ProbeOutcome::Updated => {
            store.probe_backoff_until.remove(key);
        }
        ProbeOutcome::Unchanged => {
            store.probe_backoff_until.remove(key);
            store.probe_checked_at.insert(key.into(), now_ts);
        }
        ProbeOutcome::Failed => {
            store
                .probe_backoff_until
                .insert(key.into(), now_ts + super::PROBE_FAILURE_BACKOFF_SEC);
        }
    }
    true
}

impl PoolCache {
    pub(super) fn fresh(&self, time: i64, ttl: i64) -> bool {
        time.saturating_sub(self.updated_at) < ttl
            && self.resets_at.is_none_or(|r| r > time)
            && self.cooldown_until.is_none_or(|r| r > time)
    }
    fn fresh_agy(&self, time: i64) -> bool {
        self.source == "agy-usage" && self.fresh(time, AGY_CACHE_TTL_SEC)
    }
}

pub(super) fn probe_agy_usage(
    dir: &Path,
    store: &mut QuotaStore,
    now_ts: i64,
    force_refresh: bool,
) -> bool {
    if env::var("CHAIN_HOME_DISABLE_AGY_PROBE").ok().as_deref() == Some("1") {
        return false;
    }
    probe_agy_usage_with(store, now_ts, force_refresh, || agy_json(dir))
}

pub(super) fn probe_agy_usage_with(
    store: &mut QuotaStore,
    now_ts: i64,
    force_refresh: bool,
    query: impl FnOnce() -> Option<Value>,
) -> bool {
    let fresh = |p: &str| store.pools.get(p).is_some_and(|s| s.fresh_agy(now_ts));
    if !force_refresh && fresh("agy-gemini") && fresh("agy-3p") {
        return false;
    }
    probe_with_backoff_outcome(store, "agy-usage", now_ts, force_refresh, |store| {
        query().map_or(ProbeOutcome::Failed, |data| {
            apply_usage_outcome(&data, store, now_ts, force_refresh)
        })
    })
}

fn timestamp(raw: &Value) -> Option<i64> {
    raw.as_i64()
        .or_else(|| raw.as_str().and_then(crate::ledger::parse_timestamp))
        .map(crate::ledger::epoch_seconds)
}
fn orca_updated_at(provider: &Value) -> i64 {
    timestamp(&provider["updatedAt"]).unwrap_or_default().max(0)
}

// Return true even for an expired session window. A new expired snapshot supersedes older files.
pub(super) fn add_window(cache: &mut PoolCache, b: &Value, default: &str, time: i64) -> bool {
    let field = |key: &str, alias: &str| match cache.source.as_str() {
        "codex-session" => &b[alias],
        "codex-app-server" => b.get(key).unwrap_or(&b[alias]),
        _ => &b[key],
    };
    let Some(used) = field("usedPercent", "used_percent").as_f64() else {
        return false;
    };
    let raw = field("resetsAt", "resets_at");
    let (reset, duration) = match cache.source.as_str() {
        "codex-session" => (raw.as_i64(), &b["window_minutes"]),
        "codex-app-server" => (
            timestamp(raw),
            b.get("windowDurationMins")
                .or_else(|| b.get("window_minutes"))
                .unwrap_or(&b["window_duration_mins"]),
        ),
        _ => (
            match raw {
                Value::String(s) => crate::ledger::parse_timestamp(s),
                _ => timestamp(raw),
            },
            &b["windowMinutes"],
        ),
    };
    if reset.is_some_and(|t| t <= time) {
        return true;
    }
    let minutes = duration.as_i64();
    let mins = minutes.filter(|&m| m > 0);
    let kind = if cache.source == "codex-session" {
        minutes
    } else {
        mins
    }
    .map_or(default, |m| if m >= 1440 { "weekly" } else { "5h" });
    cache.window_with_reset(
        kind,
        (100. - used).clamp(0., 100.),
        reset,
        mins.and_then(|m| m.checked_mul(60)),
    );
    cache.resets_at = earliest(cache.resets_at, reset);
    true
}

fn antigravity(ag: &Value, prefix: &str, cache: &mut PoolCache, time: i64) {
    for b in ag["buckets"].as_array().into_iter().flatten() {
        let id = b["id"].as_str().unwrap_or_default();
        if b["disabled"] == true || !id.starts_with(prefix) {
            continue;
        }
        let name = b["windowName"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let short = id.to_ascii_lowercase().contains("5h")
            || matches!(name.as_str(), "5h" | "five_hour" | "session");
        add_window(cache, b, if short { "5h" } else { "weekly" }, time);
    }
}

pub(super) fn apply_orca_usage(result: &Value, s: &mut QuotaStore, t: i64) -> ProbeOutcome {
    let mut valid = 0;
    let mut changed = 0;
    let mut throttle = false;
    let mut missing = false;
    let rates = &result["rateLimits"];
    let (claude, ag) = (&rates["claude"], &rates["antigravity"]);
    let agy = "orca-antigravity";
    let fable = ("fableSession", "fableWeekly");
    let main = ("session", "weekly");
    for (data, pool, source, (short, long)) in [
        (claude, "anthropic", "orca-claude", main),
        (claude, "anthropic-mythos", "orca-claude", fable),
        (&rates["codex"], "openai", "orca-codex", main),
        (ag, "agy-gemini", agy, ("gemini-", "")),
        (ag, "agy-3p", agy, ("3p-", "")),
    ] {
        let ag = source == agy;
        let raw = orca_updated_at(data);
        let stamp = if raw > 0 { raw.min(t) } else { 0 };
        let mut c = PoolCache::new(source, if raw > 0 { stamp } else { t });
        if data["status"] == "ok" {
            if ag {
                antigravity(data, short, &mut c, t);
            } else {
                add_window(&mut c, &data[short], "5h", t);
                add_window(&mut c, &data[long], "weekly", t);
            }
        }
        let saved = s.pools.get(pool);
        if c.remaining_percent.is_none() {
            missing |= !ag
                && saved.is_some_and(|p| {
                    !p.active_manual(t) && (p.source != source || !p.fresh(t, ORCA_CACHE_TTL_SEC))
                });
            continue;
        }
        valid += 1;
        c.cool_if_empty();
        if saved.is_some_and(|p| {
            should_keep_saved(p, stamp, t)
                || (ag && p.fresh_agy(t) && p.remaining_percent.is_some())
        }) {
            throttle |= !ag;
            continue;
        }
        throttle |= !ag && t.saturating_sub(c.updated_at) >= ORCA_CACHE_TTL_SEC;
        if saved != Some(&c) {
            throttle |= ag && missing;
            s.pools.insert(pool.into(), c);
            changed += 1;
        }
    }
    outcome(s, "orca-claude", t, valid, changed, throttle)
}
pub fn record_claude_stream_events(
    state_dir: &Path,
    pool: &str,
    events: &[ClaudeRateLimitEvent],
) -> io::Result<()> {
    if events.is_empty() {
        return Ok(());
    }
    let time = crate::ledger::now();
    let mut cache = PoolCache::new("claude-stream", time);
    let mut rejected = false;
    let mut rejected_reset = None;
    for event in events {
        if event.resets_at.is_some_and(|t| t <= time) {
            continue;
        }
        if let Some(u) = event.utilization.filter(|v| v.is_finite()) {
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
            if let Some(previous) = store.pools.get_mut(pool) {
                previous.expire(time);
                if previous.active_manual(time) {
                    return;
                }
                if !rejected && cache.remaining_percent.is_none() && previous.has_quota() {
                    previous.resets_at = previous.resets_at.or(cache.resets_at);
                    return;
                }
                if matches!(previous.source.as_str(), "claude-stream" | "orca-claude") {
                    for ((_, current, ..), (kind, value, reset, duration)) in
                        cache.windows().into_iter().zip(previous.windows())
                    {
                        if let (None, Some(left)) = (current, value) {
                            cache.window_with_reset(kind, left, reset, duration);
                            if !rejected {
                                let end = reset.or(previous.resets_at);
                                cache.resets_at = earliest(cache.resets_at, end);
                            }
                        }
                    }
                    if !rejected && cache.remaining_percent == Some(0.0) {
                        cache.cooldown_until = previous.cooldown_until.or(cache.resets_at);
                    }
                }
            }
            store.pools.insert(pool.into(), cache);
        })?;
    }
    Ok(())
}

pub(super) fn probe_orca_claude_usage(
    dir: &Path,
    store: &mut QuotaStore,
    now_ts: i64,
    force_refresh: bool,
    enabled: bool,
) -> bool {
    if !enabled || env::var("CHAIN_HOME_DISABLE_ORCA_PROBE").ok().as_deref() == Some("1") {
        return false;
    }
    probe_orca_claude_usage_with(store, now_ts, force_refresh, || {
        let timeout = Duration::from_secs(ORCA_PROBE_TIMEOUT_SEC);
        crate::ui::orca::query_cli(dir, &["account", "list"], timeout)
    })
}

fn orca_ready(store: &QuotaStore, t: i64) -> bool {
    let Some(a) = store.pools.get("anthropic") else {
        return false;
    };
    let fresh = |c: &PoolCache| c.fresh(t, ORCA_CACHE_TTL_SEC);
    if a.source != "orca-claude" || !fresh(a) {
        return false;
    }
    let mythos = store.pools.get("anthropic-mythos").is_none_or(|m| {
        if m.source == "orca-claude" {
            return fresh(m);
        }
        let mut active = m.clone();
        active.expire(t);
        active.active_manual(t)
            || active.has_quota()
            || m.updated_at > t
            || a.updated_at >= m.updated_at
    });
    mythos
        && store.pools.get("openai").is_none_or(|c| {
            if c.source == "limit-fallback" {
                return false;
            }
            let mut active = c.clone();
            active.expire(t);
            active.active_manual(t) || fresh(c)
        })
}

pub(super) fn probe_orca_claude_usage_with(
    store: &mut QuotaStore,
    now_ts: i64,
    force_refresh: bool,
    query: impl FnOnce() -> Option<Value>,
) -> bool {
    if !force_refresh && orca_ready(store, now_ts) {
        return false;
    }
    probe_with_backoff_outcome(store, "orca-claude", now_ts, force_refresh, |store| {
        query().map_or(ProbeOutcome::Failed, |result| {
            apply_orca_usage(&result, store, now_ts)
        })
    })
}
