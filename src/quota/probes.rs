use super::{
    earliest, ClaudeRateLimitEvent, PoolCache, QuotaStore, AGY_CACHE_TTL_SEC,
    AGY_PROBE_TIMEOUT_SEC, DEFAULT_COOLDOWN_SEC, ORCA_CACHE_TTL_SEC, ORCA_PROBE_TIMEOUT_SEC,
};
use crate::{child_env::clean_with_credentials, runner};
use serde_json::Value;
use std::{
    cmp::Reverse,
    collections::BTreeMap,
    env, fs,
    io::{self, BufRead, BufReader, Seek, SeekFrom},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, UNIX_EPOCH},
};

const SESSION_TAIL_BYTES: u64 = 512 * 1024;

fn session_files(
    root: &Path,
    depth: usize,
    prefix: &str,
    since: i64,
    count: usize,
) -> Vec<(i64, PathBuf)> {
    let mut dirs = vec![(root.to_owned(), depth)];
    let mut files = vec![];
    while let Some((dir, levels)) = dirs.pop() {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() && levels > 1 {
                dirs.push((entry.path(), levels - 1));
            } else if kind.is_file() {
                let path = entry.path();
                if path.extension().is_none_or(|ext| ext != "jsonl")
                    || !entry.file_name().to_string_lossy().starts_with(prefix)
                {
                    continue;
                }
                let modified = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok());
                if modified.is_none_or(|t| t.as_secs() as i64 >= since) {
                    files.push((Reverse(modified), path));
                }
            }
        }
    }
    files.sort_unstable();
    files
        .into_iter()
        .take(count)
        .map(|(Reverse(t), p)| (t.map_or(0, |d| d.as_secs() as i64), p))
        .collect()
}

fn session_tail(path: &Path) -> io::Result<(BufReader<fs::File>, bool)> {
    let file = fs::File::open(path)?;
    let start = file.metadata()?.len().saturating_sub(SESSION_TAIL_BYTES);
    let mut reader = BufReader::new(file);
    if start > 0 {
        // Include the preceding newline when the tail starts on a line boundary.
        reader.seek(SeekFrom::Start(start - 1))?;
        reader.skip_until(b'\n')?;
    }
    Ok((reader, start > 0))
}

fn reading_time(frame: &Value, modified: i64) -> i64 {
    let timestamp = &frame["timestamp"];
    timestamp
        .as_i64()
        .or_else(|| timestamp.as_str().and_then(crate::ledger::parse_timestamp))
        .unwrap_or(modified)
}

fn codex_reading(line: &str, updated: i64, time: i64) -> Option<PoolCache> {
    let v = serde_json::from_str::<Value>(line).ok()?;
    let limits = v
        .pointer("/payload/rate_limits")
        .or_else(|| v.get("rate_limits"))?;
    let mut cache = PoolCache::new("codex-session", reading_time(&v, updated));
    let mut present = false;
    for key in ["primary", "secondary"] {
        let window = &limits[key];
        let Some(used) = window["used_percent"].as_f64() else {
            continue;
        };
        present = true;
        let reset = window["resets_at"].as_i64();
        if reset.is_some_and(|t| t <= time) {
            continue;
        }
        let minutes = window["window_minutes"].as_i64();
        let weekly = minutes.map_or(key == "secondary", |m| m >= 1440);
        cache.window_with_reset(
            if weekly { "weekly" } else { "5h" },
            (100.0 - used).clamp(0.0, 100.0),
            reset,
            minutes.filter(|&m| m > 0).and_then(|m| m.checked_mul(60)),
        );
        cache.resets_at = earliest(cache.resets_at, reset);
    }
    cache.cool_if_empty();
    present.then_some(cache)
}

pub(super) fn probe_codex_sessions(codex_home: &Path, now_ts: i64) -> Option<PoolCache> {
    for (updated, path) in session_files(&codex_home.join("sessions"), 4, "rollout-", 0, 5) {
        let Ok((mut reader, truncated)) = session_tail(&path) else {
            continue;
        };
        let scan = |input: &mut BufReader<fs::File>| {
            input
                .lines()
                .map_while(Result::ok)
                .filter(|line| line.contains("\"rate_limits\""))
                .filter_map(|line| codex_reading(&line, updated, now_ts))
                .last()
        };
        let mut reading = scan(&mut reader);
        if reading.is_none() && truncated && reader.rewind().is_ok() {
            reading = scan(&mut reader);
        }
        if let Some(cache) = reading {
            return cache.remaining_percent.map(|_| cache);
        }
    }
    None
}

pub(super) fn probe_claude_sessions(claude_home: &Path, now_ts: i64) -> Vec<(String, PoolCache)> {
    let mut found = BTreeMap::new();
    for (updated, path) in session_files(
        &claude_home.join("projects"),
        2,
        "",
        now_ts - 14 * 86400,
        20,
    ) {
        let Ok((reader, _)) = session_tail(&path) else {
            continue;
        };
        for line in reader.lines().map_while(Result::ok) {
            if line.contains("api-request-blob")
                || !line.contains("rate_limit")
                || !(line.contains("rate_limit_info") || line.contains("quotaLimits"))
            {
                continue;
            }
            let Ok(v) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if v["error"] != "rate_limit" {
                continue;
            }
            let Some(reset) = runner::claude_error_limits(&v)
                .filter(runner::ClaudeRateLimitEvent::rejected)
                .filter_map(|info| info.resets_at)
                .filter(|&t| t > now_ts)
                .max()
            else {
                continue;
            };
            let plan = v["apiErrorParams"]["plan_limit_line"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let name = crate::config::anthropic_pool(&plan, "");
            let cache = found
                .entry(name.to_owned())
                .or_insert_with(|| PoolCache::new("claude-session", updated));
            if cache.resets_at.is_none_or(|t| reset > t) {
                cache.updated_at = reading_time(&v, updated);
                cache.remaining_percent = Some(0.0);
                cache.resets_at = Some(reset);
                cache.cooldown_until = Some(reset);
            }
        }
    }
    found.into_iter().collect()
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
        self.cache.window_with_reset(
            bucket["window"].as_str().unwrap_or_default(),
            remaining,
            reset,
            None,
        );
    }
}

fn agy_pool(group: &Value, bucket: &Value) -> Option<&'static str> {
    let id = bucket["id"]
        .as_str()
        .or_else(|| bucket["bucket_id"].as_str())
        .unwrap_or_default();
    let name = group["name"]
        .as_str()
        .or_else(|| group["group_name"].as_str())
        .unwrap_or_default();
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

pub(super) fn apply_usage(data: &Value, store: &mut QuotaStore, time: i64) -> bool {
    let mut readings = BTreeMap::<_, Usage>::new();
    let Some(groups) = data["command"]["data"]["groups"].as_array() else {
        return false;
    };
    for group in groups {
        let Some(buckets) = group["buckets"].as_array() else {
            continue;
        };
        for bucket in buckets {
            if bucket["disabled"] == true {
                continue;
            }
            if let Some(pool) = agy_pool(group, bucket) {
                readings.entry(pool).or_default().add(bucket, time);
            }
        }
    }
    let mut changed = false;
    for (pool, usage) in readings {
        let mut cache = usage.cache;
        if cache.remaining_percent.is_none()
            || store.pools.get(pool).is_some_and(|s| {
                s.active_manual(time)
                    || (s.source == "limit-fallback" && s.cooldown_until.is_some_and(|t| t > time))
            })
        {
            continue;
        }
        cache.source = "agy-usage".into();
        cache.updated_at = time;
        cache.resets_at = cache.resets_at.or(usage.earliest);
        cache.cool_if_empty();
        store.pools.insert(pool.into(), cache);
        changed = true;
    }
    changed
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

pub(super) fn probe_with_backoff(
    store: &mut QuotaStore,
    key: &str,
    now_ts: i64,
    force_refresh: bool,
    apply: impl FnOnce(&mut QuotaStore) -> bool,
) -> bool {
    if !force_refresh
        && store
            .probe_backoff_until
            .get(key)
            .is_some_and(|&until| until > now_ts)
    {
        return false;
    }
    if apply(store) {
        store.probe_backoff_until.remove(key);
    } else {
        store
            .probe_backoff_until
            .insert(key.into(), now_ts + super::PROBE_FAILURE_BACKOFF_SEC);
    }
    true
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
    if !force_refresh
        && ["agy-gemini", "agy-3p"].iter().all(|pool| {
            store.pools.get(*pool).is_some_and(|s| {
                s.source == "agy-usage"
                    && now_ts.saturating_sub(s.updated_at) < AGY_CACHE_TTL_SEC
                    && s.resets_at.is_none_or(|t| t > now_ts)
                    && s.cooldown_until.is_none_or(|t| t > now_ts)
            })
        })
    {
        return false;
    }
    probe_with_backoff(store, "agy-usage", now_ts, force_refresh, |store| {
        agy_json(dir).is_some_and(|data| apply_usage(&data, store, now_ts))
    })
}

fn add_orca_window(cache: &mut PoolCache, bucket: &Value, default_kind: &str, now_ts: i64) {
    if !bucket.is_object() {
        return;
    }
    let Some(used) = bucket["usedPercent"].as_f64().filter(|v| v.is_finite()) else {
        return;
    };
    let reset = bucket["resetsAt"]
        .as_i64()
        .map(crate::ledger::epoch_seconds)
        .or_else(|| {
            bucket["resetsAt"]
                .as_str()
                .and_then(crate::ledger::parse_timestamp)
        });
    if reset.is_some_and(|t| t <= now_ts) {
        return;
    }
    let minutes = bucket["windowMinutes"].as_i64().filter(|&m| m > 0);
    let kind = if default_kind == "5h" || minutes.is_some_and(|m| m < 1440) {
        "5h"
    } else {
        "weekly"
    };
    cache.window_with_reset(
        kind,
        (100.0 - used).clamp(0.0, 100.0),
        reset,
        minutes.and_then(|m| m.checked_mul(60)),
    );
    cache.resets_at = earliest(cache.resets_at, reset);
}

pub(super) fn apply_orca_claude_usage(result: &Value, store: &mut QuotaStore, now_ts: i64) -> bool {
    let claude = &result["rateLimits"]["claude"];
    if claude["status"].as_str() != Some("ok") {
        return false;
    }
    let orca_updated_at = claude["updatedAt"]
        .as_i64()
        .map(crate::ledger::epoch_seconds)
        .unwrap_or(0);
    let mut changed = false;
    for (pool, session, weekly) in [
        ("anthropic", "session", "weekly"),
        ("anthropic-mythos", "fableSession", "fableWeekly"),
    ] {
        let mut cache = PoolCache::new("orca-claude", now_ts);
        add_orca_window(&mut cache, &claude[session], "5h", now_ts);
        add_orca_window(&mut cache, &claude[weekly], "weekly", now_ts);
        if cache.remaining_percent.is_none() {
            continue;
        }
        cache.cool_if_empty();
        if let Some(mut saved) = store.pools.get(pool).cloned() {
            saved.expire(now_ts);
            if saved.active_manual(now_ts)
                || (saved.source == "limit-fallback"
                    && saved.cooldown_until.is_some_and(|t| t > now_ts))
                || (saved.source == "claude-stream"
                    && orca_updated_at > 0
                    && saved.updated_at >= orca_updated_at
                    && (saved.remaining_percent.is_some() || saved.cooldown_until.is_some()))
            {
                continue;
            }
        }
        store.pools.insert(pool.into(), cache);
        changed = true;
    }
    changed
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
                if !rejected
                    && cache.remaining_percent.is_none()
                    && (previous.remaining_percent.is_some() || previous.cooldown_until.is_some())
                {
                    if previous.resets_at.is_none() && cache.resets_at.is_some() {
                        previous.resets_at = cache.resets_at;
                    }
                    return;
                }
                if matches!(previous.source.as_str(), "claude-stream" | "orca-claude") {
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

pub(super) fn probe_orca_claude_usage_with(
    store: &mut QuotaStore,
    now_ts: i64,
    force_refresh: bool,
    query: impl FnOnce() -> Option<Value>,
) -> bool {
    let fresh = |cache: &PoolCache| {
        cache.source == "orca-claude"
            && now_ts.saturating_sub(cache.updated_at) < ORCA_CACHE_TTL_SEC
            && cache.resets_at.is_none_or(|t| t > now_ts)
            && cache.cooldown_until.is_none_or(|t| t > now_ts)
    };
    let anth_updated = store
        .pools
        .get("anthropic")
        .filter(|a| a.source == "orca-claude")
        .map_or(0, |a| a.updated_at);
    let mythos_ready = store.pools.get("anthropic-mythos").is_none_or(|s| {
        if s.source == "orca-claude" {
            fresh(s)
        } else {
            let mut active = s.clone();
            active.expire(now_ts);
            let anth_fresh_for_partial = now_ts.saturating_sub(anth_updated) < ORCA_CACHE_TTL_SEC
                && (s.updated_at > now_ts || anth_updated >= s.updated_at);
            active.active_manual(now_ts)
                || active.remaining_percent.is_some()
                || active.cooldown_until.is_some()
                || anth_fresh_for_partial
        }
    });
    if !force_refresh && store.pools.get("anthropic").is_some_and(fresh) && mythos_ready {
        return false;
    }
    probe_with_backoff(store, "orca-claude", now_ts, force_refresh, |store| {
        query().is_some_and(|result| apply_orca_claude_usage(&result, store, now_ts))
    })
}
