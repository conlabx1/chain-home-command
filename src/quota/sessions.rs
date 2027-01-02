use super::*;
use crate::runner;
use serde_json::Value;
use std::{
    cmp::Reverse,
    io::{BufRead, BufReader, Seek, SeekFrom},
    path::PathBuf,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant, UNIX_EPOCH},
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
    let short = probes::add_window(&mut cache, &limits["primary"], "5h", time);
    let long = probes::add_window(&mut cache, &limits["secondary"], "weekly", time);
    cache.cool_if_empty();
    (short || long).then_some(cache)
}

pub(super) fn probe_codex_sessions(codex_home: &Path, now_ts: i64) -> Option<PoolCache> {
    let mut best: Option<PoolCache> = None;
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
            // A strictly newer expired snapshot intentionally masks an older valid one
            // so stale pre-rollover quota cannot be resurrected from an older session file.
            let replace = best.as_ref().is_none_or(|prev| {
                (cache.updated_at, cache.remaining_percent.is_some())
                    > (prev.updated_at, prev.remaining_percent.is_some())
            });
            if replace {
                best = Some(cache);
            }
        }
    }
    best.filter(|c| c.remaining_percent.is_some())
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

pub(super) type SessionHomes = (PathBuf, PathBuf);
type Readings = Vec<(String, PoolCache)>;
type SessionCache = BTreeMap<SessionHomes, (Instant, Option<PoolCache>, Option<Readings>)>;
static CACHE: LazyLock<Mutex<SessionCache>> = LazyLock::new(Mutex::default);
pub(super) fn session_readings(
    cache: &Mutex<SessionCache>,
    homes: SessionHomes,
    time: i64,
    refresh: bool,
    disabled: bool,
) -> (Option<PoolCache>, Readings) {
    let lock = || cache.lock().unwrap_or_else(|e| e.into_inner());
    let cached = lock()
        .get(&homes)
        .filter(|(at, _, _)| {
            !refresh && at.elapsed() < Duration::from_secs(SESSION_PROBE_TTL_SEC as u64)
        })
        .cloned();
    let (at, codex) = match cached {
        Some((_, codex, _)) if disabled => return (codex, vec![]),
        Some((_, codex, Some(claude))) => return (codex, claude),
        Some((at, codex, None)) => (at, codex),
        None => (Instant::now(), probe_codex_sessions(&homes.0, time)),
    };
    let claude = (!disabled).then(|| probe_claude_sessions(&homes.1, time));
    let mut entries = lock();
    entries.insert(homes, (at, codex.clone(), claude.clone()));
    if entries.len() > SESSION_CACHE_LIMIT {
        if let Some(key) = entries.keys().min_by_key(|k| entries[*k].0).cloned() {
            entries.remove(&key);
        }
    }
    (codex, claude.unwrap_or_default())
}
impl QuotaStore {
    pub(super) fn merge_session(
        &mut self,
        pool: String,
        mut reading: PoolCache,
        time: i64,
        orca_off: bool,
    ) {
        if orca_off {
            reading.expire(time);
        }
        if let Some(saved) = self.pools.get_mut(&pool) {
            saved.expire(time);
            let stale = orca_off
                && saved.source == "orca-codex"
                && time.saturating_sub(saved.updated_at) > STALE_PROBE_SEC
                && reading.has_quota();
            if saved.active_manual(time)
                || (!stale && saved.updated_at >= reading.updated_at && saved.has_quota())
            {
                return;
            }
        }
        self.pools.insert(pool, reading);
    }

    pub(super) fn merge_sessions(&mut self, opts: &ProbeOptions, time: i64) {
        let homes = opts.homes.clone();
        let (codex, claude) =
            session_readings(&CACHE, homes, time, opts.refresh, opts.claude_disabled);
        if let Some(reading) = codex {
            self.merge_session("openai".into(), reading, time, opts.orca_quota_disabled);
        }
        for (name, reading) in claude {
            self.merge_session(name, reading, time, false);
        }
        if opts.claude_disabled {
            self.pools.retain(|pool, c| {
                !matches!(pool.as_str(), "anthropic" | "anthropic-mythos")
                    || !matches!(
                        c.source.as_str(),
                        "orca-claude" | "claude-session" | "claude-stream"
                    )
            });
        }
    }
}
