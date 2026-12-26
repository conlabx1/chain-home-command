use super::{
    earliest,
    probes::{
        is_fresh_orca_source, latest_expired_boundary, probe_with_backoff_outcome,
        recheck_throttled, should_keep_saved, ProbeOutcome,
    },
    PoolCache, QuotaStore,
};
use crate::{child_env::clean_with_credentials, runner};
use serde_json::Value;
use std::{
    env,
    io::{self, BufRead, BufReader, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

pub(super) const CODEX_CACHE_TTL_SEC: i64 = 300;
const CODEX_PROBE_TIMEOUT_SEC: u64 = 8;
const MAX_RPC_LINES: usize = 256;
const MAX_RPC_LINE_BYTES: usize = 512 * 1024;

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn finish_gracefully(&mut self) {
        let Some(mut child) = self.0.take() else {
            return;
        };
        let deadline = Instant::now() + Duration::from_millis(250);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(15));
                }
                _ => {
                    runner::kill_tree(child.id());
                    let _ = child.kill();
                    let _ = child.wait();
                    return;
                }
            }
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            runner::kill_tree(child.id());
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn read_bounded_line(reader: &mut impl BufRead, max_bytes: usize) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let available = match reader.fill_buf() {
            Ok(chunk) => chunk,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            return if buf.is_empty() {
                Ok(None)
            } else {
                String::from_utf8(buf)
                    .map(Some)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
            };
        }
        let (take, done) = match available.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (available.len(), false),
        };
        if buf.len().saturating_add(take) > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "codex rpc line exceeded limit",
            ));
        }
        buf.extend_from_slice(&available[..take]);
        reader.consume(take);
        if done {
            return String::from_utf8(buf)
                .map(Some)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e));
        }
    }
}

fn wait_rpc_response(
    rx: &mpsc::Receiver<String>,
    expected_id: i64,
    deadline: Instant,
) -> Option<Value> {
    for _ in 0..MAX_RPC_LINES {
        let remaining = deadline.checked_duration_since(Instant::now())?;
        if remaining.is_zero() {
            return None;
        }
        let line = rx.recv_timeout(remaining).ok()?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if !val.is_object() || val.get("id").and_then(Value::as_i64) != Some(expected_id) {
            continue;
        }
        if val.get("error").is_some_and(|e| !e.is_null()) {
            return None;
        }
        return Some(val.get("result").cloned().unwrap_or(Value::Null));
    }
    None
}

pub(super) fn query_codex_rpc_with_exe(
    exe: &Path,
    dir: &Path,
    codex_home: &Path,
    timeout: Duration,
) -> Option<Value> {
    let mut cmd = Command::new(exe);
    clean_with_credentials(&mut cmd, &[], &[]);
    if !codex_home.is_dir() {
        cmd.env_remove("CODEX_HOME");
        return None;
    }
    cmd.env("CODEX_HOME", codex_home);
    runner::process_group(&mut cmd);
    let child = cmd
        .current_dir(dir)
        .arg("app-server")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut guard = ChildGuard::new(child);
    let mut stdin = guard.0.as_mut()?.stdin.take()?;
    let stdout = guard.0.as_mut()?.stdout.take()?;

    let (tx, rx) = mpsc::sync_channel::<String>(32);
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        while let Ok(Some(line)) = read_bounded_line(&mut reader, MAX_RPC_LINE_BYTES) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });

    let deadline = Instant::now() + timeout;
    let init_req = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{\"clientInfo\":{{\"name\":\"chain-home\",\"version\":\"{}\"}}}}}}\n",
        env!("CARGO_PKG_VERSION")
    );
    stdin.write_all(init_req.as_bytes()).ok()?;
    stdin.flush().ok()?;
    wait_rpc_response(&rx, 1, deadline)?;

    stdin
        .write_all(
            b"{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"account/rateLimits/read\",\"params\":{}}\n",
        )
        .ok()?;
    stdin.flush().ok()?;
    let result = wait_rpc_response(&rx, 2, deadline)?;
    drop(stdin);
    guard.finish_gracefully();
    result.is_object().then_some(result)
}

fn query_codex_rpc(dir: &Path, codex_home: &Path) -> Option<Value> {
    let exe = runner::executable("codex", dir)?;
    query_codex_rpc_with_exe(
        &exe,
        dir,
        codex_home,
        Duration::from_secs(CODEX_PROBE_TIMEOUT_SEC),
    )
}

fn extract_codex_snapshot(result: &Value) -> Option<&Value> {
    if let Some(rl) = result.get("rateLimits").filter(|v| v.is_object()) {
        return Some(rl);
    }
    if let Some(rl) = result
        .pointer("/rateLimitsByLimitId/codex")
        .filter(|v| v.is_object())
    {
        return Some(rl);
    }
    result
        .get("rateLimitsByLimitId")
        .and_then(Value::as_object)
        .and_then(|map| {
            map.values().find(|v| {
                v.is_object()
                    && v.get("limitId")
                        .or_else(|| v.get("limit_id"))
                        .and_then(Value::as_str)
                        == Some("codex")
            })
        })
}

fn add_codex_window(cache: &mut PoolCache, window: &Value, default_kind: &str, now_ts: i64) {
    if !window.is_object() {
        return;
    }
    let Some(used) = window
        .get("usedPercent")
        .or_else(|| window.get("used_percent"))
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite())
    else {
        return;
    };
    let reset = window
        .get("resetsAt")
        .or_else(|| window.get("resets_at"))
        .and_then(|raw| {
            raw.as_i64().map(crate::ledger::epoch_seconds).or_else(|| {
                raw.as_str()
                    .and_then(crate::ledger::parse_timestamp)
                    .map(crate::ledger::epoch_seconds)
            })
        });
    if reset.is_some_and(|t| t <= now_ts) {
        return;
    }
    let minutes = window
        .get("windowDurationMins")
        .or_else(|| window.get("window_minutes"))
        .or_else(|| window.get("window_duration_mins"))
        .and_then(Value::as_i64)
        .filter(|&m| m > 0);
    let kind = minutes.map_or(default_kind, |m| if m >= 1440 { "weekly" } else { "5h" });
    cache.window_with_reset(
        kind,
        (100.0 - used).clamp(0.0, 100.0),
        reset,
        minutes.and_then(|m| m.checked_mul(60)),
    );
    cache.resets_at = earliest(cache.resets_at, reset);
}

pub(super) fn apply_codex_rpc_usage(
    result: &Value,
    store: &mut QuotaStore,
    now_ts: i64,
) -> ProbeOutcome {
    let Some(snapshot) = extract_codex_snapshot(result) else {
        return ProbeOutcome::Failed;
    };
    let mut cache = PoolCache::new("codex-app-server", now_ts);
    for (key, default_kind) in [("primary", "5h"), ("secondary", "weekly")] {
        if let Some(window) = snapshot.get(key) {
            add_codex_window(&mut cache, window, default_kind, now_ts);
        }
    }
    if cache.remaining_percent.is_none() {
        return ProbeOutcome::Failed;
    }
    cache.cool_if_empty();
    if store
        .pools
        .get("openai")
        .is_some_and(|saved| should_keep_saved(saved, now_ts, now_ts))
    {
        store.probe_checked_at.insert("codex-probe".into(), now_ts);
        return ProbeOutcome::Unchanged;
    }
    if store.pools.get("openai") == Some(&cache) {
        return ProbeOutcome::Unchanged;
    }
    store.pools.insert("openai".into(), cache);
    store.probe_checked_at.remove("codex-probe");
    ProbeOutcome::Updated
}

pub(super) fn probe_codex_app_server_usage(
    dir: &Path,
    codex_home: &Path,
    store: &mut QuotaStore,
    now_ts: i64,
    force_refresh: bool,
    enabled: bool,
) -> bool {
    if !enabled
        || env::var("CHAIN_HOME_DISABLE_CODEX_QUOTA_PROBE")
            .ok()
            .as_deref()
            == Some("1")
    {
        return false;
    }
    probe_codex_app_server_usage_with(store, now_ts, force_refresh, || {
        query_codex_rpc(dir, codex_home)
    })
}

pub(super) fn probe_codex_app_server_usage_with(
    store: &mut QuotaStore,
    now_ts: i64,
    force_refresh: bool,
    query: impl FnOnce() -> Option<Value>,
) -> bool {
    if let Some(saved) = store.pools.get("openai") {
        let mut active = saved.clone();
        active.expire(now_ts);
        if active.active_manual(now_ts) {
            return false;
        }
        if !force_refresh {
            let fresh_codex = saved.source == "codex-app-server"
                && saved.updated_at <= now_ts
                && now_ts.saturating_sub(saved.updated_at) < CODEX_CACHE_TTL_SEC
                && saved.resets_at.is_none_or(|t| t > now_ts)
                && saved.cooldown_until.is_none_or(|t| t > now_ts);
            if fresh_codex || is_fresh_orca_source(saved, "orca-codex", now_ts) {
                return false;
            }
        }
    }
    let latest_expired = store
        .pools
        .get("openai")
        .and_then(|s| latest_expired_boundary(s, now_ts));
    if !force_refresh && recheck_throttled(store, "codex-probe", now_ts, latest_expired) {
        return false;
    }
    probe_with_backoff_outcome(store, "codex-probe", now_ts, force_refresh, |store| {
        query().map_or(ProbeOutcome::Failed, |result| {
            apply_codex_rpc_usage(&result, store, now_ts)
        })
    })
}
