use super::{
    probes::{add_window, probe_with_backoff_outcome, should_keep_saved, ProbeOutcome},
    PoolCache, QuotaStore,
};
use crate::{child_env::clean_with_credentials, runner};
use serde_json::Value;
use std::{
    env,
    io::{BufRead, BufReader, Read, Write},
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

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            runner::kill_tree(child.id());
            let _ = child.kill();
            let _ = child.wait();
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
        let Ok(val) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        if val["id"].as_i64() == Some(expected_id) {
            return val["error"].is_null().then(|| val["result"].clone());
        }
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
    let mut guard = ChildGuard(Some(child));
    let mut stdin = guard.0.as_mut()?.stdin.take()?;
    let stdout = guard.0.as_mut()?.stdout.take()?;

    let (tx, rx) = mpsc::sync_channel::<String>(32);
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            let mut line = String::new();
            let mut limit = reader.by_ref().take(MAX_RPC_LINE_BYTES as u64 + 1);
            let Ok(n) = limit.read_line(&mut line) else {
                break;
            };
            if n == 0 || n > MAX_RPC_LINE_BYTES || tx.send(line).is_err() {
                break;
            }
        }
    });

    let deadline = Instant::now() + timeout;
    let info = serde_json::json!({"name":"chain-home","version":env!("CARGO_PKG_VERSION")});
    let init = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":info}});
    writeln!(stdin, "{init}").ok()?;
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
    let grace = Duration::from_millis(250);
    if let Ok(Some(_)) = runner::process::wait_child_bounded(guard.0.as_mut()?, grace) {
        guard.0 = None;
    }
    result.is_object().then_some(result)
}

fn extract_codex_snapshot(result: &Value) -> Option<&Value> {
    let by_id = &result["rateLimitsByLimitId"];
    [&result["rateLimits"], &by_id["codex"]]
        .into_iter()
        .find(|v| v.is_object())
        .or_else(|| {
            by_id
                .as_object()?
                .values()
                .find(|v| v.get("limitId").unwrap_or(&v["limit_id"]) == "codex")
        })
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
    add_window(&mut cache, &snapshot["primary"], "5h", now_ts);
    add_window(&mut cache, &snapshot["secondary"], "weekly", now_ts);
    if cache.remaining_percent.is_none() {
        return ProbeOutcome::Failed;
    }
    cache.cool_if_empty();
    let saved = store.pools.get("openai");
    if saved.is_some_and(|s| should_keep_saved(s, now_ts, now_ts)) {
        store.probe_checked_at.insert("codex-probe".into(), now_ts);
        return ProbeOutcome::Unchanged;
    }
    if saved == Some(&cache) {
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
    if !enabled || env::var("CHAIN_HOME_DISABLE_CODEX_QUOTA_PROBE").as_deref() == Ok("1") {
        return false;
    }
    probe_codex_app_server_usage_with(store, now_ts, force_refresh, || {
        let exe = runner::executable("codex", dir)?;
        let timeout = Duration::from_secs(CODEX_PROBE_TIMEOUT_SEC);
        query_codex_rpc_with_exe(&exe, dir, codex_home, timeout)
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
                && saved.fresh(now_ts, CODEX_CACHE_TTL_SEC);
            let fresh_orca =
                saved.source == "orca-codex" && saved.fresh(now_ts, super::ORCA_CACHE_TTL_SEC);
            if fresh_codex || fresh_orca {
                return false;
            }
        }
    }
    probe_with_backoff_outcome(store, "codex-probe", now_ts, force_refresh, |store| {
        query().map_or(ProbeOutcome::Failed, |result| {
            apply_codex_rpc_usage(&result, store, now_ts)
        })
    })
}
