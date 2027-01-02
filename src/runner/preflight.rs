pub(in crate::runner) use super::redact::sanitize_reason;
use super::snapshot::{build_turn0_snapshot, git_branch, sanitize_snapshot_text};
use super::{process, tx_flow::preflight_spec, Engines};
use crate::{
    child_env::clean_with_credentials,
    classifier::combined_protected_paths,
    config::{load_config, load_engine_config, state_dir_path, EngineConfig},
    fs_util::{ensure_private_dir, write_private_json},
    ledger::{now, read_events, with_lock, LedgerEvent},
    paths::{find_git_root, resolve_path},
    quota,
    status::print_json,
};
use clap::Args;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::LazyLock,
    time::{Duration, UNIX_EPOCH},
};

const VERIFIED_BINARY_TTL_SEC: i64 = 600;
const LAUNCH_FAILURE_MAX_SEC: u64 = 15;
const MIN_NO_CHANGE_HINT_RUNS: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NoChangeHint {
    pub scope: &'static str,
    pub target: String,
    pub no_change_runs: usize,
    pub total_write_runs: usize,
}

impl NoChangeHint {
    pub(crate) fn format_line(&self) -> String {
        let pct = (self.no_change_runs * 100) / self.total_write_runs.max(1);
        format!(
            "[ORCH-NO-CHANGE-HINT] scope={} target={} no_change={}/{} ({pct}%) — high historical write no-change rate; check prompt clarity, target paths, or engine fit",
            self.scope, self.target, self.no_change_runs, self.total_write_runs
        )
    }
}

pub(crate) fn should_emit_write_no_change_hint(
    mode: &str,
    verdict: &str,
    exit_code: Option<i32>,
    stalled: bool,
) -> bool {
    mode == "write" && verdict == "NO_CHANGES_DETECTED" && exit_code == Some(0) && !stalled
}

pub(crate) fn format_write_no_change_hint(engine: &str, exit_code: i32) -> String {
    format!(
        "[ORCH-NO-CHANGE-HINT] scope=run engine={engine} exit_code={exit_code} verdict=NO_CHANGES_DETECTED — write worker made no file changes; check prompt specificity, target files, or try another engine"
    )
}

pub(crate) fn compute_no_change_hints(
    events: &[LedgerEvent],
    workdir: &Path,
    engines: &[String],
) -> Vec<NoChangeHint> {
    let resolved_dir = resolve_path(&workdir.to_string_lossy(), None);
    let mut counts: BTreeMap<&str, (usize, usize)> =
        engines.iter().map(|e| (e.as_str(), (0, 0))).collect();
    let (mut dir_nc, mut dir_total) = (0usize, 0usize);
    for ev in events.iter().filter(|ev| {
        ev.is_completion()
            && ev.worker.mode == "write"
            && ev.worker.exit_code == Some(0)
            && !ev.worker.stalled
    }) {
        let nc = usize::from(ev.worker.change_verdict == "NO_CHANGES_DETECTED");
        if let Some((c, t)) = counts.get_mut(ev.worker.engine.as_str()) {
            *c += nc;
            *t += 1;
        }
        if !ev.worker.workdir.is_empty() && resolve_path(&ev.worker.workdir, None) == resolved_dir {
            dir_nc += nc;
            dir_total += 1;
        }
    }
    let mut hints = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for engine in engines {
        if seen.insert(engine.as_str()) {
            if let Some(&(nc, total)) = counts.get(engine.as_str()) {
                if total >= MIN_NO_CHANGE_HINT_RUNS && nc * 2 >= total {
                    hints.push(NoChangeHint {
                        scope: "engine",
                        target: engine.clone(),
                        no_change_runs: nc,
                        total_write_runs: total,
                    });
                }
            }
        }
    }
    if dir_total >= MIN_NO_CHANGE_HINT_RUNS && dir_nc * 2 >= dir_total {
        let target = resolved_dir
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .map(sanitize_snapshot_text)
            .unwrap_or_else(|| "workdir".to_owned());
        hints.push(NoChangeHint {
            scope: "workdir",
            target,
            no_change_runs: dir_nc,
            total_write_runs: dir_total,
        });
    }
    hints
}

pub(crate) fn collect_no_change_hints(
    state_dir: &Path,
    workdir: &Path,
    engines: &[String],
) -> Vec<NoChangeHint> {
    read_events(state_dir)
        .map(|events| compute_no_change_hints(&events, workdir, engines))
        .unwrap_or_default()
}

const STRONG_LAUNCH_PATTERNS: [&str; 6] = [
    "Missing optional dependency",
    "Cannot find module",
    "bad CPU type",
    "dyld:",
    "Exec format error",
    "command not found",
];
const CONTEXTUAL_LAUNCH_PATTERNS: [&str; 4] = [
    "ENOENT",
    "EACCES",
    "No such file or directory",
    "SyntaxError:",
];
const LOADER_CONTEXT_MARKERS: [&str; 6] = ["spawn", "exec", "node:", "module", "bin/", "not found"];

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct UnhealthyEntry {
    pub until: i64,
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct BinaryStamp {
    pub path_hash: String,
    pub mtime_sec: i64,
    pub size: u64,
    pub checked_at: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct EngineHealthStore {
    pub unhealthy: BTreeMap<String, UnhealthyEntry>,
    pub verified_binaries: BTreeMap<String, BinaryStamp>,
}

fn display_command_name(command: &str) -> &str {
    command
        .rsplit(['/', '\\'])
        .find(|part| !part.is_empty())
        .unwrap_or(command)
}

fn health_paths(state_dir: &Path) -> (PathBuf, PathBuf) {
    (
        state_dir.join("engine-health.lock"),
        state_dir.join("engine-health.json"),
    )
}

impl EngineHealthStore {
    pub(crate) fn prune(&mut self, now_ts: i64) {
        self.unhealthy.retain(|_, entry| entry.until > now_ts);
        self.verified_binaries.retain(|_, stamp| {
            let age = now_ts.saturating_sub(stamp.checked_at);
            (0..=VERIFIED_BINARY_TTL_SEC).contains(&age)
        });
    }

    fn read_file(path: &Path) -> io::Result<Self> {
        match fs::read(path) {
            Ok(data) => match serde_json::from_slice(&data) {
                Ok(store) => Ok(store),
                Err(e) => {
                    eprintln!("chain-home: resetting malformed engine-health.json: {e}");
                    Ok(Self::default())
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    pub(crate) fn load(state_dir: &Path, now_ts: i64) -> io::Result<Self> {
        let (lock, path) = health_paths(state_dir);
        if !path.exists() {
            return Ok(Self::default());
        }
        ensure_private_dir(state_dir)?;
        with_lock(&lock, || {
            let mut store = Self::read_file(&path)?;
            store.prune(now_ts);
            Ok(store)
        })
    }

    pub(crate) fn is_unhealthy(&self, canonical: &str, now_ts: i64) -> Option<&UnhealthyEntry> {
        self.unhealthy
            .get(canonical)
            .filter(|entry| entry.until > now_ts)
    }

    fn update(dir: &Path, time: i64, edit: impl FnOnce(&mut Self)) -> io::Result<()> {
        ensure_private_dir(dir)?;
        let (lock, path) = health_paths(dir);
        with_lock(&lock, || {
            let mut store = Self::read_file(&path)?;
            store.prune(time);
            edit(&mut store);
            write_private_json(&path, &store)
        })
    }

    pub(crate) fn record_unhealthy(
        state_dir: &Path,
        canonical: &str,
        cooldown_sec: i64,
        reason: &str,
        now_ts: i64,
    ) -> io::Result<()> {
        if cooldown_sec <= 0 {
            return Ok(());
        }
        Self::update(state_dir, now_ts, |store| {
            store.verified_binaries.remove(canonical);
            store.unhealthy.insert(
                canonical.to_owned(),
                UnhealthyEntry {
                    until: now_ts.saturating_add(cooldown_sec),
                    reason: sanitize_reason(reason),
                },
            );
        })
    }

    pub(crate) fn record_verified(
        state_dir: &Path,
        canonical: &str,
        stamp: BinaryStamp,
        now_ts: i64,
    ) -> io::Result<()> {
        Self::update(state_dir, now_ts, |store| {
            store.unhealthy.remove(canonical);
            store.verified_binaries.insert(canonical.to_owned(), stamp);
        })
    }
}

fn has_non_launch_status_marker(output: &process::Output) -> bool {
    if output
        .rate_limit_events
        .iter()
        .any(process::ClaudeRateLimitEvent::rejected)
    {
        return true;
    }
    static NON_LAUNCH_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?i)(rate[ -]?limit|usage[ -]?limit|limit reached|hit your limit",
            r"|too many requests|\b429\b|quota|overloaded",
            r"|unauthorized|unauthenticated|authentication|auth[ -]?fail",
            r"|invalid[ _-]?api[ _-]?key|login|log in|sign in|\b401\b|\b403\b)"
        ))
        .ok()
    });
    NON_LAUNCH_RE
        .as_ref()
        .is_some_and(|re| re.is_match(&output.stderr) || re.is_match(&output.stdout))
}

pub(super) fn detect_launch_failure(
    output: &process::Output,
    elapsed: Duration,
    unchanged: bool,
) -> Option<String> {
    if output.code == 0
        || !unchanged
        || elapsed >= Duration::from_secs(LAUNCH_FAILURE_MAX_SEC)
        || has_non_launch_status_marker(output)
    {
        return None;
    }
    for line in output.stderr.lines() {
        let trimmed = line.trim();
        if STRONG_LAUNCH_PATTERNS
            .iter()
            .any(|pat| trimmed.contains(pat))
        {
            return Some(sanitize_reason(trimmed));
        }
        if CONTEXTUAL_LAUNCH_PATTERNS
            .iter()
            .any(|pat| trimmed.contains(pat))
        {
            let lower = trimmed.to_ascii_lowercase();
            if LOADER_CONTEXT_MARKERS
                .iter()
                .any(|marker| lower.contains(marker))
            {
                return Some(sanitize_reason(trimmed));
            }
        }
    }
    None
}

fn binary_stamp(exe: &Path, now_ts: i64) -> io::Result<BinaryStamp> {
    let canonical = fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    let meta = fs::metadata(&canonical)?;
    let mtime_sec = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let path_hash = format!(
        "{:x}",
        Sha256::digest(canonical.as_os_str().as_encoded_bytes())
    );
    Ok(BinaryStamp {
        path_hash,
        mtime_sec,
        size: meta.len(),
        checked_at: now_ts,
    })
}

fn record_unhealthy_logged(
    state_dir: &Path,
    canonical: &str,
    cooldown_sec: i64,
    reason: &str,
    now_ts: i64,
) {
    if let Err(e) =
        EngineHealthStore::record_unhealthy(state_dir, canonical, cooldown_sec, reason, now_ts)
    {
        eprintln!("chain-home: could not record engine health: {e}");
    }
}

fn probe_failure_reason(collected: &process::CollectOutcome, timeout: Duration) -> String {
    let detail = if collected.timed_out {
        format!("preflight timed out after {}s", timeout.as_secs())
    } else {
        let stderr = String::from_utf8_lossy(&collected.stderr);
        let stdout = String::from_utf8_lossy(&collected.stdout);
        stderr
            .lines()
            .chain(stdout.lines())
            .map(str::trim)
            .find(|line| !line.is_empty())
            .map(|line| line.to_owned())
            .unwrap_or_else(|| format!("--version exited with code {}", collected.code))
    };
    sanitize_reason(&detail)
}

pub(super) fn preflight_sandbox_gate(
    sandbox: Option<super::SandboxRef<'_>>,
    supported: bool,
) -> Result<(), String> {
    if let Some((spec, mode)) = sandbox {
        if (mode == crate::policy::SandboxMode::Enforce || spec.capabilities.untrusted)
            && !supported
        {
            return Err(sanitize_reason(
                "sandbox enforcement required for untrusted or enforced preflight probe",
            ));
        }
    }
    Ok(())
}

fn prepare_probe_command(
    exe: &Path,
    state_dir: &Path,
    canonical: &str,
    engine: &EngineConfig,
    dir: &Path,
    sandbox: Option<super::SandboxRef<'_>>,
) -> Result<(Command, Option<crate::sandbox::WrappedCommand>), String> {
    let wrapped = sandbox
        .map(|(spec, mode)| {
            let pool = engine.effective_pool(canonical);
            let mut probe_spec = super::tx_flow::sandbox_spec_for_attempt(
                spec,
                &spec.capabilities,
                &crate::paths::home_dir(),
                state_dir,
                dir,
                canonical,
                &pool,
            );
            probe_spec.workdir = dir.to_path_buf();
            let eff_mode =
                if probe_spec.capabilities.untrusted && mode == crate::policy::SandboxMode::Off {
                    crate::policy::SandboxMode::Enforce
                } else {
                    mode
                };
            crate::sandbox::wrap_command(exe, &["--version".to_owned()], eff_mode, &probe_spec)
                .map_err(|e| sanitize_reason(&e.to_string()))
        })
        .transpose()?;
    let mut cmd = if let Some(w) = wrapped.as_ref() {
        let mut c = Command::new(&w.program);
        c.args(&w.args);
        c
    } else {
        let mut c = Command::new(exe);
        c.arg("--version");
        c
    };
    cmd.current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    clean_with_credentials(&mut cmd, &engine.unset_env, &[]);
    for (k, v) in wrapped.iter().flat_map(|w| w.env_overrides.iter()) {
        cmd.env(k, v);
    }
    crate::child_env::sanitize_path_env(&mut cmd);
    process::process_group(&mut cmd);
    Ok((cmd, wrapped))
}

pub(crate) fn probe_engine_binary(
    state_dir: &Path,
    canonical: &str,
    engine: &EngineConfig,
    dir: &Path,
    timeout: Duration,
    cooldown_sec: i64,
    sandbox: Option<super::SandboxRef<'_>>,
) -> Result<bool, String> {
    let untrusted = sandbox.is_some_and(|(spec, _)| spec.capabilities.untrusted);
    let failure = |reason: String| {
        if untrusted {
            "untrusted_preflight_failure".to_owned()
        } else {
            reason
        }
    };
    preflight_sandbox_gate(
        sandbox,
        crate::sandbox::detect_sandbox_support().is_supported(),
    )
    .map_err(failure)?;
    let now_ts = now();
    let unhealthy = |reason: String| {
        if !untrusted {
            record_unhealthy_logged(state_dir, canonical, cooldown_sec, &reason, now_ts);
        }
        failure(reason)
    };
    let Some(exe) = process::executable(&engine.command, dir) else {
        let label = display_command_name(&engine.command);
        return Err(unhealthy(sanitize_reason(&format!(
            "executable not found for {label}"
        ))));
    };
    let stamp = binary_stamp(&exe, now_ts).map_err(|e| failure(sanitize_reason(&e.to_string())))?;
    if let Ok(store) = EngineHealthStore::load(state_dir, now_ts) {
        if let Some(prev) = store.verified_binaries.get(canonical) {
            if prev.path_hash == stamp.path_hash
                && prev.mtime_sec == stamp.mtime_sec
                && prev.size == stamp.size
            {
                return Ok(true);
            }
        }
    }
    let (mut cmd, wrapped) =
        prepare_probe_command(&exe, state_dir, canonical, engine, dir, sandbox).map_err(failure)?;
    let mut child = cmd
        .spawn()
        .map_err(|e| unhealthy(sanitize_reason(&format!("failed to launch binary: {e}"))))?;
    let collected = process::collect_output_with_idle(&mut child, None, Some(timeout), None, None)
        .map_err(|e| unhealthy(sanitize_reason(&format!("preflight probe error: {e}"))))?;
    drop(wrapped);
    if !collected.timed_out && collected.code == 0 {
        if let Err(e) = EngineHealthStore::record_verified(state_dir, canonical, stamp, now_ts) {
            eprintln!("chain-home: could not record verified binary: {e}");
        }
        return Ok(false);
    }
    Err(unhealthy(probe_failure_reason(&collected, timeout)))
}

#[derive(Args)]
pub struct PreflightArgs {
    #[arg(long, default_value = ".", help = "점검할 작업 디렉터리")]
    pub workdir: String,
    #[arg(long, help = "점검할 특정 엔진 이름 또는 별칭")]
    pub engine: Option<String>,
    #[arg(long, value_name = "lite|fast|deep|security", help = "점검할 등급")]
    pub tier: Option<String>,
    #[arg(long, help = "결과를 JSON으로 출력")]
    pub json: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PreflightEngineReport {
    engine: String,
    pool: String,
    tier: String,
    kind: String,
    ok: bool,
    cached: bool,
    unhealthy: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PreflightReport {
    passed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    is_git_repo: bool,
    branch: String,
    engines: Vec<PreflightEngineReport>,
    turn0_snapshot: String,
}

fn select_preflight_targets(
    args: &PreflightArgs,
    registry: &Engines,
    configured: &BTreeMap<String, EngineConfig>,
    dir: &Path,
) -> io::Result<Vec<String>> {
    if let Some(name) = args.engine.as_deref() {
        return Ok(vec![registry.resolve(name)?.0.to_owned()]);
    }
    let collect = |pred: &dyn Fn(&EngineConfig) -> bool| -> Vec<String> {
        registry
            .entries
            .iter()
            .filter(|(_, e)| pred(e))
            .map(|(n, _)| n.clone())
            .collect()
    };
    if let Some(tier) = args.tier.as_deref() {
        quota::validate_tier(tier)?;
        let matching = collect(&|e| e.tier == tier);
        if !matching.is_empty() || tier == "security" {
            return Ok(matching);
        }
        return Ok(collect(&|e| e.tier.is_empty() && Engines::ready(e, dir)));
    }
    if !configured.is_empty() {
        return Ok(configured.keys().cloned().collect());
    }
    Ok(collect(&|e| Engines::ready(e, dir)))
}

fn print_preflight_text(report: &PreflightReport) {
    let status = if report.passed { "PASS" } else { "FAIL" };
    let branch = if report.branch.is_empty() {
        "-"
    } else {
        &report.branch
    };
    println!(
        "[PREFLIGHT] {status} (git={} branch={branch})",
        report.is_git_repo
    );
    if let Some(reason) = report.reason.as_deref() {
        println!("  reason: {reason}");
    }
    for row in &report.engines {
        let state = match (row.ok, row.cached) {
            (true, true) => "OK(cached)",
            (true, false) => "OK",
            (false, _) => "FAIL",
        };
        let detail = row.reason.as_deref().unwrap_or("");
        println!("  {} [{}] {state} {detail}", row.engine, row.pool);
    }
    println!("{}", report.turn0_snapshot);
}

pub fn run_preflight(args: PreflightArgs) -> io::Result<i32> {
    let dir = resolve_path(&args.workdir, None);
    if !dir.is_dir() {
        return Err(io::Error::other("preflight directory unavailable"));
    }
    let root = find_git_root(&dir);
    let cfg = load_config(root.as_deref())?;
    let configured = load_engine_config()?;
    let registry = Engines::new(&configured)?;
    let protected = combined_protected_paths(&cfg)?;
    let state_dir = state_dir_path();
    let base = root.as_deref().unwrap_or(&dir);
    let targets = select_preflight_targets(&args, &registry, &configured, &dir)?;
    let timeout = Duration::from_secs(cfg.workflow.preflight_timeout_sec);
    let cooldown = cfg.workflow.broken_engine_cooldown_sec;
    let mut results = Vec::new();
    let mut passed = !targets.is_empty();
    let reason = targets
        .is_empty()
        .then(|| "no matching engines available".to_owned());
    for canonical in targets {
        let Some(engine) = registry.entries.get(&canonical) else {
            continue;
        };
        let pool = engine.effective_pool(&canonical);
        let spec = preflight_spec(&cfg, &protected, &dir, base, &canonical);
        let sb = spec.as_ref().map(|s| (s, cfg.policy.sandbox_mode));
        let probe =
            probe_engine_binary(&state_dir, &canonical, engine, &dir, timeout, cooldown, sb);
        let (ok, cached, unhealthy, reason) = match probe {
            Ok(cached) => (true, cached, false, None),
            Err(err_reason) => {
                passed = false;
                (false, false, cooldown > 0, Some(err_reason))
            }
        };
        results.push(PreflightEngineReport {
            engine: canonical,
            pool,
            tier: engine.tier.clone(),
            kind: engine.kind.clone(),
            ok,
            cached,
            unhealthy,
            reason,
        });
    }
    let branch = root.as_deref().and_then(git_branch).unwrap_or_default();
    let snapshot = build_turn0_snapshot(
        &dir,
        root.as_deref(),
        &protected,
        cfg.workflow.turn0_max_lines,
    );
    let checked_engines: Vec<String> = results.iter().map(|r| r.engine.clone()).collect();
    for hint in collect_no_change_hints(&state_dir, &dir, &checked_engines) {
        eprintln!("{}", hint.format_line());
    }
    let report = PreflightReport {
        passed,
        reason,
        is_git_repo: root.is_some(),
        branch,
        engines: results,
        turn0_snapshot: snapshot,
    };
    if args.json {
        print_json(&report)?;
    } else {
        print_preflight_text(&report);
    }
    Ok(i32::from(!report.passed))
}

#[cfg(test)]
#[path = "preflight_tests.rs"]
mod tests;
