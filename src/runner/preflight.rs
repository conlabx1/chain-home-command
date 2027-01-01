use super::{guard::is_protected_path, process, tx_flow::preflight_spec, Engines};
use crate::{
    child_env::clean_with_credentials,
    classifier::combined_protected_paths,
    config::{load_config, load_engine_config, state_dir_path, EngineConfig, ProtectedPathConfig},
    hooks::prompt_guard::is_invisible_or_format_char,
    ledger::{atomic_json, now, read_events, with_lock, LedgerEvent},
    paths::{find_git_root, resolve_path},
    quota,
    status::print_json,
};
use clap::Args;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::LazyLock,
    time::{Duration, UNIX_EPOCH},
};

const VERIFIED_BINARY_TTL_SEC: i64 = 600;
const LAUNCH_FAILURE_MAX_SEC: u64 = 15;
const MAX_REASON_CHARS: usize = 120;
const MAX_STATUS_ENTRIES: usize = 8;
const MAX_TREE_ENTRIES: usize = 30;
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
const IGNORED_DIRS: [&str; 7] = [
    ".git",
    "target",
    "node_modules",
    ".venv",
    "dist",
    "build",
    "__pycache__",
];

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

fn strip_absolute_paths(text: &str) -> String {
    static WIN_PATH: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"[A-Za-z]:\\[^\s:'\x22(),]+").ok());
    static UNIX_PATH: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(r"(^|[\s:'\x22(=`\[])/(?:[^/\s:'\x22(),]+/)+[^\s:'\x22(),]*").ok()
    });
    let (Some(win), Some(unix)) = (&*WIN_PATH, &*UNIX_PATH) else {
        return "<path>".into();
    };
    let text = win.replace_all(text, "<path>");
    unix.replace_all(&text, "$1<path>").into_owned()
}

fn display_command_name(command: &str) -> &str {
    command
        .rsplit(['/', '\\'])
        .find(|part| !part.is_empty())
        .unwrap_or(command)
}

pub(in crate::runner) fn sanitize_reason(raw: &str) -> String {
    static CSI: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"\x1b\[[0-9;?]*[ -/]*[@-~]").ok());
    let raw = CSI
        .as_ref()
        .map_or(Cow::Borrowed(raw), |re| re.replace_all(raw, ""));
    let redact = process::redactor(process::env_secrets());
    let mut collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.retain(|c| !(c.is_control() || is_invisible_or_format_char(c)));
    let redacted = strip_absolute_paths(&redact(collapsed));
    redacted.chars().take(MAX_REASON_CHARS).collect()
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
        fs::create_dir_all(state_dir)?;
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
        fs::create_dir_all(state_dir)?;
        let (lock, path) = health_paths(state_dir);
        with_lock(&lock, || {
            let mut store = Self::read_file(&path)?;
            store.prune(now_ts);
            store.verified_binaries.remove(canonical);
            store.unhealthy.insert(
                canonical.to_owned(),
                UnhealthyEntry {
                    until: now_ts.saturating_add(cooldown_sec),
                    reason: sanitize_reason(reason),
                },
            );
            atomic_json(&path, &store)
        })
    }

    pub(crate) fn record_verified(
        state_dir: &Path,
        canonical: &str,
        stamp: BinaryStamp,
        now_ts: i64,
    ) -> io::Result<()> {
        fs::create_dir_all(state_dir)?;
        let (lock, path) = health_paths(state_dir);
        with_lock(&lock, || {
            let mut store = Self::read_file(&path)?;
            store.prune(now_ts);
            store.unhealthy.remove(canonical);
            store.verified_binaries.insert(canonical.to_owned(), stamp);
            atomic_json(&path, &store)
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
    preflight_sandbox_gate(
        sandbox,
        crate::sandbox::detect_sandbox_support().is_supported(),
    )?;
    let now_ts = now();
    let Some(exe) = process::executable(&engine.command, dir) else {
        let label = display_command_name(&engine.command);
        let reason = sanitize_reason(&format!("executable not found for {label}"));
        record_unhealthy_logged(state_dir, canonical, cooldown_sec, &reason, now_ts);
        return Err(reason);
    };
    let stamp = binary_stamp(&exe, now_ts).map_err(|e| sanitize_reason(&e.to_string()))?;
    if let Ok(store) = EngineHealthStore::load(state_dir, now_ts) {
        if let Some(prev) = store.verified_binaries.get(canonical) {
            let age = now_ts.saturating_sub(prev.checked_at);
            if prev.path_hash == stamp.path_hash
                && prev.mtime_sec == stamp.mtime_sec
                && prev.size == stamp.size
                && (0..=VERIFIED_BINARY_TTL_SEC).contains(&age)
            {
                return Ok(true);
            }
        }
    }
    let (mut cmd, wrapped) =
        prepare_probe_command(&exe, state_dir, canonical, engine, dir, sandbox)?;
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            let reason = sanitize_reason(&format!("failed to launch binary: {e}"));
            record_unhealthy_logged(state_dir, canonical, cooldown_sec, &reason, now_ts);
            return Err(reason);
        }
    };
    let collected =
        match process::collect_output_with_idle(&mut child, None, Some(timeout), None, None) {
            Ok(res) => res,
            Err(e) => {
                let reason = sanitize_reason(&format!("preflight probe error: {e}"));
                record_unhealthy_logged(state_dir, canonical, cooldown_sec, &reason, now_ts);
                return Err(reason);
            }
        };
    drop(wrapped);
    if !collected.timed_out && collected.code == 0 {
        if let Err(e) = EngineHealthStore::record_verified(state_dir, canonical, stamp, now_ts) {
            eprintln!("chain-home: could not record verified binary: {e}");
        }
        return Ok(false);
    }
    let reason = probe_failure_reason(&collected, timeout);
    record_unhealthy_logged(state_dir, canonical, cooldown_sec, &reason, now_ts);
    Err(reason)
}

fn is_secret_path(rel: &Path) -> bool {
    const NAMES: [&str; 12] = [
        "auth.json",
        "oauth_creds.json",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "credentials.json",
        ".npmrc",
        ".netrc",
        ".aws",
        ".ssh",
        "passwords.txt",
    ];
    const EXTS: [&str; 5] = [".pem", ".key", ".p12", ".pfx", ".kdbx"];
    rel.components().any(|comp| {
        let name = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        name == ".env"
            || name.starts_with(".env.")
            || NAMES.contains(&name.as_str())
            || EXTS.iter().any(|ext| name.ends_with(ext))
    })
}

fn sanitize_snapshot_text(raw: &str) -> String {
    static ANSI_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))").ok()
    });
    let stripped = match ANSI_RE.as_ref() {
        Some(re) => re.replace_all(raw, ""),
        None => Cow::Borrowed(raw),
    };
    let mut out = String::with_capacity(stripped.len());
    for ch in stripped.chars() {
        if matches!(ch, '\r' | '\n' | '\t') {
            out.push(' ');
        } else if !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

fn git_output(root: &Path, args: &[&str]) -> io::Result<std::process::Output> {
    let mut cmd = Command::new("git");
    crate::child_env::scrub_git_env(&mut cmd);
    cmd.arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .output()
}

fn git_branch(root: &Path) -> Option<String> {
    [
        &["rev-parse", "--abbrev-ref", "HEAD"][..],
        &["symbolic-ref", "--short", "HEAD"][..],
    ]
    .into_iter()
    .filter_map(|args| git_output(root, args).ok().filter(|o| o.status.success()))
    .map(|out| sanitize_snapshot_text(String::from_utf8_lossy(&out.stdout).trim()))
    .find(|text| !text.is_empty())
}

fn candidate_blocked(
    path: &Path,
    dir: &Path,
    root: Option<&Path>,
    protected_paths: &[ProtectedPathConfig],
) -> bool {
    is_secret_path(path) || is_protected_path(path, dir, root, protected_paths)
}

fn path_is_blocked(
    path: &Path,
    dir: &Path,
    root: Option<&Path>,
    protected_paths: &[ProtectedPathConfig],
) -> bool {
    let blocked = |p: &Path| candidate_blocked(p, dir, root, protected_paths);
    if blocked(path)
        || blocked(&resolve_path(&path.to_string_lossy(), None))
        || fs::canonicalize(path).is_ok_and(|c| blocked(&c))
    {
        return true;
    }
    fs::read_link(path).is_ok_and(|target| {
        blocked(&target)
            || (target.is_relative() && path.parent().is_some_and(|p| blocked(&p.join(&target))))
    })
}

fn git_short_status(
    root: &Path,
    dir: &Path,
    protected_paths: &[ProtectedPathConfig],
) -> Vec<String> {
    let Ok(out) = git_output(
        root,
        &[
            "-c",
            "color.status=false",
            "-c",
            "core.quotepath=false",
            "status",
            "--porcelain=v1",
            "-z",
            "--no-renames",
            "--untracked-files=normal",
        ],
    ) else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut entries = Vec::new();
    let mut records = out.stdout.split(|&b| b == 0).filter(|rec| !rec.is_empty());
    while let Some(rec) = records.next() {
        if rec.len() < 4 || rec[2] != b' ' {
            continue;
        }
        let is_rename = matches!(rec[0], b'R' | b'C');
        let raw_path = String::from_utf8_lossy(&rec[3..]);
        let trimmed = raw_path.trim_end_matches('/');
        let rel = Path::new(trimmed);
        let orig = if is_rename {
            records
                .next()
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        } else {
            None
        };
        let blocked = is_secret_path(rel)
            || path_is_blocked(&root.join(rel), dir, Some(root), protected_paths)
            || orig.as_deref().is_some_and(|p| {
                let rel_orig = Path::new(p.trim_end_matches('/'));
                is_secret_path(rel_orig)
                    || path_is_blocked(&root.join(rel_orig), dir, Some(root), protected_paths)
            });
        if blocked {
            continue;
        }
        let xy = sanitize_snapshot_text(&String::from_utf8_lossy(&rec[..2]));
        let clean_path = sanitize_snapshot_text(&raw_path);
        entries.push(format!("{xy} {clean_path}"));
        if entries.len() >= MAX_STATUS_ENTRIES {
            break;
        }
    }
    entries
}

fn detect_verify_hints(base: &Path) -> Vec<&'static str> {
    let checks: [(&[&str], &str); 7] = [
        (&["check"], "./check"),
        (&["Cargo.toml"], "cargo test"),
        (&["pnpm-lock.yaml"], "pnpm test"),
        (&["package.json"], "npm test"),
        (&["pyproject.toml", "pytest.ini"], "pytest"),
        (&["go.mod"], "go test ./..."),
        (&["Package.swift"], "swift test"),
    ];
    checks
        .into_iter()
        .filter(|(files, _)| files.iter().any(|f| base.join(f).is_file()))
        .map(|(_, hint)| hint)
        .collect()
}

fn sorted_dir_entries(dir: &Path) -> Vec<(String, PathBuf, bool)> {
    let Ok(read) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut items: Vec<_> = read
        .flatten()
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                e.path(),
                e.file_type().map(|t| t.is_dir()).unwrap_or(false),
            )
        })
        .collect();
    items.sort_by(|a, b| a.0.cmp(&b.0));
    items
}

fn depth2_listing(
    base: &Path,
    dir: &Path,
    root: Option<&Path>,
    protected_paths: &[ProtectedPathConfig],
) -> Vec<String> {
    let skip = |name: &str, rel: &Path, p: &Path, is_dir: bool| {
        (is_dir && IGNORED_DIRS.contains(&name))
            || is_secret_path(rel)
            || path_is_blocked(p, dir, root, protected_paths)
    };
    let mut entries = Vec::new();
    for (name, path, is_dir) in sorted_dir_entries(base) {
        if entries.len() >= MAX_TREE_ENTRIES {
            break;
        }
        let rel = PathBuf::from(&name);
        if skip(&name, &rel, &path, is_dir) {
            continue;
        }
        let clean_name = sanitize_snapshot_text(&name);
        entries.push(if is_dir {
            format!("{clean_name}/")
        } else {
            clean_name.clone()
        });
        if !is_dir {
            continue;
        }
        for (child, child_path, child_dir) in sorted_dir_entries(&path) {
            if entries.len() >= MAX_TREE_ENTRIES {
                break;
            }
            if skip(&child, &rel.join(&child), &child_path, child_dir) {
                continue;
            }
            let clean_child = sanitize_snapshot_text(&child);
            let slash = if child_dir { "/" } else { "" };
            entries.push(format!("{clean_name}/{clean_child}{slash}"));
        }
    }
    entries
}

pub fn build_turn0_snapshot(
    dir: &Path,
    root: Option<&Path>,
    protected_paths: &[ProtectedPathConfig],
    max_lines: usize,
) -> String {
    let cap = max_lines.clamp(5, 60);
    let base = root.unwrap_or(dir);
    let mut lines = vec!["[CHAIN-HOME TURN-0 SNAPSHOT]".to_owned()];
    if let Some(branch) = root.and_then(git_branch) {
        lines.push(format!("branch: {branch}"));
    }
    let hints = detect_verify_hints(base);
    if !hints.is_empty() {
        lines.push(format!("verify_hints: {}", hints.join(", ")));
    }
    if let Some(repo) = root {
        let status = git_short_status(repo, dir, protected_paths);
        if status.is_empty() {
            lines.push("status: clean".to_owned());
        } else {
            lines.push("status:".to_owned());
            lines.extend(status.into_iter().map(|entry| format!("  {entry}")));
        }
    }
    let files = depth2_listing(base, dir, root, protected_paths);
    if !files.is_empty() {
        lines.push("files:".to_owned());
        lines.extend(files.into_iter().map(|entry| format!("  {entry}")));
    }
    if lines.len() > cap {
        let omitted = lines.len().saturating_sub(cap - 1);
        lines.truncate(cap - 1);
        lines.push(format!("... (+{omitted} lines omitted)"));
    }
    lines.join("\n")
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
