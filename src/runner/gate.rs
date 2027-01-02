use super::{
    active::Run,
    attempts::WorkflowLoopConfig,
    attestation::{self, GateSource, VerificationAttestation, VerifyExecutionMode},
    guard::AttemptPolicy,
    process,
    tree::Tree,
};
use crate::{child_env::clean_with_credentials, ledger::now};
use regex::Regex;
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::LazyLock,
    time::{Duration, Instant},
};

struct GateTempDir(PathBuf);

impl GateTempDir {
    fn create() -> io::Result<Self> {
        let base = std::env::temp_dir();
        for _ in 0..8 {
            let dir = base.join(format!("chain-home-gate-{:016x}", rand::random::<u64>()));
            match crate::fs_util::create_private_dir(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to create isolated gate temp directory",
        ))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for GateTempDir {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.0) {
            if e.kind() != io::ErrorKind::NotFound {
                eprintln!("chain-home: gate temp cleanup failed: {e}");
            }
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct GateResult {
    pub passed: bool,
    pub exit_code: i32,
    pub timed_out: bool,
    pub duration_sec: f64,
    pub output_summary: String,
    pub zero_work_reason: Option<&'static str>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TestRunnerKind {
    Cargo,
    Pytest,
    Unittest,
    Swift,
    Go,
    Js,
    Gradle,
}

fn token_basename(tok: &str) -> &str {
    let stripped = tok.trim_matches(|c| matches!(c, '\'' | '"' | '`'));
    let base = stripped.rsplit(['/', '\\']).next().unwrap_or(stripped);
    let bytes = base.as_bytes();
    for ext in [b".exe".as_slice(), b".cmd".as_slice(), b".bat".as_slice()] {
        if bytes.len() > ext.len() && bytes[bytes.len() - ext.len()..].eq_ignore_ascii_case(ext) {
            return &base[..bytes.len() - ext.len()];
        }
    }
    base
}

fn detect_test_runners(cmd: &str) -> Vec<TestRunnerKind> {
    let mut found = Vec::new();
    use TestRunnerKind::*;
    for segment in cmd.split([';', '|', '&', '\n']) {
        let tokens: Vec<String> = segment
            .split_whitespace()
            .map(|t| {
                t.trim_matches(|c| matches!(c, '\'' | '"'))
                    .to_ascii_lowercase()
            })
            .collect();
        for (idx, tok) in tokens.iter().enumerate() {
            let base = token_basename(tok);
            let rest = &tokens[idx + 1..];
            let has_test = rest.iter().any(|t| t == "test");
            let kind = match base {
                "cargo" if has_test => Cargo,
                "swift" if has_test => Swift,
                "go" if has_test => Go,
                "npm" | "pnpm" if has_test => Js,
                "gradlew" if has_test => Gradle,
                "pytest" => Pytest,
                "unittest" => Unittest,
                "jest" | "vitest" => Js,
                _ => continue,
            };
            if !found.contains(&kind) {
                found.push(kind);
            }
        }
    }
    found
}

fn sum_regex_counts(re: &Regex, text: &str) -> usize {
    re.captures_iter(text)
        .filter_map(|cap| cap.get(1)?.as_str().parse::<usize>().ok())
        .fold(0usize, usize::saturating_add)
}

fn count_matches(re: &LazyLock<Option<Regex>>, output: &str) -> usize {
    re.as_ref().map_or(0, |r| sum_regex_counts(r, output))
}

fn check_runner_zero_work(kind: TestRunnerKind, output: &str) -> Option<&'static str> {
    static CARGO_PASSED: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"\b(\d+)\s+passed;").ok());
    static ANY_PASSED: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"(?i)\b(\d+)\s+passed\b").ok());
    static UNITTEST_RAN: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"\bRan\s+(\d+)\s+tests?\b").ok());
    static SWIFT_EXEC: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"\bExecuted\s+(\d+)\s+tests?\b").ok());
    static JS_ZERO_TOTAL: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"(?i)Tests:\s*0\s+total\b").ok());
    static GRADLE_ZERO_COMPLETED: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"(?i)\b0\s+tests?\s+completed\b").ok());

    match kind {
        TestRunnerKind::Cargo => {
            if count_matches(&CARGO_PASSED, output) == 0
                && (output.contains("running 0 tests") || output.contains("0 passed; 0 failed"))
            {
                return Some("cargo_test_zero_tests");
            }
        }
        TestRunnerKind::Pytest | TestRunnerKind::Unittest => {
            if count_matches(&ANY_PASSED, output) == 0 && count_matches(&UNITTEST_RAN, output) == 0
            {
                let lower = output.to_ascii_lowercase();
                if lower.contains("collected 0 items") || lower.contains("no tests ran") {
                    return Some("pytest_zero_tests");
                }
                if output.contains("Ran 0 tests") {
                    return Some("unittest_zero_tests");
                }
            }
        }
        TestRunnerKind::Swift => {
            if count_matches(&SWIFT_EXEC, output) == 0 && output.contains("Executed 0 tests") {
                return Some("swift_test_zero_tests");
            }
        }
        TestRunnerKind::Go => {
            let has_real_ok = output.lines().any(|line| {
                let t = line.trim();
                let is_ok_pkg = t.starts_with("ok")
                    && t.as_bytes().get(2).is_some_and(|b| b.is_ascii_whitespace());
                (is_ok_pkg && !t.contains("[no tests to run]")) || t.starts_with("--- PASS:")
            });
            if !has_real_ok
                && (output.contains("[no test files]") || output.contains("no tests to run"))
            {
                return Some("go_test_zero_tests");
            }
        }
        TestRunnerKind::Js | TestRunnerKind::Gradle => {
            let (pattern, reason) = if kind == TestRunnerKind::Js {
                (&JS_ZERO_TOTAL, "js_test_zero_tests")
            } else {
                (&GRADLE_ZERO_COMPLETED, "gradle_test_zero_tests")
            };
            let zero = pattern.as_ref().is_some_and(|r| r.is_match(output));
            if count_matches(&ANY_PASSED, output) == 0
                && (zero || output.to_ascii_lowercase().contains("no tests found"))
            {
                return Some(reason);
            }
        }
    }
    None
}

pub(crate) fn detect_zero_work_output(cmd: &str, output: &str) -> Option<&'static str> {
    for kind in detect_test_runners(cmd) {
        if let Some(reason) = check_runner_zero_work(kind, output) {
            return Some(reason);
        }
    }
    None
}

fn char_to_byte(text: &str, char_index: usize) -> usize {
    text.char_indices()
        .nth(char_index)
        .map_or(text.len(), |(byte_idx, _)| byte_idx)
}

pub fn truncate_head_tail(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let total_chars = text.chars().count();
    if total_chars <= max_chars {
        return text.to_owned();
    }
    let total_lines = text.lines().count().max(1);
    let max_marker = format!("\n... [truncated {total_chars} chars / {total_lines} lines] ...\n")
        .chars()
        .count();
    if max_chars <= max_marker + 6 {
        if max_chars <= 3 {
            return text.chars().take(max_chars).collect();
        }
        let rem = max_chars - 3;
        let head_len = rem / 3;
        let tail_len = rem - head_len;
        let head_end = char_to_byte(text, head_len);
        let tail_start = char_to_byte(text, total_chars.saturating_sub(tail_len));
        return format!("{}...{}", &text[..head_end], &text[tail_start..]);
    }
    let remaining = max_chars - max_marker;
    let head_budget = remaining / 3;
    let tail_budget = remaining - head_budget;

    let mut head_end = char_to_byte(text, head_budget);
    let head_slice = &text[..head_end];
    if let Some(nl) = head_slice.rfind('\n') {
        if head_slice[..nl].chars().count() >= head_budget / 2 {
            head_end = nl;
        }
    }

    let mut tail_start = char_to_byte(text, total_chars.saturating_sub(tail_budget));
    let tail_slice = &text[tail_start..];
    if let Some(nl) = tail_slice.find('\n') {
        if tail_slice[..nl].chars().count() <= tail_budget / 2 && tail_start + nl + 1 < text.len() {
            tail_start += nl + 1;
        }
    }
    if tail_start < head_end {
        tail_start = head_end;
    }

    let omitted = &text[head_end..tail_start];
    let dropped_chars = omitted.chars().count();
    let dropped_lines = omitted
        .lines()
        .count()
        .max(usize::from(!omitted.is_empty()));
    let marker = format!("\n... [truncated {dropped_chars} chars / {dropped_lines} lines] ...\n");
    format!("{}{marker}{}", &text[..head_end], &text[tail_start..])
}

fn build_gate_command(cmd: &str) -> Command {
    #[cfg(unix)]
    {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", cmd]);
        c
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut c = Command::new("cmd");
        c.args(["/D", "/S", "/C"]).raw_arg(format!("\"{cmd}\""));
        c
    }
}

#[cfg(all(test, unix))]
pub(crate) fn run_gate(
    dir: &Path,
    cmd: &str,
    timeout: Duration,
    max_chars: usize,
) -> io::Result<GateResult> {
    run_gate_sandboxed(dir, cmd, timeout, max_chars, None)
}

pub(crate) fn run_gate_sandboxed(
    dir: &Path,
    cmd: &str,
    timeout: Duration,
    max_chars: usize,
    sandbox: Option<(&crate::sandbox::SandboxSpec, crate::policy::SandboxMode)>,
) -> io::Result<GateResult> {
    let started = Instant::now();
    let gate_tmp = GateTempDir::create()?;
    let wrapped = match sandbox {
        Some((spec, mode)) if mode != crate::policy::SandboxMode::Off => {
            let mut effective = spec.clone();
            if effective.temp_dir.is_none() {
                effective.temp_dir = Some(gate_tmp.path().to_owned());
            }
            #[cfg(unix)]
            let (prog, argv) = (Path::new("/bin/sh"), vec!["-c".to_owned(), cmd.to_owned()]);
            #[cfg(not(unix))]
            let (prog, argv) = (
                Path::new("cmd"),
                vec![
                    "/D".to_owned(),
                    "/S".to_owned(),
                    "/C".to_owned(),
                    cmd.to_owned(),
                ],
            );
            Some(crate::sandbox::wrap_command(prog, &argv, mode, &effective)?)
        }
        _ => None,
    };
    let mut command = match wrapped.as_ref().filter(|w| w.active) {
        Some(w) => {
            let mut c = Command::new(&w.program);
            c.args(&w.args);
            c
        }
        None => build_gate_command(cmd),
    };
    command
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    clean_with_credentials(&mut command, &[], &[]);
    let tmp_target = match wrapped.as_ref().filter(|w| w.active) {
        Some(w) if w.backend == "linux_bwrap" => Path::new("/tmp"),
        _ => gate_tmp.path(),
    };
    command
        .env("TMPDIR", tmp_target)
        .env("TEMP", tmp_target)
        .env("TMP", tmp_target);
    if let Some(w) = wrapped.as_ref() {
        for (k, v) in &w.env_overrides {
            command.env(k, v);
        }
    }
    process::process_group(&mut command);
    let mut child = command.spawn()?;
    let collected = process::collect_output_with_idle(&mut child, None, Some(timeout), None, None)?;
    drop(wrapped);
    let stdout = String::from_utf8_lossy(&collected.stdout);
    let stderr = String::from_utf8_lossy(&collected.stderr);
    let mut combined = stdout.into_owned();
    if !stderr.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&stderr);
    }
    let redact = process::redactor(process::env_secrets());
    let redacted = redact(combined);
    let output_summary = truncate_head_tail(&redacted, max_chars);
    let exit_code = collected.code;
    let timed_out = collected.timed_out;
    let zero_work_reason = if !timed_out && exit_code == 0 {
        detect_zero_work_output(cmd, &redacted)
    } else {
        None
    };
    Ok(GateResult {
        passed: !timed_out && exit_code == 0,
        exit_code,
        timed_out,
        duration_sec: started.elapsed().as_secs_f64(),
        output_summary,
        zero_work_reason,
    })
}

fn persist_attestation(
    cfg: &WorkflowLoopConfig<'_>,
    state_dir: &Path,
    att: &VerificationAttestation,
) -> io::Result<VerificationAttestation> {
    match attestation::save_signed_attestation(state_dir, &crate::receipt::default_key_path(), att)
    {
        Ok(signed) => Ok(signed),
        Err(e) if cfg.ctx.cfg.policy.require_signed_receipts => Err(e),
        Err(e) => {
            eprintln!("chain-home: warning: attestation signing failed ({e}); saving unsigned");
            attestation::save_attestation(state_dir, att)?;
            Ok(att.clone())
        }
    }
}

fn log_and_record_attestation(run: &Run, att: &VerificationAttestation) {
    let status = if !att.valid {
        "INVALID"
    } else if att.official {
        "OFFICIAL"
    } else {
        "ADVISORY"
    };
    let tree_short: String = att.tree_hash.chars().take(12).collect();
    eprintln!(
        "[ORCH-ATTESTATION] status={status} tree={tree_short} test_files_changed={} mode={}",
        att.test_files_changed,
        att.execution_mode.as_str()
    );
    let mut active = run.lock();
    active.worker.attestation_official = Some(att.official);
    active.worker.test_files_changed = att.test_files_changed;
}

pub(super) fn flush_deferred_attestation(
    cfg: &WorkflowLoopConfig<'_>,
    state_dir: &Path,
    run: &Run,
) -> io::Result<()> {
    if cfg.has_tx {
        return Ok(());
    }
    let Some(slot) = &cfg.defer_attestation else {
        return Ok(());
    };
    let pending = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(att) = pending {
        let saved = persist_attestation(cfg, state_dir, &att)?;
        log_and_record_attestation(run, &saved);
    }
    Ok(())
}

fn save_or_defer_attestation(
    cfg: &WorkflowLoopConfig<'_>,
    state_dir: &Path,
    att: VerificationAttestation,
) -> io::Result<(VerificationAttestation, bool)> {
    if let Some(slot) = &cfg.defer_attestation {
        *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(att.clone());
        return Ok((att, true));
    }
    Ok((persist_attestation(cfg, state_dir, &att)?, false))
}

pub(super) fn run_gate_with_attestation(
    cfg: &WorkflowLoopConfig<'_>,
    state_dir: &Path,
    run: &Run,
    policy: &AttemptPolicy<'_>,
    gate_cmd: &str,
    timeout: Duration,
    max_chars: usize,
) -> io::Result<(GateResult, bool)> {
    use crate::policy::SandboxMode;
    let mode = cfg.preflight_sandbox.map_or(SandboxMode::Off, |(_, m)| m);
    let mode = if cfg.ctx.untrusted && mode == SandboxMode::Off {
        SandboxMode::Auto
    } else {
        mode
    };
    let run_with_sandbox = |dir: &Path, root: Option<&Path>| {
        let spec = (mode != SandboxMode::Off).then(|| {
            super::tx_flow::build_gate_sandbox_spec(cfg.ctx, state_dir, dir, root, None, mode)
        });
        let sandbox = spec.as_ref().map(|s| (s, mode));
        let mut result = run_gate_sandboxed(dir, gate_cmd, timeout, max_chars, sandbox)?;
        result.passed &= cfg.allow_zero_work || result.zero_work_reason.is_none();
        Ok::<_, io::Error>(result)
    };
    let Some(root) = policy.root else {
        return Ok((run_with_sandbox(policy.dir, None)?, false));
    };
    let source = cfg.gate_source.unwrap_or(GateSource::CliAdvisory);
    let execution_mode = if cfg.clean_verify {
        VerifyExecutionMode::CleanCheckout
    } else {
        VerifyExecutionMode::InPlace
    };
    let (before_fp, result) = if cfg.clean_verify {
        let (checkout, fp) = attestation::prepare_clean_checkout(root)?;
        let run_dir = policy
            .dir
            .strip_prefix(root)
            .ok()
            .map(|rel| checkout.path().join(rel))
            .filter(|p| p.is_dir())
            .unwrap_or_else(|| checkout.path().to_path_buf());
        let res = run_with_sandbox(&run_dir, Some(checkout.path()))?;
        (fp, res)
    } else {
        let fp = attestation::capture_tree_fingerprint(root)?;
        let res = run_with_sandbox(policy.dir, Some(root))?;
        (fp, res)
    };
    let after_fp = attestation::capture_tree_fingerprint(root)?;
    let dirty_during_verify = before_fp != after_fp;
    let valid = result.passed && !dirty_during_verify;
    let official = source == GateSource::TrustedVerifyCmd && valid;
    let before = policy
        .before
        .ok_or_else(|| io::Error::other("missing pre-run tree"))?;
    let changed_files = Tree::read(root)?.changed_files(root, before)?;
    let test_files_changed = attestation::any_test_files_changed(&changed_files);
    let (att, deferred) = save_or_defer_attestation(
        cfg,
        state_dir,
        VerificationAttestation {
            run_id: run.id(),
            timestamp: now(),
            repo_hash: attestation::repo_hash(cfg.ctx.root.as_deref().unwrap_or(root)),
            source,
            official,
            valid,
            dirty_during_verify,
            execution_mode,
            tree_hash: after_fp.tree_hash,
            exclude_hash: after_fp.exclude_hash,
            cmd_hash: attestation::compute_cmd_hash(
                source,
                gate_cmd,
                cfg.ctx.verify_cmd.as_deref(),
            ),
            exit_code: result.exit_code,
            timed_out: result.timed_out,
            test_files_changed,
            receipt_sig: None,
            receipt_key_id: None,
        },
    )?;
    if !deferred || cfg.has_tx {
        log_and_record_attestation(run, &att);
    }
    Ok((result, dirty_during_verify))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::test_support::TempDir;

    #[test]
    fn truncate_head_tail_handles_short_ascii_korean_and_tiny_bounds() {
        assert_eq!(truncate_head_tail("short", 10), "short");
        assert_eq!(truncate_head_tail("anything", 0), "");
        assert_eq!(truncate_head_tail("abcdef", 3), "abc");
        let tiny = truncate_head_tail("한글데이터가아주깁니다끝부분", 10);
        assert!(tiny.chars().count() <= 10, "{tiny}");

        let mut lines = Vec::new();
        for i in 0..100 {
            lines.push(format!("line-{i:03} 한글로그내용"));
        }
        let body = lines.join("\n");
        let out = truncate_head_tail(&body, 300);
        assert!(out.chars().count() <= 300, "len={}", out.chars().count());
        assert!(out.contains("... [truncated "));
        assert!(out.starts_with("line-000"));
        assert!(out.ends_with("line-099 한글로그내용"));
        let marker_pos = out.find("... [truncated ").unwrap();
        let head_chars = out[..marker_pos].chars().count();
        let tail_start = out.find("] ...\n").unwrap() + 6;
        let tail_chars = out[tail_start..].chars().count();
        assert!(
            tail_chars > head_chars,
            "head={head_chars} tail={tail_chars}"
        );
    }

    #[test]
    fn truncate_head_tail_handles_exact_boundary_emoji_crlf_and_single_line() {
        assert_eq!(truncate_head_tail("exact5", 6), "exact5");
        let emoji = "🚀🔥✅".repeat(80);
        let emoji_out = truncate_head_tail(&emoji, 90);
        assert!(emoji_out.chars().count() <= 90, "{emoji_out}");
        assert!(emoji_out.contains("... [truncated "));

        let crlf = (0..60)
            .map(|i| format!("row-{i:02} payload"))
            .collect::<Vec<_>>()
            .join("\r\n");
        let crlf_out = truncate_head_tail(&crlf, 220);
        assert!(crlf_out.chars().count() <= 220, "{crlf_out}");
        assert!(crlf_out.starts_with("row-00"));
        assert!(crlf_out.ends_with("row-59 payload"));

        let single = "a".repeat(500);
        let single_out = truncate_head_tail(&single, 120);
        assert!(single_out.chars().count() <= 120, "{single_out}");
        assert!(single_out.contains("... [truncated "));
    }

    #[cfg(unix)]
    #[test]
    fn run_gate_handles_pass_fail_timeout_and_redaction() {
        let dir = TempDir::new();
        for (cmd, code, output) in [
            ("printf 'all green\n'", 0, "all green"),
            ("printf 'failing test\n' >&2; exit 3", 3, "failing test"),
            ("sleep 5", 124, ""),
        ] {
            let timeout = Duration::from_millis(if code == 124 { 200 } else { 5000 });
            let result = run_gate(&dir.0, cmd, timeout, 500).unwrap();
            assert_eq!(result.passed, code == 0);
            assert_eq!(result.timed_out, code == 124);
            assert_eq!(result.exit_code, code);
            assert!(result.output_summary.contains(output));
        }
        let redact = process::redactor(vec!["sk-super-secret-token-999".into()]);
        assert_eq!(
            redact("leaked sk-super-secret-token-999 here".into()),
            "leaked [REDACTED] here"
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_gate_isolates_private_tmpdir_scrubs_credentials_and_cleans_up() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = GateTempDir::create().unwrap();
        let tmp_path = tmp.path().to_path_buf();
        let mode = fs::metadata(&tmp_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        drop(tmp);
        assert!(!tmp_path.exists());

        let dir = TempDir::new();
        let parent_tmpdir = std::env::var("TMPDIR").unwrap_or_default();
        let res = run_gate(
            &dir.0,
            "printf '%s\\n' \"$TMPDIR\"; test \"$TEMP\" = \"$TMPDIR\" && test \"$TMP\" = \"$TMPDIR\" && touch \"$TMPDIR/probe.tmp\" && test -n \"$PATH\" && test -z \"${OPENAI_API_KEY:-}\" && test -z \"${ANTHROPIC_API_KEY:-}\"",
            Duration::from_secs(5),
            500,
        )
        .unwrap();
        assert!(res.passed, "gate failed: {}", res.output_summary);
        let gate_tmpdir = res.output_summary.lines().next().unwrap_or("").trim();
        assert!(
            gate_tmpdir.contains("chain-home-gate-"),
            "expected isolated TMPDIR, got: {gate_tmpdir}"
        );
        assert_ne!(gate_tmpdir, parent_tmpdir);
        assert!(
            !Path::new(gate_tmpdir).exists(),
            "isolated gate TMPDIR was not cleaned up: {gate_tmpdir}"
        );
    }

    #[test]
    fn zero_work_by_runner_and_platform() {
        let cargo_multi = "running 500 tests\ntest result: ok. 500 passed; 0 failed;\n\n   Doc-tests app\nrunning 0 tests\ntest result: ok. 0 passed; 0 failed;\n";
        let cargo = Some("cargo_test_zero_tests");
        let pytest = Some("pytest_zero_tests");
        let unittest = Some("unittest_zero_tests");
        let swift = Some("swift_test_zero_tests");
        let go = Some("go_test_zero_tests");
        let js = Some("js_test_zero_tests");
        let gradle = Some("gradle_test_zero_tests");
        for (cmd, output, reason) in [
            ("cargo test --lib", "running 0 tests\n\ntest result: ok. 0 passed; 0 failed;", cargo),
            ("cargo test", cargo_multi, None),
            ("echo ok", "running 0 tests\n0 passed; 0 failed", None),
            ("pytest -q", "collected 0 items\nno tests ran in 0.01s", pytest),
            ("pytest -q", "3 passed in 0.12s\ncollected 0 items", None),
            ("python3 -m unittest", "Ran 0 tests in 0.000s\n\nOK", unittest),
            ("swift test", "Executed 0 tests, with 0 failures", swift),
            ("swift test", "Executed 4 tests, with 0 failures", None),
            ("go test ./...", "?   pkg/a   [no test files]\n", go),
            ("go test -v -run DoesNotMatch ./...", "testing: warning: no tests to run\nPASS\nok  \texample.com/zw\t0.356s [no tests to run]\n", go),
            ("go test ./...", "ok  \texample.com/zw/a\t0.284s\n?   \texample.com/zw/b\t[no test files]\n", None),
            ("npx jest", "No tests found, exiting with code 0", js),
            ("pnpm test", "Tests: 0 total\n", js),
            ("./gradlew test", "0 tests completed", gradle),
            ("./gradlew test", "10 tests completed", None),
            ("./gradlew test", "20 tests completed", None),
            ("./gradlew test", "100 tests completed", None),
            ("gradlew.bat test", "0 tests completed", gradle),
            ("gradlew.bat test", "10 tests completed", None),
            ("cargo.exe test --lib", "running 0 tests\n\ntest result: ok. 0 passed; 0 failed;", cargo),
            ("go.exe test ./...", "?   pkg/a   [no test files]\n", go),
            ("C:\\Tools\\PYTEST.EXE -q", "collected 0 items", pytest),
            ("npm.cmd test", "Tests: 0 total\n", js),
            ("pnpm.cmd test", "Tests: 0 total\n", js),
        ] {
            assert_eq!(detect_zero_work_output(cmd, output), reason, "{cmd} {output}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn run_gate_sandboxed_blocks_outside_and_dot_git_writes() {
        if !crate::sandbox::detect_sandbox_support().is_supported() {
            return;
        }
        let tmp = TempDir::new();
        let run_dir = tmp.0.join("repo");
        let git_dir = run_dir.join(".git");
        let outside = tmp.0.join("outside");
        let state = tmp.0.join("state");
        for d in [&run_dir, &git_dir, &outside, &state] {
            fs::create_dir_all(d).unwrap();
        }
        let home = crate::paths::home_dir();
        let mut caps = crate::policy::resolve_capabilities(
            &crate::policy::PolicyConfig::default(),
            None,
            "write",
            false,
        );
        caps.capabilities.fs_write = true;
        caps.capabilities.network = false;
        caps.capabilities.allow_loopback = false;
        use crate::{policy::SandboxMode, runner::tx_flow::base_spec, sandbox};
        let mut spec = base_spec(&run_dir, None, &state, &home, caps);
        spec.deny_write_paths.push(git_dir.clone());
        spec.deny_read_paths =
            sandbox::default_deny_read_paths(&home, &state, &run_dir, None, None);
        spec.home_read_allows =
            sandbox::default_home_read_allows(&home, &run_dir, Some(&run_dir), None, None);
        spec.receipt_key_path = state.join("receipt.key");
        for mode in [SandboxMode::Auto, SandboxMode::Enforce] {
            let timeout = Duration::from_secs(5);
            let run = |cmd: &str| {
                run_gate_sandboxed(&run_dir, cmd, timeout, 500, Some((&spec, mode))).unwrap()
            };
            let ok = run(r#"echo ok > inside.txt && touch "$TMPDIR/scratch.tmp""#);
            assert!(ok.passed, "{}", ok.output_summary);
            for path in [outside.join("escaped.txt"), git_dir.join("pwned")] {
                let result = run(&format!("echo bad > '{}'", path.display()));
                assert!(!result.passed && !path.exists(), "{mode:?} {path:?}");
            }
        }
    }
}
