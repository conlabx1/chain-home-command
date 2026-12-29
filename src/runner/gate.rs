use super::{
    active::Run,
    attempts::WorkflowLoopConfig,
    attestation::{self, GateSource, VerificationAttestation, VerifyExecutionMode},
    guard::AttemptPolicy,
    process,
    tree::Tree,
};
use crate::{child_env::clean_with_credentials, ledger::now};
use std::{
    io,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[derive(Clone, Debug)]
pub(crate) struct GateResult {
    pub passed: bool,
    pub exit_code: i32,
    pub timed_out: bool,
    pub duration_sec: f64,
    pub output_summary: String,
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

pub(crate) fn run_gate(
    dir: &Path,
    cmd: &str,
    timeout: Duration,
    max_chars: usize,
) -> io::Result<GateResult> {
    let started = Instant::now();
    let mut command = build_gate_command(cmd);
    command
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    clean_with_credentials(&mut command, &[], &[]);
    process::process_group(&mut command);
    let mut child = command.spawn()?;
    let collected = process::collect_output_with_idle(&mut child, None, Some(timeout), None, None)?;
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
    Ok(GateResult {
        passed: !timed_out && exit_code == 0,
        exit_code,
        timed_out,
        duration_sec: started.elapsed().as_secs_f64(),
        output_summary,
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
    let Some(root) = policy.root else {
        return Ok((run_gate(policy.dir, gate_cmd, timeout, max_chars)?, false));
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
        let res = run_gate(&run_dir, gate_cmd, timeout, max_chars)?;
        (fp, res)
    } else {
        let fp = attestation::capture_tree_fingerprint(root)?;
        let res = run_gate(policy.dir, gate_cmd, timeout, max_chars)?;
        (fp, res)
    };
    let after_fp = attestation::capture_tree_fingerprint(root)?;
    let dirty_during_verify = before_fp != after_fp;
    let valid = !dirty_during_verify && !result.timed_out && result.exit_code == 0;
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
        let ok = run_gate(&dir.0, "printf 'all green\n'", Duration::from_secs(5), 500).unwrap();
        assert!(ok.passed && ok.exit_code == 0 && !ok.timed_out);
        assert!(ok.output_summary.contains("all green"));

        let fail = run_gate(
            &dir.0,
            "printf 'failing test\n' >&2; exit 3",
            Duration::from_secs(5),
            500,
        )
        .unwrap();
        assert!(!fail.passed && fail.exit_code == 3 && !fail.timed_out);
        assert!(fail.output_summary.contains("failing test"));

        let timed = run_gate(&dir.0, "sleep 5", Duration::from_millis(200), 500).unwrap();
        assert!(!timed.passed && timed.timed_out && timed.exit_code == 124);

        let redact = process::redactor(vec!["sk-super-secret-token-999".into()]);
        assert_eq!(
            redact("leaked sk-super-secret-token-999 here".into()),
            "leaked [REDACTED] here"
        );
    }
}
