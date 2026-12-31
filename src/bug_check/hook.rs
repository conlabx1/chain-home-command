use super::{BugCheckOptions, BugFinding, Severity};
use crate::{
    classifier::classify_path,
    config::ChainHomeConfig,
    deletion_watch::WatchContext,
    ledger::{append_event, atomic_json, now, with_lock, LedgerEvent, WorkerRunSummary},
    paths::{find_git_root, strip_verbatim_prefix},
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
    sync::LazyLock,
    time::UNIX_EPOCH,
};

const MAX_STATE_FILES: usize = 200;
const MAX_STOP_FINDINGS: usize = 8;
const MAX_CLAUSE_CHARS: usize = 120;
const MAX_WORKER_SUMMARY_CHARS: usize = 3000;

static NEG_KO_1: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?:남은|미수정|미해결|보류|건너뛴).{0,14}(?:0\s*건|0\s*개|없음|없습니다|없어요|없이)",
    )
    .ok()
});
static NEG_KO_2: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?:모두|전부|전체|다)\s*(?:수정|해결|고쳤|고침|처리)").ok());
static NEG_EN_1: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:0|no|zero|none)\s+(?:remaining|unfixed|unresolved|deferred|skipped)\b")
        .ok()
});
static NEG_EN_2: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:all|every)\b.{0,20}\b(?:fixed|resolved)\b").ok());

static STRONG_KO_1: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"일부만\s*(?:수정|고쳤|고침|반영|해결|처리)").ok());
static STRONG_KO_2: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?:발견된|찾은|감지된|확인된)?\s*(?:버그|결함|이슈|오류|문제).{0,24}(?:중\s*\d+\s*(?:건|개)만\s*(?:수정|고쳤|해결)|(?:추후|나중에|다음에|별도로|후속(?:으로|\s*작업으로)?)\s*(?:수정|고치|해결|처리|남겨|남김|보류)|(?:수정|고치)지\s*않았|건너뛰|보류했|남겨\s*두|남겨두)",
    )
    .ok()
});
static STRONG_KO_3: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?:남은|미수정|미해결|남겨둔)\s*(?:버그|결함|이슈|오류|항목)(?:\s*\d+\s*(?:건|개))?.{0,24}(?:추후|나중에|후속|보류|남겨|남김|미수정|유지|두고|않았)",
    )
    .ok()
});
static STRONG_KO_4: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?:우선|먼저)\s*(?:치명적|핵심|주요|P0|일부).{0,16}만\s*(?:수정|고쳤|해결)").ok()
});
static STRONG_EN_1: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:fixed|resolved)\s+\d+\s*(?:of|out\s+of|/)\s*\d+\s+(?:bugs?|issues?|defects?|findings?)\b",
    )
    .ok()
});
static STRONG_EN_2: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:partially\s+fixed|left\s+(?:\d+\s+)?(?:bugs?|issues?|defects?|findings?)?\s*unfixed|deferred\s+(?:fixing\s+)?(?:the\s+)?(?:remaining\s+)?(?:bugs?|issues?|fixes?)|skipped\s+fixing|not\s+yet\s+fixed|leave\s+(?:the\s+)?remaining\s+(?:bugs?|issues?)\s+for\s+(?:later|follow-?up))\b",
    )
    .ok()
});

static DIRTY_KO: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?:남은|미수정|미해결)\s*(?:버그|결함|오류)\s*[1-9]\d*\s*(?:건|개)").ok()
});
static DIRTY_EN: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[1-9]\d*\s+(?:remaining|unfixed|unresolved)\s+(?:bugs?|issues?|defects?)\b")
        .ok()
});

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct StopGateState {
    retries: u8,
    updated_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerBugGateResult {
    pub passed: bool,
    pub findings_count: usize,
    pub deferred_claim: Option<String>,
    pub summary: String,
    pub note: String,
}

fn matches_any(patterns: &[&LazyLock<Option<Regex>>], text: &str) -> bool {
    patterns
        .iter()
        .any(|re| re.as_ref().is_some_and(|r| r.is_match(text)))
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_owned()
    } else {
        text.chars().take(max_chars).collect()
    }
}

pub fn is_active_for_host(cfg: &ChainHomeConfig, host: &str) -> bool {
    if !cfg.bug_fix_gate.enabled {
        return false;
    }
    cfg.bug_fix_gate.hosts.is_empty()
        || cfg
            .bug_fix_gate
            .hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(host))
}

pub fn evaluate_filtered_diff(
    repo: &Path,
    base: Option<&str>,
    cached: bool,
    min_severity: Severity,
    exclude_rules: &[String],
) -> io::Result<Vec<BugFinding>> {
    let report = super::evaluate(
        repo,
        &BugCheckOptions {
            full: false,
            base,
            cached,
            tools: false,
            min_severity,
            ..Default::default()
        },
    )?;
    let excluded: Vec<String> = exclude_rules
        .iter()
        .map(|r| r.trim().to_ascii_lowercase())
        .filter(|r| !r.is_empty())
        .collect();
    let mut findings = report.findings;
    if !excluded.is_empty() {
        findings.retain(|f| !excluded.iter().any(|ex| f.rule_id.eq_ignore_ascii_case(ex)));
    }
    Ok(findings)
}

fn fence_prefix(trimmed: &str) -> Option<(char, usize)> {
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|&c| c == first).count();
    (count >= 3).then_some((first, count))
}

fn strip_inline_code(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            let tick_len = i - start;
            let mut j = i;
            let mut closed = None;
            while j < bytes.len() {
                if bytes[j] == b'`' {
                    let close_start = j;
                    while j < bytes.len() && bytes[j] == b'`' {
                        j += 1;
                    }
                    if j - close_start == tick_len {
                        closed = Some(j);
                        break;
                    }
                } else {
                    j += 1;
                }
            }
            if let Some(end) = closed {
                out.push(' ');
                i = end;
            } else if let Some(ticks) = line.get(start..i) {
                out.push_str(ticks);
            }
        } else if let Some(ch) = line[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn strip_code_and_quotes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut active_fence: Option<(char, usize)> = None;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if let Some((fch, flen)) = active_fence {
            if let Some((ch, len)) = fence_prefix(trimmed) {
                if ch == fch && len >= flen && trimmed[len..].trim().is_empty() {
                    active_fence = None;
                }
            }
            continue;
        }
        if let Some(fence) = fence_prefix(trimmed) {
            active_fence = Some(fence);
            continue;
        }
        if trimmed.starts_with('>') {
            continue;
        }
        out.push_str(&strip_inline_code(line));
        out.push('\n');
    }
    out
}

fn split_clauses(text: &str) -> Vec<&str> {
    let mut clauses = Vec::new();
    for line in text.lines() {
        let mut start = 0;
        let bytes = line.as_bytes();
        let mut i = 0;
        while i + 1 < bytes.len() {
            if matches!(bytes[i], b'.' | b'!' | b'?') && bytes[i + 1] == b' ' {
                let piece = line[start..=i].trim();
                if !piece.is_empty() {
                    clauses.push(piece);
                }
                i += 2;
                start = i;
                continue;
            }
            i += 1;
        }
        let tail = line[start..].trim();
        if !tail.is_empty() {
            clauses.push(tail);
        }
    }
    clauses
}

pub fn detect_deferred_bug_claim(text: &str, dirty: bool) -> Option<String> {
    let stripped = strip_code_and_quotes(text);
    let negations = [&NEG_KO_1, &NEG_KO_2, &NEG_EN_1, &NEG_EN_2];
    let strong = [
        &STRONG_KO_1,
        &STRONG_KO_2,
        &STRONG_KO_3,
        &STRONG_KO_4,
        &STRONG_EN_1,
        &STRONG_EN_2,
    ];
    let dirty_only = [&DIRTY_KO, &DIRTY_EN];

    for clause in split_clauses(&stripped) {
        if matches_any(&strong, clause) {
            return Some(truncate_chars(clause, MAX_CLAUSE_CHARS));
        }
        if dirty && !matches_any(&negations, clause) && matches_any(&dirty_only, clause) {
            return Some(truncate_chars(clause, MAX_CLAUSE_CHARS));
        }
    }
    None
}

fn has_dirty_changes(repo: &Path) -> io::Result<bool> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "status",
            "--porcelain=v1",
            "--untracked-files=normal",
        ])
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other("git status failed in bug_fix_gate"));
    }
    Ok(!out.stdout.trim_ascii().is_empty())
}

fn gate_state_paths(
    state_dir: &Path,
    session_id: &str,
    repo: &Path,
) -> (PathBuf, PathBuf, PathBuf) {
    let canonical =
        strip_verbatim_prefix(fs::canonicalize(repo).unwrap_or_else(|_| repo.to_owned()));
    let sid = if session_id.is_empty() {
        "anon"
    } else {
        session_id
    };
    let mut hasher = Sha256::new();
    hasher.update(sid.as_bytes());
    hasher.update(b"\0");
    hasher.update(canonical.to_string_lossy().as_bytes());
    let hex = format!("{:x}", hasher.finalize());
    let key = hex.get(..24).unwrap_or(&hex);
    let gate_dir = state_dir.join("bug-fix-gate");
    let lock = state_dir.join("bug-fix-gate.lock");
    let state_file = gate_dir.join(format!("{key}.json"));
    (gate_dir, lock, state_file)
}

fn load_state(path: &Path) -> io::Result<StopGateState> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| {
            eprintln!(
                "chain-home: corrupt bug_fix_gate state at {}: {e}",
                path.display()
            );
            io::Error::new(io::ErrorKind::InvalidData, "corrupt bug_fix_gate state")
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(StopGateState::default()),
        Err(e) => Err(e),
    }
}

fn prune_gate_states(dir: &Path) -> io::Result<()> {
    let read = match fs::read_dir(dir) {
        Ok(read) => read,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let mut entries = Vec::new();
    for entry in read {
        let entry = entry?;
        let path = entry.path();
        if path.extension().is_none_or(|ext| ext != "json") || !entry.file_type()?.is_file() {
            continue;
        }
        let modified = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(UNIX_EPOCH);
        entries.push((modified, path));
    }
    if entries.len() <= MAX_STATE_FILES {
        return Ok(());
    }
    entries.sort_unstable();
    let excess = entries.len().saturating_sub(MAX_STATE_FILES);
    for (_, path) in entries.into_iter().take(excess) {
        if let Err(e) = fs::remove_file(path) {
            if e.kind() != io::ErrorKind::NotFound {
                return Err(e);
            }
        }
    }
    Ok(())
}

fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
}

fn reset_retry_if_present(state_dir: &Path, session_id: &str, repo: &Path) -> io::Result<()> {
    let (_, lock, state_file) = gate_state_paths(state_dir, session_id, repo);
    if !is_regular_non_symlink(&state_file) {
        return Ok(());
    }
    fs::create_dir_all(state_dir)?;
    with_lock(&lock, || {
        if !is_regular_non_symlink(&state_file) {
            return Ok(());
        }
        let state = StopGateState {
            retries: 0,
            updated_at: now(),
        };
        atomic_json(&state_file, &state)
    })
}

fn advance_retry_state(
    state_dir: &Path,
    session_id: &str,
    repo: &Path,
    max_retries: u8,
) -> io::Result<Option<u8>> {
    let (gate_dir, lock, state_file) = gate_state_paths(state_dir, session_id, repo);
    fs::create_dir_all(&gate_dir)?;
    with_lock(&lock, || {
        let mut state = load_state(&state_file)?;
        if state.retries >= max_retries {
            state.retries = 0;
            state.updated_at = now();
            atomic_json(&state_file, &state)?;
            prune_gate_states(&gate_dir)?;
            return Ok(None);
        }
        state.retries = state.retries.saturating_add(1);
        state.updated_at = now();
        atomic_json(&state_file, &state)?;
        prune_gate_states(&gate_dir)?;
        Ok(Some(state.retries))
    })
}

fn format_findings_lines(findings: &[BugFinding], max_items: usize) -> Vec<String> {
    let mut lines: Vec<String> = findings
        .iter()
        .take(max_items)
        .map(|f| {
            format!(
                "{}:{} [{} {}] {}",
                f.file,
                f.line,
                f.severity.as_str(),
                f.rule_id,
                f.title_ko
            )
        })
        .collect();
    if findings.len() > max_items {
        lines.push(format!("... 외 {}건", findings.len() - max_items));
    }
    lines
}

fn format_stop_reason(
    findings: &[BugFinding],
    deferred: Option<&str>,
    retry: u8,
    max_retries: u8,
) -> String {
    let mut lines = Vec::new();
    if !findings.is_empty() {
        lines.push(format!(
            "미수정 버그 패턴 {}건이 남아 있습니다:",
            findings.len()
        ));
        lines.extend(format_findings_lines(findings, MAX_STOP_FINDINGS));
    }
    if let Some(claim) = deferred {
        lines.push(format!("미완료 버그 언급 감지: {claim}"));
    }
    lines.push(format!(
        "발견된 버그를 일부만 남기지 말고 모두 수정하고 검증한 뒤 종료하세요 ({retry}/{max_retries})."
    ));
    lines.join("\n")
}

fn is_plan_mode(payload: &Value) -> bool {
    ["permission_mode", "permissionMode"]
        .iter()
        .filter_map(|k| payload.get(k).and_then(Value::as_str))
        .any(|mode| mode.trim().eq_ignore_ascii_case("plan"))
}

pub fn on_stop(ctx: &WatchContext<'_>, payload: &Value) -> io::Result<Option<String>> {
    if !is_active_for_host(ctx.cfg, ctx.host) || is_plan_mode(payload) {
        return Ok(None);
    }
    let text = crate::hooks::response_text(payload)?;
    if text.trim() == "NO_REPLY" {
        return Ok(None);
    }
    if classify_path(&ctx.base.to_string_lossy(), None, ctx.cfg, false).exempt {
        return Ok(None);
    }
    let Some(repo) = find_git_root(ctx.base) else {
        return Ok(None);
    };
    let dirty = has_dirty_changes(&repo)?;
    let findings = if dirty {
        if let Some(min_sev) = ctx.cfg.bug_fix_gate.fail_on.threshold() {
            evaluate_filtered_diff(
                &repo,
                None,
                false,
                min_sev,
                &ctx.cfg.bug_fix_gate.exclude_rules,
            )?
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    let deferred = if ctx.cfg.bug_fix_gate.block_deferred_response {
        detect_deferred_bug_claim(&text, dirty)
    } else {
        None
    };
    if findings.is_empty() && deferred.is_none() {
        if let Err(e) = reset_retry_if_present(ctx.state_dir, ctx.session_id, &repo) {
            eprintln!("chain-home: warning: bug_fix_gate retry reset failed: {e}");
        }
        return Ok(None);
    }
    let max_retries = ctx.cfg.bug_fix_gate.max_retries.clamp(1, 3);
    let stop_hook_active = payload["stop_hook_active"].as_bool().unwrap_or(false);
    let next_retry = match advance_retry_state(ctx.state_dir, ctx.session_id, &repo, max_retries) {
        Ok(next) => next,
        Err(e) => {
            eprintln!("chain-home: warning: bug_fix_gate retry state write failed: {e}");
            if stop_hook_active {
                None
            } else {
                let (_, _, state_file) = gate_state_paths(ctx.state_dir, ctx.session_id, &repo);
                let prev = load_state(&state_file).map(|s| s.retries).unwrap_or(0);
                (prev < max_retries).then(|| prev.saturating_add(1))
            }
        }
    };
    let (event_name, retry_num, reason) = match next_retry {
        Some(retry) => (
            "bug_fix_gate_blocked",
            retry,
            Some(format_stop_reason(
                &findings,
                deferred.as_deref(),
                retry,
                max_retries,
            )),
        ),
        None => ("bug_fix_gate_max_retry", max_retries, None),
    };
    let redacted_deferred = deferred.as_deref().map(crate::runner::redact::redact_text);
    if let Err(e) = append_event(
        ctx.state_dir,
        &LedgerEvent {
            event: event_name.into(),
            worker: WorkerRunSummary {
                conversation_id: ctx.session_id.to_owned(),
                workdir: repo.to_string_lossy().into_owned(),
                timestamp: now(),
                ..Default::default()
            },
            detail: json!({
                "host": ctx.host,
                "findings": findings.len(),
                "deferred": redacted_deferred,
                "retry": retry_num,
                "maxRetries": max_retries,
            }),
        },
    ) {
        eprintln!("chain-home: warning: bug_fix_gate audit event write failed: {e}");
    }
    Ok(reason)
}

pub fn evaluate_worker_bug_gate(
    repo: &Path,
    base: Option<&str>,
    threshold: Option<Severity>,
    exclude_rules: &[String],
    block_deferred: bool,
    worker_stdout: &str,
    tree_changed: bool,
) -> io::Result<WorkerBugGateResult> {
    let findings = if tree_changed {
        if let Some(min_sev) = threshold {
            evaluate_filtered_diff(repo, base, false, min_sev, exclude_rules)?
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    let deferred_claim = if block_deferred {
        detect_deferred_bug_claim(worker_stdout, tree_changed)
    } else {
        None
    };
    if findings.is_empty() && deferred_claim.is_none() {
        return Ok(WorkerBugGateResult {
            passed: true,
            findings_count: 0,
            deferred_claim: None,
            summary: String::new(),
            note: String::new(),
        });
    }
    let mut lines = Vec::new();
    if !findings.is_empty() {
        lines.push(format!("남은 버그 검사 결함 {}건:", findings.len()));
        for f in findings.iter().take(12) {
            lines.push(format!(
                "- {}:{} [{} {}] {} | 조치: {}",
                f.file,
                f.line,
                f.severity.as_str(),
                f.rule_id,
                f.title_ko,
                f.fix_ko
            ));
        }
        if findings.len() > 12 {
            lines.push(format!("... 외 {}건", findings.len() - 12));
        }
    }
    if let Some(claim) = deferred_claim.as_deref() {
        lines.push(format!("미완료 버그 언급 감지: {claim}"));
    }
    lines.push("발견된 버그를 하나도 빠짐없이 모두 수정한 뒤 다시 검증하세요.".into());
    Ok(WorkerBugGateResult {
        passed: false,
        findings_count: findings.len(),
        deferred_claim,
        summary: truncate_chars(&lines.join("\n"), MAX_WORKER_SUMMARY_CHARS),
        note: "unresolved bug-check findings or partial-fix claim remained after write worker"
            .into(),
    })
}

#[cfg(test)]
#[path = "hook_tests.rs"]
mod tests;
