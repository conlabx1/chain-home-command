use super::{gate, history, process, AttemptPolicy, Run, Tree};
use crate::{
    config::state_dir_path,
    fs_util::{ensure_private_dir, write_private_json},
    ledger::{now, with_lock},
    status::print_json,
};
use clap::Args;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Read},
    path::{Component, Path, PathBuf},
};

const MAX_CHANGED_FILES: usize = 20;
const MAX_DIFF_STAT_CHARS: usize = 2000;
const MAX_NOTE_CHARS: usize = 300;
const MAX_HASH_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileHashEntry {
    pub path: String,
    pub sha256: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffReason {
    GateFailed,
    BugGateFailed,
    ModelDowngrade,
    DeletionGuard,
    WorkerStall,
    LaunchFailure,
    NonZeroExit,
}

impl HandoffReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GateFailed => "gate_failed",
            Self::BugGateFailed => "bug_gate_failed",
            Self::ModelDowngrade => "model_downgrade",
            Self::DeletionGuard => "deletion_guard",
            Self::WorkerStall => "worker_stall",
            Self::LaunchFailure => "launch_failure",
            Self::NonZeroExit => "non_zero_exit",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandoffBundle {
    pub run_id: String,
    pub timestamp: i64,
    pub reason: HandoffReason,
    pub engine: String,
    pub mode: String,
    #[serde(default)]
    pub untrusted_target: bool,
    #[serde(default)]
    pub branch: String,
    #[serde(default)]
    pub changed_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_file_hashes: Vec<FileHashEntry>,
    #[serde(default)]
    pub diff_stat: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_cmd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_exit_code: Option<i32>,
    #[serde(default)]
    pub gate_output: String,
    #[serde(default)]
    pub note: String,
}

fn csi_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() && (0x30..=0x3F).contains(&bytes[i]) {
        i += 1;
    }
    while i < bytes.len() && (0x20..=0x2F).contains(&bytes[i]) {
        i += 1;
    }
    if i < bytes.len() && (0x40..=0x7E).contains(&bytes[i]) {
        i + 1
    } else {
        i
    }
}

fn control_string_end(bytes: &[u8], start: usize, osc: bool) -> usize {
    let mut i = start;
    while i < bytes.len() {
        if osc && bytes[i] == 0x07 {
            return i + 1;
        }
        if bytes[i] == 0x1b && bytes.get(i + 1) == Some(&b'\\') {
            return i + 2;
        }
        i += 1;
    }
    bytes.len()
}

fn strip_ansi_sequences(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut pos = 0;
    let mut last = 0;
    while pos < bytes.len() {
        if bytes[pos] == 0x1b {
            out.push_str(&raw[last..pos]);
            pos = match bytes.get(pos + 1) {
                Some(b'[') => csi_end(bytes, pos + 2),
                Some(b']') => control_string_end(bytes, pos + 2, true),
                Some(b'P' | b'_' | b'^' | b'X') => control_string_end(bytes, pos + 2, false),
                Some(0x20..=0x7e) => pos + 2,
                _ => pos + 1,
            };
            last = pos;
            continue;
        }
        pos += 1;
    }
    out.push_str(&raw[last..]);
    out
}

fn is_hidden_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200B}'..='\u{200F}'
        | '\u{061C}' | '\u{2060}' | '\u{FEFF}' | '\u{E0000}'..='\u{E007F}'
    )
}

pub fn sanitize_untrusted_field(raw: &str, allow_newlines: bool) -> String {
    let stripped = strip_ansi_sequences(raw);
    let mut out = String::with_capacity(stripped.len());
    for ch in stripped.chars() {
        if is_hidden_format(ch) {
            continue;
        }
        match ch {
            '\n' | '\u{2028}' | '\u{2029}' => {
                if allow_newlines {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
            }
            '\r' => {
                if !allow_newlines {
                    out.push(' ');
                }
            }
            '\t' => {
                if allow_newlines {
                    out.push('\t');
                }
            }
            c if c.is_control() => (),
            c => out.push(c),
        }
    }
    out
}

fn hash_regular_file(root: &Path, raw: &str) -> Option<String> {
    if raw.starts_with(['/', '\\'])
        || matches!(raw.as_bytes(), [b'a'..=b'z' | b'A'..=b'Z', b':', ..])
    {
        return None;
    }
    let mut path = root.to_owned();
    for part in Path::new(raw).components() {
        match part {
            Component::CurDir => continue,
            Component::Normal(name) if Path::new(name).file_name() == Some(name) => path.push(name),
            _ => return None,
        }
        if fs::symlink_metadata(&path).ok()?.is_symlink() {
            return None;
        }
    }
    let canonical = fs::canonicalize(path).ok()?;
    if !canonical.starts_with(root) || !fs::symlink_metadata(&canonical).ok()?.is_file() {
        return None;
    }
    let mut reader = fs::File::open(canonical).ok()?.take(MAX_HASH_BYTES);
    let mut hasher = Sha256::new();
    io::copy(&mut reader, &mut hasher).ok()?;
    Some(format!("{:x}", hasher.finalize()))
}

pub fn compute_changed_file_hashes(
    root: Option<&Path>,
    changed_files: &[String],
) -> Vec<FileHashEntry> {
    let Some(root) = root.and_then(|root| fs::canonicalize(root).ok()) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for raw in changed_files.iter().take(MAX_CHANGED_FILES) {
        if let Some(sha256) = hash_regular_file(&root, raw) {
            entries.push(FileHashEntry {
                // Match the raw changed_files key until both are sanitized together.
                path: raw.clone(),
                sha256,
            });
        }
    }
    entries
}

fn is_safe_untrusted_path(path: &str) -> bool {
    !path.starts_with('/')
        && path.strip_prefix("file-").is_some_and(|hex| {
            hex.len() == 12
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

fn is_valid_sha256(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

fn file_label(path: &str) -> String {
    let hex = format!("{:x}", Sha256::digest(path.as_bytes()));
    format!("file-{}", &hex[..12])
}

fn anonymize_paths(bundle: &mut HandoffBundle, metadata_note: &str) {
    // Reopening an already sanitized bundle must keep its identifiers stable.
    let labeled = bundle.branch == "untrusted" && bundle.note == metadata_note;
    let mut seen = BTreeSet::new();
    let label_once = |path: &mut String, seen: &mut BTreeSet<String>| {
        if !labeled || !is_safe_untrusted_path(path) {
            *path = file_label(path);
        }
        seen.insert(path.clone())
    };
    bundle
        .changed_files
        .retain_mut(|path| label_once(path, &mut seen));
    seen.clear();
    bundle
        .changed_file_hashes
        .retain_mut(|entry| label_once(&mut entry.path, &mut seen));
}

fn handoff_path(state_dir: &Path, run_id: &str) -> io::Result<PathBuf> {
    history::validate_run_id(run_id, "invalid handoff run identifier")?;
    Ok(state_dir.join("handoffs").join(format!("{run_id}.json")))
}

fn sanitize_bundle(bundle: &HandoffBundle) -> HandoffBundle {
    let redact = process::redactor(process::env_secrets());
    let clean_inline = |value: String| sanitize_untrusted_field(&redact(value), false);
    let clean_multiline = |value: String| sanitize_untrusted_field(&redact(value), true);
    let mut clean = bundle.clone();
    clean.run_id = clean_inline(clean.run_id);
    clean.engine = clean_inline(clean.engine);
    clean.mode = clean_inline(clean.mode);
    clean.changed_files.truncate(MAX_CHANGED_FILES);
    clean.changed_file_hashes.truncate(MAX_CHANGED_FILES);
    clean
        .changed_file_hashes
        .retain(|e| is_valid_sha256(&e.sha256));
    if clean.untrusted_target {
        let note = format!(
            "untrusted handoff metadata only (reason={})",
            clean.reason.as_str()
        );
        anonymize_paths(&mut clean, &note);
        clean.branch = "untrusted".into();
        clean.diff_stat.clear();
        clean.gate_output.clear();
        clean.gate_cmd = None;
        clean.note = note;
        return clean;
    }
    clean.branch = clean_inline(clean.branch);
    clean.changed_files = clean.changed_files.into_iter().map(&clean_inline).collect();
    for entry in &mut clean.changed_file_hashes {
        entry.path = clean_inline(std::mem::take(&mut entry.path));
    }
    clean.diff_stat = clean_multiline(clean.diff_stat)
        .chars()
        .take(MAX_DIFF_STAT_CHARS)
        .collect();
    clean.gate_cmd = clean.gate_cmd.map(&clean_inline);
    clean.note = clean_inline(clean.note)
        .chars()
        .take(MAX_NOTE_CHARS)
        .collect();
    clean.gate_output = clean_multiline(clean.gate_output);
    clean
}

pub fn save_handoff(state_dir: &Path, bundle: &HandoffBundle) -> io::Result<()> {
    let path = handoff_path(state_dir, &bundle.run_id)?;
    let clean = sanitize_bundle(bundle);
    ensure_private_dir(state_dir)?;
    with_lock(&state_dir.join("handoffs.lock"), || {
        write_private_json(&path, &clean)?;
        history::prune(&state_dir.join("handoffs"), "json")
    })
}

pub fn load_handoff(state_dir: &Path, run_id: Option<&str>) -> io::Result<HandoffBundle> {
    if let Some(id) = run_id {
        let path = handoff_path(state_dir, id)?;
        let data = fs::read(path)?;
        let bundle = serde_json::from_slice(&data)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        return Ok(sanitize_bundle(&bundle));
    }
    let entries = history::oldest_first(&state_dir.join("handoffs"), "json")?;
    for path in entries.into_iter().rev() {
        if let Ok(data) = fs::read(&path) {
            if let Ok(bundle) = serde_json::from_slice::<HandoffBundle>(&data) {
                return Ok(sanitize_bundle(&bundle));
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no handoff bundle found",
    ))
}

pub fn build_retry_prompt(original_prompt: &str, bundle: &HandoffBundle) -> String {
    let clean = sanitize_bundle(bundle);
    let mut block = Vec::new();
    block.push("[CHAIN-HOME EVIDENCE HANDOFF]".to_owned());
    block.push(format!("reason: {}", clean.reason.as_str()));
    if clean.untrusted_target {
        block.push("untrusted_target: true".to_owned());
        if !clean.changed_files.is_empty() {
            block.push(format!("changed_files: {}", clean.changed_files.join(", ")));
        }
        if !clean.changed_file_hashes.is_empty() {
            let hashes = clean
                .changed_file_hashes
                .iter()
                .map(|entry| format!("{}: {}", entry.path, entry.sha256))
                .collect::<Vec<_>>()
                .join("\n");
            block.push(format!("changed_file_hashes:\n{hashes}"));
        }
        if let Some(code) = clean.gate_exit_code {
            block.push(format!("gate_exit_code: {code}"));
        }
        block.push(format!("note: {}", clean.note));
        return format!("{original_prompt}\n\n{}", block.join("\n"));
    }
    if !clean.changed_files.is_empty() {
        block.push(format!("changed_files: {}", clean.changed_files.join(", ")));
    }
    if !clean.diff_stat.trim().is_empty() {
        block.push(format!("diff_stat:\n{}", clean.diff_stat.trim_end()));
    }
    if let Some(cmd) = clean.gate_cmd.as_deref() {
        block.push(format!("gate_cmd: {cmd}"));
    }
    if let Some(code) = clean.gate_exit_code {
        block.push(format!("gate_exit_code: {code}"));
    }
    if !clean.gate_output.trim().is_empty() {
        block.push(format!("gate_output:\n{}", clean.gate_output.trim_end()));
    }
    if !clean.note.trim().is_empty() {
        block.push(format!("note: {}", clean.note.trim()));
    }
    format!("{original_prompt}\n\n{}", block.join("\n"))
}

#[derive(Args)]
pub struct HandoffArgs {
    #[arg(help = "조회할 실행 ID (생략하면 최신 인계 번들 조회)")]
    pub run_id: Option<String>,
    #[arg(long, help = "인계 번들을 JSON으로 출력")]
    pub json: bool,
}

pub fn run_handoff(args: HandoffArgs) -> io::Result<()> {
    let bundle = load_handoff(&state_dir_path(), args.run_id.as_deref())?;
    if args.json {
        return print_json(&bundle);
    }
    println!(
        "[HANDOFF] {} reason={} engine={} mode={} branch={}",
        bundle.run_id,
        bundle.reason.as_str(),
        bundle.engine,
        bundle.mode,
        if bundle.branch.is_empty() {
            "-"
        } else {
            &bundle.branch
        }
    );
    if bundle.untrusted_target {
        println!("비신뢰 대상 모드: true");
    }
    if !bundle.changed_files.is_empty() {
        println!("변경 파일: {}", bundle.changed_files.join(", "));
    }
    if !bundle.changed_file_hashes.is_empty() {
        for entry in &bundle.changed_file_hashes {
            println!("파일 해시: {} {}", entry.path, entry.sha256);
        }
    }
    if let Some(cmd) = &bundle.gate_cmd {
        let code = bundle.gate_exit_code.map_or("-".into(), |c| c.to_string());
        println!("게이트: {cmd} (exit={code})");
    } else if let Some(code) = bundle.gate_exit_code {
        println!("게이트 종료 코드: {code}");
    }
    if !bundle.note.is_empty() {
        println!("메모: {}", bundle.note);
    }
    if !bundle.gate_output.is_empty() {
        println!("게이트 출력:\n{}", bundle.gate_output);
    }
    Ok(())
}

pub(super) fn build_handoff_bundle(
    run: &Run,
    policy: &AttemptPolicy<'_>,
    reason: HandoffReason,
    engine: &str,
    gate_cmd: Option<&str>,
    gate_res: Option<&gate::GateResult>,
    note: &str,
) -> io::Result<HandoffBundle> {
    let (run_id, mode, branch) = {
        let st = run.lock();
        (
            st.worker.run_id.clone(),
            st.worker.mode.clone(),
            st.worker.branch.clone(),
        )
    };
    let (changed_files, diff_stat) = match (policy.root, policy.before) {
        (Some(root), Some(before)) => {
            let owned_after;
            let after = match &policy.after {
                Some(tree) => tree,
                None => {
                    owned_after = Tree::read(root)?;
                    &owned_after
                }
            };
            let diff_stat = if policy.untrusted {
                String::new()
            } else {
                Tree::stat(root, &before.base)?
            };
            (after.changed_files(root, before)?, diff_stat)
        }
        _ => (Vec::new(), String::new()),
    };
    let changed_file_hashes = compute_changed_file_hashes(policy.root, &changed_files);
    Ok(HandoffBundle {
        run_id,
        timestamp: now(),
        reason,
        engine: engine.to_owned(),
        mode,
        untrusted_target: policy.untrusted,
        branch,
        changed_files,
        changed_file_hashes,
        diff_stat,
        gate_cmd: gate_cmd.map(str::to_owned),
        gate_exit_code: gate_res.map(|g| g.exit_code),
        gate_output: gate_res
            .map(|g| g.output_summary.clone())
            .unwrap_or_default(),
        note: note.to_owned(),
    })
}

pub(super) fn save_handoff_logged(state_dir: &Path, bundle: &HandoffBundle) {
    if let Err(e) = save_handoff(state_dir, bundle) {
        eprintln!("chain-home: could not save handoff bundle: {e}");
    }
}

#[cfg(test)]
mod tests;
