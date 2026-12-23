use super::process;
use crate::{
    config::state_dir_path,
    ledger::{atomic_json, with_lock},
    status::print_json,
};
use clap::Args;
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

const MAX_HANDOFF_FILES: usize = 50;
const MAX_CHANGED_FILES: usize = 20;
const MAX_DIFF_STAT_CHARS: usize = 2000;
const MAX_NOTE_CHARS: usize = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffReason {
    GateFailed,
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
    pub branch: String,
    #[serde(default)]
    pub changed_files: Vec<String>,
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

fn validate_run_id(id: &str) -> io::Result<()> {
    if id.is_empty()
        || id.len() > 200
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        || id == "."
        || id == ".."
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid handoff run identifier",
        ));
    }
    Ok(())
}

fn handoff_path(state_dir: &Path, run_id: &str) -> io::Result<PathBuf> {
    validate_run_id(run_id)?;
    Ok(state_dir.join("handoffs").join(format!("{run_id}.json")))
}

fn sanitize_bundle(bundle: &HandoffBundle) -> HandoffBundle {
    let redact = process::redactor(process::env_secrets());
    let mut clean = bundle.clone();
    clean.changed_files.truncate(MAX_CHANGED_FILES);
    clean.changed_files = clean.changed_files.into_iter().map(&redact).collect();
    clean.diff_stat = redact(clean.diff_stat)
        .chars()
        .take(MAX_DIFF_STAT_CHARS)
        .collect();
    clean.gate_cmd = clean.gate_cmd.map(&redact);
    clean.note = redact(clean.note).chars().take(MAX_NOTE_CHARS).collect();
    clean.gate_output = redact(clean.gate_output);
    clean
}

fn mtime_nanos(path: &Path) -> u128 {
    fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn collect_handoff_entries(dir: &Path) -> io::Result<Vec<(u128, String, PathBuf)>> {
    let read = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut items = Vec::new();
    for entry in read {
        let entry = entry?;
        let path = entry.path();
        if path.extension().is_none_or(|ext| ext != "json") || !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        items.push((mtime_nanos(&path), name, path));
    }
    items.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    Ok(items)
}

pub fn save_handoff(state_dir: &Path, bundle: &HandoffBundle) -> io::Result<()> {
    let path = handoff_path(state_dir, &bundle.run_id)?;
    let clean = sanitize_bundle(bundle);
    fs::create_dir_all(state_dir)?;
    with_lock(&state_dir.join("handoffs.lock"), || {
        atomic_json(&path, &clean)?;
        let handoffs_dir = state_dir.join("handoffs");
        let entries = collect_handoff_entries(&handoffs_dir)?;
        if entries.len() > MAX_HANDOFF_FILES {
            let excess = entries.len() - MAX_HANDOFF_FILES;
            for (_, _, old_path) in entries.into_iter().take(excess) {
                if let Err(e) = fs::remove_file(&old_path) {
                    if e.kind() != io::ErrorKind::NotFound {
                        eprintln!("chain-home: could not prune old handoff: {e}");
                    }
                }
            }
        }
        Ok(())
    })
}

pub fn load_handoff(state_dir: &Path, run_id: Option<&str>) -> io::Result<HandoffBundle> {
    if let Some(id) = run_id {
        let path = handoff_path(state_dir, id)?;
        let data = fs::read(path)?;
        return serde_json::from_slice(&data)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e));
    }
    let entries = collect_handoff_entries(&state_dir.join("handoffs"))?;
    for (_, _, path) in entries.into_iter().rev() {
        if let Ok(data) = fs::read(&path) {
            if let Ok(bundle) = serde_json::from_slice::<HandoffBundle>(&data) {
                return Ok(bundle);
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no handoff bundle found",
    ))
}

pub fn build_retry_prompt(original_prompt: &str, bundle: &HandoffBundle) -> String {
    let mut block = Vec::new();
    block.push("[CHAIN-HOME EVIDENCE HANDOFF]".to_owned());
    block.push(format!("reason: {}", bundle.reason.as_str()));
    if !bundle.changed_files.is_empty() {
        block.push(format!(
            "changed_files: {}",
            bundle.changed_files.join(", ")
        ));
    }
    if !bundle.diff_stat.trim().is_empty() {
        block.push(format!("diff_stat:\n{}", bundle.diff_stat.trim_end()));
    }
    if let Some(cmd) = bundle.gate_cmd.as_deref() {
        block.push(format!("gate_cmd: {cmd}"));
    }
    if let Some(code) = bundle.gate_exit_code {
        block.push(format!("gate_exit_code: {code}"));
    }
    if !bundle.gate_output.trim().is_empty() {
        block.push(format!("gate_output:\n{}", bundle.gate_output.trim_end()));
    }
    if !bundle.note.trim().is_empty() {
        block.push(format!("note: {}", bundle.note.trim()));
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
    if !bundle.changed_files.is_empty() {
        println!("변경 파일: {}", bundle.changed_files.join(", "));
    }
    if let Some(cmd) = &bundle.gate_cmd {
        let code = bundle.gate_exit_code.map_or("-".into(), |c| c.to_string());
        println!("게이트: {cmd} (exit={code})");
    }
    if !bundle.note.is_empty() {
        println!("메모: {}", bundle.note);
    }
    if !bundle.gate_output.is_empty() {
        println!("게이트 출력:\n{}", bundle.gate_output);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    fn sample(id: &str, ts: i64) -> HandoffBundle {
        HandoffBundle {
            run_id: id.into(),
            timestamp: ts,
            reason: HandoffReason::GateFailed,
            engine: "codex".into(),
            mode: "write".into(),
            branch: "main".into(),
            changed_files: vec!["src/lib.rs".into()],
            diff_stat: " src/lib.rs | 2 +-\n".into(),
            gate_cmd: Some("cargo test".into()),
            gate_exit_code: Some(101),
            gate_output: "assertion failed".into(),
            note: "gate failed on attempt 1".into(),
        }
    }

    #[test]
    fn save_load_roundtrip_and_path_traversal_rejection() {
        let tmp = TempDir::new();
        let b1 = sample("ORCH-20261223-0001", 100);
        let b2 = sample("ORCH-20261223-0002", 200);
        save_handoff(&tmp.0, &b1).unwrap();
        save_handoff(&tmp.0, &b2).unwrap();
        assert_eq!(
            load_handoff(&tmp.0, Some("ORCH-20261223-0001")).unwrap(),
            b1
        );
        assert_eq!(load_handoff(&tmp.0, None).unwrap(), b2);

        let too_long = "x".repeat(201);
        for bad in [
            "../escape",
            "a/b",
            r"a\b",
            "id\0null",
            "",
            "..",
            ".",
            too_long.as_str(),
        ] {
            let mut b = sample("ok", 1);
            b.run_id = bad.into();
            assert_eq!(
                save_handoff(&tmp.0, &b).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                load_handoff(&tmp.0, Some(bad)).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn sanitize_bundle_redacts_gate_cmd_diff_stat_and_changed_files() {
        let tmp = TempDir::new();
        let mut b = sample("ORCH-REDACT-1", 100);
        b.gate_cmd = Some(
            concat!(
                "curl -H 'Authorization: Bearer sk-",
                "ant-api03-abcdefgh123456'"
            )
            .into(),
        );
        b.diff_stat = concat!(" token=ghp", "_1234567890abcdefghij | 2 +-\n").into();
        b.changed_files = vec![concat!("src/AK", "IAIOSFODNN7EXAMPLE.rs").into()];
        b.note = "failed with AIzaSyD1234567890abcdefghij".into();
        b.gate_output = "leaked xoxb-1234567890-abcdef".into();
        save_handoff(&tmp.0, &b).unwrap();
        let loaded = load_handoff(&tmp.0, Some("ORCH-REDACT-1")).unwrap();
        assert!(!loaded
            .gate_cmd
            .as_deref()
            .unwrap()
            .contains(concat!("sk-", "ant-")));
        assert!(!loaded.diff_stat.contains(concat!("ghp", "_")));
        assert!(!loaded.changed_files[0].contains(concat!("AK", "IA")));
        assert!(!loaded.note.contains("AIza"));
        assert!(!loaded.gate_output.contains("xoxb-"));
    }

    #[test]
    fn pruning_by_mtime_keeps_newly_written_bundle_despite_clock_skew() {
        let tmp = TempDir::new();
        for i in 1..=51 {
            let ts = if i == 51 { 1 } else { 10_000 + i as i64 };
            save_handoff(&tmp.0, &sample(&format!("ORCH-{i:04}"), ts)).unwrap();
        }
        assert!(load_handoff(&tmp.0, Some("ORCH-0051")).is_ok());
    }

    #[test]
    fn pruning_keeps_newest_fifty_handoffs() {
        let tmp = TempDir::new();
        for i in 1..=55 {
            save_handoff(&tmp.0, &sample(&format!("ORCH-{i:04}"), i as i64)).unwrap();
        }
        let count = fs::read_dir(tmp.0.join("handoffs")).unwrap().count();
        assert_eq!(count, MAX_HANDOFF_FILES);
        assert!(load_handoff(&tmp.0, Some("ORCH-0001")).is_err());
        assert!(load_handoff(&tmp.0, Some("ORCH-0005")).is_err());
        assert!(load_handoff(&tmp.0, Some("ORCH-0006")).is_ok());
        assert_eq!(load_handoff(&tmp.0, None).unwrap().run_id, "ORCH-0055");
    }

    #[test]
    fn retry_prompt_includes_only_evidence_and_no_transcript() {
        let bundle = sample("ORCH-1", 100);
        let prompt = build_retry_prompt("Fix the bug in parser", &bundle);
        assert!(prompt.starts_with("Fix the bug in parser"));
        assert!(prompt.contains("[CHAIN-HOME EVIDENCE HANDOFF]"));
        assert!(prompt.contains("reason: gate_failed"));
        assert!(prompt.contains("changed_files: src/lib.rs"));
        assert!(prompt.contains("gate_cmd: cargo test"));
        assert!(prompt.contains("gate_exit_code: 101"));
        assert!(prompt.contains("assertion failed"));
        assert!(!prompt.contains("transcript"));
    }
}
