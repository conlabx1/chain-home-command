use crate::{
    config::state_dir_path,
    ledger::{private_options, with_lock},
    runner::redact::redact_text,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::Path,
};

const MAX_AUDIT_TARGETS: usize = 20;
const MAX_AUDIT_FIELD_CHARS: usize = 256;
const MAX_AUDIT_REASON_CHARS: usize = 512;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DeletionAuditEntry {
    pub timestamp: i64,
    pub session_id: String,
    pub host: String,
    pub model: String,
    pub hook_event: String,
    pub action: String,
    pub category: String,
    pub tool: String,
    pub targets: Vec<String>,
    pub workdir: String,
    pub reason: String,
}

fn sanitize_audit_str(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let redacted = redact_text(&cleaned);
    redacted.chars().take(max_chars).collect()
}

fn sanitize_audit_entry(entry: &DeletionAuditEntry) -> DeletionAuditEntry {
    DeletionAuditEntry {
        timestamp: entry.timestamp,
        session_id: sanitize_audit_str(&entry.session_id, MAX_AUDIT_FIELD_CHARS),
        host: sanitize_audit_str(&entry.host, 64),
        model: sanitize_audit_str(&entry.model, 128),
        hook_event: sanitize_audit_str(&entry.hook_event, 64),
        action: sanitize_audit_str(&entry.action, 64),
        category: sanitize_audit_str(&entry.category, 64),
        tool: sanitize_audit_str(&entry.tool, MAX_AUDIT_FIELD_CHARS),
        targets: entry
            .targets
            .iter()
            .take(MAX_AUDIT_TARGETS)
            .map(|t| sanitize_audit_str(t, MAX_AUDIT_FIELD_CHARS))
            .collect(),
        workdir: sanitize_audit_str(&entry.workdir, MAX_AUDIT_FIELD_CHARS),
        reason: sanitize_audit_str(&entry.reason, MAX_AUDIT_REASON_CHARS),
    }
}

pub fn append_deletion_audit(state_dir: &Path, entry: &DeletionAuditEntry) -> io::Result<()> {
    crate::fs_util::ensure_private_dir(state_dir)?;
    let sanitized = sanitize_audit_entry(entry);
    let mut line = serde_json::to_vec(&sanitized)?;
    line.push(b'\n');
    with_lock(&state_dir.join("deletion-audit.lock"), || {
        let mut file = private_options()
            .read(true)
            .append(true)
            .create(true)
            .open(state_dir.join("deletion-audit.jsonl"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = file.metadata()?.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
                    eprintln!("chain-home: could not tighten deletion-audit permissions: {e}");
                }
            }
        }
        if file.metadata()?.len() != 0 {
            file.seek(SeekFrom::End(-1))?;
            let mut last = [0u8; 1];
            file.read_exact(&mut last)?;
            if last[0] != b'\n' {
                file.write_all(b"\n")?;
            }
        }
        file.write_all(&line)?;
        file.sync_data()
    })
}

pub fn read_deletion_audit(
    state_dir: &Path,
    limit: usize,
    blocked_only: bool,
) -> io::Result<Vec<DeletionAuditEntry>> {
    if !state_dir.exists() {
        return Ok(vec![]);
    }
    with_lock(&state_dir.join("deletion-audit.lock"), || {
        let file = match File::open(state_dir.join("deletion-audit.jsonl")) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(e),
        };
        let mut entries = Vec::new();
        for (i, line) in BufReader::new(file).split(b'\n').enumerate() {
            let line = line?;
            if line.trim_ascii().is_empty() {
                continue;
            }
            let entry = match serde_json::from_slice::<DeletionAuditEntry>(&line) {
                Ok(entry) => entry,
                Err(e) => {
                    let msg = sanitize_audit_str(&e.to_string(), 160);
                    eprintln!(
                        "chain-home: skipping malformed deletion-audit line {}: {}",
                        i + 1,
                        msg
                    );
                    continue;
                }
            };
            if blocked_only
                && !matches!(
                    entry.action.as_str(),
                    "blocked" | "asked" | "silent_detected" | "unreported_blocked"
                )
            {
                continue;
            }
            entries.push(entry);
        }
        entries.reverse();
        if limit > 0 {
            entries.truncate(limit);
        }
        Ok(entries)
    })
}

#[derive(clap::Args)]
pub struct DeletionAuditArgs {
    #[arg(long, default_value_t = 50, help = "표시할 최근 감사 항목 수")]
    pub limit: usize,
    #[arg(long, help = "차단·승인요청·은밀감지·미보고차단 항목만 표시")]
    pub blocked_only: bool,
    #[arg(long, help = "JSON으로 출력")]
    pub json: bool,
}

pub fn run_deletion_audit(limit: usize, blocked_only: bool, json_out: bool) -> io::Result<()> {
    let entries = read_deletion_audit(&state_dir_path(), limit, blocked_only)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&entries)?);
        return Ok(());
    }
    if entries.is_empty() {
        println!("삭제 감시 기록이 없습니다.");
        return Ok(());
    }
    for e in entries {
        let targets = if e.targets.is_empty() {
            "-".to_owned()
        } else {
            e.targets.join(", ")
        };
        println!(
            "{} [{}] {} {} tool={} targets={} ({})",
            e.timestamp, e.action, e.hook_event, e.category, e.tool, targets, e.reason
        );
    }
    Ok(())
}
