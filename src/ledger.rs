use chrono::{DateTime, Utc};
use serde::{de, Deserialize, Deserializer, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
};

fn timestamp<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    let value = Value::deserialize(d)?;
    let number = match value {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s
            .parse()
            .ok()
            .or_else(|| DateTime::parse_from_rfc3339(&s).ok().map(|t| t.timestamp())),
        Value::Null => Some(0),
        _ => None,
    }
    .ok_or_else(|| de::Error::custom("invalid timestamp"))?;
    Ok(if number > 100_000_000_000 {
        number / 1000
    } else {
        number
    })
}

fn optional_bool<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    Ok(Option::<bool>::deserialize(d)?.unwrap_or_default())
}

fn file_list<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    match Value::deserialize(d)? {
        Value::String(csv) => Ok(csv
            .split(',')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect()),
        Value::Null => Ok(Vec::new()),
        value => serde_json::from_value(value).map_err(de::Error::custom),
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WorkerRunSummary {
    pub run_id: String,
    pub conversation_id: String,
    pub mode: String,
    pub engine: String,
    pub workdir: String,
    #[serde(alias = "verdict", alias = "workerChangeVerdict")]
    pub change_verdict: String,
    #[serde(default, alias = "duration_sec", alias = "duration")]
    pub duration_sec: f64,
    #[serde(default, alias = "exit_code")]
    pub exit_code: Option<i32>,
    #[serde(default, alias = "changed_files", deserialize_with = "file_list")]
    pub changed_files: Vec<String>,
    #[serde(default)]
    pub branch: String,
    #[serde(deserialize_with = "timestamp", alias = "ts")]
    pub timestamp: i64,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct OrcaWorkerRecord {
    pub worker_id: String,
    pub mode: String,
    pub workdir: String,
    pub conversation_id: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AuditEvidence {
    pub git_checked: bool,
    pub tests_checked: bool,
    pub static_checked: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SessionState {
    pub conversation_id: String,
    pub activity: u64,
    #[serde(alias = "pendingAudit")]
    pub needs_audit: bool,
    #[serde(alias = "diffCheckedAfterWrite")]
    pub git_checked: bool,
    #[serde(alias = "testCheckedAfterWrite")]
    pub tests_checked: bool,
    #[serde(
        alias = "staticAuditPassedAfterWrite",
        deserialize_with = "optional_bool"
    )]
    pub static_checked: bool,
    #[serde(alias = "stopBlockCount")]
    pub stop_retries: u32,
    #[serde(alias = "workerRuns")]
    pub workers: Vec<WorkerRunSummary>,
    pub orca_workers: Vec<OrcaWorkerRecord>,
    pub turn_started: i64,
    pub last_worker_workdir: String,
    pub pending_workers: Vec<OrcaWorkerRecord>,
    pub audit_workdirs: BTreeMap<PathBuf, AuditEvidence>,
    pub completed_tool_calls: Vec<String>,
    pub detected_project: Option<String>,
    pub detection_reason: Option<String>,
    pub repo_root: Option<String>,
    pub blocked_edits: u64,
    pub blocked_raw_worker: u64,
    pub last_write_run_id: Option<String>,
    pub created_at: Value,
    pub updated_at: Value,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LedgerEvent {
    #[serde(alias = "type", alias = "kind")]
    pub event: String,
    #[serde(flatten)]
    pub worker: WorkerRunSummary,
    pub detail: Value,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LeafTokenRecord {
    pub run_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub token: String,
    pub token_hash: String,
    pub mode: String,
    pub active: bool,
}

pub fn now() -> i64 {
    Utc::now().timestamp()
}

fn record_path(dir: &Path, id: &str) -> io::Result<PathBuf> {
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
            "invalid record identifier",
        ));
    }
    Ok(dir.join(format!("{id}.json")))
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

fn with_lock<T>(lock: &Path, action: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let file = private_options()
        .read(true)
        .create(true)
        .truncate(false)
        .open(lock)?;
    file.lock()?;
    action()
}

pub fn atomic_json<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing directory"))?;
    fs::create_dir_all(dir)?;
    let temp = dir.join(format!(".tmp-{:032x}", rand::random::<u128>()));
    let mut file = private_options().create_new(true).open(&temp)?;
    let result = (|| {
        serde_json::to_writer(&mut file, value)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

pub(crate) fn session_exists(dir: &Path, id: &str) -> bool {
    record_path(&dir.join("sessions"), id).is_ok_and(|path| path.is_file())
}

pub fn update_session<T>(
    dir: &Path,
    id: &str,
    edit: impl FnOnce(&mut SessionState) -> io::Result<T>,
) -> io::Result<T> {
    let sessions = dir.join("sessions");
    let path = record_path(&sessions, id)?;
    fs::create_dir_all(&sessions)?;
    with_lock(&path.with_extension("lock"), || {
        let mut state = match File::open(&path) {
            Ok(file) => serde_json::from_reader(file)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => SessionState {
                conversation_id: id.into(),
                turn_started: now(),
                ..Default::default()
            },
            Err(e) => return Err(e),
        };
        if state.needs_audit && state.audit_workdirs.is_empty() {
            if let Some(path) = state
                .extra
                .get("pendingAuditWorkdir")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                let path = crate::paths::resolve_path(path, None);
                let root = crate::paths::find_git_root(&path).unwrap_or(path);
                state.audit_workdirs.insert(
                    root,
                    AuditEvidence {
                        git_checked: state.git_checked,
                        tests_checked: state.tests_checked,
                        static_checked: state.static_checked,
                    },
                );
            }
        }
        let result = edit(&mut state)?;
        atomic_json(&path, &state)?;
        Ok(result)
    })
}

pub fn append_event(dir: &Path, event: &LedgerEvent) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let mut line = serde_json::to_vec(event)?;
    line.push(b'\n');
    with_lock(&dir.join("ledger.lock"), || {
        let mut file = private_options()
            .append(true)
            .create(true)
            .open(dir.join("ledger.jsonl"))?;
        file.write_all(&line)?;
        file.sync_data()
    })
}

pub fn read_events(dir: &Path) -> io::Result<Vec<LedgerEvent>> {
    if !dir.exists() {
        return Ok(vec![]);
    }
    with_lock(&dir.join("ledger.lock"), || {
        let file = match File::open(dir.join("ledger.jsonl")) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(e),
        };
        let mut events = Vec::new();
        for (i, line) in BufReader::new(file).lines().enumerate() {
            let line = line?;
            if !line.trim().is_empty() {
                events.push(serde_json::from_str(&line).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("ledger line {}: {e}", i + 1),
                    )
                })?);
            }
        }
        Ok(events)
    })
}

pub fn issue_leaf_token(dir: &Path, id: &str, mode: &str) -> io::Result<String> {
    if !matches!(mode, "write" | "readonly") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid worker mode",
        ));
    }
    let path = record_path(&dir.join("leaf-tokens"), id)?;
    let legacy = legacy_leaf_path(dir, id)?;
    fs::create_dir_all(dir)?;
    with_lock(&dir.join("leaf.lock"), || {
        if let Ok(f) = File::open(&legacy) {
            let old: LeafTokenRecord = serde_json::from_reader(f)?;
            if old.run_id != id {
                return Err(io::Error::other("leaf identifier collision"));
            }
        }
        let token = format!(
            "{:032x}{:032x}",
            rand::random::<u128>(),
            rand::random::<u128>()
        );
        let value = LeafTokenRecord {
            run_id: id.into(),
            token_hash: format!("{:x}", Sha256::digest(token.as_bytes())),
            mode: mode.into(),
            active: true,
            ..Default::default()
        };
        atomic_json(&path, &value)?;
        if let Err(e) = atomic_json(
            &legacy,
            &serde_json::json!({"runId":id,"mode":mode,"token":token,"createdAt":Utc::now().to_rfc3339()}),
        ) {
            remove_if_present(&path)?;
            return Err(e);
        }
        Ok(token)
    })
}

fn legacy_leaf_path(dir: &Path, id: &str) -> io::Result<PathBuf> {
    if id.is_empty() || id.len() > 200 {
        return Err(io::Error::other("invalid record identifier"));
    }
    let safe: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    record_path(&dir.join("active_workers"), &safe)
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        res => res,
    }
}

pub fn revoke_leaf_token(dir: &Path, id: &str) -> io::Result<()> {
    let path = record_path(&dir.join("leaf-tokens"), id)?;
    if !dir.exists() {
        return Ok(());
    }
    with_lock(&dir.join("leaf.lock"), || {
        let legacy = legacy_leaf_path(dir, id)?;
        match File::open(&legacy) {
            Ok(f) if serde_json::from_reader::<_, LeafTokenRecord>(&f)?.run_id == id => {
                remove_if_present(&legacy)?
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => (),
        }
        remove_if_present(&path)
    })
}

fn verify(dir: &Path, id: &str, token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    ["leaf-tokens", "active_workers"].into_iter().any(|name| {
        let path = if name == "active_workers" {
            legacy_leaf_path(dir, id)
        } else {
            record_path(&dir.join(name), id)
        };
        let Some(value) = path
            .ok()
            .and_then(|p| File::open(p).ok())
            .and_then(|f| serde_json::from_reader::<_, Value>(f).ok())
        else {
            return false;
        };
        let legacy_active = name == "active_workers" && value.get("active").is_none();
        let Ok(r) = serde_json::from_value::<LeafTokenRecord>(value) else {
            return false;
        };
        let matches = if r.token_hash.is_empty() {
            r.token == token
        } else {
            r.token_hash == format!("{:x}", Sha256::digest(token.as_bytes()))
        };
        (r.active || legacy_active) && r.mode == "write" && r.run_id == id && matches
    })
}

pub fn is_verified_leaf_worker(state_dir: &Path) -> bool {
    match (
        env::var("CHAIN_HOME_RUN_ID"),
        env::var("CHAIN_HOME_LEAF_TOKEN"),
    ) {
        (Ok(id), Ok(token)) => verify(state_dir, &id, &token),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn swift_session_evidence_and_extensions_survive_updates() {
        let tmp = TempDir::new();
        let path = tmp.0.join("sessions/thread.json");
        let data = serde_json::json!({
            "conversationId":"thread","pendingAudit":true,"pendingAuditWorkdir":tmp.0,
            "diffCheckedAfterWrite":true,"testCheckedAfterWrite":false,"staticAuditPassedAfterWrite":null,
            "stopBlockCount":2,"workerRuns":[{"runId":"run","verdict":"CHANGES_DETECTED","exitCode":0,
            "timestamp":"2025-01-01T00:00:00Z","changedFiles":["main"]}],"detectedProject":"project",
            "detectionReason":"marker_file","repoRoot":"repo","blockedEdits":3,"blockedRawWorker":4,
            "lastWriteRunId":"run","createdAt":"created","updatedAt":"updated","additionalSetting":true,
            "orcaWorkers":[{"command":"worker","timestamp":"2025-01-01T00:00:00Z"}]
        });
        atomic_json(&path, &data).unwrap();
        update_session(&tmp.0, "thread", |s| {
            assert!(s.needs_audit && s.git_checked && !s.tests_checked && !s.static_checked);
            assert_eq!(s.audit_workdirs.len(), 1);
            assert_eq!(
                (s.stop_retries, s.blocked_edits, s.blocked_raw_worker),
                (2, 3, 4)
            );
            assert_eq!(s.workers[0].change_verdict, "CHANGES_DETECTED");
            assert_eq!(s.workers[0].changed_files, ["main"]);
            assert_eq!(s.last_write_run_id.as_deref(), Some("run"));
            assert_eq!(s.detected_project.as_deref(), Some("project"));
            assert_eq!(s.repo_root.as_deref(), Some("repo"));
            assert_eq!(s.detection_reason.as_deref(), Some("marker_file"));
            assert_eq!(
                (&s.created_at, &s.updated_at),
                (&data["createdAt"], &data["updatedAt"])
            );
            Ok(())
        })
        .unwrap();
        let saved: SessionState = serde_json::from_reader(File::open(path).unwrap()).unwrap();
        assert_eq!(saved.extra["additionalSetting"], true);
        assert_eq!(saved.orca_workers[0].extra["command"], "worker");
    }

    #[test]
    fn swift_token_records_use_sanitized_names_and_require_matching_identity() {
        let tmp = TempDir::new();
        let path = tmp.0.join("active_workers/run_test.json");
        atomic_json(
            &path,
            &serde_json::json!({"runId":"run.test","token":"fixture","mode":"write"}),
        )
        .unwrap();
        assert!(verify(&tmp.0, "run.test", "fixture"));
        assert!(!verify(&tmp.0, "run_test", "fixture"));
        assert!(!verify(&tmp.0, "run.test", "other"));
        revoke_leaf_token(&tmp.0, "run.test").unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn partial_legacy_records_and_session_edits_roundtrip() {
        let tmp = TempDir::new();
        let event: LedgerEvent = serde_json::from_str(
            r#"{"type":"worker_end","runId":"run","ts":"2020-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        assert_eq!(event.worker.timestamp, 1577836800);
        append_event(&tmp.0, &event).unwrap();
        assert_eq!(read_events(&tmp.0).unwrap()[0].worker.run_id, "run");
        fs::create_dir(tmp.0.join("sessions")).unwrap();
        fs::write(tmp.0.join("sessions/session.json"), r#"{"extension":17}"#).unwrap();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    update_session(&tmp.0, "session", |s| {
                        s.activity += 1;
                        Ok(())
                    })
                    .unwrap()
                });
            }
        });
        update_session(&tmp.0, "session", |s| {
            assert_eq!(s.activity, 8);
            assert_eq!(s.extra["extension"], 17);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn leaf_tokens_require_active_matching_write_record() {
        let tmp = TempDir::new();
        let read = issue_leaf_token(&tmp.0, "run", "readonly").unwrap();
        assert!(!verify(&tmp.0, "run", &read));
        let write = issue_leaf_token(&tmp.0, "run", "write").unwrap();
        assert!(verify(&tmp.0, "run", &write));
        assert!(!verify(&tmp.0, "run", &read));
        assert!(!verify(&tmp.0, "../run", &write));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(tmp.0.join("leaf-tokens/run.json"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        revoke_leaf_token(&tmp.0, "run").unwrap();
        assert!(!verify(&tmp.0, "run", &write));
    }
}
