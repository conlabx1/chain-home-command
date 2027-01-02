use super::{atomic_json, now, record_path, timestamp, with_lock, WorkerRunSummary};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io,
    path::{Path, PathBuf},
};

fn optional_bool<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    Ok(Option::<bool>::deserialize(d)?.unwrap_or_default())
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct OrcaWorkerRecord {
    pub worker_id: String,
    pub mode: String,
    pub workdir: String,
    pub conversation_id: String,
    #[serde(default, deserialize_with = "timestamp")]
    pub timestamp: i64,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AuditProgress {
    pub git_checked: bool,
    pub tests_checked: bool,
    pub static_checked: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub classified_path: String,
}

#[cfg(test)]
pub type AuditEvidence = AuditProgress;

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
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub awaiting_worker_posts: BTreeSet<String>,
    pub audit_workdirs: BTreeMap<PathBuf, AuditProgress>,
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
    crate::fs_util::ensure_private_dir(&sessions)?;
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
                let root = crate::paths::find_git_root(&path).unwrap_or_else(|| path.clone());
                state.audit_workdirs.insert(
                    root,
                    AuditProgress {
                        git_checked: state.git_checked,
                        tests_checked: state.tests_checked,
                        static_checked: state.static_checked,
                        classified_path: path.to_string_lossy().into_owned(),
                    },
                );
            }
        }
        let result = edit(&mut state)?;
        atomic_json(&path, &state)?;
        Ok(result)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{paths::resolve_path, test_support::TempDir};

    #[test]
    fn older_audit_progress_round_trips_without_new_empty_fields() {
        let old = serde_json::json!({
            "gitChecked":true, "testsChecked":false, "staticChecked":true
        });
        let progress: AuditEvidence = serde_json::from_value(old.clone()).unwrap();
        assert!(progress.classified_path.is_empty());
        assert_eq!(serde_json::to_value(progress).unwrap(), old);
        let session: SessionState = serde_json::from_str("{}").unwrap();
        assert!(session.awaiting_worker_posts.is_empty());
        assert!(serde_json::to_value(&session)
            .unwrap()
            .get("awaitingWorkerPosts")
            .is_none());
    }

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
                Path::new(&s.audit_workdirs.values().next().unwrap().classified_path),
                resolve_path(".", Some(&tmp.0))
            );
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
        assert_eq!(saved.orca_workers[0].timestamp, saved.workers[0].timestamp);
        assert_eq!(
            serde_json::from_str::<OrcaWorkerRecord>("{}")
                .unwrap()
                .timestamp,
            0
        );
    }
}
