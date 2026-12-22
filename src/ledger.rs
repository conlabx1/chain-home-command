use crate::paths::{is_path_equal_or_inside, resolve_path};
use chrono::{DateTime, Utc};
use serde::{de, Deserialize, Deserializer, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use subtle::ConstantTimeEq;

pub(crate) fn parse_timestamp(s: &str) -> Option<i64> {
    s.parse()
        .ok()
        .or_else(|| DateTime::parse_from_rfc3339(s).ok().map(|t| t.timestamp()))
}

fn timestamp<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    let value = Value::deserialize(d)?;
    let number = match value {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => parse_timestamp(&s),
        Value::Null => Some(0),
        _ => None,
    }
    .ok_or_else(|| de::Error::custom("invalid timestamp"))?;
    Ok(epoch_seconds(number))
}

pub(crate) fn epoch_seconds(number: i64) -> i64 {
    if number > 100_000_000_000 {
        number / 1000
    } else {
        number
    }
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
pub struct ActiveRunRecord {
    pub run_id: String,
    pub conversation_id: String,
    pub engine: String,
    pub model: String,
    pub tier: String,
    pub provider_pool: String,
    pub mode: String,
    pub workdir: String,
    pub branch: String,
    pub pid: u32,
    pub child_pid: Option<u32>,
    pub started_at: i64,
    #[serde(default)]
    pub last_activity_at: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub session_modes: Vec<String>,
}

pub fn write_active_run(dir: &Path, record: &ActiveRunRecord) -> io::Result<()> {
    let path = record_path(&dir.join("active-runs"), &record.run_id)?;
    atomic_json(&path, record)
}

pub fn remove_active_run(dir: &Path, run_id: &str) -> io::Result<()> {
    remove_if_present(&record_path(&dir.join("active-runs"), run_id)?)
}

pub fn is_active_run_alive(dir: &Path, run_id: &str) -> bool {
    is_active_run_alive_for_caller(dir, run_id, std::process::id())
}

fn is_active_run_alive_for_caller(dir: &Path, run_id: &str, caller_pid: u32) -> bool {
    let Ok(data) = record_path(&dir.join("active-runs"), run_id).and_then(fs::read) else {
        return false;
    };
    serde_json::from_slice::<ActiveRunRecord>(&data).is_ok_and(|record| {
        record.run_id == run_id && record.pid != caller_pid && process_alive(record.pid)
    })
}

pub fn process_alive(pid: u32) -> bool {
    if pid == 0 || i32::try_from(pid).is_err() {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        Path::new("/proc").join(pid.to_string()).exists()
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        std::process::Command::new("/bin/kill")
            .args(["-s", "0", "--", &pid.to_string()])
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(windows)]
    {
        std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
            .output()
            .is_ok_and(|out| String::from_utf8_lossy(&out.stdout).contains(&format!(r#""{pid}""#)))
    }
}

pub fn read_active_runs(
    dir: &Path,
    completed_ids: &BTreeSet<String>,
) -> io::Result<Vec<ActiveRunRecord>> {
    inspect_active_runs(dir, completed_ids, true)
}

pub(crate) fn inspect_active_runs(
    dir: &Path,
    completed_ids: &BTreeSet<String>,
    prune: bool,
) -> io::Result<Vec<ActiveRunRecord>> {
    let entries = match fs::read_dir(dir.join("active-runs")) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut runs = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path.extension().is_none_or(|ext| ext != "json") || !entry.file_type()?.is_file() {
            continue;
        }
        let data = match fs::read(&path) {
            Ok(data) => data,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let Ok(record) = serde_json::from_slice::<ActiveRunRecord>(&data) else {
            continue;
        };
        if completed_ids.contains(&record.run_id) || !process_alive(record.pid) {
            if prune {
                if let Err(e) = remove_if_present(&path) {
                    eprintln!("chain-home: could not remove stale worker record: {e}");
                }
            }
        } else {
            runs.push(record);
        }
    }
    runs.sort_by(|a, b| {
        b.started_at
            .cmp(&a.started_at)
            .then(a.run_id.cmp(&b.run_id))
    });
    Ok(runs)
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WorkerRunSummary {
    pub run_id: String,
    pub conversation_id: String,
    pub mode: String,
    pub engine: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub requested_model: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub actual_model: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub model_downgraded: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub deletion_guarded: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub stalled: bool,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub stall_recoveries: u32,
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

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LedgerEvent {
    #[serde(alias = "type", alias = "kind")]
    pub event: String,
    #[serde(flatten)]
    pub worker: WorkerRunSummary,
    pub detail: Value,
}

impl LedgerEvent {
    pub(crate) fn is_completion(&self) -> bool {
        self.event != "worker_start"
            && (matches!(
                self.event.as_str(),
                "worker_end"
                    | "worker_finish"
                    | "worker_finished"
                    | "worker_complete"
                    | "worker_completed"
                    | "worker_recorded"
                    | "worker_run"
            ) || (!self.worker.change_verdict.is_empty() && !self.event.starts_with("stop_")))
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LeafTokenRecord {
    pub run_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub token: String,
    pub token_hash: String,
    pub mode: String,
    #[serde(default)]
    pub workdir: String,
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

pub(crate) fn with_lock<T>(lock: &Path, action: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let file = private_options()
        .read(true)
        .create(true)
        .truncate(false)
        .open(lock)?;
    file.lock()?;
    action()
}

pub fn atomic_json<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    atomic_write(path, |file| Ok(serde_json::to_writer(file, value)?))
}

pub(crate) fn atomic_write(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing directory"))?;
    fs::create_dir_all(dir)?;
    let temp = dir.join(format!(".tmp-{:032x}", rand::random::<u128>()));
    let mut file = private_options().create_new(true).open(&temp)?;
    let result = (|| {
        write(&mut file)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)
    })();
    if result.is_err() {
        if let Err(e) = remove_if_present(&temp) {
            eprintln!("chain-home: could not remove temporary record: {e}");
        }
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

pub fn append_event(dir: &Path, event: &LedgerEvent) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let mut line = serde_json::to_vec(event)?;
    line.push(b'\n');
    with_lock(&dir.join("ledger.lock"), || {
        let mut file = private_options()
            .read(true)
            .append(true)
            .create(true)
            .open(dir.join("ledger.jsonl"))?;
        if file.metadata()?.len() != 0 {
            file.seek(SeekFrom::End(-1))?;
            let mut last = [0];
            file.read_exact(&mut last)?;
            if last[0] != b'\n' {
                file.write_all(b"\n")?;
            }
        }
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
        for (i, line) in BufReader::new(file).split(b'\n').enumerate() {
            let line = line?;
            if line.trim_ascii().is_empty() {
                continue;
            }
            match serde_json::from_slice(&line) {
                Ok(event) => events.push(event),
                Err(_) => eprintln!("chain-home: skipping malformed ledger line {}", i + 1),
            }
        }
        Ok(events)
    })
}

pub fn issue_leaf_token(dir: &Path, id: &str, mode: &str) -> io::Result<String> {
    issue_leaf_token_for(dir, id, mode, None)
}

pub fn issue_leaf_token_for(
    dir: &Path,
    id: &str,
    mode: &str,
    workdir: Option<&Path>,
) -> io::Result<String> {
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
            workdir: workdir
                .map(|p| {
                    resolve_path(&p.to_string_lossy(), None)
                        .to_string_lossy()
                        .into_owned()
                })
                .unwrap_or_default(),
            active: true,
            ..Default::default()
        };
        atomic_json(&path, &value)?;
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

fn verify(dir: &Path, id: &str, token: &str, target: Option<&Path>) -> bool {
    if token.is_empty() {
        return false;
    }
    let primary = record_path(&dir.join("leaf-tokens"), id)
        .ok()
        .map(File::open);
    let (file, legacy) = match primary {
        Some(Ok(file)) => (file, false),
        Some(Err(e)) if e.kind() != io::ErrorKind::NotFound => return false,
        _ => {
            let Ok(file) = legacy_leaf_path(dir, id).and_then(File::open) else {
                return false;
            };
            (file, true)
        }
    };
    let Ok(value) = serde_json::from_reader::<_, Value>(file) else {
        return false;
    };
    let legacy_active = legacy && value.get("active").is_none();
    let Ok(r) = serde_json::from_value::<LeafTokenRecord>(value) else {
        return false;
    };
    if !(r.active || legacy_active) || r.mode != "write" || r.run_id != id {
        return false;
    }
    if !r.workdir.is_empty() {
        let Some(target) = target else {
            return false;
        };
        if !is_path_equal_or_inside(
            &resolve_path(&target.to_string_lossy(), None),
            &resolve_path(&r.workdir, None),
        ) {
            return false;
        }
    }
    if r.token_hash.is_empty() {
        r.token.as_bytes().ct_eq(token.as_bytes()).into()
    } else {
        let hash = format!("{:x}", Sha256::digest(token.as_bytes()));
        r.token_hash.as_bytes().ct_eq(hash.as_bytes()).into()
    }
}

pub fn is_verified_leaf_worker(state_dir: &Path, target: Option<&Path>) -> bool {
    match (
        env::var("CHAIN_HOME_RUN_ID"),
        env::var("CHAIN_HOME_LEAF_TOKEN"),
    ) {
        (Ok(id), Ok(token)) => verify(state_dir, &id, &token, target),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn active_runs_prune_stale_entries_and_keep_live_order() {
        let dir = TempDir::new();
        let completed = BTreeSet::from(["done".to_owned()]);
        let read = || read_active_runs(&dir.0, &completed).unwrap();
        assert!(read().is_empty());
        assert!(
            !process_alive(0) && !process_alive(u32::MAX) && !process_alive(i32::MAX as u32 + 1)
        );
        let pid = std::process::id();
        for (id, pid, time) in [
            ("b", pid, 1),
            ("a", pid, 1),
            ("new", pid, 2),
            ("done", pid, 3),
            ("dead", 999_999_999, 4),
        ] {
            let record = ActiveRunRecord {
                run_id: id.into(),
                pid,
                started_at: time,
                ..Default::default()
            };
            write_active_run(&dir.0, &record).unwrap();
        }
        let active = dir.0.join("active-runs");
        fs::write(active.join("bad.json"), "{").unwrap();
        let ids: Vec<_> = read().into_iter().map(|r| r.run_id).collect();
        assert_eq!(ids, ["new", "a", "b"]);
        assert!(!active.join("dead.json").exists());
        assert!(!active.join("done.json").exists());
        remove_active_run(&dir.0, "a").unwrap();
        remove_active_run(&dir.0, "a").unwrap();
        assert_eq!(read().len(), 2);
        assert!(remove_active_run(&dir.0, "../a").is_err());
    }

    #[test]
    fn is_active_run_alive_validates_record_identity_and_pid() {
        let dir = TempDir::new();
        let live_pid = std::process::id();
        let other_caller = if live_pid == u32::MAX {
            1
        } else {
            live_pid + 1
        };
        let put = |id: &str, pid: u32| {
            let record = ActiveRunRecord {
                run_id: id.into(),
                pid,
                started_at: 1,
                ..Default::default()
            };
            write_active_run(&dir.0, &record).unwrap();
        };
        put("live", live_pid);
        assert!(is_active_run_alive_for_caller(&dir.0, "live", other_caller));
        assert!(!is_active_run_alive(&dir.0, "live"));
        put("dead", 999_999_999);
        assert!(!is_active_run_alive_for_caller(
            &dir.0,
            "dead",
            other_caller
        ));
        assert!(!is_active_run_alive(&dir.0, "dead"));
        put("zero", 0);
        assert!(!is_active_run_alive_for_caller(
            &dir.0,
            "zero",
            other_caller
        ));
        let mismatch = ActiveRunRecord {
            run_id: "other".into(),
            pid: live_pid,
            started_at: 1,
            ..Default::default()
        };
        let active = dir.0.join("active-runs");
        fs::write(
            active.join("mismatch.json"),
            serde_json::to_vec(&mismatch).unwrap(),
        )
        .unwrap();
        assert!(!is_active_run_alive_for_caller(
            &dir.0,
            "mismatch",
            other_caller
        ));
        fs::write(active.join("corrupt.json"), "{").unwrap();
        assert!(!is_active_run_alive_for_caller(
            &dir.0,
            "corrupt",
            other_caller
        ));
        assert!(!is_active_run_alive(&dir.0, "corrupt"));
        assert!(!is_active_run_alive_for_caller(
            &dir.0,
            "missing",
            other_caller
        ));
        assert!(!is_active_run_alive_for_caller(
            &dir.0,
            "../live",
            other_caller
        ));
        #[cfg(unix)]
        {
            let parent_pid = std::os::unix::process::parent_id();
            if parent_pid > 1 && parent_pid != live_pid {
                put("parent", parent_pid);
                assert!(is_active_run_alive(&dir.0, "parent"));
            }
        }
    }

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

    #[test]
    fn swift_token_records_use_sanitized_names_and_require_matching_identity() {
        let tmp = TempDir::new();
        let path = tmp.0.join("active_workers/run_test.json");
        atomic_json(
            &path,
            &serde_json::json!({"runId":"run.test","token":"fixture","mode":"write"}),
        )
        .unwrap();
        assert!(verify(&tmp.0, "run.test", "fixture", None));
        assert!(!verify(&tmp.0, "run_test", "fixture", None));
        assert!(!verify(&tmp.0, "run.test", "other", None));
        atomic_json(
            &path,
            &serde_json::json!({"runId":"run.test","token":"fixture","tokenHash":"invalid","mode":"write","active":true}),
        )
        .unwrap();
        assert!(!verify(&tmp.0, "run.test", "fixture", None));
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
    fn damaged_ledger_lines_are_skipped_and_the_last_line_is_terminated() {
        let tmp = TempDir::new();
        let path = tmp.0.join("ledger.jsonl");
        let broken =
            b"{\"event\":\"first\"}\nnot json\n\xff\n{\"event\":\"next\"}\n{\"event\":\"part";
        fs::write(&path, broken).unwrap();
        let names = || {
            read_events(&tmp.0)
                .unwrap()
                .into_iter()
                .map(|e| e.event)
                .collect::<Vec<_>>()
        };
        assert_eq!(names(), ["first", "next"]);
        for name in ["after", "last"] {
            append_event(
                &tmp.0,
                &LedgerEvent {
                    event: name.into(),
                    ..Default::default()
                },
            )
            .unwrap();
        }
        let bytes = fs::read(path).unwrap();
        assert!(bytes.starts_with(broken));
        assert!(bytes[broken.len()..].starts_with(b"\n{"));
        assert!(bytes.ends_with(b"\n"));
        assert_eq!(bytes.iter().filter(|&&b| b == b'\n').count(), 7);
        assert_eq!(names(), ["first", "next", "after", "last"]);
    }

    #[test]
    fn scoped_tokens_store_only_hashes_and_require_targets_inside_the_workdir() {
        let tmp = TempDir::new();
        let project = tmp.0.join("project");
        let other = tmp.0.join("project-other");
        fs::create_dir_all(project.join("nested")).unwrap();
        fs::create_dir(&other).unwrap();
        let token =
            issue_leaf_token_for(&tmp.0, "run.1", "write", Some(&project.join("nested/..")))
                .unwrap();
        assert!(!tmp.0.join("active_workers").exists());
        let text = fs::read_to_string(tmp.0.join("leaf-tokens/run.1.json")).unwrap();
        let record: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(record["runId"], "run.1");
        assert_eq!(record["mode"], "write");
        assert_eq!(
            record["workdir"],
            resolve_path(".", Some(&project)).to_string_lossy().as_ref()
        );
        assert_eq!(
            record["tokenHash"],
            format!("{:x}", Sha256::digest(token.as_bytes()))
        );
        assert_eq!(record["active"], true);
        assert!(record.get("token").is_none());
        assert!(!text.contains(&token));
        let allows = |path: Option<&Path>| verify(&tmp.0, "run.1", &token, path);
        assert!(!allows(None));
        assert!(allows(Some(&project)));
        assert!(allows(Some(&project.join("nested/new"))));
        assert!(!allows(Some(&other.join("new"))));
        assert!(!allows(Some(&project.join("../project-other/new"))));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&other, project.join("link")).unwrap();
            assert!(!allows(Some(&project.join("link/new"))));
        }
        let active = tmp.0.join("active_workers/run_1.json");
        let mut stale: LeafTokenRecord = serde_json::from_value(record).unwrap();
        stale.workdir.clear();
        atomic_json(&active, &stale).unwrap();
        assert!(!allows(Some(&other)));
        revoke_leaf_token(&tmp.0, "run.1").unwrap();
        assert!(!active.exists());
        assert!(!allows(Some(&project)));
    }

    #[test]
    fn leaf_tokens_require_active_matching_write_record() {
        let tmp = TempDir::new();
        let read = issue_leaf_token(&tmp.0, "run", "readonly").unwrap();
        assert!(!verify(&tmp.0, "run", &read, None));
        let write = issue_leaf_token(&tmp.0, "run", "write").unwrap();
        assert!(!tmp.0.join("active_workers").exists());
        assert!(verify(&tmp.0, "run", &write, None));
        assert!(!verify(&tmp.0, "run", &read, None));
        assert!(!verify(&tmp.0, "../run", &write, None));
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
        assert!(!verify(&tmp.0, "run", &write, None));
    }
}
