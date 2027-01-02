mod sessions;

use crate::paths::{is_path_equal_or_inside, resolve_path};
use chrono::{DateTime, Utc};
use serde::{de, Deserialize, Deserializer, Serialize};
use serde_json::Value;
pub(crate) use sessions::session_exists;
pub use sessions::{update_session, AuditEvidence, AuditProgress, OrcaWorkerRecord, SessionState};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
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
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provider_pool: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tree_hash: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub event_sig: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub event_key_id: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub model_downgraded: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub deletion_guarded: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub stalled: bool,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub stall_recoveries: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_passed: Option<bool>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub gate_retries: u32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub escalated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_official: Option<bool>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub test_files_changed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_tokens: Option<u64>,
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

pub const DEFAULT_LEAF_TOKEN_TTL_SEC: i64 = 14_400;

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
    #[serde(default)]
    pub issued_at: i64,
    #[serde(default)]
    pub expires_at: i64,
}

pub fn now() -> i64 {
    Utc::now().timestamp()
}

const WORKER_EVENT_DOMAIN: &str = "chain-home-worker-event:v1";

fn worker_event_signing_payload(worker: &WorkerRunSummary) -> Value {
    serde_json::json!({
        "runId": &worker.run_id,
        "engine": &worker.engine,
        "requestedModel": &worker.requested_model,
        "actualModel": &worker.actual_model,
        "providerPool": &worker.provider_pool,
        "mode": &worker.mode,
        "workdir": &worker.workdir,
        "branch": &worker.branch,
        "exitCode": worker.exit_code,
        "changeVerdict": &worker.change_verdict,
        "treeHash": &worker.tree_hash,
        "timestamp": worker.timestamp,
    })
}

pub fn sign_worker_summary(worker: &mut WorkerRunSummary, key: &[u8; 32]) -> io::Result<()> {
    let payload = worker_event_signing_payload(worker);
    let (sig, kid) = crate::receipt::sign_canonical_json(WORKER_EVENT_DOMAIN, &payload, key)?;
    worker.event_sig = sig;
    worker.event_key_id = kid;
    Ok(())
}

pub fn sign_worker_summary_with_key_path(
    worker: &mut WorkerRunSummary,
    key_path: &Path,
) -> io::Result<()> {
    let key = crate::receipt::ensure_or_load_key(key_path)?;
    sign_worker_summary(worker, &key)
}

pub fn verify_worker_summary(worker: &WorkerRunSummary, key: &[u8; 32]) -> bool {
    if worker.event_sig.is_empty() || worker.event_key_id.is_empty() {
        return false;
    }
    let payload = worker_event_signing_payload(worker);
    crate::receipt::verify_canonical_json(
        WORKER_EVENT_DOMAIN,
        &payload,
        &worker.event_sig,
        &worker.event_key_id,
        key,
    )
    .unwrap_or(false)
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

pub(crate) fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

#[cfg(unix)]
pub(crate) fn apply_no_follow(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    const O_NOFOLLOW: i32 = 0x0100;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    const O_NOFOLLOW: i32 = 0o100_000;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
    ))]
    const O_NOFOLLOW: i32 = 0o400_000;
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android"
    )))]
    const O_NOFOLLOW: i32 = 0;

    if O_NOFOLLOW != 0 {
        options.custom_flags(O_NOFOLLOW);
    }
}

pub(crate) fn check_regular_pre(
    path: &Path,
    allow_missing: bool,
) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing symlink or non-regular file: {}", path.display()),
                ));
            }
            Ok(Some(meta))
        }
        Err(e) if allow_missing && e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub(crate) fn verify_opened_regular(
    path: &Path,
    file: &File,
    pre: Option<&fs::Metadata>,
) -> io::Result<fs::Metadata> {
    let post = file.metadata()?;
    if !post.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing non-regular file: {}", path.display()),
        ));
    }
    #[cfg(unix)]
    if let Some(pre_meta) = pre {
        use std::os::unix::fs::MetadataExt;
        if pre_meta.dev() != post.dev() || pre_meta.ino() != post.ino() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "file replaced concurrently while opening: {}",
                    path.display()
                ),
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = pre;
    Ok(post)
}

pub(crate) fn with_lock<T>(lock: &Path, action: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let pre = check_regular_pre(lock, true)?;
    let mut opts = private_options();
    opts.read(true).create(true).truncate(false);
    #[cfg(unix)]
    apply_no_follow(&mut opts);
    let file = opts.open(lock)?;
    verify_opened_regular(lock, &file, pre.as_ref())?;
    file.lock()?;
    action()
}

pub fn atomic_json<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    atomic_write(path, |bytes| Ok(serde_json::to_writer(bytes, value)?))
}

pub(crate) fn atomic_write(
    path: &Path,
    write: impl FnOnce(&mut Vec<u8>) -> io::Result<()>,
) -> io::Result<()> {
    if path.parent().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing directory",
        ));
    }
    let mut bytes = Vec::new();
    write(&mut bytes)?;
    crate::fs_util::atomic_write_bytes(path, &bytes, Some(0o600))
}

pub fn append_event(dir: &Path, event: &LedgerEvent) -> io::Result<()> {
    crate::fs_util::ensure_private_dir(dir)?;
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
    crate::fs_util::ensure_private_dir(dir)?;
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
        let issued_at = now();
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
            issued_at,
            expires_at: issued_at.saturating_add(DEFAULT_LEAF_TOKEN_TTL_SEC),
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
    if !(r.active || legacy_active)
        || r.mode != "write"
        || r.run_id != id
        || r.expires_at <= 0
        || now() >= r.expires_at
    {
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
mod tests;
