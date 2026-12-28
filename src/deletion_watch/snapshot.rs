use super::{is_allowed_temp_or_cache, MAX_STOP_RETRIES};
use crate::{
    config::ChainHomeConfig,
    dataset::{self, DatasetFingerprint, DatasetFormat, FingerprintResult},
    ledger::{atomic_json, now, with_lock},
    paths::{find_git_root, resolve_path},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

pub use super::disclosure::check_unreported_deletions;

const MAX_GIT_UNTRACKED_FILES: usize = 4_096;
const MAX_NON_GIT_FILES: usize = 2_000;
const MAX_NON_GIT_DEPTH: usize = 3;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WorkspaceBaseline {
    pub is_git: bool,
    pub root: String,
    pub head_oid: String,
    pub deleted_tracked: BTreeSet<String>,
    pub typechanged_tracked: BTreeSet<String>,
    pub numstat: BTreeMap<String, (usize, usize)>,
    pub tracked_sizes: BTreeMap<String, u64>,
    pub files: BTreeMap<String, u64>,
    #[serde(default)]
    pub datasets: BTreeMap<String, DatasetFingerprint>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ObservedDeletion {
    pub target: String,
    pub kind: String,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct WatchSessionState {
    session_id: String,
    baseline: WorkspaceBaseline,
    turn_observed: Vec<ObservedDeletion>,
    stop_retries: u32,
    updated_at: i64,
}

pub(super) enum StopDecision {
    AllowClean,
    ReportedOk(Vec<String>),
    UnreportedMaxRetry(Vec<String>),
    BlockUnreported { missing: Vec<String>, retry: u32 },
}

pub(super) struct StopEvaluation {
    pub newly_observed: Vec<ObservedDeletion>,
    pub decision: StopDecision,
}

fn safe_session_key(session_id: &str) -> String {
    let digest = Sha256::digest(session_id.as_bytes());
    let mut hex = String::with_capacity(34);
    hex.push_str("s-");
    for byte in &digest[..16] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn watch_paths(state_dir: &Path, session_id: &str) -> (PathBuf, PathBuf) {
    let dir = state_dir.join("deletion-watch");
    let key = safe_session_key(session_id);
    (
        dir.join(format!("{key}.lock")),
        dir.join(format!("{key}.json")),
    )
}

fn load_watch_state(path: &Path) -> io::Result<Option<WatchSessionState>> {
    match fs::read(path) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes).ok()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn run_git_bytes(root: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .output()
        .ok()?;
    output.status.success().then_some(output.stdout)
}

fn collect_dataset_fingerprints(
    root: &Path,
    candidates: BTreeSet<String>,
    cfg: &ChainHomeConfig,
) -> BTreeMap<String, DatasetFingerprint> {
    let mut out = BTreeMap::new();
    let ds_cfg = &cfg.deletion_watch.dataset;
    if !cfg.deletion_watch.enabled || !ds_cfg.enabled || ds_cfg.max_files == 0 {
        return out;
    }
    for rel in candidates {
        if out.len() >= ds_cfg.max_files {
            break;
        }
        let full = root.join(&rel);
        if is_allowed_temp_or_cache(&full, root, cfg)
            || DatasetFormat::from_path(&full, &ds_cfg.extensions).is_none()
            || dataset::is_ignored_config_json(&full)
        {
            continue;
        }
        if let FingerprintResult::Ok(fp) = dataset::fingerprint_file(&full, ds_cfg, false, false) {
            out.insert(rel, fp);
        }
    }
    out
}

fn collect_git_dataset_candidates(root: &Path, baseline: &WorkspaceBaseline) -> BTreeSet<String> {
    let mut candidates: BTreeSet<String> = baseline.files.keys().cloned().collect();
    if let Some(stdout) = run_git_bytes(root, &["ls-files", "-z"]) {
        for rec in stdout.split(|&b| b == 0) {
            if rec.is_empty() {
                continue;
            }
            let rel = String::from_utf8_lossy(rec).into_owned();
            if !baseline.deleted_tracked.contains(&rel) {
                candidates.insert(rel);
            }
        }
    }
    candidates
}

fn capture_git_baseline(
    root: &Path,
    cfg: &ChainHomeConfig,
    with_datasets: bool,
) -> WorkspaceBaseline {
    let head_oid = run_git_bytes(root, &["rev-parse", "--verify", "-q", "HEAD"])
        .map(|b| String::from_utf8_lossy(&b).trim().to_owned())
        .unwrap_or_default();
    let mut baseline = WorkspaceBaseline {
        is_git: true,
        root: root.to_string_lossy().into_owned(),
        head_oid,
        ..Default::default()
    };
    if let Some(stdout) = run_git_bytes(root, &["status", "--porcelain=v1", "-z", "--no-renames"]) {
        for rec in stdout.split(|&b| b == 0) {
            if rec.len() < 4 {
                continue;
            }
            let rel = String::from_utf8_lossy(&rec[3..]).into_owned();
            if rel.is_empty() {
                continue;
            }
            if rec[0] == b'D' || rec[1] == b'D' {
                baseline.deleted_tracked.insert(rel);
            } else if rec[0] == b'T' || rec[1] == b'T' {
                baseline.typechanged_tracked.insert(rel);
            }
        }
    }
    if let Some(stdout) = run_git_bytes(
        root,
        &[
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--numstat",
            "-z",
            "--no-renames",
            "HEAD",
            "--",
        ],
    ) {
        for rec in stdout.split(|&b| b == 0) {
            if rec.is_empty() {
                continue;
            }
            let text = String::from_utf8_lossy(rec);
            let mut parts = text.splitn(3, '\t');
            let (Some(add_s), Some(del_s), Some(path)) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if let (Ok(add), Ok(del)) = (add_s.parse::<usize>(), del_s.parse::<usize>()) {
                if !path.is_empty() {
                    baseline.numstat.insert(path.to_owned(), (add, del));
                    if !baseline.deleted_tracked.contains(path) {
                        if let Ok(meta) = fs::symlink_metadata(root.join(path)) {
                            if meta.file_type().is_file() {
                                baseline.tracked_sizes.insert(path.to_owned(), meta.len());
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(stdout) = run_git_bytes(root, &["ls-files", "--others", "--exclude-standard", "-z"])
    {
        for rec in stdout.split(|&b| b == 0) {
            if baseline.files.len() >= MAX_GIT_UNTRACKED_FILES {
                break;
            }
            if rec.is_empty() {
                continue;
            }
            let rel = String::from_utf8_lossy(rec).into_owned();
            let full = root.join(&rel);
            let Ok(meta) = fs::symlink_metadata(&full) else {
                continue;
            };
            if !meta.file_type().is_file() || is_allowed_temp_or_cache(&full, root, cfg) {
                continue;
            }
            baseline.files.insert(rel, meta.len());
        }
    }
    if with_datasets && cfg.deletion_watch.enabled && cfg.deletion_watch.dataset.enabled {
        let candidates = collect_git_dataset_candidates(root, &baseline);
        baseline.datasets = collect_dataset_fingerprints(root, candidates, cfg);
    }
    baseline
}

fn capture_non_git_baseline(
    root: &Path,
    cfg: &ChainHomeConfig,
    with_datasets: bool,
) -> WorkspaceBaseline {
    let mut baseline = WorkspaceBaseline {
        is_git: false,
        root: root.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let mut queue: VecDeque<(PathBuf, String, usize)> =
        VecDeque::from([(root.to_owned(), String::new(), 0)]);
    while let Some((dir, prefix, depth)) = queue.pop_front() {
        if baseline.files.len() >= MAX_NON_GIT_FILES {
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if baseline.files.len() >= MAX_NON_GIT_FILES {
                break;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == ".git" || name == "node_modules" {
                continue;
            }
            let full = entry.path();
            if is_allowed_temp_or_cache(&full, root, cfg) {
                continue;
            }
            let rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            if ft.is_file() {
                if let Ok(meta) = entry.metadata() {
                    baseline.files.insert(rel, meta.len());
                }
            } else if ft.is_dir() && depth < MAX_NON_GIT_DEPTH {
                queue.push_back((full, rel, depth + 1));
            }
        }
    }
    if with_datasets && cfg.deletion_watch.enabled && cfg.deletion_watch.dataset.enabled {
        let candidates: BTreeSet<String> = baseline.files.keys().cloned().collect();
        baseline.datasets = collect_dataset_fingerprints(root, candidates, cfg);
    }
    baseline
}

pub fn capture_baseline(base: &Path, cfg: &ChainHomeConfig) -> WorkspaceBaseline {
    let resolved = resolve_path(".", Some(base));
    if let Some(git_root) = find_git_root(&resolved) {
        capture_git_baseline(&git_root, cfg, true)
    } else {
        capture_non_git_baseline(&resolved, cfg, true)
    }
}

fn is_file_truncated(old_size: u64, new_size: u64, cfg: &ChainHomeConfig) -> bool {
    if old_size == 0 || new_size >= old_size {
        return false;
    }
    if new_size == 0 {
        return true;
    }
    let min_bytes = cfg.deletion_watch.truncate_min_bytes as u64;
    let pct = cfg.deletion_watch.truncate_min_percent as u128;
    old_size >= min_bytes
        && (old_size.saturating_sub(new_size) as u128) * 100 >= (old_size as u128) * pct
}

fn baseline_tracked_size(root: &Path, baseline: &WorkspaceBaseline, path: &str) -> Option<u64> {
    if let Some(&size) = baseline.tracked_sizes.get(path) {
        return Some(size);
    }
    let head_ref = if baseline.head_oid.is_empty() {
        "HEAD"
    } else {
        baseline.head_oid.as_str()
    };
    let spec = format!("{head_ref}:{path}");
    let out = run_git_bytes(root, &["cat-file", "-s", &spec])?;
    String::from_utf8_lossy(&out).trim().parse::<u64>().ok()
}

fn detect_committed_truncations(
    root: &Path,
    baseline: &WorkspaceBaseline,
    current: &WorkspaceBaseline,
    cfg: &ChainHomeConfig,
    newly_deleted: &mut BTreeSet<String>,
    observed: &mut Vec<ObservedDeletion>,
) {
    let Some(stdout) = run_git_bytes(
        root,
        &[
            "diff",
            "--diff-filter=M",
            "--name-only",
            "-z",
            "--no-renames",
            &baseline.head_oid,
            "HEAD",
            "--",
        ],
    ) else {
        return;
    };
    for rec in stdout.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let rel = String::from_utf8_lossy(rec).into_owned();
        if newly_deleted.contains(&rel) || current.deleted_tracked.contains(&rel) {
            continue;
        }
        let cur_size = fs::symlink_metadata(root.join(&rel))
            .ok()
            .filter(|m| m.file_type().is_file())
            .map(|m| m.len());
        let (Some(new_bytes), Some(old_bytes)) =
            (cur_size, baseline_tracked_size(root, baseline, &rel))
        else {
            continue;
        };
        if is_file_truncated(old_bytes, new_bytes, cfg) {
            newly_deleted.insert(rel.clone());
            observed.push(ObservedDeletion {
                target: rel,
                kind: "truncated_tracked".into(),
                detail: if new_bytes == 0 {
                    "file emptied to 0 bytes in commit".into()
                } else {
                    format!("shrunk from {old_bytes} to {new_bytes} bytes in commit")
                },
            });
        }
    }
}

fn non_regular_file_kind(ft: fs::FileType) -> &'static str {
    if ft.is_symlink() {
        "symlink"
    } else if ft.is_dir() {
        "directory"
    } else {
        "non-regular file"
    }
}

fn detect_committed_typechanges(
    root: &Path,
    baseline: &WorkspaceBaseline,
    current: &WorkspaceBaseline,
    newly_deleted: &mut BTreeSet<String>,
    observed: &mut Vec<ObservedDeletion>,
) {
    let Some(stdout) = run_git_bytes(
        root,
        &[
            "diff",
            "--diff-filter=T",
            "--name-only",
            "-z",
            "--no-renames",
            &baseline.head_oid,
            "HEAD",
            "--",
        ],
    ) else {
        return;
    };
    for rec in stdout.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let rel = String::from_utf8_lossy(rec).into_owned();
        if baseline.deleted_tracked.contains(&rel)
            || baseline.typechanged_tracked.contains(&rel)
            || current.deleted_tracked.contains(&rel)
            || newly_deleted.contains(&rel)
        {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(root.join(&rel)) {
            if !meta.file_type().is_file() {
                newly_deleted.insert(rel.clone());
                observed.push(ObservedDeletion {
                    target: rel,
                    kind: "file_type_changed".into(),
                    detail: format!(
                        "tracked file replaced with {} in commit",
                        non_regular_file_kind(meta.file_type())
                    ),
                });
            }
        }
    }
}

fn detect_committed_deletions(
    root: &Path,
    baseline: &WorkspaceBaseline,
    current: &WorkspaceBaseline,
    cfg: &ChainHomeConfig,
    newly_deleted: &mut BTreeSet<String>,
    observed: &mut Vec<ObservedDeletion>,
) {
    if !baseline.is_git
        || baseline.head_oid.is_empty()
        || current.head_oid.is_empty()
        || baseline.head_oid == current.head_oid
    {
        return;
    }
    if let Some(stdout) = run_git_bytes(
        root,
        &[
            "diff",
            "--diff-filter=D",
            "--name-only",
            "-z",
            "--no-renames",
            &baseline.head_oid,
            "HEAD",
            "--",
        ],
    ) {
        for rec in stdout.split(|&b| b == 0) {
            if rec.is_empty() {
                continue;
            }
            let rel = String::from_utf8_lossy(rec).into_owned();
            if !baseline.deleted_tracked.contains(&rel) && newly_deleted.insert(rel.clone()) {
                observed.push(ObservedDeletion {
                    target: rel,
                    kind: "deleted_tracked".into(),
                    detail: "tracked file deleted in commit".into(),
                });
            }
        }
    }
    detect_committed_typechanges(root, baseline, current, newly_deleted, observed);
    detect_committed_truncations(root, baseline, current, cfg, newly_deleted, observed);
}

fn detect_tracked_changes(
    root: &Path,
    baseline: &WorkspaceBaseline,
    current: &WorkspaceBaseline,
    cfg: &ChainHomeConfig,
    observed: &mut Vec<ObservedDeletion>,
) {
    let mut newly_deleted = BTreeSet::new();
    for path in &current.deleted_tracked {
        if !baseline.deleted_tracked.contains(path) {
            newly_deleted.insert(path.clone());
            observed.push(ObservedDeletion {
                target: path.clone(),
                kind: "deleted_tracked".into(),
                detail: "tracked file deleted".into(),
            });
        }
    }
    detect_committed_deletions(root, baseline, current, cfg, &mut newly_deleted, observed);
    for path in &current.typechanged_tracked {
        if baseline.typechanged_tracked.contains(path)
            || newly_deleted.contains(path)
            || current.deleted_tracked.contains(path)
        {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(root.join(path)) {
            if !meta.file_type().is_file() {
                newly_deleted.insert(path.clone());
                observed.push(ObservedDeletion {
                    target: path.clone(),
                    kind: "file_type_changed".into(),
                    detail: format!(
                        "tracked file replaced with {}",
                        non_regular_file_kind(meta.file_type())
                    ),
                });
            }
        }
    }
    let mut stat_keys: BTreeSet<&String> = baseline.numstat.keys().collect();
    stat_keys.extend(current.numstat.keys());
    for path in stat_keys {
        if newly_deleted.contains(path) || current.deleted_tracked.contains(path) {
            continue;
        }
        let (b_add, b_del) = baseline.numstat.get(path).copied().unwrap_or((0, 0));
        let (c_add, c_del) = current.numstat.get(path).copied().unwrap_or((0, 0));
        let delta_del = c_del.saturating_sub(b_del);
        let delta_add = c_add.saturating_sub(b_add);
        let cur_size = fs::symlink_metadata(root.join(path))
            .ok()
            .filter(|m| m.file_type().is_file())
            .map(|m| m.len());
        if delta_del >= cfg.deletion_watch.truncate_min_lines
            && delta_del > delta_add.saturating_mul(3)
        {
            observed.push(ObservedDeletion {
                target: path.clone(),
                kind: "truncated_tracked".into(),
                detail: format!("-{delta_del}/+{delta_add} lines"),
            });
        } else if let Some(new_bytes) = cur_size {
            if let Some(old_bytes) = baseline_tracked_size(root, baseline, path) {
                if is_file_truncated(old_bytes, new_bytes, cfg) {
                    observed.push(ObservedDeletion {
                        target: path.clone(),
                        kind: "truncated_tracked".into(),
                        detail: if new_bytes == 0 {
                            "file emptied to 0 bytes".into()
                        } else {
                            format!("shrunk from {old_bytes} to {new_bytes} bytes")
                        },
                    });
                }
            } else if (delta_del > 0 || (b_add > 0 && c_add == 0)) && new_bytes == 0 {
                observed.push(ObservedDeletion {
                    target: path.clone(),
                    kind: "truncated_tracked".into(),
                    detail: "file emptied to 0 bytes".into(),
                });
            }
        }
    }
}

fn is_unreadable_dataset_reason(reason: &str) -> bool {
    !matches!(
        reason,
        "file_too_large"
            | "too_large"
            | "zip_entry_too_large"
            | "zip_workbook_too_large"
            | "too_many_zip_entries"
            | "too_many_columns"
            | "zip64_unsupported"
            | "unsupported_zip_method"
            | "sqlite3_unavailable"
            | "sqlite3_output_too_large"
            | "sqlite3_timeout"
            | "not_tabular_json"
            | "ignored_config_json"
            | "unsupported_format"
    )
}

fn detect_dataset_changes(
    root: &Path,
    baseline: &WorkspaceBaseline,
    cfg: &ChainHomeConfig,
    already_reported: &BTreeSet<String>,
    observed: &mut Vec<ObservedDeletion>,
) {
    let ds_cfg = &cfg.deletion_watch.dataset;
    if !ds_cfg.enabled || baseline.datasets.is_empty() {
        return;
    }
    for (path, before_fp) in &baseline.datasets {
        let full = root.join(path);
        if already_reported.contains(path) || is_allowed_temp_or_cache(&full, root, cfg) {
            continue;
        }
        match fs::symlink_metadata(&full) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                observed.push(ObservedDeletion {
                    target: path.clone(),
                    kind: "deleted_file".into(),
                    detail: "dataset file vanished".into(),
                });
                continue;
            }
            Err(_) => {
                observed.push(ObservedDeletion {
                    target: path.clone(),
                    kind: "dataset_unreadable".into(),
                    detail: "dataset became unreadable (metadata_error)".into(),
                });
                continue;
            }
            Ok(meta) if !meta.file_type().is_file() => {
                observed.push(ObservedDeletion {
                    target: path.clone(),
                    kind: "dataset_type_changed".into(),
                    detail: format!(
                        "dataset file replaced with {}",
                        non_regular_file_kind(meta.file_type())
                    ),
                });
                continue;
            }
            Ok(_) => {}
        }
        let Some(sig) = dataset::stat_signature(&full) else {
            observed.push(ObservedDeletion {
                target: path.clone(),
                kind: "dataset_unreadable".into(),
                detail: "dataset became unreadable (stat_unavailable)".into(),
            });
            continue;
        };
        if sig.can_trust_skip() && sig == before_fp.signature() {
            continue;
        }
        match dataset::fingerprint_file(&full, ds_cfg, false, true) {
            FingerprintResult::Ok(after_fp) => {
                observed.extend(
                    dataset::compare_fingerprints(before_fp, &after_fp, ds_cfg)
                        .into_iter()
                        .map(|issue| ObservedDeletion {
                            target: path.clone(),
                            kind: issue.kind,
                            detail: issue.detail,
                        }),
                );
            }
            FingerprintResult::Skipped(reason) if is_unreadable_dataset_reason(&reason) => {
                observed.push(ObservedDeletion {
                    target: path.clone(),
                    kind: "dataset_unreadable".into(),
                    detail: format!("dataset became unreadable ({reason})"),
                });
            }
            FingerprintResult::Skipped(_) => (),
        }
    }
}

pub fn detect_silent_changes(
    baseline: &WorkspaceBaseline,
    cfg: &ChainHomeConfig,
) -> Vec<ObservedDeletion> {
    let root = PathBuf::from(&baseline.root);
    if !root.is_dir() {
        return vec![];
    }
    let current = if baseline.is_git {
        capture_git_baseline(&root, cfg, false)
    } else {
        capture_non_git_baseline(&root, cfg, false)
    };
    let mut observed = Vec::new();
    detect_tracked_changes(&root, baseline, &current, cfg, &mut observed);

    for (path, &old_size) in &baseline.files {
        let full = root.join(path);
        if is_allowed_temp_or_cache(&full, &root, cfg) {
            continue;
        }
        match current.files.get(path) {
            Some(&new_size) => {
                if is_file_truncated(old_size, new_size, cfg) {
                    observed.push(ObservedDeletion {
                        target: path.clone(),
                        kind: "truncated_file".into(),
                        detail: format!("shrunk from {old_size} to {new_size} bytes"),
                    });
                }
            }
            None => match fs::symlink_metadata(&full) {
                Err(_) => observed.push(ObservedDeletion {
                    target: path.clone(),
                    kind: "deleted_file".into(),
                    detail: format!("file vanished (was {old_size} bytes)"),
                }),
                Ok(meta) if meta.file_type().is_file() => {
                    let new_size = meta.len();
                    if is_file_truncated(old_size, new_size, cfg) {
                        observed.push(ObservedDeletion {
                            target: path.clone(),
                            kind: "truncated_file".into(),
                            detail: format!("shrunk from {old_size} to {new_size} bytes"),
                        });
                    }
                }
                Ok(meta) => observed.push(ObservedDeletion {
                    target: path.clone(),
                    kind: "file_type_changed".into(),
                    detail: format!(
                        "regular file replaced with {} (was {old_size} bytes)",
                        non_regular_file_kind(meta.file_type())
                    ),
                }),
            },
        }
    }
    let already_reported: BTreeSet<String> = observed.iter().map(|o| o.target.clone()).collect();
    detect_dataset_changes(&root, baseline, cfg, &already_reported, &mut observed);
    observed
}

fn merge_observed(
    state: &mut WatchSessionState,
    incoming: Vec<ObservedDeletion>,
) -> Vec<ObservedDeletion> {
    let mut newly_added = Vec::new();
    for item in incoming {
        let dup = state
            .turn_observed
            .iter()
            .any(|prev| prev.target == item.target && prev.kind == item.kind);
        if !dup {
            state.turn_observed.push(item.clone());
            newly_added.push(item);
        }
    }
    newly_added
}

pub(super) fn reset_watch_state(
    state_dir: &Path,
    session_id: &str,
    base: &Path,
    cfg: &ChainHomeConfig,
) -> io::Result<()> {
    let (lock, path) = watch_paths(state_dir, session_id);
    if let Some(dir) = lock.parent() {
        fs::create_dir_all(dir)?;
    }
    with_lock(&lock, || {
        let state = WatchSessionState {
            session_id: session_id.to_owned(),
            baseline: capture_baseline(base, cfg),
            turn_observed: vec![],
            stop_retries: 0,
            updated_at: now(),
        };
        atomic_json(&path, &state)
    })
}

pub(super) fn ensure_watch_state(
    state_dir: &Path,
    session_id: &str,
    base: &Path,
    cfg: &ChainHomeConfig,
) -> io::Result<()> {
    let (lock, path) = watch_paths(state_dir, session_id);
    if let Some(dir) = lock.parent() {
        fs::create_dir_all(dir)?;
    }
    with_lock(&lock, || {
        if load_watch_state(&path)?.is_some() {
            return Ok(());
        }
        let state = WatchSessionState {
            session_id: session_id.to_owned(),
            baseline: capture_baseline(base, cfg),
            turn_observed: vec![],
            stop_retries: 0,
            updated_at: now(),
        };
        atomic_json(&path, &state)
    })
}

pub(super) fn record_post_tool_changes(
    state_dir: &Path,
    session_id: &str,
    base: &Path,
    cfg: &ChainHomeConfig,
) -> io::Result<Vec<ObservedDeletion>> {
    let (lock, path) = watch_paths(state_dir, session_id);
    if let Some(dir) = lock.parent() {
        fs::create_dir_all(dir)?;
    }
    with_lock(&lock, || {
        let Some(mut state) = load_watch_state(&path)? else {
            let init = WatchSessionState {
                session_id: session_id.to_owned(),
                baseline: capture_baseline(base, cfg),
                turn_observed: vec![],
                stop_retries: 0,
                updated_at: now(),
            };
            atomic_json(&path, &init)?;
            return Ok(vec![]);
        };
        let detected = detect_silent_changes(&state.baseline, cfg);
        let newly_added = merge_observed(&mut state, detected);
        if !newly_added.is_empty() {
            state.updated_at = now();
            atomic_json(&path, &state)?;
        }
        Ok(newly_added)
    })
}

pub(super) fn evaluate_stop(
    state_dir: &Path,
    session_id: &str,
    response_text: &str,
    base: &Path,
    cfg: &ChainHomeConfig,
) -> io::Result<StopEvaluation> {
    let (lock, path) = watch_paths(state_dir, session_id);
    if let Some(dir) = lock.parent() {
        fs::create_dir_all(dir)?;
    }
    with_lock(&lock, || {
        let Some(mut state) = load_watch_state(&path)? else {
            let init = WatchSessionState {
                session_id: session_id.to_owned(),
                baseline: capture_baseline(base, cfg),
                turn_observed: vec![],
                stop_retries: 0,
                updated_at: now(),
            };
            atomic_json(&path, &init)?;
            return Ok(StopEvaluation {
                newly_observed: vec![],
                decision: StopDecision::AllowClean,
            });
        };
        let detected = detect_silent_changes(&state.baseline, cfg);
        let newly_observed = merge_observed(&mut state, detected);
        if state.turn_observed.is_empty() || !cfg.deletion_watch.stop_on_unreported {
            state.baseline = capture_baseline(base, cfg);
            state.turn_observed.clear();
            state.stop_retries = 0;
            state.updated_at = now();
            atomic_json(&path, &state)?;
            return Ok(StopEvaluation {
                newly_observed,
                decision: StopDecision::AllowClean,
            });
        }
        let missing = check_unreported_deletions(&state.turn_observed, response_text);
        if missing.is_empty() {
            let targets: Vec<String> = state
                .turn_observed
                .iter()
                .map(|o| o.target.clone())
                .collect();
            state.baseline = capture_baseline(base, cfg);
            state.turn_observed.clear();
            state.stop_retries = 0;
            state.updated_at = now();
            atomic_json(&path, &state)?;
            return Ok(StopEvaluation {
                newly_observed,
                decision: StopDecision::ReportedOk(targets),
            });
        }
        if state.stop_retries >= MAX_STOP_RETRIES {
            state.baseline = capture_baseline(base, cfg);
            state.turn_observed.clear();
            state.stop_retries = 0;
            state.updated_at = now();
            atomic_json(&path, &state)?;
            return Ok(StopEvaluation {
                newly_observed,
                decision: StopDecision::UnreportedMaxRetry(missing),
            });
        }
        state.stop_retries += 1;
        let retry = state.stop_retries;
        state.updated_at = now();
        atomic_json(&path, &state)?;
        Ok(StopEvaluation {
            newly_observed,
            decision: StopDecision::BlockUnreported { missing, retry },
        })
    })
}
