use crate::{
    config::{ChainHomeConfig, ProtectedPathConfig},
    deletion_watch::{self, WorkspaceBaseline},
    ledger::now,
    receipt::{self, ReceiptKind, SignedReceipt},
    runner::{
        attestation::{self, TreeFingerprint},
        guard::is_protected_change,
        tree::Tree,
    },
    static_audit::{evaluate_static_audit, DiffOptions},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
};

const MAX_COPY_DEPTH: usize = 64;
const MAX_TX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_GIT_INTERNAL_BYTES: u64 = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloneStrategy {
    ApfsCow,
    RecursiveCopy,
}

impl CloneStrategy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ApfsCow => "apfs_cow",
            Self::RecursiveCopy => "recursive_copy",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TxCommitReceipt {
    pub tx_id: String,
    pub repo_hash: String,
    pub clone_strategy: CloneStrategy,
    pub before_tree: String,
    pub after_tree: String,
    pub changed_files: Vec<String>,
    pub deleted_files: Vec<String>,
    pub committed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxVerification {
    pub passed: bool,
    pub reasons: Vec<String>,
    pub changed_files: Vec<String>,
    pub deleted_files: Vec<String>,
    pub after_tree: String,
}

pub struct TxCommitOutcome {
    pub receipt: TxCommitReceipt,
    pub signed: Option<SignedReceipt<TxCommitReceipt>>,
}

pub struct WorkspaceTx {
    tx_id: String,
    repo_root: PathBuf,
    tx_root: PathBuf,
    workspace: PathBuf,
    strategy: CloneStrategy,
    before_fp: TreeFingerprint,
    before_git_internals_hash: String,
    before_tree: Tree,
    before_watch: WorkspaceBaseline,
    committed: bool,
}

enum BackupEntry {
    File {
        dst: PathBuf,
        bytes: Vec<u8>,
        #[cfg(unix)]
        mode: u32,
    },
    Symlink {
        dst: PathBuf,
        target: PathBuf,
        is_dir: bool,
    },
    Absent {
        dst: PathBuf,
    },
}

fn sanitize_tx_id(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(48)
        .collect();
    if cleaned.is_empty() {
        "tx".into()
    } else {
        cleaned
    }
}

fn hash_optional_regular_file(hasher: &mut Sha256, label: &[u8], path: &Path) -> io::Result<()> {
    hasher.update(label);
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            hasher.update(b":absent\0");
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() > MAX_GIT_INTERNAL_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "git internal file replaced with symlink or oversized file",
        ));
    }
    let mut buf = Vec::new();
    fs::File::open(path)?
        .take(meta.len() + 1)
        .read_to_end(&mut buf)?;
    hasher.update(b":present:");
    hasher.update((buf.len() as u64).to_be_bytes());
    hasher.update(&buf);
    Ok(())
}

fn hash_hooks_dir(
    hasher: &mut Sha256,
    dir: &Path,
    prefix: &str,
    depth: usize,
    count: &mut usize,
) -> io::Result<()> {
    if depth > 8 || *count >= 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            ".git/hooks nesting or file count limit exceeded",
        ));
    }
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            ".git/hooks must be a real directory",
        ));
    }
    let mut entries: Vec<_> = fs::read_dir(dir)?
        .collect::<io::Result<Vec<_>>>()?
        .into_iter()
        .map(|e| e.file_name())
        .collect();
    entries.sort();
    for name in entries {
        let child = dir.join(&name);
        let label = format!("{prefix}{}", name.to_string_lossy());
        let child_meta = fs::symlink_metadata(&child)?;
        if child_meta.file_type().is_dir() {
            hash_hooks_dir(hasher, &child, &format!("{label}/"), depth + 1, count)?;
        } else {
            *count += 1;
            hash_optional_regular_file(hasher, label.as_bytes(), &child)?;
        }
    }
    Ok(())
}

fn hash_git_internals(root: &Path) -> io::Result<String> {
    let git_dir = root.join(".git");
    let git_meta = fs::symlink_metadata(&git_dir)?;
    if git_meta.file_type().is_symlink() || !git_meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "WorkspaceTx requires a standalone .git directory",
        ));
    }
    let mut hasher = Sha256::new();
    hash_optional_regular_file(&mut hasher, b"config", &git_dir.join("config"))?;
    hash_optional_regular_file(
        &mut hasher,
        b"config.worktree",
        &git_dir.join("config.worktree"),
    )?;
    hash_optional_regular_file(&mut hasher, b"exclude", &git_dir.join("info/exclude"))?;
    hash_optional_regular_file(&mut hasher, b"attributes", &git_dir.join("info/attributes"))?;
    let mut count = 0usize;
    hash_hooks_dir(&mut hasher, &git_dir.join("hooks"), "hooks/", 0, &mut count)?;
    Ok(format!("{:x}", hasher.finalize()))
}

fn copy_entry(src: &Path, dst: &Path, depth: usize) -> io::Result<()> {
    if depth > MAX_COPY_DEPTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "workspace copy depth limit exceeded",
        ));
    }
    let meta = fs::symlink_metadata(src)?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        let target = fs::read_link(src)?;
        create_symlink(&target, dst, src.is_dir())?;
        return Ok(());
    }
    if ft.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_entry(&entry.path(), &dst.join(entry.file_name()), depth + 1)?;
        }
        #[cfg(unix)]
        fs::set_permissions(dst, meta.permissions())?;
        return Ok(());
    }
    if ft.is_file() {
        fs::copy(src, dst)?;
        #[cfg(unix)]
        fs::set_permissions(dst, meta.permissions())?;
    }
    Ok(())
}

fn create_symlink(target: &Path, dst: &Path, is_dir: bool) -> io::Result<()> {
    #[cfg(unix)]
    {
        let _ = is_dir;
        std::os::unix::fs::symlink(target, dst)
    }
    #[cfg(windows)]
    {
        if is_dir {
            std::os::windows::fs::symlink_dir(target, dst)
        } else {
            std::os::windows::fs::symlink_file(target, dst)
        }
    }
}

fn clone_repo_dir(src: &Path, dst: &Path) -> io::Result<CloneStrategy> {
    fs::create_dir_all(dst)?;
    #[cfg(target_os = "macos")]
    {
        let status = std::process::Command::new("/bin/cp")
            .args(["-c", "-R"])
            .arg(src.join("."))
            .arg(dst)
            .status();
        if status.is_ok_and(|s| s.success()) {
            return Ok(CloneStrategy::ApfsCow);
        }
        drop(fs::remove_dir_all(dst));
        fs::create_dir_all(dst)?;
    }
    copy_entry(src, dst, 0)?;
    Ok(CloneStrategy::RecursiveCopy)
}

pub(crate) fn validate_safe_rel_path(rel: &str) -> io::Result<PathBuf> {
    if rel.is_empty() || rel.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty or NUL transaction path",
        ));
    }
    let path = Path::new(rel);
    if path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("absolute path rejected in transaction: {rel}"),
        ));
    }
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(part) => {
                if part
                    .to_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case(".git"))
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "transaction cannot mutate .git internals",
                    ));
                }
                clean.push(part);
            }
            Component::CurDir => (),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("traversal component rejected in transaction: {rel}"),
                ));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty normalized transaction path",
        ));
    }
    Ok(clean)
}

fn ensure_no_escaping_parent_symlink(root: &Path, rel: &Path) -> io::Result<()> {
    let real_root = fs::canonicalize(root)?;
    let mut current = real_root;
    if let Some(parent) = rel.parent() {
        for comp in parent.components() {
            current.push(comp);
            match fs::symlink_metadata(&current) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "symlink parent directory rejected during transaction",
                    ));
                }
                Ok(_) => (),
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

fn check_symlink_escape(root: &Path, rel: &Path) -> io::Result<()> {
    let full = root.join(rel);
    let Ok(meta) = fs::symlink_metadata(&full) else {
        return Ok(());
    };
    if !meta.file_type().is_symlink() {
        return Ok(());
    }
    let target = fs::read_link(&full)?;
    if target.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "absolute symlink rejected in transaction",
        ));
    }
    let mut depth: isize = rel
        .parent()
        .map(|p| p.components().count() as isize)
        .unwrap_or(0);
    for comp in target.components() {
        match comp {
            Component::CurDir => (),
            Component::Normal(part) => {
                if part
                    .to_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case(".git"))
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "symlink targeting .git internals rejected in transaction",
                    ));
                }
                depth += 1;
            }
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "relative symlink escapes workspace root",
                    ));
                }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "unsafe symlink prefix rejected in transaction",
                ));
            }
        }
    }
    Ok(())
}

fn snapshot_target(dst: &Path) -> io::Result<BackupEntry> {
    match fs::symlink_metadata(dst) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(BackupEntry::Absent {
            dst: dst.to_owned(),
        }),
        Err(e) => Err(e),
        Ok(meta) if meta.file_type().is_symlink() => Ok(BackupEntry::Symlink {
            dst: dst.to_owned(),
            target: fs::read_link(dst)?,
            is_dir: dst.is_dir(),
        }),
        Ok(meta) if meta.file_type().is_file() => {
            if meta.len() > MAX_TX_FILE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "existing file exceeds transaction snapshot limit",
                ));
            }
            let bytes = fs::read(dst)?;
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                meta.permissions().mode()
            };
            Ok(BackupEntry::File {
                dst: dst.to_owned(),
                bytes,
                #[cfg(unix)]
                mode,
            })
        }
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "refusing to overwrite or delete directory in transaction",
        )),
    }
}

fn restore_journal(journal: Vec<BackupEntry>) {
    for entry in journal.into_iter().rev() {
        let res = match entry {
            BackupEntry::Absent { dst } => match fs::remove_file(&dst) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            },
            BackupEntry::Symlink {
                dst,
                target,
                is_dir,
            } => {
                drop(fs::remove_file(&dst));
                create_symlink(&target, &dst, is_dir)
            }
            BackupEntry::File {
                dst,
                bytes,
                #[cfg(unix)]
                mode,
            } => {
                let parent = dst.parent().unwrap_or_else(|| Path::new("."));
                let tmp = parent.join(format!(
                    ".chain-home-tx-rb-{:016x}.tmp",
                    rand::random::<u64>()
                ));
                let mut opts = OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let wr = opts.open(&tmp).and_then(|mut f| {
                    f.write_all(&bytes)?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        f.set_permissions(fs::Permissions::from_mode(mode))?;
                    }
                    f.sync_all()
                });
                match wr.and_then(|()| fs::rename(&tmp, &dst)) {
                    Ok(()) => Ok(()),
                    Err(e) => {
                        drop(fs::remove_file(&tmp));
                        Err(e)
                    }
                }
            }
        };
        if let Err(e) = res {
            eprintln!("chain-home: transaction rollback step failed: {e}");
        }
    }
}

fn atomic_copy_file(src: &Path, dst: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        let target = fs::read_link(src)?;
        if let Ok(existing) = fs::symlink_metadata(dst) {
            if existing.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "refusing to overwrite directory with symlink",
                ));
            }
            fs::remove_file(dst)?;
        }
        return create_symlink(&target, dst, src.is_dir());
    }
    if !meta.file_type().is_file() || meta.len() > MAX_TX_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "transaction commit only supports regular files up to 64 MiB and safe symlinks",
        ));
    }
    let parent = dst.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "destination needs parent dir")
    })?;
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(".chain-home-tx-{:016x}.tmp", rand::random::<u64>()));
    let data = fs::read(src)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = opts.open(&tmp).and_then(|mut file| {
        file.write_all(&data)?;
        #[cfg(unix)]
        file.set_permissions(meta.permissions())?;
        file.sync_all()
    });
    if let Err(e) = write_res {
        drop(fs::remove_file(&tmp));
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, dst) {
        drop(fs::remove_file(&tmp));
        return Err(e);
    }
    Ok(())
}

impl WorkspaceTx {
    pub fn begin(
        repo_root: &Path,
        state_dir: &Path,
        tx_id: &str,
        cfg: &ChainHomeConfig,
    ) -> io::Result<Self> {
        let before_git_internals_hash = hash_git_internals(repo_root)?;
        let before_fp = attestation::capture_tree_fingerprint(repo_root)?;
        let before_tree = Tree::read(repo_root)?;
        let before_watch = deletion_watch::capture_baseline(repo_root, cfg);
        let safe_id = sanitize_tx_id(tx_id);
        let parent = state_dir.join("tx");
        if !parent.exists() {
            let mut pbuilder = fs::DirBuilder::new();
            pbuilder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                pbuilder.mode(0o700);
            }
            pbuilder.create(&parent)?;
        }
        let tx_root = parent.join(format!(
            "tx-{safe_id}-{:012x}",
            rand::random::<u64>() & 0xffff_ffff_ffff
        ));
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut b = fs::DirBuilder::new();
            b.mode(0o700);
            b
        };
        #[cfg(not(unix))]
        let builder = fs::DirBuilder::new();
        builder.create(&tx_root)?;
        let workspace = tx_root.join("workspace");
        let strategy = match clone_repo_dir(repo_root, &workspace) {
            Ok(s) => s,
            Err(e) => {
                drop(fs::remove_dir_all(&tx_root));
                return Err(e);
            }
        };
        Ok(Self {
            tx_id: safe_id,
            repo_root: repo_root.to_owned(),
            tx_root,
            workspace,
            strategy,
            before_fp,
            before_git_internals_hash,
            before_tree,
            before_watch,
            committed: false,
        })
    }

    pub fn workdir(&self) -> &Path {
        &self.workspace
    }

    pub fn strategy(&self) -> CloneStrategy {
        self.strategy
    }

    pub(crate) fn before_tree(&self) -> &Tree {
        &self.before_tree
    }

    pub fn verify_before_commit(
        &self,
        cfg: &ChainHomeConfig,
        protected_paths: &[ProtectedPathConfig],
        allow_deletions: bool,
        max_deletions_cap: Option<usize>,
    ) -> io::Result<TxVerification> {
        let mut reasons = Vec::new();
        match hash_git_internals(&self.workspace) {
            Ok(hash) if hash == self.before_git_internals_hash => (),
            Ok(_) => reasons.push(".git internals modified inside transaction clone".into()),
            Err(e) => reasons.push(format!(".git internals check failed: {e}")),
        }
        if !reasons.is_empty() {
            return Ok(TxVerification {
                passed: false,
                reasons,
                changed_files: Vec::new(),
                deleted_files: Vec::new(),
                after_tree: String::new(),
            });
        }
        let after_tree = Tree::read(&self.workspace)?;
        let after_fp = attestation::capture_tree_fingerprint(&self.workspace)?;
        if after_fp.exclude_hash != self.before_fp.exclude_hash {
            reasons.push("ignore/exclude rules modified inside transaction clone".into());
        }
        let (changed_files, deleted_files) =
            self.classify_changes(&after_tree, protected_paths, &mut reasons)?;
        self.check_deletions_and_audit(
            cfg,
            &after_tree,
            !changed_files.is_empty() || !deleted_files.is_empty(),
            allow_deletions,
            max_deletions_cap,
            &mut reasons,
        )?;
        Ok(TxVerification {
            passed: reasons.is_empty(),
            reasons,
            changed_files,
            deleted_files,
            after_tree: after_fp.tree_hash,
        })
    }

    fn classify_changes(
        &self,
        after_tree: &Tree,
        protected_paths: &[ProtectedPathConfig],
        reasons: &mut Vec<String>,
    ) -> io::Result<(Vec<String>, Vec<String>)> {
        let all_changed = after_tree.changed_files(&self.workspace, &self.before_tree)?;
        let mut changed_files = Vec::new();
        let mut deleted_files = Vec::new();
        let mut seen = BTreeSet::new();
        for raw in all_changed {
            if !seen.insert(raw.clone()) {
                continue;
            }
            let rel = match validate_safe_rel_path(&raw) {
                Ok(p) => p,
                Err(e) => {
                    reasons.push(format!("unsafe path {raw}: {e}"));
                    continue;
                }
            };
            if is_protected_change(&rel, &self.workspace, &self.workspace, protected_paths)
                || is_protected_change(&rel, &self.repo_root, &self.repo_root, protected_paths)
            {
                reasons.push(format!("protected path modified: {raw}"));
                continue;
            }
            if let Err(e) = ensure_no_escaping_parent_symlink(&self.workspace, &rel) {
                reasons.push(format!("unsafe parent symlink {raw}: {e}"));
                continue;
            }
            if let Err(e) = check_symlink_escape(&self.workspace, &rel) {
                reasons.push(format!("unsafe symlink {raw}: {e}"));
                continue;
            }
            if fs::symlink_metadata(self.workspace.join(&rel)).is_ok() {
                changed_files.push(raw);
            } else if fs::symlink_metadata(self.repo_root.join(&rel))
                .is_ok_and(|m| m.file_type().is_dir())
            {
                reasons.push(format!("directory deletion unsupported in tx: {raw}"));
            } else {
                deleted_files.push(raw);
            }
        }
        Ok((changed_files, deleted_files))
    }

    fn check_deletions_and_audit(
        &self,
        cfg: &ChainHomeConfig,
        after_tree: &Tree,
        has_changes: bool,
        allow_deletions: bool,
        max_deletions_cap: Option<usize>,
        reasons: &mut Vec<String>,
    ) -> io::Result<()> {
        if !allow_deletions && cfg.deletion_guard.enabled {
            let del = after_tree.deletion_report(&self.workspace, &self.before_tree)?;
            let max_files = match max_deletions_cap {
                Some(cap) => cfg.deletion_guard.max_deleted_files.min(cap),
                None => cfg.deletion_guard.max_deleted_files,
            };
            let too_many_files = del.deleted_files.len() > max_files;
            let too_many_lines = del.deleted_lines > cfg.deletion_guard.max_deleted_lines
                && del.deleted_lines > del.added_lines.saturating_mul(3);
            if too_many_files || too_many_lines {
                reasons.push(format!(
                    "deletion guard exceeded ({} files, {} lines)",
                    del.deleted_files.len(),
                    del.deleted_lines
                ));
            }
        }
        let mut clone_watch = self.before_watch.clone();
        clone_watch.root = self.workspace.to_string_lossy().into_owned();
        for item in deletion_watch::detect_silent_changes(&clone_watch, cfg) {
            if !allow_deletions || item.kind.starts_with("dataset_") {
                reasons.push(format!("silent change {}: {}", item.target, item.kind));
            }
        }
        if has_changes {
            let audit = evaluate_static_audit(
                &self.workspace,
                &DiffOptions {
                    base_ref: Some(self.before_tree.base.clone()),
                    cached: false,
                },
                &cfg.static_audit,
            )?;
            if !audit.passed {
                reasons.push(format!(
                    "static audit failed ({} findings)",
                    audit.findings.len()
                ));
            }
        }
        Ok(())
    }

    pub fn commit(
        mut self,
        verification: &TxVerification,
        key_path: Option<&Path>,
    ) -> io::Result<TxCommitOutcome> {
        if !verification.passed {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "cannot commit failed transaction: {}",
                    verification.reasons.join("; ")
                ),
            ));
        }
        // Load/validate signing key BEFORE mutating repo_root.
        let loaded_key = match key_path {
            Some(kp) => Some(receipt::ensure_or_load_key(kp)?),
            None => None,
        };
        let live_fp = attestation::capture_tree_fingerprint(&self.repo_root)?;
        if live_fp != self.before_fp {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "TxConflict: live repository changed during transaction",
            ));
        }
        if hash_git_internals(&self.workspace)? != self.before_git_internals_hash {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TxConflict: .git internals changed after verification",
            ));
        }
        let ws_fp = attestation::capture_tree_fingerprint(&self.workspace)?;
        if ws_fp.tree_hash != verification.after_tree
            || ws_fp.exclude_hash != self.before_fp.exclude_hash
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TxConflict: transaction workspace changed after verification",
            ));
        }
        for raw in verification
            .changed_files
            .iter()
            .chain(&verification.deleted_files)
        {
            let rel = validate_safe_rel_path(raw)?;
            ensure_no_escaping_parent_symlink(&self.workspace, &rel)?;
            ensure_no_escaping_parent_symlink(&self.repo_root, &rel)?;
            check_symlink_escape(&self.workspace, &rel)?;
        }
        let mut journal = Vec::new();
        let apply_res = self.apply_verified_changes(verification, &mut journal);
        if let Err(e) = apply_res {
            restore_journal(journal);
            return Err(e);
        }
        self.committed = true;
        let receipt = TxCommitReceipt {
            tx_id: self.tx_id.clone(),
            repo_hash: attestation::repo_hash(&self.repo_root),
            clone_strategy: self.strategy,
            before_tree: self.before_fp.tree_hash.clone(),
            after_tree: verification.after_tree.clone(),
            changed_files: verification.changed_files.clone(),
            deleted_files: verification.deleted_files.clone(),
            committed: true,
        };
        let signed = match loaded_key {
            Some(key) => Some(receipt::sign_receipt(
                ReceiptKind::TxCommit,
                receipt.clone(),
                now(),
                &key,
            )?),
            None => None,
        };
        Ok(TxCommitOutcome { receipt, signed })
    }

    fn apply_verified_changes(
        &self,
        verification: &TxVerification,
        journal: &mut Vec<BackupEntry>,
    ) -> io::Result<()> {
        for raw in &verification.changed_files {
            let rel = validate_safe_rel_path(raw)?;
            let dst = self.repo_root.join(&rel);
            journal.push(snapshot_target(&dst)?);
            atomic_copy_file(&self.workspace.join(&rel), &dst)?;
        }
        for raw in &verification.deleted_files {
            let rel = validate_safe_rel_path(raw)?;
            let dst = self.repo_root.join(&rel);
            if let Ok(meta) = fs::symlink_metadata(&dst) {
                if meta.file_type().is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "directory deletion unsupported in tx",
                    ));
                }
                journal.push(snapshot_target(&dst)?);
                fs::remove_file(&dst)?;
            }
        }
        Ok(())
    }

    pub fn rollback(self) {
        drop(self);
    }
}

impl Drop for WorkspaceTx {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.tx_root) {
            if e.kind() != io::ErrorKind::NotFound {
                eprintln!("chain-home: transaction cleanup failed: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests;
