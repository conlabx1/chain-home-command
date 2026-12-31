use crate::{
    ledger::{atomic_json, with_lock},
    paths::resolve_path,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Read},
    ops::Deref,
    path::{Component, Path, PathBuf},
    process::Command,
};

const MAX_EXCLUDE_BYTES: u64 = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateSource {
    TrustedVerifyCmd,
    CliAdvisory,
}

impl GateSource {
    fn tag(self) -> &'static str {
        match self {
            Self::TrustedVerifyCmd => "trusted_verify_cmd",
            Self::CliAdvisory => "cli_advisory",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyExecutionMode {
    InPlace,
    CleanCheckout,
}

impl VerifyExecutionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InPlace => "in_place",
            Self::CleanCheckout => "clean_checkout",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TreeFingerprint {
    pub tree_hash: String,
    pub exclude_hash: String,
    pub head: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerificationAttestation {
    pub run_id: String,
    pub timestamp: i64,
    pub repo_hash: String,
    pub source: GateSource,
    pub official: bool,
    pub valid: bool,
    pub dirty_during_verify: bool,
    pub execution_mode: VerifyExecutionMode,
    pub tree_hash: String,
    pub exclude_hash: String,
    pub cmd_hash: String,
    pub exit_code: i32,
    pub timed_out: bool,
    pub test_files_changed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_sig: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_key_id: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttestationFreshness {
    FreshOfficial,
    FreshAdvisory,
    InvalidSignature,
    Stale,
    Missing,
}

struct TempIndexGuard(PathBuf);

impl TempIndexGuard {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("chain-home-idx-{:032x}", rand::random::<u128>()));
        Self(path)
    }
}

impl Drop for TempIndexGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub struct TempCheckoutDir {
    path: PathBuf,
}

impl TempCheckoutDir {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Deref for TempCheckoutDir {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.path
    }
}

impl Drop for TempCheckoutDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn git_with_index_bytes(root: &Path, index: Option<&Path>, args: &[&str]) -> io::Result<Vec<u8>> {
    let mut cmd = Command::new("git");
    crate::child_env::scrub_git_env(&mut cmd);
    cmd.arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.excludesFile=",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args);
    if let Some(idx) = index {
        cmd.env("GIT_INDEX_FILE", idx);
    }
    let out = cmd.output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(io::Error::other(format!(
            "git {} failed: {stderr}",
            args.join(" ")
        )));
    }
    Ok(out.stdout)
}

fn git_with_index(root: &Path, index: Option<&Path>, args: &[&str]) -> io::Result<String> {
    git_with_index_bytes(root, index, args).map(|b| String::from_utf8_lossy(&b).into_owned())
}

fn hash_bounded_file(hasher: &mut Sha256, label: &[u8], path: &Path) -> io::Result<()> {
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
        || meta.len() > MAX_EXCLUDE_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ignore rules must be regular files of at most 256 KiB",
        ));
    }
    let mut buf = Vec::new();
    fs::File::open(path)?
        .take(meta.len() + 1)
        .read_to_end(&mut buf)?;
    if buf.len() as u64 != meta.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ignore file changed while hashing",
        ));
    }
    hasher.update(b":present:");
    hasher.update(meta.len().to_be_bytes());
    hasher.update(&buf);
    Ok(())
}

fn strict_utf8_path(bytes: &[u8]) -> io::Result<String> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 path in attestation"))
}

fn is_nested_rule_name(rel: &str) -> bool {
    matches!(
        Path::new(rel).file_name().and_then(|n| n.to_str()),
        Some(".gitignore" | ".gitattributes")
    )
}

fn collect_nested_rule_files(root: &Path) -> io::Result<BTreeSet<String>> {
    let mut files = BTreeSet::new();
    for args in [
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            ":(glob)**/.gitignore",
            ":(glob)**/.gitattributes",
        ][..],
        &[
            "ls-files",
            "-z",
            "--others",
            "--ignored",
            "--exclude-standard",
            "--",
            ":(glob)**/.gitignore",
            ":(glob)**/.gitattributes",
        ][..],
    ] {
        let listed = git_with_index_bytes(root, None, args)?;
        for rec in listed.split(|&b| b == 0) {
            if rec.is_empty() {
                continue;
            }
            let rel = strict_utf8_path(rec)?;
            if is_nested_rule_name(&rel) {
                files.insert(rel);
            }
        }
    }
    files.remove(".gitignore");
    files.remove(".gitattributes");
    Ok(files)
}

fn compute_exclude_hash(root: &Path) -> io::Result<String> {
    let mut hasher = Sha256::new();
    hash_bounded_file(&mut hasher, b"gitignore", &root.join(".gitignore"))?;
    hash_bounded_file(&mut hasher, b"gitattributes", &root.join(".gitattributes"))?;
    hash_bounded_file(&mut hasher, b"gitmodules", &root.join(".gitmodules"))?;
    let exclude_raw = git_with_index(root, None, &["rev-parse", "--git-path", "info/exclude"])?;
    let exclude_rel = PathBuf::from(exclude_raw.trim());
    let exclude_path = if exclude_rel.is_relative() {
        root.join(exclude_rel)
    } else {
        exclude_rel
    };
    hash_bounded_file(&mut hasher, b"info_exclude", &exclude_path)?;
    for rel in collect_nested_rule_files(root)? {
        let label = format!("nested_rule:{rel}\0");
        hash_bounded_file(&mut hasher, label.as_bytes(), &root.join(&rel))?;
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn verify_submodules_clean(root: &Path, index: &Path) -> io::Result<()> {
    let staged = git_with_index_bytes(root, Some(index), &["ls-files", "--stage", "-z"])?;
    for rec in staged.split(|&b| b == 0) {
        if !rec.starts_with(b"160000 ") {
            continue;
        }
        let Some(tab) = rec.iter().position(|&b| b == b'\t') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed submodule index entry",
            ));
        };
        let sub_rel = strict_utf8_path(&rec[tab + 1..])?;
        if sub_rel.is_empty()
            || !Path::new(&sub_rel)
                .components()
                .all(|c| matches!(c, Component::Normal(_)))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsafe submodule path cannot be attested",
            ));
        }
        let sub_path = root.join(&sub_rel);
        let meta = fs::symlink_metadata(&sub_path).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "unsafe submodule path cannot be attested",
            )
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsafe submodule path cannot be attested",
            ));
        }
        let git_meta = fs::symlink_metadata(sub_path.join(".git")).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "uninitialized submodule cannot be attested",
            )
        })?;
        if git_meta.file_type().is_symlink()
            || !(git_meta.file_type().is_dir() || git_meta.file_type().is_file())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsafe submodule gitdir cannot be attested",
            ));
        }
        let mut sub_cmd = Command::new("git");
        crate::child_env::scrub_git_env(&mut sub_cmd);
        let out = sub_cmd
            .arg("-C")
            .arg(&sub_path)
            .args([
                "-c",
                "core.excludesFile=",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.hooksPath=/dev/null",
                "status",
                "--porcelain=v1",
                "--no-renames",
                "--ignore-submodules=none",
                "-z",
            ])
            .output()?;
        if !out.status.success() || !out.stdout.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "dirty submodule cannot be attested",
            ));
        }
    }
    Ok(())
}

fn build_temp_index(root: &Path) -> io::Result<(TempIndexGuard, TreeFingerprint)> {
    let exclude_hash = compute_exclude_hash(root)?;
    let guard = TempIndexGuard::new();
    let head = match git_with_index(root, Some(&guard.0), &["rev-parse", "--verify", "HEAD"]) {
        Ok(out) => {
            git_with_index(root, Some(&guard.0), &["read-tree", "HEAD"])?;
            out.trim().to_owned()
        }
        Err(_) => String::new(),
    };
    git_with_index(root, Some(&guard.0), &["add", "-A"])?;
    verify_submodules_clean(root, &guard.0)?;
    let tree_hash = git_with_index(root, Some(&guard.0), &["write-tree"])?
        .trim()
        .to_owned();
    Ok((
        guard,
        TreeFingerprint {
            tree_hash,
            exclude_hash,
            head,
        },
    ))
}

pub fn capture_tree_fingerprint(root: &Path) -> io::Result<TreeFingerprint> {
    build_temp_index(root).map(|(_guard, fp)| fp)
}

pub fn prepare_clean_checkout(root: &Path) -> io::Result<(TempCheckoutDir, TreeFingerprint)> {
    let (index_guard, fp) = build_temp_index(root)?;
    let dir =
        std::env::temp_dir().join(format!("chain-home-verify-{:032x}", rand::random::<u128>()));
    fs::create_dir_all(&dir)?;
    let checkout = TempCheckoutDir { path: dir };
    if index_guard.0.exists() {
        let mut prefix = checkout.path.to_string_lossy().replace('\\', "/");
        if !prefix.ends_with('/') {
            prefix.push('/');
        }
        let prefix_arg = format!("--prefix={prefix}");
        git_with_index(
            root,
            Some(&index_guard.0),
            &["checkout-index", "--all", "--force", &prefix_arg],
        )?;
    }
    Ok((checkout, fp))
}

pub fn is_test_path(path: &str) -> bool {
    crate::static_audit::is_test_file(path)
}

pub fn any_test_files_changed(files: &[String]) -> bool {
    files.iter().any(|p| is_test_path(p))
}

pub fn repo_hash(root: &Path) -> String {
    let canonical = resolve_path(&root.to_string_lossy(), None);
    format!(
        "{:x}",
        Sha256::digest(canonical.as_os_str().as_encoded_bytes())
    )
}

pub fn compute_cmd_hash(source: GateSource, cmd: &str, trusted_verify_cmd: Option<&str>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(source.tag().as_bytes());
    hasher.update(b"\0");
    hasher.update(cmd.as_bytes());
    hasher.update(b"\0");
    if let Some(trusted) = trusted_verify_cmd {
        hasher.update(b"trusted:");
        hasher.update(trusted.as_bytes());
    } else {
        hasher.update(b"none");
    }
    format!("{:x}", hasher.finalize())
}

fn validate_repo_hash(hash: &str) -> io::Result<()> {
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid attestation repo hash",
        ));
    }
    Ok(())
}

pub fn save_attestation(state_dir: &Path, att: &VerificationAttestation) -> io::Result<()> {
    validate_repo_hash(&att.repo_hash)?;
    fs::create_dir_all(state_dir)?;
    let path = state_dir
        .join("attestations")
        .join(format!("{}.json", att.repo_hash));
    with_lock(&state_dir.join("attestations.lock"), || {
        atomic_json(&path, att)
    })
}

pub fn save_signed_attestation(
    state_dir: &Path,
    key_path: &Path,
    att: &VerificationAttestation,
) -> io::Result<VerificationAttestation> {
    let key = crate::receipt::ensure_or_load_key(key_path)?;
    let (sig, kid) = crate::receipt::sign_attestation_fields(att, &key)?;
    let mut signed = att.clone();
    signed.receipt_sig = Some(sig);
    signed.receipt_key_id = Some(kid);
    save_attestation(state_dir, &signed)?;
    Ok(signed)
}

pub fn check_attestation_freshness(
    state_dir: &Path,
    root: &Path,
    trusted_verify_cmd: Option<&str>,
) -> io::Result<AttestationFreshness> {
    check_attestation_freshness_with_policy(state_dir, None, root, trusted_verify_cmd, false)
}

pub fn check_attestation_freshness_with_policy(
    state_dir: &Path,
    key_path: Option<&Path>,
    root: &Path,
    trusted_verify_cmd: Option<&str>,
    require_signed: bool,
) -> io::Result<AttestationFreshness> {
    let hash = repo_hash(root);
    let path = state_dir.join("attestations").join(format!("{hash}.json"));
    let data = match crate::receipt::read_regular_file_bounded(&path, MAX_EXCLUDE_BYTES, false) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(AttestationFreshness::Missing),
        Err(e) => return Err(e),
    };
    let att: VerificationAttestation =
        serde_json::from_slice(&data).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if att.repo_hash != hash {
        return Ok(AttestationFreshness::InvalidSignature);
    }
    if att.receipt_sig.is_some() || att.receipt_key_id.is_some() {
        let kp = key_path
            .map(Path::to_owned)
            .unwrap_or_else(crate::receipt::default_key_path);
        let Ok(key) = crate::receipt::load_key_strict(&kp) else {
            return Ok(AttestationFreshness::InvalidSignature);
        };
        if !crate::receipt::verify_attestation_fields(&att, &key).unwrap_or(false) {
            return Ok(AttestationFreshness::InvalidSignature);
        }
    } else if require_signed {
        return Ok(AttestationFreshness::InvalidSignature);
    }
    if !att.valid || att.dirty_during_verify || att.timed_out || att.exit_code != 0 {
        return Ok(AttestationFreshness::Stale);
    }
    let live = capture_tree_fingerprint(root)?;
    if att.tree_hash != live.tree_hash || att.exclude_hash != live.exclude_hash {
        return Ok(AttestationFreshness::Stale);
    }
    match att.source {
        GateSource::TrustedVerifyCmd => {
            let Some(trusted_cmd) = trusted_verify_cmd.filter(|c| !c.trim().is_empty()) else {
                return Ok(AttestationFreshness::Stale);
            };
            let expected =
                compute_cmd_hash(GateSource::TrustedVerifyCmd, trusted_cmd, Some(trusted_cmd));
            if att.official && att.cmd_hash == expected {
                Ok(AttestationFreshness::FreshOfficial)
            } else {
                Ok(AttestationFreshness::Stale)
            }
        }
        GateSource::CliAdvisory => Ok(AttestationFreshness::FreshAdvisory),
    }
}

#[cfg(test)]
mod tests;
