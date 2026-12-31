use crate::static_audit::os_path;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

fn git(dir: &Path, args: &[&str]) -> io::Result<Vec<u8>> {
    let mut cmd = Command::new("git");
    crate::child_env::scrub_git_env(&mut cmd);
    let out = cmd
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other("could not inspect git working tree"));
    }
    Ok(out.stdout)
}

fn paths(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes.split(|&b| b == 0).filter(|s| !s.is_empty())
}

fn numstat(root: &Path, base: &str) -> io::Result<BTreeMap<PathBuf, (usize, usize)>> {
    let data = git(
        root,
        &[
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--numstat",
            "-z",
            "--no-renames",
            base,
            "--",
        ],
    )?;
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid git numstat record");
    let count = |bytes: &[u8]| {
        if bytes == b"-" {
            Ok(0)
        } else {
            std::str::from_utf8(bytes)
                .map_err(|_| invalid())?
                .parse::<usize>()
                .map_err(|_| invalid())
        }
    };
    let mut stats = BTreeMap::new();
    for record in paths(&data) {
        let mut fields = record.splitn(3, |&b| b == b'\t');
        let added = count(fields.next().ok_or_else(invalid)?)?;
        let deleted = count(fields.next().ok_or_else(invalid)?)?;
        let path = os_path(
            fields
                .next()
                .filter(|p| !p.is_empty())
                .ok_or_else(invalid)?,
        )?;
        stats.insert(path, (added, deleted));
    }
    Ok(stats)
}

#[derive(Default)]
pub(crate) struct DeletionReport {
    pub deleted_files: Vec<PathBuf>,
    pub gutted_files: Vec<PathBuf>,
    pub deleted_lines: usize,
    pub added_lines: usize,
}

#[derive(Default)]
pub(super) struct RestoreReport {
    pub restored: Vec<PathBuf>,
    pub failed: Vec<PathBuf>,
    pub error: Option<String>,
}

pub(crate) struct Tree {
    pub has_head: bool,
    deleted_tracked: BTreeSet<PathBuf>,
    untracked: BTreeSet<PathBuf>,
    numstat: BTreeMap<PathBuf, (usize, usize)>,
    pub hash: String,
    pub base: String,
    pub branch: String,
    dirty: BTreeMap<PathBuf, [u8; 32]>,
}

impl Tree {
    pub fn read(root: &Path) -> io::Result<Self> {
        let head = git(root, &["rev-parse", "--verify", "HEAD"]);
        let has_head = head.is_ok();
        let head = head.or_else(|_| git(root, &["hash-object", "-t", "tree", "--stdin"]))?;
        let base = String::from_utf8_lossy(&head).trim().to_owned();
        let status = git(
            root,
            &["status", "--porcelain=v1", "-z", "-uall", "--no-renames"],
        )?;
        let staged = git(
            root,
            &[
                "diff",
                "--cached",
                "--raw",
                "-z",
                "--no-abbrev",
                "--no-renames",
            ],
        )?;
        let mut entries = paths(&staged);
        let mut index = BTreeMap::new();
        while let (Some(record), Some(path)) = (entries.next(), entries.next()) {
            index.insert(path, record);
        }
        let mut hash = Sha256::new();
        let mut dirty = BTreeMap::new();
        let mut deleted_tracked = BTreeSet::new();
        let mut untracked = BTreeSet::new();
        for line in paths(&status) {
            let bytes = line
                .get(3..)
                .ok_or_else(|| io::Error::other("invalid git status record"))?;
            let path = os_path(bytes)?;
            if line.starts_with(b"?? ") {
                untracked.insert(path.clone());
            }
            // AD was added to the index but never existed in HEAD.
            if line[0] == b'D' || (line[1] == b'D' && line[0] != b'A') {
                deleted_tracked.insert(path.clone());
            }
            let mut item = Sha256::new();
            item.update(line);
            if let Some(record) = index.get(bytes) {
                item.update(record);
            }
            let file = root.join(&path);
            match fs::symlink_metadata(&file) {
                Ok(meta) if meta.is_file() => {
                    io::copy(&mut fs::File::open(&file)?, &mut item)?;
                }
                Ok(meta) if meta.is_symlink() => {
                    item.update(fs::read_link(&file)?.as_os_str().as_encoded_bytes())
                }
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => (),
            }
            let digest: [u8; 32] = item.finalize().into();
            dirty.insert(path, digest);
            hash.update(digest);
        }
        for data in [
            head,
            status,
            git(
                root,
                &["diff", "--no-ext-diff", "--no-textconv", "--binary"],
            )?,
            git(
                root,
                &[
                    "diff",
                    "--cached",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--binary",
                ],
            )?,
        ] {
            hash.update(data.len().to_be_bytes());
            hash.update(data);
        }
        let branch = git(root, &["rev-parse", "--abbrev-ref", "HEAD"])
            .or_else(|_| git(root, &["symbolic-ref", "--short", "HEAD"]))?;
        Ok(Self {
            has_head,
            deleted_tracked,
            untracked,
            numstat: if has_head {
                numstat(root, "HEAD")?
            } else {
                BTreeMap::new()
            },
            hash: format!("{:x}", hash.finalize()),
            base,
            dirty,
            branch: String::from_utf8_lossy(&branch).trim().into(),
        })
    }

    pub(super) fn was_dirty(&self, path: &Path) -> bool {
        self.dirty.contains_key(path)
    }

    pub(super) fn is_untracked(&self, path: &Path) -> bool {
        self.untracked.contains(path)
    }

    pub(crate) fn deletion_report(&self, root: &Path, before: &Tree) -> io::Result<DeletionReport> {
        let mut report = DeletionReport::default();
        if !before.has_head {
            return Ok(report);
        }
        let mut newly_deleted: BTreeSet<_> = self
            .deleted_tracked
            .difference(&before.deleted_tracked)
            .cloned()
            .collect();
        let same_base = self.base == before.base;
        let rebased;
        let current_numstat = if same_base {
            &self.numstat
        } else {
            let deleted = git(
                root,
                &[
                    "diff",
                    "--diff-filter=D",
                    "--name-only",
                    "-z",
                    "--no-renames",
                    &before.base,
                    &self.base,
                    "--",
                ],
            )?;
            for file in paths(&deleted) {
                let path = os_path(file)?;
                if !before.deleted_tracked.contains(&path) {
                    newly_deleted.insert(path);
                }
            }
            rebased = numstat(root, &before.base)?;
            &rebased
        };
        for (path, &(after_add, after_del)) in current_numstat {
            if same_base && self.dirty.get(path) == before.dirty.get(path) {
                continue;
            }
            let (before_add, before_del) = before.numstat.get(path).copied().unwrap_or((0, 0));
            let delta_add = after_add.saturating_sub(before_add);
            let delta_del = after_del.saturating_sub(before_del);
            report.added_lines = report.added_lines.saturating_add(delta_add);
            report.deleted_lines = report.deleted_lines.saturating_add(delta_del);
            if !newly_deleted.contains(path)
                && delta_del > 0
                && delta_del > delta_add.saturating_mul(3)
            {
                report.gutted_files.push(path.clone());
            }
        }
        report.deleted_files = newly_deleted.into_iter().collect();
        Ok(report)
    }

    pub(super) fn restore_clean_files(root: &Path, base: &str, paths: &[PathBuf]) -> RestoreReport {
        let mut report = RestoreReport::default();
        for chunk in paths.chunks(100) {
            let mut cmd = Command::new("git");
            crate::child_env::scrub_git_env(&mut cmd);
            let result = cmd
                .arg("-C")
                .arg(root)
                .args([
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
                .arg("--literal-pathspecs")
                .arg("checkout")
                .arg(base)
                .arg("--")
                .args(chunk)
                .output();
            let detail = match result {
                Ok(out) if out.status.success() => {
                    report.restored.extend(chunk.iter().cloned());
                    continue;
                }
                Ok(out) => String::from_utf8_lossy(&out.stderr).trim().to_owned(),
                Err(e) => e.to_string(),
            };
            report.error = Some(format!("could not restore tracked files: {detail}"));
            let offset = report.restored.len();
            report.failed.extend_from_slice(&paths[offset..]);
            break;
        }
        report
    }

    pub fn changed_files(&self, root: &Path, before: &Tree) -> io::Result<Vec<String>> {
        let mut changed: BTreeSet<_> = self
            .dirty
            .keys()
            .chain(before.dirty.keys())
            .filter(|p| self.dirty.get(*p) != before.dirty.get(*p))
            .cloned()
            .collect();
        if self.base != before.base {
            let diff = git(
                root,
                &[
                    "diff",
                    "--name-only",
                    "-z",
                    "--no-renames",
                    &before.base,
                    &self.base,
                    "--",
                ],
            )?;
            for file in paths(&diff) {
                changed.insert(os_path(file)?);
            }
        }
        Ok(changed
            .into_iter()
            .map(|p| p.to_string_lossy().into())
            .collect())
    }

    pub fn renamed_pairs(&self, root: &Path, before: &Tree) -> io::Result<Vec<(String, String)>> {
        let mut collected = BTreeSet::new();
        for cached in [false, true] {
            let mut args = vec!["diff", "--no-ext-diff", "--no-textconv"];
            if cached {
                args.push("--cached");
            }
            args.extend(["--name-status", "-z", "-M", &before.base, "--"]);
            let data = git(root, &args)?;
            let mut tokens = paths(&data);
            while let Some(status) = tokens.next() {
                if status.starts_with(b"R") {
                    let (Some(old), Some(new)) = (tokens.next(), tokens.next()) else {
                        break;
                    };
                    let old_path = os_path(old)?;
                    let new_path = os_path(new)?;
                    if self.base != before.base
                        || self.dirty.get(&old_path) != before.dirty.get(&old_path)
                        || self.dirty.get(&new_path) != before.dirty.get(&new_path)
                    {
                        collected.insert((
                            old_path.to_string_lossy().into_owned(),
                            new_path.to_string_lossy().into_owned(),
                        ));
                    }
                } else if status.starts_with(b"C") {
                    let _ = tokens.next();
                    let _ = tokens.next();
                } else {
                    let _ = tokens.next();
                }
            }
        }
        Ok(collected.into_iter().collect())
    }

    pub fn stat(root: &Path, base: &str) -> io::Result<String> {
        let data = git(
            root,
            &[
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--stat",
                base,
                "--",
            ],
        )?;
        Ok(String::from_utf8_lossy(&data).into_owned())
    }
}
