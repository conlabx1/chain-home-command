use crate::static_audit::os_path;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

fn git(dir: &Path, args: &[&str]) -> io::Result<Vec<u8>> {
    let out = Command::new("git").arg("-C").arg(dir).args(args).output()?;
    if !out.status.success() {
        return Err(io::Error::other("could not inspect git working tree"));
    }
    Ok(out.stdout)
}

fn paths(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes.split(|&b| b == 0).filter(|s| !s.is_empty())
}

pub(super) struct Tree {
    pub hash: String,
    pub base: String,
    pub branch: String,
    dirty: BTreeMap<PathBuf, [u8; 32]>,
}

impl Tree {
    pub fn read(root: &Path) -> io::Result<Self> {
        let head = git(root, &["rev-parse", "--verify", "HEAD"])
            .or_else(|_| git(root, &["hash-object", "-t", "tree", "--stdin"]))?;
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
        for line in paths(&status) {
            let bytes = line
                .get(3..)
                .ok_or_else(|| io::Error::other("invalid git status record"))?;
            let path = os_path(bytes)?;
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
            hash: format!("{:x}", hash.finalize()),
            base,
            dirty,
            branch: String::from_utf8_lossy(&branch).trim().into(),
        })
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

    pub fn stat(root: &Path, base: &str) -> io::Result<String> {
        let data = git(root, &["diff", "--no-ext-diff", "--stat", base, "--"])?;
        Ok(String::from_utf8_lossy(&data).into_owned())
    }
}
