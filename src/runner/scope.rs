use super::{handoff::sanitize_untrusted_field, history, process};
use crate::{
    ledger::{atomic_write, with_lock},
    paths::{nfc, resolve_path},
};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    process::{Child, Stdio},
    thread,
};

const MAX_SCOPE_PATCH_BYTES: usize = 4 * 1024 * 1024;
const MAX_SYMLINK_HOPS: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizedRepoPath {
    pub display: String,
    pub key_components: Vec<String>,
}

impl NormalizedRepoPath {
    pub(crate) fn storage_label(&self) -> &str {
        if self.display.is_empty() {
            "."
        } else {
            &self.display
        }
    }
}

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
    )
}

fn validate_raw_path(raw: &str) -> io::Result<()> {
    if raw.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path must not be empty",
        ));
    }
    if raw
        .chars()
        .any(|c| c == '\0' || c.is_ascii_control() || is_bidi_control(c))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains disallowed control characters",
        ));
    }
    Ok(())
}

fn invalid_path(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn queue_components(
    path: &Path,
    root: &Path,
    resolved_root: &Path,
    pending: &mut Vec<String>,
) -> io::Result<()> {
    let tail = if path.is_absolute() {
        // Accept the supplied spelling of the root as well, e.g. /tmp on macOS.
        path.strip_prefix(resolved_root)
            .or_else(|_| path.strip_prefix(root))
            .map_err(|_| invalid_path("path escapes repository root"))?
    } else {
        path
    };
    for part in tail.components().rev() {
        match part {
            Component::CurDir => continue,
            Component::ParentDir => pending.push("..".into()),
            Component::Normal(name) if Path::new(name).file_name() == Some(name) => {
                let text = name
                    .to_str()
                    .ok_or_else(|| invalid_path("non-UTF-8 path component"))?;
                validate_raw_path(text)?;
                pending.push(text.to_owned());
            }
            _ => return Err(invalid_path("invalid repository path component")),
        }
    }
    Ok(())
}

fn walk_repo_path(root: &Path, raw: &str, follow_links: bool) -> io::Result<NormalizedRepoPath> {
    validate_raw_path(raw)?;
    let resolved_root = resolve_path(&root.to_string_lossy(), None);
    let mut pending = Vec::new();
    queue_components(Path::new(raw), root, &resolved_root, &mut pending)?;
    let mut current = resolved_root.clone();
    let mut parts = Vec::new();
    let mut hops = 0;
    while let Some(name) = pending.pop() {
        if name == ".." {
            if parts.pop().is_none() {
                return Err(invalid_path("path escapes repository root"));
            }
            current.pop();
            continue;
        }
        current.push(&name);
        if follow_links {
            match fs::symlink_metadata(&current) {
                Ok(meta) if meta.is_symlink() => {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return Err(invalid_path("too many repository symlink hops"));
                    }
                    let target = fs::read_link(&current)?;
                    if target.is_absolute() {
                        current.clone_from(&resolved_root);
                        parts.clear();
                    } else {
                        current.pop();
                    }
                    // Expand the target before the remaining suffix, including any '..'.
                    queue_components(&target, root, &resolved_root, &mut pending)?;
                    continue;
                }
                Ok(_) => (),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            }
        }
        parts.push(name);
    }
    Ok(NormalizedRepoPath {
        display: parts.join("/"),
        key_components: parts.iter().map(|s| nfc(s).to_lowercase()).collect(),
    })
}

pub fn normalize_lexical_repo_path(root: &Path, raw: &str) -> io::Result<NormalizedRepoPath> {
    walk_repo_path(root, raw, false)
}

pub fn normalize_repo_path(root: &Path, raw: &str) -> io::Result<NormalizedRepoPath> {
    walk_repo_path(root, raw, true)
}

pub fn paths_overlap(a: &NormalizedRepoPath, b: &NormalizedRepoPath) -> bool {
    a.key_components.starts_with(&b.key_components)
        || b.key_components.starts_with(&a.key_components)
}

pub fn path_allowed(candidate: &NormalizedRepoPath, allowed: &[NormalizedRepoPath]) -> bool {
    allowed
        .iter()
        .any(|a| candidate.key_components.starts_with(&a.key_components))
}

pub fn collect_scope_violations(
    root: &Path,
    changed_files: &[String],
    renamed_pairs: &[(String, String)],
    allowed: &[NormalizedRepoPath],
) -> io::Result<Vec<String>> {
    let mut violations = BTreeSet::new();
    let candidates = changed_files.iter().map(String::as_str).chain(
        renamed_pairs
            .iter()
            .flat_map(|(old_path, new_path)| [old_path.as_str(), new_path.as_str()]),
    );
    for raw in candidates {
        let lexical = normalize_lexical_repo_path(root, raw);
        let resolved = normalize_repo_path(root, raw);
        if !lexical.is_ok_and(|p| path_allowed(&p, allowed))
            || !resolved.is_ok_and(|p| path_allowed(&p, allowed))
        {
            violations.insert(raw.to_owned());
        }
    }
    Ok(violations.into_iter().collect())
}

fn collect_untracked_changed(root: &Path, changed_files: &[String]) -> io::Result<Vec<String>> {
    if changed_files.is_empty() {
        return Ok(Vec::new());
    }
    let out = crate::paths::git_command()
        .arg("-C")
        .arg(root)
        .args([
            "--literal-pathspecs",
            "ls-files",
            "--others",
            "--exclude-standard",
            "-z",
            "--",
        ])
        .args(changed_files)
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "git ls-files failed: {}",
            out.status
        )));
    }
    let untracked: BTreeSet<String> = out
        .stdout
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .collect();
    Ok(changed_files
        .iter()
        .filter(|f| untracked.contains(*f))
        .cloned()
        .collect())
}

fn read_scope_diff(child: &mut Child) -> io::Result<Vec<u8>> {
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("missing git stderr"))?;
    let stdout = child
        .stdout
        .as_mut()
        .ok_or_else(|| io::Error::other("missing git stdout"))?;
    // Drain diagnostics concurrently so a full stderr pipe cannot block the writer.
    let drain = thread::Builder::new().spawn(move || io::copy(&mut stderr, &mut io::sink()))?;
    let mut bytes = Vec::new();
    stdout
        .take((MAX_SCOPE_PATCH_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    let terminated = bytes.len() > MAX_SCOPE_PATCH_BYTES && child.try_wait()?.is_none();
    if terminated {
        if let Err(err) = child.kill() {
            if !matches!(
                err.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::PermissionDenied
            ) {
                return Err(err);
            }
        }
    }
    let status = child.wait()?;
    drain
        .join()
        .map_err(|_| io::Error::other("could not drain git stderr"))??;
    if !status.success() && !terminated {
        return Err(io::Error::other(format!("git diff failed: {status}")));
    }
    Ok(bytes)
}

fn scope_diff(root: &Path, base: &str, changed_files: &[String]) -> io::Result<Vec<u8>> {
    if changed_files.is_empty() {
        return Ok(Vec::new());
    }
    if base.starts_with('-') {
        return Err(invalid_path("invalid scope patch base"));
    }
    let mut child = crate::paths::git_command()
        .arg("-C")
        .arg(root)
        .args([
            "--literal-pathspecs",
            "diff",
            "--binary",
            "--no-ext-diff",
            "--no-textconv",
            base,
            "--",
        ])
        .args(changed_files)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let result = read_scope_diff(&mut child);
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

pub fn save_scope_patch(
    state_dir: &Path,
    root: &Path,
    base: &str,
    run_id: &str,
    violations: &[String],
    changed_files: &[String],
) -> io::Result<PathBuf> {
    history::validate_run_id(run_id, "invalid run identifier for scope patch")?;
    let diff_bytes = scope_diff(root, base, changed_files)?;
    let untracked = collect_untracked_changed(root, changed_files)?;
    let redact = process::redactor(process::env_secrets());
    let header = |s: &str| redact(sanitize_untrusted_field(s, false));
    let diff = redact(String::from_utf8_lossy(&diff_bytes).into_owned());
    let mut end = diff.len().min(MAX_SCOPE_PATCH_BYTES);
    while !diff.is_char_boundary(end) {
        end -= 1;
    }
    let truncated = diff_bytes.len() > MAX_SCOPE_PATCH_BYTES || end < diff.len();
    let dir = state_dir.join("scope-patches");
    let patch_path = dir.join(format!("{run_id}.patch"));
    crate::fs_util::ensure_private_dir(state_dir)?;
    with_lock(&state_dir.join("scope-patches.lock"), || {
        atomic_write(&patch_path, |file| {
            writeln!(file, "# Chain Home Scope Violation Patch")?;
            writeln!(file, "# run_id: {run_id}")?;
            for v in violations {
                writeln!(file, "# violation: {}", header(v))?;
            }
            for u in &untracked {
                writeln!(file, "# untracked_changed: {}", header(u))?;
            }
            file.write_all(&diff.as_bytes()[..end])?;
            if truncated {
                writeln!(file, "\n# [diff truncated at 4 MiB]")?;
            }
            Ok(())
        })?;
        history::prune(&dir, "patch")
    })?;
    Ok(patch_path)
}

#[cfg(test)]
mod tests;
