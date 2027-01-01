use std::{
    collections::VecDeque,
    env,
    ffi::OsString,
    fs,
    io::{self, Read},
    path::{Component, Path, PathBuf},
};
use unicode_normalization::UnicodeNormalization;

pub fn nfc(s: &str) -> String {
    s.nfc().collect()
}

pub(crate) fn is_safe_repo_relative_path(raw: &str) -> bool {
    !raw.trim().is_empty()
        && !raw.starts_with(['~', '/', '\\'])
        && raw.as_bytes().get(1) != Some(&b':')
        // components() normalizes away interior and trailing dots.
        && !raw.split(std::path::is_separator).any(|part| part == ".")
        && Path::new(raw).components().all(|c| matches!(c, Component::Normal(_)))
}

pub fn home_dir() -> PathBuf {
    ["HOME", "USERPROFILE"]
        .iter()
        .find_map(|key| env::var_os(key).filter(|s| !s.is_empty()))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

#[cfg(windows)]
fn ordinary_path(path: PathBuf) -> PathBuf {
    use std::path::Prefix;
    let mut parts = path.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return path;
    };
    let mut result = match prefix.kind() {
        Prefix::VerbatimDisk(letter) => PathBuf::from(format!("{}:\\", letter as char)),
        Prefix::VerbatimUNC(host, share) => {
            let mut unc = std::ffi::OsString::from(r"\\");
            unc.push(host);
            unc.push(r"\");
            unc.push(share);
            PathBuf::from(unc)
        }
        _ => return path,
    };
    for part in parts.filter(|c| !matches!(c, Component::RootDir)) {
        result.push(part);
    }
    result
}

pub(crate) fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        ordinary_path(path)
    }
    #[cfg(not(windows))]
    {
        path
    }
}

fn existing_prefix(path: &Path) -> PathBuf {
    for prefix in path.ancestors() {
        if let Ok(real) = fs::canonicalize(prefix) {
            #[cfg(windows)]
            let real = ordinary_path(real);
            if let Ok(tail) = path.strip_prefix(prefix) {
                return if tail.as_os_str().is_empty() {
                    real
                } else {
                    real.join(tail)
                };
            }
        }
    }
    path.to_owned()
}

pub(crate) fn absolute_path(raw: &str, base: Option<&Path>) -> PathBuf {
    let input = Path::new(raw);
    let expanded = match input.strip_prefix("~") {
        Ok(tail) => home_dir().join(tail),
        Err(_) => input.to_owned(),
    };
    let cwd = || env::current_dir().unwrap_or_else(|_| home_dir());
    if expanded.is_absolute() {
        expanded
    } else {
        match base {
            Some(dir) if dir.is_absolute() => dir.join(expanded),
            Some(dir) => cwd().join(dir).join(expanded),
            None => cwd().join(expanded),
        }
    }
}

pub fn resolve_path(raw: &str, base: Option<&Path>) -> PathBuf {
    let absolute = absolute_path(raw, base);
    let mut clean = PathBuf::new();
    for part in absolute.components() {
        match part {
            Component::CurDir => (),
            Component::ParentDir => {
                clean = existing_prefix(&clean);
                clean.pop();
            }
            _ => clean.push(part),
        }
    }
    existing_prefix(&clean)
}

enum OwnedComponent {
    Prefix(OsString),
    RootDir,
    CurDir,
    ParentDir,
    Normal(OsString),
}

fn to_owned_components(path: &Path) -> Vec<OwnedComponent> {
    path.components()
        .map(|c| match c {
            Component::Prefix(p) => OwnedComponent::Prefix(p.as_os_str().to_owned()),
            Component::RootDir => OwnedComponent::RootDir,
            Component::CurDir => OwnedComponent::CurDir,
            Component::ParentDir => OwnedComponent::ParentDir,
            Component::Normal(s) => OwnedComponent::Normal(s.to_owned()),
        })
        .collect()
}

pub fn resolve_path_following_dangling_symlinks(
    raw: &str,
    base: Option<&Path>,
) -> io::Result<PathBuf> {
    const MAX_SYMLINK_HOPS: usize = 16;
    let absolute = absolute_path(raw, base);
    let mut queue: VecDeque<OwnedComponent> = to_owned_components(&absolute).into();
    let mut clean = PathBuf::new();
    let mut hops = 0usize;
    while let Some(part) = queue.pop_front() {
        match part {
            OwnedComponent::Prefix(p) => clean.push(p),
            OwnedComponent::RootDir => clean.push(Component::RootDir.as_os_str()),
            OwnedComponent::CurDir => (),
            OwnedComponent::ParentDir => {
                clean = existing_prefix(&clean);
                clean.pop();
            }
            OwnedComponent::Normal(seg) => {
                let candidate = clean.join(&seg);
                if let Ok(meta) = fs::symlink_metadata(&candidate) {
                    if meta.file_type().is_symlink() {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "symlink loop detected",
                            ));
                        }
                        let target = strip_verbatim_prefix(fs::read_link(&candidate)?);
                        if target.is_absolute() {
                            clean.clear();
                        } else if target.has_root() {
                            let prefix = clean.components().next().and_then(|c| match c {
                                Component::Prefix(p) => Some(p.as_os_str().to_owned()),
                                _ => None,
                            });
                            clean.clear();
                            if let Some(p) = prefix {
                                clean.push(p);
                            }
                        }
                        for item in to_owned_components(&target).into_iter().rev() {
                            queue.push_front(item);
                        }
                        continue;
                    }
                }
                clean = candidate;
            }
        }
    }
    Ok(existing_prefix(&clean))
}

fn component_matches(c: Component<'_>, p: Component<'_>) -> bool {
    let (c_os, p_os) = (c.as_os_str(), p.as_os_str());
    if c_os == p_os {
        return true;
    }
    const FOLD_CASE: bool = cfg!(any(windows, target_os = "macos"));
    match (c_os.to_str(), p_os.to_str()) {
        (Some(c_s), Some(p_s)) if FOLD_CASE => nfc(c_s).to_lowercase() == nfc(p_s).to_lowercase(),
        (Some(c_s), Some(p_s)) => nfc(c_s) == nfc(p_s),
        _ => FOLD_CASE && c_os.eq_ignore_ascii_case(p_os),
    }
}

pub fn is_path_equal_or_inside(candidate: &Path, parent: &Path) -> bool {
    #[cfg(windows)]
    let (candidate, parent) = (
        ordinary_path(candidate.to_path_buf()),
        ordinary_path(parent.to_path_buf()),
    );
    let mut parts = candidate.components();
    parent
        .components()
        .all(|p| parts.next().is_some_and(|c| component_matches(c, p)))
}

pub(crate) fn strip_path_prefix(candidate: &Path, parent: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    let (candidate, parent) = (
        ordinary_path(candidate.to_path_buf()),
        ordinary_path(parent.to_path_buf()),
    );
    let mut parts = candidate.components();
    for p in parent.components() {
        let c = parts.next()?;
        if !component_matches(c, p) {
            return None;
        }
    }
    Some(parts.as_path().to_owned())
}

pub(crate) fn same_path(a: &Path, b: &Path) -> bool {
    is_path_equal_or_inside(a, b) && is_path_equal_or_inside(b, a)
}

const MAX_GITDIR_POINTER_BYTES: u64 = 4096;

fn stat_entry(path: &Path) -> Option<fs::Metadata> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Some(meta),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            None
        }
        Err(e) => {
            eprintln!(
                "chain-home: warning: failed to inspect {}: {e}",
                path.display()
            );
            None
        }
    }
}

fn has_valid_commondir(git_dir: &Path) -> bool {
    let commondir_path = git_dir.join("commondir");
    let Some(meta) = stat_entry(&commondir_path) else {
        return false;
    };
    if !meta.file_type().is_file() || meta.len() == 0 || meta.len() > MAX_GITDIR_POINTER_BYTES {
        return false;
    }
    let Ok(file) = fs::File::open(&commondir_path) else {
        return false;
    };
    let mut buf = Vec::new();
    if file
        .take(MAX_GITDIR_POINTER_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() as u64 > MAX_GITDIR_POINTER_BYTES
    {
        return false;
    }
    let Ok(text) = std::str::from_utf8(&buf) else {
        return false;
    };
    let target_raw = text.trim();
    if target_raw.is_empty() || target_raw.contains(['\0', '\r', '\n']) {
        return false;
    }
    let target_path = Path::new(target_raw);
    let resolved = if target_path.is_absolute() {
        target_path.to_owned()
    } else {
        git_dir.join(target_path)
    };
    fs::metadata(&resolved).is_ok_and(|m| m.is_dir())
        && stat_entry(&resolved.join("objects")).is_some_and(|m| m.file_type().is_dir())
}

fn has_valid_git_layout(git_dir: &Path) -> bool {
    let head_ok =
        stat_entry(&git_dir.join("HEAD")).is_some_and(|m| m.file_type().is_file() && m.len() > 0);
    if !head_ok {
        return false;
    }
    let objects_ok = stat_entry(&git_dir.join("objects")).is_some_and(|m| m.file_type().is_dir());
    objects_ok || has_valid_commondir(git_dir)
}

fn is_valid_git_dir(dir: &Path) -> bool {
    let git_entry = dir.join(".git");
    let Some(meta) = stat_entry(&git_entry) else {
        return false;
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        return false;
    }
    if ft.is_dir() {
        return has_valid_git_layout(&git_entry);
    }
    if ft.is_file() {
        if meta.len() > MAX_GITDIR_POINTER_BYTES {
            return false;
        }
        let file = match fs::File::open(&git_entry) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return false,
            Err(e) => {
                eprintln!(
                    "chain-home: warning: failed to open {}: {e}",
                    git_entry.display()
                );
                return false;
            }
        };
        let mut buf = Vec::new();
        if file
            .take(MAX_GITDIR_POINTER_BYTES + 1)
            .read_to_end(&mut buf)
            .is_err()
        {
            return false;
        }
        if buf.len() as u64 > MAX_GITDIR_POINTER_BYTES {
            return false;
        }
        let Ok(text) = std::str::from_utf8(&buf) else {
            return false;
        };
        let Some(rest) = text.trim().strip_prefix("gitdir:") else {
            return false;
        };
        let target_raw = rest.trim();
        if target_raw.is_empty() || target_raw.contains(['\0', '\r', '\n']) {
            return false;
        }
        let target_path = Path::new(target_raw);
        let resolved = if target_path.is_absolute() {
            target_path.to_owned()
        } else {
            dir.join(target_path)
        };
        let target_meta = match fs::metadata(&resolved) {
            Ok(m) => m,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return false;
            }
            Err(e) => {
                eprintln!(
                    "chain-home: warning: failed to inspect gitdir target {}: {e}",
                    resolved.display()
                );
                return false;
            }
        };
        return target_meta.is_dir() && has_valid_git_layout(&resolved);
    }
    false
}

pub fn find_git_root(path: &Path) -> Option<PathBuf> {
    let path = resolve_path(&path.to_string_lossy(), None);
    let home = resolve_path(&home_dir().to_string_lossy(), None);
    for dir in path.ancestors() {
        if is_valid_git_dir(dir) {
            return Some(dir.to_owned());
        }
        if dir == home {
            break;
        }
    }
    None
}

pub(crate) struct TempWorkDir {
    path: PathBuf,
}

impl TempWorkDir {
    pub(crate) fn new(prefix: &str) -> io::Result<Self> {
        let path = env::temp_dir().join(format!("{prefix}-{:032x}", rand::random::<u128>()));
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut b = fs::DirBuilder::new();
            b.mode(0o700);
            b
        };
        #[cfg(not(unix))]
        let builder = fs::DirBuilder::new();
        builder.create(&path)?;
        Ok(Self { path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_dir_all(&self.path) {
            if err.kind() != io::ErrorKind::NotFound {
                eprintln!(
                    "chain-home: warning: failed to remove temp dir {}: {err}",
                    self.path.display()
                );
            }
        }
    }
}

pub fn git_command() -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    cmd.args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
    ]);
    crate::child_env::sanitize_path_env(&mut cmd);
    crate::child_env::scrub_git_env(&mut cmd);
    cmd
}

pub fn git_command_preserving_index() -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    cmd.args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
    ]);
    crate::child_env::sanitize_path_env(&mut cmd);
    crate::child_env::scrub_git_env_preserving_index(&mut cmd);
    cmd
}

#[cfg(unix)]
fn apply_no_follow_nonblock(options: &mut fs::OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    const BSD: bool = cfg!(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ));
    const O_NOFOLLOW: i32 = if BSD {
        0x0100
    } else if cfg!(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    )) {
        0o100_000
    } else {
        0x20000
    };
    const O_NONBLOCK: i32 = if BSD { 0x0004 } else { 0x0800 };
    options.custom_flags(O_NOFOLLOW | O_NONBLOCK);
}

pub(crate) fn open_regular_nofollow(path: &Path) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    apply_no_follow_nonblock(&mut opts);
    opts.open(path).map_err(|e| {
        if matches!(e.raw_os_error(), Some(62 | 40)) {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("symlink rejected by O_NOFOLLOW: {}", path.display()),
            )
        } else {
            e
        }
    })
}

pub(crate) fn read_regular_string_nofollow(
    path: &Path,
    max_bytes: u64,
) -> io::Result<Option<String>> {
    let file = match open_regular_nofollow(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "configuration must be a regular file",
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "configuration file exceeds size limit",
        ));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn resolves_missing_tail_and_checks_component_boundaries() {
        let tmp = TempDir::new();
        let root = resolve_path(".", Some(&tmp.0));
        let path = resolve_path("project/./old/../e\u{301}", Some(&tmp.0));
        assert_eq!(path, root.join("project/e\u{301}"));
        assert!(is_path_equal_or_inside(&path, &root.join("project/é")));
        assert!(is_path_equal_or_inside(&path, &root.join("project")));
        assert!(!is_path_equal_or_inside(&path, &root.join("pro")));
        assert!(is_path_equal_or_inside(&root, &root));
        assert_eq!(
            resolve_path("~", None),
            resolve_path(&home_dir().to_string_lossy(), None)
        );
    }

    #[test]
    fn preserves_disk_spelling_and_compares_canonical_equivalents() {
        let tmp = TempDir::new();
        let root = resolve_path(".", Some(&tmp.0));
        let folder = root.join("cafe\u{301}");
        let file = folder.join("e\u{301}.txt");
        fs::create_dir(&folder).unwrap();
        fs::write(&file, "contents").unwrap();
        let resolved = resolve_path("cafe\u{301}/e\u{301}.txt", Some(&root));
        assert_eq!(
            resolved.as_os_str().as_encoded_bytes(),
            file.as_os_str().as_encoded_bytes()
        );
        assert_eq!(fs::read_to_string(&resolved).unwrap(), "contents");
        let composed = root.join("café/é.txt");
        assert!(is_path_equal_or_inside(&resolved, &root.join("café")));
        assert!(is_path_equal_or_inside(&resolved, &composed));
        assert!(is_path_equal_or_inside(&composed, &folder));
        assert!(!is_path_equal_or_inside(&resolved, &root.join("café2")));
    }

    #[cfg(unix)]
    #[test]
    fn invalid_utf8_components_remain_distinct() {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
        let first = Path::new(OsStr::from_bytes(b"dir/\xfe"));
        let second = Path::new(OsStr::from_bytes(b"dir/\xff"));
        assert!(!is_path_equal_or_inside(first, second));
        assert!(is_path_equal_or_inside(&first.join("file"), first));
    }

    #[test]
    fn finds_nearest_worktree_file_or_directory() {
        let tmp = TempDir::new();
        fs::create_dir_all(tmp.0.join(".git/objects")).unwrap();
        fs::write(tmp.0.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let wt_gitdir = tmp.0.join(".git/worktrees/sub");
        fs::create_dir_all(&wt_gitdir).unwrap();
        fs::write(wt_gitdir.join("HEAD"), "ref: refs/heads/sub\n").unwrap();
        fs::write(wt_gitdir.join("commondir"), "../..\n").unwrap();
        fs::create_dir(tmp.0.join("sub")).unwrap();
        let sub = resolve_path("sub", Some(&tmp.0));
        fs::write(sub.join(".git"), "gitdir: ../.git/worktrees/sub\n").unwrap();
        assert_eq!(find_git_root(&sub.join("future/path")), Some(sub));
    }

    #[test]
    fn gitdir_pointer_validates_layout_nonempty_head_and_4096_cap() {
        let tmp = TempDir::new();
        let root = resolve_path(".", Some(&tmp.0));
        fs::create_dir_all(root.join(".git/objects")).unwrap();
        fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

        // Pointer target with only HEAD (no objects or commondir) must be skipped.
        let head_only_target = root.join("head_only_gitdir");
        fs::create_dir_all(&head_only_target).unwrap();
        fs::write(head_only_target.join("HEAD"), "ref: refs/heads/x\n").unwrap();
        let head_only_sub = root.join("head_only_sub");
        fs::create_dir_all(&head_only_sub).unwrap();
        fs::write(head_only_sub.join(".git"), "gitdir: ../head_only_gitdir\n").unwrap();
        assert_eq!(find_git_root(&head_only_sub), Some(root.clone()));

        // Pointer target with empty HEAD must be skipped.
        let empty_head_target = root.join("empty_head_gitdir");
        fs::create_dir_all(empty_head_target.join("objects")).unwrap();
        fs::write(empty_head_target.join("HEAD"), "").unwrap();
        let empty_head_sub = root.join("empty_head_sub");
        fs::create_dir_all(&empty_head_sub).unwrap();
        fs::write(
            empty_head_sub.join(".git"),
            "gitdir: ../empty_head_gitdir\n",
        )
        .unwrap();
        assert_eq!(find_git_root(&empty_head_sub), Some(root.clone()));

        // Pointer file > 4096 bytes must be rejected even if prefix is valid.
        let oversized_sub = root.join("oversized_sub");
        fs::create_dir_all(&oversized_sub).unwrap();
        let valid_target = root.join("valid_gitdir");
        fs::create_dir_all(valid_target.join("objects")).unwrap();
        fs::write(valid_target.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let padding = " ".repeat(4100);
        fs::write(
            oversized_sub.join(".git"),
            format!("gitdir: ../valid_gitdir{padding}\n"),
        )
        .unwrap();
        assert_eq!(find_git_root(&oversized_sub), Some(root));
    }

    #[test]
    fn skips_fake_git_dir_or_file_and_finds_real_parent_repo() {
        let tmp = TempDir::new();
        let root = resolve_path(".", Some(&tmp.0));
        fs::create_dir_all(root.join(".git/objects")).unwrap();
        fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

        let fake_dir = root.join("fake_dir");
        fs::create_dir_all(fake_dir.join(".git")).unwrap();
        assert_eq!(find_git_root(&fake_dir.join("src")), Some(root.clone()));

        let fake_file = root.join("fake_file");
        fs::create_dir_all(&fake_file).unwrap();
        fs::write(fake_file.join(".git"), "gitdir: ./does-not-exist\n").unwrap();
        assert_eq!(find_git_root(&fake_file.join("src")), Some(root.clone()));

        let bogus_file = root.join("bogus_file");
        fs::create_dir_all(&bogus_file).unwrap();
        fs::write(bogus_file.join(".git"), "not a gitdir pointer\n").unwrap();
        assert_eq!(find_git_root(&bogus_file.join("src")), Some(root.clone()));

        // Fake worktree whose commondir points to a missing dir or a dir lacking objects/.
        let bad_common_dir = root.join("no_objects_dir");
        fs::create_dir_all(&bad_common_dir).unwrap();
        for (name, target) in [
            ("missing_commondir", "../does-not-exist\n"),
            ("no_objects_commondir", "../../no_objects_dir\n"),
        ] {
            let fake_wt = root.join(name);
            fs::create_dir_all(fake_wt.join(".git")).unwrap();
            fs::write(fake_wt.join(".git/HEAD"), "ref: refs/heads/x\n").unwrap();
            fs::write(fake_wt.join(".git/commondir"), target).unwrap();
            assert_eq!(
                find_git_root(&fake_wt.join("src")),
                Some(root.clone()),
                "{name}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn resolves_dangling_symlink_and_rejects_symlink_loops() {
        let tmp = TempDir::new();
        let root = resolve_path(".", Some(&tmp.0));
        let protected = root.join("protected");
        fs::create_dir_all(&protected).unwrap();
        let work = root.join("work");
        fs::create_dir_all(&work).unwrap();
        std::os::unix::fs::symlink("../protected/nonexistent/secret.key", work.join("dangling"))
            .unwrap();
        let resolved = resolve_path_following_dangling_symlinks("dangling", Some(&work)).unwrap();
        assert_eq!(resolved, protected.join("nonexistent/secret.key"));
        assert!(is_path_equal_or_inside(&resolved, &protected));

        std::os::unix::fs::symlink("loop_b", work.join("loop_a")).unwrap();
        std::os::unix::fs::symlink("loop_a", work.join("loop_b")).unwrap();
        let err = resolve_path_following_dangling_symlinks("loop_a", Some(&work)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("symlink loop"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_prefixes_preserve_the_drive_or_share() {
        assert_eq!(
            ordinary_path(PathBuf::from(r"\\?\C:\tree\item")),
            PathBuf::from(r"C:\tree\item")
        );
        assert_eq!(
            ordinary_path(PathBuf::from(r"\\?\UNC\server\share\item")),
            PathBuf::from(r"\\server\share\item")
        );
        assert!(is_path_equal_or_inside(
            Path::new(r"C:\Tree\item"),
            Path::new(r"c:\tree")
        ));
        assert!(is_path_equal_or_inside(
            Path::new("C:\\Tree\\Cafe\u{301}\\item"),
            Path::new(r"c:\tree\café")
        ));
        assert!(is_path_equal_or_inside(
            Path::new(r"\\?\C:\repo\vault\priv.log"),
            Path::new(r"C:\repo\vault")
        ));
        assert!(is_path_equal_or_inside(
            Path::new(r"C:\repo\vault\priv.log"),
            Path::new(r"\\?\C:\repo\vault")
        ));
        assert_eq!(
            strip_path_prefix(Path::new(r"\\?\C:\repo\a\b"), Path::new(r"C:\repo")),
            Some(PathBuf::from(r"a\b"))
        );
        assert!(same_path(Path::new(r"\\?\C:\repo"), Path::new(r"C:\repo")));
    }

    #[cfg(unix)]
    #[test]
    fn resolves_link_before_parent_and_missing_tail() {
        let tmp = TempDir::new();
        fs::create_dir_all(tmp.0.join("real/sub")).unwrap();
        std::os::unix::fs::symlink(tmp.0.join("real/sub"), tmp.0.join("link")).unwrap();
        assert_eq!(
            resolve_path("link/../new/file", Some(&tmp.0)),
            resolve_path("real/new/file", Some(&tmp.0))
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_nofollow_allows_regular_file_and_rejects_symlink() {
        let tmp = TempDir::new();
        let real = tmp.0.join("real.txt");
        let link = tmp.0.join("link.txt");
        fs::write(&real, "hello").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let mut text = String::new();
        open_regular_nofollow(&real)
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "hello");

        let err = open_regular_nofollow(&link).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn case_insensitive_os_matches_uncreated_mixed_case_tail() {
        let tmp = TempDir::new();
        let root = resolve_path(".", Some(&tmp.0));
        let protected_dir = root.join("secret");
        assert!(is_path_equal_or_inside(
            &root.join("SECRET/SubDir/new.txt"),
            &protected_dir
        ));
        assert!(strip_path_prefix(&root.join("SECRET/SubDir/new.txt"), &protected_dir).is_some());
        assert!(!is_path_equal_or_inside(
            &root.join("SECRET2/new.txt"),
            &protected_dir
        ));
        assert!(is_path_equal_or_inside(
            &root.join("CAF\u{00C9}/new.txt"),
            &root.join("caf\u{00E9}")
        ));
    }
}
