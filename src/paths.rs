use std::{
    env, fs,
    path::{Component, Path, PathBuf},
};
use unicode_normalization::UnicodeNormalization;

pub fn nfc(s: &str) -> String {
    s.nfc().collect()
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
    let mut parts = candidate.components();
    parent
        .components()
        .all(|p| parts.next().is_some_and(|c| component_matches(c, p)))
}

pub(crate) fn strip_path_prefix(candidate: &Path, parent: &Path) -> Option<PathBuf> {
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

pub fn find_git_root(path: &Path) -> Option<PathBuf> {
    let path = resolve_path(&path.to_string_lossy(), None);
    let home = resolve_path(&home_dir().to_string_lossy(), None);
    for dir in path.ancestors() {
        if dir.join(".git").exists() {
            return Some(dir.to_owned());
        }
        if dir == home {
            break;
        }
    }
    None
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
        std::fs::create_dir(tmp.0.join(".git")).unwrap();
        std::fs::create_dir(tmp.0.join("sub")).unwrap();
        let sub = resolve_path("sub", Some(&tmp.0));
        std::fs::write(sub.join(".git"), "gitdir: elsewhere").unwrap();
        assert_eq!(find_git_root(&sub.join("future/path")), Some(sub));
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
