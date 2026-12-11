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

fn existing_prefix(path: &Path) -> PathBuf {
    for prefix in path.ancestors() {
        if let Ok(real) = fs::canonicalize(prefix) {
            #[cfg(windows)]
            let real = ordinary_path(real);
            let tail = path.strip_prefix(prefix).expect("ancestor of path");
            return if tail.as_os_str().is_empty() {
                real
            } else {
                real.join(tail)
            };
        }
    }
    path.to_owned()
}

pub fn resolve_path(raw: &str, base: Option<&Path>) -> PathBuf {
    let input = Path::new(raw);
    let expanded = match input.strip_prefix("~") {
        Ok(tail) => home_dir().join(tail),
        Err(_) => input.to_owned(),
    };
    let cwd = || env::current_dir().unwrap_or_else(|_| home_dir());
    let absolute = if expanded.is_absolute() {
        expanded
    } else {
        match base {
            Some(dir) if dir.is_absolute() => dir.join(expanded),
            Some(dir) => cwd().join(dir).join(expanded),
            None => cwd().join(expanded),
        }
    };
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
    let resolved = existing_prefix(&clean);
    resolved
        .to_str()
        .map(nfc)
        .map(PathBuf::from)
        .unwrap_or(resolved)
}

pub fn is_path_equal_or_inside(candidate: &Path, parent: &Path) -> bool {
    #[cfg(windows)]
    {
        let mut parts = candidate.components();
        parent.components().all(|p| {
            parts
                .next()
                .is_some_and(|c| c.as_os_str().eq_ignore_ascii_case(p.as_os_str()))
        })
    }
    #[cfg(not(windows))]
    {
        candidate.starts_with(parent)
    }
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
        assert_eq!(path, root.join("project/é"));
        assert!(is_path_equal_or_inside(&path, &root.join("project")));
        assert!(!is_path_equal_or_inside(&path, &root.join("pro")));
        assert!(is_path_equal_or_inside(&root, &root));
        assert_eq!(
            resolve_path("~", None),
            resolve_path(&home_dir().to_string_lossy(), None)
        );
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
}
