use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Write},
    path::{Component, Path},
};

pub(crate) fn ensure_private_dir(path: &Path) -> io::Result<()> {
    private_builder(true).create(path)
}

pub(crate) fn create_private_dir(path: &Path) -> io::Result<()> {
    private_builder(false).create(path)
}

fn private_builder(recursive: bool) -> DirBuilder {
    let mut builder = DirBuilder::new();
    builder.recursive(recursive);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
}

pub(crate) fn atomic_write_bytes(
    path: &Path,
    bytes: &[u8],
    unix_mode: Option<u32>,
) -> io::Result<()> {
    atomic_write_inner(path, bytes, unix_mode, true)
}

pub(crate) fn atomic_write_repo_bytes(
    path: &Path,
    bytes: &[u8],
    unix_mode: Option<u32>,
) -> io::Result<()> {
    atomic_write_inner(path, bytes, unix_mode, false)
}

fn atomic_write_inner(
    path: &Path,
    bytes: &[u8],
    unix_mode: Option<u32>,
    private_parent: bool,
) -> io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if private_parent {
            ensure_private_dir(parent)?;
        } else {
            fs::create_dir_all(parent)?;
        }
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if unix_mode.is_some() {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = unix_mode;

    let (temp_path, mut file) = loop {
        let candidate =
            path.with_file_name(format!(".chain-home-{:016x}.tmp", rand::random::<u64>()));
        match options.open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    };
    let written = (|| {
        file.write_all(bytes)?;
        #[cfg(unix)]
        if let Some(mode) = unix_mode {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        file.sync_all()
    })();
    drop(file);
    let result = written.and_then(|()| fs::rename(&temp_path, path));
    if result.is_err() {
        if let Err(rm_err) = fs::remove_file(&temp_path) {
            eprintln!("chain-home: warning: failed to remove temp file: {rm_err}");
        }
    }
    result
}

pub(crate) fn write_private_json(path: &Path, value: &impl serde::Serialize) -> io::Result<()> {
    atomic_write_bytes(path, &serde_json::to_vec(value)?, Some(0o600))
}

pub(crate) fn is_safe_rel_path(rel: &str) -> bool {
    let p = Path::new(rel);
    !rel.is_empty()
        && !rel.contains('\0')
        && !p.is_absolute()
        && p.components().all(|c| matches!(c, Component::Normal(_)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn private_dir_creates_nested_paths() -> io::Result<()> {
        let tmp = TempDir::new();
        let parent = tmp.0.join("one");
        let dir = parent.join("two");
        ensure_private_dir(&dir)?;
        assert!(dir.is_dir());
        #[cfg(unix)]
        for path in [parent, dir] {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(path)?.permissions().mode() & 0o777, 0o700);
        }
        Ok(())
    }

    #[test]
    fn atomic_write_creates_overwrites_and_cleans_up() -> io::Result<()> {
        let tmp = TempDir::new();
        let path = tmp.0.join("nested/data");
        atomic_write_bytes(&path, b"before", None)?;
        assert_eq!(fs::read(&path)?, b"before");
        atomic_write_bytes(&path, b"after", Some(0o640))?;
        assert_eq!(fs::read(&path)?, b"after");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o640);
        }
        assert!(atomic_write_bytes(&tmp.0.join("nested"), b"blocked", None).is_err());
        assert_eq!(fs::read_dir(&tmp.0)?.count(), 1);
        Ok(())
    }

    #[test]
    fn repo_write_uses_default_parent_permissions_and_replaces_contents() -> io::Result<()> {
        let tmp = TempDir::new();
        let parent = tmp.0.join("repo/nested");
        let path = parent.join("script");
        atomic_write_repo_bytes(&path, b"before", Some(0o640))?;
        assert_eq!(fs::read(&path)?, b"before");
        atomic_write_repo_bytes(&path, b"after", Some(0o750))?;
        assert_eq!(fs::read(&path)?, b"after");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let probe = tmp.0.join("probe/nested");
            fs::create_dir_all(&probe)?;
            let mode = |p: &Path| fs::metadata(p).map(|m| m.permissions().mode() & 0o777);
            assert_eq!(mode(&parent)?, mode(&probe)?);
            assert_eq!(mode(&path)?, 0o750);
        }
        Ok(())
    }

    #[test]
    fn safe_rel_paths_require_normal_components() {
        assert!(is_safe_rel_path("src/lib.rs"));
        for path in ["", ".", "../x", "src/../x", "/abs/path", "a\0b"] {
            assert!(!is_safe_rel_path(path), "accepted {path:?}");
        }
        #[cfg(windows)]
        for path in [r"C:\foo", r"C:foo", r"\\server\share\x", r"..\foo"] {
            assert!(!is_safe_rel_path(path), "accepted {path:?}");
        }
    }
}
