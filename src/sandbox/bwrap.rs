use super::{
    canonicalize_existing_ancestor, create_private_temp_dir, prepare_ephemeral_codex_home,
    SandboxGuard, SandboxSpec, WrappedCommand,
};
use crate::{paths::home_dir, policy::SandboxMode};
use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
};

pub(super) fn bwrap_protect_path(
    args: &mut Vec<String>,
    path: &Path,
    writable_roots: &[PathBuf],
) -> io::Result<()> {
    let canon = canonicalize_existing_ancestor(path);
    let inside_writable = writable_roots.iter().any(|root| canon.starts_with(root));
    if canon.exists() {
        let s = canon.to_string_lossy().into_owned();
        args.extend(["--ro-bind".into(), s.clone(), s]);
        return Ok(());
    }
    if inside_writable {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "bwrap cannot protect a non-existent path inside a writable mount",
        ));
    }
    Ok(())
}

pub(super) fn bwrap_mount_restrictions(
    args: &mut Vec<String>,
    spec: &SandboxSpec,
    writable_roots: &[PathBuf],
    post_denies: Vec<&PathBuf>,
) -> io::Result<()> {
    for path in &spec.protected_paths {
        bwrap_protect_path(args, path, writable_roots)?;
    }
    for path in post_denies {
        let canon = canonicalize_existing_ancestor(path);
        // Non-git workdirs have no .git directory to bind-mount read-only in bwrap.
        if !canon.exists() && canon.file_name() == Some(std::ffi::OsStr::new(".git")) {
            continue;
        }
        bwrap_protect_path(args, path, writable_roots)?;
    }
    let gemini = home_dir().join(".gemini");
    if gemini.exists() {
        let s = gemini.to_string_lossy().into_owned();
        args.extend(["--ro-bind".into(), s.clone(), s]);
    }
    let key_canon = canonicalize_existing_ancestor(&spec.receipt_key_path);
    if key_canon.exists() {
        args.extend([
            "--ro-bind".into(),
            "/dev/null".into(),
            key_canon.to_string_lossy().into_owned(),
        ]);
    } else if writable_roots
        .iter()
        .any(|root| key_canon.starts_with(root))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "receipt key path must not reside inside a writable sandbox root",
        ));
    }
    let mut seen_masks = BTreeSet::new();
    for denied_read in spec.deny_read_paths.iter().chain(&spec.deny_ipc_dirs) {
        let canon = canonicalize_existing_ancestor(denied_read);
        if !seen_masks.insert(canon.clone()) {
            continue;
        }
        if canon.is_dir() {
            args.extend(["--tmpfs".into(), canon.to_string_lossy().into_owned()]);
        } else if canon.exists() {
            args.extend([
                "--ro-bind".into(),
                "/dev/null".into(),
                canon.to_string_lossy().into_owned(),
            ]);
        } else if writable_roots.iter().any(|root| canon.starts_with(root)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "bwrap cannot mask a non-existent path inside a writable mount",
            ));
        }
    }
    for allowed_read in &spec.allow_read_files {
        let canon = canonicalize_existing_ancestor(allowed_read);
        if canon.is_file() {
            let s = canon.to_string_lossy().into_owned();
            args.extend(["--ro-bind".into(), s.clone(), s]);
        }
    }
    if !spec.capabilities.capabilities.network {
        args.push("--unshare-net".into());
    }
    Ok(())
}

fn is_forbidden_bwrap_writable_root(path: &Path) -> bool {
    let canon = canonicalize_existing_ancestor(path);
    [path, canon.as_path()].iter().any(|p| {
        *p == Path::new("/")
            || *p == Path::new("/tmp")
            || *p == Path::new("/private/tmp")
            || *p == Path::new("/run/user")
    })
}

pub(super) fn needs_bwrap_tmp_ro_bind(canon_wd: &Path, spec: &SandboxSpec) -> bool {
    let under = |root: &Path| canon_wd != root && canon_wd.starts_with(root);
    (under(Path::new("/tmp")) || under(Path::new("/run/user")))
        && (!spec.capabilities.capabilities.fs_write || !spec.allowed_paths.is_empty())
}

pub(super) fn bwrap_workdir_binds(
    args: &mut Vec<String>,
    spec: &SandboxSpec,
    canon_wd: &Path,
) -> io::Result<Vec<PathBuf>> {
    let mut writable_roots = Vec::new();
    if needs_bwrap_tmp_ro_bind(canon_wd, spec) && canon_wd.exists() {
        let s = canon_wd.to_string_lossy().into_owned();
        args.extend(["--ro-bind".into(), s.clone(), s]);
    }
    if spec.capabilities.capabilities.fs_write {
        let binds = if spec.allowed_paths.is_empty() {
            std::slice::from_ref(&spec.workdir)
        } else {
            spec.allowed_paths.as_slice()
        };
        for bind in binds {
            if is_forbidden_bwrap_writable_root(bind) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "bwrap refuses to mount /, /tmp, or /run/user as a writable root",
                ));
            }
            let canon = canonicalize_existing_ancestor(bind);
            let s = canon.to_string_lossy().into_owned();
            args.extend(["--bind".into(), s.clone(), s]);
            writable_roots.push(canon);
        }
    }
    Ok(writable_roots)
}

pub(super) fn build_bwrap_args_with_codex_home(
    cmd_path: &Path,
    argv: &[String],
    spec: &SandboxSpec,
    home: &Path,
    ephemeral_codex_dir: Option<&Path>,
) -> io::Result<Vec<String>> {
    let mut args = vec![
        "--die-with-parent".into(),
        "--new-session".into(),
        "--unshare-pid".into(),
        "--unshare-ipc".into(),
        "--unshare-uts".into(),
        "--ro-bind".into(),
        "/".into(),
        "/".into(),
        "--dev".into(),
        "/dev".into(),
        "--proc".into(),
        "/proc".into(),
        "--tmpfs".into(),
        "/tmp".into(),
    ];
    if Path::new("/run/user").exists() {
        args.extend(["--tmpfs".into(), "/run/user".into()]);
    }
    let canon_wd = canonicalize_existing_ancestor(&spec.workdir);
    let canon_home = canonicalize_existing_ancestor(home);
    if canon_home != Path::new("/")
        && canon_home != canon_wd
        && canon_home.exists()
        && !canon_home.starts_with("/tmp")
        && !canon_home.starts_with("/run/user")
    {
        args.extend(["--tmpfs".into(), canon_home.to_string_lossy().into_owned()]);
        let mut seen_allows = BTreeSet::new();
        for allow in &spec.home_read_allows {
            let canon_allow = canonicalize_existing_ancestor(allow);
            if canon_allow != canon_home
                && canon_allow.starts_with(&canon_home)
                && canon_allow.exists()
                && seen_allows.insert(canon_allow.clone())
            {
                let s = canon_allow.to_string_lossy().into_owned();
                args.extend(["--ro-bind".into(), s.clone(), s]);
            }
        }
    }
    let mut post_denies = Vec::new();
    for path in &spec.deny_write_paths {
        let canon_d = canonicalize_existing_ancestor(path);
        if canon_wd != canon_d && canon_wd.starts_with(&canon_d) {
            bwrap_protect_path(&mut args, path, &[])?;
        } else {
            post_denies.push(path);
        }
    }
    let writable_roots = bwrap_workdir_binds(&mut args, spec, &canon_wd)?;
    bwrap_mount_restrictions(&mut args, spec, &writable_roots, post_denies)?;
    if let Some(codex_dir) = ephemeral_codex_dir {
        let canon = canonicalize_existing_ancestor(codex_dir);
        let s = canon.to_string_lossy().into_owned();
        args.extend([
            "--bind".into(),
            s.clone(),
            s.clone(),
            "--setenv".into(),
            "CODEX_HOME".into(),
            s,
        ]);
    }
    args.push("--".into());
    args.push(cmd_path.to_string_lossy().into_owned());
    args.extend(argv.iter().cloned());
    Ok(args)
}

#[cfg(test)]
pub(super) fn build_bwrap_args(
    cmd_path: &Path,
    argv: &[String],
    spec: &SandboxSpec,
    home: &Path,
) -> io::Result<Vec<String>> {
    build_bwrap_args_with_codex_home(cmd_path, argv, spec, home, None)
}

pub(super) fn wrap_linux_bwrap(
    cmd_path: &Path,
    argv: &[String],
    mode: SandboxMode,
    spec: &SandboxSpec,
) -> io::Result<WrappedCommand> {
    if spec.capabilities.capabilities.network && spec.deny_loopback {
        if spec.capabilities.untrusted && mode == SandboxMode::Enforce {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "linux_bwrap cannot deny loopback while network=true",
            ));
        }
        eprintln!(
            "[ORCH-SANDBOX] warning: linux_bwrap cannot deny loopback while network=true; UI mutations remain gated by session cookie auth"
        );
    }
    let Some(bwrap) = crate::runner::executable("bwrap", Path::new("/")) else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "bwrap binary unavailable",
        ));
    };
    let home = home_dir();
    let (guard, ephemeral_codex_dir, env_overrides) = if spec.ephemeral_codex_home {
        let temp_dir = create_private_temp_dir()?;
        let codex_dir = match prepare_ephemeral_codex_home(&temp_dir, &home) {
            Ok(dir) => dir,
            Err(e) => {
                drop(fs::remove_dir_all(&temp_dir));
                return Err(e);
            }
        };
        let codex_s = canonicalize_existing_ancestor(&codex_dir)
            .to_string_lossy()
            .into_owned();
        (
            Some(SandboxGuard {
                profile_path: None,
                temp_dir: Some(temp_dir),
            }),
            Some(codex_dir),
            vec![("CODEX_HOME".into(), codex_s)],
        )
    } else {
        (None, None, Vec::new())
    };
    let args = build_bwrap_args_with_codex_home(
        cmd_path,
        argv,
        spec,
        &home,
        ephemeral_codex_dir.as_deref(),
    )?;
    Ok(WrappedCommand {
        program: bwrap,
        args,
        env_overrides,
        active: true,
        backend: "linux_bwrap",
        _guard: guard,
    })
}
