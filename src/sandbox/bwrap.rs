use super::{
    canonicalize_existing_ancestor, effective_codex_staging_root, SandboxGuard, SandboxSpec,
    WrappedCommand,
};
use crate::{paths::home_dir, policy::SandboxMode};
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use crate::fs_util::create_private_dir;

pub(super) fn create_private_temp_dir() -> io::Result<PathBuf> {
    let dir =
        std::env::temp_dir().join(format!("chain-home-sb-tmp-{:016x}", rand::random::<u64>()));
    create_private_dir(&dir)?;
    Ok(dir)
}

fn ensure_private_dir(staging_root: &Path) -> io::Result<()> {
    let check_dir = |p: &Path| -> io::Result<bool> {
        match fs::symlink_metadata(p) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "sandbox directory must be a non-symlink directory",
                    ));
                }
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    };
    if !check_dir(staging_root)? {
        if let Some(parent) = staging_root.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                crate::fs_util::ensure_private_dir(parent)?;
            }
        }
        match create_private_dir(staging_root) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        if !check_dir(staging_root)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "failed to verify sandbox directory",
            ));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(staging_root, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn copy_codex_config_files(
    source_dir: &Path,
    codex_dir: &Path,
    include_auth: bool,
) -> io::Result<()> {
    if !include_auth {
        return Ok(());
    }
    for name in ["auth.json", "config.toml"] {
        let src = source_dir.join(name);
        const MAX_CODEX_FILE_BYTES: u64 = 2 * 1024 * 1024;
        match fs::symlink_metadata(&src) {
            Ok(meta) if !meta.is_file() => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
            _ => {}
        }
        let file = match crate::paths::open_regular_nofollow(&src) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if !file.metadata()?.is_file() {
            continue;
        }
        let mut bytes = Vec::new();
        file.take(MAX_CODEX_FILE_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_CODEX_FILE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Codex configuration file exceeds 2 MiB",
            ));
        }
        let dst = codex_dir.join(name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&dst)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn prepare_ephemeral_codex_home_from(
    temp_dir: &Path,
    source_dir: &Path,
) -> io::Result<PathBuf> {
    let codex_dir = temp_dir.join("codex");
    create_private_dir(&codex_dir)?;
    copy_codex_config_files(source_dir, &codex_dir, true)?;
    Ok(codex_dir)
}

pub(crate) fn prepare_staged_codex_home_from(
    staging_root: &Path,
    source_dir: &Path,
    include_auth: bool,
) -> io::Result<PathBuf> {
    ensure_private_dir(staging_root)?;
    let codex_dir = staging_root.join(format!("codex-{:016x}", rand::random::<u64>()));
    create_private_dir(&codex_dir)?;
    if let Err(e) = copy_codex_config_files(source_dir, &codex_dir, include_auth) {
        drop(fs::remove_dir_all(&codex_dir));
        return Err(e);
    }
    Ok(codex_dir)
}

pub(super) fn prepare_staged_codex_home(
    staging_root: &Path,
    home: &Path,
    include_auth: bool,
) -> io::Result<PathBuf> {
    let source_dir = std::env::var_os("CHAIN_HOME_CODEX_HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("CODEX_HOME").filter(|v| !v.is_empty()))
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".codex"));
    prepare_staged_codex_home_from(staging_root, &source_dir, include_auth)
}

fn is_hidden_in_home(
    canon: &Path,
    hidden_home: Option<&Path>,
    mounted_home_allows: &[PathBuf],
) -> bool {
    hidden_home.is_some_and(|h| {
        canon != h
            && canon.starts_with(h)
            && !mounted_home_allows
                .iter()
                .any(|allow| canon == allow || canon.starts_with(allow))
    })
}

fn is_system_or_shared_parent(parent: &Path) -> bool {
    matches!(
        parent.to_str(),
        Some(
            "/" | "/var"
                | "/var/lib"
                | "/var/snap"
                | "/run"
                | "/var/run"
                | "/private/var"
                | "/private/var/run"
                | "/tmp"
                | "/private/tmp"
                | "/var/tmp"
                | "/private/var/tmp"
                | "/run/user"
        )
    )
}

pub(super) fn bwrap_protect_path(
    args: &mut Vec<String>,
    path: &Path,
    writable_roots: &[PathBuf],
) -> io::Result<()> {
    let canon = canonicalize_existing_ancestor(path);
    let inside_writable = writable_roots.iter().any(|root| canon.starts_with(root));
    if !inside_writable {
        // Rebinding a host path here could undo a tmpfs mask.
        return Ok(());
    }
    if !canon.exists() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "bwrap cannot protect a non-existent path inside a writable mount",
        ));
    }
    let s = canon.to_string_lossy().into_owned();
    args.extend(["--ro-bind".into(), s.clone(), s]);
    Ok(())
}

fn is_already_masked(seen_masks: &BTreeSet<PathBuf>, path: &Path) -> bool {
    seen_masks.iter().any(|m| path == *m || path.starts_with(m))
}

#[derive(Default)]
pub(super) struct HomeMounts<'a> {
    pub(super) hidden: Option<&'a Path>,
    pub(super) allows: &'a [PathBuf],
}

pub(super) fn bwrap_mount_restrictions(
    args: &mut Vec<String>,
    spec: &SandboxSpec,
    home: &Path,
    canon_wd: &Path,
    writable_roots: &[PathBuf],
    post_denies: Vec<&PathBuf>,
    mounts: HomeMounts<'_>,
) -> io::Result<()> {
    let HomeMounts {
        hidden: hidden_home,
        allows: mounted_home_allows,
    } = mounts;
    protect_mounts(
        args,
        spec,
        home,
        writable_roots,
        post_denies,
        hidden_home,
        mounted_home_allows,
    )?;
    let mut seen_masks = BTreeSet::new();
    for denied_read in &spec.deny_read_paths {
        let canon = canonicalize_existing_ancestor(denied_read);
        if canon_wd.starts_with(&canon) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "sandbox workdir must not reside inside denied read path",
            ));
        }
        if !writable_roots.iter().any(|root| canon.starts_with(root))
            && is_hidden_in_home(&canon, hidden_home, mounted_home_allows)
        {
            continue;
        }
        mask_path(args, &mut seen_masks, canon, writable_roots)?;
    }
    mask_ipc(
        args,
        spec,
        canon_wd,
        writable_roots,
        &mut seen_masks,
        hidden_home,
        mounted_home_allows,
    )?;
    let staging_root = canonicalize_existing_ancestor(&effective_codex_staging_root(spec));
    if canon_wd.starts_with(&staging_root) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "sandbox workdir must not reside inside codex staging root",
        ));
    }
    let staging_hidden_by_home = !writable_roots
        .iter()
        .any(|root| staging_root.starts_with(root))
        && (hidden_home.is_some_and(|h| staging_root == h)
            || is_hidden_in_home(&staging_root, hidden_home, mounted_home_allows));
    let staging_already_masked = is_already_masked(&seen_masks, &staging_root);
    if staging_root.is_dir()
        && !staging_hidden_by_home
        && !staging_already_masked
        && seen_masks.insert(staging_root.clone())
    {
        args.extend([
            "--tmpfs".into(),
            staging_root.to_string_lossy().into_owned(),
        ]);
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

fn protect_mounts(
    args: &mut Vec<String>,
    spec: &SandboxSpec,
    home: &Path,
    writable_roots: &[PathBuf],
    post_denies: Vec<&PathBuf>,
    hidden_home: Option<&Path>,
    mounted_home_allows: &[PathBuf],
) -> io::Result<()> {
    for path in &spec.protected_paths {
        let canon = canonicalize_existing_ancestor(path);
        if writable_roots.iter().any(|root| root.starts_with(&canon)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "sandbox writable root cannot reside inside a protected path",
            ));
        }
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
    let gemini = canonicalize_existing_ancestor(&home.join(".gemini"));
    if gemini.exists() {
        let inside_writable = writable_roots.iter().any(|root| gemini.starts_with(root));
        if inside_writable || !is_hidden_in_home(&gemini, hidden_home, mounted_home_allows) {
            let s = gemini.to_string_lossy().into_owned();
            args.extend(["--ro-bind".into(), s.clone(), s]);
        }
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
    Ok(())
}

fn mask_path(
    args: &mut Vec<String>,
    seen_masks: &mut BTreeSet<PathBuf>,
    canon: PathBuf,
    writable_roots: &[PathBuf],
) -> io::Result<()> {
    if is_already_masked(seen_masks, &canon) {
        return Ok(());
    }
    if canon.is_dir() {
        seen_masks.insert(canon.clone());
        args.extend(["--tmpfs".into(), canon.to_string_lossy().into_owned()]);
    } else if canon.exists() {
        seen_masks.insert(canon.clone());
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
    Ok(())
}

fn mask_ipc(
    args: &mut Vec<String>,
    spec: &SandboxSpec,
    canon_wd: &Path,
    writable_roots: &[PathBuf],
    seen_masks: &mut BTreeSet<PathBuf>,
    hidden_home: Option<&Path>,
    mounted_home_allows: &[PathBuf],
) -> io::Result<()> {
    for denied_ipc in &spec.deny_ipc_dirs {
        let canon = canonicalize_existing_ancestor(denied_ipc);
        if canon_wd.starts_with(&canon) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "sandbox workdir must not reside inside denied IPC directory",
            ));
        }
        // Workspace binds can expose sockets otherwise hidden by the /run tmpfs.
        if canon != Path::new("/run")
            && canon.starts_with("/run")
            && !canon.starts_with("/run/systemd/resolve")
            && !canon.starts_with(canon_wd)
            && !writable_roots
                .iter()
                .any(|r| canon.starts_with(r) || r.starts_with(&canon))
        {
            continue;
        }
        let needs_parent_mask = canon.file_name() == Some(std::ffi::OsStr::new("run"));
        if needs_parent_mask {
            if let Some(parent) = canon.parent() {
                let parent_canon = canonicalize_existing_ancestor(parent);
                if is_already_masked(seen_masks, &parent_canon) {
                    continue;
                }
                let overlaps_writable = writable_roots
                    .iter()
                    .any(|root| parent_canon.starts_with(root) || root.starts_with(&parent_canon));
                let hidden_by_home = hidden_home.is_some_and(|h| parent_canon == h)
                    || is_hidden_in_home(&parent_canon, hidden_home, mounted_home_allows);
                if parent_canon.is_dir()
                    && !is_system_or_shared_parent(&parent_canon)
                    && !overlaps_writable
                    && !canon_wd.starts_with(&parent_canon)
                    && !hidden_by_home
                {
                    if seen_masks.insert(parent_canon.clone()) {
                        args.extend([
                            "--tmpfs".into(),
                            parent_canon.to_string_lossy().into_owned(),
                        ]);
                    }
                    continue;
                }
            }
        }
        mask_path(args, seen_masks, canon, writable_roots)?;
    }
    Ok(())
}

pub(super) fn forbidden_writable_root(path: &Path, canon: &Path) -> bool {
    is_forbidden_bwrap_root(path) || is_forbidden_bwrap_root(canon)
}

fn is_forbidden_bwrap_root(path: &Path) -> bool {
    path == Path::new("/")
        || path == Path::new("/tmp")
        || path == Path::new("/private/tmp")
        || path == Path::new("/var/tmp")
        || path == Path::new("/private/var/tmp")
        || path == Path::new("/run")
        || path == Path::new("/var/run")
        || path == Path::new("/private/var/run")
        || path == Path::new("/run/user")
}

pub(super) fn needs_bwrap_tmp_ro_bind(canon_wd: &Path, spec: &SandboxSpec) -> bool {
    let under = |root: &Path| canon_wd != root && canon_wd.starts_with(root);
    (under(Path::new("/tmp")) || under(Path::new("/run")))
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
            let canon = super::validate_writable_allowed_path(spec, canon_wd, bind)?;
            let s = canon.to_string_lossy().into_owned();
            args.extend(["--bind".into(), s.clone(), s]);
            writable_roots.push(canon);
        }
    }
    Ok(writable_roots)
}

fn base_bwrap_args(spec: &SandboxSpec) -> Vec<String> {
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
    args.extend(["--tmpfs".into(), "/run".into()]);
    if spec.capabilities.capabilities.network && Path::new("/run/systemd/resolve").exists() {
        args.extend([
            "--ro-bind".into(),
            "/run/systemd/resolve".into(),
            "/run/systemd/resolve".into(),
        ]);
    }
    args
}

pub(super) fn build_bwrap_args_with_codex_home(
    cmd_path: &Path,
    argv: &[String],
    spec: &SandboxSpec,
    home: &Path,
    ephemeral_codex_dir: Option<&Path>,
) -> io::Result<Vec<String>> {
    let canon_wd = canonicalize_existing_ancestor(&spec.workdir);
    if is_forbidden_bwrap_root(&canon_wd) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "bwrap cannot use a shared root as its workdir",
        ));
    }
    let mut args = base_bwrap_args(spec);
    let canon_home = canonicalize_existing_ancestor(home);
    super::validate_home_workdir(&canon_home, &canon_wd)?;
    let mut hidden_home: Option<PathBuf> = None;
    let mut mounted_home_allows: Vec<PathBuf> = Vec::new();
    if canon_home != Path::new("/")
        && canon_home != canon_wd
        && canon_home.exists()
        && !canon_home.starts_with("/tmp")
        && !canon_home.starts_with("/run")
    {
        args.extend(["--tmpfs".into(), canon_home.to_string_lossy().into_owned()]);
        let mut seen_allows = BTreeSet::new();
        for allow in std::iter::once(&canon_wd).chain(&spec.home_read_allows) {
            let canon_allow = canonicalize_existing_ancestor(allow);
            if canon_allow != canon_home
                && canon_allow.starts_with(&canon_home)
                && canon_allow.exists()
                && seen_allows.insert(canon_allow.clone())
            {
                let s = canon_allow.to_string_lossy().into_owned();
                args.extend(["--ro-bind".into(), s.clone(), s]);
                mounted_home_allows.push(canon_allow);
            }
        }
        hidden_home = Some(canon_home);
    }
    let mut post_denies = Vec::new();
    for path in &spec.deny_write_paths {
        let canon_d = canonicalize_existing_ancestor(path);
        if canon_wd == canon_d || !canon_wd.starts_with(&canon_d) {
            post_denies.push(path);
        }
    }
    let writable_roots = bwrap_workdir_binds(&mut args, spec, &canon_wd)?;
    bwrap_mount_restrictions(
        &mut args,
        spec,
        home,
        &canon_wd,
        &writable_roots,
        post_denies,
        HomeMounts {
            hidden: hidden_home.as_deref(),
            allows: &mounted_home_allows,
        },
    )?;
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
    _mode: SandboxMode,
    spec: &SandboxSpec,
) -> io::Result<WrappedCommand> {
    if spec.capabilities.capabilities.network && spec.deny_loopback {
        if spec.capabilities.untrusted {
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
    let staging_root = effective_codex_staging_root(spec);
    ensure_private_dir(&staging_root)?;
    ensure_private_dir(&crate::config::state_dir_path().join("run"))?;
    let (guard, ephemeral_codex_dir, env_overrides) = if spec.ephemeral_codex_home {
        let include_auth = !spec.capabilities.untrusted || spec.capabilities.capabilities.network;
        let codex_dir = prepare_staged_codex_home(&staging_root, &home, include_auth)?;
        let codex_s = canonicalize_existing_ancestor(&codex_dir)
            .to_string_lossy()
            .into_owned();
        (
            Some(SandboxGuard {
                profile_path: None,
                temp_dir: None,
                codex_dir: Some(codex_dir.clone()),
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
