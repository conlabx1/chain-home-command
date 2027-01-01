use crate::{
    paths::{home_dir, is_path_equal_or_inside, resolve_path},
    policy::{EffectiveCapabilities, SandboxMode},
};
use clap::{Args, Subcommand};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxSupport {
    MacOsSeatbelt,
    LinuxBwrap,
    Unavailable(String),
}

impl SandboxSupport {
    pub fn as_str(&self) -> &str {
        match self {
            Self::MacOsSeatbelt => "macos_seatbelt",
            Self::LinuxBwrap => "linux_bwrap",
            Self::Unavailable(_) => "unavailable",
        }
    }

    pub fn is_supported(&self) -> bool {
        !matches!(self, Self::Unavailable(_))
    }
}

pub fn detect_sandbox_support() -> SandboxSupport {
    #[cfg(target_os = "macos")]
    {
        if Path::new("/usr/bin/sandbox-exec").is_file() {
            SandboxSupport::MacOsSeatbelt
        } else {
            SandboxSupport::Unavailable("/usr/bin/sandbox-exec not found".into())
        }
    }
    #[cfg(target_os = "linux")]
    {
        if crate::runner::executable("bwrap", Path::new("/")).is_some() {
            SandboxSupport::LinuxBwrap
        } else {
            SandboxSupport::Unavailable("bwrap not found in PATH".into())
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        SandboxSupport::Unavailable(
            "OS kernel sandbox wrapper not supported on this platform".into(),
        )
    }
}

fn classify_provider(engine_name: Option<&str>, pool: Option<&str>) -> (bool, bool, bool) {
    let engine_lower = engine_name
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let pool_lower = pool
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if engine_lower.is_empty() && pool_lower.is_empty() {
        return (false, false, false);
    }
    let engine_fam = crate::pipeline::provider_family(&engine_lower);
    let pool_fam = crate::pipeline::provider_family(&pool_lower);
    let is_agy = engine_lower == "agy"
        || engine_lower.starts_with("agy-")
        || pool_lower == "agy"
        || pool_lower.starts_with("agy-");
    let allow_claude = !is_agy && (engine_fam == "anthropic" || pool_fam == "anthropic");
    let allow_codex = !is_agy && (engine_fam == "openai" || pool_fam == "openai");
    let allow_gemini = is_agy || engine_fam == "google" || pool_fam == "google";
    (allow_claude, allow_codex, allow_gemini)
}

pub fn default_home_read_allows(
    home: &Path,
    exec_dir: &Path,
    exec_root: Option<&Path>,
    engine_name: Option<&str>,
    pool: Option<&str>,
) -> Vec<PathBuf> {
    let mut allows = Vec::new();
    let mut push_unique = |candidate: PathBuf| {
        let resolved = resolve_path(&candidate.to_string_lossy(), None);
        if !allows.contains(&resolved) {
            allows.push(resolved);
        }
    };
    push_unique(exec_dir.to_path_buf());
    if let Some(root) = exec_root {
        push_unique(root.to_path_buf());
    }
    let (allow_claude, allow_codex, allow_gemini) = classify_provider(engine_name, pool);
    if allow_claude {
        push_unique(home.join(".claude"));
        push_unique(home.join(".claude.json"));
        push_unique(home.join(".local/share/claude"));
    }
    if allow_codex {
        push_unique(home.join(".codex"));
    }
    if allow_gemini {
        push_unique(home.join(".gemini"));
        push_unique(home.join(".config/antigravity"));
        push_unique(home.join(".config/agy"));
    }
    const DEV_TOOLCHAIN_PATHS: &[&str] = &[
        ".cargo",
        ".rustup",
        ".nvm",
        ".fnm",
        ".volta",
        ".local/bin",
        ".local/share/mise",
        ".pyenv",
        ".rbenv",
        ".asdf",
        "go",
        ".npm",
        ".pnpm-store",
        ".bun",
        ".deno",
        ".gitconfig",
        ".config/git",
    ];
    for rel in DEV_TOOLCHAIN_PATHS {
        let candidate = home.join(rel);
        if candidate.exists() {
            push_unique(candidate);
        }
    }
    allows
}

pub fn default_deny_ipc_paths(home: &Path, state_dir: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !paths.contains(&p) {
            paths.push(p);
        }
    };
    push_unique(state_dir.join("run"));
    for sys in [
        "/var/run/docker.sock",
        "/run/docker.sock",
        "/private/var/run/docker.sock",
        "/run/containerd",
        "/var/run/containerd",
        "/run/podman",
    ] {
        push_unique(PathBuf::from(sys));
    }
    for rel in [".docker", ".orbstack", ".colima", ".rd"] {
        push_unique(home.join(rel));
    }
    if let Some(ssh_sock) = std::env::var_os("SSH_AUTH_SOCK").filter(|v| !v.is_empty()) {
        push_unique(PathBuf::from(ssh_sock));
    }
    paths
}

pub(crate) fn default_deny_read_paths(
    home: &Path,
    state_dir: &Path,
    exec_dir: &Path,
    engine_name: Option<&str>,
    pool: Option<&str>,
) -> Vec<PathBuf> {
    let canon_exec_dir = resolve_path(&exec_dir.to_string_lossy(), None);
    let mut deny_read_paths = Vec::new();
    let mut push_if_outside = |candidate: PathBuf| {
        let resolved = resolve_path(&candidate.to_string_lossy(), None);
        if !is_path_equal_or_inside(&canon_exec_dir, &resolved)
            && !deny_read_paths.contains(&resolved)
        {
            deny_read_paths.push(resolved);
        }
    };
    const SENSITIVE_HOME_PATHS: &[&str] = &[
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".docker",
        ".netrc",
        ".git-credentials",
        ".npmrc",
        ".pypirc",
        ".config/gh",
        ".config/gcloud",
        ".config/stripe",
        ".shared-memory",
        "Library/Keychains",
        "Documents/passwords.txt",
        ".local/libexec/chain-home",
        "Library/LaunchAgents",
    ];
    for rel in SENSITIVE_HOME_PATHS {
        push_if_outside(home.join(rel));
    }
    push_if_outside(state_dir.join("leaf-tokens"));
    let (allow_claude, allow_codex, allow_gemini) = classify_provider(engine_name, pool);
    if !allow_claude {
        push_if_outside(home.join(".claude/.credentials.json"));
    }
    if !allow_codex {
        push_if_outside(home.join(".codex/auth.json"));
    }
    if !allow_gemini {
        push_if_outside(home.join(".gemini"));
    }
    deny_read_paths
}

#[derive(Clone, Debug)]
pub struct SandboxSpec {
    pub workdir: PathBuf,
    pub allowed_paths: Vec<PathBuf>,
    pub protected_paths: Vec<PathBuf>,
    pub deny_write_paths: Vec<PathBuf>,
    pub deny_read_paths: Vec<PathBuf>,
    pub home_read_allows: Vec<PathBuf>,
    pub allow_read_files: Vec<PathBuf>,
    pub deny_ipc_dirs: Vec<PathBuf>,
    pub deny_loopback: bool,
    pub receipt_key_path: PathBuf,
    pub capabilities: EffectiveCapabilities,
    pub temp_dir: Option<PathBuf>,
}

fn canonicalize_existing_ancestor(path: &Path) -> PathBuf {
    for prefix in path.ancestors() {
        if let Ok(real) = fs::canonicalize(prefix) {
            let real = crate::paths::strip_verbatim_prefix(real);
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

pub fn seatbelt_quote(path: &Path) -> io::Result<String> {
    let resolved = canonicalize_existing_ancestor(path);
    let raw = resolved
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "sandbox path must be UTF-8"))?;
    if raw.is_empty() || raw.contains(['\0', '\r', '\n']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sandbox path contains forbidden control characters",
        ));
    }
    let mut escaped = String::with_capacity(raw.len() + 2);
    escaped.push('"');
    for ch in raw.chars() {
        if matches!(ch, '\\' | '"') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped.push('"');
    Ok(escaped)
}

fn push_rule(out: &mut String, verb: &str, matcher: &str, path: &Path) -> io::Result<()> {
    let quoted = seatbelt_quote(path)?;
    out.push_str(&format!("({verb} ({matcher} {quoted}))\n"));
    Ok(())
}

fn is_likely_file_allow(canon: &Path) -> bool {
    if canon.is_file() {
        return true;
    }
    if canon.is_dir() {
        return false;
    }
    matches!(
        canon.file_name().and_then(|n| n.to_str()),
        Some(".claude.json" | ".gitconfig")
    )
}

fn is_unix_socket_path(canon: &Path) -> bool {
    if canon.is_dir() {
        return false;
    }
    if let Ok(meta) = fs::symlink_metadata(canon) {
        if !meta.is_dir() {
            return true;
        }
    }
    canon
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| {
            name.ends_with(".sock")
                || name.ends_with(".socket")
                || name.starts_with("agent.")
                || name.eq_ignore_ascii_case("listeners")
        })
}

fn collect_home_ancestors(target: &Path, canon_home: &Path, out: &mut BTreeSet<PathBuf>) {
    if target == canon_home || !target.starts_with(canon_home) {
        return;
    }
    let mut cur = target.parent();
    while let Some(anc) = cur {
        if anc == canon_home || !anc.starts_with(canon_home) {
            break;
        }
        out.insert(anc.to_path_buf());
        cur = anc.parent();
    }
}

fn emit_home_read_allowlist(
    profile: &mut String,
    spec: &SandboxSpec,
    canon_home: &Path,
    canon_wd: &Path,
) -> io::Result<()> {
    if canon_home == Path::new("/")
        || canon_home == canon_wd
        || canon_home.starts_with("/tmp")
        || canon_home.starts_with("/private/tmp")
    {
        return Ok(());
    }
    push_rule(profile, "deny file-read*", "subpath", canon_home)?;
    push_rule(profile, "allow file-read*", "literal", canon_home)?;
    let mut targets = Vec::new();
    let mut push_target = |p: PathBuf| {
        if p != canon_home && p.starts_with(canon_home) && !targets.contains(&p) {
            targets.push(p);
        }
    };
    push_target(canon_wd.to_path_buf());
    for allow in &spec.home_read_allows {
        push_target(canonicalize_existing_ancestor(allow));
    }
    let mut ancestors = BTreeSet::new();
    for target in &targets {
        collect_home_ancestors(target, canon_home, &mut ancestors);
    }
    for allow_file in &spec.allow_read_files {
        collect_home_ancestors(
            &canonicalize_existing_ancestor(allow_file),
            canon_home,
            &mut ancestors,
        );
    }
    for anc in ancestors {
        push_rule(profile, "allow file-read-metadata", "literal", &anc)?;
    }
    for target in &targets {
        let matcher = if is_likely_file_allow(target) {
            "literal"
        } else {
            "subpath"
        };
        push_rule(profile, "allow file-read*", matcher, target)?;
    }
    Ok(())
}

pub fn render_seatbelt_profile(spec: &SandboxSpec) -> io::Result<String> {
    render_seatbelt_profile_with_home(spec, &home_dir())
}

pub(crate) fn render_seatbelt_profile_with_home(
    spec: &SandboxSpec,
    home: &Path,
) -> io::Result<String> {
    let mut profile = String::from(
        "(version 1)\n(allow default)\n(deny file-write*)\n\
         (deny lsopen)\n\
         (deny mach-lookup (global-name \"com.apple.coreservices.launchservicesd\") (global-name \"com.apple.lsd.mapdb\") (global-name \"com.apple.authd\") (global-name \"com.apple.security.agent\"))\n",
    );
    for dev in ["/dev/null", "/dev/dtracehelper"] {
        push_rule(&mut profile, "allow file-write*", "literal", Path::new(dev))?;
    }
    let canon_wd = canonicalize_existing_ancestor(&spec.workdir);
    let canon_home = canonicalize_existing_ancestor(home);
    // Deny ancestors of workdir (e.g. state_dir holding an active tx clone) first,
    // so only the active workdir (minus .git and protected paths below) is writable.
    let mut post_denies = Vec::new();
    for denied in &spec.deny_write_paths {
        let canon_d = canonicalize_existing_ancestor(denied);
        if canon_wd != canon_d && canon_wd.starts_with(&canon_d) {
            push_rule(&mut profile, "deny file-write*", "subpath", denied)?;
        } else {
            post_denies.push(denied);
        }
    }
    if spec.capabilities.capabilities.fs_write {
        if spec.allowed_paths.is_empty() {
            push_rule(&mut profile, "allow file-write*", "subpath", &spec.workdir)?;
        } else {
            for allowed in &spec.allowed_paths {
                push_rule(&mut profile, "allow file-write*", "subpath", allowed)?;
            }
        }
        if let Some(temp_dir) = &spec.temp_dir {
            push_rule(&mut profile, "allow file-write*", "subpath", temp_dir)?;
        }
    }
    // Seatbelt evaluates matching rules in order with last-match precedence.
    for protected in &spec.protected_paths {
        push_rule(&mut profile, "deny file-write*", "subpath", protected)?;
    }
    for denied in post_denies {
        push_rule(&mut profile, "deny file-write*", "subpath", denied)?;
    }
    let gemini = home.join(".gemini");
    push_rule(&mut profile, "deny file-write*", "subpath", &gemini)?;
    if let Some(parent) = spec.receipt_key_path.parent() {
        let canon_parent = canonicalize_existing_ancestor(parent);
        if canon_parent == canon_wd {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "receipt key parent directory must not equal sandbox workdir",
            ));
        }
        if canon_parent != Path::new("/") {
            push_rule(&mut profile, "deny file-write*", "subpath", parent)?;
        }
    }
    push_rule(
        &mut profile,
        "deny file-write*",
        "literal",
        &spec.receipt_key_path,
    )?;
    emit_home_read_allowlist(&mut profile, spec, &canon_home, &canon_wd)?;
    push_rule(
        &mut profile,
        "deny file-read*",
        "literal",
        &spec.receipt_key_path,
    )?;
    for denied_read in &spec.deny_read_paths {
        push_rule(&mut profile, "deny file-read*", "subpath", denied_read)?;
    }
    for allowed_read in &spec.allow_read_files {
        push_rule(&mut profile, "allow file-read*", "literal", allowed_read)?;
    }
    let mut seen_ipc = BTreeSet::new();
    for ipc_path in &spec.deny_ipc_dirs {
        let canon_ipc = canonicalize_existing_ancestor(ipc_path);
        let matcher = if is_unix_socket_path(&canon_ipc) {
            "literal"
        } else {
            "subpath"
        };
        let quoted = seatbelt_quote(&canon_ipc)?;
        if seen_ipc.insert((matcher, quoted.clone())) {
            profile.push_str(&format!(
                "(deny network-outbound (remote unix-socket ({matcher} {quoted})))\n"
            ));
        }
    }
    if spec.deny_loopback {
        profile.push_str("(deny network-outbound (remote ip \"localhost:*\"))\n");
    }
    if !spec.capabilities.capabilities.network {
        profile.push_str("(deny network-outbound)\n(deny network-inbound)\n");
    }
    Ok(profile)
}

pub struct SandboxGuard {
    profile_path: PathBuf,
    temp_dir: Option<PathBuf>,
}

impl Drop for SandboxGuard {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_file(&self.profile_path) {
            if e.kind() != io::ErrorKind::NotFound {
                eprintln!("chain-home: sandbox profile cleanup failed: {e}");
            }
        }
        if let Some(dir) = &self.temp_dir {
            if let Err(e) = fs::remove_dir_all(dir) {
                if e.kind() != io::ErrorKind::NotFound {
                    eprintln!("chain-home: sandbox temp cleanup failed: {e}");
                }
            }
        }
    }
}

pub struct WrappedCommand {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env_overrides: Vec<(String, String)>,
    pub active: bool,
    pub backend: &'static str,
    pub _guard: Option<SandboxGuard>,
}

fn create_private_temp_dir() -> io::Result<PathBuf> {
    let dir =
        std::env::temp_dir().join(format!("chain-home-sb-tmp-{:016x}", rand::random::<u64>()));
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = fs::DirBuilder::new();
        b.mode(0o700);
        b
    };
    #[cfg(not(unix))]
    let builder = fs::DirBuilder::new();
    builder.create(&dir)?;
    Ok(dir)
}

fn write_temp_profile(content: &str, temp_dir: Option<PathBuf>) -> io::Result<SandboxGuard> {
    let path =
        std::env::temp_dir().join(format!("chain-home-sb-{:016x}.sb", rand::random::<u64>()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = opts.open(&path).and_then(|mut file| {
        file.write_all(content.as_bytes())?;
        file.sync_all()
    });
    if let Err(e) = write_res {
        drop(fs::remove_file(&path));
        if let Some(dir) = &temp_dir {
            drop(fs::remove_dir_all(dir));
        }
        return Err(e);
    }
    Ok(SandboxGuard {
        profile_path: path,
        temp_dir,
    })
}

fn bwrap_protect_path(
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

fn bwrap_mount_restrictions(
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

fn needs_bwrap_tmp_ro_bind(canon_wd: &Path, spec: &SandboxSpec) -> bool {
    let under = |root: &Path| canon_wd != root && canon_wd.starts_with(root);
    (under(Path::new("/tmp")) || under(Path::new("/run/user")))
        && (!spec.capabilities.capabilities.fs_write || !spec.allowed_paths.is_empty())
}

fn bwrap_workdir_binds(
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

fn build_bwrap_args(
    cmd_path: &Path,
    argv: &[String],
    spec: &SandboxSpec,
    home: &Path,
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
    args.push("--".into());
    args.push(cmd_path.to_string_lossy().into_owned());
    args.extend(argv.iter().cloned());
    Ok(args)
}

fn wrap_linux_bwrap(
    cmd_path: &Path,
    argv: &[String],
    spec: &SandboxSpec,
) -> io::Result<WrappedCommand> {
    let Some(bwrap) = crate::runner::executable("bwrap", Path::new("/")) else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "bwrap binary unavailable",
        ));
    };
    let args = build_bwrap_args(cmd_path, argv, spec, &home_dir())?;
    Ok(WrappedCommand {
        program: bwrap,
        args,
        env_overrides: Vec::new(),
        active: true,
        backend: "linux_bwrap",
        _guard: None,
    })
}

fn wrap_command_with_support(
    cmd_path: &Path,
    argv: &[String],
    mode: SandboxMode,
    spec: &SandboxSpec,
    support: SandboxSupport,
) -> io::Result<WrappedCommand> {
    if mode == SandboxMode::Off {
        return Ok(WrappedCommand {
            program: cmd_path.to_owned(),
            args: argv.to_vec(),
            env_overrides: Vec::new(),
            active: false,
            backend: "off",
            _guard: None,
        });
    }
    match support {
        SandboxSupport::MacOsSeatbelt => {
            let mut owned_spec = spec.clone();
            let mut env_overrides = Vec::new();
            let owned_temp = if spec.capabilities.capabilities.fs_write && spec.temp_dir.is_none() {
                let dir = create_private_temp_dir()?;
                env_overrides.push(("TMPDIR".into(), dir.to_string_lossy().into_owned()));
                owned_spec.temp_dir = Some(dir.clone());
                Some(dir)
            } else {
                None
            };
            let profile = match render_seatbelt_profile(&owned_spec) {
                Ok(p) => p,
                Err(e) => {
                    if let Some(dir) = &owned_temp {
                        drop(fs::remove_dir_all(dir));
                    }
                    return Err(e);
                }
            };
            let guard = write_temp_profile(&profile, owned_temp)?;
            let mut args = vec![
                "-f".into(),
                guard.profile_path.to_string_lossy().into_owned(),
                "--".into(),
                cmd_path.to_string_lossy().into_owned(),
            ];
            args.extend(argv.iter().cloned());
            Ok(WrappedCommand {
                program: PathBuf::from("/usr/bin/sandbox-exec"),
                args,
                env_overrides,
                active: true,
                backend: "macos_seatbelt",
                _guard: Some(guard),
            })
        }
        SandboxSupport::LinuxBwrap => wrap_linux_bwrap(cmd_path, argv, spec),
        SandboxSupport::Unavailable(reason) => {
            if mode == SandboxMode::Enforce
                || (spec.capabilities.untrusted && mode == SandboxMode::Auto)
            {
                Err(io::Error::other(format!(
                    "sandbox enforcement required (mode={}, untrusted={}) but OS sandbox unavailable: {reason}",
                    mode.as_str(),
                    spec.capabilities.untrusted
                )))
            } else {
                eprintln!(
                    "[ORCH-SANDBOX] warning: OS sandbox unavailable ({reason}); running unsandboxed"
                );
                Ok(WrappedCommand {
                    program: cmd_path.to_owned(),
                    args: argv.to_vec(),
                    env_overrides: Vec::new(),
                    active: false,
                    backend: "unsupported",
                    _guard: None,
                })
            }
        }
    }
}

pub fn wrap_command(
    cmd_path: &Path,
    argv: &[String],
    mode: SandboxMode,
    spec: &SandboxSpec,
) -> io::Result<WrappedCommand> {
    wrap_command_with_support(cmd_path, argv, mode, spec, detect_sandbox_support())
}

#[derive(Args)]
pub struct SandboxArgs {
    #[command(subcommand)]
    command: Option<SandboxCommand>,
}

#[derive(Subcommand)]
enum SandboxCommand {
    #[command(about = "OS 커널 샌드박스 지원 여부와 생성 프로파일 확인")]
    Check {
        #[arg(long, help = "대상 등급(lite, fast, deep, security)")]
        tier: Option<String>,
        #[arg(long, default_value = "readonly", value_parser = ["readonly", "write"])]
        mode: String,
        #[arg(long, help = "비신뢰 대상 상한 적용 여부")]
        untrusted: bool,
        #[arg(long, default_value = ".", help = "기준 작업 디렉터리")]
        workdir: PathBuf,
        #[arg(long, help = "macOS Seatbelt 프로파일 본문 출력")]
        print_profile: bool,
        #[arg(long, help = "JSON으로 출력")]
        json: bool,
    },
}

pub fn run(args: SandboxArgs) -> io::Result<()> {
    let cfg = crate::config::load_global_config()?;
    let SandboxCommand::Check {
        tier,
        mode,
        untrusted,
        workdir,
        print_profile,
        json,
    } = args.command.unwrap_or(SandboxCommand::Check {
        tier: None,
        mode: "readonly".into(),
        untrusted: false,
        workdir: PathBuf::from("."),
        print_profile: false,
        json: false,
    });
    let support = detect_sandbox_support();
    let resolved = crate::paths::resolve_path(&workdir.to_string_lossy(), None);
    let capabilities =
        crate::policy::resolve_capabilities(&cfg.policy, tier.as_deref(), &mode, untrusted);
    let state_dir = crate::config::state_dir_path();
    let home = home_dir();
    let deny_read_paths = default_deny_read_paths(&home, &state_dir, &resolved, None, None);
    let home_read_allows = default_home_read_allows(&home, &resolved, None, None, None);
    let deny_ipc_dirs = default_deny_ipc_paths(&home, &state_dir);
    let deny_loopback = !capabilities.capabilities.allow_loopback;
    let spec = SandboxSpec {
        deny_write_paths: vec![state_dir.clone(), resolved.join(".git")],
        deny_read_paths,
        home_read_allows,
        allow_read_files: vec![],
        deny_ipc_dirs,
        deny_loopback,
        workdir: resolved,
        allowed_paths: vec![],
        protected_paths: crate::classifier::combined_protected_paths(&cfg)?
            .into_iter()
            .map(|p| PathBuf::from(p.path))
            .collect(),
        receipt_key_path: crate::receipt::default_key_path(),
        capabilities,
        temp_dir: None,
    };
    let profile = if print_profile {
        Some(render_seatbelt_profile(&spec)?)
    } else {
        None
    };
    if json {
        crate::status::print_json(&serde_json::json!({
            "backend": support.as_str(),
            "supported": support.is_supported(),
            "sandboxMode": cfg.policy.sandbox_mode.as_str(),
            "profile": profile,
        }))?;
    } else {
        println!(
            "sandbox backend={} supported={} mode={}",
            support.as_str(),
            support.is_supported(),
            cfg.policy.sandbox_mode.as_str()
        );
        if let Some(p) = profile {
            print!("{p}");
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "sandbox_tests.rs"]
mod tests;
