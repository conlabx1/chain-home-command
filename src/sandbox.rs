mod bwrap;

use crate::{
    paths::{home_dir, is_path_equal_or_inside, resolve_path},
    policy::{EffectiveCapabilities, SandboxMode},
};
use bwrap::*;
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

pub fn should_use_ephemeral_codex_home(
    engine_name: Option<&str>,
    pool: Option<&str>,
    untrusted: bool,
) -> bool {
    let (_, allow_codex, _) = classify_provider(engine_name, pool);
    allow_codex && !untrusted
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(crate) fn default_allow_read_files_for_macos(
    home: &Path,
    engine_name: Option<&str>,
    pool: Option<&str>,
    untrusted: bool,
) -> Vec<PathBuf> {
    let (allow_claude, _, _) = classify_provider(engine_name, pool);
    if !allow_claude || untrusted {
        return Vec::new();
    }
    let mut files = Vec::new();
    for rel in [
        "Library/Keychains/login.keychain-db",
        "Library/Preferences/com.apple.security.plist",
    ] {
        let candidate = home.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&candidate) {
            if meta.file_type().is_file() {
                let resolved = resolve_path(&candidate.to_string_lossy(), None);
                if !files.contains(&resolved) {
                    files.push(resolved);
                }
            }
        }
    }
    files
}

pub fn default_allow_read_files(
    home: &Path,
    engine_name: Option<&str>,
    pool: Option<&str>,
    untrusted: bool,
) -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        default_allow_read_files_for_macos(home, engine_name, pool, untrusted)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (home, engine_name, pool, untrusted);
        Vec::new()
    }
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
    ];
    let canon_home = canonicalize_existing_ancestor(home);
    let git = [".gitconfig", ".config/git"]
        .into_iter()
        .filter(|_| engine_name.is_some() || pool.is_some());
    for rel in DEV_TOOLCHAIN_PATHS.iter().copied().chain(git) {
        let candidate = home.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&candidate) {
            if meta.is_symlink() {
                let Ok(resolved) = fs::canonicalize(&candidate) else {
                    continue;
                };
                if resolved != candidate && resolved.starts_with(&canon_home) {
                    continue;
                }
            }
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
    default_deny_read_paths_with_env(home, state_dir, exec_dir, engine_name, pool, |k| {
        std::env::var_os(k)
    })
}

pub(crate) fn default_deny_read_paths_with_env(
    home: &Path,
    state_dir: &Path,
    exec_dir: &Path,
    engine_name: Option<&str>,
    pool: Option<&str>,
    get_env: impl Fn(&str) -> Option<std::ffi::OsString>,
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
        ".config/git/credentials",
        ".cargo/credentials",
        ".cargo/credentials.toml",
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
    let env_path = |key: &str| get_env(key).filter(|v| !v.is_empty()).map(PathBuf::from);
    let mut deny_provider = |keys: [&str; 2], default: &str, file: &str| {
        push_if_outside(home.join(default).join(file));
        for dir in keys.into_iter().filter_map(env_path) {
            push_if_outside(dir.clone());
            push_if_outside(dir.join(file));
        }
    };
    if !allow_claude {
        deny_provider(
            ["CLAUDE_CONFIG_DIR", "CHAIN_HOME_CLAUDE_HOME"],
            ".claude",
            ".credentials.json",
        );
    }
    if !allow_codex {
        deny_provider(
            ["CODEX_HOME", "CHAIN_HOME_CODEX_HOME"],
            ".codex",
            "auth.json",
        );
    }
    if !allow_gemini {
        push_if_outside(home.join(".gemini"));
    }
    if let Some(dir) = env_path("XDG_CONFIG_HOME") {
        for rel in ["gh", "gcloud", "stripe", "git/credentials"] {
            push_if_outside(dir.join(rel));
        }
    }
    if let Some(dir) = env_path("CARGO_HOME") {
        push_if_outside(dir.join("credentials"));
        push_if_outside(dir.join("credentials.toml"));
    }
    for key in [
        "DOCKER_CONFIG",
        "GNUPGHOME",
        "AWS_SHARED_CREDENTIALS_FILE",
        "AWS_CONFIG_FILE",
        "NPM_CONFIG_USERCONFIG",
    ] {
        if let Some(path) = env_path(key) {
            push_if_outside(path);
        }
    }
    if let Some(val) = get_env("KUBECONFIG") {
        for path in std::env::split_paths(&val).filter(|p| !p.as_os_str().is_empty()) {
            push_if_outside(path);
        }
    }
    deny_read_paths
}

#[derive(Clone, Debug)]
pub struct SandboxSpec {
    pub workdir: PathBuf,
    pub workspace_root: Option<PathBuf>,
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
    pub ephemeral_codex_home: bool,
    pub codex_staging_root: Option<PathBuf>,
}

pub(super) fn effective_codex_staging_root(spec: &SandboxSpec) -> PathBuf {
    spec.codex_staging_root
        .clone()
        .unwrap_or_else(|| std::env::temp_dir().join("chain-home-codex-staging"))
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

pub(super) fn validate_writable_allowed_path(
    spec: &SandboxSpec,
    canon_wd: &Path,
    allowed: &Path,
) -> io::Result<PathBuf> {
    let root = spec
        .workspace_root
        .as_deref()
        .map(canonicalize_existing_ancestor)
        .unwrap_or_else(|| canon_wd.to_path_buf());
    const ESCAPE: &str = "sandbox writable allowed_path escapes workspace root";
    let denied = || io::Error::new(io::ErrorKind::PermissionDenied, ESCAPE);
    use std::path::Component;
    if allowed.components().any(|c| c == Component::ParentDir) {
        return Err(denied());
    }
    let canon_allowed = canonicalize_existing_ancestor(allowed);
    if !canon_allowed.starts_with(&root) || forbidden_writable_root(allowed, &canon_allowed) {
        return Err(denied());
    }
    // Start below the trusted base so system aliases such as /var on macOS are allowed.
    let raw_root = spec.workspace_root.as_deref().unwrap_or(&spec.workdir);
    let (base, rel) = [
        (raw_root, root.as_path()),
        (&root, &root),
        (&spec.workdir, canon_wd),
        (canon_wd, canon_wd),
    ]
    .into_iter()
    .find_map(|(raw, base)| allowed.strip_prefix(raw).ok().map(|rel| (base, rel)))
    .ok_or_else(denied)?;
    let mut cur = base.to_owned();
    for comp in rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.is_symlink() => return Err(denied()),
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(canon_allowed)
}

fn validate_home_workdir(spec: &SandboxSpec, home: &Path, wd: &Path) -> io::Result<()> {
    if home == wd
        && (spec.capabilities.sandbox_mode == SandboxMode::Enforce || spec.capabilities.untrusted)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to sandbox workdir equal to HOME",
        ));
    }
    Ok(())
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
        || canon_home == Path::new("/tmp")
        || canon_home == Path::new("/private/tmp")
        || canon_home == Path::new("/var/tmp")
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
    for allow in spec.home_read_allows.iter().chain(&spec.temp_dir) {
        push_target(canonicalize_existing_ancestor(allow));
    }
    let mut ancestors = BTreeSet::new();
    for target in &targets {
        collect_home_ancestors(target, canon_home, &mut ancestors);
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
    render_seatbelt_profile_with_home_and_codex(spec, &home_dir(), None)
}

pub(crate) fn render_seatbelt_profile_with_home(
    spec: &SandboxSpec,
    home: &Path,
) -> io::Result<String> {
    render_seatbelt_profile_with_home_and_codex(spec, home, None)
}

pub(crate) fn render_seatbelt_profile_with_home_and_codex(
    spec: &SandboxSpec,
    home: &Path,
    own_codex_dir: Option<&Path>,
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
    validate_home_workdir(spec, &canon_home, &canon_wd)?;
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
                let canon_allowed = validate_writable_allowed_path(spec, &canon_wd, allowed)?;
                push_rule(&mut profile, "allow file-write*", "subpath", &canon_allowed)?;
            }
        }
    }
    if let Some(temp_dir) = &spec.temp_dir {
        push_rule(&mut profile, "allow file-write*", "subpath", temp_dir)?;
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
    let staging_root = canonicalize_existing_ancestor(&effective_codex_staging_root(spec));
    push_rule(&mut profile, "deny file-read*", "subpath", &staging_root)?;
    push_rule(&mut profile, "deny file-write*", "subpath", &staging_root)?;
    if let Some(own_codex) = own_codex_dir {
        let canon_own = canonicalize_existing_ancestor(own_codex);
        let mut own_ancestors = BTreeSet::new();
        collect_home_ancestors(&canon_own, &canon_home, &mut own_ancestors);
        for anc in own_ancestors {
            push_rule(&mut profile, "allow file-read-metadata", "literal", &anc)?;
        }
        push_rule(&mut profile, "allow file-read*", "subpath", &canon_own)?;
        push_rule(&mut profile, "allow file-write*", "subpath", &canon_own)?;
    }
    let mut allow_file_ancestors = BTreeSet::new();
    for allowed_read in &spec.allow_read_files {
        collect_home_ancestors(
            &canonicalize_existing_ancestor(allowed_read),
            &canon_home,
            &mut allow_file_ancestors,
        );
    }
    for anc in allow_file_ancestors {
        push_rule(&mut profile, "allow file-read-metadata", "literal", &anc)?;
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
    profile_path: Option<PathBuf>,
    temp_dir: Option<PathBuf>,
    codex_dir: Option<PathBuf>,
}

impl Drop for SandboxGuard {
    fn drop(&mut self) {
        if let Some(profile) = &self.profile_path {
            if let Err(e) = fs::remove_file(profile) {
                if e.kind() != io::ErrorKind::NotFound {
                    eprintln!("chain-home: sandbox profile cleanup failed: {e}");
                }
            }
        }
        for (label, slot) in [("temp", &self.temp_dir), ("codex", &self.codex_dir)] {
            if let Some(dir) = slot {
                if let Err(e) = fs::remove_dir_all(dir) {
                    if e.kind() != io::ErrorKind::NotFound {
                        eprintln!("chain-home: sandbox {label} cleanup failed: {e}");
                    }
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

fn write_temp_profile(
    content: &str,
    temp_dir: Option<PathBuf>,
    codex_dir: Option<PathBuf>,
) -> io::Result<(SandboxGuard, PathBuf)> {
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
        if let Some(dir) = &codex_dir {
            drop(fs::remove_dir_all(dir));
        }
        return Err(e);
    }
    Ok((
        SandboxGuard {
            profile_path: Some(path.clone()),
            temp_dir,
            codex_dir,
        },
        path,
    ))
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
            let owned_temp = if spec.temp_dir.is_none() {
                let dir = create_private_temp_dir()?;
                env_overrides.push(("TMPDIR".into(), dir.to_string_lossy().into_owned()));
                owned_spec.temp_dir = Some(dir.clone());
                Some(dir)
            } else {
                None
            };
            let home = home_dir();
            let own_codex = if owned_spec.ephemeral_codex_home {
                let staging_root = effective_codex_staging_root(&owned_spec);
                match prepare_staged_codex_home(&staging_root, &home) {
                    Ok(codex_dir) => {
                        let codex_s = canonicalize_existing_ancestor(&codex_dir)
                            .to_string_lossy()
                            .into_owned();
                        env_overrides.push(("CODEX_HOME".into(), codex_s));
                        Some(codex_dir)
                    }
                    Err(e) => {
                        if let Some(dir) = &owned_temp {
                            drop(fs::remove_dir_all(dir));
                        }
                        return Err(e);
                    }
                }
            } else {
                None
            };
            let profile = match render_seatbelt_profile_with_home_and_codex(
                &owned_spec,
                &home,
                own_codex.as_deref(),
            ) {
                Ok(p) => p,
                Err(e) => {
                    if let Some(dir) = &owned_temp {
                        drop(fs::remove_dir_all(dir));
                    }
                    if let Some(dir) = &own_codex {
                        drop(fs::remove_dir_all(dir));
                    }
                    return Err(e);
                }
            };
            let (guard, profile_path) = write_temp_profile(&profile, owned_temp, own_codex)?;
            let mut args = vec![
                "-f".into(),
                profile_path.to_string_lossy().into_owned(),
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
        SandboxSupport::LinuxBwrap => wrap_linux_bwrap(cmd_path, argv, mode, spec),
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
        ephemeral_codex_home: false,
        workspace_root: None,
        codex_staging_root: Some(state_dir.join("ephemeral-codex")),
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
