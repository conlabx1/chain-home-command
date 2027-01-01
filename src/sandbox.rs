mod bwrap;
mod seatbelt;

pub use seatbelt::*;

use crate::{
    paths::{home_dir, is_path_equal_or_inside, resolve_path},
    policy::{EffectiveCapabilities, SandboxMode},
};
use bwrap::*;
use clap::{Args, Subcommand};
use serde::Serialize;
use std::{
    fs, io,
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
    let engine_fam = crate::pipeline::provider_family(&engine_lower);
    let (name, family) = if engine_fam.is_empty() {
        let name = pool.unwrap_or_default().trim().to_ascii_lowercase();
        let family = crate::pipeline::provider_family(&name);
        (name, family)
    } else {
        (engine_lower, engine_fam)
    };
    if name == "agy" || name.starts_with("agy-") {
        return (false, false, true);
    }
    (
        family == "anthropic",
        family == "openai",
        family == "google",
    )
}

pub fn should_use_ephemeral_codex_home(
    engine_name: Option<&str>,
    pool: Option<&str>,
    _untrusted: bool,
) -> bool {
    let (_, allow_codex, _) = classify_provider(engine_name, pool);
    allow_codex
}

fn has_internal_home_symlink(home: &Path, canon_home: &Path, candidate: &Path) -> bool {
    let Ok(rel) = candidate.strip_prefix(home) else {
        return false;
    };
    let mut cur = home.to_owned();
    let mut logical = canon_home.to_owned();
    for component in rel.components() {
        cur.push(component);
        logical.push(component);
        if fs::symlink_metadata(&cur).is_ok_and(|m| m.is_symlink()) {
            let resolved = canonicalize_existing_ancestor(&cur);
            if resolved != logical && resolved.starts_with(canon_home) {
                return true;
            }
        }
    }
    false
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
    let canon_home = canonicalize_existing_ancestor(home);
    let mut push_home = |candidate: PathBuf| {
        if !has_internal_home_symlink(home, &canon_home, &candidate) {
            push_unique(candidate);
        }
    };
    if allow_claude {
        push_home(home.join(".claude"));
        push_home(home.join(".claude.json"));
        push_home(home.join(".local/share/claude"));
    }
    if allow_codex {
        push_home(home.join(".codex"));
    }
    if allow_gemini {
        push_home(home.join(".gemini"));
        push_home(home.join(".config/antigravity"));
        push_home(home.join(".config/agy"));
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
    let git = [".gitconfig", ".config/git"]
        .into_iter()
        .filter(|_| engine_name.is_some() || pool.is_some());
    for rel in DEV_TOOLCHAIN_PATHS.iter().copied().chain(git) {
        let candidate = home.join(rel);
        if candidate.exists() {
            push_home(candidate);
        }
    }
    allows
}

pub fn default_deny_ipc_paths(home: &Path, state_dir: &Path) -> Vec<PathBuf> {
    default_deny_ipc_paths_with_env(home, state_dir, |k| std::env::var_os(k))
}

pub(crate) fn default_deny_ipc_paths_with_env(
    home: &Path,
    state_dir: &Path,
    get_env: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Vec<PathBuf> {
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
        "/var/lib/lxd",
        "/var/snap/lxd/common/lxd",
        "/var/lib/incus",
    ] {
        push_unique(PathBuf::from(sys));
    }
    for rel in [
        ".docker",
        ".orbstack",
        ".colima",
        ".rd",
        ".gnupg",
        ".ssh",
        "Library/Group Containers/2BUA8C4S2C.com.1password",
        "Library/Containers/com.maxgoedjen.Secretive.SecretAgent",
    ] {
        push_unique(home.join(rel));
    }
    if let Some(ssh_sock) = get_env("SSH_AUTH_SOCK").filter(|v| !v.is_empty()) {
        push_unique(PathBuf::from(ssh_sock));
    }
    if let Some(dir) = get_env("DOCKER_CONFIG")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        push_unique(dir.clone());
        push_unique(dir.join("run/docker.sock"));
    }
    for key in [
        "DOCKER_HOST",
        "CONTAINER_HOST",
        "PODMAN_SOCK",
        "TMUX",
        "NVIM",
        "VSCODE_IPC_HOOK_CLI",
        "KITTY_LISTEN_ON",
        "EMACS_SOCKET_NAME",
    ] {
        let Some(raw) = get_env(key) else { continue };
        let value = raw.to_string_lossy();
        let path = match key {
            "TMUX" => value.split_once(',').map_or(value.as_ref(), |(p, _)| p),
            "NVIM" | "VSCODE_IPC_HOOK_CLI" | "KITTY_LISTEN_ON" => {
                value.strip_prefix("unix:").unwrap_or(&value)
            }
            "EMACS_SOCKET_NAME" => value.as_ref(),
            _ => value
                .strip_prefix("unix://")
                .or_else(|| value.strip_prefix("unix:"))
                .unwrap_or(&value),
        };
        if Path::new(path).is_absolute() {
            push_unique(PathBuf::from(path));
        }
    }
    paths
}

pub(crate) fn credential_provider<'a>(
    capabilities: &EffectiveCapabilities,
    engine_name: &'a str,
    pool: Option<&'a str>,
) -> (Option<&'a str>, Option<&'a str>) {
    if capabilities.untrusted && !capabilities.capabilities.network {
        (None, None)
    } else {
        (Some(engine_name), pool)
    }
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
        let outside = !is_path_equal_or_inside(&canon_exec_dir, &resolved);
        if outside && !deny_read_paths.contains(&resolved) {
            deny_read_paths.push(resolved.clone());
        }
        (resolved, outside)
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
    push_if_outside(state_dir.join("run"));
    let (allow_claude, allow_codex, allow_gemini) = classify_provider(engine_name, pool);
    let env_path = |key: &str| get_env(key).filter(|v| !v.is_empty()).map(PathBuf::from);
    if !allow_claude {
        push_if_outside(home.join(".claude.json"));
    }
    let mut push_provider_dir = |dir: PathBuf, files: &[&str]| {
        let (resolved, outside) = push_if_outside(dir);
        for (idx, file) in files.iter().enumerate() {
            let entry = resolved.join(file);
            let entry_resolved = resolve_path(&entry.to_string_lossy(), None);
            // When the directory is denied, keep the primary credential and escaping
            // symlink targets explicit. Other entries need no extra bwrap tmpfs stubs.
            if !outside || idx == 0 || !is_path_equal_or_inside(&entry_resolved, &resolved) {
                push_if_outside(entry);
            }
        }
    };
    let mut deny_provider = |keys: [&str; 2], default: &str, files: &[&str]| {
        push_provider_dir(home.join(default), files);
        for dir in keys.into_iter().filter_map(env_path) {
            push_provider_dir(dir, files);
        }
    };
    if !allow_claude {
        deny_provider(
            ["CLAUDE_CONFIG_DIR", "CHAIN_HOME_CLAUDE_HOME"],
            ".claude",
            &[
                ".credentials.json",
                "settings.json",
                "settings.local.json",
                "projects",
                "sessions",
                "history.jsonl",
            ],
        );
    }
    if !allow_codex {
        deny_provider(
            ["CODEX_HOME", "CHAIN_HOME_CODEX_HOME"],
            ".codex",
            &[
                "auth.json",
                "config.toml",
                "history.jsonl",
                "sessions",
                "archived_sessions",
                "log",
                "shell_snapshots",
            ],
        );
    }
    const GEMINI_SENSITIVE_ENTRIES: &[&str] = &[
        "oauth_creds.json",
        "google_accounts.json",
        "settings.json",
        "installation_id",
        "antigravity",
        "tmp",
        "sessions",
        "history",
    ];
    const AGY_SENSITIVE_ENTRIES: &[&str] = &[
        "credentials.json",
        "oauth_creds.json",
        "settings.json",
        "config.json",
        "auth.json",
        "sessions",
    ];
    if !allow_gemini {
        push_provider_dir(home.join(".gemini"), GEMINI_SENSITIVE_ENTRIES);
        push_provider_dir(home.join(".config/antigravity"), AGY_SENSITIVE_ENTRIES);
        push_provider_dir(home.join(".config/agy"), AGY_SENSITIVE_ENTRIES);
    }
    if let Some(dir) = env_path("XDG_CONFIG_HOME") {
        if !allow_gemini {
            push_provider_dir(dir.join("antigravity"), AGY_SENSITIVE_ENTRIES);
            push_provider_dir(dir.join("agy"), AGY_SENSITIVE_ENTRIES);
        }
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
    if !cur.starts_with(&root)
        || forbidden_writable_root(allowed, &cur)
        || canonicalize_existing_ancestor(&cur) != cur
    {
        return Err(denied());
    }
    Ok(cur)
}

fn validate_home_workdir(home: &Path, wd: &Path) -> io::Result<()> {
    if home.starts_with(wd) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to sandbox workdir equal to or containing HOME",
        ));
    }
    Ok(())
}

pub struct WrappedCommand {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env_overrides: Vec<(String, String)>,
    pub active: bool,
    pub backend: &'static str,
    pub _guard: Option<SandboxGuard>,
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
        SandboxSupport::MacOsSeatbelt => seatbelt::wrap_macos_seatbelt(cmd_path, argv, spec),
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
