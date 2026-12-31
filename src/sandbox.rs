use crate::{
    paths::{home_dir, is_path_equal_or_inside, resolve_path},
    policy::{EffectiveCapabilities, SandboxMode},
};
use clap::{Args, Subcommand};
use serde::Serialize;
use std::{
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
    let engine_lower = engine_name
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let pool_lower = pool
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let engine_fam = crate::pipeline::provider_family(&engine_lower);
    let pool_fam = crate::pipeline::provider_family(&pool_lower);
    let is_agy = engine_lower == "agy"
        || engine_lower.starts_with("agy-")
        || pool_lower == "agy"
        || pool_lower.starts_with("agy-");
    let allow_claude = !is_agy && (engine_fam == "anthropic" || pool_fam == "anthropic");
    let allow_codex = !is_agy && (engine_fam == "openai" || pool_fam == "openai");
    let allow_gemini = is_agy || engine_fam == "google" || pool_fam == "google";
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
    pub deny_ipc_dirs: Vec<PathBuf>,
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

pub fn render_seatbelt_profile(spec: &SandboxSpec) -> io::Result<String> {
    let mut profile = String::from(
        "(version 1)\n(allow default)\n(deny file-write*)\n\
         (deny lsopen)\n\
         (deny mach-lookup (global-name \"com.apple.coreservices.launchservicesd\") (global-name \"com.apple.lsd.mapdb\"))\n",
    );
    for dev in ["/dev/null", "/dev/dtracehelper"] {
        push_rule(&mut profile, "allow file-write*", "literal", Path::new(dev))?;
    }
    let canon_wd = canonicalize_existing_ancestor(&spec.workdir);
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
    let gemini = home_dir().join(".gemini");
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
    push_rule(
        &mut profile,
        "deny file-read*",
        "literal",
        &spec.receipt_key_path,
    )?;
    for denied_read in &spec.deny_read_paths {
        push_rule(&mut profile, "deny file-read*", "subpath", denied_read)?;
    }
    for ipc_dir in &spec.deny_ipc_dirs {
        let quoted = seatbelt_quote(ipc_dir)?;
        profile.push_str(&format!(
            "(deny network-outbound (remote unix-socket (subpath {quoted})))\n"
        ));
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
    for denied_read in spec.deny_read_paths.iter().chain(&spec.deny_ipc_dirs) {
        let canon = canonicalize_existing_ancestor(denied_read);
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
    if !spec.capabilities.capabilities.network {
        args.push("--unshare-net".into());
    }
    Ok(())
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
    let mut post_denies = Vec::new();
    for path in &spec.deny_write_paths {
        let canon_d = canonicalize_existing_ancestor(path);
        if canon_wd != canon_d && canon_wd.starts_with(&canon_d) {
            bwrap_protect_path(&mut args, path, &[])?;
        } else {
            post_denies.push(path);
        }
    }
    let mut writable_roots = Vec::new();
    if spec.capabilities.capabilities.fs_write {
        let binds = if spec.allowed_paths.is_empty() {
            std::slice::from_ref(&spec.workdir)
        } else {
            spec.allowed_paths.as_slice()
        };
        for bind in binds {
            let canon = canonicalize_existing_ancestor(bind);
            let s = canon.to_string_lossy().into_owned();
            args.extend(["--bind".into(), s.clone(), s]);
            writable_roots.push(canon);
        }
    }
    bwrap_mount_restrictions(&mut args, spec, &writable_roots, post_denies)?;
    args.push("--".into());
    args.push(cmd_path.to_string_lossy().into_owned());
    args.extend(argv.iter().cloned());
    Ok(WrappedCommand {
        program: bwrap,
        args,
        env_overrides: Vec::new(),
        active: true,
        backend: "linux_bwrap",
        _guard: None,
    })
}

pub fn wrap_command(
    cmd_path: &Path,
    argv: &[String],
    mode: SandboxMode,
    spec: &SandboxSpec,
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
    match detect_sandbox_support() {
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
            if mode == SandboxMode::Enforce {
                Err(io::Error::other(format!(
                    "sandbox enforcement requested but OS sandbox unavailable: {reason}"
                )))
            } else {
                eprintln!("[ORCH-SANDBOX] fallback=unsupported reason={reason}");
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
    let deny_read_paths = default_deny_read_paths(&home_dir(), &state_dir, &resolved, None, None);
    let spec = SandboxSpec {
        deny_write_paths: vec![state_dir.clone(), resolved.join(".git")],
        deny_read_paths,
        deny_ipc_dirs: vec![state_dir.join("run")],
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
mod tests {
    use super::*;
    use crate::policy::{resolve_capabilities, PolicyConfig};
    use crate::test_support::TempDir;

    #[test]
    fn seatbelt_quote_escapes_special_chars_and_rejects_control_chars() {
        let ok = seatbelt_quote(Path::new(r#"/tmp/a"b\c"#)).unwrap();
        assert!(ok.contains(r#"a\"b\\c"#), "got {ok}");
        assert!(seatbelt_quote(Path::new("/tmp/bad\npath")).is_err());
        assert!(seatbelt_quote(Path::new("/tmp/bad\rpath")).is_err());
    }

    #[test]
    fn enforce_fails_closed_when_mocked_profile_rendered_for_readonly() {
        let temp = TempDir::new();
        let spec = SandboxSpec {
            workdir: temp.0.join("work"),
            allowed_paths: vec![],
            protected_paths: vec![temp.0.join("work/secret")],
            deny_write_paths: vec![temp.0.join("state"), temp.0.join("work/.git")],
            deny_read_paths: vec![temp.0.join("state/leaf-tokens")],
            deny_ipc_dirs: vec![temp.0.join("state/run")],
            receipt_key_path: temp.0.join("cfg/receipt.key"),
            capabilities: resolve_capabilities(
                &PolicyConfig::default(),
                Some("fast"),
                "readonly",
                false,
            ),
            temp_dir: None,
        };
        let profile = render_seatbelt_profile(&spec).unwrap();
        assert!(profile.contains("(deny file-write*)"));
        assert!(profile.contains("(deny lsopen)"));
        assert!(profile.contains("com.apple.coreservices.launchservicesd"));
        assert!(profile.contains("com.apple.lsd.mapdb"));
        assert!(!profile.contains("/dev/tty"));
        assert!(profile.contains("(deny file-read*"));
        assert!(!profile.contains("(deny file-read-data"));
        assert!(profile.contains("(deny network-outbound)"));
        assert!(!profile.contains("(allow file-write* (subpath"));
    }

    #[test]
    fn seatbelt_profile_blocks_ssh_aws_and_receipt_key_with_file_read_star() {
        let temp = TempDir::new();
        let ssh = home_dir().join(".ssh");
        let aws = home_dir().join(".aws");
        let key_path = temp.0.join("cfg/receipt.key");
        let spec = SandboxSpec {
            workdir: temp.0.join("work"),
            allowed_paths: vec![],
            protected_paths: vec![],
            deny_write_paths: vec![],
            deny_read_paths: vec![ssh.clone(), aws.clone()],
            deny_ipc_dirs: vec![],
            receipt_key_path: key_path.clone(),
            capabilities: resolve_capabilities(
                &PolicyConfig::default(),
                Some("fast"),
                "write",
                false,
            ),
            temp_dir: None,
        };
        let profile = render_seatbelt_profile(&spec).unwrap();
        assert!(!profile.contains("file-read-data"));
        assert!(profile.contains(&format!(
            "(deny file-read* (literal {}))",
            seatbelt_quote(&key_path).unwrap()
        )));
        assert!(profile.contains(&format!(
            "(deny file-read* (subpath {}))",
            seatbelt_quote(&ssh).unwrap()
        )));
        assert!(profile.contains(&format!(
            "(deny file-read* (subpath {}))",
            seatbelt_quote(&aws).unwrap()
        )));
    }

    #[test]
    fn bwrap_rejects_nonexistent_masked_path_inside_writable_root() {
        let temp = TempDir::new();
        let workdir = temp.0.join("work");
        fs::create_dir_all(&workdir).unwrap();
        let canon_wd = canonicalize_existing_ancestor(&workdir);
        let missing_inside = workdir.join("missing-secret");
        let missing_outside = temp.0.join("outside-missing");
        let base_spec = SandboxSpec {
            workdir: workdir.clone(),
            allowed_paths: vec![],
            protected_paths: vec![],
            deny_write_paths: vec![],
            deny_read_paths: vec![missing_outside.clone()],
            deny_ipc_dirs: vec![],
            receipt_key_path: temp.0.join("cfg/receipt.key"),
            capabilities: resolve_capabilities(
                &PolicyConfig::default(),
                Some("fast"),
                "write",
                false,
            ),
            temp_dir: None,
        };
        let mut ok_args = Vec::new();
        bwrap_mount_restrictions(
            &mut ok_args,
            &base_spec,
            std::slice::from_ref(&canon_wd),
            vec![],
        )
        .unwrap();

        let bad_read_spec = SandboxSpec {
            deny_read_paths: vec![missing_inside.clone()],
            ..base_spec.clone()
        };
        let mut args = Vec::new();
        let err = bwrap_mount_restrictions(
            &mut args,
            &bad_read_spec,
            std::slice::from_ref(&canon_wd),
            vec![],
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err
            .to_string()
            .contains("bwrap cannot mask a non-existent path inside a writable mount"));

        let bad_ipc_spec = SandboxSpec {
            deny_read_paths: vec![],
            deny_ipc_dirs: vec![missing_inside],
            ..base_spec
        };
        let mut ipc_args = Vec::new();
        let ipc_err = bwrap_mount_restrictions(
            &mut ipc_args,
            &bad_ipc_spec,
            std::slice::from_ref(&canon_wd),
            vec![],
        )
        .unwrap_err();
        assert_eq!(ipc_err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[cfg(target_os = "macos")]
    fn run_sh(script: &str, spec: &SandboxSpec) -> std::process::Output {
        use std::process::Command;
        let wrapped = wrap_command(
            Path::new("/bin/sh"),
            &["-c".into(), script.into()],
            SandboxMode::Enforce,
            spec,
        )
        .unwrap();
        let mut cmd = Command::new(&wrapped.program);
        cmd.args(&wrapped.args);
        for (k, v) in &wrapped.env_overrides {
            cmd.env(k, v);
        }
        cmd.output().unwrap()
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_seatbelt_blocks_outside_protected_git_state_key_and_hardlink() {
        if !detect_sandbox_support().is_supported() {
            return;
        }
        let temp = TempDir::new();
        let workdir = temp.0.join("work");
        let protected = workdir.join("protected");
        let git_dir = workdir.join(".git");
        let state_dir = temp.0.join("state");
        let cfg_dir = temp.0.join("cfg");
        let outside = temp.0.join("outside");
        let key_path = cfg_dir.join("receipt.key");
        for d in [&protected, &git_dir, &state_dir, &cfg_dir, &outside] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(&key_path, "secret-hex-key\n").unwrap();

        let run_dir = state_dir.join("run");
        fs::create_dir_all(&run_dir).unwrap();
        let sock_path = PathBuf::from(format!("/tmp/ch-sbipc-{:08x}.sock", rand::random::<u32>()));
        let ipc_listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        let ipc_dir = sock_path.parent().unwrap().to_owned();
        let write_spec = SandboxSpec {
            workdir: workdir.clone(),
            allowed_paths: vec![],
            protected_paths: vec![protected.clone()],
            deny_write_paths: vec![state_dir.clone(), git_dir.clone()],
            deny_read_paths: vec![state_dir.join("leaf-tokens")],
            deny_ipc_dirs: vec![run_dir, ipc_dir],
            receipt_key_path: key_path.clone(),
            capabilities: resolve_capabilities(
                &PolicyConfig::default(),
                Some("fast"),
                "write",
                false,
            ),
            temp_dir: None,
        };
        assert!(run_sh(
            &format!("echo hi > '{}'", workdir.join("ok.txt").display()),
            &write_spec
        )
        .status
        .success());
        for blocked_cmd in [
            format!("echo no > '{}'", outside.join("bad.txt").display()),
            format!("echo no > '{}'", protected.join("bad.txt").display()),
            format!("echo no > '{}'", git_dir.join("config").display()),
            format!("echo no > '{}'", state_dir.join("ledger.jsonl").display()),
            format!("cat '{}'", key_path.display()),
            format!(
                "ln '{}' '{}' && cat '{}'",
                key_path.display(),
                cfg_dir.join("hl.key").display(),
                cfg_dir.join("hl.key").display()
            ),
            format!(
                "python3 -c 'import socket; s=socket.socket(socket.AF_UNIX); s.connect(\"{}\")'",
                sock_path.display()
            ),
        ] {
            let res = run_sh(&blocked_cmd, &write_spec);
            assert!(!res.status.success(), "expected block for: {blocked_cmd}");
        }
        drop(ipc_listener);
        drop(fs::remove_file(&sock_path));
        let bad_key_spec = SandboxSpec {
            receipt_key_path: workdir.join("receipt.key"),
            ..write_spec.clone()
        };
        assert!(render_seatbelt_profile(&bad_key_spec).is_err());
        let ro_spec = SandboxSpec {
            capabilities: resolve_capabilities(
                &PolicyConfig::default(),
                Some("fast"),
                "readonly",
                false,
            ),
            ..write_spec
        };
        assert!(!run_sh(
            &format!("echo no > '{}'", workdir.join("ro.txt").display()),
            &ro_spec
        )
        .status
        .success());
    }

    #[test]
    fn sandbox_check_default_deny_read_paths_covers_sensitive_home_and_provider_creds() {
        let tmp = TempDir::new();
        let home = tmp.0.join("home");
        let state = tmp.0.join("state");
        let work = tmp.0.join("work");
        for d in [&home, &state, &work] {
            fs::create_dir_all(d).unwrap();
        }
        let paths = default_deny_read_paths(&home, &state, &work, None, None);
        for rel in [
            ".ssh",
            ".aws",
            ".claude/.credentials.json",
            ".codex/auth.json",
            ".gemini",
        ] {
            assert!(
                paths.contains(&resolve_path(rel, Some(&home))),
                "missing {rel} in default_deny_read_paths"
            );
        }
        assert!(paths.contains(&resolve_path("leaf-tokens", Some(&state))));
    }
}
