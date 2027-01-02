use super::*;
use std::{collections::BTreeSet, fs::OpenOptions, io::Write};

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(crate) fn default_allow_read_files_for_macos(
    home: &Path,
    engine_name: Option<&str>,
    pool: Option<&str>,
    untrusted: bool,
) -> Vec<PathBuf> {
    let (allow_claude, _, _) = classify_provider(engine_name, pool);
    // Intentional macOS OAuth exception: only trusted Claude workers (allow_claude && !untrusted)
    // may read the literal login.keychain-db and com.apple.security.plist files.
    // Untrusted runs, gates, and all other providers receive neither grant.
    let claude_engine = engine_name.is_some_and(|e| {
        let l = e.trim().to_ascii_lowercase();
        l == "claude" || l.starts_with("claude-")
    });
    if !allow_claude || untrusted || !claude_engine {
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

pub fn seatbelt_quote(path: &Path) -> io::Result<String> {
    seatbelt_quote_resolved(&canonicalize_existing_ancestor(path))
}

fn seatbelt_quote_resolved(resolved: &Path) -> io::Result<String> {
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
    push_exact_rule(out, verb, matcher, &canonicalize_existing_ancestor(path))
}

pub(super) fn push_exact_rule(
    out: &mut String,
    verb: &str,
    matcher: &str,
    resolved: &Path,
) -> io::Result<()> {
    let quoted = seatbelt_quote_resolved(resolved)?;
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
    push_exact_rule(profile, "deny file-read*", "subpath", canon_home)?;
    push_exact_rule(profile, "allow file-read*", "literal", canon_home)?;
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
        push_exact_rule(profile, "allow file-read-metadata", "literal", &anc)?;
    }
    for target in &targets {
        let matcher = if is_likely_file_allow(target) {
            "literal"
        } else {
            "subpath"
        };
        push_exact_rule(profile, "allow file-read*", matcher, target)?;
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
    render_seatbelt_profile_with_home_and_codex(spec, home, None)
}

pub(crate) fn render_seatbelt_profile_with_home_and_codex(
    spec: &SandboxSpec,
    home: &Path,
    own_codex_dir: Option<&Path>,
) -> io::Result<String> {
    let mut profile = String::from(
        "(version 1)\n(allow default)\n(deny file-write*)\n\
         (deny file-read* file-write* file-ioctl (literal \"/dev/tty\") (regex #\"^/dev/ttys[0-9]+$\"))\n\
         (deny lsopen)\n\
         (deny job-creation)\n\
         (deny appleevent-send)\n\
         (deny user-preference-write)\n\
         (deny signal (target others))\n\
         (deny process-info*)\n\
         (allow process-info* (target self))\n\
         (deny sysctl-read)\n\
         (allow sysctl-read (sysctl-name-prefix \"hw.\") (sysctl-name-prefix \"kern.os\") (sysctl-name \"kern.version\") (sysctl-name \"kern.boottime\") (sysctl-name \"kern.hostname\") (sysctl-name \"kern.argmax\") (sysctl-name \"kern.maxproc\") (sysctl-name \"kern.maxfiles\") (sysctl-name \"kern.maxfilesperproc\") (sysctl-name \"kern.ngroups\") (sysctl-name \"kern.clockrate\") (sysctl-name \"kern.secure_kernel\") (sysctl-name \"kern.usrstack\") (sysctl-name \"kern.usrstack64\") (sysctl-name-prefix \"machdep.cpu.\") (sysctl-name-prefix \"security.mac.sandbox.\") (sysctl-name-prefix \"vm.pagesize\"))\n\
         (deny mach-lookup (global-name \"com.apple.coreservices.launchservicesd\") (global-name \"com.apple.lsd.mapdb\") (global-name \"com.apple.authd\") (global-name \"com.apple.security.agent\") (global-name \"com.apple.pasteboard.1\") (global-name \"com.apple.coreservices.appleevents\"))\n",
    );
    for dev in ["/dev/null", "/dev/dtracehelper"] {
        push_rule(&mut profile, "allow file-write*", "literal", Path::new(dev))?;
    }
    let canon_wd = canonicalize_existing_ancestor(&spec.workdir);
    let canon_home = canonicalize_existing_ancestor(home);
    validate_home_workdir(&canon_home, &canon_wd)?;
    emit_write_rules(&mut profile, spec, home, &canon_wd)?;
    emit_home_read_allowlist(&mut profile, spec, &canon_home, &canon_wd)?;
    push_rule(
        &mut profile,
        "deny file-read*",
        "literal",
        &spec.receipt_key_path,
    )?;
    for denied_read in &spec.deny_read_paths {
        push_rule(&mut profile, "deny file-read*", "subpath", denied_read)?;
        push_rule(&mut profile, "deny file-write*", "subpath", denied_read)?;
    }
    let staging_root = canonicalize_existing_ancestor(&effective_codex_staging_root(spec));
    push_rule(&mut profile, "deny file-read*", "subpath", &staging_root)?;
    push_rule(&mut profile, "deny file-write*", "subpath", &staging_root)?;
    if let Some(own_codex) = own_codex_dir {
        let canon_own = canonicalize_existing_ancestor(own_codex);
        let mut own_ancestors = BTreeSet::new();
        collect_home_ancestors(&canon_own, &canon_home, &mut own_ancestors);
        for anc in own_ancestors {
            push_exact_rule(&mut profile, "allow file-read-metadata", "literal", &anc)?;
        }
        push_exact_rule(&mut profile, "allow file-read*", "subpath", &canon_own)?;
        push_exact_rule(&mut profile, "allow file-write*", "subpath", &canon_own)?;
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
    emit_network_rules(&mut profile, spec)?;
    Ok(profile)
}

fn emit_write_rules(
    profile: &mut String,
    spec: &SandboxSpec,
    home: &Path,
    canon_wd: &Path,
) -> io::Result<()> {
    // Deny ancestors of workdir (e.g. state_dir holding an active tx clone) first,
    // so only the active workdir (minus .git and protected paths below) is writable.
    let mut post_denies = Vec::new();
    for denied in &spec.deny_write_paths {
        let canon_d = canonicalize_existing_ancestor(denied);
        if canon_wd != canon_d && canon_wd.starts_with(&canon_d) {
            push_rule(profile, "deny file-write*", "subpath", denied)?;
        } else {
            post_denies.push(denied);
        }
    }
    if spec.capabilities.capabilities.fs_write {
        if spec.allowed_paths.is_empty() {
            let allowed = validate_writable_allowed_path(spec, canon_wd, &spec.workdir)?;
            push_exact_rule(profile, "allow file-write*", "subpath", &allowed)?;
        } else {
            for allowed in &spec.allowed_paths {
                let canon_allowed = validate_writable_allowed_path(spec, canon_wd, allowed)?;
                push_exact_rule(profile, "allow file-write*", "subpath", &canon_allowed)?;
            }
        }
    }
    if let Some(temp_dir) = &spec.temp_dir {
        push_rule(profile, "allow file-write*", "subpath", temp_dir)?;
    }
    // Seatbelt evaluates matching rules in order with last-match precedence.
    for protected in &spec.protected_paths {
        push_rule(profile, "deny file-write*", "subpath", protected)?;
    }
    for denied in post_denies {
        push_rule(profile, "deny file-write*", "subpath", denied)?;
    }
    let gemini = home.join(".gemini");
    push_rule(profile, "deny file-write*", "subpath", &gemini)?;
    if let Some(parent) = spec.receipt_key_path.parent() {
        let canon_parent = canonicalize_existing_ancestor(parent);
        if canon_parent == canon_wd {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "receipt key parent directory must not equal sandbox workdir",
            ));
        }
        if canon_parent != Path::new("/") {
            push_rule(profile, "deny file-write*", "subpath", parent)?;
        }
    }
    push_rule(
        profile,
        "deny file-write*",
        "literal",
        &spec.receipt_key_path,
    )?;
    Ok(())
}

fn emit_network_rules(profile: &mut String, spec: &SandboxSpec) -> io::Result<()> {
    profile.push_str("(deny network-outbound (remote unix-socket))\n");
    for socket in [
        "/private/var/run/mDNSResponder",
        "/var/run/mDNSResponder",
        "/private/var/run/syslog",
        "/var/run/syslog",
    ] {
        profile.push_str(&format!(
            "(allow network-outbound (remote unix-socket (literal \"{socket}\")))\n"
        ));
    }
    if let Some(tmp) = &spec.temp_dir {
        let quoted = seatbelt_quote(tmp)?;
        profile.push_str(&format!(
            "(allow network-outbound (remote unix-socket (subpath {quoted})))\n"
        ));
    }
    let mut seen_ipc = BTreeSet::new();
    for ipc_path in &spec.deny_ipc_dirs {
        let canon_ipc = canonicalize_existing_ancestor(ipc_path);
        let matcher = if is_unix_socket_path(&canon_ipc) {
            "literal"
        } else {
            "subpath"
        };
        let quoted = seatbelt_quote_resolved(&canon_ipc)?;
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
    Ok(())
}

pub struct SandboxGuard {
    pub(super) profile_path: Option<PathBuf>,
    pub(super) temp_dir: Option<PathBuf>,
    pub(super) codex_dir: Option<PathBuf>,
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

pub(super) fn wrap_macos_seatbelt(
    cmd_path: &Path,
    argv: &[String],
    spec: &SandboxSpec,
) -> io::Result<WrappedCommand> {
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
        let include_auth = !spec.capabilities.untrusted || spec.capabilities.capabilities.network;
        match prepare_staged_codex_home(&staging_root, &home, include_auth) {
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
    let profile =
        match render_seatbelt_profile_with_home_and_codex(&owned_spec, &home, own_codex.as_deref())
        {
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
