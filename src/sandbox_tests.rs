use super::*;
use crate::policy::{resolve_capabilities, PolicyConfig};
use crate::test_support::TempDir;

fn test_spec(root: &Path, mode: &str, untrusted: bool) -> SandboxSpec {
    let capabilities =
        resolve_capabilities(&PolicyConfig::default(), Some("fast"), mode, untrusted);
    let deny_loopback = !capabilities.capabilities.allow_loopback;
    SandboxSpec {
        workdir: root.join("work"),
        allowed_paths: vec![],
        protected_paths: vec![],
        deny_write_paths: vec![],
        deny_read_paths: vec![],
        home_read_allows: vec![],
        allow_read_files: vec![],
        deny_ipc_dirs: vec![],
        deny_loopback,
        receipt_key_path: root.join("cfg/receipt.key"),
        capabilities,
        temp_dir: None,
        ephemeral_codex_home: false,
        workspace_root: None,
        codex_staging_root: None,
    }
}

struct NonTmpDir(PathBuf);

impl NonTmpDir {
    fn new() -> Self {
        let base = if std::env::temp_dir().starts_with("/tmp") && Path::new("/var/tmp").is_dir() {
            PathBuf::from("/var/tmp")
        } else {
            std::env::temp_dir()
        };
        let path = base.join(format!("chain-home-sbtest-{:032x}", rand::random::<u128>()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for NonTmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn seatbelt_quote_escapes_special_chars_and_rejects_control_chars() {
    let ok = seatbelt_quote(Path::new(r#"/tmp/a"b\c"#)).unwrap();
    assert!(ok.contains(r#"a\"b\\c"#), "got {ok}");
    assert!(seatbelt_quote(Path::new("/tmp/bad\npath")).is_err());
    assert!(seatbelt_quote(Path::new("/tmp/bad\rpath")).is_err());
}

#[test]
#[cfg(unix)]
fn seatbelt_exact_rule_keeps_the_validated_path_after_a_symlink_swap() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new();
    let spec = test_spec(&tmp.0, "write", false);
    let target = spec.workdir.join("target");
    fs::create_dir_all(&target).unwrap();
    let work = fs::canonicalize(&spec.workdir).unwrap();
    let link = work.join("link");
    let validated = validate_writable_allowed_path(&spec, &work, &link).unwrap();
    symlink(&target, &link).unwrap();

    let mut rule = String::new();
    seatbelt::push_exact_rule(&mut rule, "allow file-write*", "subpath", &validated).unwrap();
    assert_eq!(
        rule,
        format!("(allow file-write* (subpath \"{}\"))\n", link.display())
    );
    assert_eq!(
        seatbelt_quote(&link).unwrap(),
        seatbelt_quote(&target).unwrap()
    );
    let err = validate_writable_allowed_path(&spec, &work, &link).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
}

#[test]
fn enforce_fails_closed_when_mocked_profile_rendered_for_readonly() {
    let temp = TempDir::new();
    let mut spec = test_spec(&temp.0, "readonly", false);
    spec.protected_paths = vec![temp.0.join("work/secret")];
    spec.deny_write_paths = vec![temp.0.join("state"), temp.0.join("work/.git")];
    spec.deny_read_paths = vec![temp.0.join("state/leaf-tokens")];
    spec.deny_ipc_dirs = vec![temp.0.join("state/run")];
    let profile = render_seatbelt_profile(&spec).unwrap();
    for needle in [
        "(deny file-write*)",
        "(deny file-read* file-write* file-ioctl (literal \"/dev/tty\") (regex #\"^/dev/ttys[0-9]+$\"))\n",
        "(deny lsopen)",
        "com.apple.coreservices.launchservicesd",
        "com.apple.lsd.mapdb",
        "(deny file-read*",
    ] {
        assert!(profile.contains(needle), "missing {needle}");
    }
    let mach_deny_line = profile
        .lines()
        .find(|line| line.starts_with("(deny mach-lookup "))
        .expect("missing (deny mach-lookup ...) rule");
    assert!(
        mach_deny_line.contains("(global-name \"com.apple.authd\")")
            && mach_deny_line.contains("(global-name \"com.apple.security.agent\")"),
        "missing authd/security.agent in {mach_deny_line}"
    );
    for absent in [
        "(deny file-read-data",
        "(deny network-outbound)\n",
        "(allow file-write* (subpath",
    ] {
        assert!(!profile.contains(absent), "unexpected {absent}");
    }
    let untrusted = render_seatbelt_profile(&test_spec(&temp.0, "readonly", true)).unwrap();
    assert!(untrusted.contains("(deny network-outbound)\n(deny network-inbound)\n"));
}

#[test]
fn seatbelt_blocks_non_file_escapes_and_accepts_profile() {
    let tmp = TempDir::new();
    let profile = render_seatbelt_profile(&test_spec(&tmp.0, "readonly", false)).unwrap();
    for rule in [
        "(deny job-creation)",
        "(deny appleevent-send)",
        "(deny user-preference-write)",
        "(deny signal (target others))",
        "(deny process-info*)",
        "(allow process-info* (target self))",
        "(deny sysctl-read)",
        r#"(allow sysctl-read (sysctl-name-prefix "hw.") (sysctl-name-prefix "kern.os") (sysctl-name "kern.version") (sysctl-name "kern.boottime") (sysctl-name "kern.hostname") (sysctl-name "kern.argmax") (sysctl-name "kern.maxproc") (sysctl-name "kern.maxfiles") (sysctl-name "kern.maxfilesperproc") (sysctl-name "kern.ngroups") (sysctl-name "kern.clockrate") (sysctl-name "kern.secure_kernel") (sysctl-name "kern.usrstack") (sysctl-name "kern.usrstack64") (sysctl-name-prefix "machdep.cpu.") (sysctl-name-prefix "security.mac.sandbox.") (sysctl-name-prefix "vm.pagesize"))"#,
    ] {
        assert!(profile.lines().any(|line| line == rule), "missing {rule}");
    }
    assert!(profile.contains(r#"(sysctl-name "kern.version")"#));
    assert!(profile.contains(r#"(sysctl-name "kern.boottime")"#));
    assert!(!profile.contains(r#"(sysctl-name-prefix "kern.boot")"#));
    for service in [
        "com.apple.pasteboard.1",
        "com.apple.coreservices.appleevents",
    ] {
        let name = format!("(global-name \"{service}\")");
        assert!(profile
            .lines()
            .any(|line| line.starts_with("(deny mach-lookup ") && line.contains(&name)));
    }
    #[cfg(target_os = "macos")]
    {
        let path = tmp.0.join("profile.sb");
        fs::write(&path, profile).unwrap();
        let output = std::process::Command::new("/usr/bin/sandbox-exec")
            .arg("-f")
            .arg(&path)
            .arg("/usr/bin/true")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        if output.status.code() == Some(71)
            && stderr.trim() == "sandbox-exec: sandbox_apply: Operation not permitted"
        {
            eprintln!("Nested Seatbelt blocked. Verify the profile outside the worker.");
            return;
        }
        assert_eq!(output.status.code(), Some(0), "{stderr}");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_seatbelt_live_blocks_numeric_procargs_and_sibling_lookup() {
    use std::process::{Command, Stdio};

    let tmp = TempDir::new();
    let path = tmp.0.join("profile.sb");
    let spec = test_spec(&tmp.0, "readonly", false);
    fs::write(&path, render_seatbelt_profile(&spec).unwrap()).unwrap();
    // Keep a sibling alive on an open pipe until the probe exits.
    let mut sibling = Command::new("/bin/cat")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let probe = r#"
import ctypes as c, os, sys
lib = c.CDLL(None, use_errno=True)
sibling = int(sys.argv[1])
buf = c.create_string_buffer(1024 * 1024)
for key in (49, 38):  # KERN_PROCARGS2, KERN_PROCARGS
    mib = (c.c_int * 3)(1, key, sibling)
    size = c.c_size_t(len(buf))
    rc = lib.sysctl(mib, 3, buf, c.byref(size), None, 0)
    assert rc == -1, (key, rc)
pids = (c.c_int * 100000)()
n = lib.proc_listpids(1, 0, pids, c.sizeof(pids))
assert n <= 0 or set(pids[:n // c.sizeof(c.c_int)]) <= {0, os.getpid()}, n
assert lib.proc_pidpath(sibling, buf, 4096) <= 0
assert lib.proc_pidpath(os.getpid(), buf, 4096) > 0, c.get_errno()
lib.sysctlbyname.argtypes = [c.c_char_p, c.c_void_p, c.POINTER(c.c_size_t), c.c_void_p, c.c_size_t]
lib.sysctlbyname.restype = c.c_int
ver = c.create_string_buffer(1024)
vsize = c.c_size_t(len(ver))
assert lib.sysctlbyname(b"kern.version", ver, c.byref(vsize), None, 0) == 0, c.get_errno()
assert vsize.value > 0 and b"Darwin" in ver.value, ver.value
"#;
    let output = Command::new("/usr/bin/sandbox-exec")
        .arg("-f")
        .arg(path)
        .args(["/usr/bin/python3", "-I", "-B", "-c", probe])
        .arg(sibling.id().to_string())
        .output()
        .unwrap();
    assert!(sibling.try_wait().unwrap().is_none());
    assert!(sibling.wait().unwrap().success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    if output.status.code() == Some(71)
        && stderr.trim() == "sandbox-exec: sandbox_apply: Operation not permitted"
    {
        eprintln!("Nested Seatbelt blocked. Verify the profile outside the worker.");
        return;
    }
    assert!(output.status.success(), "{stderr}");
}

#[test]
fn seatbelt_profile_blocks_ssh_aws_and_receipt_key_with_file_read_star() {
    let temp = TempDir::new();
    let (ssh, aws) = (home_dir().join(".ssh"), home_dir().join(".aws"));
    let mut spec = test_spec(&temp.0, "write", false);
    spec.deny_read_paths = vec![ssh.clone(), aws.clone()];
    let profile = render_seatbelt_profile(&spec).unwrap();
    assert!(!profile.contains("file-read-data"));
    let key_q = seatbelt_quote(&spec.receipt_key_path).unwrap();
    assert!(profile.contains(&format!("(deny file-read* (literal {key_q}))")));
    for dir in [&ssh, &aws] {
        let q = seatbelt_quote(dir).unwrap();
        assert!(profile.contains(&format!("(deny file-read* (subpath {q}))")));
    }
}

#[test]
fn allow_read_files_appears_after_deny_read_in_seatbelt_and_bwrap() {
    let temp = TempDir::new();
    let tokens_dir = temp.0.join("state/leaf-tokens");
    fs::create_dir_all(&tokens_dir).unwrap();
    let own_token = tokens_dir.join("ORCH-self.json");
    fs::write(&own_token, "{\"active\":true}").unwrap();
    let mut spec = test_spec(&temp.0, "write", false);
    spec.deny_read_paths = vec![tokens_dir.clone()];
    spec.allow_read_files = vec![own_token.clone()];

    let profile = render_seatbelt_profile(&spec).unwrap();
    let deny_q = seatbelt_quote(&tokens_dir).unwrap();
    let allow_q = seatbelt_quote(&own_token).unwrap();
    let deny_pos = profile
        .find(&format!("(deny file-read* (subpath {deny_q}))"))
        .unwrap();
    let allow_pos = profile
        .find(&format!("(allow file-read* (literal {allow_q}))"))
        .unwrap();
    assert!(allow_pos > deny_pos, "{profile}");

    let mut args = Vec::new();
    bwrap_mount_restrictions(
        &mut args,
        &spec,
        &temp.0,
        &spec.workdir,
        &[],
        vec![],
        None,
        &[],
    )
    .unwrap();
    let tmpfs_pos = args.iter().position(|a| a == "--tmpfs").unwrap();
    let own_s = canonicalize_existing_ancestor(&own_token)
        .to_string_lossy()
        .into_owned();
    let bind_pos = args
        .windows(3)
        .position(|w| w == ["--ro-bind", own_s.as_str(), own_s.as_str()])
        .unwrap();
    assert!(bind_pos > tmpfs_pos, "{args:?}");
}

#[test]
fn untrusted_auto_sandbox_fails_closed_when_os_sandbox_unavailable() {
    let temp = TempDir::new();
    let unavail = || SandboxSupport::Unavailable("no kernel sandbox".into());
    let argv = vec!["hi".into()];
    let err = wrap_command_with_support(
        Path::new("/bin/echo"),
        &argv,
        SandboxMode::Auto,
        &test_spec(&temp.0, "readonly", true),
        unavail(),
    )
    .err()
    .unwrap();
    assert!(err.to_string().contains("untrusted=true"), "{err}");

    let fallback = wrap_command_with_support(
        Path::new("/bin/echo"),
        &argv,
        SandboxMode::Auto,
        &test_spec(&temp.0, "readonly", false),
        unavail(),
    )
    .unwrap();
    assert!(!fallback.active && fallback.backend == "unsupported");
}

#[test]
fn bwrap_rejects_nonexistent_masked_path_inside_writable_root() {
    let temp = TempDir::new();
    let workdir = temp.0.join("work");
    fs::create_dir_all(&workdir).unwrap();
    let roots = [canonicalize_existing_ancestor(&workdir)];
    let missing_inside = workdir.join("missing-secret");
    let check = |s: &SandboxSpec| {
        bwrap_mount_restrictions(
            &mut Vec::new(),
            s,
            &temp.0,
            &roots[0],
            &roots,
            vec![],
            None,
            &[],
        )
    };
    let mut base = test_spec(&temp.0, "write", false);
    base.deny_read_paths = vec![temp.0.join("outside-missing")];
    check(&base).unwrap();

    let err = check(&SandboxSpec {
        deny_read_paths: vec![missing_inside.clone()],
        ..base.clone()
    })
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err
        .to_string()
        .contains("bwrap cannot mask a non-existent path inside a writable mount"));

    let ipc_err = check(&SandboxSpec {
        deny_read_paths: vec![],
        deny_ipc_dirs: vec![missing_inside],
        ..base
    })
    .unwrap_err();
    assert_eq!(ipc_err.kind(), io::ErrorKind::PermissionDenied);
}

#[test]
fn bwrap_rejects_workdir_inside_denied_read_path() {
    let tmp = TempDir::new();
    let home = tmp.0.join("home");
    let mut spec = test_spec(&tmp.0, "readonly", false);
    fs::create_dir_all(&spec.workdir).unwrap();
    for denied in [spec.workdir.clone(), tmp.0.clone()] {
        spec.deny_read_paths = vec![denied];
        let err = build_bwrap_args(Path::new("/bin/true"), &[], &spec, &home).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            err.to_string(),
            "sandbox workdir must not reside inside denied read path"
        );
    }
}

#[test]
fn bwrap_missing_denied_read_ancestor_does_not_cover_writable_ipc_child() {
    let temp = TempDir::new();
    let mut spec = test_spec(&temp.0, "write", false);
    let missing = temp.0.join("missing");
    let writable = canonicalize_existing_ancestor(&missing.join("writable"));
    spec.deny_read_paths = vec![missing];
    spec.deny_ipc_dirs = vec![writable.join("socket")];

    let err = bwrap_mount_restrictions(
        &mut Vec::new(),
        &spec,
        &temp.0.join("home"),
        &spec.workdir,
        &[writable],
        vec![],
        None,
        &[],
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("cannot mask a non-existent path"));
}

#[test]
fn bwrap_skips_ipc_child_masks_below_a_masked_ancestor() {
    let temp = TempDir::new();
    let mut spec = test_spec(&temp.0, "readonly", false);
    let ancestor = canonicalize_existing_ancestor(&temp.0.join("private"));
    let parent = ancestor.join("nested");
    let run = parent.join("run");
    let socket = ancestor.join("socket");
    fs::create_dir_all(&run).unwrap();
    fs::write(&socket, "").unwrap();
    spec.deny_read_paths = vec![ancestor.clone()];
    spec.deny_ipc_dirs = vec![run.clone(), socket.clone()];

    let args = build_bwrap_args(Path::new("/bin/true"), &[], &spec, &temp.0.join("home")).unwrap();
    assert!(args
        .windows(2)
        .any(|w| w == ["--tmpfs", ancestor.to_str().unwrap()]));
    for path in [&parent, &run, &socket] {
        assert!(
            !args.iter().any(|arg| arg == path.to_str().unwrap()),
            "{args:?}"
        );
    }
}

#[test]
fn bwrap_tmp_ro_bind_only_strict_tmp_descendants() {
    let temp = TempDir::new();
    let readonly_spec = test_spec(&temp.0, "readonly", false);
    let write_no_allowed_spec = test_spec(&temp.0, "write", false);
    let mut write_with_allowed_spec = test_spec(&temp.0, "write", false);
    write_with_allowed_spec.allowed_paths = vec![PathBuf::from("/tmp/repo/work/src")];

    assert!(needs_bwrap_tmp_ro_bind(
        Path::new("/tmp/repo/work"),
        &readonly_spec
    ));
    assert!(!needs_bwrap_tmp_ro_bind(Path::new("/tmp"), &readonly_spec));
    assert!(!needs_bwrap_tmp_ro_bind(Path::new("/"), &readonly_spec));
    assert!(!needs_bwrap_tmp_ro_bind(
        Path::new("/tmp2/work"),
        &readonly_spec
    ));
    assert!(!needs_bwrap_tmp_ro_bind(
        Path::new("/home/example/repo"),
        &readonly_spec
    ));
    assert!(!needs_bwrap_tmp_ro_bind(
        Path::new("/tmp/repo/work"),
        &write_no_allowed_spec
    ));
    assert!(needs_bwrap_tmp_ro_bind(
        Path::new("/tmp/repo/work"),
        &write_with_allowed_spec
    ));
    assert!(needs_bwrap_tmp_ro_bind(
        Path::new("/run/user/1000/work"),
        &readonly_spec
    ));
    assert!(!needs_bwrap_tmp_ro_bind(Path::new("/run"), &readonly_spec));
    assert!(needs_bwrap_tmp_ro_bind(
        Path::new("/run/project"),
        &readonly_spec
    ));
    assert!(!needs_bwrap_tmp_ro_bind(
        Path::new("/run2/work"),
        &readonly_spec
    ));
    assert!(!needs_bwrap_tmp_ro_bind(
        Path::new("/run/user/1000/work"),
        &write_no_allowed_spec
    ));
    assert!(needs_bwrap_tmp_ro_bind(
        Path::new("/run/user/1000/work"),
        &write_with_allowed_spec
    ));

    #[cfg(target_os = "linux")]
    {
        let workdir = temp.0.join("work");
        fs::create_dir_all(workdir.join("src")).unwrap();
        let canon_wd = canonicalize_existing_ancestor(&workdir);
        if canon_wd != Path::new("/tmp") && canon_wd.starts_with("/tmp") {
            let wd_s = canon_wd.to_string_lossy().into_owned();
            let mut ro_args = Vec::new();
            let ro_roots = bwrap_workdir_binds(&mut ro_args, &readonly_spec, &canon_wd).unwrap();
            assert!(ro_roots.is_empty());
            assert!(ro_args
                .windows(3)
                .any(|w| w == ["--ro-bind", wd_s.as_str(), wd_s.as_str()]));

            let mut rw_args = Vec::new();
            let rw_roots =
                bwrap_workdir_binds(&mut rw_args, &write_no_allowed_spec, &canon_wd).unwrap();
            assert_eq!(rw_roots, vec![canon_wd.clone()]);
            assert!(!rw_args
                .windows(3)
                .any(|w| w == ["--ro-bind", wd_s.as_str(), wd_s.as_str()]));

            let mut scoped = test_spec(&temp.0, "write", false);
            scoped.allowed_paths = vec![workdir.join("src")];
            let mut scoped_args = Vec::new();
            let scoped_roots = bwrap_workdir_binds(&mut scoped_args, &scoped, &canon_wd).unwrap();
            assert_eq!(
                scoped_roots,
                vec![canonicalize_existing_ancestor(&workdir.join("src"))]
            );
            assert!(scoped_args
                .windows(3)
                .any(|w| w == ["--ro-bind", wd_s.as_str(), wd_s.as_str()]));
        }
    }
}

#[test]
fn bwrap_mount_order_enforces_home_allowlist_ipc_and_unshare_net() {
    let base = NonTmpDir::new();
    let home = base.0.join("home");
    let cargo_dir = home.join(".cargo");
    let workdir = home.join("repo");
    let protected = workdir.join("protected");
    let state = base.0.join("state");
    let run_dir = state.join("run");
    let tokens_dir = state.join("leaf-tokens");
    let own_token = tokens_dir.join("own.json");
    let ipc_dir = base.0.join("ipc");
    let docker_sock = ipc_dir.join("docker.sock");
    let ssh_sock = ipc_dir.join("agent.123");
    for d in [&cargo_dir, &protected, &run_dir, &tokens_dir, &ipc_dir] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(&own_token, "{}").unwrap();
    fs::write(&docker_sock, "").unwrap();
    fs::write(&ssh_sock, "").unwrap();

    let mut caps = resolve_capabilities(&PolicyConfig::default(), Some("fast"), "write", false);
    caps.capabilities.network = false;
    let spec = SandboxSpec {
        workdir: workdir.clone(),
        allowed_paths: vec![],
        protected_paths: vec![protected.clone()],
        deny_write_paths: vec![state.clone()],
        deny_read_paths: vec![tokens_dir.clone()],
        home_read_allows: vec![cargo_dir.clone()],
        allow_read_files: vec![own_token.clone()],
        deny_ipc_dirs: vec![
            run_dir.clone(),
            docker_sock.clone(),
            ssh_sock.clone(),
            PathBuf::from("/var/run/nonexistent-docker-test.sock"),
        ],
        deny_loopback: true,
        receipt_key_path: base.0.join("cfg/receipt.key"),
        capabilities: caps,
        temp_dir: None,
        ephemeral_codex_home: false,
        workspace_root: None,
        codex_staging_root: Some(state.join("ephemeral-codex")),
    };

    let args = build_bwrap_args(Path::new("/bin/true"), &[], &spec, &home).unwrap();
    let canon_s = |p: &Path| {
        canonicalize_existing_ancestor(p)
            .to_string_lossy()
            .into_owned()
    };
    let find_pair = |a: &str, b: &str| {
        args.windows(2)
            .position(|w| w == [a, b])
            .unwrap_or_else(|| panic!("missing [{a}, {b}] in {args:?}"))
    };
    let find_triple = |a: &str, b: &str, c: &str| {
        args.windows(3)
            .position(|w| w == [a, b, c])
            .unwrap_or_else(|| panic!("missing [{a}, {b}, {c}] in {args:?}"))
    };

    let home_s = canon_s(&home);
    let cargo_s = canon_s(&cargo_dir);
    let work_s = canon_s(&workdir);
    let prot_s = canon_s(&protected);
    let state_s = canon_s(&state);
    let docker_s = canon_s(&docker_sock);
    let ssh_s = canon_s(&ssh_sock);
    let own_s = canon_s(&own_token);

    let p_root = find_triple("--ro-bind", "/", "/");
    let p_tmp = find_pair("--tmpfs", "/tmp");
    let p_run = find_pair("--tmpfs", "/run");
    let p_home = find_pair("--tmpfs", &home_s);
    let p_allow = find_triple("--ro-bind", &cargo_s, &cargo_s);
    let p_work = find_triple("--bind", &work_s, &work_s);
    let p_prot = find_triple("--ro-bind", &prot_s, &prot_s);
    let p_ipc_state = find_pair("--tmpfs", &state_s);
    let p_ipc_docker = find_triple("--ro-bind", "/dev/null", &docker_s);
    let p_ipc_ssh = find_triple("--ro-bind", "/dev/null", &ssh_s);
    let p_own = find_triple("--ro-bind", &own_s, &own_s);
    let p_unshare = args.iter().position(|a| a == "--unshare-net").unwrap();

    assert!(p_root < p_tmp, "{args:?}");
    assert!(p_tmp < p_run && p_run < p_home, "{args:?}");
    let dns = "/run/systemd/resolve";
    assert!(!args.windows(2).any(|w| w == ["--ro-bind", dns]));
    if Path::new(dns).exists() {
        let mut online = spec.clone();
        online.capabilities.capabilities.network = true;
        let online_args = build_bwrap_args(Path::new("/bin/true"), &[], &online, &home).unwrap();
        assert!(online_args.windows(3).any(|w| w == ["--ro-bind", dns, dns]));
    }
    assert!(p_home < p_allow, "{args:?}");
    assert!(p_allow < p_work, "{args:?}");
    assert!(p_work < p_prot, "{args:?}");
    assert!(p_prot < p_ipc_state, "{args:?}");
    assert!(p_ipc_state < p_ipc_docker, "{args:?}");
    assert!(p_ipc_docker < p_ipc_ssh, "{args:?}");
    assert!(p_ipc_ssh < p_own, "{args:?}");
    assert!(p_own < p_unshare, "{args:?}");
}

#[test]
fn bwrap_missing_ipc_dirs_do_not_mask_shared_or_unrelated_parents() {
    let tmp = TempDir::new();
    let mut spec = test_spec(&tmp.0, "readonly", false);
    let parent = tmp.0.join("lib");
    fs::create_dir(&parent).unwrap();
    spec.deny_ipc_dirs = vec![
        "/var/lib/lxd".into(),
        "/var/lib/incus".into(),
        "/var/snap/lxd/common/lxd".into(),
        parent.join("missing"),
    ];
    let args = build_bwrap_args(Path::new("/bin/true"), &[], &spec, &tmp.0.join("home")).unwrap();
    for path in [
        Path::new("/var/lib"),
        Path::new("/var/snap"),
        Path::new("/var/snap/lxd/common"),
        &parent,
    ] {
        let canon = canonicalize_existing_ancestor(path);
        assert!(
            !args
                .windows(2)
                .any(|w| w == ["--tmpfs", canon.to_str().unwrap()]),
            "{args:?}"
        );
    }
}

#[test]
fn bwrap_denies_ipc_under_rebound_run_workdir_and_refuses_denied_ancestors() {
    let tmp = TempDir::new();
    let mut spec = test_spec(&tmp.0, "write", false);
    spec.workdir = "/run/user/1000/work".into();
    let home = tmp.0.join("home");
    let socket = spec.workdir.join("chain-home-missing-test.sock");
    spec.deny_ipc_dirs = vec![socket.clone()];
    match build_bwrap_args(Path::new("/bin/true"), &[], &spec, &home) {
        Err(err) => {
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert!(err.to_string().contains("cannot mask a non-existent path"));
        }
        Ok(args) => {
            let dest = canonicalize_existing_ancestor(&socket);
            assert!(args
                .windows(3)
                .any(|w| w == ["--ro-bind", "/dev/null", dest.to_str().unwrap()]));
        }
    }
    spec.deny_ipc_dirs = vec!["/run/user/1000".into()];
    let err = build_bwrap_args(Path::new("/bin/true"), &[], &spec, &home).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("inside denied IPC directory"));
}

#[test]
#[cfg(unix)]
fn bwrap_rejects_shared_roots_even_for_readonly_workdirs() {
    let temp = TempDir::new();
    let home = temp.0.join("home");
    for forbidden in [
        "/",
        "/tmp",
        "/private/tmp",
        "/run",
        "/var/run",
        "/private/var/run",
        "/run/user",
        "/var/tmp",
        "/private/var/tmp",
    ] {
        for mode in ["write", "readonly"] {
            let mut spec = test_spec(&temp.0, mode, false);
            spec.workdir = PathBuf::from(forbidden);
            let err = build_bwrap_args(Path::new("/bin/true"), &[], &spec, &home).unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::PermissionDenied,
                "{mode} {forbidden}"
            );
        }
    }
    let mut scoped = test_spec(&temp.0, "write", false);
    scoped.allowed_paths = vec![PathBuf::from("/tmp")];
    let err = build_bwrap_args(Path::new("/bin/true"), &[], &scoped, &home).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    let mut ro = test_spec(&temp.0, "readonly", false);
    assert_eq!(ro.capabilities.sandbox_mode, SandboxMode::Auto);
    fs::create_dir(&ro.workdir).unwrap();
    fs::create_dir(&home).unwrap();
    assert!(build_bwrap_args(Path::new("/bin/true"), &[], &ro, &home).is_ok());
    for dir in [home.clone(), PathBuf::from("/")] {
        ro.workdir = dir;
        let err = build_bwrap_args(Path::new("/bin/true"), &[], &ro, &home).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        let err = render_seatbelt_profile_with_home(&ro, &home).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
}

#[test]
fn seatbelt_profile_enforces_home_allowlist_loopback_and_ipc_socket_deny() {
    let base = NonTmpDir::new();
    let home = base.0.join("home");
    let workdir = home.join("projects/repo");
    let state = base.0.join("state");
    let claude_dir = home.join(".claude");
    let claude_json = home.join(".claude.json");
    let cargo_dir = home.join(".cargo");
    for d in [&workdir, &state, &claude_dir, &cargo_dir] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(&claude_json, "{}").unwrap();

    let mut spec = test_spec(&base.0, "write", false);
    spec.workdir = workdir.clone();
    spec.home_read_allows =
        default_home_read_allows(&home, &workdir, None, Some("claude"), Some("anthropic"));
    spec.deny_ipc_dirs = default_deny_ipc_paths(&home, &state);
    spec.deny_loopback = true;

    let profile = render_seatbelt_profile_with_home(&spec, &home).unwrap();
    let home_q = seatbelt_quote(&home).unwrap();
    let projects_q = seatbelt_quote(&home.join("projects")).unwrap();
    let claude_dir_q = seatbelt_quote(&claude_dir).unwrap();
    let claude_json_q = seatbelt_quote(&claude_json).unwrap();
    let cargo_q = seatbelt_quote(&cargo_dir).unwrap();
    let docker_q = seatbelt_quote(Path::new("/var/run/docker.sock")).unwrap();

    assert!(profile.contains(&format!("(deny file-read* (subpath {home_q}))")));
    assert!(profile.contains(&format!("(allow file-read* (literal {home_q}))")));
    assert!(profile.contains(&format!(
        "(allow file-read-metadata (literal {projects_q}))"
    )));
    assert!(profile.contains(&format!("(allow file-read* (subpath {claude_dir_q}))")));
    assert!(profile.contains(&format!("(allow file-read* (literal {claude_json_q}))")));
    assert!(profile.contains(&format!("(allow file-read* (subpath {cargo_q}))")));
    assert!(profile.contains(&format!(
        "(deny network-outbound (remote unix-socket (literal {docker_q})))"
    )));
    assert!(profile.contains("(deny network-outbound (remote ip \"localhost:*\"))"));

    let gate_allows = default_home_read_allows(&home, &workdir, None, None, None);
    for cred in [".claude", ".claude.json", ".codex", ".gemini"] {
        assert!(
            !gate_allows.contains(&resolve_path(cred, Some(&home))),
            "gate allowlist must not include {cred}"
        );
    }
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
    cmd.current_dir(&spec.workdir).args(&wrapped.args);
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
    let (workdir, state_dir, cfg_dir, outside) = (
        temp.0.join("work"),
        temp.0.join("state"),
        temp.0.join("cfg"),
        temp.0.join("outside"),
    );
    let (protected, git_dir, tokens_dir, run_dir) = (
        workdir.join("protected"),
        workdir.join(".git"),
        state_dir.join("leaf-tokens"),
        state_dir.join("run"),
    );
    let key_path = cfg_dir.join("receipt.key");
    for d in [
        &protected,
        &git_dir,
        &tokens_dir,
        &run_dir,
        &cfg_dir,
        &outside,
    ] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(&key_path, "secret-hex-key\n").unwrap();
    let (own_tok, other_tok) = (tokens_dir.join("own.json"), tokens_dir.join("other.json"));
    fs::write(&own_tok, "own-token\n").unwrap();
    fs::write(&other_tok, "other-token\n").unwrap();

    let sock_path = PathBuf::from(format!("/tmp/ch-sbipc-{:08x}.sock", rand::random::<u32>()));
    let ipc_listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
    let mut write_spec = test_spec(&temp.0, "write", false);
    write_spec.home_read_allows = default_home_read_allows(&home_dir(), &workdir, None, None, None);
    write_spec.protected_paths = vec![protected.clone()];
    write_spec.deny_write_paths = vec![state_dir.clone(), git_dir.clone()];
    write_spec.deny_read_paths = vec![tokens_dir];
    write_spec.allow_read_files = vec![own_tok.clone()];
    write_spec.deny_ipc_dirs = vec![run_dir, sock_path.parent().unwrap().to_owned()];

    let ok = |cmd: String, spec: &SandboxSpec| run_sh(&cmd, spec).status.success();
    assert!(ok(
        format!("echo hi > '{}'", workdir.join("ok.txt").display()),
        &write_spec
    ));
    assert!(ok(format!("cat '{}'", own_tok.display()), &write_spec));
    for blocked_cmd in [
        format!("cat '{}'", other_tok.display()),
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
        assert!(
            !ok(blocked_cmd.clone(), &write_spec),
            "expected block: {blocked_cmd}"
        );
    }
    drop(ipc_listener);
    drop(fs::remove_file(&sock_path));
    assert!(render_seatbelt_profile(&SandboxSpec {
        receipt_key_path: workdir.join("receipt.key"),
        ..write_spec.clone()
    })
    .is_err());
    let ro_spec = SandboxSpec {
        capabilities: test_spec(&temp.0, "readonly", false).capabilities,
        ..write_spec
    };
    assert!(!ok(
        format!("echo no > '{}'", workdir.join("ro.txt").display()),
        &ro_spec
    ));
}

#[cfg(target_os = "macos")]
#[test]
fn macos_seatbelt_live_blocks_home_outside_allowlist_and_loopback_tcp() {
    if !detect_sandbox_support().is_supported() {
        return;
    }
    let temp = TempDir::new();
    let workdir = temp.0.join("work");
    fs::create_dir_all(&workdir).unwrap();
    let home = home_dir();
    let mut spec = test_spec(&temp.0, "write", false);
    spec.home_read_allows = default_home_read_allows(&home, &workdir, None, None, None);
    spec.deny_loopback = true;

    let canon_home = canonicalize_existing_ancestor(&home);
    if canon_home != Path::new("/")
        && !canon_home.starts_with("/tmp")
        && !canon_home.starts_with("/private/tmp")
    {
        if let Some(denied_entry) = [
            "Library",
            "Library/Preferences",
            ".zshrc",
            ".bash_profile",
            "Applications",
        ]
        .into_iter()
        .map(|rel| home.join(rel))
        .find(|p| p.exists() && !spec.home_read_allows.iter().any(|a| p.starts_with(a)))
        {
            let probe = if denied_entry.is_dir() {
                format!("ls '{}'", denied_entry.display())
            } else {
                format!("cat '{}'", denied_entry.display())
            };
            assert!(
                !run_sh(&probe, &spec).status.success(),
                "expected Seatbelt to block reading HOME entry outside allowlist: {probe}"
            );
        }
    }

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let py = if Path::new("/usr/bin/python3").is_file() {
        "/usr/bin/python3"
    } else {
        "python3"
    };
    let connect_cmd = format!(
        "{py} -c \"import socket; s = socket.create_connection(('127.0.0.1', {port}), 2); s.close()\""
    );
    let mut net_deny_loopback = spec.clone();
    net_deny_loopback.capabilities.capabilities.network = true;
    net_deny_loopback.deny_loopback = true;
    assert!(
        !run_sh(&connect_cmd, &net_deny_loopback).status.success(),
        "expected Seatbelt deny_loopback to block 127.0.0.1:{port} even when network=true"
    );
    let allow_loopback_spec = SandboxSpec {
        deny_loopback: false,
        ..net_deny_loopback
    };
    assert!(
        run_sh(&connect_cmd, &allow_loopback_spec).status.success(),
        "expected 127.0.0.1:{port} to succeed when network=true and deny_loopback=false"
    );
    drop(listener);
}

#[test]
fn sandbox_check_default_deny_read_paths_covers_sensitive_home_and_provider_creds() {
    let tmp = TempDir::new();
    let (home, state, work) = (tmp.0.join("home"), tmp.0.join("state"), tmp.0.join("work"));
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

#[test]
fn prepare_masked_dirs_in_only_creates_directories_never_regular_files() {
    use crate::runner::process::prepare_masked_dirs_in;

    for workspace_tx in [false, true] {
        let tmp = TempDir::new();
        let state = tmp.0.join("state");
        fs::create_dir_all(&state).unwrap();
        let state = canonicalize_existing_ancestor(&state);
        let home = tmp.0.join("home");
        let mut spec = test_spec(&tmp.0, "write", false);
        if workspace_tx {
            spec.workdir = state.join("tx/tx-1/workspace");
        }
        fs::create_dir_all(&spec.workdir).unwrap();
        let staging = state.join("codex-staging");
        spec.codex_staging_root = Some(staging.clone());
        spec.deny_read_paths =
            default_deny_read_paths_with_env(&home, &state, &spec.workdir, None, None, |_| None);
        spec.deny_ipc_dirs = vec![state.join("worker.sock")];

        #[cfg(unix)]
        let raw_state = {
            let alias = tmp.0.join("state-link");
            std::os::unix::fs::symlink(&state, &alias).unwrap();
            alias
        };
        #[cfg(not(unix))]
        let raw_state = state.clone();
        prepare_masked_dirs_in(&spec, &raw_state);

        assert!(staging.is_dir());
        for dir in ["run", "leaf-tokens"] {
            assert!(state.join(dir).is_dir(), "{dir}");
        }
        if workspace_tx {
            for dir in STATE_DENY_DIRS {
                assert!(state.join(dir).is_dir(), "{dir}");
            }
        }
        for file in [
            "ui.token",
            "ledger.jsonl",
            "deletion-audit.jsonl",
            "boosts.json",
            "engine-health.json",
            "allocations.json",
            "quota.json",
            "watchdog.json",
            "modes.json",
            "worker.sock",
        ] {
            assert!(!state.join(file).exists(), "{file}");
        }
    }
}

#[test]
fn state_read_denies_cover_writable_workdir_and_preserve_workspace_tx() {
    let tmp = TempDir::new();
    let home = tmp.0.join("home");
    let mut spec = test_spec(&tmp.0, "write", false);
    let state = spec.workdir.join("state");
    let tx_run = state.join("tx/tx-run1");
    let tx_workdir = tx_run.join("workspace");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&tx_workdir).unwrap();
    fs::create_dir_all(state.join("tx/tx-other")).unwrap();
    fs::write(state.join("ledger.jsonl"), "").unwrap();

    spec.deny_read_paths =
        default_deny_read_paths_with_env(&home, &state, &spec.workdir, None, None, |_| None);
    for entry in [".", "leaf-tokens", "run", "ui.token"] {
        assert!(spec
            .deny_read_paths
            .contains(&resolve_path(entry, Some(&state))));
    }
    spec.deny_ipc_dirs = default_deny_ipc_paths_with_env(&home, &state, |_| None);
    let args = build_bwrap_args(Path::new("/bin/true"), &[], &spec, &home).unwrap();
    let state = canonicalize_existing_ancestor(&state);
    assert!(args
        .windows(2)
        .any(|w| w == ["--tmpfs", state.to_str().unwrap()]));

    for entry in ["leaf-tokens", "run"] {
        let inside = state.join(entry);
        let denied = default_deny_read_paths_with_env(&home, &state, &inside, None, None, |_| None);
        assert!(denied.contains(&inside), "{entry}");
    }

    let denied = default_deny_read_paths_with_env(&home, &state, &tx_workdir, None, None, |_| None);
    let tx_workdir = canonicalize_existing_ancestor(&tx_workdir);
    assert!(!denied.iter().any(|path| tx_workdir.starts_with(path)));
    assert!(!denied.contains(&canonicalize_existing_ancestor(&tx_run)));
    for entry in [
        "leaf-tokens",
        "run",
        "ui.token",
        "ledger.jsonl",
        "receipts",
        "handoffs",
        "deletion-audit.jsonl",
        "deletion-watch",
        "attestations",
        "scope-patches",
        "checklist",
        "bug-fix-gate",
        "boosts.json",
        "engine-health.json",
        "allocations.json",
        "quota.json",
        "watchdog.json",
        "repo-locks",
        "sessions",
        "active-runs",
        "active_workers",
        "modes.json",
        "tx/tx-other",
    ] {
        assert!(denied.contains(&state.join(entry)), "{entry}");
    }

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&spec.workdir, state.join("attestations")).unwrap();
        let denied =
            default_deny_read_paths_with_env(&home, &state, &tx_workdir, None, None, |_| None);
        assert!(denied.contains(&canonicalize_existing_ancestor(&spec.workdir)));
    }
}

#[cfg(unix)]
#[test]
fn denied_state_dir_also_denies_escaping_sibling_symlinks() {
    let tmp = TempDir::new();
    let home = tmp.0.join("home");
    let state = tmp.0.join("state");
    let work = tmp.0.join("work");
    let attestations = work.join("private-attestations");
    let quota = work.join("private-quota.json");
    fs::create_dir_all(&state).unwrap();
    fs::create_dir_all(&attestations).unwrap();
    fs::write(&quota, "{}").unwrap();
    std::os::unix::fs::symlink(&attestations, state.join("attestations")).unwrap();
    std::os::unix::fs::symlink(&quota, state.join("quota.json")).unwrap();

    let denied = default_deny_read_paths_with_env(&home, &state, &work, None, None, |_| None);
    for path in [&state, &attestations, &quota] {
        assert!(
            denied.contains(&canonicalize_existing_ancestor(path)),
            "{path:?}"
        );
    }
    assert!(!denied.contains(&canonicalize_existing_ancestor(&state.join("handoffs"))));
}

#[test]
fn active_providers_keep_auth_accessible_and_deny_session_history() {
    let tmp = TempDir::new();
    let home = tmp.0.join("home");
    let state = tmp.0.join("state");
    let work = tmp.0.join("work");
    for (dir, file) in [
        ("home/.codex", "thread_history_2.sqlite-wal"),
        ("CODEX_HOME", "state_6.sqlite"),
        ("CODEX_HOME", "logs_1.sqlite"),
        ("CHAIN_HOME_CODEX_HOME", "logs_2.sqlite-shm"),
    ] {
        let dir = tmp.0.join(dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(file), "").unwrap();
    }
    let overrides = [
        "CLAUDE_CONFIG_DIR",
        "CHAIN_HOME_CLAUDE_HOME",
        "CODEX_HOME",
        "CHAIN_HOME_CODEX_HOME",
        "XDG_CONFIG_HOME",
    ];
    for (engine, auth, history) in [
        (
            "claude",
            "home/.claude/.credentials.json",
            &[
                "home/.claude/projects",
                "home/.claude/history.jsonl",
                "home/.claude/todos",
                "home/.claude/session-env",
                "home/.claude/debug",
                "CLAUDE_CONFIG_DIR/sessions",
                "CHAIN_HOME_CLAUDE_HOME/file-history",
            ][..],
        ),
        (
            "codex",
            "home/.codex/auth.json",
            &[
                "home/.codex/sessions",
                "home/.codex/history.jsonl",
                "home/.codex/session_index.jsonl",
                "home/.codex/log",
                "home/.codex/state_5.sqlite",
                "home/.codex/state_5.sqlite-wal",
                "home/.codex/state_5.sqlite-shm",
                "home/.codex/state_5.sqlite-journal",
                "home/.codex/thread_history_1.sqlite",
                "home/.codex/thread_history_1.sqlite-wal",
                "home/.codex/thread_history_1.sqlite-shm",
                "home/.codex/thread_history_1.sqlite-journal",
                "home/.codex/thread_history_2.sqlite-wal",
                "CODEX_HOME/archived_sessions",
                "CODEX_HOME/state_6.sqlite",
                "CODEX_HOME/logs_1.sqlite",
                "CHAIN_HOME_CODEX_HOME/shell_snapshots",
                "CHAIN_HOME_CODEX_HOME/logs_2.sqlite-shm",
            ][..],
        ),
        (
            "gemini",
            "home/.gemini/oauth_creds.json",
            &[
                "home/.gemini/antigravity-cli/conversations",
                "home/.gemini/antigravity-cli/brain",
                "home/.gemini/tmp",
                "home/.gemini/sessions",
                "home/.gemini/history",
                "home/.config/antigravity/sessions",
                "home/.config/agy/sessions",
                "XDG_CONFIG_HOME/antigravity/sessions",
                "XDG_CONFIG_HOME/agy/sessions",
            ][..],
        ),
    ] {
        let auth = resolve_path(auth, Some(&tmp.0));
        fs::create_dir_all(auth.parent().unwrap()).unwrap();
        fs::write(&auth, "{}").unwrap();
        let allowed = default_home_read_allows(&home, &work, None, Some(engine), None);
        let denied =
            default_deny_read_paths_with_env(&home, &state, &work, Some(engine), None, |key| {
                overrides
                    .contains(&key)
                    .then(|| tmp.0.join(key).into_os_string())
            });
        assert!(
            allowed.iter().any(|path| auth.starts_with(path)),
            "{engine}"
        );
        assert!(
            !denied.iter().any(|path| auth.starts_with(path)),
            "{engine}"
        );
        for rel in history {
            assert!(denied.contains(&resolve_path(rel, Some(&tmp.0))), "{rel}");
        }
    }
}

#[test]
fn active_provider_history_is_denied_when_it_contains_the_workdir() {
    let tmp = TempDir::new();
    let home = tmp.0.join("home");
    let sessions = home.join(".claude/sessions");
    let nested = sessions.join("sub");
    fs::create_dir_all(&nested).unwrap();
    for work in [&sessions, &nested] {
        let denied = default_deny_read_paths_with_env(
            &home,
            &tmp.0.join("state"),
            work,
            Some("claude"),
            None,
            |_| None,
        );
        assert!(
            denied.contains(&canonicalize_existing_ancestor(&sessions)),
            "{work:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn active_provider_history_denies_symlink_target() {
    let tmp = TempDir::new();
    let home = tmp.0.join("home");
    let config = tmp.0.join("claude-config");
    let sessions = tmp.0.join("private-sessions");
    let work = sessions.join("work");
    fs::create_dir_all(&config).unwrap();
    fs::create_dir_all(&work).unwrap();
    std::os::unix::fs::symlink(&sessions, config.join("sessions")).unwrap();
    let denied = default_deny_read_paths_with_env(
        &home,
        &tmp.0.join("state"),
        &work,
        Some("claude"),
        None,
        |key| (key == "CLAUDE_CONFIG_DIR").then(|| config.clone().into_os_string()),
    );
    assert!(denied.contains(&canonicalize_existing_ancestor(&sessions)));
    assert!(!denied.contains(&canonicalize_existing_ancestor(&config)));
}

#[test]
fn default_home_read_allows_includes_claude_share_dir_only_for_claude() {
    let tmp = TempDir::new();
    let (home, work) = (tmp.0.join("home"), tmp.0.join("work"));
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(home.join(".local/share/claude")).unwrap();
    let claude_share = resolve_path(".local/share/claude", Some(&home));
    let claude_allows =
        default_home_read_allows(&home, &work, None, Some("claude"), Some("anthropic"));
    assert!(claude_allows.contains(&claude_share));
    let gate_allows = default_home_read_allows(&home, &work, None, None, None);
    assert!(!gate_allows.contains(&claude_share));
    let codex_allows = default_home_read_allows(&home, &work, None, Some("codex"), Some("openai"));
    assert!(!codex_allows.contains(&claude_share));
}

#[test]
fn ephemeral_codex_home_copies_only_regular_files_and_rejects_symlinks() {
    let tmp = TempDir::new();
    let src = tmp.0.join("src-codex");
    let work_tmp = tmp.0.join("private-tmp");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&work_tmp).unwrap();
    fs::write(src.join("auth.json"), r#"{"token":"ok"}"#).unwrap();
    fs::write(src.join("other.txt"), "skip").unwrap();
    #[cfg(unix)]
    {
        let secret = tmp.0.join("outside.toml");
        fs::write(&secret, "secret = true\n").unwrap();
        std::os::unix::fs::symlink(&secret, src.join("config.toml")).unwrap();
    }
    #[cfg(not(unix))]
    {
        fs::write(src.join("config.toml"), "model = \"gpt\"\n").unwrap();
    }

    let created = prepare_ephemeral_codex_home_from(&work_tmp, &src).unwrap();
    assert_eq!(created, work_tmp.join("codex"));
    assert_eq!(
        fs::read_to_string(created.join("auth.json")).unwrap(),
        r#"{"token":"ok"}"#
    );
    assert!(!created.join("other.txt").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert!(!created.join("config.toml").exists());
        assert_eq!(
            fs::metadata(&created).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(created.join("auth.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    #[cfg(not(unix))]
    {
        assert_eq!(
            fs::read_to_string(created.join("config.toml")).unwrap(),
            "model = \"gpt\"\n"
        );
    }
}

#[test]
fn seatbelt_readonly_allows_private_temp_dir_only_and_ephemeral_codex_home_policy() {
    assert!(should_use_ephemeral_codex_home(
        Some("codex"),
        Some("openai"),
        false
    ));
    assert!(should_use_ephemeral_codex_home(
        Some("codex"),
        Some("openai"),
        true
    ));
    assert!(!should_use_ephemeral_codex_home(
        Some("claude"),
        Some("anthropic"),
        false
    ));
    assert!(!should_use_ephemeral_codex_home(
        Some("agy-deep"),
        Some("agy-gemini"),
        false
    ));
    assert!(!should_use_ephemeral_codex_home(None, None, false));

    let tmp = TempDir::new();
    let scratch = tmp.0.join("scratch");
    fs::create_dir_all(&scratch).unwrap();
    let mut ro = test_spec(&tmp.0, "readonly", false);
    ro.temp_dir = Some(scratch.clone());
    let profile = render_seatbelt_profile(&ro).unwrap();
    let scratch_q = seatbelt_quote(&scratch).unwrap();
    let wd_q = seatbelt_quote(&ro.workdir).unwrap();
    assert!(profile.contains(&format!("(allow file-write* (subpath {scratch_q}))")));
    assert!(!profile.contains(&format!("(allow file-write* (subpath {wd_q}))")));
}

#[test]
fn claude_macos_allow_read_files_and_sensitive_cargo_git_credentials() {
    let base = NonTmpDir::new();
    let home = base.0.join("home");
    let work = base.0.join("work");
    let state = base.0.join("state");
    let keychains = home.join("Library/Keychains");
    let prefs = home.join("Library/Preferences");
    for d in [&work, &state, &keychains, &prefs] {
        fs::create_dir_all(d).unwrap();
    }
    let keychain_db = keychains.join("login.keychain-db");
    let sec_plist = prefs.join("com.apple.security.plist");
    fs::write(&keychain_db, "db").unwrap();
    fs::write(&sec_plist, "plist").unwrap();

    for (eng, pool) in [
        ("claude", "anthropic"),
        ("claude-opus", "anthropic"),
        ("claude-mythos", "anthropic-mythos"),
    ] {
        let allowed = default_allow_read_files_for_macos(&home, Some(eng), Some(pool), false);
        assert_eq!(allowed.len(), 2, "{eng}: {allowed:?}");
        assert!(allowed.contains(&resolve_path(
            "Library/Keychains/login.keychain-db",
            Some(&home)
        )));
        assert!(allowed.contains(&resolve_path(
            "Library/Preferences/com.apple.security.plist",
            Some(&home)
        )));
    }
    assert!(
        default_allow_read_files_for_macos(&home, Some("claude"), Some("anthropic"), true)
            .is_empty()
    );
    assert!(
        default_allow_read_files_for_macos(&home, Some("codex"), Some("openai"), false).is_empty()
    );
    assert!(
        default_allow_read_files_for_macos(&home, Some("agy-deep"), Some("agy-gemini"), false)
            .is_empty()
    );
    assert!(default_allow_read_files_for_macos(&home, None, None, false).is_empty());
    for engine in ["codex", "custom", "gemini", "agy-3p"] {
        assert!(!classify_provider(Some(engine), Some("anthropic")).0);
        assert!(
            default_allow_read_files_for_macos(&home, Some(engine), Some("anthropic"), false)
                .is_empty()
        );
    }
    assert_eq!(
        classify_provider(Some("codex"), Some("agy")),
        (false, true, false)
    );
    assert_eq!(
        classify_provider(None, Some("anthropic")),
        (true, false, false)
    );
    assert!(default_allow_read_files_for_macos(&home, None, Some("anthropic"), false).is_empty());

    let deny_paths =
        default_deny_read_paths(&home, &state, &work, Some("claude"), Some("anthropic"));
    for rel in [
        ".cargo/credentials",
        ".cargo/credentials.toml",
        ".config/git/credentials",
        "Library/Keychains",
    ] {
        assert!(
            deny_paths.contains(&resolve_path(rel, Some(&home))),
            "missing {rel} in deny_paths"
        );
    }

    let mut spec = test_spec(&base.0, "readonly", false);
    spec.workdir = work;
    spec.deny_read_paths = deny_paths;
    spec.allow_read_files =
        default_allow_read_files_for_macos(&home, Some("claude"), Some("anthropic"), false);
    let profile = render_seatbelt_profile_with_home(&spec, &home).unwrap();
    let kc_dir_q = seatbelt_quote(&keychains).unwrap();
    let kc_file_q = seatbelt_quote(&keychain_db).unwrap();
    let deny_pos = profile
        .find(&format!("(deny file-read* (subpath {kc_dir_q}))"))
        .unwrap();
    let meta_pos = profile
        .find(&format!("(allow file-read-metadata (literal {kc_dir_q}))"))
        .unwrap();
    let allow_pos = profile
        .find(&format!("(allow file-read* (literal {kc_file_q}))"))
        .unwrap();
    assert!(meta_pos > deny_pos, "{profile}");
    assert!(allow_pos > meta_pos, "{profile}");
    assert!(profile.contains("(global-name \"com.apple.authd\")"));
    assert!(profile.contains("(global-name \"com.apple.security.agent\")"));

    #[cfg(unix)]
    {
        let outside = base.0.join("fake-plist");
        fs::write(&outside, "fake").unwrap();
        fs::remove_file(&sec_plist).unwrap();
        std::os::unix::fs::symlink(&outside, &sec_plist).unwrap();
        let after_symlink =
            default_allow_read_files_for_macos(&home, Some("claude"), Some("anthropic"), false);
        assert_eq!(after_symlink.len(), 1);
        assert!(after_symlink.contains(&resolve_path(
            "Library/Keychains/login.keychain-db",
            Some(&home)
        )));
    }
}

#[test]
fn bwrap_loopback_enforce_untrusted_fails_closed_and_codex_home_binds() {
    let base = NonTmpDir::new();
    let home = base.0.join("home");
    let codex_dir = base.0.join("ephemeral-codex");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&codex_dir).unwrap();

    let mut spec = test_spec(&base.0, "readonly", true);
    spec.capabilities.capabilities.network = true;
    spec.deny_loopback = true;
    let err = wrap_command_with_support(
        Path::new("/bin/true"),
        &[],
        SandboxMode::Enforce,
        &spec,
        SandboxSupport::LinuxBwrap,
    )
    .err()
    .unwrap();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err
        .to_string()
        .contains("linux_bwrap cannot deny loopback while network=true"));

    assert_eq!(
        wrap_linux_bwrap(Path::new("/bin/true"), &[], SandboxMode::Auto, &spec)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    let args = build_bwrap_args_with_codex_home(
        Path::new("/bin/true"),
        &[],
        &spec,
        &home,
        Some(&codex_dir),
    )
    .unwrap();
    let codex_s = canonicalize_existing_ancestor(&codex_dir)
        .to_string_lossy()
        .into_owned();
    assert!(args
        .windows(3)
        .any(|w| w == ["--bind", codex_s.as_str(), codex_s.as_str()]));
    assert!(args
        .windows(3)
        .any(|w| w == ["--setenv", "CODEX_HOME", codex_s.as_str()]));
}

#[test]
fn bwrap_rejects_writable_workdir_at_or_below_protected_path() {
    let base = TempDir::new();
    let home = base.0.join("home");
    let mut spec = test_spec(&base.0, "write", false);
    fs::create_dir_all(&spec.workdir).unwrap();
    for protected in [spec.workdir.clone(), base.0.clone()] {
        spec.protected_paths = vec![protected];
        let err = build_bwrap_args(Path::new("/bin/true"), &[], &spec, &home).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
}

#[test]
fn bwrap_rejects_allowed_path_at_or_below_protected_path() {
    let base = TempDir::new();
    let home = base.0.join("home");
    let mut spec = test_spec(&base.0, "write", false);
    let protected = spec.workdir.join("secret");
    let sub = protected.join("sub");
    fs::create_dir_all(&sub).unwrap();
    spec.protected_paths = vec![protected.clone()];
    for allowed in [protected, sub] {
        spec.allowed_paths = vec![allowed];
        let err = build_bwrap_args(Path::new("/bin/true"), &[], &spec, &home).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
}

#[test]
fn bwrap_allows_readonly_workdir_inside_protected_path() {
    let base = TempDir::new();
    let mut spec = test_spec(&base.0, "readonly", false);
    fs::create_dir_all(&spec.workdir).unwrap();
    spec.protected_paths = vec![base.0.clone()];
    build_bwrap_args(Path::new("/bin/true"), &[], &spec, &base.0.join("home")).unwrap();
}

#[test]
fn bwrap_binds_protected_child_of_writable_workdir_readonly() {
    let base = TempDir::new();
    let mut spec = test_spec(&base.0, "write", false);
    let secret = spec.workdir.join("secret");
    fs::create_dir_all(&secret).unwrap();
    spec.protected_paths = vec![secret.clone()];
    let args = build_bwrap_args(Path::new("/bin/true"), &[], &spec, &base.0.join("home")).unwrap();
    let canon = canonicalize_existing_ancestor(&secret);
    let dest = canon.to_str().unwrap();
    assert!(args.windows(3).any(|w| w == ["--ro-bind", dest, dest]));
}

#[test]
fn bwrap_skips_ro_bind_inside_hidden_home_including_gemini() {
    let base = NonTmpDir::new();
    let home = base.0.join("home");
    let workdir = base.0.join("repo");
    let hidden_secret = home.join("private-vault");
    let gemini = home.join(".gemini");
    let allowed_dir = home.join(".cargo");
    for d in [&workdir, &hidden_secret, &gemini, &allowed_dir] {
        fs::create_dir_all(d).unwrap();
    }
    let mut spec = test_spec(&base.0, "write", false);
    spec.workdir = workdir;
    spec.deny_read_paths = vec![hidden_secret.clone()];
    spec.protected_paths = vec![
        hidden_secret.clone(),
        allowed_dir.join("config.toml"),
        home.clone(),
        PathBuf::from("/run"),
    ];
    fs::write(allowed_dir.join("config.toml"), "").unwrap();
    spec.home_read_allows = vec![allowed_dir.clone()];

    let args = build_bwrap_args(Path::new("/bin/true"), &[], &spec, &home).unwrap();
    let hidden_s = canonicalize_existing_ancestor(&hidden_secret)
        .to_string_lossy()
        .into_owned();
    let gemini_s = canonicalize_existing_ancestor(&gemini)
        .to_string_lossy()
        .into_owned();
    let allowed_cfg_s = canonicalize_existing_ancestor(&allowed_dir.join("config.toml"))
        .to_string_lossy()
        .into_owned();
    assert!(
        !args.iter().any(|a| a == &hidden_s),
        "must not re-expose hidden home path via --ro-bind: {args:?}"
    );
    assert!(
        !args.iter().any(|a| a == &gemini_s),
        "must not re-expose ~/.gemini when not in home_read_allows: {args:?}"
    );
    let home = canonicalize_existing_ancestor(&home);
    for path in ["/run", home.to_str().unwrap(), &allowed_cfg_s] {
        assert!(
            !args.windows(2).any(|w| w == ["--ro-bind", path]),
            "protected path outside writable roots was rebound: {args:?}"
        );
    }
}

#[test]
fn bwrap_masks_missing_ipc_run_dir_via_parent_tmpfs_before_allow_read_files() {
    let base = NonTmpDir::new();
    let home = base.0.join("home");
    let workdir = base.0.join("repo");
    let state = base.0.join("state");
    let missing_run = state.join("run");
    let tokens_dir = state.join("leaf-tokens");
    let own_token = tokens_dir.join("own.json");
    for d in [&home, &workdir, &tokens_dir] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(&own_token, "{\"active\":true}").unwrap();
    assert!(!missing_run.exists());

    let mut spec = test_spec(&base.0, "readonly", false);
    spec.workdir = workdir;
    spec.deny_read_paths = vec![missing_run.clone()];
    spec.deny_ipc_dirs = vec![missing_run.clone(), missing_run];
    spec.allow_read_files = vec![own_token.clone()];

    let args = build_bwrap_args(Path::new("/bin/true"), &[], &spec, &home).unwrap();
    let state_s = canonicalize_existing_ancestor(&state)
        .to_string_lossy()
        .into_owned();
    let own_s = canonicalize_existing_ancestor(&own_token)
        .to_string_lossy()
        .into_owned();
    let tmpfs_matches: Vec<usize> = args
        .windows(2)
        .enumerate()
        .filter_map(|(i, w)| (w == ["--tmpfs", state_s.as_str()]).then_some(i))
        .collect();
    assert_eq!(
        tmpfs_matches.len(),
        1,
        "expected single parent --tmpfs for state_dir: {args:?}"
    );
    let own_pos = args
        .windows(3)
        .position(|w| w == ["--ro-bind", own_s.as_str(), own_s.as_str()])
        .unwrap();
    assert!(own_pos > tmpfs_matches[0], "{args:?}");
}

#[test]
fn codex_staging_root_isolated_in_seatbelt_and_bwrap_and_rejects_symlink() {
    let base = NonTmpDir::new();
    let home = base.0.join("home");
    let workdir = base.0.join("repo");
    let staging = base.0.join("staging-codex");
    let src_codex = base.0.join("src-codex");
    for d in [&home, &workdir, &src_codex] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(src_codex.join("auth.json"), r#"{"k":"v"}"#).unwrap();

    let own_dir = prepare_staged_codex_home_from(&staging, &src_codex, true).unwrap();
    assert!(own_dir.starts_with(&staging));
    assert!(own_dir.join("auth.json").is_file());

    let mut spec = test_spec(&base.0, "readonly", false);
    spec.workdir = workdir;
    spec.codex_staging_root = Some(staging.clone());

    let staging_q = seatbelt_quote(&staging).unwrap();
    let own_q = seatbelt_quote(&own_dir).unwrap();

    // Non-owning concurrent sandbox denies staging root with zero allow rules.
    let other_profile = render_seatbelt_profile_with_home(&spec, &home).unwrap();
    assert!(other_profile.contains(&format!("(deny file-read* (subpath {staging_q}))")));
    assert!(other_profile.contains(&format!("(deny file-write* (subpath {staging_q}))")));
    assert!(!other_profile.contains(&own_q));

    // Owning sandbox denies staging root first, then allows ONLY own_dir read+write.
    let owner_profile =
        render_seatbelt_profile_with_home_and_codex(&spec, &home, Some(&own_dir)).unwrap();
    let deny_r = owner_profile
        .find(&format!("(deny file-read* (subpath {staging_q}))"))
        .unwrap();
    let deny_w = owner_profile
        .find(&format!("(deny file-write* (subpath {staging_q}))"))
        .unwrap();
    let allow_r = owner_profile
        .find(&format!("(allow file-read* (subpath {own_q}))"))
        .unwrap();
    let allow_w = owner_profile
        .find(&format!("(allow file-write* (subpath {own_q}))"))
        .unwrap();
    assert!(allow_r > deny_r && allow_w > deny_w, "{owner_profile}");

    // bwrap emits --tmpfs <staging> BEFORE --bind <own_dir> <own_dir>.
    let args =
        build_bwrap_args_with_codex_home(Path::new("/bin/true"), &[], &spec, &home, Some(&own_dir))
            .unwrap();
    let staging_s = canonicalize_existing_ancestor(&staging)
        .to_string_lossy()
        .into_owned();
    let own_s = canonicalize_existing_ancestor(&own_dir)
        .to_string_lossy()
        .into_owned();
    let p_stage = args
        .windows(2)
        .position(|w| w == ["--tmpfs", staging_s.as_str()])
        .unwrap();
    let p_own = args
        .windows(3)
        .position(|w| w == ["--bind", own_s.as_str(), own_s.as_str()])
        .unwrap();
    assert!(p_own > p_stage, "{args:?}");

    // SandboxGuard::drop wipes own_codex_dir.
    let guard = SandboxGuard {
        profile_path: None,
        temp_dir: None,
        codex_dir: Some(own_dir.clone()),
    };
    drop(guard);
    assert!(!own_dir.exists());

    #[cfg(unix)]
    {
        let symlink_staging = base.0.join("link-staging");
        let outside = base.0.join("outside-target");
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, &symlink_staging).unwrap();
        let err = prepare_staged_codex_home_from(&symlink_staging, &src_codex, true).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
}

#[test]
fn gate_home_read_allows_omits_git_config() {
    let tmp = TempDir::new();
    let (home, work) = (tmp.0.join("home"), tmp.0.join("work"));
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(home.join(".config/git")).unwrap();
    fs::write(home.join(".gitconfig"), "[user]\nname = test\n").unwrap();

    let gitconfig = resolve_path(".gitconfig", Some(&home));
    let git_dir = resolve_path(".config/git", Some(&home));
    let gate_allows = default_home_read_allows(&home, &work, None, None, None);
    assert!(!gate_allows.contains(&gitconfig));
    assert!(!gate_allows.contains(&git_dir));

    let worker_allows = default_home_read_allows(&home, &work, None, Some("codex"), Some("openai"));
    assert!(worker_allows.contains(&gitconfig));
    assert!(worker_allows.contains(&git_dir));
}

#[test]
#[cfg(unix)]
fn default_provider_symlinks_deny_external_targets_for_gates_and_other_providers() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new();
    let home = tmp.0.join("home");
    let claude = tmp.0.join("claude");
    let codex = tmp.0.join("codex");
    let config = tmp.0.join("claude.json");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&claude).unwrap();
    fs::create_dir(&codex).unwrap();
    fs::write(&config, "{}").unwrap();
    symlink(&claude, home.join(".claude")).unwrap();
    symlink(&codex, home.join(".codex")).unwrap();
    symlink(&config, home.join(".claude.json")).unwrap();

    for engine in [None, Some("gemini")] {
        let denied = default_deny_read_paths_with_env(
            &home,
            &tmp.0.join("state"),
            &tmp.0.join("work"),
            engine,
            None,
            |_| None,
        );
        for target in [&claude, &codex, &config] {
            assert!(
                denied.contains(&fs::canonicalize(target).unwrap()),
                "{engine:?} {target:?}"
            );
        }
    }
}

#[test]
#[cfg(unix)]
fn denied_provider_dirs_also_deny_external_entry_symlink_targets() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new();
    let home = tmp.0.join("home");
    let work = tmp.0.join("work");
    fs::create_dir(&work).unwrap();
    for (name, entry, other) in [
        (".claude", "settings.json", "codex"),
        (".codex", "config.toml", "claude"),
        (".gemini", "oauth_creds.json", "codex"),
    ] {
        let dir = home.join(name);
        let target = work.join(entry);
        fs::create_dir_all(&dir).unwrap();
        fs::write(&target, "{}").unwrap();
        symlink(&target, dir.join(entry)).unwrap();
        for engine in [None, Some(other)] {
            let denied = default_deny_read_paths_with_env(
                &home,
                &tmp.0.join("state"),
                &work,
                engine,
                None,
                |_| None,
            );
            for path in [&dir, &target] {
                assert!(
                    denied.contains(&fs::canonicalize(path).unwrap()),
                    "{engine:?} {path:?}"
                );
            }
        }
    }
}

#[test]
#[cfg(unix)]
fn nested_gemini_workdir_keeps_sensitive_entries_denied() {
    let tmp = TempDir::new();
    let home = tmp.0.join("home");
    let gemini = home.join(".gemini");
    let work = gemini.join("sub");
    fs::create_dir_all(&work).unwrap();
    let parent = fs::canonicalize(&gemini).unwrap();
    for engine in [None, Some("codex")] {
        let denied = default_deny_read_paths_with_env(
            &home,
            &tmp.0.join("state"),
            &work,
            engine,
            None,
            |_| None,
        );
        assert!(!denied.contains(&parent));
        assert!(!denied.contains(&parent.join("sub")));
        for entry in [
            "oauth_creds.json",
            "google_accounts.json",
            "settings.json",
            "installation_id",
            "antigravity",
            "tmp",
            "sessions",
            "history",
        ] {
            assert!(denied.contains(&parent.join(entry)), "{engine:?} {entry}");
        }
    }
}

#[test]
#[cfg(unix)]
fn nested_workdirs_in_symlinked_provider_homes_deny_sensitive_entries_only() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new();
    let home = tmp.0.join("home");
    fs::create_dir(&home).unwrap();
    for (name, entries) in [
        (
            ".claude",
            &[
                ".credentials.json",
                "settings.json",
                "settings.local.json",
                "projects",
                "sessions",
                "history.jsonl",
            ][..],
        ),
        (
            ".codex",
            &[
                "auth.json",
                "config.toml",
                "history.jsonl",
                "sessions",
                "archived_sessions",
                "log",
                "shell_snapshots",
            ][..],
        ),
    ] {
        let external = tmp.0.join(name);
        fs::create_dir_all(external.join("sub")).unwrap();
        symlink(&external, home.join(name)).unwrap();
        let denied = default_deny_read_paths_with_env(
            &home,
            &tmp.0.join("state"),
            &home.join(name).join("sub"),
            None,
            None,
            |_| None,
        );
        let parent = fs::canonicalize(&external).unwrap();
        assert!(!denied.contains(&parent));
        assert!(!denied.contains(&parent.join("sub")));
        for entry in entries {
            assert!(denied.contains(&parent.join(entry)), "{name}/{entry}");
        }
    }
}

#[test]
fn relocated_credentials_are_masked_for_gates_and_other_providers() {
    let tmp = TempDir::new();
    let home = tmp.0.join("home");
    let state = tmp.0.join("state");
    let codex = tmp.0.join("relocated-codex");
    let claude = tmp.0.join("relocated-claude");
    let providers = [
        (&codex, "auth.json", "codex"),
        (&claude, ".credentials.json", "claude"),
    ];
    for (dir, file, _) in providers {
        fs::create_dir(dir).unwrap();
        fs::write(dir.join(file), "{}").unwrap();
    }
    for engine in [None, Some("codex"), Some("claude")] {
        let mut spec = test_spec(&tmp.0, "readonly", false);
        spec.deny_read_paths = default_deny_read_paths_with_env(
            &home,
            &state,
            &spec.workdir,
            engine,
            None,
            |k| match k {
                "CODEX_HOME" => Some(codex.clone().into_os_string()),
                "CLAUDE_CONFIG_DIR" => Some(claude.clone().into_os_string()),
                _ => None,
            },
        );
        let profile = render_seatbelt_profile_with_home(&spec, &home).unwrap();
        let args = build_bwrap_args(Path::new("/bin/true"), &[], &spec, &home).unwrap();
        for (dir, file, owner) in providers {
            let denied = engine != Some(owner);
            let canon_dir = canonicalize_existing_ancestor(dir);
            let dir_masked = args
                .windows(2)
                .any(|w| w == ["--tmpfs", canon_dir.to_str().unwrap()]);
            for path in [dir.clone(), dir.join(file)] {
                let quoted = seatbelt_quote(&path).unwrap();
                assert_eq!(
                    profile.contains(&format!("(deny file-read* (subpath {quoted}))")),
                    denied
                );
                let canon = canonicalize_existing_ancestor(&path);
                let dest = canon.to_str().unwrap();
                let masked = if path.is_dir() {
                    dir_masked
                } else {
                    dir_masked
                        || args
                            .windows(3)
                            .any(|w| w == ["--ro-bind", "/dev/null", dest])
                };
                assert_eq!(masked, denied, "{path:?} {engine:?}");
            }
        }
    }
}

#[test]
fn writable_paths_must_stay_within_workspace_without_symlinks() {
    let tmp = TempDir::new();
    let home = tmp.0.join("home");
    let mut spec = test_spec(&tmp.0, "write", false);
    let work = spec.workdir.clone();
    let outside = tmp.0.join("outside");
    let src = work.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir(&outside).unwrap();
    let check = |spec: &SandboxSpec, ok: bool| {
        let profile = render_seatbelt_profile_with_home(spec, &home);
        let args = build_bwrap_args(Path::new("/bin/true"), &[], spec, &home);
        if ok {
            let path = canonicalize_existing_ancestor(&spec.allowed_paths[0]);
            let quoted = seatbelt_quote(&path).unwrap();
            assert!(profile
                .unwrap()
                .contains(&format!("(allow file-write* (subpath {quoted}))")));
            let dest = path.to_str().unwrap();
            assert!(args
                .unwrap()
                .windows(3)
                .any(|w| w == ["--bind", dest, dest]));
        } else {
            assert_eq!(profile.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(args.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }
    };
    spec.allowed_paths = vec![src.clone()];
    check(&spec, true);
    for path in [
        outside.clone(),
        work.join("../outside"),
        work.join("../work/src"),
    ] {
        spec.allowed_paths = vec![path];
        check(&spec, false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        fs::remove_dir(&src).unwrap();
        symlink(&outside, &src).unwrap();
        spec.allowed_paths = vec![src.clone()];
        check(&spec, false);
        fs::create_dir(work.join("real")).unwrap();
        symlink(work.join("real"), work.join("alias")).unwrap();
        spec.allowed_paths = vec![work.join("alias/new")];
        check(&spec, false);
    }
    spec.workspace_root = Some(tmp.0.clone());
    spec.allowed_paths = vec![tmp.0.join("pkg")];
    check(&spec, true);
}

#[test]
fn enforced_home_workdir_is_denied_and_private_tmp_is_readable() {
    let tmp = TempDir::new();
    let mut spec = test_spec(&tmp.0, "readonly", false);
    spec.capabilities.sandbox_mode = SandboxMode::Enforce;
    let home = &spec.workdir;
    assert_eq!(
        render_seatbelt_profile_with_home(&spec, home)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        build_bwrap_args(Path::new("/bin/true"), &[], &spec, home)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    let private = tmp.0.join("private-tmp");
    spec.temp_dir = Some(private.clone());
    let profile = render_seatbelt_profile_with_home(&spec, &tmp.0).unwrap();
    assert!(profile.contains(&format!(
        "(allow file-read* (subpath {}))",
        seatbelt_quote(&private).unwrap()
    )));
}

#[cfg(unix)]
#[test]
fn toolchain_and_git_symlinks_do_not_expand_home_allows() {
    let tmp = TempDir::new();
    let private = tmp.0.join("Private");
    fs::create_dir(&private).unwrap();
    for name in [".bun", ".gitconfig"] {
        std::os::unix::fs::symlink(&private, tmp.0.join(name)).unwrap();
    }
    let allows = default_home_read_allows(&tmp.0, &tmp.0.join("work"), None, Some("codex"), None);
    assert!(!allows.contains(&canonicalize_existing_ancestor(&private)));
}

#[test]
#[cfg(unix)]
fn seatbelt_denies_sensitive_reads_and_writes_outside_and_inside_home() {
    let tmp = TempDir::new();
    let home = tmp.0.join("home");
    let state = tmp.0.join("state");
    let xdg = tmp.0.join("xdg");
    let mut spec = test_spec(&tmp.0, "write", false);
    spec.deny_read_paths =
        default_deny_read_paths_with_env(&home, &state, &spec.workdir, None, None, |k| {
            (k == "XDG_CONFIG_HOME").then(|| xdg.clone().into_os_string())
        });
    let profile = render_seatbelt_profile_with_home(&spec, &home).unwrap();
    for path in [
        state.join("run"),
        home.join("Library/LaunchAgents"),
        home.join(".ssh"),
        xdg.join("antigravity"),
        xdg.join("agy"),
    ] {
        let q = seatbelt_quote(&path).unwrap();
        for op in ["file-read*", "file-write*"] {
            assert!(profile.contains(&format!("(deny {op} (subpath {q}))")));
        }
    }
}

#[test]
fn seatbelt_rejects_implicit_shared_writable_roots_and_home_ancestors() {
    let tmp = TempDir::new();
    let home = Path::new("/Users/example");
    for wd in [
        "/tmp",
        "/private/tmp",
        "/run/user",
        "/",
        "/Users",
        "/Users/example",
    ] {
        let mut spec = test_spec(&tmp.0, "write", false);
        spec.workdir = wd.into();
        assert_eq!(
            render_seatbelt_profile_with_home(&spec, home)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied,
            "{wd}"
        );
    }
    let mut spec = test_spec(&tmp.0, "readonly", false);
    spec.workdir = "/Users".into();
    spec.capabilities.sandbox_mode = SandboxMode::Enforce;
    assert_eq!(
        render_seatbelt_profile_with_home(&spec, home)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[cfg(unix)]
#[test]
fn custom_ipc_sockets_are_denied_after_private_temp_allow() {
    let tmp = TempDir::new();
    let home = tmp.0.join("home");
    let state = tmp.0.join("state");
    let paths = |root: &str| {
        default_deny_ipc_paths_with_env(&home, &state, |k| match k {
            "DOCKER_HOST" => Some(format!("unix:{root}/custom/docker.sock").into()),
            "PODMAN_SOCK" => Some(format!("unix://{root}/custom/podman.sock").into()),
            "EMACS_SOCKET_NAME" => Some(format!("{root}/custom/emacs.sock").into()),
            "TMUX" => Some(format!("{root}/tmp/tmux-501/default,123,0").into()),
            "DOCKER_CONFIG" => Some(format!("{root}/custom/docker").into()),
            "CONTAINER_HOST" => Some("tcp://example.invalid".into()),
            _ => None,
        })
    };
    let raw = paths("");
    for root in ["/var/lib/lxd", "/var/snap/lxd/common/lxd", "/var/lib/incus"] {
        assert!(raw.contains(&PathBuf::from(root)));
    }
    let mut spec = test_spec(&tmp.0, "readonly", false);
    spec.temp_dir = Some(tmp.0.clone());
    spec.deny_ipc_dirs = paths(tmp.0.to_str().unwrap());
    let rels = [
        "custom/docker.sock",
        "custom/podman.sock",
        "custom/emacs.sock",
        "tmp/tmux-501/default",
        "custom/docker",
        "custom/docker/run/docker.sock",
    ];
    for rel in rels {
        assert!(raw.contains(&Path::new("/").join(rel)));
        let p = tmp.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        if rel != "custom/docker" {
            fs::write(p, "").unwrap();
        }
    }
    let args = build_bwrap_args(Path::new("/bin/true"), &[], &spec, &home).unwrap();
    let profile = render_seatbelt_profile_with_home(&spec, &home).unwrap();
    let deny = profile
        .find("(deny network-outbound (remote unix-socket))\n")
        .unwrap();
    let allow = profile
        .find(&format!(
            "(allow network-outbound (remote unix-socket (subpath {})))",
            seatbelt_quote(&tmp.0).unwrap()
        ))
        .unwrap();
    assert!(deny < allow);
    assert!(profile.contains(r#"(allow network-outbound (remote unix-socket (literal "/private/var/run/mDNSResponder")))"#));
    for rel in rels {
        let path = canonicalize_existing_ancestor(&tmp.0.join(rel));
        let dest = path.to_str().unwrap();
        let matcher = if path.is_dir() {
            assert!(args.windows(2).any(|w| w == ["--tmpfs", dest]));
            "subpath"
        } else {
            let has_direct_mask = args
                .windows(3)
                .any(|w| w == ["--ro-bind", "/dev/null", dest]);
            assert_eq!(has_direct_mask, rel != "custom/docker/run/docker.sock");
            "literal"
        };
        assert!(profile[allow..].contains(&format!(
            "(deny network-outbound (remote unix-socket ({matcher} {})))",
            seatbelt_quote(&path).unwrap()
        )));
    }
}

#[test]
fn bwrap_masks_staging_and_run_after_writable_workspace() {
    let tmp = TempDir::new();
    let home = tmp.0.join("home");
    let mut spec = test_spec(&home, "write", false);
    spec.receipt_key_path = tmp.0.join("cfg/key");
    let state = spec.workdir.join("state");
    let staging = state.join("ephemeral-codex");
    let run = state.join("run");
    fs::create_dir_all(&staging).unwrap();
    fs::create_dir_all(&run).unwrap();
    spec.codex_staging_root = Some(staging.clone());
    spec.deny_ipc_dirs = vec![run.clone()];
    let args = build_bwrap_args(Path::new("/bin/true"), &[], &spec, &home).unwrap();
    let pos = |op: &str, p: &Path| {
        args.windows(2)
            .position(|w| w == [op, canonicalize_existing_ancestor(p).to_str().unwrap()])
            .unwrap()
    };
    let bind = pos("--bind", &spec.workdir);
    for dir in [staging, run] {
        assert!(pos("--tmpfs", &dir) > bind);
        spec.workdir = dir;
        let err = build_bwrap_args(Path::new("/bin/true"), &[], &spec, &home).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
}

#[cfg(unix)]
#[test]
fn nested_provider_and_toolchain_symlinks_do_not_expose_private_home() {
    let tmp = TempDir::new();
    let private = tmp.0.join("Private");
    for rel in ["bin", "share/claude", "git", "agy"] {
        fs::create_dir_all(private.join(rel)).unwrap();
    }
    for rel in [".local", ".config"] {
        std::os::unix::fs::symlink(&private, tmp.0.join(rel)).unwrap();
    }
    for engine in ["claude", "agy"] {
        let allows =
            default_home_read_allows(&tmp.0, &tmp.0.join("work"), None, Some(engine), None);
        assert!(!allows
            .iter()
            .any(|p| p.starts_with(canonicalize_existing_ancestor(&private))));
    }
}

#[test]
fn untrusted_offline_codex_stages_empty_home() {
    let tmp = TempDir::new();
    let source = tmp.0.join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("config.toml"), "model = 'test'").unwrap();
    fs::write(source.join("auth.json"), "{}").unwrap();
    let spec = test_spec(&tmp.0, "readonly", true);
    let include_auth = !spec.capabilities.untrusted || spec.capabilities.capabilities.network;
    let staged =
        prepare_staged_codex_home_from(&tmp.0.join("staging"), &source, include_auth).unwrap();
    assert!(!staged.join("config.toml").exists());
    assert!(!staged.join("auth.json").exists());
    assert!(fs::read_dir(staged).unwrap().next().is_none());
}

#[test]
fn offline_untrusted_workers_deny_relocated_provider_credentials() {
    let tmp = TempDir::new();
    let spec = test_spec(&tmp.0, "readonly", true);
    let home = tmp.0.join("home");
    let state = tmp.0.join("state");
    for (engine, pool) in [("claude", "anthropic"), ("gemini", "google")] {
        let (engine, pool) = credential_provider(&spec.capabilities, engine, Some(pool));
        let denied =
            default_deny_read_paths_with_env(&home, &state, &spec.workdir, engine, pool, |key| {
                match key {
                    "CLAUDE_CONFIG_DIR"
                    | "CHAIN_HOME_CLAUDE_HOME"
                    | "CODEX_HOME"
                    | "CHAIN_HOME_CODEX_HOME"
                    | "XDG_CONFIG_HOME" => Some(tmp.0.join(key).into_os_string()),
                    _ => None,
                }
            });
        for rel in [
            "CLAUDE_CONFIG_DIR",
            "CHAIN_HOME_CLAUDE_HOME",
            "CODEX_HOME",
            "CHAIN_HOME_CODEX_HOME",
            "XDG_CONFIG_HOME/antigravity",
            "XDG_CONFIG_HOME/agy",
        ] {
            assert!(denied.contains(&resolve_path(rel, Some(&tmp.0))), "{rel}");
        }
    }
}

#[test]
fn non_gemini_denies_default_agy_paths_without_xdg_config_home() {
    let tmp = TempDir::new();
    let home = tmp.0.join("home");
    let denied = default_deny_read_paths_with_env(
        &home,
        &tmp.0.join("state"),
        &tmp.0.join("work"),
        Some("codex"),
        None,
        |_| None,
    );
    for rel in [".config/antigravity", ".config/agy"] {
        assert!(denied.contains(&resolve_path(rel, Some(&home))));
    }
}

#[test]
fn staged_codex_excludes_real_session_history() {
    let tmp = TempDir::new();
    let home = tmp.0.join("home");
    let mut spec = test_spec(&tmp.0, "readonly", false);
    spec.ephemeral_codex_home = should_use_ephemeral_codex_home(Some("codex"), None, false);
    spec.home_read_allows =
        default_home_read_allows(&home, &spec.workdir, None, Some("codex"), None);
    let codex = resolve_path(&home.join(".codex").to_string_lossy(), None);
    assert!(spec.home_read_allows.contains(&codex));
    let exec_dir = spec.workdir.clone();
    spec.isolate_staged_codex_home(&home, &exec_dir);
    assert!(!spec.home_read_allows.contains(&codex));
    assert!(spec.deny_read_paths.contains(&codex));
}
