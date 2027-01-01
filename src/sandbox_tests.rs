use super::*;
use crate::policy::{resolve_capabilities, PolicyConfig};
use crate::test_support::TempDir;

fn test_spec(root: &Path, mode: &str, untrusted: bool) -> SandboxSpec {
    SandboxSpec {
        workdir: root.join("work"),
        allowed_paths: vec![],
        protected_paths: vec![],
        deny_write_paths: vec![],
        deny_read_paths: vec![],
        allow_read_files: vec![],
        deny_ipc_dirs: vec![],
        receipt_key_path: root.join("cfg/receipt.key"),
        capabilities: resolve_capabilities(&PolicyConfig::default(), Some("fast"), mode, untrusted),
        temp_dir: None,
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
        "(deny lsopen)",
        "com.apple.coreservices.launchservicesd",
        "com.apple.lsd.mapdb",
        "(deny file-read*",
    ] {
        assert!(profile.contains(needle), "missing {needle}");
    }
    for absent in [
        "/dev/tty",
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
    bwrap_mount_restrictions(&mut args, &spec, &[], vec![]).unwrap();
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
    let check = |s: &SandboxSpec| bwrap_mount_restrictions(&mut Vec::new(), s, &roots, vec![]);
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

    #[cfg(target_os = "linux")]
    {
        let workdir = temp.0.join("work");
        fs::create_dir_all(workdir.join("src")).unwrap();
        let canon_wd = canonicalize_existing_ancestor(&workdir);
        if canon_wd != Path::new("/tmp") && canon_wd.starts_with("/tmp") {
            let wd_s = canon_wd.to_string_lossy().into_owned();
            let mut ro_args = Vec::new();
            let ro_roots = bwrap_workdir_binds(&mut ro_args, &readonly_spec, &canon_wd);
            assert!(ro_roots.is_empty());
            assert!(ro_args
                .windows(3)
                .any(|w| w == ["--ro-bind", wd_s.as_str(), wd_s.as_str()]));

            let mut rw_args = Vec::new();
            let rw_roots = bwrap_workdir_binds(&mut rw_args, &write_no_allowed_spec, &canon_wd);
            assert_eq!(rw_roots, vec![canon_wd.clone()]);
            assert!(!rw_args
                .windows(3)
                .any(|w| w == ["--ro-bind", wd_s.as_str(), wd_s.as_str()]));

            let mut scoped = test_spec(&temp.0, "write", false);
            scoped.allowed_paths = vec![workdir.join("src")];
            let mut scoped_args = Vec::new();
            let scoped_roots = bwrap_workdir_binds(&mut scoped_args, &scoped, &canon_wd);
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
