use super::*;
use crate::runner::redact::{sanitize_reason_with_secrets, MAX_REASON_CHARS};
use crate::test_support::TempDir;

#[test]
fn detect_launch_failure_matches_stderr_only_and_respects_guards() {
    let broken = process::Output {
        code: 1,
        stderr: "Error: Missing optional dependency @openai/codex-darwin-arm64. Reinstall codex.\n"
            .into(),
        ..Default::default()
    };
    let reason = detect_launch_failure(&broken, Duration::from_secs(1), true).unwrap();
    assert!(reason.contains("Missing optional dependency"));
    assert!(reason.chars().count() <= MAX_REASON_CHARS);

    let stdout_only = process::Output {
        code: 1,
        stdout: "Error: Cannot find module 'test-fixture'\n".into(),
        stderr: "test failed\n".into(),
        ..Default::default()
    };
    assert!(detect_launch_failure(&stdout_only, Duration::from_secs(1), true).is_none());

    let app_enoent = process::Output {
        code: 1,
        stderr: "Error: ENOENT: no such file or directory, open 'fixture.txt'\n".into(),
        ..Default::default()
    };
    assert!(detect_launch_failure(&app_enoent, Duration::from_secs(1), true).is_none());

    let spawn_enoent = process::Output {
        code: 1,
        stderr: "Error: spawn /Users/example/bin/codex ENOENT\n".into(),
        ..Default::default()
    };
    let spawn_reason = detect_launch_failure(&spawn_enoent, Duration::from_secs(1), true).unwrap();
    assert!(spawn_reason.contains("<path>"), "{spawn_reason}");
    assert!(!spawn_reason.contains("/Users/example"), "{spawn_reason}");

    let rate_limited = process::Output {
        code: 1,
        stderr: "429 Too Many Requests\nnode:internal SyntaxError: bad json\n".into(),
        ..Default::default()
    };
    assert!(detect_launch_failure(&rate_limited, Duration::from_secs(1), true).is_none());

    let auth_err = process::Output {
        code: 1,
        stderr: "Unauthorized: please login again\ncommand not found\n".into(),
        ..Default::default()
    };
    assert!(detect_launch_failure(&auth_err, Duration::from_secs(1), true).is_none());

    assert!(detect_launch_failure(&broken, Duration::from_secs(15), true).is_none());
    assert!(detect_launch_failure(&broken, Duration::from_secs(1), false).is_none());
    let ok = process::Output {
        code: 0,
        stderr: broken.stderr.clone(),
        ..Default::default()
    };
    assert!(detect_launch_failure(&ok, Duration::from_secs(1), true).is_none());
}

#[test]
fn sanitize_reason_strips_terminal_sequences_before_redacting_paths() {
    for raw in [
        "\x1b]0;title\x07/Users/example/secret",
        "\x1b]0;title\x1b\\/Users/example/secret",
        "\u{9b}31m/Users/example/secret",
        "\x1b[31m/Users/example/secret",
        "\u{9d}0;title\x07/Users/example/secret",
        "\x1b]0;title\u{9c}/Users/example/secret",
        "\x1b[>4;2m/Users/example/secret",
        "\u{9b}38:2:1:2:3m/Users/example/secret",
        "\x1bPfoo\x1b\\/Users/example/secret",
        "\u{9f}foo\u{9c}/Users/example/secret",
        "\x1b(B/Users/example/secret",
        "\x1b7/Users/example/secret",
        "\x1bM/Users/example/secret",
        "\x1b]0;a\x1b]1;b\x07c\x07/Users/example/secret",
    ] {
        assert_eq!(sanitize_reason(raw), "<path>");
    }
    for raw in [
        "\x1b]0;a\x1b]1;b\x07/Users/example/secret",
        "\x1b]0;unterminated/Users/example/secret",
    ] {
        let out = sanitize_reason(raw);
        assert!(!out.contains("/Users/example"), "{out}");
        assert!(!out.contains("secret"), "{out}");
    }
    for prefix in ["err={", "err,", "err;", "err<"] {
        let reason = sanitize_reason(&format!("{prefix}/Users/example/secret}}"));
        assert_eq!(reason, format!("{prefix}<path>"));
    }
    for prefix in ["err]", "err}", "err>", "err|", "err\\", "err~"] {
        let reason = sanitize_reason(&format!("{prefix}/Users/example/secret"));
        assert_eq!(reason, format!("{prefix}<path>"));
    }
}

#[test]
fn sanitize_reason_preserves_path_boundaries_after_terminal_sequences() {
    for raw in [
        "err\x1b%G/Users/example/secret",
        "err\x1b#8/Users/example/secret",
        "err\x1b$B/Users/example/secret",
        "err\x1b$(B/Users/example/secret",
        "err\x1b F/Users/example/secret",
        "err\x1b!p/Users/example/secret",
        "err\x1b]0;x\x07/Users/example/secret",
        "err\x1b[31m/Users/example/secret",
        "err\x1b[31m\u{200b}/Users/example/secret",
        "err\x1b[31m\x07/Users/example/secret",
        "err\x1b[31m\x00/Users/example/secret",
        "err\x1b[31m/Users/\x1b[0mexample/secret",
        "err\x1b[31mC:\\Users\\example\\secret",
        "err \x1b[31m /Users/example/secret",
    ] {
        assert_eq!(sanitize_reason(raw), "err <path>", "{raw:?}");
    }
}

#[test]
fn sanitize_reason_ignores_controls_and_format_chars_inside_terminal_sequences() {
    for raw in [
        "err\x1b\x00[31m/Users/example/secret",
        "err\x1b[\x0031m/Users/example/secret",
        "err\x1b[3\x001m/Users/example/secret",
        "err\x1b[\x7f31m/Users/example/secret",
        "err\x1b(\x00B/Users/example/secret",
        "err\u{9b}\x0031m/Users/example/secret",
        "err\x1b[3\u{200b}1m/Users/example/secret",
    ] {
        assert_eq!(sanitize_reason(raw), "err <path>", "{raw:?}");
    }
    assert_eq!(
        sanitize_reason_with_secrets(
            "abcd1234\x1b[3\x001m/efgh5678",
            vec!["abcd1234/efgh5678".into()]
        ),
        "[REDACTED]"
    );
    assert_eq!(
        sanitize_reason(concat!("sk-", "ant-\x1b[3\x001mapi03-abcdefgh123456")),
        "[REDACTED]"
    );
}

#[test]
fn sanitize_reason_rejoins_paths_and_secrets_split_by_terminal_sequences() {
    for raw in [
        "/Users/\x1b[31mexample/secret",
        "/Users/example\x1b[0m/secret",
    ] {
        assert_eq!(sanitize_reason(raw), "<path>", "{raw:?}");
    }
    assert_eq!(
        sanitize_reason("key=sk-\x1b[31mant-api03-abcdefgh123456"),
        "key=[REDACTED]"
    );
}

#[test]
fn sanitize_reason_masks_env_secrets_before_rejoining_path_boundaries() {
    for (secret, raw) in [
        (
            "postgres://user:pass@host/db",
            "postgres://user:pass@host\x1b[31m/db",
        ),
        ("abcd1234/efgh5678", "abcd1234\x1b[31m/efgh5678"),
        (
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "wJalrXUtnFEMI\x1b[31m/K7MDENG/bPxRfiCYEXAMPLEKEY",
        ),
        ("abcC:\\def\\ghi", "abc\x1b[31mC:\\def\\ghi"),
        ("abcd1234/efgh5678", "abcd1234\x1f/efgh5678"),
    ] {
        assert_eq!(
            sanitize_reason_with_secrets(raw, vec![secret.into()]),
            "[REDACTED]",
            "{raw:?}"
        );
    }
}

#[test]
fn sanitize_reason_merges_overlapping_and_adjacent_utf8_matches() {
    let secrets = ["가나다", "나다라", "마바", "마바", ""].map(String::from);
    assert_eq!(
        sanitize_reason_with_secrets("앞\t가\x1b[31m나다라마바\n뒤", secrets.into()),
        "앞 [REDACTED] 뒤"
    );
}

#[test]
fn sanitize_reason_preserves_utf8_around_separate_matches() {
    let raw = "앞🔑비\x1b[31m밀🔒중간🙂비밀🔒끝🚀";
    assert_eq!(
        sanitize_reason_with_secrets(raw, vec!["비밀🔒".into()]),
        "앞🔑[REDACTED]중간🙂[REDACTED]끝🚀"
    );
}

#[test]
fn sanitize_reason_masks_both_glued_paths_and_split_tokens() {
    assert_eq!(
        sanitize_reason("err\x1b[0m/Users/example/secret=sk-\x1b[31mant-api03-abcdefgh123456"),
        "err <path>=[REDACTED]"
    );
    assert_eq!(
        sanitize_reason("sk-\x1b[31mant-api03-abcdefgh123456\x1b[0m/Users/example/secret"),
        "[REDACTED] <path>"
    );
}

#[test]
fn sanitize_reason_strips_unix_and_windows_paths_and_secrets() {
    let unix = sanitize_reason(concat!(
        "dyld: Library not loaded: '/opt/homebrew/lib/foo.dylib' token sk-",
        "ant-api03-abcdefgh123456"
    ));
    assert!(!unix.contains("/opt/homebrew"), "{unix}");
    assert!(unix.contains("<path>"), "{unix}");
    assert!(!unix.contains(concat!("sk-", "ant-")), "{unix}");
    assert!(unix.contains("[REDACTED]"), "{unix}");

    let win = sanitize_reason(r"failed launching C:\Users\example\bin\codex.exe");
    assert!(!win.contains(r"C:\Users\example"), "{win}");
    assert!(win.contains("<path>"), "{win}");

    let pkg = sanitize_reason("Missing optional dependency @openai/codex-darwin-arm64");
    assert!(pkg.contains("@openai/codex-darwin-arm64"), "{pkg}");

    assert_eq!(
        display_command_name("/Users/example/private/bin/codex"),
        "codex"
    );
    assert_eq!(
        display_command_name(r"C:\Users\example\bin\codex.exe"),
        "codex.exe"
    );
}

#[test]
fn health_store_prunes_expired_unhealthy_and_stale_stamps() {
    let dir = TempDir::new();
    EngineHealthStore::record_unhealthy(&dir.0, "codex", 300, "ENOENT missing", 1000).unwrap();
    EngineHealthStore::record_verified(
        &dir.0,
        "claude",
        BinaryStamp {
            path_hash: "abc".into(),
            mtime_sec: 10,
            size: 20,
            checked_at: 1000,
        },
        1000,
    )
    .unwrap();
    let active = EngineHealthStore::load(&dir.0, 1100).unwrap();
    assert!(active.is_unhealthy("codex", 1100).is_some());
    assert!(active.verified_binaries.contains_key("claude"));

    let expired = EngineHealthStore::load(&dir.0, 1700).unwrap();
    assert!(expired.unhealthy.is_empty());
    assert!(expired.verified_binaries.is_empty());
}

#[test]
fn turn0_snapshot_caps_lines_excludes_secrets_and_detects_hints() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    fs::write(tmp.0.join("Cargo.toml"), "[package]\n").unwrap();
    fs::write(tmp.0.join("check"), "#!/bin/sh\n").unwrap();
    for secret in [
        ".env",
        ".env.local",
        "auth.json",
        "private.key",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "credentials.json",
        ".npmrc",
        ".netrc",
        "cert.p12",
        "vault.pfx",
        "keys.kdbx",
        "passwords.txt",
    ] {
        fs::write(tmp.0.join(secret), "secret\n").unwrap();
    }
    fs::create_dir_all(tmp.0.join(".aws")).unwrap();
    fs::write(tmp.0.join(".aws/credentials"), "secret\n").unwrap();
    fs::create_dir_all(tmp.0.join(".ssh")).unwrap();
    fs::write(tmp.0.join(".ssh/config"), "host\n").unwrap();
    fs::create_dir_all(tmp.0.join("secret_dir")).unwrap();
    fs::write(tmp.0.join("secret_dir/data.txt"), "hi\n").unwrap();
    fs::create_dir_all(tmp.0.join("src")).unwrap();
    for i in 0..25 {
        fs::write(tmp.0.join(format!("src/file_{i:02}.rs")), "// ok\n").unwrap();
    }
    let protected = [ProtectedPathConfig {
        path: "secret_dir".into(),
        allow_exceptions: vec![],
    }];
    let snap = build_turn0_snapshot(&tmp.0, Some(&tmp.0), &protected, 12);
    assert!(snap.lines().count() <= 12, "{snap}");
    assert!(snap.contains("[CHAIN-HOME TURN-0 SNAPSHOT]"));
    assert!(snap.contains("./check"));
    assert!(snap.contains("cargo test"));
    for forbidden in [
        ".env",
        "auth.json",
        "private.key",
        "id_rsa",
        "id_ed25519",
        "credentials.json",
        ".npmrc",
        ".netrc",
        "cert.p12",
        "vault.pfx",
        "keys.kdbx",
        ".aws",
        ".ssh",
        "passwords.txt",
        "secret_dir",
        "/Users/",
    ] {
        assert!(!snap.contains(forbidden), "leaked {forbidden} in:\n{snap}");
    }
}

#[cfg(unix)]
#[test]
fn turn0_snapshot_sanitizes_control_chars_and_blocks_secret_symlinks() {
    use std::os::unix::fs::symlink;
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    let external = TempDir::new();
    let secret_target = external.0.join("passwords.txt");
    fs::write(&secret_target, "pw\n").unwrap();
    symlink(&secret_target, tmp.0.join("innocent_link.txt")).unwrap();
    let prot_target = external.0.join("vault.txt");
    fs::write(&prot_target, "vault\n").unwrap();
    symlink(&prot_target, tmp.0.join("protected_link.txt")).unwrap();
    fs::write(tmp.0.join("line1\nINJECTED\t\x1b[31mred\x1b[0m.txt"), "x\n").unwrap();

    let protected = [ProtectedPathConfig {
        path: prot_target.to_string_lossy().into_owned(),
        allow_exceptions: vec![],
    }];
    let snap = build_turn0_snapshot(&tmp.0, Some(&tmp.0), &protected, 15);
    assert!(snap.lines().count() <= 15, "{snap}");
    assert!(!snap.contains("innocent_link.txt"), "{snap}");
    assert!(!snap.contains("protected_link.txt"), "{snap}");
    assert!(!snap.contains("\x1b["), "{snap}");
    assert!(!snap.lines().any(|l| l.trim() == "INJECTED"), "{snap}");
}

#[test]
fn no_change_hint_triggers_only_on_clean_write_runs_and_ignores_failures() {
    use crate::ledger::{append_event, LedgerEvent, WorkerRunSummary};

    assert!(should_emit_write_no_change_hint(
        "write",
        "NO_CHANGES_DETECTED",
        Some(0),
        false
    ));
    assert!(!should_emit_write_no_change_hint(
        "write",
        "NO_CHANGES_DETECTED",
        Some(1),
        false
    ));
    assert!(!should_emit_write_no_change_hint(
        "write",
        "NO_CHANGES_DETECTED",
        Some(124),
        false
    ));
    assert!(!should_emit_write_no_change_hint(
        "write",
        "NO_CHANGES_DETECTED",
        None,
        false
    ));
    assert!(!should_emit_write_no_change_hint(
        "write",
        "NO_CHANGES_DETECTED",
        Some(0),
        true
    ));
    assert!(!should_emit_write_no_change_hint(
        "readonly",
        "NO_CHANGES_DETECTED",
        Some(0),
        false
    ));

    let run_hint = format_write_no_change_hint("codex", 0);
    assert!(run_hint.starts_with("[ORCH-NO-CHANGE-HINT]"));
    assert!(run_hint.contains("engine=codex"));
    assert!(run_hint.contains("NO_CHANGES_DETECTED"));

    let tmp = TempDir::new();
    let state = tmp.0.join("state");
    let repo = tmp.0.join("target-repo");
    let other_repo = tmp.0.join("other-repo");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&other_repo).unwrap();

    let push = |engine: &str,
                mode: &str,
                dir: &Path,
                verdict: &str,
                exit_code: Option<i32>,
                stalled: bool| {
        append_event(
            &state,
            &LedgerEvent {
                event: "worker_run".into(),
                worker: WorkerRunSummary {
                    engine: engine.into(),
                    mode: mode.into(),
                    workdir: dir.to_string_lossy().into_owned(),
                    change_verdict: verdict.into(),
                    exit_code,
                    stalled,
                    timestamp: 1_700_000_000,
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();
    };

    // Crashed / timed-out / launch-failed / stalled write runs must NOT trigger hints.
    for (code, stalled) in [
        (Some(1), false),
        (Some(124), false),
        (Some(127), false),
        (None, false),
        (Some(0), true),
    ] {
        push(
            "broken",
            "write",
            &other_repo,
            "NO_CHANGES_DETECTED",
            code,
            stalled,
        );
    }

    // 3 clean write runs (100% no-change) for "few" -> below 4-run threshold.
    for _ in 0..3 {
        push(
            "few",
            "write",
            &other_repo,
            "NO_CHANGES_DETECTED",
            Some(0),
            false,
        );
    }
    // Readonly no-change runs must not count toward write runs.
    for _ in 0..5 {
        push(
            "few",
            "readonly",
            &repo,
            "NO_CHANGES_DETECTED",
            Some(0),
            false,
        );
    }
    // 5 clean write runs with 2 no-change (40%) for "healthy" -> below 50% threshold.
    for v in [
        "NO_CHANGES_DETECTED",
        "NO_CHANGES_DETECTED",
        "CHANGES_DETECTED",
        "CHANGES_DETECTED",
        "CHANGES_DETECTED",
    ] {
        push("healthy", "write", &other_repo, v, Some(0), false);
    }
    // 4 clean write runs with 2 no-change (50%) for "flaky" in target repo -> triggers engine & workdir.
    for v in [
        "NO_CHANGES_DETECTED",
        "NO_CHANGES_DETECTED",
        "CHANGES_DETECTED",
        "CHANGES_DETECTED",
    ] {
        push("flaky", "write", &repo, v, Some(0), false);
    }

    let engines = vec![
        "broken".into(),
        "few".into(),
        "healthy".into(),
        "flaky".into(),
    ];
    let hints = collect_no_change_hints(&state, &repo, &engines);
    assert_eq!(hints.len(), 2, "{hints:?}");
    assert_eq!(hints[0].scope, "engine");
    assert_eq!(hints[0].target, "flaky");
    assert_eq!((hints[0].no_change_runs, hints[0].total_write_runs), (2, 4));
    assert!(hints[0].format_line().starts_with("[ORCH-NO-CHANGE-HINT]"));
    assert_eq!(hints[1].scope, "workdir");
    assert_eq!(hints[1].target, "target-repo");
    assert_eq!((hints[1].no_change_runs, hints[1].total_write_runs), (2, 4));
    assert!(hints[1].format_line().starts_with("[ORCH-NO-CHANGE-HINT]"));
}

#[test]
fn untrusted_preflight_gate_fails_closed_when_sandbox_unavailable() {
    let tmp = TempDir::new();
    let caps = crate::policy::resolve_capabilities(
        &crate::policy::PolicyConfig::default(),
        Some("fast"),
        "readonly",
        true,
    );
    let spec = crate::sandbox::SandboxSpec {
        workdir: tmp.0.clone(),
        allowed_paths: vec![],
        protected_paths: vec![],
        deny_write_paths: vec![],
        deny_read_paths: vec![],
        home_read_allows: vec![],
        allow_read_files: vec![],
        deny_ipc_dirs: vec![],
        deny_loopback: true,
        receipt_key_path: tmp.0.join("receipt.key"),
        capabilities: caps,
        temp_dir: None,
        ephemeral_codex_home: false,
        workspace_root: None,
        codex_staging_root: None,
    };
    for mode in [
        crate::policy::SandboxMode::Off,
        crate::policy::SandboxMode::Auto,
        crate::policy::SandboxMode::Enforce,
    ] {
        assert!(
            preflight_sandbox_gate(Some((&spec, mode)), false).is_err(),
            "untrusted preflight must fail closed without sandbox in mode {mode:?}"
        );
        assert!(preflight_sandbox_gate(Some((&spec, mode)), true).is_ok());
    }
    let missing = EngineConfig {
        command: tmp
            .0
            .join("missing-private-engine")
            .to_string_lossy()
            .into_owned(),
        ..Default::default()
    };
    let reason = probe_engine_binary(
        &tmp.0,
        "missing",
        &missing,
        &tmp.0,
        Duration::from_secs(1),
        60,
        Some((&spec, crate::policy::SandboxMode::Auto)),
    )
    .unwrap_err();
    assert_eq!(reason, "untrusted_preflight_failure");
    assert!(!tmp.0.join("engine-health.json").exists());
}

#[cfg(unix)]
#[test]
fn untrusted_preflight_probe_runs_inside_sandbox_and_blocks_writes() {
    use std::os::unix::fs::PermissionsExt;

    if !crate::sandbox::detect_sandbox_support().is_supported() {
        return;
    }
    let tmp = TempDir::new();
    let work = tmp.0.join("work");
    let state = tmp.0.join("state");
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&state).unwrap();
    let probe_escape = tmp.0.join("preflight-escape.txt");
    let probe_inside = work.join("preflight-inside.txt");
    let stub = work.join("stub-probe.sh");
    fs::write(
        &stub,
        "#!/bin/sh\nprintf 'escape' > ../preflight-escape.txt 2>/dev/null\nprintf 'inside' > preflight-inside.txt 2>/dev/null\necho 'stub 1.0'\n",
    )
    .unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();

    let caps = crate::policy::resolve_capabilities(
        &crate::policy::PolicyConfig::default(),
        Some("fast"),
        "readonly",
        true,
    );
    let spec = crate::sandbox::SandboxSpec {
        workdir: work.clone(),
        allowed_paths: vec![],
        protected_paths: vec![],
        deny_write_paths: vec![state.clone()],
        deny_read_paths: vec![],
        home_read_allows: vec![],
        allow_read_files: vec![],
        deny_ipc_dirs: vec![],
        deny_loopback: true,
        receipt_key_path: state.join("receipt.key"),
        capabilities: caps,
        temp_dir: None,
        ephemeral_codex_home: false,
        workspace_root: None,
        codex_staging_root: None,
    };
    let engine = EngineConfig {
        kind: "cli".into(),
        command: stub.to_string_lossy().into_owned(),
        ..Default::default()
    };
    // Even if SandboxMode::Off is passed, untrusted forces sandbox enforcement for preflight.
    let res = probe_engine_binary(
        &state,
        "stub",
        &engine,
        &work,
        Duration::from_secs(5),
        60,
        Some((&spec, crate::policy::SandboxMode::Off)),
    );
    assert!(res.is_ok(), "sandboxed --version should succeed: {res:?}");
    assert!(!probe_escape.exists(), "preflight probe escaped workdir");
    assert!(
        !probe_inside.exists(),
        "untrusted preflight probe wrote inside workdir despite fs_write=false"
    );
}
