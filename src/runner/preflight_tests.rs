use super::*;
use crate::config::ProtectedPathConfig;
use crate::runner::redact::{sanitize_reason_with_secrets, MAX_REASON_CHARS};
use crate::test_support::TempDir;

#[test]
fn detect_launch_failure_matches_stderr_only_and_respects_guards() {
    let missing =
        "Error: Missing optional dependency @openai/codex-darwin-arm64. Reinstall codex.\n";
    let file = "Error: ENOENT: no such file or directory, open 'fixture.txt'\n";
    let spawn = "Error: spawn /Users/example/bin/codex ENOENT\n";
    let limit = "429 Too Many Requests\nnode:internal SyntaxError: bad json\n";
    let auth = "Unauthorized: please login again\ncommand not found\n";
    for (stderr, code, seconds, clean, expected) in [
        (missing, 1, 1, true, Some("Missing optional dependency")),
        (missing, 0, 1, true, None),
        (missing, 1, 15, true, None),
        (missing, 1, 1, false, None),
        ("test failed\n", 1, 1, true, None),
        (file, 1, 1, true, None),
        (spawn, 1, 1, true, Some("<path>")),
        (limit, 1, 1, true, None),
        (auth, 1, 1, true, None),
    ] {
        let mut out = process::Output {
            code,
            stderr: stderr.into(),
            ..Default::default()
        };
        if stderr == "test failed\n" {
            out.stdout = "Error: Cannot find module 'test-fixture'\n".into();
        }
        let reason = detect_launch_failure(&out, Duration::from_secs(seconds), clean);
        assert_eq!(reason.is_some(), expected.is_some(), "{stderr}");
        if let Some(reason) = reason {
            assert!(reason.contains(expected.unwrap()));
            assert!(
                reason.chars().count() <= MAX_REASON_CHARS && !reason.contains("/Users/example")
            );
        }
    }
}

#[test]
fn sanitize_reason_strips_terminal_sequences_before_redacting_paths() {
    for escape in [
        "\x1b]0;title\x07",
        "\x1b]0;title\x1b\\",
        "\u{9b}31m",
        "\x1b[31m",
        "\u{9d}0;title\x07",
        "\x1b]0;title\u{9c}",
        "\x1b[>4;2m",
        "\u{9b}38:2:1:2:3m",
        "\x1bPfoo\x1b\\",
        "\u{9f}foo\u{9c}",
        "\x1b(B",
        "\x1b7",
        "\x1bM",
        "\x1b]0;a\x1b]1;b\x07c\x07",
    ] {
        let raw = format!("{escape}/Users/example/secret");
        assert_eq!(sanitize_reason(&raw), "<path>", "{escape:?}");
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
    for seq in [
        "\x1b%G",
        "\x1b#8",
        "\x1b$B",
        "\x1b$(B",
        "\x1b F",
        "\x1b!p",
        "\x1b]0;x\x07",
        "\x1b[31m",
        "\x1b[31m\u{200b}",
        "\x1b[31m\x07",
        "\x1b[31m\x00",
        " \x1b[31m ",
        "\x1b\x00[31m",
        "\x1b[\x0031m",
        "\x1b[3\x001m",
        "\x1b[\x7f31m",
        "\x1b(\x00B",
        "\u{9b}\x0031m",
        "\x1b[3\u{200b}1m",
    ] {
        for path in [
            "/Users/example/secret",
            "/Users/\x1b[0mexample/secret",
            r"C:\Users\example\secret",
        ] {
            let raw = format!("err{seq}{path}");
            assert_eq!(sanitize_reason(&raw), "err <path>", "{raw:?}");
        }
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
    let secrets = ".env .env.local auth.json private.key id_rsa id_ed25519 id_ecdsa id_dsa \
                   credentials.json .npmrc .netrc cert.p12 vault.pfx keys.kdbx passwords.txt";
    for secret in secrets.split_whitespace() {
        fs::write(tmp.0.join(secret), "secret\n").unwrap();
    }
    for file in [".aws/credentials", ".ssh/config", "secret_dir/data.txt"] {
        crate::fs_util::atomic_write_bytes(&tmp.0.join(file), b"secret\n", None).unwrap();
    }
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
    let paths = [".aws", ".ssh", "secret_dir", "/Users/"];
    for forbidden in secrets.split_whitespace().chain(paths) {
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

    let no = "NO_CHANGES_DETECTED";
    for (mode, code, stalled, emit) in [
        ("write", Some(0), false, true),
        ("write", Some(1), false, false),
        ("write", Some(124), false, false),
        ("write", None, false, false),
        ("write", Some(0), true, false),
        ("readonly", Some(0), false, false),
    ] {
        assert_eq!(
            should_emit_write_no_change_hint(mode, no, code, stalled),
            emit
        );
    }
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
        push("broken", "write", &other_repo, no, code, stalled);
    }
    for (name, mode, path, total, unchanged) in [
        ("few", "write", &other_repo, 3, 3),
        ("few", "readonly", &repo, 5, 5),
        ("healthy", "write", &other_repo, 5, 2),
        ("flaky", "write", &repo, 4, 2),
    ] {
        for i in 0..total {
            let verdict = if i < unchanged {
                no
            } else {
                "CHANGES_DETECTED"
            };
            push(name, mode, path, verdict, Some(0), false);
        }
    }
    let engines = ["broken", "few", "healthy", "flaky"].map(String::from);
    let hints = collect_no_change_hints(&state, &repo, &engines);
    assert_eq!(hints.len(), 2);
    for (hint, (scope, target)) in hints
        .iter()
        .zip([("engine", "flaky"), ("workdir", "target-repo")])
    {
        assert_eq!(hint.scope, scope);
        assert_eq!(hint.target, target);
        assert_eq!((hint.no_change_runs, hint.total_write_runs), (2, 4));
        assert!(hint.format_line().starts_with("[ORCH-NO-CHANGE-HINT]"));
    }
}

fn untrusted(work: &Path, state: &Path) -> crate::sandbox::SandboxSpec {
    let caps =
        crate::policy::resolve_capabilities(&Default::default(), Some("fast"), "readonly", true);
    let mut spec = crate::runner::tx_flow::base_spec(work, None, state, state, caps);
    spec.receipt_key_path = state.join("receipt.key");
    spec
}
#[test]
fn untrusted_preflight_gate_fails_closed_when_sandbox_unavailable() {
    let tmp = TempDir::new();
    let spec = untrusted(&tmp.0, &tmp.0);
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

    let spec = untrusted(&work, &state);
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
