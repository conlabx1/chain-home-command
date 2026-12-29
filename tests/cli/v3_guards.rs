use super::*;

fn git_commit_all(f: &Sandbox, msg: &str) {
    stdout(&f.isolated("git").args(["add", "-A"]).output().unwrap(), 0);
    stdout(
        &f.isolated("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "-qm",
                msg,
            ])
            .output()
            .unwrap(),
        0,
    );
}

#[test]
fn pipeline_check_catches_porcelain_rename_unsigned_attestation_and_json_verify() {
    let f = Sandbox::new();
    fs::create_dir_all(f.repo().join("src/auth")).unwrap();
    fs::write(f.repo().join("src/auth/login.rs"), "pub fn ok() {}\n").unwrap();
    git_commit_all(&f, "init auth");
    // Rename auth/login.rs -> src/moved.rs (old path must still trigger auth human gate).
    stdout(
        &f.isolated("git")
            .args(["mv", "src/auth/login.rs", "src/moved.rs"])
            .output()
            .unwrap(),
        0,
    );
    let gated = f.run(&[
        "pipeline",
        "check",
        "--workdir",
        ".",
        "--impl-pool",
        "openai",
        "--audit-pool",
        "agy-gemini",
        "--json",
    ]);
    assert_eq!(gated.status.code(), Some(1));
    let body: Value = serde_json::from_slice(&gated.stdout).unwrap();
    assert_eq!(body["stage"], "human_gate_wait");
    assert!(body["missingHumanGates"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g == "auth"));

    // Unsigned attestation must be rejected when --require-attestation is passed.
    let state_att = f.0.join("state/attestations");
    fs::create_dir_all(&state_att).unwrap();
    let fp = chain_home_command::runner::attestation::capture_tree_fingerprint(&f.repo()).unwrap();
    let repo_h = chain_home_command::runner::attestation::repo_hash(&f.repo());
    let unsigned = json!({
        "runId": "ORCH-1",
        "timestamp": 1700000000,
        "repoHash": repo_h,
        "source": "trusted_verify_cmd",
        "official": true,
        "valid": true,
        "dirtyDuringVerify": false,
        "executionMode": "in_place",
        "treeHash": fp.tree_hash,
        "excludeHash": fp.exclude_hash,
        "cmdHash": "0".repeat(64),
        "exitCode": 0,
        "timedOut": false,
        "testFilesChanged": false
    });
    fs::write(
        state_att.join(format!("{repo_h}.json")),
        serde_json::to_string(&unsigned).unwrap(),
    )
    .unwrap();
    let att_fail = f.run(&[
        "pipeline",
        "check",
        "--workdir",
        ".",
        "--impl-pool",
        "openai",
        "--audit-pool",
        "agy-gemini",
        "--approve-gate",
        "auth",
        "--require-attestation",
        "--json",
    ]);
    assert_eq!(att_fail.status.code(), Some(1));
    let att_body: Value = serde_json::from_slice(&att_fail.stdout).unwrap();
    assert_eq!(att_body["stage"], "deterministic_gate");

    // --require-verify --json must keep stdout strictly valid JSON (no verify banner pollution).
    let ver_res = f.run(&[
        "pipeline",
        "check",
        "--workdir",
        ".",
        "--impl-pool",
        "openai",
        "--audit-pool",
        "agy-gemini",
        "--approve-gate",
        "auth",
        "--require-verify",
        "--json",
    ]);
    assert_eq!(ver_res.status.code(), Some(0));
    let ver_body: Value = serde_json::from_slice(&ver_res.stdout).unwrap();
    assert_eq!(ver_body["stage"], "signed_merge_ready");
}

#[cfg(target_os = "macos")]
fn sandbox_transaction_fixture() -> Sandbox {
    use std::os::unix::fs::PermissionsExt;
    let f = Sandbox::new();
    let bin = f.0.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let write_script = |name: &str, body: &str| {
        let p = bin.join(name);
        fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    };
    fs::create_dir_all(f.repo().join("src")).unwrap();
    fs::write(f.repo().join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
    git_commit_all(&f, "init");

    let stub_clean = write_script(
        "stub-clean",
        r#"printf 'pub fn v() -> i32 { 2 }\n' > src/lib.rs"#,
    );
    let stub_bad_git = write_script("stub-bad-git", r#"echo '[core]' >> .git/config || exit 9"#);
    let cfg = format!(
        r#"[engines.clean]
kind = "cli"
tier = "fast"
command = "{}"
args = []

[engines.badgit]
kind = "cli"
tier = "fast"
command = "{}"
args = []
"#,
        stub_clean.display(),
        stub_bad_git.display()
    );
    fs::write(f.0.join("settings/config.toml"), cfg).unwrap();
    f
}

#[cfg(target_os = "macos")]
#[test]
fn run_sandbox_and_tx_block_git_write_persist_receipt_and_preserve_attestation() {
    let f = sandbox_transaction_fixture();

    // 1. Clean sandboxed tx commits and persists a signed receipt verifiable by CLI.
    let ok = f.run(&[
        "run",
        "--engine",
        "clean",
        "--mode",
        "write",
        "--workdir",
        ".",
        "--prompt",
        "update",
        "--sandbox",
        "enforce",
        "--tx",
        "enforce",
    ]);
    assert_eq!(
        ok.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let err = String::from_utf8_lossy(&ok.stderr);
    assert!(err.contains("[ORCH-TX] status=COMMITTED"), "{err}");
    let receipt_path: PathBuf = err
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("receipt="))
        .map(PathBuf::from)
        .expect("missing receipt= path in stderr");
    assert!(receipt_path.is_file());
    let verified = f.run(&[
        "receipt",
        "verify",
        &receipt_path.to_string_lossy(),
        "--key",
        &f.0.join("settings/receipt.key").to_string_lossy(),
    ]);
    assert_eq!(verified.status.code(), Some(0));

    // 2. Worker attempting .git/config write is blocked by Seatbelt inside tx,
    //    and a pre-existing signed live attestation survives TX_ROLLED_BACK untouched.
    let prior_lib = fs::read_to_string(f.repo().join("src/lib.rs")).unwrap();
    let repo_h = chain_home_command::runner::attestation::repo_hash(&f.repo());
    let fp = chain_home_command::runner::attestation::capture_tree_fingerprint(&f.repo()).unwrap();
    let att_path =
        f.0.join("state/attestations")
            .join(format!("{repo_h}.json"));
    let seeded_att = chain_home_command::runner::attestation::VerificationAttestation {
        run_id: "ORCH-SEED".into(),
        timestamp: 1_700_000_000,
        repo_hash: repo_h,
        source: chain_home_command::runner::attestation::GateSource::TrustedVerifyCmd,
        official: true,
        valid: true,
        dirty_during_verify: false,
        execution_mode: chain_home_command::runner::attestation::VerifyExecutionMode::InPlace,
        tree_hash: fp.tree_hash,
        exclude_hash: fp.exclude_hash,
        cmd_hash: "0".repeat(64),
        exit_code: 0,
        timed_out: false,
        test_files_changed: false,
        receipt_sig: None,
        receipt_key_id: None,
    };
    chain_home_command::runner::attestation::save_signed_attestation(
        &f.0.join("state"),
        &f.0.join("settings/receipt.key"),
        &seeded_att,
    )
    .unwrap();
    let prior_att_bytes = fs::read(&att_path).unwrap();

    let blocked = f.run(&[
        "run",
        "--engine",
        "badgit",
        "--mode",
        "write",
        "--workdir",
        ".",
        "--prompt",
        "tamper git",
        "--sandbox",
        "enforce",
        "--tx",
        "enforce",
    ]);
    assert_ne!(blocked.status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(f.repo().join("src/lib.rs")).unwrap(),
        prior_lib
    );
    assert_eq!(fs::read(&att_path).unwrap(), prior_att_bytes);
}

#[test]
fn garden_cli_runs_read_only_and_flags_implicit_state_machine() {
    let f = Sandbox::new();
    fs::create_dir_all(f.repo().join("src")).unwrap();
    fs::write(
        f.repo().join("src/state.rs"),
        "pub struct Flow {\n\
         started: bool,\n\
         paused: bool,\n\
         failed: bool,\n\
         done: bool,\n\
         }\n",
    )
    .unwrap();
    git_commit_all(&f, "seed implicit state machine");

    let out = f.run(&["garden", ".", "--days", "7", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["reportOnly"], true);
    assert_eq!(body["claudeHistoryExcluded"], true);
    assert_eq!(body["summary"]["implicitStateMachines"], 1);
    assert_eq!(body["bugCheck"]["reportOnly"], true);
    assert_eq!(body["summary"]["bugFindings"], 0);
    assert!(f.repo().join("src/state.rs").exists());
}

#[test]
fn bug_check_cli_reports_and_enforces_fail_on_severities() {
    let f = Sandbox::new();
    fs::create_dir_all(f.repo().join("src")).unwrap();
    fs::write(
        f.repo().join("src/clean.rs"),
        "pub fn safe(x: Option<i32>) -> i32 {\n    x.unwrap_or(0)\n}\n",
    )
    .unwrap();
    git_commit_all(&f, "chore: seed clean file");

    let clean = f.run(&["bug-check", ".", "--full", "--fail-on", "p2", "--json"]);
    assert_eq!(clean.status.code(), Some(0));
    let clean_body: Value = serde_json::from_slice(&clean.stdout).unwrap();
    assert_eq!(clean_body["reportOnly"], true);
    assert_eq!(clean_body["summary"]["totalFindings"], 0);

    fs::write(
        f.repo().join("src/p1_only.rs"),
        "pub fn risky(x: Option<i32>) -> i32 {\n    x.unwrap()\n}\n",
    )
    .unwrap();
    let p1_default = f.run(&["bug-check", ".", "--full", "--json"]);
    assert_eq!(p1_default.status.code(), Some(0));
    let p1_body: Value = serde_json::from_slice(&p1_default.stdout).unwrap();
    assert_eq!(p1_body["summary"]["p0"], 0);
    assert!(p1_body["summary"]["p1"].as_u64().unwrap() >= 1);

    let p1_fail_p0 = f.run(&["bug-check", ".", "--full", "--fail-on", "p0"]);
    assert_eq!(p1_fail_p0.status.code(), Some(0));
    let p1_fail_p1 = f.run(&["bug-check", ".", "--full", "--fail-on", "p1"]);
    assert_eq!(p1_fail_p1.status.code(), Some(1));

    fs::write(
        f.repo().join("src/p0_bad.rs"),
        "pub fn bad(b: Vec<u8>) -> String {\n    // SAFETY: test fixture\n    unsafe { String::from_utf8_unchecked(b) }\n}\n",
    )
    .unwrap();
    let p0_fail = f.run(&["bug-check", ".", "--full", "--fail-on", "p0", "--json"]);
    assert_eq!(p0_fail.status.code(), Some(1));
    let p0_body: Value = serde_json::from_slice(&p0_fail.stdout).unwrap();
    assert!(p0_body["summary"]["p0"].as_u64().unwrap() >= 1);
    assert!(f.repo().join("src/p0_bad.rs").exists());
}

fn protected_shell_decision(f: &Sandbox, script: &str) -> Value {
    let payload = json!({
        "cwd": f.repo(), "session_id": "guard", "tool_name": "Bash",
        "tool_input": {"command": script}
    });
    hook(f.command(), "PreToolUse", &payload)["hookSpecificOutput"]["permissionDecision"].clone()
}

#[test]
fn pre_tool_use_denies_function_and_for_loop_writes_to_protected_paths() {
    let f = Sandbox::new();
    fs::write(
        f.0.join("settings/config.toml"),
        "[[protected_paths]]\npath = '~/.gemini'\n",
    )
    .unwrap();
    for command in [
        r#"atomic_install() { local src="$1"; local dst="$2"; local parent; parent="$(/usr/bin/dirname "$dst")"; tmp="$(/usr/bin/mktemp "$parent/.tmp.XXXX")"; /bin/cp "$src" "$tmp"; /bin/mv -f "$tmp" "$dst"; }; atomic_install stage ~/.gemini/config/plugins/chain-home/bin/chain-home-guard"#,
        r#"for p in allowed ~/.gemini/b; do cp src "$p"; done"#,
        r#"function wipe { rm -rf "$@"; }; wipe allowed ~/.gemini/x"#,
    ] {
        assert_eq!(protected_shell_decision(&f, command), "deny", "{command}");
    }
    let unused = r#"unused() { cp src ~/.gemini/x; }; echo ok"#;
    assert_eq!(protected_shell_decision(&f, unused), Value::Null);
}

#[test]
fn pre_tool_use_denies_protected_app_and_launch_agent_but_allows_queries() {
    let f = Sandbox::new();
    fs::write(
        f.0.join("settings/config.toml"),
        "[[protected_paths]]\npath = '~/Applications/Chain Home Control.app'\n\
         [[protected_paths]]\npath = '~/Library/LaunchAgents'\n",
    )
    .unwrap();
    for command in [
        r#"open -a "Chain Home Control""#,
        "launchctl bootout gui/501 ~/Library/LaunchAgents/com.chainhome.updater.plist",
    ] {
        assert_eq!(protected_shell_decision(&f, command), "deny", "{command}");
    }
    for command in ["open README.md", "launchctl print gui/501/com.chainhome.ui"] {
        assert_eq!(
            protected_shell_decision(&f, command),
            Value::Null,
            "{command}"
        );
    }
}

#[test]
fn pipeline_check_matches_login_but_not_author() {
    for (file, code, stage, missing) in [
        ("src/login.rs", 1, "human_gate_wait", json!(["auth"])),
        ("src/author.rs", 0, "signed_merge_ready", json!([])),
    ] {
        let f = Sandbox::new();
        fs::create_dir_all(f.repo().join("src")).unwrap();
        fs::write(f.repo().join(file), "pub fn example() {}\n").unwrap();
        let out = f.run(&[
            "pipeline",
            "check",
            "--workdir",
            ".",
            "--impl-pool",
            "openai",
            "--audit-pool",
            "agy-gemini",
            "--json",
        ]);
        let result: Value = serde_json::from_str(&stdout(&out, code)).unwrap();
        assert_eq!(result["stage"], stage, "{file}");
        assert_eq!(result["missingHumanGates"], missing, "{file}");
    }
}

#[test]
fn bug_fix_gate_stop_hook_and_run_help_cli() {
    let f = Sandbox::new();
    fs::create_dir_all(f.repo().join("src")).unwrap();
    fs::write(
        f.repo().join("src/lib.rs"),
        "pub fn safe(x: Option<i32>) -> i32 {\n    x.unwrap_or(0)\n}\n",
    )
    .unwrap();
    git_commit_all(&f, "seed clean");
    fs::write(
        f.0.join("settings/config.toml"),
        "exempt_paths = []\n[bug_fix_gate]\nenabled = true\nfail_on = \"p1\"\n",
    )
    .unwrap();

    fs::write(
        f.repo().join("src/lib.rs"),
        "pub fn buggy(x: Option<i32>) -> i32 {\n    x.unwrap()\n}\n",
    )
    .unwrap();
    let payload = json!({
        "cwd": f.repo(),
        "session_id": "cli-bug-gate",
        "last_assistant_message": "수정 완료했습니다."
    });
    let mut cmd = f.command();
    cmd.args(["hook", "Stop", "--host", "claude"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let blocked: Value = serde_json::from_str(&stdout(&out, 0)).unwrap();
    assert_eq!(blocked["decision"], "block");
    assert!(blocked["reason"]
        .as_str()
        .unwrap()
        .contains("crash_rust_unwrap"));

    fs::write(
        f.repo().join("src/lib.rs"),
        "pub fn buggy(x: Option<i32>) -> i32 {\n    x.unwrap_or(0)\n}\n",
    )
    .unwrap();
    let mut cmd2 = f.command();
    cmd2.args(["hook", "Stop", "--host", "claude"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child2 = cmd2.spawn().unwrap();
    child2
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let out2 = child2.wait_with_output().unwrap();
    let allowed: Value = serde_json::from_str(&stdout(&out2, 0)).unwrap();
    assert_eq!(allowed, json!({}));

    let help = f.run(&["run", "--help"]);
    let help_text = stdout(&help, 0);
    assert!(help_text.contains("--bug-gate"), "{help_text}");
}

#[cfg(unix)]
#[test]
fn broken_pipe_on_stdout_exits_silently_without_panic() {
    use std::io::Read;
    let f = Sandbox::new();
    fs::create_dir_all(f.repo().join("src")).unwrap();
    let body: String = (0..250)
        .map(|i| format!("pub fn f{i}(x: Option<i32>) -> i32 {{ x.unwrap() }}\n"))
        .collect();
    fs::write(f.repo().join("src/noisy.rs"), body).unwrap();
    git_commit_all(&f, "seed noisy findings");

    for args in [
        &["bug-check", ".", "--full", "--json"][..],
        &["bug-check", ".", "--full"][..],
    ] {
        let mut child = f
            .command()
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = child.stdout.take().unwrap();
        let mut first = [0u8; 1];
        out.read_exact(&mut first).unwrap();
        drop(out);
        let mut err = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut err)
            .unwrap();
        let status = child.wait().unwrap();
        assert_eq!(status.code(), Some(0), "args={args:?} stderr={err}");
        assert!(
            err.is_empty() && !err.contains("panicked"),
            "args={args:?} stderr={err}"
        );
    }
}
