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
    assert!(f.repo().join("src/state.rs").exists());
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
