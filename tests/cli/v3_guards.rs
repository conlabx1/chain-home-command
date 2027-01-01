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

fn default_test_pool(engine: &str) -> &'static str {
    let lower = engine.to_ascii_lowercase();
    if lower.starts_with("codex") || lower.starts_with("openai") {
        "openai"
    } else if lower.starts_with("claude") || lower.starts_with("anthropic") {
        "anthropic"
    } else if lower.starts_with("agy-3p") {
        "agy-3p"
    } else if lower.starts_with("agy") {
        "agy-gemini"
    } else {
        "google"
    }
}

#[allow(clippy::too_many_arguments)]
fn seed_signed_ledger_run(
    f: &Sandbox,
    run_id: &str,
    engine: &str,
    pool: &str,
    model: &str,
    mode: &str,
    verdict: &str,
    tree_hash: &str,
) {
    let state = f.0.join("state");
    fs::create_dir_all(&state).unwrap();
    let key_path = f.0.join("settings/receipt.key");
    let mut worker = chain_home_command::ledger::WorkerRunSummary {
        run_id: run_id.into(),
        engine: engine.into(),
        actual_model: model.into(),
        provider_pool: pool.into(),
        tree_hash: tree_hash.into(),
        mode: mode.into(),
        workdir: f.repo().to_string_lossy().into_owned(),
        change_verdict: verdict.into(),
        exit_code: Some(0),
        timestamp: chain_home_command::ledger::now(),
        ..Default::default()
    };
    chain_home_command::ledger::sign_worker_summary_with_key_path(&mut worker, &key_path).unwrap();
    chain_home_command::ledger::append_event(
        &state,
        &chain_home_command::ledger::LedgerEvent {
            event: "worker_run".into(),
            worker,
            ..Default::default()
        },
    )
    .unwrap();
}

fn seed_ledger_worker_run_mode(f: &Sandbox, run_id: &str, engine: &str, mode: &str) {
    let fp = chain_home_command::runner::attestation::capture_tree_fingerprint(&f.repo()).unwrap();
    let verdict = if mode == "write" {
        "CHANGES_DETECTED"
    } else {
        "NO_CHANGES_DETECTED"
    };
    seed_signed_ledger_run(
        f,
        run_id,
        engine,
        default_test_pool(engine),
        "",
        mode,
        verdict,
        &fp.tree_hash,
    );
}

fn seed_ledger_worker_run(f: &Sandbox, run_id: &str, engine: &str) {
    seed_ledger_worker_run_mode(f, run_id, engine, "readonly");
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
    seed_ledger_worker_run_mode(&f, "ORCH-IMPL-1", "codex", "write");
    seed_ledger_worker_run(&f, "ORCH-AUDIT-1", "agy-deep");
    let gated = f.run(&[
        "pipeline",
        "check",
        "--workdir",
        ".",
        "--impl-pool",
        "openai",
        "--audit-pool",
        "agy-gemini",
        "--allow-unattested",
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

    // Legacy --approve-gate without signed pipeline approve MUST stay unverified.
    let legacy_fail = f.run(&[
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
        "--allow-unattested",
        "--json",
    ]);
    assert_eq!(legacy_fail.status.code(), Some(1));
    let legacy_body: Value = serde_json::from_slice(&legacy_fail.stdout).unwrap();
    assert_eq!(legacy_body["stage"], "human_gate_wait");
    assert!(legacy_body["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "human_gate_approval_unverified: run chain-home pipeline approve"));

    // Signed human gate approval via pipeline approve.
    stdout(
        &f.run(&[
            "pipeline",
            "approve",
            "--workdir",
            ".",
            "--gate",
            "auth",
            "--reason",
            "owner reviewed",
        ]),
        0,
    );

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
        "--allow-unattested",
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
        seed_ledger_worker_run_mode(&f, "ORCH-IMPL-MATCH", "codex", "write");
        seed_ledger_worker_run(&f, "ORCH-AUDIT-MATCH", "agy-deep");
        let out = f.run(&[
            "pipeline",
            "check",
            "--workdir",
            ".",
            "--impl-pool",
            "openai",
            "--audit-pool",
            "agy-gemini",
            "--allow-unattested",
            "--json",
        ]);
        let result: Value = serde_json::from_str(&stdout(&out, code)).unwrap();
        assert_eq!(result["stage"], stage, "{file}");
        assert_eq!(result["missingHumanGates"], missing, "{file}");
    }
}

#[test]
fn pipeline_wave2_ledger_audit_base_ref_binary_and_signed_approval_regressions() {
    // 1. Self-reported pool names without a ledger audit run -> ready=false, no receipt.
    {
        let f = Sandbox::new();
        fs::create_dir_all(f.repo().join("src")).unwrap();
        fs::write(f.repo().join("src/ok.rs"), "pub fn ok() {}\n").unwrap();
        let receipt_out = f.0.join("no-audit-receipt.json");
        let res = f.run(&[
            "pipeline",
            "check",
            "--workdir",
            ".",
            "--impl-pool",
            "openai",
            "--audit-pool",
            "agy-gemini",
            "--allow-unattested",
            "--emit-receipt",
            &receipt_out.to_string_lossy(),
            "--json",
        ]);
        let body: Value = serde_json::from_str(&stdout(&res, 1)).unwrap();
        assert_eq!(body["stage"], "cross_vendor_audit");
        assert_eq!(body["ready"], false);
        assert!(body["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "unverified_cross_vendor_audit: no matching ledger audit run found"));
        assert!(!receipt_out.exists());

        // Same-family run lied about via --audit-run-id -> halted.
        seed_ledger_worker_run(&f, "ORCH-SAME-FAM", "codex");
        let lied = f.run(&[
            "pipeline",
            "check",
            "--workdir",
            ".",
            "--impl-pool",
            "openai",
            "--audit-pool",
            "agy-gemini",
            "--audit-run-id",
            "ORCH-SAME-FAM",
            "--allow-unattested",
            "--json",
        ]);
        let lied_body: Value = serde_json::from_str(&stdout(&lied, 1)).unwrap();
        assert_eq!(lied_body["stage"], "halted");
        assert_eq!(lied_body["ready"], false);
    }

    // 2. Auth file committed + clean tree + no --base -> ready=false and automerge eligible=false.
    {
        let f = Sandbox::new();
        fs::create_dir_all(f.repo().join("src")).unwrap();
        fs::write(f.repo().join("src/login.rs"), "pub fn login() {}\n").unwrap();
        git_commit_all(&f, "commit auth file");
        seed_ledger_worker_run(&f, "ORCH-AUDIT-CLEAN", "agy-deep");
        let receipt_out = f.0.join("clean-receipt.json");
        let res = f.run(&[
            "pipeline",
            "check",
            "--workdir",
            ".",
            "--impl-pool",
            "openai",
            "--audit-pool",
            "agy-gemini",
            "--allow-unattested",
            "--emit-receipt",
            &receipt_out.to_string_lossy(),
            "--json",
        ]);
        let body: Value = serde_json::from_str(&stdout(&res, 1)).unwrap();
        assert_eq!(body["ready"], false);
        assert!(body["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r.as_str().unwrap_or("").starts_with("base_ref_required:")));
        assert!(!receipt_out.exists());

        let auto_res = f.run(&["check-automerge", "--json"]);
        let auto_body: Value = serde_json::from_str(&stdout(&auto_res, 1)).unwrap();
        assert_eq!(auto_body["eligible"], false);
        assert!(auto_body["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r.as_str().unwrap_or("").starts_with("base_ref_required:")));
    }

    // 3. Binary-only change -> DeterministicGate halt (ready=false), no receipt.
    {
        let f = Sandbox::new();
        seed_ledger_worker_run(&f, "ORCH-AUDIT-BIN", "agy-deep");
        fs::write(f.repo().join("blob.bin"), b"\x00\x01\x02binary").unwrap();
        let receipt_out = f.0.join("bin-receipt.json");
        let res = f.run(&[
            "pipeline",
            "check",
            "--workdir",
            ".",
            "--impl-pool",
            "openai",
            "--audit-pool",
            "agy-gemini",
            "--allow-unattested",
            "--emit-receipt",
            &receipt_out.to_string_lossy(),
            "--json",
        ]);
        let body: Value = serde_json::from_str(&stdout(&res, 1)).unwrap();
        assert_eq!(body["stage"], "deterministic_gate");
        assert_eq!(body["ready"], false);
        assert!(!receipt_out.exists());
    }

    // 4. Unsigned --approve-gate -> ready=false; pipeline approve (blocked inside worker) + ledger
    //    audit run -> ready=true, signed MergeReceipt emitted and verified.
    {
        let f = Sandbox::new();
        fs::create_dir_all(f.repo().join("src")).unwrap();
        fs::write(f.repo().join("src/login.rs"), "pub fn login() {}\n").unwrap();
        seed_ledger_worker_run_mode(&f, "ORCH-IMPL-4", "codex", "write");
        seed_ledger_worker_run(&f, "ORCH-AUDIT-4", "agy-deep");

        // Worker cannot call pipeline approve.
        let token = chain_home_command::ledger::issue_leaf_token_for(
            &f.0.join("state"),
            "ORCH-WORKER-BLOCK",
            "write",
            Some(&f.repo()),
        )
        .unwrap();
        let worker_approve = f
            .command()
            .env("CHAIN_HOME_RUN_ID", "ORCH-WORKER-BLOCK")
            .env("CHAIN_HOME_LEAF_TOKEN", &token)
            .args(["pipeline", "approve", "--workdir", ".", "--gate", "auth"])
            .output()
            .unwrap();
        assert!(!worker_approve.status.success());

        // Unsigned --approve-gate fails and emits no receipt.
        let receipt_out = f.0.join("merge-receipt.json");
        let unsigned = f.run(&[
            "pipeline",
            "check",
            "--workdir",
            ".",
            "--impl-pool",
            "openai",
            "--audit-pool",
            "agy-gemini",
            "--impl-run-id",
            "ORCH-IMPL-4",
            "--audit-run-id",
            "ORCH-AUDIT-4",
            "--approve-gate",
            "auth",
            "--allow-unattested",
            "--emit-receipt",
            &receipt_out.to_string_lossy(),
            "--json",
        ]);
        let unsigned_body: Value = serde_json::from_str(&stdout(&unsigned, 1)).unwrap();
        assert_eq!(unsigned_body["ready"], false);
        assert!(!receipt_out.exists());

        // Owner approves -> ready=true and MergeReceipt verifies.
        stdout(
            &f.run(&[
                "pipeline",
                "approve",
                "--workdir",
                ".",
                "--gate",
                "auth",
                "--reason",
                "verified auth diff",
            ]),
            0,
        );
        let ready = f.run(&[
            "pipeline",
            "check",
            "--workdir",
            ".",
            "--impl-pool",
            "openai",
            "--audit-pool",
            "agy-gemini",
            "--impl-run-id",
            "ORCH-IMPL-4",
            "--audit-run-id",
            "ORCH-AUDIT-4",
            "--allow-unattested",
            "--emit-receipt",
            &receipt_out.to_string_lossy(),
            "--json",
        ]);
        let ready_body: Value = serde_json::from_str(&stdout(&ready, 0)).unwrap();
        assert_eq!(ready_body["stage"], "signed_merge_ready");
        assert_eq!(ready_body["ready"], true);
        assert!(receipt_out.is_file());

        let receipt_json: Value = serde_json::from_slice(&fs::read(&receipt_out).unwrap()).unwrap();
        assert_eq!(receipt_json["payload"]["implRunId"], "ORCH-IMPL-4");
        assert_eq!(receipt_json["payload"]["auditRunId"], "ORCH-AUDIT-4");
        assert_eq!(
            receipt_json["payload"]["humanApprovalMode"],
            "signed_approval"
        );

        let verify = f.run(&[
            "receipt",
            "verify",
            &receipt_out.to_string_lossy(),
            "--key",
            &f.0.join("settings/receipt.key").to_string_lossy(),
            "--json",
        ]);
        let verify_body: Value = serde_json::from_str(&stdout(&verify, 0)).unwrap();
        assert_eq!(verify_body["valid"], true);
    }
}

#[test]
fn pipeline_wave4a_impl_required_pool_match_base_head_receipt_guards_and_gate_hash() {
    // 1. sanitize_gate_filename distinguishes "foo/bar" from "foo.bar".
    assert_ne!(
        chain_home_command::pipeline::sanitize_gate_filename("foo/bar"),
        chain_home_command::pipeline::sanitize_gate_filename("foo.bar")
    );

    // 2. Missing impl run (even when --impl-run-id is omitted and audit run exists) -> ready=false.
    {
        let f = Sandbox::new();
        fs::create_dir_all(f.repo().join("src")).unwrap();
        fs::write(f.repo().join("src/ok.rs"), "pub fn ok() {}\n").unwrap();
        seed_ledger_worker_run(&f, "ORCH-AUDIT-ONLY", "agy-deep");
        let res = f.run(&[
            "pipeline",
            "check",
            "--workdir",
            ".",
            "--impl-pool",
            "openai",
            "--audit-pool",
            "agy-gemini",
            "--allow-unattested",
            "--json",
        ]);
        let body: Value = serde_json::from_str(&stdout(&res, 1)).unwrap();
        assert_eq!(body["stage"], "cross_vendor_audit");
        assert_eq!(body["ready"], false);
        assert!(body["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r.as_str().unwrap_or("").starts_with("unverified_impl_run:")));
    }

    // 3. Explicit --audit-run-id with mismatched pool (claude/anthropic vs requested agy-gemini) -> ready=false.
    {
        let f = Sandbox::new();
        fs::create_dir_all(f.repo().join("src")).unwrap();
        fs::write(f.repo().join("src/ok.rs"), "pub fn ok() {}\n").unwrap();
        seed_ledger_worker_run_mode(&f, "ORCH-IMPL-MISMATCH", "codex", "write");
        seed_ledger_worker_run(&f, "ORCH-AUDIT-CLAUDE", "claude-opus");
        let res = f.run(&[
            "pipeline",
            "check",
            "--workdir",
            ".",
            "--impl-pool",
            "openai",
            "--audit-pool",
            "agy-gemini",
            "--impl-run-id",
            "ORCH-IMPL-MISMATCH",
            "--audit-run-id",
            "ORCH-AUDIT-CLAUDE",
            "--allow-unattested",
            "--json",
        ]);
        let body: Value = serde_json::from_str(&stdout(&res, 1)).unwrap();
        assert_eq!(body["stage"], "cross_vendor_audit");
        assert_eq!(body["ready"], false);
    }

    // 4. --base HEAD -> ready=false with base_ref_equals_head.
    {
        let f = Sandbox::new();
        fs::create_dir_all(f.repo().join("src")).unwrap();
        fs::write(f.repo().join("src/ok.rs"), "pub fn ok() {}\n").unwrap();
        git_commit_all(&f, "seed commit");
        seed_ledger_worker_run_mode(&f, "ORCH-IMPL-HEAD", "codex", "write");
        seed_ledger_worker_run(&f, "ORCH-AUDIT-HEAD", "agy-deep");
        let res = f.run(&[
            "pipeline",
            "check",
            "--workdir",
            ".",
            "--base",
            "HEAD",
            "--impl-pool",
            "openai",
            "--audit-pool",
            "agy-gemini",
            "--allow-unattested",
            "--json",
        ]);
        let body: Value = serde_json::from_str(&stdout(&res, 1)).unwrap();
        assert_eq!(body["stage"], "deterministic_gate");
        assert_eq!(body["ready"], false);
        assert!(body["reasons"].as_array().unwrap().iter().any(|r| r
            .as_str()
            .unwrap_or("")
            .starts_with("base_ref_equals_head:")));
    }

    // 5. Receipt path inside repo is rejected; overwriting an existing receipt is also rejected.
    {
        let f = Sandbox::new();
        fs::create_dir_all(f.repo().join("src")).unwrap();
        fs::write(f.repo().join("src/ok.rs"), "pub fn ok() {}\n").unwrap();
        seed_ledger_worker_run_mode(&f, "ORCH-IMPL-REC", "codex", "write");
        seed_ledger_worker_run(&f, "ORCH-AUDIT-REC", "agy-deep");

        let inside_path = f.repo().join("merge-receipt.json");
        let inside_res = f.run(&[
            "pipeline",
            "check",
            "--workdir",
            ".",
            "--impl-pool",
            "openai",
            "--audit-pool",
            "agy-gemini",
            "--allow-unattested",
            "--emit-receipt",
            &inside_path.to_string_lossy(),
            "--json",
        ]);
        assert!(!inside_res.status.success());
        assert!(!inside_path.exists());

        let outside_path = f.0.join("existing-receipt.json");
        fs::write(&outside_path, "{\"existing\":true}\n").unwrap();
        let overwrite_res = f.run(&[
            "pipeline",
            "check",
            "--workdir",
            ".",
            "--impl-pool",
            "openai",
            "--audit-pool",
            "agy-gemini",
            "--allow-unattested",
            "--emit-receipt",
            &outside_path.to_string_lossy(),
            "--json",
        ]);
        assert!(!overwrite_res.status.success());
        assert_eq!(
            fs::read_to_string(&outside_path).unwrap(),
            "{\"existing\":true}\n"
        );
    }
}

#[test]
fn pipeline_wave5a_signed_ledger_tree_mode_model_family_base_config_and_receipt_tilde() {
    // 1. Forged unsigned events via `record-worker` are REJECTED (ready=false, no receipt).
    {
        let f = Sandbox::new();
        fs::create_dir_all(f.repo().join("src")).unwrap();
        fs::write(f.repo().join("src/ok.rs"), "pub fn ok() {}\n").unwrap();
        stdout(
            &f.run(&[
                "record-worker",
                "--run-id",
                "ORCH-FORGE-IMPL",
                "--mode",
                "write",
                "--engine",
                "codex",
                "--workdir",
                ".",
                "--verdict",
                "CHANGES_DETECTED",
                "--exit-code",
                "0",
            ]),
            0,
        );
        stdout(
            &f.run(&[
                "record-worker",
                "--run-id",
                "ORCH-FORGE-AUDIT",
                "--mode",
                "readonly",
                "--engine",
                "agy-deep",
                "--workdir",
                ".",
                "--verdict",
                "NO_CHANGES_DETECTED",
                "--exit-code",
                "0",
            ]),
            0,
        );
        let receipt_out = f.0.join("forged-receipt.json");
        let res = f.run(&[
            "pipeline",
            "check",
            "--workdir",
            ".",
            "--impl-pool",
            "openai",
            "--audit-pool",
            "agy-gemini",
            "--impl-run-id",
            "ORCH-FORGE-IMPL",
            "--audit-run-id",
            "ORCH-FORGE-AUDIT",
            "--allow-unattested",
            "--emit-receipt",
            &receipt_out.to_string_lossy(),
            "--json",
        ]);
        let body: Value = serde_json::from_str(&stdout(&res, 1)).unwrap();
        assert_eq!(body["stage"], "cross_vendor_audit");
        assert_eq!(body["ready"], false);
        assert!(!receipt_out.exists());
    }

    // 2. Signed impl (write) + signed audit (readonly, NO_CHANGES_DETECTED) with matching
    //    tree_hash -> ready=true and `--emit-receipt ~/merge.json` expands `~` to HOME.
    {
        let f = Sandbox::new();
        fs::create_dir_all(f.repo().join("src")).unwrap();
        fs::write(f.repo().join("src/ok.rs"), "pub fn ok() {}\n").unwrap();
        seed_ledger_worker_run_mode(&f, "ORCH-5A-IMPL", "codex", "write");
        seed_ledger_worker_run(&f, "ORCH-5A-AUDIT", "agy-deep");
        let res = f.run(&[
            "pipeline",
            "check",
            "--workdir",
            ".",
            "--impl-pool",
            "openai",
            "--audit-pool",
            "agy-gemini",
            "--allow-unattested",
            "--emit-receipt",
            "~/wave5a-merge-receipt.json",
            "--json",
        ]);
        let body: Value = serde_json::from_str(&stdout(&res, 0)).unwrap();
        assert_eq!(body["stage"], "signed_merge_ready");
        assert_eq!(body["ready"], true);
        assert!(f.0.join("home/wave5a-merge-receipt.json").is_file());
        assert!(!f.repo().join("~").exists());

        // 3. Editing the tree makes prior signed runs stale (tree_hash mismatch) -> ready=false.
        fs::write(f.repo().join("src/ok.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
        let stale = f.run(&[
            "pipeline",
            "check",
            "--workdir",
            ".",
            "--impl-pool",
            "openai",
            "--audit-pool",
            "agy-gemini",
            "--impl-run-id",
            "ORCH-5A-IMPL",
            "--audit-run-id",
            "ORCH-5A-AUDIT",
            "--allow-unattested",
            "--json",
        ]);
        let stale_body: Value = serde_json::from_str(&stdout(&stale, 1)).unwrap();
        assert_eq!(stale_body["ready"], false);
        assert!(stale_body["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r.as_str().unwrap_or("").contains("tree_hash")));
    }

    // 4. impl with mode="readonly", audit with CHANGES_DETECTED, and agy-3p running gpt-* vs
    //    openai Codex -> ALL REJECTED!
    {
        let f = Sandbox::new();
        fs::create_dir_all(f.repo().join("src")).unwrap();
        fs::write(f.repo().join("src/ok.rs"), "pub fn ok() {}\n").unwrap();
        let fp =
            chain_home_command::runner::attestation::capture_tree_fingerprint(&f.repo()).unwrap();

        seed_signed_ledger_run(
            &f,
            "ORCH-IMPL-RO",
            "codex",
            "openai",
            "gpt-5.4",
            "readonly",
            "NO_CHANGES_DETECTED",
            &fp.tree_hash,
        );
        seed_signed_ledger_run(
            &f,
            "ORCH-AUDIT-OK",
            "agy-deep",
            "agy-gemini",
            "gemini-3-pro",
            "readonly",
            "NO_CHANGES_DETECTED",
            &fp.tree_hash,
        );
        let ro_impl = f.run(&[
            "pipeline",
            "check",
            "--workdir",
            ".",
            "--impl-pool",
            "openai",
            "--audit-pool",
            "agy-gemini",
            "--impl-run-id",
            "ORCH-IMPL-RO",
            "--audit-run-id",
            "ORCH-AUDIT-OK",
            "--allow-unattested",
            "--json",
        ]);
        assert_eq!(
            serde_json::from_str::<Value>(&stdout(&ro_impl, 1)).unwrap()["ready"],
            false
        );

        seed_signed_ledger_run(
            &f,
            "ORCH-IMPL-WR",
            "codex",
            "openai",
            "gpt-5.4",
            "write",
            "CHANGES_DETECTED",
            &fp.tree_hash,
        );
        seed_signed_ledger_run(
            &f,
            "ORCH-AUDIT-CHANGED",
            "agy-deep",
            "agy-gemini",
            "gemini-3-pro",
            "readonly",
            "CHANGES_DETECTED",
            &fp.tree_hash,
        );
        let changed_audit = f.run(&[
            "pipeline",
            "check",
            "--workdir",
            ".",
            "--impl-pool",
            "openai",
            "--audit-pool",
            "agy-gemini",
            "--impl-run-id",
            "ORCH-IMPL-WR",
            "--audit-run-id",
            "ORCH-AUDIT-CHANGED",
            "--allow-unattested",
            "--json",
        ]);
        assert_eq!(
            serde_json::from_str::<Value>(&stdout(&changed_audit, 1)).unwrap()["ready"],
            false
        );

        // agy-3p running gpt-5.4 vs openai Codex -> same model family ("openai") -> Halted!
        seed_signed_ledger_run(
            &f,
            "ORCH-AUDIT-3P-GPT",
            "agy-3p",
            "agy-3p",
            "gpt-5.4",
            "readonly",
            "NO_CHANGES_DETECTED",
            &fp.tree_hash,
        );
        let same_model_fam = f.run(&[
            "pipeline",
            "check",
            "--workdir",
            ".",
            "--impl-pool",
            "openai",
            "--audit-pool",
            "agy-3p",
            "--impl-run-id",
            "ORCH-IMPL-WR",
            "--audit-run-id",
            "ORCH-AUDIT-3P-GPT",
            "--allow-unattested",
            "--json",
        ]);
        let same_body: Value = serde_json::from_str(&stdout(&same_model_fam, 1)).unwrap();
        assert_eq!(same_body["stage"], "halted");
        assert_eq!(same_body["ready"], false);
        assert_eq!(same_body["implementFamily"], "openai");
        assert_eq!(same_body["auditFamily"], "openai");

        // agy-3p running claude-sonnet-4-6 vs openai Codex -> distinct ("anthropic") -> ready!
        seed_signed_ledger_run(
            &f,
            "ORCH-AUDIT-3P-CLAUDE",
            "agy-3p",
            "agy-3p",
            "claude-sonnet-4-6",
            "readonly",
            "NO_CHANGES_DETECTED",
            &fp.tree_hash,
        );
        let distinct = f.run(&[
            "pipeline",
            "check",
            "--workdir",
            ".",
            "--impl-pool",
            "openai",
            "--audit-pool",
            "agy-3p",
            "--impl-run-id",
            "ORCH-IMPL-WR",
            "--audit-run-id",
            "ORCH-AUDIT-3P-CLAUDE",
            "--allow-unattested",
            "--json",
        ]);
        let distinct_body: Value = serde_json::from_str(&stdout(&distinct, 0)).unwrap();
        assert_eq!(distinct_body["stage"], "signed_merge_ready");
        assert_eq!(distinct_body["ready"], true);
        assert_eq!(distinct_body["auditFamily"], "anthropic");
    }

    // 5. Removing custom static-audit rule in PR cannot bypass `pipeline check`.
    {
        let f = Sandbox::new();
        stdout(
            &f.isolated("git")
                .args(["checkout", "-qb", "main"])
                .output()
                .unwrap(),
            0,
        );
        fs::write(
            f.repo().join(".chain-home.toml"),
            "[[static_audit.custom_rules]]\nid = 'forbid_secret_call'\npattern = 'FORBIDDEN_CALL'\nmessage = 'blocked'\n",
        )
        .unwrap();
        fs::create_dir_all(f.repo().join("src")).unwrap();
        fs::write(f.repo().join("src/app.rs"), "pub fn ok() {}\n").unwrap();
        git_commit_all(&f, "base with custom rule");

        stdout(
            &f.isolated("git")
                .args(["checkout", "-qb", "feature"])
                .output()
                .unwrap(),
            0,
        );
        fs::remove_file(f.repo().join(".chain-home.toml")).unwrap();
        fs::write(
            f.repo().join("src/app.rs"),
            "pub fn ok() { /* FORBIDDEN_CALL */ }\n",
        )
        .unwrap();
        git_commit_all(&f, "remove rule and add forbidden token");
        seed_ledger_worker_run_mode(&f, "ORCH-BASE-IMPL", "codex", "write");
        seed_ledger_worker_run(&f, "ORCH-BASE-AUDIT", "agy-deep");

        let res = f.run(&[
            "pipeline",
            "check",
            "--workdir",
            ".",
            "--base",
            "main",
            "--impl-pool",
            "openai",
            "--audit-pool",
            "agy-gemini",
            "--allow-unattested",
            "--json",
        ]);
        let body: Value = serde_json::from_str(&stdout(&res, 1)).unwrap();
        assert_eq!(body["stage"], "deterministic_gate");
        assert_eq!(body["ready"], false);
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

#[test]
fn pipeline_check_defaults_to_requiring_attestation_and_static_audit_allow_skipped_banner() {
    let f = Sandbox::new();
    fs::create_dir_all(f.repo().join("src")).unwrap();
    fs::write(f.repo().join("src/ok.rs"), "pub fn ok() {}\n").unwrap();
    seed_ledger_worker_run_mode(&f, "ORCH-DEF-IMPL", "codex", "write");
    seed_ledger_worker_run(&f, "ORCH-DEF-AUDIT", "agy-deep");

    // Default pipeline check (neither flag) blocks SignedMergeReady when attestation is absent.
    let default_res = f.run(&[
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
    let default_body: Value = serde_json::from_str(&stdout(&default_res, 1)).unwrap();
    assert_eq!(default_body["stage"], "deterministic_gate");
    assert_eq!(default_body["ready"], false);
    assert!(default_body["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "official fresh signed attestation required"));

    // Conflicting flags fail clap validation.
    let conflict = f.run(&[
        "pipeline",
        "check",
        "--workdir",
        ".",
        "--impl-pool",
        "openai",
        "--audit-pool",
        "agy-gemini",
        "--require-attestation",
        "--allow-unattested",
    ]);
    assert_eq!(conflict.status.code(), Some(2));

    // Explicit opt-out allows SignedMergeReady.
    let opt_out = f.run(&[
        "pipeline",
        "check",
        "--workdir",
        ".",
        "--impl-pool",
        "openai",
        "--audit-pool",
        "agy-gemini",
        "--allow-unattested",
        "--json",
    ]);
    let opt_out_body: Value = serde_json::from_str(&stdout(&opt_out, 0)).unwrap();
    assert_eq!(opt_out_body["stage"], "signed_merge_ready");
    assert_eq!(opt_out_body["ready"], true);

    // static-audit --allow-skipped prints PASS (skipped allowed) instead of FAIL (0건).
    fs::write(f.repo().join("sample.bin"), b"a\0b").unwrap();
    let allowed = stdout(&f.run(&["static-audit", "--allow-skipped"]), 0);
    let pass_msg = "[STATIC-DIFF-AUDIT] PASS (skipped allowed)";
    assert!(allowed.contains(pass_msg), "{allowed}");
    assert!(!allowed.contains("FAIL (0건)"), "{allowed}");
}
