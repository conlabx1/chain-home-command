use super::*;
use chain_home_command::{ledger, runner::attestation};
fn source_repo() -> Sandbox {
    let f = Sandbox::new();
    f.dir("repo/src");
    f.write("src/ok.rs", "pub fn ok() {}\n");
    f
}
fn pipeline(f: &Sandbox, options: &str) -> Command {
    let mut cmd = f.cli("pipeline check --workdir . --impl-pool openai --audit-pool agy-gemini");
    cmd.words(options);
    cmd
}
fn check(f: &Sandbox, code: i32, options: &str) -> Value {
    pipeline(f, options).arg("--json").json(code)
}
fn emit(f: &Sandbox, file: &Path) -> Command {
    let mut cmd = pipeline(f, "--allow-unattested --emit-receipt");
    cmd.arg(file).arg("--json");
    cmd
}
fn receipt_check(f: &Sandbox, flags: &str, path: &Path, code: i32) -> Value {
    pipeline(f, flags)
        .words("--allow-unattested --emit-receipt")
        .arg(path)
        .arg("--json")
        .json(code)
}
fn reason(v: &Value, prefix: &str) {
    assert!(array(&v["reasons"])
        .iter()
        .any(|r| r.as_str().unwrap_or("").starts_with(prefix)));
}
fn seed(f: &Sandbox, id: &str, engine: &str, model: &str, mode: &str, verdict: &str, hash: &str) {
    let pool = match engine {
        "codex" => "openai",
        "claude-opus" => "anthropic",
        "agy-3p" => "agy-3p",
        "agy-deep" => "agy-gemini",
        _ => panic!("unknown fixture engine: {engine}"),
    };
    let state = f.dir("state");
    let key_path = f.0.join("settings/receipt.key");
    let mut worker = ledger::WorkerRunSummary {
        run_id: id.into(),
        engine: engine.into(),
        actual_model: model.into(),
        provider_pool: pool.into(),
        tree_hash: hash.into(),
        mode: mode.into(),
        workdir: f.repo().to_string_lossy().into_owned(),
        change_verdict: verdict.into(),
        exit_code: Some(0),
        timestamp: ledger::now(),
        ..Default::default()
    };
    ledger::sign_worker_summary_with_key_path(&mut worker, &key_path).unwrap();
    ledger::append_event(
        &state,
        &ledger::LedgerEvent {
            event: "worker_run".into(),
            worker,
            ..Default::default()
        },
    )
    .unwrap();
}
fn seed_pair(f: &Sandbox, implementation: &str, audit: &str) {
    seed_ledger_worker_run_mode(f, implementation, "codex", "write");
    seed_ledger_worker_run(f, audit, "agy-deep");
}
fn seed_ledger_worker_run_mode(f: &Sandbox, run_id: &str, engine: &str, mode: &str) {
    let fp = attestation::capture_tree_fingerprint(&f.repo()).unwrap();
    let verdict = if mode == "write" {
        "CHANGES_DETECTED"
    } else {
        "NO_CHANGES_DETECTED"
    };
    seed(f, run_id, engine, "", mode, verdict, &fp.tree_hash);
}
fn seed_ledger_worker_run(f: &Sandbox, run_id: &str, engine: &str) {
    seed_ledger_worker_run_mode(f, run_id, engine, "readonly");
}

#[test]
fn pipeline_check_catches_porcelain_rename_unsigned_attestation_and_json_verify() {
    let f = Sandbox::new();
    f.dir("repo/src/auth");
    f.write("src/auth/login.rs", "pub fn ok() {}\n");
    f.commit("init auth");
    // Rename auth/login.rs -> src/moved.rs (old path must still trigger auth human gate).
    f.git(&["mv", "src/auth/login.rs", "src/moved.rs"]);
    seed_pair(&f, "ORCH-IMPL-1", "ORCH-AUDIT-1");
    let body = check(&f, 1, "--allow-unattested");
    assert_eq!(body["stage"], "human_gate_wait");
    assert!(array(&body["missingHumanGates"])
        .iter()
        .any(|g| g == "auth"));
    // Legacy --approve-gate without signed pipeline approve MUST stay unverified.
    let legacy_body = check(&f, 1, "--approve-gate auth --allow-unattested");
    assert_eq!(legacy_body["stage"], "human_gate_wait");
    assert!(array(&legacy_body["reasons"])
        .iter()
        .any(|r| r == "human_gate_approval_unverified: run chain-home pipeline approve"));
    // Signed human gate approval via pipeline approve.
    f.cli("pipeline approve --workdir . --gate auth --reason")
        .arg("owner reviewed")
        .text(0);
    // Unsigned attestation must be rejected when --require-attestation is passed.
    let state_att = f.dir("state/attestations");
    let fp = attestation::capture_tree_fingerprint(&f.repo()).unwrap();
    let repo_h = attestation::repo_hash(&f.repo());
    let unsigned = json!({
        "runId": "ORCH-1", "timestamp": 1700000000, "repoHash": repo_h,
        "source": "trusted_verify_cmd", "official": true, "valid": true,
        "dirtyDuringVerify": false, "executionMode": "in_place",
        "treeHash": fp.tree_hash, "excludeHash": fp.exclude_hash, "cmdHash": "0".repeat(64),
        "exitCode": 0, "timedOut": false, "testFilesChanged": false
    });
    files!(state_att.join(format!("{repo_h}.json")) => serde_json::to_string(&unsigned).unwrap());
    let att_body = check(&f, 1, "--require-attestation");
    assert_eq!(att_body["stage"], "deterministic_gate");
    // --require-verify --json must keep stdout strictly valid JSON (no verify banner pollution).
    let ver_body = check(&f, 0, "--allow-unattested --require-verify");
    assert_eq!(ver_body["stage"], "signed_merge_ready");
}

#[cfg(target_os = "macos")]
fn sandbox_transaction_fixture() -> Sandbox {
    use std::os::unix::fs::PermissionsExt;
    let f = Sandbox::new();
    let bin = f.dir("bin");
    let write_script = |name: &str, body: &str| {
        let p = bin.join(name);
        write_file(&p, format!("#!/bin/sh\n{body}\n"));
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    };
    f.dir("repo/src");
    f.write("src/lib.rs", "pub fn v() -> i32 { 1 }\n");
    f.commit("init");
    let stub_clean = write_script(
        "stub-clean",
        r#"printf 'pub fn v() -> i32 { 2 }\n' > src/lib.rs"#,
    );
    let stub_bad_git = write_script("stub-bad-git", r#"echo '[core]' >> .git/config || exit 9"#);
    let cfg = format!(
        r#"engines.clean = {{ kind = "cli", tier = "fast", command = "{}", args = [] }}
engines.badgit = {{ kind = "cli", tier = "fast", command = "{}", args = [] }}
"#,
        stub_clean.display(),
        stub_bad_git.display()
    );
    f.config(cfg);
    f
}

#[cfg(target_os = "macos")]
#[test]
fn run_sandbox_and_tx_block_git_write_persist_receipt_and_preserve_attestation() {
    let f = sandbox_transaction_fixture();
    // 1. Clean sandboxed tx commits and persists a signed receipt verifiable by CLI.
    let ok = f.exec("run --engine clean --mode write --workdir . --prompt update --sandbox enforce --tx enforce");
    assert_eq!(ok.status.code(), Some(0), "stderr={}", stderr(&ok));
    let err = stderr(&ok);
    contains(&err, "[ORCH-TX] status=COMMITTED");
    let receipt_path: PathBuf = err
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("receipt="))
        .map(PathBuf::from)
        .expect("missing receipt= path in stderr");
    assert!(receipt_path.is_file());
    let verified = f
        .command()
        .args([
            "receipt",
            "verify",
            &receipt_path.to_string_lossy(),
            "--key",
            &f.0.join("settings/receipt.key").to_string_lossy(),
        ])
        .exec();
    assert_eq!(verified.status.code(), Some(0));
    // 2. Worker attempting .git/config write is blocked by Seatbelt inside tx,
    //    and a pre-existing signed live attestation survives TX_ROLLED_BACK untouched.
    let prior_lib = read(f.repo().join("src/lib.rs"));
    let repo_h = attestation::repo_hash(&f.repo());
    let fp = attestation::capture_tree_fingerprint(&f.repo()).unwrap();
    let att_path =
        f.0.join("state/attestations")
            .join(format!("{repo_h}.json"));
    let seeded_att = attestation::VerificationAttestation {
        run_id: "ORCH-SEED".into(),
        timestamp: 1_700_000_000,
        repo_hash: repo_h,
        source: attestation::GateSource::TrustedVerifyCmd,
        official: true,
        valid: true,
        dirty_during_verify: false,
        execution_mode: attestation::VerifyExecutionMode::InPlace,
        tree_hash: fp.tree_hash,
        exclude_hash: fp.exclude_hash,
        cmd_hash: "0".repeat(64),
        exit_code: 0,
        timed_out: false,
        test_files_changed: false,
        receipt_sig: None,
        receipt_key_id: None,
    };
    attestation::save_signed_attestation(
        &f.0.join("state"),
        &f.0.join("settings/receipt.key"),
        &seeded_att,
    )
    .unwrap();
    let prior_att_bytes = fs::read(&att_path).unwrap();
    let blocked = f
        .worker("--engine badgit", "write", "tamper git")
        .words("--sandbox enforce --tx enforce")
        .exec();
    assert_ne!(blocked.status.code(), Some(0));
    assert_eq!(read(f.repo().join("src/lib.rs")), prior_lib);
    assert_eq!(fs::read(&att_path).unwrap(), prior_att_bytes);
}

#[test]
fn bug_check_cli_reports_and_enforces_fail_on_severities() {
    let f = Sandbox::new();
    f.dir("repo/src");
    files!(f.repo().join("src/clean.rs") => "pub fn safe(x: Option<i32>) -> i32 {\n    x.unwrap_or(0)\n}\n");
    f.commit("chore: seed clean file");
    let clean_body = f.json(0, "bug-check . --full --fail-on p2 --json");
    assert_eq!(clean_body["reportOnly"], true);
    assert_eq!(clean_body["summary"]["totalFindings"], 0);
    files!(f.repo().join("src/p1_only.rs") => "pub fn risky(x: Option<i32>) -> i32 {\n    x.unwrap()\n}\n");
    let p1_body = f.json(0, "bug-check . --full --json");
    assert_eq!(p1_body["summary"]["p0"], 0);
    assert!(p1_body["summary"]["p1"].as_u64().unwrap() >= 1);
    f.text(0, "bug-check . --full --fail-on p0");
    f.text(1, "bug-check . --full --fail-on p1");
    f.write("src/p0_bad.rs", "pub fn bad(b: Vec<u8>) -> String {\n    // SAFETY: test fixture\n    unsafe { String::from_utf8_unchecked(b) }\n}\n");
    let p0_body = f.json(1, "bug-check . --full --fail-on p0 --json");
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
    f.config("[[protected_paths]]\npath = '~/.gemini'\n");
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
    f.config(
        "[[protected_paths]]\npath = '~/Applications/Chain Home Control.app'\n\
         [[protected_paths]]\npath = '~/Library/LaunchAgents'\n",
    );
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
        f.dir("repo/src");
        f.write(file, "pub fn example() {}\n");
        seed_pair(&f, "ORCH-IMPL-MATCH", "ORCH-AUDIT-MATCH");
        let result = check(&f, code, "--allow-unattested");
        assert_eq!(result["stage"], stage, "{file}");
        assert_eq!(result["missingHumanGates"], missing, "{file}");
    }
}

#[test]
fn pipeline_wave2_ledger_audit_base_ref_binary_and_signed_approval_regressions() {
    // 1. Self-reported pool names without a ledger audit run -> ready=false, no receipt.
    {
        let f = source_repo();
        let receipt_out = f.0.join("no-audit-receipt.json");
        let body = emit(&f, &receipt_out).json(1);
        fields!(body; "stage" => "cross_vendor_audit", "ready" => false);
        assert!(array(&body["reasons"])
            .iter()
            .any(|r| r == "unverified_cross_vendor_audit: no matching ledger audit run found"));
        assert!(!receipt_out.exists());
        // Same-family run lied about via --audit-run-id -> halted.
        seed_ledger_worker_run(&f, "ORCH-SAME-FAM", "codex");
        let lied_body = check(&f, 1, "--audit-run-id ORCH-SAME-FAM --allow-unattested");
        fields!(lied_body; "stage" => "halted", "ready" => false);
    }
    // 2. Auth file committed + clean tree + no --base -> ready=false and automerge eligible=false.
    {
        let f = Sandbox::new();
        f.dir("repo/src");
        f.write("src/login.rs", "pub fn login() {}\n");
        f.commit("commit auth file");
        seed_ledger_worker_run(&f, "ORCH-AUDIT-CLEAN", "agy-deep");
        let receipt_out = f.0.join("clean-receipt.json");
        let body = emit(&f, &receipt_out).json(1);
        assert_eq!(body["ready"], false);
        reason(&body, "base_ref_required:");
        assert!(!receipt_out.exists());
        let auto_body = f.json(1, "check-automerge --json");
        assert_eq!(auto_body["eligible"], false);
        reason(&auto_body, "base_ref_required:");
    }
    // 3. Binary-only change -> DeterministicGate halt (ready=false), no receipt.
    {
        let f = Sandbox::new();
        seed_ledger_worker_run(&f, "ORCH-AUDIT-BIN", "agy-deep");
        f.write("blob.bin", b"\x00\x01\x02binary");
        let receipt_out = f.0.join("bin-receipt.json");
        let body = emit(&f, &receipt_out).json(1);
        fields!(body; "stage" => "deterministic_gate", "ready" => false);
        assert!(!receipt_out.exists());
    }
    check_owner_approval();
}
fn check_owner_approval() {
    let f = Sandbox::new();
    f.dir("repo/src");
    f.write("src/login.rs", "pub fn login() {}\n");
    seed_pair(&f, "ORCH-IMPL-4", "ORCH-AUDIT-4");
    // Worker cannot call pipeline approve.
    let token = ledger::issue_leaf_token_for(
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
        .words("pipeline approve --workdir . --gate auth")
        .exec();
    assert!(!worker_approve.status.success());
    // Unsigned --approve-gate fails and emits no receipt.
    let receipt_out = f.0.join("merge-receipt.json");
    let unsigned_body = receipt_check(
        &f,
        "--impl-run-id ORCH-IMPL-4 --audit-run-id ORCH-AUDIT-4 --approve-gate auth",
        &receipt_out,
        1,
    );
    assert_eq!(unsigned_body["ready"], false);
    assert!(!receipt_out.exists());
    // Owner approves -> ready=true and MergeReceipt verifies.
    f.cli("pipeline approve --workdir . --gate auth --reason")
        .arg("verified auth diff")
        .text(0);
    let ready_body = receipt_check(
        &f,
        "--impl-run-id ORCH-IMPL-4 --audit-run-id ORCH-AUDIT-4",
        &receipt_out,
        0,
    );
    fields!(ready_body; "stage" => "signed_merge_ready", "ready" => true);
    assert!(receipt_out.is_file());
    let receipt_json = read_json(&receipt_out);
    fields!(receipt_json["payload"]; "implRunId" => "ORCH-IMPL-4",
            "auditRunId" => "ORCH-AUDIT-4", "humanApprovalMode" => "signed_approval");
    let verify_body = f
        .command()
        .args([
            "receipt",
            "verify",
            &receipt_out.to_string_lossy(),
            "--key",
            &f.0.join("settings/receipt.key").to_string_lossy(),
        ])
        .arg("--json")
        .json(0);
    assert_eq!(verify_body["valid"], true);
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
        let f = source_repo();
        seed_ledger_worker_run(&f, "ORCH-AUDIT-ONLY", "agy-deep");
        let body = check(&f, 1, "--allow-unattested");
        fields!(body; "stage" => "cross_vendor_audit", "ready" => false);
        reason(&body, "unverified_impl_run:");
    }
    // 3. Explicit --audit-run-id with mismatched pool (claude/anthropic vs requested agy-gemini) -> ready=false.
    {
        let f = source_repo();
        seed_ledger_worker_run_mode(&f, "ORCH-IMPL-MISMATCH", "codex", "write");
        seed_ledger_worker_run(&f, "ORCH-AUDIT-CLAUDE", "claude-opus");
        let body = check(
            &f,
            1,
            "--impl-run-id ORCH-IMPL-MISMATCH --audit-run-id ORCH-AUDIT-CLAUDE --allow-unattested",
        );
        fields!(body; "stage" => "cross_vendor_audit", "ready" => false);
    }
    // 4. --base HEAD -> ready=false with base_ref_equals_head.
    {
        let f = source_repo();
        f.commit("seed commit");
        seed_pair(&f, "ORCH-IMPL-HEAD", "ORCH-AUDIT-HEAD");
        let body = f.json(1, "pipeline check --workdir . --base HEAD --impl-pool openai --audit-pool agy-gemini --allow-unattested --json");
        fields!(body; "stage" => "deterministic_gate", "ready" => false);
        reason(&body, "base_ref_equals_head:");
    }
    // 5. Receipt path inside repo is rejected; overwriting an existing receipt is also rejected.
    {
        let f = source_repo();
        seed_pair(&f, "ORCH-IMPL-REC", "ORCH-AUDIT-REC");
        let inside_path = f.repo().join("merge-receipt.json");
        let inside_res = emit(&f, &inside_path).exec();
        assert!(!inside_res.status.success());
        assert!(!inside_path.exists());
        let outside_path = f.0.join("existing-receipt.json");
        write_file(&outside_path, "{\"existing\":true}\n");
        let overwrite_res = emit(&f, &outside_path).exec();
        assert!(!overwrite_res.status.success());
        assert_eq!(read(&outside_path), "{\"existing\":true}\n");
    }
}
fn check_signed_models() {
    let f = source_repo();
    let fp = attestation::capture_tree_fingerprint(&f.repo()).unwrap();
    let hash = &fp.tree_hash;
    let changed = "CHANGES_DETECTED";
    let unchanged = "NO_CHANGES_DETECTED";
    let check = |pool, implementation, audit, code| {
        let options =
            format!("--audit-pool {pool} --impl-run-id {implementation} --audit-run-id {audit}");
        f.cli("pipeline check --workdir . --impl-pool openai")
            .words(&options)
            .words("--allow-unattested --json")
            .json(code)
    };
    let ro = (
        "ORCH-IMPL-RO",
        "readonly",
        unchanged,
        "ORCH-AUDIT-OK",
        unchanged,
    );
    let wr = (
        "ORCH-IMPL-WR",
        "write",
        changed,
        "ORCH-AUDIT-CHANGED",
        changed,
    );
    for (imp, mode, verdict, audit, audit_result) in [ro, wr] {
        seed(&f, imp, "codex", "gpt-5.4", mode, verdict, hash);
        seed(
            &f,
            audit,
            "agy-deep",
            "gemini-3-pro",
            "readonly",
            audit_result,
            hash,
        );
        fields!(check("agy-gemini",imp,audit,1); "ready" => false);
    }
    for (id, model, code, stage, family) in [
        ("ORCH-AUDIT-3P-GPT", "gpt-5.4", 1, "halted", "openai"),
        (
            "ORCH-AUDIT-3P-CLAUDE",
            "claude-sonnet-4-6",
            0,
            "signed_merge_ready",
            "anthropic",
        ),
    ] {
        seed(&f, id, "agy-3p", model, "readonly", unchanged, hash);
        let body = check("agy-3p", "ORCH-IMPL-WR", id, code);
        fields!(body; "stage" => stage, "ready" => code == 0, "auditFamily" => family);
        if code == 1 {
            assert_eq!(body["implementFamily"], "openai");
        }
    }
}

#[test]
fn pipeline_wave5a_signed_ledger_tree_mode_model_family_base_config_and_receipt_tilde() {
    // 1. Forged unsigned events via `record-worker` are REJECTED (ready=false, no receipt).
    {
        let f = source_repo();
        f.text(0, "record-worker --run-id ORCH-FORGE-IMPL --mode write --engine codex --workdir . --verdict CHANGES_DETECTED --exit-code 0");
        f.text(0, "record-worker --run-id ORCH-FORGE-AUDIT --mode readonly --engine agy-deep --workdir . --verdict NO_CHANGES_DETECTED --exit-code 0");
        let receipt_out = f.0.join("forged-receipt.json");
        let body = receipt_check(
            &f,
            "--impl-run-id ORCH-FORGE-IMPL --audit-run-id ORCH-FORGE-AUDIT",
            &receipt_out,
            1,
        );
        fields!(body; "stage" => "cross_vendor_audit", "ready" => false);
        assert!(!receipt_out.exists());
    }
    // 2. Signed impl (write) + signed audit (readonly, NO_CHANGES_DETECTED) with matching
    //    tree_hash -> ready=true and `--emit-receipt ~/merge.json` expands `~` to HOME.
    {
        let f = source_repo();
        seed_pair(&f, "ORCH-5A-IMPL", "ORCH-5A-AUDIT");
        let body = check(
            &f,
            0,
            "--allow-unattested --emit-receipt ~/wave5a-merge-receipt.json",
        );
        fields!(body; "stage" => "signed_merge_ready", "ready" => true);
        assert!(f.0.join("home/wave5a-merge-receipt.json").is_file());
        assert!(!f.repo().join("~").exists());
        // 3. Editing the tree makes prior signed runs stale (tree_hash mismatch) -> ready=false.
        f.write("src/ok.rs", "pub fn ok() -> i32 { 1 }\n");
        let stale_body = check(
            &f,
            1,
            "--impl-run-id ORCH-5A-IMPL --audit-run-id ORCH-5A-AUDIT --allow-unattested",
        );
        assert_eq!(stale_body["ready"], false);
        assert!(array(&stale_body["reasons"])
            .iter()
            .any(|r| r.as_str().unwrap_or("").contains("tree_hash")));
    }
    check_signed_models();
    // 5. Removing custom static-audit rule in PR cannot bypass `pipeline check`.
    {
        let f = Sandbox::new();
        f.git(&["checkout", "-qb", "main"]);
        f.write(".chain-home.toml", "[[static_audit.custom_rules]]\nid = 'forbid_secret_call'\npattern = 'FORBIDDEN_CALL'\nmessage = 'blocked'\n");
        f.dir("repo/src");
        f.write("src/app.rs", "pub fn ok() {}\n");
        f.commit("base with custom rule");
        f.git(&["checkout", "-qb", "feature"]);
        fs::remove_file(f.repo().join(".chain-home.toml")).unwrap();
        f.write("src/app.rs", "pub fn ok() { /* FORBIDDEN_CALL */ }\n");
        f.commit("remove rule and add forbidden token");
        seed_pair(&f, "ORCH-BASE-IMPL", "ORCH-BASE-AUDIT");
        let body = f.json(1, "pipeline check --workdir . --base main --impl-pool openai --audit-pool agy-gemini --allow-unattested --json");
        fields!(body; "stage" => "deterministic_gate", "ready" => false);
    }
}

#[test]
fn bug_fix_gate_stop_hook_and_run_help_cli() {
    let f = Sandbox::new();
    f.dir("repo/src");
    files!(f.repo().join("src/lib.rs") => "pub fn safe(x: Option<i32>) -> i32 {\n    x.unwrap_or(0)\n}\n");
    f.commit("seed clean");
    f.config("exempt_paths = []\n[bug_fix_gate]\nenabled = true\nfail_on = \"p1\"\n");
    files!(f.repo().join("src/lib.rs") => "pub fn buggy(x: Option<i32>) -> i32 {\n    x.unwrap()\n}\n");
    let payload = json!({
        "cwd": f.repo(),
        "session_id": "cli-bug-gate",
        "last_assistant_message": "수정 완료했습니다."
    });
    let blocked = send_hook(f.command().words("hook Stop --host claude"), &payload);
    assert_eq!(blocked["decision"], "block");
    assert!(string(&blocked["reason"]).contains("crash_rust_unwrap"));
    files!(f.repo().join("src/lib.rs") => "pub fn buggy(x: Option<i32>) -> i32 {\n    x.unwrap_or(0)\n}\n");
    let allowed = send_hook(f.command().words("hook Stop --host claude"), &payload);
    assert_eq!(allowed, json!({}));
    let help_text = f.text(0, "run --help");
    contains(&help_text, "--bug-gate");
}

#[cfg(unix)]
#[test]
fn broken_pipe_on_stdout_exits_silently_without_panic() {
    use std::io::Read;
    let f = Sandbox::new();
    f.dir("repo/src");
    let body: String = (0..250)
        .map(|i| format!("pub fn f{i}(x: Option<i32>) -> i32 {{ x.unwrap() }}\n"))
        .collect();
    f.write("src/noisy.rs", body);
    f.commit("seed noisy findings");
    for args in [
        &["bug-check", ".", "--full", "--json"][..],
        &["bug-check", ".", "--full"][..],
    ] {
        let mut child = f.command().args(args).piped();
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
    let f = source_repo();
    seed_pair(&f, "ORCH-DEF-IMPL", "ORCH-DEF-AUDIT");
    // Default pipeline check (neither flag) blocks SignedMergeReady when attestation is absent.
    let default_body = check(&f, 1, "");
    fields!(default_body; "stage" => "deterministic_gate", "ready" => false);
    assert!(array(&default_body["reasons"])
        .iter()
        .any(|r| r == "official fresh signed attestation required"));
    // Conflicting flags fail clap validation.
    f.text(2, "pipeline check --workdir . --impl-pool openai --audit-pool agy-gemini --require-attestation --allow-unattested");
    // Explicit opt-out allows SignedMergeReady.
    let opt_out_body = check(&f, 0, "--allow-unattested");
    fields!(opt_out_body; "stage" => "signed_merge_ready", "ready" => true);
    // static-audit --allow-skipped prints PASS (skipped allowed) instead of FAIL (0건).
    f.write("sample.bin", b"a\0b");
    let allowed = f.text(0, "static-audit --allow-skipped");
    let pass_msg = "[STATIC-DIFF-AUDIT] PASS (skipped allowed)";
    assert!(allowed.contains(pass_msg), "{allowed}");
    excludes(&allowed, "FAIL (0건)");
}
