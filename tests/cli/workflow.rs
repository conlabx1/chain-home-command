use super::*;

#[test]
fn broken_engine_launch_failure_isolates_and_switches_to_healthy_engine() {
    let f = Sandbox::new();
    let broken_hits = f.0.join("broken.hits");
    let healthy_hits = f.0.join("healthy.hits");
    let broken = mock!(f, "broken-cli";
        &format!("echo hit >> '{}'\nprintf 'Error: Missing optional dependency @openai/codex-darwin-arm64\\n' >&2\nexit 1", broken_hits.display()));
    let healthy = mock!(f, "healthy-cli";
        &format!("echo hit >> '{}'\ncat >/dev/null\nprintf 'healthy ok\\n'", healthy_hits.display()));
    engines!(f;
        "broken-eng" => r#"kind = "cli", tier = "fast", provider_pool = "openai", priority = 1, command = {broken:?}"#,
        "healthy-eng" => r#"kind = "cli", tier = "fast", provider_pool = "agy-gemini", priority = 2, command = {healthy:?}"#,
    );
    let first = f.worker("--tier fast", "readonly", "review code").exec();
    let out1 = stdout(&first, 0);
    let err1 = stderr(&first);
    contains(&out1, "healthy ok");
    contains(&err1, "[ORCH-ENGINE-UNHEALTHY] engine=broken-eng");
    assert_eq!(read(&broken_hits).lines().count(), 1);
    assert_eq!(read(&healthy_hits).lines().count(), 1);
    let health = read_json(f.0.join("state/engine-health.json"));
    assert!(string(&health["unhealthy"]["broken-eng"]["reason"])
        .contains("Missing optional dependency"));
    let second = f.worker("--tier fast", "readonly", "review again").exec();
    let out2 = stdout(&second, 0);
    contains(&out2, "healthy ok");
    assert_eq!(read(&broken_hits).lines().count(), 1);
    assert_eq!(read(&healthy_hits).lines().count(), 2);
}
fn write_tier_escalation_config(f: &Sandbox, fast_bin: &Path, deep_bin: &Path, sec_bin: &Path) {
    engines!(f;
        "fast-eng" => r#"kind = "cli", tier = "fast", provider_pool = "openai", priority = 10, command = {fast_bin:?}"#,
        "deep-eng" => r#"kind = "cli", tier = "deep", provider_pool = "agy-gemini", priority = 10, command = {deep_bin:?}"#,
        "sec-eng" => r#"kind = "cli", tier = "security", provider_pool = "anthropic-mythos", priority = 10, command = {sec_bin:?}"#,
    );
}
fn assert_escalated_handoff_evidence(f: &Sandbox, deep_prompt: &Path, sec_hits: &Path) {
    let received = read(deep_prompt);
    assert_text!(received; "[CHAIN-HOME TURN-0 SNAPSHOT]", "implement feature",
        "[CHAIN-HOME EVIDENCE HANDOFF]", "reason: gate_failed",
        "gate_cmd: grep -q '^fixed$' work.txt", !"PRIOR_STDOUT_SHOULD_NOT_CARRY_OVER");
    assert!(!sec_hits.exists());
    let handoff = f.json(0, "handoff --json");
    fields!(handoff; "reason" => "gate_failed", "gateCmd" => "grep -q '^fixed$' work.txt");
    let final_event = f.latest_worker();
    fields!(final_event; "gatePassed" => true, "gateRetries" => 1, "escalated" => true);
}

#[test]
fn gate_failure_retries_with_handoff_and_escalates_fast_to_deep_but_never_security() {
    let f = Sandbox::new();
    let deep_prompt = f.0.join("deep-prompt.txt");
    let sec_hits = f.0.join("sec.hits");
    let fast_bin = mock!(f, "fast-cli";
        "cat >/dev/null\nprintf 'draft\\n' > work.txt\nprintf 'PRIOR_STDOUT_SHOULD_NOT_CARRY_OVER\\n'");
    let deep_bin = mock!(f, "deep-cli";
        &format!("cat > '{}'\nprintf 'fixed\\n' > work.txt\nprintf 'deep fixed\\n'", deep_prompt.display()));
    let sec_bin = mock!(f, "sec-cli";
        &format!("echo sec >> '{}'\ncat >/dev/null", sec_hits.display()));
    write_tier_escalation_config(&f, &fast_bin, &deep_bin, &sec_bin);
    let run = f
        .worker("--tier fast", "write", "implement feature")
        .args(["--turn0", "--gate", "grep -q '^fixed$' work.txt"])
        .words("--gate-retries 2 --escalate")
        .exec();
    let out = stdout(&run, 0);
    let err = stderr(&run);
    contains(&out, "deep fixed");
    assert_text!(err; "[ORCH-GATE] status=FAIL",
        "[ORCH-ESCALATE] fast -> deep engine=deep-eng", "[ORCH-GATE] status=PASS");
    assert_escalated_handoff_evidence(&f, &deep_prompt, &sec_hits);
    let deep_fail = f
        .worker("--tier deep", "write", "still failing")
        .args(["--gate", "exit 1"])
        .words("--gate-retries 1 --escalate")
        .exec();
    assert_eq!(deep_fail.status.code(), Some(1));
    assert!(!sec_hits.exists());
}

#[test]
fn gate_final_failure_exits_one_even_when_worker_exits_zero() {
    let f = Sandbox::new();
    let ok_bin = mock!(f, "ok-cli";
        "cat >/dev/null\nprintf 'done\\n' > a.txt\nprintf 'worker ok\\n'");
    f.worker_config(format!(
        "[engines.ok-eng]\nkind = 'cli'\ncommand = '{}'\n",
        ok_bin.display()
    ));
    let out = f
        .worker("--engine ok-eng", "write", "write a")
        .args(["--gate", "printf 'gate check failed\\n' >&2; exit 2"])
        .words("--gate-retries 0")
        .exec();
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert_text!(err; "[ORCH-GATE] status=FAIL exit_code=2", "gate check failed");
    let final_event = f.latest_worker();
    fields!(final_event; "gatePassed" => false, "exitCode" => 1);
}

#[test]
fn preflight_and_handoff_cli_json_smoke_checks() {
    let f = Sandbox::new();
    f.write("Cargo.toml", "[package]\nname = 'demo'\n");
    let ok_bin = mock!(f, "ok-ver"; "printf 'ok-ver 1.0.0\\n'");
    let bad_bin = mock!(f, "bad-ver"; "printf 'dyld: library not loaded\\n' >&2\nexit 1");
    engines!(f;
        "ok-eng" => r#"kind = "cli", tier = "fast", command = {ok_bin:?}"#,
        "bad-eng" => r#"kind = "cli", tier = "fast", command = {bad_bin:?}"#,
    );
    let first = f.json(0, "preflight --engine ok-eng --json");
    assert_eq!(first["passed"], true);
    fields!(first["engines"][0]; "ok" => true, "cached" => false);
    assert!(string(&first["turn0Snapshot"]).contains("cargo test"));
    let second = f.json(0, "preflight --engine ok-eng --json");
    assert_eq!(second["passed"], true);
    assert_eq!(second["engines"][0]["cached"], true);
    let failed_json = f.json(1, "preflight --engine bad-eng --json");
    assert_eq!(failed_json["passed"], false);
    fields!(failed_json["engines"][0]; "ok" => false, "unhealthy" => true);
}

#[test]
fn session_start_hook_injects_turn0_snapshot_only_when_enabled() {
    let f = Sandbox::new();
    f.write(".chain-home", "");
    f.write("Cargo.toml", "[package]\nname = 'demo'\n");
    f.write(".env", "API_KEY=secret\n");
    f.config("exempt_paths = []\n");
    let payload = json!({"cwd": f.repo(), "session_id": "turn0-test"});
    let off = hook(f.command(), "SessionStart", &payload);
    let off_ctx = string(&off["hookSpecificOutput"]["additionalContext"]);
    excludes(off_ctx, "[CHAIN-HOME TURN-0 SNAPSHOT]");
    f.config("exempt_paths = []\n[workflow]\nturn0_snapshot = true\nturn0_max_lines = 15\n");
    let on = hook(f.command(), "SessionStart", &payload);
    let on_ctx = string(&on["hookSpecificOutput"]["additionalContext"]);
    assert_text!(on_ctx; "[CHAIN-HOME TURN-0 SNAPSHOT]", "cargo test", !".env");
    let unmanaged = f.dir("unmanaged-dir");
    write_file(unmanaged.join("Cargo.toml"), "[package]\nname = 'x'\n");
    let unmanaged_payload = json!({"cwd": unmanaged, "session_id": "turn0-unmanaged"});
    let unmanaged_out = hook(f.command(), "SessionStart", &unmanaged_payload);
    assert!(
        !unmanaged_out
            .to_string()
            .contains("[CHAIN-HOME TURN-0 SNAPSHOT]"),
        "{unmanaged_out}"
    );
}

#[test]
fn exit0_rate_limit_fallback_exhaustion_still_runs_failing_gate() {
    let f = Sandbox::new();
    let limited_bin =
        mock!(f, "limited-cli"; "cat >/dev/null\nprintf 'rate limit reached\\n'\nexit 0");
    engines!(f;
        "limited-eng" => r#"kind = "cli", tier = "fast", provider_pool = "openai", command = {limited_bin:?}, fallback_on_exit0_pattern = "rate limit reached""#,
    );
    let err = f
        .worker("--tier fast", "write", "do work")
        .args(["--gate", "exit 1"])
        .words("--gate-retries 0")
        .errors(1);
    contains(&err, "[ORCH-GATE] status=FAIL");
    assert_eq!(f.latest_worker()["gatePassed"], false);
}

#[test]
fn preflight_fails_closed_when_no_targets_match() {
    let f = Sandbox::new();
    f.config("");
    let report = f.json(1, "preflight --tier security --json");
    fields!(report; "passed" => false, "reason" => "no matching engines available");
    assert_eq!(array(&report["engines"]).len(), 0);
}

#[test]
fn escalation_preflight_skips_broken_upper_engine_and_records_prior_gate_failure() {
    let f = Sandbox::new();
    let fast_bin = mock!(f, "fast-ok";
        "if [ \"${1:-}\" = \"--version\" ]; then printf '1.0\\n'; exit 0; fi\ncat >/dev/null\nprintf 'draft\\n' > work.txt");
    let broken_deep = mock!(f, "deep-bad"; "printf 'dyld: library not loaded\\n' >&2\nexit 1");
    let failing_deep = mock!(f, "deep-nonzero";
        "if [ \"${1:-}\" = \"--version\" ]; then printf '1.0\\n'; exit 0; fi\ncat >/dev/null\nprintf 'runtime crash\\n' >&2\nexit 2");
    engines!(f;
        "fast-eng" => r#"kind = "cli", tier = "fast", provider_pool = "openai", priority = 10, command = {fast_bin:?}"#,
        "deep-bad" => r#"kind = "cli", tier = "deep", provider_pool = "agy-gemini", priority = 1, command = {broken_deep:?}"#,
        "deep-ok" => r#"kind = "cli", tier = "deep", provider_pool = "agy-gemini", priority = 2, command = {failing_deep:?}"#,
    );
    let err = f
        .worker("--tier fast", "write", "do task")
        .args(["--preflight", "--gate", "exit 1"])
        .words("--gate-retries 1 --escalate")
        .errors(2);
    contains(&err, "[ORCH-PREFLIGHT-SKIP] engine=deep-bad");
    contains(&err, "[ORCH-ESCALATE] fast -> deep engine=deep-ok");
    assert_eq!(f.latest_worker()["gatePassed"], false);
}

#[test]
fn readonly_mode_warns_when_gate_flag_is_passed() {
    let f = Sandbox::new();
    let ok_bin = mock!(f, "ok-ro"; "cat >/dev/null\nprintf 'reviewed\\n'");
    f.worker_config(format!(
        "[engines.ok-ro]\nkind = 'cli'\ncommand = '{}'\n",
        ok_bin.display()
    ));
    let err = f
        .cli("run --engine ok-ro --mode readonly --workdir . --prompt review --gate")
        .arg("exit 1")
        .errors(0);
    contains(&err, "[ORCH-GATE-SKIP]");
}

#[test]
fn non_git_write_does_not_quarantine_on_launch_pattern_and_rate_limit_beats_quarantine() {
    let f = Sandbox::new();
    let nongit = f.dir("nongit-work");
    let err_bin = mock!(f, "err-cli";
        "cat >/dev/null\nprintf 'modified' > note.txt\nprintf 'Error: Missing optional dependency foo\\n' >&2\nexit 1");
    let rl_bin = mock!(f, "rl-cli";
        "cat >/dev/null\nprintf '429 Too Many Requests: Cannot find module foo\\n' >&2\nexit 1");
    engines!(f;
        "err-eng" => r#"kind = "cli", tier = "fast", provider_pool = "openai", command = {err_bin:?}"#,
        "rl-eng" => r#"kind = "cli", tier = "fast", provider_pool = "agy-gemini", command = {rl_bin:?}"#,
    );
    let non_git_out = f
        .cli("run --engine err-eng --mode write --workdir")
        .arg(&nongit)
        .words("--prompt edit")
        .exec();
    assert_eq!(non_git_out.status.code(), Some(1));
    assert!(!f.0.join("state/engine-health.json").exists());
    f.text(
        1,
        "run --engine rl-eng --mode readonly --workdir . --prompt review",
    );
    assert!(!f.0.join("state/engine-health.json").exists());
}

#[test]
fn untrusted_deletion_guard_reports_counts_without_filenames() {
    let f = Sandbox::new();
    for i in 1..=3 {
        f.write(format!("DELETE_CANARY_{i}.txt"), "base\n");
    }
    f.commit("base");
    let engine_cfg = "[engines.stub]\nkind='cli'\nprovider_pool='anthropic'\ncommand='/bin/sh'\nargs=['-c', 'cat >/dev/null; rm -f DELETE_CANARY_*.txt']\n".to_owned();
    f.config(format!("[policy]\nsandbox_mode = \"off\"\n[policy.capabilities.untrusted]\nfs_write = true\n{engine_cfg}"));
    let result =
        f.exec("run --engine stub --mode write --workdir . --prompt edit --untrusted --isolated");
    if !chain_home_command::testing::detect_sandbox_support().is_supported() {
        assert_eq!(result.status.code(), Some(2));
        return;
    }
    let out = stdout(&result, 2);
    let err = stderr(&result);
    assert!(out.contains("EXCESSIVE_DELETION"));
    assert_text!(err; "[ORCH-DELETION-GUARD]", "deleted_files=3");
    assert!(!out.contains("DELETE_CANARY") && !err.contains("DELETE_CANARY"));
}
fn assert_untrusted_isolation_modes(f: &Sandbox) {
    let untrusted = |mode, prompt| {
        let mut cmd = f.worker("--engine untrusted-eng", mode, prompt);
        cmd.env_remove("CHAIN_HOME_ISOLATED").arg("--untrusted");
        cmd
    };
    // Both write access and running a gate require confirmed isolation.
    for (mode, prompt) in [("write", "edit"), ("readonly", "review")] {
        let mut cmd = untrusted(mode, prompt);
        if mode == "readonly" {
            cmd.args(["--gate", "exit 1"]);
        }
        let blocked = cmd.exec();
        assert_eq!(blocked.status.code(), Some(2));
        if mode == "write" {
            contains(
                &stderr(&blocked),
                "untrusted write or gate execution requires confirmed isolation",
            );
        }
        assert!(!f.repo().join("work.txt").exists());
        assert!(!String::from_utf8_lossy(&blocked.stdout).contains("ok"));
    }
    let readonly_ok = untrusted("readonly", "safe review").arg("--turn0").exec();
    if !chain_home_command::testing::detect_sandbox_support().is_supported() {
        assert_eq!(readonly_ok.status.code(), Some(2));
        return;
    }
    let prompt_ro = stdout(&readonly_ok, 0);
    assert_text!(prompt_ro; !"[CHAIN-HOME TURN-0 SNAPSHOT]", "safe review");
    // Untrusted write succeeds with --isolated flag as well.
    let isolated_flag_ok = untrusted("write", "isolated write")
        .arg("--isolated")
        .exec();
    assert_eq!(isolated_flag_ok.status.code(), Some(0));
}

#[test]
fn untrusted_mode_requires_isolation_disables_turn0_and_strips_raw_gate_output() {
    let f = Sandbox::new();
    let engine_cfg = "[engines.untrusted-eng]\nkind = 'cli'\ncommand = '/bin/sh'\nargs = ['-c', \"cat; printf 'draft\\\\n' >> work.txt; printf 'ok\\\\n'\"]\n".to_owned();
    f.config(format!("[policy]\nsandbox_mode = \"off\"\n[policy.capabilities.untrusted]\nfs_write = true\n{engine_cfg}"));
    assert_untrusted_isolation_modes(&f);
    if !chain_home_command::testing::detect_sandbox_support().is_supported() {
        return;
    }
    // Untrusted write+gate succeeds with CHAIN_HOME_ISOLATED=1 and suppresses raw gate canary.
    let isolated_out = f
        .worker("--engine untrusted-eng", "write", "fix bug")
        .env("CHAIN_HOME_ISOLATED", "1")
        .words("--untrusted --turn0 --gate")
        .arg("printf 'GATE_CANARY_INJECTION\\n' >&2; exit 2")
        .words("--gate-retries 1")
        .exec();
    let retry_prompt = stdout(&isolated_out, 1);
    let err = stderr(&isolated_out);
    assert_text!(err; "[ORCH-GATE-OUTPUT-SUPPRESSED]", !"GATE_CANARY_INJECTION");
    assert_text!(retry_prompt; "untrusted_target: true", "gate_exit_code: 2",
        !"GATE_CANARY_INJECTION", !"[CHAIN-HOME TURN-0 SNAPSHOT]");
    let handoff = f.json(0, "handoff --json");
    fields!(handoff; "untrustedTarget" => true, "diffStat" => "", "gateOutput" => "");
    assert!(handoff.get("gateCmd").is_none());
    let label = format!(
        "file-{}",
        &format!("{:x}", Sha256::digest(b"work.txt"))[..12]
    );
    fields!(handoff; "branch" => "untrusted", "changedFiles" => json!([label]));
    assert_eq!(handoff["changedFileHashes"][0]["path"], label);
    assert!(retry_prompt.contains(&label));
    assert!(!retry_prompt.contains("work.txt"));
    assert!(!handoff.to_string().contains("work.txt"));
}
