use super::*;

#[test]
fn broken_engine_launch_failure_isolates_and_switches_to_healthy_engine() {
    let f = Sandbox::new();
    let broken_hits = f.0.join("broken.hits");
    let healthy_hits = f.0.join("healthy.hits");
    let broken = mock(
        &f,
        "broken-cli",
        &format!(
            "echo hit >> '{}'\nprintf 'Error: Missing optional dependency @openai/codex-darwin-arm64\\n' >&2\nexit 1",
            broken_hits.display()
        ),
        "",
    );
    let healthy = mock(
        &f,
        "healthy-cli",
        &format!(
            "echo hit >> '{}'\ncat >/dev/null\nprintf 'healthy ok\\n'",
            healthy_hits.display()
        ),
        "",
    );
    fs::write(
        f.0.join("settings/config.toml"),
        format!(
            r#"
[policy]
sandbox_mode = "off"

[engines.broken-eng]
kind = "cli"
tier = "fast"
provider_pool = "openai"
priority = 1
command = "{}"

[engines.healthy-eng]
kind = "cli"
tier = "fast"
provider_pool = "agy-gemini"
priority = 2
command = "{}"
"#,
            broken.display(),
            healthy.display()
        ),
    )
    .unwrap();

    let first = f.run(&[
        "run",
        "--tier",
        "fast",
        "--mode",
        "readonly",
        "--workdir",
        ".",
        "--prompt",
        "review code",
    ]);
    let out1 = stdout(&first, 0);
    let err1 = String::from_utf8_lossy(&first.stderr);
    assert!(out1.contains("healthy ok"), "{out1}");
    assert!(
        err1.contains("[ORCH-ENGINE-UNHEALTHY] engine=broken-eng"),
        "{err1}"
    );
    assert_eq!(fs::read_to_string(&broken_hits).unwrap().lines().count(), 1);
    assert_eq!(
        fs::read_to_string(&healthy_hits).unwrap().lines().count(),
        1
    );

    let health: Value =
        serde_json::from_slice(&fs::read(f.0.join("state/engine-health.json")).unwrap()).unwrap();
    assert!(health["unhealthy"]["broken-eng"]["reason"]
        .as_str()
        .unwrap()
        .contains("Missing optional dependency"));

    let second = f.run(&[
        "run",
        "--tier",
        "fast",
        "--mode",
        "readonly",
        "--workdir",
        ".",
        "--prompt",
        "review again",
    ]);
    let out2 = stdout(&second, 0);
    assert!(out2.contains("healthy ok"), "{out2}");
    assert_eq!(fs::read_to_string(&broken_hits).unwrap().lines().count(), 1);
    assert_eq!(
        fs::read_to_string(&healthy_hits).unwrap().lines().count(),
        2
    );
}

fn write_tier_escalation_config(f: &Sandbox, fast_bin: &Path, deep_bin: &Path, sec_bin: &Path) {
    fs::write(
        f.0.join("settings/config.toml"),
        format!(
            r#"
[policy]
sandbox_mode = "off"

[engines.fast-eng]
kind = "cli"
tier = "fast"
provider_pool = "openai"
priority = 10
command = "{}"

[engines.deep-eng]
kind = "cli"
tier = "deep"
provider_pool = "agy-gemini"
priority = 10
command = "{}"

[engines.sec-eng]
kind = "cli"
tier = "security"
provider_pool = "anthropic-mythos"
priority = 10
command = "{}"
"#,
            fast_bin.display(),
            deep_bin.display(),
            sec_bin.display()
        ),
    )
    .unwrap();
}

fn latest_worker_run_event(f: &Sandbox) -> Value {
    let ledger_text = fs::read_to_string(f.0.join("state/ledger.jsonl")).unwrap();
    ledger_text
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .rfind(|v| v["event"] == "worker_run")
        .unwrap()
}

fn assert_escalated_handoff_evidence(f: &Sandbox, deep_prompt: &Path, sec_hits: &Path) {
    let received = fs::read_to_string(deep_prompt).unwrap();
    assert!(
        received.contains("[CHAIN-HOME TURN-0 SNAPSHOT]"),
        "{received}"
    );
    assert!(received.contains("implement feature"), "{received}");
    assert!(
        received.contains("[CHAIN-HOME EVIDENCE HANDOFF]"),
        "{received}"
    );
    assert!(received.contains("reason: gate_failed"), "{received}");
    assert!(
        received.contains("gate_cmd: grep -q '^fixed$' work.txt"),
        "{received}"
    );
    assert!(
        !received.contains("PRIOR_STDOUT_SHOULD_NOT_CARRY_OVER"),
        "{received}"
    );
    assert!(!sec_hits.exists());

    let handoff = json_output(f.run(&["handoff", "--json"]));
    assert_eq!(handoff["reason"], "gate_failed");
    assert_eq!(handoff["gateCmd"], "grep -q '^fixed$' work.txt");

    let final_event = latest_worker_run_event(f);
    assert_eq!(final_event["gatePassed"], true);
    assert_eq!(final_event["gateRetries"], 1);
    assert_eq!(final_event["escalated"], true);
}

#[test]
fn gate_failure_retries_with_handoff_and_escalates_fast_to_deep_but_never_security() {
    let f = Sandbox::new();
    let deep_prompt = f.0.join("deep-prompt.txt");
    let sec_hits = f.0.join("sec.hits");
    let fast_bin = mock(
        &f,
        "fast-cli",
        "cat >/dev/null\nprintf 'draft\\n' > work.txt\nprintf 'PRIOR_STDOUT_SHOULD_NOT_CARRY_OVER\\n'",
        "",
    );
    let deep_bin = mock(
        &f,
        "deep-cli",
        &format!(
            "cat > '{}'\nprintf 'fixed\\n' > work.txt\nprintf 'deep fixed\\n'",
            deep_prompt.display()
        ),
        "",
    );
    let sec_bin = mock(
        &f,
        "sec-cli",
        &format!("echo sec >> '{}'\ncat >/dev/null", sec_hits.display()),
        "",
    );
    write_tier_escalation_config(&f, &fast_bin, &deep_bin, &sec_bin);

    let run = f.run(&[
        "run",
        "--tier",
        "fast",
        "--mode",
        "write",
        "--workdir",
        ".",
        "--prompt",
        "implement feature",
        "--turn0",
        "--gate",
        "grep -q '^fixed$' work.txt",
        "--gate-retries",
        "2",
        "--escalate",
    ]);
    let out = stdout(&run, 0);
    let err = String::from_utf8_lossy(&run.stderr);
    assert!(out.contains("deep fixed"), "{out}");
    assert!(err.contains("[ORCH-GATE] status=FAIL"), "{err}");
    assert!(
        err.contains("[ORCH-ESCALATE] fast -> deep engine=deep-eng"),
        "{err}"
    );
    assert!(err.contains("[ORCH-GATE] status=PASS"), "{err}");
    assert_escalated_handoff_evidence(&f, &deep_prompt, &sec_hits);

    let deep_fail = f.run(&[
        "run",
        "--tier",
        "deep",
        "--mode",
        "write",
        "--workdir",
        ".",
        "--prompt",
        "still failing",
        "--gate",
        "exit 1",
        "--gate-retries",
        "1",
        "--escalate",
    ]);
    assert_eq!(deep_fail.status.code(), Some(1));
    assert!(!sec_hits.exists());
}

#[test]
fn gate_final_failure_exits_one_even_when_worker_exits_zero() {
    let f = Sandbox::new();
    let ok_bin = mock(
        &f,
        "ok-cli",
        "cat >/dev/null\nprintf 'done\\n' > a.txt\nprintf 'worker ok\\n'",
        "",
    );
    fs::write(
        f.0.join("settings/config.toml"),
        format!(
            "[engines.ok-eng]\nkind = 'cli'\ncommand = '{}'\n[policy]\nsandbox_mode = \"off\"\n",
            ok_bin.display()
        ),
    )
    .unwrap();
    let out = f.run(&[
        "run",
        "--engine",
        "ok-eng",
        "--mode",
        "write",
        "--workdir",
        ".",
        "--prompt",
        "write a",
        "--gate",
        "printf 'gate check failed\\n' >&2; exit 2",
        "--gate-retries",
        "0",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("[ORCH-GATE] status=FAIL exit_code=2"), "{err}");
    assert!(err.contains("gate check failed"), "{err}");

    let ledger_text = fs::read_to_string(f.0.join("state/ledger.jsonl")).unwrap();
    let final_event: Value = ledger_text
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .rfind(|v| v["event"] == "worker_run")
        .unwrap();
    assert_eq!(final_event["gatePassed"], false);
    assert_eq!(final_event["exitCode"], 1);
}

#[test]
fn preflight_and_handoff_cli_json_smoke_checks() {
    let f = Sandbox::new();
    fs::write(f.repo().join("Cargo.toml"), "[package]\nname = 'demo'\n").unwrap();
    let ok_bin = mock(&f, "ok-ver", "printf 'ok-ver 1.0.0\\n'", "");
    let bad_bin = mock(
        &f,
        "bad-ver",
        "printf 'dyld: library not loaded\\n' >&2\nexit 1",
        "",
    );
    fs::write(
        f.0.join("settings/config.toml"),
        format!(
            r#"
[engines.ok-eng]
kind = "cli"
tier = "fast"
command = "{}"

[engines.bad-eng]
kind = "cli"
tier = "fast"
command = "{}"
[policy]
sandbox_mode = "off"
"#,
            ok_bin.display(),
            bad_bin.display()
        ),
    )
    .unwrap();

    let first = json_output(f.run(&["preflight", "--engine", "ok-eng", "--json"]));
    assert_eq!(first["passed"], true);
    assert_eq!(first["engines"][0]["ok"], true);
    assert_eq!(first["engines"][0]["cached"], false);
    assert!(first["turn0Snapshot"]
        .as_str()
        .unwrap()
        .contains("cargo test"));

    let second = json_output(f.run(&["preflight", "--engine", "ok-eng", "--json"]));
    assert_eq!(second["passed"], true);
    assert_eq!(second["engines"][0]["cached"], true);

    let failed_out = f.run(&["preflight", "--engine", "bad-eng", "--json"]);
    let failed_json: Value = serde_json::from_str(&stdout(&failed_out, 1)).unwrap();
    assert_eq!(failed_json["passed"], false);
    assert_eq!(failed_json["engines"][0]["ok"], false);
    assert_eq!(failed_json["engines"][0]["unhealthy"], true);
}

#[test]
fn session_start_hook_injects_turn0_snapshot_only_when_enabled() {
    let f = Sandbox::new();
    fs::write(f.repo().join(".chain-home"), "").unwrap();
    fs::write(f.repo().join("Cargo.toml"), "[package]\nname = 'demo'\n").unwrap();
    fs::write(f.repo().join(".env"), "API_KEY=secret\n").unwrap();
    fs::write(f.0.join("settings/config.toml"), "exempt_paths = []\n").unwrap();

    let payload = json!({"cwd": f.repo(), "session_id": "turn0-test"});
    let off = hook(f.command(), "SessionStart", &payload);
    let off_ctx = off["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(
        !off_ctx.contains("[CHAIN-HOME TURN-0 SNAPSHOT]"),
        "{off_ctx}"
    );

    fs::write(
        f.0.join("settings/config.toml"),
        "exempt_paths = []\n[workflow]\nturn0_snapshot = true\nturn0_max_lines = 15\n",
    )
    .unwrap();
    let on = hook(f.command(), "SessionStart", &payload);
    let on_ctx = on["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(on_ctx.contains("[CHAIN-HOME TURN-0 SNAPSHOT]"), "{on_ctx}");
    assert!(on_ctx.contains("cargo test"), "{on_ctx}");
    assert!(!on_ctx.contains(".env"), "{on_ctx}");

    let unmanaged = f.0.join("unmanaged-dir");
    fs::create_dir_all(&unmanaged).unwrap();
    fs::write(unmanaged.join("Cargo.toml"), "[package]\nname = 'x'\n").unwrap();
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
    let limited_bin = mock(
        &f,
        "limited-cli",
        "cat >/dev/null\nprintf 'rate limit reached\\n'\nexit 0",
        "",
    );
    fs::write(
        f.0.join("settings/config.toml"),
        format!(
            r#"
[engines.limited-eng]
kind = "cli"
tier = "fast"
provider_pool = "openai"
command = "{}"
fallback_on_exit0_pattern = "rate limit reached"
[policy]
sandbox_mode = "off"
"#,
            limited_bin.display()
        ),
    )
    .unwrap();

    let out = f.run(&[
        "run",
        "--tier",
        "fast",
        "--mode",
        "write",
        "--workdir",
        ".",
        "--prompt",
        "do work",
        "--gate",
        "exit 1",
        "--gate-retries",
        "0",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("[ORCH-GATE] status=FAIL"), "{err}");
    assert_eq!(latest_worker_run_event(&f)["gatePassed"], false);
}

#[test]
fn preflight_fails_closed_when_no_targets_match() {
    let f = Sandbox::new();
    fs::write(f.0.join("settings/config.toml"), "").unwrap();
    let out = f.run(&["preflight", "--tier", "security", "--json"]);
    let report: Value = serde_json::from_str(&stdout(&out, 1)).unwrap();
    assert_eq!(report["passed"], false);
    assert_eq!(report["reason"], "no matching engines available");
    assert_eq!(report["engines"].as_array().unwrap().len(), 0);
}

#[test]
fn escalation_preflight_skips_broken_upper_engine_and_records_prior_gate_failure() {
    let f = Sandbox::new();
    let fast_bin = mock(
        &f,
        "fast-ok",
        "if [ \"${1:-}\" = \"--version\" ]; then printf '1.0\\n'; exit 0; fi\ncat >/dev/null\nprintf 'draft\\n' > work.txt",
        "",
    );
    let broken_deep = mock(
        &f,
        "deep-bad",
        "printf 'dyld: library not loaded\\n' >&2\nexit 1",
        "",
    );
    let failing_deep = mock(
        &f,
        "deep-nonzero",
        "if [ \"${1:-}\" = \"--version\" ]; then printf '1.0\\n'; exit 0; fi\ncat >/dev/null\nprintf 'runtime crash\\n' >&2\nexit 2",
        "",
    );
    fs::write(
        f.0.join("settings/config.toml"),
        format!(
            r#"
[engines.fast-eng]
kind = "cli"
tier = "fast"
provider_pool = "openai"
priority = 10
command = "{}"

[engines.deep-bad]
kind = "cli"
tier = "deep"
provider_pool = "agy-gemini"
priority = 1
command = "{}"

[engines.deep-ok]
kind = "cli"
tier = "deep"
provider_pool = "agy-gemini"
priority = 2
command = "{}"
[policy]
sandbox_mode = "off"
"#,
            fast_bin.display(),
            broken_deep.display(),
            failing_deep.display()
        ),
    )
    .unwrap();

    let out = f.run(&[
        "run",
        "--tier",
        "fast",
        "--mode",
        "write",
        "--workdir",
        ".",
        "--prompt",
        "do task",
        "--preflight",
        "--gate",
        "exit 1",
        "--gate-retries",
        "1",
        "--escalate",
    ]);
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("[ORCH-PREFLIGHT-SKIP] engine=deep-bad"),
        "{err}"
    );
    assert!(
        err.contains("[ORCH-ESCALATE] fast -> deep engine=deep-ok"),
        "{err}"
    );
    assert_eq!(latest_worker_run_event(&f)["gatePassed"], false);
}

#[test]
fn readonly_mode_warns_when_gate_flag_is_passed() {
    let f = Sandbox::new();
    let ok_bin = mock(&f, "ok-ro", "cat >/dev/null\nprintf 'reviewed\\n'", "");
    fs::write(
        f.0.join("settings/config.toml"),
        format!(
            "[engines.ok-ro]\nkind = 'cli'\ncommand = '{}'\n[policy]\nsandbox_mode = \"off\"\n",
            ok_bin.display()
        ),
    )
    .unwrap();
    let out = f.run(&[
        "run",
        "--engine",
        "ok-ro",
        "--mode",
        "readonly",
        "--workdir",
        ".",
        "--prompt",
        "review",
        "--gate",
        "exit 1",
    ]);
    assert_eq!(out.status.code(), Some(0));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("[ORCH-GATE-SKIP]"), "{err}");
}

#[test]
fn non_git_write_does_not_quarantine_on_launch_pattern_and_rate_limit_beats_quarantine() {
    let f = Sandbox::new();
    let nongit = f.0.join("nongit-work");
    fs::create_dir_all(&nongit).unwrap();
    let err_bin = mock(
        &f,
        "err-cli",
        "cat >/dev/null\nprintf 'modified' > note.txt\nprintf 'Error: Missing optional dependency foo\\n' >&2\nexit 1",
        "",
    );
    let rl_bin = mock(
        &f,
        "rl-cli",
        "cat >/dev/null\nprintf '429 Too Many Requests: Cannot find module foo\\n' >&2\nexit 1",
        "",
    );
    fs::write(
        f.0.join("settings/config.toml"),
        format!(
            r#"
[engines.err-eng]
kind = "cli"
tier = "fast"
provider_pool = "openai"
command = "{}"

[engines.rl-eng]
kind = "cli"
tier = "fast"
provider_pool = "agy-gemini"
command = "{}"
[policy]
sandbox_mode = "off"
"#,
            err_bin.display(),
            rl_bin.display()
        ),
    )
    .unwrap();

    let non_git_out = f.run(&[
        "run",
        "--engine",
        "err-eng",
        "--mode",
        "write",
        "--workdir",
        nongit.to_str().unwrap(),
        "--prompt",
        "edit",
    ]);
    assert_eq!(non_git_out.status.code(), Some(1));
    assert!(!f.0.join("state/engine-health.json").exists());

    let rl_out = f.run(&[
        "run",
        "--engine",
        "rl-eng",
        "--mode",
        "readonly",
        "--workdir",
        ".",
        "--prompt",
        "review",
    ]);
    assert_eq!(rl_out.status.code(), Some(1));
    assert!(!f.0.join("state/engine-health.json").exists());
}

#[test]
fn untrusted_deletion_guard_reports_counts_without_filenames() {
    let f = Sandbox::new();
    for i in 1..=3 {
        fs::write(f.repo().join(format!("DELETE_CANARY_{i}.txt")), "base\n").unwrap();
    }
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
                "base",
            ])
            .output()
            .unwrap(),
        0,
    );
    #[cfg(unix)]
    let engine_cfg = "[engines.stub]\nkind='cli'\nprovider_pool='anthropic'\ncommand='/bin/sh'\nargs=['-c', 'cat >/dev/null; rm -f DELETE_CANARY_*.txt']\n".to_owned();
    #[cfg(not(unix))]
    let engine_cfg = format!(
        "[engines.stub]\nkind='cli'\nprovider_pool='anthropic'\ncommand='{}'\n",
        mock(
            &f,
            "deletion",
            "cat >/dev/null\nrm -f DELETE_CANARY_*.txt",
            "",
        )
        .display()
    );
    fs::write(
        f.0.join("settings/config.toml"),
        format!("[policy]\nsandbox_mode = \"off\"\n[policy.capabilities.untrusted]\nfs_write = true\n{engine_cfg}"),
    )
    .unwrap();
    let result = f.run(&[
        "run",
        "--engine",
        "stub",
        "--mode",
        "write",
        "--workdir",
        ".",
        "--prompt",
        "edit",
        "--untrusted",
        "--isolated",
    ]);
    if !chain_home_command::sandbox::detect_sandbox_support().is_supported() {
        assert_eq!(result.status.code(), Some(2));
        return;
    }
    let out = stdout(&result, 2);
    let err = String::from_utf8_lossy(&result.stderr);
    assert!(out.contains("EXCESSIVE_DELETION"));
    assert!(err.contains("[ORCH-DELETION-GUARD]") && err.contains("deleted_files=3"));
    assert!(!out.contains("DELETE_CANARY") && !err.contains("DELETE_CANARY"));
}

fn assert_untrusted_isolation_modes(f: &Sandbox) {
    // Fail-closed: untrusted write without --isolated or CHAIN_HOME_ISOLATED=1 must not spawn worker.
    let blocked_write = f
        .command()
        .env_remove("CHAIN_HOME_ISOLATED")
        .args([
            "run",
            "--engine",
            "untrusted-eng",
            "--mode",
            "write",
            "--workdir",
            ".",
            "--prompt",
            "edit",
            "--untrusted",
        ])
        .output()
        .unwrap();
    assert_eq!(blocked_write.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&blocked_write.stderr)
        .contains("untrusted write or gate execution requires confirmed isolation"));
    assert!(!f.repo().join("work.txt").exists());
    assert!(!String::from_utf8_lossy(&blocked_write.stdout).contains("ok"));

    // Fail-closed: untrusted readonly with --gate without isolation must not spawn worker.
    let blocked_gate = f
        .command()
        .env_remove("CHAIN_HOME_ISOLATED")
        .args([
            "run",
            "--engine",
            "untrusted-eng",
            "--mode",
            "readonly",
            "--workdir",
            ".",
            "--prompt",
            "review",
            "--untrusted",
            "--gate",
            "exit 1",
        ])
        .output()
        .unwrap();
    assert_eq!(blocked_gate.status.code(), Some(2));
    assert!(!f.repo().join("work.txt").exists());
    assert!(!String::from_utf8_lossy(&blocked_gate.stdout).contains("ok"));

    // Untrusted readonly without gate works without isolation and forces Turn-0 off.
    let readonly_ok = f
        .command()
        .env_remove("CHAIN_HOME_ISOLATED")
        .args([
            "run",
            "--engine",
            "untrusted-eng",
            "--mode",
            "readonly",
            "--workdir",
            ".",
            "--prompt",
            "safe review",
            "--untrusted",
            "--turn0",
        ])
        .output()
        .unwrap();
    if !chain_home_command::sandbox::detect_sandbox_support().is_supported() {
        assert_eq!(readonly_ok.status.code(), Some(2));
        return;
    }
    let prompt_ro = stdout(&readonly_ok, 0);
    assert!(!prompt_ro.contains("[CHAIN-HOME TURN-0 SNAPSHOT]"));
    assert!(prompt_ro.contains("safe review"));

    // Untrusted write succeeds with --isolated flag as well.
    let isolated_flag_ok = f
        .command()
        .env_remove("CHAIN_HOME_ISOLATED")
        .args([
            "run",
            "--engine",
            "untrusted-eng",
            "--mode",
            "write",
            "--workdir",
            ".",
            "--prompt",
            "isolated write",
            "--untrusted",
            "--isolated",
        ])
        .output()
        .unwrap();
    assert_eq!(isolated_flag_ok.status.code(), Some(0));
}

#[test]
fn untrusted_mode_requires_isolation_disables_turn0_and_strips_raw_gate_output() {
    let f = Sandbox::new();
    #[cfg(unix)]
    let engine_cfg = "[engines.untrusted-eng]\nkind = 'cli'\ncommand = '/bin/sh'\nargs = ['-c', \"cat; printf 'draft\\\\n' >> work.txt; printf 'ok\\\\n'\"]\n".to_owned();
    #[cfg(not(unix))]
    let engine_cfg = format!(
        "[engines.untrusted-eng]\nkind = 'cli'\ncommand = '{}'\n",
        mock(
            &f,
            "untrusted-cli",
            "cat\nprintf 'draft\\n' >> work.txt\nprintf 'ok\\n'",
            "",
        )
        .display()
    );
    fs::write(
        f.0.join("settings/config.toml"),
        format!("[policy]\nsandbox_mode = \"off\"\n[policy.capabilities.untrusted]\nfs_write = true\n{engine_cfg}"),
    )
    .unwrap();

    assert_untrusted_isolation_modes(&f);
    if !chain_home_command::sandbox::detect_sandbox_support().is_supported() {
        return;
    }

    // Untrusted write+gate succeeds with CHAIN_HOME_ISOLATED=1 and suppresses raw gate canary.
    let isolated_out = f
        .command()
        .env("CHAIN_HOME_ISOLATED", "1")
        .args([
            "run",
            "--engine",
            "untrusted-eng",
            "--mode",
            "write",
            "--workdir",
            ".",
            "--prompt",
            "fix bug",
            "--untrusted",
            "--turn0",
            "--gate",
            "printf 'GATE_CANARY_INJECTION\\n' >&2; exit 2",
            "--gate-retries",
            "1",
        ])
        .output()
        .unwrap();
    let retry_prompt = stdout(&isolated_out, 1);
    let err = String::from_utf8_lossy(&isolated_out.stderr);
    assert!(err.contains("[ORCH-GATE-OUTPUT-SUPPRESSED]"), "{err}");
    assert!(!err.contains("GATE_CANARY_INJECTION"), "{err}");

    assert!(retry_prompt.contains("untrusted_target: true"));
    assert!(retry_prompt.contains("gate_exit_code: 2"));
    assert!(!retry_prompt.contains("GATE_CANARY_INJECTION"));
    assert!(!retry_prompt.contains("[CHAIN-HOME TURN-0 SNAPSHOT]"));

    let handoff = json_output(f.run(&["handoff", "--json"]));
    assert_eq!(handoff["untrustedTarget"], true);
    assert_eq!(handoff["diffStat"], "");
    assert_eq!(handoff["gateOutput"], "");
    assert!(handoff.get("gateCmd").is_none());
    let label = format!(
        "file-{}",
        &format!("{:x}", Sha256::digest(b"work.txt"))[..12]
    );
    assert_eq!(handoff["branch"], "untrusted");
    assert_eq!(handoff["changedFiles"], json!([label]));
    assert_eq!(handoff["changedFileHashes"][0]["path"], label);
    assert!(retry_prompt.contains(&label));
    assert!(!retry_prompt.contains("work.txt"));
    assert!(!handoff.to_string().contains("work.txt"));
}
