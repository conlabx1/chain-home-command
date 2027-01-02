use crate::{
    automerge::evaluate_automerge,
    classifier::classify_path,
    config::{ChainHomeConfig, EngineConfig},
    hooks::{handle_hook, HookEvent, Host},
    init::{InitOptions, Layout, Mode, TargetHost},
    ledger::{append_event, now, write_active_run, ActiveRunRecord, LedgerEvent, WorkerRunSummary},
    paths::resolve_path,
    quota::{compute_pool_pace, record_limit_hit, select_tier_candidates, PoolCache, QuotaStore},
    shell_parser::inspect_shell_command,
    static_audit::evaluate_static_audit,
    status::status,
    ui,
};
use serde_json::json;
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::Command,
};

fn verify(name: &str, passed: bool) -> io::Result<()> {
    if !passed {
        return Err(io::Error::other(format!("self-test failed: {name}")));
    }
    println!("[SELF-TEST] PASS {name}");
    Ok(())
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("self-test cleanup failed: {error}");
        }
    }
}

fn git_cmd(dir: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new("git");
    crate::child_env::scrub_git_env(&mut cmd);
    cmd.arg("-C").arg(dir).args(args);
    cmd
}

fn git_ok(dir: &Path, args: &[&str]) -> io::Result<bool> {
    Ok(git_cmd(dir, args).status()?.success())
}

fn git_commit(dir: &Path, msg: &str) -> io::Result<bool> {
    git_ok(
        dir,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            msg,
        ],
    )
}

fn suite(tmp: &Path) -> io::Result<()> {
    let repo = tmp.join("repo");
    fs::create_dir(&repo)?;
    verify("git", git_ok(&repo, &["init", "-q"])?)?;
    let cfg = ChainHomeConfig {
        exempt_paths: vec![],
        ..Default::default()
    };
    let root = resolve_path(".", Some(&repo));
    verify("paths", root == resolve_path("a/..", Some(&repo)))?;
    let shell = inspect_shell_command("git status && cargo test", &repo, &cfg);
    verify(
        "shell",
        shell.has_git_diff_or_status && shell.has_test_command,
    )?;
    fs::create_dir_all(repo.join("docs/verification"))?;
    fs::write(repo.join("docs/verification/feature-map.md"), "Map\n")?;
    fs::write(repo.join("flags.sh"), "# optional --allow-workaround\n")?;
    verify(
        "static audit",
        evaluate_static_audit(&repo, &Default::default(), &cfg.static_audit)?.passed,
    )?;
    verify(
        "automerge",
        evaluate_automerge(&repo, &Default::default(), &cfg)?.eligible,
    )?;
    fs::write(repo.join(".chain-home"), "")?;
    verify(
        "classifier",
        classify_path(".", Some(&repo), &cfg, false).enforced,
    )?;
    let dir = tmp.join("state");
    let edit = json!({"cwd": repo, "session_id":"defaults", "tool_name":"Edit","tool_input":{"file_path":"src/a"}});
    let stop =
        json!({"cwd": repo, "session_id":"defaults","last_assistant_message":"ORCH-unknown"});
    verify(
        "lightweight defaults",
        !cfg.direct_edit_guard
            && cfg.stop_gate_mode == "off"
            && cfg.stop_gate_max_retry == 1
            && handle_hook(HookEvent::PreToolUse, Host::Claude, &edit, &cfg, &dir)? == json!({})
            && handle_hook(HookEvent::Stop, Host::Claude, &stop, &cfg, &dir)? == json!({})
            && !dir.exists(),
    )?;
    let strict = ChainHomeConfig {
        direct_edit_guard: true,
        stop_gate_mode: "once".into(),
        ..cfg.clone()
    };
    let done = json!({"cwd":repo, "session_id":"defaults","last_assistant_message":"done"});
    let sh = |ev, p| handle_hook(ev, Host::Claude, p, &strict, &dir);
    verify(
        "strict guard",
        sh(HookEvent::PreToolUse, &edit)?["hookSpecificOutput"]["permissionDecision"] == "deny"
            && sh(HookEvent::Stop, &done)? == json!({})
            && sh(HookEvent::Stop, &stop)?["decision"] == "block"
            && sh(HookEvent::Stop, &stop)? == json!({}),
    )?;
    let payload = json!({"cwd":repo,"conversationId":"selftest"});
    let start = |host| handle_hook(HookEvent::SessionStart, host, &payload, &cfg, &dir);
    verify(
        "Antigravity hook",
        start(Host::Antigravity)?["injectSteps"][0]["systemMessage"]["systemMessage"].is_string(),
    )?;
    verify(
        "Claude hook",
        start(Host::Claude)?["hookSpecificOutput"]["additionalContext"].is_string(),
    )?;
    check_verification(tmp)?;
    check_install(&repo, tmp)?;
    check_quota(&dir)?;
    check_allocate(&repo, tmp)?;
    check_workflow(&repo, &dir)?;
    check_report(&repo, &dir)?;
    check_ui_and_checklist(repo, dir)
}

fn check_workflow(repo: &Path, dir: &Path) -> io::Result<()> {
    use crate::runner::{
        build_turn0_snapshot, load_handoff, save_handoff, truncate_head_tail, HandoffBundle,
        HandoffReason,
    };
    let sample = "헤드로그\n".repeat(40) + &"테일로그\n".repeat(40);
    let truncated = truncate_head_tail(&sample, 160);
    let trunc_ok = truncated.chars().count() <= 160 && truncated.contains("... [truncated ");
    let snap = build_turn0_snapshot(repo, Some(repo), &[], 12);
    let snap_ok = snap.lines().count() <= 12 && snap.contains("[CHAIN-HOME TURN-0 SNAPSHOT]");
    let bundle = HandoffBundle {
        run_id: "ORCH-selftest-handoff".into(),
        timestamp: now(),
        reason: HandoffReason::GateFailed,
        engine: "codex".into(),
        mode: "write".into(),
        untrusted_target: false,
        branch: "main".into(),
        changed_files: vec!["flags.sh".into()],
        changed_file_hashes: Vec::new(),
        diff_stat: " flags.sh | 1 +\n".into(),
        gate_cmd: Some("true".into()),
        gate_exit_code: Some(1),
        gate_output: truncated,
        note: "self-test handoff".into(),
    };
    save_handoff(dir, &bundle)?;
    let loaded = load_handoff(dir, Some(&bundle.run_id))?;
    verify("workflow harness", trunc_ok && snap_ok && loaded == bundle)
}

fn check_verification(tmp: &Path) -> io::Result<()> {
    use crate::verify::{evaluate, VerifyArgs, VerifyTool};
    let path = tmp.join("lean");
    fs::create_dir(&path)?;
    fs::write(
        path.join("lakefile.toml"),
        "name = \"sample\"\ndefaultTargets = [\"Sample\"]\n[[lean_lib]]\nname = \"Sample\"\n",
    )?;
    let source = path.join("Sample.lean");
    let args = VerifyArgs {
        path,
        tool: VerifyTool::Lean,
        strict: false,
        json: false,
    };
    fs::write(&source, "theorem sample : True := by sorry\n")?;
    let rejected = !evaluate(&args)?.passed;
    fs::write(source, "theorem sample : True := by trivial\n")?;
    verify("verify", rejected && evaluate(&args)?.passed)
}

fn check_install(repo: &Path, tmp: &Path) -> io::Result<()> {
    let layout = Layout {
        home: tmp.join("home"),
        config: tmp.join("config"),
        executable: env::current_exe()?,
    };
    verify(
        "local hooks directory",
        git_ok(repo, &["config", "--local", "core.hooksPath", ".git/hooks"])?,
    )?;
    let install = || {
        layout.init_with_options(
            Mode::Lite,
            TargetHost::Claude,
            repo,
            InitOptions {
                pre_commit: true,
                ..Default::default()
            },
        )
    };
    install()?;
    let hook = repo.join(".git/hooks/pre-commit");
    verify(
        "pre-commit",
        fs::read_to_string(&hook)?.contains("chain-home static-audit --cached ."),
    )?;
    fs::write(&hook, "custom hook")?;
    install()?;
    verify(
        "preserve custom hook",
        fs::read_to_string(hook)? == "custom hook",
    )?;
    verify(
        "init and scaffold",
        repo.join("docs/verification/verify-cli.contract.md")
            .is_file()
            && layout
                .home
                .join(".claude/skills/orchestrate/SKILL.md")
                .is_file(),
    )?;
    Ok(())
}

fn check_allocate(repo: &Path, tmp: &Path) -> io::Result<()> {
    let isolated = tmp.join("allocation-check");
    let mut cmd = Command::new(env::current_exe()?);
    cmd.current_dir(repo)
        .args(["allocate", "--tier", "deep", "--no-orca", "--json"])
        .env("CHAIN_HOME_DISABLE_AGY_PROBE", "1")
        .env("CHAIN_HOME_DISABLE_CODEX_QUOTA_PROBE", "1");
    for k in "CHAIN_HOME_PLUGIN_ROOT CHAIN_HOME_STATE_DIR CHAIN_HOME_CONFIG_DIR CHAIN_HOME_CODEX_HOME CHAIN_HOME_CLAUDE_HOME"
        .split_whitespace()
    {
        cmd.env(k, &isolated);
    }
    let output = cmd.output()?;
    if !output.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ));
    }
    let plan: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    verify(
        "allocation preview",
        plan["tier"] == "deep"
            && plan["allocatedCount"] == 0
            && plan["assignments"] == json!([])
            && !isolated.join("allocations.json").exists(),
    )
}

fn check_quota(dir: &Path) -> io::Result<()> {
    record_limit_hit(dir, "openai", None, "self-test")?;
    let time = now();
    let mut store = QuotaStore::load(dir)?;
    let mut surplus = PoolCache::default();
    surplus.window_with_reset("5h", 60.0, Some(time + 2700), None);
    let pace = compute_pool_pace("agy-gemini", &surplus, time);
    store.pools.insert("agy-gemini".into(), surplus);
    store
        .pools
        .entry("anthropic".into())
        .or_default()
        .remaining_percent = Some(70.0);
    let pools = store.statuses(&Default::default(), dir, time)?;
    let engine = EngineConfig {
        tier: "fast".into(),
        ..Default::default()
    };
    let candidates = select_tier_candidates(
        "fast",
        &[
            ("openai", &engine),
            ("anthropic", &engine),
            ("agy-gemini", &engine),
        ],
        &pools,
    )?;
    verify(
        "quota and tier routing",
        pools["openai"].in_cooldown
            && pace.status == "surplus"
            && pace.routing_adjustment == 15.0
            && candidates.len() == 2
            && candidates[0].engine == "agy-gemini"
            && candidates[0].pace_adjustment == pace.routing_adjustment
            && candidates[1].engine == "anthropic",
    )?;
    Ok(())
}

fn check_report(repo: &Path, dir: &Path) -> io::Result<()> {
    append_event(
        dir,
        &LedgerEvent {
            event: "worker_run".into(),
            worker: WorkerRunSummary {
                run_id: "selftest-private-run".into(),
                workdir: repo.to_string_lossy().into_owned(),
                timestamp: now(),
                change_verdict: "NO_CHANGES_DETECTED".into(),
                ..Default::default()
            },
            ..Default::default()
        },
    )?;
    verify(
        "ledger and status",
        serde_json::to_value(status(dir, 1)?)?["unchangedWorkers"] == 1,
    )?;
    let args = crate::report::ReportArgs {
        format: crate::report::ReportFormat::Json,
        coarse_time: false,
        since_days: 30,
        pool: None,
        engine: None,
        output: None,
    };
    let output = crate::report::render(dir, &args, &Default::default())?;
    let parsed: serde_json::Value = serde_json::from_str(&output)?;
    verify(
        "report",
        parsed["totals"]["completedRuns"] == 1
            && !output.contains("selftest-private-run")
            && !output.contains("chain-home-selftest-"),
    )
}

fn check_ui_and_checklist(repo: PathBuf, dir: PathBuf) -> io::Result<()> {
    fs::write(
        repo.join(".chain-home-milestones.json"),
        r#"{"milestones":[{"title":"check </script>","progress":50}]}"#,
    )?;
    write_active_run(
        &dir,
        &ActiveRunRecord {
            run_id: "ui-test".into(),
            pid: std::process::id(),
            started_at: now(),
            ..Default::default()
        },
    )?;
    let report = crate::watchdog::run_pass(
        &repo,
        &dir,
        &Default::default(),
        crate::watchdog::WatchOptions {
            no_orca: true,
            ..Default::default()
        },
    )?;
    verify(
        "watch --no-orca --json",
        serde_json::to_value(report)?["workers"][0]["runId"] == "ui-test"
            && !dir.join("watchdog.json").exists(),
    )?;
    let snapshot = ui::collect_snapshot(&repo, &dir, 1, Default::default())?;
    let html = ui::render_snapshot_html(&snapshot)?;
    let data = serde_json::to_value(snapshot)?;
    verify(
        "ui snapshot",
        data["activeRuns"][0]["runId"] == "ui-test"
            && data["milestones"][0]["milestones"][0]["progress"] == 50
            && html.contains(r#"<script id="chain-home-snapshot""#)
            && html.contains(r"check \u003c/script\u003e")
            && !html.contains("check </script>"),
    )?;
    for (name, content) in [
        ("Cargo.toml", "[package]"),
        (
            "main.rs",
            "TcpListener::bind 127.0.0.1 validate_loopback_host reqwest::get",
        ),
        ("dashboard.html", "<title>UI</title>"),
        ("tests.rs", ""),
        (".env", ""),
    ] {
        fs::write(repo.join(name), content)?;
    }
    let tracked = git_ok(
        &repo,
        &[
            "add",
            "-f",
            "--",
            "Cargo.toml",
            "main.rs",
            "dashboard.html",
            "tests.rs",
            ".env",
        ],
    )?;
    verify("checklist", tracked && crate::checklist::self_check(&repo)?)?;
    verify_v3(dir.parent().unwrap_or(&dir), &repo, &dir)?;
    Ok(())
}

fn pipe_input(
    implement_pool: &str,
    audit_pool: &str,
    require_live_repro: bool,
    unverified_findings: Option<u32>,
) -> crate::pipeline::PipelineEvalInput {
    crate::pipeline::PipelineEvalInput {
        implement_pool: implement_pool.into(),
        audit_pool: audit_pool.into(),
        excluded_pools: Default::default(),
        static_audit_passed: true,
        require_attestation: false,
        attestation_fresh: true,
        require_formal_verify: false,
        formal_verify_passed: true,
        required_human_gates: vec![],
        approved_human_gates: Default::default(),
        consecutive_empty_rounds: 0,
        max_empty_rounds: 2,
        require_live_repro,
        unverified_findings,
    }
}

fn verify_v3(tmp: &Path, repo: &Path, state_dir: &Path) -> io::Result<()> {
    let pol = crate::policy::PolicyConfig::default();
    let eff = crate::policy::resolve_capabilities(&pol, Some("fast"), "write", true);
    verify("v3 policy ceiling", !eff.capabilities.fs_write)?;

    let key_path = tmp.join("cfg").join("receipt.key");
    let key = crate::receipt::ensure_or_load_key(&key_path)?;
    let rec = crate::receipt::sign_receipt(
        crate::receipt::ReceiptKind::MergeReceipt,
        serde_json::json!({"ok": true}),
        now(),
        &key,
    )?;
    let rec_val: crate::receipt::SignedReceipt<serde_json::Value> =
        serde_json::from_value(serde_json::to_value(rec)?)?;
    verify(
        "v3 signed receipt",
        crate::receipt::verify_receipt_value(&rec_val, &key).valid,
    )?;

    #[cfg(unix)]
    {
        let sock_dir = PathBuf::from(format!("/tmp/ch-st-{:08x}", rand::random::<u32>()));
        let sock_path = sock_dir.join("ch.sock");
        let server = crate::ipc::UnixSocketServer::bind(&sock_path)?;
        drop(server);
        let _ = fs::remove_dir_all(&sock_dir);
        verify("v3 unix socket ipc", !sock_path.exists())?;
    }

    let sb_spec = crate::sandbox::SandboxSpec {
        workdir: repo.to_owned(),
        allowed_paths: vec![],
        protected_paths: vec![],
        receipt_key_path: key_path,
        deny_write_paths: vec![],
        deny_read_paths: vec![],
        home_read_allows: vec![],
        allow_read_files: vec![],
        deny_ipc_dirs: vec![],
        deny_loopback: true,
        capabilities: eff,
        temp_dir: None,
        ephemeral_codex_home: false,
        workspace_root: None,
        codex_staging_root: None,
    };
    verify(
        "v3 sandbox profile",
        crate::sandbox::render_seatbelt_profile(&sb_spec)?.contains("(deny file-write*)"),
    )?;

    let pipe_verdict =
        crate::pipeline::evaluate_pipeline_readiness(&pipe_input("openai", "openai", false, None));
    verify(
        "v3 pipeline diversity",
        pipe_verdict.stage == crate::pipeline::PipelineStage::Halted,
    )?;

    let hist = crate::history_audit::analyze_history(state_dir, 30, 5, now())?;
    let slop = crate::slop::scan_repo(repo, 20, 8);
    let tests = crate::test_audit::audit_tests(repo, 30, None, 1, 10)?;
    let garden = crate::garden::build_report(
        repo,
        state_dir,
        &crate::garden::GardenOptions {
            limit: 5,
            max_files: 20,
            timeout_sec: 10,
            ..Default::default()
        },
        now(),
    )?;
    verify(
        "v3 report-only audits",
        hist.claude_history_excluded
            && slop.report_only
            && tests.report_only
            && garden.report_only
            && garden.claude_history_excluded
            && garden.bug_check.report_only
            && garden.skill_audit.report_only,
    )?;
    check_v3_bug_check(tmp)?;
    check_v34(tmp)?;
    check_v35(tmp)?;
    check_v36(tmp)?;
    check_v40(tmp)?;
    check_v41(tmp)?;
    check_v42(tmp)?;
    Ok(())
}

fn check_v34(tmp: &Path) -> io::Result<()> {
    // 1. Zero-Work guard
    let zw_hit = crate::runner::gate::detect_zero_work_output(
        "cargo test",
        "running 0 tests\ntest result: ok. 0 passed; 0 failed;",
    )
    .is_some();
    let zw_mixed = crate::runner::gate::detect_zero_work_output(
        "cargo test",
        "running 500 tests\ntest result: ok. 500 passed; 0 failed;\nrunning 0 tests\ntest result: ok. 0 passed; 0 failed;",
    )
    .is_none();
    verify("v34 zero-work guard", zw_hit && zw_mixed)?;

    // 2. Blinded pipeline plan & live-repro halt
    let cfg = ChainHomeConfig::default();
    let cand = |engine: &str, pool: &str| crate::quota::TierCandidate {
        boosted: false,
        boost_bonus: 0.0,
        engine: engine.into(),
        pool: pool.into(),
        remaining_percent: Some(80.0),
        in_cooldown: false,
        pace_status: String::new(),
        pace_adjustment: 0.0,
    };
    let blinded = crate::pipeline::build_blinded_plan_from_ranked(
        &cfg,
        "deep",
        &[
            cand("codex", "openai"),
            cand("agy-deep", "agy-gemini"),
            cand("claude-opus", "anthropic"),
        ],
        &Default::default(),
    )?;
    let ctx_json = serde_json::to_string(&blinded.blinded_reviewer_context)?;
    let repro_halt = crate::pipeline::evaluate_pipeline_readiness(&pipe_input(
        "openai",
        "agy-gemini",
        true,
        Some(1),
    ));
    verify(
        "v34 blinded review",
        blinded.blinded
            && blinded.self_review_forbidden
            && !ctx_json.contains("implementEngine")
            && repro_halt.stage == crate::pipeline::PipelineStage::Halted,
    )?;

    check_v34_skills(tmp)
}

fn check_v34_skills(tmp: &Path) -> io::Result<()> {
    let sk_dir = tmp.join("v34-skills");
    fs::create_dir_all(&sk_dir)?;
    crate::init::scaffold_judgment_skills(&sk_dir, false, false)?;
    let sa_clean = crate::skill_audit::scan_repo(&sk_dir, 50, 120, 1500);
    verify(
        "v34 skill-audit",
        sa_clean.report_only && sa_clean.files_scanned == 3 && sa_clean.findings.is_empty(),
    )
}

fn check_v3_bug_check(tmp: &Path) -> io::Result<()> {
    let opts = crate::bug_check::BugCheckOptions {
        full: true,
        tools: false,
        ..Default::default()
    };
    let buggy = tmp.join("bug-check-dirty");
    fs::create_dir_all(buggy.join("src"))?;
    fs::write(
        buggy.join("src/bad.rs"),
        "pub fn bad(b: Vec<u8>, opt: Option<i32>) -> i32 {\n    let _s = unsafe { String::from_utf8_unchecked(b) };\n    opt.unwrap()\n}\n",
    )?;
    let dirty_rep = crate::bug_check::evaluate(&buggy, &opts)?;
    let clean = tmp.join("bug-check-clean");
    fs::create_dir_all(clean.join("src"))?;
    fs::write(
        clean.join("src/good.rs"),
        "pub fn good(opt: Option<i32>) -> i32 { opt.unwrap_or(0) }\n",
    )?;
    let clean_rep = crate::bug_check::evaluate(&clean, &opts)?;

    let (gate_repo, gate_state) = (
        tmp.join("bug-fix-gate-repo"),
        tmp.join("bug-fix-gate-state"),
    );
    fs::create_dir_all(gate_repo.join("src"))?;
    fs::write(
        gate_repo.join("src/lib.rs"),
        "pub fn safe(opt: Option<i32>) -> i32 { opt.unwrap_or(0) }\n",
    )?;
    if !(git_ok(&gate_repo, &["init", "-q"])?
        && git_ok(&gate_repo, &["add", "-A"])?
        && git_commit(&gate_repo, "seed")?)
    {
        return Err(io::Error::other("selftest bug-fix-gate git setup failed"));
    }
    fs::write(
        gate_repo.join("src/lib.rs"),
        "pub fn bad(opt: Option<i32>) -> i32 { opt.unwrap() }\n",
    )?;
    let mut gate_cfg = ChainHomeConfig::default();
    gate_cfg.exempt_paths.clear();
    gate_cfg.bug_fix_gate.enabled = true;
    let watch_ctx = crate::deletion_watch::WatchContext {
        state_dir: &gate_state,
        session_id: "selftest-bug-gate",
        host: "claude",
        model: "",
        base: &gate_repo,
        cfg: &gate_cfg,
    };
    let payload = json!({"cwd": gate_repo, "last_assistant_message": "수정 완료"});
    let blocked = crate::bug_check::hook::on_stop(&watch_ctx, &payload)?.is_some();
    fs::write(
        gate_repo.join("src/lib.rs"),
        "pub fn bad(opt: Option<i32>) -> i32 { opt.unwrap_or(0) }\n",
    )?;
    let allowed = crate::bug_check::hook::on_stop(&watch_ctx, &payload)?.is_none();

    verify(
        "v3 bug-check",
        dirty_rep.report_only
            && dirty_rep.summary.rules_loaded == 42
            && dirty_rep.summary.p0 >= 1
            && dirty_rep.summary.p1 >= 1
            && clean_rep.report_only
            && clean_rep.summary.total_findings == 0
            && blocked
            && allowed,
    )
}

fn check_v35(tmp: &Path) -> io::Result<()> {
    let v35_root = tmp.join("v35");
    fs::create_dir_all(&v35_root)?;
    let real_repo = v35_root.join("real-repo");
    fs::create_dir_all(&real_repo)?;
    if !git_ok(&real_repo, &["init", "-q"])? {
        return Err(io::Error::other("selftest v35 git init failed"));
    }
    let fake_nested = real_repo.join("nested/sub");
    fs::create_dir_all(real_repo.join("nested/.git"))?;
    fs::create_dir_all(&fake_nested)?;
    let expected_root = resolve_path(".", Some(&real_repo));
    let git_root_ok = crate::paths::find_git_root(&fake_nested) == Some(expected_root);
    fs::write(real_repo.join("blob.bin"), [0u8, 1, 2, 3])?;
    let sa = evaluate_static_audit(
        &real_repo,
        &Default::default(),
        &ChainHomeConfig::default().static_audit,
    )?;
    let static_fail_closed = !sa.passed && !sa.coverage_complete && !sa.skipped_files.is_empty();
    let empty_state = v35_root.join("empty-state");
    fs::create_dir_all(&empty_state)?;
    let ledger_ev = crate::pipeline::verify_ledger_runs(
        &empty_state,
        &real_repo,
        "openai",
        "agy-gemini",
        None,
        None,
    )?;
    let pipe_verdict = crate::pipeline::evaluate_pipeline_readiness_with_evidence(
        &pipe_input("openai", "agy-gemini", false, None),
        &crate::pipeline::PipelineEvidenceInput {
            audit_run_verified: ledger_ev.audit_verified,
            audit_evidence_reasons: ledger_ev.reasons,
            ..Default::default()
        },
    );
    let pipeline_ok = !ledger_ev.audit_verified
        && !pipe_verdict.ready
        && pipe_verdict.stage == crate::pipeline::PipelineStage::CrossVendorAudit;
    let secret_dir = v35_root.join("protected");
    fs::create_dir_all(&secret_dir)?;
    let mut cfg = ChainHomeConfig {
        exempt_paths: vec![],
        ..Default::default()
    };
    cfg.protected_paths
        .push(crate::config::ProtectedPathConfig {
            path: secret_dir.to_string_lossy().into_owned(),
            allow_exceptions: vec![],
        });
    let patch_body = format!(
        "*** Begin Patch\n*** Update File: {}\n@@\n-a\n+b\n*** End Patch\n",
        secret_dir.join("cfg.toml").display()
    );
    let pre_deny = |sid: &str, tool: &str, input: serde_json::Value| -> io::Result<bool> {
        let p =
            json!({"cwd": real_repo, "session_id": sid, "tool_name": tool, "tool_input": input});
        Ok(
            handle_hook(HookEvent::PreToolUse, Host::Claude, &p, &cfg, &empty_state)?
                ["hookSpecificOutput"]["permissionDecision"]
                == "deny",
        )
    };
    let patch_denied = pre_deny("v35-selftest", "apply_patch", json!({"patch": patch_body}))?;
    #[cfg(unix)]
    let symlink_denied = {
        let link = real_repo.join("dangling-link");
        std::os::unix::fs::symlink(secret_dir.join("future-secret.txt"), &link)?;
        pre_deny("v35-selftest-link", "Write", json!({"file_path": link}))?
    };
    #[cfg(not(unix))]
    let symlink_denied = true;

    let node_r = inspect_shell_command(
        r#"node -e "require('fs').writeFileSync('out.txt', '1')""#,
        &real_repo,
        &cfg,
    );
    let dyn_r = inspect_shell_command("$(echo rm) target.txt", &real_repo, &cfg);
    let glob_r = inspect_shell_command("rm ~/.gem*", &real_repo, &cfg);
    let home = resolve_path(".", Some(&crate::paths::home_dir()));
    let out_p = resolve_path("out.txt", Some(&real_repo));
    let shell_ok = node_r.shell_write_targets.contains(&out_p)
        && dyn_r
            .deletion_signals
            .iter()
            .any(|s| s.tool == "<dynamic>" && !s.allow_if_all_temp)
        && glob_r.shell_recursive_delete_targets.contains(&home);
    verify(
        "v35 hardening",
        git_root_ok
            && static_fail_closed
            && pipeline_ok
            && patch_denied
            && symlink_denied
            && shell_ok,
    )
}

fn check_v36(tmp: &Path) -> io::Result<()> {
    use crate::policy;
    let (dir, state) = (tmp.join("v36-secret-app"), tmp.join("v36-state"));
    fs::create_dir_all(&dir)?;
    fs::create_dir_all(&state)?;
    fs::write(dir.join("ok.txt"), "ok\n")?;
    let mut cfg = ChainHomeConfig::default();
    cfg.prompt_guard.enabled = true;
    for (name, pool, cmd, priority) in [
        ("codex-deep", "openai", "codex", 0),
        ("agy-deep", "agy-gemini", "agy", 1),
    ] {
        cfg.engines.insert(
            name.into(),
            EngineConfig {
                kind: "cli".into(),
                tier: "deep".into(),
                provider_pool: pool.into(),
                command: cmd.into(),
                priority,
                ..Default::default()
            },
        );
    }
    let gh = format!("{}_{}", "ghp", "A".repeat(36));
    let hit = |p: &str| {
        let payload = json!({"cwd": dir, "session_id": "v36", "prompt": p});
        handle_hook(
            HookEvent::PreInvocation,
            Host::Claude,
            &payload,
            &cfg,
            &state,
        )
    };
    let (r_gh, r_cc, r_ok) = (
        hit(&format!("tok {gh}"))?,
        hit("card 4532-0151-1283-0366")?,
        hit("num 4532-0151-1283-0367")?,
    );
    let pg_ok = r_gh["decision"] == "block"
        && !r_gh.to_string().contains(&gh)
        && r_cc["decision"] == "block"
        && !r_cc.to_string().contains("4532-0151-1283-0366")
        && r_ok["decision"] != "block";
    let rule = policy::RepoModelRule {
        repo_pattern: "*secret*".into(),
        deny_models: vec!["claude-*".into()],
        ..Default::default()
    };
    let pol_ok = policy::repo_rule_denies_model(&dir, &[rule], "claude-opus-4").is_some();
    verify("v36 prompt guard and repo model rules", pg_ok && pol_ok)?;
    let html = crate::ui::dashboard();
    let v37 = html.contains("id=\"opsControls\"")
        && html.contains(".tier-row")
        && !html.contains("/* CHAIN_HOME_");
    verify("v37 ui controls and engine filter", v37)
}

fn check_v40(tmp: &Path) -> io::Result<()> {
    let default_sandbox_auto =
        crate::policy::PolicyConfig::default().sandbox_mode == crate::policy::SandboxMode::Auto;
    let typo_rejected =
        toml::from_str::<crate::policy::RepoModelRule>("repo_patern = \"*secret*\"\n").is_err();

    let (dir, state) = (tmp.join("v40-pg"), tmp.join("v40-state"));
    fs::create_dir_all(&dir)?;
    fs::create_dir_all(&state)?;
    let mut cfg = ChainHomeConfig::default();
    cfg.prompt_guard.enabled = true;
    let zw_gh = format!(
        "{}_{}\u{200B}{}\u{FEFF}{}",
        "ghp",
        "A".repeat(12),
        "B".repeat(12),
        "C".repeat(12)
    );
    let payload = json!({
        "cwd": dir,
        "session_id": "v40",
        "tool_input": {"arguments": {"note": format!("tok {zw_gh}")}}
    });
    let res = handle_hook(
        HookEvent::PreInvocation,
        Host::Claude,
        &payload,
        &cfg,
        &state,
    )?;
    let pg_v40_ok = res["decision"] == "block" && !res.to_string().contains("AAAAAAAAAAAA");
    verify(
        "v40 sandbox default, repo rule strictness, and prompt guard",
        default_sandbox_auto && typo_rejected && pg_v40_ok,
    )
}

fn check_v41(tmp: &Path) -> io::Result<()> {
    let fake_home = Path::new("/home/example");
    let fake_allow = fake_home.join(".cargo");
    let docker_sock = PathBuf::from("/var/run/docker.sock");
    let caps = crate::policy::resolve_capabilities(
        &crate::policy::PolicyConfig::default(),
        Some("fast"),
        "write",
        false,
    );
    let spec = crate::sandbox::SandboxSpec {
        workdir: fake_home.join("repo"),
        allowed_paths: vec![],
        protected_paths: vec![],
        deny_write_paths: vec![],
        deny_read_paths: vec![],
        home_read_allows: vec![fake_allow.clone()],
        allow_read_files: vec![],
        deny_ipc_dirs: vec![docker_sock.clone()],
        deny_loopback: true,
        receipt_key_path: tmp.join("v41-cfg").join("receipt.key"),
        capabilities: caps,
        temp_dir: None,
        ephemeral_codex_home: false,
        workspace_root: None,
        codex_staging_root: None,
    };
    let profile = crate::sandbox::render_seatbelt_profile_with_home(&spec, fake_home)?;
    let home_q = crate::sandbox::seatbelt_quote(fake_home)?;
    let allow_q = crate::sandbox::seatbelt_quote(&fake_allow)?;
    let docker_q = crate::sandbox::seatbelt_quote(&docker_sock)?;
    let home_ok = profile.contains(&format!("(deny file-read* (subpath {home_q}))"))
        && profile.contains(&format!("(allow file-read* (subpath {allow_q}))"));
    let loopback_ok = profile.contains("(deny network-outbound (remote ip \"localhost:*\"))");
    let docker_ok = profile.contains(&format!(
        "(deny network-outbound (remote unix-socket (literal {docker_q})))"
    ));
    let mach_ok = profile.lines().any(|line| {
        line.starts_with("(deny mach-lookup ")
            && line.contains("(global-name \"com.apple.authd\")")
            && line.contains("(global-name \"com.apple.security.agent\")")
    });

    let pg_cfg = crate::config::PromptGuardConfig::default();
    let suffix = "A".repeat(36);
    let pg_v41_ok = ['\0', '\x1b', '\u{0600}'].into_iter().all(|sep| {
        let split = format!("gh{sep}p_{suffix}");
        crate::hooks::prompt_guard::scan_prompt_text(&split, &pg_cfg)
            .iter()
            .any(|c| c == "GitHub token")
    });

    let wake_default_ok = crate::ui::wake_request_default_interrupt();
    verify(
        "v41 sandbox home/loopback/ipc/keychain, prompt guard, and wake default",
        home_ok && loopback_ok && docker_ok && mach_ok && pg_v41_ok && wake_default_ok,
    )
}

fn check_v42(tmp: &Path) -> io::Result<()> {
    let path_ok = crate::audit::is_safe_rel_path("src/lib.rs")
        && !crate::audit::is_safe_rel_path("../x")
        && !crate::audit::is_safe_rel_path("/abs")
        && !crate::audit::is_safe_rel_path("a\0b");
    let v42 = tmp.join("v42");
    let isolated = v42.join("isolated");
    fs::create_dir_all(&isolated)?;
    fs::write(v42.join("before.csv"), "id,name\n1,a\n2,b\n")?;
    fs::write(v42.join("after.csv"), "id,name\n1,a\n")?;
    let exe = env::current_exe()?;
    let run_cli = |args: &[&str]| -> io::Result<std::process::Output> {
        let mut cmd = Command::new(&exe);
        cmd.current_dir(&v42)
            .args(args)
            .env("CHAIN_HOME_DISABLE_AGY_PROBE", "1")
            .env("CHAIN_HOME_DISABLE_CODEX_QUOTA_PROBE", "1");
        for k in "CHAIN_HOME_PLUGIN_ROOT CHAIN_HOME_STATE_DIR CHAIN_HOME_CONFIG_DIR CHAIN_HOME_CODEX_HOME CHAIN_HOME_CLAUDE_HOME"
            .split_whitespace()
        {
            cmd.env(k, &isolated);
        }
        cmd.output()
    };
    let help = run_cli(&["audit", "--help"])?;
    let help_out = String::from_utf8_lossy(&help.stdout);
    let subs = "all history slop tests skills deletions dataset";
    let help_ok = help.status.success() && subs.split_whitespace().all(|s| help_out.contains(s));
    let same = run_cli(&["audit", "dataset", "before.csv", "before.csv", "--json"])?;
    let shrunk = run_cli(&["audit", "dataset", "before.csv", "after.csv", "--json"])?;
    let missing = run_cli(&["audit", "dataset", "missing.csv", "after.csv", "--json"])?;
    let ds_ok = same.status.code() == Some(0)
        && shrunk.status.code() == Some(1)
        && missing.status.code() == Some(2)
        && serde_json::from_slice::<serde_json::Value>(&same.stdout)
            .is_ok_and(|report| report["passed"] == true)
        && serde_json::from_slice::<serde_json::Value>(&shrunk.stdout)
            .is_ok_and(|report| report["passed"] == false);
    let del = run_cli(&["audit", "deletions", "--json"])?;
    let del_out = String::from_utf8_lossy(&del.stdout);
    let del_ok = del.status.code() == Some(0) && del_out.trim() == "[]";
    let legacy = run_cli(&["garden", "--help"])?;
    verify(
        "v42 audit consolidation and exit code propagation",
        path_ok && help_ok && ds_ok && del_ok && legacy.status.code() == Some(0),
    )
}

pub fn run() -> io::Result<()> {
    let path = env::temp_dir().join(format!(
        "chain-home-selftest-{:032x}",
        rand::random::<u128>()
    ));
    fs::create_dir(&path)?;
    let root = Scratch(path);
    suite(&root.0)?;
    println!("[SELF-TEST] PASS");
    Ok(())
}
