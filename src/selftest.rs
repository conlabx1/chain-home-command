use crate::{
    automerge, bug_check, classifier,
    config::{ChainHomeConfig as Config, EngineConfig, ProtectedPathConfig},
    fs_util::{atomic_write_bytes, ensure_private_dir, is_safe_rel_path},
    hooks::{handle_hook, HookEvent::*, Host::*},
    init::{InitOptions, Layout, Mode, TargetHost},
    ledger::{append_event, now, write_active_run, ActiveRunRecord, LedgerEvent, WorkerRunSummary},
    paths::{home_dir, resolve_path},
    pipeline::{self, PipelineEvalInput, PipelineStage::*},
    policy,
    quota::{self, PoolCache, QuotaStore},
    receipt, report, runner, sandbox, shell_parser, static_audit, status, ui, verify, watchdog,
};
use serde_json::{json, to_value, Value};
use std::{
    env, fs,
    io::{Error, Result},
    path::{Path, PathBuf},
    process::{Command, Output},
};

// Use the type defaults, or list the fields to default for structs without Default.
macro_rules! fixture {
    ($($ty:ident)::+; $($key:ident: $value:expr),+; default $($field:ident),+) => {
        $($ty)::+ { $($key: $value,)+ $($field: Default::default()),+ }
    };
    ($($ty:ident)::+; $($key:ident: $value:expr),+ $(,)?) => {
        $($ty)::+ { $($key: $value,)+ ..Default::default() }
    };
}

macro_rules! checks {
    ($($name:literal => $test:expr),+ $(,)?) => {{
        $(if !$test {
            return Err(Error::other(concat!("self-test failed: ", $name)));
        }
        println!(concat!("[SELF-TEST] PASS ", $name));)+
        Ok::<(), Error>(())
    }};
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("self-test cleanup failed: {error}");
        }
    }
}
fn mkdir(root: &Path, name: &str) -> Result<PathBuf> {
    let path = root.join(name);
    fs::create_dir_all(&path)?;
    Ok(path)
}
fn git(repo: &Path, words: &str) -> Result<bool> {
    let mut cmd = Command::new("git");
    crate::child_env::scrub_git_env(&mut cmd);
    cmd.arg("-C").arg(repo).args(words.split_whitespace());
    Ok(cmd.status()?.success())
}
fn repo_config() -> Config {
    fixture! { Config; exempt_paths: vec![] }
}
pub fn run() -> Result<()> {
    let id = rand::random::<u128>();
    let path = env::temp_dir().join(format!("chain-home-selftest-{id:032x}"));
    fs::create_dir(&path)?;
    let scratch = Scratch(path);
    let tmp = &scratch.0;
    let repo = &mkdir(tmp, "repo")?;
    let state = &tmp.join("state");
    let cfg = repo_config();
    checks! {
        "git" => git(repo, "init -q")?,
        "paths" => resolve_path(".", Some(repo)) == resolve_path("a/..", Some(repo)),
    }?;
    let shell = shell_parser::inspect_shell_command("git status && cargo test", repo, &cfg);
    mkdir(repo, "docs/verification")?;
    fs::write(repo.join("docs/verification/feature-map.md"), "Map\n")?;
    fs::write(repo.join("flags.sh"), "# optional --allow-workaround\n")?;
    checks! {
        "shell" => shell.has_git_diff_or_status && shell.has_test_command,
        "static audit" => static_audit::evaluate_static_audit(repo, &Default::default(), &cfg.static_audit)?.passed,
    }?;
    dataset(tmp)?;
    checks! { "automerge" => automerge::evaluate_automerge(repo, &Default::default(), &cfg)?.eligible }?;
    fs::write(repo.join(".chain-home"), "")?;
    checks! { "classifier" => classifier::classify_path(".", Some(repo), &cfg, false).enforced }?;
    hooks(repo, state, cfg)?;
    install(repo, tmp)?;
    routing(state, repo, tmp)?;
    workflow(repo, state)?;
    reports(repo, state)?;
    dashboard(repo, state)?;
    v3(tmp, repo)?;
    bugs(tmp)?;
    v34(tmp)?;
    v35(tmp)?;
    prompts(tmp)?;
    v41(tmp)?;
    println!("[SELF-TEST] PASS");
    Ok(())
}
fn cli(dir: &Path, isolated: &Path, args: &[&str]) -> Result<Output> {
    let mut cmd = Command::new(env::current_exe()?);
    cmd.current_dir(dir).args(args);
    for key in "PLUGIN_ROOT STATE_DIR CONFIG_DIR CODEX_HOME CLAUDE_HOME".split_whitespace() {
        cmd.env(format!("CHAIN_HOME_{key}"), isolated);
    }
    cmd.env("CHAIN_HOME_DISABLE_AGY_PROBE", "1")
        .env("CHAIN_HOME_DISABLE_CODEX_QUOTA_PROBE", "1")
        .output()
}
fn dataset(tmp: &Path) -> Result<()> {
    let dir = tmp.join("deletion-and-dataset");
    let isolated = dir.join("isolated");
    ensure_private_dir(&isolated)?;
    atomic_write_bytes(&dir.join("before.csv"), b"id,name\n1,a\n2,b\n", None)?;
    atomic_write_bytes(&dir.join("after.csv"), b"id,name\n1,a\n", None)?;
    let diff = |a, b| cli(&dir, &isolated, &["dataset-diff", a, b, "--json"]);
    let audit = || cli(&dir, &isolated, &["deletion-audit", "--json"]);
    let same = diff("before.csv", "before.csv")?;
    let shrunk = diff("before.csv", "after.csv")?;
    let missing = diff("missing.csv", "after.csv")?;
    let empty = audit()?;
    fs::create_dir(isolated.join("deletion-audit.jsonl"))?;
    checks! {
        "deletion-audit and dataset-diff exit codes" => is_safe_rel_path("src/lib.rs")
            && ["../x", "/abs", "a\0b"].iter().all(|s| !is_safe_rel_path(s))
            && same.status.code() == Some(0) && shrunk.status.code() == Some(1)
            && missing.status.code() == Some(2)
            && serde_json::from_slice::<Value>(&same.stdout)?["passed"] == true
            && serde_json::from_slice::<Value>(&shrunk.stdout)?["passed"] == false
            && empty.status.code() == Some(0) && String::from_utf8_lossy(&empty.stdout).trim() == "[]"
            && audit()?.status.code() == Some(2)
    }
}
fn hooks(repo: &Path, dir: &Path, cfg: Config) -> Result<()> {
    let edit = json!({"cwd":repo,"session_id":"defaults","tool_name":"Edit","tool_input":{"file_path":"src/a"}});
    let message =
        |text: &str| json!({"cwd":repo,"session_id":"defaults","last_assistant_message":text});
    let stop = message("ORCH-unknown");
    let hook = |ev, p| handle_hook(ev, Claude, p, &cfg, dir);
    checks! {
        "lightweight defaults" => !cfg.direct_edit_guard && cfg.stop_gate_mode == "off"
            && cfg.stop_gate_max_retry == 1 && hook(PreToolUse, &edit)? == json!({})
            && hook(Stop, &stop)? == json!({}) && !dir.exists()
    }?;
    let mut strict = cfg.clone();
    strict.direct_edit_guard = true;
    strict.stop_gate_mode = "once".into();
    let guard = |ev, p: &Value| handle_hook(ev, Claude, p, &strict, dir);
    let payload = json!({"cwd":repo,"conversationId":"selftest"});
    let start = |host| handle_hook(SessionStart, host, &payload, &cfg, dir);
    checks! {
        "strict guard" => guard(PreToolUse, &edit)?["hookSpecificOutput"]["permissionDecision"] == "deny"
            && guard(Stop, &message("done"))? == json!({}) && guard(Stop, &stop)?["decision"] == "block"
            && guard(Stop, &stop)? == json!({}),
        "Antigravity hook" => start(Antigravity)?["injectSteps"][0]["systemMessage"]["systemMessage"].is_string(),
        "Claude hook" => start(Claude)?["hookSpecificOutput"]["additionalContext"].is_string(),
    }
}
fn install(repo: &Path, tmp: &Path) -> Result<()> {
    let path = mkdir(tmp, "lean")?;
    fs::write(
        path.join("lakefile.toml"),
        "name = \"sample\"\ndefaultTargets = [\"Sample\"]\n[[lean_lib]]\nname = \"Sample\"\n",
    )?;
    let args = fixture! { verify::VerifyArgs; path: path, tool: verify::VerifyTool::Lean; default strict, json };
    let proof = |body: &str| -> Result<bool> {
        let file = args.path.join("Sample.lean");
        fs::write(file, format!("theorem sample : True := by {body}\n"))?;
        Ok(verify::evaluate(&args)?.passed)
    };
    checks! {
        "verify" => !proof("sorry")? && proof("trivial")?,
        "local hooks directory" => git(repo, "config --local core.hooksPath .git/hooks")?,
    }?;
    let layout = Layout {
        home: tmp.join("home"),
        config: tmp.join("config"),
        executable: env::current_exe()?,
    };
    let opts = fixture! { InitOptions; pre_commit: true };
    let install = || layout.init_with_options(Mode::Lite, TargetHost::Claude, repo, opts);
    let hook = repo.join(".git/hooks/pre-commit");
    install()?;
    checks! { "pre-commit" => fs::read_to_string(&hook)?.contains("chain-home static-audit --cached .") }?;
    fs::write(&hook, "custom hook")?;
    install()?;
    checks! {
        "preserve custom hook" => fs::read_to_string(hook)? == "custom hook",
        "init and scaffold" => repo.join("docs/verification/verify-cli.contract.md").is_file()
            && layout.home.join(".claude/skills/orchestrate/SKILL.md").is_file(),
    }
}
fn routing(dir: &Path, repo: &Path, tmp: &Path) -> Result<()> {
    quota::record_limit_hit(dir, "openai", None, "self-test")?;
    let time = now();
    let mut store = QuotaStore::load(dir)?;
    let mut surplus = PoolCache::default();
    surplus.window_with_reset("5h", 60.0, Some(time + 2700), None);
    let pace = quota::compute_pool_pace("agy-gemini", &surplus, time);
    store.pools.insert("agy-gemini".into(), surplus);
    let anthropic = store.pools.entry("anthropic".into()).or_default();
    anthropic.remaining_percent = Some(70.0);
    let pools = store.statuses(&Default::default(), dir, time)?;
    let engine = fixture! { EngineConfig; tier: "fast".into() };
    let engines = ["openai", "anthropic", "agy-gemini"].map(|name| (name, &engine));
    let ranked = quota::select_tier_candidates("fast", &engines, &pools)?;
    checks! {
        "quota and tier routing" => pools["openai"].in_cooldown && pace.status == "surplus"
            && pace.routing_adjustment == 15.0 && ranked.len() == 2 && ranked[0].engine == "agy-gemini"
            && ranked[0].pace_adjustment == pace.routing_adjustment && ranked[1].engine == "anthropic"
    }?;
    let state = tmp.join("allocation-check");
    let args = ["allocate", "--tier", "deep", "--no-orca", "--json"];
    let out = cli(repo, &state, &args)?;
    if !out.status.success() {
        let error = String::from_utf8_lossy(&out.stderr);
        return Err(Error::other(error.into_owned()));
    }
    let plan: Value = serde_json::from_slice(&out.stdout)?;
    checks! {
        "allocation preview" => plan["tier"] == "deep" && plan["allocatedCount"] == 0
            && plan["assignments"] == json!([]) && !state.join("allocations.json").exists()
    }
}
fn workflow(repo: &Path, dir: &Path) -> Result<()> {
    let sample = "헤드로그\n".repeat(40) + &"테일로그\n".repeat(40);
    let log = runner::truncate_head_tail(&sample, 160);
    let snap = runner::build_turn0_snapshot(repo, Some(repo), &[], 12);
    let bundle: runner::HandoffBundle = serde_json::from_value(json!({
        "runId":"ORCH-selftest-handoff", "timestamp":now(), "reason":"gate_failed",
        "engine":"codex", "mode":"write", "branch":"main", "changedFiles":["flags.sh"],
        "diffStat":" flags.sh | 1 +\n", "gateCmd":"true", "gateExitCode":1,
        "gateOutput":log, "note":"self-test handoff"
    }))?;
    runner::save_handoff(dir, &bundle)?;
    checks! {
        "workflow harness" => log.chars().count() <= 160 && log.contains("... [truncated ")
            && snap.lines().count() <= 12 && snap.contains("[CHAIN-HOME TURN-0 SNAPSHOT]")
            && runner::load_handoff(dir, Some(&bundle.run_id))? == bundle
    }
}
fn reports(repo: &Path, dir: &Path) -> Result<()> {
    let worker = fixture! { WorkerRunSummary;
        run_id: "selftest-private-run".into(), workdir: repo.to_string_lossy().into_owned(),
        timestamp: now(), change_verdict: "NO_CHANGES_DETECTED".into()
    };
    let event = fixture! { LedgerEvent; event: "worker_run".into(), worker: worker };
    append_event(dir, &event)?;
    checks! { "ledger and status" => to_value(status::status(dir, 1)?)?["unchangedWorkers"] == 1 }?;
    let args = fixture! { report::ReportArgs;
        format: report::ReportFormat::Json, since_days: 30;
        default coarse_time, pool, engine, output
    };
    let output = report::render(dir, &args, &Default::default())?;
    checks! {
        "report" => serde_json::from_str::<Value>(&output)?["totals"]["completedRuns"] == 1
            && !output.contains("selftest-private-run") && !output.contains("chain-home-selftest-")
    }
}
fn dashboard(repo: &Path, dir: &Path) -> Result<()> {
    let active = fixture! { ActiveRunRecord;
        run_id: "ui-test".into(), branch: "check </script>".into(), pid: std::process::id(),
        started_at: now()
    };
    write_active_run(dir, &active)?;
    let opts = fixture! { watchdog::WatchOptions; no_orca: true };
    let report = watchdog::run_pass(repo, dir, &Default::default(), opts)?;
    checks! {
        "watch --no-orca --json" => to_value(report)?["workers"][0]["runId"] == "ui-test"
            && !dir.join("watchdog.json").exists(),
    }?;
    let snap = ui::collect_snapshot(repo, dir, 1, Default::default())?;
    let html = ui::render_snapshot_html(&snap)?;
    checks! {
        "ui snapshot" => to_value(snap)?["activeRuns"][0]["runId"] == "ui-test"
            && html.contains(r#"<script id="chain-home-snapshot""#)
            && html.contains(r"check \u003c/script\u003e") && !html.contains("check </script>"),
    }?;
    let main = "TcpListener::bind 127.0.0.1 validate_loopback_host reqwest::get";
    fs::write(repo.join("Cargo.toml"), "[package]")?;
    fs::write(repo.join("main.rs"), main)?;
    fs::write(repo.join("dashboard.html"), "<title>UI</title>")?;
    fs::write(repo.join("tests.rs"), "")?;
    fs::write(repo.join(".env"), "")?;
    let tracked = git(
        repo,
        "add -f -- Cargo.toml main.rs dashboard.html tests.rs .env",
    )?;
    checks! { "checklist" => tracked && crate::checklist::self_check(repo)? }
}
fn pipeline_input(pool: &str, repro: bool) -> PipelineEvalInput {
    fixture! { PipelineEvalInput;
        implement_pool: "openai".into(), audit_pool: pool.into(), static_audit_passed: true,
        attestation_fresh: true, formal_verify_passed: true, max_empty_rounds: 2,
        require_live_repro: repro, unverified_findings: repro.then_some(1);
        default excluded_pools, require_attestation, require_formal_verify,
            required_human_gates, approved_human_gates, consecutive_empty_rounds
    }
}
fn spec(workdir: PathBuf, receipt_key_path: PathBuf, untrusted: bool) -> sandbox::SandboxSpec {
    let policy = policy::PolicyConfig::default();
    let capabilities = policy::resolve_capabilities(&policy, Some("fast"), "write", untrusted);
    fixture! { sandbox::SandboxSpec;
        workdir: workdir, receipt_key_path: receipt_key_path, capabilities: capabilities,
        deny_loopback: true;
        default allowed_paths, protected_paths, deny_write_paths, deny_read_paths,
            home_read_allows, allow_read_files, deny_ipc_dirs, temp_dir,
            ephemeral_codex_home, workspace_root, codex_staging_root
    }
}
fn v3(tmp: &Path, repo: &Path) -> Result<()> {
    use receipt::*;
    let spec = spec(repo.into(), tmp.join("cfg/receipt.key"), true);
    checks! { "v3 policy ceiling" => !spec.capabilities.capabilities.fs_write }?;
    let key = ensure_or_load_key(&spec.receipt_key_path)?;
    let signed = sign_receipt(ReceiptKind::MergeReceipt, json!({"ok":true}), now(), &key)?;
    let saved: SignedReceipt<Value> = serde_json::from_value(to_value(signed)?)?;
    checks! { "v3 signed receipt" => verify_receipt_value(&saved, &key).valid }?;
    #[cfg(unix)]
    {
        use crate::ipc::*;
        let name = format!("ch-st-{:08x}", rand::random::<u32>());
        let mut dir = env::temp_dir().join(&name);
        if dir.join("ch.sock").as_os_str().len() > MAX_UNIX_SOCKET_PATH_BYTES {
            dir = Path::new("/tmp").join(name);
        }
        fs::create_dir(&dir)?;
        let scratch = Scratch(dir);
        let path = scratch.0.join("ch.sock");
        drop(UnixSocketServer::bind(&path)?);
        checks! { "v3 unix socket ipc" => !path.exists() }?;
    }
    checks! {
        "v3 sandbox profile" => sandbox::render_seatbelt_profile(&spec)?.contains("(deny file-write*)"),
        "v3 pipeline diversity" => pipeline::evaluate_pipeline_readiness(&pipeline_input("openai", false)).stage == Halted,
    }
}
fn bugs(tmp: &Path) -> Result<()> {
    let opts = fixture! { bug_check::BugCheckOptions; full: true, tools: false };
    let scan = |name: &str, file: &str, code: &str| {
        let root = tmp.join(name);
        fs::write(mkdir(&root, "src")?.join(file), code)?;
        bug_check::evaluate(&root, &opts)
    };
    // Source snippets intentionally trigger the scanner's two severity levels.
    let keyword = ["un", "safe"].concat();
    let bad = format!("pub fn bad(b: Vec<u8>, opt: Option<i32>) -> i32 {{\n    let _s = {keyword} {{ String::from_utf8_unchecked(b) }};\n    opt.{}\n}}\n", "unwrap()");
    let dirty = scan("bug-check-dirty", "bad.rs", &bad)?;
    let source = |name: &str, method: &str| {
        format!("pub fn {name}(opt: Option<i32>) -> i32 {{ opt.{method} }}\n")
    };
    let good = source("good", "unwrap_or(0)");
    let clean = scan("bug-check-clean", "good.rs", &good)?;
    let base = tmp.join("bug-fix-gate-repo");
    let file = mkdir(&base, "src")?.join("lib.rs");
    fs::write(&file, source("safe", "unwrap_or(0)"))?;
    let commit = "-c user.name=Test -c user.email=test@example.invalid commit -qm seed";
    if !(git(&base, "init -q")? && git(&base, "add -A")? && git(&base, commit)?) {
        return Err(Error::other("selftest bug-fix-gate git setup failed"));
    }
    let mut cfg = repo_config();
    cfg.bug_fix_gate.enabled = true;
    let ctx = crate::deletion_watch::WatchContext {
        state_dir: &tmp.join("bug-fix-gate-state"),
        session_id: "selftest-bug-gate",
        host: "claude",
        model: "",
        base: &base,
        cfg: &cfg,
    };
    let payload = json!({"cwd":base,"last_assistant_message":"수정 완료"});
    let blocked = |method: &str| -> Result<bool> {
        fs::write(&file, source("bad", method))?;
        Ok(bug_check::hook::on_stop(&ctx, &payload)?.is_some())
    };
    checks! {
        "v3 bug-check" => dirty.report_only && dirty.summary.rules_loaded == 42
            && dirty.summary.p0 >= 1 && dirty.summary.p1 >= 1 && clean.report_only
            && clean.summary.total_findings == 0 && blocked("unwrap()")? && !blocked("unwrap_or(0)")?
    }
}
fn v34(tmp: &Path) -> Result<()> {
    let zero = |log| runner::gate::detect_zero_work_output("cargo test", log).is_some();
    let empty = "running 0 tests\ntest result: ok. 0 passed; 0 failed;";
    let mixed = format!("running 500 tests\ntest result: ok. 500 passed; 0 failed;\n{empty}");
    checks! { "v34 zero-work guard" => zero(empty) && !zero(&mixed) }?;
    let engines = [
        ("codex", "openai"),
        ("agy-deep", "agy-gemini"),
        ("claude-opus", "anthropic"),
    ];
    let ranked = engines.map(|(engine, pool)| {
        fixture! { quota::TierCandidate;
            engine: engine.into(), pool: pool.into(), remaining_percent: Some(80.0);
            default boosted, boost_bonus, in_cooldown, pace_status, pace_adjustment
        }
    });
    use pipeline::build_blinded_plan_from_ranked as plan;
    let plan = plan(&Config::default(), "deep", &ranked, &Default::default())?;
    let repro = pipeline_input("agy-gemini", true);
    checks! {
        "v34 blinded review" => plan.blinded && plan.self_review_forbidden
            && !serde_json::to_string(&plan.blinded_reviewer_context)?.contains("implementEngine")
            && pipeline::evaluate_pipeline_readiness(&repro).stage == Halted
    }?;
    let dir = mkdir(tmp, "v34-skills")?;
    crate::init::scaffold_judgment_skills(&dir, false, false)?;
    checks! {
        "v34 judgment skills" => ["design-principles", "project-goals", "empirical-research"].iter()
            .all(|name| dir.join(".agents/skills").join(name).join("SKILL.md").is_file())
    }
}
fn v35(tmp: &Path) -> Result<()> {
    let root = tmp.join("v35");
    let repo = &mkdir(&root, "real-repo")?;
    if !git(repo, "init -q")? {
        return Err(Error::other("selftest v35 git init failed"));
    }
    mkdir(repo, "nested/.git")?;
    let nested = mkdir(repo, "nested/sub")?;
    let git_root = crate::paths::find_git_root(&nested);
    fs::write(repo.join("blob.bin"), [0u8, 1, 2, 3])?;
    let mut cfg = repo_config();
    let audit = static_audit::evaluate_static_audit(repo, &Default::default(), &cfg.static_audit)?;
    let state = mkdir(&root, "empty-state")?;
    let runs = pipeline::verify_ledger_runs(&state, repo, "openai", "agy-gemini", None, None)?;
    let evidence = fixture! { pipeline::PipelineEvidenceInput;
        audit_run_verified: runs.audit_verified, audit_evidence_reasons: runs.reasons
    };
    let input = pipeline_input("agy-gemini", false);
    let verdict = pipeline::evaluate_pipeline_readiness_with_evidence(&input, &evidence);
    let secret = mkdir(&root, "protected")?;
    cfg.protected_paths.push(ProtectedPathConfig {
        path: secret.to_string_lossy().into_owned(),
        allow_exceptions: vec![],
    });
    let denied = |sid: &str, tool: &str, input: Value| -> Result<bool> {
        let p = json!({"cwd":repo,"session_id":sid,"tool_name":tool,"tool_input":input});
        let reply = handle_hook(PreToolUse, Claude, &p, &cfg, &state)?;
        Ok(reply["hookSpecificOutput"]["permissionDecision"] == "deny")
    };
    let target = secret.join("cfg.toml");
    let file = target.display();
    let patch = format!("*** Begin Patch\n*** Update File: {file}\n@@\n-a\n+b\n*** End Patch\n");
    let patch_ok = denied("v35-selftest", "apply_patch", json!({"patch":patch}))?;
    #[cfg(unix)]
    let link_ok = {
        let link = repo.join("dangling-link");
        std::os::unix::fs::symlink(secret.join("future-secret.txt"), &link)?;
        denied("v35-selftest-link", "Write", json!({"file_path":link}))?
    };
    #[cfg(not(unix))]
    let link_ok = true;
    let shell = |cmd| shell_parser::inspect_shell_command(cmd, repo, &cfg);
    let node = shell(r#"node -e "require('fs').writeFileSync('out.txt', '1')""#);
    let signals = shell("$(echo rm) target.txt").deletion_signals;
    let glob = shell("rm ~/.gem*").shell_recursive_delete_targets;
    checks! {
        "v35 hardening" => git_root == Some(resolve_path(".", Some(repo)))
            && !audit.passed && !audit.coverage_complete && !audit.skipped_files.is_empty()
            && !runs.audit_verified && !verdict.ready && verdict.stage == CrossVendorAudit
            && patch_ok && link_ok && node.shell_write_targets.contains(&resolve_path("out.txt", Some(repo)))
            && signals.iter().any(|s| s.tool == "<dynamic>" && !s.allow_if_all_temp)
            && glob.contains(&resolve_path(".", Some(&home_dir())))
    }
}
fn prompts(tmp: &Path) -> Result<()> {
    let dir = mkdir(tmp, "v36-secret-app")?;
    let state = mkdir(tmp, "v36-state")?;
    fs::write(dir.join("ok.txt"), "ok\n")?;
    let mut cfg = Config::default();
    cfg.prompt_guard.enabled = true;
    for (command, pool, priority) in [("codex", "openai", 0), ("agy", "agy-gemini", 1)] {
        let engine = fixture! { EngineConfig;
            kind: "cli".into(), tier: "deep".into(), provider_pool: pool.into(),
            command: command.into(), priority: priority
        };
        cfg.engines.insert(format!("{command}-deep"), engine);
    }
    let hit = |prompt: &str| {
        let p = json!({"cwd":dir,"session_id":"v36","prompt":prompt});
        handle_hook(PreInvocation, Claude, &p, &cfg, &state)
    };
    let gh = format!("{}_{}", "ghp", "A".repeat(36));
    let token = hit(&format!("tok {gh}"))?;
    let card = hit("card 4532-0151-1283-0366")?;
    let rule = fixture! { policy::RepoModelRule;
        repo_pattern: "*secret*".into(), deny_models: vec!["claude-*".into()]
    };
    let html = ui::dashboard();
    checks! {
        "v36 prompt guard and repo model rules" => token["decision"] == "block" && !token.to_string().contains(&gh)
            && card["decision"] == "block" && !card.to_string().contains("4532-0151-1283-0366")
            && hit("num 4532-0151-1283-0367")?["decision"] != "block"
            && policy::repo_rule_denies_model(&dir, &[rule], "claude-opus-4").is_some(),
        "v37 ui controls and engine filter" => html.contains("id=\"opsControls\"")
            && html.contains(".tier-row") && !html.contains("/* CHAIN_HOME_"),
    }?;
    let dir = mkdir(tmp, "v40-pg")?;
    let state = mkdir(tmp, "v40-state")?;
    cfg.engines.clear();
    let prefix = "ghp";
    let note = format!("tok {prefix}_AAAAAAAAAAAA\u{200B}BBBBBBBBBBBB\u{FEFF}CCCCCCCCCCCC");
    let p = json!({"cwd":dir,"session_id":"v40","tool_input":{"arguments":{"note":note}}});
    let res = handle_hook(PreInvocation, Claude, &p, &cfg, &state)?;
    checks! {
        "v40 sandbox default, repo rule strictness, and prompt guard" =>
            policy::PolicyConfig::default().sandbox_mode == policy::SandboxMode::Auto
            && toml::from_str::<policy::RepoModelRule>("repo_patern = \"*secret*\"\n").is_err()
            && res["decision"] == "block" && !res.to_string().contains("AAAAAAAAAAAA")
    }
}
fn v41(tmp: &Path) -> Result<()> {
    let home = Path::new("/home/example");
    let mut spec = spec(home.join("repo"), tmp.join("v41-cfg/receipt.key"), false);
    spec.home_read_allows.push(home.join(".cargo"));
    spec.deny_ipc_dirs.push("/var/run/docker.sock".into());
    let profile = sandbox::render_seatbelt_profile_with_home(&spec, home)?;
    let home_q = sandbox::seatbelt_quote(home)?;
    let allow = sandbox::seatbelt_quote(&spec.home_read_allows[0])?;
    let docker = sandbox::seatbelt_quote(&spec.deny_ipc_dirs[0])?;
    let cfg = Default::default();
    let suffix = "A".repeat(36);
    let detects = |sep| {
        crate::hooks::prompt_guard::scan_prompt_text(&format!("gh{sep}p_{suffix}"), &cfg)
            .iter()
            .any(|c| c == "GitHub token")
    };
    checks! {
        "v41 sandbox home/loopback/ipc/keychain, prompt guard, and wake default" =>
            profile.contains(&format!("(deny file-read* (subpath {home_q}))"))
            && profile.contains(&format!("(allow file-read* (subpath {allow}))"))
            && profile.contains("(deny network-outbound (remote ip \"localhost:*\"))")
            && profile.contains(&format!("(deny network-outbound (remote unix-socket (literal {docker})))"))
            && profile.lines().any(|line| line.starts_with("(deny mach-lookup ")
                && line.contains("(global-name \"com.apple.authd\")")
                && line.contains("(global-name \"com.apple.security.agent\")"))
            && ['\0', '\x1b', '\u{0600}'].into_iter().all(detects)
            && ui::wake_request_default_interrupt()
    }
}
