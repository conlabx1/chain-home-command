use super::*;
use chain_home_command::{ledger::now, quota::AGY_CACHE_TTL_SEC};
use std::time::Instant;
fn orca_mock(f: &Sandbox, name: &str) -> PathBuf {
    mock!(f, name; r#"echo call >> orca-calls
test "$*" = "account list --json"
cat response.json"#, r#"echo call >> orca-calls
if not "%~1 %~2 %~3"=="account list --json" exit /b 1
if not "%~4"=="" exit /b 1
type response.json"#)
}
fn with_mocks(f: &Sandbox) -> Command {
    f.prepend_path(env!("CARGO_BIN_EXE_chain-home"), &f.0.join("bin"))
}
fn status(f: &Sandbox) -> Value {
    f.json(0, "quota status --json")
}
fn quota_store(f: &Sandbox) -> Value {
    read_json(f.0.join("state/quota.json"))
}
fn set(f: &Sandbox, pool: &str, remaining: &str) {
    f.command()
        .args(["quota", "set", pool, remaining])
        .words("--until 2099-01-01T00:00:00Z --note reserved")
        .text(0);
}
fn run_tier(f: &Sandbox, tier: &str) -> Output {
    run_worker(f, &["--tier", tier])
}
fn route_log(output: &Output, code: i32) -> String {
    stdout(output, code);
    stderr(output)
        .lines()
        .find(|line| line.starts_with("[ORCH-ROUTE]"))
        .expect("missing tier selection")
        .to_owned()
}
fn run_worker(f: &Sandbox, args: &[&str]) -> Output {
    with_mocks(f)
        .arg("run")
        .args(args)
        .words("--mode readonly --workdir . --prompt review")
        .exec()
}

#[test]
fn quota_commands_override_sessions_validate_and_clear() {
    let f = Sandbox::new();
    let sessions = f.0.join("codex/sessions");
    let projects = f.0.join("claude/projects/site");
    fs::create_dir_all(&sessions).unwrap();
    fs::create_dir_all(&projects).unwrap();
    let future = now() + 300;
    let snapshot = json!({"rate_limits":{"primary":{
        "used_percent":21,"window_minutes":300,"resets_at":future
    }}});
    let rejection = json!({"error":"rate_limit","apiErrorParams":{
        "rate_limit_info":{"status":"rejected","resetsAt":future}
    }});
    write_file(sessions.join("rollout-id.jsonl"), snapshot.to_string());
    write_file(projects.join("id.jsonl"), rejection.to_string());
    assert!(f.text(0, "quota").contains("79%"));
    assert_eq!(status(&f)["anthropic"]["cooldownUntil"], future);
    assert!(!f.0.join("state/quota.json").exists());
    set(&f, "openai", "73");
    set(&f, "anthropic", "0");
    let saved = status(&f);
    fields!(saved["openai"]; "source" => "manual", "note" => "reserved", "usedPercent" => 27.0);
    fields!(saved["anthropic"]; "inCooldown" => true, "resetsAt" => 4070908800_i64);
    for args in [
        "set a 101",
        "set a NaN",
        "set a 5 --until invalid",
        "clear",
        "clear openai --all",
    ] {
        f.cli("quota").words(args).text(2);
    }
    f.text(0, "quota clear openai");
    let current = status(&f);
    fields!(current["openai"]; "source" => "codex-session", "remainingPercent" => 79.0);
    assert_eq!(current["anthropic"]["source"], "manual");
    let past_err = f.error(2, "quota set anthropic 12 --until 1");
    assert!(past_err.contains("--until must be in the future"));
    assert_eq!(status(&f)["anthropic"]["source"], "manual");
    f.text(0, "quota clear anthropic");
    assert_eq!(status(&f)["anthropic"]["source"], "claude-session");
    f.text(0, "quota clear --all");
    assert_eq!(quota_store(&f), json!({"pools":{}}));
}
fn probe(f: &Sandbox, refresh: bool) -> Value {
    let mut cmd = with_mocks(f);
    cmd.env_remove("CHAIN_HOME_DISABLE_AGY_PROBE")
        .words("quota status --json");
    if refresh {
        cmd.arg("--refresh");
    }
    cmd.json(0)
}
fn mock_agy(f: &Sandbox) {
    mock!(f, "agy"; r#"test "$1" = usage
test "$2" = --json
echo call >> "$HOME/calls"
cat "$HOME/usage""#, r#"if not "%~1"=="usage" exit /b 1
if not "%~2"=="--json" exit /b 1
echo call >> "%HOME%\calls"
type "%HOME%\usage""#);
}

#[test]
fn agy_manual_quota_survives_probes_until_cleared() {
    let f = Sandbox::new();
    mock_agy(&f);
    let usage = json!({"command":{"data":{"groups":[
        {"name":"Gemini","buckets":[{"remaining_fraction":0.8}]}
    ]}}});
    write_file(f.0.join("home/usage"), usage.to_string());
    let before_set = now();
    f.text(0, "quota set agy-gemini 35");
    let manual = &quota_store(&f)["pools"]["agy-gemini"];
    assert!(manual["resetsAt"].as_i64().unwrap() >= before_set + 86_400);
    for args in [&["quota"][..], &["quota", "--refresh"]] {
        let out = with_mocks(&f)
            .env_remove("CHAIN_HOME_DISABLE_AGY_PROBE")
            .args(args)
            .arg("--json")
            .exec();
        let pool = &parsed(&out, 0)["agy-gemini"];
        fields!(pool; "source" => "manual", "remainingPercent" => 35.0);
        assert_eq!(&quota_store(&f)["pools"]["agy-gemini"], manual);
    }
    let calls = read(f.0.join("home/calls"));
    assert_eq!(calls.lines().count(), 2);
    f.text(0, "quota clear agy-gemini");
    assert!(quota_store(&f)["pools"].get("agy-gemini").is_none());
    let pool = &probe(&f, false)["agy-gemini"];
    fields!(pool; "source" => "agy-usage", "remainingPercent" => 80.0);
}

#[test]
fn agy_skips_disabled_buckets_caches_both_groups_and_refreshes() {
    let f = Sandbox::new();
    mock_agy(&f);
    let usage = json!({"command":{"data":{"groups":[
        {"name":"Gemini","buckets":[
            {"window":"weekly","remaining_fraction":0.6,"reset_time":"2099-01-01T00:00:00Z"},
            {"id":"gemini-pro","window":"5h","remaining_fraction":0.75,"reset_time":"2098-01-01T00:00:00Z"},
            {"window":"5h","remaining_fraction":0.0,"disabled":true}]},
        {"name":"other","buckets":[{"id":"3p-large","window":"weekly","remaining_fraction":1.2}]},
        {"name":"Claude","buckets":[{"window":"5h","remaining_fraction":0.0,"reset_time":"2099-01-01T00:00:00Z"}]}
    ]}}});
    write_file(f.0.join("home/usage"), usage.to_string());
    let calls = f.0.join("home/calls");
    let count = || read(&calls).lines().count();
    with_mocks(&f).words("quota --json --refresh").json(0);
    assert!(!calls.exists());
    let first = probe(&f, false);
    let gemini = &first["agy-gemini"];
    fields!(gemini; "source" => "agy-usage", "remainingPercent" => 60.0,
        "fiveHourRemaining" => 75.0, "fiveHourResetsAt" => 4039372800_i64,
        "weeklyResetsAt" => 4070908800_i64);
    fields!(gemini["pace"]; "status" => "unknown", "routingAdjustment" => 0.0);
    fields!(gemini; "resetsAt" => 4070908800_i64, "inCooldown" => false);
    fields!(first["agy-3p"]; "inCooldown" => true, "weeklyRemaining" => 100.0);
    assert_eq!(probe(&f, false), first);
    assert_eq!(count(), 1);
    probe(&f, true);
    assert_eq!(count(), 2);
    let path = f.0.join("state/quota.json");
    for (field, expired) in [
        ("updatedAt", now() - AGY_CACHE_TTL_SEC),
        ("resetsAt", now() - 1),
        ("cooldownUntil", now() - 1),
    ] {
        let mut store: Value = read_json(&path);
        store["pools"]["agy-3p"][field] = json!(expired);
        write_file(&path, store.to_string());
        assert_eq!(probe(&f, false)["agy-3p"]["inCooldown"], true);
    }
    assert_eq!(count(), 5);
    set(&f, "agy-gemini", "30");
    let manual = probe(&f, true);
    fields!(manual["agy-gemini"]; "remainingPercent" => 30.0, "source" => "manual");
    write_file(f.0.join("home/usage"), "invalid");
    let failed = probe(&f, true);
    let until = quota_store(&f)["probeBackoffUntil"]["agy-usage"].clone();
    assert!(until.as_i64().unwrap() > now());
    let mut expected = manual;
    for pool in ["agy-gemini", "agy-3p"] {
        expected[pool]["probeBackoffUntil"] = until.clone();
    }
    assert_eq!(failed, expected);
}

#[test]
fn agy_timeout_and_failure_leave_unknown_quota() {
    let f = Sandbox::new();
    mock(&f, "agy", "exit 7", "exit /b 7");
    assert!(probe(&f, false)["agy-gemini"]["remainingPercent"].is_null());
    mock!(f, "agy"; "exec sleep 30",
        "powershell.exe -NoProfile -Command Start-Sleep -Seconds 30");
    let start = Instant::now();
    let status = probe(&f, true);
    let elapsed = start.elapsed().as_secs();
    assert!((12..20).contains(&elapsed), "{elapsed}");
    assert!(status["agy-3p"]["remainingPercent"].is_null());
    assert_eq!(quota_store(&f)["pools"], json!({}));
    assert!(
        quota_store(&f)["probeBackoffUntil"]["agy-usage"]
            .as_i64()
            .unwrap()
            > now()
    );
}

#[test]
fn tier_rejects_explicit_engine_but_accepts_auto() {
    let f = Sandbox::new();
    f.config(POLICY_OFF);
    f.mock("codex", "echo fast-worker");
    let run = |engine| run_worker(&f, &["--engine", engine, "--tier", "fast"]);
    let conflict = run("codex");
    stdout(&conflict, 2);
    assert!(stderr(&conflict).contains("cannot combine --tier with an explicit --engine"));
    assert!(route_log(&run("auto"), 0).contains("tier=fast engine=codex"));
}

#[test]
fn tier_routes_by_remaining_and_falls_back_after_an_unconfigured_limit() {
    let f = Sandbox::new();
    let first = mock!(f, "one"; "echo 'HTTP/1.1 429' >&2; exit 17",
        "echo HTTP/1.1 429 1>&2\r\nexit /b 17");
    let second = f.mock("two", "echo second");
    engines!(f;
        "first" => r#"command={first:?}, tier="fast", provider_pool="openai", model="large""#,
        "second" => r#"command={second:?}, tier="fast", provider_pool="anthropic""#,
    );
    set(&f, "openai", "73");
    set(&f, "anthropic", "60");
    let run = run_tier(&f, "fast");
    let text = stdout(&run, 0);
    assert_eq!(
        route_log(&run, 0),
        "[ORCH-ROUTE] tier=fast engine=first pool=openai remaining=73%"
    );
    assert_text!(text; "[ORCH-FALLBACK] first -> second", "second");
    let pools = status(&f);
    fields!(pools["openai"]; "inCooldown" => true, "source" => "limit-fallback");
    assert_eq!(pools["anthropic"]["runs5h"], 1);
    let rows = f.json(0, "engines --json");
    let row = array(&rows).iter().find(|r| r["name"] == "first").unwrap();
    fields!(row; "model" => "large", "tier" => "fast", "provider_pool" => "openai",
        "remaining_percent" => 73.0, "in_cooldown" => true);
    let next = run_tier(&f, "fast");
    assert!(route_log(&next, 0).contains("tier=fast engine=second"));
    assert!(!stdout(&next, 0).contains("ORCH-FALLBACK"));
    set(&f, "anthropic", "0");
    let blocked = run_tier(&f, "fast");
    stdout(&blocked, 2);
    let msg = strict_stderr(&blocked);
    assert_text!(msg; "openai", "anthropic", "4070908800");
    write_file(f.0.join("state/quota.json"), "invalid");
    assert!(f.json(0, "engines --json").is_array());
    f.text(2, "quota");
}

#[test]
fn empty_tier_uses_auto_and_security_never_falls_back_to_regular_engines() {
    let f = Sandbox::new();
    f.config(POLICY_OFF);
    f.mock("codex", "echo auto-worker");
    let missing = run_tier(&f, "security");
    stdout(&missing, 2);
    assert!(strict_stderr(&missing).contains("no security tier engine configured"));
    stdout(&run_tier(&f, "unknown"), 2);
    for tier in ["lite", "fast", "deep"] {
        assert!(route_log(&run_tier(&f, tier), 0)
            .contains("engine=codex pool=openai remaining=unknown"));
    }
    let checker = mock!(f, "checker"; "echo overloaded; exit 23", "echo overloaded\r\nexit /b 23");
    engines!(f;
        "secure" => r#"command={checker:?}, tier="security", fallback_engine="codex""#,
        "unavailable" => r#"command="missing-worker-does-not-exist", tier="deep""#,
    );
    let result = run_tier(&f, "security");
    assert!(route_log(&result, 23).contains("engine=secure"));
    assert!(!stdout(&result, 23).contains("ORCH-FALLBACK"));
    assert_eq!(status(&f)["secure"]["inCooldown"], true);
    stdout(&run_tier(&f, "security"), 2);
    stdout(&run_tier(&f, "deep"), 2);
}

#[test]
fn claude_limit_hit_prefers_the_latest_rejected_window() {
    let f = Sandbox::new();
    let worker = mock!(f, "claude"; "cat \"$HOME/frames\"\nexit 17",
        "type \"%HOME%\\frames\"\r\nexit /b 17");
    f.worker_config(format!(
        "[engines.review]\ncommand={worker:?}\nargs=['--output-format','stream-json']\n"
    ));
    let time = now();
    let event = |kind: &str, status: &str, reset: i64| {
        json!({"type":"rate_limit_event","rate_limit_info":{
            "rateLimitType":kind,"status":status,"resetsAt":reset
        }})
    };
    let allowed = event("five_hour", "allowed", time + 60);
    let rejected = event("seven_day", "rejected", time + 600);
    let short = event("five_hour", "rejected", time + 60);
    let expired = event("seven_day", "rejected", time);
    let later = event("seven_day", "allowed", time + 900);
    for (frames, expected) in [
        (format!("{allowed}\n{rejected}"), time + 600),
        (format!("{rejected}\n{short}\n{later}"), time + 600),
        (format!("{expired}\n{later}\n{allowed}"), time + 60),
    ] {
        write_file(f.0.join("home/frames"), frames);
        stdout(&run_worker(&f, &["--engine", "review"]), 17);
        let pool = &quota_store(&f)["pools"]["anthropic"];
        fields!(pool; "source" => "limit-fallback", "cooldownUntil" => expected,
            "resetsAt" => expected);
    }
}

#[test]
fn claude_streams_are_extracted_before_redaction_and_update_cooldown() {
    let f = Sandbox::new();
    let worker = mock!(f, "claude"; r#"cat "$HOME/frames""#, r#"type "%HOME%\frames""#);
    let frames = f.0.join("home/frames");
    let future = now() + 600;
    let secret = "value\"with-quote";
    let event = json!({"type":"rate_limit_event","rate_limit_info":{"rateLimitType":"five_hour","status":"allowed","utilization":0.25,"resetsAt":future}});
    let result = json!({"type":"result","result":format!("verified {secret}")});
    let run = || {
        f.command()
            .env("ANTHROPIC_API_KEY", secret)
            .words("run --engine review --mode readonly --workdir . --prompt review")
            .exec()
    };
    for args in [
        "['--output-format','stream-json']",
        "['--output-format=stream-json']",
    ] {
        f.worker_config(format!(
            "[engines.review]\ncommand={worker:?}\nargs={args}\n"
        ));
        write_file(&frames, format!("{event}\n{result}\n"));
        let text = stdout(&run(), 0);
        assert_text!(text; "verified [REDACTED]", !"with-quote", !"rate_limit_event");
        assert_eq!(status(&f)["anthropic"]["fiveHourRemaining"], 75.0);
    }
    let rejected = json!({"type":"assistant","error":"rate_limit","apiErrorParams":{"quotaLimits":{"status":"rejected","resetsAt":future}},"message":{"content":[{"type":"text","text":"busy"}]}});
    write_file(&frames, rejected.to_string());
    assert!(stdout(&run(), 0).contains("busy"));
    assert_eq!(status(&f)["anthropic"]["cooldownUntil"], future);
    write_file(frames, "plain worker output");
    assert!(stdout(&run(), 0).contains("plain worker output"));
}

#[test]
fn configured_fallback_precedes_tier_queue_and_cycles_resume_at_unseen_engines() {
    let f = Sandbox::new();
    let first = f.mock("first", "echo capacity");
    let preferred = mock!(f, "preferred"; "echo limited; exit 9", "echo limited\r\nexit /b 9");
    let other = f.mock("other", "echo complete");
    engines!(f;
        "first" => r#"command={first:?}, tier="lite", priority=-3, fallback_on_exit0_pattern="capacity", fallback_engine="alias""#,
        "other" => r#"command={other:?}, tier="lite""#,
        "preferred" => r#"command={preferred:?}, tier="lite", priority=5, aliases=["alias"], limit_pattern="limited", fallback_engine="first""#,
    );
    let result = stdout(&run_tier(&f, "lite"), 0);
    let switches = result
        .lines()
        .filter(|line| line.starts_with("[ORCH-FALLBACK]"))
        .collect::<Vec<_>>();
    assert_eq!(
        switches,
        [
            "[ORCH-FALLBACK] first -> preferred",
            "[ORCH-FALLBACK] preferred -> other"
        ]
    );
    let pools = status(&f);
    assert_eq!(pools["first"]["inCooldown"], true);
    assert_eq!(pools["preferred"]["inCooldown"], true);
    assert_eq!(pools["other"]["inCooldown"], false);
}

#[test]
fn custom_limit_expression_takes_priority_over_default_heuristics() {
    let f = Sandbox::new();
    let worker = mock!(f, "limited"; "echo quota; exit 18", "echo quota\r\nexit /b 18");
    engines!(f;
        "worker" => r#"command={worker:?}, tier="deep", limit_pattern="exhausted""#,
    );
    assert!(route_log(&run_tier(&f, "deep"), 18).contains("engine=worker"));
    assert_eq!(status(&f)["worker"]["inCooldown"], false);
}

#[test]
fn surplus_routes_within_tier_and_limit_skips_cross_tier_fallbacks() {
    let f = Sandbox::new();
    let first = mock!(f, "short"; "echo overloaded; exit 23", "echo overloaded\r\nexit /b 23");
    let second = f.mock("weekly", "echo done");
    let other = mock(&f, "other", "exit 89", "exit /b 89");
    engines!(f;
        "short" => r#"command={first:?}, tier="fast", provider_pool="openai", fallback_engine="larger""#,
        "weekly" => r#"command={second:?}, tier="fast", provider_pool="agy-gemini""#,
        "larger" => r#"command={other:?}, tier="deep", priority=-90"#,
        "smaller" => r#"command={other:?}, tier="lite", priority=-90"#,
    );
    let time = now();
    let sessions = f.dir("codex/sessions");
    let limits = json!({"rate_limits":{
        "primary":{"used_percent":40,"window_minutes":300,"resets_at":time+2700},
        "secondary":{"used_percent":10,"window_minutes":10080,"resets_at":time+483840}
    }});
    write_file(sessions.join("rollout-pace.jsonl"), limits.to_string());
    f.dir("state");
    files!(f.0.join("state/quota.json") => json!({"pools":{"agy-gemini":{
            "remainingPercent":74,"weeklyRemaining":74,"weeklyResetsAt":time+483840
        }}})
        .to_string());
    let pools = status(&f);
    let pool = &pools["openai"];
    fields!(pool; "fiveHourResetsAt" => time + 2700, "weeklyResetsAt" => time + 483840);
    fields!(pool["pace"]; "window" => "5h", "status" => "surplus", "routingAdjustment" => 15.0);
    assert_eq!(pools["agy-gemini"]["pace"]["status"], "balanced");
    assert!(f
        .text(0, "quota status")
        .contains("페이스 잉여(0.47x, 여유 +"));
    let run = run_tier(&f, "fast");
    assert_eq!(
        route_log(&run, 0),
        "[ORCH-ROUTE] tier=fast engine=short pool=openai remaining=60% pace=surplus(+15.0)"
    );
    assert!(
        stderr(&run).contains("[ORCH-FALLBACK-SKIP] short -> larger (tier mismatch: fast != deep)")
    );
    assert!(stdout(&run, 0).contains("[ORCH-FALLBACK] short -> weekly"));
}

#[test]
fn empty_tier_and_configured_fallback_never_switch_to_assigned_tiers() {
    let f = Sandbox::new();
    mock(&f, "codex", "exit 89", "exit /b 89");
    mock!(f, "claude"; "echo overloaded; exit 23", "echo overloaded\r\nexit /b 23");
    f.mock("agy", "echo neutral");
    f.config(
        r#"
policy.sandbox_mode = "off"
engines.codex = { tier="lite" }
engines.claude = { tier="deep", fallback_engine="codex" }
"#,
    );
    assert!(route_log(&run_tier(&f, "fast"), 0).contains("engine=agy"));
    let run = run_tier(&f, "deep");
    assert!(route_log(&run, 23).contains("engine=claude"));
    assert!(!stdout(&run, 23).contains("ORCH-FALLBACK"));
}
fn assert_only_usage_persisted(path: &Path, first: &Value) {
    let saved = read(path);
    for field in [
        "excluded",
        "email",
        "organization",
        "home",
        "accounts",
        "usageMetadata",
        "planType",
    ] {
        assert!(!saved.contains(field));
        assert!(!first.to_string().contains(field));
    }
}

#[test]
fn orca_quota_caches_both_pools_and_persists_only_usage() {
    let f = Sandbox::new();
    let time = now();
    let response = json!({"ok":true,"result":{
        "accounts":[{"email":"excluded-address","home":"excluded-path"}],
        "rateLimits":{"claude":{
            "status":"ok","updatedAt":time*1000,"organizationName":"excluded-name",
            "organizationUuid":"excluded-id","usageMetadata":{"planType":"excluded-plan"},
            "session":{"usedPercent":25,"windowMinutes":300,"resetsAt":(time+9000)*1000},
            "weekly":{"usedPercent":10,"windowMinutes":10080,"resetsAt":time+302400},
            "fableSession":{"usedPercent":100,"resetsAt":time+900}
        }}
    }});
    f.write("response.json", response.to_string());
    let binary = orca_mock(&f, "orca-quota");
    let run = |args: &[&str]| f.orca(&binary).arg("quota").args(args).exec();
    let calls = f.repo().join("orca-calls");
    let count = || read(&calls).lines().count();
    parsed(&run(&["status", "--no-orca", "--refresh", "--json"]), 0);
    f.command()
        .env("ORCA_CLI_COMMAND", &binary)
        .words("quota --refresh --json")
        .json(0);
    assert!(!calls.exists());
    let first = parsed(&run(&["--json"]), 0);
    let regular = &first["anthropic"];
    fields!(regular; "source" => "orca-claude", "remainingPercent" => 75.0,
        "fiveHourResetsAt" => time + 9000);
    fields!(regular["pace"]; "window" => "5h", "burnRate" => 0.5, "status" => "surplus");
    fields!(first["anthropic-mythos"]; "pool" => "anthropic-mythos", "inCooldown" => true);
    let path = f.0.join("state/quota.json");
    assert_only_usage_persisted(&path, &first);
    let mut cached = quota_store(&f);
    for pool in ["anthropic", "anthropic-mythos"] {
        cached["pools"][pool]["updatedAt"] = json!(now() - 280);
    }
    write_file(&path, cached.to_string());
    let human = stdout(&run(&[]), 0);
    assert_text!(human; "Fable/Mythos", !"anthropic-mythos");
    assert_eq!(count(), 1);
    parsed(&run(&["--refresh", "--json"]), 0);
    assert_eq!(count(), 2);
    for (name, field, expired) in [
        ("anthropic", "updatedAt", now() - 300),
        ("anthropic-mythos", "updatedAt", now() - 300),
        ("anthropic-mythos", "resetsAt", now()),
        ("anthropic-mythos", "cooldownUntil", now()),
    ] {
        let mut store = quota_store(&f);
        store["pools"][name][field] = json!(expired);
        write_file(&path, store.to_string());
        parsed(&run(&["--json"]), 0);
    }
    assert_eq!(count(), 6);
    set(&f, "anthropic-mythos", "30");
    fields!(parsed(&run(&["--json"]), 0)["anthropic-mythos"]; "source" => "manual");
    f.text(0, "quota clear anthropic-mythos");
    assert!(parsed(&run(&["--json"]), 0)
        .get("anthropic-mythos")
        .is_none());
    assert_eq!(count(), 6);
}

#[test]
fn orca_and_agy_merge_without_replacing_concurrent_pool_edits() {
    let f = Sandbox::new();
    mock_agy(&f);
    let usage = json!({"command":{"data":{"groups":[
        {"name":"Gemini","buckets":[{"remaining_fraction":0.8}]}
    ]}}});
    write_file(f.0.join("home/usage"), usage.to_string());
    let response = json!({"result":{"rateLimits":{"claude":{
        "status":"ok","session":{"usedPercent":50},"fableWeekly":{"usedPercent":15}
    }}}});
    let binary = mock!(f, "orca-merge";
        &format!("cp edit.json ../state/quota.json\necho '{response}'"),
        &format!("copy /y edit.json ..\\state\\quota.json >nul\r\necho {response}"));
    set(&f, "anthropic", "29");
    f.write("edit.json", quota_store(&f).to_string());
    f.text(0, "quota clear anthropic");
    with_mocks(&f)
        .env_remove("CHAIN_HOME_DISABLE_ORCA_PROBE")
        .env_remove("CHAIN_HOME_DISABLE_AGY_PROBE")
        .env("ORCA_CLI_COMMAND", binary)
        .args(["quota", "--json"])
        .json(0);
    let saved = &quota_store(&f)["pools"];
    assert_eq!(saved["agy-gemini"]["source"], "agy-usage");
    fields!(saved["anthropic"]; "source" => "manual", "remainingPercent" => 29.0);
    assert_eq!(saved["anthropic-mythos"]["source"], "orca-claude");
}

#[test]
fn engines_label_preserves_configured_provider_pool_in_json() {
    let f = Sandbox::new();
    f.config("[engines.example]\ncommand='example'\nprovider_pool='anthropic-mythos'\n");
    let text = f.text(0, "engines");
    assert_text!(text; "Fable/Mythos", !"anthropic-mythos");
    let rows = f.json(0, "engines --json");
    assert!(array(&rows)
        .iter()
        .any(|r| r["name"] == "example" && r["provider_pool"] == "anthropic-mythos"));
}

#[test]
fn failed_probes_are_cached_and_refresh_retries_both() {
    let f = Sandbox::new();
    mock_agy(&f);
    let binary = mock!(f, "orca-backoff"; "echo call >> orca-calls\ncat response.json",
        "echo call >> orca-calls\r\ntype response.json");
    let run = |refresh| {
        let mut cmd = with_mocks(&f);
        cmd.env_remove("CHAIN_HOME_DISABLE_AGY_PROBE")
            .env_remove("CHAIN_HOME_DISABLE_ORCA_PROBE")
            .env("ORCA_CLI_COMMAND", &binary)
            .args(["quota", "--json"]);
        if refresh {
            cmd.arg("--refresh");
        }
        cmd.json(0)
    };
    let usage = f.0.join("home/usage");
    let response = f.repo().join("response.json");
    write_file(&usage, "invalid input");
    write_file(&response, "invalid response");
    let start = now();
    run(false);
    let saved = quota_store(&f);
    for key in ["agy-usage", "orca-claude"] {
        assert!(
            (start + 45..=now() + 45).contains(&saved["probeBackoffUntil"][key].as_i64().unwrap())
        );
    }
    write_file(usage, json!({"command":{"data":{"groups":[{"name":"Gemini","buckets":[{"remaining_fraction":0.8}]}]}}}).to_string());
    files!(response => json!({"result":{"rateLimits":{"claude":{"status":"ok","session":{"usedPercent":25}}}}})
            .to_string());
    for (refresh, expected) in [(false, 1), (true, 2)] {
        run(refresh);
        for path in [f.0.join("home/calls"), f.repo().join("orca-calls")] {
            assert_eq!(read(path).lines().count(), expected);
        }
    }
    let saved = quota_store(&f);
    assert!(saved.get("probeBackoffUntil").is_none());
    assert_eq!(saved["pools"]["agy-gemini"]["source"], "agy-usage");
    assert_eq!(saved["pools"]["anthropic"]["source"], "orca-claude");
}

#[test]
fn quota_json_recovers_partial_mythos_stream_on_fresh_anthropic_without_refresh() {
    let f = Sandbox::new();
    let time = now();
    let response = json!({"ok":true,"result":{"rateLimits":{"claude":{
        "status":"ok","updatedAt":(time - 20) * 1000,
        "session":{"usedPercent":20,"windowMinutes":300,"resetsAt":time + 9_000},
        "fableWeekly":{"usedPercent":39,"windowMinutes":10080,"resetsAt":time + 302_400}
    }}}});
    f.write("response.json", response.to_string());
    let binary = orca_mock(&f, "orca-recover");
    f.dir("state");
    files!(f.0.join("state/quota.json") => json!({"pools":{
            "anthropic":{
                "source":"orca-claude",
                "updatedAt":time - 60,
                "remainingPercent":80.0,
                "fiveHourRemaining":80.0,
                "fiveHourResetsAt":time + 9_000,
                "fiveHourWindowSec":18_000,
                "resetsAt":time + 9_000
            },
            "anthropic-mythos":{
                "source":"claude-stream",
                "updatedAt":time - 10,
                "remainingPercent":null,
                "resetsAt":time + 302_400
            }
        }})
        .to_string());
    let run = || f.orca(&binary).args(["quota", "--json"]).json(0);
    let recovered = run();
    fields!(recovered["anthropic-mythos"]; "source" => "orca-claude",
        "remainingPercent" => 61.0, "weeklyRemaining" => 61.0);
    let calls = f.repo().join("orca-calls");
    assert_eq!(read(&calls).lines().count(), 1);
    let cached = run();
    assert_eq!(cached["anthropic-mythos"]["remainingPercent"], 61.0);
    assert_eq!(read(&calls).lines().count(), 1);
}
