use super::*;
use chain_home_command::{ledger::now, quota::AGY_CACHE_TTL_SEC};
use std::time::Instant;

fn with_mocks(f: &Sandbox) -> Command {
    f.prepend_path(env!("CARGO_BIN_EXE_chain-home"), &f.0.join("bin"))
}

fn status(f: &Sandbox) -> Value {
    json_output(f.run(&["quota", "status", "--json"]))
}

fn quota_store(f: &Sandbox) -> Value {
    serde_json::from_slice(&fs::read(f.0.join("state/quota.json")).unwrap()).unwrap()
}

fn set(f: &Sandbox, pool: &str, remaining: &str) {
    stdout(
        &f.run(&[
            "quota",
            "set",
            pool,
            remaining,
            "--until",
            "2099-01-01T00:00:00Z",
            "--note",
            "reserved",
        ]),
        0,
    );
}

fn run_tier(f: &Sandbox, tier: &str) -> Output {
    run_worker(f, &["--tier", tier])
}

fn route_log(output: &Output, code: i32) -> String {
    stdout(output, code);
    String::from_utf8_lossy(&output.stderr)
        .lines()
        .find(|line| line.starts_with("[ORCH-ROUTE]"))
        .expect("missing tier selection")
        .to_owned()
}

fn run_worker(f: &Sandbox, args: &[&str]) -> Output {
    with_mocks(f)
        .arg("run")
        .args(args)
        .args(["--mode", "readonly", "--workdir", ".", "--prompt", "review"])
        .output()
        .unwrap()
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
    fs::write(sessions.join("rollout-id.jsonl"), snapshot.to_string()).unwrap();
    fs::write(projects.join("id.jsonl"), rejection.to_string()).unwrap();
    assert!(stdout(&f.run(&["quota"]), 0).contains("79%"));
    assert_eq!(status(&f)["anthropic"]["cooldownUntil"], future);
    assert!(!f.0.join("state/quota.json").exists());
    set(&f, "openai", "73");
    set(&f, "anthropic", "0");
    let saved = status(&f);
    assert_eq!(saved["openai"]["source"], "manual");
    assert_eq!(saved["openai"]["note"], "reserved");
    assert_eq!(saved["openai"]["usedPercent"], 27.0);
    assert_eq!(saved["anthropic"]["inCooldown"], true);
    assert_eq!(saved["anthropic"]["resetsAt"], 4070908800_i64);
    for args in [
        vec!["quota", "set", "a", "101"],
        vec!["quota", "set", "a", "NaN"],
        vec!["quota", "set", "a", "5", "--until", "invalid"],
        vec!["quota", "clear"],
        vec!["quota", "clear", "openai", "--all"],
    ] {
        stdout(&f.run(&args), 2);
    }
    stdout(&f.run(&["quota", "clear", "openai"]), 0);
    let current = status(&f);
    assert_eq!(current["openai"]["source"], "codex-session");
    assert_eq!(current["openai"]["remainingPercent"], 79.0);
    assert_eq!(current["anthropic"]["source"], "manual");
    let past = f.run(&["quota", "set", "anthropic", "12", "--until", "1"]);
    stdout(&past, 2);
    let past_err = String::from_utf8_lossy(&past.stderr);
    assert!(past_err.contains("--until must be in the future"));
    assert_eq!(status(&f)["anthropic"]["source"], "manual");
    stdout(&f.run(&["quota", "clear", "anthropic"]), 0);
    assert_eq!(status(&f)["anthropic"]["source"], "claude-session");
    stdout(&f.run(&["quota", "clear", "--all"]), 0);
    assert_eq!(quota_store(&f), json!({"pools":{}}));
}

fn probe(f: &Sandbox, refresh: bool) -> Value {
    let mut cmd = with_mocks(f);
    cmd.env_remove("CHAIN_HOME_DISABLE_AGY_PROBE")
        .args(["quota", "status", "--json"]);
    if refresh {
        cmd.arg("--refresh");
    }
    json_output(cmd.output().unwrap())
}

fn mock_agy(f: &Sandbox) {
    mock(
        f,
        "agy",
        r#"test "$1" = usage
test "$2" = --json
echo call >> "$HOME/calls"
cat "$HOME/usage""#,
        r#"if not "%~1"=="usage" exit /b 1
if not "%~2"=="--json" exit /b 1
echo call >> "%HOME%\calls"
type "%HOME%\usage""#,
    );
}

#[test]
fn agy_manual_quota_survives_probes_until_cleared() {
    let f = Sandbox::new();
    mock_agy(&f);
    let usage = json!({"command":{"data":{"groups":[
        {"name":"Gemini","buckets":[{"remaining_fraction":0.8}]}
    ]}}});
    fs::write(f.0.join("home/usage"), usage.to_string()).unwrap();
    let before_set = now();
    stdout(&f.run(&["quota", "set", "agy-gemini", "35"]), 0);
    let manual = &quota_store(&f)["pools"]["agy-gemini"];
    assert!(manual["resetsAt"].as_i64().unwrap() >= before_set + 86_400);
    for args in [&["quota"][..], &["quota", "--refresh"]] {
        let out = with_mocks(&f)
            .env_remove("CHAIN_HOME_DISABLE_AGY_PROBE")
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        let pool = &json_output(out)["agy-gemini"];
        assert_eq!(pool["source"], "manual");
        assert_eq!(pool["remainingPercent"], 35.0);
        assert_eq!(&quota_store(&f)["pools"]["agy-gemini"], manual);
    }
    let calls = fs::read_to_string(f.0.join("home/calls")).unwrap();
    assert_eq!(calls.lines().count(), 2);
    stdout(&f.run(&["quota", "clear", "agy-gemini"]), 0);
    assert!(quota_store(&f)["pools"].get("agy-gemini").is_none());
    let pool = &probe(&f, false)["agy-gemini"];
    assert_eq!(pool["source"], "agy-usage");
    assert_eq!(pool["remainingPercent"], 80.0);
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
    fs::write(f.0.join("home/usage"), usage.to_string()).unwrap();
    let calls = f.0.join("home/calls");
    let count = || fs::read_to_string(&calls).unwrap().lines().count();
    json_output(
        with_mocks(&f)
            .args(["quota", "--json", "--refresh"])
            .output()
            .unwrap(),
    );
    assert!(!calls.exists());
    let first = probe(&f, false);
    let gemini = &first["agy-gemini"];
    assert_eq!(gemini["source"], "agy-usage");
    assert_eq!(gemini["remainingPercent"], 60.0);
    assert_eq!(gemini["fiveHourRemaining"], 75.0);
    assert_eq!(gemini["fiveHourResetsAt"], 4039372800_i64);
    assert_eq!(gemini["weeklyResetsAt"], 4070908800_i64);
    assert_eq!(gemini["pace"]["status"], "unknown");
    assert_eq!(gemini["pace"]["routingAdjustment"], 0.0);
    assert_eq!(gemini["resetsAt"], 4070908800_i64);
    assert_eq!(gemini["inCooldown"], false);
    assert_eq!(first["agy-3p"]["inCooldown"], true);
    assert_eq!(first["agy-3p"]["weeklyRemaining"], 100.0);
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
        let mut store: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        store["pools"]["agy-3p"][field] = json!(expired);
        fs::write(&path, store.to_string()).unwrap();
        assert_eq!(probe(&f, false)["agy-3p"]["inCooldown"], true);
    }
    assert_eq!(count(), 5);
    set(&f, "agy-gemini", "30");
    let manual = probe(&f, true);
    assert_eq!(manual["agy-gemini"]["remainingPercent"], 30.0);
    assert_eq!(manual["agy-gemini"]["source"], "manual");
    fs::write(f.0.join("home/usage"), "invalid").unwrap();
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
    mock(
        &f,
        "agy",
        "exec sleep 30",
        "powershell.exe -NoProfile -Command Start-Sleep -Seconds 30",
    );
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
    fs::write(
        f.0.join("settings/config.toml"),
        "[policy]\nsandbox_mode = \"off\"\n",
    )
    .unwrap();
    mock(&f, "codex", "echo fast-worker", "echo fast-worker");
    let run = |engine| run_worker(&f, &["--engine", engine, "--tier", "fast"]);
    let conflict = run("codex");
    stdout(&conflict, 2);
    assert!(String::from_utf8_lossy(&conflict.stderr)
        .contains("cannot combine --tier with an explicit --engine"));
    assert!(route_log(&run("auto"), 0).contains("tier=fast engine=codex"));
}

#[test]
fn tier_routes_by_remaining_and_falls_back_after_an_unconfigured_limit() {
    let f = Sandbox::new();
    let first = mock(
        &f,
        "one",
        "echo 'HTTP/1.1 429' >&2; exit 17",
        "echo HTTP/1.1 429 1>&2\r\nexit /b 17",
    );
    let second = mock(&f, "two", "echo second", "echo second");
    fs::write(
        f.0.join("settings/config.toml"),
        format!(
            r#"
[engines.first]
command={first:?}
tier="fast"
provider_pool="openai"
model="large"
[engines.second]
command={second:?}
tier="fast"
provider_pool="anthropic"
[policy]
sandbox_mode = "off"
"#
        ),
    )
    .unwrap();
    set(&f, "openai", "73");
    set(&f, "anthropic", "60");
    let run = run_tier(&f, "fast");
    let text = stdout(&run, 0);
    assert_eq!(
        route_log(&run, 0),
        "[ORCH-ROUTE] tier=fast engine=first pool=openai remaining=73%"
    );
    assert!(text.contains("[ORCH-FALLBACK] first -> second"));
    assert!(text.contains("second"));
    let pools = status(&f);
    assert_eq!(pools["openai"]["inCooldown"], true);
    assert_eq!(pools["openai"]["source"], "limit-fallback");
    assert_eq!(pools["anthropic"]["runs5h"], 1);
    let rows = json_output(f.run(&["engines", "--json"]));
    let row = rows
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "first")
        .unwrap();
    assert_eq!(row["model"], "large");
    assert_eq!(row["tier"], "fast");
    assert_eq!(row["provider_pool"], "openai");
    assert_eq!(row["remaining_percent"], 73.0);
    assert_eq!(row["in_cooldown"], true);
    let next = run_tier(&f, "fast");
    assert!(route_log(&next, 0).contains("tier=fast engine=second"));
    assert!(!stdout(&next, 0).contains("ORCH-FALLBACK"));
    set(&f, "anthropic", "0");
    let blocked = run_tier(&f, "fast");
    stdout(&blocked, 2);
    let msg = String::from_utf8(blocked.stderr).unwrap();
    assert!(msg.contains("openai") && msg.contains("anthropic") && msg.contains("4070908800"));
    fs::write(f.0.join("state/quota.json"), "invalid").unwrap();
    assert!(json_output(f.run(&["engines", "--json"])).is_array());
    stdout(&f.run(&["quota"]), 2);
}

#[test]
fn empty_tier_uses_auto_and_security_never_falls_back_to_regular_engines() {
    let f = Sandbox::new();
    fs::write(
        f.0.join("settings/config.toml"),
        "[policy]\nsandbox_mode = \"off\"\n",
    )
    .unwrap();
    mock(&f, "codex", "echo auto-worker", "echo auto-worker");
    let missing = run_tier(&f, "security");
    stdout(&missing, 2);
    assert!(String::from_utf8(missing.stderr)
        .unwrap()
        .contains("no security tier engine configured"));
    stdout(&run_tier(&f, "unknown"), 2);
    for tier in ["lite", "fast", "deep"] {
        assert!(route_log(&run_tier(&f, tier), 0)
            .contains("engine=codex pool=openai remaining=unknown"));
    }
    let checker = mock(
        &f,
        "checker",
        "echo overloaded; exit 23",
        "echo overloaded\r\nexit /b 23",
    );
    fs::write(
        f.0.join("settings/config.toml"),
        format!(
            r#"
[engines.secure]
command={checker:?}
tier="security"
fallback_engine="codex"
[engines.unavailable]
command="missing-worker-does-not-exist"
tier="deep"
[policy]
sandbox_mode = "off"
"#
        ),
    )
    .unwrap();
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
    let worker = mock(
        &f,
        "claude",
        "cat \"$HOME/frames\"\nexit 17",
        "type \"%HOME%\\frames\"\r\nexit /b 17",
    );
    fs::write(
        f.0.join("settings/config.toml"),
        format!("[engines.review]\ncommand={worker:?}\nargs=['--output-format','stream-json']\n[policy]\nsandbox_mode = \"off\"\n"),
    )
    .unwrap();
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
        fs::write(f.0.join("home/frames"), frames).unwrap();
        stdout(&run_worker(&f, &["--engine", "review"]), 17);
        let pool = &quota_store(&f)["pools"]["anthropic"];
        assert_eq!(pool["source"], "limit-fallback");
        assert_eq!(pool["cooldownUntil"], expected);
        assert_eq!(pool["resetsAt"], expected);
    }
}

#[test]
fn claude_streams_are_extracted_before_redaction_and_update_cooldown() {
    let f = Sandbox::new();
    let worker = mock(
        &f,
        "claude",
        r#"cat "$HOME/frames""#,
        r#"type "%HOME%\frames""#,
    );
    let frames = f.0.join("home/frames");
    let future = now() + 600;
    let secret = "value\"with-quote";
    let event = json!({"type":"rate_limit_event","rate_limit_info":{"rateLimitType":"five_hour","status":"allowed","utilization":0.25,"resetsAt":future}});
    let result = json!({"type":"result","result":format!("verified {secret}")});
    let run = || {
        f.command()
            .env("ANTHROPIC_API_KEY", secret)
            .args([
                "run",
                "--engine",
                "review",
                "--mode",
                "readonly",
                "--workdir",
                ".",
                "--prompt",
                "review",
            ])
            .output()
            .unwrap()
    };
    for args in [
        "['--output-format','stream-json']",
        "['--output-format=stream-json']",
    ] {
        fs::write(
            f.0.join("settings/config.toml"),
            format!("[engines.review]\ncommand={worker:?}\nargs={args}\n[policy]\nsandbox_mode = \"off\"\n"),
        )
        .unwrap();
        fs::write(&frames, format!("{event}\n{result}\n")).unwrap();
        let text = stdout(&run(), 0);
        assert!(
            text.contains("verified [REDACTED]")
                && !text.contains("with-quote")
                && !text.contains("rate_limit_event")
        );
        assert_eq!(status(&f)["anthropic"]["fiveHourRemaining"], 75.0);
    }
    let rejected = json!({"type":"assistant","error":"rate_limit","apiErrorParams":{"quotaLimits":{"status":"rejected","resetsAt":future}},"message":{"content":[{"type":"text","text":"busy"}]}});
    fs::write(&frames, rejected.to_string()).unwrap();
    assert!(stdout(&run(), 0).contains("busy"));
    assert_eq!(status(&f)["anthropic"]["cooldownUntil"], future);
    fs::write(frames, "plain worker output").unwrap();
    assert!(stdout(&run(), 0).contains("plain worker output"));
}

#[test]
fn configured_fallback_precedes_tier_queue_and_cycles_resume_at_unseen_engines() {
    let f = Sandbox::new();
    let first = mock(&f, "first", "echo capacity", "echo capacity");
    let preferred = mock(
        &f,
        "preferred",
        "echo limited; exit 9",
        "echo limited\r\nexit /b 9",
    );
    let other = mock(&f, "other", "echo complete", "echo complete");
    fs::write(
        f.0.join("settings/config.toml"),
        format!(
            r#"
[engines.first]
command={first:?}
tier="lite"
priority=-3
fallback_on_exit0_pattern="capacity"
fallback_engine="alias"
[engines.other]
command={other:?}
tier="lite"
[engines.preferred]
command={preferred:?}
tier="lite"
priority=5
aliases=["alias"]
limit_pattern="limited"
fallback_engine="first"
[policy]
sandbox_mode = "off"
"#
        ),
    )
    .unwrap();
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
    let worker = mock(
        &f,
        "limited",
        "echo quota; exit 18",
        "echo quota\r\nexit /b 18",
    );
    fs::write(
        f.0.join("settings/config.toml"),
        format!(
            r#"
[engines.worker]
command={worker:?}
tier="deep"
limit_pattern="exhausted"
[policy]
sandbox_mode = "off"
"#
        ),
    )
    .unwrap();
    assert!(route_log(&run_tier(&f, "deep"), 18).contains("engine=worker"));
    assert_eq!(status(&f)["worker"]["inCooldown"], false);
}

#[test]
fn surplus_routes_within_tier_and_limit_skips_cross_tier_fallbacks() {
    let f = Sandbox::new();
    let first = mock(
        &f,
        "short",
        "echo overloaded; exit 23",
        "echo overloaded\r\nexit /b 23",
    );
    let second = mock(&f, "weekly", "echo done", "echo done");
    let other = mock(&f, "other", "exit 89", "exit /b 89");
    fs::write(
        f.0.join("settings/config.toml"),
        format!(
            r#"
[engines.short]
command={first:?}
tier="fast"
provider_pool="openai"
fallback_engine="larger"
[engines.weekly]
command={second:?}
tier="fast"
provider_pool="agy-gemini"
[engines.larger]
command={other:?}
tier="deep"
priority=-90
[engines.smaller]
command={other:?}
tier="lite"
priority=-90
[policy]
sandbox_mode = "off"
"#
        ),
    )
    .unwrap();
    let time = now();
    let sessions = f.0.join("codex/sessions");
    fs::create_dir_all(&sessions).unwrap();
    let limits = json!({"rate_limits":{
        "primary":{"used_percent":40,"window_minutes":300,"resets_at":time+2700},
        "secondary":{"used_percent":10,"window_minutes":10080,"resets_at":time+483840}
    }});
    fs::write(sessions.join("rollout-pace.jsonl"), limits.to_string()).unwrap();
    fs::create_dir_all(f.0.join("state")).unwrap();
    fs::write(
        f.0.join("state/quota.json"),
        json!({"pools":{"agy-gemini":{
            "remainingPercent":74,"weeklyRemaining":74,"weeklyResetsAt":time+483840
        }}})
        .to_string(),
    )
    .unwrap();
    let pools = status(&f);
    let pool = &pools["openai"];
    assert_eq!(pool["fiveHourResetsAt"], time + 2700);
    assert_eq!(pool["weeklyResetsAt"], time + 483840);
    assert_eq!(pool["pace"]["window"], "5h");
    assert_eq!(pool["pace"]["status"], "surplus");
    assert_eq!(pool["pace"]["routingAdjustment"], 15.0);
    assert_eq!(pools["agy-gemini"]["pace"]["status"], "balanced");
    assert!(stdout(&f.run(&["quota", "status"]), 0).contains("페이스 잉여(0.47x, 여유 +"));
    let run = run_tier(&f, "fast");
    assert_eq!(
        route_log(&run, 0),
        "[ORCH-ROUTE] tier=fast engine=short pool=openai remaining=60% pace=surplus(+15.0)"
    );
    assert!(String::from_utf8_lossy(&run.stderr)
        .contains("[ORCH-FALLBACK-SKIP] short -> larger (tier mismatch: fast != deep)"));
    assert!(stdout(&run, 0).contains("[ORCH-FALLBACK] short -> weekly"));
}

#[test]
fn empty_tier_and_configured_fallback_never_switch_to_assigned_tiers() {
    let f = Sandbox::new();
    mock(&f, "codex", "exit 89", "exit /b 89");
    mock(
        &f,
        "claude",
        "echo overloaded; exit 23",
        "echo overloaded\r\nexit /b 23",
    );
    mock(&f, "agy", "echo neutral", "echo neutral");
    fs::write(
        f.0.join("settings/config.toml"),
        r#"
[engines.codex]
tier="lite"
[engines.claude]
tier="deep"
fallback_engine="codex"
[policy]
sandbox_mode = "off"
"#,
    )
    .unwrap();
    assert!(route_log(&run_tier(&f, "fast"), 0).contains("engine=agy"));
    let run = run_tier(&f, "deep");
    assert!(route_log(&run, 23).contains("engine=claude"));
    assert!(!stdout(&run, 23).contains("ORCH-FALLBACK"));
}

fn assert_only_usage_persisted(path: &Path, first: &Value) {
    let saved = fs::read_to_string(path).unwrap();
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
    fs::write(f.repo().join("response.json"), response.to_string()).unwrap();
    let binary = mock(
        &f,
        "orca-quota",
        r#"echo call >> orca-calls
test "$*" = "account list --json"
cat response.json"#,
        r#"echo call >> orca-calls
if not "%~1 %~2 %~3"=="account list --json" exit /b 1
if not "%~4"=="" exit /b 1
type response.json"#,
    );
    let run = |args: &[&str]| {
        f.command()
            .env_remove("CHAIN_HOME_DISABLE_ORCA_PROBE")
            .env("ORCA_CLI_COMMAND", &binary)
            .arg("quota")
            .args(args)
            .output()
            .unwrap()
    };
    let calls = f.repo().join("orca-calls");
    let count = || fs::read_to_string(&calls).unwrap().lines().count();
    json_output(run(&["status", "--no-orca", "--refresh", "--json"]));
    json_output(
        f.command()
            .env("ORCA_CLI_COMMAND", &binary)
            .args(["quota", "--refresh", "--json"])
            .output()
            .unwrap(),
    );
    assert!(!calls.exists());

    let first = json_output(run(&["--json"]));
    let regular = &first["anthropic"];
    assert_eq!(regular["source"], "orca-claude");
    assert_eq!(regular["remainingPercent"], 75.0);
    assert_eq!(regular["fiveHourResetsAt"], time + 9000);
    assert_eq!(regular["pace"]["window"], "5h");
    assert_eq!(regular["pace"]["burnRate"], 0.5);
    assert_eq!(regular["pace"]["status"], "surplus");
    assert_eq!(first["anthropic-mythos"]["pool"], "anthropic-mythos");
    assert_eq!(first["anthropic-mythos"]["inCooldown"], true);
    let path = f.0.join("state/quota.json");
    assert_only_usage_persisted(&path, &first);
    let mut cached = quota_store(&f);
    for pool in ["anthropic", "anthropic-mythos"] {
        cached["pools"][pool]["updatedAt"] = json!(now() - 280);
    }
    fs::write(&path, cached.to_string()).unwrap();
    let human = stdout(&run(&[]), 0);
    assert!(human.contains("Fable/Mythos") && !human.contains("anthropic-mythos"));
    assert_eq!(count(), 1);
    json_output(run(&["--refresh", "--json"]));
    assert_eq!(count(), 2);
    for (name, field, expired) in [
        ("anthropic", "updatedAt", now() - 300),
        ("anthropic-mythos", "updatedAt", now() - 300),
        ("anthropic-mythos", "resetsAt", now()),
        ("anthropic-mythos", "cooldownUntil", now()),
    ] {
        let mut store = quota_store(&f);
        store["pools"][name][field] = json!(expired);
        fs::write(&path, store.to_string()).unwrap();
        json_output(run(&["--json"]));
    }
    assert_eq!(count(), 6);
    set(&f, "anthropic-mythos", "30");
    assert_eq!(
        json_output(run(&["--json"]))["anthropic-mythos"]["source"],
        "manual"
    );
    stdout(&f.run(&["quota", "clear", "anthropic-mythos"]), 0);
    assert!(json_output(run(&["--json"]))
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
    fs::write(f.0.join("home/usage"), usage.to_string()).unwrap();
    let response = json!({"result":{"rateLimits":{"claude":{
        "status":"ok","session":{"usedPercent":50},"fableWeekly":{"usedPercent":15}
    }}}});
    let binary = mock(
        &f,
        "orca-merge",
        &format!("cp edit.json ../state/quota.json\necho '{response}'"),
        &format!("copy /y edit.json ..\\state\\quota.json >nul\r\necho {response}"),
    );
    set(&f, "anthropic", "29");
    fs::write(f.repo().join("edit.json"), quota_store(&f).to_string()).unwrap();
    stdout(&f.run(&["quota", "clear", "anthropic"]), 0);
    json_output(
        with_mocks(&f)
            .env_remove("CHAIN_HOME_DISABLE_ORCA_PROBE")
            .env_remove("CHAIN_HOME_DISABLE_AGY_PROBE")
            .env("ORCA_CLI_COMMAND", binary)
            .args(["quota", "--json"])
            .output()
            .unwrap(),
    );
    let saved = &quota_store(&f)["pools"];
    assert_eq!(saved["agy-gemini"]["source"], "agy-usage");
    assert_eq!(saved["anthropic"]["source"], "manual");
    assert_eq!(saved["anthropic"]["remainingPercent"], 29.0);
    assert_eq!(saved["anthropic-mythos"]["source"], "orca-claude");
}

#[test]
fn engines_label_preserves_configured_provider_pool_in_json() {
    let f = Sandbox::new();
    fs::write(
        f.0.join("settings/config.toml"),
        "[engines.example]\ncommand='example'\nprovider_pool='anthropic-mythos'\n",
    )
    .unwrap();
    let text = stdout(&f.run(&["engines"]), 0);
    assert!(text.contains("Fable/Mythos") && !text.contains("anthropic-mythos"));
    let rows = json_output(f.run(&["engines", "--json"]));
    assert!(rows
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["name"] == "example" && r["provider_pool"] == "anthropic-mythos"));
}

#[test]
fn failed_probes_are_cached_and_refresh_retries_both() {
    let f = Sandbox::new();
    mock_agy(&f);
    let binary = mock(
        &f,
        "orca-backoff",
        "echo call >> orca-calls\ncat response.json",
        "echo call >> orca-calls\r\ntype response.json",
    );
    let run = |refresh| {
        let mut cmd = with_mocks(&f);
        cmd.env_remove("CHAIN_HOME_DISABLE_AGY_PROBE")
            .env_remove("CHAIN_HOME_DISABLE_ORCA_PROBE")
            .env("ORCA_CLI_COMMAND", &binary)
            .args(["quota", "--json"]);
        if refresh {
            cmd.arg("--refresh");
        }
        json_output(cmd.output().unwrap())
    };
    let usage = f.0.join("home/usage");
    let response = f.repo().join("response.json");
    fs::write(&usage, "invalid input").unwrap();
    fs::write(&response, "invalid response").unwrap();
    let start = now();
    run(false);
    let saved = quota_store(&f);
    for key in ["agy-usage", "orca-claude"] {
        assert!(
            (start + 45..=now() + 45).contains(&saved["probeBackoffUntil"][key].as_i64().unwrap())
        );
    }
    fs::write(usage, json!({"command":{"data":{"groups":[{"name":"Gemini","buckets":[{"remaining_fraction":0.8}]}]}}}).to_string()).unwrap();
    fs::write(
        response,
        json!({"result":{"rateLimits":{"claude":{"status":"ok","session":{"usedPercent":25}}}}})
            .to_string(),
    )
    .unwrap();
    for (refresh, expected) in [(false, 1), (true, 2)] {
        run(refresh);
        for path in [f.0.join("home/calls"), f.repo().join("orca-calls")] {
            assert_eq!(fs::read_to_string(path).unwrap().lines().count(), expected);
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
    fs::write(f.repo().join("response.json"), response.to_string()).unwrap();
    let binary = mock(
        &f,
        "orca-recover",
        r#"echo call >> orca-calls
test "$*" = "account list --json"
cat response.json"#,
        r#"echo call >> orca-calls
if not "%~1 %~2 %~3"=="account list --json" exit /b 1
if not "%~4"=="" exit /b 1
type response.json"#,
    );
    fs::create_dir_all(f.0.join("state")).unwrap();
    fs::write(
        f.0.join("state/quota.json"),
        json!({"pools":{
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
        .to_string(),
    )
    .unwrap();
    let run = || {
        json_output(
            f.command()
                .env_remove("CHAIN_HOME_DISABLE_ORCA_PROBE")
                .env("ORCA_CLI_COMMAND", &binary)
                .args(["quota", "--json"])
                .output()
                .unwrap(),
        )
    };
    let recovered = run();
    assert_eq!(recovered["anthropic-mythos"]["source"], "orca-claude");
    assert_eq!(recovered["anthropic-mythos"]["remainingPercent"], 61.0);
    assert_eq!(recovered["anthropic-mythos"]["weeklyRemaining"], 61.0);
    let calls = f.repo().join("orca-calls");
    assert_eq!(fs::read_to_string(&calls).unwrap().lines().count(), 1);
    let cached = run();
    assert_eq!(cached["anthropic-mythos"]["remainingPercent"], 61.0);
    assert_eq!(fs::read_to_string(&calls).unwrap().lines().count(), 1);
}
