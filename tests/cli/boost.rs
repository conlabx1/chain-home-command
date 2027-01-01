use super::*;

fn fixture() -> std::io::Result<Sandbox> {
    let f = Sandbox::new();
    let worker = mock(&f, "local-worker", "echo ready", "echo ready");
    fs::write(
        f.0.join("settings/config.toml"),
        format!(
            r#"
[engines.normal]
command={worker:?}
tier="fast"
provider_pool="openai"
[engines.claude]
command={worker:?}
tier="fast"
provider_pool="anthropic"
aliases=["claude-fast"]
priority=100
[engines.agy-helium]
command={worker:?}
tier="deep"
provider_pool="agy-gemini"
aliases=["agy-fast"]
[policy]
sandbox_mode = "off"
"#
        ),
    )?;
    Ok(f)
}

fn boosts(f: &Sandbox, args: &[&str]) -> Value {
    let mut command = vec!["quota", "boost", "--json"];
    command.extend_from_slice(args);
    json_output(f.run(&command))["boosts"].clone()
}

#[test]
fn boost_cli_aliases_expiration_presets_and_clears() -> std::io::Result<()> {
    let f = fixture()?;
    assert_eq!(boosts(&f, &[]), json!([]));
    let list = boosts(&f, &["CLAUDE-FAST", "--until", "2H", "--note", " slot "]);
    let first = &list[0];
    assert_eq!(first["scope"], "engine");
    assert_eq!(first["target"], "claude");
    assert_eq!(first["pool"], "anthropic");
    assert_eq!(first["note"], "slot");
    assert_eq!(first["scoreBonus"], 80.0);
    assert_eq!(first["maxSlots"], 8);
    assert_eq!(
        first["expiresAt"].as_i64().expect("end") - first["createdAt"].as_i64().expect("start"),
        7200
    );
    assert_eq!(boosts(&f, &[]), list);
    assert!(stdout(&f.run(&["quota", "boost"]), 0).contains("claude"));
    assert!(stdout(&f.run(&["quota", "status"]), 0).contains("부스트"));
    let list = boosts(&f, &["agy-fast", "--score", "9.5"]);
    assert_eq!(list[0]["target"], "agy-helium");
    assert!(list[0].get("maxSlots").is_none());
    let list = boosts(&f, &["--clear", "CLAUDE-fast", "--scope", "engine"]);
    assert_eq!(list.as_array().expect("list").len(), 1);
    let list = boosts(&f, &["OPENAI", "--scope", "pool", "--max-slots", "7"]);
    assert_eq!(list[0]["target"], "openai");
    assert_eq!(list[0]["scoreBonus"], 0.0);
    assert_eq!(boosts(&f, &["--clear-all"]), json!([]));
    assert!(!f.0.join("state/quota.json").exists());
    for args in [
        ["nonexistent", "--json"],
        ["--clear", "../bad"],
        ["--clear-all", "openai"],
    ] {
        assert!(!f
            .run(&["quota", "boost", args[0], args[1]])
            .status
            .success());
    }
    Ok(())
}

#[test]
fn boost_cli_extends_an_alias_and_all_without_replacing_settings() -> std::io::Result<()> {
    let f = fixture()?;
    let mut expected = boosts(&f, &["claude-fast", "--score", "37", "--note", "custom"]);
    assert_eq!(expected[0]["scoreBonus"], 37.0);
    assert_eq!(expected[0]["note"], "custom");
    expected[0]["expiresAt"] = json!(expected[0]["expiresAt"].as_i64().unwrap() + 3600);
    assert_eq!(
        boosts(&f, &["claude-fast", "--extend", "--until", "1h"]),
        expected
    );

    let mut both = boosts(&f, &["openai", "--scope", "pool"]);
    assert_eq!(both[1], expected[0]);
    for boost in both.as_array_mut().unwrap() {
        boost["expiresAt"] = json!(boost["expiresAt"].as_i64().unwrap() + 1800);
    }
    assert_eq!(boosts(&f, &["--extend", "--until", "30m"]), both);
    both[1]["expiresAt"] = json!(both[1]["expiresAt"].as_i64().unwrap() + 14400);
    assert_eq!(boosts(&f, &["--extend", "--scope", "engine"]), both);

    let missing = f.run(&["quota", "boost", "--until", "1h"]);
    assert!(!missing.status.success());
    assert!(
        String::from_utf8_lossy(&missing.stderr).contains("--until requires a target or --extend")
    );
    for args in [
        vec!["--extend", "--score", "10"],
        vec!["claude-fast", "--extend", "--score", "10"],
        vec!["openai", "--extend", "--max-slots", "7"],
        vec!["openai", "--extend", "--note", "other"],
        vec!["--extend", "--clear", "openai"],
        vec!["--extend", "--clear-all"],
    ] {
        assert!(
            !f.command()
                .args(["quota", "boost"])
                .args(&args)
                .output()?
                .status
                .success(),
            "{args:?}"
        );
    }
    assert_eq!(boosts(&f, &[]), both);
    Ok(())
}

#[test]
fn boost_routes_to_mock_expands_slots_and_never_rewrites_quota() -> std::io::Result<()> {
    let f = fixture()?;
    for (pool, pct) in [("openai", "83"), ("anthropic", "24")] {
        stdout(&f.run(&["quota", "set", pool, pct]), 0);
    }
    let file = f.0.join("state/quota.json");
    let original = fs::read(&file)?;
    let plan = || json_output(f.run(&["allocate", "--tier", "fast", "--json"]));
    assert_eq!(plan()["allocatedCount"], 4);
    boosts(&f, &["claude-fast", "--until", "30m"]);
    let expanded = plan();
    assert_eq!(expanded["allocatedCount"], 12);
    assert_eq!(expanded["maxTotalConcurrent"], 15);
    assert_eq!(expanded["assignments"][0]["engine"], "claude");
    let status = json_output(f.run(&["quota", "status", "--json"]));
    assert_eq!(status["anthropic"]["remainingPercent"], 24.0);
    assert_eq!(fs::read(&file)?, original);
    let run = f.run(&[
        "run",
        "--tier",
        "fast",
        "--mode",
        "readonly",
        "--workdir",
        ".",
        "--prompt",
        "test",
    ]);
    stdout(&run, 0);
    let log = String::from_utf8_lossy(&run.stderr);
    assert!(
        log.contains("[ORCH-ROUTE] tier=fast engine=claude pool=anthropic remaining=24%"),
        "{log}"
    );
    assert!(log.contains(" boost=+80"), "{log}");
    boosts(&f, &["--clear", "claude-fast"]);
    assert_eq!(fs::read(file)?, original);
    Ok(())
}

#[test]
fn stale_pool_ignores_active_boost_in_allocate_and_routing() -> std::io::Result<()> {
    let f = fixture()?;
    let stale_time = chain_home_command::ledger::now() - 3600;
    fs::create_dir_all(f.0.join("state"))?;
    fs::write(
        f.0.join("state/quota.json"),
        json!({
            "pools": {
                "openai": {
                    "source": "manual",
                    "updatedAt": stale_time + 3500,
                    "remainingPercent": 70.0,
                    "resetsAt": stale_time + 90_000
                },
                "anthropic": {
                    "source": "orca-claude",
                    "updatedAt": stale_time,
                    "remainingPercent": 80.0
                }
            }
        })
        .to_string(),
    )?;
    boosts(&f, &["claude-fast", "--until", "30m"]);
    let plan = json_output(f.run(&["allocate", "--tier", "fast", "--json"]));
    let anth = plan["pools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["pool"] == "anthropic")
        .unwrap();
    assert_eq!(anth["stale"], true);
    assert_eq!(anth["maxSlots"], 1);
    assert!(plan["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .all(|a| a["engine"] == "normal"));
    let run = f.run(&[
        "run",
        "--tier",
        "fast",
        "--mode",
        "readonly",
        "--workdir",
        ".",
        "--prompt",
        "test stale",
    ]);
    stdout(&run, 0);
    let log = String::from_utf8_lossy(&run.stderr);
    let expected = "[ORCH-ROUTE] tier=fast engine=normal pool=openai";
    assert!(log.contains(expected), "{log}");
    Ok(())
}
