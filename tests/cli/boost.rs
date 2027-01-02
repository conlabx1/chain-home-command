use super::*;
fn fixture() -> std::io::Result<Sandbox> {
    let f = Sandbox::new();
    let worker = f.mock("local-worker", "echo ready");
    fs::write(
        f.0.join("settings/config.toml"),
        format!(
            r#"
policy.sandbox_mode = "off"
engines.normal = {{ command={worker:?}, tier="fast", provider_pool="openai" }}
engines.claude = {{ command={worker:?}, tier="fast", provider_pool="anthropic", aliases=["claude-fast"], priority=100 }}
engines.agy-helium = {{ command={worker:?}, tier="deep", provider_pool="agy-gemini", aliases=["agy-fast"] }}"#
        ),
    )?;
    Ok(f)
}
fn boosts(f: &Sandbox, args: &[&str]) -> Value {
    let mut command = vec!["quota", "boost", "--json"];
    command.extend_from_slice(args);
    parsed(&f.run(&command), 0)["boosts"].clone()
}

#[test]
fn boost_cli_aliases_expiration_presets_and_clears() -> std::io::Result<()> {
    let f = fixture()?;
    assert_eq!(boosts(&f, &[]), json!([]));
    let list = boosts(&f, &["CLAUDE-FAST", "--until", "2H", "--note", " slot "]);
    let first = &list[0];
    fields!(first; "scope" => "engine", "target" => "claude", "pool" => "anthropic",
        "note" => "slot", "scoreBonus" => 80.0, "maxSlots" => 8);
    assert_eq!(
        first["expiresAt"].as_i64().expect("end") - first["createdAt"].as_i64().expect("start"),
        7200
    );
    assert_eq!(boosts(&f, &[]), list);
    assert!(f.text(0, "quota boost").contains("claude"));
    assert!(f.text(0, "quota status").contains("부스트"));
    let list = boosts(&f, &["agy-fast", "--score", "9.5"]);
    assert_eq!(list[0]["target"], "agy-helium");
    assert!(list[0].get("maxSlots").is_none());
    let list = boosts(&f, &["--clear", "CLAUDE-fast", "--scope", "engine"]);
    assert_eq!(list.as_array().expect("list").len(), 1);
    let list = boosts(&f, &["OPENAI", "--scope", "pool", "--max-slots", "7"]);
    fields!(list[0]; "target" => "openai", "scoreBonus" => 0.0);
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
    fields!(expected[0]; "scoreBonus" => 37.0, "note" => "custom");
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
    let missing = f.exec("quota boost --until 1h");
    assert!(!missing.status.success());
    assert!(stderr(&missing).contains("--until requires a target or --extend"));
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
    let plan = || f.json(0, "allocate --tier fast --json");
    assert_eq!(plan()["allocatedCount"], 4);
    boosts(&f, &["claude-fast", "--until", "30m"]);
    let expanded = plan();
    fields!(expanded; "allocatedCount" => 12, "maxTotalConcurrent" => 15);
    assert_eq!(expanded["assignments"][0]["engine"], "claude");
    let status = f.json(0, "quota status --json");
    assert_eq!(status["anthropic"]["remainingPercent"], 24.0);
    assert_eq!(fs::read(&file)?, original);
    let log = f.error(
        0,
        "run --tier fast --mode readonly --workdir . --prompt test",
    );
    assert_text!(log; "[ORCH-ROUTE] tier=fast engine=claude pool=anthropic remaining=24%");
    contains(&log, " boost=+80");
    boosts(&f, &["--clear", "claude-fast"]);
    assert_eq!(fs::read(file)?, original);
    Ok(())
}

#[test]
fn stale_pool_ignores_active_boost_in_allocate_and_routing() -> std::io::Result<()> {
    let f = fixture()?;
    let stale_time = chain_home_command::testing::now() - 3600;
    fs::create_dir_all(f.0.join("state"))?;
    let pools = json!({
        "openai":{"source":"manual","updatedAt":stale_time+3500,
            "remainingPercent":70.0,"resetsAt":stale_time+90_000},
        "anthropic":{"source":"orca-claude","updatedAt":stale_time,"remainingPercent":80.0}
    });
    fs::write(
        f.0.join("state/quota.json"),
        json!({"pools":pools}).to_string(),
    )?;
    boosts(&f, &["claude-fast", "--until", "30m"]);
    let plan = f.json(0, "allocate --tier fast --json");
    let anth = pool_named(&plan, "anthropic");
    fields!(anth; "stale" => true, "maxSlots" => 1);
    assert!(array(&plan["assignments"])
        .iter()
        .all(|a| a["engine"] == "normal"));
    let log = f.worker("--tier fast", "readonly", "test stale").errors(0);
    let expected = "[ORCH-ROUTE] tier=fast engine=normal pool=openai";
    assert!(log.contains(expected), "{log}");
    Ok(())
}
