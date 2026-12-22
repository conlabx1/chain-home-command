use super::*;
use chain_home_command::ledger::now;

fn fixture() -> Sandbox {
    let f = Sandbox::new();
    let worker = shell_tool(f.0.join("worker"), "echo ready");
    runner::config(
        &f,
        format!(
            r#"
[allocation]
max_concurrent_per_pool = 2
max_total_concurrent = 4
[engines.alpha]
tier = "deep"
provider_pool = "OpenAI"
command = {worker:?}
model = "model-a"
[engines.beta]
tier = "deep"
provider_pool = "anthropic"
command = {worker:?}
model = "model-b"
[engines.extra]
tier = "deep"
provider_pool = "agy-3p"
command = {worker:?}
priority = 100
"#
        ),
    );
    fs::create_dir_all(f.0.join("state")).unwrap();
    let quota = json!({"pools":{
        "openai":{"remainingPercent":78.0,"fiveHourRemaining":78.0,"fiveHourResetsAt":now()+10800},
        "anthropic":{"remainingPercent":80.0},
        "agy-3p":{"remainingPercent":100.0}
    }});
    fs::write(f.0.join("state/quota.json"), quota.to_string()).unwrap();
    f
}

fn allocate(f: &Sandbox, options: &[&str]) -> Value {
    json_output(
        f.command()
            .args(["allocate", "--tier", "deep", "--json"])
            .args(options)
            .output()
            .unwrap(),
    )
}

#[test]
fn quota_pace_and_repeated_pool_exclusions() {
    let f = fixture();
    let plan = allocate(&f, &["--tasks", "4"]);
    let slots = plan["assignments"].as_array().unwrap();
    assert_eq!(slots.len(), 4);
    assert_eq!(slots[0]["pace"], "surplus");
    for (slot, (pool, agent)) in slots
        .iter()
        .zip([("openai", "codex"), ("anthropic", "claude")].repeat(2))
    {
        assert_eq!(slot["pool"], pool);
        assert_eq!(slot["orcaAgent"], agent);
    }
    let reduced = allocate(
        &f,
        &[
            "--tasks",
            "4",
            "--exclude-pool",
            "anthropic",
            "--exclude-pool",
            "agy-3p",
        ],
    );
    assert_eq!(reduced["allocatedCount"], 2);
    assert_eq!(reduced["unallocatedCount"], 2);
    assert!(reduced["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .all(|a| a["pool"] == "openai"));
    let overflow = allocate(&f, &["--tasks", "4", "--exclude-pool", "anthropic"]);
    assert_eq!(overflow["assignments"][2]["orcaAgent"], "antigravity");
    assert_eq!(overflow["assignments"][2]["emergency"], true);
    assert!(!f.0.join("state/allocations.json").exists());
}

#[test]
fn consecutive_reservations_and_release_restore_capacity() {
    let f = fixture();
    let reserve = || allocate(&f, &["--tasks", "2", "--reserve"]);
    let a = reserve();
    let b = reserve();
    assert_ne!(a["reservationId"], b["reservationId"]);
    assert_eq!(b["totalReservedSlots"], 2);
    assert_eq!(b["assignments"][0]["pool"], "openai");
    assert_eq!(b["assignments"][1]["pool"], "anthropic");
    assert_eq!(reserve()["allocatedCount"], 0);
    assert_eq!(runner::records(&f).len(), 2);
    let id = a["reservationId"].as_str().unwrap();
    assert_eq!(allocate(&f, &["--release", id])["released"], 1);
    assert_eq!(allocate(&f, &[])["totalAvailableSlots"], 2);
    assert_eq!(allocate(&f, &["--clear-reservations"])["released"], 1);
    assert_eq!(allocate(&f, &[])["totalAvailableSlots"], 4);
}

#[test]
fn tier_route_prefers_unreserved_pool() {
    let f = fixture();
    let reservation = allocate(&f, &["--tasks", "1", "--reserve"]);
    assert_eq!(reservation["assignments"][0]["pool"], "openai");
    let out = f.run(&[
        "run",
        "--tier",
        "deep",
        "--mode",
        "readonly",
        "--workdir",
        ".",
        "--prompt",
        "review",
    ]);
    stdout(&out, 0);
    assert!(String::from_utf8_lossy(&out.stderr)
        .contains("[ORCH-ROUTE] tier=deep engine=beta pool=anthropic"));
}

#[test]
fn dashboard_exposes_live_capacity() {
    let f = fixture();
    allocate(&f, &["--tasks", "1", "--reserve"]);
    let snapshot = json_output(f.run(&["ui", "--no-orca", "--json"]));
    let pools = snapshot["pools"].as_array().unwrap();
    assert!(pools
        .iter()
        .all(|p| p["maxSlots"].is_number() && p["availableSlots"].is_number()));
    let pool = pools.iter().find(|p| p["pool"] == "openai").unwrap();
    assert_eq!(pool["reservedSlots"], 1);
    assert_eq!(pool["maxSlots"], 2);
    assert_eq!(pool["availableSlots"], 1);
}

#[test]
fn live_orca_load_matches_dashboard_without_extra_worktree_calls() {
    let f = fixture();
    let binary = shell_tool(
        f.0.join("orca-fixture"),
        r#"
test "$1" = worktree || exit 1
echo call >> calls
echo '{"result":{"worktrees":[{"workspaceKind":"git","botHome":true,"agents":[{"state":"working","agentType":"claude"}]},{"workspaceKind":"git","agents":[{"state":"working","agentType":"codex"}]}]}}'
"#,
    );
    let read = |args: &[&str]| {
        json_output(
            f.command()
                .env_remove("CHAIN_HOME_DISABLE_ORCA_PROBE")
                .env("ORCA_CLI_COMMAND", &binary)
                .args(args)
                .output()
                .unwrap(),
        )
    };
    let plan = read(&["allocate", "--json", "--tasks", "1"]);
    assert_eq!(plan["totalActiveWorkers"], 1);
    assert_eq!(plan["assignments"][0]["pool"], "anthropic");
    let snapshot = read(&["ui", "--json"]);
    let pool = snapshot["pools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["pool"] == "openai")
        .unwrap();
    assert_eq!(pool["activeWorkers"], 1);
    assert_eq!(pool["availableSlots"], 1);
    let disabled = read(&["allocate", "--no-orca", "--json", "--tasks", "1"]);
    assert_eq!(disabled["totalActiveWorkers"], 0);
    assert_eq!(disabled["assignments"][0]["pool"], "openai");
    assert_eq!(
        fs::read_to_string(f.repo().join("calls"))
            .unwrap()
            .lines()
            .count(),
        2
    );
}

#[test]
fn exclusions_accumulate_from_each_configuration_layer() {
    let f = fixture();
    let path = f.0.join("settings/config.toml");
    let config = fs::read_to_string(&path).unwrap();
    fs::write(
        path,
        format!(
            r#"excluded_pools=["openai"]
[registered_projects.example]
paths=[{:?}]
excluded_pools=["anthropic"]
{config}"#,
            f.repo()
        ),
    )
    .unwrap();
    fs::write(
        f.repo().join(".chain-home.toml"),
        "excluded_pools=['agy-3p']",
    )
    .unwrap();
    let p = allocate(&f, &["--tasks", "4", "--exclude-pool", "google"]);
    assert_eq!(p["allocatedCount"], 0);
    for pool in ["openai", "anthropic", "agy-3p", "google"] {
        assert!(p["pools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["pool"] == pool && row["excluded"] == true));
    }
}

#[test]
fn allocate_json_reports_ultracode_and_effort_hints() {
    let f = fixture();
    let off = allocate(&f, &["--tasks", "2"]);
    assert_eq!(
        off["sessionModes"],
        json!({"claudeUltracode": false, "gptAstraPersistent": false})
    );
    for slot in off["assignments"].as_array().unwrap() {
        assert_eq!(slot["ultracode"], false);
        assert!(slot.get("recommendedEffort").is_none());
    }

    stdout(&f.run(&["modes", "--claude-ultracode", "on"]), 0);
    let on = allocate(&f, &["--tasks", "2"]);
    assert_eq!(on["sessionModes"]["claudeUltracode"], true);
    let slots = on["assignments"].as_array().unwrap();
    let codex = slots.iter().find(|s| s["orcaAgent"] == "codex").unwrap();
    let claude = slots.iter().find(|s| s["orcaAgent"] == "claude").unwrap();
    assert_eq!(codex["ultracode"], false);
    assert!(codex.get("recommendedEffort").is_none());
    assert_eq!(claude["ultracode"], true);
    assert_eq!(claude["recommendedEffort"], "xhigh");

    let text = stdout(
        &f.command()
            .args(["allocate", "--tier", "deep", "--tasks", "2"])
            .output()
            .unwrap(),
        0,
    );
    assert!(text.contains("[ultracode/xhigh]"), "{text}");

    let ro = allocate(&f, &["--mode", "readonly", "--tasks", "2"]);
    for slot in ro["assignments"].as_array().unwrap() {
        assert_eq!(slot["ultracode"], false);
        assert!(slot.get("recommendedEffort").is_none());
    }
}
