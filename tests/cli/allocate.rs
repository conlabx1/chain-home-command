use super::*;
use chain_home_command::testing::now;
fn fixture() -> Sandbox {
    let f = Sandbox::new();
    let worker = shell_tool(f.0.join("worker"), "echo ready");
    f.worker_config(format!(
            r#"
engines.alpha = {{ tier = "deep", provider_pool = "OpenAI", command = {worker:?}, model = "model-a" }}
engines.beta = {{ tier = "deep", provider_pool = "anthropic", command = {worker:?}, model = "model-b" }}
engines.extra = {{ tier = "deep", provider_pool = "agy-3p", command = {worker:?}, priority = 100 }}
[allocation]
max_concurrent_per_pool = 2
max_total_concurrent = 4
"#
        ));
    f.dir("state");
    let quota = json!({"pools":{
        "openai":{"remainingPercent":78.0,"fiveHourRemaining":78.0,"fiveHourResetsAt":now()+10800},
        "anthropic":{"remainingPercent":80.0},
        "agy-3p":{"remainingPercent":100.0}
    }});
    write_file(f.0.join("state/quota.json"), quota.to_string());
    f
}
fn allocate(f: &Sandbox, options: &[&str]) -> Value {
    f.cli("allocate --tier deep --json").args(options).json(0)
}

#[test]
fn quota_pace_and_repeated_pool_exclusions() {
    let f = fixture();
    let plan = allocate(&f, &["--tasks", "4"]);
    let slots = array(&plan["assignments"]);
    assert_eq!(slots.len(), 4);
    assert_eq!(slots[0]["pace"], "surplus");
    for (slot, (pool, agent)) in slots
        .iter()
        .zip([("openai", "codex"), ("anthropic", "claude")].repeat(2))
    {
        fields!(slot; "pool" => pool, "orcaAgent" => agent);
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
    fields!(reduced; "allocatedCount" => 2, "unallocatedCount" => 2);
    assert!(array(&reduced["assignments"])
        .iter()
        .all(|a| a["pool"] == "openai"));
    let overflow = allocate(&f, &["--tasks", "4", "--exclude-pool", "anthropic"]);
    fields!(overflow["assignments"][2]; "orcaAgent" => "antigravity", "emergency" => true);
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
    let id = string(&a["reservationId"]);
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
    contains(
        &f.error(
            0,
            "run --tier deep --mode readonly --workdir . --prompt review",
        ),
        "[ORCH-ROUTE] tier=deep engine=beta pool=anthropic",
    );
}

#[test]
fn dashboard_exposes_live_capacity() {
    let f = fixture();
    allocate(&f, &["--tasks", "1", "--reserve"]);
    let snapshot = f.json(0, "ui --no-orca --json");
    let pools = array(&snapshot["pools"]);
    assert!(pools
        .iter()
        .all(|p| p["maxSlots"].is_number() && p["availableSlots"].is_number()));
    let pool = pools.iter().find(|p| p["pool"] == "openai").unwrap();
    fields!(pool; "reservedSlots" => 1, "maxSlots" => 2, "availableSlots" => 1);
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
    let read = |args: &[&str]| f.orca(&binary).args(args).json(0);
    let plan = read(&["allocate", "--json", "--tasks", "1"]);
    assert_eq!(plan["totalActiveWorkers"], 1);
    assert_eq!(plan["assignments"][0]["pool"], "anthropic");
    let snapshot = read(&["ui", "--json"]);
    let pool = pool_named(&snapshot, "openai");
    fields!(pool; "activeWorkers" => 1, "availableSlots" => 1);
    let disabled = read(&["allocate", "--no-orca", "--json", "--tasks", "1"]);
    assert_eq!(disabled["totalActiveWorkers"], 0);
    assert_eq!(disabled["assignments"][0]["pool"], "openai");
    assert_eq!(super::read(f.repo().join("calls")).lines().count(), 2);
}

#[test]
fn exclusions_accumulate_from_each_configuration_layer() {
    let f = fixture();
    let path = f.0.join("settings/config.toml");
    let config = read(&path);
    files!(path => format!(
        r#"excluded_pools=["openai"]
[registered_projects.example]
paths=[{:?}]
excluded_pools=["anthropic"]
{config}"#,
        f.repo()
    ));
    f.write(".chain-home.toml", "excluded_pools=['agy-3p']");
    let p = allocate(&f, &["--tasks", "4", "--exclude-pool", "google"]);
    assert_eq!(p["allocatedCount"], 0);
    for pool in ["openai", "anthropic", "agy-3p", "google"] {
        assert!(array(&p["pools"])
            .iter()
            .any(|row| row["pool"] == pool && row["excluded"] == true));
    }
}

#[test]
fn allocate_json_reports_ultracode_and_effort_hints() {
    let f = fixture();
    let off = allocate(&f, &["--tasks", "2"]);
    fields!(off; "sessionModes" => json!({"claudeUltracode": false, "gptAstraPersistent": false}));
    for slot in array(&off["assignments"]) {
        assert_eq!(slot["ultracode"], false);
        assert!(slot.get("recommendedEffort").is_none());
    }
    f.text(0, "modes --claude-ultracode on");
    let on = allocate(&f, &["--tasks", "2"]);
    assert_eq!(on["sessionModes"]["claudeUltracode"], true);
    let slots = array(&on["assignments"]);
    let codex = slots.iter().find(|s| s["orcaAgent"] == "codex").unwrap();
    let claude = slots.iter().find(|s| s["orcaAgent"] == "claude").unwrap();
    assert_eq!(codex["ultracode"], false);
    assert!(codex.get("recommendedEffort").is_none());
    fields!(claude; "ultracode" => true, "recommendedEffort" => "xhigh");
    let text = f.cli("allocate --tier deep --tasks 2").text(0);
    contains(&text, "[ultracode/xhigh]");
    let ro = allocate(&f, &["--mode", "readonly", "--tasks", "2"]);
    for slot in array(&ro["assignments"]) {
        assert_eq!(slot["ultracode"], false);
        assert!(slot.get("recommendedEffort").is_none());
    }
}
