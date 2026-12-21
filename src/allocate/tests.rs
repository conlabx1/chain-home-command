use super::*;
use crate::{ledger::ActiveRunRecord, test_support::TempDir};
use clap::Parser;

#[derive(Parser)]
struct Command {
    #[command(flatten)]
    args: AllocateArgs,
}

struct Scenario {
    dir: TempDir,
    pools: Pools,
    engines: BTreeMap<String, EngineConfig>,
    cfg: ChainHomeConfig,
}

impl Scenario {
    fn new() -> io::Result<Self> {
        let command = std::env::current_exe()?.to_string_lossy().into_owned();
        let mut pools = Pools::new();
        let mut engines = BTreeMap::new();
        for (name, pool, tier, priority, remaining) in [
            ("a", "openai", "deep", 0, 85.0),
            ("alias", "openai", "deep", 0, 85.0),
            ("b", "anthropic", "deep", 0, 80.0),
            ("c", "agy-3p", "deep", 100, 99.0),
            ("d", "anthropic-mythos", "security", 0, 100.0),
        ] {
            pools.insert(
                pool.into(),
                PoolStatus {
                    pool: pool.into(),
                    remaining_percent: Some(remaining),
                    ..Default::default()
                },
            );
            engines.insert(
                name.into(),
                EngineConfig {
                    tier: tier.into(),
                    provider_pool: pool.into(),
                    command: command.clone(),
                    priority,
                    ..Default::default()
                },
            );
        }
        Ok(Self {
            dir: TempDir::new(),
            pools,
            engines,
            cfg: ChainHomeConfig::default(),
        })
    }

    fn plan(&self, options: &[&str]) -> io::Result<AllocationPlan> {
        let command =
            Command::try_parse_from(std::iter::once("allocate").chain(options.iter().copied()))
                .map_err(io::Error::other)?;
        plan_allocations(
            &command.args,
            &self.cfg,
            self.pools.clone(),
            &self.engines,
            &self.dir.0,
            &self.dir.0,
            Counts::new(),
        )
    }
}

#[test]
fn water_filling_shares_one_cap_per_pool_and_breaks_ties_by_name() -> io::Result<()> {
    let mut s = Scenario::new()?;
    let plan = s.plan(&["--tasks", "4"])?;
    let order: Vec<_> = plan.assignments.iter().map(|a| a.engine.as_str()).collect();
    assert_eq!(order, ["a", "b", "a", "b"]);
    assert_eq!(plan.total_available_slots, 8);
    s.cfg
        .allocation
        .pool_max_concurrent
        .insert("openai".into(), 1);
    let plan = s.plan(&[])?;
    assert_eq!(plan.allocated_count, 5);
    assert_eq!(
        plan.assignments
            .iter()
            .filter(|a| a.pool == "openai")
            .count(),
        1
    );
    s.cfg.allocation.active_load_penalty = 0;
    s.cfg.allocation.pool_max_concurrent.clear();
    assert!(s
        .plan(&["--tasks", "4"])?
        .assignments
        .iter()
        .all(|a| a.engine == "a"));
    Ok(())
}

#[test]
fn active_workers_and_reservations_consume_global_budget_across_tiers() -> io::Result<()> {
    let mut s = Scenario::new()?;
    s.cfg.allocation.max_total_concurrent = 3;
    for id in ["live", "done"] {
        ledger::write_active_run(
            &s.dir.0,
            &ActiveRunRecord {
                run_id: id.into(),
                provider_pool: "OpenAI".into(),
                pid: std::process::id(),
                ..Default::default()
            },
        )?;
    }
    ledger::append_event(
        &s.dir.0,
        &LedgerEvent {
            event: "worker_end".into(),
            worker: WorkerRunSummary {
                run_id: "done".into(),
                ..Default::default()
            },
            ..Default::default()
        },
    )?;
    let first = s.plan(&["--tasks", "1", "--reserve"])?;
    assert_eq!(first.total_active_workers, 1);
    assert_eq!(first.assignments[0].pool, "anthropic");
    let second = s.plan(&["--tier", "security", "--tasks", "3"])?;
    assert_eq!(second.total_reserved_slots, 1);
    assert_eq!(second.allocated_count, 1);
    assert_eq!(second.unallocated_count, 2);
    assert_eq!(second.assignments[0].pool, "anthropic-mythos");
    Ok(())
}

#[test]
fn emergency_is_overflow_unless_explicitly_included() -> io::Result<()> {
    let mut s = Scenario::new()?;
    s.cfg.allocation.max_concurrent_per_pool = 1;
    assert_eq!(s.plan(&[])?.allocated_count, 2);
    let p = s.plan(&["--tasks", "4"])?;
    assert_eq!(p.allocated_count, 3);
    assert_eq!(p.unallocated_count, 1);
    assert!(p.assignments[2].emergency);
    assert_eq!(p.assignments[2].orca_agent, "antigravity");
    s.cfg.excluded_pools = vec!["OPENAI".into()];
    let options = ["--exclude-pool", "anthropic"];
    assert_eq!(s.plan(&options)?.allocated_count, 0);
    let emergency = s.plan(&["--exclude-pool", "anthropic", "--include-emergency"])?;
    assert_eq!(emergency.allocated_count, 1);
    assert!(emergency.assignments[0].emergency);
    assert!(emergency.pools.iter().filter(|p| p.excluded).count() == 2);
    Ok(())
}

#[test]
fn stale_unknown_cooldown_and_low_quota_limit_capacity() -> io::Result<()> {
    let mut s = Scenario::new()?;
    for (remaining, stale, cooldown, slots) in [
        (Some(15.0), false, false, 0),
        (Some(16.0), false, false, 1),
        (Some(90.0), true, false, 1),
        (None, false, false, 1),
        (None, true, true, 0),
    ] {
        s.pools.insert(
            "openai".into(),
            PoolStatus {
                remaining_percent: remaining,
                stale,
                in_cooldown: cooldown,
                ..Default::default()
            },
        );
        assert_eq!(
            s.plan(&["--exclude-pool", "anthropic"])?.allocated_count,
            slots
        );
    }
    Ok(())
}

#[test]
fn working_orca_sessions_exclude_coordinators_and_inactive_chats() {
    let data = json!({"worktrees":[
        {"botHome":true,"workspaceKind":"git","agents":[{"state":"working","agentType":"codex"}]},
        {"agents":[{"state":"working","agentType":"codex"},{"state":"idle","agentType":"codex"},
            {"state":"working","agentType":"agy"},{"state":"working","agentType":"antigravity"},
            {"state":"working","agentType":"claude","taskTitle":"MYTHOS"},
            {"state":"working","agentType":"claude","lastAssistantMessage":"FaBle"},
            {"state":"working","agentType":"claude"},{"state":"working","agentType":"other"}]},
        {"branch":"refs/heads/test-mythos","agents":[{"state":"working","agentType":"claude"}]}
    ]});
    let counts = orca::parse_worktrees(&data).working_worker_counts();
    assert_eq!(
        counts,
        Counts::from([
            ("openai".into(), 1),
            ("agy-gemini".into(), 2),
            ("anthropic".into(), 1),
            ("anthropic-mythos".into(), 3)
        ])
    );
    assert_eq!(
        orca_agent_for_engine("openai-local", &EngineConfig::default()),
        "codex"
    );
    assert_eq!(
        orca_agent_for_engine("unknown", &EngineConfig::default()),
        ""
    );
    assert_eq!(
        orca_agent_for_engine(
            "openai",
            &EngineConfig {
                kind: "http".into(),
                ..Default::default()
            }
        ),
        ""
    );
}

#[test]
fn reservations_expire_at_deadline_and_release_strictly_by_id() -> io::Result<()> {
    let s = Scenario::new()?;
    let dir = &s.dir.0;
    let plan = s.plan(&["--tasks", "2", "--reserve"])?;
    let id = plan
        .reservation_id
        .as_deref()
        .ok_or_else(|| invalid("missing id"))?;
    let active = Reservations::load(dir, ledger::now())?;
    assert_eq!(active.reservations.len(), 1);
    let expiry = active.reservations[0].expires_at;
    let events = ledger::read_events(dir)?;
    assert_eq!(events[0].event, "worker_allocate");
    assert_eq!(expiry, events[0].worker.timestamp + 120);
    assert_eq!(Reservations::load(dir, expiry - 1)?.reservations.len(), 1);
    assert!(Reservations::load(dir, expiry)?.reservations.is_empty());
    assert!(release(dir, Some("../all")).is_err());
    assert!(release(dir, Some(&"g".repeat(32))).is_err());
    assert_eq!(release(dir, Some(id))?, 1);
    assert_eq!(release(dir, Some(id))?, 0);
    assert_eq!(s.plan(&[])?.total_reserved_slots, 0);
    Ok(())
}

#[test]
fn reservation_limit_does_not_evict_live_slots() -> io::Result<()> {
    let mut s = Scenario::new()?;
    s.cfg.allocation.max_total_concurrent = 200;
    let dir = &s.dir.0;
    let now = ledger::now();
    let store = Reservations {
        reservations: (0..128)
            .map(|i| Reservation {
                id: format!("{i:032x}"),
                expires_at: now + 300,
                pools: Counts::from([("elsewhere".into(), 1)]),
            })
            .collect(),
    };
    store.save(dir)?;
    assert!(s.plan(&["--reserve", "--tasks", "1"]).is_err());
    assert_eq!(release(dir, None)?, 128);
    assert!(s
        .plan(&["--reserve", "--tasks", "0"])?
        .reservation_id
        .is_none());
    assert!(ledger::read_events(dir)?.is_empty());
    Ok(())
}

#[test]
fn concurrent_reservations_do_not_double_book() -> io::Result<()> {
    let s = Scenario::new()?;
    let total = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..4)
            .map(|_| scope.spawn(|| s.plan(&["--reserve"])))
            .collect();
        workers.into_iter().try_fold(0, |sum, worker| {
            let plan = worker
                .join()
                .map_err(|_| io::Error::other("allocation thread failed"))??;
            Ok::<_, io::Error>(sum + plan.allocated_count)
        })
    })?;
    assert_eq!(total, 8);
    assert_eq!(s.plan(&[])?.total_reserved_slots, 8);
    Ok(())
}
