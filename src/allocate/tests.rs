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
    modes: SessionModes,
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
            modes: SessionModes::default(),
        })
    }

    fn plan(&self, options: &[&str]) -> io::Result<AllocationPlan> {
        let command =
            Command::try_parse_from(std::iter::once("allocate").chain(options.iter().copied()))
                .map_err(io::Error::other)?;
        let ctx = PlanContext {
            cfg: &self.cfg,
            workdir: &self.dir.0,
            dir: &self.dir.0,
            modes: &self.modes,
        };
        plan_allocations(
            &command.args,
            &ctx,
            self.pools.clone(),
            &self.engines,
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
        (Some(15.5), false, false, 1),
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
                repo_root_hash: String::new(),
                paths: Vec::new(),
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

fn save_boost(
    s: &Scenario,
    scope: &str,
    target: &str,
    pool: &str,
    score: f64,
    slots: Option<usize>,
) -> io::Result<()> {
    let now = ledger::now();
    ledger::atomic_json(
        &s.dir.0.join("boosts.json"),
        &json!({"boosts":[{
            "scope":scope,"target":target,"pool":pool,"scoreBonus":score,"maxSlots":slots,
            "createdAt":now,"expiresAt":now+600
        }]}),
    )
}

#[test]
fn boosted_capacity_only_expands_eligible_pools_and_respects_floor() -> io::Result<()> {
    let mut s = Scenario::new()?;
    save_boost(&s, "pool", "openai", "openai", 80.0, Some(8))?;
    let plan = s.plan(&[])?;
    assert_eq!(plan.max_total_concurrent, 12);
    assert_eq!(plan.allocated_count, 12);
    assert_eq!(
        plan.assignments
            .iter()
            .filter(|a| a.pool == "openai")
            .count(),
        8
    );
    for args in [["--tier", "security"], ["--exclude-pool", "openai"]] {
        assert_eq!(s.plan(&args)?.max_total_concurrent, 8);
    }
    save_boost(&s, "pool", "openai", "openai", 80.0, Some(16))?;
    assert_eq!(s.plan(&[])?.max_total_concurrent, 16);
    for (r, slots) in [
        (5.0, 0),
        (5.5, 2),
        (6.0, 2),
        (15.0, 2),
        (15.5, 16),
        (16.0, 16),
    ] {
        s.pools.get_mut("openai").expect("pool").remaining_percent = Some(r);
        let plan = s.plan(&[])?;
        assert_eq!(
            plan.pools
                .iter()
                .find(|p| p.pool == "openai")
                .expect("openai")
                .max_slots,
            slots
        );
        if slots == 0 {
            assert!(plan.assignments.iter().all(|a| a.pool != "openai"));
        }
    }
    Ok(())
}

#[test]
fn engine_slots_stay_in_tier_and_boosted_emergency_can_run_without_task_count() -> io::Result<()> {
    let mut s = Scenario::new()?;
    s.engines.get_mut("alias").expect("alias").tier = "fast".into();
    save_boost(&s, "engine", "alias", "openai", 80.0, Some(8))?;
    assert_eq!(s.plan(&[])?.max_total_concurrent, 8);
    let fast = s.plan(&["--tier", "fast"])?;
    assert_eq!(fast.allocated_count, 8);
    assert!(fast.assignments.iter().all(|a| a.engine == "alias"));
    save_boost(&s, "engine", "c", "agy-3p", 80.0, Some(8))?;
    let plan = s.plan(&[])?;
    assert_eq!(plan.assignments[0].engine, "c");
    assert!(plan.assignments[0].emergency);
    assert_eq!(plan.max_total_concurrent, 12);
    Ok(())
}

#[test]
fn engine_capacity_moves_with_the_live_engine() -> io::Result<()> {
    let mut s = Scenario::new()?;
    for (name, pool) in [("a", "new-pool"), ("alias", "old-pool")] {
        s.engines.get_mut(name).expect("engine").provider_pool = pool.into();
        s.pools.insert(
            pool.into(),
            PoolStatus {
                pool: pool.into(),
                remaining_percent: Some(85.0),
                ..Default::default()
            },
        );
    }
    save_boost(&s, "engine", "a", "old-pool", 0.0, Some(8))?;
    let plan = s.plan(&[])?;
    let cap = |name| {
        plan.pools
            .iter()
            .find(|p| p.pool == name)
            .expect("pool")
            .max_slots
    };
    assert_eq!(cap("old-pool"), 4);
    assert_eq!(cap("new-pool"), 8);
    assert_eq!(plan.max_total_concurrent, 12);
    Ok(())
}

#[test]
fn slot_only_emergency_stays_overflow_and_keeps_priority() -> io::Result<()> {
    let mut s = Scenario::new()?;
    save_boost(&s, "engine", "c", "agy-3p", 0.0, Some(8))?;
    let plan = s.plan(&[])?;
    assert_eq!(plan.max_total_concurrent, 8);
    assert!(plan.assignments.iter().all(|a| !a.emergency));
    let explicit = s.plan(&["--include-emergency"])?;
    assert_eq!(explicit.max_total_concurrent, 12);
    assert_eq!(explicit.assignments[0].engine, "a");
    for engine in s.engines.values_mut().filter(|e| e.priority < 100) {
        engine.priority = 99;
    }
    let overflow = s.plan(&["--tasks", "9"])?;
    assert_eq!(overflow.assignments.len(), 9);
    assert!(overflow.assignments[..8].iter().all(|a| !a.emergency));
    assert!(overflow.assignments[8].emergency);
    Ok(())
}

#[test]
fn score_only_emergency_requires_remaining_above_floor_for_auto_inclusion() -> io::Result<()> {
    let mut s = Scenario::new()?;
    // Leave a base slot available so the slot cap cannot hide a selection error.
    s.cfg.allocation.min_remaining_percent = 0;
    save_boost(&s, "engine", "c", "agy-3p", 80.0, None)?;
    let args = ["--exclude-pool", "openai", "--exclude-pool", "anthropic"];
    for pct in [4.0, 5.0] {
        s.pools.get_mut("agy-3p").expect("pool").remaining_percent = Some(pct);
        assert_eq!(s.plan(&args)?.allocated_count, 0);
        assert!(s
            .plan(&["--include-emergency"])?
            .pools
            .iter()
            .any(|p| p.pool == "agy-3p" && p.reason == "배정 가능"));
    }
    s.pools.get_mut("agy-3p").expect("pool").remaining_percent = Some(5.5);
    assert_eq!(s.plan(&args)?.allocated_count, 1);
    Ok(())
}

#[test]
fn session_modes_mark_only_claude_write_non_haiku_slots_ultracode() -> io::Result<()> {
    let mut s = Scenario::new()?;
    s.engines.get_mut("a").expect("a").model = Some("gpt-6.3-astra".into());
    s.engines.get_mut("b").expect("b").model = Some("claude-opus-5-6".into());
    s.engines.get_mut("c").expect("c").model = Some("claude-opus-5-6".into());

    let off = s.plan(&["--tasks", "3", "--include-emergency"])?;
    assert!(!off.session_modes.claude_ultracode);
    assert!(off
        .assignments
        .iter()
        .all(|a| !a.ultracode && a.recommended_effort.is_none()));

    s.modes.claude_ultracode = true;
    s.modes.gpt_astra_persistent = true;
    let write = s.plan(&["--tasks", "3", "--include-emergency"])?;
    assert!(write.session_modes.claude_ultracode);
    assert!(write.session_modes.gpt_astra_persistent);
    let claude = write
        .assignments
        .iter()
        .find(|a| a.engine == "b")
        .expect("claude");
    assert!(claude.ultracode);
    assert_eq!(claude.recommended_effort, Some("xhigh"));
    for other in write.assignments.iter().filter(|a| a.engine != "b") {
        assert!(!other.ultracode);
        assert_eq!(other.recommended_effort, None);
    }

    let ro = s.plan(&["--mode", "readonly", "--tasks", "2"])?;
    assert!(ro
        .assignments
        .iter()
        .all(|a| !a.ultracode && a.recommended_effort.is_none()));

    s.engines.get_mut("b").expect("b").model = Some("claude-haiku-5-5".into());
    let haiku = s.plan(&["--tasks", "2"])?;
    assert!(haiku
        .assignments
        .iter()
        .all(|a| !a.ultracode && a.recommended_effort.is_none()));
    Ok(())
}

#[test]
fn invalid_active_reservation_blocks_only_the_same_repository() -> io::Result<()> {
    let s = Scenario::new()?;
    let dir = &s.dir.0;
    s.plan(&["--tasks", "1", "--reserve", "--path", "src/a"])?;
    let mut store = Reservations::load(dir, ledger::now())?;
    store.reservations[0].paths = vec!["../escape".into()];
    store.save(dir)?;
    let request = ["--tasks", "1", "--reserve", "--path", "src/a/sub"];
    let err = s
        .plan(&request)
        .err()
        .expect("invalid reservation must block");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert!(err.to_string().contains("invalid path in active"));
    assert_eq!(
        Reservations::load(dir, ledger::now())?.reservations.len(),
        1
    );

    store.reservations[0].repo_root_hash = "another-repo".into();
    store.save(dir)?;
    assert_eq!(s.plan(&request)?.owned_paths, ["src/a/sub"]);
    Ok(())
}

#[test]
fn path_ownership_blocks_overlapping_reservations_and_releases_cleanly() -> io::Result<()> {
    let s = Scenario::new()?;
    let dir = &s.dir.0;
    let first = s.plan(&["--tasks", "1", "--reserve", "--path", "src/a"])?;
    let id = first.reservation_id.as_deref().unwrap();
    assert_eq!(first.owned_paths, ["src/a"]);

    for conflicting in ["src/a/sub", "src", "src/A", "src/a/../a", "."] {
        let err = s
            .plan(&["--tasks", "1", "--reserve", "--path", conflicting])
            .err()
            .expect("conflict");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("path ownership conflict"),
            "{conflicting}: {err}"
        );
    }

    let escape = s
        .plan(&["--tasks", "1", "--reserve", "--path", "../escape"])
        .err()
        .expect("escape rejected");
    assert_eq!(escape.kind(), io::ErrorKind::InvalidInput);

    let sibling = s.plan(&["--tasks", "1", "--reserve", "--path", "src/ab"])?;
    assert_eq!(sibling.owned_paths, ["src/ab"]);

    release(dir, Some(id))?;
    let reclaimed = s.plan(&["--tasks", "1", "--reserve", "--path", "src/a/sub"])?;
    assert_eq!(reclaimed.owned_paths, ["src/a/sub"]);
    Ok(())
}
