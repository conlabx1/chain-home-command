use crate::{
    boost::BoostStore,
    config::{
        config_dir_path, load_config, state_dir_path, AllocationConfig, ChainHomeConfig,
        EngineConfig,
    },
    contracts::{
        available_worker_slots, boost_overrides_priority, compute_boosted_pool_slot_cap,
        compute_pool_slot_cap, is_boost_hard_floored, remaining_pct_u8, MAX_BOOST_SLOTS,
    },
    ledger::{self, ActiveRunRecord, LedgerEvent, WorkerRunSummary},
    modes::{self, SessionModes},
    paths::{find_git_root, resolve_path},
    quota::{self, PoolStatus, TierCandidate},
    runner, status,
    ui::orca,
};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
};

#[cfg(test)]
mod tests;

type Counts = BTreeMap<String, usize>;
type Pools = BTreeMap<String, PoolStatus>;
const MAX_RESERVATIONS: usize = 128;

#[derive(Args)]
pub struct AllocateArgs {
    #[arg(long, default_value = "deep", value_parser = crate::config::TIERS)]
    tier: String,
    #[arg(long, default_value = "write", value_parser = ["readonly", "write"])]
    mode: String,
    #[arg(
        long,
        value_name = "N",
        help = "배정할 작업 수. 생략하면 기본 풀의 여유분을 사용"
    )]
    tasks: Option<usize>,
    #[arg(long, value_name = "POOL", help = "제외할 풀. 반복 지정 가능")]
    exclude_pool: Vec<String>,
    #[arg(long, default_value = ".", value_name = "DIR")]
    workdir: String,
    #[arg(long, help = "비상 엔진도 기본 배정에 포함")]
    include_emergency: bool,
    #[arg(long, help = "배정된 자리를 일시 예약")]
    reserve: bool,
    #[arg(
        long = "path",
        visible_alias = "owned-path",
        value_name = "PATH",
        help = "예약에 바인딩할 소유 디렉터리·경로 (상하위 중복 배정 차단)"
    )]
    path: Vec<String>,
    #[arg(long, value_name = "RESERVATION_ID", conflicts_with_all = ["reserve", "clear_reservations"], help = "지정한 예약 해제")]
    release: Option<String>,
    #[arg(long, conflicts_with = "reserve", help = "모든 예약 해제")]
    clear_reservations: bool,
    #[arg(long, help = "사용량 즉시 갱신")]
    refresh: bool,
    #[arg(long, help = "Orca 조회 생략")]
    no_orca: bool,
    #[arg(long, help = "JSON으로 출력")]
    json: bool,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct AllocationSessionModes {
    claude_ultracode: bool,
    gpt_astra_persistent: bool,
}

impl From<&SessionModes> for AllocationSessionModes {
    fn from(modes: &SessionModes) -> Self {
        Self {
            claude_ultracode: modes.claude_ultracode,
            gpt_astra_persistent: modes.gpt_astra_persistent,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AllocationPlan {
    tier: String,
    mode: String,
    requested_tasks: Option<usize>,
    allocated_count: usize,
    unallocated_count: usize,
    total_active_workers: usize,
    total_reserved_slots: usize,
    total_available_slots: usize,
    max_total_concurrent: usize,
    session_modes: AllocationSessionModes,
    reservation_id: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    owned_paths: Vec<String>,
    assignments: Vec<AllocationSlot>,
    pools: Vec<PoolCapacityRow>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AllocationSlot {
    slot: usize,
    engine: String,
    orca_agent: &'static str,
    model: String,
    pool: String,
    remaining_percent: Option<f64>,
    pace: String,
    emergency: bool,
    ultracode: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    recommended_effort: Option<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PoolCapacityRow {
    pool: String,
    remaining_percent: Option<f64>,
    pace: String,
    in_cooldown: bool,
    stale: bool,
    excluded: bool,
    active_workers: usize,
    reserved_slots: usize,
    max_slots: usize,
    available_slots: usize,
    assigned_here: usize,
    reason: &'static str,
}

#[derive(Default, Serialize, Deserialize)]
struct Reservations {
    reservations: Vec<Reservation>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Reservation {
    id: String,
    expires_at: i64,
    pools: Counts,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    repo_root_hash: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    paths: Vec<String>,
}

struct PathOwnership {
    repo_root_hash: String,
    root: PathBuf,
    normalized: Vec<runner::scope::NormalizedRepoPath>,
    labels: Vec<String>,
}

fn prepare_path_ownership(
    workdir: &Path,
    raw_paths: &[String],
) -> io::Result<Option<PathOwnership>> {
    if raw_paths.is_empty() {
        return Ok(None);
    }
    let root =
        find_git_root(workdir).unwrap_or_else(|| resolve_path(&workdir.to_string_lossy(), None));
    let mut normalized = Vec::with_capacity(raw_paths.len());
    let mut labels = Vec::with_capacity(raw_paths.len());
    for raw in raw_paths {
        let norm = runner::scope::normalize_repo_path(&root, raw)?;
        let label = norm.storage_label().to_owned();
        if !labels.contains(&label) {
            labels.push(label);
        }
        normalized.push(norm);
    }
    Ok(Some(PathOwnership {
        repo_root_hash: runner::attestation::repo_hash(&root),
        root,
        normalized,
        labels,
    }))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

impl Reservations {
    fn load(dir: &Path, now: i64) -> io::Result<Self> {
        let mut store: Self = match fs::read(dir.join("allocations.json")) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Self::default(),
            Err(e) => return Err(e),
        };
        store.reservations.retain(|r| r.expires_at > now);
        Ok(store)
    }

    fn save(&self, dir: &Path) -> io::Result<()> {
        ledger::atomic_json(&dir.join("allocations.json"), self)
    }

    fn check_path_conflicts(&self, ownership: &PathOwnership) -> io::Result<()> {
        for existing in &self.reservations {
            if existing.repo_root_hash != ownership.repo_root_hash || existing.paths.is_empty() {
                continue;
            }
            for raw_other in &existing.paths {
                let other = runner::scope::normalize_repo_path(&ownership.root, raw_other)
                    .map_err(|_| invalid("invalid path in active repository reservation"))?;
                for req in &ownership.normalized {
                    if runner::scope::paths_overlap(req, &other) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "path ownership conflict with reservation {}: '{}' overlaps '{}'",
                                existing.id,
                                req.storage_label(),
                                other.storage_label()
                            ),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn reserve(
        &mut self,
        dir: &Path,
        plan: &mut AllocationPlan,
        ttl: u64,
        now: i64,
        ownership: Option<&PathOwnership>,
    ) -> io::Result<()> {
        if let Some(own) = ownership {
            self.check_path_conflicts(own)?;
        }
        if plan.assignments.is_empty() {
            return Ok(());
        }
        if self.reservations.len() >= MAX_RESERVATIONS {
            return Err(io::Error::other("active reservation limit reached (128)"));
        }
        let expires_at = i64::try_from(ttl)
            .ok()
            .filter(|&t| t > 0)
            .and_then(|t| now.checked_add(t))
            .ok_or_else(|| invalid("invalid reservation_ttl_sec"))?;
        let pools = plan
            .pools
            .iter()
            .filter(|p| p.assigned_here > 0)
            .map(|p| (p.pool.clone(), p.assigned_here))
            .collect();
        let id = format!("{:032x}", rand::random::<u128>());
        let (repo_root_hash, paths) = match ownership {
            Some(own) => (own.repo_root_hash.clone(), own.labels.clone()),
            None => (String::new(), Vec::new()),
        };
        self.reservations.push(Reservation {
            id: id.clone(),
            expires_at,
            pools,
            repo_root_hash,
            paths: paths.clone(),
        });
        self.save(dir)?;
        let event = LedgerEvent {
            event: "worker_allocate".into(),
            worker: WorkerRunSummary {
                timestamp: now,
                mode: plan.mode.clone(),
                ..Default::default()
            },
            detail: json!({"reservationId": id, "allocatedCount": plan.allocated_count,
                "tier": plan.tier, "expiresAt": expires_at}),
        };
        if let Err(error) = ledger::append_event(dir, &event) {
            self.reservations.pop();
            self.save(dir).map_err(|rollback| {
                io::Error::other(format!(
                    "ledger: {error}, failed to roll back reservation {id}: {rollback}"
                ))
            })?;
            return Err(error);
        }
        plan.reservation_id = Some(id);
        plan.owned_paths = paths;
        Ok(())
    }
}

fn locked<T>(dir: &Path, action: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    fs::create_dir_all(dir)?;
    ledger::with_lock(&dir.join("allocations.lock"), action)
}

fn release(dir: &Path, id: Option<&str>) -> io::Result<usize> {
    if id.is_some_and(|s| {
        s.len() != 32
            || !s
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    }) {
        return Err(invalid("invalid reservation ID"));
    }
    locked(dir, || {
        let mut store = Reservations::load(dir, ledger::now())?;
        let before = store.reservations.len();
        store
            .reservations
            .retain(|r| id.is_some_and(|id| id != r.id));
        store.save(dir)?;
        Ok(before - store.reservations.len())
    })
}

pub(crate) fn orca_pool(
    agent: &str,
    title: &str,
    summary: &str,
    branch: &str,
) -> Option<&'static str> {
    match agent.to_ascii_lowercase().as_str() {
        "codex" => Some("openai"),
        "claude" => {
            let special = [title, summary, branch].iter().any(|s| {
                let text = s.to_ascii_lowercase();
                text.contains("mythos") || text.contains("fable")
            });
            Some(if special {
                "anthropic-mythos"
            } else {
                "anthropic"
            })
        }
        "antigravity" | "agy" => Some("agy-gemini"),
        _ => None,
    }
}

pub(crate) fn orca_agent_for_engine(engine_name: &str, engine: &EngineConfig) -> &'static str {
    if engine.kind == "http" {
        return "";
    }
    let command = Path::new(&engine.command)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let pool = engine.effective_pool(engine_name);
    for name in [pool.as_str(), command, engine_name] {
        match name.trim().to_ascii_lowercase().as_str() {
            "codex" | "openai" => return "codex",
            pool if pool.starts_with("openai-") => return "codex",
            "claude" | "anthropic" | "anthropic-mythos" => return "claude",
            "agy" | "agy-gemini" | "agy-3p" => return "antigravity",
            _ => continue,
        }
    }
    ""
}

fn working_counts(dir: &Path, disabled: bool) -> Counts {
    let mut counts = Counts::new();
    if let Some(sessions) = orca::inspect_sessions(dir, disabled) {
        for s in sessions
            .iter()
            .filter(|s| !s.bot_home && s.state == "working")
        {
            if let Some(pool) = orca_pool(&s.agent_type, &s.title, &s.summary, &s.branch) {
                *counts.entry(pool.into()).or_default() += 1;
            }
        }
    }
    counts
}

fn set_capacity(
    pool: &mut PoolStatus,
    cfg: &AllocationConfig,
    boost_max_slots: Option<usize>,
) -> usize {
    let max = cfg
        .pool_max_concurrent
        .get(&pool.pool)
        .or_else(|| {
            cfg.pool_max_concurrent
                .iter()
                .find(|(name, _)| name.trim().eq_ignore_ascii_case(&pool.pool))
                .map(|(_, limit)| limit)
        })
        .copied()
        .unwrap_or(cfg.max_concurrent_per_pool);
    let (remaining_known, remaining_pct) = remaining_pct_u8(pool.remaining_percent);
    let base_cap = compute_pool_slot_cap(
        pool.in_cooldown,
        pool.stale,
        remaining_known,
        remaining_pct,
        cfg.min_remaining_percent,
        pool.pace.weekly_protected,
        pool.pace.status == "surplus",
        pool.pace.status == "fast",
        max,
    );
    let effective_boost_slots = if pool.stale { None } else { boost_max_slots };
    let cap = compute_boosted_pool_slot_cap(
        base_cap,
        pool.in_cooldown,
        pool.stale,
        remaining_known,
        remaining_pct,
        effective_boost_slots,
        MAX_BOOST_SLOTS,
    );
    pool.max_slots = Some(cap);
    pool.available_slots = Some(available_worker_slots(
        cap,
        pool.active_workers,
        pool.reserved_slots,
    ));
    cap.saturating_sub(base_cap)
}

fn add_count(counts: &mut Counts, name: &str, count: usize) {
    let entry = counts.entry(name.trim().to_ascii_lowercase()).or_default();
    *entry = entry.saturating_add(count);
}

fn live_workers(dir: &Path) -> io::Result<Vec<ActiveRunRecord>> {
    let completed_ids = status::status(dir, 0)?.completed_ids;
    ledger::read_active_runs(dir, &completed_ids)
}

fn populate(
    runs: &[ActiveRunRecord],
    pools: &mut Pools,
    cfg: &AllocationConfig,
    mut active: Counts,
    store: &Reservations,
    boosts: &BoostStore,
    active_engines: &[(&str, &str)],
) -> Counts {
    for record in runs {
        add_count(&mut active, &record.provider_pool, 1);
    }
    let mut reserved = Counts::new();
    for reservation in &store.reservations {
        for (name, &count) in &reservation.pools {
            add_count(&mut reserved, name, count);
        }
    }
    // Other tiers and pools removed from the config still consume the global budget.
    for name in active.keys().chain(reserved.keys()) {
        pools.entry(name.clone()).or_default();
    }
    let mut extra = Counts::new();
    for (name, pool) in pools {
        pool.pool.clone_from(name);
        pool.active_workers = active.get(name).copied().unwrap_or_default();
        pool.reserved_slots = reserved.get(name).copied().unwrap_or_default();
        let added = set_capacity(
            pool,
            cfg,
            boosts.pool_slot_boost_if_fresh(name, pool.stale, active_engines),
        );
        if added > 0 {
            extra.insert(name.clone(), added);
        }
    }
    extra
}

pub(crate) fn overlay_live_occupancy(
    state_dir: &Path,
    workdir: &Path,
    pools: &mut Pools,
    cfg: &ChainHomeConfig,
    boosts: &BoostStore,
    active_engines: &[(&str, &str)],
) -> io::Result<()> {
    let counts = working_counts(workdir, orca::disabled());
    populate(
        &live_workers(state_dir)?,
        pools,
        &cfg.allocation,
        counts,
        &Reservations::load(state_dir, ledger::now())?,
        boosts,
        active_engines,
    );
    Ok(())
}

pub(crate) fn overlay_live_occupancy_with_orca(
    state_dir: &Path,
    pools: &mut Pools,
    cfg: &ChainHomeConfig,
    snapshot: &orca::OrcaSnapshot,
    boosts: &BoostStore,
    active_engines: &[(&str, &str)],
) -> io::Result<(status::Status, Vec<ActiveRunRecord>)> {
    let summary = status::status(state_dir, usize::MAX)?;
    let runs = ledger::read_active_runs(state_dir, &summary.completed_ids)?;
    populate(
        &runs,
        pools,
        &cfg.allocation,
        snapshot.working_worker_counts(),
        &Reservations::load(state_dir, ledger::now())?,
        boosts,
        active_engines,
    );
    Ok((summary, runs))
}

struct Candidate<'a> {
    tier: TierCandidate,
    engine: &'a EngineConfig,
    base: f64,
}

impl Candidate<'_> {
    fn emergency(&self) -> bool {
        self.engine.priority >= 100
    }

    fn assignment(
        &self,
        slot: usize,
        mode: &str,
        session_modes: AllocationSessionModes,
    ) -> AllocationSlot {
        let orca_agent = orca_agent_for_engine(&self.tier.engine, self.engine);
        let model = self.engine.model.clone().unwrap_or_default();
        let ultracode = orca_agent == "claude"
            && mode == "write"
            && session_modes.claude_ultracode
            && !modes::is_haiku_model(&model);
        AllocationSlot {
            slot,
            engine: self.tier.engine.clone(),
            orca_agent,
            model,
            pool: self.tier.pool.clone(),
            remaining_percent: self.tier.remaining_percent,
            pace: self.tier.pace_status.clone(),
            emergency: self.emergency(),
            ultracode,
            recommended_effort: ultracode.then_some("xhigh"),
        }
    }
}

fn pool_row(p: &PoolStatus, excluded: bool, eligible: bool) -> PoolCapacityRow {
    let reason = if excluded {
        "제외 설정"
    } else if p.in_cooldown {
        "대기 중"
    } else if p.max_slots == Some(0) {
        "잔여량 보호 또는 상한 0"
    } else if !eligible {
        "대상 엔진 없음"
    } else if p.available_slots == Some(0) {
        "모두 사용 중"
    } else if p.stale || p.remaining_percent.is_none() {
        "최근 잔여량 미확인"
    } else if p.pace.weekly_protected {
        "주간 한도 보호"
    } else {
        "배정 가능"
    };
    PoolCapacityRow {
        pool: p.pool.clone(),
        remaining_percent: p.remaining_percent,
        pace: p.pace.status.clone(),
        in_cooldown: p.in_cooldown,
        stale: p.stale,
        excluded,
        active_workers: p.active_workers,
        reserved_slots: p.reserved_slots,
        max_slots: p.max_slots.unwrap_or_default(),
        available_slots: p.available_slots.unwrap_or_default(),
        assigned_here: 0,
        reason,
    }
}

fn distribute(
    args: &AllocateArgs,
    candidates: &[Candidate<'_>],
    rows: &mut BTreeMap<String, PoolCapacityRow>,
    target: usize,
    penalty: u8,
    boosts: &BoostStore,
    session_modes: AllocationSessionModes,
) -> Vec<AllocationSlot> {
    let mut assignments = Vec::new();
    for slot in 1..=target {
        let best = candidates
            .iter()
            .filter_map(|c| {
                let row = rows.get(&c.tier.pool)?;
                if row.assigned_here >= row.available_slots {
                    return None;
                }
                let eff =
                    boosts.effective_for_engine_if_fresh(&c.tier.engine, &c.tier.pool, row.stale);
                let boost_active = eff.active && !is_boost_hard_floored(c.tier.remaining_percent);
                let overrides_priority = boost_overrides_priority(boost_active, eff.score_bonus);
                let overflow = c.emergency() && !args.include_emergency && !overrides_priority;
                let effective_priority = if overrides_priority {
                    c.engine.priority.min(0)
                } else {
                    c.engine.priority
                };
                let load = row
                    .active_workers
                    .saturating_add(row.reserved_slots)
                    .saturating_add(row.assigned_here);
                let score = c.base + if boost_active { eff.score_bonus } else { 0.0 }
                    - crate::quota::load_penalty(load, penalty)
                    - f64::from(effective_priority);
                Some((overflow, score, c))
            })
            .min_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| b.1.total_cmp(&a.1))
                    .then_with(|| a.2.tier.engine.cmp(&b.2.tier.engine))
            });
        let Some((_, _, chosen)) = best else { break };
        if let Some(row) = rows.get_mut(&chosen.tier.pool) {
            row.assigned_here += 1;
        }
        assignments.push(chosen.assignment(slot, &args.mode, session_modes));
    }
    assignments
}

struct SlotContext<'a> {
    cfg: &'a AllocationConfig,
    excluded: &'a BTreeSet<String>,
    boosts: &'a BoostStore,
    extra: &'a Counts,
    session_modes: AllocationSessionModes,
}

struct PlanContext<'a> {
    cfg: &'a ChainHomeConfig,
    workdir: &'a Path,
    dir: &'a Path,
    modes: &'a SessionModes,
}

fn plan_allocations(
    args: &AllocateArgs,
    ctx: &PlanContext<'_>,
    mut pools: Pools,
    engines: &BTreeMap<String, EngineConfig>,
    counts: Counts,
) -> io::Result<AllocationPlan> {
    quota::validate_tier(&args.tier)?;
    if !matches!(args.mode.as_str(), "readonly" | "write") {
        return Err(invalid("invalid worker mode"));
    }
    let ownership = prepare_path_ownership(ctx.workdir, &args.path)?;
    let write_ownership = (args.reserve && args.mode == "write")
        .then_some(ownership.as_ref())
        .flatten();
    let excluded = runner::excluded_pools(ctx.cfg, ctx.workdir, &args.exclude_pool);
    let cfg = &ctx.cfg.allocation;
    let boosts = BoostStore::load(ctx.dir, ledger::now())?;
    let mut candidates = Vec::new();
    for (name, engine) in engines {
        if engine.tier != args.tier {
            continue;
        }
        let tier = TierCandidate::from_engine(name, engine, &pools);
        let stale = pools.get(&tier.pool).is_some_and(|s| s.stale);
        if engine.priority >= 100 && args.tasks.is_none() && !args.include_emergency {
            let eff = boosts.effective_for_engine_if_fresh(name, &tier.pool, stale);
            let boost_promotes = boost_overrides_priority(
                eff.active && !is_boost_hard_floored(tier.remaining_percent),
                eff.score_bonus,
            );
            if tier.in_cooldown || !boost_promotes {
                continue;
            }
        }
        if pools.contains_key(&tier.pool)
            && !excluded.contains(&tier.pool)
            && crate::policy::repo_rule_denies_engine(
                ctx.workdir,
                &ctx.cfg.policy.repo_model_rules,
                name,
                &tier.pool,
                engine.model.as_deref(),
                &args.mode,
            )
            .is_none()
            && runner::Engines::ready(engine, ctx.workdir)
        {
            let base = tier.base_score(pools.get(&tier.pool));
            candidates.push(Candidate { tier, engine, base });
        }
    }
    let session_modes = AllocationSessionModes::from(ctx.modes);
    // Probes and readiness checks may invoke other programs. Only lock the local transaction.
    let calculate = || {
        let mut store = Reservations::load(ctx.dir, ledger::now())?;
        let active_engines: Vec<_> = candidates
            .iter()
            .map(|c| (c.tier.engine.as_str(), c.tier.pool.as_str()))
            .collect();
        let extra = populate(
            &live_workers(ctx.dir)?,
            &mut pools,
            cfg,
            counts,
            &store,
            &boosts,
            &active_engines,
        );
        let slot_ctx = SlotContext {
            cfg,
            excluded: &excluded,
            boosts: &boosts,
            extra: &extra,
            session_modes,
        };
        let mut plan = allocate_slots(args, &pools, &candidates, &slot_ctx);
        if args.reserve {
            store.reserve(
                ctx.dir,
                &mut plan,
                cfg.reservation_ttl_sec,
                ledger::now(),
                write_ownership,
            )?;
        }
        Ok(plan)
    };
    if args.reserve {
        locked(ctx.dir, calculate)
    } else {
        calculate()
    }
}

fn allocate_slots(
    args: &AllocateArgs,
    pools: &Pools,
    candidates: &[Candidate<'_>],
    ctx: &SlotContext<'_>,
) -> AllocationPlan {
    let mut extra_boost_slots = 0usize;
    let mut rows = BTreeMap::new();
    let (mut active, mut reserved, mut available) = (0usize, 0usize, 0usize);
    for (name, p) in pools {
        let eligible = candidates.iter().any(|c| c.tier.pool == *name);
        let row = pool_row(p, ctx.excluded.contains(name), eligible);
        active = active.saturating_add(row.active_workers);
        reserved = reserved.saturating_add(row.reserved_slots);
        if eligible && !row.excluded {
            extra_boost_slots =
                extra_boost_slots.saturating_add(ctx.extra.get(name).copied().unwrap_or_default());
            available = available.saturating_add(row.available_slots);
        }
        rows.insert(name.clone(), row);
    }
    let effective_total_cap = ctx
        .cfg
        .max_total_concurrent
        .saturating_add(extra_boost_slots)
        .min(MAX_BOOST_SLOTS.max(ctx.cfg.max_total_concurrent));
    let global_remaining = available_worker_slots(effective_total_cap, active, reserved);
    let total_available_slots = available.min(global_remaining);
    let target = args.tasks.unwrap_or(total_available_slots);
    let assignments = distribute(
        args,
        candidates,
        &mut rows,
        target.min(total_available_slots),
        ctx.cfg.active_load_penalty,
        ctx.boosts,
        ctx.session_modes,
    );
    AllocationPlan {
        tier: args.tier.clone(),
        mode: args.mode.clone(),
        requested_tasks: args.tasks,
        allocated_count: assignments.len(),
        unallocated_count: target.saturating_sub(assignments.len()),
        total_active_workers: active,
        total_reserved_slots: reserved,
        total_available_slots,
        max_total_concurrent: effective_total_cap,
        session_modes: ctx.session_modes,
        reservation_id: None,
        owned_paths: Vec::new(),
        assignments,
        pools: rows.into_values().collect(),
    }
}

fn print_plan(plan: &AllocationPlan) {
    println!(
        "{} / {}   가동 {} · 예약 {} · 전체 상한 {} · 배정 가능 {}",
        plan.tier,
        plan.mode,
        plan.total_active_workers,
        plan.total_reserved_slots,
        plan.max_total_concurrent,
        plan.total_available_slots
    );
    println!("풀                   잔여   가동   예약   상한   여유   배정   상태");
    for row in &plan.pools {
        println!(
            "{:<20} {:>4} {:>5} {:>6} {:>6} {:>6} {:>6}   {}",
            row.pool,
            quota::percent(row.remaining_percent),
            row.active_workers,
            row.reserved_slots,
            row.max_slots,
            row.available_slots,
            row.assigned_here,
            row.reason
        );
    }
    println!(
        "배정 {}건 · 미배정 {}건",
        plan.allocated_count, plan.unallocated_count
    );
    for a in &plan.assignments {
        let emergency = if a.emergency { " (비상)" } else { "" };
        let hint = if a.ultracode {
            " [ultracode/xhigh]"
        } else {
            ""
        };
        println!(
            "{}. {} / {}{}  {}{}",
            a.slot, a.engine, a.pool, emergency, a.model, hint
        );
    }
    if let Some(id) = &plan.reservation_id {
        println!("예약 ID {id}");
    }
}

pub fn run(args: AllocateArgs) -> io::Result<()> {
    let dir = state_dir_path();
    if args.clear_reservations || args.release.is_some() {
        let count = release(&dir, args.release.as_deref())?;
        if args.json {
            return status::print_json(&json!({"released": count, "reservationId": args.release}));
        }
        println!("예약 {count}건 해제");
        return Ok(());
    }
    let workdir = resolve_path(&args.workdir, None);
    if !workdir.is_dir() {
        return Err(invalid("worker directory unavailable"));
    }
    let cfg = load_config(find_git_root(&workdir).as_deref())?;
    let engines = runner::engine_entries()?;
    let pools =
        quota::inspect_pools_with_orca(&dir, &workdir, &engines, args.refresh, !args.no_orca)?;
    let counts = working_counts(&workdir, args.no_orca);
    let session_modes = SessionModes::load_persistent(&config_dir_path(), &dir)?;
    let ctx = PlanContext {
        cfg: &cfg,
        workdir: &workdir,
        dir: &dir,
        modes: &session_modes,
    };
    let plan = plan_allocations(&args, &ctx, pools, &engines, counts)?;
    if args.json {
        return status::print_json(&plan);
    }
    print_plan(&plan);
    Ok(())
}

#[cfg(test)]
mod repo_policy_tests {
    use super::*;
    use crate::{policy::RepoModelRule, test_support::TempDir};
    use clap::Parser;

    #[derive(Parser)]
    struct Cmd {
        #[command(flatten)]
        args: AllocateArgs,
    }

    #[test]
    fn conditional_repo_rule_preserves_allowed_engine_and_blocks_agy_3p_family() -> io::Result<()> {
        let tmp = TempDir::new();
        let repo = tmp.0.join("secret-billing");
        fs::create_dir_all(&repo)?;
        let command = std::env::current_exe()?.to_string_lossy().into_owned();
        let mut pools = Pools::new();
        let mut engines = BTreeMap::new();
        for (name, pool, model) in [
            ("claude-audit", "anthropic", "claude-opus-4-6"),
            ("agy-claude", "agy-3p", "claude-sonnet-4-6"),
            ("codex", "openai", "gpt-5.4"),
        ] {
            pools.insert(
                pool.into(),
                PoolStatus {
                    pool: pool.into(),
                    remaining_percent: Some(90.0),
                    ..Default::default()
                },
            );
            engines.insert(
                name.into(),
                EngineConfig {
                    tier: "deep".into(),
                    provider_pool: pool.into(),
                    command: command.clone(),
                    model: Some(model.into()),
                    ..Default::default()
                },
            );
        }
        let mut cfg = ChainHomeConfig::default();
        cfg.policy.repo_model_rules.push(RepoModelRule {
            repo_pattern: "*secret-billing*".into(),
            deny_pools: vec!["anthropic".into()],
            deny_models: vec!["claude-*".into()],
            allow_engines: vec!["claude-audit".into()],
            allow_modes: vec!["readonly".into()],
        });
        let modes = SessionModes::default();
        let ctx = PlanContext {
            cfg: &cfg,
            workdir: &repo,
            dir: &tmp.0,
            modes: &modes,
        };
        let ro_cmd = Cmd::try_parse_from(["allocate", "--mode", "readonly", "--tasks", "4"])
            .map_err(io::Error::other)?;
        let ro_plan = plan_allocations(&ro_cmd.args, &ctx, pools.clone(), &engines, Counts::new())?;
        let ro_names: BTreeSet<_> = ro_plan
            .assignments
            .iter()
            .map(|a| a.engine.as_str())
            .collect();
        assert!(ro_names.contains("claude-audit"));
        assert!(ro_names.contains("codex"));
        assert!(!ro_names.contains("agy-claude"));

        let wr_cmd = Cmd::try_parse_from(["allocate", "--mode", "write", "--tasks", "4"])
            .map_err(io::Error::other)?;
        let wr_plan = plan_allocations(&wr_cmd.args, &ctx, pools, &engines, Counts::new())?;
        assert!(wr_plan.assignments.iter().all(|a| a.engine == "codex"));
        Ok(())
    }
}
