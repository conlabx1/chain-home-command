mod codex;
mod guard;
mod listing;
pub(crate) mod process;
mod tree;

use crate::{
    classifier::combined_protected_paths,
    config::{
        config_dir_path, load_config, load_engine_config, state_dir_path, ChainHomeConfig,
        EngineConfig, ProtectedPathConfig,
    },
    http_api,
    ledger::{
        append_event, now, remove_active_run, revoke_leaf_token, write_active_run, ActiveRunRecord,
        LedgerEvent, WorkerRunSummary,
    },
    paths::{find_git_root, resolve_path},
    quota::{self, TierCandidate},
    static_audit::{evaluate_static_audit, DiffOptions},
    status::print_json,
};
use chrono::Utc;
use clap::Args;
use guard::{is_protected_path, resolve_excluded_pools, AttemptOutcome, AttemptPolicy};
pub use listing::engines;
pub(crate) use listing::{engine_list, inspect_engine_pools, EngineRow};
pub(crate) use process::{
    claude_error_limits, collect_output, executable, process_group, ClaudeRateLimitEvent,
};
use process::{Invocation, Output};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};
use tree::Tree;

pub(crate) const CLIS: [&str; 4] = ["codex", "claude", "agy", "gemini"];

#[derive(Args)]
pub struct RunArgs {
    #[arg(long, help = "워커 엔진 이름 또는 별칭(auto는 자동 선택)")]
    engine: Option<String>,
    #[arg(
        long,
        value_name = "lite|fast|deep|security",
        help = "잔여 한도와 최근 사용량으로 등급 내 엔진 자동 선택"
    )]
    tier: Option<String>,
    #[arg(
        long = "exclude-pool",
        value_name = "POOL",
        help = "라우팅 및 실행에서 제외할 프로바이더 풀 (반복 지정 가능)"
    )]
    exclude_pool: Vec<String>,
    #[arg(long, help = "워커 모드: readonly(검토) 또는 write(수정)")]
    mode: Option<String>,
    #[arg(long, help = "워커를 실행할 작업 디렉터리")]
    workdir: Option<String>,
    #[arg(
        long,
        conflicts_with = "prompt",
        help = "워커에게 전달할 프롬프트 파일"
    )]
    prompt_file: Option<String>,
    #[arg(long, help = "워커에게 전달할 프롬프트 문구")]
    prompt: Option<String>,
    #[arg(long, help = "HTTP 쓰기 워커가 반환한 패치를 검사한 뒤 적용")]
    apply_patch: bool,
    #[arg(
        long,
        help = "오너 승인을 받은 대량 삭제에서만 과도한 파일 삭제 가드 해제"
    )]
    allow_deletions: bool,
    #[arg(long, help = "실행 장부에 연결할 대화 ID")]
    conversation_id: Option<String>,
    #[arg(long, help = "워커에서 사용할 모델 이름")]
    model: Option<String>,
    #[arg(
        num_args = 4,
        value_names = ["ENGINE", "MODE", "WORKDIR", "PROMPT_FILE"],
        conflicts_with_all = ["engine", "tier", "mode", "workdir", "prompt", "prompt_file"],
        help = "엔진, 모드, 작업 디렉터리, 프롬프트 파일을 순서대로 지정"
    )]
    positional: Vec<String>,
}

pub(crate) struct Engines {
    entries: BTreeMap<String, EngineConfig>,
    aliases: BTreeMap<String, String>,
}

fn unavailable(message: &str, excluded: &BTreeSet<String>) -> io::Error {
    if excluded.is_empty() {
        io::Error::other(message.to_owned())
    } else {
        io::Error::other(format!(
            "{message} (excluded pools: {})",
            excluded.iter().cloned().collect::<Vec<_>>().join(", ")
        ))
    }
}

impl Engines {
    fn new(cfg: &BTreeMap<String, EngineConfig>) -> io::Result<Self> {
        let mut entries: BTreeMap<String, _> = CLIS
            .into_iter()
            .map(|name| (name.into(), process::cli(name)))
            .collect();
        for name in http_api::BUILTINS {
            let builtin = http_api::builtin(name)
                .ok_or_else(|| io::Error::other("unknown built-in HTTP engine"))?;
            entries.insert(name.into(), builtin);
        }
        for (name, cfg) in cfg {
            let mut custom = cfg.clone();
            if let Some(builtin) = entries.get(name) {
                if custom.leaf_token.is_none() {
                    custom.leaf_token = builtin.leaf_token;
                }
                if custom.kind.is_empty() {
                    custom.kind = builtin.kind.clone();
                }
                if custom.kind == "http" {
                    for (field, default) in [
                        (&mut custom.endpoint, &builtin.endpoint),
                        (&mut custom.provider, &builtin.provider),
                        (&mut custom.api_key_env, &builtin.api_key_env),
                    ] {
                        if field.is_empty() {
                            field.clone_from(default);
                        }
                    }
                    if custom.model.is_none() {
                        custom.model.clone_from(&builtin.model);
                    }
                } else if custom.command.is_empty() {
                    custom.command = builtin.command.clone();
                    if custom.args.is_empty() {
                        custom.args = builtin.args.clone();
                    }
                    if custom.args_readonly.is_empty() {
                        custom.args_readonly = builtin.args_readonly.clone();
                    }
                    if custom.args_write.is_empty() {
                        custom.args_write = builtin.args_write.clone();
                    }
                }
            }
            if custom.kind.is_empty() {
                custom.kind = "cli".into();
            }
            if !matches!(custom.kind.as_str(), "cli" | "http") {
                return Err(io::Error::other("unknown engine kind"));
            }
            custom.provider_pool = custom.effective_pool(name).trim().to_ascii_lowercase();
            entries.insert(name.clone(), custom);
        }
        let mut aliases = BTreeMap::new();
        for (name, engine) in &entries {
            for alias in &engine.aliases {
                if alias == "auto"
                    || entries.contains_key(alias)
                    || aliases.insert(alias.clone(), name.clone()).is_some()
                {
                    return Err(io::Error::other("duplicate engine alias"));
                }
            }
        }
        Ok(Self { entries, aliases })
    }
    fn resolve(&self, name: &str) -> io::Result<(&str, &EngineConfig)> {
        let key = self.aliases.get(name).map_or(name, String::as_str);
        self.entries
            .get_key_value(key)
            .map(|(n, e)| (n.as_str(), e))
            .ok_or_else(|| io::Error::other("unknown worker engine"))
    }
    pub(crate) fn ready(engine: &EngineConfig, dir: &Path) -> bool {
        if engine.kind == "http" {
            http_api::ready(engine, dir)
        } else {
            executable(&engine.command, dir).is_some()
        }
    }
    fn auto(
        &self,
        mode: &str,
        dir: &Path,
        untiered_only: bool,
        excluded: &BTreeSet<String>,
    ) -> io::Result<&str> {
        for (kind, defaults) in [
            ("cli", CLIS.as_slice()),
            ("http", http_api::BUILTINS.as_slice()),
        ] {
            if kind == "http" && mode == "write" {
                break;
            }
            let custom = self
                .entries
                .keys()
                .map(String::as_str)
                .filter(|name| !defaults.contains(name));
            for name in defaults.iter().copied().chain(custom) {
                let e = &self.entries[name];
                if e.kind == kind
                    && e.tier != "security"
                    && (!untiered_only || e.tier.is_empty())
                    && !excluded.contains(&e.effective_pool(name).trim().to_ascii_lowercase())
                    && Self::ready(e, dir)
                {
                    return Ok(name);
                }
            }
        }
        Err(unavailable("no available worker engine", excluded))
    }
    fn route(&self, tier: &str, ctx: &RunContext, patch: bool) -> io::Result<Vec<TierCandidate>> {
        let (mode, dir, excluded) = (ctx.mode.as_str(), ctx.dir.as_path(), &ctx.excluded);
        let state = state_dir_path();
        let mut pools = quota::inspect_pools(&state, dir, &self.entries, false)?;
        let boosts = crate::boost::BoostStore::load(&state, now())?;
        let tiered = self.entries.values().any(|e| e.tier == tier);
        let ready: Vec<_> = self
            .entries
            .iter()
            .filter(|(name, e)| {
                !tiered
                    || (e.tier == tier
                        && e.supports_mode(mode, patch)
                        && !excluded.contains(&e.effective_pool(name).trim().to_ascii_lowercase())
                        && Self::ready(e, dir))
            })
            .map(|(n, e)| (n.as_str(), e))
            .collect();
        let engine_pools: Vec<_> = ready
            .iter()
            .map(|(name, e)| e.effective_pool(name))
            .collect();
        let active_engines: Vec<_> = ready
            .iter()
            .zip(&engine_pools)
            .map(|((name, _), pool)| (*name, pool.as_str()))
            .collect();
        crate::allocate::overlay_live_occupancy(
            &state,
            dir,
            &mut pools,
            &ctx.cfg,
            &boosts,
            &active_engines,
        )?;
        if !tiered {
            if tier == "security" {
                return Err(io::Error::other("no security tier engine configured"));
            }
            let name = self.auto(mode, dir, true, excluded)?;
            let mut candidate = TierCandidate::from_engine(name, &self.entries[name], &pools);
            candidate.pace_adjustment = 0.0;
            return Ok(vec![candidate]);
        }
        let ranked = quota::select_tier_candidates_with_boosts(
            tier,
            mode,
            patch,
            &ready,
            &pools,
            ctx.cfg.allocation.active_load_penalty,
            &boosts,
        )
        .map_err(|err| unavailable(&err.to_string(), excluded))?;
        if ranked.is_empty() {
            return Err(unavailable(
                &format!("no ready {tier} tier engine for {mode} mode"),
                excluded,
            ));
        }
        Ok(ranked)
    }
}

pub(crate) fn engine_entries() -> io::Result<BTreeMap<String, EngineConfig>> {
    Ok(Engines::new(&load_engine_config()?)?.entries)
}

struct Active {
    dir: PathBuf,
    worker: WorkerRunSummary,
    active_record: ActiveRunRecord,
    started: Instant,
    pending: bool,
    pid: Option<u32>,
    temp: Option<PathBuf>,
}
impl Active {
    fn track_child(&mut self, pid: Option<u32>) {
        self.pid = pid;
        self.active_record.child_pid = pid;
        self.touch_activity();
    }

    fn record_stall(&mut self) -> io::Result<()> {
        self.worker.timestamp = now();
        self.worker.stall_recoveries = self.worker.stall_recoveries.saturating_add(1);
        self.event("worker_stall")
    }

    fn touch_activity(&mut self) {
        self.active_record.last_activity_at = now();
        if let Err(e) = write_active_run(&self.dir, &self.active_record) {
            eprintln!("chain-home: {e}");
        }
    }

    fn cleanup(&mut self) -> io::Result<()> {
        if let Some(pid) = self.pid.take() {
            process::kill_tree(pid);
        }
        if let Err(e) = remove_active_run(&self.dir, &self.worker.run_id) {
            eprintln!("chain-home: {e}");
        }
        if let Some(p) = self.temp.take() {
            fs::remove_file(p)?;
        }
        revoke_leaf_token(&self.dir, &self.worker.run_id)
    }
    fn event(&self, name: &str) -> io::Result<()> {
        append_event(
            &self.dir,
            &LedgerEvent {
                event: name.into(),
                worker: self.worker.clone(),
                ..Default::default()
            },
        )
    }
    fn finish(&mut self, verdict: &str, code: i32) -> io::Result<()> {
        self.cleanup()?;
        self.worker.change_verdict = verdict.into();
        self.worker.exit_code = Some(code);
        self.worker.timestamp = now();
        self.worker.duration_sec = self.started.elapsed().as_secs_f64();
        self.event("worker_run")?;
        self.pending = false;
        Ok(())
    }

    fn observe_models(&mut self, model: &str, observed: &[String]) -> Option<String> {
        let mismatch = process::detect_model_mismatch(model, observed);
        self.worker.requested_model = model.into();
        self.worker.actual_model = mismatch
            .as_ref()
            .or(observed.last())
            .cloned()
            .unwrap_or_default();
        self.worker.model_downgraded = mismatch.is_some();
        mismatch
    }

    fn record_deletion_guard(&mut self) -> io::Result<()> {
        self.worker.timestamp = now();
        self.worker.deletion_guarded = true;
        self.event("worker_deletion_guard")?;
        self.worker.deletion_guarded = false;
        Ok(())
    }

    fn record_downgrade(&mut self) -> io::Result<()> {
        self.worker.timestamp = now();
        self.event("worker_model_downgrade")?;
        self.worker.model_downgraded = false;
        self.worker.actual_model.clear();
        Ok(())
    }
}

struct Run(Arc<Mutex<Active>>);
impl Run {
    fn lock(&self) -> MutexGuard<'_, Active> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }
    fn id(&self) -> String {
        self.lock().worker.run_id.clone()
    }
    fn update_active(&self, engine: &str, model: &str, pool: &str, child_pid: Option<u32>) {
        let mut state = self.lock();
        state.worker.engine = engine.into();
        state.worker.requested_model.clear();
        state.worker.actual_model.clear();
        state.worker.model_downgraded = false;
        state.worker.deletion_guarded = false;
        state.active_record.engine = engine.into();
        state.active_record.model = model.into();
        state.active_record.provider_pool = pool.into();
        state.active_record.session_modes.clear();
        state.track_child(child_pid);
    }
    pub(super) fn set_session_modes(&self, modes: Vec<String>) {
        let mut state = self.lock();
        state.active_record.session_modes = modes;
        if let Err(e) = write_active_run(&state.dir, &state.active_record) {
            eprintln!("chain-home: {e}");
        }
    }

    fn start(
        worker: WorkerRunSummary,
        tier: &str,
        engine: &EngineConfig,
        model: &str,
    ) -> io::Result<Self> {
        let active_record = ActiveRunRecord {
            run_id: worker.run_id.clone(),
            conversation_id: worker.conversation_id.clone(),
            engine: worker.engine.clone(),
            model: selected_model(engine, model).into(),
            tier: tier.into(),
            provider_pool: engine.effective_pool(&worker.engine),
            mode: worker.mode.clone(),
            workdir: worker.workdir.clone(),
            branch: worker.branch.clone(),
            pid: std::process::id(),
            child_pid: None,
            started_at: worker.timestamp,
            last_activity_at: worker.timestamp,
            session_modes: Vec::new(),
        };
        let active = Arc::new(Mutex::new(Active {
            dir: state_dir_path(),
            worker,
            active_record,
            started: Instant::now(),
            pending: false,
            pid: None,
            temp: None,
        }));
        let signal = Arc::clone(&active);
        ctrlc::set_handler(move || {
            let mut s = signal.lock().unwrap_or_else(|p| p.into_inner());
            if s.pending {
                if let Err(e) = s.finish("INTERRUPTED", 130) {
                    eprintln!("chain-home: {e}");
                }
                eprintln!(
                    "[WORKER-CHANGE-VERDICT] INTERRUPTED\n[ORCH-RUN-ID] {}",
                    s.worker.run_id
                );
            }
            std::process::exit(130);
        })
        .map_err(|_| io::Error::other("could not register interrupt handler"))?;
        let run = Self(active);
        {
            let mut s = run.lock();
            s.event("worker_start")?;
            s.pending = true;
            s.track_child(None);
        }
        Ok(run)
    }

    fn prompt_file(&self, text: &str) -> io::Result<PathBuf> {
        let mut state = self.lock();
        if let Some(path) = &state.temp {
            return Ok(path.clone());
        }
        let path =
            env::temp_dir().join(format!("chain-home-prompt-{:032x}", rand::random::<u128>()));
        let mut opts = fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path)?;
        state.temp = Some(path.clone());
        file.write_all(text.as_bytes())?;
        Ok(path)
    }
}
impl Drop for Run {
    fn drop(&mut self) {
        let mut state = self.lock();
        if state.pending {
            if let Err(e) = state.finish("INTERRUPTED", 2) {
                eprintln!("chain-home: {e}");
            }
        }
    }
}

fn selected_model<'a>(engine: &'a EngineConfig, requested: &'a str) -> &'a str {
    if requested.is_empty() {
        engine.model.as_deref().unwrap_or_default()
    } else {
        requested
    }
}

fn execute_attempt(
    canonical: &str,
    engine: &EngineConfig,
    request: &Invocation<'_>,
    run: &Run,
    policy: &AttemptPolicy<'_>,
    model: &str,
    pool: &str,
) -> io::Result<Output> {
    run.update_active(canonical, model, pool, None);
    if engine.kind == "http" {
        Ok(
            match http_api::execute(
                engine,
                request.mode,
                request.dir,
                request.prompt,
                model,
                policy.patch,
                policy.protected_paths,
            ) {
                Ok(text) => Output {
                    code: 0,
                    stdout: text + "\n",
                    ..Default::default()
                },
                Err(e) => Output {
                    code: 2,
                    stderr: format!("{e}\n"),
                    ..Default::default()
                },
            },
        )
    } else {
        let mut engine = engine.clone();
        if CLIS.contains(&canonical)
            && !model.is_empty()
            && !engine.args_for(request.mode).any(|s| s.contains("{model}"))
        {
            engine.args.extend(["--model".into(), model.into()]);
        }
        Invocation {
            engine: canonical,
            model,
            ..*request
        }
        .cli(&engine, run)
    }
}

fn record_limits(
    output: &Output,
    state_dir: &Path,
    pool: &str,
    engine: &EngineConfig,
    routed: bool,
) -> io::Result<bool> {
    if !output.rate_limit_events.is_empty() {
        quota::record_claude_stream_events(state_dir, pool, &output.rate_limit_events)?;
    }
    let limited = output.limit_hit(engine, routed)?;
    if limited {
        quota::record_limit_hit(
            state_dir,
            pool,
            output.reset_time(now()),
            "limit hit during worker run",
        )?;
    }
    Ok(limited)
}

fn attempts(
    registry: &Engines,
    tier_queue: &[TierCandidate],
    request: &Invocation<'_>,
    run: &Run,
    policy: AttemptPolicy<'_>,
) -> io::Result<AttemptOutcome> {
    let state_dir = run.lock().dir.clone();
    let mut name = request.engine;
    let mut stall_retries = 0u32;
    let mut seen = BTreeSet::new();
    let routed = !tier_queue.is_empty();
    loop {
        let (canonical, engine) = registry.resolve(name)?;
        seen.insert(canonical.to_string());
        let model = selected_model(engine, request.model);
        let pool = engine.effective_pool(canonical);
        let attempt = Invocation {
            idle_timeout: policy.effective_idle_timeout(engine),
            ..*request
        };
        let output = execute_attempt(canonical, engine, &attempt, run, &policy, model, &pool)?;
        if output.stalled {
            let idle_sec = output.idle_sec;
            let mode = request.mode;
            eprintln!("[ORCH-WORKER-STALL] engine={canonical} idle_sec={idle_sec} mode={mode}");
            if let Some(trip) = policy.inspect_deletion(mode, &pool)? {
                trip.warn(canonical, &pool);
                eprintln!("[ORCH-STALL-HALT] engine={canonical} idle_sec={idle_sec} mode={mode}");
                run.lock().worker.stalled = true;
                output.print();
                return Ok(AttemptOutcome::DeletionBlocked);
            }
            let Some(recovery) =
                policy.stall_recovery(mode, &pool, tier_queue, &seen, stall_retries)?
            else {
                eprintln!("[ORCH-STALL-HALT] engine={canonical} idle_sec={idle_sec} mode={mode}");
                run.lock().worker.stalled = true;
                output.print();
                return Ok(AttemptOutcome::Completed(output.code));
            };
            run.lock().record_stall()?;
            stall_retries += 1;
            name =
                recovery.next_engine(canonical, idle_sec, stall_retries, policy.max_stall_retries);
            continue;
        }
        let mismatch = run.lock().observe_models(model, &output.observed_models);
        let limited = record_limits(&output, &state_dir, &pool, engine, routed)?;
        if let Some(actual) = &mismatch {
            eprintln!(
                "[ORCH-MODEL-DOWNGRADE] engine={canonical} requested={model} actual={actual}"
            );
        }
        if let Some(trip) = policy.inspect_deletion(request.mode, &pool)? {
            trip.warn(canonical, &pool);
            if routed && trip.clean_rollback {
                if let Some(next) = policy.alternate_pool_target(&pool, tier_queue, &seen) {
                    if mismatch.is_some() {
                        run.lock().record_downgrade()?;
                    }
                    run.lock().record_deletion_guard()?;
                    eprintln!("[ORCH-DELETION-REROUTE] {canonical} -> {} (deleted_files={} deleted_lines={} restored={})",
                        next.engine, trip.deleted_files.len(), trip.deleted_lines, trip.restored_files.len());
                    name = &next.engine;
                    continue;
                }
            }
            output.print();
            return Ok(AttemptOutcome::DeletionBlocked);
        }
        if let Some(actual) = &mismatch {
            if routed && policy.safe_to_retry(request.mode)? {
                if let Some(next) = policy.alternate_pool_target(&pool, tier_queue, &seen) {
                    run.lock().record_downgrade()?;
                    eprintln!("[ORCH-DOWNGRADE-REROUTE] {canonical} -> {} (requested={model} actual={actual})", next.engine);
                    name = &next.engine;
                    continue;
                }
            }
        }
        output.print();
        if !limited {
            return Ok(AttemptOutcome::Completed(output.code));
        }
        let Some(next) = policy.limit_fallback(registry, canonical, engine, tier_queue, &seen)?
        else {
            return Ok(AttemptOutcome::Completed(output.code));
        };
        if mismatch.is_some() {
            run.lock().record_downgrade()?;
        }
        println!("[ORCH-FALLBACK] {canonical} -> {next}");
        name = next;
    }
}

struct RunContext {
    name: String,
    mode: String,
    dir: PathBuf,
    root: Option<PathBuf>,
    _repo_lock: Option<fs::File>,
    cfg: ChainHomeConfig,
    excluded: BTreeSet<String>,
    protected_paths: Vec<ProtectedPathConfig>,
    prompt_file: Option<PathBuf>,
}

pub(crate) fn excluded_pools(
    cfg: &ChainHomeConfig,
    dir: &Path,
    cli: &[String],
) -> BTreeSet<String> {
    // Hook exemptions do not cancel a registered project's pool exclusions.
    let classification = crate::classifier::classify_path(&dir.to_string_lossy(), None, cfg, false);
    let project = classification
        .project
        .as_deref()
        .or_else(|| crate::classifier::registered_match(dir, None, cfg).map(|(name, _)| name))
        .and_then(|name| cfg.registered_projects.get(name));
    resolve_excluded_pools(cfg, project, cli)
}

fn prepare_run(args: &RunArgs) -> io::Result<RunContext> {
    if let Some(parent_id) = env::var("CHAIN_HOME_RUN_ID")
        .ok()
        .filter(|id| !id.is_empty() && crate::ledger::is_active_run_alive(&state_dir_path(), id))
    {
        return Err(io::Error::other(format!(
            "nested chain-home run is refused inside active worker {parent_id}; edit files directly instead of spawning another worker"
        )));
    }
    if args.tier.is_some() && args.engine.as_deref().is_some_and(|e| e != "auto") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot combine --tier with an explicit --engine",
        ));
    }
    let mut pos = args.positional.iter().cloned();
    let required = |s: Option<String>, message| {
        s.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, message))
    };
    let name = if let Some(tier) = args.tier.as_deref() {
        quota::validate_tier(tier)?;
        "auto".into()
    } else {
        required(args.engine.clone().or_else(|| pos.next()), "missing engine")?
    };
    let mode = required(args.mode.clone().or_else(|| pos.next()), "missing mode")?;
    if !matches!(mode.as_str(), "readonly" | "write") {
        return Err(io::Error::other("invalid worker mode"));
    }
    let dir = resolve_path(
        &required(
            args.workdir.clone().or_else(|| pos.next()),
            "missing workdir",
        )?,
        None,
    );
    if !dir.is_dir() {
        return Err(io::Error::other("worker directory unavailable"));
    }
    let root = find_git_root(&dir);
    let _repo_lock = root
        .as_deref()
        .map(|root| guard::lock_repo(&state_dir_path(), root, mode == "readonly"))
        .transpose()?;
    let cfg = load_config(root.as_deref())?;
    let excluded = excluded_pools(&cfg, &dir, &args.exclude_pool);
    let protected_paths = combined_protected_paths(&cfg)?;
    let blocked = |path: &Path| is_protected_path(path, &dir, root.as_deref(), &protected_paths);
    if blocked(&dir) {
        return Err(io::Error::other("worker directory is protected"));
    }
    let prompt_file = args
        .prompt_file
        .clone()
        .or_else(|| pos.next())
        .map(|s| resolve_path(&s, None));
    if prompt_file.as_deref().is_some_and(blocked) {
        return Err(io::Error::other("prompt file is protected"));
    }
    Ok(RunContext {
        name,
        mode,
        dir,
        root,
        _repo_lock,
        cfg,
        excluded,
        protected_paths,
        prompt_file,
    })
}

fn select_engine<'a>(
    ctx: &RunContext,
    registry: &'a Engines,
    tier_queue: &[TierCandidate],
    args: &RunArgs,
) -> io::Result<(&'a str, &'a EngineConfig)> {
    let name = if let (Some(tier), Some(first)) = (&args.tier, tier_queue.first()) {
        let pace = if !first.pace_status.is_empty() && first.pace_status != "unknown" {
            format!(" pace={}({:+.1})", first.pace_status, first.pace_adjustment)
        } else {
            String::new()
        };
        let boost = if first.boosted {
            format!(" boost=+{:.0}", first.boost_bonus)
        } else {
            String::new()
        };
        eprintln!(
            "[ORCH-ROUTE] tier={tier} engine={} pool={} remaining={}{}{boost}",
            first.engine,
            first.pool,
            quota::percent(first.remaining_percent),
            pace
        );
        &first.engine
    } else if ctx.name == "auto" {
        registry.auto(&ctx.mode, &ctx.dir, false, &ctx.excluded)?
    } else {
        &ctx.name
    };
    let (name, engine) = registry.resolve(name)?;
    let pool = engine.effective_pool(name);
    if ctx.excluded.contains(&pool.trim().to_ascii_lowercase()) {
        return Err(io::Error::other(format!(
            "engine '{name}' uses excluded pool '{pool}'"
        )));
    }
    if !engine.supports_mode(&ctx.mode, args.apply_patch) {
        return Err(io::Error::other(
            "--apply-patch is required for HTTP write mode",
        ));
    }
    Ok((name, engine))
}

fn conversation_id(id: Option<String>) -> String {
    id.filter(|s| !s.is_empty())
        .or_else(|| {
            [
                "ANTIGRAVITY_CONVERSATION_ID",
                "CLAUDE_SESSION_ID",
                "CHAIN_HOME_CONVERSATION_ID",
            ]
            .iter()
            .filter_map(|k| env::var(k).ok())
            .find(|s| !s.is_empty())
        })
        .unwrap_or_default()
}

pub fn run(args: RunArgs) -> io::Result<i32> {
    let ctx = prepare_run(&args)?;
    let registry = Engines::new(&load_engine_config()?)?;
    let tier_queue = args
        .tier
        .as_deref()
        .map(|tier| registry.route(tier, &ctx, args.apply_patch))
        .transpose()?
        .unwrap_or_default();
    let (name, engine) = select_engine(&ctx, &registry, &tier_queue, &args)?;
    let prompt = match (&ctx.prompt_file, args.prompt) {
        (Some(p), None) => fs::read_to_string(p)?,
        (None, Some(s)) => s,
        _ => return Err(io::Error::other("specify --prompt or --prompt-file")),
    };
    let before = ctx.root.as_deref().map(Tree::read).transpose()?;
    let id = format!(
        "ORCH-{}-{:04x}",
        Utc::now().format("%Y%m%d-%H%M%S"),
        rand::random::<u16>()
    );
    let model = args.model.as_deref().unwrap_or_default();
    let worker = WorkerRunSummary {
        run_id: id.clone(),
        conversation_id: conversation_id(args.conversation_id),
        mode: ctx.mode.clone(),
        workdir: ctx.dir.to_string_lossy().into(),
        engine: name.into(),
        timestamp: now(),
        branch: before
            .as_ref()
            .map(|tree| tree.branch.clone())
            .unwrap_or_default(),
        ..Default::default()
    };
    let tier = args.tier.as_deref().unwrap_or(&engine.tier);
    let session_modes =
        crate::modes::SessionModes::load_persistent(&config_dir_path(), &state_dir_path())?;
    let run = Run::start(worker, tier, engine, model)?;
    println!(
        "[PRE-STATUS] {}\n[ORCH-RUN-ID] {id}",
        before.as_ref().map_or("NOT_GIT_REPO", |s| &s.hash)
    );
    let req = Invocation {
        engine: name,
        idle_timeout: None,
        dir: &ctx.dir,
        prompt: &prompt,
        mode: &ctx.mode,
        prompt_file: ctx.prompt_file.as_deref(),
        model,
        session_modes: &session_modes,
    };
    let outcome = attempts(
        &registry,
        &tier_queue,
        &req,
        &run,
        AttemptPolicy {
            max_stall_retries: ctx.cfg.watchdog.worker_max_stall_retries,
            default_idle_timeout: (ctx.cfg.watchdog.enabled
                && ctx.cfg.watchdog.stall_timeout_sec > 0)
                .then(|| Duration::from_secs(ctx.cfg.watchdog.stall_timeout_sec)),
            patch: args.apply_patch,
            allow_deletions: args.allow_deletions,
            deletion_guard: &ctx.cfg.deletion_guard,
            dir: &ctx.dir,
            protected_paths: &ctx.protected_paths,
            excluded: &ctx.excluded,
            root: ctx.root.as_deref(),
            before: before.as_ref(),
        },
    );
    finalize_run(&ctx, &run, before.as_ref(), outcome)
}

fn finalize_run(
    ctx: &RunContext,
    run: &Run,
    before: Option<&Tree>,
    outcome: io::Result<AttemptOutcome>,
) -> io::Result<i32> {
    let (mut result, deletion_blocked) = match outcome {
        Ok(AttemptOutcome::Completed(code)) => (Ok(code), false),
        Ok(AttemptOutcome::DeletionBlocked) => (Ok(2), true),
        Err(e) => (Err(e), false),
    };
    let after = ctx.root.as_deref().map(Tree::read).transpose()?;
    let mut verdict = match (before, &after) {
        (Some(a), Some(b)) if a.hash == b.hash => "NO_CHANGES_DETECTED",
        (Some(_), Some(_)) if ctx.mode == "readonly" => "UNEXPECTED_CHANGES_IN_READONLY",
        (Some(_), Some(_)) => "CHANGES_DETECTED",
        _ => "NOT_GIT_REPO",
    };
    if deletion_blocked {
        verdict = "EXCESSIVE_DELETION";
        run.lock().worker.deletion_guarded = true;
    }
    if let (Some(dir), Some(tree), Some(prior)) = (ctx.root.as_ref(), after, before) {
        let blocked =
            |path: &Path| is_protected_path(path, &ctx.dir, Some(dir), &ctx.protected_paths);
        let files = tree.changed_files(dir, prior)?;
        for rel in &files {
            let path = dir.join(rel);
            if blocked(&path) || blocked(&resolve_path(&path.to_string_lossy(), None)) {
                eprintln!("[PROTECTED-PATH-VIOLATION] {rel}");
                verdict = "PROTECTED_PATH_VIOLATION";
                result = Ok(2);
            }
        }
        println!("[WORKER-CHANGE-VERDICT] {verdict}\n[POST-DIFF-STAT]");
        let stat = Tree::stat(dir, &prior.base)?;
        if stat.is_empty() {
            for path in &files {
                println!("{path}");
            }
        } else {
            print!("{stat}");
        }
        if tree.hash != prior.hash {
            let options = DiffOptions {
                base_ref: Some(prior.base.clone()),
                cached: false,
            };
            let audit = evaluate_static_audit(dir, &options, &ctx.cfg.static_audit);
            match audit {
                Ok(audit) => {
                    println!(
                        "[STATIC-DIFF-AUDIT] {}",
                        if audit.passed { "PASS" } else { "FAIL" }
                    );
                    for finding in audit.findings {
                        println!("{} [{}] {}", finding.path, finding.rule, finding.message);
                    }
                }
                Err(e) => {
                    println!("[STATIC-DIFF-AUDIT] FAIL");
                    eprintln!("chain-home: {e}");
                }
            }
        }
        let mut state = run.lock();
        state.worker.changed_files = files;
        state.worker.branch = tree.branch;
    } else {
        println!("[WORKER-CHANGE-VERDICT] {verdict}\n[POST-DIFF-STAT]");
    }
    let code = result.as_ref().copied().unwrap_or(2);
    run.lock().finish(verdict, code)?;
    println!("[ORCH-RUN-ID] {}", run.id());
    result
}
