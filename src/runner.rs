mod active;
mod attempts;
pub mod attestation;
mod codex;
pub(crate) mod gate;
pub(crate) mod guard;
mod handoff;
mod history;
mod listing;
mod preflight;
pub(crate) mod process;
pub(crate) mod redact;
mod registry;
pub(crate) mod scope;
pub(crate) mod tree;
mod tx_flow;

use crate::{
    classifier::combined_protected_paths,
    config::{
        config_dir_path, load_config, load_engine_config, state_dir_path, ChainHomeConfig,
        EngineConfig, ProtectedPathConfig, RegisteredProject,
    },
    ledger::{now, WorkerRunSummary},
    paths::{find_git_root, resolve_path},
    quota::{self, TierCandidate},
    static_audit::{evaluate_static_audit, DiffOptions},
    status::print_json,
};
use active::Run;
use attempts::{attempts, WorkflowLoopConfig};
use chrono::Utc;
use clap::Args;
pub use gate::truncate_head_tail;
pub(crate) use guard::is_protected_path;
use guard::{resolve_excluded_pools, AttemptOutcome, AttemptPolicy};
pub use handoff::{
    build_retry_prompt, compute_changed_file_hashes, load_handoff, run_handoff,
    sanitize_untrusted_field, save_handoff, FileHashEntry, HandoffArgs, HandoffBundle,
    HandoffReason,
};
pub use listing::engines;
pub(crate) use listing::{engine_list, filter_ui_engines, inspect_engine_pools, EngineRow};
use preflight::EngineHealthStore;
pub use preflight::{build_turn0_snapshot, run_preflight, PreflightArgs};
use process::Invocation;
pub(crate) use process::{
    claude_error_limits, collect_output, executable, kill_tree, process_group, ClaudeRateLimitEvent,
};
pub(crate) use registry::{engine_entries, Engines, CLIS};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs, io,
    path::{Path, PathBuf},
    time::Duration,
};
use tree::Tree;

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
        long,
        value_name = "CMD",
        help = "쓰기 워커 완료 후 실행할 검증 게이트 명령"
    )]
    gate: Option<String>,
    #[arg(
        long,
        value_enum,
        help = "쓰기 워커 완료 후 남은 버그 검사 차단 심각도(none, p0, p1, p2)"
    )]
    bug_gate: Option<crate::bug_check::FailOn>,
    #[arg(
        long,
        value_name = "N",
        help = "게이트 실패 시 최대 재시도 횟수 (최대 3)"
    )]
    gate_retries: Option<u32>,
    #[arg(
        long,
        help = "게이트 실패 시 상위 등급(lite->fast, fast->deep)으로 1회 승격"
    )]
    escalate: bool,
    #[arg(long, help = "워커 실행 전 엔진 바이너리 사전 점검 실행")]
    preflight: bool,
    #[arg(
        long,
        conflicts_with = "no_turn0",
        help = "워커 프롬프트 앞에 Turn-0 저장소 스냅샷 주입"
    )]
    turn0: bool,
    #[arg(long, help = "설정의 Turn-0 스냅샷 주입을 이번 실행에서 비활성화")]
    no_turn0: bool,
    #[arg(
        long,
        help = "비신뢰 대상 저장소 모드(인계 원문 제거, 격리 미확인 시 쓰기·게이트 차단)"
    )]
    untrusted: bool,
    #[arg(
        long,
        help = "격리된 VM·컨테이너 환경임을 명시 확인(--untrusted 쓰기·게이트 허용)"
    )]
    isolated: bool,
    #[arg(long, help = "게이트 검증을 임시 격리 체크아웃에서 실행")]
    clean_verify: bool,
    #[arg(
        long,
        help = "테스트 러너의 0건 실행(Zero-Work) 감지를 이번 실행에서 허용"
    )]
    allow_zero_work: bool,
    #[arg(long, value_enum, help = "OS 커널 샌드박스 모드(off, auto, enforce)")]
    sandbox: Option<crate::policy::SandboxMode>,
    #[arg(
        long,
        value_enum,
        help = "CoW 워크스페이스 트랜잭션 모드(off, auto, enforce)"
    )]
    tx: Option<crate::policy::TxMode>,
    #[arg(
        long = "allowed-path",
        value_name = "PATH",
        help = "쓰기 워커가 변경할 수 있는 허용 경로 (위반 시 패치 보존 후 SCOPE_VIOLATION 거부)"
    )]
    allowed_path: Vec<String>,
    #[arg(num_args = 4, value_names = ["ENGINE", "MODE", "WORKDIR", "PROMPT_FILE"], conflicts_with_all = ["engine", "tier", "mode", "workdir", "prompt", "prompt_file"], help = "엔진, 모드, 작업 디렉터리, 프롬프트 파일을 순서대로 지정")]
    positional: Vec<String>,
}

pub(super) struct RunContext {
    name: String,
    pub(super) mode: String,
    pub(super) dir: PathBuf,
    root: Option<PathBuf>,
    _repo_lock: Option<fs::File>,
    pub(super) cfg: ChainHomeConfig,
    pub(super) excluded: BTreeSet<String>,
    protected_paths: Vec<ProtectedPathConfig>,
    prompt_file: Option<PathBuf>,
    pub(super) verify_cmd: Option<String>,
    pub(super) untrusted: bool,
    allowed_paths: Vec<scope::NormalizedRepoPath>,
}

fn matched_project<'a>(cfg: &'a ChainHomeConfig, dir: &Path) -> Option<&'a RegisteredProject> {
    let classification = crate::classifier::classify_path(&dir.to_string_lossy(), None, cfg, false);
    classification
        .project
        .as_deref()
        .or_else(|| crate::classifier::registered_match(dir, None, cfg).map(|(name, _)| name))
        .and_then(|name| cfg.registered_projects.get(name))
}

pub(crate) fn excluded_pools(
    cfg: &ChainHomeConfig,
    dir: &Path,
    cli: &[String],
) -> BTreeSet<String> {
    let mut pools = resolve_excluded_pools(cfg, matched_project(cfg, dir), cli);
    pools.extend(crate::policy::repo_rule_denied_pools(
        dir,
        &cfg.policy.repo_model_rules,
    ));
    pools
}

pub(super) type SandboxRef<'a> = (&'a crate::sandbox::SandboxSpec, crate::policy::SandboxMode);

fn check_untrusted_isolation(
    args: &RunArgs,
    mode: &str,
    verify_cmd: Option<&str>,
) -> io::Result<()> {
    let requires_isolation =
        args.untrusted && (mode == "write" || args.gate.is_some() || verify_cmd.is_some());
    if requires_isolation
        && !args.isolated
        && env::var("CHAIN_HOME_ISOLATED").ok().as_deref() != Some("1")
    {
        return Err(io::Error::other(
            "untrusted write or gate execution requires confirmed isolation (--isolated or CHAIN_HOME_ISOLATED=1)",
        ));
    }
    Ok(())
}

fn prepare_run(args: &RunArgs) -> io::Result<RunContext> {
    let invalid = |msg: &str| io::Error::new(io::ErrorKind::InvalidInput, msg);
    if let Some(parent_id) = env::var("CHAIN_HOME_RUN_ID")
        .ok()
        .filter(|id| !id.is_empty() && crate::ledger::is_active_run_alive(&state_dir_path(), id))
    {
        return Err(io::Error::other(format!(
            "nested chain-home run is refused inside active worker {parent_id}; edit files directly instead of spawning another worker"
        )));
    }
    if args.tier.is_some() && args.engine.as_deref().is_some_and(|e| e != "auto") {
        return Err(invalid("cannot combine --tier with an explicit --engine"));
    }
    if args.gate_retries.is_some_and(|n| n > 3) {
        return Err(invalid("--gate-retries must be at most 3"));
    }
    let mut pos = args.positional.iter().cloned();
    let required = |s: Option<String>, msg: &str| s.ok_or_else(|| invalid(msg));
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
    if !args.allowed_path.is_empty() && root.is_none() {
        return Err(invalid("--allowed-path requires a git repository"));
    }
    let _repo_lock = root
        .as_deref()
        .map(|root| guard::lock_repo(&state_dir_path(), root, mode == "readonly"))
        .transpose()?;
    let cfg = load_config(root.as_deref())?;
    let project = matched_project(&cfg, &dir);
    let verify_cmd = project.and_then(|p| p.verify_cmd.clone());
    check_untrusted_isolation(args, &mode, verify_cmd.as_deref())?;
    let mut excluded = resolve_excluded_pools(&cfg, project, &args.exclude_pool);
    excluded.extend(crate::policy::repo_rule_denied_pools(
        &dir,
        &cfg.policy.repo_model_rules,
    ));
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
    let scope_root = root.as_deref().unwrap_or(&dir);
    let allowed_paths = args
        .allowed_path
        .iter()
        .map(|raw| scope::normalize_repo_path(scope_root, raw))
        .collect::<io::Result<Vec<_>>>()?;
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
        verify_cmd,
        untrusted: args.untrusted,
        allowed_paths,
    })
}

pub(super) fn filter_queue_preflight(
    ctx: &RunContext,
    registry: &Engines,
    queue: Vec<TierCandidate>,
    exec_dir: &Path,
    sandbox: Option<SandboxRef<'_>>,
) -> io::Result<Vec<TierCandidate>> {
    let state = state_dir_path();
    let timeout = Duration::from_secs(ctx.cfg.workflow.preflight_timeout_sec);
    let cooldown = ctx.cfg.workflow.broken_engine_cooldown_sec;
    for (idx, cand) in queue.iter().enumerate() {
        let Some(engine) = registry.entries.get(&cand.engine) else {
            continue;
        };
        match preflight::probe_engine_binary(
            &state,
            &cand.engine,
            engine,
            exec_dir,
            timeout,
            cooldown,
            sandbox,
        ) {
            Ok(_) => return Ok(queue[idx..].to_vec()),
            Err(reason) => eprintln!(
                "[ORCH-PREFLIGHT-SKIP] engine={} reason={reason}",
                cand.engine
            ),
        }
    }
    Err(io::Error::other("all candidate engines failed preflight"))
}

fn effective_engine_model<'a>(
    model_override: Option<&'a str>,
    engine: &'a EngineConfig,
) -> Option<&'a str> {
    model_override
        .filter(|s| !s.trim().is_empty())
        .or(engine.model.as_deref())
}

fn repo_denial(ctx: &RunContext, name: &str, pool: &str, model: Option<&str>) -> Option<String> {
    crate::policy::repo_rule_denies_engine(
        &ctx.dir,
        &ctx.cfg.policy.repo_model_rules,
        name,
        pool,
        model,
        &ctx.mode,
    )
}

pub(super) fn filter_queue_repo_policy(
    ctx: &RunContext,
    registry: &Engines,
    queue: Vec<TierCandidate>,
    model_override: Option<&str>,
) -> io::Result<Vec<TierCandidate>> {
    if ctx.cfg.policy.repo_model_rules.is_empty() || queue.is_empty() {
        return Ok(queue);
    }
    let mut allowed = Vec::with_capacity(queue.len());
    let mut first_denial: Option<String> = None;
    for cand in queue {
        let model = registry
            .entries
            .get(&cand.engine)
            .and_then(|e| effective_engine_model(model_override, e));
        if let Some(reason) = repo_denial(ctx, &cand.engine, &cand.pool, model) {
            first_denial.get_or_insert(reason);
            continue;
        }
        allowed.push(cand);
    }
    if allowed.is_empty() {
        let msg = first_denial
            .unwrap_or_else(|| "all candidate engines are denied by repo policy".into());
        return Err(io::Error::other(msg));
    }
    Ok(allowed)
}

fn select_auto_engine<'a>(
    ctx: &RunContext,
    registry: &'a Engines,
    model_override: Option<&str>,
    untiered_only: bool,
    health: Option<&EngineHealthStore>,
    now_ts: i64,
) -> io::Result<&'a str> {
    let mut skipped_unhealthy = Vec::new();
    let mut first_denial: Option<String> = None;
    let defaults = CLIS.as_slice();
    let custom = registry
        .entries
        .keys()
        .map(String::as_str)
        .filter(|name| !defaults.contains(name));
    for name in defaults.iter().copied().chain(custom) {
        let e = &registry.entries[name];
        let pool = e.effective_pool(name);
        if e.kind != "cli"
            || e.tier == "security"
            || (untiered_only && !e.tier.is_empty())
            || ctx.excluded.contains(&pool.trim().to_ascii_lowercase())
            || !Engines::ready(e, &ctx.dir)
        {
            continue;
        }
        if let Some(r) = repo_denial(ctx, name, &pool, effective_engine_model(model_override, e)) {
            first_denial.get_or_insert(r);
            continue;
        }
        if health.is_some_and(|store| store.is_unhealthy(name, now_ts).is_some()) {
            skipped_unhealthy.push(name);
            continue;
        }
        return Ok(name);
    }
    if !skipped_unhealthy.is_empty() {
        return Err(io::Error::other(format!(
            "all ready worker engines are temporarily unhealthy: {}",
            skipped_unhealthy.join(", ")
        )));
    }
    if let Some(reason) = first_denial {
        return Err(io::Error::other(reason));
    }
    let msg = if ctx.excluded.is_empty() {
        "no available worker engine".to_owned()
    } else {
        let pools: Vec<_> = ctx.excluded.iter().map(String::as_str).collect();
        format!(
            "no available worker engine (excluded pools: {})",
            pools.join(", ")
        )
    };
    Err(io::Error::other(msg))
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
        let current = now();
        let health = if ctx.cfg.workflow.broken_engine_cooldown_sec > 0 {
            Some(EngineHealthStore::load(&state_dir_path(), current)?)
        } else {
            None
        };
        select_auto_engine(
            ctx,
            registry,
            args.model.as_deref(),
            false,
            health.as_ref(),
            current,
        )?
    } else {
        &ctx.name
    };
    let (name, engine) = registry.resolve(name)?;
    let pool = engine.effective_pool(name);
    let base_excluded = resolve_excluded_pools(
        &ctx.cfg,
        matched_project(&ctx.cfg, &ctx.dir),
        &args.exclude_pool,
    );
    if base_excluded.contains(&pool.trim().to_ascii_lowercase()) {
        return Err(io::Error::other(format!(
            "engine '{name}' uses excluded pool '{pool}'"
        )));
    }
    let model = effective_engine_model(args.model.as_deref(), engine);
    if let Some(reason) = repo_denial(ctx, name, &pool, model) {
        return Err(io::Error::other(reason));
    }
    Ok((name, engine))
}

fn conversation_id(id: Option<String>) -> String {
    const VARS: [&str; 3] = [
        "ANTIGRAVITY_CONVERSATION_ID",
        "CLAUDE_SESSION_ID",
        "CHAIN_HOME_CONVERSATION_ID",
    ];
    id.filter(|s| !s.is_empty())
        .or_else(|| {
            VARS.iter()
                .filter_map(|k| env::var(k).ok())
                .find(|s| !s.is_empty())
        })
        .unwrap_or_default()
}

fn resolve_prompt<'a>(
    ctx: &'a RunContext,
    args: &RunArgs,
) -> io::Result<(String, Option<&'a Path>)> {
    let base_prompt = match (&ctx.prompt_file, args.prompt.as_deref()) {
        (Some(p), None) => fs::read_to_string(p)?,
        (None, Some(s)) => s.to_owned(),
        _ => return Err(io::Error::other("specify --prompt or --prompt-file")),
    };
    let use_turn0 =
        !ctx.untrusted && (args.turn0 || (!args.no_turn0 && ctx.cfg.workflow.turn0_snapshot));
    if use_turn0 {
        let snap = build_turn0_snapshot(
            &ctx.dir,
            ctx.root.as_deref(),
            &ctx.protected_paths,
            ctx.cfg.workflow.turn0_max_lines,
        );
        Ok((format!("{snap}\n\n{base_prompt}"), None))
    } else {
        Ok((base_prompt, ctx.prompt_file.as_deref()))
    }
}

fn resolve_gate_cmd<'a>(
    ctx: &'a RunContext,
    cli_gate: Option<&'a str>,
) -> Option<(&'a str, attestation::GateSource)> {
    if ctx.mode == "readonly" {
        if cli_gate.is_some_and(|cmd| !cmd.trim().is_empty()) {
            eprintln!(
                "[ORCH-GATE-SKIP] --gate is ignored in readonly mode (gates only run in write mode)"
            );
        }
        return None;
    }
    if let Some(cmd) = cli_gate.filter(|cmd| !cmd.trim().is_empty()) {
        return Some((cmd, attestation::GateSource::CliAdvisory));
    }
    ctx.verify_cmd
        .as_deref()
        .filter(|cmd| !cmd.trim().is_empty())
        .map(|cmd| (cmd, attestation::GateSource::TrustedVerifyCmd))
}

fn resolve_bug_gate_threshold(
    ctx: &RunContext,
    cli: Option<crate::bug_check::FailOn>,
) -> Option<crate::bug_check::Severity> {
    if ctx.mode == "readonly" {
        return None;
    }
    cli.map_or_else(
        || {
            (ctx.cfg.bug_fix_gate.enabled && ctx.cfg.bug_fix_gate.enforce_on_write_workers)
                .then(|| ctx.cfg.bug_fix_gate.fail_on.threshold())
                .flatten()
        },
        crate::bug_check::FailOn::threshold,
    )
}

fn build_workflow_loop_config<'a>(
    ctx: &'a RunContext,
    args: &'a RunArgs,
    prompt: &'a str,
    preflight_enabled: bool,
    preflight_sandbox: Option<SandboxRef<'a>>,
    has_tx: bool,
) -> WorkflowLoopConfig<'a> {
    let (gate_cmd, gate_source) = resolve_gate_cmd(ctx, args.gate.as_deref())
        .map_or((None, None), |(cmd, src)| (Some(cmd), Some(src)));
    let bfg = &ctx.cfg.bug_fix_gate;
    let bug_gate_threshold = resolve_bug_gate_threshold(ctx, args.bug_gate);
    let bug_gate_check_deferred = ctx.mode == "write"
        && args.bug_gate != Some(crate::bug_check::FailOn::None)
        && bfg.enabled
        && bfg.enforce_on_write_workers
        && bfg.block_deferred_response;
    let bug_gate_active = bug_gate_threshold.is_some() || bug_gate_check_deferred;
    let base_retries = ctx.cfg.workflow.max_gate_retries;
    let max_gate_retries = match args.gate_retries {
        Some(n) => n.min(3),
        None if bug_gate_active && bfg.enabled => {
            base_retries.max(u32::from(bfg.max_retries)).min(3)
        }
        None => base_retries.min(3),
    };
    WorkflowLoopConfig {
        ctx,
        base_prompt: prompt,
        initial_tier: args.tier.as_deref(),
        gate_cmd,
        gate_source,
        clean_verify: args.clean_verify,
        allow_zero_work: args.allow_zero_work,
        max_gate_retries,
        escalate_enabled: args.escalate || ctx.cfg.workflow.escalate_on_gate_fail,
        preflight_enabled,
        preflight_sandbox,
        defer_attestation: (has_tx || bug_gate_active).then(|| std::sync::Mutex::new(None)),
        has_tx,
        bug_gate_threshold,
        bug_gate_check_deferred,
    }
}

fn new_worker_summary(
    args: &RunArgs,
    ctx: &RunContext,
    name: &str,
    before: Option<&Tree>,
) -> (String, WorkerRunSummary) {
    let id = format!(
        "ORCH-{}-{:08x}",
        Utc::now().format("%Y%m%d-%H%M%S"),
        rand::random::<u32>()
    );
    let worker = WorkerRunSummary {
        run_id: id.clone(),
        conversation_id: conversation_id(args.conversation_id.clone()),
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
    (id, worker)
}

pub fn run(args: RunArgs) -> io::Result<i32> {
    let ctx = prepare_run(&args)?;
    let registry = Engines::new(&load_engine_config()?)?;
    let preflight_enabled = args.preflight || ctx.cfg.workflow.preflight_probe;
    let mut tier_queue = args
        .tier
        .as_deref()
        .map(|tier| registry.route(tier, &ctx))
        .transpose()?
        .unwrap_or_default();
    if !tier_queue.is_empty() {
        let untiered = args
            .tier
            .as_deref()
            .is_some_and(|t| !registry.entries.values().any(|e| e.tier == t));
        let model_ovr = args.model.as_deref();
        tier_queue = match filter_queue_repo_policy(&ctx, &registry, tier_queue, model_ovr) {
            Ok(q) => q,
            Err(_) if untiered => {
                let current = now();
                let health = (ctx.cfg.workflow.broken_engine_cooldown_sec > 0)
                    .then(|| EngineHealthStore::load(&state_dir_path(), current))
                    .transpose()?;
                let name =
                    select_auto_engine(&ctx, &registry, model_ovr, true, health.as_ref(), current)?;
                let mut cand =
                    TierCandidate::from_engine(name, &registry.entries[name], &BTreeMap::new());
                cand.pace_adjustment = 0.0;
                vec![cand]
            }
            Err(e) => return Err(e),
        };
    }
    let (prompt, prompt_file) = resolve_prompt(&ctx, &args)?;
    let before = ctx.root.as_deref().map(Tree::read).transpose()?;
    let (prelim_name, prelim_tier) = match tier_queue.first() {
        Some(first) => (first.engine.clone(), args.tier.clone().unwrap_or_default()),
        None => {
            let (n, e) = select_engine(&ctx, &registry, &tier_queue, &args)?;
            (n.to_owned(), args.tier.as_deref().unwrap_or(&e.tier).into())
        }
    };
    let (id, mut worker) = new_worker_summary(&args, &ctx, &prelim_name, before.as_ref());
    let (tx, sandbox_mode, sandbox_spec, mut max_deletions_cap, exec_root, exec_dir) =
        tx_flow::prepare_tx_and_sandbox(
            &ctx,
            &prelim_name,
            args.sandbox,
            args.tx,
            &prelim_tier,
            &id,
        )?;
    let preflight_sandbox = (ctx.untrusted || sandbox_mode != crate::policy::SandboxMode::Off)
        .then_some((&sandbox_spec, sandbox_mode));
    if !tier_queue.is_empty() && preflight_enabled {
        tier_queue =
            filter_queue_preflight(&ctx, &registry, tier_queue, &exec_dir, preflight_sandbox)?;
    }
    let (name, engine) = if tier_queue.is_empty() {
        registry.resolve(&prelim_name)?
    } else {
        select_engine(&ctx, &registry, &tier_queue, &args)?
    };
    worker.engine = name.into();
    if preflight_enabled && tier_queue.is_empty() {
        let wf_cfg = &ctx.cfg.workflow;
        preflight::probe_engine_binary(
            &state_dir_path(),
            name,
            engine,
            &exec_dir,
            Duration::from_secs(wf_cfg.preflight_timeout_sec),
            wf_cfg.broken_engine_cooldown_sec,
            preflight_sandbox,
        )
        .map_err(|r| io::Error::other(format!("engine '{name}' failed preflight: {r}")))?;
    }
    let model = args.model.as_deref().unwrap_or_default();
    let tier = args.tier.as_deref().unwrap_or(&engine.tier);
    let session_modes =
        crate::modes::SessionModes::load_persistent(&config_dir_path(), &state_dir_path())?;
    let attempt_before = tx.as_ref().map(|t| t.before_tree()).or(before.as_ref());
    let run = Run::start(worker, tier, engine, model)?;
    println!(
        "[PRE-STATUS] {}\n[ORCH-RUN-ID] {id}",
        before.as_ref().map_or("NOT_GIT_REPO", |s| &s.hash)
    );
    let req = Invocation {
        engine: name,
        idle_timeout: None,
        dir: &exec_dir,
        prompt: &prompt,
        mode: &ctx.mode,
        prompt_file,
        model,
        session_modes: &session_modes,
        sandbox: (sandbox_mode != crate::policy::SandboxMode::Off)
            .then_some((&sandbox_spec, sandbox_mode)),
    };
    let wf = build_workflow_loop_config(
        &ctx,
        &args,
        &prompt,
        preflight_enabled,
        preflight_sandbox,
        tx.is_some(),
    );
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
            allow_deletions: args.allow_deletions,
            untrusted: ctx.untrusted,
            deletion_guard: &ctx.cfg.deletion_guard,
            dir: &exec_dir,
            repo_dir: &ctx.dir,
            repo_model_rules: &ctx.cfg.policy.repo_model_rules,
            mode: &ctx.mode,
            requested_model: model,
            protected_paths: &ctx.protected_paths,
            excluded: &ctx.excluded,
            root: exec_root.as_deref(),
            before: attempt_before,
            after: None,
        },
        &wf,
        &mut max_deletions_cap,
    );
    let pending_att = wf
        .defer_attestation
        .and_then(|slot| slot.into_inner().unwrap_or_else(|e| e.into_inner()));
    let outcome = tx_flow::finish_workspace_tx(
        tx,
        &ctx,
        &id,
        args.allow_deletions,
        max_deletions_cap,
        pending_att,
        outcome,
    );
    finalize_run(&ctx, &run, before.as_ref(), outcome)
}

struct ReviewedChanges {
    files: Vec<String>,
    protected: Vec<String>,
    out_of_scope: Vec<String>,
}
impl ReviewedChanges {
    fn blocked(&self) -> bool {
        !self.protected.is_empty() || !self.out_of_scope.is_empty()
    }
}

fn review_changes(
    ctx: &RunContext,
    dir: &Path,
    tree: &Tree,
    prior: &Tree,
) -> io::Result<ReviewedChanges> {
    let files = tree.changed_files(dir, prior)?;
    let protected = files
        .iter()
        .filter(|p| guard::is_protected_change(Path::new(p), &ctx.dir, dir, &ctx.protected_paths))
        .cloned()
        .collect();
    let out_of_scope = if ctx.allowed_paths.is_empty() {
        Vec::new()
    } else {
        scope::collect_scope_violations(
            dir,
            &files,
            &tree.renamed_pairs(dir, prior)?,
            &ctx.allowed_paths,
        )?
    };
    Ok(ReviewedChanges {
        files,
        protected,
        out_of_scope,
    })
}

fn report_violations(label: &str, paths: &[String], untrusted: bool) {
    if untrusted {
        eprintln!("[{label}] count={}", paths.len());
    } else {
        for path in paths {
            eprintln!("[{label}] {}", sanitize_untrusted_field(path, false));
        }
    }
}

fn check_scope_violations(
    ctx: &RunContext,
    dir: &Path,
    prior: &Tree,
    changes: &ReviewedChanges,
    run_id: &str,
) -> io::Result<bool> {
    if changes.out_of_scope.is_empty() {
        return Ok(false);
    }
    report_violations("SCOPE-VIOLATION", &changes.out_of_scope, ctx.untrusted);
    scope::save_scope_patch(
        &state_dir_path(),
        dir,
        &prior.base,
        run_id,
        &changes.out_of_scope,
        &changes.files,
    )?;
    eprintln!("[SCOPE-PATCH-SAVED] {run_id}");
    Ok(true)
}

fn report_changes(
    ctx: &RunContext,
    dir: &Path,
    tree: &Tree,
    prior: &Tree,
    files: &[String],
) -> io::Result<()> {
    if ctx.untrusted {
        println!("changed_files={}", files.len());
    } else {
        let stat = Tree::stat(dir, &prior.base)?;
        if stat.is_empty() {
            files.iter().for_each(|p| println!("{p}"));
        } else {
            print!("{stat}");
        }
    }
    if tree.hash == prior.hash {
        return Ok(());
    }
    let opts = DiffOptions {
        base_ref: Some(prior.base.clone()),
        cached: false,
    };
    match evaluate_static_audit(dir, &opts, &ctx.cfg.static_audit) {
        Ok(audit) => {
            let status = if audit.passed { "PASS" } else { "FAIL" };
            if ctx.untrusted {
                println!(
                    "[STATIC-DIFF-AUDIT] {status} findings={}",
                    audit.findings.len()
                );
            } else {
                println!("[STATIC-DIFF-AUDIT] {status}");
                for f in audit.findings {
                    println!("{} [{}] {}", f.path, f.rule, f.message);
                }
            }
        }
        Err(e) => {
            println!("[STATIC-DIFF-AUDIT] FAIL");
            if !ctx.untrusted {
                eprintln!("chain-home: {e}");
            }
        }
    }
    Ok(())
}

fn finalize_run(
    ctx: &RunContext,
    run: &Run,
    before: Option<&Tree>,
    outcome: io::Result<AttemptOutcome>,
) -> io::Result<i32> {
    let (mut result, deletion_blocked, tx_rolled_back, cached_after) = match outcome {
        Ok(AttemptOutcome::Completed(code, after)) => (Ok(code), false, false, after),
        Ok(AttemptOutcome::DeletionBlocked) => (Ok(2), true, false, None),
        Ok(AttemptOutcome::TxRolledBack) => (Ok(2), false, true, None),
        Err(e) => (Err(e), false, false, None),
    };
    let after = cached_after.map_or_else(
        || ctx.root.as_deref().map(Tree::read).transpose(),
        |t| Ok(Some(t)),
    )?;
    let mut verdict = match (before, &after) {
        (Some(a), Some(b)) if a.hash == b.hash => "NO_CHANGES_DETECTED",
        (Some(_), Some(_)) if ctx.mode == "readonly" => "UNEXPECTED_CHANGES_IN_READONLY",
        (Some(_), Some(_)) => "CHANGES_DETECTED",
        _ => "NOT_GIT_REPO",
    };
    if deletion_blocked {
        verdict = "EXCESSIVE_DELETION";
        run.lock().worker.deletion_guarded = true;
    } else if tx_rolled_back {
        verdict = "TX_ROLLED_BACK";
    }
    if let (Some(dir), Some(tree), Some(prior)) = (ctx.root.as_ref(), after, before) {
        let changes = review_changes(ctx, dir, &tree, prior)?;
        if !changes.protected.is_empty() {
            report_violations(
                "PROTECTED-PATH-VIOLATION",
                &changes.protected,
                ctx.untrusted,
            );
            verdict = "PROTECTED_PATH_VIOLATION";
            result = Ok(2);
        } else if !deletion_blocked && check_scope_violations(ctx, dir, prior, &changes, &run.id())?
        {
            verdict = "SCOPE_VIOLATION";
            result = Ok(2);
        }
        println!("[WORKER-CHANGE-VERDICT] {verdict}\n[POST-DIFF-STAT]");
        report_changes(ctx, dir, &tree, prior, &changes.files)?;
        let mut state = run.lock();
        state.worker.changed_files = changes.files;
        state.worker.branch = tree.branch;
    } else {
        println!("[WORKER-CHANGE-VERDICT] {verdict}\n[POST-DIFF-STAT]");
    }
    let code = result.as_ref().copied().unwrap_or(2);
    let stalled = run.lock().worker.stalled;
    if preflight::should_emit_write_no_change_hint(
        &ctx.mode,
        verdict,
        result.as_ref().ok().copied(),
        stalled,
    ) {
        let engine = run.lock().worker.engine.clone();
        eprintln!("{}", preflight::format_write_no_change_hint(&engine, code));
    }
    run.lock().finish(verdict, code)?;
    println!("[ORCH-RUN-ID] {}", run.id());
    result
}
