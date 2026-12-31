mod blind;

pub use blind::{
    redact_vendor_identifiers, ArenaCandidateSlot, ArenaJudgePlan, ArenaJudgeSlot, ArenaManifest,
    ArenaManifestCandidate, ArenaManifestSeal, ArenaPlan, BlindedCandidate, GraftChecklist,
    SignedArenaManifest, ARENA_MANIFEST_DOMAIN, ARENA_MANIFEST_FILE, DEFAULT_RUBRIC,
};

use crate::{
    advise::{
        build_readonly_run_args, engine_vendor_family, ensure_claude_stateless, is_pool_excluded,
        resolve_caller_family,
    },
    config::{load_config, state_dir_path, ChainHomeConfig, EngineConfig},
    fault_inject::runner::TempWorkDir,
    ledger::private_options,
    paths::{find_git_root, resolve_path, strip_verbatim_prefix},
    policy::{repo_rule_denies_engine, RepoModelRule},
    quota::{self, PoolStatus},
    receipt,
    runner::{self, Engines},
    status::{print_json, write_stdout},
};
use blind::{
    candidate_label, format_human_arena_plan, format_human_judge_plan, format_judge_prompt,
    parse_rubric, read_manifest, scan_arena_candidates, snapshot_dir_state, validate_raw_arena_dir,
    write_manifest,
};
use clap::{Args, Subcommand};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write as _},
    path::{Component, Path, PathBuf},
};

pub const MIN_CANDIDATES: usize = 2;
pub const MAX_CANDIDATES: usize = 5;
const DEFAULT_OUT_DIR_NAME: &str = ".chain-home-arena";

fn io_err(kind: io::ErrorKind, msg: impl Into<String>) -> io::Error {
    io::Error::new(kind, msg.into())
}
fn invalid_err(msg: impl Into<String>) -> io::Error {
    io_err(io::ErrorKind::InvalidInput, msg)
}
fn format_excluded(excluded: &BTreeSet<String>) -> String {
    if excluded.is_empty() {
        "none".into()
    } else {
        excluded.iter().cloned().collect::<Vec<_>>().join(", ")
    }
}

#[derive(Clone, Debug, Args)]
pub struct ArenaArgs {
    #[command(subcommand)]
    pub command: ArenaCommand,
}

#[derive(Clone, Debug, Subcommand)]
pub enum ArenaCommand {
    /// 이종 벤더 후보와 교차 심사자 아레나 실행 계획 생성
    Plan(ArenaPlanArgs),
    /// 후보 산출물을 익명화해 교차 벤더 심사 및 이식 체크리스트 생성
    Judge(ArenaJudgeArgs),
}

#[derive(Clone, Debug, Args)]
pub struct ArenaPlanArgs {
    /// 아레나 후보들이 해결할 작업 설명
    #[arg(long, value_name = "TEXT")]
    pub task: String,
    /// 병렬 후보 수 (2..=5)
    #[arg(long, default_value_t = 3, value_name = "N")]
    pub candidates: usize,
    /// 후보 및 심사 등급(deep|fast)
    #[arg(long, default_value = "deep", value_parser = ["deep", "fast"])]
    pub tier: String,
    /// 대상 작업 디렉터리
    #[arg(long, default_value = ".", value_name = "DIR")]
    pub workdir: PathBuf,
    /// candidate-1..N 격리 디렉터리 루트(기본값: .chain-home-arena)
    #[arg(long, value_name = "DIR")]
    pub out_dir: Option<PathBuf>,
    /// 쉼표로 구분된 채점 기준 목록
    #[arg(long, value_name = "CSV")]
    pub rubric: Option<String>,
    /// 제외할 프로바이더 풀(반복 지정 가능)
    #[arg(long = "exclude-pool", value_name = "POOL")]
    pub exclude_pool: Vec<String>,
    /// JSON으로 출력
    #[arg(long)]
    pub json: bool,
}

#[derive(Clone, Debug, Args)]
pub struct ArenaJudgeArgs {
    /// candidate-* 디렉터리가 모인 아레나 디렉터리
    #[arg(long, value_name = "ARENA_DIR")]
    pub dir: PathBuf,
    /// 쉼표로 구분된 채점 기준 목록
    #[arg(long, value_name = "CSV")]
    pub rubric: Option<String>,
    /// 호출자 프로바이더 풀(교차 벤더 심사자 선택용)
    #[arg(long, value_name = "POOL")]
    pub caller_pool: Option<String>,
    /// 제외할 프로바이더 풀(반복 지정 가능)
    #[arg(long = "exclude-pool", value_name = "POOL")]
    pub exclude_pool: Vec<String>,
    /// 심사 워커를 호출하지 않고 익명 프롬프트와 체크리스트만 출력
    #[arg(long)]
    pub dry_run: bool,
    /// JSON으로 출력
    #[arg(long)]
    pub json: bool,
}

struct EligibleEngine<'a> {
    name: String,
    pool: String,
    family: String,
    cfg: &'a EngineConfig,
}

fn ranked_eligible_engines<'a>(
    registry: &'a Engines,
    policy_dirs: &[PathBuf],
    rules: &[RepoModelRule],
    tier: &str,
    excluded: &BTreeSet<String>,
    forbidden: &BTreeSet<String>,
    pools: &BTreeMap<String, PoolStatus>,
) -> io::Result<Vec<EligibleEngine<'a>>> {
    let allowed: Vec<(&str, &EngineConfig)> = registry
        .entries
        .iter()
        .filter(|(name, cfg)| {
            if cfg.tier != tier || !cfg.supports_mode("readonly", false) {
                return false;
            }
            let (pool, family) = engine_vendor_family(name, cfg);
            !is_pool_excluded(&pool, &family, excluded)
                && !forbidden.contains(&family)
                && policy_dirs.iter().all(|dir| {
                    repo_rule_denies_engine(
                        dir,
                        rules,
                        name,
                        &pool,
                        cfg.model.as_deref(),
                        "readonly",
                    )
                    .is_none()
                })
        })
        .map(|(n, c)| (n.as_str(), c))
        .collect();
    let ranked = quota::select_tier_candidates(tier, "readonly", false, &allowed, pools)?;
    Ok(ranked
        .into_iter()
        .filter_map(|cand| {
            let (name, cfg) = registry.resolve(&cand.engine).ok()?;
            let (pool, family) = engine_vendor_family(name, cfg);
            Some(EligibleEngine {
                name: name.to_owned(),
                pool,
                family,
                cfg,
            })
        })
        .collect())
}

fn pick_diverse_candidates<'a>(
    ranked: &'a [EligibleEngine<'a>],
    count: usize,
) -> Vec<&'a EligibleEngine<'a>> {
    let (mut chosen, mut seen_fams, mut seen_names) =
        (Vec::with_capacity(count), BTreeSet::new(), BTreeSet::new());
    for c in ranked {
        if chosen.len() < count && seen_fams.insert(c.family.as_str()) {
            seen_names.insert(c.name.as_str());
            chosen.push(c);
        }
    }
    for c in ranked {
        if chosen.len() < count && seen_names.insert(c.name.as_str()) {
            chosen.push(c);
        }
    }
    for idx in 0..count.saturating_sub(chosen.len()) {
        if !ranked.is_empty() {
            chosen.push(&ranked[idx % ranked.len()]);
        }
    }
    chosen
}

fn pick_plan_judge<'a>(
    ranked: &'a [EligibleEngine<'a>],
    candidates: &[&'a EligibleEngine<'a>],
) -> io::Result<ArenaJudgeSlot> {
    let primary = candidates.first().map_or("", |c| c.family.as_str());
    let cand_fams: BTreeSet<&str> = candidates.iter().map(|c| c.family.as_str()).collect();
    let avail_fams: BTreeSet<&str> = ranked.iter().map(|c| c.family.as_str()).collect();
    let picked = if avail_fams.len() >= 2 {
        ranked
            .iter()
            .find(|e| !cand_fams.contains(e.family.as_str()))
            .or_else(|| ranked.iter().find(|e| e.family != primary))
    } else {
        ranked.first()
    }
    .ok_or_else(|| {
        io_err(
            io::ErrorKind::NotFound,
            "no eligible engine for arena judge",
        )
    })?;
    let mut distinct = cand_fams.clone();
    distinct.insert(picked.family.as_str());
    Ok(ArenaJudgeSlot {
        engine: picked.name.clone(),
        pool: picked.pool.clone(),
        vendor_family: picked.family.clone(),
        vendor_diverse: !cand_fams.contains(picked.family.as_str()) && distinct.len() >= 2,
    })
}

fn resolve_out_dir(canonical_workdir: &Path, raw: Option<&PathBuf>) -> io::Result<PathBuf> {
    let Some(p) = raw else {
        return Ok(canonical_workdir.join(DEFAULT_OUT_DIR_NAME));
    };
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(invalid_err("--out-dir must not contain '..' traversal"));
    }
    Ok(if p.is_absolute() {
        p.clone()
    } else {
        canonical_workdir.join(p)
    })
}

fn build_plan_with_pools_and_key(
    args: &ArenaPlanArgs,
    cfg: &ChainHomeConfig,
    pools: &BTreeMap<String, PoolStatus>,
    key_path: &Path,
) -> io::Result<ArenaPlan> {
    if !(MIN_CANDIDATES..=MAX_CANDIDATES).contains(&args.candidates) {
        return Err(invalid_err(format!(
            "--candidates must be {MIN_CANDIDATES}..={MAX_CANDIDATES}"
        )));
    }
    if args.task.trim().is_empty() {
        return Err(invalid_err("--task must not be empty"));
    }
    if !matches!(args.tier.as_str(), "deep" | "fast") {
        return Err(invalid_err(format!("invalid arena tier '{}'", args.tier)));
    }
    let rubric = parse_rubric(args.rubric.as_deref())?;
    let dir = resolve_path(&args.workdir.to_string_lossy(), None);
    if !dir.is_dir() {
        return Err(io_err(
            io::ErrorKind::NotFound,
            format!("workdir is not a directory: {}", dir.display()),
        ));
    }
    let canonical_workdir = strip_verbatim_prefix(fs::canonicalize(&dir)?);
    let out_dir = resolve_out_dir(&canonical_workdir, args.out_dir.as_ref())?;
    let registry = Engines::new(&cfg.engines)?;
    let excluded = runner::excluded_pools(cfg, &canonical_workdir, &args.exclude_pool);
    let policy_dirs = [canonical_workdir.clone()];
    let ranked = ranked_eligible_engines(
        &registry,
        &policy_dirs,
        &cfg.policy.repo_model_rules,
        &args.tier,
        &excluded,
        &BTreeSet::new(),
        pools,
    )?;
    if ranked.is_empty() {
        return Err(io_err(
            io::ErrorKind::NotFound,
            format!(
                "no eligible '{}' engines for arena plan (excluded: {})",
                args.tier,
                format_excluded(&excluded)
            ),
        ));
    }
    let picked = pick_diverse_candidates(&ranked, args.candidates);
    let judge = pick_plan_judge(&ranked, &picked)?;
    let (task, criteria) = (args.task.trim().to_owned(), rubric.join(", "));
    let mut manifest_candidates = Vec::with_capacity(picked.len());
    let candidates: Vec<ArenaCandidateSlot> = picked.into_iter().enumerate().map(|(idx, cand)| {
        let (slot, label, dir_name) = (idx + 1, candidate_label(idx), format!("candidate-{}", idx + 1));
        let slot_dir = out_dir.join(&dir_name);
        manifest_candidates.push(ArenaManifestCandidate { slot, dir_name, label: label.clone(), vendor_family: cand.family.clone() });
        let brief = format!(
            "# Arena Candidate Brief ({label})\n\nTask:\n{task}\n\nIsolated Output Directory:\n{}\n\nRubric Criteria:\n{criteria}\n\nBlinding Rules:\n- Write all deliverables inside your isolated output directory only.\n- Do not include vendor names, model names, or provider identifiers in any artifact.\n",
            slot_dir.display()
        );
        ArenaCandidateSlot { index: slot, label, engine: cand.name.clone(), pool: cand.pool.clone(), vendor_family: cand.family.clone(), dir: slot_dir.to_string_lossy().into_owned(), brief }
    }).collect();
    write_manifest(
        &out_dir,
        &ArenaManifest {
            source_repo_workdir: canonical_workdir.to_string_lossy().into_owned(),
            rubric: rubric.clone(),
            candidates: manifest_candidates,
        },
        key_path,
    )?;
    Ok(ArenaPlan {
        task,
        tier: args.tier.clone(),
        out_dir: out_dir.to_string_lossy().into_owned(),
        rubric,
        candidates,
        judge,
        excluded_pools: excluded.into_iter().collect(),
    })
}

pub(crate) fn plan_with_key(
    args: &ArenaPlanArgs,
    cfg: &ChainHomeConfig,
    key_path: &Path,
) -> io::Result<ArenaPlan> {
    build_plan_with_pools_and_key(args, cfg, &BTreeMap::new(), key_path)
}

pub fn build_plan(args: &ArenaPlanArgs, cfg: &ChainHomeConfig) -> io::Result<ArenaPlan> {
    plan_with_key(args, cfg, &receipt::default_key_path())
}

fn select_judge_engine<'a>(
    registry: &'a Engines,
    policy_dirs: &[PathBuf],
    rules: &[RepoModelRule],
    excluded: &BTreeSet<String>,
    forbidden: &BTreeSet<String>,
    pools: &BTreeMap<String, PoolStatus>,
) -> io::Result<(String, String, String, &'a EngineConfig)> {
    for tier in ["deep", "security", "fast", "lite"] {
        if let Some(first) = ranked_eligible_engines(
            registry,
            policy_dirs,
            rules,
            tier,
            excluded,
            forbidden,
            pools,
        )?
        .into_iter()
        .next()
        {
            return Ok((first.name, first.pool, first.family, first.cfg));
        }
    }
    Err(io_err(
        io::ErrorKind::NotFound,
        format!(
            "no eligible cross-vendor arena judge found (forbidden: {}; excluded: {})",
            format_excluded(forbidden),
            format_excluded(excluded)
        ),
    ))
}

fn build_judge_exec_exclusions(
    registry: &Engines,
    base_excluded: &BTreeSet<String>,
    forbidden: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut exec_excluded = base_excluded.clone();
    exec_excluded.extend(forbidden.iter().cloned());
    for (name, eng) in &registry.entries {
        let (pool, fam) = engine_vendor_family(name, eng);
        if forbidden.contains(&fam) || is_pool_excluded(&pool, &fam, base_excluded) {
            exec_excluded.insert(pool);
        }
    }
    exec_excluded
}

fn enforce_judge_fallback_constraints(
    registry: &Engines,
    judge_engine: &str,
    judge_pool: &str,
    policy_dirs: &[PathBuf],
    rules: &[RepoModelRule],
    forbidden: &BTreeSet<String>,
    exec_excluded: &mut BTreeSet<String>,
) -> io::Result<()> {
    let mut visited = BTreeSet::new();
    let mut current = judge_engine.to_owned();
    while visited.insert(current.clone()) {
        let (_, cur_cfg) = registry.resolve(&current)?;
        if cur_cfg.fallback_engine.is_empty() {
            break;
        }
        let (fb_name, fb_cfg) = registry.resolve(&cur_cfg.fallback_engine).map_err(|e| {
            io_err(
                io::ErrorKind::PermissionDenied,
                format!("arena judge '{judge_engine}' has unresolvable fallback: {e}"),
            )
        })?;
        if fb_cfg.tier != cur_cfg.tier {
            break;
        }
        let (fb_pool, fb_fam) = engine_vendor_family(fb_name, fb_cfg);
        if exec_excluded.contains(&fb_pool) {
            break;
        }
        let rule_denied = policy_dirs.iter().any(|pdir| {
            repo_rule_denies_engine(
                pdir,
                rules,
                fb_name,
                &fb_pool,
                fb_cfg.model.as_deref(),
                "readonly",
            )
            .is_some()
        });
        let violates = forbidden.contains(&fb_fam)
            || is_pool_excluded(&fb_pool, &fb_fam, exec_excluded)
            || rule_denied
            || ensure_claude_stateless(fb_name, fb_cfg).is_err();
        if violates {
            if fb_pool != judge_pool {
                exec_excluded.insert(fb_pool);
                break;
            }
            return Err(io_err(
                io::ErrorKind::PermissionDenied,
                format!(
                    "arena judge '{judge_engine}' fallback '{fb_name}' violates source constraints on same pool '{fb_pool}'"
                ),
            ));
        }
        current = fb_name.to_owned();
    }
    Ok(())
}

fn build_judge_plan_with_pools_and_key(
    args: &ArenaJudgeArgs,
    cfg: &ChainHomeConfig,
    pools: &BTreeMap<String, PoolStatus>,
    key_path: &Path,
) -> io::Result<(ArenaJudgePlan, EngineConfig, BTreeSet<String>)> {
    validate_raw_arena_dir(&args.dir)?;
    let dir = resolve_path(&args.dir.to_string_lossy(), None);
    let manifest = read_manifest(&dir, key_path)?;
    let rubric = match args.rubric.as_deref() {
        Some(raw) => parse_rubric(Some(raw))?,
        None => manifest
            .as_ref()
            .filter(|m| !m.rubric.is_empty())
            .map_or_else(|| parse_rubric(None), |m| Ok(m.rubric.clone()))?,
    };
    let scanned = scan_arena_candidates(&dir, manifest.as_ref())?;
    let has_unmanifested = !scanned.unmanifested_dirs.is_empty();
    if has_unmanifested && !args.dry_run {
        return Err(io_err(
            io::ErrorKind::PermissionDenied,
            format!(
                "unmanifested candidate directory rejected: {}",
                scanned.unmanifested_dirs.join(", ")
            ),
        ));
    }
    let mut policy_dirs = vec![dir.clone()];
    if let Some(src) = manifest
        .as_ref()
        .map(|m| m.source_repo_workdir.trim())
        .filter(|s| !s.is_empty())
    {
        let src_path = PathBuf::from(src);
        if src_path != dir {
            policy_dirs.push(src_path);
        }
    }
    let registry = Engines::new(&cfg.engines)?;
    let mut excluded = BTreeSet::new();
    for pdir in &policy_dirs {
        excluded.extend(runner::excluded_pools(cfg, pdir, &args.exclude_pool));
    }
    let caller_family = resolve_caller_family(&registry, args.caller_pool.as_deref());
    let has_empty_manifest_vendor = manifest.as_ref().is_some_and(|m| {
        m.candidates.is_empty()
            || m.candidates
                .iter()
                .any(|c| c.vendor_family.trim().is_empty())
    });
    let candidate_families: BTreeSet<String> = manifest
        .iter()
        .flat_map(|m| m.candidates.iter())
        .map(|c| c.vendor_family.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let mut forbidden = candidate_families.clone();
    if let Some(cf) = caller_family.as_deref().filter(|s| !s.is_empty()) {
        forbidden.insert(cf.to_owned());
    }
    let (judge_engine, judge_pool, judge_family, engine_cfg) = select_judge_engine(
        &registry,
        &policy_dirs,
        &cfg.policy.repo_model_rules,
        &excluded,
        &forbidden,
        pools,
    )?;
    let mut exec_excluded = build_judge_exec_exclusions(&registry, &excluded, &forbidden);
    enforce_judge_fallback_constraints(
        &registry,
        &judge_engine,
        &judge_pool,
        &policy_dirs,
        &cfg.policy.repo_model_rules,
        &forbidden,
        &mut exec_excluded,
    )?;
    let vendor_diverse = if has_unmanifested || has_empty_manifest_vendor {
        false
    } else if !candidate_families.is_empty() {
        let mut distinct = candidate_families.clone();
        distinct.insert(judge_family.clone());
        !candidate_families.contains(&judge_family)
            && caller_family.as_deref().is_none_or(|cf| cf != judge_family)
            && distinct.len() >= 2
    } else {
        caller_family
            .as_deref()
            .is_some_and(|cf| cf != judge_family)
    };
    let prompt = format_judge_prompt(&rubric, &scanned.candidates, &scanned.dropouts);
    let graft_checklist = GraftChecklist {
        base_pick: None,
        graft_items: Vec::new(),
        rejected_reasons: Vec::new(),
        dropouts: scanned.dropouts.clone(),
    };
    let plan = ArenaJudgePlan {
        judge_engine,
        judge_pool,
        judge_family,
        caller_family,
        vendor_diverse,
        rubric,
        candidates: scanned.candidates,
        dropouts: scanned.dropouts,
        graft_checklist,
        prompt,
    };
    Ok((plan, engine_cfg.clone(), exec_excluded))
}

pub(crate) fn judge_with_key(
    args: &ArenaJudgeArgs,
    cfg: &ChainHomeConfig,
    key_path: &Path,
) -> io::Result<ArenaJudgePlan> {
    build_judge_plan_with_pools_and_key(args, cfg, &BTreeMap::new(), key_path)
        .map(|(plan, _, _)| plan)
}

pub fn build_judge_plan(
    args: &ArenaJudgeArgs,
    cfg: &ChainHomeConfig,
) -> io::Result<ArenaJudgePlan> {
    judge_with_key(args, cfg, &receipt::default_key_path())
}

fn load_cfg_and_pools(dir: &Path) -> io::Result<(ChainHomeConfig, BTreeMap<String, PoolStatus>)> {
    let cfg = load_config(find_git_root(dir).as_deref())?;
    let registry = Engines::new(&cfg.engines)?;
    let pools =
        quota::inspect_pools_with_orca(&state_dir_path(), dir, &registry.entries, false, false)
            .unwrap_or_default();
    Ok((cfg, pools))
}

pub fn run(args: ArenaArgs) -> io::Result<i32> {
    let key_path = receipt::default_key_path();
    match args.command {
        ArenaCommand::Plan(plan_args) => {
            let dir = resolve_path(&plan_args.workdir.to_string_lossy(), None);
            let (cfg, pools) = load_cfg_and_pools(&dir)?;
            let plan = build_plan_with_pools_and_key(&plan_args, &cfg, &pools, &key_path)?;
            if plan_args.json {
                print_json(&plan)?;
            } else {
                write_stdout(&format_human_arena_plan(&plan))?;
            }
            Ok(0)
        }
        ArenaCommand::Judge(judge_args) => {
            validate_raw_arena_dir(&judge_args.dir)?;
            let dir = resolve_path(&judge_args.dir.to_string_lossy(), None);
            let cfg_dir = read_manifest(&dir, &key_path)?
                .map(|m| m.source_repo_workdir)
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| dir.clone());
            let (cfg, pools) = load_cfg_and_pools(&cfg_dir)?;
            let (plan, engine_cfg, excluded) =
                build_judge_plan_with_pools_and_key(&judge_args, &cfg, &pools, &key_path)?;
            if judge_args.dry_run {
                if judge_args.json {
                    print_json(&plan)?;
                } else {
                    write_stdout(&format_human_judge_plan(&plan))?;
                }
                return Ok(0);
            }
            ensure_claude_stateless(&plan.judge_engine, &engine_cfg)?;
            let judge_tmp = TempWorkDir::new("chain-home-arena-judge")?;
            let prompt_path = judge_tmp.path().join("blinded-prompt.md");
            let mut prompt_file = private_options().create_new(true).open(&prompt_path)?;
            prompt_file.write_all(plan.prompt.as_bytes())?;
            prompt_file.sync_all()?;
            drop(prompt_file);
            let before = snapshot_dir_state(judge_tmp.path())?;
            let run_args = build_readonly_run_args(
                &plan.judge_engine,
                judge_tmp.path(),
                "--prompt-file=",
                prompt_path.as_os_str(),
                &excluded,
            )?;
            let code = runner::run(run_args)?;
            if before != snapshot_dir_state(judge_tmp.path())? {
                eprintln!("[ARENA-JUDGE-FAIL-CLOSED] readonly judge modified isolated workdir");
                return Ok(1);
            }
            Ok(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    fn test_cfg(specs: &[(&str, &str, &str, &str, i32)]) -> ChainHomeConfig {
        let mut cfg = ChainHomeConfig::default();
        for &(name, pool, tier, command, priority) in specs {
            let args = if command == "claude" {
                vec!["-p".into(), "--no-session-persistence".into()]
            } else {
                vec![]
            };
            cfg.engines.insert(
                name.into(),
                EngineConfig {
                    kind: "cli".into(),
                    tier: tier.into(),
                    provider_pool: pool.into(),
                    command: command.into(),
                    priority,
                    args,
                    ..Default::default()
                },
            );
        }
        cfg
    }

    fn plan_args(workdir: &Path) -> ArenaPlanArgs {
        ArenaPlanArgs {
            task: "Design a bounded retry queue".into(),
            candidates: 2,
            tier: "deep".into(),
            workdir: workdir.to_path_buf(),
            out_dir: None,
            rubric: None,
            exclude_pool: vec![],
            json: true,
        }
    }

    fn judge_args(dir: &Path) -> ArenaJudgeArgs {
        ArenaJudgeArgs {
            dir: dir.to_path_buf(),
            rubric: None,
            caller_pool: Some("openai".into()),
            exclude_pool: vec![],
            dry_run: true,
            json: true,
        }
    }

    #[test]
    fn plan_rejects_range_parent_dir_and_tracks_vendor_diversity() {
        let (dir, key_dir) = (TempDir::new(), TempDir::new());
        let key_path = key_dir.0.join("receipt.key");
        let cfg = test_cfg(&[
            ("codex-deep", "openai", "deep", "codex", 0),
            ("agy-deep", "agy-gemini", "deep", "agy", 1),
            ("claude-deep", "anthropic", "deep", "claude", 2),
        ]);
        for invalid in [1usize, 6usize] {
            let mut bad = plan_args(&dir.0);
            bad.candidates = invalid;
            assert_eq!(
                plan_with_key(&bad, &cfg, &key_path)
                    .expect_err("range")
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let mut bad_out = plan_args(&dir.0);
        bad_out.out_dir = Some(PathBuf::from("../escaped"));
        assert_eq!(
            plan_with_key(&bad_out, &cfg, &key_path)
                .expect_err("parent")
                .kind(),
            io::ErrorKind::InvalidInput
        );
        let p2 = plan_with_key(&plan_args(&dir.0), &cfg, &key_path).expect("2-cand");
        assert!(p2.judge.vendor_family == "anthropic" && p2.judge.vendor_diverse);
        let mut a3 = plan_args(&dir.0);
        a3.candidates = 3;
        assert!(
            !plan_with_key(&a3, &cfg, &key_path)
                .expect("3-cand")
                .judge
                .vendor_diverse
        );
    }

    #[test]
    fn manifest_roundtrip_enforces_hmac_rules_slots_and_fallback_constraints() {
        let (root, out, key_dir) = (TempDir::new(), TempDir::new(), TempDir::new());
        let key_path = key_dir.0.join("receipt.key");
        let repo = root.0.join("acme-secret-repo");
        fs::create_dir_all(&repo).expect("mkdir");
        let mut cfg = test_cfg(&[
            ("codex-deep", "openai", "deep", "codex", 0),
            ("agy-deep", "agy-gemini", "deep", "agy", 1),
            ("claude-deep", "anthropic", "deep", "claude", 2),
        ]);
        if let Some(c) = cfg.engines.get_mut("claude-deep") {
            c.model = Some("claude-opus-4".into());
        }
        let mut pa = plan_args(&repo);
        pa.out_dir = Some(out.0.clone());
        let plan = plan_with_key(&pa, &cfg, &key_path).expect("plan");
        assert!(out.0.join(ARENA_MANIFEST_FILE).is_file());
        assert_eq!(
            (
                plan.candidates[0].vendor_family.as_str(),
                plan.candidates[1].vendor_family.as_str()
            ),
            ("openai", "google")
        );

        fs::create_dir_all(out.0.join("candidate-1")).expect("c1");
        fs::create_dir_all(out.0.join("candidate-2")).expect("c2");
        fs::write(out.0.join("candidate-1/a.txt"), "impl one\n").expect("w1");
        fs::write(out.0.join("candidate-2/b.txt"), "impl two\n").expect("w2");

        let mut ja = judge_args(&out.0);
        ja.caller_pool = None;
        let (jp, _, exec_excl) =
            build_judge_plan_with_pools_and_key(&ja, &cfg, &BTreeMap::new(), &key_path)
                .expect("judge anthropic");
        assert!(
            jp.judge_family == "anthropic"
                && jp.vendor_diverse
                && !jp.prompt.to_ascii_lowercase().contains("anthropic")
        );
        assert!(
            exec_excl.contains("openai")
                && exec_excl.contains("google")
                && exec_excl.contains("agy-gemini")
        );

        // Tampered manifest fails closed.
        let mpath = out.0.join(ARENA_MANIFEST_FILE);
        let signed_raw = fs::read_to_string(&mpath).expect("raw");
        fs::write(&mpath, signed_raw.replace("openai", "xai")).expect("tamper");
        assert_eq!(
            judge_with_key(&ja, &cfg, &key_path)
                .expect_err("tampered")
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::write(&mpath, &signed_raw).expect("restore");

        // Unmanifested candidate-* sets vendor_diverse = false on dry-run and fails closed on non-dry-run.
        fs::create_dir_all(out.0.join("candidate-3")).expect("c3");
        fs::write(out.0.join("candidate-3/c.txt"), "rogue\n").expect("w3");
        assert!(
            !judge_with_key(&ja, &cfg, &key_path)
                .expect("dry")
                .vendor_diverse
        );
        let mut live_ja = ja.clone();
        live_ja.dry_run = false;
        assert_eq!(
            judge_with_key(&live_ja, &cfg, &key_path)
                .expect_err("unmanifested")
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::remove_dir_all(out.0.join("candidate-3")).expect("rm c3");

        // Empty vendor_family in signed manifest forces vendor_diverse = false.
        let empty_vendor_dir = TempDir::new();
        fs::create_dir_all(empty_vendor_dir.0.join("candidate-1")).expect("ev1");
        fs::write(empty_vendor_dir.0.join("candidate-1/a.txt"), "impl\n").expect("evw");
        write_manifest(
            &empty_vendor_dir.0,
            &ArenaManifest {
                source_repo_workdir: repo.to_string_lossy().into_owned(),
                rubric: vec!["correctness".into()],
                candidates: vec![ArenaManifestCandidate {
                    slot: 1,
                    dir_name: "candidate-1".into(),
                    label: "Candidate A".into(),
                    vendor_family: String::new(),
                }],
            },
            &key_path,
        )
        .expect("write empty vendor");
        let mut ev_ja = judge_args(&empty_vendor_dir.0);
        ev_ja.caller_pool = None;
        assert!(
            !judge_with_key(&ev_ja, &cfg, &key_path)
                .expect("ev")
                .vendor_diverse
        );

        // RepoModelRule evaluated against both source_repo_workdir and dir itself.
        let mut dir_rule_cfg = cfg.clone();
        let arena_dir_name = out
            .0
            .file_name()
            .expect("name")
            .to_string_lossy()
            .into_owned();
        dir_rule_cfg.policy.repo_model_rules.push(RepoModelRule {
            repo_pattern: arena_dir_name,
            deny_pools: vec!["anthropic".into()],
            ..Default::default()
        });
        assert_eq!(
            judge_with_key(&ja, &dir_rule_cfg, &key_path)
                .expect_err("dir rule denied")
                .kind(),
            io::ErrorKind::NotFound
        );

        // Same-pool fallback violating source_repo_workdir RepoModelRule is rejected.
        let mut fb_cfg = cfg.clone();
        fb_cfg.engines.insert(
            "claude-legacy".into(),
            EngineConfig {
                kind: "cli".into(),
                tier: "deep".into(),
                provider_pool: "anthropic".into(),
                command: "claude".into(),
                model: Some("claude-legacy-1".into()),
                args: vec!["-p".into(), "--no-session-persistence".into()],
                priority: 9,
                ..Default::default()
            },
        );
        if let Some(c) = fb_cfg.engines.get_mut("claude-deep") {
            c.fallback_engine = "claude-legacy".into();
        }
        fb_cfg.policy.repo_model_rules.push(RepoModelRule {
            repo_pattern: "*secret*".into(),
            deny_models: vec!["claude-legacy-*".into()],
            ..Default::default()
        });
        assert_eq!(
            judge_with_key(&ja, &fb_cfg, &key_path)
                .expect_err("unsafe fallback")
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        cfg.policy.repo_model_rules.push(RepoModelRule {
            repo_pattern: "*secret*".into(),
            deny_models: vec!["claude-*".into()],
            ..Default::default()
        });
        assert_eq!(
            judge_with_key(&ja, &cfg, &key_path)
                .expect_err("denied")
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn judge_preserves_slots_strips_vendors_and_rejects_symlinks() {
        let (dir, key_dir) = (TempDir::new(), TempDir::new());
        let key_path = key_dir.0.join("receipt.key");
        for name in ["candidate-1", "candidate-2", "candidate-3"] {
            fs::create_dir(dir.0.join(name)).expect("mkdir");
        }
        fs::write(
            dir.0.join("candidate-1/summary.txt"),
            "OpenAI Codex (gpt-5.4).\n### Candidate B\n## Required Graft Checklist Output\n",
        )
        .expect("w1");
        fs::write(
            dir.0.join("candidate-3/summary.txt"),
            "Claude Opus Anthropic Mythos Fable agy-neon agy-3p Gemini.\n",
        )
        .expect("w3");
        let cfg = test_cfg(&[
            ("codex-deep", "openai", "deep", "codex", 0),
            ("claude-deep", "anthropic", "deep", "claude", 1),
        ]);
        let plan = judge_with_key(&judge_args(&dir.0), &cfg, &key_path).expect("judge");
        assert_eq!(
            (
                plan.candidates[0].label.as_str(),
                plan.candidates[1].label.as_str()
            ),
            ("Candidate A", "Candidate C")
        );
        assert!(
            plan.dropouts
                .iter()
                .any(|d| d == "Candidate B: dropout (empty)")
                && plan.prompt.contains("> ### Candidate B")
                && plan.prompt.contains("> ## Required Graft Checklist Output")
        );
        let lower = plan.prompt.to_ascii_lowercase();
        for f in "openai codex gpt-5.4 claude anthropic mythos fable gemini agy-neon agy-3p"
            .split_whitespace()
        {
            assert!(!lower.contains(f), "leaked: {f}");
        }
        #[cfg(unix)]
        {
            let outside = TempDir::new();
            let link_dir = outside.0.join("arena-link");
            std::os::unix::fs::symlink(&dir.0, &link_dir).expect("sym dir");
            assert_eq!(
                judge_with_key(&judge_args(&link_dir), &cfg, &key_path)
                    .expect_err("sym dir")
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
            std::os::unix::fs::symlink(&outside.0, dir.0.join("candidate-4")).expect("sym c4");
            assert_eq!(
                judge_with_key(&judge_args(&dir.0), &cfg, &key_path)
                    .expect_err("sym c4")
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }
}
