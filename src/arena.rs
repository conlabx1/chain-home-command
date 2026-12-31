use crate::{
    advise::{
        build_readonly_run_args, engine_vendor_family, ensure_claude_stateless, is_pool_excluded,
        resolve_caller_family, truncate_utf8_bytes,
    },
    config::{load_config, state_dir_path, ChainHomeConfig, EngineConfig},
    paths::{find_git_root, resolve_path},
    policy::{repo_rule_denies_engine, RepoModelRule},
    quota::{self, PoolStatus},
    runner::{self, Engines},
    status::{print_json, write_stdout},
};
use clap::{Args, Subcommand};
use regex::Regex;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::LazyLock,
};

pub const DEFAULT_RUBRIC: &str = "correctness,simplicity,boundary_safety,testability";
pub const MIN_CANDIDATES: usize = 2;
pub const MAX_CANDIDATES: usize = 5;
const DEFAULT_OUT_DIR_NAME: &str = ".chain-home-arena";
const MAX_CANDIDATE_SNIPPET_BYTES: usize = 8 * 1024;
const MAX_FILES_PER_CANDIDATE: usize = 32;
const MAX_WALK_DEPTH: usize = 4;
const MAX_SEQUENCE_GAP_INDEX: usize = 20;

fn io_err(kind: io::ErrorKind, msg: impl Into<String>) -> io::Error {
    io::Error::new(kind, msg.into())
}
fn perm_err(msg: impl Into<String>) -> io::Error {
    io_err(io::ErrorKind::PermissionDenied, msg)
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArenaCandidateSlot {
    pub index: usize,
    pub label: String,
    pub engine: String,
    pub pool: String,
    pub vendor_family: String,
    pub dir: String,
    pub brief: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArenaJudgeSlot {
    pub engine: String,
    pub pool: String,
    pub vendor_family: String,
    pub vendor_diverse: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArenaPlan {
    pub task: String,
    pub tier: String,
    pub out_dir: String,
    pub rubric: Vec<String>,
    pub candidates: Vec<ArenaCandidateSlot>,
    pub judge: ArenaJudgeSlot,
    pub excluded_pools: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BlindedCandidate {
    pub label: String,
    pub file_count: usize,
    pub snippet: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GraftChecklist {
    pub base_pick: Option<String>,
    pub graft_items: Vec<String>,
    pub rejected_reasons: Vec<String>,
    pub dropouts: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArenaJudgePlan {
    pub judge_engine: String,
    pub judge_pool: String,
    pub judge_family: String,
    pub caller_family: Option<String>,
    pub vendor_diverse: bool,
    pub rubric: Vec<String>,
    pub candidates: Vec<BlindedCandidate>,
    pub dropouts: Vec<String>,
    pub graft_checklist: GraftChecklist,
    pub prompt: String,
}

fn candidate_label(idx: usize) -> String {
    format!("Candidate {}", char::from(b'A' + (idx as u8 % 26)))
}

fn parse_rubric(raw: Option<&str>) -> io::Result<Vec<String>> {
    let mut items = Vec::new();
    for part in raw.unwrap_or(DEFAULT_RUBRIC).split(',') {
        let trimmed = part.trim();
        if !trimmed.is_empty() && !items.iter().any(|s| s == trimmed) {
            items.push(trimmed.to_owned());
        }
    }
    if items.is_empty() {
        return Err(invalid_err("--rubric must specify at least one criterion"));
    }
    Ok(items)
}

pub fn redact_vendor_identifiers(input: &str) -> String {
    static VENDOR_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i)\b(?:anthropic-mythos|anthropic(?:[-_][a-z0-9.]+)*|agy-gemini|agy-neon|agy-helium|agy-hydrogen|agy-carbon|agy-3p|agy(?:[-_][a-z0-9.]+)*|antigravity|openai(?:[-_][a-z0-9.]+)*|codex(?:[-_][a-z0-9.]+)*|chatgpt(?:[-_][a-z0-9.]+)*|claude(?:[-_][a-z0-9.]+)*|gemini(?:[-_][a-z0-9.]+)*|gpt-[0-9][a-z0-9._-]*|o[134]-(?:mini|pro|preview)(?:[-_][a-z0-9.]+)*|mythos|fable|sonnet|opus|haiku)\b",
        )
        .unwrap_or_else(|e| panic!("invalid vendor redaction regex: {e}"))
    });
    VENDOR_RE
        .replace_all(input, "[REDACTED_VENDOR]")
        .into_owned()
}

struct EligibleEngine<'a> {
    name: String,
    pool: String,
    family: String,
    cfg: &'a EngineConfig,
}

fn ranked_eligible_engines<'a>(
    registry: &'a Engines,
    workdir: &Path,
    rules: &[RepoModelRule],
    tier: &str,
    excluded: &BTreeSet<String>,
    avoid_family: Option<&str>,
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
                && avoid_family != Some(family.as_str())
                && repo_rule_denies_engine(
                    workdir,
                    rules,
                    name,
                    &pool,
                    cfg.model.as_deref(),
                    "readonly",
                )
                .is_none()
        })
        .map(|(name, cfg)| (name.as_str(), cfg))
        .collect();
    let ranked = quota::select_tier_candidates(tier, "readonly", false, &allowed, pools)?;
    Ok(ranked
        .into_iter()
        .filter_map(|cand| {
            let (canonical, cfg) = registry.resolve(&cand.engine).ok()?;
            let (pool, family) = engine_vendor_family(canonical, cfg);
            Some(EligibleEngine {
                name: canonical.to_owned(),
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
    let mut chosen = Vec::with_capacity(count);
    let (mut seen_fams, mut seen_names) = (BTreeSet::new(), BTreeSet::new());
    for cand in ranked {
        if chosen.len() < count && seen_fams.insert(cand.family.as_str()) {
            seen_names.insert(cand.name.as_str());
            chosen.push(cand);
        }
    }
    for cand in ranked {
        if chosen.len() < count && seen_names.insert(cand.name.as_str()) {
            chosen.push(cand);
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
    let primary_family = candidates.first().map_or("", |c| c.family.as_str());
    let cand_fams: BTreeSet<&str> = candidates.iter().map(|c| c.family.as_str()).collect();
    let avail_fams: BTreeSet<&str> = ranked.iter().map(|c| c.family.as_str()).collect();
    let picked = if avail_fams.len() >= 2 {
        ranked
            .iter()
            .find(|e| !cand_fams.contains(e.family.as_str()))
            .or_else(|| ranked.iter().find(|e| e.family != primary_family))
    } else {
        ranked.first()
    }
    .ok_or_else(|| {
        io_err(
            io::ErrorKind::NotFound,
            "no eligible engine for arena judge",
        )
    })?;
    Ok(ArenaJudgeSlot {
        engine: picked.name.clone(),
        pool: picked.pool.clone(),
        vendor_family: picked.family.clone(),
        vendor_diverse: avail_fams.len() >= 2 && picked.family != primary_family,
    })
}

fn build_plan_with_pools(
    args: &ArenaPlanArgs,
    cfg: &ChainHomeConfig,
    pools: &BTreeMap<String, PoolStatus>,
) -> io::Result<ArenaPlan> {
    if !(MIN_CANDIDATES..=MAX_CANDIDATES).contains(&args.candidates) {
        return Err(invalid_err(format!(
            "--candidates must be {MIN_CANDIDATES}..={MAX_CANDIDATES} (got {})",
            args.candidates
        )));
    }
    if args.task.trim().is_empty() {
        return Err(invalid_err("--task must not be empty"));
    }
    if !matches!(args.tier.as_str(), "deep" | "fast") {
        return Err(invalid_err(format!(
            "invalid arena tier '{}': expected deep or fast",
            args.tier
        )));
    }
    let rubric = parse_rubric(args.rubric.as_deref())?;
    let dir = resolve_path(&args.workdir.to_string_lossy(), None);
    if !dir.is_dir() {
        return Err(io_err(
            io::ErrorKind::NotFound,
            format!("workdir is not a directory: {}", dir.display()),
        ));
    }
    let out_dir = match &args.out_dir {
        Some(p) if p.is_absolute() => p.clone(),
        Some(p) => dir.join(p),
        None => dir.join(DEFAULT_OUT_DIR_NAME),
    };
    let registry = Engines::new(&cfg.engines)?;
    let excluded = runner::excluded_pools(cfg, &dir, &args.exclude_pool);
    let ranked = ranked_eligible_engines(
        &registry,
        &dir,
        &cfg.policy.repo_model_rules,
        &args.tier,
        &excluded,
        None,
        pools,
    )?;
    if ranked.is_empty() {
        return Err(io_err(
            io::ErrorKind::NotFound,
            format!(
                "no eligible '{}' engines for arena plan (excluded pools: {})",
                args.tier,
                format_excluded(&excluded)
            ),
        ));
    }
    let picked = pick_diverse_candidates(&ranked, args.candidates);
    let judge = pick_plan_judge(&ranked, &picked)?;
    let task = args.task.trim().to_owned();
    let criteria = rubric.join(", ");
    let candidates = picked
        .into_iter()
        .enumerate()
        .map(|(idx, cand)| {
            let slot_index = idx + 1;
            let label = candidate_label(idx);
            let slot_dir = out_dir.join(format!("candidate-{slot_index}"));
            let brief = format!(
                "# Arena Candidate Brief ({label})\n\nTask:\n{task}\n\nIsolated Output Directory:\n{}\n\nRubric Criteria:\n{criteria}\n\nBlinding Rules:\n- Write all deliverables inside your isolated output directory only.\n- Do not include vendor names, model names, or provider identifiers in any artifact.\n",
                slot_dir.display()
            );
            ArenaCandidateSlot {
                index: slot_index,
                label,
                engine: cand.name.clone(),
                pool: cand.pool.clone(),
                vendor_family: cand.family.clone(),
                dir: slot_dir.to_string_lossy().into_owned(),
                brief,
            }
        })
        .collect();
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

pub fn build_plan(args: &ArenaPlanArgs, cfg: &ChainHomeConfig) -> io::Result<ArenaPlan> {
    build_plan_with_pools(args, cfg, &BTreeMap::new())
}

fn candidate_sort_key(name: &str) -> (u8, usize, String) {
    match name
        .strip_prefix("candidate-")
        .and_then(|s| s.parse::<usize>().ok())
    {
        Some(num) => (0, num, name.to_owned()),
        None => (1, usize::MAX, name.to_owned()),
    }
}

fn collect_regular_files_strict(
    candidate_root: &Path,
    current_dir: &Path,
    depth: usize,
    files: &mut Vec<PathBuf>,
) -> io::Result<()> {
    if depth > MAX_WALK_DEPTH {
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(current_dir)?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<io::Result<_>>()?;
    entries.sort();
    for path in entries {
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(perm_err(format!(
                "symlink rejected inside arena candidate: {}",
                path.display()
            )));
        }
        let canonical = fs::canonicalize(&path)?;
        if !canonical.starts_with(candidate_root) {
            return Err(perm_err(format!(
                "path escapes arena candidate directory: {}",
                path.display()
            )));
        }
        if meta.file_type().is_dir() {
            collect_regular_files_strict(candidate_root, &canonical, depth + 1, files)?;
        } else if meta.file_type().is_file() && files.len() < MAX_FILES_PER_CANDIDATE {
            files.push(canonical);
        }
    }
    Ok(())
}

fn read_candidate_snippet(candidate_root: &Path) -> io::Result<Option<(usize, String)>> {
    let mut files = Vec::new();
    collect_regular_files_strict(candidate_root, candidate_root, 0, &mut files)?;
    let (mut combined, mut non_empty_files, mut remaining) =
        (String::new(), 0usize, MAX_CANDIDATE_SNIPPET_BYTES);
    for file_path in &files {
        let pre = fs::symlink_metadata(file_path)?;
        if pre.file_type().is_symlink() || !pre.file_type().is_file() {
            return Err(perm_err(format!(
                "non-regular file rejected: {}",
                file_path.display()
            )));
        }
        if pre.len() == 0 {
            continue;
        }
        non_empty_files += 1;
        if remaining == 0 {
            continue;
        }
        let rel = file_path
            .strip_prefix(candidate_root)
            .unwrap_or(file_path)
            .to_string_lossy();
        let header = format!("--- {} ---\n", redact_vendor_identifiers(&rel));
        if header.len() >= remaining {
            break;
        }
        combined.push_str(&header);
        remaining -= header.len();

        let file = fs::File::open(file_path)?;
        let post = file.metadata()?;
        if !post.file_type().is_file() {
            return Err(perm_err("opened artifact failed regular-file verification"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if pre.dev() != post.dev() || pre.ino() != post.ino() {
                return Err(perm_err("candidate artifact replaced concurrently"));
            }
        }
        let mut raw = Vec::new();
        file.take(remaining as u64).read_to_end(&mut raw)?;
        let body = if raw.contains(&0) {
            "[binary artifact omitted]\n".to_owned()
        } else {
            format!(
                "{}\n",
                redact_vendor_identifiers(&String::from_utf8_lossy(&raw))
            )
        };
        let chunk = truncate_utf8_bytes(&body, remaining);
        remaining = remaining.saturating_sub(chunk.len());
        combined.push_str(&chunk);
    }
    if non_empty_files == 0 {
        return Ok(None);
    }
    Ok(Some((
        non_empty_files,
        truncate_utf8_bytes(combined.trim_end(), MAX_CANDIDATE_SNIPPET_BYTES),
    )))
}

fn scan_arena_candidates(arena_dir: &Path) -> io::Result<(Vec<BlindedCandidate>, Vec<String>)> {
    let dir_meta = fs::symlink_metadata(arena_dir)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(perm_err(format!(
            "--dir must be a regular non-symlink directory: {}",
            arena_dir.display()
        )));
    }
    let canonical_root = fs::canonicalize(arena_dir)?;
    let mut discovered = Vec::new();
    for entry in fs::read_dir(&canonical_root)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("candidate-") {
            discovered.push((name, entry.path()));
        }
    }
    if discovered.is_empty() {
        return Err(io_err(
            io::ErrorKind::NotFound,
            format!(
                "no candidate-* directories found under {}",
                canonical_root.display()
            ),
        ));
    }
    discovered.sort_by_key(|a| candidate_sort_key(&a.0));

    let (mut present, mut max_idx) = (BTreeSet::new(), 0usize);
    for (name, _) in &discovered {
        if let Some(num) = name
            .strip_prefix("candidate-")
            .and_then(|rest| rest.parse::<usize>().ok())
            .filter(|&n| n > 0 && n <= MAX_SEQUENCE_GAP_INDEX)
        {
            present.insert(num);
            max_idx = max_idx.max(num);
        }
    }
    let mut dropouts: Vec<String> = (1..=max_idx)
        .filter(|i| !present.contains(i))
        .map(|i| format!("candidate-{i} (missing)"))
        .collect();

    let mut candidates = Vec::new();
    for (name, path) in discovered {
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(perm_err(format!(
                "symlink candidate entry rejected: {}",
                path.display()
            )));
        }
        if !meta.file_type().is_dir() {
            return Err(invalid_err(format!(
                "candidate entry must be a directory: {}",
                path.display()
            )));
        }
        let canonical_cand = fs::canonicalize(&path)?;
        if !canonical_cand.starts_with(&canonical_root) {
            return Err(perm_err(format!(
                "candidate path escapes arena directory: {}",
                path.display()
            )));
        }
        match read_candidate_snippet(&canonical_cand)? {
            Some((file_count, snippet)) => candidates.push(BlindedCandidate {
                label: candidate_label(candidates.len()),
                file_count,
                snippet,
            }),
            None => dropouts.push(format!("{name} (empty)")),
        }
    }
    if candidates.is_empty() {
        return Err(io_err(
            io::ErrorKind::InvalidData,
            "all candidate directories are empty; nothing to judge",
        ));
    }
    Ok((candidates, dropouts))
}

fn select_judge_engine<'a>(
    registry: &'a Engines,
    workdir: &Path,
    rules: &[RepoModelRule],
    excluded: &BTreeSet<String>,
    caller_family: Option<&str>,
    pools: &BTreeMap<String, PoolStatus>,
) -> io::Result<(String, String, String, &'a EngineConfig)> {
    for tier in ["deep", "security", "fast", "lite"] {
        let ranked = ranked_eligible_engines(
            registry,
            workdir,
            rules,
            tier,
            excluded,
            caller_family,
            pools,
        )?;
        if let Some(first) = ranked.first() {
            return Ok((
                first.name.clone(),
                first.pool.clone(),
                first.family.clone(),
                first.cfg,
            ));
        }
    }
    let div = caller_family.map_or_else(
        || "any eligible vendor".to_owned(),
        |cf| format!("distinct from caller vendor family '{cf}'"),
    );
    Err(io_err(
        io::ErrorKind::NotFound,
        format!(
            "no eligible cross-vendor arena judge found ({div}; excluded pools: {})",
            format_excluded(excluded)
        ),
    ))
}

fn format_judge_prompt(
    rubric: &[String],
    candidates: &[BlindedCandidate],
    dropouts: &[String],
) -> String {
    let mut out = String::from(
        "# Blinded Cross-Vendor Arena Judge (Strict Readonly)\n\nEvaluate each anonymized candidate strictly on merit against the rubric.\nDo not modify files.\n\n## Rubric\n",
    );
    for criterion in rubric {
        let _ = writeln!(out, "- {criterion}");
    }
    if !dropouts.is_empty() {
        out.push_str("\n## Dropouts\n");
        for item in dropouts {
            let _ = writeln!(out, "- {item}");
        }
    }
    out.push_str("\n## Anonymized Candidates\n");
    for cand in candidates {
        let _ = writeln!(
            out,
            "\n### {} (files: {})\n{}",
            cand.label, cand.file_count, cand.snippet
        );
    }
    out.push_str(
        "\n## Required Graft Checklist Output\nbase_pick: <Candidate A | Candidate B | ...>\ngraft_items:\n- <specific improvement from another candidate to graft>\nrejected_reasons:\n- <Candidate X: concise reason>\ndropouts:\n",
    );
    if dropouts.is_empty() {
        out.push_str("- none\n");
    } else {
        for item in dropouts {
            let _ = writeln!(out, "- {item}");
        }
    }
    out
}

fn build_judge_plan_with_pools(
    args: &ArenaJudgeArgs,
    cfg: &ChainHomeConfig,
    pools: &BTreeMap<String, PoolStatus>,
) -> io::Result<(ArenaJudgePlan, EngineConfig, BTreeSet<String>, PathBuf)> {
    let rubric = parse_rubric(args.rubric.as_deref())?;
    let dir = resolve_path(&args.dir.to_string_lossy(), None);
    let (candidates, dropouts) = scan_arena_candidates(&dir)?;
    let registry = Engines::new(&cfg.engines)?;
    let excluded = runner::excluded_pools(cfg, &dir, &args.exclude_pool);
    let caller_family = resolve_caller_family(&registry, args.caller_pool.as_deref());
    let (judge_engine, judge_pool, judge_family, engine_cfg) = select_judge_engine(
        &registry,
        &dir,
        &cfg.policy.repo_model_rules,
        &excluded,
        caller_family.as_deref(),
        pools,
    )?;
    let vendor_diverse = caller_family
        .as_deref()
        .is_some_and(|cf| cf != judge_family);
    let prompt = format_judge_prompt(&rubric, &candidates, &dropouts);
    let graft_checklist = GraftChecklist {
        base_pick: None,
        graft_items: Vec::new(),
        rejected_reasons: Vec::new(),
        dropouts: dropouts.clone(),
    };
    let plan = ArenaJudgePlan {
        judge_engine,
        judge_pool,
        judge_family,
        caller_family,
        vendor_diverse,
        rubric,
        candidates,
        dropouts,
        graft_checklist,
        prompt,
    };
    Ok((plan, engine_cfg.clone(), excluded, dir))
}

pub fn build_judge_plan(
    args: &ArenaJudgeArgs,
    cfg: &ChainHomeConfig,
) -> io::Result<ArenaJudgePlan> {
    build_judge_plan_with_pools(args, cfg, &BTreeMap::new()).map(|(plan, _, _, _)| plan)
}

fn load_cfg_and_pools(dir: &Path) -> io::Result<(ChainHomeConfig, BTreeMap<String, PoolStatus>)> {
    let cfg = load_config(find_git_root(dir).as_deref())?;
    let registry = Engines::new(&cfg.engines)?;
    let pools =
        quota::inspect_pools_with_orca(&state_dir_path(), dir, &registry.entries, false, false)
            .unwrap_or_default();
    Ok((cfg, pools))
}

fn format_human_arena_plan(plan: &ArenaPlan) -> String {
    let mut out = format!(
        "[ARENA-PLAN] tier={} candidates={} judge={}({}/{}) vendor_diverse={} out_dir={}\n  rubric: {}\n",
        plan.tier,
        plan.candidates.len(),
        plan.judge.engine,
        plan.judge.pool,
        plan.judge.vendor_family,
        plan.judge.vendor_diverse,
        plan.out_dir,
        plan.rubric.join(", ")
    );
    for c in &plan.candidates {
        let _ = writeln!(
            out,
            "  {} -> engine={}({}/{}) dir={}",
            c.label, c.engine, c.pool, c.vendor_family, c.dir
        );
    }
    out
}

fn format_human_judge_plan(plan: &ArenaJudgePlan) -> String {
    let labels = plan
        .candidates
        .iter()
        .map(|c| c.label.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let drops = if plan.dropouts.is_empty() {
        "none".to_owned()
    } else {
        plan.dropouts.join(", ")
    };
    format!(
        "[ARENA-JUDGE] judge={}({}/{}) vendor_diverse={} candidates=[{labels}] dropouts=[{drops}] rubric=[{}]\n",
        plan.judge_engine,
        plan.judge_pool,
        plan.judge_family,
        plan.vendor_diverse,
        plan.rubric.join(", ")
    )
}

pub fn run(args: ArenaArgs) -> io::Result<i32> {
    match args.command {
        ArenaCommand::Plan(plan_args) => {
            let dir = resolve_path(&plan_args.workdir.to_string_lossy(), None);
            let (cfg, pools) = load_cfg_and_pools(&dir)?;
            let plan = build_plan_with_pools(&plan_args, &cfg, &pools)?;
            if plan_args.json {
                print_json(&plan)?;
            } else {
                write_stdout(&format_human_arena_plan(&plan))?;
            }
            Ok(0)
        }
        ArenaCommand::Judge(judge_args) => {
            let dir = resolve_path(&judge_args.dir.to_string_lossy(), None);
            let (cfg, pools) = load_cfg_and_pools(&dir)?;
            let (plan, engine_cfg, excluded, resolved_dir) =
                build_judge_plan_with_pools(&judge_args, &cfg, &pools)?;
            if judge_args.dry_run {
                if judge_args.json {
                    print_json(&plan)?;
                } else {
                    write_stdout(&format_human_judge_plan(&plan))?;
                }
                return Ok(0);
            }
            ensure_claude_stateless(&plan.judge_engine, &engine_cfg)?;
            let run_args = build_readonly_run_args(
                &plan.judge_engine,
                &resolved_dir,
                &plan.prompt,
                &excluded,
            )?;
            runner::run(run_args)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    fn test_cfg_with_engines(specs: &[(&str, &str, &str, &str, i32)]) -> ChainHomeConfig {
        let mut cfg = ChainHomeConfig::default();
        for &(name, pool, tier, command, priority) in specs {
            cfg.engines.insert(
                name.into(),
                EngineConfig {
                    kind: "cli".into(),
                    tier: tier.into(),
                    provider_pool: pool.into(),
                    command: command.into(),
                    priority,
                    args: if command == "claude" {
                        vec!["-p".into(), "--no-session-persistence".into()]
                    } else {
                        vec![]
                    },
                    ..Default::default()
                },
            );
        }
        cfg
    }

    fn base_plan_args(workdir: &Path) -> ArenaPlanArgs {
        ArenaPlanArgs {
            task: "Design a bounded retry queue".into(),
            candidates: 3,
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
    fn plan_rejects_out_of_range_candidates_and_enforces_cross_vendor_judge() {
        let dir = TempDir::new();
        let cfg = test_cfg_with_engines(&[
            ("codex-deep", "openai", "deep", "codex", 0),
            ("agy-deep", "agy-gemini", "deep", "agy", 1),
            ("claude-deep", "anthropic", "deep", "claude", 2),
        ]);
        for invalid in [1usize, 6usize] {
            let mut bad = base_plan_args(&dir.0);
            bad.candidates = invalid;
            assert_eq!(
                build_plan(&bad, &cfg).expect_err("range").kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let plan = build_plan(&base_plan_args(&dir.0), &cfg).expect("arena plan");
        let labels: Vec<&str> = plan.candidates.iter().map(|c| c.label.as_str()).collect();
        assert_eq!(labels, vec!["Candidate A", "Candidate B", "Candidate C"]);
        assert_ne!(plan.judge.vendor_family, plan.candidates[0].vendor_family);
        assert!(plan.judge.vendor_diverse);
        assert_eq!(
            plan.rubric,
            [
                "correctness",
                "simplicity",
                "boundary_safety",
                "testability"
            ]
        );
    }

    #[test]
    fn judge_detects_dropout_strips_vendor_names_and_outputs_graft_checklist() {
        let dir = TempDir::new();
        for name in ["candidate-1", "candidate-2", "candidate-3"] {
            fs::create_dir(dir.0.join(name)).expect("mkdir candidate");
        }
        fs::write(
            dir.0.join("candidate-1/summary.txt"),
            "Implemented by OpenAI Codex (gpt-5.4) with bounded retry logic.\n",
        )
        .expect("write c1");
        fs::write(
            dir.0.join("candidate-3/summary.txt"),
            "Built with Claude Opus via Anthropic Mythos / Fable and agy-neon, agy-helium, agy-3p, Gemini.\n",
        )
        .expect("write c3");

        let cfg = test_cfg_with_engines(&[
            ("codex-deep", "openai", "deep", "codex", 0),
            ("claude-deep", "anthropic", "deep", "claude", 1),
        ]);
        let plan = build_judge_plan(&judge_args(&dir.0), &cfg).expect("judge plan");
        assert_eq!(plan.judge_family, "anthropic");
        assert!(plan.vendor_diverse);
        assert_eq!(plan.candidates.len(), 2);
        assert_eq!(plan.candidates[0].label, "Candidate A");
        assert_eq!(plan.candidates[1].label, "Candidate B");
        assert!(plan
            .dropouts
            .iter()
            .any(|d| d.starts_with("candidate-2") && d.contains("empty")));
        assert_eq!(plan.graft_checklist.dropouts, plan.dropouts);

        let lower_prompt = plan.prompt.to_ascii_lowercase();
        for forbidden in
            "openai codex gpt-5.4 claude anthropic mythos fable gemini agy-neon agy-helium agy-3p"
                .split_whitespace()
        {
            assert!(!lower_prompt.contains(forbidden), "leaked: {forbidden}");
        }
        for section in "base_pick: graft_items: rejected_reasons: dropouts:".split_whitespace() {
            assert!(plan.prompt.contains(section), "missing section: {section}");
        }
        let json = serde_json::to_value(&plan).expect("serialize judge plan");
        for key in ["basePick", "graftItems", "rejectedReasons", "dropouts"] {
            assert!(json["graftChecklist"].get(key).is_some(), "missing {key}");
        }
    }

    #[test]
    fn judge_rejects_symlink_candidate_directory() {
        let (dir, outside) = (TempDir::new(), TempDir::new());
        let c1 = dir.0.join("candidate-1");
        fs::create_dir(&c1).expect("mkdir c1");
        fs::write(c1.join("solution.txt"), "clean candidate output\n").expect("write c1");
        fs::write(outside.0.join("secret.txt"), "outside secret\n").expect("write outside");

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside.0, dir.0.join("candidate-2")).expect("symlink c2");
            let cfg = test_cfg_with_engines(&[
                ("codex-deep", "openai", "deep", "codex", 0),
                ("claude-deep", "anthropic", "deep", "claude", 1),
            ]);
            let err = build_judge_plan(&judge_args(&dir.0), &cfg)
                .expect_err("symlink candidate-2 must fail");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn vendor_redaction_preserves_normal_english_words() {
        let clean = redact_vendor_identifiers(
            "An affable octopus discussed pedagogy while OpenAI and agy-neon were redacted.",
        );
        assert!(
            clean.contains("affable") && clean.contains("octopus") && clean.contains("pedagogy")
        );
        assert!(!clean.to_ascii_lowercase().contains("openai"));
        assert!(!clean.to_ascii_lowercase().contains("agy-neon"));
    }
}
