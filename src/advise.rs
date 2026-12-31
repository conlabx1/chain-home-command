use crate::{
    child_env::scrub_git_env,
    config::{load_config, state_dir_path, ChainHomeConfig, EngineConfig},
    modes::is_claude_cli,
    paths::{find_git_root, resolve_path},
    pipeline::effective_model_family,
    quota::{self, PoolStatus},
    runner::{self, Engines, RunArgs},
    status::{print_json, write_stdout},
};
use clap::{Args, Parser, ValueEnum};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs,
    io::{self, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    process::Command,
};

pub const MAX_DIFF_BYTES: usize = 16 * 1024;
pub const MAX_DIFF_STAT_BYTES: usize = 4 * 1024;
pub const MAX_ERROR_LOG_BYTES: usize = 4 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AdviseCheckpoint {
    #[default]
    Decision,
    Stuck,
    PreDone,
}

impl AdviseCheckpoint {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Decision => "decision",
            Self::Stuck => "stuck",
            Self::PreDone => "pre-done",
        }
    }

    fn framing(self) -> &'static str {
        match self {
            Self::Decision => {
                "Checkpoint: decision. Evaluate design tradeoffs, edge cases, and simpler alternatives before committing to this direction."
            }
            Self::Stuck => {
                "Checkpoint: stuck. Diagnose the root cause of the blocker or loop and recommend the smallest concrete next step."
            }
            Self::PreDone => {
                "Checkpoint: pre-done. Perform a final cross-vendor sanity check for missed regressions, boundary bugs, and verification gaps."
            }
        }
    }
}

#[derive(Clone, Debug, Args)]
pub struct AdviseArgs {
    #[arg(
        long,
        default_value = ".",
        value_name = "DIR",
        help = "대상 작업 디렉터리"
    )]
    pub workdir: PathBuf,
    #[arg(
        long,
        value_name = "TEXT",
        help = "교차 벤더 조언자에게 물을 핵심 질문"
    )]
    pub question: String,
    #[arg(
        long,
        value_enum,
        default_value_t = AdviseCheckpoint::Decision,
        help = "상담 시점(decision|stuck|pre-done)"
    )]
    pub checkpoint: AdviseCheckpoint,
    #[arg(
        long,
        value_name = "POOL",
        help = "호출자 프로바이더 풀(예: agy-gemini, openai, anthropic). 동일 벤더 계열은 후보에서 제외"
    )]
    pub caller_pool: Option<String>,
    #[arg(
        long,
        default_value = "HEAD",
        value_name = "REF",
        help = "git diff 비교 기준 ref"
    )]
    pub diff_base: String,
    #[arg(
        long,
        value_name = "PATH",
        help = "첨부할 오류 로그 파일 경로(심볼릭 링크 차단, 최대 4 KiB tail)"
    )]
    pub error_log: Option<PathBuf>,
    #[arg(
        long,
        default_value = "deep",
        value_parser = ["deep", "fast", "security"],
        help = "조언자 등급(deep|fast|security)"
    )]
    pub tier: String,
    #[arg(
        long = "exclude-pool",
        value_name = "POOL",
        help = "제외할 프로바이더 풀(반복 지정 가능)"
    )]
    pub exclude_pool: Vec<String>,
    #[arg(long, help = "워커를 호출하지 않고 상담 계획과 브리핑만 출력")]
    pub dry_run: bool,
    #[arg(long, help = "JSON으로 출력")]
    pub json: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdvisePlan {
    pub engine: String,
    pub pool: String,
    pub vendor_family: String,
    pub caller_family: Option<String>,
    pub vendor_diverse: bool,
    pub checkpoint: AdviseCheckpoint,
    pub tier: String,
    pub diff_stat: String,
    pub briefing: String,
}

#[derive(Parser)]
struct RunnerCliShim {
    #[command(flatten)]
    run: RunArgs,
}

pub(crate) fn is_pool_excluded(pool: &str, family: &str, excluded: &BTreeSet<String>) -> bool {
    let pool_low = pool.trim().to_ascii_lowercase();
    let fam_low = family.trim().to_ascii_lowercase();
    excluded.contains(&pool_low)
        || excluded.iter().any(|ex| {
            let ex_low = ex.trim().to_ascii_lowercase();
            !ex_low.is_empty()
                && (ex_low == fam_low
                    || pool_low.starts_with(&format!("{ex_low}-"))
                    || (ex_low == "agy-3p" && fam_low == "anthropic")
                    || (ex_low == "agy-gemini" && fam_low == "google"))
        })
}

pub(crate) fn engine_vendor_family(name: &str, engine: &EngineConfig) -> (String, String) {
    let pool = engine.effective_pool(name).trim().to_ascii_lowercase();
    let model = engine.model.as_deref().unwrap_or("");
    let family = effective_model_family(&pool, model);
    (pool, family)
}

pub(crate) fn resolve_caller_family(
    registry: &Engines,
    caller_pool: Option<&str>,
) -> Option<String> {
    let raw = caller_pool?.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok((canonical, engine)) = registry.resolve(raw) {
        let (_, family) = engine_vendor_family(canonical, engine);
        return Some(family);
    }
    Some(effective_model_family(raw, ""))
}

pub(crate) fn ensure_claude_stateless(name: &str, engine: &EngineConfig) -> io::Result<()> {
    if is_claude_cli(engine)
        && !engine
            .args_for("readonly")
            .any(|arg| arg == "--no-session-persistence")
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Claude engine '{name}' requires --no-session-persistence in args or args_readonly"
            ),
        ));
    }
    Ok(())
}

pub(crate) fn build_readonly_run_args(
    engine: &str,
    workdir: &Path,
    prompt: &str,
    excluded: &BTreeSet<String>,
) -> io::Result<RunArgs> {
    let mut workdir_arg = OsString::from("--workdir=");
    workdir_arg.push(workdir.as_os_str());
    let mut argv = vec![
        OsString::from("chain-home"),
        OsString::from(format!("--engine={engine}")),
        OsString::from("--mode=readonly"),
        workdir_arg,
        OsString::from(format!("--prompt={prompt}")),
        OsString::from("--no-turn0"),
    ];
    for pool in excluded {
        argv.push(OsString::from(format!("--exclude-pool={pool}")));
    }
    RunnerCliShim::try_parse_from(argv)
        .map(|shim| shim.run)
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("failed to prepare readonly runner arguments: {e}"),
            )
        })
}

pub(crate) fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    const MARKER: &str = "\n[truncated]";
    if max_bytes <= MARKER.len() {
        let mut end = max_bytes;
        while end > 0 && !input.is_char_boundary(end) {
            end -= 1;
        }
        return input.get(..end).unwrap_or_default().to_owned();
    }
    let limit = max_bytes - MARKER.len();
    let mut end = limit;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + MARKER.len());
    out.push_str(input.get(..end).unwrap_or_default());
    out.push_str(MARKER);
    out
}

pub(crate) fn truncate_tail_utf8_bytes(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut start = input.len() - max_bytes;
    while start < input.len() && !input.is_char_boundary(start) {
        start += 1;
    }
    input.get(start..).unwrap_or_default().to_owned()
}

pub fn validate_diff_base(diff_base: &str) -> io::Result<()> {
    if diff_base.is_empty()
        || diff_base.starts_with('-')
        || diff_base.contains(['\0', '\r', '\n', '='])
        || diff_base.chars().any(char::is_whitespace)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid --diff-base reference: '{diff_base}'"),
        ));
    }
    Ok(())
}

pub fn read_error_log_tail(path: &Path, max_bytes: usize) -> io::Result<String> {
    let pre = fs::symlink_metadata(path)?;
    if pre.file_type().is_symlink() || !pre.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "--error-log must point to a regular non-symlink file: {}",
                path.display()
            ),
        ));
    }
    let mut file = fs::File::open(path)?;
    let post = file.metadata()?;
    if !post.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "opened --error-log failed regular-file verification",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if pre.dev() != post.dev() || pre.ino() != post.ino() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "--error-log was replaced concurrently while opening",
            ));
        }
    }
    let len = post.len();
    let max_u64 = max_bytes as u64;
    if len > max_u64 {
        file.seek(SeekFrom::Start(len - max_u64))?;
    }
    let mut buf = Vec::with_capacity((len.min(max_u64)) as usize);
    file.take(max_u64).read_to_end(&mut buf)?;
    let mut skip = 0usize;
    while skip < buf.len() && skip < 4 && (buf[skip] & 0b1100_0000) == 0b1000_0000 {
        skip += 1;
    }
    let lossy = String::from_utf8_lossy(&buf[skip..]);
    Ok(truncate_tail_utf8_bytes(&lossy, max_bytes))
}

fn run_git_diff(root: &Path, args: &[&OsStr]) -> io::Result<std::process::Output> {
    let mut cmd = Command::new("git");
    scrub_git_env(&mut cmd);
    cmd.arg("--literal-pathspecs")
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .output()
}

fn collect_git_diff(dir: &Path, diff_base: &str) -> io::Result<(String, String)> {
    let Some(root) = find_git_root(dir) else {
        return Ok((
            "(not a git repository)".into(),
            "(not a git repository)".into(),
        ));
    };
    let stat_out = run_git_diff(
        &root,
        &[
            OsStr::new("diff"),
            OsStr::new("--stat"),
            OsStr::new("--no-ext-diff"),
            OsStr::new("--no-textconv"),
            OsStr::new("--no-color"),
            OsStr::new(diff_base),
            OsStr::new("--"),
        ],
    )?;
    if !stat_out.status.success() {
        let stderr = String::from_utf8_lossy(&stat_out.stderr).trim().to_owned();
        if diff_base == "HEAD" {
            let head_check = run_git_diff(
                &root,
                &[
                    OsStr::new("rev-parse"),
                    OsStr::new("--verify"),
                    OsStr::new("HEAD"),
                ],
            )?;
            if !head_check.status.success() {
                return Ok(("(no commits yet)".into(), "(no commits yet)".into()));
            }
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("git diff failed for base '{diff_base}': {stderr}"),
        ));
    }
    let patch_out = run_git_diff(
        &root,
        &[
            OsStr::new("diff"),
            OsStr::new("--no-ext-diff"),
            OsStr::new("--no-textconv"),
            OsStr::new("--no-color"),
            OsStr::new(diff_base),
            OsStr::new("--"),
        ],
    )?;
    if !patch_out.status.success() {
        let stderr = String::from_utf8_lossy(&patch_out.stderr).trim().to_owned();
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("git diff patch failed for base '{diff_base}': {stderr}"),
        ));
    }
    let raw_stat = String::from_utf8_lossy(&stat_out.stdout);
    let trimmed_stat = raw_stat.trim();
    let diff_stat = if trimmed_stat.is_empty() {
        "(no diff)".into()
    } else {
        truncate_utf8_bytes(trimmed_stat, MAX_DIFF_STAT_BYTES)
    };
    let raw_patch = String::from_utf8_lossy(&patch_out.stdout);
    let diff_patch = if raw_patch.trim().is_empty() {
        "(no diff)".into()
    } else {
        truncate_utf8_bytes(&raw_patch, MAX_DIFF_BYTES)
    };
    Ok((diff_stat, diff_patch))
}

fn format_briefing(
    args: &AdviseArgs,
    diff_stat: &str,
    diff_patch: &str,
    error_tail: Option<&str>,
) -> String {
    let mut out = String::new();
    out.push_str("# Cross-Vendor Advisor Consultation (Strict Readonly)\n\n");
    out.push_str(args.checkpoint.framing());
    out.push_str("\nDo not edit files or run destructive commands.\n\n");
    out.push_str("## Question\n");
    out.push_str(args.question.trim());
    out.push_str("\n\n## Git Diff Stat (base: ");
    out.push_str(&args.diff_base);
    out.push_str(")\n");
    out.push_str(diff_stat);
    out.push_str("\n\n## Git Diff Patch (bounded <= 16 KiB)\n");
    out.push_str(diff_patch);
    if let Some(tail) = error_tail {
        out.push_str("\n\n## Error Log Tail (bounded <= 4 KiB)\n");
        out.push_str(tail);
    }
    out.push_str("\n\n## Required Response Template\n");
    out.push_str("Verdict: PROCEED | PROCEED_WITH_CHANGES | STOP\n");
    out.push_str("Why:\n- <concise root justification grounded in the diff/log>\n");
    out.push_str("Recommendations:\n- <ordered concrete actions>\n");
    out.push_str("Risks:\n- <remaining failure modes or blind spots>\n");
    out.push_str("Confidence: HIGH | MEDIUM | LOW\n");
    out
}

fn select_advisor_candidate<'a>(
    registry: &'a Engines,
    workdir: &Path,
    repo_rules: &[crate::policy::RepoModelRule],
    tier: &str,
    excluded: &BTreeSet<String>,
    caller_family: Option<&str>,
    pools: &BTreeMap<String, PoolStatus>,
) -> io::Result<(String, String, String, &'a EngineConfig)> {
    let allowed: Vec<(&str, &EngineConfig)> = registry
        .entries
        .iter()
        .filter(|(name, cfg)| {
            if cfg.tier != tier || !cfg.supports_mode("readonly", false) {
                return false;
            }
            let (pool, fam) = engine_vendor_family(name, cfg);
            if is_pool_excluded(&pool, &fam, excluded) {
                return false;
            }
            if crate::policy::repo_rule_denies_engine(
                workdir,
                repo_rules,
                name,
                &pool,
                cfg.model.as_deref(),
                "readonly",
            )
            .is_some()
            {
                return false;
            }
            if let Some(cf) = caller_family {
                if fam == cf {
                    return false;
                }
            }
            true
        })
        .map(|(name, cfg)| (name.as_str(), cfg))
        .collect();
    let ranked = quota::select_tier_candidates(tier, "readonly", false, &allowed, pools)?;
    let chosen = ranked.first().ok_or_else(|| {
        let excl_note = if excluded.is_empty() {
            "none".to_owned()
        } else {
            excluded.iter().cloned().collect::<Vec<_>>().join(", ")
        };
        let diversity_note = match caller_family {
            Some(cf) => format!("distinct from caller vendor family '{cf}'"),
            None => "for advisor routing".to_owned(),
        };
        io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "no eligible '{tier}' cross-vendor advisor engine found ({diversity_note}; excluded pools: {excl_note})"
            ),
        )
    })?;
    let (canonical, engine_cfg) = registry.resolve(&chosen.engine)?;
    let (pool, vendor_family) = engine_vendor_family(canonical, engine_cfg);
    Ok((canonical.to_owned(), pool, vendor_family, engine_cfg))
}

fn build_plan_with_pools(
    args: &AdviseArgs,
    cfg: &ChainHomeConfig,
    pools: &BTreeMap<String, PoolStatus>,
) -> io::Result<(AdvisePlan, EngineConfig, BTreeSet<String>, PathBuf)> {
    if args.question.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--question must not be empty",
        ));
    }
    if !matches!(args.tier.as_str(), "deep" | "fast" | "security") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid advisor tier '{}': expected deep, fast, or security",
                args.tier
            ),
        ));
    }
    quota::validate_tier(&args.tier)?;
    validate_diff_base(&args.diff_base)?;

    let dir = resolve_path(&args.workdir.to_string_lossy(), None);
    if !dir.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("workdir is not a directory: {}", dir.display()),
        ));
    }

    let registry = Engines::new(&cfg.engines)?;
    let excluded = runner::excluded_pools(cfg, &dir, &args.exclude_pool);
    let caller_family = resolve_caller_family(&registry, args.caller_pool.as_deref());
    let (engine, pool, vendor_family, engine_cfg) = select_advisor_candidate(
        &registry,
        &dir,
        &cfg.policy.repo_model_rules,
        &args.tier,
        &excluded,
        caller_family.as_deref(),
        pools,
    )?;

    let error_tail = match &args.error_log {
        Some(raw_path) => {
            let log_path = if raw_path.is_absolute() {
                raw_path.clone()
            } else {
                dir.join(raw_path)
            };
            Some(read_error_log_tail(&log_path, MAX_ERROR_LOG_BYTES)?)
        }
        None => None,
    };

    let (diff_stat, diff_patch) = collect_git_diff(&dir, &args.diff_base)?;
    let briefing = format_briefing(args, &diff_stat, &diff_patch, error_tail.as_deref());
    let vendor_diverse = caller_family
        .as_deref()
        .is_some_and(|cf| cf != vendor_family);

    let plan = AdvisePlan {
        engine,
        pool,
        vendor_family,
        caller_family,
        vendor_diverse,
        checkpoint: args.checkpoint,
        tier: args.tier.clone(),
        diff_stat,
        briefing,
    };
    Ok((plan, engine_cfg.clone(), excluded, dir))
}

pub fn build_plan(args: &AdviseArgs, cfg: &ChainHomeConfig) -> io::Result<AdvisePlan> {
    let (plan, _, _, _) = build_plan_with_pools(args, cfg, &BTreeMap::new())?;
    Ok(plan)
}

fn format_human_plan(plan: &AdvisePlan) -> String {
    format!(
        "[ADVISE-PLAN] engine={} pool={} family={} caller_family={} vendor_diverse={} checkpoint={} tier={}\n[DIFF-STAT]\n{}\n",
        plan.engine,
        plan.pool,
        plan.vendor_family,
        plan.caller_family.as_deref().unwrap_or("none"),
        plan.vendor_diverse,
        plan.checkpoint.as_str(),
        plan.tier,
        plan.diff_stat
    )
}

pub fn run(args: AdviseArgs) -> io::Result<i32> {
    let dir = resolve_path(&args.workdir.to_string_lossy(), None);
    let root = find_git_root(&dir);
    let cfg = load_config(root.as_deref())?;
    let registry = Engines::new(&cfg.engines)?;
    let pools =
        quota::inspect_pools_with_orca(&state_dir_path(), &dir, &registry.entries, false, false)
            .unwrap_or_default();
    let (plan, engine_cfg, excluded, resolved_dir) = build_plan_with_pools(&args, &cfg, &pools)?;

    if args.dry_run {
        if args.json {
            print_json(&plan)?;
        } else {
            write_stdout(&format_human_plan(&plan))?;
        }
        return Ok(0);
    }

    ensure_claude_stateless(&plan.engine, &engine_cfg)?;
    let run_args = build_readonly_run_args(&plan.engine, &resolved_dir, &plan.briefing, &excluded)?;
    runner::run(run_args)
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

    fn base_args(workdir: &Path) -> AdviseArgs {
        AdviseArgs {
            workdir: workdir.to_path_buf(),
            question: "Should we keep this interface bounded?".into(),
            checkpoint: AdviseCheckpoint::Decision,
            caller_pool: Some("openai".into()),
            diff_base: "HEAD".into(),
            error_log: None,
            tier: "deep".into(),
            exclude_pool: vec![],
            dry_run: true,
            json: true,
        }
    }

    #[test]
    fn vendor_diversity_excludes_caller_family() {
        let dir = TempDir::new();
        let cfg = test_cfg_with_engines(&[
            ("codex-deep", "openai", "deep", "codex", 0),
            ("agy-deep", "agy-gemini", "deep", "agy", 1),
            ("claude-deep", "anthropic", "deep", "claude", 2),
        ]);

        let openai_caller = base_args(&dir.0);
        let plan = build_plan(&openai_caller, &cfg).expect("openai caller plan");
        assert_ne!(plan.vendor_family, "openai");
        assert_eq!(plan.caller_family.as_deref(), Some("openai"));
        assert!(plan.vendor_diverse);
        assert_eq!(plan.engine, "agy-deep");

        let mut gemini_caller = base_args(&dir.0);
        gemini_caller.caller_pool = Some("agy-gemini".into());
        let plan = build_plan(&gemini_caller, &cfg).expect("gemini caller plan");
        assert_ne!(plan.vendor_family, "google");
        assert_eq!(plan.caller_family.as_deref(), Some("google"));
        assert!(plan.vendor_diverse);
        assert_eq!(plan.engine, "codex-deep");
    }

    #[test]
    fn bounded_diff_truncation_preserves_utf8_korean_within_16kib() {
        let dir = TempDir::new();
        dir.git(&["init"]);
        dir.git(&["config", "user.email", "example@example.com"]);
        dir.git(&["config", "user.name", "Example User"]);
        let file = dir.0.join("notes.txt");
        fs::write(&file, "초기 내용\n").expect("write initial");
        dir.git(&["add", "notes.txt"]);
        dir.git(&["commit", "-m", "initial"]);

        let korean_line = "한글 멀티바이트 테스트 문장입니다 안전하게 잘려야 합니다\n";
        let big = korean_line.repeat(600);
        assert!(big.len() > MAX_DIFF_BYTES);
        fs::write(&file, big).expect("write big korean diff");

        let cfg = test_cfg_with_engines(&[
            ("codex-deep", "openai", "deep", "codex", 0),
            ("claude-deep", "anthropic", "deep", "claude", 1),
        ]);
        let args = base_args(&dir.0);
        let plan = build_plan(&args, &cfg).expect("korean diff plan");

        let (_, patch) = collect_git_diff(&dir.0, "HEAD").expect("collect git diff");
        assert!(patch.len() <= MAX_DIFF_BYTES);
        assert!(patch.ends_with("[truncated]"));
        assert!(patch.contains("한글"));
        assert!(plan.briefing.contains("[truncated]"));

        let direct = truncate_utf8_bytes(&"가나다라".repeat(5000), MAX_DIFF_BYTES);
        assert!(direct.len() <= MAX_DIFF_BYTES);
        assert!(std::str::from_utf8(direct.as_bytes()).is_ok());
    }

    #[test]
    fn error_log_rejects_symlink_and_bounds_tail_to_4kib() {
        let dir = TempDir::new();
        let cfg = test_cfg_with_engines(&[
            ("codex-deep", "openai", "deep", "codex", 0),
            ("claude-deep", "anthropic", "deep", "claude", 1),
        ]);

        let log_file = dir.0.join("error.log");
        let mut content = "이전 로그 줄\n".repeat(500);
        content.push_str("TAIL_SENTINEL_MARKER_END\n");
        assert!(content.len() > MAX_ERROR_LOG_BYTES);
        fs::write(&log_file, &content).expect("write log");

        let tail = read_error_log_tail(&log_file, MAX_ERROR_LOG_BYTES).expect("read tail");
        assert!(tail.len() <= MAX_ERROR_LOG_BYTES);
        assert!(tail.contains("TAIL_SENTINEL_MARKER_END"));

        let mut ok_args = base_args(&dir.0);
        ok_args.error_log = Some(log_file.clone());
        let plan = build_plan(&ok_args, &cfg).expect("plan with log");
        assert!(plan.briefing.contains("TAIL_SENTINEL_MARKER_END"));

        #[cfg(unix)]
        {
            let link = dir.0.join("symlink.log");
            std::os::unix::fs::symlink(&log_file, &link).expect("create symlink");
            let mut bad_args = base_args(&dir.0);
            bad_args.error_log = Some(link);
            let err = build_plan(&bad_args, &cfg).expect_err("symlink must fail");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn dry_run_plan_json_has_vendor_diverse_and_verdict_sections() {
        let dir = TempDir::new();
        let cfg = test_cfg_with_engines(&[
            ("codex-deep", "openai", "deep", "codex", 0),
            ("claude-deep", "anthropic", "deep", "claude", 1),
        ]);
        let mut args = base_args(&dir.0);
        args.checkpoint = AdviseCheckpoint::PreDone;
        let plan = build_plan(&args, &cfg).expect("dry-run plan");
        let value = serde_json::to_value(&plan).expect("serialize plan");
        assert_eq!(value["vendorDiverse"], serde_json::json!(true));
        assert_eq!(value["checkpoint"], serde_json::json!("pre-done"));
        let briefing = value["briefing"].as_str().expect("briefing str");
        for section in [
            "Verdict: PROCEED | PROCEED_WITH_CHANGES | STOP",
            "Why:",
            "Recommendations:",
            "Risks:",
            "Confidence:",
        ] {
            assert!(briefing.contains(section), "missing section: {section}");
        }
    }

    #[test]
    fn missing_cross_vendor_candidate_fails_closed() {
        let dir = TempDir::new();
        let cfg = test_cfg_with_engines(&[("codex-deep", "openai", "deep", "codex", 0)]);
        let args = base_args(&dir.0);
        let err = build_plan(&args, &cfg).expect_err("must fail without cross-vendor engine");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(err.to_string().contains("openai"));

        let cfg2 = test_cfg_with_engines(&[
            ("codex-deep", "openai", "deep", "codex", 0),
            ("claude-deep", "anthropic", "deep", "claude", 1),
        ]);
        let mut excluded_args = base_args(&dir.0);
        excluded_args.exclude_pool = vec!["anthropic".into()];
        let err2 = build_plan(&excluded_args, &cfg2).expect_err("excluded pool must fail closed");
        assert_eq!(err2.kind(), io::ErrorKind::NotFound);
        assert!(err2.to_string().contains("anthropic"));
    }

    #[test]
    fn rejects_flag_injection_on_diff_base() {
        let dir = TempDir::new();
        let cfg = test_cfg_with_engines(&[
            ("codex-deep", "openai", "deep", "codex", 0),
            ("claude-deep", "anthropic", "deep", "claude", 1),
        ]);
        for bad in [
            "--output=/Users/example/out",
            "-p",
            "HEAD --ext-diff",
            "HEAD=1",
            "",
        ] {
            let mut args = base_args(&dir.0);
            args.diff_base = bad.into();
            let err = build_plan(&args, &cfg).expect_err("flag injection must fail");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn readonly_run_args_and_claude_stateless_guard() {
        let dir = TempDir::new();
        let excluded = BTreeSet::from(["openai".to_owned()]);
        let prompt = "- leading dash\nVerdict: PROCEED\n한글";
        let run_args =
            build_readonly_run_args("claude-deep", &dir.0, prompt, &excluded).expect("parse args");
        drop(run_args);

        let stateful_claude = EngineConfig {
            kind: "cli".into(),
            command: "claude".into(),
            args: vec!["-p".into()],
            ..Default::default()
        };
        let err = ensure_claude_stateless("claude-deep", &stateful_claude)
            .expect_err("claude without --no-session-persistence must fail");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        let stateless_claude = EngineConfig {
            kind: "cli".into(),
            command: "claude".into(),
            args: vec!["-p".into(), "--no-session-persistence".into()],
            ..Default::default()
        };
        assert!(ensure_claude_stateless("claude-deep", &stateless_claude).is_ok());
    }

    #[test]
    fn repo_model_rule_denies_matching_advisor_engine() {
        let dir = TempDir::new();
        let secret = dir.0.join("acme-secret-repo");
        fs::create_dir_all(&secret).expect("mkdir secret");
        let mut cfg = test_cfg_with_engines(&[
            ("codex-deep", "openai", "deep", "codex", 0),
            ("claude-deep", "anthropic", "deep", "claude", 1),
            ("agy-deep", "agy-gemini", "deep", "agy", 2),
        ]);
        if let Some(claude) = cfg.engines.get_mut("claude-deep") {
            claude.model = Some("claude-opus-4".into());
        }
        cfg.policy
            .repo_model_rules
            .push(crate::policy::RepoModelRule {
                repo_pattern: "*secret*".into(),
                deny_models: vec!["claude-*".into()],
                ..Default::default()
            });
        let plan = build_plan(&base_args(&secret), &cfg).expect("fallback to agy-deep");
        assert_eq!(plan.engine, "agy-deep");
        assert!(plan.vendor_diverse);

        cfg.engines.remove("agy-deep");
        let err = build_plan(&base_args(&secret), &cfg).expect_err("denied model must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
