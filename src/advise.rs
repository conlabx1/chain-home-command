use crate::{
    child_env::scrub_git_env,
    config::{
        config_dir_path, load_config, state_dir_path, ChainHomeConfig, EngineConfig,
        PromptGuardConfig,
    },
    hooks::prompt_guard::scan_prompt_text,
    modes::is_claude_cli,
    paths::{
        find_git_root, is_path_equal_or_inside, resolve_path, strip_path_prefix,
        strip_verbatim_prefix,
    },
    pipeline::effective_model_family,
    quota::{self, PoolStatus},
    receipt,
    runner::{self, guard::is_protected_change, is_protected_path, tree::Tree, Engines, RunArgs},
    static_audit::os_path,
    status::{print_json, write_stdout},
};
use clap::{Args, Parser, ValueEnum};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs,
    io::{self, Read, Seek, SeekFrom},
    path::{Component, Path, PathBuf},
    process::{Command, Output},
    time::SystemTime,
};

pub const MAX_DIFF_BYTES: usize = 16 * 1024;
pub const MAX_DIFF_STAT_BYTES: usize = 4 * 1024;
pub const MAX_ERROR_LOG_BYTES: usize = 4 * 1024;
const MAX_NONGIT_SNAPSHOT_FILES: usize = 2_000;
const MAX_NONGIT_SNAPSHOT_BYTES: u64 = 32 * 1024 * 1024;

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
            Self::Decision => "Checkpoint: decision. Evaluate design tradeoffs, edge cases, and simpler alternatives before committing to this direction.",
            Self::Stuck => "Checkpoint: stuck. Diagnose the root cause of the blocker or loop and recommend the smallest concrete next step.",
            Self::PreDone => "Checkpoint: pre-done. Perform a final cross-vendor sanity check for missed regressions, boundary bugs, and verification gaps.",
        }
    }
}

#[derive(Clone, Debug, Args)]
pub struct AdviseArgs {
    /// 대상 작업 디렉터리
    #[arg(long, default_value = ".", value_name = "DIR")]
    pub workdir: PathBuf,
    /// 교차 벤더 조언자에게 물을 핵심 질문
    #[arg(long, value_name = "TEXT")]
    pub question: String,
    /// 상담 시점(decision|stuck|pre-done)
    #[arg(long, value_enum, default_value_t = AdviseCheckpoint::Decision)]
    pub checkpoint: AdviseCheckpoint,
    /// 호출자 프로바이더 풀(동일 벤더 계열 제외)
    #[arg(long, value_name = "POOL")]
    pub caller_pool: Option<String>,
    /// git diff 비교 기준 ref
    #[arg(long, default_value = "HEAD", value_name = "REF")]
    pub diff_base: String,
    /// 첨부할 오류 로그 파일 경로(심볼릭 링크 차단, 최대 4 KiB tail)
    #[arg(long, value_name = "PATH")]
    pub error_log: Option<PathBuf>,
    /// 조언자 등급(deep|fast|security)
    #[arg(long, default_value = "deep", value_parser = ["deep", "fast", "security"])]
    pub tier: String,
    /// 제외할 프로바이더 풀(반복 지정 가능)
    #[arg(long = "exclude-pool", value_name = "POOL")]
    pub exclude_pool: Vec<String>,
    /// 워커를 호출하지 않고 상담 계획과 브리핑만 출력
    #[arg(long)]
    pub dry_run: bool,
    /// JSON으로 출력
    #[arg(long)]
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

fn perm_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg.into())
}
fn invalid_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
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
    let fam = effective_model_family(&pool, engine.model.as_deref().unwrap_or(""));
    (pool, fam)
}

pub(crate) fn resolve_caller_family(
    registry: &Engines,
    caller_pool: Option<&str>,
) -> Option<String> {
    let raw = caller_pool?.trim();
    if raw.is_empty() {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    if lower == "agy-3p" || lower.starts_with("agy-3p-") {
        return Some("anthropic".into());
    }
    if let Ok((canonical, engine)) = registry.resolve(raw) {
        return Some(engine_vendor_family(canonical, engine).1);
    }
    Some(effective_model_family(&lower, ""))
}

fn stem_is_claude_binary(token: &str) -> bool {
    let t = token.trim_matches(|c: char| matches!(c, '"' | '\'' | ';' | '|' | '&' | '(' | ')'));
    !t.is_empty()
        && (t.to_ascii_lowercase().contains("@anthropic-ai/claude-code")
            || Path::new(t)
                .file_stem()
                .and_then(OsStr::to_str)
                .is_some_and(|s| {
                    let low = s.to_ascii_lowercase();
                    low == "claude" || low.starts_with("claude-") || low.starts_with("claude_")
                }))
}

fn is_claude_invocation(engine: &EngineConfig) -> bool {
    if engine.kind != "cli" {
        return false;
    }
    if is_claude_cli(engine) || stem_is_claude_binary(&engine.command) {
        return true;
    }
    let cmd = Path::new(&engine.command)
        .file_stem()
        .and_then(OsStr::to_str)
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if matches!(cmd.as_str(), "agy" | "codex" | "gemini") {
        return false;
    }
    let shell = matches!(
        cmd.as_str(),
        "sh" | "bash" | "zsh" | "dash" | "fish" | "cmd" | "pwsh" | "powershell"
    );
    let mut skip = false;
    for arg in engine.args_for("readonly") {
        if std::mem::take(&mut skip) || arg.starts_with("--model=") || arg.starts_with("-m=") {
            continue;
        }
        if matches!(arg, "--model" | "-m") {
            skip = true;
        } else if stem_is_claude_binary(arg)
            || (shell && arg.split_whitespace().any(stem_is_claude_binary))
        {
            return true;
        }
    }
    false
}

pub(crate) fn ensure_claude_stateless(name: &str, engine: &EngineConfig) -> io::Result<()> {
    if is_claude_invocation(engine)
        && !engine
            .args_for("readonly")
            .any(|a| a == "--no-session-persistence")
    {
        return Err(perm_err(format!(
            "Claude engine '{name}' requires --no-session-persistence"
        )));
    }
    Ok(())
}

pub(crate) fn build_readonly_run_args(
    engine: &str,
    workdir: &Path,
    prompt_flag: &str,
    prompt_val: &OsStr,
    excluded: &BTreeSet<String>,
) -> io::Result<RunArgs> {
    let (mut wd, mut pf) = (OsString::from("--workdir="), OsString::from(prompt_flag));
    wd.push(workdir.as_os_str());
    pf.push(prompt_val);
    let mut argv: Vec<OsString> = vec![
        "chain-home".into(),
        format!("--engine={engine}").into(),
        "--mode=readonly".into(),
        wd,
        pf,
        "--no-turn0".into(),
    ];
    argv.extend(
        excluded
            .iter()
            .map(|p| format!("--exclude-pool={p}").into()),
    );
    RunnerCliShim::try_parse_from(argv)
        .map(|s| s.run)
        .map_err(|e| invalid_err(format!("readonly args: {e}")))
}

pub(crate) fn open_regular_nofollow(path: &Path) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flag = match std::env::consts::OS {
            "macos" | "ios" | "freebsd" | "openbsd" | "netbsd" | "dragonfly" => 0x0100,
            "linux" if matches!(std::env::consts::ARCH, "aarch64" | "arm") => 0x10000,
            "linux" => 0x20000,
            _ => 0,
        };
        if flag != 0 {
            opts.custom_flags(flag);
        }
    }
    opts.open(path).map_err(|e| {
        if matches!(e.raw_os_error(), Some(62 | 40)) {
            perm_err(format!(
                "symlink rejected by O_NOFOLLOW: {}",
                path.display()
            ))
        } else {
            e
        }
    })
}

pub(crate) fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    const MARKER: &str = "\n[truncated]";
    let short = max_bytes <= MARKER.len();
    let mut end = if short {
        max_bytes
    } else {
        max_bytes - MARKER.len()
    };
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    let head = input.get(..end).unwrap_or_default();
    if short {
        head.to_owned()
    } else {
        format!("{head}{MARKER}")
    }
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
        return Err(invalid_err(format!(
            "invalid --diff-base reference: '{diff_base}'"
        )));
    }
    Ok(())
}

fn is_chain_home_internal_path(path: &Path) -> bool {
    [
        config_dir_path(),
        state_dir_path(),
        receipt::default_key_path(),
    ]
    .iter()
    .any(|p| {
        let resolved = resolve_path(&p.to_string_lossy(), None);
        is_path_equal_or_inside(path, p) || is_path_equal_or_inside(path, &resolved)
    }) || path
        .file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|n| n.eq_ignore_ascii_case("receipt.key"))
}

fn is_sensitive_diff_filename(path: &Path) -> bool {
    path.components().any(|c| match c {
        Component::Normal(seg) => {
            let low = seg.to_string_lossy().to_ascii_lowercase();
            low == ".env"
                || low.starts_with(".env.")
                || matches!(
                    low.as_str(),
                    "receipt.key" | "id_rsa" | "id_ed25519" | "credentials.json"
                )
                || low.ends_with(".pem")
                || low.ends_with(".p12")
                || low.ends_with(".pfx")
        }
        _ => false,
    })
}

fn resolve_confined_error_log(
    raw_path: &Path,
    raw_workdir: &Path,
    resolved_workdir: &Path,
    git_root: Option<&Path>,
    cfg: &ChainHomeConfig,
) -> io::Result<PathBuf> {
    if raw_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
        || is_chain_home_internal_path(raw_path)
    {
        return Err(perm_err("--error-log path is disallowed or protected"));
    }
    let canon_work = strip_verbatim_prefix(fs::canonicalize(resolved_workdir)?);
    let rel = if raw_path.is_absolute() {
        strip_path_prefix(raw_path, &canon_work)
            .or_else(|| strip_path_prefix(raw_path, resolved_workdir))
            .or_else(|| strip_path_prefix(raw_path, raw_workdir))
            .ok_or_else(|| perm_err("--error-log must reside strictly inside workdir"))?
    } else {
        raw_path.to_path_buf()
    };
    if is_sensitive_diff_filename(&rel) {
        return Err(perm_err("--error-log targets a sensitive file"));
    }
    let (mut cursor, mut saw_normal) = (canon_work.clone(), false);
    for comp in rel.components() {
        match comp {
            Component::CurDir => continue,
            Component::Normal(seg) => {
                saw_normal = true;
                cursor.push(seg);
                if fs::symlink_metadata(&cursor)?.file_type().is_symlink() {
                    return Err(perm_err(format!(
                        "symlink rejected in --error-log: {}",
                        cursor.display()
                    )));
                }
            }
            _ => return Err(perm_err("--error-log contains disallowed component")),
        }
    }
    let canon_target = if saw_normal {
        strip_verbatim_prefix(fs::canonicalize(&cursor)?)
    } else {
        return Err(perm_err("--error-log must point to a regular file"));
    };
    if !is_path_equal_or_inside(&canon_target, &canon_work)
        || canon_target
            .strip_prefix(&canon_work)
            .ok()
            .is_some_and(is_sensitive_diff_filename)
        || is_chain_home_internal_path(&canon_target)
        || is_protected_path(&canon_target, &canon_work, git_root, &cfg.protected_paths)
        || is_protected_path(&cursor, resolved_workdir, git_root, &cfg.protected_paths)
    {
        return Err(perm_err(
            "--error-log escapes workdir or targets a protected path",
        ));
    }
    Ok(cursor)
}

pub fn read_error_log_tail(path: &Path, max_bytes: usize) -> io::Result<String> {
    let pre = fs::symlink_metadata(path)?;
    if pre.file_type().is_symlink() || !pre.file_type().is_file() {
        return Err(perm_err(format!(
            "--error-log must be a regular non-symlink file: {}",
            path.display()
        )));
    }
    let mut file = open_regular_nofollow(path)?;
    let post = file.metadata()?;
    if !post.file_type().is_file() {
        return Err(perm_err("opened --error-log failed regular-file check"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if pre.dev() != post.dev() || pre.ino() != post.ino() {
            return Err(perm_err("--error-log was replaced concurrently"));
        }
    }
    let (len, cap) = (post.len(), max_bytes as u64);
    if len > cap {
        file.seek(SeekFrom::Start(len - cap))?;
    }
    let mut buf = Vec::with_capacity(len.min(cap) as usize);
    file.take(cap).read_to_end(&mut buf)?;
    let skip = (0..buf.len().min(4))
        .take_while(|&i| (buf[i] & 0b1100_0000) == 0b1000_0000)
        .count();
    Ok(truncate_tail_utf8_bytes(
        &String::from_utf8_lossy(&buf[skip..]),
        max_bytes,
    ))
}

fn check_briefing_secrets(briefing: &str, cfg: &PromptGuardConfig) -> io::Result<()> {
    if !cfg.enabled || briefing.is_empty() {
        return Ok(());
    }
    let cats = scan_prompt_text(briefing, cfg);
    if !cats.is_empty() {
        let joined = cats.join(", ");
        return Err(perm_err(format!(
            "advise briefing blocked by prompt_guard (detected categories: {joined})"
        )));
    }
    Ok(())
}

fn run_git(root: &Path, args: &[&str], extra: &[PathBuf]) -> io::Result<Output> {
    let mut cmd = Command::new("git");
    scrub_git_env(&mut cmd);
    cmd.args([
        "--literal-pathspecs",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
    ])
    .arg("-C")
    .arg(root)
    .args(args)
    .args(extra)
    .output()
}

fn run_chunked_diff(
    root: &Path,
    base: &str,
    stat: bool,
    paths: &[PathBuf],
    cap: usize,
) -> io::Result<String> {
    let mut args = vec!["diff", "--no-ext-diff", "--no-textconv", "--no-color"];
    if stat {
        args.push("--stat");
    }
    args.extend([base, "--"]);
    let mut out = String::new();
    for chunk in paths.chunks(100) {
        if out.len() > cap {
            break;
        }
        let res = run_git(root, &args, chunk)?;
        if !res.status.success() {
            return Err(invalid_err(format!(
                "git diff failed for base '{base}': {}",
                String::from_utf8_lossy(&res.stderr).trim()
            )));
        }
        out.push_str(&String::from_utf8_lossy(&res.stdout));
    }
    Ok(out)
}

fn collect_git_diff(
    dir: &Path,
    diff_base: &str,
    cfg: &ChainHomeConfig,
) -> io::Result<(String, String)> {
    let Some(root) = find_git_root(dir) else {
        return Ok((
            "(not a git repository)".into(),
            "(not a git repository)".into(),
        ));
    };
    let names = run_git(
        &root,
        &[
            "diff",
            "--name-only",
            "-z",
            "--no-ext-diff",
            "--no-textconv",
            diff_base,
            "--",
        ],
        &[],
    )?;
    if !names.status.success() {
        if diff_base == "HEAD"
            && !run_git(&root, &["rev-parse", "--verify", "HEAD"], &[])?
                .status
                .success()
        {
            return Ok(("(no commits yet)".into(), "(no commits yet)".into()));
        }
        return Err(invalid_err(format!(
            "git diff failed for base '{diff_base}': {}",
            String::from_utf8_lossy(&names.stderr).trim()
        )));
    }
    let (mut safe, mut excl) = (Vec::new(), 0usize);
    for raw in names.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let rel = os_path(raw)?;
        let full = root.join(&rel);
        let blocked = is_sensitive_diff_filename(&rel)
            || is_chain_home_internal_path(&full)
            || is_protected_change(&rel, dir, &root, &cfg.protected_paths)
            || is_protected_path(&full, dir, Some(&root), &cfg.protected_paths);
        if blocked {
            excl += 1;
        } else {
            safe.push(rel);
        }
    }
    if safe.is_empty() {
        let msg = if excl > 0 {
            format!("({excl} protected/sensitive file(s) excluded from diff)")
        } else {
            "(no diff)".into()
        };
        return Ok((msg.clone(), msg));
    }
    let bound = |s: &str, max| {
        if s.trim().is_empty() {
            "(no diff)".into()
        } else {
            truncate_utf8_bytes(s, max)
        }
    };
    let stat = bound(
        run_chunked_diff(&root, diff_base, true, &safe, MAX_DIFF_STAT_BYTES)?.trim(),
        MAX_DIFF_STAT_BYTES,
    );
    let patch = bound(
        &run_chunked_diff(&root, diff_base, false, &safe, MAX_DIFF_BYTES)?,
        MAX_DIFF_BYTES,
    );
    Ok((stat, patch))
}

fn format_briefing(
    args: &AdviseArgs,
    diff_stat: &str,
    diff_patch: &str,
    error_tail: Option<&str>,
) -> String {
    let err_sec = error_tail.map_or_else(String::new, |t| {
        format!("\n\n## Error Log Tail (bounded <= 4 KiB)\n{t}")
    });
    format!(
        "# Cross-Vendor Advisor Consultation (Strict Readonly)\n\n{}\nDo not edit files or run destructive commands.\n\n## Question\n{}\n\n## Git Diff Stat (base: {})\n{}\n\n## Git Diff Patch (bounded <= 16 KiB)\n{}{}\n\n## Required Response Template\nVerdict: PROCEED | PROCEED_WITH_CHANGES | STOP\nWhy:\n- <concise root justification grounded in the diff/log>\nRecommendations:\n- <ordered concrete actions>\nRisks:\n- <remaining failure modes or blind spots>\nConfidence: HIGH | MEDIUM | LOW\n",
        args.checkpoint.framing(), args.question.trim(), args.diff_base, diff_stat, diff_patch, err_sec
    )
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
            !is_pool_excluded(&pool, &fam, excluded)
                && caller_family != Some(fam.as_str())
                && crate::policy::repo_rule_denies_engine(
                    workdir,
                    repo_rules,
                    name,
                    &pool,
                    cfg.model.as_deref(),
                    "readonly",
                )
                .is_none()
        })
        .map(|(n, c)| (n.as_str(), c))
        .collect();
    let ranked = quota::select_tier_candidates(tier, "readonly", false, &allowed, pools)?;
    let chosen = ranked.first().ok_or_else(|| {
        let excl = if excluded.is_empty() {
            "none".into()
        } else {
            excluded.iter().cloned().collect::<Vec<_>>().join(", ")
        };
        let div = caller_family.map_or_else(
            || "for advisor routing".into(),
            |cf| format!("distinct from caller vendor family '{cf}'"),
        );
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("no eligible '{tier}' advisor engine ({div}; excluded: {excl})"),
        )
    })?;
    let (canonical, engine_cfg) = registry.resolve(&chosen.engine)?;
    let (pool, fam) = engine_vendor_family(canonical, engine_cfg);
    Ok((canonical.to_owned(), pool, fam, engine_cfg))
}

fn build_plan_with_pools(
    args: &AdviseArgs,
    cfg: &ChainHomeConfig,
    pools: &BTreeMap<String, PoolStatus>,
) -> io::Result<(AdvisePlan, EngineConfig, BTreeSet<String>, PathBuf)> {
    if args.question.trim().is_empty() {
        return Err(invalid_err("--question must not be empty"));
    }
    if !matches!(args.tier.as_str(), "deep" | "fast" | "security") {
        return Err(invalid_err(format!("invalid advisor tier '{}'", args.tier)));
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
    let root = find_git_root(&dir);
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
    let error_tail = args
        .error_log
        .as_ref()
        .map(|raw| {
            let p = resolve_confined_error_log(raw, &args.workdir, &dir, root.as_deref(), cfg)?;
            read_error_log_tail(&p, MAX_ERROR_LOG_BYTES)
        })
        .transpose()?;
    let (diff_stat, diff_patch) = collect_git_diff(&dir, &args.diff_base, cfg)?;
    let briefing = format_briefing(args, &diff_stat, &diff_patch, error_tail.as_deref());
    check_briefing_secrets(&briefing, &cfg.prompt_guard)?;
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
    build_plan_with_pools(args, cfg, &BTreeMap::new()).map(|(plan, _, _, _)| plan)
}

fn format_human_plan(plan: &AdvisePlan) -> String {
    let caller = plan
        .caller_family
        .as_deref()
        .unwrap_or("unspecified(diversity_unchecked)");
    format!(
        "[ADVISE-PLAN] engine={} pool={} family={} caller_family={} vendor_diverse={} checkpoint={} tier={}\n[DIFF-STAT]\n{}\n",
        plan.engine, plan.pool, plan.vendor_family, caller, plan.vendor_diverse, plan.checkpoint.as_str(), plan.tier, plan.diff_stat
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum NonGitEntry {
    File {
        size: u64,
        mtime: Option<SystemTime>,
        sha256: [u8; 32],
    },
    Dir,
    Symlink(PathBuf),
    Other,
}

fn hash_bounded_file(
    path: &Path,
    remaining: u64,
) -> io::Result<(u64, Option<SystemTime>, [u8; 32])> {
    let mut file = open_regular_nofollow(path)?;
    let post = file.metadata()?;
    if !post.file_type().is_file() {
        return Err(perm_err("readonly snapshot encountered non-regular file"));
    }
    if post.len() > remaining {
        return Err(io::Error::other(
            "non-git workdir exceeds readonly snapshot byte limit",
        ));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut read_total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        read_total = read_total.saturating_add(n as u64);
        if read_total > remaining {
            return Err(io::Error::other(
                "non-git workdir exceeds readonly snapshot byte limit",
            ));
        }
        hasher.update(&buf[..n]);
    }
    Ok((read_total, post.modified().ok(), hasher.finalize().into()))
}

fn snapshot_non_git_dir(
    root: &Path,
    max_files: usize,
    max_bytes: u64,
) -> io::Result<BTreeMap<PathBuf, NonGitEntry>> {
    fn walk(
        root: &Path,
        dir: &Path,
        max_files: usize,
        max_bytes: u64,
        total_bytes: &mut u64,
        out: &mut BTreeMap<PathBuf, NonGitEntry>,
    ) -> io::Result<()> {
        let mut paths: Vec<PathBuf> = fs::read_dir(dir)?
            .map(|entry| entry.map(|e| e.path()))
            .collect::<io::Result<_>>()?;
        paths.sort();
        for path in paths {
            if out.len() >= max_files {
                return Err(io::Error::other(format!(
                    "non-git workdir exceeds readonly snapshot entry limit ({max_files})"
                )));
            }
            let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                out.insert(rel, NonGitEntry::Symlink(fs::read_link(&path)?));
            } else if meta.file_type().is_dir() {
                out.insert(rel, NonGitEntry::Dir);
                walk(root, &path, max_files, max_bytes, total_bytes, out)?;
            } else if meta.file_type().is_file() {
                let remaining = max_bytes.saturating_sub(*total_bytes);
                if meta.len() > remaining {
                    return Err(io::Error::other(format!(
                        "non-git workdir exceeds readonly snapshot byte limit ({max_bytes})"
                    )));
                }
                let (size, mtime, sha256) = hash_bounded_file(&path, remaining)?;
                *total_bytes = total_bytes.saturating_add(size);
                out.insert(
                    rel,
                    NonGitEntry::File {
                        size,
                        mtime,
                        sha256,
                    },
                );
            } else {
                out.insert(rel, NonGitEntry::Other);
            }
        }
        Ok(())
    }
    let canon = strip_verbatim_prefix(fs::canonicalize(root)?);
    let mut entries = BTreeMap::new();
    let mut total_bytes = 0u64;
    walk(
        &canon,
        &canon,
        max_files,
        max_bytes,
        &mut total_bytes,
        &mut entries,
    )?;
    Ok(entries)
}

enum ReadonlySnapshot {
    Git {
        root: PathBuf,
        tree: Tree,
    },
    NonGit {
        dir: PathBuf,
        entries: BTreeMap<PathBuf, NonGitEntry>,
    },
}

fn capture_readonly_snapshot(
    workdir: &Path,
    git_root: Option<&Path>,
) -> io::Result<ReadonlySnapshot> {
    if let Some(root) = git_root {
        Ok(ReadonlySnapshot::Git {
            root: root.to_path_buf(),
            tree: Tree::read(root)?,
        })
    } else {
        Ok(ReadonlySnapshot::NonGit {
            dir: workdir.to_path_buf(),
            entries: snapshot_non_git_dir(
                workdir,
                MAX_NONGIT_SNAPSHOT_FILES,
                MAX_NONGIT_SNAPSHOT_BYTES,
            )?,
        })
    }
}

fn verify_readonly_snapshot(before: &ReadonlySnapshot) -> io::Result<&'static str> {
    match before {
        ReadonlySnapshot::Git { root, tree } => Ok(if Tree::read(root)?.hash == tree.hash {
            "NO_CHANGES_DETECTED"
        } else {
            "UNEXPECTED_CHANGES_IN_READONLY"
        }),
        ReadonlySnapshot::NonGit { dir, entries } => {
            let after =
                snapshot_non_git_dir(dir, MAX_NONGIT_SNAPSHOT_FILES, MAX_NONGIT_SNAPSHOT_BYTES)?;
            Ok(if after == *entries {
                "NO_CHANGES_DETECTED"
            } else {
                "UNEXPECTED_CHANGES_IN_READONLY"
            })
        }
    }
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
    let before = capture_readonly_snapshot(&resolved_dir, root.as_deref())?;
    let run_args = build_readonly_run_args(
        &plan.engine,
        &resolved_dir,
        "--prompt=",
        OsStr::new(&plan.briefing),
        &excluded,
    )?;
    let code = runner::run(run_args)?;
    match verify_readonly_snapshot(&before) {
        Ok("NO_CHANGES_DETECTED") => Ok(code),
        Ok(verdict) => {
            eprintln!(
                "[ADVISE-FAIL-CLOSED] readonly advisor modified workspace (change_verdict={verdict})"
            );
            Ok(1)
        }
        Err(err) => {
            eprintln!("[ADVISE-FAIL-CLOSED] readonly workspace verification failed: {err}");
            Ok(1)
        }
    }
}

#[cfg(test)]
mod tests;
