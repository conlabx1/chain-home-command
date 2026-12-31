pub mod mutators;
pub(crate) mod runner;
#[cfg(test)]
mod tests;

use crate::{
    paths::{find_git_root, resolve_path},
    receipt::read_regular_file_bounded,
    static_audit::is_test_file,
    status::{print_json, write_stdout},
};
use clap::Args;
use mutators::{generate_mutants_for_file, MutantCandidate};
use rand::{rngs::StdRng, seq::SliceRandom, SeedableRng};
use serde::Serialize;
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Component, Path, PathBuf},
    process::{Command, Output, Stdio},
};

const MAX_SOURCE_BYTES: u64 = 512 * 1024;
const MAX_CANDIDATE_POOL: usize = 512;
const FRESH_SALT_MIX: u64 = 0x9E37_79B9_7F4A_7C15;
const RISK_KEYWORDS: &[&str] = &[
    "auth",
    "policy",
    "guard",
    "hook",
    "security",
    "payment",
    "billing",
    "db",
    "migration",
    "route",
    "handler",
    "tx",
    "sandbox",
    "receipt",
    "pipeline",
    "parser",
];

#[derive(Args)]
pub struct FaultInjectArgs {
    #[arg(default_value = ".", help = "검사할 저장소 또는 디렉터리")]
    pub path: PathBuf,
    #[arg(long, value_name = "CMD", help = "각 변이마다 실행할 테스트 명령")]
    pub cmd: String,
    #[arg(long, value_name = "REF", help = "diff 비교 기준 커밋 또는 브랜치")]
    pub base: Option<String>,
    #[arg(long, help = "스테이징된 변경분만 대상으로 결함 주입")]
    pub cached: bool,
    #[arg(
        long = "file",
        value_name = "REL",
        help = "대상 상대 파일 경로 직접 지정(반복 가능)"
    )]
    pub files: Vec<String>,
    #[arg(long, default_value_t = 12, help = "최대 변이 수 (1..=64)")]
    pub max_mutants: usize,
    #[arg(long, default_value_t = 60, help = "명령 1회 최대 시간(초, 1..=300)")]
    pub timeout_sec: u64,
    #[arg(long, help = "위험 경로 가중 라운드로빈 계층화 샘플링 활성화")]
    pub stratified: bool,
    #[arg(long, value_name = "SEED", help = "결정적 변이 셔플 시드")]
    pub seed: Option<u64>,
    #[arg(
        long,
        default_value_t = 0,
        value_parser = clap::value_parser!(u8).range(0..=50),
        help = "신선 솔트 샘플링 비율(0..=50%)"
    )]
    pub fresh_salt_pct: u8,
    #[arg(
        long,
        value_name = "CMD",
        help = "결함 입력에서 반드시 실패(non-zero)해야 하는 카나리 명령"
    )]
    pub canary_cmd: Option<String>,
    #[arg(long, help = "생존 변이가 있으면 종료 코드 1 반환")]
    pub fail_on_survived: bool,
    #[arg(long, help = "변이 후보가 0건이어도 종료 코드 0 반환")]
    pub allow_zero: bool,
    #[arg(long, help = "JSON으로 출력")]
    pub json: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MutantStatus {
    Killed,
    Timeout,
    Survived,
    CompileError,
}

impl MutantStatus {
    pub fn label_ko(self) -> &'static str {
        match self {
            Self::Killed => "차단",
            Self::Timeout => "시간초과",
            Self::Survived => "생존",
            Self::CompileError => "컴파일오류",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MutantResult {
    pub file: String,
    pub line: usize,
    pub operator: String,
    pub original: String,
    pub mutated: String,
    pub status: MutantStatus,
    pub duration_sec: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FaultInjectReport {
    pub report_only: bool,
    pub isolated: bool,
    pub baseline_passed: bool,
    pub mutants_tested: usize,
    pub killed: usize,
    pub timed_out: usize,
    pub survived: usize,
    pub compile_errors: usize,
    pub mutation_score_pct: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canary_passed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed_used: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fresh_salt_count: Option<usize>,
    pub results: Vec<MutantResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

pub struct FaultInjectOptions<'a> {
    pub cmd: &'a str,
    pub base: Option<&'a str>,
    pub cached: bool,
    pub files: &'a [String],
    pub max_mutants: usize,
    pub timeout_sec: u64,
}

#[derive(Clone, Debug, Default)]
pub struct FaultInjectCalibration<'a> {
    pub stratified: bool,
    pub seed: Option<u64>,
    pub fresh_salt_pct: u8,
    pub canary_cmd: Option<&'a str>,
}

pub(crate) fn is_safe_rel_path(rel: &str) -> bool {
    let p = Path::new(rel);
    !rel.is_empty()
        && !rel.starts_with('-')
        && !rel.contains('\0')
        && !p.is_absolute()
        && p.components().all(|c| matches!(c, Component::Normal(_)))
}

pub(crate) fn validate_git_ref(raw: &str) -> io::Result<()> {
    if raw.is_empty() || raw.starts_with('-') || raw.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid --base ref: {raw}"),
        ));
    }
    Ok(())
}

pub(crate) fn git_cmd(root: &Path, args: &[&str]) -> io::Result<Output> {
    Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.quotepath=false",
        ])
        .args(args)
        .output()
}

fn has_git_head(root: &Path) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "rev-parse",
            "--verify",
            "HEAD",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn parse_unified0_diff(stdout: &[u8]) -> BTreeMap<String, BTreeSet<usize>> {
    let mut map: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    let mut current: Option<String> = None;
    for raw in String::from_utf8_lossy(stdout).lines() {
        if let Some(rest) = raw.strip_prefix("+++ b/") {
            let p = rest.strip_suffix('\r').unwrap_or(rest).replace('\\', "/");
            current = is_safe_rel_path(&p).then_some(p);
        } else if raw.starts_with("+++ /dev/null") {
            current = None;
        } else if let Some(rest) = raw.strip_prefix("@@ ") {
            let Some(path) = current.as_ref() else {
                continue;
            };
            if let Some(field) = rest
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.strip_prefix('+'))
            {
                let (a, b) = field.split_once(',').unwrap_or((field, "1"));
                if let (Ok(start), Ok(count)) = (a.parse::<usize>(), b.parse::<usize>()) {
                    if count > 0 {
                        map.entry(path.clone())
                            .or_default()
                            .extend(start..start + count);
                    }
                }
            }
        }
    }
    map
}

fn verify_no_symlink_and_regular(root: &Path, rel: &str) -> io::Result<PathBuf> {
    if !is_safe_rel_path(rel) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid relative file path: {rel}"),
        ));
    }
    let mut cur = root.to_path_buf();
    for comp in Path::new(rel).components() {
        cur.push(comp);
        let meta = fs::symlink_metadata(&cur).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("cannot inspect target path {rel}: {e}"),
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("symlink target rejected: {rel}"),
            ));
        }
    }
    let meta = fs::symlink_metadata(&cur)?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("target is not a regular file: {rel}"),
        ));
    }
    Ok(cur)
}

fn read_text_working(root: &Path, rel: &str) -> Option<String> {
    let full = verify_no_symlink_and_regular(root, rel).ok()?;
    let bytes = read_regular_file_bounded(&full, MAX_SOURCE_BYTES, false).ok()?;
    if bytes.contains(&0) {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn read_text_cached(root: &Path, rel: &str) -> Option<String> {
    if !is_safe_rel_path(rel) {
        return None;
    }
    let spec = format!(":{rel}");
    let out = git_cmd(root, &["show", "--end-of-options", &spec]).ok()?;
    if !out.status.success()
        || out.stdout.len() as u64 > MAX_SOURCE_BYTES
        || out.stdout.contains(&0)
    {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

fn collect_diff_targets(
    root: &Path,
    base: Option<&str>,
    cached: bool,
) -> io::Result<BTreeMap<String, Option<BTreeSet<usize>>>> {
    let mut targets: BTreeMap<String, Option<BTreeSet<usize>>> = BTreeMap::new();
    let mut args = vec![
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "--unified=0",
    ];
    if cached {
        args.push("--cached");
        if let Some(b) = base {
            validate_git_ref(b)?;
            args.push("--end-of-options");
            args.push(b);
        }
    } else if let Some(b) = base {
        validate_git_ref(b)?;
        args.push("--end-of-options");
        args.push(b);
    } else if has_git_head(root) {
        args.push("--end-of-options");
        args.push("HEAD");
    }
    let out = git_cmd(root, &args)?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let msg = stderr.lines().next().unwrap_or("git diff failed");
        return Err(io::Error::other(format!(
            "fault-inject git diff failed: {msg}"
        )));
    }
    for (path, lines) in parse_unified0_diff(&out.stdout) {
        if !lines.is_empty() {
            targets.insert(path, Some(lines));
        }
    }
    if !cached {
        let untracked = git_cmd(root, &["ls-files", "--others", "--exclude-standard", "-z"])?;
        if untracked.status.success() {
            for b in untracked
                .stdout
                .split(|&c| c == 0)
                .filter(|s| !s.is_empty())
            {
                if let Ok(s) = std::str::from_utf8(b) {
                    let norm = s.replace('\\', "/");
                    if is_safe_rel_path(&norm) {
                        targets.entry(norm).or_insert(None);
                    }
                }
            }
        }
    }
    Ok(targets)
}

pub(crate) fn path_risk_score(rel: &str) -> usize {
    let lower = rel.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    let mut score = 0usize;
    for kw in RISK_KEYWORDS {
        let matched = if kw.len() <= 2 {
            tokens.iter().any(|tok| tok == kw)
        } else {
            tokens.iter().any(|tok| tok.contains(kw))
        };
        if matched {
            score += 1;
        }
    }
    score
}

fn is_canary_code_file(rel: &str) -> bool {
    let ext = Path::new(rel)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    matches!(
        ext.as_deref(),
        Some(
            "rs" | "py"
                | "pyi"
                | "ts"
                | "tsx"
                | "js"
                | "jsx"
                | "mjs"
                | "cjs"
                | "go"
                | "java"
                | "kt"
                | "kts"
                | "swift"
                | "c"
                | "cc"
                | "cpp"
                | "cxx"
                | "h"
                | "hpp"
                | "cs"
                | "rb"
                | "php"
                | "scala"
                | "sh"
                | "bash"
                | "zsh"
        )
    )
}

fn select_canary_target(candidates: &[MutantCandidate]) -> Option<String> {
    candidates
        .iter()
        .find(|c| is_canary_code_file(&c.file))
        .map(|c| c.file.clone())
}

struct SelectedCandidates {
    candidates: Vec<MutantCandidate>,
    canary_target: Option<String>,
    seed_used: Option<u64>,
    fresh_salt_count: Option<usize>,
}

fn select_stratified_primary(
    mut buckets: Vec<(String, usize, Vec<MutantCandidate>)>,
    primary_quota: usize,
    seed: Option<u64>,
) -> (Vec<MutantCandidate>, Vec<MutantCandidate>) {
    if let Some(s) = seed {
        let mut inner_rng = StdRng::seed_from_u64(s);
        for (_, _, list) in &mut buckets {
            list.shuffle(&mut inner_rng);
        }
    }
    buckets.sort_by(|a, b| Reverse(a.1).cmp(&Reverse(b.1)).then_with(|| a.0.cmp(&b.0)));
    if let Some(s) = seed {
        let mut tier_rng = StdRng::seed_from_u64(s ^ 0xA5A5_5A5A_A5A5_5A5A);
        let mut start = 0usize;
        while start < buckets.len() {
            let tier = buckets[start].1;
            let mut end = start + 1;
            while end < buckets.len() && buckets[end].1 == tier {
                end += 1;
            }
            if end - start > 1 {
                buckets[start..end].shuffle(&mut tier_rng);
            }
            start = end;
        }
    }

    let mut primary = Vec::with_capacity(primary_quota);
    let mut cursors = vec![0usize; buckets.len()];
    while primary.len() < primary_quota {
        let mut progressed = false;
        for (idx, (_, _, list)) in buckets.iter().enumerate() {
            if primary.len() >= primary_quota {
                break;
            }
            if cursors[idx] < list.len() {
                primary.push(list[cursors[idx]].clone());
                cursors[idx] += 1;
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }

    let mut remaining = Vec::new();
    for (idx, (_, _, list)) in buckets.into_iter().enumerate() {
        remaining.extend(list.into_iter().skip(cursors[idx]));
    }
    (primary, remaining)
}

fn collect_candidates(
    work_root: &Path,
    opts: &FaultInjectOptions<'_>,
    cal: &FaultInjectCalibration<'_>,
) -> io::Result<SelectedCandidates> {
    let mut targets: BTreeMap<String, Option<BTreeSet<usize>>> = BTreeMap::new();
    if !opts.files.is_empty() {
        for raw in opts.files {
            let norm = raw.replace('\\', "/");
            if !opts.cached {
                verify_no_symlink_and_regular(work_root, &norm)?;
            } else if !is_safe_rel_path(&norm) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid relative file path: {raw}"),
                ));
            }
            targets.insert(norm, None);
        }
    } else {
        targets = collect_diff_targets(work_root, opts.base, opts.cached)?;
    }

    let max_mutants = opts.max_mutants.clamp(1, 64);
    let explicit_salt_pct = cal.fresh_salt_pct.min(50);
    let effective_salt_pct = if explicit_salt_pct > 0 {
        explicit_salt_pct
    } else if cal.stratified && cal.seed.is_none() {
        25
    } else {
        0
    };
    let calibrated = cal.stratified || cal.seed.is_some() || effective_salt_pct > 0;
    let pool_cap = if calibrated {
        MAX_CANDIDATE_POOL
    } else {
        max_mutants
    };

    let mut buckets: Vec<(String, usize, Vec<MutantCandidate>)> = Vec::new();
    let mut total_collected = 0usize;

    for (rel, line_set) in targets {
        if is_test_file(&rel) {
            continue;
        }
        let text = if opts.cached {
            read_text_cached(work_root, &rel)
        } else {
            read_text_working(work_root, &rel)
        };
        let Some(source) = text else {
            continue;
        };
        if total_collected >= pool_cap {
            continue;
        }
        let mut found = generate_mutants_for_file(&rel, &source, line_set.as_ref());
        let remaining = pool_cap.saturating_sub(total_collected);
        found.truncate(remaining);
        if !found.is_empty() {
            total_collected += found.len();
            let risk = path_risk_score(&rel);
            buckets.push((rel, risk, found));
        }
    }

    if !calibrated {
        let candidates: Vec<MutantCandidate> =
            buckets.into_iter().flat_map(|(_, _, list)| list).collect();
        let canary_target = select_canary_target(&candidates);
        return Ok(SelectedCandidates {
            candidates,
            canary_target,
            seed_used: None,
            fresh_salt_count: None,
        });
    }

    let requested_salt_quota = if explicit_salt_pct > 0 {
        ((max_mutants * usize::from(effective_salt_pct)) / 100)
            .max(usize::from(max_mutants > 1))
            .min(max_mutants / 2)
    } else if effective_salt_pct > 0 {
        (max_mutants * usize::from(effective_salt_pct)) / 100
    } else {
        0
    };
    let primary_quota = max_mutants.saturating_sub(requested_salt_quota);

    let (mut selected, mut remaining) = if cal.stratified {
        select_stratified_primary(buckets, primary_quota, cal.seed)
    } else {
        let mut all: Vec<MutantCandidate> =
            buckets.into_iter().flat_map(|(_, _, list)| list).collect();
        if let Some(s) = cal.seed {
            let mut rng = StdRng::seed_from_u64(s);
            all.shuffle(&mut rng);
        }
        let rem = if all.len() > primary_quota {
            all.split_off(primary_quota)
        } else {
            Vec::new()
        };
        (all, rem)
    };

    let mut actual_salt_count = 0usize;
    let salt_seed_used = if requested_salt_quota > 0 {
        let salt_seed = match cal.seed {
            Some(s) => s.wrapping_add(FRESH_SALT_MIX),
            None => rand::random::<u64>(),
        };
        let mut salt_rng = StdRng::seed_from_u64(salt_seed);
        remaining.shuffle(&mut salt_rng);
        let take = requested_salt_quota.min(remaining.len());
        selected.extend(remaining.into_iter().take(take));
        actual_salt_count = take;
        Some(salt_seed)
    } else {
        None
    };

    let seed_used = cal.seed.or(salt_seed_used);
    let fresh_salt_count = (effective_salt_pct > 0).then_some(actual_salt_count);
    let canary_target = select_canary_target(&selected);
    Ok(SelectedCandidates {
        candidates: selected,
        canary_target,
        seed_used,
        fresh_salt_count,
    })
}

pub fn evaluate(path: &Path, opts: &FaultInjectOptions<'_>) -> io::Result<FaultInjectReport> {
    evaluate_calibrated(path, opts, &FaultInjectCalibration::default())
}

pub fn evaluate_calibrated(
    path: &Path,
    opts: &FaultInjectOptions<'_>,
    cal: &FaultInjectCalibration<'_>,
) -> io::Result<FaultInjectReport> {
    if opts.cmd.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--cmd cannot be empty",
        ));
    }
    if let Some(canary) = cal.canary_cmd {
        if canary.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--canary-cmd cannot be empty",
            ));
        }
    }
    if let Some(b) = opts.base {
        validate_git_ref(b)?;
    }
    let resolved = resolve_path(&path.to_string_lossy(), None);
    let work_root = if !opts.files.is_empty() && !opts.cached {
        resolved
    } else {
        find_git_root(&resolved).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Git 저장소를 찾을 수 없습니다(--file로 대상을 지정하세요)",
            )
        })?
    };
    let picked = collect_candidates(&work_root, opts, cal)?;
    let timeout_sec = opts.timeout_sec.clamp(1, 300);
    let mut report = runner::execute_fault_injection(
        &work_root,
        opts.cached,
        opts.cmd,
        timeout_sec,
        &picked.candidates,
        cal.canary_cmd,
        picked.canary_target.as_deref(),
    )?;
    report.seed_used = picked.seed_used;
    report.fresh_salt_count = picked.fresh_salt_count;
    Ok(report)
}

pub fn format_human_report(report: &FaultInjectReport) -> String {
    let mut out = String::new();
    if !report.baseline_passed || report.canary_passed == Some(false) {
        let reason = report
            .failure_reason
            .as_deref()
            .unwrap_or("기준선 테스트 실패");
        out.push_str(&format!("[FAULT-INJECT] FAIL-CLOSED: {reason}\n"));
        return out;
    }
    let canary_tag = match report.canary_passed {
        Some(true) => " | 카나리 통과",
        Some(false) => " | 카나리 실패",
        None => "",
    };
    out.push_str(&format!(
        "[FAULT-INJECT] 격리 실행 완료: 변이 {}건 | 차단 {} | 시간초과 {} | 생존 {} | 컴파일오류 {} | 방어율 {:.1}%{canary_tag}\n",
        report.mutants_tested,
        report.killed,
        report.timed_out,
        report.survived,
        report.compile_errors,
        report.mutation_score_pct
    ));
    let decided = report.killed + report.timed_out + report.survived;
    if report.mutants_tested == 0 {
        out.push_str("주입 가능한 변이 후보가 0건입니다.\n");
    } else if decided == 0 && report.compile_errors > 0 {
        out.push_str(
            "모든 변이가 컴파일오류로 판정되어 유효 판정(decided)이 0건입니다(방어율 0.0%).\n",
        );
    }
    for r in &report.results {
        out.push_str(&format!(
            "  - [{}] {}:{} ({}) {:.2}s | `{}` -> `{}`\n",
            r.status.label_ko(),
            r.file,
            r.line,
            r.operator,
            r.duration_sec,
            r.original,
            r.mutated
        ));
    }
    out
}

pub fn exit_code_for_report(
    report: &FaultInjectReport,
    fail_on_survived: bool,
    allow_zero: bool,
) -> i32 {
    if !report.baseline_passed || report.canary_passed == Some(false) {
        return 2;
    }
    let decided = report.killed + report.timed_out + report.survived;
    if (report.mutants_tested == 0 || decided == 0) && !allow_zero {
        return 2;
    }
    if fail_on_survived && report.survived > 0 {
        return 1;
    }
    0
}

pub fn run(args: FaultInjectArgs) -> io::Result<i32> {
    let opts = FaultInjectOptions {
        cmd: &args.cmd,
        base: args.base.as_deref(),
        cached: args.cached,
        files: &args.files,
        max_mutants: args.max_mutants,
        timeout_sec: args.timeout_sec,
    };
    let cal = FaultInjectCalibration {
        stratified: args.stratified,
        seed: args.seed,
        fresh_salt_pct: args.fresh_salt_pct,
        canary_cmd: args.canary_cmd.as_deref(),
    };
    let report = evaluate_calibrated(&args.path, &opts, &cal)?;
    if args.json {
        print_json(&report)?;
    } else {
        write_stdout(&format_human_report(&report))?;
    }
    Ok(exit_code_for_report(
        &report,
        args.fail_on_survived,
        args.allow_zero,
    ))
}
