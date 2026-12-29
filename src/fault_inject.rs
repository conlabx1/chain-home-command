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
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Component, Path, PathBuf},
    process::{Command, Output, Stdio},
};

const MAX_SOURCE_BYTES: u64 = 512 * 1024;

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
}

impl MutantStatus {
    pub fn label_ko(self) -> &'static str {
        match self {
            Self::Killed => "차단",
            Self::Timeout => "시간초과",
            Self::Survived => "생존",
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
    pub mutation_score_pct: f64,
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

fn collect_candidates(
    work_root: &Path,
    opts: &FaultInjectOptions<'_>,
) -> io::Result<Vec<MutantCandidate>> {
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
    let mut candidates = Vec::new();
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
        let mut found = generate_mutants_for_file(&rel, &source, line_set.as_ref());
        let remaining = max_mutants.saturating_sub(candidates.len());
        found.truncate(remaining);
        candidates.extend(found);
        if candidates.len() >= max_mutants {
            break;
        }
    }
    Ok(candidates)
}

pub fn evaluate(path: &Path, opts: &FaultInjectOptions<'_>) -> io::Result<FaultInjectReport> {
    if opts.cmd.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--cmd cannot be empty",
        ));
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
    let candidates = collect_candidates(&work_root, opts)?;
    let timeout_sec = opts.timeout_sec.clamp(1, 300);
    runner::execute_fault_injection(&work_root, opts.cached, opts.cmd, timeout_sec, &candidates)
}

pub fn format_human_report(report: &FaultInjectReport) -> String {
    let mut out = String::new();
    if !report.baseline_passed {
        let reason = report
            .failure_reason
            .as_deref()
            .unwrap_or("기준선 테스트 실패");
        out.push_str(&format!("[FAULT-INJECT] FAIL-CLOSED: {reason}\n"));
        return out;
    }
    out.push_str(&format!(
        "[FAULT-INJECT] 격리 실행 완료: 변이 {}건 | 차단 {} | 시간초과 {} | 생존 {} | 방어율 {:.1}%\n",
        report.mutants_tested,
        report.killed,
        report.timed_out,
        report.survived,
        report.mutation_score_pct
    ));
    if report.mutants_tested == 0 {
        out.push_str("주입 가능한 변이 후보가 0건입니다.\n");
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
    if !report.baseline_passed {
        return 2;
    }
    if report.mutants_tested == 0 && !allow_zero {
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
    let report = evaluate(&args.path, &opts)?;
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
