mod detectors;
pub mod hook;
pub mod rules;
pub mod scan;
#[cfg(test)]
mod tests;
pub mod tools;

use crate::{
    paths::resolve_path,
    status::{print_json, write_stdout},
};
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, ValueEnum)]
pub enum Severity {
    #[value(name = "p0")]
    P0,
    #[value(name = "p1")]
    P1,
    #[value(name = "p2")]
    P2,
}

impl Severity {
    pub fn at_least(self, min: Self) -> bool {
        self <= min
    }
    pub fn as_str(self) -> &'static str {
        ["P0", "P1", "P2"][self as usize]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum FailOn {
    #[value(name = "none")]
    None,
    #[value(name = "p0")]
    P0,
    #[value(name = "p1")]
    P1,
    #[value(name = "p2")]
    P2,
}

impl FailOn {
    pub fn threshold(self) -> Option<Severity> {
        [
            None,
            Some(Severity::P0),
            Some(Severity::P1),
            Some(Severity::P2),
        ][self as usize]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolStatus {
    Pass,
    Fail,
    Skipped,
    Timeout,
}

impl ToolStatus {
    pub fn as_str(self) -> &'static str {
        ["pass", "fail", "skipped", "timeout"][self as usize]
    }
}

#[derive(Args)]
pub struct BugCheckArgs {
    #[arg(default_value = ".", help = "검사할 저장소 또는 디렉터리(리포트 전용)")]
    pub path: PathBuf,
    #[arg(
        long,
        help = "Git 변경분이 아닌 저장소 전체를 스캔(--max-files 상한 적용)"
    )]
    pub full: bool,
    #[arg(
        long,
        value_name = "REF",
        help = "diff 모드 비교 기준 커밋 또는 브랜치"
    )]
    pub base: Option<String>,
    #[arg(long, help = "스테이징된 변경분만 스캔")]
    pub cached: bool,
    #[arg(
        long,
        help = "설치된 언어별 컴파일러 및 린터 실행(build.rs, Package.swift 등 저장소 빌드 스크립트를 실행할 수 있으므로 신뢰된 저장소에서만 사용)"
    )]
    pub tools: bool,
    #[arg(long, value_enum, default_value_t = FailOn::None, help = "지정 심각도 이상 발견 시 비정상 종료")]
    pub fail_on: FailOn,
    #[arg(
        long,
        help = "쉼표로 구분한 카테고리 필터(예: security_web,crash_unwrap)"
    )]
    pub category: Option<String>,
    #[arg(long, value_enum, default_value_t = Severity::P2, help = "출력할 최소 심각도(p0, p1, p2)")]
    pub min_severity: Severity,
    #[arg(long, default_value_t = 500, help = "전체 스캔 시 최대 파일 수")]
    pub max_files: usize,
    #[arg(
        long,
        default_value_t = 90,
        help = "언어별 도구 1회 실행 최대 시간(초)"
    )]
    pub timeout_sec: u64,
    #[arg(
        long,
        help = "버그 수정 커밋 제목 여부와 무관하게 테스트 누락 검사 강제"
    )]
    pub require_tests: bool,
    #[arg(long, help = "JSON으로 출력")]
    pub json: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BugFinding {
    pub rule_id: String,
    pub category: String,
    pub severity: Severity,
    pub language: String,
    pub file: String,
    pub line: usize,
    pub snippet: String,
    pub title_ko: String,
    pub why_ko: String,
    pub fix_ko: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolCheckResult {
    pub tool: String,
    pub language: String,
    pub status: ToolStatus,
    pub exit_code: Option<i32>,
    pub summary: String,
    pub excerpt: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BugCheckSummary {
    pub scope: String,
    pub files_scanned: usize,
    pub rules_loaded: usize,
    pub total_findings: usize,
    pub p0: usize,
    pub p1: usize,
    pub p2: usize,
    pub by_category: BTreeMap<String, usize>,
    pub tools_run: usize,
    pub tools_failed: usize,
    pub tools_skipped: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BugCheckReport {
    pub report_only: bool,
    pub summary: BugCheckSummary,
    pub findings: Vec<BugFinding>,
    pub tools: Vec<ToolCheckResult>,
    pub truncated: bool,
}

pub struct BugCheckOptions<'a> {
    pub full: bool,
    pub base: Option<&'a str>,
    pub cached: bool,
    pub tools: bool,
    pub categories: Vec<String>,
    pub min_severity: Severity,
    pub max_files: usize,
    pub timeout_sec: u64,
    pub require_tests: bool,
}

impl Default for BugCheckOptions<'_> {
    fn default() -> Self {
        Self {
            full: false,
            base: None,
            cached: false,
            tools: false,
            categories: Vec::new(),
            min_severity: Severity::P2,
            max_files: 500,
            timeout_sec: 90,
            require_tests: false,
        }
    }
}

pub fn evaluate(root: &Path, opts: &BugCheckOptions<'_>) -> io::Result<BugCheckReport> {
    let cats: BTreeSet<String> = opts
        .categories
        .iter()
        .map(|c| c.trim().to_ascii_lowercase())
        .filter(|c| !c.is_empty())
        .collect();
    let scan_out = scan::scan_repository(root, opts, &cats)?;
    let mut findings = scan_out.findings;
    findings.retain(|f| {
        f.severity.at_least(opts.min_severity) && (cats.is_empty() || cats.contains(&f.category))
    });
    findings.sort_by(|a, b| {
        (a.severity, &a.file, a.line, &a.rule_id).cmp(&(b.severity, &b.file, b.line, &b.rule_id))
    });
    let tools = if opts.tools {
        tools::run_native_tools(root, &scan_out.scanned_paths, opts.timeout_sec)
    } else {
        Vec::new()
    };
    let mut counts = [0usize; 3];
    let mut by_category = BTreeMap::new();
    for f in &findings {
        counts[f.severity as usize] += 1;
        *by_category.entry(f.category.clone()).or_insert(0) += 1;
    }
    let tools_skipped = tools
        .iter()
        .filter(|t| t.status == ToolStatus::Skipped)
        .count();
    let tools_failed = tools
        .iter()
        .filter(|t| matches!(t.status, ToolStatus::Fail | ToolStatus::Timeout))
        .count();
    Ok(BugCheckReport {
        report_only: true,
        summary: BugCheckSummary {
            scope: scan_out.scope,
            files_scanned: scan_out.files_scanned,
            rules_loaded: rules::all_rules().len(),
            total_findings: findings.len(),
            p0: counts[0],
            p1: counts[1],
            p2: counts[2],
            by_category,
            tools_run: tools.len().saturating_sub(tools_skipped),
            tools_failed,
            tools_skipped,
        },
        findings,
        tools,
        truncated: scan_out.truncated,
    })
}

pub use detectors::format_human_report;

pub fn should_fail(report: &BugCheckReport, fail_on: FailOn, tools_enabled: bool) -> bool {
    let Some(min) = fail_on.threshold() else {
        return false;
    };
    report.findings.iter().any(|f| f.severity.at_least(min))
        || (tools_enabled
            && report
                .tools
                .iter()
                .any(|t| matches!(t.status, ToolStatus::Fail | ToolStatus::Timeout)))
}

impl BugCheckArgs {
    fn categories(&self) -> Vec<String> {
        self.category
            .as_deref()
            .into_iter()
            .flat_map(|s| s.split(','))
            .map(|i| i.trim().to_ascii_lowercase())
            .filter(|i| !i.is_empty())
            .collect()
    }
}

pub fn run(args: BugCheckArgs) -> io::Result<i32> {
    let root = resolve_path(&args.path.to_string_lossy(), None);
    let opts = BugCheckOptions {
        full: args.full,
        base: args.base.as_deref(),
        cached: args.cached,
        tools: args.tools,
        categories: args.categories(),
        min_severity: args.min_severity,
        max_files: args.max_files.max(1),
        timeout_sec: args.timeout_sec.clamp(1, 600),
        require_tests: args.require_tests,
    };
    let report = evaluate(&root, &opts)?;
    let mut fail = should_fail(&report, args.fail_on, args.tools);
    if !fail
        && args
            .fail_on
            .threshold()
            .is_some_and(|t| !t.at_least(args.min_severity))
    {
        let fail_opts = BugCheckOptions {
            tools: false,
            min_severity: args.fail_on.threshold().unwrap_or(Severity::P2),
            ..opts
        };
        fail = should_fail(&evaluate(&root, &fail_opts)?, args.fail_on, false);
    }
    if args.json {
        print_json(&report)?;
    } else {
        write_stdout(&format_human_report(&report))?;
    }
    Ok(i32::from(fail))
}
