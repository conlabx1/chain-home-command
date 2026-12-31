use crate::{
    bug_check::{self, BugCheckOptions, BugCheckReport},
    config::state_dir_path,
    history_audit::{self, HistoryAuditReport},
    ledger::now,
    paths::resolve_path,
    readiness::{self, ReadinessSummary},
    skill_audit::{self, SkillAuditReport},
    slop::{self, SlopAuditReport},
    status::{print_json, write_stdout},
    test_audit::{self, TestAction, TestAuditReport},
};
use clap::Args;
use serde::Serialize;
use std::{
    fmt::Write as _,
    io,
    path::{Path, PathBuf},
};

#[derive(Args)]
pub struct GardenArgs {
    #[arg(default_value = ".", help = "점검할 저장소 경로(리포트 전용)")]
    pub path: PathBuf,
    #[arg(
        long,
        default_value_t = 30,
        help = "이력 및 회귀 보호 조회 일수(1~365)"
    )]
    pub days: i64,
    #[arg(long, default_value_t = 10, help = "출력할 상위 병목 개수")]
    pub limit: usize,
    #[arg(long, default_value_t = 500, help = "슬롭 감사 최대 스캔 파일 수")]
    pub max_files: usize,
    #[arg(long, default_value_t = 8, help = "중복 블록 최소 연속 줄 수")]
    pub min_dup_lines: usize,
    #[arg(long, help = "실측 시간 및 플래키 검출을 위한 테스트 실행 명령")]
    pub cmd: Option<String>,
    #[arg(long, default_value_t = 1, help = "테스트 명령 반복 횟수(1~10)")]
    pub runs: usize,
    #[arg(long, default_value_t = 120, help = "회당 최대 실행 시간(초)")]
    pub timeout_sec: u64,
    #[arg(long, help = "조회할 Chain Home 상태 디렉터리(기본값 사용)")]
    pub state_dir: Option<PathBuf>,
    #[arg(long, help = "JSON으로 출력")]
    pub json: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GardenSummary {
    pub total_runs: usize,
    pub no_change_rate_pct: f64,
    pub slop_findings: usize,
    pub implicit_state_machines: usize,
    pub slop_truncated: bool,
    pub test_files: usize,
    pub regression_protected_tests: usize,
    pub trim_or_delete_candidates: usize,
    pub flaky_detected: bool,
    pub bug_findings: usize,
    pub bug_p0: usize,
    pub bug_p1: usize,
    pub bug_p2: usize,
    pub skill_findings: usize,
    pub readiness_level: u8,
    pub readiness_static_ready: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GardenReport {
    pub report_only: bool,
    pub claude_history_excluded: bool,
    pub summary: GardenSummary,
    pub history: HistoryAuditReport,
    pub slop: SlopAuditReport,
    pub tests: TestAuditReport,
    pub bug_check: BugCheckReport,
    pub skill_audit: SkillAuditReport,
    pub readiness: ReadinessSummary,
}

fn aggregate_no_change_rate(history: &HistoryAuditReport) -> f64 {
    if history.total_write_runs == 0 {
        0.0
    } else {
        ((history.total_no_change_count as f64 / history.total_write_runs as f64) * 1000.0).round()
            / 10.0
    }
}

pub struct GardenOptions<'a> {
    pub days: i64,
    pub limit: usize,
    pub max_files: usize,
    pub min_dup_lines: usize,
    pub cmd: Option<&'a str>,
    pub runs: usize,
    pub timeout_sec: u64,
}

impl Default for GardenOptions<'_> {
    fn default() -> Self {
        Self {
            days: 30,
            limit: 10,
            max_files: 500,
            min_dup_lines: 8,
            cmd: None,
            runs: 1,
            timeout_sec: 120,
        }
    }
}

pub fn build_report(
    root: &Path,
    state_dir: &Path,
    opts: &GardenOptions<'_>,
    now_ts: i64,
) -> io::Result<GardenReport> {
    let history = history_audit::analyze_history(state_dir, opts.days, opts.limit, now_ts)?;
    let slop = slop::scan_repo(root, opts.max_files, opts.min_dup_lines);
    let tests = test_audit::audit_tests(root, opts.days, opts.cmd, opts.runs, opts.timeout_sec)?;
    let bug_check = bug_check::evaluate(
        root,
        &BugCheckOptions {
            full: true,
            tools: false,
            max_files: opts.max_files,
            ..Default::default()
        },
    )?;
    let skill_audit = skill_audit::scan_repo(root, opts.max_files.min(100), 120, 1500);
    let readiness = readiness::compact_summary_from(root, &bug_check, &skill_audit);
    let implicit_state_machines = slop
        .findings
        .iter()
        .filter(|f| f.kind == "implicit_state_machine")
        .count();
    let trim_or_delete_candidates = tests
        .recommendations
        .iter()
        .filter(|r| matches!(r.action, TestAction::Trim | TestAction::DeleteCandidate))
        .count();
    let summary = GardenSummary {
        total_runs: history.total_runs,
        no_change_rate_pct: aggregate_no_change_rate(&history),
        slop_findings: slop.findings.len(),
        implicit_state_machines,
        slop_truncated: slop.truncated,
        test_files: tests.test_files_scanned,
        regression_protected_tests: tests.regression_catchers,
        trim_or_delete_candidates,
        flaky_detected: tests.empirical.as_ref().is_some_and(|e| e.flaky),
        bug_findings: bug_check.summary.total_findings,
        bug_p0: bug_check.summary.p0,
        bug_p1: bug_check.summary.p1,
        bug_p2: bug_check.summary.p2,
        skill_findings: skill_audit.findings.len(),
        readiness_level: readiness.proven_level,
        readiness_static_ready: readiness.static_ready,
    };
    Ok(GardenReport {
        report_only: true,
        claude_history_excluded: history.claude_history_excluded,
        summary,
        history,
        slop,
        tests,
        bug_check,
        skill_audit,
        readiness,
    })
}

fn print_summary(report: &GardenReport) -> io::Result<()> {
    let s = &report.summary;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "[GARDEN] report_only=true claude_history_excluded={} runs={} no_change_rate={:.1}% slop={} (implicit_sm={}, truncated={}) tests={} (protected={}, candidates={}, flaky={}) bugs={} (P0={}, P1={}, P2={}) skills={} readiness=L{}(static_ready={})",
        report.claude_history_excluded,
        s.total_runs,
        s.no_change_rate_pct,
        s.slop_findings,
        s.implicit_state_machines,
        s.slop_truncated,
        s.test_files,
        s.regression_protected_tests,
        s.trim_or_delete_candidates,
        s.flaky_detected,
        s.bug_findings,
        s.bug_p0,
        s.bug_p1,
        s.bug_p2,
        s.skill_findings,
        s.readiness_level,
        s.readiness_static_ready
    );
    for f in report.history.findings.iter().take(3) {
        let _ = writeln!(
            out,
            "- bottleneck [{:?}/{:?}] {} ({})",
            f.win_size, f.risk, f.title, f.baseline_metric
        );
    }
    for f in report
        .slop
        .findings
        .iter()
        .filter(|f| f.kind == "implicit_state_machine")
        .take(5)
    {
        let _ = writeln!(out, "- implicit_sm {}:{} {}", f.path, f.line, f.detail);
    }
    write_stdout(&out)
}

pub fn run_report(args: GardenArgs) -> io::Result<()> {
    let root = resolve_path(&args.path.to_string_lossy(), None);
    let state_dir = args.state_dir.unwrap_or_else(state_dir_path);
    let report = build_report(
        &root,
        &state_dir,
        &GardenOptions {
            days: args.days,
            limit: args.limit,
            max_files: args.max_files,
            min_dup_lines: args.min_dup_lines,
            cmd: args.cmd.as_deref(),
            runs: args.runs,
            timeout_sec: args.timeout_sec,
        },
        now(),
    )?;
    if args.json {
        print_json(&report)?;
    } else {
        print_summary(&report)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use std::fs;

    #[test]
    fn garden_aggregates_all_four_audits_read_only() {
        let temp = TempDir::new();
        let repo = temp.0.join("repo");
        let state = temp.0.join("state");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&state).unwrap();
        fs::write(
            repo.join("flags.rs"),
            "pub struct Flags {\n\
             a: bool,\n\
             b: bool,\n\
             c: bool,\n\
             d: bool,\n\
             }\n",
        )
        .unwrap();
        let report = build_report(
            &repo,
            &state,
            &GardenOptions {
                max_files: 100,
                timeout_sec: 10,
                ..Default::default()
            },
            1_700_000_000,
        )
        .unwrap();
        assert!(report.report_only);
        assert!(report.claude_history_excluded);
        assert_eq!(report.summary.implicit_state_machines, 1);
        assert!(report.summary.slop_findings >= 1);
        assert!(report.bug_check.report_only);
        assert_eq!(report.summary.bug_findings, 0);
        assert_eq!(report.summary.readiness_level, 0);
        assert!(!report.summary.readiness_static_ready);
        assert_eq!(report.readiness.proven_level, 0);
        assert!(report.readiness.not_proven >= 1);
        assert!(repo.join("flags.rs").exists());
    }

    #[test]
    fn no_change_rate_uses_all_engines_even_when_limit_truncates_by_engine() {
        let temp = TempDir::new();
        let repo = temp.0.join("repo");
        let state = temp.0.join("state");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&state).unwrap();
        let ts = 1_700_000_000i64;
        let rows = [
            serde_json::json!({"event":"worker_run","engine":"e1","mode":"write","workdir":"/r","changeVerdict":"CHANGES_DETECTED","durationSec":500.0,"exitCode":0,"timestamp":ts}),
            serde_json::json!({"event":"worker_run","engine":"e2","mode":"write","workdir":"/r","changeVerdict":"NO_CHANGES_DETECTED","durationSec":10.0,"exitCode":0,"timestamp":ts}),
            serde_json::json!({"event":"worker_run","engine":"e3","mode":"write","workdir":"/r","changeVerdict":"NO_CHANGES_DETECTED","durationSec":5.0,"exitCode":0,"timestamp":ts}),
        ];
        let body: String = rows.iter().map(|r| format!("{r}\n")).collect();
        fs::write(state.join("ledger.jsonl"), body).unwrap();
        let report = build_report(
            &repo,
            &state,
            &GardenOptions {
                limit: 1,
                ..Default::default()
            },
            ts + 10,
        )
        .unwrap();
        assert_eq!(report.history.by_engine.len(), 1);
        assert_eq!(report.summary.total_runs, 3);
        assert!((report.summary.no_change_rate_pct - 66.7).abs() < 0.2);
    }

    #[test]
    fn garden_reuses_precomputed_bug_check_truncation_in_readiness_summary() {
        let temp = TempDir::new();
        let repo = temp.0.join("repo");
        let state = temp.0.join("state");
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::create_dir_all(&state).unwrap();
        for idx in 0..3 {
            fs::write(
                repo.join(format!("src/f{idx}.rs")),
                format!("pub fn f{idx}() -> i32 {{ {idx} }}\n"),
            )
            .unwrap();
        }
        let report = build_report(
            &repo,
            &state,
            &GardenOptions {
                max_files: 1,
                timeout_sec: 10,
                ..Default::default()
            },
            1_700_000_000,
        )
        .unwrap();
        assert!(report.bug_check.truncated);
        assert!(!report.readiness.static_ready);
        // Both verify.static_hygiene (truncated) and verify.isolated_replay (fast mode) are NotProven.
        assert!(report.readiness.not_proven >= 2);
    }
}
