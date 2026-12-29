use crate::{
    child_env::clean_with_credentials,
    paths::{find_git_root, resolve_path},
    receipt::read_regular_file_bounded,
    runner::{kill_tree, process_group},
    slop::count_tautological_assertions,
    status::{print_json, write_stdout},
};
use clap::Args;
use serde::Serialize;
use std::{
    collections::BTreeSet,
    fmt::Write as _,
    io,
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const MAX_TEST_FILE_BYTES: u64 = 512 * 1024;
const FIX_KEYWORDS: [&str; 10] = [
    "fix", "bug", "regress", "security", "cve", "hotfix", "panic", "race", "leak", "bypass",
];

#[derive(Args)]
pub struct TestAuditArgs {
    #[arg(
        default_value = ".",
        help = "감사할 저장소 경로(리포트 전용, 자동 삭제 없음)"
    )]
    pub path: PathBuf,
    #[arg(long, default_value_t = 30, help = "회귀 방지 보호 이력 조회 일수")]
    pub days: i64,
    #[arg(long, help = "실측 시간 및 플래키 검출을 위한 테스트 실행 명령")]
    pub cmd: Option<String>,
    #[arg(long, default_value_t = 1, help = "실측 반복 횟수(1~10)")]
    pub runs: usize,
    #[arg(long, default_value_t = 120, help = "회당 최대 실행 시간(초)")]
    pub timeout_sec: u64,
    #[arg(long, help = "JSON으로 출력")]
    pub json: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TestAction {
    Keep,
    Trim,
    DeleteCandidate,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestRecommendation {
    pub path: String,
    pub test_count: usize,
    pub ignored_count: usize,
    pub tautological_count: usize,
    pub regression_catcher: bool,
    pub action: TestAction,
    pub requires_human_approval: bool,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EmpiricalRunSummary {
    pub command: String,
    pub runs: usize,
    pub exit_codes: Vec<i32>,
    pub durations_ms: Vec<u64>,
    pub min_ms: u64,
    pub median_ms: u64,
    pub max_ms: u64,
    pub flaky: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestAuditReport {
    pub report_only: bool,
    pub days: i64,
    pub history_available: bool,
    pub test_files_scanned: usize,
    pub skipped_files: usize,
    pub regression_catchers: usize,
    pub empirical: Option<EmpiricalRunSummary>,
    pub recommendations: Vec<TestRecommendation>,
}

fn is_fix_subject(subject: &str) -> bool {
    let lower = subject.to_ascii_lowercase();
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| FIX_KEYWORDS.contains(&tok))
}

fn collect_regression_catchers(root: &Path, days: i64) -> io::Result<(BTreeSet<String>, bool)> {
    if find_git_root(root).is_none() {
        return Ok((BTreeSet::new(), false));
    }
    let has_head = Command::new("git")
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
        .is_ok_and(|s| s.success());
    if !has_head {
        return Ok((BTreeSet::new(), false));
    }
    let since = format!("{} days ago", days.clamp(1, 365));
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "log",
            &format!("--since={since}"),
            "--name-only",
            "--pretty=format:COMMIT:%H:%s",
        ])
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(
            "git log failed while checking regression-catcher history",
        ));
    }
    let mut protected = BTreeSet::new();
    let mut is_fix_commit = false;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(rest) = line.strip_prefix("COMMIT:") {
            let subject = rest.split_once(':').map(|(_, s)| s).unwrap_or(rest);
            is_fix_commit = is_fix_subject(subject);
        } else if is_fix_commit && !line.trim().is_empty() {
            let rel = line.trim().replace('\\', "/");
            if crate::static_audit::is_test_file(&rel) {
                protected.insert(rel);
            }
        }
    }
    Ok((protected, true))
}

fn is_safe_rel_path(rel: &str) -> bool {
    let p = Path::new(rel);
    !rel.is_empty()
        && !rel.contains('\0')
        && !p.is_absolute()
        && p.components().all(|c| matches!(c, Component::Normal(_)))
}

fn collect_test_files(root: &Path) -> io::Result<Vec<String>> {
    if find_git_root(root).is_none() {
        return Ok(Vec::new());
    }
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "ls-files",
            "-z",
        ])
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(
            "git ls-files failed while listing test files",
        ));
    }
    Ok(out
        .stdout
        .split(|&b| b == 0)
        .filter(|b| !b.is_empty())
        .filter_map(|b| std::str::from_utf8(b).ok())
        .filter(|p| is_safe_rel_path(p) && crate::static_audit::is_test_file(p))
        .map(str::to_owned)
        .collect())
}

fn count_tests_and_ignores(content: &str) -> (usize, usize) {
    let test_attr = concat!("#[", "test");
    let tokio_attr = concat!("#[", "tokio::test");
    let async_attr = concat!("#[", "async_std::test");
    let rstest_attr = concat!("#[", "rstest");
    let ignore_attr = concat!("#[", "ignore");
    let js_skip = concat!(".skip", "(");
    let py_skip = concat!("@pytest.mark.", "skip");
    let mut tests = 0usize;
    let mut ignored = 0usize;
    for line in content.lines() {
        let t = line.trim();
        if t.contains(test_attr)
            || t.contains(tokio_attr)
            || t.contains(async_attr)
            || t.contains(rstest_attr)
            || t.starts_with("def test_")
            || t.starts_with("it(")
            || t.starts_with("test(")
        {
            tests += 1;
        }
        if t.contains(ignore_attr) || t.contains(js_skip) || t.contains(py_skip) {
            ignored += 1;
        }
    }
    (tests, ignored)
}

fn run_single_timed(root: &Path, cmd: &str, timeout: Duration) -> io::Result<(i32, u64)> {
    #[cfg(unix)]
    let mut command = {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", cmd]);
        c
    };
    #[cfg(windows)]
    let mut command = {
        let mut c = Command::new("cmd");
        c.args(["/C", cmd]);
        c
    };
    clean_with_credentials(&mut command, &[], &[]);
    process_group(&mut command);
    let started = Instant::now();
    let mut child = command
        .current_dir(root)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok((
                status.code().unwrap_or(-1),
                started.elapsed().as_millis() as u64,
            ));
        }
        if started.elapsed() >= timeout {
            kill_tree(child.id());
            if let Err(e) = child.wait() {
                eprintln!("chain-home: test-audit wait failed after kill: {e}");
            }
            return Ok((124, started.elapsed().as_millis() as u64));
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn run_empirical(
    root: &Path,
    cmd: &str,
    runs: usize,
    timeout_sec: u64,
) -> io::Result<EmpiricalRunSummary> {
    let clamped = runs.clamp(1, 10);
    let timeout = Duration::from_secs(timeout_sec.clamp(1, 600));
    let mut exit_codes = Vec::with_capacity(clamped);
    let mut durations_ms = Vec::with_capacity(clamped);
    for _ in 0..clamped {
        let (code, ms) = run_single_timed(root, cmd, timeout)?;
        exit_codes.push(code);
        durations_ms.push(ms);
    }
    let mut sorted = durations_ms.clone();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    let median_ms = if sorted.len().is_multiple_of(2) {
        (sorted[mid - 1].saturating_add(sorted[mid])) / 2
    } else {
        sorted[mid]
    };
    let saw_pass = exit_codes.contains(&0);
    let saw_fail = exit_codes.iter().any(|&c| c != 0);
    Ok(EmpiricalRunSummary {
        command: cmd.to_owned(),
        runs: clamped,
        exit_codes,
        durations_ms,
        min_ms: *sorted.first().unwrap_or(&0),
        median_ms,
        max_ms: *sorted.last().unwrap_or(&0),
        flaky: clamped >= 2 && saw_pass && saw_fail,
    })
}

pub fn audit_tests(
    root: &Path,
    days: i64,
    cmd: Option<&str>,
    runs: usize,
    timeout_sec: u64,
) -> io::Result<TestAuditReport> {
    let window_days = days.clamp(1, 365);
    let (catchers, history_available) = collect_regression_catchers(root, window_days)?;
    let files = collect_test_files(root)?;
    let mut skipped_files = 0usize;
    let mut recommendations = Vec::new();
    for rel in &files {
        let mut cur = root.to_owned();
        let mut safe = true;
        for comp in Path::new(rel).components() {
            cur.push(comp);
            match std::fs::symlink_metadata(&cur) {
                Ok(m) if m.file_type().is_symlink() => {
                    safe = false;
                    break;
                }
                Ok(_) => (),
                Err(_) => {
                    safe = false;
                    break;
                }
            }
        }
        if !safe {
            skipped_files += 1;
            continue;
        }
        let Ok(bytes) = read_regular_file_bounded(&cur, MAX_TEST_FILE_BYTES, false) else {
            skipped_files += 1;
            continue;
        };
        let Ok(content) = String::from_utf8(bytes) else {
            skipped_files += 1;
            continue;
        };
        let (test_count, ignored_count) = count_tests_and_ignores(&content);
        let tautological_count = count_tautological_assertions(&content);
        let regression_catcher = catchers.contains(&rel.replace('\\', "/"));
        let (action, reason) = if regression_catcher {
            (
                TestAction::Keep,
                format!("protected {window_days}-day regression catcher"),
            )
        } else if tautological_count > 0 && test_count <= tautological_count {
            (
                TestAction::DeleteCandidate,
                "all detected assertions are tautological (human approval required)".into(),
            )
        } else if ignored_count > 0 || tautological_count > 0 {
            (
                TestAction::Trim,
                "contains ignored or tautological tests (human approval required)".into(),
            )
        } else {
            (TestAction::Keep, "active test file".into())
        };
        recommendations.push(TestRecommendation {
            path: rel.clone(),
            test_count,
            ignored_count,
            tautological_count,
            regression_catcher,
            action,
            requires_human_approval: true,
            reason,
        });
    }
    let empirical = match cmd.filter(|s| !s.trim().is_empty()) {
        Some(c) => Some(run_empirical(root, c, runs, timeout_sec)?),
        None => None,
    };
    Ok(TestAuditReport {
        report_only: true,
        days: window_days,
        history_available,
        test_files_scanned: recommendations.len(),
        skipped_files,
        regression_catchers: recommendations
            .iter()
            .filter(|r| r.regression_catcher)
            .count(),
        empirical,
        recommendations,
    })
}

pub fn run(args: TestAuditArgs) -> io::Result<()> {
    let root = resolve_path(&args.path.to_string_lossy(), None);
    let report = audit_tests(
        &root,
        args.days,
        args.cmd.as_deref(),
        args.runs,
        args.timeout_sec,
    )?;
    if args.json {
        print_json(&report)?;
    } else {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "[TEST-AUDIT] report_only=true scanned={} regression_catchers={} days={} history_available={}",
            report.test_files_scanned,
            report.regression_catchers,
            report.days,
            report.history_available
        );
        if let Some(emp) = &report.empirical {
            let _ = writeln!(
                out,
                "empirical runs={} min={}ms median={}ms max={}ms flaky={}",
                emp.runs, emp.min_ms, emp.median_ms, emp.max_ms, emp.flaky
            );
        }
        for r in &report.recommendations {
            if r.action != TestAction::Keep || r.regression_catcher {
                let _ = writeln!(
                    out,
                    "- [{:?}] {} (tests={} ignored={} taut={}) {}",
                    r.action, r.path, r.test_count, r.ignored_count, r.tautological_count, r.reason
                );
            }
        }
        write_stdout(&out)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use std::fs;

    fn git(root: &Path, args: &[&str]) {
        let status = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    }

    #[test]
    fn protects_regression_catchers_and_flags_tautological_candidates() {
        let temp = TempDir::new();
        let root = &temp.0;
        fs::create_dir_all(root.join("tests")).unwrap();
        git(root, &["init", "-q"]);
        git(root, &["config", "user.email", "test@example.com"]);
        git(root, &["config", "user.name", "Test"]);
        let bad_assert = concat!("assert", "!(true);");
        let test_attr = concat!("#[", "test]");
        let tokio_attr = concat!("#[", "tokio::test]");
        fs::write(
            root.join("tests/regress_test.rs"),
            format!("{test_attr}\nfn catches_bug() {{ {bad_assert} }}\n"),
        )
        .unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-qm", "fix: prevent bypass regression"]);

        fs::write(
            root.join("tests/junk_test.rs"),
            format!("{tokio_attr}\nasync fn one() {{ {bad_assert} }}\n{test_attr}\nfn two() {{ assert_eq!(2, 1 + 1); }}\n"),
        )
        .unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-qm", "chore: add sample tests"]);

        let report = audit_tests(root, 14, None, 1, 10).unwrap();
        assert!(report.report_only);
        assert!(report.history_available);
        assert_eq!(report.regression_catchers, 1);
        let reg = report
            .recommendations
            .iter()
            .find(|r| r.path == "tests/regress_test.rs")
            .unwrap();
        assert_eq!(reg.action, TestAction::Keep);
        assert!(reg.reason.contains("14-day"));
        let junk = report
            .recommendations
            .iter()
            .find(|r| r.path == "tests/junk_test.rs")
            .unwrap();
        assert_eq!(junk.test_count, 2);
        assert_eq!(junk.action, TestAction::Trim);
        assert!(junk.requires_human_approval);
    }

    #[cfg(unix)]
    #[test]
    fn empirical_flake_detector_flags_mixed_exit_codes() {
        let temp = TempDir::new();
        let marker = temp.0.join("flag");
        let cmd = format!(
            "if [ -f '{}' ]; then exit 0; else touch '{}'; exit 1; fi",
            marker.display(),
            marker.display()
        );
        let report = audit_tests(&temp.0, 30, Some(&cmd), 2, 10).unwrap();
        let emp = report.empirical.unwrap();
        assert!(emp.flaky);
        assert_eq!(emp.exit_codes, vec![1, 0]);
    }
}
