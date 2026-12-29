use crate::{
    fault_inject::runner::{run_shell_command, TempWorkDir},
    paths::{find_git_root, resolve_path},
    runner::gate::detect_zero_work_output,
    status::{print_json, write_stdout},
};
use clap::Args;
use serde::Serialize;
use std::{
    collections::BTreeSet,
    fmt::Write as _,
    io,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Duration,
};

#[derive(Args)]
pub struct BisectArgs {
    #[arg(default_value = ".", help = "이분 탐색할 Git 저장소 경로")]
    pub path: PathBuf,
    #[arg(long, value_name = "REF", help = "정상 통과하는 기준 커밋 또는 태그")]
    pub good: String,
    #[arg(long, value_name = "REF", help = "실패가 재현되는 커밋 또는 브랜치")]
    pub bad: String,
    #[arg(long, value_name = "CMD", help = "각 커밋에서 실행할 검증 명령")]
    pub cmd: String,
    #[arg(long, default_value_t = 60, help = "1회 실행 최대 시간(초, 1..=1800)")]
    pub timeout_sec: u64,
    #[arg(long, help = "테스트 0건 실행(Zero-Work) 감지를 허용")]
    pub allow_zero_work: bool,
    #[arg(long, help = "시간 초과를 회귀(실패)로 간주(행 회귀 탐색용)")]
    pub timeout_is_bad: bool,
    #[arg(long, help = "JSON으로 출력")]
    pub json: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BisectOutcome {
    Pass,
    Fail,
    Skip,
    Timeout,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BisectProbe {
    pub sha: String,
    pub subject: String,
    pub passed: bool,
    pub outcome: BisectOutcome,
    pub exit_code: i32,
    pub timed_out: bool,
    pub duration_sec: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zero_work_reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BisectReport {
    pub first_bad_commit: Option<String>,
    pub first_bad_subject: Option<String>,
    pub clean_commits: usize,
    pub steps_run: usize,
    pub already_clean: bool,
    pub ambiguous: bool,
    pub skipped_commits: usize,
    pub timed_out_commits: usize,
    pub suspect_commits: Vec<String>,
    pub probes: Vec<BisectProbe>,
}

pub struct BisectOptions<'a> {
    pub good: &'a str,
    pub bad: &'a str,
    pub cmd: &'a str,
    pub timeout_sec: u64,
    pub allow_zero_work: bool,
    pub timeout_is_bad: bool,
}

pub(crate) fn validate_bisect_ref(flag: &str, raw: &str) -> io::Result<()> {
    if raw.is_empty()
        || raw.starts_with('-')
        || raw.contains(['\0', '\r', '\n'])
        || raw.chars().any(char::is_whitespace)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid {flag} ref: {raw}"),
        ));
    }
    Ok(())
}

fn git_safe(dir: &Path, args: &[&str]) -> io::Result<Output> {
    Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .output()
}

fn resolve_commit_sha(root: &Path, git_ref: &str) -> io::Result<String> {
    let spec = format!("{git_ref}^{{commit}}");
    let out = git_safe(root, &["rev-parse", "--verify", "--end-of-options", &spec])?;
    if !out.status.success() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Git 커밋 참조를 찾을 수 없습니다: {git_ref}"),
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn commit_subject(repo: &Path, sha: &str) -> String {
    git_safe(
        repo,
        &["show", "-s", "--format=%s", "--end-of-options", sha],
    )
    .ok()
    .filter(|o| o.status.success())
    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
    .unwrap_or_default()
}

fn list_commit_range(root: &Path, good_sha: &str, bad_sha: &str) -> io::Result<Vec<String>> {
    let range = format!("{good_sha}..{bad_sha}");
    let out = git_safe(
        root,
        &[
            "rev-list",
            "--topo-order",
            "--first-parent",
            "--reverse",
            "--end-of-options",
            &range,
        ],
    )?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let msg = stderr.lines().next().unwrap_or("git rev-list failed");
        return Err(io::Error::other(format!("커밋 범위 조회 실패: {msg}")));
    }
    let commits: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if commits.is_empty() {
        return Err(io::Error::other(format!(
            "{good_sha}..{bad_sha} 범위에 검사할 커밋이 없습니다."
        )));
    }
    Ok(commits)
}

fn clone_isolated(root: &Path, dst: &Path) -> io::Result<()> {
    let out = Command::new("git")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "clone",
            "--quiet",
            "--no-checkout",
            "--",
        ])
        .arg(root)
        .arg(dst)
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let msg = stderr.lines().next().unwrap_or("git clone failed");
        return Err(io::Error::other(format!("격리 클론 생성 실패: {msg}")));
    }
    Ok(())
}

fn probe_commit(
    clone_dir: &Path,
    sha: &str,
    cmd: &str,
    timeout: Duration,
    allow_zero_work: bool,
) -> io::Result<BisectProbe> {
    let checkout = git_safe(
        clone_dir,
        &[
            "checkout",
            "--quiet",
            "--force",
            "--detach",
            "--end-of-options",
            sha,
        ],
    )?;
    if !checkout.status.success() {
        return Err(io::Error::other(format!("커밋 체크아웃 실패: {sha}")));
    }
    let _ = git_safe(clone_dir, &["clean", "-fdq"]);
    let subject = commit_subject(clone_dir, sha);
    let run = run_shell_command(clone_dir, cmd, timeout)?;
    let (outcome, zero_work_reason) = if run.timed_out {
        (BisectOutcome::Timeout, None)
    } else if run.exit_code == 125 {
        (BisectOutcome::Skip, None)
    } else if run.exit_code == 0 {
        let zw = detect_zero_work_output(cmd, &run.combined_output).map(str::to_owned);
        if zw.is_some() && !allow_zero_work {
            (BisectOutcome::Fail, zw)
        } else {
            (BisectOutcome::Pass, zw)
        }
    } else {
        (BisectOutcome::Fail, None)
    };
    let passed = outcome == BisectOutcome::Pass;
    Ok(BisectProbe {
        sha: sha.to_owned(),
        subject,
        passed,
        outcome,
        exit_code: run.exit_code,
        timed_out: run.timed_out,
        duration_sec: (run.duration_sec * 1000.0).round() / 1000.0,
        zero_work_reason,
    })
}

fn validate_good_probe(good_sha: &str, probe: &BisectProbe) -> io::Result<()> {
    match probe.outcome {
        BisectOutcome::Pass => Ok(()),
        BisectOutcome::Skip => Err(io::Error::other(format!(
            "--good 기준 커밋({good_sha})이 exit 125로 스킵되어 검증 기준을 확정할 수 없습니다"
        ))),
        BisectOutcome::Timeout => Err(io::Error::other(format!(
            "--good 기준 커밋({good_sha})이 시간 초과되었습니다. --timeout-sec을 늘려 다시 실행하세요"
        ))),
        BisectOutcome::Fail => {
            let reason = match probe.zero_work_reason.as_deref() {
                Some(z) => format!("--good 커밋에서 0건 테스트(Zero-Work) 감지: {z}"),
                None => format!(
                    "--good 기준 커밋({good_sha})이 검증 명령을 통과하지 못했습니다 (exit {})",
                    probe.exit_code
                ),
            };
            Err(io::Error::other(reason))
        }
    }
}

fn validate_bad_probe(
    bad_sha: &str,
    probe: &BisectProbe,
    timeout_is_bad: bool,
) -> io::Result<bool> {
    match probe.outcome {
        BisectOutcome::Pass => Ok(true),
        BisectOutcome::Skip => Err(io::Error::other(format!(
            "--bad 커밋({bad_sha})이 exit 125로 스킵되어 회귀를 재현할 수 없습니다"
        ))),
        BisectOutcome::Timeout if !timeout_is_bad => Err(io::Error::other(format!(
            "--bad 커밋({bad_sha})이 시간 초과되었습니다. --timeout-sec을 늘리거나 행 회귀 탐색 시 --timeout-is-bad를 사용하세요"
        ))),
        BisectOutcome::Fail | BisectOutcome::Timeout => Ok(false),
    }
}

fn pick_untried_near_mid(lo: usize, hi: usize, skipped: &BTreeSet<usize>) -> Option<usize> {
    if lo >= hi {
        return None;
    }
    let mid = lo + (hi - lo) / 2;
    if !skipped.contains(&mid) {
        return Some(mid);
    }
    let max_dist = (hi - 1 - mid).max(mid - lo);
    for d in 1..=max_dist {
        if let Some(right) = mid.checked_add(d) {
            if right < hi && !skipped.contains(&right) {
                return Some(right);
            }
        }
        if let Some(left) = mid.checked_sub(d) {
            if left >= lo && !skipped.contains(&left) {
                return Some(left);
            }
        }
    }
    None
}

fn run_binary_search(
    clone_dir: &Path,
    commits: &[String],
    opts: &BisectOptions<'_>,
    timeout: Duration,
    probes: &mut Vec<BisectProbe>,
) -> io::Result<(usize, usize)> {
    let mut lo = 0usize;
    let mut hi = commits.len() - 1;
    let mut skipped = BTreeSet::new();
    while lo < hi {
        let Some(idx) = pick_untried_near_mid(lo, hi, &skipped) else {
            break;
        };
        let probe = probe_commit(
            clone_dir,
            &commits[idx],
            opts.cmd,
            timeout,
            opts.allow_zero_work,
        )?;
        let outcome = probe.outcome;
        probes.push(probe);
        match outcome {
            BisectOutcome::Pass => lo = idx + 1,
            BisectOutcome::Fail => hi = idx,
            BisectOutcome::Timeout if opts.timeout_is_bad => hi = idx,
            BisectOutcome::Skip | BisectOutcome::Timeout => {
                skipped.insert(idx);
            }
        }
    }
    Ok((lo, hi))
}

fn build_report(
    clone_dir: &Path,
    commits: &[String],
    lo: usize,
    hi: usize,
    probes: Vec<BisectProbe>,
) -> BisectReport {
    let skipped_commits = probes
        .iter()
        .filter(|p| p.outcome == BisectOutcome::Skip)
        .count();
    let timed_out_commits = probes
        .iter()
        .filter(|p| p.outcome == BisectOutcome::Timeout)
        .count();
    if lo == hi {
        let first_sha = commits[hi].clone();
        let first_subject = probes
            .iter()
            .find(|p| p.sha == first_sha)
            .map(|p| p.subject.clone())
            .unwrap_or_else(|| commit_subject(clone_dir, &first_sha));
        BisectReport {
            first_bad_commit: Some(first_sha.clone()),
            first_bad_subject: Some(first_subject),
            clean_commits: lo,
            steps_run: probes.len(),
            already_clean: false,
            ambiguous: false,
            skipped_commits,
            timed_out_commits,
            suspect_commits: vec![first_sha],
            probes,
        }
    } else {
        BisectReport {
            first_bad_commit: None,
            first_bad_subject: None,
            clean_commits: lo,
            steps_run: probes.len(),
            already_clean: false,
            ambiguous: true,
            skipped_commits,
            timed_out_commits,
            suspect_commits: commits[lo..=hi].to_vec(),
            probes,
        }
    }
}

pub fn evaluate(path: &Path, opts: &BisectOptions<'_>) -> io::Result<BisectReport> {
    validate_bisect_ref("--good", opts.good)?;
    validate_bisect_ref("--bad", opts.bad)?;
    if opts.cmd.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--cmd cannot be empty",
        ));
    }
    let resolved = resolve_path(&path.to_string_lossy(), None);
    let root = find_git_root(&resolved).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "bisect는 Git 저장소 안에서만 실행할 수 있습니다",
        )
    })?;
    let good_sha = resolve_commit_sha(&root, opts.good)?;
    let bad_sha = resolve_commit_sha(&root, opts.bad)?;
    let commits = list_commit_range(&root, &good_sha, &bad_sha)?;
    if commits.last().map(String::as_str) != Some(bad_sha.as_str()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "--good({good_sha})와 --bad({bad_sha})가 선형 first-parent 범위로 이어지지 않습니다"
            ),
        ));
    }
    let temp = TempWorkDir::new("chain-home-bisect")?;
    let clone_dir = temp.path().join("repo");
    clone_isolated(&root, &clone_dir)?;
    let timeout = Duration::from_secs(opts.timeout_sec.clamp(1, 1800));

    let mut probes = Vec::new();
    let good_probe = probe_commit(
        &clone_dir,
        &good_sha,
        opts.cmd,
        timeout,
        opts.allow_zero_work,
    )?;
    validate_good_probe(&good_sha, &good_probe)?;
    probes.push(good_probe);

    let last_idx = commits.len() - 1;
    let bad_probe = probe_commit(
        &clone_dir,
        &commits[last_idx],
        opts.cmd,
        timeout,
        opts.allow_zero_work,
    )?;
    let already_clean = validate_bad_probe(&bad_sha, &bad_probe, opts.timeout_is_bad)?;
    probes.push(bad_probe);
    if already_clean {
        return Ok(BisectReport {
            first_bad_commit: None,
            first_bad_subject: None,
            clean_commits: commits.len(),
            steps_run: probes.len(),
            already_clean: true,
            ambiguous: false,
            skipped_commits: 0,
            timed_out_commits: 0,
            suspect_commits: Vec::new(),
            probes,
        });
    }

    let (lo, hi) = run_binary_search(&clone_dir, &commits, opts, timeout, &mut probes)?;
    Ok(build_report(&clone_dir, &commits, lo, hi, probes))
}

pub fn format_human_report(report: &BisectReport) -> String {
    let mut out = String::new();
    if report.already_clean {
        let _ = writeln!(
            out,
            "[BISECT] 이미 정상 통과(already_clean=true): 정상 커밋 {}개, 프로브 {}회",
            report.clean_commits, report.steps_run
        );
    } else if report.ambiguous {
        let _ = writeln!(
            out,
            "[BISECT] 모호한 회귀 구간(스킵 {}건, 시간초과 {}건): 후보 {}개",
            report.skipped_commits,
            report.timed_out_commits,
            report.suspect_commits.len()
        );
        for sha in &report.suspect_commits {
            let short: String = sha.chars().take(12).collect();
            let _ = writeln!(out, "  * 후보: {short}");
        }
    } else {
        let sha = report.first_bad_commit.as_deref().unwrap_or("unknown");
        let short_sha: String = sha.chars().take(12).collect();
        let subj = report.first_bad_subject.as_deref().unwrap_or("");
        let _ = writeln!(
            out,
            "[BISECT] 최초 회귀 커밋 발견: {short_sha} ({subj}) | 정상 커밋 {}개 | 프로브 {}회",
            report.clean_commits, report.steps_run
        );
    }
    for p in &report.probes {
        let short: String = p.sha.chars().take(10).collect();
        let status = match p.outcome {
            BisectOutcome::Pass => "통과",
            BisectOutcome::Fail => "실패",
            BisectOutcome::Skip => "스킵(125)",
            BisectOutcome::Timeout => "시간초과",
        };
        let zw = p
            .zero_work_reason
            .as_deref()
            .map(|r| format!(" [zero-work: {r}]"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "  - [{status}] {short} ({:.2}s) {}{zw}",
            p.duration_sec, p.subject
        );
    }
    out
}

pub fn run(args: BisectArgs) -> io::Result<i32> {
    let opts = BisectOptions {
        good: &args.good,
        bad: &args.bad,
        cmd: &args.cmd,
        timeout_sec: args.timeout_sec,
        allow_zero_work: args.allow_zero_work,
        timeout_is_bad: args.timeout_is_bad,
    };
    let report = evaluate(&args.path, &opts)?;
    if args.json {
        print_json(&report)?;
    } else {
        write_stdout(&format_human_report(&report))?;
    }
    Ok(if report.ambiguous { 1 } else { 0 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use std::fs;

    fn commit_step(repo: &TempDir, val: &str, msg: &str) -> String {
        fs::write(repo.0.join("state.txt"), val).unwrap();
        repo.git(&["add", "state.txt"]);
        repo.git(&[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            msg,
        ]);
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo.0)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    fn check_ok_cmd() -> &'static str {
        #[cfg(unix)]
        {
            "grep -Fq 'OK' state.txt"
        }
        #[cfg(windows)]
        {
            "findstr /L /C:\"OK\" state.txt >NUL"
        }
    }

    #[test]
    fn bisect_finds_exact_first_bad_commit_in_log_n_without_touching_live_tree() {
        let tmp = TempDir::new();
        tmp.git(&["init", "-q"]);
        let mut shas = Vec::new();
        for i in 0..8 {
            let content = if i < 5 {
                format!("OK step-{i}\n")
            } else {
                format!("FAIL step-{i}\n")
            };
            shas.push(commit_step(&tmp, &content, &format!("step-{i}")));
        }
        // Dirty live working tree must remain untouched.
        fs::write(tmp.0.join("live-dirty.txt"), "keep-me\n").unwrap();

        let report = evaluate(
            &tmp.0,
            &BisectOptions {
                good: &shas[0],
                bad: &shas[7],
                cmd: check_ok_cmd(),
                timeout_sec: 15,
                allow_zero_work: false,
                timeout_is_bad: false,
            },
        )
        .unwrap();
        assert!(!report.already_clean);
        assert!(!report.ambiguous);
        assert_eq!(report.first_bad_commit.as_deref(), Some(shas[5].as_str()));
        assert_eq!(report.first_bad_subject.as_deref(), Some("step-5"));
        assert_eq!(report.clean_commits, 4);
        assert_eq!(report.suspect_commits, vec![shas[5].clone()]);
        // Endpoint checks (2) + ceil(log2(7)) = 3 => 5 probes total.
        assert!(report.steps_run <= 6, "steps={}", report.steps_run);
        assert_eq!(
            fs::read_to_string(tmp.0.join("live-dirty.txt")).unwrap(),
            "keep-me\n"
        );
    }

    #[test]
    fn bisect_handles_already_clean_bad_good_and_invalid_refs() {
        let tmp = TempDir::new();
        tmp.git(&["init", "-q"]);
        let c0 = commit_step(&tmp, "OK 0\n", "c0");
        let c1 = commit_step(&tmp, "OK 1\n", "c1");
        let c2 = commit_step(&tmp, "OK 2\n", "c2");

        let clean = evaluate(
            &tmp.0,
            &BisectOptions {
                good: &c0,
                bad: &c2,
                cmd: check_ok_cmd(),
                timeout_sec: 15,
                allow_zero_work: false,
                timeout_is_bad: false,
            },
        )
        .unwrap();
        assert!(clean.already_clean);
        assert!(!clean.ambiguous);
        assert!(clean.first_bad_commit.is_none());
        assert!(clean.suspect_commits.is_empty());

        // --good failing fails closed.
        let c3 = commit_step(&tmp, "FAIL 3\n", "c3");
        let c4 = commit_step(&tmp, "FAIL 4\n", "c4");
        let err = evaluate(
            &tmp.0,
            &BisectOptions {
                good: &c3,
                bad: &c4,
                cmd: check_ok_cmd(),
                timeout_sec: 15,
                allow_zero_work: false,
                timeout_is_bad: false,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("--good"));

        // Invalid leading '-' ref rejected.
        assert!(validate_bisect_ref("--good", "--all").is_err());
        assert!(validate_bisect_ref("--bad", "").is_err());
        let _ = c1;
    }

    fn check_skip_cmd() -> &'static str {
        #[cfg(unix)]
        {
            "if grep -Fq 'SKIP' state.txt; then exit 125; else grep -Fq 'OK' state.txt; fi"
        }
        #[cfg(windows)]
        {
            "findstr /L /C:\"SKIP\" state.txt >NUL && exit 125 || findstr /L /C:\"OK\" state.txt >NUL"
        }
    }

    fn check_hang_cmd() -> &'static str {
        #[cfg(unix)]
        {
            "if grep -Fq 'HANG' state.txt; then sleep 5; else grep -Fq 'OK' state.txt; fi"
        }
        #[cfg(windows)]
        {
            "findstr /L /C:\"HANG\" state.txt >NUL && ping -n 7 127.0.0.1 >NUL || findstr /L /C:\"OK\" state.txt >NUL"
        }
    }

    #[test]
    fn bisect_skip_125_does_not_block_exact_identification() {
        let tmp = TempDir::new();
        tmp.git(&["init", "-q"]);
        let base = commit_step(&tmp, "OK base\n", "base");
        let c0 = commit_step(&tmp, "OK 0\n", "c0");
        let c1 = commit_step(&tmp, "SKIP 1\n", "c1");
        let c2 = commit_step(&tmp, "OK 2\n", "c2");
        let c3 = commit_step(&tmp, "FAIL 3\n", "c3");

        let report = evaluate(
            &tmp.0,
            &BisectOptions {
                good: &base,
                bad: &c3,
                cmd: check_skip_cmd(),
                timeout_sec: 15,
                allow_zero_work: false,
                timeout_is_bad: false,
            },
        )
        .unwrap();
        assert!(!report.ambiguous);
        assert_eq!(report.first_bad_commit.as_deref(), Some(c3.as_str()));
        assert_eq!(report.skipped_commits, 1);
        assert_eq!(report.timed_out_commits, 0);
        assert_eq!(report.suspect_commits, vec![c3]);
        assert!(report
            .probes
            .iter()
            .any(|p| p.sha == c1 && p.outcome == BisectOutcome::Skip && p.exit_code == 125));
        let _ = (c0, c2);
    }

    #[test]
    fn bisect_skip_125_before_first_bad_reports_ambiguous_range() {
        let tmp = TempDir::new();
        tmp.git(&["init", "-q"]);
        let base = commit_step(&tmp, "OK base\n", "base");
        let skip_sha = commit_step(&tmp, "SKIP 1\n", "c1");
        let fail_sha = commit_step(&tmp, "FAIL 2\n", "c2");

        let report = evaluate(
            &tmp.0,
            &BisectOptions {
                good: &base,
                bad: &fail_sha,
                cmd: check_skip_cmd(),
                timeout_sec: 15,
                allow_zero_work: false,
                timeout_is_bad: false,
            },
        )
        .unwrap();
        assert!(report.ambiguous);
        assert!(report.first_bad_commit.is_none());
        assert_eq!(report.skipped_commits, 1);
        assert_eq!(
            report.suspect_commits,
            vec![skip_sha.clone(), fail_sha.clone()]
        );
        let human = format_human_report(&report);
        assert!(human.contains("모호한 회귀 구간"), "{human}");
        assert!(human.contains("[스킵(125)]"), "{human}");
    }

    #[test]
    fn bisect_pick_untried_expands_left_and_right_without_hitting_hi() {
        let mut skipped = BTreeSet::new();
        assert_eq!(pick_untried_near_mid(0, 5, &skipped), Some(2));
        skipped.insert(2);
        assert_eq!(pick_untried_near_mid(0, 5, &skipped), Some(3));
        skipped.insert(3);
        assert_eq!(pick_untried_near_mid(0, 5, &skipped), Some(1));
        skipped.insert(1);
        assert_eq!(pick_untried_near_mid(0, 5, &skipped), Some(4));
        skipped.insert(4);
        assert_eq!(pick_untried_near_mid(0, 5, &skipped), Some(0));
        skipped.insert(0);
        // hi (5) is already confirmed bad and must never be probed.
        assert_eq!(pick_untried_near_mid(0, 5, &skipped), None);
    }

    #[test]
    fn bisect_endpoints_returning_125_fail_closed() {
        let tmp = TempDir::new();
        tmp.git(&["init", "-q"]);
        let good_skip = commit_step(&tmp, "SKIP good\n", "g-skip");
        let good_ok = commit_step(&tmp, "OK good\n", "g-ok");
        let bad_skip = commit_step(&tmp, "SKIP bad\n", "b-skip");
        let bad_fail = commit_step(&tmp, "FAIL bad\n", "b-fail");

        let err_good = evaluate(
            &tmp.0,
            &BisectOptions {
                good: &good_skip,
                bad: &bad_fail,
                cmd: check_skip_cmd(),
                timeout_sec: 15,
                allow_zero_work: false,
                timeout_is_bad: false,
            },
        )
        .unwrap_err();
        assert!(err_good.to_string().contains("125"), "{err_good}");

        let err_bad = evaluate(
            &tmp.0,
            &BisectOptions {
                good: &good_ok,
                bad: &bad_skip,
                cmd: check_skip_cmd(),
                timeout_sec: 15,
                allow_zero_work: false,
                timeout_is_bad: false,
            },
        )
        .unwrap_err();
        assert!(err_bad.to_string().contains("125"), "{err_bad}");
    }

    #[test]
    fn bisect_timeout_indeterminate_by_default_and_bad_when_opted_in() {
        let tmp = TempDir::new();
        tmp.git(&["init", "-q"]);
        let c0 = commit_step(&tmp, "OK 0\n", "c0");
        let c1 = commit_step(&tmp, "HANG 1\n", "c1");
        let c2 = commit_step(&tmp, "FAIL 2\n", "c2");

        let amb = evaluate(
            &tmp.0,
            &BisectOptions {
                good: &c0,
                bad: &c2,
                cmd: check_hang_cmd(),
                timeout_sec: 2,
                allow_zero_work: false,
                timeout_is_bad: false,
            },
        )
        .unwrap();
        assert!(amb.ambiguous);
        assert!(amb.first_bad_commit.is_none());
        assert!(amb.timed_out_commits >= 1);
        assert_eq!(amb.suspect_commits, vec![c1.clone(), c2.clone()]);
        assert!(format_human_report(&amb).contains("[시간초과]"));

        // --good timing out fails closed.
        let err_good = evaluate(
            &tmp.0,
            &BisectOptions {
                good: &c1,
                bad: &c2,
                cmd: check_hang_cmd(),
                timeout_sec: 2,
                allow_zero_work: false,
                timeout_is_bad: false,
            },
        )
        .unwrap_err();
        assert!(err_good.to_string().contains("--good"), "{err_good}");

        // --bad timing out fails closed by default.
        let err_bad = evaluate(
            &tmp.0,
            &BisectOptions {
                good: &c0,
                bad: &c1,
                cmd: check_hang_cmd(),
                timeout_sec: 2,
                allow_zero_work: false,
                timeout_is_bad: false,
            },
        )
        .unwrap_err();
        assert!(
            err_bad.to_string().contains("--timeout-is-bad"),
            "{err_bad}"
        );
        assert!(err_bad.to_string().contains(&c1), "{err_bad}");

        // With timeout_is_bad=true, pinpoints first hanging commit across multiple commits.
        let tmp2 = TempDir::new();
        tmp2.git(&["init", "-q"]);
        let h0 = commit_step(&tmp2, "OK 0\n", "h0");
        let h1 = commit_step(&tmp2, "OK 1\n", "h1");
        let h2 = commit_step(&tmp2, "HANG 2\n", "h2");
        let h3 = commit_step(&tmp2, "HANG 3\n", "h3");
        let hang = evaluate(
            &tmp2.0,
            &BisectOptions {
                good: &h0,
                bad: &h3,
                cmd: check_hang_cmd(),
                timeout_sec: 2,
                allow_zero_work: false,
                timeout_is_bad: true,
            },
        )
        .unwrap();
        assert!(!hang.ambiguous);
        assert_eq!(hang.first_bad_commit.as_deref(), Some(h2.as_str()));
        assert!(hang.timed_out_commits >= 2);
        let _ = h1;
    }
}
