pub(crate) mod git;

use crate::{
    fault_inject::runner::{run_isolated_probe_command, TempWorkDir},
    paths::{find_git_root, resolve_path},
    runner::gate::detect_zero_work_output,
    status::{print_json, write_stdout},
};
use clap::Args;
use git::{
    clone_bare_isolated, commit_subject, invalid_input, list_commit_range, resolve_commit_sha,
    verify_linear_range, ProbeRepo,
};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    fmt::Write as _,
    io,
    path::{Path, PathBuf},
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
        return Err(invalid_input(format!("invalid {flag} ref: {raw}")));
    }
    Ok(())
}

fn probe_commit(
    bare_dir: &Path,
    temp_root: &Path,
    probe_seq: &mut usize,
    sha: &str,
    cmd: &str,
    timeout: Duration,
    allow_zero_work: bool,
) -> io::Result<BisectProbe> {
    *probe_seq += 1;
    let repo = ProbeRepo::create(bare_dir, temp_root, *probe_seq, sha)?;
    let subject = commit_subject(bare_dir, sha);
    let run_res = run_isolated_probe_command(&repo.probe_dir, &repo.probe_tmp, cmd, timeout);
    let clean_res = repo.cleanup();
    let run = match (run_res, clean_res) {
        (Ok(run), Ok(())) => run,
        (Ok(_), Err(clean_err)) => return Err(clean_err),
        (Err(run_err), Ok(())) => return Err(run_err),
        (Err(run_err), Err(clean_err)) => {
            return Err(io::Error::new(
                run_err.kind(),
                format!("{run_err}; cleanup also failed: {clean_err}"),
            ));
        }
    };
    if run.pipe_open_error {
        return Err(io::Error::other(format!(
            "프로브 출력 파이프 수집 실패(하위 프로세스 잔류): {sha}"
        )));
    }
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
    Ok(BisectProbe {
        sha: sha.to_owned(),
        subject,
        passed: outcome == BisectOutcome::Pass,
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
    bare_dir: &Path,
    temp_root: &Path,
    probe_seq: &mut usize,
    commits: &[String],
    opts: &BisectOptions<'_>,
    timeout: Duration,
    probes: &mut Vec<BisectProbe>,
) -> io::Result<(usize, usize)> {
    let (mut lo, mut hi) = (0usize, commits.len() - 1);
    let mut skipped = BTreeSet::new();
    while lo < hi {
        let Some(idx) = pick_untried_near_mid(lo, hi, &skipped) else {
            break;
        };
        let probe = probe_commit(
            bare_dir,
            temp_root,
            probe_seq,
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
    bare_dir: &Path,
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
    let (first_bad_commit, first_bad_subject, ambiguous, suspect_commits) = if lo == hi {
        let sha = commits[hi].clone();
        let subj = probes
            .iter()
            .find(|p| p.sha == sha)
            .map(|p| p.subject.clone())
            .unwrap_or_else(|| commit_subject(bare_dir, &sha));
        (Some(sha.clone()), Some(subj), false, vec![sha])
    } else {
        (None, None, true, commits[lo..=hi].to_vec())
    };
    BisectReport {
        first_bad_commit,
        first_bad_subject,
        clean_commits: lo,
        steps_run: probes.len(),
        already_clean: false,
        ambiguous,
        skipped_commits,
        timed_out_commits,
        suspect_commits,
        probes,
    }
}

pub fn evaluate(path: &Path, opts: &BisectOptions<'_>) -> io::Result<BisectReport> {
    validate_bisect_ref("--good", opts.good)?;
    validate_bisect_ref("--bad", opts.bad)?;
    if opts.cmd.trim().is_empty() {
        return Err(invalid_input("--cmd cannot be empty"));
    }
    let resolved = resolve_path(&path.to_string_lossy(), None);
    let root = find_git_root(&resolved)
        .ok_or_else(|| invalid_input("bisect는 Git 저장소 안에서만 실행할 수 있습니다"))?;
    let good_sha = resolve_commit_sha(&root, opts.good)?;
    let bad_sha = resolve_commit_sha(&root, opts.bad)?;
    let commits = list_commit_range(&root, &good_sha, &bad_sha)?;
    verify_linear_range(&root, &good_sha, &bad_sha, &commits)?;

    let temp = TempWorkDir::new("chain-home-bisect")?;
    let bare_dir = temp.path().join("bare.git");
    clone_bare_isolated(&root, &bare_dir, &good_sha, &bad_sha)?;
    let timeout = Duration::from_secs(opts.timeout_sec.clamp(1, 1800));
    let (mut probe_seq, mut probes) = (0usize, Vec::new());

    let good_probe = probe_commit(
        &bare_dir,
        temp.path(),
        &mut probe_seq,
        &good_sha,
        opts.cmd,
        timeout,
        opts.allow_zero_work,
    )?;
    validate_good_probe(&good_sha, &good_probe)?;
    probes.push(good_probe);

    let bad_probe = probe_commit(
        &bare_dir,
        temp.path(),
        &mut probe_seq,
        &bad_sha,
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

    let (lo, hi) = run_binary_search(
        &bare_dir,
        temp.path(),
        &mut probe_seq,
        &commits,
        opts,
        timeout,
        &mut probes,
    )?;
    Ok(build_report(&bare_dir, &commits, lo, hi, probes))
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
    let exit_code = if report.ambiguous { 1 } else { 0 };
    let write_res = if args.json {
        print_json(&report)
    } else {
        write_stdout(&format_human_report(&report))
    };
    match write_res {
        Ok(()) => Ok(exit_code),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(exit_code),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests;
