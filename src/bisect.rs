use crate::{
    fault_inject::runner::{run_shell_command, TempWorkDir},
    paths::{find_git_root, resolve_path},
    runner::gate::detect_zero_work_output,
    status::{print_json, write_stdout},
};
use clap::Args;
use serde::Serialize;
use std::{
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
    #[arg(long, default_value_t = 60, help = "1회 실행 최대 시간(초, 1..=300)")]
    pub timeout_sec: u64,
    #[arg(long, help = "테스트 0건 실행(Zero-Work) 감지를 허용")]
    pub allow_zero_work: bool,
    #[arg(long, help = "JSON으로 출력")]
    pub json: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BisectProbe {
    pub sha: String,
    pub subject: String,
    pub passed: bool,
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
    pub probes: Vec<BisectProbe>,
}

pub struct BisectOptions<'a> {
    pub good: &'a str,
    pub bad: &'a str,
    pub cmd: &'a str,
    pub timeout_sec: u64,
    pub allow_zero_work: bool,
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
    let zero_work_reason = if !run.timed_out && run.exit_code == 0 {
        detect_zero_work_output(cmd, &run.combined_output).map(str::to_owned)
    } else {
        None
    };
    let passed =
        !run.timed_out && run.exit_code == 0 && (allow_zero_work || zero_work_reason.is_none());
    Ok(BisectProbe {
        sha: sha.to_owned(),
        subject,
        passed,
        duration_sec: (run.duration_sec * 1000.0).round() / 1000.0,
        zero_work_reason,
    })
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
    let timeout = Duration::from_secs(opts.timeout_sec.clamp(1, 300));

    let mut probes = Vec::new();
    let good_probe = probe_commit(
        &clone_dir,
        &good_sha,
        opts.cmd,
        timeout,
        opts.allow_zero_work,
    )?;
    let good_ok = good_probe.passed;
    let good_zero = good_probe.zero_work_reason.clone();
    probes.push(good_probe);
    if !good_ok {
        let reason = match good_zero {
            Some(z) => format!("--good 커밋에서 0건 테스트(Zero-Work) 감지: {z}"),
            None => format!("--good 기준 커밋({good_sha})이 검증 명령을 통과하지 못했습니다"),
        };
        return Err(io::Error::other(reason));
    }

    let last_idx = commits.len() - 1;
    let bad_probe = probe_commit(
        &clone_dir,
        &commits[last_idx],
        opts.cmd,
        timeout,
        opts.allow_zero_work,
    )?;
    let bad_passed = bad_probe.passed;
    probes.push(bad_probe);
    if bad_passed {
        return Ok(BisectReport {
            first_bad_commit: None,
            first_bad_subject: None,
            clean_commits: commits.len(),
            steps_run: probes.len(),
            already_clean: true,
            probes,
        });
    }

    let mut lo = 0usize;
    let mut hi = last_idx;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let probe = probe_commit(
            &clone_dir,
            &commits[mid],
            opts.cmd,
            timeout,
            opts.allow_zero_work,
        )?;
        let passed = probe.passed;
        probes.push(probe);
        if passed {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    let first_sha = commits[lo].clone();
    let first_subject = probes
        .iter()
        .find(|p| p.sha == first_sha)
        .map(|p| p.subject.clone())
        .unwrap_or_else(|| commit_subject(&clone_dir, &first_sha));
    Ok(BisectReport {
        first_bad_commit: Some(first_sha),
        first_bad_subject: Some(first_subject),
        clean_commits: lo,
        steps_run: probes.len(),
        already_clean: false,
        probes,
    })
}

pub fn format_human_report(report: &BisectReport) -> String {
    let mut out = String::new();
    if report.already_clean {
        let _ = writeln!(
            out,
            "[BISECT] 이미 정상 통과(already_clean=true): 정상 커밋 {}개, 프로브 {}회",
            report.clean_commits, report.steps_run
        );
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
        let status = if p.passed { "통과" } else { "실패" };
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
    };
    let report = evaluate(&args.path, &opts)?;
    if args.json {
        print_json(&report)?;
    } else {
        write_stdout(&format_human_report(&report))?;
    }
    Ok(0)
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
            },
        )
        .unwrap();
        assert!(!report.already_clean);
        assert_eq!(report.first_bad_commit.as_deref(), Some(shas[5].as_str()));
        assert_eq!(report.first_bad_subject.as_deref(), Some("step-5"));
        assert_eq!(report.clean_commits, 4);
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
            },
        )
        .unwrap();
        assert!(clean.already_clean);
        assert!(clean.first_bad_commit.is_none());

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
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("--good"));

        // Invalid leading '-' ref rejected.
        assert!(validate_bisect_ref("--good", "--all").is_err());
        assert!(validate_bisect_ref("--bad", "").is_err());
        let _ = c1;
    }
}
