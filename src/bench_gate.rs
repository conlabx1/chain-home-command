#[cfg(test)]
mod tests;

use crate::{
    child_env::clean_with_credentials,
    fault_inject::{
        runner::{build_shell_command, copy_workspace_isolated, TempWorkDir},
        validate_git_ref,
    },
    paths::{find_git_root, resolve_path},
    runner::process,
    status::{print_json, write_stdout},
};
use clap::Args;
use serde::Serialize;
use std::{
    io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[derive(Args)]
pub struct BenchGateArgs {
    #[arg(
        long,
        default_value = ".",
        value_name = "DIR",
        help = "명령을 실행할 작업 디렉터리"
    )]
    pub workdir: PathBuf,
    #[arg(
        long,
        value_name = "CMD",
        conflicts_with_all = ["cmd", "base"],
        requires = "candidate_cmd",
        help = "기준(A) 벤치마크 명령"
    )]
    pub baseline_cmd: Option<String>,
    #[arg(
        long,
        value_name = "CMD",
        conflicts_with_all = ["cmd", "base"],
        requires = "baseline_cmd",
        help = "후보(B) 벤치마크 명령"
    )]
    pub candidate_cmd: Option<String>,
    #[arg(
        long,
        value_name = "CMD",
        conflicts_with_all = ["baseline_cmd", "candidate_cmd"],
        requires = "base",
        help = "Git 기준선과 현재 작업트리에 공통 실행할 벤치마크 명령"
    )]
    pub cmd: Option<String>,
    #[arg(
        long,
        value_name = "REF",
        conflicts_with_all = ["baseline_cmd", "candidate_cmd"],
        requires = "cmd",
        help = "Git 비교 기준 커밋 또는 브랜치"
    )]
    pub base: Option<String>,
    #[arg(
        long,
        default_value_t = 2,
        help = "ABBA 4회 묶음 반복 수 (1..=10, 2면 A 4회 + B 4회)"
    )]
    pub pairs: usize,
    #[arg(
        long,
        default_value_t = 1,
        help = "측정 전 워밍업 (A, B) 쌍 수 (0..=5)"
    )]
    pub warmup: usize,
    #[arg(long, default_value_t = 60, help = "1회 실행 최대 시간(초, 1..=600)")]
    pub timeout_sec: u64,
    #[arg(long, default_value_t = 15.0, help = "허용 최대 지연 회귀율(%)")]
    pub max_latency_regression_pct: f64,
    #[arg(long, default_value_t = 20.0, help = "허용 최대 메모리(RSS) 회귀율(%)")]
    pub max_rss_regression_pct: f64,
    #[arg(long, help = "회귀 감지 시 종료 코드 1 반환")]
    pub fail_on_regression: bool,
    #[arg(long, help = "JSON으로 출력")]
    pub json: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Arm {
    Baseline,
    Candidate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchVerdict {
    Verified,
    NotVerified,
    Inconclusive,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BenchGateReport {
    pub report_only: bool,
    pub mode: String,
    pub pairs: usize,
    pub warmup: usize,
    pub schedule: Vec<Arm>,
    pub baseline_latency_ms: Vec<f64>,
    pub candidate_latency_ms: Vec<f64>,
    pub baseline_median_ms: f64,
    pub candidate_median_ms: f64,
    pub latency_delta_pct: f64,
    pub max_latency_regression_pct: f64,
    pub latency_regressed: bool,
    pub rss_supported: bool,
    pub baseline_rss_kib: Vec<f64>,
    pub candidate_rss_kib: Vec<f64>,
    pub baseline_median_rss_kib: Option<f64>,
    pub candidate_median_rss_kib: Option<f64>,
    pub rss_delta_pct: Option<f64>,
    pub max_rss_regression_pct: f64,
    pub rss_regressed: bool,
    pub verdict: BenchVerdict,
    pub probe_errors: usize,
    pub verdict_reason: String,
    pub passed: bool,
}

pub enum BenchMode<'a> {
    Commands {
        baseline_cmd: &'a str,
        candidate_cmd: &'a str,
    },
    GitRef {
        cmd: &'a str,
        base: &'a str,
    },
}

pub struct BenchGateOptions<'a> {
    pub workdir: &'a Path,
    pub mode: BenchMode<'a>,
    pub pairs: usize,
    pub warmup: usize,
    pub timeout_sec: u64,
    pub max_latency_regression_pct: f64,
    pub max_rss_regression_pct: f64,
}

pub fn build_abba_schedule(pairs: usize) -> Vec<Arm> {
    let mut schedule = Vec::with_capacity(pairs * 4);
    for _ in 0..pairs {
        schedule.extend([Arm::Baseline, Arm::Candidate, Arm::Candidate, Arm::Baseline]);
    }
    schedule
}

pub fn median(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        Some(sorted[mid])
    } else {
        Some((sorted[mid - 1] + sorted[mid]) / 2.0)
    }
}

pub fn delta_pct(base: f64, cand: f64) -> f64 {
    (cand - base) / base.max(0.001) * 100.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

pub fn parse_macos_time_l_rss_kib(stderr: &str) -> Option<f64> {
    for line in stderr.lines().rev() {
        let lower = line.to_ascii_lowercase();
        if !lower.contains("maximum resident set size") {
            continue;
        }
        let trimmed = line.trim();
        let num_str = trimmed.split_whitespace().next()?;
        if let Ok(bytes) = num_str.parse::<u64>() {
            return Some(bytes as f64 / 1024.0);
        }
    }
    None
}

pub fn parse_linux_time_v_rss_kib(stderr: &str) -> Option<f64> {
    for line in stderr.lines().rev() {
        let lower = line.to_ascii_lowercase();
        if !lower.contains("maximum resident set size (kbytes)") {
            continue;
        }
        let (_, tail) = line.split_once(':')?;
        if let Ok(kib) = tail.trim().parse::<u64>() {
            return Some(kib as f64);
        }
    }
    None
}

fn has_usr_bin_time() -> bool {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata("/usr/bin/time")
            .is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

#[derive(Clone, Copy)]
pub(crate) enum TimeWrapper {
    MacosL,
    LinuxV,
    None,
}

fn detect_time_wrapper() -> TimeWrapper {
    if !has_usr_bin_time() {
        return TimeWrapper::None;
    }
    if cfg!(target_os = "macos") {
        TimeWrapper::MacosL
    } else if cfg!(target_os = "linux") {
        TimeWrapper::LinuxV
    } else {
        TimeWrapper::None
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum MeasureOutcome {
    Sample {
        latency_ms: f64,
        peak_rss_kib: Option<f64>,
    },
    PipeOpenError,
}

pub(crate) fn classify_collect_outcome(
    outcome: &process::CollectOutcome,
    latency_ms: f64,
    timeout: Duration,
    wrapper: TimeWrapper,
) -> io::Result<MeasureOutcome> {
    if outcome.timed_out {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("bench-gate command timed out after {}s", timeout.as_secs()),
        ));
    }
    if outcome.pipe_open_error {
        return Ok(MeasureOutcome::PipeOpenError);
    }
    if outcome.code != 0 {
        let stderr = String::from_utf8_lossy(&outcome.stderr);
        let first_err = stderr.lines().next().unwrap_or("").trim();
        return Err(io::Error::other(format!(
            "bench-gate command failed (exit {}): {first_err}",
            outcome.code
        )));
    }
    let stderr = String::from_utf8_lossy(&outcome.stderr);
    let peak_rss_kib = match wrapper {
        TimeWrapper::MacosL => parse_macos_time_l_rss_kib(&stderr),
        TimeWrapper::LinuxV => parse_linux_time_v_rss_kib(&stderr),
        TimeWrapper::None => None,
    };
    Ok(MeasureOutcome::Sample {
        latency_ms,
        peak_rss_kib,
    })
}

fn measure_once(
    dir: &Path,
    cmd: &str,
    timeout: Duration,
    wrapper: TimeWrapper,
) -> io::Result<MeasureOutcome> {
    let mut command = match wrapper {
        TimeWrapper::MacosL => {
            let mut c = Command::new("/usr/bin/time");
            c.args(["-l", "/bin/sh", "-c", cmd]);
            c
        }
        TimeWrapper::LinuxV => {
            let mut c = Command::new("/usr/bin/time");
            c.args(["-v", "/bin/sh", "-c", cmd]);
            c
        }
        TimeWrapper::None => build_shell_command(cmd),
    };
    command
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    clean_with_credentials(&mut command, &[], &[]);
    process::process_group(&mut command);
    let started = Instant::now();
    let mut child = command.spawn()?;
    let outcome = process::collect_output_with_idle(&mut child, None, Some(timeout), None, None)?;
    let latency_ms = started.elapsed().as_secs_f64() * 1000.0;
    classify_collect_outcome(&outcome, latency_ms, timeout, wrapper)
}

fn git_safe(args: &[&str]) -> io::Result<std::process::Output> {
    let mut cmd = Command::new("git");
    crate::child_env::scrub_git_env(&mut cmd);
    cmd.args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
    ])
    .args(args)
    .output()
}

struct PreparedArms {
    mode_name: String,
    baseline_dir: PathBuf,
    baseline_cmd: String,
    candidate_dir: PathBuf,
    candidate_cmd: String,
    _guards: Vec<TempWorkDir>,
}

fn prepare_git_ref_arms(workdir: &Path, cmd: &str, base: &str) -> io::Result<PreparedArms> {
    validate_git_ref(base)?;
    let repo_root = find_git_root(workdir).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Git 저장소를 찾을 수 없습니다(--baseline-cmd/--candidate-cmd를 사용하세요)",
        )
    })?;
    let rev_spec = format!("{base}^{{commit}}");
    let root_str = repo_root.to_string_lossy().into_owned();
    let rev = git_safe(&[
        "-C",
        &root_str,
        "rev-parse",
        "--verify",
        "--end-of-options",
        &rev_spec,
    ])?;
    if !rev.status.success() {
        let err = String::from_utf8_lossy(&rev.stderr);
        let msg = err.lines().next().unwrap_or("invalid base ref");
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid --base ref {base}: {msg}"),
        ));
    }
    let commit_oid = String::from_utf8_lossy(&rev.stdout).trim().to_owned();
    let base_tmp = TempWorkDir::new("chain-home-bench-base")?;
    let base_dst = base_tmp.path().to_string_lossy().into_owned();
    let clone = git_safe(&[
        "clone",
        "--quiet",
        "--no-checkout",
        "--",
        &root_str,
        &base_dst,
    ])?;
    if !clone.status.success() {
        let err = String::from_utf8_lossy(&clone.stderr);
        return Err(io::Error::other(format!(
            "git clone for bench-gate failed: {}",
            err.trim()
        )));
    }
    let co = git_safe(&[
        "-C",
        &base_dst,
        "checkout",
        "--quiet",
        "--detach",
        "--end-of-options",
        &commit_oid,
    ])?;
    if !co.status.success() {
        let err = String::from_utf8_lossy(&co.stderr);
        return Err(io::Error::other(format!(
            "git checkout for bench-gate failed: {}",
            err.trim()
        )));
    }
    let cand_tmp = TempWorkDir::new("chain-home-bench-cand")?;
    copy_workspace_isolated(&repo_root, cand_tmp.path())?;
    let rel_sub = workdir.strip_prefix(&repo_root).ok();
    let resolve_sub = |root: &Path| {
        rel_sub
            .map(|r| root.join(r))
            .filter(|p| p.is_dir())
            .unwrap_or_else(|| root.to_path_buf())
    };
    let baseline_dir = resolve_sub(base_tmp.path());
    let candidate_dir = resolve_sub(cand_tmp.path());
    Ok(PreparedArms {
        mode_name: "git_ref".into(),
        baseline_dir,
        baseline_cmd: cmd.to_owned(),
        candidate_dir,
        candidate_cmd: cmd.to_owned(),
        _guards: vec![base_tmp, cand_tmp],
    })
}

fn validate_threshold(name: &str, value: f64) -> io::Result<()> {
    if !value.is_finite() || value < 0.0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid {name}: must be finite and >= 0"),
        ));
    }
    Ok(())
}

fn prepare_arms(opts: &BenchGateOptions<'_>) -> io::Result<PreparedArms> {
    let workdir = resolve_path(&opts.workdir.to_string_lossy(), None);
    if !workdir.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("workdir does not exist: {}", workdir.display()),
        ));
    }
    match opts.mode {
        BenchMode::Commands {
            baseline_cmd,
            candidate_cmd,
        } => {
            if baseline_cmd.trim().is_empty() || candidate_cmd.trim().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--baseline-cmd and --candidate-cmd cannot be empty",
                ));
            }
            Ok(PreparedArms {
                mode_name: "commands".into(),
                baseline_dir: workdir.clone(),
                baseline_cmd: baseline_cmd.to_owned(),
                candidate_dir: workdir,
                candidate_cmd: candidate_cmd.to_owned(),
                _guards: Vec::new(),
            })
        }
        BenchMode::GitRef { cmd, base } => {
            if cmd.trim().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--cmd cannot be empty",
                ));
            }
            prepare_git_ref_arms(&workdir, cmd, base)
        }
    }
}

pub(crate) fn run_samples<F>(
    mode: String,
    pairs: usize,
    warmup: usize,
    expect_rss: bool,
    mut measure: F,
) -> io::Result<MeasuredSamples>
where
    F: FnMut(Arm) -> io::Result<MeasureOutcome>,
{
    let mut probe_errors = 0usize;
    for _ in 0..warmup {
        if matches!(measure(Arm::Baseline)?, MeasureOutcome::PipeOpenError) {
            probe_errors += 1;
        }
        if matches!(measure(Arm::Candidate)?, MeasureOutcome::PipeOpenError) {
            probe_errors += 1;
        }
    }
    let schedule = build_abba_schedule(pairs);
    let mut base_lat = Vec::with_capacity(pairs * 2);
    let mut cand_lat = Vec::with_capacity(pairs * 2);
    let mut base_rss = Vec::with_capacity(pairs * 2);
    let mut cand_rss = Vec::with_capacity(pairs * 2);
    let mut rss_ok = expect_rss;
    for &arm in &schedule {
        match measure(arm)? {
            MeasureOutcome::PipeOpenError => {
                probe_errors += 1;
                rss_ok = false;
            }
            MeasureOutcome::Sample {
                latency_ms,
                peak_rss_kib,
            } => {
                let lat = round2(latency_ms);
                match arm {
                    Arm::Baseline => base_lat.push(lat),
                    Arm::Candidate => cand_lat.push(lat),
                }
                match peak_rss_kib {
                    Some(kib) => match arm {
                        Arm::Baseline => base_rss.push(round2(kib)),
                        Arm::Candidate => cand_rss.push(round2(kib)),
                    },
                    None => rss_ok = false,
                }
            }
        }
    }
    Ok(MeasuredSamples {
        mode,
        pairs,
        warmup,
        schedule,
        baseline_latency_ms: base_lat,
        candidate_latency_ms: cand_lat,
        rss_ok,
        baseline_rss_kib: base_rss,
        candidate_rss_kib: cand_rss,
        probe_errors,
    })
}

pub fn evaluate(opts: &BenchGateOptions<'_>) -> io::Result<BenchGateReport> {
    validate_threshold(
        "max-latency-regression-pct",
        opts.max_latency_regression_pct,
    )?;
    validate_threshold("max-rss-regression-pct", opts.max_rss_regression_pct)?;
    let arms = prepare_arms(opts)?;
    let pairs = opts.pairs.clamp(1, 10);
    let warmup = opts.warmup.clamp(0, 5);
    let timeout = Duration::from_secs(opts.timeout_sec.clamp(1, 600));
    let wrapper = detect_time_wrapper();
    let samples = run_samples(
        arms.mode_name,
        pairs,
        warmup,
        !matches!(wrapper, TimeWrapper::None),
        |arm| match arm {
            Arm::Baseline => measure_once(&arms.baseline_dir, &arms.baseline_cmd, timeout, wrapper),
            Arm::Candidate => {
                measure_once(&arms.candidate_dir, &arms.candidate_cmd, timeout, wrapper)
            }
        },
    )?;
    finalize_report(
        samples,
        opts.max_latency_regression_pct,
        opts.max_rss_regression_pct,
    )
}

pub(crate) struct MeasuredSamples {
    pub(crate) mode: String,
    pub(crate) pairs: usize,
    pub(crate) warmup: usize,
    pub(crate) schedule: Vec<Arm>,
    pub(crate) baseline_latency_ms: Vec<f64>,
    pub(crate) candidate_latency_ms: Vec<f64>,
    pub(crate) rss_ok: bool,
    pub(crate) baseline_rss_kib: Vec<f64>,
    pub(crate) candidate_rss_kib: Vec<f64>,
    pub(crate) probe_errors: usize,
}

fn relative_spread_pct(values: &[f64], med: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let trimmed = if sorted.len() >= 4 {
        &sorted[1..sorted.len() - 1]
    } else {
        &sorted[..]
    };
    let (Some(&min), Some(&max)) = (trimmed.first(), trimmed.last()) else {
        return 0.0;
    };
    (max - min) / med.max(0.001) * 100.0
}

struct VerdictInputs {
    probe_errors: usize,
    empty_samples: bool,
    latency_delta_pct: f64,
    max_latency_regression_pct: f64,
    latency_regressed: bool,
    rss_supported: bool,
    rss_delta_pct: Option<f64>,
    max_rss_regression_pct: f64,
    rss_regressed: bool,
    noise_band_pct: f64,
    noisy_overlap: bool,
}

fn classify_verdict(input: &VerdictInputs) -> (BenchVerdict, String) {
    if input.probe_errors > 0 {
        return (
            BenchVerdict::Inconclusive,
            format!("probe errors detected ({})", input.probe_errors),
        );
    }
    if input.empty_samples {
        return (
            BenchVerdict::Inconclusive,
            "insufficient latency samples".into(),
        );
    }
    if input.rss_regressed {
        let mut reasons = Vec::new();
        if input.latency_regressed && !input.noisy_overlap {
            reasons.push(format!(
                "latency {:+.2}% > +{:.1}%",
                input.latency_delta_pct, input.max_latency_regression_pct
            ));
        }
        if let Some(d) = input.rss_delta_pct {
            reasons.push(format!(
                "rss {d:+.2}% > +{:.1}%",
                input.max_rss_regression_pct
            ));
        }
        return (
            BenchVerdict::NotVerified,
            format!("REGRESSION: {}", reasons.join(", ")),
        );
    }
    if input.noisy_overlap {
        return (
            BenchVerdict::Inconclusive,
            format!(
                "latency spread ({:.2}%) exceeds threshold (+{:.1}%) with overlapping ranges and delta ({:+.2}%) within noise floor",
                input.noise_band_pct, input.max_latency_regression_pct, input.latency_delta_pct
            ),
        );
    }
    if input.latency_regressed {
        return (
            BenchVerdict::NotVerified,
            format!(
                "REGRESSION: latency {:+.2}% > +{:.1}%",
                input.latency_delta_pct, input.max_latency_regression_pct
            ),
        );
    }
    if input.rss_supported {
        (
            BenchVerdict::Verified,
            "latency and RSS within thresholds with zero probe errors".into(),
        )
    } else {
        (
            BenchVerdict::Verified,
            "latency within thresholds (RSS unsupported) with zero probe errors".into(),
        )
    }
}

fn ranges_overlap(a: &[f64], b: &[f64]) -> bool {
    let (Some(a_min), Some(a_max)) = (
        a.iter().copied().reduce(f64::min),
        a.iter().copied().reduce(f64::max),
    ) else {
        return false;
    };
    let (Some(b_min), Some(b_max)) = (
        b.iter().copied().reduce(f64::min),
        b.iter().copied().reduce(f64::max),
    ) else {
        return false;
    };
    a_min <= b_max && b_min <= a_max
}

pub(crate) fn finalize_report(
    samples: MeasuredSamples,
    max_latency_regression_pct: f64,
    max_rss_regression_pct: f64,
) -> io::Result<BenchGateReport> {
    let empty_samples =
        samples.baseline_latency_ms.is_empty() || samples.candidate_latency_ms.is_empty();
    let baseline_median_ms = median(&samples.baseline_latency_ms)
        .map(round2)
        .unwrap_or(0.0);
    let candidate_median_ms = median(&samples.candidate_latency_ms)
        .map(round2)
        .unwrap_or(0.0);
    let latency_delta_pct = if empty_samples {
        0.0
    } else {
        round2(delta_pct(baseline_median_ms, candidate_median_ms))
    };
    let latency_regressed = !empty_samples && latency_delta_pct > max_latency_regression_pct;
    let rss_supported = samples.rss_ok
        && !samples.baseline_rss_kib.is_empty()
        && !samples.candidate_rss_kib.is_empty();
    let (baseline_median_rss_kib, candidate_median_rss_kib, rss_delta_pct, rss_regressed) =
        if rss_supported {
            let b = round2(median(&samples.baseline_rss_kib).unwrap_or(0.0));
            let c = round2(median(&samples.candidate_rss_kib).unwrap_or(0.0));
            let d = round2(delta_pct(b, c));
            (Some(b), Some(c), Some(d), d > max_rss_regression_pct)
        } else {
            (None, None, None, false)
        };

    let base_spread_pct = relative_spread_pct(&samples.baseline_latency_ms, baseline_median_ms);
    let cand_spread_pct = relative_spread_pct(&samples.candidate_latency_ms, candidate_median_ms);
    let noise_band_pct = round2(base_spread_pct.max(cand_spread_pct));
    let noisy_overlap = !empty_samples
        && noise_band_pct > max_latency_regression_pct
        && latency_delta_pct.abs() <= noise_band_pct
        && ranges_overlap(&samples.baseline_latency_ms, &samples.candidate_latency_ms);

    let (verdict, verdict_reason) = classify_verdict(&VerdictInputs {
        probe_errors: samples.probe_errors,
        empty_samples,
        latency_delta_pct,
        max_latency_regression_pct,
        latency_regressed,
        rss_supported,
        rss_delta_pct,
        max_rss_regression_pct,
        rss_regressed,
        noise_band_pct,
        noisy_overlap,
    });
    let passed = verdict == BenchVerdict::Verified;
    Ok(BenchGateReport {
        report_only: true,
        mode: samples.mode,
        pairs: samples.pairs,
        warmup: samples.warmup,
        schedule: samples.schedule,
        baseline_latency_ms: samples.baseline_latency_ms,
        candidate_latency_ms: samples.candidate_latency_ms,
        baseline_median_ms,
        candidate_median_ms,
        latency_delta_pct,
        max_latency_regression_pct,
        latency_regressed,
        rss_supported,
        baseline_rss_kib: if rss_supported {
            samples.baseline_rss_kib
        } else {
            Vec::new()
        },
        candidate_rss_kib: if rss_supported {
            samples.candidate_rss_kib
        } else {
            Vec::new()
        },
        baseline_median_rss_kib,
        candidate_median_rss_kib,
        rss_delta_pct,
        max_rss_regression_pct,
        rss_regressed,
        verdict,
        probe_errors: samples.probe_errors,
        verdict_reason,
        passed,
    })
}

pub fn format_human_report(report: &BenchGateReport) -> String {
    let verdict = match report.verdict {
        BenchVerdict::Verified => "VERIFIED",
        BenchVerdict::NotVerified => "NOT_VERIFIED",
        BenchVerdict::Inconclusive => "INCONCLUSIVE",
    };
    let mut out = format!(
        "[BENCH-GATE] {verdict} (모드: {}, ABBA {}쌍 = 각 {}회, 워밍업 {}쌍, probe_errors: {})\n",
        report.mode,
        report.pairs,
        report.pairs * 2,
        report.warmup,
        report.probe_errors
    );
    if !report.verdict_reason.is_empty() {
        out.push_str(&format!("  판정 근거: {}\n", report.verdict_reason));
    }
    out.push_str(&format!(
        "  지연 중앙값: 기준 {:.2}ms -> 후보 {:.2}ms ({:+.2}%, 허용 +{:.1}%){}\n",
        report.baseline_median_ms,
        report.candidate_median_ms,
        report.latency_delta_pct,
        report.max_latency_regression_pct,
        if report.latency_regressed {
            " [회귀]"
        } else {
            ""
        }
    ));
    if let (Some(b), Some(c), Some(d)) = (
        report.baseline_median_rss_kib,
        report.candidate_median_rss_kib,
        report.rss_delta_pct,
    ) {
        out.push_str(&format!(
            "  최대 메모리(RSS) 중앙값: 기준 {:.1}KiB -> 후보 {:.1}KiB ({:+.2}%, 허용 +{:.1}%){}\n",
            b,
            c,
            d,
            report.max_rss_regression_pct,
            if report.rss_regressed {
                " [회귀]"
            } else {
                ""
            }
        ));
    } else {
        out.push_str("  최대 메모리(RSS): 이 환경에서 미지원 (지연 시간만 판정)\n");
    }
    out
}

pub fn run(args: BenchGateArgs) -> io::Result<i32> {
    let mode = match (
        &args.baseline_cmd,
        &args.candidate_cmd,
        &args.cmd,
        &args.base,
    ) {
        (Some(b), Some(c), None, None) => BenchMode::Commands {
            baseline_cmd: b,
            candidate_cmd: c,
        },
        (None, None, Some(cmd), Some(base)) => BenchMode::GitRef { cmd, base },
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--baseline-cmd/--candidate-cmd 또는 --cmd/--base 쌍을 지정하세요",
            ));
        }
    };
    let opts = BenchGateOptions {
        workdir: &args.workdir,
        mode,
        pairs: args.pairs,
        warmup: args.warmup,
        timeout_sec: args.timeout_sec,
        max_latency_regression_pct: args.max_latency_regression_pct,
        max_rss_regression_pct: args.max_rss_regression_pct,
    };
    let report_only = !args.fail_on_regression;
    let mut report = evaluate(&opts)?;
    report.report_only = report_only;
    if args.json {
        print_json(&report)?;
    } else {
        write_stdout(&format_human_report(&report))?;
    }
    if args.fail_on_regression && !report.passed {
        Ok(1)
    } else {
        Ok(0)
    }
}
