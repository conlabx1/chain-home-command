use super::{
    build_abba_schedule, delta_pct, evaluate, format_human_report, median,
    parse_linux_time_v_rss_kib, parse_macos_time_l_rss_kib, run, Arm, BenchGateArgs,
    BenchGateOptions, BenchMode,
};
use crate::test_support::TempDir;
use std::fs;

fn slow_cmd() -> &'static str {
    #[cfg(unix)]
    {
        "sleep 0.08"
    }
    #[cfg(windows)]
    {
        "ping -n 2 127.0.0.1 >NUL"
    }
}

#[test]
fn abba_schedule_matches_exact_interleaved_order() {
    assert_eq!(
        build_abba_schedule(1),
        vec![Arm::Baseline, Arm::Candidate, Arm::Candidate, Arm::Baseline]
    );
    assert_eq!(
        build_abba_schedule(2),
        vec![
            Arm::Baseline,
            Arm::Candidate,
            Arm::Candidate,
            Arm::Baseline,
            Arm::Baseline,
            Arm::Candidate,
            Arm::Candidate,
            Arm::Baseline,
        ]
    );
}

#[test]
fn median_handles_odd_even_single_and_empty() {
    assert_eq!(median(&[]), None);
    assert_eq!(median(&[4.25]), Some(4.25));
    assert_eq!(median(&[10.0, 2.0, 6.0]), Some(6.0));
    assert_eq!(median(&[10.0, 2.0, 8.0, 4.0]), Some(6.0));
    assert!((delta_pct(100.0, 125.0) - 25.0).abs() < 1e-9);
    assert!((delta_pct(0.0, 1.0) - 100_000.0).abs() < 1e-6);
}

#[test]
fn parses_macos_time_l_and_linux_time_v_peak_rss() {
    let macos_stderr = "\
        0.01 real         0.00 user         0.00 sys
             1048576  maximum resident set size
                   0  average shared memory size
             1200000  peak memory footprint
";
    assert_eq!(parse_macos_time_l_rss_kib(macos_stderr), Some(1024.0));
    assert_eq!(parse_macos_time_l_rss_kib("no stats here\n"), None);

    let linux_stderr = "\
\tCommand being timed: \"/bin/sh -c exit 0\"
\tUser time (seconds): 0.00
\tMaximum resident set size (kbytes): 4096
\tAverage resident set size (kbytes): 0
";
    assert_eq!(parse_linux_time_v_rss_kib(linux_stderr), Some(4096.0));
    assert_eq!(parse_linux_time_v_rss_kib("no stats here\n"), None);
}

#[test]
fn rejects_base_flag_injection_and_invalid_thresholds() {
    let tmp = TempDir::new();
    let bad_base = BenchGateOptions {
        workdir: &tmp.0,
        mode: BenchMode::GitRef {
            cmd: "exit 0",
            base: "--flag",
        },
        pairs: 1,
        warmup: 0,
        timeout_sec: 10,
        max_latency_regression_pct: 15.0,
        max_rss_regression_pct: 20.0,
    };
    let err = evaluate(&bad_base).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    for bad_val in [-1.0, f64::NAN, f64::INFINITY] {
        let bad_lat = BenchGateOptions {
            workdir: &tmp.0,
            mode: BenchMode::Commands {
                baseline_cmd: "exit 0",
                candidate_cmd: "exit 0",
            },
            pairs: 1,
            warmup: 0,
            timeout_sec: 10,
            max_latency_regression_pct: bad_val,
            max_rss_regression_pct: 20.0,
        };
        assert_eq!(
            evaluate(&bad_lat).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
}

#[test]
fn command_failure_fails_closed() {
    let tmp = TempDir::new();
    let opts = BenchGateOptions {
        workdir: &tmp.0,
        mode: BenchMode::Commands {
            baseline_cmd: "exit 0",
            candidate_cmd: "exit 1",
        },
        pairs: 1,
        warmup: 0,
        timeout_sec: 10,
        max_latency_regression_pct: 15.0,
        max_rss_regression_pct: 20.0,
    };
    assert!(evaluate(&opts).is_err());

    let warmup_fail = BenchGateOptions {
        workdir: &tmp.0,
        mode: BenchMode::Commands {
            baseline_cmd: "exit 1",
            candidate_cmd: "exit 0",
        },
        pairs: 1,
        warmup: 1,
        timeout_sec: 10,
        max_latency_regression_pct: 15.0,
        max_rss_regression_pct: 20.0,
    };
    assert!(evaluate(&warmup_fail).is_err());
}

#[test]
fn detects_latency_regression_and_enforces_exit_code() {
    let tmp = TempDir::new();
    let opts = BenchGateOptions {
        workdir: &tmp.0,
        mode: BenchMode::Commands {
            baseline_cmd: "exit 0",
            candidate_cmd: slow_cmd(),
        },
        pairs: 1,
        warmup: 0,
        timeout_sec: 15,
        max_latency_regression_pct: 15.0,
        max_rss_regression_pct: 500.0,
    };
    let report = evaluate(&opts).unwrap();
    assert!(report.report_only);
    assert_eq!(report.schedule.len(), 4);
    assert_eq!(report.baseline_latency_ms.len(), 2);
    assert_eq!(report.candidate_latency_ms.len(), 2);
    assert!(report.latency_regressed);
    assert!(!report.passed);
    assert!(format_human_report(&report).contains("REGRESSION"));

    let fail_args = BenchGateArgs {
        workdir: tmp.0.clone(),
        baseline_cmd: Some("exit 0".into()),
        candidate_cmd: Some(slow_cmd().into()),
        cmd: None,
        base: None,
        pairs: 1,
        warmup: 0,
        timeout_sec: 15,
        max_latency_regression_pct: 15.0,
        max_rss_regression_pct: 500.0,
        fail_on_regression: true,
        json: true,
    };
    assert_eq!(run(fail_args).unwrap(), 1);
}

#[test]
fn git_ref_mode_isolates_baseline_and_candidate_without_mutating_repo() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    tmp.git(&["config", "user.email", "test@example.com"]);
    tmp.git(&["config", "user.name", "Test"]);
    let marker = tmp.0.join("data.txt");
    fs::write(&marker, "baseline-v1\n").unwrap();
    tmp.git(&["add", "data.txt"]);
    tmp.git(&["commit", "-q", "-m", "init"]);

    let dirty = "candidate-v2\n";
    fs::write(&marker, dirty).unwrap();

    let opts = BenchGateOptions {
        workdir: &tmp.0,
        mode: BenchMode::GitRef {
            cmd: "exit 0",
            base: "HEAD",
        },
        pairs: 1,
        warmup: 0,
        timeout_sec: 15,
        max_latency_regression_pct: 1000.0,
        max_rss_regression_pct: 1000.0,
    };
    let report = evaluate(&opts).unwrap();
    assert_eq!(report.mode, "git_ref");
    assert_eq!(report.schedule.len(), 4);
    assert!(report.passed);
    assert_eq!(fs::read_to_string(&marker).unwrap(), dirty);
}
