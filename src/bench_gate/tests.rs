use super::{
    build_abba_schedule, classify_collect_outcome, delta_pct, evaluate, finalize_report,
    format_human_report, median, parse_linux_time_v_rss_kib, parse_macos_time_l_rss_kib, run,
    run_samples, Arm, BenchGateArgs, BenchGateOptions, BenchMode, BenchVerdict, MeasureOutcome,
    MeasuredSamples, TimeWrapper,
};
use crate::{runner::process::CollectOutcome, test_support::TempDir};
use std::{fs, time::Duration};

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
    assert_eq!(report.verdict, BenchVerdict::NotVerified);
    assert_eq!(report.probe_errors, 0);
    assert!(!report.passed);
    let human = format_human_report(&report);
    assert!(human.contains("[BENCH-GATE] NOT_VERIFIED"));
    assert!(human.contains("REGRESSION"));
    assert!(human.contains("probe_errors: 0"));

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
    assert_eq!(report.verdict, BenchVerdict::Verified);
    assert_eq!(report.probe_errors, 0);
    assert_eq!(fs::read_to_string(&marker).unwrap(), dirty);
}

#[test]
fn verdicts_classify_verified_not_verified_and_inconclusive() {
    let base_samples =
        |base_lat: Vec<f64>, cand_lat: Vec<f64>, probe_errors: usize| MeasuredSamples {
            mode: "commands".into(),
            pairs: 2,
            warmup: 1,
            schedule: build_abba_schedule(2),
            baseline_latency_ms: base_lat,
            candidate_latency_ms: cand_lat,
            rss_ok: false,
            baseline_rss_kib: Vec::new(),
            candidate_rss_kib: Vec::new(),
            probe_errors,
        };

    let verified = finalize_report(
        base_samples(
            vec![100.0, 102.0, 101.0, 103.0],
            vec![101.0, 102.0, 100.0, 103.0],
            0,
        ),
        15.0,
        20.0,
    )
    .unwrap();
    assert_eq!(verified.verdict, BenchVerdict::Verified);
    assert!(verified.passed);
    assert_eq!(verified.probe_errors, 0);
    assert!(format_human_report(&verified).contains("[BENCH-GATE] VERIFIED"));
    let v_json = serde_json::to_value(&verified).unwrap();
    assert_eq!(v_json["verdict"], "verified");
    assert_eq!(v_json["probeErrors"], 0);

    let not_verified = finalize_report(
        base_samples(
            vec![100.0, 102.0, 101.0, 103.0],
            vec![140.0, 145.0, 142.0, 144.0],
            0,
        ),
        15.0,
        20.0,
    )
    .unwrap();
    assert_eq!(not_verified.verdict, BenchVerdict::NotVerified);
    assert!(!not_verified.passed);
    assert!(not_verified.latency_regressed);
    assert!(format_human_report(&not_verified).contains("[BENCH-GATE] NOT_VERIFIED"));
    assert_eq!(
        serde_json::to_value(&not_verified).unwrap()["verdict"],
        "not_verified"
    );

    let noisy = finalize_report(
        base_samples(
            vec![50.0, 150.0, 90.0, 110.0],
            vec![60.0, 180.0, 110.0, 130.0],
            0,
        ),
        15.0,
        20.0,
    )
    .unwrap();
    assert_eq!(noisy.verdict, BenchVerdict::Inconclusive);
    assert!(!noisy.passed);
    assert_eq!(noisy.probe_errors, 0);
    let noisy_human = format_human_report(&noisy);
    assert!(noisy_human.contains("[BENCH-GATE] INCONCLUSIVE"));
    assert!(noisy_human.contains("probe_errors: 0"));
    assert_eq!(
        serde_json::to_value(&noisy).unwrap()["verdict"],
        "inconclusive"
    );

    let probe_err = finalize_report(
        base_samples(vec![100.0, 101.0], vec![100.0, 101.0], 2),
        15.0,
        20.0,
    )
    .unwrap();
    assert_eq!(probe_err.verdict, BenchVerdict::Inconclusive);
    assert!(!probe_err.passed);
    assert_eq!(probe_err.probe_errors, 2);
    assert!(format_human_report(&probe_err).contains("probe_errors: 2"));

    let empty = finalize_report(base_samples(vec![], vec![100.0], 0), 15.0, 20.0).unwrap();
    assert_eq!(empty.verdict, BenchVerdict::Inconclusive);
    assert!(!empty.passed);
}

#[test]
fn trimmed_spread_rss_precedence_unsupported_reason_and_probe_errors() {
    // Single baseline outlier must NOT mask a deterministic latency regression.
    let trimmed = finalize_report(
        MeasuredSamples {
            mode: "commands".into(),
            pairs: 2,
            warmup: 0,
            schedule: build_abba_schedule(2),
            baseline_latency_ms: vec![100.0, 100.0, 100.0, 200.0],
            candidate_latency_ms: vec![180.0, 180.0, 180.0, 180.0],
            rss_ok: false,
            baseline_rss_kib: Vec::new(),
            candidate_rss_kib: Vec::new(),
            probe_errors: 0,
        },
        15.0,
        20.0,
    )
    .unwrap();
    assert_eq!(trimmed.verdict, BenchVerdict::NotVerified);
    assert!(trimmed.latency_regressed);

    // Even with noisy overlapping latency AND single outlier, rss_regressed MUST yield NotVerified.
    for (base_lat, cand_lat) in [
        (
            vec![100.0, 100.0, 100.0, 200.0],
            vec![180.0, 180.0, 180.0, 180.0],
        ),
        (
            vec![50.0, 150.0, 90.0, 110.0],
            vec![60.0, 180.0, 110.0, 130.0],
        ),
    ] {
        let rss_fail = finalize_report(
            MeasuredSamples {
                mode: "commands".into(),
                pairs: 2,
                warmup: 0,
                schedule: build_abba_schedule(2),
                baseline_latency_ms: base_lat,
                candidate_latency_ms: cand_lat,
                rss_ok: true,
                baseline_rss_kib: vec![1024.0, 1024.0, 1024.0, 1024.0],
                candidate_rss_kib: vec![6144.0, 6144.0, 6144.0, 6144.0],
                probe_errors: 0,
            },
            15.0,
            20.0,
        )
        .unwrap();
        assert_eq!(rss_fail.verdict, BenchVerdict::NotVerified);
        assert!(rss_fail.rss_regressed);
        assert!(rss_fail.verdict_reason.contains("rss"));
    }

    // rss_supported == false must state RSS unsupported in verdict_reason.
    let no_rss = finalize_report(
        MeasuredSamples {
            mode: "commands".into(),
            pairs: 2,
            warmup: 0,
            schedule: build_abba_schedule(2),
            baseline_latency_ms: vec![100.0, 101.0, 100.0, 101.0],
            candidate_latency_ms: vec![100.0, 101.0, 100.0, 101.0],
            rss_ok: false,
            baseline_rss_kib: Vec::new(),
            candidate_rss_kib: Vec::new(),
            probe_errors: 0,
        },
        15.0,
        20.0,
    )
    .unwrap();
    assert_eq!(no_rss.verdict, BenchVerdict::Verified);
    assert!(!no_rss.rss_supported);
    assert!(no_rss
        .verdict_reason
        .contains("latency within thresholds (RSS unsupported)"));
    assert!(!no_rss.verdict_reason.contains("RSS within thresholds"));

    // Structured probe errors: pipe_open_error (even with code=2) maps to PipeOpenError -> Inconclusive.
    let pipe_outcome = CollectOutcome {
        code: 2,
        pipe_open_error: true,
        stderr: b"worker pipes remained open\n".to_vec(),
        ..Default::default()
    };
    assert_eq!(
        classify_collect_outcome(
            &pipe_outcome,
            12.0,
            Duration::from_secs(10),
            TimeWrapper::None
        )
        .unwrap(),
        MeasureOutcome::PipeOpenError
    );
    let cmd_fail = CollectOutcome {
        code: 1,
        pipe_open_error: false,
        stderr: b"boom\n".to_vec(),
        ..Default::default()
    };
    assert!(
        classify_collect_outcome(&cmd_fail, 12.0, Duration::from_secs(10), TimeWrapper::None)
            .is_err()
    );

    let mut idx = 0usize;
    let sampled = run_samples("commands".into(), 1, 0, false, |_| {
        idx += 1;
        if idx == 2 {
            Ok(MeasureOutcome::PipeOpenError)
        } else {
            Ok(MeasureOutcome::Sample {
                latency_ms: 100.0,
                peak_rss_kib: None,
            })
        }
    })
    .unwrap();
    assert_eq!(sampled.probe_errors, 1);
    let rep = finalize_report(sampled, 15.0, 20.0).unwrap();
    assert_eq!(rep.verdict, BenchVerdict::Inconclusive);
    assert_eq!(rep.probe_errors, 1);
    assert!(!rep.passed);
}
