use super::{
    evaluate, evaluate_calibrated, exit_code_for_report, format_human_report,
    mutators::{apply_line_mutation, generate_mutants_for_file},
    runner::is_compile_or_syntax_error,
    FaultInjectCalibration, FaultInjectOptions, MutantStatus,
};
use crate::{runner::gate::detect_zero_work_output, test_support::TempDir};
use std::fs;

fn strong_check_cmd(needle: &str, file: &str) -> String {
    #[cfg(unix)]
    {
        format!("grep -Fq '{needle}' {file}")
    }
    #[cfg(windows)]
    {
        format!("findstr /L /C:\"{needle}\" {file} >NUL")
    }
}

#[test]
fn all_five_operators_generate_valid_mutations_and_skip_noise() {
    let rust_src = r##"// a == b && true
let msg = "x == y && true || false";
let raw = r#"a < b && c > d"#;
let v: Vec<usize> = items.iter().collect::<Vec<usize>>();
fn clamp<T: Ord>(a: T, b: T) -> Result<T, String> {
    let shifted = (1 << 2) >> 1;
    let eq = a == b;
    let bound = count <= limit && count < max_val && count > 0 && count >= min_val;
    let flag = ready || active;
    let ok = true;
    if !ok { return Err("bad".into()); }
    match shifted { 1 => Ok(a), _ => Ok(b) }
}
#[cfg(test)]
mod tests {
    fn hidden() {
        let ignored = 1 == 2 && true;
        if !ignored {}
    }
}
"##;
    let mutants = generate_mutants_for_file("src/lib.rs", rust_src, None);
    let ops: Vec<&str> = mutants.iter().map(|m| m.operator).collect();
    assert!(ops.contains(&"eq_flip"), "missing eq_flip: {mutants:?}");
    assert!(
        ops.contains(&"cmp_boundary"),
        "missing cmp_boundary: {mutants:?}"
    );
    assert!(
        ops.contains(&"logic_flip"),
        "missing logic_flip: {mutants:?}"
    );
    assert!(ops.contains(&"bool_flip"), "missing bool_flip: {mutants:?}");
    assert!(
        ops.contains(&"guard_invert"),
        "missing guard_invert: {mutants:?}"
    );
    // Comment line 1, string lines 2-3, generic lines 4-5, shift line 6, match arrow line 12,
    // and #[cfg(test)] lines 14..=20 must NOT produce spurious mutants.
    for m in &mutants {
        assert!(
            (7..=11).contains(&m.line),
            "unexpected mutant on line {}: {:?}",
            m.line,
            m
        );
    }

    let js_src = "if (a === b) { const x: Array<Record<string, number>> = []; return false; }\n";
    let js_muts = generate_mutants_for_file("src/app.ts", js_src, None);
    assert!(js_muts
        .iter()
        .any(|m| m.operator == "eq_flip" && m.mutated.contains("!==")));
    assert!(js_muts
        .iter()
        .any(|m| m.operator == "bool_flip" && m.mutated.contains("true")));
    assert!(
        !js_muts.iter().any(|m| m.operator == "cmp_boundary"),
        "TS generics must not mutate: {js_muts:?}"
    );

    let py_src = "# comment a and b\nif ready and valid:\n    return True\n";
    let py_muts = generate_mutants_for_file("app.py", py_src, None);
    assert!(py_muts
        .iter()
        .any(|m| m.operator == "logic_flip" && m.mutated.contains("ready or valid")));
    assert!(py_muts
        .iter()
        .any(|m| m.operator == "bool_flip" && m.mutated.contains("return False")));
    assert!(py_muts.iter().all(|m| m.line != 1));
}

#[test]
fn mutates_utf8_lines_with_korean_and_emoji_without_panicking() {
    let src = "let msg = \"한글🚀\"; if !ok && count <= 3 { /* 확인 */ return true; }\n";
    let mutants = generate_mutants_for_file("src/demo.rs", src, None);
    assert!(mutants.iter().any(|m| m.operator == "guard_invert"));
    assert!(mutants.iter().any(|m| m.operator == "logic_flip"));
    assert!(mutants.iter().any(|m| m.operator == "cmp_boundary"));
    assert!(mutants.iter().any(|m| m.operator == "bool_flip"));
    for m in &mutants {
        let updated = apply_line_mutation(src, m.line, &m.mutated_line);
        assert!(updated.is_some());
        assert!(updated.unwrap().contains("한글🚀"));
    }
}

#[test]
fn apply_line_mutation_preserves_line_endings() {
    let lf = "a\nb == c\nd\n";
    assert_eq!(
        apply_line_mutation(lf, 2, "b != c").as_deref(),
        Some("a\nb != c\nd\n")
    );
    let crlf = "a\r\nb == c\r\nd\r\n";
    assert_eq!(
        apply_line_mutation(crlf, 2, "b != c").as_deref(),
        Some("a\r\nb != c\r\nd\r\n")
    );
}

#[test]
fn zero_work_detector_catches_empty_runs_without_false_positive_on_doctests() {
    assert!(detect_zero_work_output(
        "cargo test",
        "running 0 tests\n\ntest result: ok. 0 passed; 0 failed;"
    )
    .is_some());
    assert!(detect_zero_work_output("pytest", "collected 0 items\nno tests ran").is_some());
    assert!(
        detect_zero_work_output("python3 -m unittest", "Ran 0 tests in 0.000s\n\nOK").is_some()
    );
    // Multi-binary cargo test: unit tests passed, doctests had 0 tests -> NOT zero-work.
    let multi = "running 12 tests\ntest result: ok. 12 passed; 0 failed;\n\n   Doc-tests foo\nrunning 0 tests\ntest result: ok. 0 passed; 0 failed;\n";
    assert!(detect_zero_work_output("cargo test", multi).is_none());
}

#[test]
fn weak_test_survives_and_live_workspace_remains_untouched() {
    let tmp = TempDir::new();
    let original = "function check(x) {\n    return x == 1;\n}\n";
    let file_path = tmp.0.join("app.js");
    fs::write(&file_path, original).unwrap();
    let files = vec!["app.js".to_owned()];
    let opts = FaultInjectOptions {
        cmd: "exit 0",
        base: None,
        cached: false,
        files: &files,
        max_mutants: 12,
        timeout_sec: 15,
    };
    let report = evaluate(&tmp.0, &opts).unwrap();
    assert!(!report.report_only);
    assert!(report.isolated);
    assert!(report.baseline_passed);
    assert_eq!(report.mutants_tested, 1);
    assert_eq!(report.survived, 1);
    assert_eq!(report.killed, 0);
    assert_eq!(report.results[0].status, MutantStatus::Survived);
    assert_eq!(exit_code_for_report(&report, true, false), 1);
    assert_eq!(exit_code_for_report(&report, false, false), 0);
    assert_eq!(fs::read_to_string(&file_path).unwrap(), original);
    assert!(format_human_report(&report).contains("생존 1"));
}

#[test]
fn strong_test_kills_mutant_and_returns_zero() {
    let tmp = TempDir::new();
    let original = "function check(x) {\n    if (x == 1) { return 42; }\n}\n";
    let file_path = tmp.0.join("app.js");
    fs::write(&file_path, original).unwrap();
    let files = vec!["app.js".to_owned()];
    let cmd = strong_check_cmd("x == 1", "app.js");
    let opts = FaultInjectOptions {
        cmd: &cmd,
        base: None,
        cached: false,
        files: &files,
        max_mutants: 12,
        timeout_sec: 15,
    };
    let report = evaluate(&tmp.0, &opts).unwrap();
    assert!(report.baseline_passed);
    assert_eq!(report.mutants_tested, 1);
    assert_eq!(report.killed, 1);
    assert_eq!(report.survived, 0);
    assert_eq!(report.mutation_score_pct, 100.0);
    assert_eq!(report.results[0].status, MutantStatus::Killed);
    assert_eq!(exit_code_for_report(&report, true, false), 0);
    assert_eq!(fs::read_to_string(&file_path).unwrap(), original);
}

#[test]
fn baseline_failure_and_zero_mutants_fail_closed_with_exit_2() {
    let tmp = TempDir::new();
    fs::write(tmp.0.join("app.js"), "const ok = true;\n").unwrap();
    let files = vec!["app.js".to_owned()];
    let opts = FaultInjectOptions {
        cmd: "exit 1",
        base: None,
        cached: false,
        files: &files,
        max_mutants: 12,
        timeout_sec: 15,
    };
    let report = evaluate(&tmp.0, &opts).unwrap();
    assert!(!report.baseline_passed);
    assert_eq!(report.mutants_tested, 0);
    assert_eq!(exit_code_for_report(&report, false, true), 2);
    assert!(format_human_report(&report).contains("FAIL-CLOSED"));

    fs::write(tmp.0.join("plain.js"), "const x = 1 + 2;\n").unwrap();
    let plain = vec!["plain.js".to_owned()];
    let zero_opts = FaultInjectOptions {
        cmd: "exit 0",
        base: None,
        cached: false,
        files: &plain,
        max_mutants: 12,
        timeout_sec: 15,
    };
    let zero_report = evaluate(&tmp.0, &zero_opts).unwrap();
    assert!(zero_report.baseline_passed);
    assert_eq!(zero_report.mutants_tested, 0);
    assert_eq!(exit_code_for_report(&zero_report, false, false), 2);
    assert_eq!(exit_code_for_report(&zero_report, false, true), 0);
}

#[test]
fn rejects_base_flag_injection_and_unsafe_file_paths() {
    let tmp = TempDir::new();
    fs::write(tmp.0.join("a.js"), "const a = true;\n").unwrap();

    let bad_base = FaultInjectOptions {
        cmd: "exit 0",
        base: Some("--output=/tmp/pwn"),
        cached: false,
        files: &[],
        max_mutants: 12,
        timeout_sec: 15,
    };
    let err = evaluate(&tmp.0, &bad_base).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    for bad in ["../escape.js", "-flag.js", ""] {
        let files = vec![bad.to_owned()];
        let opts = FaultInjectOptions {
            cmd: "exit 0",
            base: None,
            cached: false,
            files: &files,
            max_mutants: 12,
            timeout_sec: 15,
        };
        let err = evaluate(&tmp.0, &opts).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "path={bad}");
    }
}

#[cfg(unix)]
#[test]
fn rejects_symlink_file_override() {
    let tmp = TempDir::new();
    let real = tmp.0.join("real.js");
    fs::write(&real, "const a = true;\n").unwrap();
    std::os::unix::fs::symlink(&real, tmp.0.join("link.js")).unwrap();
    let files = vec!["link.js".to_owned()];
    let opts = FaultInjectOptions {
        cmd: "exit 0",
        base: None,
        cached: false,
        files: &files,
        max_mutants: 12,
        timeout_sec: 15,
    };
    let err = evaluate(&tmp.0, &opts).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn cached_mode_tests_staged_blob_without_touching_working_tree() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    tmp.git(&["config", "user.email", "test@example.com"]);
    tmp.git(&["config", "user.name", "Test"]);
    let app = tmp.0.join("app.js");
    fs::write(&app, "const v = 1;\n").unwrap();
    tmp.git(&["add", "app.js"]);
    tmp.git(&["commit", "-q", "-m", "init"]);

    let staged_content = "const v = a == 1;\n";
    fs::write(&app, staged_content).unwrap();
    tmp.git(&["add", "app.js"]);
    // Modify working tree AFTER staging to prove --cached reads the staged blob.
    let working_content = "const v = 999;\n";
    fs::write(&app, working_content).unwrap();

    let cmd = strong_check_cmd("a == 1", "app.js");
    let opts = FaultInjectOptions {
        cmd: &cmd,
        base: None,
        cached: true,
        files: &[],
        max_mutants: 12,
        timeout_sec: 15,
    };
    let report = evaluate(&tmp.0, &opts).unwrap();
    assert!(report.baseline_passed);
    assert_eq!(report.mutants_tested, 1);
    assert_eq!(report.killed, 1);
    assert_eq!(fs::read_to_string(&app).unwrap(), working_content);
}

#[cfg(unix)]
#[test]
fn mutant_isolation_blocks_symlink_canary_overwrite_and_poison_leakage() {
    let tmp = TempDir::new();
    let canary_dir = TempDir::new();
    let canary = canary_dir.0.join("canary.txt");
    fs::write(&canary, "UNTOUCHED-CANARY").unwrap();

    let app = tmp.0.join("app.js");
    let original = "function f(a, b) {\n    if (a == 1) { return true; }\n    if (b == 2) { return false; }\n}\n";
    fs::write(&app, original).unwrap();

    // Malicious test command replaces target with symlink to external canary and leaves a poison file;
    // fails with exit 99 if poison file leaked from baseline or a previous mutant.
    let cmd = format!(
        "if [ -e poison.txt ]; then exit 99; fi; printf bad > poison.txt; rm -f app.js && ln -s '{}' app.js; exit 0",
        canary.display()
    );
    let files = vec!["app.js".to_owned()];
    let opts = FaultInjectOptions {
        cmd: &cmd,
        base: None,
        cached: false,
        files: &files,
        max_mutants: 12,
        timeout_sec: 15,
    };
    let report = evaluate(&tmp.0, &opts).unwrap();
    assert!(report.baseline_passed);
    assert!(report.mutants_tested >= 2);
    assert_eq!(report.killed, 0);
    assert_eq!(report.survived, report.mutants_tested);
    assert_eq!(fs::read_to_string(&canary).unwrap(), "UNTOUCHED-CANARY");
    assert_eq!(fs::read_to_string(&app).unwrap(), original);
    assert!(!tmp.0.join("poison.txt").exists());
}

#[cfg(unix)]
#[test]
fn isolated_probe_runner_isolates_home_xdg_and_cargo_home_across_mutants() {
    use super::runner::{
        build_isolated_probe_command, prepare_probe_dirs, run_isolated_probe_command,
    };
    use std::{
        collections::BTreeMap,
        ffi::{OsStr, OsString},
        time::Duration,
    };

    let tmp = TempDir::new();
    let probe_tmp = tmp.0.join("probe-env");
    prepare_probe_dirs(&probe_tmp).unwrap();
    for sub in [
        "home",
        "xdg-config",
        "xdg-cache",
        "xdg-data",
        "xdg-state",
        "cargo-home",
    ] {
        assert!(probe_tmp.join(sub).is_dir(), "missing {sub}");
    }

    let built = build_isolated_probe_command(&tmp.0, &probe_tmp, "echo ok");
    let envs: BTreeMap<OsString, Option<OsString>> = built
        .get_envs()
        .map(|(k, v)| (k.to_os_string(), v.map(OsStr::to_os_string)))
        .collect();
    assert_eq!(
        envs.get(OsStr::new("HOME")),
        Some(&Some(probe_tmp.join("home").into_os_string()))
    );
    assert_eq!(
        envs.get(OsStr::new("XDG_CACHE_HOME")),
        Some(&Some(probe_tmp.join("xdg-cache").into_os_string()))
    );
    assert_eq!(
        envs.get(OsStr::new("CARGO_HOME")),
        Some(&Some(probe_tmp.join("cargo-home").into_os_string()))
    );

    let run = run_isolated_probe_command(
        &tmp.0,
        &probe_tmp,
        "printf '%s|%s|%s' \"$HOME\" \"$XDG_CACHE_HOME\" \"$CARGO_HOME\"",
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(run.exit_code, 0);
    assert_eq!(
        run.combined_output,
        format!(
            "{}|{}|{}",
            probe_tmp.join("home").display(),
            probe_tmp.join("xdg-cache").display(),
            probe_tmp.join("cargo-home").display()
        )
    );

    // End-to-end mutant runs must NOT leak HOME / XDG_CACHE_HOME / CARGO_HOME state across baseline & mutants.
    let ws = TempDir::new();
    let app = ws.0.join("app.js");
    fs::write(
        &app,
        "function f(a, b) {\n    if (a == 1) { return true; }\n    if (b == 2) { return false; }\n}\n",
    )
    .unwrap();
    let cmd = "if [ -e \"$HOME/leak\" ] || [ -e \"$XDG_CACHE_HOME/leak\" ] || [ -e \"$CARGO_HOME/leak\" ]; then exit 99; fi; printf x > \"$HOME/leak\"; printf x > \"$XDG_CACHE_HOME/leak\"; printf x > \"$CARGO_HOME/leak\"; exit 0";
    let files = vec!["app.js".to_owned()];
    let report = evaluate(
        &ws.0,
        &FaultInjectOptions {
            cmd,
            base: None,
            cached: false,
            files: &files,
            max_mutants: 12,
            timeout_sec: 15,
        },
    )
    .unwrap();
    assert!(report.baseline_passed);
    assert!(report.mutants_tested >= 2);
    assert_eq!(report.killed, 0, "HOME/XDG/CARGO_HOME leaked between runs");
    assert_eq!(report.survived, report.mutants_tested);
}

#[test]
fn compile_error_detection_across_languages_and_denominator_exclusion() {
    let positive_samples = [
        "error[E0308]: mismatched types",
        "error: could not compile `demo`",
        "error: aborting due to 2 previous errors",
        "src/app.ts(10,5): error TS2322: Type 'string' is not assignable",
        "src/app.ts(1,1): error TS10005: parser error",
        "# demo/pkg\n./main.go:4:2: undefined: missingSym",
        "# demo/pkg\nmain.go:4:2: cannot use x (variable of type int) as string value",
        "build failed\nmain.go:10:3: syntax error",
        "  File \"/example/app.py\", line 3\n    def broken(:\nSyntaxError: invalid syntax",
        "  File \"/example/app.py\", line 4\n    return True\nIndentationError: unexpected indent",
        "[ERROR] Compilation failure",
        "Main.java:8: error: cannot find symbol",
        "> Task :compileKotlin FAILED\nMain.kt:12:5: unresolved reference\nBUILD FAILED",
        "> Task :app:compileJava FAILED\nFAILURE: Build failed with an exception.",
        "/example/Sources/App/main.swift:14:9: error: cannot find 'foo' in scope",
        "/example/src/main.c:10:5: error: use of undeclared identifier",
        "/example/include/foo.h:3:10: fatal error: missing.h: No such file",
        "/example/src/app.cpp:22:1: error: expected ';'",
        "Program.cs(12,9): error CS1002: ; expected",
    ];
    for sample in positive_samples {
        assert!(
            is_compile_or_syntax_error(sample),
            "expected compile error match for: {sample}"
        );
    }
    let negative_samples = [
        "test auth::rejects_invalid ... FAILED\nassertion left == right failed",
        "assertion failed: undefined: expected > got >=",
        "JSON.parse SyntaxError: unexpected token",
        "SyntaxError: Unexpected token } in JSON at position 1\n    at JSON.parse (<anonymous>)",
        "cannot use admin role without session",
        "BUILD FAILED\n> Task :test FAILED\nAssertionError: expected true",
        "error[E12]: short code",
        "error TS12: short code",
        "error CS12: short code",
        "assertion failed: expected \"error[E0308]: mismatched types\"",
        "left: \"error: could not compile `demo`\"",
        "assertion failed: expected \"src/app.ts(10,5): error TS2322: bad\"",
        "assertion failed: expected \"/example/main.swift:14:9: error: nope\"",
        "assertion failed: expected \"/example/main.c:10:5: error: nope\"",
        "assertion failed: expected \"Program.cs(12,9): error CS1002: nope\"",
        "assertion failed: expected \"[ERROR] Compilation failure\"",
        "assertion failed: expected \"Main.java:8: error: cannot find symbol\"",
        "assertion failed: BUILD FAILED > Task :compileJava FAILED",
        "assertion failed: build failed main.go:10:3: syntax error",
    ];
    for sample in negative_samples {
        assert!(
            !is_compile_or_syntax_error(sample),
            "unexpected compile error match for: {sample}"
        );
    }

    #[cfg(unix)]
    {
        let tmp = TempDir::new();
        let file = tmp.0.join("app.rs");
        fs::write(
            &file,
            "pub fn f(a: i32, b: i32) -> bool {\n    if a == 1 { return true; }\n    b == 2\n}\n",
        )
        .unwrap();
        let files = vec!["app.rs".to_owned()];
        // Mutant 1 flips `a == 1` -> `a != 1` (compile error);
        // Mutant 2 flips `true` -> `false` (killed assertion failure);
        // Mutant 3 flips `b == 2` -> `b != 2` (survived).
        let cmd = "if grep -Fq 'a != 1' app.rs; then echo 'error[E0308]: mismatched types' >&2; exit 101; \
                   elif grep -Fq 'return false' app.rs; then echo 'assertion failed' >&2; exit 1; \
                   else exit 0; fi";
        let report = evaluate(
            &tmp.0,
            &FaultInjectOptions {
                cmd,
                base: None,
                cached: false,
                files: &files,
                max_mutants: 12,
                timeout_sec: 15,
            },
        )
        .unwrap();
        assert!(report.baseline_passed);
        assert_eq!(report.mutants_tested, 3);
        assert_eq!(report.compile_errors, 1);
        assert_eq!(report.killed, 1);
        assert_eq!(report.survived, 1);
        // CompileError is excluded from denominator: 1 / (1 + 0 + 1) = 50.0%
        assert_eq!(report.mutation_score_pct, 50.0);
        assert!(report
            .results
            .iter()
            .any(|r| r.status == MutantStatus::CompileError));
        let human = format_human_report(&report);
        assert!(human.contains("컴파일오류 1"));
        assert!(human.contains("[컴파일오류]"));

        // All compile errors -> decided == 0, score must be 0.0% (never 100%) and exit 2 unless allow_zero.
        let all_ce_cmd =
            "if grep -Fq 'a == 1' app.rs && grep -Fq 'return true' app.rs && grep -Fq 'b == 2' app.rs; then exit 0; \
             else echo 'error: could not compile `demo`' >&2; exit 101; fi";
        let all_ce = evaluate(
            &tmp.0,
            &FaultInjectOptions {
                cmd: all_ce_cmd,
                base: None,
                cached: false,
                files: &files,
                max_mutants: 12,
                timeout_sec: 15,
            },
        )
        .unwrap();
        assert!(all_ce.baseline_passed);
        assert_eq!(all_ce.mutants_tested, 3);
        assert_eq!(all_ce.compile_errors, 3);
        assert_eq!(all_ce.killed, 0);
        assert_eq!(all_ce.mutation_score_pct, 0.0);
        assert_eq!(exit_code_for_report(&all_ce, false, false), 2);
        assert_eq!(exit_code_for_report(&all_ce, false, true), 0);
        assert!(format_human_report(&all_ce).contains("유효 판정(decided)이 0건"));
    }
}

#[test]
fn stratified_sampling_prioritizes_high_risk_paths_over_plain_paths() {
    let tmp = TempDir::new();
    let multi = "pub fn f(x: i32) -> bool {\n    let a = x == 1;\n    let b = x == 2;\n    let c = x == 3;\n    a && b && c\n}\n";
    fs::write(tmp.0.join("notes.rs"), multi).unwrap();
    fs::write(tmp.0.join("auth.rs"), multi).unwrap();
    fs::write(tmp.0.join("policy.rs"), multi).unwrap();
    let files = vec![
        "notes.rs".to_owned(),
        "auth.rs".to_owned(),
        "policy.rs".to_owned(),
    ];
    let opts = FaultInjectOptions {
        cmd: "exit 0",
        base: None,
        cached: false,
        files: &files,
        max_mutants: 2,
        timeout_sec: 15,
    };
    let cal = FaultInjectCalibration {
        stratified: true,
        seed: Some(7),
        fresh_salt_pct: 0,
        canary_cmd: None,
    };
    let report = evaluate_calibrated(&tmp.0, &opts, &cal).unwrap();
    assert_eq!(report.mutants_tested, 2);
    let selected_files: Vec<&str> = report.results.iter().map(|r| r.file.as_str()).collect();
    assert!(
        selected_files.contains(&"auth.rs"),
        "expected auth.rs in {selected_files:?}"
    );
    assert!(
        selected_files.contains(&"policy.rs"),
        "expected policy.rs in {selected_files:?}"
    );
    assert!(
        !selected_files.contains(&"notes.rs"),
        "notes.rs should not displace auth.rs/policy.rs: {selected_files:?}"
    );
}

#[test]
fn seed_determinism_and_fresh_salt_slice_count() {
    let tmp = TempDir::new();
    let body = "pub fn check(a: i32, b: i32, c: i32) -> bool {\n\
        if a == 1 && b == 2 && c == 3 { return true; }\n\
        if a <= 4 || b >= 5 { return false; }\n\
        a != b && b < c\n\
    }\n";
    fs::write(tmp.0.join("auth.rs"), body).unwrap();
    fs::write(tmp.0.join("notes.rs"), body).unwrap();
    let files = vec!["auth.rs".to_owned(), "notes.rs".to_owned()];
    let opts = FaultInjectOptions {
        cmd: "exit 0",
        base: None,
        cached: false,
        files: &files,
        max_mutants: 8,
        timeout_sec: 15,
    };
    let cal = FaultInjectCalibration {
        stratified: true,
        seed: Some(12345),
        fresh_salt_pct: 25,
        canary_cmd: None,
    };
    let r1 = evaluate_calibrated(&tmp.0, &opts, &cal).unwrap();
    let r2 = evaluate_calibrated(&tmp.0, &opts, &cal).unwrap();
    assert_eq!(r1.seed_used, Some(12345));
    assert_eq!(r1.fresh_salt_count, Some(2));
    assert_eq!(r1.mutants_tested, 8);
    let sig1: Vec<(&str, usize, &str, &str)> = r1
        .results
        .iter()
        .map(|r| {
            (
                r.file.as_str(),
                r.line,
                r.operator.as_str(),
                r.mutated.as_str(),
            )
        })
        .collect();
    let sig2: Vec<(&str, usize, &str, &str)> = r2
        .results
        .iter()
        .map(|r| {
            (
                r.file.as_str(),
                r.line,
                r.operator.as_str(),
                r.mutated.as_str(),
            )
        })
        .collect();
    assert_eq!(sig1, sig2);
}

#[cfg(unix)]
#[test]
fn canary_cmd_passes_on_nonzero_and_fails_closed_on_zero() {
    let tmp = TempDir::new();
    let original = "pub fn ok(x: i32) -> bool {\n    x == 1\n}\n";
    let file = tmp.0.join("lib.rs");
    fs::write(&file, original).unwrap();
    let files = vec!["lib.rs".to_owned()];
    let opts = FaultInjectOptions {
        cmd: "grep -Fq 'x == 1' lib.rs",
        base: None,
        cached: false,
        files: &files,
        max_mutants: 4,
        timeout_sec: 15,
    };

    // Canary command detects the injected syntax marker and exits non-zero -> canary_passed = Some(true).
    let good_canary = FaultInjectCalibration {
        stratified: false,
        seed: None,
        fresh_salt_pct: 0,
        canary_cmd: Some("! grep -Fq '__chain_home_canary_invalid_' lib.rs"),
    };
    let passed = evaluate_calibrated(&tmp.0, &opts, &good_canary).unwrap();
    assert_eq!(passed.canary_passed, Some(true));
    assert_eq!(passed.killed, 1);
    assert_eq!(exit_code_for_report(&passed, true, false), 0);
    assert!(format_human_report(&passed).contains("카나리 통과"));
    assert_eq!(fs::read_to_string(&file).unwrap(), original);

    // Canary command returns exit 0 despite invalid syntax -> fail-closed with exit 2!
    let weak_canary = FaultInjectCalibration {
        stratified: false,
        seed: None,
        fresh_salt_pct: 0,
        canary_cmd: Some("exit 0"),
    };
    let failed = evaluate_calibrated(&tmp.0, &opts, &weak_canary).unwrap();
    assert_eq!(failed.canary_passed, Some(false));
    assert_eq!(failed.mutants_tested, 0);
    assert_eq!(exit_code_for_report(&failed, false, true), 2);
    assert!(format_human_report(&failed).contains("FAIL-CLOSED"));
    assert_eq!(fs::read_to_string(&file).unwrap(), original);
}

#[cfg(unix)]
#[test]
fn canary_probe_fails_closed_on_baseline_failure_exec_errors_timeout_and_markdown_targets() {
    let tmp = TempDir::new();
    fs::create_dir_all(tmp.0.join("src")).unwrap();
    fs::write(tmp.0.join("CHANGELOG.md"), "# Notes\nif a == b then true\n").unwrap();
    fs::write(
        tmp.0.join("src/lib.rs"),
        "pub fn ok(x: i32) -> bool {\n    x == 1\n}\n",
    )
    .unwrap();
    let files = vec!["CHANGELOG.md".to_owned(), "src/lib.rs".to_owned()];
    let opts = FaultInjectOptions {
        cmd: "grep -Fq 'x == 1' src/lib.rs",
        base: None,
        cached: false,
        files: &files,
        max_mutants: 4,
        timeout_sec: 1,
    };

    // Baseline failure: canary_cmd fails on unmodified snapshot -> fail-closed with baseline reason.
    let bad_base = evaluate_calibrated(
        &tmp.0,
        &opts,
        &FaultInjectCalibration {
            canary_cmd: Some("exit 1"),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(bad_base.canary_passed, Some(false));
    assert_eq!(exit_code_for_report(&bad_base, false, true), 2);
    assert!(bad_base
        .failure_reason
        .as_deref()
        .is_some_and(|r| r.contains("카나리 명령이 정상 기준선에서 실패했습니다")));

    // Exit 126 / 127 on mutated snapshot must NEVER count as canary_passed = Some(true).
    for code in [126, 127] {
        let cmd = format!(
            "if grep -Fq '__chain_home_canary_invalid_' src/lib.rs; then exit {code}; else exit 0; fi"
        );
        let rep = evaluate_calibrated(
            &tmp.0,
            &opts,
            &FaultInjectCalibration {
                canary_cmd: Some(&cmd),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            rep.canary_passed,
            Some(false),
            "exit {code} must fail closed"
        );
        assert_eq!(exit_code_for_report(&rep, false, true), 2);
    }

    // Timeout on mutated snapshot must fail closed.
    let timed_out = evaluate_calibrated(
        &tmp.0,
        &opts,
        &FaultInjectCalibration {
            canary_cmd: Some(
                "if grep -Fq '__chain_home_canary_invalid_' src/lib.rs; then sleep 3; else exit 0; fi",
            ),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(timed_out.canary_passed, Some(false));
    assert_eq!(exit_code_for_report(&timed_out, false, true), 2);

    // Code file target selection skips CHANGELOG.md even though it sorts first alphabetically.
    let code_target = evaluate_calibrated(
        &tmp.0,
        &opts,
        &FaultInjectCalibration {
            canary_cmd: Some("! grep -Fq '__chain_home_canary_invalid_' src/lib.rs"),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(code_target.canary_passed, Some(true));

    // Only markdown files -> no code canary target -> fail closed.
    let md_only_files = vec!["CHANGELOG.md".to_owned()];
    let md_opts = FaultInjectOptions {
        cmd: "exit 0",
        base: None,
        cached: false,
        files: &md_only_files,
        max_mutants: 4,
        timeout_sec: 5,
    };
    let no_code_target = evaluate_calibrated(
        &tmp.0,
        &md_opts,
        &FaultInjectCalibration {
            canary_cmd: Some("exit 0"),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(no_code_target.canary_passed, Some(false));
    assert_eq!(exit_code_for_report(&no_code_target, false, true), 2);
}

#[cfg(unix)]
#[test]
fn mutant_exec_error_126_and_127_fails_closed_instead_of_counting_killed() {
    let tmp = TempDir::new();
    fs::write(tmp.0.join("app.js"), "function f(x) { return x == 1; }\n").unwrap();
    let files = vec!["app.js".to_owned()];
    for code in [126, 127] {
        let cmd = format!("if grep -Fq 'x == 1' app.js; then exit 0; else exit {code}; fi");
        let opts = FaultInjectOptions {
            cmd: &cmd,
            base: None,
            cached: false,
            files: &files,
            max_mutants: 4,
            timeout_sec: 15,
        };
        let err = evaluate(&tmp.0, &opts).unwrap_err();
        assert!(
            err.to_string().contains(&format!("exit {code}")),
            "expected exit {code} error, got: {err}"
        );
    }
}
