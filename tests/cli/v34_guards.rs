use super::*;

fn commit_all(f: &Sandbox, msg: &str) -> String {
    stdout(&f.isolated("git").args(["add", "-A"]).output().unwrap(), 0);
    stdout(
        &f.isolated("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "-qm",
                msg,
            ])
            .output()
            .unwrap(),
        0,
    );
    stdout(
        &f.isolated("git")
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap(),
        0,
    )
    .trim()
    .to_owned()
}

fn grep_cmd(needle: &str, file: &str) -> String {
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
fn fault_inject_and_bench_gate_cli() {
    let f = Sandbox::new();
    fs::write(
        f.repo().join("logic.js"),
        "function check(v) { return v == 1; }\n",
    )
    .unwrap();
    let cmd = grep_cmd("v == 1", "logic.js");
    let fi_out = f.run(&[
        "fault-inject",
        ".",
        "--file",
        "logic.js",
        "--cmd",
        &cmd,
        "--fail-on-survived",
        "--json",
    ]);
    let fi: Value = serde_json::from_str(&stdout(&fi_out, 0)).unwrap();
    assert_eq!(fi["isolated"], true);
    assert_eq!(fi["baselinePassed"], true);
    assert!(fi["killed"].as_u64().unwrap() >= 1);

    let bg_out = f.run(&[
        "bench-gate",
        "--workdir",
        ".",
        "--baseline-cmd",
        "exit 0",
        "--candidate-cmd",
        "exit 0",
        "--pairs",
        "1",
        "--warmup",
        "0",
        "--max-latency-regression-pct",
        "500",
        "--max-rss-regression-pct",
        "500",
        "--json",
    ]);
    let bg: Value = serde_json::from_str(&stdout(&bg_out, 0)).unwrap();
    assert_eq!(bg["mode"], "commands");
    assert_eq!(bg["schedule"].as_array().unwrap().len(), 4);
}

#[test]
fn bisect_cli_finds_first_bad_commit_and_rejects_flag_refs() {
    let f = Sandbox::new();
    let mut shas = Vec::new();
    for i in 0..6 {
        let body = if i < 4 {
            format!("GOOD {i}\n")
        } else {
            format!("REGRESSION {i}\n")
        };
        fs::write(f.repo().join("flag.txt"), body).unwrap();
        shas.push(commit_all(&f, &format!("commit-{i}")));
    }
    let cmd = grep_cmd("GOOD", "flag.txt");
    let out = f.run(&[
        "bisect", ".", "--good", &shas[0], "--bad", &shas[5], "--cmd", &cmd, "--json",
    ]);
    let body: Value = serde_json::from_str(&stdout(&out, 0)).unwrap();
    assert_eq!(body["alreadyClean"], false);
    assert_eq!(body["firstBadCommit"], shas[4]);
    assert_eq!(body["firstBadSubject"], "commit-4");
    assert_eq!(body["cleanCommits"], 3);

    let bad_ref = f.run(&[
        "bisect", ".", "--good", "--all", "--bad", &shas[5], "--cmd", &cmd,
    ]);
    assert_eq!(bad_ref.status.code(), Some(2));
}

#[test]
fn bisect_cli_skip_125_ambiguous_exit_code_and_help() {
    let f = Sandbox::new();
    fs::write(f.repo().join("flag.txt"), "GOOD\n").unwrap();
    let base = commit_all(&f, "base");
    fs::write(f.repo().join("flag.txt"), "SKIP\n").unwrap();
    let skip_sha = commit_all(&f, "skip-mid");
    fs::write(f.repo().join("flag.txt"), "FAIL\n").unwrap();
    let fail_sha = commit_all(&f, "fail-bad");

    #[cfg(unix)]
    let skip_cmd = "if grep -Fq 'SKIP' flag.txt; then exit 125; else grep -Fq 'GOOD' flag.txt; fi";
    #[cfg(windows)]
    let skip_cmd =
        "findstr /L /C:\"SKIP\" flag.txt >NUL && exit 125 || findstr /L /C:\"GOOD\" flag.txt >NUL";

    let out = f.run(&[
        "bisect", ".", "--good", &base, "--bad", &fail_sha, "--cmd", skip_cmd, "--json",
    ]);
    let body: Value = serde_json::from_str(&stdout(&out, 1)).unwrap();
    assert_eq!(body["ambiguous"], true);
    assert!(body["firstBadCommit"].is_null());
    assert_eq!(body["skippedCommits"], 1);
    let suspects = body["suspectCommits"].as_array().unwrap();
    assert_eq!(suspects.len(), 2);
    assert_eq!(suspects[0], skip_sha);
    assert_eq!(suspects[1], fail_sha);

    let help = stdout(&f.run(&["bisect", "--help"]), 0);
    assert!(help.contains("--timeout-is-bad"), "{help}");
    assert!(help.contains("1800"), "{help}");
}

#[test]
fn scaffold_judgment_skills_skill_audit_and_skill_eval_dry_run_cli() {
    let f = Sandbox::new();
    let scaf = f.run(&["scaffold", ".", "--judgment-skills"]);
    stdout(&scaf, 0);
    for name in ["design-principles", "project-goals", "empirical-research"] {
        assert!(f
            .repo()
            .join(".agents/skills")
            .join(name)
            .join("SKILL.md")
            .is_file());
    }

    let clean_audit: Value = json_output(f.run(&["skill-audit", ".", "--json"]));
    assert_eq!(clean_audit["reportOnly"], true);
    assert_eq!(clean_audit["filesScanned"], 3);
    assert_eq!(clean_audit["findings"].as_array().unwrap().len(), 0);

    fs::create_dir_all(f.repo().join("rules")).unwrap();
    fs::write(
        f.repo().join("rules/noisy.md"),
        "# Noisy\n- Run cargo fmt and clippy on every file.\n",
    )
    .unwrap();
    let dirty_audit: Value = json_output(f.run(&["skill-audit", ".", "--json"]));
    assert!(dirty_audit["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["kind"] == "mechanical_rule_in_prose"));

    let base = f.repo().join("baseline.md");
    let cases = f.repo().join("cases.json");
    fs::write(&base, "rule one\nrule two\nrule three\n").unwrap();
    fs::write(
        &cases,
        r#"[{"id":"c1","prompt":"solve","rubric":"clear"},{"id":"c2","prompt":"check","rubric":"exact"}]"#,
    )
    .unwrap();
    let eval_out = f.run(&[
        "skill-eval",
        "--baseline",
        &base.to_string_lossy(),
        "--ablate-line",
        "2",
        "--cases",
        &cases.to_string_lossy(),
        "--engine",
        "codex",
        "--judge-engine",
        "claude",
        "--seed",
        "77",
        "--dry-run",
        "--json",
    ]);
    let eval_json: Value = serde_json::from_str(&stdout(&eval_out, 0)).unwrap();
    assert_eq!(eval_json["verdict"], "DRY_RUN");
    assert_eq!(eval_json["ablateMode"], true);
    assert_eq!(eval_json["ablatedLine"], 2);
    assert_eq!(eval_json["ablatedLineText"], "rule two");
    assert_ne!(eval_json["subjectFamily"], eval_json["judgeFamily"]);
    assert_eq!(eval_json["cases"].as_array().unwrap().len(), 2);

    // Same-family judge must be rejected.
    let bad_judge = f.run(&[
        "skill-eval",
        "--baseline",
        &base.to_string_lossy(),
        "--ablate-line",
        "2",
        "--cases",
        &cases.to_string_lossy(),
        "--engine",
        "codex",
        "--judge-engine",
        "codex",
        "--dry-run",
    ]);
    assert_eq!(bad_judge.status.code(), Some(2));
}

#[test]
fn pipeline_blinded_plan_live_repro_check_and_run_allow_zero_work_help() {
    let f = Sandbox::new();
    fs::write(
        f.0.join("settings/config.toml"),
        r#"[engines.codex]
kind = "cli"
tier = "deep"
provider_pool = "openai"
command = "git"

[engines.agy]
kind = "cli"
tier = "deep"
provider_pool = "agy-gemini"
command = "git"

[engines.claude]
kind = "cli"
tier = "deep"
provider_pool = "anthropic"
command = "git"
"#,
    )
    .unwrap();

    let blinded_out = f.run(&[
        "pipeline",
        "plan",
        "--workdir",
        ".",
        "--tier",
        "deep",
        "--blinded",
        "--json",
    ]);
    let plan: Value = serde_json::from_str(&stdout(&blinded_out, 0)).unwrap();
    assert_eq!(plan["blinded"], true);
    assert_eq!(plan["selfReviewForbidden"], true);
    assert_eq!(plan["requireLiveRepro"], true);
    assert_eq!(plan["maxReviewRounds"], 2);
    let ctx = &plan["blindedReviewerContext"];
    assert!(ctx.get("implementEngine").is_none());
    assert!(ctx.get("implementModel").is_none());

    let halted = f.run(&[
        "pipeline",
        "check",
        "--workdir",
        ".",
        "--impl-pool",
        "openai",
        "--audit-pool",
        "agy-gemini",
        "--require-live-repro",
        "--unverified-findings",
        "1",
        "--json",
    ]);
    let verdict: Value = serde_json::from_str(&stdout(&halted, 1)).unwrap();
    assert_eq!(verdict["stage"], "halted");
    assert_eq!(verdict["ready"], false);
    assert!(verdict["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "unverified_review_findings_without_live_repro"));

    let help = stdout(&f.run(&["run", "--help"]), 0);
    assert!(help.contains("--allow-zero-work"), "{help}");
}
