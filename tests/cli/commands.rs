use super::*;
fn installed_path(f: &Sandbox, path: &str) -> PathBuf {
    path.split('/').fold(f.0.clone(), |d, n| d.join(n))
}

#[test]
fn full_init_with_an_isolated_home_preserves_existing_host_settings() {
    let f = Sandbox::new();
    let home = f.0.join("home");
    let claude = home.join(".claude");
    fs::create_dir_all(&claude).unwrap();
    let settings = claude.join("settings.json");
    write_file(&settings, r#"{"permissions":{"allow":["Read"]}}"#);
    let args = "init --mode full --host all --target-dir .";
    let preview = || f.cli(args).arg("--dry-run").text(0);
    let plan = preview();
    let settings_hint = Path::new("~").join(".claude").join("settings.json");
    assert!(
        plan.contains("예정")
            && plan.contains(settings.to_str().unwrap())
            && plan.contains(&format!(
                "기존 {} 사용자 설정은 보존됩니다.",
                settings_hint.display()
            ))
    );
    assert_text!(plan; "AGENTS.md 규칙 블록 추가", "<!-- CHAIN-HOME-START -->\n# Chain Home");
    assert_eq!(read(&settings), r#"{"permissions":{"allow":["Read"]}}"#);
    assert!(!f.repo().join("AGENTS.md").exists());
    assert!(!f.repo().join(".chain-home.toml").exists());
    assert!(!f.repo().join("docs").exists());
    assert!(!home.join(".agents").exists());
    assert!(!home.join(".gemini").exists());
    let settings_bin = f.0.join("settings/bin");
    assert!(!settings_bin.exists());
    f.text(0, args);
    let content = fs::read(&settings).unwrap();
    let value: Value = serde_json::from_slice(&content).unwrap();
    assert_eq!(value["permissions"]["allow"], json!(["Read"]));
    let hooks = &value["hooks"];
    assert_eq!(hooks.as_object().unwrap().len(), 3);
    for (name, event) in [
        ("PreToolUse", "PreToolUse"),
        ("SessionStart", "SessionStart"),
        ("UserPromptSubmit", "PreInvocation"),
    ] {
        let cmd = string(&hooks[name][0]["hooks"][0]["command"]);
        assert!(cmd.ends_with(&format!(" hook {event} --host claude")));
        if name == "PreToolUse" {
            assert!(cmd.contains("hook PreToolUse --host claude"));
        }
        if name != "UserPromptSubmit" {
            assert!(plan
                .lines()
                .any(|line| line.trim_start() == format!("{name}: {cmd}")));
        }
    }
    let binary = format!("chain-home{}", std::env::consts::EXE_SUFFIX);
    assert!(settings_bin.join(&binary).is_file());
    let gemini = home.join(".gemini/config");
    assert!(gemini
        .join("plugins/chain-home/bin")
        .join(&binary)
        .is_file());
    assert!(gemini.join("skills/orchestrate/SKILL.md").is_file());
    let agents = f.repo().join("AGENTS.md");
    let first = fs::read(&agents).unwrap();
    f.text(0, args);
    assert_eq!(fs::read(&agents).unwrap(), first);
    assert_eq!(fs::read(&settings).unwrap(), content);
    assert!(preview().is_empty());
    let previous = "before\n<!-- CHAIN-HOME-START -->\nold rules\n<!-- CHAIN-HOME-END -->\nafter\n";
    write_file(&agents, previous);
    let update = preview();
    assert_text!(update; "AGENTS.md 규칙 블록 갱신", "<!-- CHAIN-HOME-START -->\n# Chain Home");
    assert!(!update.contains("--host claude"));
    assert_eq!(read(&agents), previous);
}

#[test]
fn init_can_skip_scaffold_and_start_with_auto_detect_disabled() {
    let f = Sandbox::new();
    let installed = f.text(0, "init --no-scaffold --opt-in --host claude");
    assert!(!f.repo().join("docs").exists());
    assert_eq!(
        read(f.0.join("settings/config.toml")),
        "[auto_detect]\nenabled = false\n"
    );
    let skill = installed_path(&f, "home/.claude/skills/orchestrate/SKILL.md");
    assert!(installed.contains(skill.to_str().unwrap()));
    assert!(skill.is_file());
}

#[test]
fn full_init_replaces_stale_hook_binaries_without_force() {
    let f = Sandbox::new();
    let name = format!("chain-home{}", std::env::consts::EXE_SUFFIX);
    let binaries = ["settings/bin", "home/.gemini/config/plugins/chain-home/bin"]
        .map(|p| installed_path(&f, p).join(&name));
    let args = ["init", "--mode", "full"];
    for path in &binaries {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        write_file(path, "stale");
    }
    let preview = f.command().args(args).arg("--dry-run").text(0);
    for path in &binaries {
        assert!(preview.contains(path.to_str().unwrap()));
        assert_eq!(fs::read(path).unwrap(), b"stale");
    }
    let upgraded = stdout(&f.run(&args), 0);
    let expected = fs::read(env!("CARGO_BIN_EXE_chain-home")).unwrap();
    for path in &binaries {
        assert!(upgraded.contains(path.to_str().unwrap()));
        assert!(fs::read(path).unwrap() == expected);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_ne!(fs::metadata(path).unwrap().permissions().mode() & 0o100, 0);
        }
    }
    assert!(stdout(&f.run(&args), 0).is_empty());
}

#[test]
fn full_init_explains_how_to_enable_a_small_repository() {
    let f = Sandbox::new();
    let config = f.0.join("settings/config.toml");
    write_file(&config, "exempt_paths = []\n");
    let args = ["init", "--mode", "full", "--host", "claude"];
    let notice = stdout(&f.run(&args), 0);
    assert_text!(notice; "30개 미만", "touch .chain-home");
    f.write(".chain-home", "");
    assert!(!stdout(&f.run(&args), 0).contains("touch .chain-home"));
    fs::remove_file(f.repo().join(".chain-home")).unwrap();
    files!(&config => "exempt_paths = []\n[auto_detect]\nenabled = false\n");
    let notice = stdout(&f.run(&args), 0);
    assert_text!(notice; "자동 감지가 꺼져", "touch .chain-home");
    assert!(!notice.contains("30개 미만"));
}

#[cfg(unix)]
#[test]
fn auto_selects_a_cli_and_audits_a_workers_first_commit() {
    use std::{
        env,
        os::unix::fs::{symlink, PermissionsExt},
    };
    let f = Sandbox::new();
    f.config(POLICY_OFF);
    let bin = f.0.join("bin");
    fs::create_dir(&bin).unwrap();
    let git = env::split_paths(&env::var_os("PATH").unwrap())
        .map(|dir| dir.join("git"))
        .find(|p| p.is_file())
        .unwrap();
    symlink(git, bin.join("git")).unwrap();
    let worker = bin.join("codex");
    write_file(&worker, "#!/bin/sh\nset -eu\ntest \"$1\" = exec\nprintf 'text\\n' > feature.md\ngit add feature.md\ngit -c user.name=Test -c user.email=test@example.invalid commit -qm feature");
    fs::set_permissions(worker, fs::Permissions::from_mode(0o700)).unwrap();
    let result = f
        .command()
        .env("PATH", &bin)
        .words("run --engine auto --mode write --workdir . --prompt edit")
        .exec();
    let text = stdout(&result, 0);
    assert_text!(text; "[WORKER-CHANGE-VERDICT] CHANGES_DETECTED", "[STATIC-DIFF-AUDIT] FAIL",
        "feature.md [new_md]");
    let events = read(f.0.join("state/ledger.jsonl"));
    let completed: Value = serde_json::from_str(events.lines().last().unwrap()).unwrap();
    fields!(completed; "engine" => "codex", "changedFiles" => json!(["feature.md"]));
}

#[test]
fn audit_uses_the_index_or_merge_base_policy_for_the_requested_diff() {
    let f = Sandbox::new();
    let git = |args: &[&str]| f.git_user().args(args).text(0);
    let policy = |id: &str| {
        files!(f.repo().join(".chain-home.toml") => format!("[[static_audit.custom_rules]]\nid='{id}'\npattern='^{id}$'\n"));
    };
    let inspect = |args: &str, expected: &str| {
        let report = f.json(1, args);
        let audit = report.get("audit").unwrap_or(&report);
        let findings = array(&audit["findings"]);
        assert_eq!(findings.len(), 1, "{report}");
        fields!(findings[0]; "rule" => expected, "path" => "code.rs");
    };
    policy("base");
    git(&["add", "."]);
    git(&["commit", "-qm", "base"]);
    git(&["branch", "baseline"]);
    policy("index");
    f.write("code.rs", "base\nindex\nworking\n");
    git(&["add", "."]);
    policy("working");
    inspect("static-audit --json", "working");
    inspect("static-audit --cached --json", "index");
    inspect("check-automerge --cached --json", "index");
    inspect("check-automerge --json", "base");
    git(&["commit", "-qm", "feature"]);
    inspect("check-automerge --base baseline...HEAD --json", "base");
    inspect("check-automerge --base baseline^{tree} --json", "base");
}

#[test]
fn missing_git_policy_does_not_fall_back_to_untracked_toml() {
    let f = Sandbox::new();
    f.write(".chain-home.toml", "invalid = [");
    assert_eq!(f.exec("static-audit").status.code(), Some(2));
    assert!(f.text(0, "static-audit --cached").contains("PASS"));
    let report = f.text(1, "check-automerge");
    assert_text!(report; "MANUAL_REVIEW_REQUIRED", "high-risk path: .chain-home.toml");
}

#[test]
fn untracked_binary_and_oversized_files_each_require_manual_review() {
    for (name, contents, reason) in [
        ("binary.bin", b"left\0right".to_vec(), "binary"),
        ("large.dat", vec![b'a'; 512 * 1024 + 1], "too_large"),
    ] {
        let f = Sandbox::new();
        f.write(name, contents);
        let report = f.text(1, "check-automerge");
        contains(&report, "MANUAL_REVIEW_REQUIRED (1 files, 0 lines)");
        assert!(report.contains(&format!(
            "unscanned file (binary or exceeds size limit): {name}"
        )));
        let text = f.text(1, "static-audit");
        assert_text!(text; "[STATIC-DIFF-AUDIT] FAIL", "검사 범위: 스캔 0건, 제외 1건");
        assert!(text.contains(&format!("- {name} ({reason})")));
        let data = f.json(1, "static-audit --json");
        fields!(data; "passed" => false, "scanned_files" => 0, "coverage_complete" => false);
        assert_eq!(data["skip_reasons"][reason], 1);
        fields!(data; "skipped_files" => json!([{"path": name, "reason": reason}]));
        // Manual CLI inspection with --allow-skipped exits 0 when findings are empty.
        let allowed_data = f.json(0, "static-audit --allow-skipped --json");
        fields!(allowed_data; "passed" => false, "coverage_complete" => false,
            "findings" => json!([]));
    }
}

#[test]
fn static_audit_text_truncates_skipped_files_list_beyond_ten() {
    let f = Sandbox::new();
    f.write("clean.rs", "fn ok() {}\n");
    for i in 0..12 {
        f.write(format!("bin_{i:02}.dat"), b"a\0b");
    }
    let text = f.text(1, "static-audit");
    assert_text!(text; "[STATIC-DIFF-AUDIT] FAIL", "검사 범위: 스캔 1건, 제외 12건 (binary=12)",
        "- bin_00.dat (binary)", "- bin_09.dat (binary)", !"- bin_10.dat (binary)",
        "... (+2 more)");
    let data = f.json(1, "static-audit --json");
    fields!(data; "passed" => false, "scanned_files" => 1, "coverage_complete" => false);
    assert_eq!(array(&data["skipped_files"]).len(), 12);
    assert_eq!(data["skip_reasons"]["binary"], 12);
    f.text(0, "static-audit --allow-skipped");
}

#[test]
fn report_exports_anonymized_json_markdown_and_text_without_paths_or_ids() {
    let f = Sandbox::new();
    let state = f.dir("state");
    let now = chain_home_command::ledger::now();
    let event = json!({
        "event":"worker_run", "timestamp":now, "engine":"claude", "mode":"write",
        "modelDowngraded":true, "requestedModel":"claude-opus-6-0", "actualModel":"claude-opus-5-5",
        "changeVerdict":"EXCESSIVE_DELETION", "durationSec":3.5, "runId":"private-run", "workdir":f.repo(),
        "branch":"private-branch", "conversationId":"private-chat", "changedFiles":["private-file"],
        "detail":{"prompt":"private-prompt"}
    });
    write_file(state.join("ledger.jsonl"), event.to_string());
    let cache = json!({"pools":{"anthropic":{
        "cooldownUntil":now+3600,"resetsAt":now+3600,"note":"private-note"
    }}});
    write_file(state.join("quota.json"), cache.to_string());
    let markdown = f.text(0, "report");
    assert!(markdown.starts_with("# Chain Home Observability Report"));
    for heading in [
        "Summary",
        "By Engine",
        "Model Downgrade Incidents",
        "Deletion Guard Incidents",
        "Quota Pool Snapshot",
    ] {
        assert!(markdown.contains(&format!("## {heading}")));
    }
    let text = f.text(0, "report --format text");
    assert!(text.contains("모델 강등 1건"));
    let json = f.text(0, "report --format json");
    for body in [&markdown, &text, &json] {
        assert_text!(body; !"private-", !"chain-home-cli-", "claude");
    }
    let report: Value = serde_json::from_str(&json).unwrap();
    fields!(report; "schemaVersion" => "1", "chainHomeVersion" => env!("CARGO_PKG_VERSION"),
        "windowDays" => 30);
    fields!(report["totals"]; "poolsInCooldown" => 1, "deletionGuards" => 1);
    assert_eq!(report["byEngine"][0]["avgDurationSec"], 3.5);
    fields!(report["downgradeIncidents"][0]; "actualModel" => "claude-opus-5-5");
    let export = f
        .cli("report --since-days 0 --pool")
        .args([" Anthropic ", "--engine", " CLAUDE "])
        .words("--format json --output exports/run.json")
        .exec();
    assert!(stdout(&export, 0).is_empty());
    let saved = fs::read(f.repo().join("exports/run.json")).unwrap();
    let data: Value = serde_json::from_slice(&saved).unwrap();
    assert!(data["windowDays"].is_null());
    assert_eq!(data["totals"], report["totals"]);
    assert_eq!(array(&data["pools"]).len(), 1);
    f.write(".chain-home.toml", "protected_paths = [{path='protected'}]");
    let blocked = f.exec("report --output protected/new/report.md");
    assert!(stdout(&blocked, 2).is_empty());
    assert!(stderr(&blocked).contains("protected"));
    assert!(!f.repo().join("protected").exists());
}

#[cfg(unix)]
#[test]
fn report_rejects_protected_paths_on_both_sides_of_symlinks() {
    use std::os::unix::fs::symlink;
    let f = Sandbox::new();
    f.config("protected_paths = [{path='private'}]");
    let private = f.repo().join("private");
    fs::create_dir(&private).unwrap();
    write_file(private.join("existing"), "original");
    symlink(private.join("existing"), f.repo().join("link")).unwrap();
    symlink(&private, f.repo().join("alias")).unwrap();
    symlink(f.repo(), private.join("outside")).unwrap();
    for target in ["link", "alias/nested/file", "private/outside/public"] {
        let out = f.run(&["report", "--output", target]);
        assert!(stdout(&out, 2).is_empty());
        assert!(stderr(&out).contains("protected"));
    }
    assert_eq!(read(private.join("existing")), "original");
    assert!(!private.join("nested").exists());
    assert!(!f.repo().join("public").exists());
}

#[test]
fn init_provider_neutral_installs_templates_and_agents_in_lite_mode() {
    let f = Sandbox::new();
    let config = f.0.join("settings/config.multi-provider.toml");
    let repo = f.repo().join(".chain-home.example.toml");
    let agents = f.repo().join("AGENTS.md");
    let lock = f.0.join("settings/init-agents.lock");
    let hooks = f.0.join("home/.claude/settings.json");
    let mut args = vec![
        "init",
        "--provider-neutral",
        "--host",
        "claude",
        "--dry-run",
    ];
    let preview = stdout(&f.run(&args), 0);
    for path in [&config, &repo, &agents] {
        assert!(preview.contains(path.file_name().unwrap().to_str().unwrap()));
        assert!(!path.exists());
    }
    assert!(!lock.exists() && !hooks.exists());
    write_file(&agents, "Repository instructions\n");
    args.pop();
    stdout(&f.run(&args), 0);
    assert!(lock.is_file());
    let body = read(&agents);
    assert!(body.starts_with("Repository instructions\n"));
    assert!(body.contains("# Chain Home Command 작업 규칙"));
    assert_text!(body; "--exclude-pool", "chain-home report --format markdown");
    let config_body = read(&config);
    let repo_body = read(&repo);
    let global: toml::Value = toml::from_str(&config_body).unwrap();
    let project: toml::Value = toml::from_str(&repo_body).unwrap();
    assert_eq!(global["engines"].as_table().unwrap().len(), 9);
    assert_eq!(
        project["deletion_guard"]["max_deleted_files"].as_integer(),
        Some(1)
    );
    assert!(stdout(&f.run(&args), 0).is_empty());
    assert_eq!(read(&agents), body);
    assert!(!f.repo().join(".chain-home.toml").exists());
    for path in [&config, &repo] {
        write_file(path, "# keep");
    }
    stdout(&f.run(&args), 0);
    for path in [&config, &repo] {
        assert_eq!(read(path), "# keep");
    }
    args.push("--force");
    stdout(&f.run(&args), 0);
    assert_eq!(read(config), config_body);
    assert_eq!(read(repo), repo_body);
    assert!(!hooks.exists());
}

#[test]
fn report_uses_configured_pools_and_rejects_invalid_config_without_echoing_it() {
    let f = Sandbox::new();
    let state = f.dir("state");
    let e = json!({"event":"worker_model_downgrade","engine":"private-engine","timestamp":1});
    write_file(state.join("ledger.jsonl"), e.to_string());
    let config = f.0.join("settings/config.toml");
    files!(&config => "[engines.private-engine]\ncommand='unused'\nprovider_pool='local'\n");
    let args = [
        "report",
        "--format",
        "json",
        "--pool",
        " LOCAL ",
        "--since-days",
        "0",
    ];
    let out = stdout(&f.run(&args), 0);
    assert!(!out.contains("private-engine"));
    let data: Value = serde_json::from_str(&out).unwrap();
    fields!(data["totals"]; "modelDowngrades" => 1, "completedRuns" => 0);
    assert_eq!(data["pools"][0]["pool"], "local");
    write_file(&config, "[private-value");
    let failed = f.run(&args);
    assert!(stdout(&failed, 2).is_empty());
    let message = stderr(&failed);
    assert!(message.contains("configuration"));
    assert_text!(message; !"private-value", !"chain-home-cli-");
}

#[test]
fn provider_neutral_requires_agent_lock_for_every_lite_host() {
    for host in ["all", "claude", "codex", "antigravity"] {
        let f = Sandbox::new();
        fs::create_dir(f.0.join("settings/init-agents.lock")).unwrap();
        let failed = f
            .cli("init --provider-neutral --mode lite --host")
            .arg(host)
            .exec();
        assert!(stdout(&failed, 2).is_empty());
        assert!(!f.repo().join("AGENTS.md").exists());
        assert!(!f.repo().join(".chain-home.example.toml").exists());
        assert!(!f.0.join("settings/config.multi-provider.toml").exists());
    }
}

#[test]
fn verify_empty_repo_reports_zero_checks() {
    let f = Sandbox::new();
    let out = f.text(0, "verify");
    assert!(out.contains("형식 검증 명세가 없습니다."));
    assert_text!(out; "[VERIFY-METRICS]\nspecs_passed=0\nspecs_failed=0\nspecs_skipped=0");
    let report = f.json(0, "verify . --strict --json");
    assert_eq!(
        report,
        json!({"passed":true,"strict":true,"checks":[],"counts":{"passed":0,"failed":0,"skipped":0}})
    );
}

#[test]
fn verify_lean_rejects_unproved_theorems_before_build() {
    let f = Sandbox::new();
    let dir = f.dir("repo/proofs/demo");
    write_file(dir.join("lakefile.toml"), "name = \"demo\"");
    files!(dir.join("Test.lean") => concat!("-- sorry\n/- admit -/\ntheorem t : True := by ", "sorry"));
    let out = f.text(1, "verify");
    assert_text!(out; "[VERIFY] FAIL lean proofs/demo", "Test.lean:3 disallowed sorry");
}

#[test]
fn verify_kani_rejects_vacuous_proofs_before_execution() {
    let f = Sandbox::new();
    f.dir("repo/tests");
    f.write("Cargo.toml", "[package]");
    files!(f.repo().join("tests/proofs.rs") => concat!(
        "  # [ kani::proof ]\nfn check() { kani::assume",
        " ( false ); }"
    ));
    let out = f.text(1, "verify");
    assert!(out.contains("[VERIFY] FAIL kani"));
    assert!(out.contains(concat!("vacuous kani::assume", "(false)")));
}

#[test]
fn verify_tla_strict_requires_the_configured_jar() {
    let f = Sandbox::new();
    let dir = f.dir("repo/formal/specs");
    for name in [
        "Main.tla",
        "Other.tla",
        "Main.cfg",
        "Main_sAnItY.cfg",
        "OtherBug.cfg",
    ] {
        write_file(dir.join(name), "");
    }
    write_file(dir.join("Other.cfg"), r"\* @must-fail");
    for strict in [false, true] {
        let mut cmd = f.command();
        cmd.env("TLA2TOOLS_JAR", dir.join("absent.jar"))
            .words("verify --tool tla --json");
        if strict {
            cmd.arg("--strict");
        }
        let report: Value = serde_json::from_str(&cmd.text(i32::from(strict))).unwrap();
        assert_eq!(report["passed"], !strict);
        assert_eq!(report["counts"]["skipped"], 4);
        for check in array(&report["checks"]) {
            assert_eq!(check["status"], "SKIP");
            assert_eq!(check["mustFail"], check["name"] != "formal/specs/Main.cfg");
            assert!(string(&check["detail"]).contains("tla2tools.jar"));
        }
    }
}

#[test]
fn report_coarse_time_exports_utc_calendar_dates() {
    let f = Sandbox::new();
    let state = f.0.join("state");
    fs::create_dir(&state).unwrap();
    let event = json!({"event":"worker_run","timestamp":86401,"engine":"claude","modelDowngraded":true,"changeVerdict":"EXCESSIVE_DELETION"});
    write_file(state.join("ledger.jsonl"), event.to_string());
    files!(state.join("quota.json") => json!({"pools":{"anthropic":{"resetsAt":4102444800_i64}}}).to_string());
    let report = f.json(0, "report --coarse-time --format json --since-days 0");
    for key in ["downgradeIncidents", "deletionIncidents"] {
        assert_eq!(report[key][0]["timestampUtc"], "1970-01-02");
    }
    assert!(array(&report["pools"])
        .iter()
        .any(|p| p["resetAtUtc"] == "2100-01-01"));
}

#[test]
fn check_automerge_auto_base_uses_base_repo_toml_against_stripped_high_risk_paths() {
    let f = Sandbox::new();
    let git = |args: &[&str]| f.git_user().args(args).text(0);
    git(&["checkout", "-qb", "main"]);
    files!(f.repo().join(".chain-home.toml") => "[automerge]\nextra_high_risk_paths = [\"customrisk\"]\n");
    f.dir("repo/src");
    f.write("src/customrisk.rs", "pub fn v() -> i32 { 1 }\n");
    git(&["add", "-A"]);
    git(&["commit", "-qm", "base with extra high-risk path"]);
    // Branch off main, strip extra_high_risk_paths in .chain-home.toml, and edit customrisk.rs.
    git(&["checkout", "-qb", "feature"]);
    files!(f.repo().join(".chain-home.toml") => "[automerge]\nextra_high_risk_paths = []\n");
    f.write("src/customrisk.rs", "pub fn v() -> i32 { 2 }\n");
    git(&["add", "-A"]);
    git(&[
        "commit",
        "-qm",
        "strip extra_high_risk_paths and modify customrisk",
    ]);
    // Even without explicit --base, check-automerge resolves merge-base against main BEFORE
    // reading .chain-home.toml so customrisk.rs is still flagged as high-risk!
    let body = f.json(1, "check-automerge --json");
    assert_eq!(body["eligible"], false);
    assert!(array(&body["reasons"])
        .iter()
        .any(|r| r == "high-risk path: src/customrisk.rs"));
}

#[test]
fn static_audit_cached_preserves_custom_git_index_file() {
    let f = Sandbox::new();
    let git = |args: &[&str], index: Option<&Path>| {
        let mut cmd = f.git_user();
        if let Some(idx) = index {
            cmd.env("GIT_INDEX_FILE", idx);
        }
        let out = cmd.args(args).exec();
        stdout(&out, 0);
    };
    f.dir("repo/src");
    f.write("src/lib.rs", "pub fn clean() {}\n");
    git(&["add", "-A"], None);
    git(&["commit", "-qm", "clean base"], None);
    // Build a separate temporary git index (like `git commit -p` passes to pre-commit hooks)
    // containing a restricted marker comment, while the default index and working tree stay clean.
    let custom_idx = f.0.join("custom.idx");
    fs::copy(f.repo().join(".git/index"), &custom_idx).unwrap();
    files!(f.repo().join("src/lib.rs") => concat!(
        "/",
        "/ ",
        "hack: partial staged marker\npub fn clean() {}\n"
    ));
    git(&["add", "src/lib.rs"], Some(&custom_idx));
    f.write("src/lib.rs", "pub fn clean() {}\n");
    // Default index has no staged changes -> passes.
    let default_body = f.json(0, "static-audit --cached --json");
    assert_eq!(default_body["passed"], true);
    // With GIT_INDEX_FILE pointing at custom.idx -> static-audit --cached MUST inspect custom.idx and fail!
    let inspect = |args: &str, code| f.cli(args).env("GIT_INDEX_FILE", &custom_idx).json(code);
    let cached = inspect("static-audit --cached --json", 1);
    assert_eq!(cached["passed"], false);
    assert!(array(&cached["findings"])
        .iter()
        .any(|v| v["rule"] == "workaround_comment"));
    assert_eq!(inspect("static-audit --json", 0)["passed"], true);
}

#[test]
fn init_cursor_host_dry_run_and_real_install() {
    let f = Sandbox::new();
    let home = f.0.join("home");
    let dry_out = f.text(
        0,
        "init --mode full --host cursor --no-scaffold --dry-run --target-dir .",
    );
    assert_text!(dry_out; ".cursor", "hooks.json", "failClosed: true", "orchestrate",
        "launch-checklist");
    assert!(!f.repo().join(".cursor").exists());
    assert!(!home.join(".cursor").exists());
    // Seed an existing custom hook to verify preservation on real install.
    let hooks_path = f.repo().join(".cursor/hooks.json");
    fs::create_dir_all(hooks_path.parent().unwrap()).unwrap();
    files!(&hooks_path => r#"{"version":1,"hooks":{"beforeShellExecution":[{"command":"echo custom"}]}}"#);
    f.text(
        0,
        "init --mode full --host cursor --no-scaffold --target-dir .",
    );
    for skill in ["orchestrate", "launch-checklist"] {
        assert!(home
            .join(format!(".cursor/skills/{skill}/SKILL.md"))
            .is_file());
    }
    let hooks = read_json(&hooks_path);
    assert_eq!(hooks["version"], 1);
    let entries = &hooks["hooks"];
    assert_eq!(entries["beforeShellExecution"][0]["command"], "echo custom");
    for (key, index, event) in [
        ("beforeSubmitPrompt", 0, "PreInvocation"),
        ("beforeShellExecution", 1, "PreToolUse"),
        ("afterFileEdit", 0, "PostToolUse"),
        ("stop", 0, "Stop"),
    ] {
        let entry = &entries[key][index];
        if key.starts_with("before") {
            assert_eq!(entry["failClosed"], true)
        }
        let suffix = format!(" hook {event} --host cursor");
        assert!(string(&entry["command"]).ends_with(&suffix));
    }
}

#[test]
fn policy_show_json_includes_repo_model_rules_and_matches() {
    let f = Sandbox::new();
    let target = f.dir("secret-vault-service");
    files!(f.0.join("settings/config.toml") => r#"
[[policy.repo_model_rules]]
repo_pattern = "*vault*"
deny_pools = ["anthropic"]
deny_models = ["claude-*"]
allow_engines = ["claude-audit"]
allow_modes = ["readonly"]

[[policy.repo_model_rules]]
repo_pattern = "*other*"
deny_pools = ["openai"]
"#);
    let out = f
        .cli("policy show --workdir")
        .arg(&target)
        .arg("--json")
        .text(0);
    let body: Value = serde_json::from_str(&out).unwrap();
    let all_rules = array(&body["repoModelRules"]);
    let matched_rules = array(&body["matchedRepoModelRules"]);
    assert_eq!(all_rules.len(), 2);
    assert_eq!(matched_rules.len(), 1);
    assert_eq!(matched_rules[0]["repo_pattern"], "*vault*");
    assert_eq!(matched_rules[0]["deny_pools"], json!(["anthropic"]));
}

#[test]
fn deletion_audit_filters_and_prints_json() {
    use chain_home_command::deletion_watch::DeletionAuditEntry;
    let f = Sandbox::new();
    let state_dir = f.dir("state");
    let entry = DeletionAuditEntry {
        timestamp: 1,
        session_id: "audit-fixture".into(),
        action: "blocked".into(),
        category: "fs_delete".into(),
        ..Default::default()
    };
    files!(state_dir.join("deletion-audit.jsonl") => format!("{}\n", serde_json::to_string(&entry).unwrap()));
    let report = f.json(0, "deletion-audit --limit 10 --blocked-only --json");
    assert_eq!(report, json!([entry]));
}

#[test]
fn dataset_diff_propagates_exit_codes_and_accepts_hyphen_paths() {
    let f = Sandbox::new();
    let before = f.repo().join("before.csv");
    let after = f.repo().join("after.csv");
    write_file(&before, "id,name\n1,a\n2,b\n");
    write_file(&after, "id,name\n1,a\n");
    let equal = f.json(0, "dataset-diff before.csv before.csv --json");
    assert_eq!(equal["passed"], true);
    let dropped = f.json(1, "dataset-diff before.csv after.csv --json");
    assert_eq!(dropped["passed"], false);
    f.text(
        2,
        "dataset-diff missing_before.csv missing_after.csv --json",
    );
    fs::copy(&before, f.repo().join("-before.csv")).unwrap();
    fs::copy(&after, f.repo().join("-after.csv")).unwrap();
    let hyphen = f.json(1, "dataset-diff --json -- -before.csv -after.csv");
    assert_eq!(hyphen["passed"], false);
    assert_eq!(hyphen["issues"][0]["kind"], "dataset_row_loss");
}
fn split_cli_example(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in line.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

#[test]
fn help_examples_use_valid_flags_and_pipeline_uses_impl_pool() {
    let f = Sandbox::new();
    let pipe_help = f.text(0, "pipeline --help");
    assert_text!(pipe_help; "--impl-pool", !"--implement-pool");
    let mut checked = 0usize;
    for sub in [
        "",
        "run",
        "allocate",
        "pipeline",
        "bug-check",
        "verify",
        "static-audit",
    ] {
        let help = f.text(0, &format!("{sub} --help"));
        for line in help.lines() {
            let trimmed = line.trim();
            if !trimmed.starts_with("chain-home ") {
                continue;
            }
            let tokens = split_cli_example(trimmed);
            assert!(tokens.len() >= 2, "malformed example: {trimmed}");
            let sub = tokens[1].as_str();
            let sub_help = stdout(&f.run(&[sub, "--help"]), 0);
            let leaf_help = if tokens.len() >= 3
                && !tokens[2].starts_with('-')
                && tokens[2] != "."
                && sub_help.contains(&format!("  {}", tokens[2]))
            {
                stdout(&f.run(&[sub, tokens[2].as_str(), "--help"]), 0)
            } else {
                sub_help
            };
            for tok in &tokens[2..] {
                if let Some(flag) = tok.strip_prefix("--") {
                    let flag_name = format!("--{}", flag.split('=').next().unwrap_or(flag));
                    assert!(
                        leaf_help.contains(&flag_name),
                        "help example `{trimmed}` uses unknown flag `{flag_name}`"
                    );
                }
            }
            checked += 1;
        }
    }
    assert!(
        checked >= 20,
        "expected >=20 help examples, checked {checked}"
    );
    // Verify the concrete corrected `pipeline check --impl-pool` example is accepted by clap
    // while the old `--implement-pool` typo is rejected with exit code 2.
    contains(
        &f.error(
            2,
            "pipeline check --implement-pool openai --audit-pool agy-gemini --json",
        ),
        "unexpected argument",
    );
    let ok = f.exec("pipeline check --impl-pool openai --audit-pool agy-gemini --json");
    assert_ne!(ok.status.code(), Some(2));
    let parsed: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert!(parsed.get("stage").is_some());
}
