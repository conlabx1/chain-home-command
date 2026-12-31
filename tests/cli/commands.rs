use super::*;

#[test]
fn full_init_with_an_isolated_home_preserves_existing_host_settings() {
    let f = Sandbox::new();
    let home = f.0.join("home");
    let claude = home.join(".claude");
    fs::create_dir_all(&claude).unwrap();
    let settings = claude.join("settings.json");
    fs::write(&settings, r#"{"permissions":{"allow":["Read"]}}"#).unwrap();
    let args = [
        "init",
        "--mode",
        "full",
        "--host",
        "all",
        "--target-dir",
        ".",
    ];
    let preview = || {
        stdout(
            &f.command().args(args).arg("--dry-run").output().unwrap(),
            0,
        )
    };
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
    assert!(
        plan.contains("AGENTS.md 규칙 블록 추가")
            && plan.contains("<!-- CHAIN-HOME-START -->\n# Chain Home")
    );
    assert_eq!(
        fs::read_to_string(&settings).unwrap(),
        r#"{"permissions":{"allow":["Read"]}}"#
    );
    assert!(!f.repo().join("AGENTS.md").exists());
    assert!(!f.repo().join(".chain-home.toml").exists());
    assert!(!f.repo().join("docs").exists());
    assert!(!home.join(".agents").exists());
    assert!(!home.join(".gemini").exists());
    let settings_bin = f.0.join("settings").join("bin");
    assert!(!settings_bin.exists());
    stdout(&f.run(&args), 0);
    let content = fs::read(&settings).unwrap();
    let value: Value = serde_json::from_slice(&content).unwrap();
    assert_eq!(value["permissions"]["allow"], json!(["Read"]));
    let cmd = value["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    let session_cmd = value["hooks"]["SessionStart"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    let prompt_cmd = value["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    assert!(cmd.contains("hook PreToolUse --host claude"));
    assert!(session_cmd.ends_with(" hook SessionStart --host claude"));
    assert!(prompt_cmd.ends_with(" hook PreInvocation --host claude"));
    assert_eq!(value["hooks"].as_object().unwrap().len(), 3);
    assert!(cmd.ends_with(" hook PreToolUse --host claude"));
    assert!(plan
        .lines()
        .any(|line| line.trim_start() == format!("PreToolUse: {cmd}")));
    assert!(plan
        .lines()
        .any(|line| line.trim_start() == format!("SessionStart: {session_cmd}")));
    let binary = format!("chain-home{}", std::env::consts::EXE_SUFFIX);
    assert!(settings_bin.join(&binary).is_file());
    let gemini = home.join(".gemini").join("config");
    assert!(gemini
        .join("plugins")
        .join("chain-home")
        .join("bin")
        .join(&binary)
        .is_file());
    assert!(gemini
        .join("skills")
        .join("orchestrate")
        .join("SKILL.md")
        .is_file());
    let agents = f.repo().join("AGENTS.md");
    let first = fs::read(&agents).unwrap();
    stdout(&f.run(&args), 0);
    assert_eq!(fs::read(&agents).unwrap(), first);
    assert_eq!(fs::read(&settings).unwrap(), content);
    assert!(preview().is_empty());
    let previous = "before\n<!-- CHAIN-HOME-START -->\nold rules\n<!-- CHAIN-HOME-END -->\nafter\n";
    fs::write(&agents, previous).unwrap();
    let update = preview();
    assert!(
        update.contains("AGENTS.md 규칙 블록 갱신")
            && update.contains("<!-- CHAIN-HOME-START -->\n# Chain Home")
    );
    assert!(!update.contains("--host claude"));
    assert_eq!(fs::read_to_string(&agents).unwrap(), previous);
}

#[test]
fn init_can_skip_scaffold_and_start_with_auto_detect_disabled() {
    let f = Sandbox::new();
    let installed = stdout(
        &f.run(&["init", "--no-scaffold", "--opt-in", "--host", "claude"]),
        0,
    );
    assert!(!f.repo().join("docs").exists());
    assert_eq!(
        fs::read_to_string(f.0.join("settings").join("config.toml")).unwrap(),
        "[auto_detect]\nenabled = false\n"
    );
    let skill =
        f.0.join("home")
            .join(".claude")
            .join("skills")
            .join("orchestrate")
            .join("SKILL.md");
    assert!(installed.contains(skill.to_str().unwrap()));
    assert!(skill.is_file());
}

#[test]
fn full_init_replaces_stale_hook_binaries_without_force() {
    let f = Sandbox::new();
    let name = format!("chain-home{}", std::env::consts::EXE_SUFFIX);
    let binaries = [
        f.0.join("settings").join("bin").join(&name),
        [
            "home",
            ".gemini",
            "config",
            "plugins",
            "chain-home",
            "bin",
            name.as_str(),
        ]
        .into_iter()
        .fold(f.0.clone(), |p, s| p.join(s)),
    ];
    let args = ["init", "--mode", "full"];
    for path in &binaries {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "stale").unwrap();
    }
    let preview = stdout(
        &f.command().args(args).arg("--dry-run").output().unwrap(),
        0,
    );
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
    fs::write(&config, "exempt_paths = []\n").unwrap();
    let args = ["init", "--mode", "full", "--host", "claude"];
    let notice = stdout(&f.run(&args), 0);
    assert!(notice.contains("30개 미만") && notice.contains("touch .chain-home"));
    fs::write(f.repo().join(".chain-home"), "").unwrap();
    assert!(!stdout(&f.run(&args), 0).contains("touch .chain-home"));

    fs::remove_file(f.repo().join(".chain-home")).unwrap();
    fs::write(
        &config,
        "exempt_paths = []\n[auto_detect]\nenabled = false\n",
    )
    .unwrap();
    let notice = stdout(&f.run(&args), 0);
    assert!(notice.contains("자동 감지가 꺼져") && notice.contains("touch .chain-home"));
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
    let bin = f.0.join("bin");
    fs::create_dir(&bin).unwrap();
    let git = env::split_paths(&env::var_os("PATH").unwrap())
        .map(|dir| dir.join("git"))
        .find(|p| p.is_file())
        .unwrap();
    symlink(git, bin.join("git")).unwrap();
    let worker = bin.join("codex");
    fs::write(&worker,"#!/bin/sh\nset -eu\ntest \"$1\" = exec\nprintf 'text\\n' > feature.md\ngit add feature.md\ngit -c user.name=Test -c user.email=test@example.invalid commit -qm feature").unwrap();
    fs::set_permissions(worker, fs::Permissions::from_mode(0o700)).unwrap();
    let result = f
        .command()
        .env("PATH", &bin)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", f.0.join("gitconfig"))
        .args([
            "run",
            "--engine",
            "auto",
            "--mode",
            "write",
            "--workdir",
            ".",
            "--prompt",
            "edit",
        ])
        .output()
        .unwrap();
    let text = stdout(&result, 0);
    assert!(
        text.contains("[WORKER-CHANGE-VERDICT] CHANGES_DETECTED")
            && text.contains("[STATIC-DIFF-AUDIT] FAIL")
            && text.contains("feature.md [new_md]")
    );
    let events = fs::read_to_string(f.0.join("state/ledger.jsonl")).unwrap();
    let completed: Value = serde_json::from_str(events.lines().last().unwrap()).unwrap();
    assert_eq!(completed["engine"], "codex");
    assert_eq!(completed["changedFiles"], json!(["feature.md"]));
}

#[test]
fn audit_uses_the_index_or_merge_base_policy_for_the_requested_diff() {
    let f = Sandbox::new();
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .current_dir(f.repo())
            .env("GIT_CONFIG_GLOBAL", f.0.join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args(args)
            .output()
            .unwrap();
        stdout(&output, 0);
    };
    let policy = |id: &str| {
        fs::write(
            f.repo().join(".chain-home.toml"),
            format!("[[static_audit.custom_rules]]\nid='{id}'\npattern='^{id}$'\n"),
        )
        .unwrap();
    };
    let inspect = |args: &[&str], expected: &str| {
        let report: Value = serde_json::from_str(&stdout(&f.run(args), 1)).unwrap();
        let audit = report.get("audit").unwrap_or(&report);
        let findings = audit["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1, "{report}");
        assert_eq!(findings[0]["rule"], expected);
        assert_eq!(findings[0]["path"], "code.rs");
    };
    policy("base");
    git(&["add", "."]);
    git(&["commit", "-qm", "base"]);
    git(&["branch", "baseline"]);
    policy("index");
    fs::write(f.repo().join("code.rs"), "base\nindex\nworking\n").unwrap();
    git(&["add", "."]);
    policy("working");
    inspect(&["static-audit", "--json"], "working");
    inspect(&["static-audit", "--cached", "--json"], "index");
    inspect(&["check-automerge", "--cached", "--json"], "index");
    inspect(&["check-automerge", "--json"], "base");
    git(&["commit", "-qm", "feature"]);
    inspect(
        &["check-automerge", "--base", "baseline...HEAD", "--json"],
        "base",
    );
    inspect(
        &["check-automerge", "--base", "baseline^{tree}", "--json"],
        "base",
    );
}

#[test]
fn missing_git_policy_does_not_fall_back_to_untracked_toml() {
    let f = Sandbox::new();
    fs::write(f.repo().join(".chain-home.toml"), "invalid = [").unwrap();
    assert_eq!(f.run(&["static-audit"]).status.code(), Some(2));
    assert!(stdout(&f.run(&["static-audit", "--cached"]), 0).contains("PASS"));
    let report = stdout(&f.run(&["check-automerge"]), 1);
    assert!(report.contains("MANUAL_REVIEW_REQUIRED"));
    assert!(report.contains("high-risk path: .chain-home.toml"));
}

#[test]
fn untracked_binary_and_oversized_files_each_require_manual_review() {
    for (name, contents, reason) in [
        ("binary.bin", b"left\0right".to_vec(), "binary"),
        ("large.dat", vec![b'a'; 512 * 1024 + 1], "too_large"),
    ] {
        let f = Sandbox::new();
        fs::write(f.repo().join(name), contents).unwrap();
        let report = stdout(&f.run(&["check-automerge"]), 1);
        assert!(report.contains("MANUAL_REVIEW_REQUIRED (1 files, 0 lines)"));
        assert!(report.contains(&format!(
            "unscanned file (binary or exceeds size limit): {name}"
        )));
        let text = stdout(&f.run(&["static-audit"]), 1);
        assert!(text.contains("[STATIC-DIFF-AUDIT] FAIL"));
        assert!(text.contains("검사 범위: 스캔 0건, 제외 1건"));
        assert!(text.contains(&format!("- {name} ({reason})")));
        let data: Value =
            serde_json::from_str(&stdout(&f.run(&["static-audit", "--json"]), 1)).unwrap();
        assert_eq!(data["passed"], false);
        assert_eq!(data["scanned_files"], 0);
        assert_eq!(data["coverage_complete"], false);
        assert_eq!(data["skip_reasons"][reason], 1);
        assert_eq!(
            data["skipped_files"],
            json!([{"path": name, "reason": reason}])
        );
        // Manual CLI inspection with --allow-skipped exits 0 when findings are empty.
        let allowed_data: Value = serde_json::from_str(&stdout(
            &f.run(&["static-audit", "--allow-skipped", "--json"]),
            0,
        ))
        .unwrap();
        assert_eq!(allowed_data["passed"], false);
        assert_eq!(allowed_data["coverage_complete"], false);
        assert_eq!(allowed_data["findings"], json!([]));
    }
}

#[test]
fn static_audit_text_truncates_skipped_files_list_beyond_ten() {
    let f = Sandbox::new();
    fs::write(f.repo().join("clean.rs"), "fn ok() {}\n").unwrap();
    for i in 0..12 {
        fs::write(f.repo().join(format!("bin_{i:02}.dat")), b"a\0b").unwrap();
    }
    let text = stdout(&f.run(&["static-audit"]), 1);
    assert!(text.contains("[STATIC-DIFF-AUDIT] FAIL"));
    assert!(text.contains("검사 범위: 스캔 1건, 제외 12건 (binary=12)"));
    assert!(text.contains("- bin_00.dat (binary)"));
    assert!(text.contains("- bin_09.dat (binary)"));
    assert!(!text.contains("- bin_10.dat (binary)"));
    assert!(text.contains("... (+2 more)"));
    let data: Value =
        serde_json::from_str(&stdout(&f.run(&["static-audit", "--json"]), 1)).unwrap();
    assert_eq!(data["passed"], false);
    assert_eq!(data["scanned_files"], 1);
    assert_eq!(data["coverage_complete"], false);
    assert_eq!(data["skipped_files"].as_array().unwrap().len(), 12);
    assert_eq!(data["skip_reasons"]["binary"], 12);
    stdout(&f.run(&["static-audit", "--allow-skipped"]), 0);
}

#[test]
fn report_exports_anonymized_json_markdown_and_text_without_paths_or_ids() {
    let f = Sandbox::new();
    let state = f.0.join("state");
    fs::create_dir_all(&state).unwrap();
    let now = chain_home_command::ledger::now();
    let event = json!({
        "event":"worker_run", "timestamp":now, "engine":"claude", "mode":"write",
        "modelDowngraded":true, "requestedModel":"claude-opus-6-0", "actualModel":"claude-opus-5-5",
        "changeVerdict":"EXCESSIVE_DELETION", "durationSec":3.5, "runId":"private-run",
        "workdir":f.repo(), "branch":"private-branch", "conversationId":"private-chat",
        "changedFiles":["private-file"], "detail":{"prompt":"private-prompt"}
    });
    fs::write(state.join("ledger.jsonl"), event.to_string()).unwrap();
    let cache = json!({"pools":{"anthropic":{
        "cooldownUntil":now+3600,"resetsAt":now+3600,"note":"private-note"
    }}});
    fs::write(state.join("quota.json"), cache.to_string()).unwrap();
    let markdown = stdout(&f.run(&["report"]), 0);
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
    let text = stdout(&f.run(&["report", "--format", "text"]), 0);
    assert!(text.contains("모델 강등 1건"));
    let json = stdout(&f.run(&["report", "--format", "json"]), 0);
    for body in [&markdown, &text, &json] {
        assert!(!body.contains("private-"));
        assert!(!body.contains("chain-home-cli-"));
        assert!(body.contains("claude"));
    }
    let report: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(report["schemaVersion"], "1");
    assert_eq!(report["chainHomeVersion"], env!("CARGO_PKG_VERSION"));
    assert_eq!(report["windowDays"], 30);
    assert_eq!(report["totals"]["poolsInCooldown"], 1);
    assert_eq!(report["totals"]["deletionGuards"], 1);
    assert_eq!(report["byEngine"][0]["avgDurationSec"], 3.5);
    assert_eq!(
        report["downgradeIncidents"][0]["actualModel"],
        "claude-opus-5-5"
    );
    let export = f.run(&[
        "report",
        "--since-days",
        "0",
        "--pool",
        " Anthropic ",
        "--engine",
        " CLAUDE ",
        "--format",
        "json",
        "--output",
        "exports/run.json",
    ]);
    assert!(stdout(&export, 0).is_empty());
    let saved = fs::read(f.repo().join("exports/run.json")).unwrap();
    let data: Value = serde_json::from_slice(&saved).unwrap();
    assert!(data["windowDays"].is_null());
    assert_eq!(data["totals"], report["totals"]);
    assert_eq!(data["pools"].as_array().unwrap().len(), 1);
    fs::write(
        f.repo().join(".chain-home.toml"),
        "protected_paths = [{path='protected'}]",
    )
    .unwrap();
    let blocked = f.run(&["report", "--output", "protected/new/report.md"]);
    assert!(stdout(&blocked, 2).is_empty());
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("protected"));
    assert!(!f.repo().join("protected").exists());
}

#[cfg(unix)]
#[test]
fn report_rejects_protected_paths_on_both_sides_of_symlinks() {
    use std::os::unix::fs::symlink;
    let f = Sandbox::new();
    fs::write(
        f.0.join("settings/config.toml"),
        "protected_paths = [{path='private'}]",
    )
    .unwrap();
    let private = f.repo().join("private");
    fs::create_dir(&private).unwrap();
    fs::write(private.join("existing"), "original").unwrap();
    symlink(private.join("existing"), f.repo().join("link")).unwrap();
    symlink(&private, f.repo().join("alias")).unwrap();
    symlink(f.repo(), private.join("outside")).unwrap();
    for target in ["link", "alias/nested/file", "private/outside/public"] {
        let out = f.run(&["report", "--output", target]);
        assert!(stdout(&out, 2).is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("protected"));
    }
    assert_eq!(
        fs::read_to_string(private.join("existing")).unwrap(),
        "original"
    );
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
    fs::write(&agents, "Repository instructions\n").unwrap();
    args.pop();
    stdout(&f.run(&args), 0);
    assert!(lock.is_file());
    let body = fs::read_to_string(&agents).unwrap();
    assert!(body.starts_with("Repository instructions\n"));
    assert!(body.contains("# Chain Home Command 작업 규칙"));
    assert!(
        body.contains("--exclude-pool") && body.contains("chain-home report --format markdown")
    );
    let config_body = fs::read_to_string(&config).unwrap();
    let repo_body = fs::read_to_string(&repo).unwrap();
    let global: toml::Value = toml::from_str(&config_body).unwrap();
    let project: toml::Value = toml::from_str(&repo_body).unwrap();
    assert_eq!(global["engines"].as_table().unwrap().len(), 10);
    assert_eq!(
        project["deletion_guard"]["max_deleted_files"].as_integer(),
        Some(1)
    );
    assert!(stdout(&f.run(&args), 0).is_empty());
    assert_eq!(fs::read_to_string(&agents).unwrap(), body);
    assert!(!f.repo().join(".chain-home.toml").exists());
    for path in [&config, &repo] {
        fs::write(path, "# keep").unwrap();
    }
    stdout(&f.run(&args), 0);
    for path in [&config, &repo] {
        assert_eq!(fs::read_to_string(path).unwrap(), "# keep");
    }
    args.push("--force");
    stdout(&f.run(&args), 0);
    assert_eq!(fs::read_to_string(config).unwrap(), config_body);
    assert_eq!(fs::read_to_string(repo).unwrap(), repo_body);
    assert!(!hooks.exists());
}

#[test]
fn report_uses_configured_pools_and_rejects_invalid_config_without_echoing_it() {
    let f = Sandbox::new();
    let state = f.0.join("state");
    fs::create_dir_all(&state).unwrap();
    let e = json!({"event":"worker_model_downgrade","engine":"private-engine","timestamp":1});
    fs::write(state.join("ledger.jsonl"), e.to_string()).unwrap();
    let config = f.0.join("settings/config.toml");
    fs::write(
        &config,
        "[engines.private-engine]\ncommand='unused'\nprovider_pool='local'\n",
    )
    .unwrap();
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
    assert_eq!(data["totals"]["modelDowngrades"], 1);
    assert_eq!(data["totals"]["completedRuns"], 0);
    assert_eq!(data["pools"][0]["pool"], "local");
    fs::write(&config, "[private-value").unwrap();
    let failed = f.run(&args);
    assert!(stdout(&failed, 2).is_empty());
    let message = String::from_utf8_lossy(&failed.stderr);
    assert!(message.contains("configuration"));
    assert!(!message.contains("private-value") && !message.contains("chain-home-cli-"));
}

#[test]
fn provider_neutral_requires_agent_lock_for_every_lite_host() {
    for host in ["all", "claude", "codex", "antigravity"] {
        let f = Sandbox::new();
        fs::create_dir(f.0.join("settings/init-agents.lock")).unwrap();
        let failed = f.run(&[
            "init",
            "--provider-neutral",
            "--mode",
            "lite",
            "--host",
            host,
        ]);
        assert!(stdout(&failed, 2).is_empty());
        assert!(!f.repo().join("AGENTS.md").exists());
        assert!(!f.repo().join(".chain-home.example.toml").exists());
        assert!(!f.0.join("settings/config.multi-provider.toml").exists());
    }
}

#[test]
fn verify_empty_repo_reports_zero_checks() {
    let f = Sandbox::new();
    let out = stdout(&f.run(&["verify"]), 0);
    assert!(out.contains("형식 검증 명세가 없습니다."));
    assert!(out.contains("[VERIFY-METRICS]\nspecs_passed=0\nspecs_failed=0\nspecs_skipped=0"));
    let report: Value =
        serde_json::from_str(&stdout(&f.run(&["verify", ".", "--strict", "--json"]), 0)).unwrap();
    assert_eq!(
        report,
        json!({"passed":true,"strict":true,"checks":[],"counts":{"passed":0,"failed":0,"skipped":0}})
    );
}

#[test]
fn verify_lean_rejects_unproved_theorems_before_build() {
    let f = Sandbox::new();
    let dir = f.repo().join("proofs/demo");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("lakefile.toml"), "name = \"demo\"").unwrap();
    fs::write(
        dir.join("Test.lean"),
        concat!("-- sorry\n/- admit -/\ntheorem t : True := by ", "sorry"),
    )
    .unwrap();
    let out = stdout(&f.run(&["verify"]), 1);
    assert!(out.contains("[VERIFY] FAIL lean proofs/demo"));
    assert!(out.contains("Test.lean:3 disallowed sorry"));
}

#[test]
fn verify_kani_rejects_vacuous_proofs_before_execution() {
    let f = Sandbox::new();
    fs::create_dir_all(f.repo().join("tests")).unwrap();
    fs::write(f.repo().join("Cargo.toml"), "[package]").unwrap();
    fs::write(
        f.repo().join("tests/proofs.rs"),
        concat!(
            "  # [ kani::proof ]\nfn check() { kani::assume",
            " ( false ); }"
        ),
    )
    .unwrap();
    let out = stdout(&f.run(&["verify"]), 1);
    assert!(out.contains("[VERIFY] FAIL kani"));
    assert!(out.contains(concat!("vacuous kani::assume", "(false)")));
}

#[test]
fn verify_tla_strict_requires_the_configured_jar() {
    let f = Sandbox::new();
    let dir = f.repo().join("formal/specs");
    fs::create_dir_all(&dir).unwrap();
    for name in [
        "Main.tla",
        "Other.tla",
        "Main.cfg",
        "Main_sAnItY.cfg",
        "OtherBug.cfg",
    ] {
        fs::write(dir.join(name), "").unwrap();
    }
    fs::write(dir.join("Other.cfg"), r"\* @must-fail").unwrap();
    for strict in [false, true] {
        let mut cmd = f.command();
        cmd.env("TLA2TOOLS_JAR", dir.join("absent.jar"))
            .args(["verify", "--tool", "tla", "--json"]);
        if strict {
            cmd.arg("--strict");
        }
        let report: Value =
            serde_json::from_str(&stdout(&cmd.output().unwrap(), i32::from(strict))).unwrap();
        assert_eq!(report["passed"], !strict);
        assert_eq!(report["counts"]["skipped"], 4);
        for check in report["checks"].as_array().unwrap() {
            assert_eq!(check["status"], "SKIP");
            assert_eq!(check["mustFail"], check["name"] != "formal/specs/Main.cfg");
            assert!(check["detail"].as_str().unwrap().contains("tla2tools.jar"));
        }
    }
}

#[test]
fn report_coarse_time_exports_utc_calendar_dates() {
    let f = Sandbox::new();
    let state = f.0.join("state");
    fs::create_dir(&state).unwrap();
    let event = json!({"event":"worker_run","timestamp":86401,"engine":"claude","modelDowngraded":true,"changeVerdict":"EXCESSIVE_DELETION"});
    fs::write(state.join("ledger.jsonl"), event.to_string()).unwrap();
    fs::write(
        state.join("quota.json"),
        json!({"pools":{"anthropic":{"resetsAt":4102444800_i64}}}).to_string(),
    )
    .unwrap();
    let out = stdout(
        &f.run(&[
            "report",
            "--coarse-time",
            "--format",
            "json",
            "--since-days",
            "0",
        ]),
        0,
    );
    let report: Value = serde_json::from_str(&out).unwrap();
    for key in ["downgradeIncidents", "deletionIncidents"] {
        assert_eq!(report[key][0]["timestampUtc"], "1970-01-02");
    }
    assert!(report["pools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["resetAtUtc"] == "2100-01-01"));
}

#[test]
fn check_automerge_auto_base_uses_base_repo_toml_against_stripped_high_risk_paths() {
    let f = Sandbox::new();
    let git = |args: &[&str]| {
        let output = f
            .isolated("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args(args)
            .output()
            .unwrap();
        stdout(&output, 0);
    };
    git(&["checkout", "-qb", "main"]);
    fs::write(
        f.repo().join(".chain-home.toml"),
        "[automerge]\nextra_high_risk_paths = [\"customrisk\"]\n",
    )
    .unwrap();
    fs::create_dir_all(f.repo().join("src")).unwrap();
    fs::write(
        f.repo().join("src/customrisk.rs"),
        "pub fn v() -> i32 { 1 }\n",
    )
    .unwrap();
    git(&["add", "-A"]);
    git(&["commit", "-qm", "base with extra high-risk path"]);

    // Branch off main, strip extra_high_risk_paths in .chain-home.toml, and edit customrisk.rs.
    git(&["checkout", "-qb", "feature"]);
    fs::write(
        f.repo().join(".chain-home.toml"),
        "[automerge]\nextra_high_risk_paths = []\n",
    )
    .unwrap();
    fs::write(
        f.repo().join("src/customrisk.rs"),
        "pub fn v() -> i32 { 2 }\n",
    )
    .unwrap();
    git(&["add", "-A"]);
    git(&[
        "commit",
        "-qm",
        "strip extra_high_risk_paths and modify customrisk",
    ]);

    // Even without explicit --base, check-automerge resolves merge-base against main BEFORE
    // reading .chain-home.toml so customrisk.rs is still flagged as high-risk!
    let res = f.run(&["check-automerge", "--json"]);
    let body: Value = serde_json::from_str(&stdout(&res, 1)).unwrap();
    assert_eq!(body["eligible"], false);
    assert!(body["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "high-risk path: src/customrisk.rs"));
}

#[test]
fn static_audit_cached_preserves_custom_git_index_file() {
    let f = Sandbox::new();
    let git = |args: &[&str], index: Option<&Path>| {
        let mut cmd = f.isolated("git");
        cmd.args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
        ]);
        if let Some(idx) = index {
            cmd.env("GIT_INDEX_FILE", idx);
        }
        let out = cmd.args(args).output().unwrap();
        stdout(&out, 0);
    };
    fs::create_dir_all(f.repo().join("src")).unwrap();
    fs::write(f.repo().join("src/lib.rs"), "pub fn clean() {}\n").unwrap();
    git(&["add", "-A"], None);
    git(&["commit", "-qm", "clean base"], None);

    // Build a separate temporary git index (like `git commit -p` passes to pre-commit hooks)
    // containing a restricted marker comment, while the default index and working tree stay clean.
    let custom_idx = f.0.join("custom.idx");
    fs::copy(f.repo().join(".git/index"), &custom_idx).unwrap();
    fs::write(
        f.repo().join("src/lib.rs"),
        concat!(
            "/",
            "/ ",
            "hack: partial staged marker\npub fn clean() {}\n"
        ),
    )
    .unwrap();
    git(&["add", "src/lib.rs"], Some(&custom_idx));
    fs::write(f.repo().join("src/lib.rs"), "pub fn clean() {}\n").unwrap();

    // Default index has no staged changes -> passes.
    let default_res = f.run(&["static-audit", "--cached", "--json"]);
    let default_body: Value = serde_json::from_str(&stdout(&default_res, 0)).unwrap();
    assert_eq!(default_body["passed"], true);

    // With GIT_INDEX_FILE pointing at custom.idx -> static-audit --cached MUST inspect custom.idx and fail!
    let custom_res = f
        .command()
        .env("GIT_INDEX_FILE", &custom_idx)
        .args(["static-audit", "--cached", "--json"])
        .output()
        .unwrap();
    let custom_body: Value = serde_json::from_str(&stdout(&custom_res, 1)).unwrap();
    assert_eq!(custom_body["passed"], false);
    assert!(custom_body["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| finding["rule"] == "workaround_comment"));

    // Non-cached static-audit still strips GIT_INDEX_FILE and passes on clean worktree.
    let non_cached = f
        .command()
        .env("GIT_INDEX_FILE", &custom_idx)
        .args(["static-audit", "--json"])
        .output()
        .unwrap();
    let non_cached_body: Value = serde_json::from_str(&stdout(&non_cached, 0)).unwrap();
    assert_eq!(non_cached_body["passed"], true);
}

#[test]
fn init_cursor_host_dry_run_and_real_install() {
    let f = Sandbox::new();
    let home = f.0.join("home");
    let dry_out = stdout(
        &f.run(&[
            "init",
            "--mode",
            "full",
            "--host",
            "cursor",
            "--no-scaffold",
            "--dry-run",
            "--target-dir",
            ".",
        ]),
        0,
    );
    assert!(dry_out.contains(".cursor"));
    assert!(dry_out.contains("hooks.json"));
    assert!(dry_out.contains("failClosed: true"));
    assert!(dry_out.contains("orchestrate"));
    assert!(dry_out.contains("launch-checklist"));
    assert!(!f.repo().join(".cursor").exists());
    assert!(!home.join(".cursor").exists());

    // Seed an existing custom hook to verify preservation on real install.
    let hooks_path = f.repo().join(".cursor").join("hooks.json");
    fs::create_dir_all(hooks_path.parent().unwrap()).unwrap();
    fs::write(
        &hooks_path,
        r#"{"version":1,"hooks":{"beforeShellExecution":[{"command":"echo custom"}]}}"#,
    )
    .unwrap();

    stdout(
        &f.run(&[
            "init",
            "--mode",
            "full",
            "--host",
            "cursor",
            "--no-scaffold",
            "--target-dir",
            ".",
        ]),
        0,
    );
    assert!(home
        .join(".cursor")
        .join("skills")
        .join("orchestrate")
        .join("SKILL.md")
        .is_file());
    assert!(home
        .join(".cursor")
        .join("skills")
        .join("launch-checklist")
        .join("SKILL.md")
        .is_file());
    let hooks: Value = serde_json::from_slice(&fs::read(&hooks_path).unwrap()).unwrap();
    assert_eq!(hooks["version"], 1);
    assert_eq!(hooks["hooks"]["beforeSubmitPrompt"][0]["failClosed"], true);
    assert!(hooks["hooks"]["beforeSubmitPrompt"][0]["command"]
        .as_str()
        .unwrap()
        .ends_with(" hook PreInvocation --host cursor"));
    assert_eq!(
        hooks["hooks"]["beforeShellExecution"][0]["command"],
        "echo custom"
    );
    assert_eq!(
        hooks["hooks"]["beforeShellExecution"][1]["failClosed"],
        true
    );
    assert!(hooks["hooks"]["beforeShellExecution"][1]["command"]
        .as_str()
        .unwrap()
        .ends_with(" hook PreToolUse --host cursor"));
    assert!(hooks["hooks"]["afterFileEdit"][0]["command"]
        .as_str()
        .unwrap()
        .ends_with(" hook PostToolUse --host cursor"));
    assert!(hooks["hooks"]["stop"][0]["command"]
        .as_str()
        .unwrap()
        .ends_with(" hook Stop --host cursor"));
}

#[test]
fn policy_show_json_includes_repo_model_rules_and_matches() {
    let f = Sandbox::new();
    let target = f.0.join("secret-vault-service");
    fs::create_dir_all(&target).unwrap();
    fs::write(
        f.0.join("settings").join("config.toml"),
        r#"
[[policy.repo_model_rules]]
repo_pattern = "*vault*"
deny_pools = ["anthropic"]
deny_models = ["claude-*"]
allow_engines = ["claude-audit"]
allow_modes = ["readonly"]

[[policy.repo_model_rules]]
repo_pattern = "*other*"
deny_pools = ["openai"]
"#,
    )
    .unwrap();

    let out = stdout(
        &f.run(&[
            "policy",
            "show",
            "--workdir",
            target.to_str().unwrap(),
            "--json",
        ]),
        0,
    );
    let body: Value = serde_json::from_str(&out).unwrap();
    let all_rules = body["repoModelRules"].as_array().unwrap();
    let matched_rules = body["matchedRepoModelRules"].as_array().unwrap();
    assert_eq!(all_rules.len(), 2);
    assert_eq!(matched_rules.len(), 1);
    assert_eq!(matched_rules[0]["repo_pattern"], "*vault*");
    assert_eq!(matched_rules[0]["deny_pools"], json!(["anthropic"]));
}

#[cfg(unix)]
#[test]
fn fault_inject_cli_supports_stratified_seed_salt_and_canary_fail_closed() {
    let f = Sandbox::new();
    let body = "pub fn check(a: i32, b: i32) -> bool {\n    a == 1 && b == 2\n}\n";
    fs::write(f.repo().join("auth.rs"), body).unwrap();
    fs::write(f.repo().join("notes.rs"), body).unwrap();

    let ok_out = f.run(&[
        "fault-inject",
        ".",
        "--file",
        "auth.rs",
        "--file",
        "notes.rs",
        "--cmd",
        "exit 0",
        "--max-mutants",
        "4",
        "--stratified",
        "--seed",
        "42",
        "--fresh-salt-pct",
        "25",
        "--canary-cmd",
        "grep -q __chain_home_canary_invalid_ auth.rs && exit 1 || exit 0",
        "--json",
    ]);
    let ok_json: Value = serde_json::from_str(&stdout(&ok_out, 0)).unwrap();
    assert_eq!(ok_json["canaryPassed"], true);
    assert_eq!(ok_json["seedUsed"], 42);
    assert_eq!(ok_json["freshSaltCount"], 1);
    assert_eq!(ok_json["compileErrors"], 0);

    let bad_canary = f.run(&[
        "fault-inject",
        ".",
        "--file",
        "auth.rs",
        "--cmd",
        "exit 0",
        "--canary-cmd",
        "exit 0",
        "--json",
    ]);
    let bad_json: Value = serde_json::from_str(&stdout(&bad_canary, 2)).unwrap();
    assert_eq!(bad_json["canaryPassed"], false);
}

#[test]
fn garden_cli_json_includes_fast_readiness_summary() {
    let f = Sandbox::new();
    fs::write(f.repo().join("README.md"), "# Demo\n").unwrap();
    let out = f.run(&["garden", ".", "--days", "7", "--json"]);
    let body: Value = serde_json::from_str(&stdout(&out, 0)).unwrap();
    assert_eq!(body["summary"]["readinessLevel"], 0);
    assert_eq!(body["readiness"]["provenLevel"], 0);
    assert!(body["readiness"]["notProven"].as_u64().unwrap() >= 1);
}

#[test]
fn v36_readiness_advise_arena_trail_and_help_examples_cli() {
    let f = Sandbox::new();
    fs::create_dir_all(f.repo().join("src")).unwrap();
    fs::write(f.repo().join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    let git = |args: &[&str]| {
        let out = f
            .isolated("git")
            .args([
                "-c",
                "user.name=Example",
                "-c",
                "user.email=example@example.invalid",
            ])
            .args(args)
            .output()
            .unwrap();
        stdout(&out, 0)
    };
    git(&["add", "-A"]);
    git(&["commit", "-qm", "initial"]);
    let sha = git(&["rev-parse", "--short", "HEAD"]);
    let short_sha = sha.trim();

    // 1. readiness <tmp_repo> --mode fast --seal --json (clean repo succeeds; dirty repo refuses --seal)
    let rd_out = f.run(&[
        "readiness",
        f.repo().to_str().unwrap(),
        "--mode",
        "fast",
        "--seal",
        "--json",
    ]);
    let rd: Value = serde_json::from_str(&stdout(&rd_out, 0)).unwrap();
    assert_eq!(rd["mode"], "fast");
    assert_eq!(rd["provenLevel"], 0);
    assert_eq!(rd["worktreeDirty"], false);
    assert!(rd["seal"]["signature"].as_str().is_some());
    assert!(rd["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["id"] == "verify.isolated_replay" && c["verdict"] == "not_proven"));

    fs::write(f.repo().join("uncommitted.txt"), "dirty\n").unwrap();
    let rd_dirty_seal = f.run(&[
        "readiness",
        f.repo().to_str().unwrap(),
        "--mode",
        "fast",
        "--seal",
        "--json",
    ]);
    assert_ne!(rd_dirty_seal.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&rd_dirty_seal.stderr).contains("dirty git worktree"));
    fs::remove_file(f.repo().join("uncommitted.txt")).unwrap();

    // Configure both openai and agy-gemini deep engines in temp config.
    fs::write(
        f.0.join("settings/config.toml"),
        r#"
[engines.codex-deep]
kind = "cli"
tier = "deep"
provider_pool = "openai"
command = "codex"
priority = 0

[engines.agy-deep]
kind = "cli"
tier = "deep"
provider_pool = "agy-gemini"
command = "agy"
priority = 1

[engines.claude-judge]
kind = "cli"
tier = "deep"
provider_pool = "anthropic"
command = "claude"
args = ["-p", "--no-session-persistence"]
priority = 2
"#,
    )
    .unwrap();

    // 2. advise --question 'check design' --caller-pool openai --dry-run --json
    let adv_out = f.run(&[
        "advise",
        "--question",
        "check design",
        "--caller-pool",
        "openai",
        "--dry-run",
        "--json",
    ]);
    let adv: Value = serde_json::from_str(&stdout(&adv_out, 0)).unwrap();
    assert_eq!(adv["vendorDiverse"], true);
    assert_eq!(adv["callerFamily"], "openai");
    assert_eq!(adv["vendorFamily"], "google");
    assert_eq!(adv["engine"], "agy-deep");

    // 3. arena plan --task 'compare designs' --candidates 2 --json
    let ar_out = f.run(&[
        "arena",
        "plan",
        "--task",
        "compare designs",
        "--candidates",
        "2",
        "--json",
    ]);
    let ar: Value = serde_json::from_str(&stdout(&ar_out, 0)).unwrap();
    let cands = ar["candidates"].as_array().unwrap();
    assert_eq!(cands.len(), 2);
    assert_ne!(cands[0]["vendorFamily"], cands[1]["vendorFamily"]);
    assert_eq!(ar["judge"]["vendorDiverse"], true);

    // 4. trail log + trail verify --json (formula neutralization + real commit/file ref)
    let ev = format!("commit {short_sha} file:src/lib.rs");
    stdout(
        &f.run(&[
            "trail",
            "log",
            "--file",
            "decisions.tsv",
            "--phase",
            "implement",
            "--decision",
            "=cmd()",
            "--why",
            "audit trail",
            "--evidence",
            &ev,
            "--result",
            "ok",
        ]),
        0,
    );
    let tsv = fs::read_to_string(f.repo().join("decisions.tsv")).unwrap();
    assert!(tsv.contains("'=cmd()"), "expected formula neutralization");
    let tv_out = f.run(&[
        "trail",
        "verify",
        "--file",
        "decisions.tsv",
        "--workdir",
        ".",
        "--json",
    ]);
    let tv: Value = serde_json::from_str(&stdout(&tv_out, 0)).unwrap();
    assert_eq!(tv["passed"], true);
    assert_eq!(tv["rowsChecked"], 1);
    assert_eq!(tv["issues"], json!([]));
    assert_eq!(tv["unverifiedRefs"], json!([]));

    // 5. readiness --help and advise --help contain 예시:
    assert!(stdout(&f.run(&["readiness", "--help"]), 0).contains("예시:"));
    assert!(stdout(&f.run(&["advise", "--help"]), 0).contains("예시:"));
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
    let pipe_help = stdout(&f.run(&["pipeline", "--help"]), 0);
    assert!(pipe_help.contains("--impl-pool"));
    assert!(!pipe_help.contains("--implement-pool"));

    let subcommands: &[&[&str]] = &[
        &["--help"],
        &["run", "--help"],
        &["allocate", "--help"],
        &["pipeline", "--help"],
        &["readiness", "--help"],
        &["advise", "--help"],
        &["arena", "--help"],
        &["trail", "--help"],
        &["bug-check", "--help"],
        &["fault-inject", "--help"],
        &["bisect", "--help"],
        &["verify", "--help"],
        &["static-audit", "--help"],
    ];

    let mut checked = 0usize;
    for args in subcommands {
        let help = stdout(&f.run(args), 0);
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
    let bad = f.run(&[
        "pipeline",
        "check",
        "--implement-pool",
        "openai",
        "--audit-pool",
        "agy-gemini",
        "--json",
    ]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("unexpected argument"));

    let ok = f.run(&[
        "pipeline",
        "check",
        "--impl-pool",
        "openai",
        "--audit-pool",
        "agy-gemini",
        "--json",
    ]);
    assert_ne!(ok.status.code(), Some(2));
    let parsed: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert!(parsed.get("stage").is_some());
}
