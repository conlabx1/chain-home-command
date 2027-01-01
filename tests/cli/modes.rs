use super::*;

fn capture_tool(f: &Sandbox, name: &str, out_file: &Path) -> PathBuf {
    let dir = f.0.join("bin");
    fs::create_dir_all(&dir).unwrap();
    shell_tool(
        dir.join(name),
        &format!("printf '%s\\n' \"$@\" > {out_file:?}\ncat >/dev/null || true\necho ok",),
    )
}

fn read_captured_argv(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
fn modes_cli_show_toggle_clear_and_json() {
    let f = Sandbox::new();
    let initial = json_output(f.run(&["modes", "--json"]));
    assert_eq!(initial["claudeUltracode"], false);
    assert_eq!(initial["gptAstraPersistent"], false);
    assert_eq!(initial["updatedAt"], 0);

    let text = stdout(&f.run(&["modes"]), 0);
    assert!(text.contains("Claude UltraCode: OFF"), "{text}");
    assert!(text.contains("GPT Astra Persistent: OFF"), "{text}");
    assert!(
        text.contains("Persistent 자동 감지 모델: gpt-6.3-astra"),
        "{text}"
    );

    let on_ultra = json_output(f.run(&["modes", "--claude-ultracode", "on", "--json"]));
    assert_eq!(on_ultra["claudeUltracode"], true);
    assert_eq!(on_ultra["gptAstraPersistent"], false);
    assert!(on_ultra["updatedAt"].as_i64().unwrap() > 0);

    let on_both = json_output(f.run(&["modes", "--gpt-persistent", "on", "--json"]));
    assert_eq!(on_both["claudeUltracode"], true);
    assert_eq!(on_both["gptAstraPersistent"], true);

    let off_persistent = json_output(f.run(&["modes", "--gpt-astra-persistent", "off", "--json"]));
    assert_eq!(off_persistent["gptAstraPersistent"], false);
    let on_both = json_output(f.run(&["modes", "--gpt-astra-persistent", "on", "--json"]));
    assert_eq!(on_both["gptAstraPersistent"], true);

    let shown = stdout(&f.run(&["modes"]), 0);
    assert!(shown.contains("Claude UltraCode: ON"), "{shown}");
    assert!(shown.contains("GPT Astra Persistent: ON"), "{shown}");

    let cleared = json_output(f.run(&["modes", "--clear-all", "--json"]));
    assert_eq!(cleared["claudeUltracode"], false);
    assert_eq!(cleared["gptAstraPersistent"], false);

    assert!(!f
        .run(&["modes", "--clear-all", "--claude-ultracode", "on"])
        .status
        .success());
}

#[test]
fn run_injects_session_modes_only_for_eligible_write_invocations() {
    let f = Sandbox::new();
    let claude_argv = f.0.join("claude-argv.txt");
    let codex_argv = f.0.join("codex-argv.txt");
    let claude_bin = capture_tool(&f, "claude", &claude_argv);
    let codex_bin = capture_tool(&f, "codex", &codex_argv);
    fs::write(
        f.0.join("settings/config.toml"),
        format!(
            r#"
[policy]
sandbox_mode = "off"

[engines.claude]
command={claude_bin:?}
tier="deep"
provider_pool="anthropic"
args=["-p","--effort","high"]
args_readonly=["--permission-mode","plan"]
args_write=["--permission-mode","acceptEdits"]

[engines.codex]
command={codex_bin:?}
tier="deep"
provider_pool="openai"
args=["exec","-c","approval_policy=never","-c","model_reasoning_effort=high"]
args_readonly=["--sandbox","read-only"]
args_write=["--sandbox","workspace-write"]
"#
        ),
    )
    .unwrap();

    check_worker_modes(&f, &claude_argv, &codex_argv);
}

fn worker(f: &Sandbox, engine: &str, mode: &str, model: &str) -> Output {
    f.run(&[
        "run",
        "--engine",
        engine,
        "--mode",
        mode,
        "--model",
        model,
        "--workdir",
        ".",
        "--prompt",
        "check",
    ])
}

fn run_worker_stderr(f: &Sandbox, engine: &str, mode: &str, model: &str) -> String {
    let out = worker(f, engine, mode, model);
    stdout(&out, 0);
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn check_claude_worker_modes(f: &Sandbox, claude_argv: &Path) {
    let err = run_worker_stderr(f, "claude", "write", "claude-opus-5-6");
    assert!(
        err.contains(
            "[ORCH-MODE] engine=claude model=claude-opus-5-6 mode=write applied=ultracode"
        ),
        "{err}"
    );
    let args = read_captured_argv(claude_argv);
    assert!(
        args.windows(2)
            .any(|w| w == ["--settings", r#"{"ultracode":true}"#]),
        "{args:?}"
    );
    assert!(
        args.windows(2).any(|w| w == ["--effort", "xhigh"]),
        "{args:?}"
    );
    assert!(
        !args.windows(2).any(|w| w == ["--effort", "high"]),
        "{args:?}"
    );

    for (mode, model) in [
        ("readonly", "claude-opus-5-6"),
        ("write", "claude-haiku-5-5"),
    ] {
        let err = run_worker_stderr(f, "claude", mode, model);
        assert!(!err.contains("[ORCH-MODE]"), "{err}");
        let args = read_captured_argv(claude_argv);
        assert!(
            args.windows(2)
                .any(|w| w == ["--settings", r#"{"ultracode":false}"#]),
            "{args:?}"
        );
        assert!(
            args.windows(2).any(|w| w == ["--effort", "high"]),
            "{args:?}"
        );
        assert!(
            !args.windows(2).any(|w| w == ["--effort", "xhigh"]),
            "{args:?}"
        );
    }
}

fn check_worker_modes(f: &Sandbox, claude_argv: &Path, codex_argv: &Path) {
    // Modes OFF -> neither claude nor codex gets injected
    let err = run_worker_stderr(f, "claude", "write", "claude-opus-5-6");
    assert!(!err.contains("[ORCH-MODE]"), "{err}");
    assert!(!read_captured_argv(claude_argv)
        .iter()
        .any(|a| a == "--settings"));

    let err = run_worker_stderr(f, "codex", "write", "gpt-6.3-astra");
    assert!(!err.contains("[ORCH-MODE]"), "{err}");
    let args = read_captured_argv(codex_argv);
    assert!(args.iter().any(|a| a == "model_reasoning_effort=high"));
    assert!(!args.iter().any(|a| a.contains("persistent")));

    // Turn both ON
    stdout(
        &f.run(&[
            "modes",
            "--claude-ultracode",
            "on",
            "--gpt-astra-persistent",
            "on",
        ]),
        0,
    );

    check_claude_worker_modes(f, claude_argv);

    // Codex write + gpt-6.3-astra -> deduped & injected, unrelated -c preserved
    let err = run_worker_stderr(f, "codex", "write", "gpt-6.3-astra");
    assert!(
        err.contains("[ORCH-MODE] engine=codex model=gpt-6.3-astra mode=write applied=persistent"),
        "{err}"
    );
    let args = read_captured_argv(codex_argv);
    assert!(
        args.windows(2)
            .any(|w| w == ["-c", "approval_policy=never"]),
        "{args:?}"
    );
    assert!(
        args.windows(2)
            .any(|w| w == ["-c", r#"model_reasoning_effort="persistent""#]),
        "{args:?}"
    );
    assert!(
        !args.iter().any(|a| a == "model_reasoning_effort=high"),
        "{args:?}"
    );

    // Codex readonly + gpt-6.3-astra -> skipped
    let err = run_worker_stderr(f, "codex", "readonly", "gpt-6.3-astra");
    assert!(!err.contains("[ORCH-MODE]"), "{err}");
    assert!(!read_captured_argv(codex_argv)
        .iter()
        .any(|a| a.contains("persistent")));

    // Codex write + gpt-6.2-sol -> skipped
    let err = run_worker_stderr(f, "codex", "write", "gpt-6.2-sol");
    assert!(!err.contains("[ORCH-MODE]"), "{err}");
    assert!(!read_captured_argv(codex_argv)
        .iter()
        .any(|a| a.contains("persistent")));
}

#[test]
fn run_auto_detects_future_persistent_model_skips_non_inline_settings_and_fails_cleanly_on_corrupt_modes(
) {
    let f = Sandbox::new();
    let claude_argv = f.0.join("claude-argv.txt");
    let codex_argv = f.0.join("codex-argv.txt");
    let claude_bin = capture_tool(&f, "claude", &claude_argv);
    let codex_bin = capture_tool(&f, "codex", &codex_argv);
    fs::write(
        f.0.join("settings/config.toml"),
        format!(
            r#"
[policy]
sandbox_mode = "off"

[engines.claude]
command={claude_bin:?}
tier="deep"
provider_pool="anthropic"
args=["-p","--settings","/tmp/custom.json"]
args_write=["--permission-mode","acceptEdits"]

[engines.codex]
command={codex_bin:?}
tier="deep"
provider_pool="openai"
args=["exec","-cmodel_reasoning_effort=high","-ccustom=1"]
args_write=["--sandbox","workspace-write"]
"#
        ),
    )
    .unwrap();
    fs::create_dir_all(f.0.join("codex")).unwrap();
    fs::write(
        f.0.join("codex/models_cache.json"),
        json!({
            "models": [
                {
                    "slug": "gpt-6.4-future",
                    "supported_reasoning_levels": [{"effort": "persistent"}]
                }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let shown = stdout(&f.run(&["modes"]), 0);
    assert!(
        shown.contains("Persistent 자동 감지 모델: gpt-6.4-future"),
        "{shown}"
    );

    stdout(
        &f.run(&[
            "modes",
            "--claude-ultracode",
            "on",
            "--gpt-persistent",
            "on",
        ]),
        0,
    );

    check_future_and_invalid_modes(&f, &claude_argv, &codex_argv);
}

fn check_future_and_invalid_modes(f: &Sandbox, claude_argv: &Path, codex_argv: &Path) {
    let out = worker(f, "codex", "write", "gpt-6.4-future");
    stdout(&out, 0);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("[ORCH-MODE] engine=codex model=gpt-6.4-future mode=write applied=persistent"),
        "{err}"
    );
    let args = read_captured_argv(codex_argv);
    assert!(args.iter().any(|a| a == "-ccustom=1"), "{args:?}");
    assert!(
        !args.iter().any(|a| a == "-cmodel_reasoning_effort=high"),
        "{args:?}"
    );
    assert!(
        args.windows(2)
            .any(|w| w == ["-c", r#"model_reasoning_effort="persistent""#]),
        "{args:?}"
    );

    // Non-inline --settings path emits [ORCH-MODE-SKIP] and preserves the flag
    let out = worker(f, "claude", "write", "claude-opus-5-6");
    stdout(&out, 0);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("[ORCH-MODE-SKIP]") && err.contains("reason=non-inline-settings"),
        "{err}"
    );
    assert!(!err.contains("[ORCH-MODE] "), "{err}");
    let args = read_captured_argv(claude_argv);
    assert!(
        args.windows(2)
            .any(|w| w == ["--settings", "/tmp/custom.json"]),
        "{args:?}"
    );

    let suppressed = worker(f, "claude", "write", "claude-haiku-5-5");
    stdout(&suppressed, 0);
    let err = String::from_utf8_lossy(&suppressed.stderr);
    assert!(
        err.contains("[ORCH-MODE-SKIP]")
            && err.contains("mode=ultracode-off reason=non-inline-settings"),
        "{err}"
    );

    let ledger_path = f.0.join("state/ledger.jsonl");
    let before_ledger = fs::read_to_string(&ledger_path).unwrap_or_default();
    fs::write(f.0.join("settings/modes.json"), "{corrupt").unwrap();
    let failed = worker(f, "codex", "write", "gpt-6.4-future");
    assert!(!failed.status.success());
    let out_text = String::from_utf8_lossy(&failed.stdout);
    assert!(!out_text.contains("[PRE-STATUS]"), "{out_text}");
    let after_ledger = fs::read_to_string(&ledger_path).unwrap_or_default();
    assert_eq!(after_ledger, before_ledger);
    assert!(!after_ledger.contains("INTERRUPTED"), "{after_ledger}");
}

#[test]
fn sync_migrates_legacy_and_updates_both_cli_configs() -> std::io::Result<()> {
    let f = Sandbox::new();
    for dir in ["state", "claude", "codex"] {
        fs::create_dir(f.0.join(dir))?;
    }
    let old = f.0.join("state/modes.json");
    let new = f.0.join("settings/modes.json");
    fs::write(
        &old,
        r#"{"claudeUltracode":true,"gptAstraPersistent":true,"updatedAt":123}"#,
    )?;
    assert_eq!(json_output(f.run(&["modes", "--json"]))["updatedAt"], 123);
    assert!(old.exists() && !new.exists());
    let synced = json_output(f.run(&["modes", "--sync", "--json"]));
    assert_eq!(synced["claudePreviousUltracode"], "absent");
    assert_eq!(synced["claudePreviousEffort"], "");
    assert_eq!(synced["codexPreviousEffort"], "");
    assert!(!old.exists());
    assert_eq!(serde_json::from_slice::<Value>(&fs::read(new)?)?, synced);
    assert_eq!(
        fs::read_to_string(f.0.join("claude/settings.json"))?,
        "{\"ultracode\": true, \"effortLevel\": \"xhigh\"}\n"
    );
    assert_eq!(
        fs::read_to_string(f.0.join("codex/config.toml"))?,
        "model_reasoning_effort = \"persistent\"\n"
    );
    assert_eq!(
        json_output(f.run(&["ui", "--json", "--no-orca"]))["sessionModes"],
        synced
    );
    Ok(())
}

#[test]
fn sync_without_modes_is_read_only_and_rejects_toggles() -> std::io::Result<()> {
    let f = Sandbox::new();
    fs::create_dir(f.0.join("claude"))?;
    fs::write(f.0.join("claude/settings.json"), "{bad")?;
    assert_eq!(
        json_output(f.run(&["modes", "--sync", "--json"]))["updatedAt"],
        0
    );
    for flag in ["--clear-all", "--claude-ultracode", "--gpt-persistent"] {
        let mut args = vec!["modes", "--sync", flag];
        if flag != "--clear-all" {
            args.push("on");
        }
        assert!(!f.run(&args).status.success());
    }
    assert_eq!(fs::read_dir(f.0.join("settings"))?.count(), 0);
    assert!(!f.0.join("state/modes.json").exists());
    Ok(())
}

#[test]
fn corrupt_cli_config_prevents_any_mode_change() -> std::io::Result<()> {
    for corrupt in ["claude/settings.json", "codex/config.toml"] {
        let f = Sandbox::new();
        stdout(&f.run(&["modes", "--clear-all"]), 0);
        let path = f.0.join("settings/modes.json");
        let before = fs::read(&path)?;
        fs::create_dir(f.0.join("claude"))?;
        fs::create_dir(f.0.join("codex"))?;
        fs::write(f.0.join(corrupt), "{bad")?;
        assert!(!f
            .run(&[
                "modes",
                "--claude-ultracode",
                "on",
                "--gpt-persistent",
                "on"
            ])
            .status
            .success());
        assert_eq!(fs::read(path)?, before);
        assert_eq!(fs::read_to_string(f.0.join(corrupt))?, "{bad");
        assert!(!f.0.join("settings/backups").exists());
    }
    Ok(())
}
