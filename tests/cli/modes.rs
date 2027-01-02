use super::*;
fn capture_tool(f: &Sandbox, name: &str, out_file: &Path) -> PathBuf {
    let dir = f.dir("bin");
    shell_tool(
        dir.join(name),
        &format!("printf '%s\\n' \"$@\" > {out_file:?}\ncat >/dev/null || true\necho ok",),
    )
}
fn read_captured_argv(path: &Path) -> Vec<String> {
    read(path).lines().map(str::to_owned).collect()
}

#[test]
fn modes_cli_show_toggle_clear_and_json() {
    let f = Sandbox::new();
    let initial = f.json(0, "modes --json");
    fields!(initial; "claudeUltracode" => false, "gptAstraPersistent" => false,
        "updatedAt" => 0);
    let text = f.text(0, "modes");
    assert_text!(text; "Claude UltraCode: OFF", "GPT Astra Persistent: OFF",
        "Persistent 자동 감지 모델: gpt-6.3-astra");
    let on_ultra = f.json(0, "modes --claude-ultracode on --json");
    fields!(on_ultra; "claudeUltracode" => true, "gptAstraPersistent" => false);
    assert!(on_ultra["updatedAt"].as_i64().unwrap() > 0);
    let on_both = f.json(0, "modes --gpt-persistent on --json");
    fields!(on_both; "claudeUltracode" => true, "gptAstraPersistent" => true);
    let off_persistent = f.json(0, "modes --gpt-astra-persistent off --json");
    assert_eq!(off_persistent["gptAstraPersistent"], false);
    let on_both = f.json(0, "modes --gpt-astra-persistent on --json");
    assert_eq!(on_both["gptAstraPersistent"], true);
    let shown = f.text(0, "modes");
    assert_text!(shown; "Claude UltraCode: ON", "GPT Astra Persistent: ON");
    let cleared = f.json(0, "modes --clear-all --json");
    fields!(cleared; "claudeUltracode" => false, "gptAstraPersistent" => false);
    f.fails("modes --clear-all --claude-ultracode on");
}

#[test]
fn run_injects_session_modes_only_for_eligible_write_invocations() {
    let f = Sandbox::new();
    let claude_argv = f.0.join("claude-argv.txt");
    let codex_argv = f.0.join("codex-argv.txt");
    let claude_bin = capture_tool(&f, "claude", &claude_argv);
    let codex_bin = capture_tool(&f, "codex", &codex_argv);
    f.worker_config(format!(
        r#"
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
    ));
    check_worker_modes(&f, &claude_argv, &codex_argv);
}
fn worker(f: &Sandbox, engine: &str, mode: &str, model: &str) -> Output {
    f.command()
        .args(["run", "--engine", engine, "--mode", mode, "--model", model])
        .words("--workdir . --prompt check")
        .exec()
}
fn run_worker_stderr(f: &Sandbox, engine: &str, mode: &str, model: &str) -> String {
    let out = worker(f, engine, mode, model);
    stdout(&out, 0);
    stderr(&out).into_owned()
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
        excludes(&err, "[ORCH-MODE]");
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
    excludes(&err, "[ORCH-MODE]");
    assert!(!read_captured_argv(claude_argv)
        .iter()
        .any(|a| a == "--settings"));
    let err = run_worker_stderr(f, "codex", "write", "gpt-6.3-astra");
    excludes(&err, "[ORCH-MODE]");
    let args = read_captured_argv(codex_argv);
    assert!(args.iter().any(|a| a == "model_reasoning_effort=high"));
    assert!(!args.iter().any(|a| a.contains("persistent")));
    // Turn both ON
    f.text(0, "modes --claude-ultracode on --gpt-astra-persistent on");
    check_claude_worker_modes(f, claude_argv);
    // Codex write + gpt-6.3-astra -> deduped & injected, unrelated -c preserved
    let err = run_worker_stderr(f, "codex", "write", "gpt-6.3-astra");
    assert_text!(err; "[ORCH-MODE] engine=codex model=gpt-6.3-astra mode=write applied=persistent");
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
    excludes(&err, "[ORCH-MODE]");
    assert!(!read_captured_argv(codex_argv)
        .iter()
        .any(|a| a.contains("persistent")));
    // Codex write + gpt-6.2-sol -> skipped
    let err = run_worker_stderr(f, "codex", "write", "gpt-6.2-sol");
    excludes(&err, "[ORCH-MODE]");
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
    f.worker_config(format!(
        r#"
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
    ));
    f.dir("codex");
    files!(f.0.join("codex/models_cache.json") => json!({
            "models": [
                {
                    "slug": "gpt-6.4-future",
                    "supported_reasoning_levels": [{"effort": "persistent"}]
                }
            ]
        })
        .to_string());
    let shown = f.text(0, "modes");
    contains(&shown, "Persistent 자동 감지 모델: gpt-6.4-future");
    f.text(0, "modes --claude-ultracode on --gpt-persistent on");
    check_future_and_invalid_modes(&f, &claude_argv, &codex_argv);
}
fn check_future_and_invalid_modes(f: &Sandbox, claude_argv: &Path, codex_argv: &Path) {
    let out = worker(f, "codex", "write", "gpt-6.4-future");
    stdout(&out, 0);
    let err = stderr(&out);
    assert_text!(err; "[ORCH-MODE] engine=codex model=gpt-6.4-future mode=write applied=persistent");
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
    let err = stderr(&out);
    assert_text!(err; "[ORCH-MODE-SKIP]", "reason=non-inline-settings");
    excludes(&err, "[ORCH-MODE] ");
    let args = read_captured_argv(claude_argv);
    assert!(
        args.windows(2)
            .any(|w| w == ["--settings", "/tmp/custom.json"]),
        "{args:?}"
    );
    let suppressed = worker(f, "claude", "write", "claude-haiku-5-5");
    stdout(&suppressed, 0);
    let err = stderr(&suppressed);
    assert_text!(err; "[ORCH-MODE-SKIP]", "mode=ultracode-off reason=non-inline-settings");
    let ledger_path = f.0.join("state/ledger.jsonl");
    let before_ledger = fs::read_to_string(&ledger_path).unwrap_or_default();
    write_file(f.0.join("settings/modes.json"), "{corrupt");
    let failed = worker(f, "codex", "write", "gpt-6.4-future");
    assert!(!failed.status.success());
    let out_text = String::from_utf8_lossy(&failed.stdout);
    excludes(&out_text, "[PRE-STATUS]");
    let after_ledger = fs::read_to_string(&ledger_path).unwrap_or_default();
    assert_eq!(after_ledger, before_ledger);
    excludes(&after_ledger, "INTERRUPTED");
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
    assert_eq!(f.json(0, "modes --json")["updatedAt"], 123);
    assert!(old.exists() && !new.exists());
    let synced = f.json(0, "modes --sync --json");
    fields!(synced; "claudePreviousUltracode" => "absent", "claudePreviousEffort" => "",
        "codexPreviousEffort" => "");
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
    assert_eq!(f.json(0, "ui --json --no-orca")["sessionModes"], synced);
    Ok(())
}

#[test]
fn sync_without_modes_is_read_only_and_rejects_toggles() -> std::io::Result<()> {
    let f = Sandbox::new();
    fs::create_dir(f.0.join("claude"))?;
    fs::write(f.0.join("claude/settings.json"), "{bad")?;
    assert_eq!(f.json(0, "modes --sync --json")["updatedAt"], 0);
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
        f.text(0, "modes --clear-all");
        let path = f.0.join("settings/modes.json");
        let before = fs::read(&path)?;
        fs::create_dir(f.0.join("claude"))?;
        fs::create_dir(f.0.join("codex"))?;
        fs::write(f.0.join(corrupt), "{bad")?;
        f.fails("modes --claude-ultracode on --gpt-persistent on");
        assert_eq!(fs::read(path)?, before);
        assert_eq!(fs::read_to_string(f.0.join(corrupt))?, "{bad");
        assert!(!f.0.join("settings/backups").exists());
    }
    Ok(())
}
