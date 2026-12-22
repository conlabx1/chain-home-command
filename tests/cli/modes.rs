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
[engines.claude]
command={claude_bin:?}
tier="deep"
provider_pool="anthropic"
args=["-p"]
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

    let run_worker = |engine: &str, mode: &str, model: &str| {
        let out = f.run(&[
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
        ]);
        stdout(&out, 0);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };

    // Modes OFF -> neither claude nor codex gets injected
    let err = run_worker("claude", "write", "claude-opus-5-6");
    assert!(!err.contains("[ORCH-MODE]"), "{err}");
    assert!(!read_captured_argv(&claude_argv)
        .iter()
        .any(|a| a == "--settings"));

    let err = run_worker("codex", "write", "gpt-6.3-astra");
    assert!(!err.contains("[ORCH-MODE]"), "{err}");
    let args = read_captured_argv(&codex_argv);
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

    // Claude write + non-haiku -> injected
    let err = run_worker("claude", "write", "claude-opus-5-6");
    assert!(
        err.contains(
            "[ORCH-MODE] engine=claude model=claude-opus-5-6 mode=write applied=ultracode"
        ),
        "{err}"
    );
    let args = read_captured_argv(&claude_argv);
    assert!(
        args.windows(2)
            .any(|w| w == ["--settings", r#"{"ultracode":true}"#]),
        "{args:?}"
    );

    // Claude readonly -> skipped
    let err = run_worker("claude", "readonly", "claude-opus-5-6");
    assert!(!err.contains("[ORCH-MODE]"), "{err}");
    assert!(!read_captured_argv(&claude_argv)
        .iter()
        .any(|a| a == "--settings"));

    // Claude write + haiku -> skipped
    let err = run_worker("claude", "write", "claude-haiku-5-5");
    assert!(!err.contains("[ORCH-MODE]"), "{err}");
    assert!(!read_captured_argv(&claude_argv)
        .iter()
        .any(|a| a == "--settings"));

    // Codex write + gpt-6.3-astra -> deduped & injected, unrelated -c preserved
    let err = run_worker("codex", "write", "gpt-6.3-astra");
    assert!(
        err.contains("[ORCH-MODE] engine=codex model=gpt-6.3-astra mode=write applied=persistent"),
        "{err}"
    );
    let args = read_captured_argv(&codex_argv);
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
    let err = run_worker("codex", "readonly", "gpt-6.3-astra");
    assert!(!err.contains("[ORCH-MODE]"), "{err}");
    assert!(!read_captured_argv(&codex_argv)
        .iter()
        .any(|a| a.contains("persistent")));

    // Codex write + gpt-6.2-sol -> skipped
    let err = run_worker("codex", "write", "gpt-6.2-sol");
    assert!(!err.contains("[ORCH-MODE]"), "{err}");
    assert!(!read_captured_argv(&codex_argv)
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

    // Future successor model auto-detected from CHAIN_HOME_CODEX_HOME/models_cache.json
    let out = f.run(&[
        "run",
        "--engine",
        "codex",
        "--mode",
        "write",
        "--model",
        "gpt-6.4-future",
        "--workdir",
        ".",
        "--prompt",
        "check",
    ]);
    stdout(&out, 0);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("[ORCH-MODE] engine=codex model=gpt-6.4-future mode=write applied=persistent"),
        "{err}"
    );
    let args = read_captured_argv(&codex_argv);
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
    let out = f.run(&[
        "run",
        "--engine",
        "claude",
        "--mode",
        "write",
        "--model",
        "claude-opus-5-6",
        "--workdir",
        ".",
        "--prompt",
        "check",
    ]);
    stdout(&out, 0);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("[ORCH-MODE-SKIP]") && err.contains("reason=non-inline-settings"),
        "{err}"
    );
    assert!(!err.contains("[ORCH-MODE] "), "{err}");
    let args = read_captured_argv(&claude_argv);
    assert!(
        args.windows(2)
            .any(|w| w == ["--settings", "/tmp/custom.json"]),
        "{args:?}"
    );

    // Corrupt modes.json fails cleanly before Run::start without recording worker_start or INTERRUPTED
    let ledger_path = f.0.join("state/ledger.jsonl");
    let before_ledger = fs::read_to_string(&ledger_path).unwrap_or_default();
    fs::write(f.0.join("state/modes.json"), "{corrupt").unwrap();
    let failed = f.run(&[
        "run",
        "--engine",
        "codex",
        "--mode",
        "write",
        "--model",
        "gpt-6.4-future",
        "--workdir",
        ".",
        "--prompt",
        "check",
    ]);
    assert!(!failed.status.success());
    let out_text = String::from_utf8_lossy(&failed.stdout);
    assert!(!out_text.contains("[PRE-STATUS]"), "{out_text}");
    let after_ledger = fs::read_to_string(&ledger_path).unwrap_or_default();
    assert_eq!(after_ledger, before_ledger);
    assert!(!after_ledger.contains("INTERRUPTED"), "{after_ledger}");
}
