use super::*;
use crate::test_support::TempDir;
use serde_json::json;

fn cli_engine(command: &str) -> EngineConfig {
    EngineConfig {
        kind: "cli".into(),
        command: command.into(),
        ..Default::default()
    }
}

#[test]
fn persistence_roundtrip_and_clear_all() -> io::Result<()> {
    let tmp = TempDir::new();
    let initial = SessionModes::load(&tmp.0)?;
    assert_eq!(initial, SessionModes::default());

    let updated = set_modes_and_sync(
        &ModePaths::isolated(&tmp.0),
        Some(true),
        None,
        false,
        1_700_000_000,
    )?;
    assert_eq!(
        updated,
        SessionModes {
            claude_ultracode: true,
            gpt_astra_persistent: false,
            updated_at: 1_700_000_000,
            ..Default::default()
        }
    );
    assert_eq!(SessionModes::load(&tmp.0)?, updated);

    let both = set_modes_and_sync(
        &ModePaths::isolated(&tmp.0),
        None,
        Some(true),
        false,
        1_700_000_123,
    )?;
    assert!(both.claude_ultracode && both.gpt_astra_persistent);
    assert_eq!(both.updated_at, 1_700_000_123);

    let cleared = set_modes_and_sync(&ModePaths::isolated(&tmp.0), None, None, true, -5)?;
    assert_eq!(
        cleared,
        SessionModes {
            claude_ultracode: false,
            gpt_astra_persistent: false,
            updated_at: 0,
            ..Default::default()
        }
    );
    assert_eq!(SessionModes::load(&tmp.0)?, cleared);
    Ok(())
}

#[test]
fn load_and_set_fail_closed_without_overwriting_corrupt_file() -> io::Result<()> {
    let tmp = TempDir::new();
    let path = tmp.0.join("modes.json");
    for bad in [
        "{not json",
        r#"{"claudePreviousUltracode":"on"}"#,
        r#"{"claudePreviousEffort":"hi gh"}"#,
        r#"{"claudePreviousEffort":"abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklm"}"#,
        r#"{"codexPreviousEffort":"hi gh"}"#,
        r#"{"codexPreviousEffort":"abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklm"}"#,
        r#"{"claudeUltracode":true,"extra":1}"#,
        r#"{"claudeUltracode":true,"updatedAt":-1}"#,
        r#"{"claudeUltracode":"yes"}"#,
    ] {
        fs::write(&path, bad)?;
        let load_err = SessionModes::load(&tmp.0).unwrap_err();
        assert_eq!(load_err.kind(), io::ErrorKind::InvalidData, "{bad}");
        let set_err = set_modes_and_sync(&ModePaths::isolated(&tmp.0), Some(true), None, false, 10)
            .unwrap_err();
        assert_eq!(set_err.kind(), io::ErrorKind::InvalidData, "{bad}");
        let clear_err =
            set_modes_and_sync(&ModePaths::isolated(&tmp.0), None, None, true, 10).unwrap_err();
        assert_eq!(clear_err.kind(), io::ErrorKind::InvalidData, "{bad}");
        assert_eq!(fs::read_to_string(&path)?, bad);
    }
    Ok(())
}

#[test]
fn set_modes_rejects_invalid_flag_combinations() {
    let tmp = TempDir::new();
    for (u, p, clear) in [
        (None, None, false),
        (Some(true), None, true),
        (None, Some(false), true),
        (Some(true), Some(true), true),
    ] {
        let err = set_modes_and_sync(&ModePaths::isolated(&tmp.0), u, p, clear, 10).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
    assert!(!tmp.0.join("modes.json").exists());
}

#[test]
fn engine_and_model_classifiers_enforce_exact_boundaries() {
    assert!(is_claude_cli(&cli_engine("claude")));
    assert!(is_claude_cli(&cli_engine("/usr/local/bin/CLAUDE.exe")));
    assert!(!is_claude_cli(&cli_engine("claude-wrapper")));
    assert!(!is_claude_cli(&EngineConfig {
        kind: "http".into(),
        command: "claude".into(),
        ..Default::default()
    }));

    assert!(is_codex_cli(&cli_engine("codex")));
    assert!(is_codex_cli(&cli_engine("C:/tools/Codex.cmd")));
    assert!(!is_codex_cli(&cli_engine("codex-proxy")));
    assert!(!is_codex_cli(&EngineConfig {
        kind: "http".into(),
        command: "codex".into(),
        ..Default::default()
    }));

    for haiku in ["claude-haiku-5-5", " HAIKU ", "anthropic/claude-haiku"] {
        assert!(is_haiku_model(haiku), "{haiku}");
    }
    for non_haiku in ["claude-opus-5-6", "claude-sonnet-5-5", ""] {
        assert!(!is_haiku_model(non_haiku), "{non_haiku}");
    }

    for matched in [
        "gpt-6.3-astra",
        " GPT-6.3-ASTRA ",
        "gpt-6.3-astra-2026-12-01",
        "gpt-6.3-astra@20261201",
    ] {
        assert!(is_gpt_6_3_astra(matched), "{matched}");
    }
    for rejected in [
        "gpt-6.2-astra",
        "gpt-6.2-sol",
        "gpt-6-luna",
        "gpt-6.3-astrax",
        "",
    ] {
        assert!(!is_gpt_6_3_astra(rejected), "{rejected}");
    }
}

#[test]
fn missing_effort_value_preserves_settings() {
    let mut args = ["-p", "--effort", "--settings", "{}"]
        .map(String::from)
        .to_vec();
    normalize_claude_effort(&mut args);
    assert_eq!(args, ["-p", "--settings", "{}", "--effort", "xhigh"]);
}

#[test]
fn claude_ultracode_inserts_merges_skips_non_inline_and_respects_delimiter() {
    let claude = cli_engine("claude");
    let enabled = SessionModes {
        claude_ultracode: true,
        gpt_astra_persistent: false,
        updated_at: 1,
        ..Default::default()
    };

    let mut argv = vec![
        "-p".into(),
        "--".into(),
        "--settings".into(),
        "prompt".into(),
    ];
    assert_eq!(
        apply_to_argv(&mut argv, &claude, "write", "claude-opus-5-6", &enabled),
        ["ultracode"]
    );
    assert_eq!(
        argv,
        [
            "-p",
            "--settings",
            r#"{"ultracode":true}"#,
            "--effort",
            "xhigh",
            "--",
            "--settings",
            "prompt"
        ]
    );

    let mut sep = vec![
        "-p".into(),
        "--effort".into(),
        "high".into(),
        "--effort=medium".into(),
        "--settings".into(),
        r#"{"verbose":true,"ultracode":false}"#.into(),
        "--".into(),
        "--effort".into(),
        "keep-positional".into(),
    ];
    assert_eq!(
        apply_to_argv(&mut sep, &claude, "write", "claude-opus-5-6", &enabled),
        ["ultracode"]
    );
    assert_eq!(sep[0], "-p");
    assert_eq!(sep[1], "--settings");
    assert_eq!(
        serde_json::from_str::<Value>(&sep[2]).unwrap(),
        json!({"verbose":true,"ultracode":true})
    );
    assert_eq!(
        &sep[3..],
        ["--effort", "xhigh", "--", "--effort", "keep-positional"]
    );

    let mut inline = vec!["-p".into(), r#"--settings={"theme":"dark"}"#.into()];
    assert_eq!(
        apply_to_argv(&mut inline, &claude, "write", "claude-opus-5-6", &enabled),
        ["ultracode"]
    );
    let merged = inline[1].strip_prefix("--settings=").unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(merged).unwrap(),
        json!({"theme":"dark","ultracode":true})
    );
    assert_eq!(&inline[2..], ["--effort", "xhigh"]);
}

#[test]
fn claude_non_inline_and_suppressed_settings() {
    let claude = cli_engine("claude");
    let enabled = SessionModes {
        claude_ultracode: true,
        ..Default::default()
    };
    for non_inline in [
        vec![
            "-p".into(),
            "--settings".into(),
            "/etc/settings.json".into(),
        ],
        vec!["-p".into(), "--settings=/etc/settings.json".into()],
        vec!["-p".into(), "--settings".into(), "{broken".into()],
        vec!["-p".into(), "--settings".into(), "[]".into()],
        vec!["-p".into(), "--settings".into(), "true".into()],
        vec!["-p".into(), "--settings=[]".into()],
        vec!["-p".into(), "--settings=true".into()],
        vec!["-p".into(), "--settings".into()],
        vec![
            "-p".into(),
            "--settings".into(),
            r#"{"a":1}"#.into(),
            "--settings".into(),
            "/path/overrides.json".into(),
        ],
    ] {
        let mut argv = non_inline.clone();
        assert!(
            apply_to_argv(&mut argv, &claude, "write", "claude-opus-5-6", &enabled).is_empty(),
            "{non_inline:?}"
        );
        assert_eq!(argv, non_inline);
    }

    let mut ro = vec!["-p".into(), "--effort".into(), "high".into()];
    assert!(apply_to_argv(&mut ro, &claude, "readonly", "claude-opus-5-6", &enabled).is_empty());
    assert_eq!(
        ro,
        [
            "-p",
            "--effort",
            "high",
            "--settings",
            r#"{"ultracode":false}"#
        ]
    );

    let mut haiku = vec!["-p".into(), "--effort=low".into()];
    assert!(apply_to_argv(&mut haiku, &claude, "write", "claude-haiku-5-5", &enabled).is_empty());
    assert_eq!(
        haiku,
        ["-p", "--effort=low", "--settings", r#"{"ultracode":false}"#]
    );
    for (mode, model) in [("readonly", "opus"), ("write", "haiku")] {
        let mut args = vec![r#"--settings={"theme":"light","ultracode":true}"#.into()];
        assert!(apply_to_argv(&mut args, &claude, mode, model, &enabled).is_empty());
        assert_eq!(args, [r#"--settings={"theme":"light","ultracode":false}"#]);
        let mut off = vec!["--effort".into(), "high".into()];
        assert!(apply_to_argv(&mut off, &claude, mode, model, &SessionModes::default()).is_empty());
        assert_eq!(off, ["--effort", "high"]);
    }
}

#[test]
fn gpt_astra_persistent_dedups_preserves_other_configs_and_delimiter() {
    let tmp = TempDir::new();
    let codex = cli_engine("codex");
    let enabled = SessionModes {
        claude_ultracode: false,
        gpt_astra_persistent: true,
        updated_at: 1,
        ..Default::default()
    };

    let mut argv = vec![
        "exec".into(),
        "-c".into(),
        "approval_policy=never".into(),
        "-c".into(),
        r#"model_reasoning_effort="low""#.into(),
        "--config".into(),
        " model_reasoning_effort = high".into(),
        "--config=model_reasoning_effort=\"medium\"".into(),
        "-c=model_reasoning_effort=minimal".into(),
        r#"-cmodel_reasoning_effort="high""#.into(),
        "-ccustom=1".into(),
        "--config=sandbox_mode=workspace-write".into(),
        "--".into(),
        "-c".into(),
        "model_reasoning_effort=keep-positional".into(),
    ];
    assert_eq!(
        apply_to_argv_in(
            &mut argv,
            &codex,
            "write",
            "gpt-6.3-astra-2026-12-01",
            &enabled,
            &tmp.0,
        ),
        ["persistent"]
    );
    assert_eq!(
        argv,
        [
            "exec",
            "-c",
            "approval_policy=never",
            "-ccustom=1",
            "--config=sandbox_mode=workspace-write",
            "-c",
            r#"model_reasoning_effort="persistent""#,
            "--",
            "-c",
            "model_reasoning_effort=keep-positional",
        ]
    );

    let mut other_model = vec!["exec".into()];
    assert!(apply_to_argv_in(
        &mut other_model,
        &codex,
        "write",
        "gpt-6.2-sol",
        &enabled,
        &tmp.0
    )
    .is_empty());
    assert_eq!(other_model, ["exec"]);

    let mut ro = vec!["exec".into()];
    assert!(apply_to_argv_in(
        &mut ro,
        &codex,
        "readonly",
        "gpt-6.3-astra",
        &enabled,
        &tmp.0
    )
    .is_empty());
    assert_eq!(ro, ["exec"]);
}

#[test]
fn models_cache_detects_persistent_successors_and_enforces_exact_matching() -> io::Result<()> {
    let tmp = TempDir::new();
    let cache_path = tmp.0.join("models_cache.json");
    fs::write(
        &cache_path,
        json!({
            "models": [
                {
                    "slug": "gpt-6.4-astra",
                    "supported_reasoning_levels": [
                        {"effort": "high"},
                        {"effort": "PERSISTENT"}
                    ]
                },
                {
                    "slug": "gpt-6.3-astra",
                    "supported_reasoning_levels": [{"effort": "high"}]
                },
                {
                    "slug": "gpt-6.4-sol",
                    "supported_reasoning_levels": [{"effort": "medium"}]
                },
                {
                    "slug": "gpt-6",
                    "supported_reasoning_levels": [{"effort": "persistent"}]
                }
            ]
        })
        .to_string(),
    )?;

    assert!(codex_model_supports_persistent_in(&tmp.0, "gpt-6.4-astra"));
    assert!(codex_model_supports_persistent_in(
        &tmp.0,
        " GPT-6.4-ASTRA "
    ));
    assert!(codex_model_supports_persistent_in(
        &tmp.0,
        "gpt-6.4-astra-2027-01-15"
    ));
    assert!(codex_model_supports_persistent_in(
        &tmp.0,
        "gpt-6.4-astra@20270115"
    ));
    assert!(!codex_model_supports_persistent_in(&tmp.0, "gpt-6.3-astra"));
    assert!(!codex_model_supports_persistent_in(&tmp.0, "gpt-6.4-sol"));
    assert!(codex_model_supports_persistent_in(&tmp.0, "gpt-6"));
    assert!(!codex_model_supports_persistent_in(&tmp.0, "gpt-6-luna"));
    assert!(!codex_model_supports_persistent_in(&tmp.0, ""));
    assert!(!codex_model_supports_persistent_in(&tmp.0, "<synthetic>"));
    Ok(())
}

#[test]
fn models_cache_missing_corrupt_and_oversized_fall_back_to_astra() -> io::Result<()> {
    let tmp = TempDir::new();
    assert!(codex_model_supports_persistent_in(&tmp.0, "gpt-6.3-astra"));
    assert!(!codex_model_supports_persistent_in(&tmp.0, "gpt-6.4-astra"));
    assert_eq!(detected_persistent_models(&tmp.0), ["gpt-6.3-astra"]);

    let cache_path = tmp.0.join("models_cache.json");
    fs::write(&cache_path, "{corrupt json")?;
    assert!(codex_model_supports_persistent_in(&tmp.0, "gpt-6.3-astra"));
    assert!(!codex_model_supports_persistent_in(&tmp.0, "gpt-6.4-astra"));
    assert_eq!(detected_persistent_models(&tmp.0), ["gpt-6.3-astra"]);

    let oversized = fs::File::create(&cache_path)?;
    oversized.set_len(MAX_MODELS_CACHE_BYTES + 1)?;
    assert!(codex_model_supports_persistent_in(&tmp.0, "gpt-6.3-astra"));
    assert!(!codex_model_supports_persistent_in(&tmp.0, "gpt-6.4-astra"));
    assert_eq!(detected_persistent_models(&tmp.0), ["gpt-6.3-astra"]);
    Ok(())
}

#[test]
fn detected_persistent_models_deduplicates_sorts_and_falls_back() -> io::Result<()> {
    let tmp = TempDir::new();
    let cache_path = tmp.0.join("models_cache.json");
    fs::write(
        &cache_path,
        json!({
            "models": [
                {"slug": " gpt-6.5-nova ", "supported_reasoning_levels": [{"effort": "persistent"}]},
                {"slug": "gpt-6.4-astra", "supported_reasoning_levels": [{"effort": "Persistent"}]},
                {"slug": "gpt-6.4-astra", "supported_reasoning_levels": [{"effort": "persistent"}]},
                {"slug": "   ", "supported_reasoning_levels": [{"effort": "persistent"}]},
                {"slug": "gpt-6.2-sol", "supported_reasoning_levels": [{"effort": "high"}]}
            ]
        })
        .to_string(),
    )?;
    assert_eq!(
        detected_persistent_models(&tmp.0),
        ["gpt-6.4-astra", "gpt-6.5-nova"]
    );

    fs::write(
        &cache_path,
        json!({
            "models": [
                {"slug": "gpt-6.2-sol", "supported_reasoning_levels": [{"effort": "high"}]}
            ]
        })
        .to_string(),
    )?;
    assert_eq!(detected_persistent_models(&tmp.0), ["gpt-6.3-astra"]);
    Ok(())
}

#[test]
fn sandbox_claude_hooks_merge_or_append_before_separator() {
    let setting = r#"{"disableAllHooks":true}"#;
    for prefix in [
        vec![],
        vec!["--settings", "/tmp/s.json"],
        vec!["--settings=/tmp/s.json"],
    ] {
        let mut args: Vec<String> = prefix.iter().map(|s| s.to_string()).collect();
        assert!(apply_claude_disable_hooks(&mut args));
        assert_eq!(&args[..prefix.len()], prefix);
        assert_eq!(&args[prefix.len()..], ["--settings", setting]);
    }
    let mut args = vec!["-p".into(), "--".into(), "--settings".into(), "{}".into()];
    assert!(apply_claude_disable_hooks(&mut args));
    assert_eq!(
        args,
        ["-p", "--settings", setting, "--", "--settings", "{}"]
    );
    let mut missing = vec!["--settings".into(), "--".into()];
    assert!(!apply_claude_disable_hooks(&mut missing));
    assert_eq!(missing, ["--settings", "--"]);
}

#[test]
fn sandbox_claude_hooks_preserve_json_settings() {
    let raw = r#"{"autoMemoryEnabled":false}"#;
    for mut args in [
        vec!["--settings".into(), raw.into()],
        vec![format!("--settings={raw}")],
    ] {
        let len = args.len();
        assert!(apply_claude_disable_hooks(&mut args));
        assert_eq!(args.len(), len);
        let merged = if len == 1 {
            args[0].strip_prefix("--settings=").unwrap()
        } else {
            &args[1]
        };
        assert_eq!(
            serde_json::from_str::<Value>(merged).unwrap(),
            json!({"autoMemoryEnabled":false,"disableAllHooks":true})
        );
    }
}
