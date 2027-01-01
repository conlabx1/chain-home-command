use super::*;
use crate::test_support::TempDir;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Barrier,
};

fn lock_controls_test() -> std::sync::MutexGuard<'static, ()> {
    let guard = CONTROL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_approval_cooldown_for_test();
    guard
}

fn sample_local_toml(nl: &str) -> String {
    [
        "# Chain Home local configuration",
        "excluded_pools = [\"google\"]",
        "",
        "[[protected_paths]]",
        "path = \"/secret/vault\"",
        "allow_exceptions = [\"docs\"]",
        "",
        "[policy]",
        "default_sandbox = \"auto\"",
        "",
        "[deletion_watch]",
        "enabled = true",
        "mode = \"deny\"",
        "",
        "[bug_fix_gate]",
        "enabled = true",
        "max_retries = 2",
        "",
        "[quota]",
        "# keep claude probe disabled",
        "disable_claude_probe = true # inline comment",
        "",
        "[engines.claude-opus]",
        "kind = \"cli\"",
        "command = \"claude\"",
        "args = [\"-p\", \"--output-format\", \"json\"]",
        "model = \"claude-opus-5-5\" # active model",
        "tier = \"deep\"",
        "",
        "[engines.claude-opus-api]",
        "kind = \"cli\"",
        "command = \"claude\"",
        "model = \"claude-opus-5-5\"",
        "tier = \"deep\"",
        "",
    ]
    .join(nl)
}

#[test]
fn control_request_validation_enforces_strict_allowlist_and_denies_unknown_fields() {
    let ok_model: ControlRequest = serde_json::from_str(
        r#"{"action":"set_engine_model","engine":"claude-opus","model":"claude-opus-5-6","syncApiFallback":true,"syncClaudeSettings":true}"#,
    )
    .expect("valid set_engine_model");
    assert!(ok_model.validate().is_ok());

    let ok_model_alt: ControlRequest = serde_json::from_str(
        r#"{"action":"set_engine_model","engine":"claude-opus","model":"claude-opus-5-5"}"#,
    )
    .expect("valid alt model");
    assert!(ok_model_alt.validate().is_ok());

    for bad_json in [
        r#"{"action":"set_engine_model","engine":"claude-opus","model":"claude-opus-5-6","extra":1}"#,
        r#"{"action":"set_quota_probes","disableClaudeProbe":true,"unknown":false}"#,
        r#"{"action":"delete_all"}"#,
    ] {
        assert!(
            serde_json::from_str::<ControlRequest>(bad_json).is_err(),
            "expected deserialization error for {bad_json}"
        );
    }

    for invalid_req in [
        ControlRequest::SetEngineModel {
            engine: "codex".into(),
            model: "claude-opus-5-6".into(),
            sync_api_fallback: false,
            sync_claude_settings: false,
        },
        ControlRequest::SetEngineModel {
            engine: "claude-opus-api".into(),
            model: "claude-opus-5-6".into(),
            sync_api_fallback: false,
            sync_claude_settings: false,
        },
        ControlRequest::SetEngineModel {
            engine: "claude-opus".into(),
            model: "claude-sonnet-4-5".into(),
            sync_api_fallback: false,
            sync_claude_settings: false,
        },
        ControlRequest::SetQuotaProbes {
            disable_claude_probe: None,
            disable_codex_probe: None,
            disable_orca_quota_probe: None,
        },
    ] {
        assert!(matches!(
            invalid_req.validate(),
            Err(ControlError::InvalidInput(_))
        ));
    }
}

#[test]
fn toml_surgery_preserves_comments_crlf_lf_and_protected_sections() {
    for nl in ["\n", "\r\n"] {
        let before = sample_local_toml(nl);
        let req = ControlRequest::SetEngineModel {
            engine: "claude-opus".into(),
            model: "claude-opus-5-6".into(),
            sync_api_fallback: true,
            sync_claude_settings: false,
        };
        let edit = edit_local_toml(&before, &req).expect("edit model");
        assert!(edit.synced_api_fallback);
        verify_structural_immutability(&before, &edit.updated, &req, true)
            .expect("structural immutability");
        assert!(edit
            .updated
            .contains(&format!("model = \"claude-opus-5-6\" # active model{nl}")));
        assert!(edit
            .updated
            .contains(&format!("# Chain Home local configuration{nl}")));
        assert!(edit
            .updated
            .contains(&format!("# keep claude probe disabled{nl}")));
        if nl == "\r\n" {
            assert!(!edit.updated.replace("\r\n", "").contains('\n'));
        }

        let probe_req = ControlRequest::SetQuotaProbes {
            disable_claude_probe: Some(false),
            disable_codex_probe: Some(true),
            disable_orca_quota_probe: Some(true),
        };
        let probe_edit = edit_local_toml(&edit.updated, &probe_req).expect("edit probes");
        verify_structural_immutability(&edit.updated, &probe_edit.updated, &probe_req, false)
            .expect("probe structural immutability");
        assert!(probe_edit.updated.contains(&format!(
            "disable_claude_probe = false # inline comment{nl}"
        )));
        assert!(probe_edit
            .updated
            .contains(&format!("disable_codex_probe = true{nl}")));
        assert!(probe_edit
            .updated
            .contains(&format!("disable_orca_quota_probe = true{nl}")));
        if nl == "\r\n" {
            assert!(!probe_edit.updated.replace("\r\n", "").contains('\n'));
        }
    }
}

#[test]
fn toml_surgery_rejects_duplicate_keys_multiline_values_and_missing_sections() {
    let dup_engine =
        "[engines.claude-opus]\nmodel = \"claude-opus-5-5\"\nmodel = \"claude-opus-5-6\"\n";
    let dup_quota = "[quota]\ndisable_claude_probe = true\ndisable_claude_probe = false\n";
    let multiline = "[engines.claude-opus]\nmodel = \"\"\"\nclaude-opus-5-5\n\"\"\"\n";
    let missing_section = "[quota]\ndisable_claude_probe = true\n";
    let missing_model = "[engines.claude-opus]\ncommand = \"claude\"\n";
    let api_missing_model =
        "[engines.claude-opus]\nmodel = \"claude-opus-5-5\"\n[engines.claude-opus-api]\nkind = \"cli\"\ncommand = \"claude\"\n";

    let model_req = ControlRequest::SetEngineModel {
        engine: "claude-opus".into(),
        model: "claude-opus-5-6".into(),
        sync_api_fallback: true,
        sync_claude_settings: false,
    };
    for bad in [
        dup_engine,
        multiline,
        missing_section,
        missing_model,
        api_missing_model,
    ] {
        assert!(
            matches!(
                edit_local_toml(bad, &model_req),
                Err(ControlError::InvalidData(_))
            ),
            "expected InvalidData for:\n{bad}"
        );
    }

    let probe_req = ControlRequest::SetQuotaProbes {
        disable_claude_probe: Some(false),
        disable_codex_probe: None,
        disable_orca_quota_probe: None,
    };
    assert!(matches!(
        edit_local_toml(dup_quota, &probe_req),
        Err(ControlError::InvalidData(_))
    ));
}

#[test]
fn structural_immutability_rejects_any_unrelated_field_change() {
    let before = sample_local_toml("\n");
    let req = ControlRequest::SetEngineModel {
        engine: "claude-opus".into(),
        model: "claude-opus-5-6".into(),
        sync_api_fallback: false,
        sync_claude_settings: false,
    };
    let clean = edit_local_toml(&before, &req).expect("clean edit").updated;
    assert!(verify_structural_immutability(&before, &clean, &req, false).is_ok());

    for (find, replace) in [
        ("path = \"/secret/vault\"", "path = \"/tmp/other\""),
        ("default_sandbox = \"auto\"", "default_sandbox = \"off\""),
        ("mode = \"deny\"", "mode = \"off\""),
        ("max_retries = 2", "max_retries = 1"),
        ("excluded_pools = [\"google\"]", "excluded_pools = []"),
        ("command = \"claude\"", "command = \"sh\""),
        (
            "args = [\"-p\", \"--output-format\", \"json\"]",
            "args = [\"-p\"]",
        ),
    ] {
        let tampered = clean.replace(find, replace);
        assert_ne!(tampered, clean);
        assert!(
            matches!(
                verify_structural_immutability(&before, &tampered, &req, false),
                Err(ControlError::InvalidData(_))
            ),
            "tampering {find} -> {replace} must fail closed"
        );
    }
}

#[test]
fn apply_control_denied_makes_zero_writes() {
    let _guard = lock_controls_test();
    let tmp = TempDir::new();
    let paths = ModePaths::isolated(&tmp.0);
    let original = sample_local_toml("\n");
    let local_path = paths.config_dir.join("local.toml");
    fs::write(&local_path, &original).expect("write local.toml");

    let req = ControlRequest::SetEngineModel {
        engine: "claude-opus".into(),
        model: "claude-opus-5-6".into(),
        sync_api_fallback: true,
        sync_claude_settings: true,
    };
    let err = apply_control_with_approver(&paths, &req, |_| {
        Err(ControlError::ApprovalDenied("cancelled".into()))
    })
    .expect_err("denied");
    assert!(matches!(err, ControlError::ApprovalDenied(_)));
    assert_eq!(fs::read_to_string(&local_path).expect("read"), original);
    assert!(!paths.config_dir.join("backups").exists());
    assert!(!paths.claude_home.exists());
}

#[test]
fn apply_control_approved_creates_backups_and_syncs_all_targets() {
    let _guard = lock_controls_test();
    let tmp = TempDir::new();
    let paths = ModePaths::isolated(&tmp.0);
    let original = sample_local_toml("\n");
    let local_path = paths.config_dir.join("local.toml");
    fs::write(&local_path, &original).expect("write local.toml");
    fs::create_dir_all(&paths.claude_home).expect("mkdir claude");
    let settings_path = paths.claude_home.join("settings.json");
    let orig_settings = "{\n  \"model\": \"claude-opus-5-5[1m]\",\n  \"ultracode\": true\n}\n";
    fs::write(&settings_path, orig_settings).expect("write settings.json");

    let req = ControlRequest::SetEngineModel {
        engine: "claude-opus".into(),
        model: "claude-opus-5-6".into(),
        sync_api_fallback: true,
        sync_claude_settings: true,
    };
    let (summary, state) =
        apply_control_with_approver(&paths, &req, |_| Ok(())).expect("approved update");
    assert!(summary.contains("claude-opus-5-6"));
    assert_eq!(state.model_controls.len(), 1);
    assert_eq!(state.model_controls[0].current_model, "claude-opus-5-6");
    assert!(state.model_controls[0].has_api_fallback);
    assert_eq!(
        state.model_controls[0].claude_settings_model.as_deref(),
        Some("claude-opus-5-6[1m]")
    );

    let updated_toml: toml::Value =
        toml::from_str(&fs::read_to_string(&local_path).expect("read updated")).expect("toml");
    assert_eq!(
        updated_toml["engines"]["claude-opus"]["model"].as_str(),
        Some("claude-opus-5-6")
    );
    assert_eq!(
        updated_toml["engines"]["claude-opus-api"]["model"].as_str(),
        Some("claude-opus-5-6")
    );

    let updated_settings: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&settings_path).expect("read settings"))
            .expect("json");
    assert_eq!(updated_settings["model"], "claude-opus-5-6[1m]");
    assert_eq!(updated_settings["ultracode"], true);

    let backups: Vec<String> = fs::read_dir(paths.config_dir.join("backups"))
        .expect("backups dir")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(backups.iter().any(|n| n.starts_with("local.toml.pre-ui-")));
    assert!(backups
        .iter()
        .any(|n| n.starts_with("claude-settings.json.pre-ui-")));
}

#[test]
fn apply_control_skips_missing_settings_and_rolls_back_on_corrupt_settings() {
    let _guard = lock_controls_test();
    let tmp = TempDir::new();
    let paths = ModePaths::isolated(&tmp.0);
    let original = sample_local_toml("\n");
    let local_path = paths.config_dir.join("local.toml");
    fs::write(&local_path, &original).expect("write local.toml");

    // Missing settings.json -> skips gracefully.
    let req = ControlRequest::SetEngineModel {
        engine: "claude-opus".into(),
        model: "claude-opus-5-6".into(),
        sync_api_fallback: false,
        sync_claude_settings: true,
    };
    let (summary, state) =
        apply_control_with_approver(&paths, &req, |_| Ok(())).expect("skip missing settings");
    assert!(summary.contains("건너뜀"));
    assert_eq!(state.model_controls[0].current_model, "claude-opus-5-6");
    assert!(!paths.claude_home.join("settings.json").exists());

    // Corrupt settings.json -> fails and rolls back local.toml byte-for-byte.
    let before_rollback = fs::read_to_string(&local_path).expect("read before rollback");
    fs::create_dir_all(&paths.claude_home).expect("mkdir claude");
    let settings_path = paths.claude_home.join("settings.json");
    fs::write(&settings_path, "{corrupt json").expect("write corrupt settings");

    let req_revert = ControlRequest::SetEngineModel {
        engine: "claude-opus".into(),
        model: "claude-opus-5-5".into(),
        sync_api_fallback: true,
        sync_claude_settings: true,
    };
    let err = apply_control_with_approver(&paths, &req_revert, |_| Ok(()))
        .expect_err("corrupt settings must fail");
    assert!(matches!(err, ControlError::InvalidData(_)));
    assert_eq!(
        fs::read_to_string(&local_path).expect("read rolled back"),
        before_rollback
    );
}

#[test]
fn apply_control_appends_quota_section_when_local_toml_missing() {
    let _guard = lock_controls_test();
    let tmp = TempDir::new();
    let paths = ModePaths::isolated(&tmp.0);
    let req = ControlRequest::SetQuotaProbes {
        disable_claude_probe: Some(true),
        disable_codex_probe: Some(false),
        disable_orca_quota_probe: Some(true),
    };
    let (_summary, state) =
        apply_control_with_approver(&paths, &req, |_| Ok(())).expect("create quota local.toml");
    assert!(state.quota_probes.disable_claude_probe);
    assert!(!state.quota_probes.disable_codex_probe);
    assert!(state.quota_probes.disable_orca_quota_probe);
    let raw = fs::read_to_string(paths.config_dir.join("local.toml")).expect("read local.toml");
    assert!(raw.contains("[quota]\n"));
}

#[cfg(unix)]
#[test]
fn apply_control_rejects_symlinks_on_all_targets() {
    let _guard = lock_controls_test();
    let req = ControlRequest::SetEngineModel {
        engine: "claude-opus".into(),
        model: "claude-opus-5-6".into(),
        sync_api_fallback: false,
        sync_claude_settings: true,
    };

    // 1. Symlinked local.toml
    {
        let tmp = TempDir::new();
        let paths = ModePaths::isolated(&tmp.0);
        let outside = tmp.0.join("outside.toml");
        fs::write(&outside, sample_local_toml("\n")).expect("write outside");
        std::os::unix::fs::symlink(&outside, paths.config_dir.join("local.toml"))
            .expect("symlink local.toml");
        let err =
            apply_control_with_approver(&paths, &req, |_| Ok(())).expect_err("symlink local.toml");
        assert!(matches!(err, ControlError::PermissionDenied(_)));
    }

    // 2. Symlinked backups dir
    {
        let tmp = TempDir::new();
        let paths = ModePaths::isolated(&tmp.0);
        fs::write(paths.config_dir.join("local.toml"), sample_local_toml("\n"))
            .expect("write local.toml");
        let outside_dir = tmp.0.join("outside-backups");
        fs::create_dir(&outside_dir).expect("mkdir outside");
        std::os::unix::fs::symlink(&outside_dir, paths.config_dir.join("backups"))
            .expect("symlink backups");
        let err =
            apply_control_with_approver(&paths, &req, |_| Ok(())).expect_err("symlink backups");
        assert!(matches!(err, ControlError::PermissionDenied(_)));
    }

    // 3. Symlinked settings.json
    {
        let tmp = TempDir::new();
        let paths = ModePaths::isolated(&tmp.0);
        fs::write(paths.config_dir.join("local.toml"), sample_local_toml("\n"))
            .expect("write local.toml");
        fs::create_dir_all(&paths.claude_home).expect("mkdir claude");
        let outside = tmp.0.join("outside-settings.json");
        fs::write(&outside, "{}").expect("write outside settings");
        std::os::unix::fs::symlink(&outside, paths.claude_home.join("settings.json"))
            .expect("symlink settings.json");
        let err = apply_control_with_approver(&paths, &req, |_| Ok(()))
            .expect_err("symlink settings.json");
        assert!(matches!(err, ControlError::PermissionDenied(_)));
    }
}

#[test]
fn apply_control_serializes_concurrent_approvals_with_in_flight_error() {
    let _guard = lock_controls_test();
    let tmp = TempDir::new();
    let paths = ModePaths::isolated(&tmp.0);
    fs::write(paths.config_dir.join("local.toml"), sample_local_toml("\n"))
        .expect("write local.toml");

    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let entered_bg = Arc::clone(&entered);
    let release_bg = Arc::clone(&release);
    let paths_bg = paths.clone();

    let req1 = ControlRequest::SetQuotaProbes {
        disable_claude_probe: Some(false),
        disable_codex_probe: None,
        disable_orca_quota_probe: None,
    };
    let handle = std::thread::spawn(move || {
        apply_control_with_approver(&paths_bg, &req1, |_| {
            entered_bg.wait();
            release_bg.wait();
            Ok(())
        })
    });

    entered.wait();
    let req2 = ControlRequest::SetQuotaProbes {
        disable_claude_probe: Some(true),
        disable_codex_probe: None,
        disable_orca_quota_probe: None,
    };
    let second = apply_control_with_approver(&paths, &req2, |_| Ok(()));
    assert!(matches!(second, Err(ControlError::InFlight(_))));

    release.wait();
    assert!(handle.join().expect("thread join").is_ok());

    // After guard drop, subsequent call succeeds.
    assert!(apply_control_with_approver(&paths, &req2, |_| Ok(())).is_ok());
}

#[test]
fn collect_controls_state_reports_platform_models_and_safe_settings_read() {
    let tmp = TempDir::new();
    let claude_home = tmp.0.join("claude");
    fs::create_dir_all(&claude_home).expect("mkdir claude");

    let empty_cfg = ChainHomeConfig::default();
    let empty_state = collect_controls_state(&empty_cfg, &tmp.0, &claude_home);
    assert_eq!(empty_state.supported, cfg!(target_os = "macos"));
    assert_eq!(
        empty_state.approval_method,
        if cfg!(target_os = "macos") {
            "macos-dialog"
        } else {
            "unsupported"
        }
    );
    assert!(empty_state.model_controls.is_empty());

    let cfg: ChainHomeConfig = toml::from_str(&sample_local_toml("\n")).expect("parse config");
    fs::write(
        claude_home.join("settings.json"),
        r#"{"model":"claude-opus-5-5[1m]"}"#,
    )
    .expect("write settings");
    // Without local.toml present, editable and has_api_fallback must both be false.
    let no_local_state = collect_controls_state(&cfg, &tmp.0, &claude_home);
    assert!(!no_local_state.model_controls[0].editable);
    assert!(!no_local_state.model_controls[0].has_api_fallback);
    assert_eq!(no_local_state.model_controls[0].settings_status, "ok");

    fs::write(tmp.0.join("local.toml"), sample_local_toml("\n")).expect("write local.toml");
    let state = collect_controls_state(&cfg, &tmp.0, &claude_home);
    assert!(state.quota_probes.disable_claude_probe);
    assert!(state.quota_probes.effective_disable_claude_probe);
    assert!(state.quota_probes.effective_disable_orca_quota_probe);
    assert_eq!(state.model_controls.len(), 1);
    assert_eq!(state.model_controls[0].engine, "claude-opus");
    assert_eq!(state.model_controls[0].current_model, "claude-opus-5-5");
    assert_eq!(
        state.model_controls[0].presets,
        vec!["claude-opus-5-6", "claude-opus-5-5"]
    );
    assert!(state.model_controls[0].editable);
    assert!(state.model_controls[0].has_api_fallback);
    assert_eq!(state.model_controls[0].settings_status, "ok");
    assert_eq!(
        state.model_controls[0].claude_settings_model.as_deref(),
        Some("claude-opus-5-5[1m]")
    );

    #[cfg(unix)]
    {
        fs::remove_file(claude_home.join("settings.json")).expect("remove settings");
        let outside = tmp.0.join("outside.json");
        fs::write(&outside, r#"{"model":"evil"}"#).expect("write outside");
        std::os::unix::fs::symlink(&outside, claude_home.join("settings.json"))
            .expect("symlink settings");
        let sym_state = collect_controls_state(&cfg, &tmp.0, &claude_home);
        assert!(sym_state.model_controls[0].claude_settings_model.is_none());
        assert_eq!(sym_state.model_controls[0].settings_status, "invalid");
    }
}

#[test]
fn sanitize_dialog_summary_strips_controls_bidi_cf_preserves_newlines_and_caps_length() {
    let raw = format!(
        "line1\x00\x1b[31m\u{061C}\u{200B}\u{200F}\u{202A}\u{202E}\u{2060}\u{2066}\u{2069}\u{FEFF}\u{2028}\u{2029}\n{}",
        "가".repeat(700)
    );
    let sanitized = sanitize_dialog_summary(&raw);
    for forbidden in [
        '\x00', '\x1b', '\u{061C}', '\u{200B}', '\u{200F}', '\u{202A}', '\u{202E}', '\u{2060}',
        '\u{2066}', '\u{2069}', '\u{FEFF}', '\u{2028}', '\u{2029}',
    ] {
        assert!(!sanitized.contains(forbidden), "leaked {forbidden:?}");
    }
    assert!(sanitized.starts_with("line1[31m\n"));
    assert_eq!(sanitized.chars().count(), DIALOG_SUMMARY_MAX_CHARS);
}

#[test]
fn sync_api_fallback_fails_closed_when_api_section_missing_in_local_toml() {
    let _guard = lock_controls_test();
    let tmp = TempDir::new();
    let paths = ModePaths::isolated(&tmp.0);
    let raw = "[engines.claude-opus]\nmodel = \"claude-opus-5-5\"\n";
    fs::write(paths.config_dir.join("local.toml"), raw).expect("write local.toml");

    let req = ControlRequest::SetEngineModel {
        engine: "claude-opus".into(),
        model: "claude-opus-5-6".into(),
        sync_api_fallback: true,
        sync_claude_settings: false,
    };
    let called = AtomicBool::new(false);
    let err = apply_control_with_approver(&paths, &req, |_| {
        called.store(true, Ordering::SeqCst);
        Ok(())
    })
    .expect_err("missing api fallback must fail closed");
    assert!(matches!(err, ControlError::InvalidData(_)));
    assert!(!called.load(Ordering::SeqCst));
    assert_eq!(
        fs::read_to_string(paths.config_dir.join("local.toml")).expect("read"),
        raw
    );
}

#[test]
fn prevalidation_runs_before_approver_dialog_and_noop_skips_dialog_and_backups() {
    let _guard = lock_controls_test();
    let tmp = TempDir::new();
    let paths = ModePaths::isolated(&tmp.0);
    let local_path = paths.config_dir.join("local.toml");

    // 1. Uneditable multiline local.toml -> approver never called.
    fs::write(
        &local_path,
        "[engines.claude-opus]\nmodel = \"\"\"\nclaude-opus-5-5\n\"\"\"\n",
    )
    .expect("write multiline");
    let called = AtomicBool::new(false);
    let req = ControlRequest::SetEngineModel {
        engine: "claude-opus".into(),
        model: "claude-opus-5-6".into(),
        sync_api_fallback: false,
        sync_claude_settings: false,
    };
    let err = apply_control_with_approver(&paths, &req, |_| {
        called.store(true, Ordering::SeqCst);
        Ok(())
    })
    .expect_err("uneditable local.toml");
    assert!(matches!(err, ControlError::InvalidData(_)));
    assert!(!called.load(Ordering::SeqCst));

    // 2. Corrupt settings.json -> approver never called.
    fs::write(&local_path, sample_local_toml("\n")).expect("write valid local.toml");
    fs::create_dir_all(&paths.claude_home).expect("mkdir claude");
    fs::write(paths.claude_home.join("settings.json"), "{corrupt").expect("write corrupt");
    let req_sync = ControlRequest::SetEngineModel {
        engine: "claude-opus".into(),
        model: "claude-opus-5-6".into(),
        sync_api_fallback: true,
        sync_claude_settings: true,
    };
    let err = apply_control_with_approver(&paths, &req_sync, |_| {
        called.store(true, Ordering::SeqCst);
        Ok(())
    })
    .expect_err("corrupt settings.json");
    assert!(matches!(err, ControlError::InvalidData(_)));
    assert!(!called.load(Ordering::SeqCst));
    assert!(!paths.config_dir.join("backups").exists());

    // 3. No-op model + settings -> returns Ok without calling dialog or creating backups.
    fs::write(
        paths.claude_home.join("settings.json"),
        "{\n  \"model\": \"claude-opus-5-5[1m]\"\n}\n",
    )
    .expect("write matching settings");
    let req_noop_model = ControlRequest::SetEngineModel {
        engine: "claude-opus".into(),
        model: "claude-opus-5-5".into(),
        sync_api_fallback: true,
        sync_claude_settings: true,
    };
    let (summary, state) = apply_control_with_approver(&paths, &req_noop_model, |_| {
        called.store(true, Ordering::SeqCst);
        Ok(())
    })
    .expect("no-op model");
    assert!(!called.load(Ordering::SeqCst));
    assert!(summary.contains("변경 없음"));
    assert!(!paths.config_dir.join("backups").exists());
    assert_eq!(state.model_controls[0].current_model, "claude-opus-5-5");

    // 4. No-op quota probe -> skips dialog and backups.
    let req_noop_probe = ControlRequest::SetQuotaProbes {
        disable_claude_probe: Some(true),
        disable_codex_probe: None,
        disable_orca_quota_probe: None,
    };
    let (summary, _) = apply_control_with_approver(&paths, &req_noop_probe, |_| {
        called.store(true, Ordering::SeqCst);
        Ok(())
    })
    .expect("no-op probe");
    assert!(!called.load(Ordering::SeqCst));
    assert!(summary.contains("변경 없음"));
    assert!(!paths.config_dir.join("backups").exists());
}

#[test]
fn toml_surgery_preserves_single_quotes_no_trailing_nl_rejects_newline_eq_and_allows_nan() {
    // Preserve single quotes and absence of trailing newline.
    let single_quoted = "[engines.claude-opus]\nmodel = 'claude-opus-5-5'";
    let req = ControlRequest::SetEngineModel {
        engine: "claude-opus".into(),
        model: "claude-opus-5-6".into(),
        sync_api_fallback: false,
        sync_claude_settings: false,
    };
    let edit = edit_local_toml(single_quoted, &req).expect("single quote edit");
    assert_eq!(
        edit.updated,
        "[engines.claude-opus]\nmodel = 'claude-opus-5-6'"
    );
    verify_structural_immutability(single_quoted, &edit.updated, &req, false)
        .expect("single quote immutability");

    // Preserve absence of trailing newline when appending or inserting [quota].
    let probe_req = ControlRequest::SetQuotaProbes {
        disable_claude_probe: Some(true),
        disable_codex_probe: None,
        disable_orca_quota_probe: None,
    };
    let appended = edit_local_toml(&edit.updated, &probe_req).expect("append quota");
    assert!(!appended.updated.ends_with('\n'));
    assert!(appended.updated.ends_with("disable_claude_probe = true"));
    verify_structural_immutability(&edit.updated, &appended.updated, &probe_req, false)
        .expect("append quota immutability");

    let insert_req = ControlRequest::SetQuotaProbes {
        disable_claude_probe: None,
        disable_codex_probe: Some(true),
        disable_orca_quota_probe: None,
    };
    let inserted = edit_local_toml(&appended.updated, &insert_req).expect("insert quota key");
    assert!(!inserted.updated.ends_with('\n'));
    assert!(inserted.updated.ends_with("disable_codex_probe = true"));
    verify_structural_immutability(&appended.updated, &inserted.updated, &insert_req, false)
        .expect("insert quota immutability");

    // Reject newline between '=' and value.
    for bad in [
        "[engines.claude-opus]\nmodel =\n\"claude-opus-5-5\"\n",
        "[engines.claude-opus]\nmodel\n= \"claude-opus-5-5\"\n",
    ] {
        assert!(matches!(
            edit_local_toml(bad, &req),
            Err(ControlError::InvalidData(_))
        ));
    }
    let bad_bool = "[quota]\ndisable_claude_probe =\ntrue\n";
    assert!(matches!(
        edit_local_toml(bad_bool, &probe_req),
        Err(ControlError::InvalidData(_))
    ));

    // Tolerate pre-existing unrelated NaN float in local.toml.
    let with_nan = "unrelated_metric = nan\n[engines.claude-opus]\nmodel = \"claude-opus-5-5\"\n";
    let nan_edit = edit_local_toml(with_nan, &req).expect("edit with nan");
    verify_structural_immutability(with_nan, &nan_edit.updated, &req, false)
        .expect("NaN float must not break structural immutability");
}

#[test]
fn controls_state_reports_settings_statuses_128_char_cap_and_env_probe_overrides() {
    let tmp = TempDir::new();
    let claude_home = tmp.0.join("claude");
    let cfg: ChainHomeConfig = toml::from_str(&sample_local_toml("\n")).expect("parse config");
    fs::write(tmp.0.join("local.toml"), sample_local_toml("\n")).expect("write local");

    // 1. Absent settings.json
    let absent = collect_controls_state(&cfg, &tmp.0, &claude_home);
    assert_eq!(absent.model_controls[0].settings_status, "absent");
    assert!(absent.model_controls[0].claude_settings_model.is_none());

    // 2. Missing model field
    fs::create_dir_all(&claude_home).expect("mkdir claude");
    fs::write(claude_home.join("settings.json"), r#"{"ultracode":true}"#).expect("write");
    let missing = collect_controls_state(&cfg, &tmp.0, &claude_home);
    assert_eq!(missing.model_controls[0].settings_status, "missing_model");
    assert!(missing.model_controls[0].claude_settings_model.is_none());

    // 3. Invalid JSON
    fs::write(claude_home.join("settings.json"), "not-json").expect("write");
    let invalid = collect_controls_state(&cfg, &tmp.0, &claude_home);
    assert_eq!(invalid.model_controls[0].settings_status, "invalid");

    // 4. 128-char UTF-8 safe cap on claude_settings_model
    let long_model = format!("{}-end", "가".repeat(140));
    fs::write(
        claude_home.join("settings.json"),
        serde_json::json!({"model": long_model}).to_string(),
    )
    .expect("write long model");
    let capped = collect_controls_state(&cfg, &tmp.0, &claude_home);
    assert_eq!(capped.model_controls[0].settings_status, "ok");
    let model_str = capped.model_controls[0]
        .claude_settings_model
        .as_deref()
        .expect("capped model");
    assert_eq!(model_str.chars().count(), 128);

    // 5. Effective quota probes reflect env overrides identically to quota::probe_flags_with
    let base_cfg = ChainHomeConfig::default();
    let overridden = build_controls_state_with(
        &base_cfg,
        None,
        read_claude_settings_info(&claude_home),
        |k| match k {
            "CHAIN_HOME_DISABLE_CLAUDE_QUOTA_PROBE" => Some("1".into()),
            "CHAIN_HOME_DISABLE_CODEX_QUOTA_PROBE" => Some("1".into()),
            _ => None,
        },
    );
    assert!(!overridden.quota_probes.disable_claude_probe);
    assert!(!overridden.quota_probes.disable_codex_probe);
    assert!(!overridden.quota_probes.disable_orca_quota_probe);
    assert!(overridden.quota_probes.effective_disable_claude_probe);
    assert!(overridden.quota_probes.effective_disable_codex_probe);
    assert!(overridden.quota_probes.effective_disable_orca_quota_probe);
}

#[test]
fn backup_pruning_keeps_newest_20_per_prefix_and_ignores_symlinks() {
    let tmp = TempDir::new();
    let backups = tmp.0.join("backups");
    fs::create_dir_all(&backups).expect("mkdir backups");

    for i in 1..=25u64 {
        fs::write(
            backups.join(format!("local.toml.pre-ui-{i:04}-0123456789abcdef")),
            format!("v{i}"),
        )
        .expect("write local backup");
        fs::write(
            backups.join(format!(
                "claude-settings.json.pre-ui-{i:04}-fedcba9876543210"
            )),
            format!("s{i}"),
        )
        .expect("write settings backup");
    }
    fs::write(backups.join("local.toml.pre-ui-manual"), "manual").expect("write manual backup");
    fs::write(
        backups.join("claude-settings.json.initial-before-sync"),
        "keep",
    )
    .expect("write sync backup");

    #[cfg(unix)]
    {
        let outside = tmp.0.join("outside.txt");
        fs::write(&outside, "secret").expect("write outside");
        std::os::unix::fs::symlink(
            &outside,
            backups.join("local.toml.pre-ui-0000-0123456789abcdef"),
        )
        .expect("symlink");
    }

    prune_backups(&backups, LOCAL_BACKUP_PREFIX);
    prune_backups(&backups, SETTINGS_BACKUP_PREFIX);

    let local_kept: Vec<String> = fs::read_dir(&backups)
        .expect("read_dir")
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_type().is_ok_and(|t| t.is_file() && !t.is_symlink())
                && e.file_name()
                    .to_string_lossy()
                    .starts_with(LOCAL_BACKUP_PREFIX)
        })
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(local_kept.len(), 21);
    assert!(backups.join("local.toml.pre-ui-manual").is_file());
    assert!(local_kept.iter().any(|n| n.contains("-0025-")));
    assert!(local_kept.iter().any(|n| n.contains("-0006-")));
    assert!(!local_kept.iter().any(|n| n.contains("-0005-")));

    let settings_kept = fs::read_dir(&backups)
        .expect("read_dir")
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(SETTINGS_BACKUP_PREFIX)
        })
        .count();
    assert_eq!(settings_kept, 20);
    assert!(backups
        .join("claude-settings.json.initial-before-sync")
        .exists());
    #[cfg(unix)]
    assert!(backups
        .join("local.toml.pre-ui-0000-0123456789abcdef")
        .symlink_metadata()
        .is_ok());
}

#[test]
fn rejection_cooldown_blocks_subsequent_calls_with_in_flight_without_dialog() {
    let _guard = lock_controls_test();
    let tmp = TempDir::new();
    let paths = ModePaths::isolated(&tmp.0);
    fs::write(paths.config_dir.join("local.toml"), sample_local_toml("\n"))
        .expect("write local.toml");
    let req = ControlRequest::SetQuotaProbes {
        disable_claude_probe: Some(false),
        disable_codex_probe: None,
        disable_orca_quota_probe: None,
    };

    let err = apply_control_with_cooldown_approver(&paths, &req, |_| {
        Err(ControlError::ApprovalDenied("user cancelled".into()))
    })
    .expect_err("first call denied");
    assert!(matches!(err, ControlError::ApprovalDenied(_)));

    let second_called = AtomicBool::new(false);
    let err2 = apply_control_with_cooldown_approver(&paths, &req, |_| {
        second_called.store(true, Ordering::SeqCst);
        Ok(())
    })
    .expect_err("cooldown active");
    assert!(matches!(
        err2,
        ControlError::InFlight("approval cooldown active")
    ));
    assert!(!second_called.load(Ordering::SeqCst));
    reset_approval_cooldown_for_test();
}

#[test]
fn apply_control_acquires_modes_lock_and_ignores_broken_config_toml_post_commit() {
    let _guard = lock_controls_test();
    let tmp = TempDir::new();
    let paths = ModePaths::isolated(&tmp.0);
    fs::write(paths.config_dir.join("local.toml"), sample_local_toml("\n"))
        .expect("write local.toml");
    // Corrupt unrelated config.toml to prove post-commit state does not call load_from.
    fs::write(paths.config_dir.join("config.toml"), "[broken = = toml")
        .expect("write broken config.toml");
    fs::create_dir_all(&paths.claude_home).expect("mkdir claude");
    fs::write(
        paths.claude_home.join("settings.json"),
        "{\"model\":\"claude-opus-5-5[1m]\"}\n",
    )
    .expect("write settings");

    let req = ControlRequest::SetEngineModel {
        engine: "claude-opus".into(),
        model: "claude-opus-5-6".into(),
        sync_api_fallback: true,
        sync_claude_settings: true,
    };
    let (_summary, state) = apply_control_with_approver(&paths, &req, |_| Ok(()))
        .expect("succeeds despite config.toml");
    assert!(paths.config_dir.join("modes.lock").exists());
    assert!(paths.config_dir.join("controls.lock").exists());
    assert_eq!(state.model_controls[0].current_model, "claude-opus-5-6");
    assert_eq!(state.model_controls[0].settings_status, "ok");

    #[cfg(unix)]
    {
        // Reject symlinked modes.lock before invoking approver.
        fs::remove_file(paths.config_dir.join("modes.lock")).expect("rm modes.lock");
        let outside = tmp.0.join("outside.lock");
        fs::write(&outside, "").expect("write outside lock");
        std::os::unix::fs::symlink(&outside, paths.config_dir.join("modes.lock"))
            .expect("symlink modes.lock");
        let called = AtomicBool::new(false);
        let req2 = ControlRequest::SetEngineModel {
            engine: "claude-opus".into(),
            model: "claude-opus-5-5".into(),
            sync_api_fallback: true,
            sync_claude_settings: true,
        };
        let err = apply_control_with_approver(&paths, &req2, |_| {
            called.store(true, Ordering::SeqCst);
            Ok(())
        })
        .expect_err("symlink modes.lock must fail");
        assert!(matches!(err, ControlError::PermissionDenied(_)));
        assert!(!called.load(Ordering::SeqCst));

        // Simulate post-approval settings commit failure -> rolls back local.toml & reports status.
        fs::remove_file(paths.config_dir.join("modes.lock")).expect("rm symlink modes.lock");
        let before_rb = fs::read_to_string(paths.config_dir.join("local.toml")).expect("read");
        use std::os::unix::fs::PermissionsExt;
        let claude_home = paths.claude_home.clone();
        let rb_err = apply_control_with_approver(&paths, &req2, |_| {
            fs::set_permissions(&claude_home, fs::Permissions::from_mode(0o500)).expect("chmod ro");
            Ok(())
        })
        .expect_err("read-only claude_home must fail commit");
        let _ = fs::set_permissions(&paths.claude_home, fs::Permissions::from_mode(0o700));
        assert!(
            rb_err.to_string().contains("local.toml rolled back"),
            "expected rollback status in error: {rb_err}"
        );
        assert_eq!(
            fs::read_to_string(paths.config_dir.join("local.toml")).expect("read after rb"),
            before_rb
        );
    }
}
