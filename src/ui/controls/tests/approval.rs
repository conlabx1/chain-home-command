use super::*;
use crate::ui::server::{control_error_response, ApiError};

fn assert_conflict(error: ControlError) {
    assert!(matches!(error, ControlError::ConfigChanged));
    let ApiError::Json("409 Conflict", body) = control_error_response(error) else {
        panic!("expected HTTP conflict with JSON");
    };
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["ok"], false);
    assert!(json["error"].as_str().unwrap().contains("changed"));
}

#[test]
fn changes_during_approval_preserve_both_files_and_skip_backups() -> io::Result<()> {
    let _guard = lock_controls_test();
    for change_local in [true, false] {
        reset_approval_cooldown_for_test();
        let tmp = TempDir::new();
        let paths = ModePaths::isolated(&tmp.0);
        let local = paths.config_dir.join("local.toml");
        let settings = paths.claude_home.join("settings.json");
        fs::create_dir_all(&paths.claude_home)?;
        let original = sample_local_toml("\n");
        fs::write(&local, &original)?;
        fs::write(&settings, "{}")?;
        let req = ControlRequest::SetEngineModel {
            engine: "claude-opus".into(),
            model: "claude-opus-5-6".into(),
            sync_api_fallback: false,
            sync_claude_settings: true,
        };
        let expected_local = if change_local {
            format!("{original}# edit\n")
        } else {
            original
        };
        let expected_settings = if change_local { "{}" } else { "{ }" };
        let err = apply_control_with_approver(&paths, &req, |_| {
            if change_local {
                fs::write(&local, &expected_local)?;
            } else {
                fs::write(&settings, expected_settings)?;
            }
            Ok(())
        })
        .unwrap_err();
        assert_conflict(err);
        assert_eq!(fs::read_to_string(local)?, expected_local);
        assert_eq!(fs::read_to_string(settings)?, expected_settings);
        assert!(!paths.config_dir.join("backups").exists());
    }
    Ok(())
}

#[test]
fn deleting_settings_during_approval_conflicts_and_allows_immediate_retry() -> io::Result<()> {
    let _guard = lock_controls_test();
    let tmp = TempDir::new();
    let paths = ModePaths::isolated(&tmp.0);
    let local = paths.config_dir.join("local.toml");
    let settings = paths.claude_home.join("settings.json");
    fs::create_dir_all(&paths.claude_home)?;
    let original = sample_local_toml("\n");
    fs::write(&local, &original)?;
    fs::write(&settings, "{}")?;
    let req = ControlRequest::SetEngineModel {
        engine: "claude-opus".into(),
        model: "claude-opus-5-6".into(),
        sync_api_fallback: false,
        sync_claude_settings: true,
    };
    let err = apply_control_with_approver(&paths, &req, |_| {
        fs::remove_file(&settings)?;
        Ok(())
    })
    .unwrap_err();
    assert_conflict(err);
    assert_eq!(fs::read_to_string(&local)?, original);
    assert!(!settings.try_exists()?);
    assert!(!paths.config_dir.join("backups").try_exists()?);

    let (_, state) = apply_control_with_approver(&paths, &req, |_| Ok(())).unwrap();
    assert_eq!(state.model_controls[0].current_model, "claude-opus-5-6");
    assert!(!settings.try_exists()?);
    assert!(matches!(
        check_approval_cooldown(),
        Err(ControlError::InFlight(_))
    ));
    Ok(())
}

#[test]
fn creating_empty_local_during_approval_conflicts() -> io::Result<()> {
    let _guard = lock_controls_test();
    let tmp = TempDir::new();
    let paths = ModePaths::isolated(&tmp.0);
    let local = paths.config_dir.join("local.toml");
    let req = ControlRequest::SetQuotaProbes {
        disable_claude_probe: None,
        disable_codex_probe: Some(true),
        disable_orca_quota_probe: None,
    };
    let err = apply_control_with_approver(&paths, &req, |_| {
        fs::write(&local, "")?;
        Ok(())
    })
    .unwrap_err();
    assert_conflict(err);
    assert!(fs::read(local)?.is_empty());
    assert!(!paths.config_dir.join("backups").exists());
    Ok(())
}

#[test]
fn unsynced_settings_change_does_not_block_local_approval() -> io::Result<()> {
    let _guard = lock_controls_test();
    let tmp = TempDir::new();
    let paths = ModePaths::isolated(&tmp.0);
    fs::create_dir_all(&paths.claude_home)?;
    let settings = paths.claude_home.join("settings.json");
    fs::write(paths.config_dir.join("local.toml"), sample_local_toml("\n"))?;
    let req = ControlRequest::SetEngineModel {
        engine: "claude-opus".into(),
        model: "claude-opus-5-6".into(),
        sync_api_fallback: false,
        sync_claude_settings: false,
    };
    let (_, state) = apply_control_with_approver(&paths, &req, |_| {
        fs::write(&settings, "{}")?;
        Ok(())
    })
    .unwrap();
    assert_eq!(state.model_controls[0].current_model, "claude-opus-5-6");
    assert_eq!(fs::read_to_string(settings)?, "{}");
    Ok(())
}
