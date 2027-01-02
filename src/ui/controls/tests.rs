use super::*;
use crate::ui::tests::{login, post, server_without_orca};
use crate::{
    test_support::TempDir,
    ui::auth::{control_error_response, ApiError},
};
use serde_json::{json, Value};
use std::fs;

static TEST_LOCK: Mutex<()> = Mutex::new(());
const LOCAL: &str = r#"# keep
[[protected_paths]]
path = "/secret"
[policy]
sandbox_mode = "auto"
[quota]
disable_claude_probe = true # comment
[engines.claude-opus]
kind = "cli"
command = "claude"
model = 'claude-opus-5-5' # primary
[engines.claude-opus-api]
kind = "cli"
command = "claude"
model = "claude-opus-5-5"
"#;
const SETTINGS: &str = r#"{"model":"old","permissions":{"deny":["a"]}}"#;

fn model() -> ControlRequest {
    serde_json::from_value(json!({"action":"set_engine_model","engine":"claude-opus",
        "model":"claude-opus-5-6","syncApiFallback":true,"syncClaudeSettings":true}))
    .unwrap()
}
fn quota() -> ControlRequest {
    serde_json::from_value(
        json!({"action":"set_quota_probes","disableClaudeProbe":false,
        "disableCodexProbe":true,"disableOrcaQuotaProbe":true}),
    )
    .unwrap()
}
fn reset() {
    *CONTROLS.lock().unwrap() = Approval::new();
    *UNLOCK.lock().unwrap() = Approval::new();
}
fn init(tmp: &TempDir) -> (MutexGuard<'static, ()>, ModePaths) {
    let guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset();
    let p = ModePaths::isolated(&tmp.0);
    fs::create_dir(&p.claude_home).unwrap();
    fs::write(p.config_dir.join("local.toml"), LOCAL).unwrap();
    fs::write(p.claude_home.join("settings.json"), SETTINGS).unwrap();
    (guard, p)
}
fn status(e: ControlError, expected: &str) {
    let ApiError::Json(actual, bytes) = control_error_response(e) else {
        panic!()
    };
    assert_eq!(actual, expected);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["ok"],
        false
    );
}
fn deny() -> Result<()> {
    Err(ControlError::ApprovalDenied("denied".into()))
}

#[test]
fn separate_serial_approvals_with_backoff_and_cooldowns() {
    let tmp = TempDir::new();
    let (_lock, p) = init(&tmp);
    for seconds in [30, 60, 120, 240, 300, 300] {
        let mut unlock = Approval::acquire(&UNLOCK).unwrap();
        let before = Instant::now();
        assert!(unlock.decide(deny(), true).is_err());
        assert_eq!((unlock.until.unwrap() - before).as_secs(), seconds);
        assert!(Approval::acquire(&CONTROLS).is_ok());
        assert!(Approval::acquire(&UNLOCK).is_err());
        drop(unlock);
        assert!(Approval::acquire(&UNLOCK).is_err());
        UNLOCK.lock().unwrap().until = None;
    }
    let mut unlock = Approval::acquire(&UNLOCK).unwrap();
    unlock.success();
    assert_eq!(unlock.streak, 0);
    drop(unlock);

    let server = server_without_orca(&tmp);
    let auth = login(&server);
    let local = p.config_dir.join("local.toml");
    for (approve, seconds) in [(false, 30), (true, 10)] {
        *CONTROLS.lock().unwrap() = Approval::new();
        let before = Instant::now();
        let res = apply_control_inner(&p, &quota(), |summary| {
            assert!(summary.contains("disable_orca_quota_probe = true"));
            assert!(matches!(
                apply_control_inner(&p, &model(), |_| panic!()),
                Err(ControlError::InFlight(_))
            ));
            if approve {
                Ok(())
            } else {
                deny()
            }
        });
        if !approve {
            status(res.unwrap_err(), "403 Forbidden");
            assert_eq!(fs::read_to_string(&local).unwrap(), LOCAL);
            assert!(!p.config_dir.join("backups").exists());
        } else {
            assert!(res.is_ok());
        }
        assert_eq!(
            (CONTROLS.lock().unwrap().until.unwrap() - before).as_secs(),
            seconds
        );
        let blocked = apply_control_inner(&p, &model(), |_| panic!()).unwrap_err();
        status(blocked, "429 Too Many Requests");
        let probes = r#"{"action":"set_quota_probes","disableClaudeProbe":true}"#;
        assert!(post(&server, "controls", &auth, probes, 429).contains("approval cooldown active"));
    }
    reset();
}

#[test]
fn span_edits_are_exact_and_structurally_verified() {
    for nl in ["\n", "\r\n"] {
        for raw in [LOCAL, LOCAL.trim_end()] {
            let raw = raw.replace('\n', nl);
            let (edited, _) = toml_edit_ops::edit(&raw, &model()).unwrap();
            assert_eq!(edited, raw.replace("5-5", "5-6"));
            for bad in [
                edited.replace("/secret", "/leak"),
                edited.replace("auto", "off"),
                edited.replace("true", "false"),
                edited.replace("5-6", "5-5"),
            ] {
                assert!(toml_edit_ops::verify(&raw, &bad, &model()).is_err());
            }
            let (edited, _) = toml_edit_ops::edit(&raw, &quota()).unwrap();
            let expected = format!(
                "false # comment{nl}disable_codex_probe = true{nl}disable_orca_quota_probe = true"
            );
            assert_eq!(edited, raw.replace("true # comment", &expected));
        }
    }
    for raw in [
        "",
        "[quota]",
        "[quota]\r\n",
        "[quota]\ndisable_claude_probe=false",
        "extra = nan\n[quota]\n[policy]\nsandbox_mode='auto'",
    ] {
        let (out, _) = toml_edit_ops::edit(raw, &quota()).unwrap();
        assert!(out.contains("disable_codex_probe = true"));
        assert_eq!(out.ends_with('\n'), raw.is_empty() || raw.ends_with('\n'));
    }
    for raw in [
        "quota={}",
        "quota.disable_codex_probe=true",
        "[quota]\ndisable_codex_probe='x'",
        "[quota]\n\"disable_codex_probe\"=true",
        "[quota]\n[quota]",
    ] {
        assert!(toml_edit_ops::edit(raw, &quota()).is_err(), "{raw}");
    }
    for line in [
        "model = \"\"\"abc\"\"\"",
        "model=1",
        "model=\n'abc'",
        "'model'='abc'",
        "model='a'\nmodel='b'",
        "model = \x27\x27\x27abc\x27\x27\x27",
    ] {
        let raw = LOCAL.replace("model = 'claude-opus-5-5'", line);
        assert!(toml_edit_ops::edit(&raw, &model()).is_err(), "{line}");
    }
}

#[test]
fn model_sync_permissions_backups_and_noop() -> Result<()> {
    let tmp = TempDir::new();
    let (_lock, p) = init(&tmp);
    let local = tmp.0.join("local.toml");
    let settings = p.claude_home.join("settings.json");
    let dir = tmp.0.join("backups");
    fs::write(tmp.0.join("config.toml"), "[broken")?;
    #[cfg(unix)]
    fs::set_permissions(&local, std::os::unix::fs::PermissionsExt::from_mode(0o640))?;
    let (summary, state) = apply_control_inner(&p, &model(), |prompt| {
        for word in ["claude-opus-api", "claude-opus-5-6[1m]", "settings.json"] {
            assert!(prompt.contains(word));
        }
        Ok(())
    })?;
    assert!(summary.contains("settings.json"));
    let item = &state.model_controls[0];
    assert!(item.editable && item.has_api_fallback);
    assert_eq!(item.current_model, "claude-opus-5-6");
    assert_eq!(item.presets, ALLOWED_CLAUDE_OPUS_MODELS);
    assert_eq!(state.supported, cfg!(target_os = "macos"));
    assert_eq!(fs::read_to_string(&local)?, LOCAL.replace("5-5", "5-6"));
    let value: Value = serde_json::from_str(&fs::read_to_string(&settings)?).unwrap();
    assert_eq!(
        value,
        json!({"model":"claude-opus-5-6[1m]","permissions":{"deny":["a"]}})
    );
    for name in ["controls.lock", "modes.lock"] {
        assert!(tmp.0.join(name).exists());
    }
    reset();
    let (summary, _) = apply_control_inner(&p, &model(), |_| panic!())?;
    assert!(summary.contains("변경 없음"));
    let backups: Vec<_> = fs::read_dir(&dir)?.map(|e| e.unwrap().path()).collect();
    assert_eq!(backups.len(), 2);
    for path in backups {
        let raw = fs::read_to_string(&path)?;
        assert_eq!(
            raw,
            if path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("local.")
            {
                LOCAL
            } else {
                SETTINGS
            }
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            for (file, mode) in [(&dir, 0o700), (&path, 0o600), (&local, 0o640)] {
                assert_eq!(fs::metadata(file)?.mode() & 0o777, mode);
            }
        }
    }
    Ok(())
}

#[test]
fn recheck_after_approval_rejects_changed_missing_or_new_files() -> Result<()> {
    let tmp = TempDir::new();
    let (_lock, p) = init(&tmp);
    let local = tmp.0.join("local.toml");
    let settings = p.claude_home.join("settings.json");
    for (target, new) in [
        (&local, Some("# change")),
        (&settings, Some("{}")),
        (&settings, None),
        (&local, Some("[broken")),
    ] {
        fs::write(&local, LOCAL)?;
        fs::write(&settings, SETTINGS)?;
        let e = apply_control_inner(&p, &model(), |_| {
            if let Some(raw) = new {
                fs::write(target, raw)?;
            } else {
                fs::remove_file(target)?;
            }
            Ok(())
        })
        .unwrap_err();
        status(e, "409 Conflict");
        assert_eq!(fs::read_to_string(target).ok().as_deref(), new);
        if target == &local {
            assert_eq!(fs::read_to_string(&settings)?, SETTINGS);
        } else {
            assert_eq!(fs::read_to_string(&local)?, LOCAL);
        }
        assert!(!tmp.0.join("backups").exists());
    }
    fs::remove_file(&local)?;
    let e = apply_control_inner(&p, &quota(), |_| Ok(fs::write(&local, "")?)).unwrap_err();
    status(e, "409 Conflict");
    fs::remove_file(&local)?;
    apply_control_inner(&p, &quota(), |_| Ok(fs::write(&settings, "{}")?))?;
    assert!(fs::read_to_string(local)?.starts_with("[quota]"));
    reset();
    Ok(())
}

#[test]
fn prevalidation_and_safe_settings_state() -> Result<()> {
    let tmp = TempDir::new();
    let (_lock, p) = init(&tmp);
    let local = tmp.0.join("local.toml");
    let file = p.claude_home.join("settings.json");
    fs::write(
        &local,
        LOCAL.split("[engines.claude-opus-api]").next().unwrap(),
    )?;
    assert!(apply_control_inner(&p, &model(), |_| panic!()).is_err());
    fs::write(&local, LOCAL)?;
    for raw in ["not json", "[]", r#"{"model":false}"#] {
        fs::write(&file, raw)?;
        assert_eq!(storage::settings_info(&p.claude_home).1, "invalid");
        assert!(apply_control_inner(&p, &model(), |_| panic!()).is_err());
    }
    assert!(!tmp.0.join("backups").exists());
    fs::write(&file, "{}")?;
    assert_eq!(storage::settings_info(&p.claude_home).1, "missing_model");
    fs::write(&file, json!({"model":"가".repeat(150)}).to_string())?;
    assert_eq!(
        storage::settings_info(&p.claude_home)
            .0
            .unwrap()
            .chars()
            .count(),
        128
    );
    fs::remove_file(&file)?;
    let (_, state) = apply_control_inner(&p, &model(), |_| Ok(()))?;
    assert_eq!(state.model_controls[0].settings_status, "absent");
    assert!(!file.exists());
    let q = build_quota_probe_state_with(&Default::default(), |_| Some("1".into()));
    assert!(
        q.effective_disable_claude_probe
            && q.effective_disable_codex_probe
            && q.effective_disable_orca_quota_probe
    );
    assert!(!q.disable_claude_probe && !q.disable_codex_probe && !q.disable_orca_quota_probe);
    reset();
    Ok(())
}

#[cfg(unix)]
#[test]
fn symlinks_are_refused_and_late_settings_failure_rolls_back() -> Result<()> {
    use std::os::unix::fs::symlink;
    let tmp = TempDir::new();
    let (_lock, p) = init(&tmp);
    let local = tmp.0.join("local.toml");
    let settings = p.claude_home.join("settings.json");
    let plan = Plan::prepare(&p, &model())?;
    for target in [
        local.clone(),
        settings.clone(),
        p.claude_home.clone(),
        tmp.0.join("backups"),
        tmp.0.join("modes.lock"),
        tmp.0.join("controls.lock"),
    ] {
        let original = tmp.0.join("original");
        if target.exists() {
            fs::rename(&target, &original)?;
        }
        symlink(&original, &target)?;
        let e = apply_control_inner(&p, &model(), |_| panic!()).unwrap_err();
        status(e, "403 Forbidden");
        fs::remove_file(&target)?;
        if original.exists() {
            fs::rename(&original, &target)?;
        }
    }
    fs::remove_file(&settings)?;
    symlink(&local, &settings)?;
    let err = plan.write_files(&p).unwrap_err();
    assert!(err.to_string().contains("local.toml rolled back"));
    assert_eq!(fs::read_to_string(local)?, LOCAL);
    Ok(())
}

#[test]
fn dialog_text_is_bounded_and_error_details_stay_local() {
    let text = sanitize_dialog_summary(&format!(
        "a\r\n\t\u{202e}\u{2028}\u{0600}\u{feff}{}",
        "가".repeat(700)
    ));
    assert!(text.starts_with("a\n가"));
    assert_eq!(text.chars().count(), 600);
    for (err, expected) in [
        (
            ControlError::Unsupported("secret".into()),
            "501 Not Implemented",
        ),
        (
            ControlError::RollbackFailed("secret".into()),
            "500 Internal Server Error",
        ),
        (
            ControlError::InvalidData("secret".into()),
            "422 Unprocessable Entity",
        ),
    ] {
        let ApiError::Json(code, bytes) = control_error_response(err) else {
            panic!()
        };
        assert_eq!(code, expected);
        assert!(!String::from_utf8(bytes).unwrap().contains("secret"));
    }
}

#[test]
fn pruning_only_removes_old_generated_regular_backups() -> io::Result<()> {
    let tmp = TempDir::new();
    let prefix = "local.toml.pre-ui-";
    let file = |n| tmp.0.join(format!("{prefix}{n}-0123456789abcdef"));
    for n in 1..=22 {
        fs::write(file(n), "")?;
    }
    let custom = tmp.0.join(format!("{prefix}0-user"));
    fs::write(&custom, "")?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(&custom, file(0))?;
    storage::prune_backups(&tmp.0, prefix);
    assert!(custom.exists() && !file(2).exists() && file(3).exists() && file(22).exists());
    #[cfg(unix)]
    assert!(file(0).is_symlink());
    Ok(())
}

#[cfg(not(target_os = "macos"))]
#[test]
fn native_approval_is_unsupported() {
    let tmp = TempDir::new();
    let (_lock, _) = init(&tmp);
    let s = server_without_orca(&tmp);
    let challenge = r#"{"method":"macos_approval","challenge":"ABC123"}"#;
    let probes = r#"{"action":"set_quota_probes","disableClaudeProbe":false}"#;
    post(&s, "unlock", "", challenge, 501);
    post(&s, "controls", &login(&s), probes, 501);
}
