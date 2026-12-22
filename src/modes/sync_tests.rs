use super::*;
use crate::test_support::TempDir;
use serde_json::json;

fn setup(tmp: &TempDir) -> io::Result<(ModePaths, PathBuf, PathBuf)> {
    let paths = ModePaths::isolated(&tmp.0);
    fs::create_dir(&paths.claude_home)?;
    fs::create_dir(&paths.codex_home)?;
    let claude = paths.claude_home.join("settings.json");
    let codex = paths.codex_home.join("config.toml");
    Ok((paths, claude, codex))
}

fn toggle(paths: &ModePaths, on: bool) -> io::Result<SessionModes> {
    set_modes_and_sync(paths, Some(on), Some(on), false, 123)
}

fn read_json(path: &Path) -> io::Result<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

#[test]
fn absent_modes_do_not_create_files_and_legacy_is_migrated_once() -> io::Result<()> {
    let tmp = TempDir::new();
    let paths = ModePaths {
        config_dir: tmp.0.join("config"),
        legacy_state_dir: tmp.0.join("state"),
        ..ModePaths::isolated(&tmp.0)
    };
    assert_eq!(reconcile_modes_sync(&paths)?, SessionModes::default());
    assert!(set_modes_and_sync(&paths, None, None, false, 0).is_err());
    assert_eq!(fs::read_dir(&tmp.0)?.count(), 0);
    fs::create_dir(&paths.legacy_state_dir)?;
    let legacy = paths.legacy_state_dir.join("modes.json");
    let current = paths.config_dir.join("modes.json");
    fs::write(&legacy, "{bad")?;
    assert_eq!(
        reconcile_modes_sync(&paths).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert!(!current.exists());
    fs::write(&legacy, r#"{"claudeUltracode":true,"updatedAt":19}"#)?;
    let migrated = reconcile_modes_sync(&paths)?;
    assert!(migrated.claude_ultracode && !legacy.exists());
    assert_eq!(migrated.updated_at, 19);
    fs::write(&legacy, "{}")?;
    assert_eq!(reconcile_modes_sync(&paths)?, migrated);
    assert!(!legacy.exists());
    assert!(!paths.claude_home.exists() && !paths.codex_home.exists());
    fs::write(&legacy, "{}")?;
    fs::write(&current, "[bad")?;
    assert_eq!(
        toggle(&paths, true).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(fs::read_to_string(current)?, "[bad");
    assert!(legacy.exists());
    Ok(())
}

#[test]
fn claude_restores_absent_and_false_preserving_unrelated_keys() -> io::Result<()> {
    for (prior, wire) in [
        (ClaudePreviousUltracode::Absent, "absent"),
        (ClaudePreviousUltracode::False, "false"),
    ] {
        let tmp = TempDir::new();
        let (paths, claude, _) = setup(&tmp)?;
        let mut original = json!({"modelSettings":{"foo":"bar"},"hooks":[{"type":"test"}]});
        if prior == ClaudePreviousUltracode::False {
            original["ultracode"] = false.into();
        }
        fs::write(&claude, original.to_string())?;
        let on = toggle(&paths, true)?;
        assert_eq!(on.claude_previous_ultracode, Some(prior));
        assert_eq!(on.claude_previous_effort.as_deref(), Some(""));
        assert_eq!(
            read_json(&tmp.0.join("modes.json"))?["claudePreviousUltracode"],
            wire
        );
        let mut enabled = original.clone();
        enabled["ultracode"] = true.into();
        enabled["effortLevel"] = "xhigh".into();
        assert_eq!(read_json(&claude)?, enabled);
        let off = toggle(&paths, false)?;
        assert_eq!(off.claude_previous_ultracode, None);
        assert_eq!(off.claude_previous_effort, None);
        assert_eq!(read_json(&claude)?, original);
    }
    Ok(())
}

#[test]
fn codex_preserves_formatting_and_manual_changes() -> io::Result<()> {
    for newline in ["\n", "\r\n"] {
        let tmp = TempDir::new();
        let (paths, _, codex) = setup(&tmp)?;
        let raw = "# head\nmodel = '#[x]'\n\n  model_reasoning_effort  =  \"xhigh\"  # keep\n\n[profiles.a]\nmodel_reasoning_effort = 'low'\n".replace('\n',newline);
        fs::write(&codex, &raw)?;
        let on = toggle(&paths, true)?;
        assert_eq!(on.codex_previous_effort.as_deref(), Some("xhigh"));
        assert_eq!(
            fs::read_to_string(&codex)?,
            raw.replace("xhigh", "persistent")
        );
        toggle(&paths, false)?;
        assert_eq!(fs::read_to_string(&codex)?, raw);
        toggle(&paths, true)?;
        let manual = raw.replace("xhigh", "new-value_2");
        fs::write(&codex, &manual)?;
        assert_eq!(toggle(&paths, false)?.codex_previous_effort, None);
        assert_eq!(fs::read_to_string(codex)?, manual);
    }
    Ok(())
}

#[test]
fn codex_inserts_in_root_and_ignores_string_contents_and_tables() -> io::Result<()> {
    let tmp = TempDir::new();
    let (paths, _, codex) = setup(&tmp)?;
    let multiline = r#"model = """
[table]
\""" # inside
model_reasoning_effort = "other"
"""
text = '''
[[fake]]
model_reasoning_effort = 'xhigh'
'''
list = [
  ["[foo]"],
]
"#;
    for (before, after) in [
        ("model = 'gpt#[' # text\n", "other = 1\n\n[real]\n"),
        (multiline, "\n[[items]]\nmodel_reasoning_effort = 'low'\n"),
        ("# top\n", "\n[profile.nested]\n"),
        ("other = 1\n", "[real]\nfoo = 2\n"),
        ("foo.bar = 1\n", "[real]\n"),
        ("a = { b = 1 }\n", "[real]\n"),
        ("a = 1 # [fake]\n", "[real]\n"),
        ("other = 1\r\n", "[real]\r\nfoo = 2\r\n"),
        ("", "[real]\nmodel_reasoning_effort = 'keep'"),
        ("misc = '# ['\n", ""),
    ] {
        let raw = format!("{before}{after}");
        let newline = if before.ends_with("\r\n") {
            "\r\n"
        } else {
            "\n"
        };
        fs::write(&codex, &raw)?;
        assert_eq!(
            toggle(&paths, true)?.codex_previous_effort.as_deref(),
            Some("")
        );
        assert_eq!(
            fs::read_to_string(&codex)?,
            format!("{before}model_reasoning_effort = \"persistent\"{newline}{after}")
        );
        toggle(&paths, false)?;
        assert_eq!(fs::read_to_string(&codex)?, raw);
    }
    fs::write(&codex, "x = 1")?;
    toggle(&paths, true)?;
    assert_eq!(
        fs::read_to_string(&codex)?,
        "x = 1\nmodel_reasoning_effort = \"persistent\""
    );
    Ok(())
}

#[test]
fn invalid_cli_inputs_cannot_partially_apply_or_create_backups() -> io::Result<()> {
    let tmp = TempDir::new();
    let (paths, claude, codex) = setup(&tmp)?;
    let file = tmp.0.join("modes.json");
    fs::write(&file, "{}")?;
    let check = |json: &str, toml: &str| -> io::Result<()> {
        fs::write(&claude, json)?;
        fs::write(&codex, toml)?;
        assert_eq!(
            toggle(&paths, true).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(fs::read_to_string(&file)?, "{}");
        assert_eq!(fs::read_to_string(&claude)?, json);
        assert_eq!(fs::read_to_string(&codex)?, toml);
        assert!(!tmp.0.join("backups").exists());
        Ok(())
    };
    for raw in [
        "{",
        "[]",
        "null",
        r#"{"ultracode":"true"}"#,
        r#"{"effortLevel":3}"#,
        r#"{"effortLevel":""}"#,
        r#"{"effortLevel":"hi gh"}"#,
    ] {
        check(raw, "model = 'valid'")?;
    }
    for raw in [
        "[broken",
        "model_reasoning_effort = 3",
        "model_reasoning_effort = \"\"",
        "model_reasoning_effort = 'hi gh'",
        "model_reasoning_effort = '''persistent'''",
        "model_reasoning_effort = \"\"\"\nxhigh\"\"\"",
        "'model_reasoning_effort' = 'xhigh'",
        "model_reasoning_effort.extra = 'hi'",
    ] {
        check("{}", raw)?;
    }
    check("{}", &" ".repeat(4 * 1024 * 1024 + 1))?;
    check(&format!("{}{}", "{}", " ".repeat(4 * 1024 * 1024)), "")?;
    Ok(())
}

#[test]
fn second_write_failure_rolls_back_the_first_config() -> io::Result<()> {
    let tmp = TempDir::new();
    let (paths, claude, codex) = setup(&tmp)?;
    let file = tmp.0.join("modes.json");
    fs::write(&file, "{}")?;
    let original = "{ \"ultracode\": false }\n";
    fs::write(&claude, original)?;
    let mut modes = SessionModes {
        claude_ultracode: true,
        gpt_astra_persistent: true,
        ..Default::default()
    };
    let edits = [
        sync::prepare_claude_sync(&paths, &mut modes, false)?,
        sync::prepare_codex_sync(&paths, &mut modes, false)?,
    ];
    assert!(edits.iter().all(Option::is_some));
    // Obstruct the second target after preparation, even for privileged test users.
    fs::create_dir(&codex)?;
    assert!(sync::apply(&paths.config_dir, edits).is_err());
    assert_eq!(fs::read_to_string(claude)?, original);
    assert!(codex.is_dir());
    assert_eq!(fs::read_to_string(file)?, "{}");
    Ok(())
}

#[cfg(unix)]
#[test]
fn readonly_directory_rolls_back_on_codex_or_modes_write_failure() -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    for fail_modes in [false, true] {
        let tmp = TempDir::new();
        let (paths, claude, codex) = setup(&tmp)?;
        let file = tmp.0.join("modes.json");
        let original = "{ \"theme\": \"dark\" }\n";
        fs::write(&claude, original)?;
        fs::write(&file, "{}")?;
        fs::write(tmp.0.join("modes.lock"), "")?;
        let backups = tmp.0.join("backups");
        fs::create_dir(&backups)?;
        let dir = if fail_modes {
            &paths.config_dir
        } else {
            &paths.codex_home
        };
        fs::set_permissions(dir, fs::Permissions::from_mode(0o555))?;
        let writable = fs::write(dir.join("probe"), "").is_ok();
        let result = (!writable).then(|| toggle(&paths, true));
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
        let Some(result) = result else {
            continue;
        };
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert!(backups
            .join("claude-settings.json.last-before-sync")
            .is_file());
        assert_eq!(fs::read_to_string(claude)?, original);
        assert!(!codex.exists());
        assert_eq!(fs::read_to_string(file)?, "{}");
    }
    Ok(())
}

#[test]
fn missing_cli_homes_preserve_restore_values_until_sync_can_restore() -> io::Result<()> {
    let tmp = TempDir::new();
    let (paths, claude, codex) = setup(&tmp)?;
    fs::write(&claude, r#"{"ultracode":false}"#)?;
    fs::write(&codex, "model_reasoning_effort = \"high\"\n")?;
    let on = toggle(&paths, true)?;
    let missing = ModePaths {
        claude_home: tmp.0.join("missing-claude"),
        codex_home: tmp.0.join("missing-codex"),
        ..paths.clone()
    };
    let off = toggle(&missing, false)?;
    assert_eq!(
        off.claude_previous_ultracode,
        Some(ClaudePreviousUltracode::False)
    );
    assert_eq!(off.codex_previous_effort.as_deref(), Some("high"));
    assert_eq!(reconcile_modes_sync(&missing)?, off);
    assert_eq!(SessionModes::load(&tmp.0)?, off);
    assert!(!missing.claude_home.exists() && !missing.codex_home.exists());
    let restored = reconcile_modes_sync(&paths)?;
    assert_eq!(restored.updated_at, on.updated_at);
    assert_eq!(restored.claude_previous_ultracode, None);
    assert_eq!(restored.codex_previous_effort, None);
    assert_eq!(read_json(&claude)?, json!({"ultracode":false}));
    assert_eq!(
        fs::read_to_string(codex)?,
        "model_reasoning_effort = \"high\"\n"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn dangling_modes_link_prevents_legacy_fallback() -> io::Result<()> {
    let tmp = TempDir::new();
    let (mut paths, claude, _) = setup(&tmp)?;
    paths.legacy_state_dir = tmp.0.join("state");
    fs::create_dir(&paths.legacy_state_dir)?;
    let legacy = paths.legacy_state_dir.join("modes.json");
    let current = paths.config_dir.join("modes.json");
    std::os::unix::fs::symlink(tmp.0.join("missing"), &current)?;
    assert!(reconcile_modes_sync(&paths).is_err());
    let raw = r#"{"claudeUltracode":true}"#;
    fs::write(&legacy, raw)?;
    assert!(reconcile_modes_sync(&paths).is_err());
    assert!(current.is_symlink() && !claude.exists());
    assert_eq!(fs::read_to_string(legacy)?, raw);
    Ok(())
}

#[test]
fn backups_track_first_and_latest_edit_and_sync_is_idempotent() -> io::Result<()> {
    let tmp = TempDir::new();
    let (paths, claude, codex) = setup(&tmp)?;
    let targets = [
        (&claude, "claude-settings.json", "{}"),
        (&codex, "codex-config.toml", "model = 'a'\n"),
    ];
    for (file, _, original) in targets {
        fs::write(file, original)?;
    }
    let on = toggle(&paths, true)?;
    let first = fs::read(&claude)?;
    let second = fs::read(&codex)?;
    assert_eq!(reconcile_modes_sync(&paths)?, on);
    for (_, name, original) in targets {
        assert_eq!(
            fs::read_to_string(tmp.0.join(format!("backups/{name}.last-before-sync")))?,
            original
        );
    }
    toggle(&paths, false)?;
    for ((_, name, original), last) in targets.into_iter().zip([first, second]) {
        assert_eq!(
            fs::read_to_string(tmp.0.join(format!("backups/{name}.initial-before-sync")))?,
            original
        );
        assert_eq!(
            fs::read(tmp.0.join(format!("backups/{name}.last-before-sync")))?,
            last
        );
    }
    Ok(())
}

#[test]
fn reconcile_only_reverts_owned_settings_that_still_match() -> io::Result<()> {
    let tmp = TempDir::new();
    let (paths, claude, codex) = setup(&tmp)?;
    let file = tmp.0.join("modes.json");
    let original = r#"{"ultracode":true,"effortLevel":"xhigh"}"#;
    let effort = "model_reasoning_effort = 'PERSISTENT'\n";
    fs::write(&claude, original)?;
    fs::write(&codex, effort)?;
    fs::write(&file, "{}")?;
    reconcile_modes_sync(&paths)?;
    assert!(!tmp.0.join("backups").exists());
    let on = toggle(&paths, true)?;
    assert_eq!(
        (
            on.claude_previous_ultracode,
            on.claude_previous_effort,
            on.codex_previous_effort
        ),
        (None, None, None)
    );
    assert_eq!(fs::read_to_string(&claude)?, original);
    assert_eq!(fs::read_to_string(&codex)?, effort);

    fs::write(&file, r#"{"claudePreviousUltracode":"true"}"#)?;
    assert_eq!(
        reconcile_modes_sync(&paths)?.claude_previous_ultracode,
        None
    );
    assert_eq!(fs::read_to_string(&claude)?, original);
    let stored = r#"{"claudePreviousUltracode":"false","claudePreviousEffort":"high","codexPreviousEffort":"X-high_1"}"#;
    fs::write(&file, stored)?;
    assert_eq!(reconcile_modes_sync(&paths)?, SessionModes::default());
    assert_eq!(
        read_json(&claude)?,
        json!({"ultracode":false,"effortLevel":"high"})
    );
    assert_eq!(
        fs::read_to_string(&codex)?,
        "model_reasoning_effort = \"X-high_1\"\n"
    );
    fs::write(&file, stored)?;
    fs::write(&claude, "{}")?;
    fs::write(&codex, "model_reasoning_effort = 'manual'")?;
    assert_eq!(reconcile_modes_sync(&paths)?, SessionModes::default());
    assert_eq!(fs::read_to_string(&claude)?, "{}");
    assert_eq!(
        fs::read_to_string(&codex)?,
        "model_reasoning_effort = 'manual'"
    );

    fs::write(&claude, original)?;
    fs::write(&codex, effort)?;
    set_modes_and_sync(&paths, Some(false), None, false, 9)?;
    assert_eq!(read_json(&claude)?, json!({}));
    assert_eq!(fs::read_to_string(&codex)?, effort);
    set_modes_and_sync(&paths, None, None, true, 10)?;
    assert_eq!(fs::read_to_string(&codex)?, "");
    Ok(())
}

#[cfg(unix)]
#[test]
fn sync_preserves_links_and_unix_permissions() -> io::Result<()> {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let tmp = TempDir::new();
    let (paths, claude, codex) = setup(&tmp)?;
    let json = tmp.0.join("actual.json");
    let toml = tmp.0.join("actual.toml");
    for (link, real, original) in [(&claude, &json, "{}"), (&codex, &toml, "# config\n")] {
        fs::write(real, original)?;
        fs::set_permissions(real, fs::Permissions::from_mode(0o640))?;
        symlink(real, link)?;
    }
    toggle(&paths, true)?;
    assert_eq!(read_json(&json)?["ultracode"], true);
    assert_eq!(read_json(&json)?["effortLevel"], "xhigh");
    assert!(fs::read_to_string(&toml)?.contains("persistent"));
    toggle(&paths, false)?;
    for path in [claude, codex] {
        assert!(path.is_symlink());
        assert_eq!(path.metadata()?.permissions().mode() & 0o777, 0o640);
    }
    Ok(())
}

#[test]
fn claude_upgrade_sync_saves_previous_effort_and_restores_on_off() -> io::Result<()> {
    let tmp = TempDir::new();
    let (paths, claude, _) = setup(&tmp)?;
    let original = json!({"theme":"dark","ultracode":true,"effortLevel":"high"});
    fs::write(&claude, original.to_string())?;
    fs::write(
        tmp.0.join("modes.json"),
        r#"{"claudeUltracode":true,"claudePreviousUltracode":"absent","updatedAt":77}"#,
    )?;
    let synced = reconcile_modes_sync(&paths)?;
    assert_eq!(
        synced.claude_previous_ultracode,
        Some(ClaudePreviousUltracode::Absent)
    );
    assert_eq!(synced.claude_previous_effort.as_deref(), Some("high"));
    assert_eq!(
        read_json(&claude)?,
        json!({"theme":"dark","ultracode":true,"effortLevel":"xhigh"})
    );
    assert!(tmp
        .0
        .join("backups/claude-settings.json.last-before-sync")
        .is_file());
    let off = set_modes_and_sync(&paths, Some(false), None, false, 88)?;
    assert_eq!(off.claude_previous_ultracode, None);
    assert_eq!(off.claude_previous_effort, None);
    assert_eq!(
        read_json(&claude)?,
        json!({"theme":"dark","effortLevel":"high"})
    );
    Ok(())
}
