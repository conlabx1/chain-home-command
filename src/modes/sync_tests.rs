use super::{tests::mode_cases, *};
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

mode_cases! {
absent_modes_do_not_create_files_and_legacy_is_migrated_once(tmp) {
    let paths = ModePaths { config_dir:tmp.0.join("config"), legacy_state_dir:tmp.0.join("state"), ..ModePaths::isolated(&tmp.0) };
    assert_eq!(reconcile_modes_sync(&paths)?, SessionModes::default());
    assert!(set_modes_and_sync(&paths, None, None, false, 0).is_err());
    assert_eq!(fs::read_dir(&tmp.0)?.count(), 0);
    fs::create_dir(&paths.legacy_state_dir)?;
    let [legacy, current] = [&paths.legacy_state_dir, &paths.config_dir].map(|p| p.join("modes.json"));
    fs::write(&legacy, "{bad")?;
    assert_eq!(reconcile_modes_sync(&paths).unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert!(!current.exists());
    fs::write(&legacy, r#"{"claudeUltracode":true,"updatedAt":19}"#)?;
    let migrated = reconcile_modes_sync(&paths)?;
    assert!(migrated.claude_ultracode && !legacy.exists() && migrated.updated_at == 19);
    fs::write(&legacy, "{}")?;
    assert_eq!(reconcile_modes_sync(&paths)?, migrated);
    assert!(!legacy.exists() && !paths.claude_home.exists() && !paths.codex_home.exists());
    fs::write(&legacy, "{}")?;
    fs::write(&current, "[bad")?;
    assert_eq!(toggle(&paths, true).unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert!(legacy.exists() && fs::read_to_string(current)? == "[bad");
}
claude_restores_absent_and_false_preserving_unrelated_keys() {
    for (prior, wire) in [(ClaudePreviousUltracode::Absent, "absent"), (ClaudePreviousUltracode::False, "false")] {
        let tmp = TempDir::new();
        let (paths, claude, _) = setup(&tmp)?;
        let mut original = json!({"modelSettings":{"foo":"bar"},"hooks":[{"type":"test"}]});
        if prior == ClaudePreviousUltracode::False { original["ultracode"] = false.into(); }
        fs::write(&claude, original.to_string())?;
        let on = toggle(&paths, true)?;
        assert_eq!(on.claude_previous_ultracode, Some(prior));
        assert_eq!(on.claude_previous_effort.as_deref(), Some(""));
        assert_eq!(read_json(&tmp.0.join("modes.json"))?["claudePreviousUltracode"], wire);
        let mut enabled = original.clone();
        enabled["ultracode"] = true.into();
        enabled["effortLevel"] = "xhigh".into();
        assert_eq!(read_json(&claude)?, enabled);
        let off = toggle(&paths, false)?;
        assert_eq!((off.claude_previous_ultracode, off.claude_previous_effort), (None, None));
        assert_eq!(read_json(&claude)?, original);
    }
}
codex_preserves_formatting_and_manual_changes() {
    for newline in ["\n", "\r\n"] {
        let tmp = TempDir::new();
        let (paths, _, codex) = setup(&tmp)?;
        let raw = "# head\nmodel = '#[x]'\n\n  model_reasoning_effort  =  \"xhigh\"  # keep\n\n[profiles.a]\nmodel_reasoning_effort = 'low'\n".replace('\n',newline);
        fs::write(&codex, &raw)?;
        assert_eq!(toggle(&paths, true)?.codex_previous_effort.as_deref(), Some("xhigh"));
        assert_eq!(fs::read_to_string(&codex)?, raw.replace("xhigh", "persistent"));
        toggle(&paths, false)?;
        assert_eq!(fs::read_to_string(&codex)?, raw);
        toggle(&paths, true)?;
        let manual = raw.replace("xhigh", "new-value_2");
        fs::write(&codex, &manual)?;
        assert_eq!(toggle(&paths, false)?.codex_previous_effort, None);
        assert_eq!(fs::read_to_string(codex)?, manual);
    }
}
codex_inserts_in_root_and_ignores_string_contents_and_tables(tmp; paths, _, codex) {
    let multiline = "model = \"\"\"\n[table]\n\\\"\"\" # inside\nmodel_reasoning_effort = \"other\"\n\"\"\"\ntext = '''\n[[fake]]\nmodel_reasoning_effort = 'xhigh'\n'''\nlist = [\n  [\"[foo]\"],\n]\n";
    for (before, after) in [
        ("model = 'gpt#[' # text\n", "other = 1\n\n[real]\n"), (multiline, "\n[[items]]\nmodel_reasoning_effort = 'low'\n"),
        ("# top\n", "\n[profile.nested]\n"), ("other = 1\n", "[real]\nfoo = 2\n"), ("foo.bar = 1\n", "[real]\n"),
        ("a = { b = 1 }\n", "[real]\n"), ("a = 1 # [fake]\n", "[real]\n"), ("other = 1\r\n", "[real]\r\nfoo = 2\r\n"),
        ("", "[real]\nmodel_reasoning_effort = 'keep'"), ("misc = '# ['\n", ""),
    ] {
        let raw = format!("{before}{after}");
        let newline = if before.ends_with("\r\n") { "\r\n" } else { "\n" };
        fs::write(&codex, &raw)?;
        assert_eq!(toggle(&paths, true)?.codex_previous_effort.as_deref(), Some(""));
        assert_eq!(fs::read_to_string(&codex)?, format!("{before}model_reasoning_effort = \"persistent\"{newline}{after}"));
        toggle(&paths, false)?;
        assert_eq!(fs::read_to_string(&codex)?, raw);
    }
    fs::write(&codex, "x = 1")?;
    toggle(&paths, true)?;
    assert_eq!(fs::read_to_string(&codex)?, "x = 1\nmodel_reasoning_effort = \"persistent\"");
}
invalid_cli_inputs_cannot_partially_apply_or_create_backups(tmp; paths, claude, codex) {
    let file = tmp.0.join("modes.json");
    fs::write(&file, "{}")?;
    let check = |json: &str, toml: &str| -> io::Result<()> {
        for (path,data) in [(&claude,json), (&codex,toml)] { fs::write(path,data)?; }
        assert_eq!(toggle(&paths, true).unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!([fs::read_to_string(&file)?, fs::read_to_string(&claude)?], ["{}", json]);
        assert_eq!(fs::read_to_string(&codex)?, toml);
        assert!(!tmp.0.join("backups").exists());
        Ok(())
    };
    for raw in [
        "{", "[]", "null", r#"{"ultracode":"true"}"#, r#"{"effortLevel":3}"#, r#"{"effortLevel":""}"#,
        r#"{"effortLevel":"hi gh"}"#,
    ] { check(raw, "model = 'valid'")?; }
    for raw in [
        "[broken", "model_reasoning_effort = 3", "model_reasoning_effort = \"\"", "model_reasoning_effort = 'hi gh'",
        "model_reasoning_effort = '''persistent'''", "model_reasoning_effort = \"\"\"\nxhigh\"\"\"",
        "'model_reasoning_effort' = 'xhigh'", "model_reasoning_effort.extra = 'hi'",
    ] { check("{}", raw)?; }
    check("{}", &" ".repeat(4 * 1024 * 1024 + 1))?;
    check(&format!("{}{}", "{}", " ".repeat(4 * 1024 * 1024)), "")?;
}
second_write_failure_rolls_back_the_first_config(tmp; paths, claude, codex) {
    let file = tmp.0.join("modes.json");
    fs::write(&file, "{}")?;
    let original = "{ \"ultracode\": false }\n";
    fs::write(&claude, original)?;
    let mut modes = SessionModes { claude_ultracode: true, gpt_astra_persistent: true, ..Default::default() };
    let edits = [sync::prepare_claude_sync(&paths, &mut modes, false)?, sync::prepare_codex_sync(&paths, &mut modes, false)?];
    assert!(edits.iter().all(Option::is_some));
    // Obstruct the second target after preparation, even for privileged test users.
    fs::create_dir(&codex)?;
    assert!(sync::apply(&paths.config_dir, edits).is_err());
    assert!(codex.is_dir());
    assert_eq!([fs::read_to_string(claude)?, fs::read_to_string(file)?], [original, "{}"]);
}
#[cfg(unix)]
readonly_directory_rolls_back_on_codex_or_modes_write_failure() {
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
        let dir = if fail_modes { &paths.config_dir } else { &paths.codex_home };
        fs::set_permissions(dir, fs::Permissions::from_mode(0o555))?;
        let result = fs::write(dir.join("probe"), "").is_err().then(|| toggle(&paths, true));
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
        let Some(result) = result else { continue; };
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert!(backups.join("claude-settings.json.last-before-sync").is_file());
        assert_eq!(fs::read_to_string(claude)?, original);
        assert!(!codex.exists());
        assert_eq!(fs::read_to_string(file)?, "{}");
    }
}
missing_cli_homes_preserve_restore_values_until_sync_can_restore(tmp; paths, claude, codex) {
    fs::write(&claude, r#"{"ultracode":false}"#)?;
    fs::write(&codex, "model_reasoning_effort = \"high\"\n")?;
    let on = toggle(&paths, true)?;
    let missing = ModePaths { claude_home:tmp.0.join("missing-claude"), codex_home:tmp.0.join("missing-codex"), ..paths.clone() };
    let off = toggle(&missing, false)?;
    assert_eq!(off.claude_previous_ultracode, Some(ClaudePreviousUltracode::False));
    assert_eq!(off.codex_previous_effort.as_deref(), Some("high"));
    for got in [reconcile_modes_sync(&missing)?, SessionModes::load(&tmp.0)?] { assert_eq!(got,off); }
    assert!(!missing.claude_home.exists() && !missing.codex_home.exists());
    let restored = reconcile_modes_sync(&paths)?;
    assert_eq!(restored.updated_at, on.updated_at);
    assert_eq!((restored.claude_previous_ultracode, restored.codex_previous_effort), (None, None));
    assert_eq!(read_json(&claude)?, json!({"ultracode":false}));
    assert_eq!(fs::read_to_string(codex)?, "model_reasoning_effort = \"high\"\n");
}
#[cfg(unix)]
dangling_modes_link_prevents_legacy_fallback(tmp; mut paths, claude, _) {
    paths.legacy_state_dir = tmp.0.join("state");
    fs::create_dir(&paths.legacy_state_dir)?;
    let [legacy, current] = [&paths.legacy_state_dir, &paths.config_dir].map(|p| p.join("modes.json"));
    std::os::unix::fs::symlink(tmp.0.join("missing"), &current)?;
    assert!(reconcile_modes_sync(&paths).is_err());
    let raw = r#"{"claudeUltracode":true}"#;
    fs::write(&legacy, raw)?;
    assert!(reconcile_modes_sync(&paths).is_err());
    assert!(current.is_symlink() && !claude.exists());
    assert_eq!(fs::read_to_string(legacy)?, raw);
}
backups_track_first_and_latest_edit_and_sync_is_idempotent(tmp; paths, claude, codex) {
    let targets = [(&claude, "claude-settings.json", "{}"), (&codex, "codex-config.toml", "model = 'a'\n")];
    for (file, _, original) in targets { fs::write(file, original)?; }
    let on = toggle(&paths, true)?;
    let saved = [fs::read(&claude)?, fs::read(&codex)?];
    assert_eq!(reconcile_modes_sync(&paths)?, on);
    let backup = |name, which| fs::read(tmp.0.join(format!("backups/{name}.{which}-before-sync")));
    for (_, name, original) in targets { assert_eq!(backup(name, "last")?, original.as_bytes()); }
    toggle(&paths, false)?;
    for ((_, name, original), last) in targets.into_iter().zip(saved) {
        assert_eq!(backup(name, "initial")?, original.as_bytes());
        assert_eq!(backup(name, "last")?, last);
    }
}
reconcile_only_reverts_owned_settings_that_still_match(tmp; paths, claude, codex) {
    let file = tmp.0.join("modes.json");
    let original = r#"{"ultracode":true,"effortLevel":"xhigh"}"#;
    let effort = "model_reasoning_effort = 'PERSISTENT'\n";
    for (path,data) in [(&claude,original), (&codex,effort)] { fs::write(path,data)?; }
    fs::write(&file, "{}")?;
    reconcile_modes_sync(&paths)?;
    assert!(!tmp.0.join("backups").exists());
    let on = toggle(&paths, true)?;
    assert_eq!((on.claude_previous_ultracode, on.claude_previous_effort, on.codex_previous_effort), (None, None, None));
    assert_eq!([fs::read_to_string(&claude)?, fs::read_to_string(&codex)?], [original, effort]);
    fs::write(&file, r#"{"claudePreviousUltracode":"true"}"#)?;
    assert_eq!(reconcile_modes_sync(&paths)?.claude_previous_ultracode, None);
    assert_eq!(fs::read_to_string(&claude)?, original);
    let stored = r#"{"claudePreviousUltracode":"false","claudePreviousEffort":"high","codexPreviousEffort":"X-high_1"}"#;
    for (json, toml, expected_json, expected_toml) in [
        (original, effort, r#"{"ultracode":false,"effortLevel":"high"}"#, "model_reasoning_effort = \"X-high_1\"\n"),
        ("{}", "model_reasoning_effort = 'manual'", "{}", "model_reasoning_effort = 'manual'"),
    ] {
        fs::write(&file, stored)?;
        for (path,data) in [(&claude,json), (&codex,toml)] { fs::write(path,data)?; }
        assert_eq!(reconcile_modes_sync(&paths)?, SessionModes::default());
        if expected_json == "{}" { assert_eq!(fs::read_to_string(&claude)?, "{}"); }
        assert_eq!(read_json(&claude)?, serde_json::from_str::<Value>(expected_json)?);
        assert_eq!(fs::read_to_string(&codex)?, expected_toml);
    }
    for (path,data) in [(&claude,original), (&codex,effort)] { fs::write(path,data)?; }
    set_modes_and_sync(&paths, Some(false), None, false, 9)?;
    assert_eq!(read_json(&claude)?, json!({}));
    assert_eq!(fs::read_to_string(&codex)?, effort);
    set_modes_and_sync(&paths, None, None, true, 10)?;
    assert_eq!(fs::read_to_string(&codex)?, "");
}
#[cfg(unix)]
sync_preserves_links_and_unix_permissions(tmp; paths, claude, codex) {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let [json, toml] = ["actual.json", "actual.toml"].map(|p| tmp.0.join(p));
    for (link, real, original) in [(&claude, &json, "{}"), (&codex, &toml, "# config\n")] {
        fs::write(real, original)?;
        fs::set_permissions(real, fs::Permissions::from_mode(0o640))?;
        symlink(real, link)?;
    }
    toggle(&paths, true)?;
    for (key, expected) in [("ultracode",json!(true)),("effortLevel",json!("xhigh"))] { assert_eq!(read_json(&json)?[key],expected); }
    assert!(fs::read_to_string(&toml)?.contains("persistent"));
    toggle(&paths, false)?;
    for path in [claude, codex] {
        assert!(path.is_symlink());
        assert_eq!(path.metadata()?.permissions().mode() & 0o777, 0o640);
    }
}
claude_upgrade_sync_saves_previous_effort_and_restores_on_off(tmp; paths, claude, _) {
    let original = json!({"theme":"dark","ultracode":true,"effortLevel":"high"});
    fs::write(&claude, original.to_string())?;
    fs::write(tmp.0.join("modes.json"), r#"{"claudeUltracode":true,"claudePreviousUltracode":"absent","updatedAt":77}"#)?;
    let synced = reconcile_modes_sync(&paths)?;
    assert_eq!(synced.claude_previous_ultracode, Some(ClaudePreviousUltracode::Absent));
    assert_eq!(synced.claude_previous_effort.as_deref(), Some("high"));
    assert_eq!(read_json(&claude)?, json!({"theme":"dark","ultracode":true,"effortLevel":"xhigh"}));
    assert!(tmp.0.join("backups/claude-settings.json.last-before-sync").is_file());
    let off = set_modes_and_sync(&paths, Some(false), None, false, 88)?;
    assert_eq!((off.claude_previous_ultracode, off.claude_previous_effort), (None, None));
    assert_eq!(read_json(&claude)?, json!({"theme":"dark","effortLevel":"high"}));
}
}
