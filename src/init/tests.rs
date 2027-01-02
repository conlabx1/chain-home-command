use super::*;
use crate::test_support::TempDir;

#[test]
fn multi_provider_templates_match_config_and_repository_schemas() {
    let tmp = TempDir::new();
    fs::write(tmp.0.join("config.toml"), MULTI_CONFIG).unwrap();
    let cfg = crate::config::load_from(&tmp.0, &tmp.0, None).unwrap();
    assert_eq!(cfg.engines.len(), 9);
    for (pool, names) in [
        ("openai", ["codex-lite", "codex-fast", "codex"]),
        ("agy-gemini", ["agy-lite", "agy-fast", "agy-deep"]),
        ("anthropic", ["claude-lite", "claude", "claude-opus"]),
    ] {
        for (name, tier) in names.into_iter().zip(["lite", "fast", "deep"]) {
            let engine = &cfg.engines[name];
            assert_eq!(engine.effective_pool(name), pool);
            assert_eq!(engine.tier, tier);
            assert!(engine.model.is_some());
            assert!(engine.args_for("readonly").any(|s| s == "{model}"));
            if pool == "anthropic" {
                for arg in ["--output-format", "stream-json", "--verbose"] {
                    assert!(engine.args_for("write").any(|s| s == arg));
                }
            }
        }
    }
    assert_eq!(
        cfg.deletion_guard,
        crate::config::DeletionGuardConfig::default()
    );
    let repo = crate::config::load_config_with_repo_toml(Some(&tmp.0), Some(MULTI_REPO)).unwrap();
    assert!(repo.excluded_pools.iter().any(|s| s == "agy-3p"));
    assert!(repo.deletion_guard.max_deleted_files <= 1);
    assert!(repo.deletion_guard.max_deleted_lines <= 150);
    assert!(repo
        .static_audit
        .custom_rules
        .iter()
        .any(|r| r.id == "no-debug-output"));
}

#[test]
fn join_rel_uses_native_separators() {
    let base = Path::new("home");
    let expected = base.join(".claude").join("skills").join("orchestrate");
    assert_eq!(
        join_rel(base, ".claude/skills/orchestrate").as_os_str(),
        expected.as_os_str()
    );
}

#[test]
fn agents_section_strips_frontmatter_and_uses_lf() {
    assert_eq!(
        rule_body("---\r\ntrigger: always_on\r\n---\r\n\r\n# Chain Home\r\nline\r\n"),
        "# Chain Home\nline"
    );
    assert_eq!(rule_body("plain\r\n"), "plain");

    let merged = agents_section(Some(b"before\n".to_vec()), false).unwrap();
    assert!(merged.starts_with("before\n<!-- CHAIN-HOME-START -->\n# Chain Home"));
    assert!(!merged.contains('\r'));
    assert!(!merged.contains("trigger: always_on"));
}

#[test]
fn scaffold_preserves_existing_and_dry_run_creates_nothing() {
    let tmp = TempDir::new();
    scaffold(&tmp.0, false, true).unwrap();
    assert!(!tmp.0.join("docs").exists());
    scaffold(&tmp.0, false, false).unwrap();
    let dir = tmp.0.join("docs").join("verification");
    assert_eq!(dir.read_dir().unwrap().count(), TEMPLATES.len());
    let file = dir.join("README.md");
    fs::write(&file, "existing").unwrap();
    scaffold(&tmp.0, false, false).unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), "existing");
    scaffold(&tmp.0, true, false).unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), TEMPLATES[0].1);
}

fn test_layout(tmp: &TempDir) -> Layout {
    let layout = Layout {
        config: tmp.0.join("config"),
        home: tmp.0.join("home"),
        executable: tmp.0.join("binary"),
    };
    fs::write(&layout.executable, "initial").unwrap();
    layout
}

#[test]
fn full_init_upgrades_only_stale_binaries_and_dry_run_creates_no_locks() {
    let tmp = TempDir::new();
    let target = tmp.0.join("repo");
    let layout = test_layout(&tmp);
    let full = |dry| {
        layout
            .init(Mode::Full, TargetHost::All, &target, false, dry)
            .unwrap()
    };
    full(true);
    assert!(!layout.config.exists());
    assert!(!layout.home.exists());
    assert!(!target.exists());
    full(false);
    for name in ["modes.lock", "init-agents.lock"] {
        assert!(layout.config.join(name).is_file());
    }
    let binary = format!("chain-home{}", std::env::consts::EXE_SUFFIX);
    let installed = [
        layout.config.join("bin").join(&binary),
        join_rel(&layout.home, ".gemini/config/plugins/chain-home/bin").join(&binary),
    ];
    fs::write(&layout.executable, "updated").unwrap();
    full(true);
    for path in &installed {
        assert_eq!(fs::read_to_string(path).unwrap(), "initial");
    }
    full(false);
    for path in &installed {
        assert_eq!(fs::read_to_string(path).unwrap(), "updated");
        assert!(!install(path, b"updated", true, false, true).unwrap());
    }
}

#[test]
fn full_init_requires_each_selected_merge_lock_before_installing() {
    for (host, name) in [
        (TargetHost::Claude, "modes.lock"),
        (TargetHost::Codex, "init-agents.lock"),
        (TargetHost::All, "init-agents.lock"),
    ] {
        let tmp = TempDir::new();
        let target = tmp.0.join("repo");
        let layout = test_layout(&tmp);
        fs::create_dir_all(layout.config.join(name)).unwrap();
        layout.init(Mode::Full, host, &target, false, true).unwrap();
        assert!(layout
            .init(Mode::Full, host, &target, false, false)
            .is_err());
        assert!(!layout.home.exists());
        assert!(!target.exists());
        assert!(!layout.config.join("config.toml").exists());
    }
}

#[test]
fn init_merges_only_selected_hosts_and_converges() {
    let tmp = TempDir::new();
    let home = tmp.0.join("home");
    let target = tmp.0.join("repo");
    let exe = tmp.0.join("binary");
    fs::write(&exe, "binary").unwrap();
    let layout = Layout {
        config: home.join(".config").join("chain-home"),
        home: home.clone(),
        executable: exe,
    };
    layout
        .init(Mode::Lite, TargetHost::Codex, &target, false, false)
        .unwrap();
    assert!(layout.config.join("config.toml").is_file());
    assert!(join_rel(&home, ".agents/skills/orchestrate/SKILL.md").is_file());
    assert!(!home.join(".claude").exists());
    assert!(!target.join("AGENTS.md").exists());
    fs::create_dir_all(home.join(".claude")).unwrap();
    let settings = home.join(".claude").join("settings.json");
    fs::write(&settings,r#"{"theme":"dark","hooks":{"Stop":[{"hooks":[{"type":"command","command":"other"}]}],"SessionStart":[{"hooks":[{"type":"command","command":"orca-hook"}]}]}}"#).unwrap();
    let agents = target.join("AGENTS.md");

    fs::write(&agents, "before\n").unwrap();
    let full = || {
        layout
            .init(Mode::Full, TargetHost::All, &target, false, false)
            .unwrap()
    };
    full();
    for base in [".agents", ".codex", ".claude", ".gemini/config"] {
        assert_eq!(
            fs::read_to_string(
                join_rel(&home, base)
                    .join("skills")
                    .join("launch-checklist")
                    .join("SKILL.md")
            )
            .unwrap(),
            CHECKLIST
        );
    }
    let first = fs::read(&settings).unwrap();
    let manifest = join_rel(&home, ".gemini/config/plugins/chain-home");
    for (name, expected) in PLUGIN {
        let expected = if name == "hooks.json" {
            antigravity_hooks(expected)
        } else {
            expected.to_owned()
        };
        assert_eq!(
            fs::read_to_string(join_rel(&manifest, name)).unwrap(),
            expected
        );
    }
    let v: Value = serde_json::from_slice(&first).unwrap();
    assert_eq!(v["theme"], "dark");
    assert_eq!(
        v["hooks"]["Stop"],
        json!([{"hooks":[{"type":"command","command":"other"}]}])
    );
    assert_eq!(v["hooks"].as_object().unwrap().len(), 4);
    assert_eq!(v["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
    assert!(v["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap()
        .ends_with(" hook PreInvocation --host claude"));
    let session_hooks = v["hooks"]["SessionStart"].as_array().unwrap();
    assert_eq!(session_hooks.len(), 2);
    assert_eq!(session_hooks[0]["hooks"][0]["command"], "orca-hook");
    assert!(session_hooks[1]["hooks"][0]["command"]
        .as_str()
        .unwrap()
        .ends_with(" hook SessionStart --host claude"));
    let before = fs::read_to_string(&agents).unwrap() + "after\n";
    fs::write(&agents, &before).unwrap();
    full();
    assert_eq!(fs::read(&settings).unwrap(), first);
    assert_eq!(fs::read_to_string(agents).unwrap(), before);
    assert!(before.starts_with("before\n") && before.ends_with("after\n"));
}

#[test]
fn pre_commit_respects_git_hook_path_preview_and_force() {
    let tmp = TempDir::new();
    let exe = tmp.0.join("bin's folder/chain-home");
    let apply = |force, dry| install_pre_commit(&tmp.0, &exe, force, dry);
    assert!(apply(false, true).is_err());
    tmp.git(&["init", "-q"]);
    tmp.git(&["config", "core.hooksPath", "custom hooks"]);
    let path = tmp.0.join("custom hooks/pre-commit");
    apply(false, true).unwrap();
    assert!(!path.exists());
    apply(false, false).unwrap();
    let script = fs::read_to_string(&path).unwrap();
    assert!(script.starts_with("#!/bin/sh\n# CHAIN-HOME-PRE-COMMIT\n"));
    assert!(script.contains(r"bin'\''s folder/chain-home' static-audit --cached ."));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let can_execute = || fs::metadata(&path).unwrap().permissions().mode() & 0o100 != 0;
        assert!(can_execute());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        apply(false, false).unwrap();
        assert!(can_execute());
    }
    fs::write(&path, "custom").unwrap();
    apply(false, false).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), "custom");
    apply(true, false).unwrap();
    assert_eq!(fs::read_to_string(path).unwrap(), script);
}
