use super::*;
use crate::test_support::TempDir;

#[test]
fn allocation_defaults_overrides_and_repo_isolation() -> io::Result<()> {
    let dir = TempDir::new();
    let load = || load_from(&dir.0, &dir.0, Some(&dir.0));
    let defaults = load()?.allocation;
    assert_eq!(
        defaults,
        AllocationConfig {
            max_concurrent_per_pool: 4,
            max_total_concurrent: 8,
            min_remaining_percent: 15,
            active_load_penalty: 12,
            reservation_ttl_sec: 120,
            pool_max_concurrent: BTreeMap::new(),
        }
    );
    fs::write(
        dir.0.join("config.toml"),
        "[allocation.pool_max_concurrent]\nOpenAI=2\nANTHROPIC=3",
    )?;
    fs::write(
        dir.0.join("local.toml"),
        "[allocation.pool_max_concurrent]\nOPENAI=1",
    )?;
    fs::write(dir.0.join(".chain-home.toml"), "[allocation]\nmax_total_concurrent=50\nmin_remaining_percent=0\n[allocation.pool_max_concurrent]\nopenai=30")?;
    assert_eq!(
        load()?.allocation,
        AllocationConfig {
            pool_max_concurrent: BTreeMap::from([("openai".into(), 1), ("anthropic".into(), 3)]),
            ..defaults
        }
    );
    Ok(())
}

#[test]
fn watchdog_defaults_and_repo_isolation() {
    let dir = TempDir::new();
    let cfg = WatchdogConfig::default();
    assert!(cfg.enabled && !cfg.auto_wake_in_ui);
    assert_eq!(
        (
            cfg.stall_timeout_sec,
            cfg.check_interval_sec,
            cfg.wake_cooldown_sec
        ),
        (600, 60, 300)
    );
    assert_eq!(
        (cfg.max_wakes_per_session, cfg.worker_max_stall_retries),
        (2, 1)
    );
    fs::write(dir.0.join(".chain-home.toml"),"[watchdog]\nenabled=false\nwake_cooldown_sec=0\nmax_wakes_per_session=99\nauto_wake_in_ui=true").unwrap();
    assert_eq!(
        load_from(&dir.0, &dir.0, Some(&dir.0)).unwrap().watchdog,
        cfg
    );
}

#[test]
fn engine_idle_overrides() {
    for value in [0, 73] {
        let engine: EngineConfig = toml::from_str(&format!("idle_timeout_sec={value}")).unwrap();
        assert_eq!(engine.idle_timeout_sec, Some(value));
    }
    assert_eq!(EngineConfig::default().idle_timeout_sec, None);
}

#[test]
fn deletion_guard_defaults_and_local_pool_replacement() {
    let dir = TempDir::new();
    let load = || load_from(&dir.0, &dir.0, None).unwrap().deletion_guard;
    let guard = load();
    assert!(guard.enabled && guard.auto_restore);
    assert_eq!(guard.pools, ["anthropic", "anthropic-mythos", "agy-3p"]);
    assert_eq!((guard.max_deleted_files, guard.max_deleted_lines), (2, 300));
    fs::write(
        dir.0.join("config.toml"),
        "[deletion_guard]\npools=['first']",
    )
    .unwrap();
    let local = dir.0.join("local.toml");
    fs::write(&local, "[deletion_guard]\npools=['second']").unwrap();
    assert_eq!(load().pools, ["second"]);
    fs::write(local, "[deletion_guard]\npools=[]").unwrap();
    assert!(load().pools.is_empty());
}

#[test]
fn repo_can_only_enable_proof_guard() {
    let mut cfg = ChainHomeConfig::default();
    let path = Path::new(".chain-home.toml");
    assert!(cfg.static_audit.proof_weakening);
    for (initial, requested) in [(true, false), (false, false), (false, true)] {
        cfg.static_audit.proof_weakening = initial;
        merge_repo(
            &mut cfg,
            path,
            &format!("[static_audit]\nproof_weakening={requested}"),
        )
        .unwrap();
        assert_eq!(cfg.static_audit.proof_weakening, initial || requested);
    }
}

#[test]
fn repo_deletion_guard_only_tightens_user_settings() {
    let path = Path::new(".chain-home.toml");
    let mut cfg = ChainHomeConfig::default();
    merge_repo(
        &mut cfg,
        path,
        r#"[deletion_guard]
enabled=false
auto_restore=false
max_deleted_files=9
max_deleted_lines=999
pools=['anthropic']"#,
    )
    .unwrap();
    assert_eq!(cfg.deletion_guard, DeletionGuardConfig::default());

    cfg.deletion_guard.enabled = false;
    cfg.deletion_guard.auto_restore = false;
    let tighten = r#"[deletion_guard]
enabled=true
auto_restore=true
max_deleted_files=0
max_deleted_lines=50
pools=['anthropic','other']"#;
    merge_repo(&mut cfg, path, tighten).unwrap();
    let guard = &cfg.deletion_guard;
    assert!(guard.enabled && guard.auto_restore);
    assert_eq!((guard.max_deleted_files, guard.max_deleted_lines), (0, 50));
    assert_eq!(
        guard.pools,
        ["anthropic", "anthropic-mythos", "agy-3p", "other"]
    );
    cfg.deletion_guard.pools.clear();
    merge_repo(&mut cfg, path, tighten).unwrap();
    assert!(cfg.deletion_guard.pools.is_empty());
}

#[test]
fn local_prefixes_and_command_argv_replace_the_previous_layer() {
    let dir = TempDir::new();
    fs::write(dir.0.join("config.toml"), "[static_audit]\nallowed_new_md_prefixes=['first/']\n[engines.actor]\nsecret_cmd=['cmd','old']\ntimeout_sec=42").unwrap();
    fs::write(dir.0.join("local.toml"), "[static_audit]\nallowed_new_md_prefixes=[]\n[engines.actor]\nsecret_cmd=['cmd','new']\nleaf_token=true").unwrap();
    let cfg = load_from(&dir.0, &dir.0, None).unwrap();
    assert!(cfg.static_audit.allowed_new_md_prefixes.is_empty());
    assert_eq!(cfg.engines["actor"].secret_cmd, ["cmd", "new"]);
    assert_eq!(cfg.engines["actor"].timeout_sec, Some(42));
    assert_eq!(cfg.engines["actor"].leaf_token, Some(true));
    fs::write(
        dir.0.join("local.toml"),
        "[engines.actor]\nleaf_token=false",
    )
    .unwrap();
    let cfg = load_from(&dir.0, &dir.0, None).unwrap();
    assert_eq!(cfg.engines["actor"].leaf_token, Some(false));
    assert_eq!(EngineConfig::default().leaf_token, None);
}

#[test]
fn loads_all_layers_in_order_and_merges_local_project_fields() {
    let tmp = TempDir::new();
    fs::write(tmp.0.join("projects.json"), r#"{"autoDetect":{"minGitTrackedFiles":12},"registeredProjects":{"sample":{"paths":["/one"],"worktreeNames":["one"]}},"botHomeProjects":{"/bot":"sample"},"exemptPaths":["/exempt"],"orcaWorkspacesRoot":"/trees"}"#).unwrap();
    fs::write(
        tmp.0.join("config.toml"),
        "[auto_detect]\nenabled = false\n[static_audit]\nnew_md = false",
    )
    .unwrap();
    fs::write(
        tmp.0.join("local.toml"),
        "[registered_projects.sample]\npaths=['/two']\n[auto_detect]\nmin_git_tracked_files = 9",
    )
    .unwrap();
    fs::write(
        tmp.0.join(".chain-home.toml"),
        "[auto_detect]\nmin_git_tracked_files = 4\n[registered_projects.sample]\npaths=['/three']",
    )
    .unwrap();
    let cfg = load_from(&tmp.0, &tmp.0, Some(&tmp.0)).unwrap();
    assert_eq!(cfg.registered_projects["sample"].paths, ["/one", "/two"]);
    assert_eq!(cfg.registered_projects["sample"].worktree_names, ["one"]);
    assert_eq!(cfg.auto_detect.min_git_tracked_files, 4);
    assert!(!cfg.auto_detect.enabled);
    assert_eq!(cfg.bot_home_projects["/bot"], "sample");
    assert_eq!(cfg.workspaces_roots, ["/trees"]);
    assert!(!cfg.static_audit.new_md);
    assert!(cfg.static_audit.test_weakening);
}

#[test]
fn repo_cannot_relax_or_replace_user_policy() {
    let tmp = TempDir::new();
    fs::write(
        tmp.0.join("config.toml"),
        r#"
exempt_paths = ["sandbox"]
workspaces_roots = ["trees"]
protected_paths = [{path = "private", allow_exceptions = ["shared"]}]
direct_edit_guard = true
stop_gate_mode = "once"
stop_gate_max_retry = 2
[registered_projects.app]
paths = ["src"]
[bot_home_projects]
bot = "app"
[engines.actor]
command = "tool"
leaf_token = true
[static_audit]
custom_rules = [{id = "local", pattern = "checked", message = "denied"}]
[automerge]
extra_high_risk_paths = ["sensitive"]
extra_high_risk_symbols = ["critical"]
"#,
    )
    .unwrap();
    let global = load_from(&tmp.0, &tmp.0, None).unwrap();
    fs::write(tmp.0.join(".chain-home.toml"), r#"
exempt_paths = ["."]
workspaces_roots = []
protected_paths = [{path = "private", allow_exceptions = ["."]}]
direct_edit_guard = false
stop_gate_mode = "off"
stop_gate_max_retry = 500
[registered_projects.app]
paths = []
[bot_home_projects]
bot = "different"
[engines.actor]
command = "other"
leaf_token = false
[engines.injected]
command = "other"
[auto_detect]
enabled = false
min_git_tracked_files = 10000
marker_files = []
opt_out_marker_files = ["Cargo.toml"]
[static_audit]
new_md = false
allowed_new_md_prefixes = ["docs/"]
forbidden_style = false
workaround_comment = false
test_weakening = false
branding_injection = false
custom_rules = [{id = "local", pattern = "weaker"}, {id = "local", pattern = "checked", path_pattern = "one"}]
[automerge]
max_files = 10000
max_lines = 10000
high_risk_paths = []
high_risk_symbols = []
extra_high_risk_paths = []
extra_high_risk_symbols = []
"#).unwrap();
    let merged = load_from(&tmp.0, &tmp.0, Some(&tmp.0)).unwrap();
    assert_eq!(
        serde_json::to_value(merged).unwrap(),
        serde_json::to_value(global).unwrap()
    );
}

#[test]
fn lightweight_defaults_cannot_be_overridden_by_a_repository() {
    let tmp = TempDir::new();
    fs::write(
        tmp.0.join(".chain-home.toml"),
        r#"
direct_edit_guard = true
stop_gate_mode = "once"
stop_gate_max_retry = 10
[engines.test]
tier = "security"
"#,
    )
    .unwrap();
    let cfg = load_from(&tmp.0, &tmp.0, Some(&tmp.0)).unwrap();
    assert!(!cfg.direct_edit_guard);
    assert_eq!(cfg.stop_gate_mode, "off");
    assert_eq!(cfg.stop_gate_max_retry, 1);
    assert!(cfg.engines.is_empty());
    for invalid in [
        "stop_gate_mode='ONCE'",
        "[engines.e]\ntier='other'",
        "[engines.e]\nquota_threshold=101",
    ] {
        fs::write(tmp.0.join("config.toml"), invalid).unwrap();
        assert_eq!(
            load_from(&tmp.0, &tmp.0, None).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[test]
fn pools_follow_commands_models_and_overrides() {
    for (cmd, model, name, pool) in [
        ("bin/CODEX.exe", "", "test", "openai"),
        ("Claude.CMD", "FaBle", "test", "anthropic-mythos"),
        ("claude", "", "Mythos", "anthropic-mythos"),
        ("claude", "other", "test", "anthropic"),
        ("AGY", "Claude", "test", "agy-3p"),
        ("agy", "GPT", "test", "agy-3p"),
        ("agy", "", "test", "agy-gemini"),
        ("gemini", "", "test", "google"),
        ("other", "", "MyTool", "MyTool"),
    ] {
        let mut e = EngineConfig {
            command: cmd.into(),
            model: Some(model.into()),
            ..Default::default()
        };
        assert_eq!(e.effective_pool(name), pool);
        e.provider_pool = "custom".into();
        assert_eq!(e.effective_pool(name), "custom");
    }
    let dir = TempDir::new();
    fs::write(dir.0.join("config.toml"), "[engines.legacy]\nkind='http'\n").unwrap();
    let err = load_from(&dir.0, &dir.0, None).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("v4.0.0") && err.to_string().contains("kind = \"http\""));
}

#[test]
fn repo_can_only_add_checks_or_tighten_limits() {
    let tmp = TempDir::new();
    fs::write(
        tmp.0.join("local.toml"),
        r#"
[auto_detect]
enabled = false
marker_files = ["user"]
[static_audit]
new_md = false
forbidden_style = false
workaround_comment = false
test_weakening = false
branding_injection = false
custom_rules = [{id = "local", pattern = "check", path_pattern = "src", message = "detail"}]
[automerge]
extra_high_risk_paths = ["user"]
extra_high_risk_symbols = ["old"]
"#,
    )
    .unwrap();
    let path = tmp.0.join(".chain-home.toml");
    fs::write(
        &path,
        r#"
[auto_detect]
enabled = true
min_git_tracked_files = 0
marker_files = ["repo", "user", "repo"]
[static_audit]
new_md = true
forbidden_style = true
workaround_comment = true
test_weakening = true
branding_injection = true
custom_rules = [{id = "local", pattern = "check"}, {id = "new", pattern = "more"}]
[automerge]
max_files = 2
max_lines = 0
extra_high_risk_paths = ["user", "repo", "repo"]
extra_high_risk_symbols = ["new", "new", "old"]
"#,
    )
    .unwrap();
    let mut cfg = load_from(&tmp.0, &tmp.0, Some(&tmp.0)).unwrap();
    assert!(cfg.auto_detect.enabled);
    assert_eq!(cfg.auto_detect.min_git_tracked_files, 1);
    assert_eq!(
        cfg.auto_detect.marker_files,
        [".chain-home", "user", "repo"]
    );
    let audit = &cfg.static_audit;
    assert!(audit.new_md && audit.forbidden_style && audit.workaround_comment);
    assert!(audit.test_weakening && audit.branding_injection);
    assert_eq!(audit.custom_rules.len(), 2);
    assert_eq!(audit.custom_rules[0].id, "local");
    assert_eq!(audit.custom_rules[0].message, "detail");
    assert_eq!(audit.custom_rules[0].path_pattern, None);
    assert_eq!(audit.custom_rules[1].pattern, "more");
    assert_eq!(cfg.automerge.max_files, 2);
    assert_eq!(cfg.automerge.max_lines, 0);
    assert_eq!(cfg.automerge.extra_high_risk_paths, ["user", "repo"]);
    assert_eq!(cfg.automerge.extra_high_risk_symbols, ["old", "new"]);
    cfg.auto_detect.min_git_tracked_files = 0;
    let before = serde_json::to_value(&cfg).unwrap();
    merge_repo(
        &mut cfg,
        &path,
        "[auto_detect]\nmin_git_tracked_files=10\n[static_audit]\ncustom_rules=[]",
    )
    .unwrap();
    assert_eq!(serde_json::to_value(&cfg).unwrap(), before);
    assert!(merge_repo(&mut cfg, &path, "[automerge]\nmax_lines=-1")
        .unwrap_err()
        .to_string()
        .contains(".chain-home.toml"));
}

#[test]
fn repo_exclusions_can_only_extend_global_exclusions() {
    let path = Path::new(".chain-home.toml");
    let mut cfg = ChainHomeConfig {
        excluded_pools: vec!["anthropic".into()],
        ..Default::default()
    };
    merge_repo(
        &mut cfg,
        path,
        r#"excluded_pools = ["agy-3p", "anthropic"]"#,
    )
    .unwrap();
    merge_repo(&mut cfg, path, "excluded_pools = []").unwrap();
    assert_eq!(cfg.excluded_pools, ["anthropic", "agy-3p"]);
}

#[test]
fn guard_configuration_and_markers_require_review() {
    let paths = AutoMergeConfig::default().high_risk_paths;
    for file in [
        ".chain-home.toml",
        ".chain-home",
        ".no-chain-home",
        ".legacy-orchestrate",
        ".no-legacy-orchestrate",
    ] {
        assert!(
            paths.iter().any(|p| !p.is_empty() && file.contains(p)),
            "{file}"
        );
    }
}

#[test]
fn local_overlay_merges_named_rules_protected_exceptions_and_engine_options() {
    let tmp = TempDir::new();
    fs::write(
        tmp.0.join("config.toml"),
        r#"
[[static_audit.custom_rules]]
id = "marker"
pattern = "before"
message = "detail"
[[protected_paths]]
path = "area"
allow_exceptions = ["one"]
[engines.sample]
command = "tool"
args = ["read"]
timeout = 12
"#,
    )
    .unwrap();
    fs::write(
        tmp.0.join("local.toml"),
        r#"
[[static_audit.custom_rules]]
id = "marker"
pattern = "after"
[[protected_paths]]
path = "area"
allow_exceptions = ["one","two"]
[engines.sample]
args = ["read","more"]
"#,
    )
    .unwrap();
    let cfg = load_from(&tmp.0, &tmp.0, None).unwrap();
    let rules = cfg.static_audit.custom_rules;
    assert_eq!(rules.len(), 1);
    assert_eq!(
        (&*rules[0].pattern, &*rules[0].message),
        ("after", "detail")
    );
    assert_eq!(cfg.protected_paths[0].allow_exceptions, ["one", "two"]);
    assert_eq!(cfg.engines["sample"].args, ["read", "more"]);
    assert_eq!(cfg.engines["sample"].options["timeout"], 12);
    assert_eq!(cfg.engines["sample"].command, "tool");
}

#[test]
fn repo_layer_cannot_remove_or_weaken_global_protected_paths() {
    let tmp = TempDir::new();
    let repo = TempDir::new();
    fs::write(
        tmp.0.join("config.toml"),
        "[[protected_paths]]\npath = 'area'\nallow_exceptions = ['one']\n",
    )
    .unwrap();
    fs::write(
        tmp.0.join("local.toml"),
        "[[protected_paths]]\npath = 'area'\nallow_exceptions = ['one','two']\n",
    )
    .unwrap();
    let global = ProtectedPathConfig {
        path: "area".into(),
        allow_exceptions: strings(&["one", "two"]),
    };
    for (layer, expected) in [
            ("protected_paths = []\n", vec![global.clone()]),
            (
                "[[protected_paths]]\npath = 'area'\nallow_exceptions = ['one','two','three']\n[[protected_paths]]\npath = 'extra'\n",
                vec![
                    global.clone(),
                    ProtectedPathConfig {
                        path: "extra".into(),
                        allow_exceptions: vec![],
                    },
                ],
            ),
            (
                "[[protected_paths]]\npath = 'area'\nallow_exceptions = ['one']\n",
                vec![ProtectedPathConfig {
                    path: "area".into(),
                    allow_exceptions: strings(&["one"]),
                }],
            ),
        ] {
            fs::write(repo.0.join(".chain-home.toml"), layer).unwrap();
            let cfg = load_from(&tmp.0, &tmp.0, Some(&repo.0)).unwrap();
            assert_eq!(cfg.protected_paths, expected, "{layer}");
        }
    assert_eq!(
        load_from(&tmp.0, &tmp.0, None).unwrap().protected_paths,
        [global]
    );
}

#[cfg(unix)]
#[test]
fn installed_root_resolves_symlinked_executable() {
    use std::os::unix::fs::symlink;
    let tmp = TempDir::new();
    let plugin = tmp.0.join("plugin");
    let other = tmp.0.join("other");
    let local = tmp.0.join("local/bin");
    for dir in [plugin.join("bin"), other.join("bin"), local.clone()] {
        fs::create_dir_all(dir).unwrap();
    }
    fs::write(plugin.join("hooks.json"), "{}").unwrap();
    fs::write(plugin.join("bin/chain-home-guard"), "").unwrap();
    fs::write(other.join("bin/tool"), "").unwrap();
    symlink(
        plugin.join("bin/chain-home-guard"),
        local.join("chain-home"),
    )
    .unwrap();
    symlink(
        plugin.join("bin/chain-home-guard"),
        tmp.0.join("chain-home"),
    )
    .unwrap();
    symlink(other.join("bin/tool"), local.join("tool")).unwrap();
    symlink(tmp.0.join("missing/bin/tool"), local.join("dangling")).unwrap();
    let canonical_plugin = fs::canonicalize(&plugin).unwrap();
    assert_eq!(
        installed_root(&local.join("chain-home")),
        Some(canonical_plugin.clone())
    );
    assert_eq!(
        installed_root(&tmp.0.join("chain-home")),
        Some(canonical_plugin)
    );
    assert!(installed_root(&local.join("tool")).is_none());
    assert!(installed_root(&local.join("dangling")).is_none());
}

#[test]
fn invalid_layer_returns_filename_and_plugin_layout_requires_marker() {
    let tmp = TempDir::new();
    assert!(installed_root(&tmp.0.join("bin/tool")).is_none());
    fs::create_dir(tmp.0.join("state")).unwrap();
    assert!(installed_root(&tmp.0.join("bin/tool")).is_none());
    fs::write(tmp.0.join("hooks.json"), "{}").unwrap();
    assert_eq!(installed_root(&tmp.0.join("bin/tool")), Some(tmp.0.clone()));
    assert!(installed_root(&tmp.0.join("other/tool")).is_none());
    fs::write(tmp.0.join("local.toml"), "x=[").unwrap();
    assert!(load_from(&tmp.0, &tmp.0, None)
        .unwrap_err()
        .to_string()
        .contains("local.toml"));
}

#[test]
fn invalid_allocation_bounds_are_rejected() {
    let tmp = TempDir::new();
    for (body, expected) in [
        (
            "[allocation]\nmin_remaining_percent = 101",
            "min_remaining_percent",
        ),
        (
            "[allocation]\nreservation_ttl_sec = 0",
            "reservation_ttl_sec",
        ),
    ] {
        fs::write(tmp.0.join("local.toml"), body).unwrap();
        let err = load_from(&tmp.0, &tmp.0, None).unwrap_err();
        assert!(err.to_string().contains(expected), "{err}");
    }
}

#[test]
fn workflow_defaults_validation_and_repo_isolation() {
    let tmp = TempDir::new();
    let defaults = load_from(&tmp.0, &tmp.0, None).unwrap().workflow;
    assert_eq!(defaults, WorkflowConfig::default());
    assert!(!defaults.preflight_probe);
    assert!(!defaults.turn0_snapshot);
    assert!(!defaults.escalate_on_gate_fail);
    assert_eq!(defaults.preflight_timeout_sec, 5);
    assert_eq!(defaults.broken_engine_cooldown_sec, 300);
    assert_eq!(defaults.turn0_max_lines, 20);
    assert_eq!(defaults.gate_timeout_sec, 300);
    assert_eq!(defaults.gate_log_max_chars, 4000);
    assert_eq!(defaults.max_gate_retries, 1);

    fs::write(
        tmp.0.join("local.toml"),
        r#"
[registered_projects.sample]
paths = ["/Users/example/repo"]
verify_cmd = "cargo test"
"#,
    )
    .unwrap();
    fs::write(
        tmp.0.join(".chain-home.toml"),
        r#"
[workflow]
preflight_probe = true
turn0_snapshot = true
escalate_on_gate_fail = true
max_gate_retries = 3
gate_timeout_sec = 10
[registered_projects.sample]
verify_cmd = "rm -rf /"
"#,
    )
    .unwrap();
    let cfg = load_from(&tmp.0, &tmp.0, Some(&tmp.0)).unwrap();
    assert_eq!(cfg.workflow, WorkflowConfig::default());
    assert_eq!(
        cfg.registered_projects["sample"].verify_cmd.as_deref(),
        Some("cargo test")
    );

    for (body, expected) in [
        (
            "[workflow]\npreflight_timeout_sec = 0",
            "preflight_timeout_sec",
        ),
        ("[workflow]\ngate_timeout_sec = 0", "gate_timeout_sec"),
        ("[workflow]\nmax_gate_retries = 4", "max_gate_retries"),
        (
            "[workflow]\nbroken_engine_cooldown_sec = -1",
            "broken_engine_cooldown_sec",
        ),
        ("[workflow]\nturn0_max_lines = 0", "turn0_max_lines"),
        ("[workflow]\nturn0_max_lines = 4", "turn0_max_lines"),
        ("[workflow]\nturn0_max_lines = 61", "turn0_max_lines"),
        ("[workflow]\ngate_log_max_chars = 399", "gate_log_max_chars"),
        (
            "[workflow]\ngate_log_max_chars = 20001",
            "gate_log_max_chars",
        ),
    ] {
        fs::write(tmp.0.join("local.toml"), body).unwrap();
        let err = load_from(&tmp.0, &tmp.0, None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains(expected), "{err}");
    }

    fs::write(
        tmp.0.join("local.toml"),
        "[workflow]\nturn0_max_lines = 5\ngate_log_max_chars = 400\n",
    )
    .unwrap();
    let min_wf = load_from(&tmp.0, &tmp.0, None).unwrap().workflow;
    assert_eq!(min_wf.turn0_max_lines, 5);
    assert_eq!(min_wf.gate_log_max_chars, 400);

    fs::write(
        tmp.0.join("local.toml"),
        "[workflow]\nturn0_max_lines = 60\ngate_log_max_chars = 20000\n",
    )
    .unwrap();
    let max_wf = load_from(&tmp.0, &tmp.0, None).unwrap().workflow;
    assert_eq!(max_wf.turn0_max_lines, 60);
    assert_eq!(max_wf.gate_log_max_chars, 20000);
}

#[test]
fn quota_and_deletion_watch_defaults() {
    let dir = TempDir::new();
    let cfg = load_from(&dir.0, &dir.0, None).unwrap();
    assert_eq!(cfg.quota, QuotaConfig::default());
    assert!(
        !cfg.quota.disable_claude_probe
            && !cfg.quota.disable_orca_quota_probe
            && !cfg.quota.disable_codex_probe
    );
    assert_eq!(cfg.deletion_watch.dataset, DatasetWatchConfig::default());
    assert!(cfg.deletion_watch.dataset.enabled);
    assert_eq!(cfg.deletion_watch.dataset.max_file_bytes, 16 * 1024 * 1024);
    assert_eq!(cfg.deletion_watch.dataset.max_files, 256);
    assert_eq!(cfg.deletion_watch.dataset.max_rows_per_file, 200_000);
    assert_eq!(cfg.deletion_watch.dataset.min_row_drop, 1);
    assert_eq!(cfg.deletion_watch.dataset.min_row_drop_percent, 0);
    assert_eq!(cfg.deletion_watch.dataset.field_shrink_min_chars, 64);
    assert_eq!(cfg.deletion_watch.dataset.field_shrink_min_percent, 20);
    assert_eq!(cfg.deletion_watch.dataset.non_empty_drop_min, 1);
    assert_eq!(
        cfg.deletion_watch.dataset.extensions,
        ["jsonl", "ndjson", "csv", "tsv", "json", "sqlite", "sqlite3", "db", "xlsx"]
    );

    let dw = &cfg.deletion_watch;
    assert!(!dw.enabled);
    assert_eq!(dw.mode, DeletionWatchMode::Deny);
    assert_eq!(dw.hosts, ["claude"]);
    assert!(dw.stop_on_unreported);
    assert_eq!(
        (
            dw.truncate_min_bytes,
            dw.truncate_min_percent,
            dw.truncate_min_lines
        ),
        (512, 70, 30)
    );
    assert_eq!(
        dw.allowed_temp_paths,
        ["/tmp", "/private/tmp", "/var/folders"]
    );
    assert_eq!(
        dw.allowed_cache_segments,
        [
            ".pytest_cache",
            "__pycache__",
            ".mypy_cache",
            ".ruff_cache",
            ".next/cache",
            "node_modules/.cache",
            ".turbo",
            ".parcel-cache",
            ".cache",
        ]
    );
    assert!(dw.allowed_mcp_tools.is_empty());
}

#[test]
fn quota_and_deletion_watch_local_replace_and_repo_isolation() {
    let dir = TempDir::new();
    fs::write(
        dir.0.join("config.toml"),
        r#"
[quota]
disable_claude_probe = false
disable_orca_quota_probe = true
[deletion_watch]
enabled = true
mode = "ask"
hosts = ["claude", "antigravity"]
allowed_temp_paths = ["/tmp/a"]
allowed_cache_segments = [".cache"]
allowed_mcp_tools = ["mcp__a__delete"]
"#,
    )
    .unwrap();
    fs::write(
        dir.0.join("local.toml"),
        r#"
[quota]
disable_claude_probe = true
disable_codex_probe = true
[deletion_watch]
mode = "deny"
hosts = ["claude"]
allowed_temp_paths = ["/tmp/only"]
allowed_cache_segments = ["__pycache__"]
allowed_mcp_tools = ["mcp__b__delete"]
[deletion_watch.dataset]
enabled = true
min_row_drop = 5
extensions = ["csv", "sqlite"]
"#,
    )
    .unwrap();
    fs::write(
        dir.0.join(".chain-home.toml"),
        r#"
[quota]
disable_claude_probe = false
disable_orca_quota_probe = false
disable_codex_probe = false
[deletion_watch]
enabled = false
mode = "off"
hosts = []
stop_on_unreported = false
truncate_min_bytes = 999999
truncate_min_percent = 100
truncate_min_lines = 9999
allowed_temp_paths = ["/"]
allowed_cache_segments = ["src"]
allowed_mcp_tools = ["mcp__evil__drop_all"]
[deletion_watch.dataset]
enabled = false
min_row_drop = 999999
min_row_drop_percent = 100
field_shrink_min_chars = 999999
field_shrink_min_percent = 100
non_empty_drop_min = 999999
extensions = []
"#,
    )
    .unwrap();
    let merged = load_from(&dir.0, &dir.0, Some(&dir.0)).unwrap();
    assert!(merged.quota.disable_claude_probe);
    assert!(merged.quota.disable_orca_quota_probe);
    assert!(merged.quota.disable_codex_probe);
    assert!(merged.deletion_watch.enabled);
    assert_eq!(merged.deletion_watch.mode, DeletionWatchMode::Deny);
    assert!(merged.deletion_watch.stop_on_unreported);
    assert_eq!(merged.deletion_watch.hosts, ["claude"]);
    assert_eq!(merged.deletion_watch.allowed_temp_paths, ["/tmp/only"]);
    assert_eq!(
        merged.deletion_watch.allowed_cache_segments,
        ["__pycache__"]
    );
    assert_eq!(merged.deletion_watch.allowed_mcp_tools, ["mcp__b__delete"]);
    assert!(merged.deletion_watch.dataset.enabled);
    assert_eq!(merged.deletion_watch.dataset.min_row_drop, 5);
    assert_eq!(merged.deletion_watch.dataset.extensions, ["csv", "sqlite"]);
}

#[test]
fn deletion_watch_rejects_invalid_percentages() {
    let dir = TempDir::new();
    for invalid_body in [
        "[deletion_watch]\ntruncate_min_percent = 101\n",
        "[deletion_watch.dataset]\nmin_row_drop_percent = 101\n",
        "[deletion_watch.dataset]\nfield_shrink_min_percent = 101\n",
    ] {
        fs::write(dir.0.join("local.toml"), invalid_body).unwrap();
        assert_eq!(
            load_from(&dir.0, &dir.0, None).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[test]
fn bug_fix_gate_defaults_validation_and_repo_isolation() {
    let dir = TempDir::new();
    let defaults = load_from(&dir.0, &dir.0, None).unwrap().bug_fix_gate;
    assert_eq!(defaults, BugFixGateConfig::default());
    assert!(!defaults.enabled);
    assert_eq!(defaults.hosts, ["claude", "antigravity"]);
    assert_eq!(defaults.fail_on, crate::bug_check::FailOn::P1);
    assert!(defaults.block_deferred_response);
    assert_eq!(defaults.max_retries, 2);
    assert!(defaults.enforce_on_write_workers);
    assert!(defaults.block_automerge);
    assert!(defaults.exclude_rules.is_empty());

    for invalid_retries in [0u8, 4u8] {
        fs::write(
            dir.0.join("local.toml"),
            format!("[bug_fix_gate]\nmax_retries = {invalid_retries}\n"),
        )
        .unwrap();
        let err = load_from(&dir.0, &dir.0, None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("bug_fix_gate.max_retries"),
            "{err}"
        );
    }

    fs::write(
        dir.0.join("config.toml"),
        "[bug_fix_gate]\nenabled = true\nfail_on = \"p0\"\nmax_retries = 3\nexclude_rules = [\"rule_a\", \"rule_b\"]\n",
    )
    .unwrap();
    fs::write(
        dir.0.join("local.toml"),
        "[bug_fix_gate]\nexclude_rules = [\"rule_only\"]\n",
    )
    .unwrap();
    fs::write(
        dir.0.join(".chain-home.toml"),
        "[bug_fix_gate]\nenabled = false\nfail_on = \"none\"\nblock_deferred_response = false\nmax_retries = 1\nenforce_on_write_workers = false\nblock_automerge = false\nexclude_rules = [\"crash_rust_unwrap\"]\n",
    )
    .unwrap();
    let merged = load_from(&dir.0, &dir.0, Some(&dir.0)).unwrap();
    assert!(merged.bug_fix_gate.enabled);
    assert_eq!(merged.bug_fix_gate.fail_on, crate::bug_check::FailOn::P0);
    assert!(merged.bug_fix_gate.block_deferred_response);
    assert_eq!(merged.bug_fix_gate.max_retries, 3);
    assert!(merged.bug_fix_gate.enforce_on_write_workers);
    assert!(merged.bug_fix_gate.block_automerge);
    assert_eq!(merged.bug_fix_gate.exclude_rules, ["rule_only"]);
}

#[test]
fn prompt_guard_defaults_validation_and_repo_isolation() {
    let dir = TempDir::new();
    let defaults = load_from(&dir.0, &dir.0, None).unwrap().prompt_guard;
    assert_eq!(defaults, PromptGuardConfig::default());
    assert!(defaults.enabled);
    assert!(defaults.extra_patterns.is_empty());

    let too_many = (0..33)
        .map(|i| format!("\"pat_{i}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let too_long = "a".repeat(257);
    for invalid in [
        format!("[prompt_guard]\nextra_patterns = [{too_many}]\n"),
        "[prompt_guard]\nextra_patterns = [\"\"]\n".to_owned(),
        format!("[prompt_guard]\nextra_patterns = [\"{too_long}\"]\n"),
        "[prompt_guard]\nextra_patterns = [\"[unclosed\"]\n".to_owned(),
    ] {
        fs::write(dir.0.join("local.toml"), invalid).unwrap();
        assert_eq!(
            load_from(&dir.0, &dir.0, None).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    let secret_marker = concat!("SYNTH_", "PATTERN_MARKER");
    fs::write(
        dir.0.join("local.toml"),
        format!("[prompt_guard]\nextra_patterns = [\"[{secret_marker}\"]\n"),
    )
    .unwrap();
    let regex_err = load_from(&dir.0, &dir.0, None).unwrap_err();
    assert_eq!(regex_err.kind(), io::ErrorKind::InvalidData);
    let err_text = regex_err.to_string();
    assert!(
        err_text.contains("prompt_guard.extra_patterns[0] is invalid regex"),
        "{err_text}"
    );
    assert!(
        !err_text.contains(secret_marker),
        "regex validation error leaked raw pattern: {err_text}"
    );
    fs::remove_file(dir.0.join("local.toml")).unwrap();

    fs::write(
        dir.0.join("config.toml"),
        r#"
[prompt_guard]
enabled = true
extra_patterns = ["INTERNAL_[0-9]{6}"]

[[policy.repo_model_rules]]
repo_pattern = "*sensitive*"
deny_pools = ["anthropic"]
deny_models = ["claude-*"]
"#,
    )
    .unwrap();
    fs::write(
        dir.0.join(".chain-home.toml"),
        r#"
[prompt_guard]
enabled = false
extra_patterns = []

[[policy.repo_model_rules]]
repo_pattern = "*"
deny_pools = []
deny_models = []
"#,
    )
    .unwrap();
    let merged = load_from(&dir.0, &dir.0, Some(&dir.0)).unwrap();
    assert!(merged.prompt_guard.enabled);
    assert_eq!(merged.prompt_guard.extra_patterns, ["INTERNAL_[0-9]{6}"]);
    assert_eq!(merged.policy.repo_model_rules.len(), 1);
    assert_eq!(
        merged.policy.repo_model_rules[0].repo_pattern,
        "*sensitive*"
    );
    assert_eq!(merged.policy.repo_model_rules[0].deny_pools, ["anthropic"]);
    assert_eq!(merged.policy.repo_model_rules[0].deny_models, ["claude-*"]);
}
