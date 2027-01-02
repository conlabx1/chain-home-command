use super::*;
use crate::{policy::SandboxMode, test_support::TempDir};
use std::{fs, io};

#[cfg(unix)]
#[test]
fn repo_config_rejects_symlink() {
    let dir = TempDir::new();
    let target = dir.0.join("other.toml");
    fs::write(&target, "").unwrap();
    std::os::unix::fs::symlink(target, dir.0.join(".chain-home.toml")).unwrap();
    let err = load_from(&dir.0, &dir.0, Some(&dir.0)).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
}

#[test]
fn repo_config_rejects_unsafe_protected_paths() {
    let dir = TempDir::new();
    for rule in [
        "path = '/run'",
        "path = '~'",
        "path = '../etc'",
        "path = 'private'\nallow_exceptions = ['.']",
        "path = 'C:/private'",
        "path = '\\private'",
        "path = '   '",
        "path = 'private/./key'",
    ] {
        fs::write(
            dir.0.join(".chain-home.toml"),
            format!("[[protected_paths]]\n{rule}\n"),
        )
        .unwrap();
        let err = load_from(&dir.0, &dir.0, Some(&dir.0)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{rule}");
        assert_eq!(
            err.to_string(),
            "repo protected_paths must be safe relative paths"
        );
    }
}

#[cfg(unix)]
#[test]
fn repo_config_rejects_fifo_without_waiting_for_a_writer() {
    let dir = TempDir::new();
    assert!(std::process::Command::new("mkfifo")
        .arg(dir.0.join(".chain-home.toml"))
        .status()
        .unwrap()
        .success());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let result = load_from(&dir.0, &dir.0, Some(&dir.0));
        tx.send(result.err().map(|err| err.kind())).unwrap();
    });
    assert_eq!(
        rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap(),
        Some(io::ErrorKind::InvalidData)
    );
}

#[test]
fn repo_config_rejects_more_than_one_mib() {
    let dir = TempDir::new();
    fs::write(dir.0.join(".chain-home.toml"), vec![b' '; 1024 * 1024 + 1]).unwrap();
    let err = load_from(&dir.0, &dir.0, Some(&dir.0)).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(err.to_string(), "configuration file exceeds size limit");
}

#[test]
fn policy_sandbox_mode_defaults_to_auto_and_respects_explicit_off() {
    let dir = TempDir::new();
    let defaults = load_from(&dir.0, &dir.0, None).unwrap();
    assert_eq!(defaults.policy.sandbox_mode, SandboxMode::Auto);

    fs::write(
        dir.0.join("config.toml"),
        "[policy]\nsandbox_mode = \"off\"\n",
    )
    .unwrap();
    let explicit_off = load_from(&dir.0, &dir.0, None).unwrap();
    assert_eq!(explicit_off.policy.sandbox_mode, SandboxMode::Off);

    fs::remove_file(dir.0.join("config.toml")).unwrap();
    fs::write(
        dir.0.join(".chain-home.toml"),
        "[policy]\nsandbox_mode = \"off\"\n",
    )
    .unwrap();
    let repo_cannot_weaken = load_from(&dir.0, &dir.0, Some(&dir.0)).unwrap();
    assert_eq!(repo_cannot_weaken.policy.sandbox_mode, SandboxMode::Auto);
}

#[test]
fn repo_model_rules_reject_unknown_fields_and_empty_rules_fail_closed() {
    let dir = TempDir::new();
    for invalid_toml in [
        "[[policy.repo_model_rules]]\nrepo_patern = \"*secret*\"\ndeny_pools = [\"anthropic\"]\n",
        "[[policy.repo_model_rules]]\nrepo_pattern = \"*secret*\"\ndeny_pool = [\"anthropic\"]\n",
        "[[policy.repo_model_rules]]\nrepo_pattern = \"   \"\ndeny_pools = [\"anthropic\"]\n",
        "[[policy.repo_model_rules]]\nrepo_pattern = \"*secret*\"\n",
        "[[policy.repo_model_rules]]\nrepo_pattern = \"*secret*\"\ndeny_pools = [\" \"]\ndeny_models = []\nallow_engines = []\n",
        "[[policy.repo_model_rules]]\nrepo_pattern = \"acme/billing\"\nallow_engines = [\"codex\"]\n",
    ] {
        fs::write(dir.0.join("config.toml"), invalid_toml).unwrap();
        let err = load_from(&dir.0, &dir.0, None).unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::InvalidData,
            "expected InvalidData for:\n{invalid_toml}\ngot: {err}"
        );
    }

    fs::write(
        dir.0.join("config.toml"),
        "[[policy.repo_model_rules]]\nrepo_pattern = \"acme/billing\"\ndeny_pools = [\"anthropic\"]\nallow_engines = [\"codex\"]\n",
    )
    .unwrap();
    let valid = load_from(&dir.0, &dir.0, None).unwrap();
    assert_eq!(valid.policy.repo_model_rules.len(), 1);
    assert_eq!(
        valid.policy.repo_model_rules[0].repo_pattern,
        "acme/billing"
    );
}

#[test]
fn engine_config_rejects_legacy_http_option_keys_with_migration_guidance() {
    let dir = TempDir::new();
    for (key, value) in [
        ("provider", "\"openai\""),
        ("endpoint", "\"https://api.example.invalid/v1\""),
        ("api_key_env", "\"OPENAI_API_KEY\""),
        ("api_key_cmd", "[\"op\", \"read\"]"),
        ("max_tokens", "4096"),
    ] {
        fs::write(
            dir.0.join("config.toml"),
            format!("[engines.custom]\nkind = \"cli\"\ncommand = \"codex\"\n{key} = {value}\n"),
        )
        .unwrap();
        let err = load_from(&dir.0, &dir.0, None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{key}: {err}");
        let msg = err.to_string();
        assert!(msg.contains(key), "{key}: {msg}");
        assert!(msg.contains("v4.0.0"), "{key}: {msg}");
        assert!(
            msg.contains("secret_env") && msg.contains("secret_cmd"),
            "{key}: {msg}"
        );
    }

    fs::write(
        dir.0.join("config.toml"),
        "[engines.custom]\nkind = \"cli\"\ncommand = \"codex\"\nsecret_env = \"OPENAI_API_KEY\"\n",
    )
    .unwrap();
    let ok = load_from(&dir.0, &dir.0, None).unwrap();
    assert_eq!(ok.engines["custom"].secret_env, "OPENAI_API_KEY");
}

#[test]
fn strict_config_rejects_unknown_nested_and_top_level_toml_keys_and_preserves_legacy_json() {
    let dir = TempDir::new();
    for invalid_toml in [
        "[policy]\nsandboxmode = \"enforce\"\n",
        "[policy.capabilities.fast]\nallowloopback = true\n",
        "[workflow]\ngatenetwork = true\n",
        "[watchdog]\nstalltimeout = 10\n",
        "[allocation]\nmaxtotal = 4\n",
        "[quota]\ndisable_unknown = true\n",
        "[deletion_guard]\nunknown_flag = true\n",
        "[deletion_watch]\nunknown_flag = true\n",
        "[deletion_watch.dataset]\nunknown_flag = true\n",
        "[bug_fix_gate]\nunknown_flag = true\n",
        "[prompt_guard]\nunknown_flag = true\n",
        "[static_audit]\nunknown_flag = true\n",
        "[[static_audit.custom_rules]]\nid = \"x\"\npattern = \"y\"\nunknown_rule_key = 1\n",
        "[auto_detect]\nunknown_flag = true\n",
        "[automerge]\nmax_file = 1\n",
        "[[protected_paths]]\npath = \"a\"\nunknown_flag = true\n",
        "unknown_top_level = true\n",
        "[unknown_section]\nfoo = 1\n",
    ] {
        fs::write(dir.0.join("config.toml"), invalid_toml).unwrap();
        let err = load_from(&dir.0, &dir.0, None).unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::InvalidData,
            "expected InvalidData for:\n{invalid_toml}\ngot: {err}"
        );
    }
    fs::remove_file(dir.0.join("config.toml")).unwrap();

    fs::write(
        dir.0.join("projects.json"),
        r#"{
            "legacyVersion":1,
            "registeredProjects":{"p":{"paths":["/home/example/p"],"extra":1}},
            "autoDetect":{"minGitTrackedFiles":15,"requireGit":true,"note":"legacy"},
            "protectedPaths":[{"path":"/vault","allowExceptions":[],"reason":"legacy"}]
        }"#,
    )
    .unwrap();
    fs::write(
        dir.0.join(".chain-home.toml"),
        "[policy]\nsandbox_mode = \"off\"\n[watchdog]\nenabled = false\n[allocation]\nmax_total_concurrent = 99\n",
    )
    .unwrap();
    let ok = load_from(&dir.0, &dir.0, Some(&dir.0)).unwrap();
    assert_eq!(ok.registered_projects["p"].paths, ["/home/example/p"]);
    assert_eq!(ok.policy.sandbox_mode, SandboxMode::Auto);
    assert_eq!(ok.auto_detect.min_git_tracked_files, 15);
    assert!(ok.protected_paths.iter().any(|p| p.path == "/vault"));

    fs::write(
        dir.0.join("projects.json"),
        r#"{"autoDetect":{"minGitTrackedFiles":"bad"}}"#,
    )
    .unwrap();
    let err = load_from(&dir.0, &dir.0, Some(&dir.0)).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn policy_config_defaults_allow_loopback_false_and_untrusted_off_enforces_sandbox() {
    let dir = TempDir::new();
    fs::write(
        dir.0.join("config.toml"),
        "[policy]\nsandbox_mode = \"off\"\n[policy.capabilities.fast]\nfs_write = true\nnetwork = true\n",
    )
    .unwrap();
    let cfg = load_from(&dir.0, &dir.0, None).unwrap();
    assert_eq!(cfg.policy.sandbox_mode, SandboxMode::Off);
    assert!(!cfg.policy.capability_for("fast").allow_loopback);

    let trusted = crate::policy::resolve_capabilities(&cfg.policy, Some("fast"), "write", false);
    assert_eq!(trusted.sandbox_mode, SandboxMode::Off);
    assert!(!trusted.capabilities.allow_loopback);

    let untrusted = crate::policy::resolve_capabilities(&cfg.policy, Some("fast"), "write", true);
    assert_eq!(untrusted.sandbox_mode, SandboxMode::Auto);
    assert!(!untrusted.capabilities.allow_loopback);
    assert!(!cfg.workflow.gate_allow_loopback);
}

#[test]
fn typed_configuration_errors_redact_secret_strings() {
    let tmp = TempDir::new();
    for value in [
        r#"SUPER_SECRET_CANARY_999"#,
        r#"prefix\"SUPER_SECRET_CANARY_999"#,
    ] {
        fs::write(
            tmp.0.join("config.toml"),
            format!("[watchdog]\nenabled = \"{value}\"\n"),
        )
        .unwrap();
        let err = load_from(&tmp.0, &tmp.0, None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let message = err.to_string();
        assert!(!message.contains("SUPER_SECRET_CANARY_999"));
        assert!(
            message.contains("<redacted>") && message.contains("expected a boolean"),
            "{message}"
        );
    }
}

#[test]
fn typed_configuration_errors_redact_numbers() {
    let tmp = TempDir::new();
    for value in ["987654321", "-987654321.25"] {
        fs::write(
            tmp.0.join("config.toml"),
            format!("[watchdog]\nenabled = {value}\n"),
        )
        .unwrap();
        let err = load_from(&tmp.0, &tmp.0, None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(!err.to_string().contains("987654321"), "{err}");
        assert!(err.to_string().contains("<redacted>"), "{err}");
    }
}

#[test]
fn sandbox_mode_error_redacts_unknown_variant() {
    let tmp = TempDir::new();
    fs::write(
        tmp.0.join("config.toml"),
        "[policy]\nsandbox_mode = \"SUPER_SECRET_CANARY_999\"\n",
    )
    .unwrap();
    let err = load_from(&tmp.0, &tmp.0, None).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(!err.to_string().contains("SUPER_SECRET_CANARY_999"));
    assert!(err.to_string().contains("expected"), "{err}");
}
