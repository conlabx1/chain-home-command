#[cfg(unix)]
use super::load_from;
use crate::{policy::SandboxMode, test_support::TempDir};
use std::{fs, io};

use super::tests::{layer_cases, Layers};

layer_cases! {
#[cfg(unix)]
repo_config_rejects_fifo_without_waiting_for_a_writer(layers) {
    let dir = layers.dir;
    assert!(std::process::Command::new("mkfifo").arg(dir.0.join(".chain-home.toml")).status().unwrap().success());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let result = load_from(&dir.0, &dir.0, Some(&dir.0));
        tx.send(result.err().map(|err| err.kind())).unwrap();
    });
    assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap(), Some(io::ErrorKind::InvalidData));
}
#[cfg(unix)]
repo_config_rejects_symlink(layers) {
    let target = layers.dir.0.join("other.toml");
    fs::write(&target, "").unwrap();
    std::os::unix::fs::symlink(target, layers.dir.0.join(".chain-home.toml")).unwrap();
    let err = layers.load(true).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
}
repo_config_rejects_unsafe_protected_paths(layers) {
    for rule in [
        "path = '/run'", "path = '~'", "path = '../etc'", "path = 'private'\nallow_exceptions = ['.']", "path = 'C:/private'",
        "path = '\\private'", "path = '   '", "path = 'private/./key'",
    ] {
        layers.put(".chain-home.toml", format!("[[protected_paths]]\n{rule}\n"));
        let err = layers.load(true).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{rule}");
        assert_eq!(err.to_string(), "repo protected_paths must be safe relative paths");
    }
}
repo_config_rejects_more_than_one_mib(layers) {
    fs::write(layers.dir.0.join(".chain-home.toml"), vec![b' '; 1024 * 1024 + 1]).unwrap();
    let err = layers.load(true).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(err.to_string(), "configuration file exceeds size limit");
}
policy_sandbox_mode_defaults_to_auto_and_respects_explicit_off(layers) {
    let defaults = layers.load(false).unwrap();
    assert_eq!(defaults.policy.sandbox_mode, SandboxMode::Auto);
    layers.put("config.toml", "[policy]\nsandbox_mode = \"off\"\n");
    let explicit_off = layers.load(false).unwrap();
    assert_eq!(explicit_off.policy.sandbox_mode, SandboxMode::Off);
    fs::remove_file(layers.dir.0.join("config.toml")).unwrap();
    layers.put(".chain-home.toml", "[policy]\nsandbox_mode = \"off\"\n");
    let repo_cannot_weaken = layers.load(true).unwrap();
    assert_eq!(repo_cannot_weaken.policy.sandbox_mode, SandboxMode::Auto);
}
repo_model_rules_reject_unknown_fields_and_empty_rules_fail_closed(layers) {
    for invalid_toml in [
        "[[policy.repo_model_rules]]\nrepo_patern = \"*secret*\"\ndeny_pools = [\"anthropic\"]\n",
        "[[policy.repo_model_rules]]\nrepo_pattern = \"*secret*\"\ndeny_pool = [\"anthropic\"]\n",
        "[[policy.repo_model_rules]]\nrepo_pattern = \"   \"\ndeny_pools = [\"anthropic\"]\n",
        "[[policy.repo_model_rules]]\nrepo_pattern = \"*secret*\"\n",
        "[[policy.repo_model_rules]]\nrepo_pattern = \"*secret*\"\ndeny_pools = [\" \"]\ndeny_models = []\nallow_engines = []\n",
        "[[policy.repo_model_rules]]\nrepo_pattern = \"acme/billing\"\nallow_engines = [\"codex\"]\n",
    ] {
        layers.invalid("config.toml", invalid_toml);
    }
    layers.put("config.toml", "[[policy.repo_model_rules]]\nrepo_pattern = \"acme/billing\"\ndeny_pools = [\"anthropic\"]\nallow_engines = [\"codex\"]\n");
    let valid = layers.load(false).unwrap();
    assert_eq!(valid.policy.repo_model_rules.len(), 1);
    assert_eq!(valid.policy.repo_model_rules[0].repo_pattern, "acme/billing");
}
engine_config_rejects_legacy_http_option_keys_with_migration_guidance(layers) {
    for (key, value) in [
        ("provider", "\"openai\""),
        ("endpoint", "\"https://api.example.invalid/v1\""),
        ("api_key_env", "\"OPENAI_API_KEY\""), ("api_key_cmd", "[\"op\", \"read\"]"), ("max_tokens", "4096"),
    ] {
        layers.put("config.toml", format!("[engines.custom]\nkind = \"cli\"\ncommand = \"codex\"\n{key} = {value}\n"));
        let err = layers.load(false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{key}: {err}");
        let msg = err.to_string();
        assert!(msg.contains(key), "{key}: {msg}");
        assert!(msg.contains("v4.0.0"), "{key}: {msg}");
        assert!(msg.contains("secret_env") && msg.contains("secret_cmd"), "{key}: {msg}");
    }
    layers.put("config.toml", "[engines.custom]\nkind = \"cli\"\ncommand = \"codex\"\nsecret_env = \"OPENAI_API_KEY\"\n");
    let ok = layers.load(false).unwrap();
    assert_eq!(ok.engines["custom"].secret_env, "OPENAI_API_KEY");
}
strict_config_rejects_unknown_nested_and_top_level_toml_keys_and_preserves_legacy_json(layers) {
    for invalid_toml in [
        "[policy]\nsandboxmode = \"enforce\"\n", "[policy.capabilities.fast]\nallowloopback = true\n",
        "[workflow]\ngatenetwork = true\n", "[watchdog]\nstalltimeout = 10\n", "[allocation]\nmaxtotal = 4\n",
        "[quota]\ndisable_unknown = true\n", "[deletion_guard]\nunknown_flag = true\n",
        "[deletion_watch]\nunknown_flag = true\n", "[deletion_watch.dataset]\nunknown_flag = true\n",
        "[bug_fix_gate]\nunknown_flag = true\n", "[prompt_guard]\nunknown_flag = true\n",
        "[static_audit]\nunknown_flag = true\n",
        "[[static_audit.custom_rules]]\nid = \"x\"\npattern = \"y\"\nunknown_rule_key = 1\n",
        "[auto_detect]\nunknown_flag = true\n", "[automerge]\nmax_file = 1\n",
        "[[protected_paths]]\npath = \"a\"\nunknown_flag = true\n", "unknown_top_level = true\n",
        "[unknown_section]\nfoo = 1\n",
    ] {
        layers.invalid("config.toml", invalid_toml);
    }
    fs::remove_file(layers.dir.0.join("config.toml")).unwrap();
    layers.put("projects.json", r#"{"legacyVersion":1,"registeredProjects":{"p":{"paths":["/home/example/p"],"extra":1}},"autoDetect":{"minGitTrackedFiles":15,"requireGit":true,"note":"legacy"},"protectedPaths":[{"path":"/vault","allowExceptions":[],"reason":"legacy"}]}"#);
    layers.put(".chain-home.toml", "[policy]\nsandbox_mode = \"off\"\n[watchdog]\nenabled = false\n[allocation]\nmax_total_concurrent = 99\n");
    let ok = layers.load(true).unwrap();
    assert_eq!(ok.registered_projects["p"].paths, ["/home/example/p"]);
    assert_eq!(ok.policy.sandbox_mode, SandboxMode::Auto);
    assert_eq!(ok.auto_detect.min_git_tracked_files, 15);
    assert!(ok.protected_paths.iter().any(|p| p.path == "/vault"));
    layers.put("projects.json", r#"{"autoDetect":{"minGitTrackedFiles":"bad"}}"#);
    let err = layers.load(true).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}
policy_config_defaults_allow_loopback_false_and_untrusted_off_enforces_sandbox(layers) {
    layers.put("config.toml", "[policy]\nsandbox_mode = \"off\"\n[policy.capabilities.fast]\nfs_write = true\nnetwork = true\n");
    let cfg = layers.load(false).unwrap();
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
typed_errors_redact_values(layers) {
    for (value, secret, expected) in [
        (r#""SUPER_SECRET_CANARY_999""#, "SUPER_SECRET_CANARY_999", "expected a boolean"),
        (r#""prefix\"SUPER_SECRET_CANARY_999""#, "SUPER_SECRET_CANARY_999", "expected a boolean"),
        ("987654321", "987654321", "<redacted>"), ("-987654321.25", "987654321", "<redacted>"),
    ] {
        let message = layers.invalid("config.toml", &format!("[watchdog]\nenabled = {value}\n"));
        assert!(!message.contains(secret) && message.contains("<redacted>") && message.contains(expected), "{message}");
    }
    let err = layers.invalid("config.toml", "[policy]\nsandbox_mode = \"SUPER_SECRET_CANARY_999\"\n");
    assert!(!err.contains("SUPER_SECRET_CANARY_999") && err.contains("expected"), "{err}");
}
}
