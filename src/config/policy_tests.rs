use super::*;
use crate::{policy::SandboxMode, test_support::TempDir};
use std::{fs, io};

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
