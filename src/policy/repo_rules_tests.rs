use super::*;
use crate::test_support::TempDir;

#[test]
fn extract_remote_repo_name_handles_queries_fragments_percent_and_windows_paths() {
    assert_eq!(
        extract_origin_repo_name("https://github.com/org/Client-App.git/").as_deref(),
        Some("client-app")
    );
    assert_eq!(
        extract_origin_repo_name("https://github.com/org/Client-App.git?ref=main#readme")
            .as_deref(),
        Some("client-app")
    );
    assert_eq!(
        extract_origin_repo_name("https://github.com/org/Secret%20Vault.git").as_deref(),
        Some("secret vault")
    );
    assert_eq!(
        extract_origin_repo_name("https://github.com/org%2FVault-Core%2Egit").as_deref(),
        Some("vault-core")
    );
    assert_eq!(
        extract_origin_repo_name("git@github.com:org/Vault-Core.git").as_deref(),
        Some("vault-core")
    );
    assert_eq!(
        extract_origin_repo_name(r"C:\Users\example\repos\Secret-Win.git\").as_deref(),
        Some("secret-win")
    );
    assert_eq!(extract_origin_repo_name("   "), None);
}

#[test]
fn inspects_all_git_remotes_including_pushurl_and_partial_clones() {
    let tmp = TempDir::new();
    let repo = tmp.0.join("neutral-dir");
    std::fs::create_dir_all(&repo).unwrap();
    let run_git = |args: &[&str]| {
        assert!(Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .status()
            .unwrap()
            .success());
    };
    run_git(&["init", "-q"]);
    run_git(&[
        "remote",
        "add",
        "origin",
        "https://github.com/example/public-mirror.git",
    ]);
    // Partial-clone config causes `git remote -v` to emit `(fetch) [blob:none]`;
    // `git config --get-regexp` must still extract clean URLs and pushurls.
    run_git(&["config", "remote.origin.promisor", "true"]);
    run_git(&["config", "remote.origin.partialclonefilter", "blob:none"]);
    run_git(&[
        "remote",
        "add",
        "upstream",
        "https://github.com/example/Secret%20Billing.git?token=x#top",
    ]);
    run_git(&[
        "config",
        "--add",
        "remote.origin.pushurl",
        "git@github.com:AcmeCorp/Secret-Push.git",
    ]);

    let rules = vec![
        RepoModelRule {
            repo_pattern: "*secret billing*".into(),
            deny_pools: vec!["anthropic".into()],
            ..Default::default()
        },
        RepoModelRule {
            repo_pattern: "example/public-mirror".into(),
            deny_pools: vec!["anthropic".into()],
            ..Default::default()
        },
        RepoModelRule {
            repo_pattern: "acmecorp/secret-push".into(),
            deny_pools: vec!["anthropic".into()],
            ..Default::default()
        },
    ];
    assert_eq!(matched_repo_model_rules(&repo, &rules).len(), 3);
}

#[test]
fn git_config_failure_fails_closed_for_all_rules_but_no_remotes_does_not() {
    let tmp = TempDir::new();
    let repo = tmp.0.join("neutral-repo");
    std::fs::create_dir_all(&repo).unwrap();
    assert!(Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["init", "-q"])
        .status()
        .unwrap()
        .success());

    let slash_rule = RepoModelRule {
        repo_pattern: "acme/billing".into(),
        deny_pools: vec!["anthropic".into()],
        ..Default::default()
    };
    let bare_rule = RepoModelRule {
        repo_pattern: "other-project".into(),
        deny_pools: vec!["anthropic".into()],
        ..Default::default()
    };
    let rules = vec![slash_rule, bare_rule];

    // No remotes configured -> git config exits 1 with empty stdout -> NOT a lookup failure.
    assert!(matched_repo_model_rules(&repo, &rules).is_empty());

    // Corrupt .git/config -> git remote lookup fails -> fail-closed matches ALL rules.
    std::fs::write(repo.join(".git/config"), "[remote \"broken\"\n\turl =\n").unwrap();
    let matched = matched_repo_model_rules(&repo, &rules);
    assert_eq!(matched.len(), 2);
}

#[test]
fn expands_local_instead_of_and_push_instead_of_remote_urls() {
    let tmp = TempDir::new();
    let repo = tmp.0.join("benign-checkout");
    std::fs::create_dir_all(&repo).unwrap();
    let run_git = |args: &[&str]| {
        assert!(Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .status()
            .unwrap()
            .success());
    };
    run_git(&["init", "-q"]);
    run_git(&[
        "config",
        "url.https://github.com/AcmeCorp/.insteadOf",
        "corp:",
    ]);
    run_git(&[
        "config",
        "url.git@github.com:PushOrg/.pushInsteadOf",
        "corp:",
    ]);
    run_git(&["remote", "add", "origin", "corp:Secret-Ledger.git"]);
    // Partial-clone filter must still expand insteadOf cleanly without `(fetch) [blob:none]`.
    run_git(&["config", "remote.origin.promisor", "true"]);
    run_git(&["config", "remote.origin.partialclonefilter", "blob:none"]);

    let rules = vec![
        RepoModelRule {
            repo_pattern: "acmecorp/secret-ledger".into(),
            deny_pools: vec!["anthropic".into()],
            ..Default::default()
        },
        RepoModelRule {
            repo_pattern: "pushorg/secret-ledger".into(),
            deny_pools: vec!["anthropic".into()],
            ..Default::default()
        },
        RepoModelRule {
            repo_pattern: "otherorg/secret-ledger".into(),
            deny_pools: vec!["anthropic".into()],
            ..Default::default()
        },
    ];
    let matched = matched_repo_model_rules(&repo, &rules);
    assert_eq!(matched.len(), 2);
    assert_eq!(matched[0].repo_pattern, "acmecorp/secret-ledger");
    assert_eq!(matched[1].repo_pattern, "pushorg/secret-ledger");
}

#[test]
fn conditional_rules_are_not_stripped_from_denied_pools_and_family_matching_applies() {
    let tmp = TempDir::new();
    let repo = tmp.0.join("client-billing");
    std::fs::create_dir_all(&repo).unwrap();
    let conditional = vec![RepoModelRule {
        repo_pattern: "*billing*".into(),
        deny_pools: vec!["anthropic".into()],
        deny_models: vec!["claude-*".into()],
        allow_engines: vec!["claude-audit".into()],
        allow_modes: vec!["readonly".into()],
    }];
    assert!(repo_rule_denied_pools(&repo, &conditional).is_empty());
    assert!(repo_rule_denies_engine(
        &repo,
        &conditional,
        "claude-audit",
        "anthropic",
        Some("claude-opus-4"),
        "readonly"
    )
    .is_none());
    let write_deny = repo_rule_denies_engine(
        &repo,
        &conditional,
        "claude-audit",
        "anthropic",
        Some("claude-opus-4"),
        "write",
    )
    .unwrap();
    assert!(write_deny.contains("*billing*") && write_deny.contains("write"));

    let unconditional = vec![RepoModelRule {
        repo_pattern: "*billing*".into(),
        deny_pools: vec!["anthropic".into()],
        deny_models: vec![],
        allow_engines: vec![],
        allow_modes: vec![],
    }];
    assert_eq!(
        repo_rule_denied_pools(&repo, &unconditional),
        vec!["anthropic"]
    );
    // agy-3p running Claude belongs to anthropic family and must be denied.
    let agy_claude = repo_rule_denies_engine(
        &repo,
        &unconditional,
        "agy-claude",
        "agy-3p",
        Some("claude-sonnet-4-6"),
        "readonly",
    );
    assert!(agy_claude.is_some());
    // agy-3p running GPT belongs to openai family and is allowed.
    assert!(repo_rule_denies_engine(
        &repo,
        &unconditional,
        "agy-gpt",
        "agy-3p",
        Some("gpt-5.4"),
        "readonly",
    )
    .is_none());
}

#[test]
fn missing_model_fails_closed_when_deny_models_is_set() {
    let tmp = TempDir::new();
    let repo = tmp.0.join("secret-app");
    std::fs::create_dir_all(&repo).unwrap();
    let rules = vec![RepoModelRule {
        repo_pattern: "*secret*".into(),
        deny_pools: vec![],
        deny_models: vec!["claude-*".into()],
        allow_engines: vec!["approved-engine".into()],
        allow_modes: vec!["readonly".into()],
    }];
    assert!(
        repo_rule_denies_engine(&repo, &rules, "claude-opus", "anthropic", None, "readonly")
            .is_some()
    );
    assert!(
        repo_rule_denies_engine(&repo, &rules, "unknown-cli", "custom", None, "readonly").is_some()
    );
    assert!(
        repo_rule_denies_engine(&repo, &rules, "approved-engine", "custom", None, "readonly")
            .is_none()
    );
    assert!(
        repo_rule_denies_engine(&repo, &rules, "approved-engine", "custom", None, "write")
            .is_some()
    );
    assert!(
        repo_rule_denies_engine(&repo, &rules, "codex", "openai", Some("gpt-5.4"), "write")
            .is_none()
    );
}

#[test]
fn empty_family_and_unclassified_proxies_fail_closed_for_deny_pools() {
    let tmp = TempDir::new();
    let repo = tmp.0.join("secret-core");
    std::fs::create_dir_all(&repo).unwrap();
    let rules = vec![RepoModelRule {
        repo_pattern: "*secret*".into(),
        deny_pools: vec!["anthropic".into()],
        deny_models: vec![],
        allow_engines: vec![],
        allow_modes: vec![],
    }];
    assert!(repo_rule_denies_engine(&repo, &rules, "", "", None, "readonly").is_some());
    for proxy in [
        "openrouter",
        "openrouter-main",
        "litellm",
        "proxy",
        "bedrock",
        "vertex",
    ] {
        assert!(
            repo_rule_denies_engine(&repo, &rules, "custom", proxy, None, "readonly").is_some(),
            "{proxy} with no model should fail closed"
        );
        assert!(
            repo_rule_denies_engine(
                &repo,
                &rules,
                "custom",
                proxy,
                Some("unknown-model-v1"),
                "readonly"
            )
            .is_some(),
            "{proxy} with unknown model should fail closed"
        );
        assert!(
            repo_rule_denies_engine(&repo, &rules, "custom", proxy, Some("gpt-5.4"), "readonly")
                .is_none(),
            "{proxy} with gpt-5.4 should be allowed"
        );
        assert!(
            repo_rule_denies_engine(&repo, &rules, "custom", proxy, Some("fable"), "readonly")
                .is_some(),
            "{proxy} with fable should be denied"
        );
    }
}

#[test]
fn deny_models_normalizes_family_aliases() {
    let tmp = TempDir::new();
    let repo = tmp.0.join("secret-vault");
    std::fs::create_dir_all(&repo).unwrap();
    let claude_rules = vec![RepoModelRule {
        repo_pattern: "*secret*".into(),
        deny_pools: vec![],
        deny_models: vec!["claude-*".into()],
        allow_engines: vec![],
        allow_modes: vec![],
    }];
    for alias in [
        "opus",
        "opus-4-6",
        "sonnet",
        "haiku",
        "fable",
        "mythos",
        "anthropic/opus",
    ] {
        assert!(
            repo_rule_denies_engine(
                &repo,
                &claude_rules,
                "claude",
                "anthropic",
                Some(alias),
                "readonly"
            )
            .is_some(),
            "claude-* must catch {alias}"
        );
        assert!(
            repo_rule_denies_model(&repo, &claude_rules, alias).is_some(),
            "repo_rule_denies_model must catch {alias}"
        );
    }
    assert!(repo_rule_denies_model(&repo, &claude_rules, "gpt-5.4").is_none());

    let openai_rules = vec![RepoModelRule {
        repo_pattern: "*secret*".into(),
        deny_pools: vec![],
        deny_models: vec!["openai-*".into()],
        allow_engines: vec![],
        allow_modes: vec![],
    }];
    for alias in ["codex", "gpt", "gpt-5.4", "o1", "o3", "o3-mini", "o4-mini"] {
        assert!(
            repo_rule_denies_model(&repo, &openai_rules, alias).is_some(),
            "openai-* must catch {alias}"
        );
    }

    let google_rules = vec![RepoModelRule {
        repo_pattern: "*secret*".into(),
        deny_pools: vec![],
        deny_models: vec!["gemini-*".into()],
        allow_engines: vec![],
        allow_modes: vec![],
    }];
    for alias in ["gemini", "neon", "helium", "google/neon"] {
        assert!(
            repo_rule_denies_model(&repo, &google_rules, alias).is_some(),
            "gemini-* must catch {alias}"
        );
    }
}

#[test]
fn rejects_unknown_fields_allow_engines_only_and_handles_single_letter_scp_hosts() {
    assert!(toml::from_str::<RepoModelRule>(
        "repo_patern = \"*secret*\"\ndeny_pools = [\"anthropic\"]\n"
    )
    .is_err());
    assert!(validate_repo_model_rules(&[RepoModelRule {
        repo_pattern: "   ".into(),
        deny_pools: vec!["anthropic".into()],
        ..Default::default()
    }])
    .is_err());
    assert!(validate_repo_model_rules(&[RepoModelRule {
        repo_pattern: "acme/billing".into(),
        ..Default::default()
    }])
    .is_err());
    // allow_engines-only rules enforce nothing and must fail validation closed.
    assert!(validate_repo_model_rules(&[RepoModelRule {
        repo_pattern: "acme/billing".into(),
        allow_engines: vec!["codex".into()],
        ..Default::default()
    }])
    .is_err());

    assert_eq!(
        extract_remote_repo_slugs("https://github.com/AcmeCorp/Secret-App.git"),
        vec!["acmecorp/secret-app"]
    );
    assert_eq!(
        extract_remote_repo_slugs("git@github.com:AcmeCorp/Secret-App.git"),
        vec!["acmecorp/secret-app"]
    );
    assert_eq!(
        extract_remote_repo_slugs("https://gitlab.com/Acme/Payments/Core.git"),
        vec!["payments/core", "acme/payments/core"]
    );
    // Single-letter SCP host alias must NOT be mistaken for a Windows drive letter.
    assert_eq!(
        extract_remote_repo_slugs("a:org/team/repo.git"),
        vec!["team/repo", "org/team/repo"]
    );
    assert_eq!(
        extract_remote_repo_slugs(r"C:\Users\example\repos\Secret-Win.git"),
        vec!["repos/secret-win"]
    );
    assert_eq!(
        extract_remote_repo_slugs("C:/org/team/repo.git"),
        vec!["team/repo"]
    );

    let tmp = TempDir::new();
    let original = tmp.0.join("secret-app");
    std::fs::create_dir_all(&original).unwrap();
    let run_git = |dir: &Path, args: &[&str]| {
        assert!(Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .status()
            .unwrap()
            .success());
    };
    run_git(&original, &["init", "-q"]);
    run_git(
        &original,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/AcmeCorp/Secret-App.git",
        ],
    );
    let renamed = tmp.0.join("totally-benign-folder");
    std::fs::rename(&original, &renamed).unwrap();

    let owner_rule = vec![RepoModelRule {
        repo_pattern: "acmecorp/secret-app".into(),
        deny_pools: vec!["anthropic".into()],
        ..Default::default()
    }];
    assert_eq!(matched_repo_model_rules(&renamed, &owner_rule).len(), 1);
    let other_owner = vec![RepoModelRule {
        repo_pattern: "otherorg/secret-app".into(),
        deny_pools: vec!["anthropic".into()],
        ..Default::default()
    }];
    assert!(matched_repo_model_rules(&renamed, &other_owner).is_empty());
    let bare_rule = vec![RepoModelRule {
        repo_pattern: "secret-app".into(),
        deny_pools: vec!["anthropic".into()],
        ..Default::default()
    }];
    assert_eq!(matched_repo_model_rules(&renamed, &bare_rule).len(), 1);
}
