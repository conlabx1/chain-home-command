use super::*;

#[test]
fn scaffold_judgment_skills_and_skill_audit_cli() {
    let f = Sandbox::new();
    let scaf = f.run(&["scaffold", ".", "--judgment-skills"]);
    stdout(&scaf, 0);
    for name in ["design-principles", "project-goals", "empirical-research"] {
        assert!(f
            .repo()
            .join(".agents/skills")
            .join(name)
            .join("SKILL.md")
            .is_file());
    }

    let clean_audit: Value = json_output(f.run(&["skill-audit", ".", "--json"]));
    assert_eq!(clean_audit["reportOnly"], true);
    assert_eq!(clean_audit["filesScanned"], 3);
    assert_eq!(clean_audit["findings"].as_array().unwrap().len(), 0);

    fs::create_dir_all(f.repo().join("rules")).unwrap();
    fs::write(
        f.repo().join("rules/noisy.md"),
        "# Noisy\n- Run cargo fmt and clippy on every file.\n",
    )
    .unwrap();
    let dirty_audit: Value = json_output(f.run(&["skill-audit", ".", "--json"]));
    assert!(dirty_audit["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["kind"] == "mechanical_rule_in_prose"));
}

#[test]
fn legacy_http_config_and_removed_apply_patch_flag_are_rejected() {
    let f = Sandbox::new();
    fs::write(
        f.0.join("settings/config.toml"),
        "[engines.legacy]\nkind = \"http\"\nprovider = \"openai\"\n",
    )
    .unwrap();
    let out = f.run(&["engines", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("v4.0.0"), "{err}");
    assert!(err.contains("kind = \"http\""), "{err}");

    let bad_flag = f.run(&[
        "run",
        "--engine",
        "codex",
        "--mode",
        "write",
        "--apply-patch",
        "--prompt",
        "noop",
    ]);
    assert_eq!(bad_flag.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_flag.stderr).contains("unexpected argument"));
}

#[test]
fn pipeline_blinded_plan_live_repro_check_and_run_allow_zero_work_help() {
    let f = Sandbox::new();
    fs::write(
        f.0.join("settings/config.toml"),
        r#"[engines.codex]
kind = "cli"
tier = "deep"
provider_pool = "openai"
command = "git"

[engines.agy]
kind = "cli"
tier = "deep"
provider_pool = "agy-gemini"
command = "git"

[engines.claude]
kind = "cli"
tier = "deep"
provider_pool = "anthropic"
command = "git"
"#,
    )
    .unwrap();

    let blinded_out = f.run(&[
        "pipeline",
        "plan",
        "--workdir",
        ".",
        "--tier",
        "deep",
        "--blinded",
        "--json",
    ]);
    let plan: Value = serde_json::from_str(&stdout(&blinded_out, 0)).unwrap();
    assert_eq!(plan["blinded"], true);
    assert_eq!(plan["selfReviewForbidden"], true);
    assert_eq!(plan["requireLiveRepro"], true);
    assert_eq!(plan["maxReviewRounds"], 2);
    let ctx = &plan["blindedReviewerContext"];
    assert!(ctx.get("implementEngine").is_none());
    assert!(ctx.get("implementModel").is_none());

    let halted = f.run(&[
        "pipeline",
        "check",
        "--workdir",
        ".",
        "--impl-pool",
        "openai",
        "--audit-pool",
        "agy-gemini",
        "--require-live-repro",
        "--unverified-findings",
        "1",
        "--json",
    ]);
    let verdict: Value = serde_json::from_str(&stdout(&halted, 1)).unwrap();
    assert_eq!(verdict["stage"], "halted");
    assert_eq!(verdict["ready"], false);
    assert!(verdict["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "unverified_review_findings_without_live_repro"));

    let help = stdout(&f.run(&["run", "--help"]), 0);
    assert!(help.contains("--allow-zero-work"), "{help}");
}

#[cfg(unix)]
#[test]
fn default_auto_policy_denies_untrusted_write_and_blocks_sandbox_escape() {
    let f = Sandbox::new();
    let escape = f.0.join("v4-sandbox-escape");
    let worker = mock(
        &f,
        "escape-stub",
        "cat >/dev/null\nprintf 'escaped\\n' > ../v4-sandbox-escape\n",
        "",
    );
    // Intentionally omit `[policy]` to verify v4.0.0 default `sandbox_mode = "auto"`.
    fs::write(
        f.0.join("settings/config.toml"),
        format!(
            "[engines.stub]\nkind = 'cli'\ncommand = '{}'\n",
            worker.display()
        ),
    )
    .unwrap();

    let support = chain_home_command::sandbox::detect_sandbox_support();
    #[cfg(target_os = "macos")]
    assert!(
        support.is_supported(),
        "expected macOS Seatbelt support: {support:?}"
    );
    if !support.is_supported() {
        return;
    }

    let denied = f.run(&[
        "run",
        "--engine",
        "stub",
        "--mode",
        "write",
        "--workdir",
        ".",
        "--prompt",
        "untrusted write",
        "--untrusted",
        "--isolated",
    ]);
    assert_eq!(denied.status.code(), Some(2));
    let denied_err = String::from_utf8_lossy(&denied.stderr);
    assert!(
        denied_err.contains("policy denies fs_write"),
        "{denied_err}"
    );
    assert!(!escape.exists());

    let blocked = f.run(&[
        "run",
        "--engine",
        "stub",
        "--mode",
        "write",
        "--workdir",
        ".",
        "--prompt",
        "attempt escape",
    ]);
    assert_ne!(blocked.status.code(), Some(0));
    let blocked_err = String::from_utf8_lossy(&blocked.stderr);
    assert!(
        blocked_err.contains("[ORCH-SANDBOX] active backend="),
        "{blocked_err}"
    );
    assert!(!escape.exists());
}
