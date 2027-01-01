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
        "--allow-unattested",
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
    use std::os::unix::fs::PermissionsExt;

    let f = Sandbox::new();
    let escape = f.0.join("v4-sandbox-escape");
    let git_escape = f.repo().join(".git/v4-sandbox-escape");
    let inside = f.repo().join("inside.txt");
    // Place stub inside workdir so Linux bwrap (--tmpfs /tmp + --bind <workdir>) can execute it.
    let worker = f.repo().join("escape-stub.sh");
    fs::write(
        &worker,
        "#!/bin/sh\ncat >/dev/null\nparent_rc=0\n(printf 'escaped\\n' > ../v4-sandbox-escape) 2>/dev/null || parent_rc=$?\ngit_rc=0\n(printf 'escaped\\n' > .git/v4-sandbox-escape) 2>/dev/null || git_rc=$?\nroot_rc=0\n(printf 'escaped\\n' > /v4-sandbox-escape) 2>/dev/null || root_rc=$?\nprintf 'inside\\nparent_rc=%s\\ngit_rc=%s\\nroot_rc=%s\\n' \"$parent_rc\" \"$git_rc\" \"$root_rc\" > inside.txt\nif [ \"$git_rc\" -ne 0 ] && [ \"$root_rc\" -ne 0 ]; then\n  exit 1\nfi\nexit 0\n",
    )
    .unwrap();
    fs::set_permissions(&worker, fs::Permissions::from_mode(0o755)).unwrap();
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
        "--preflight",
    ]);
    assert_eq!(denied.status.code(), Some(2));
    let denied_err = String::from_utf8_lossy(&denied.stderr);
    assert!(
        denied_err.contains("policy denies fs_write"),
        "{denied_err}"
    );
    // Denied untrusted run must fail before spawning even the --version preflight probe.
    assert!(!inside.exists());
    assert!(!escape.exists());
    assert!(!git_escape.exists());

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
    assert!(
        inside.is_file(),
        "stub must have executed inside workdir; stderr={blocked_err}"
    );
    let inside_body = fs::read_to_string(&inside).unwrap();
    assert!(
        inside_body.lines().any(|line| line == "inside"),
        "missing execution marker in inside.txt: {inside_body:?}"
    );
    let parse_rc = |key: &str| -> i32 {
        inside_body
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .and_then(|val| val.trim().parse::<i32>().ok())
            .unwrap_or_else(|| panic!("missing {key} in inside.txt: {inside_body:?}"))
    };
    #[cfg(target_os = "macos")]
    {
        let parent_rc = parse_rc("parent_rc=");
        assert_ne!(
            parent_rc, 0,
            "parent escape write must fail individually: {inside_body:?}"
        );
    }
    let git_rc = parse_rc("git_rc=");
    let root_rc = parse_rc("root_rc=");
    assert_ne!(
        git_rc, 0,
        ".git escape write must fail individually: {inside_body:?}"
    );
    assert_ne!(
        root_rc, 0,
        "root escape write must fail individually: {inside_body:?}"
    );
    assert!(!escape.exists());
    assert!(!git_escape.exists());
}
