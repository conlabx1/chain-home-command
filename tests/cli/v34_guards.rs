use super::*;

#[test]
fn scaffold_judgment_skills_cli() {
    let f = Sandbox::new();
    let scaf = f.exec("scaffold . --judgment-skills");
    stdout(&scaf, 0);
    for name in ["design-principles", "project-goals", "empirical-research"] {
        assert!(f
            .repo()
            .join(".agents/skills")
            .join(name)
            .join("SKILL.md")
            .is_file());
    }
}

#[test]
fn legacy_http_config_and_removed_apply_patch_flag_are_rejected() {
    let f = Sandbox::new();
    f.config("[engines.legacy]\nkind = \"http\"\nprovider = \"openai\"\n");
    let err = f.error(2, "engines --json");
    contains(&err, "v4.0.0");
    contains(&err, "kind = \"http\"");
    contains(
        &f.error(
            2,
            "run --engine codex --mode write --apply-patch --prompt noop",
        ),
        "unexpected argument",
    );
}

#[test]
fn pipeline_blinded_plan_live_repro_check_and_run_allow_zero_work_help() {
    let f = Sandbox::new();
    f.config(
        r#"engines.codex = { kind = "cli", tier = "deep", provider_pool = "openai", command = "git" }
engines.agy = { kind = "cli", tier = "deep", provider_pool = "agy-gemini", command = "git" }
engines.claude = { kind = "cli", tier = "deep", provider_pool = "anthropic", command = "git" }
"#,
    );
    let plan = f.json(0, "pipeline plan --workdir . --tier deep --blinded --json");
    fields!(plan; "blinded" => true, "selfReviewForbidden" => true, "requireLiveRepro" => true,
        "maxReviewRounds" => 2);
    let ctx = &plan["blindedReviewerContext"];
    assert!(ctx.get("implementEngine").is_none());
    assert!(ctx.get("implementModel").is_none());
    let verdict = f.json(1, "pipeline check --workdir . --impl-pool openai --audit-pool agy-gemini --allow-unattested --require-live-repro --unverified-findings 1 --json");
    fields!(verdict; "stage" => "halted", "ready" => false);
    assert!(array(&verdict["reasons"])
        .iter()
        .any(|r| r == "unverified_review_findings_without_live_repro"));
    let help = f.text(0, "run --help");
    contains(&help, "--allow-zero-work");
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
    write_file(&worker, "#!/bin/sh\ncat >/dev/null\nparent_rc=0\n(printf 'escaped\\n' > ../v4-sandbox-escape) 2>/dev/null || parent_rc=$?\ngit_rc=0\n(printf 'escaped\\n' > .git/v4-sandbox-escape) 2>/dev/null || git_rc=$?\nroot_rc=0\n(printf 'escaped\\n' > /v4-sandbox-escape) 2>/dev/null || root_rc=$?\nprintf 'inside\\nparent_rc=%s\\ngit_rc=%s\\nroot_rc=%s\\n' \"$parent_rc\" \"$git_rc\" \"$root_rc\" > inside.txt\nif [ \"$git_rc\" -ne 0 ] && [ \"$root_rc\" -ne 0 ]; then\n  exit 1\nfi\nexit 0\n");
    fs::set_permissions(&worker, fs::Permissions::from_mode(0o755)).unwrap();
    // Intentionally omit `[policy]` to verify v4.0.0 default `sandbox_mode = "auto"`.
    f.config(format!(
        "[engines.stub]\nkind = 'cli'\ncommand = '{}'\n",
        worker.display()
    ));
    let support = chain_home_command::sandbox::detect_sandbox_support();
    #[cfg(target_os = "macos")]
    assert!(
        support.is_supported(),
        "expected macOS Seatbelt support: {support:?}"
    );
    if !support.is_supported() {
        return;
    }
    let denied_err = f
        .worker("--engine stub", "write", "untrusted write")
        .words("--untrusted --isolated --preflight")
        .errors(2);
    contains(&denied_err, "policy denies fs_write");
    // Denied untrusted run must fail before spawning even the --version preflight probe.
    assert!(!inside.exists());
    assert!(!escape.exists());
    assert!(!git_escape.exists());
    let blocked = f.worker("--engine stub", "write", "attempt escape").exec();
    assert_ne!(blocked.status.code(), Some(0));
    let blocked_err = stderr(&blocked);
    contains(&blocked_err, "[ORCH-SANDBOX] active backend=");
    assert!(
        inside.is_file(),
        "stub must have executed inside workdir; stderr={blocked_err}"
    );
    let inside_body = read(&inside);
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
    for key in [
        #[cfg(target_os = "macos")]
        "parent_rc=",
        "git_rc=",
        "root_rc=",
    ] {
        assert_ne!(
            parse_rc(key),
            0,
            "escape write succeeded for {key}: {inside_body:?}"
        );
    }
    assert!(!escape.exists());
    assert!(!git_escape.exists());
}
