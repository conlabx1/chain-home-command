use super::*;
use crate::{config::ProtectedPathConfig, test_support::TempDir};

fn test_cfg(specs: &[(&str, &str, &str, i32)]) -> ChainHomeConfig {
    let mut cfg = ChainHomeConfig::default();
    for &(name, pool, command, priority) in specs {
        let args = if command == "claude" {
            vec!["-p".into(), "--no-session-persistence".into()]
        } else {
            vec![]
        };
        cfg.engines.insert(
            name.into(),
            EngineConfig {
                kind: "cli".into(),
                tier: "deep".into(),
                provider_pool: pool.into(),
                command: command.into(),
                priority,
                args,
                ..Default::default()
            },
        );
    }
    cfg
}

fn base_args(workdir: &Path) -> AdviseArgs {
    AdviseArgs {
        workdir: workdir.to_path_buf(),
        question: "Keep bounded?".into(),
        checkpoint: AdviseCheckpoint::Decision,
        caller_pool: Some("openai".into()),
        diff_base: "HEAD".into(),
        error_log: None,
        tier: "deep".into(),
        exclude_pool: vec![],
        dry_run: true,
        json: true,
    }
}

fn init_repo(dir: &TempDir) {
    dir.git(&["init"]);
    dir.git(&["config", "user.email", "example@example.com"]);
    dir.git(&["config", "user.name", "Example"]);
}

#[test]
fn vendor_diversity_omitted_caller_and_agy3p() {
    let dir = TempDir::new();
    let cfg = test_cfg(&[
        ("codex", "openai", "codex", 0),
        ("agy", "agy-gemini", "agy", 1),
        ("claude", "anthropic", "claude", 2),
    ]);
    let p = build_plan(&base_args(&dir.0), &cfg).expect("openai");
    assert!(p.vendor_diverse && p.vendor_family != "openai");
    let mut a = base_args(&dir.0);
    a.caller_pool = None;
    let po = build_plan(&a, &cfg).expect("omitted");
    assert!(
        po.caller_family.is_none()
            && !po.vendor_diverse
            && format_human_plan(&po).contains("diversity_unchecked")
    );
    a.caller_pool = Some("agy-3p".into());
    let p3 = build_plan(&a, &cfg).expect("agy-3p");
    assert_eq!(p3.caller_family.as_deref(), Some("anthropic"));
    assert!(p3.vendor_diverse && p3.vendor_family != "anthropic");
    assert_eq!(
        resolve_caller_family(&Engines::new(&cfg.engines).expect("e"), Some("agy-3p")).as_deref(),
        Some("anthropic")
    );
}

#[test]
fn diff_exclusions_truncation_and_secret_scan() {
    let dir = TempDir::new();
    init_repo(&dir);
    fs::create_dir_all(dir.0.join("vault")).expect("mkdir");
    for (p, c) in [
        ("notes.txt", "초기\n"),
        (".env", "SAFE=1\n"),
        ("vault/data.txt", "clean\n"),
    ] {
        fs::write(dir.0.join(p), c).expect("w");
    }
    dir.git(&["add", "notes.txt", ".env", "vault/data.txt"]);
    dir.git(&["commit", "-m", "init"]);
    fs::write(
        dir.0.join("notes.txt"),
        "한글 멀티바이트 테스트 문장입니다\n".repeat(700),
    )
    .expect("big");
    fs::write(dir.0.join(".env"), "ENV_LEAK_MARKER=hidden\n").expect("env");
    fs::write(dir.0.join("vault/data.txt"), "VAULT_LEAK_MARKER=hidden\n").expect("vault");

    let mut cfg = test_cfg(&[
        ("codex", "openai", "codex", 0),
        ("claude", "anthropic", "claude", 1),
    ]);
    cfg.protected_paths.push(ProtectedPathConfig {
        path: "vault".into(),
        allow_exceptions: vec![],
    });
    let plan = build_plan(&base_args(&dir.0), &cfg).expect("plan");
    assert!(
        !plan.briefing.contains("ENV_LEAK_MARKER") && !plan.briefing.contains("VAULT_LEAK_MARKER")
    );
    assert!(plan.briefing.contains("[truncated]") && plan.briefing.contains("한글"));
    let (_, patch) = collect_git_diff(&dir.0, "HEAD", &cfg).expect("diff");
    assert!(patch.len() <= MAX_DIFF_BYTES && patch.ends_with("[truncated]"));

    let tok = format!(
        "{}{}",
        concat!("gh", "p_"),
        "ExampleSyntheticTokenValue0123456789"
    );
    let mut sa = base_args(&dir.0);
    sa.question = format!("Check {tok}");
    let err = build_plan(&sa, &cfg).expect_err("secret blocked");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("GitHub token") && !err.to_string().contains(&tok));
}

#[test]
fn error_log_confinement_rejects_traversal_receipt_key_symlink_and_protected() {
    let outer = TempDir::new();
    let work = outer.0.join("work");
    fs::create_dir_all(work.join("vault")).expect("mkdir");
    for (p, c) in [
        (outer.0.join("secret.log"), "out\n"),
        (work.join("receipt.key"), "k\n"),
        (work.join(".env"), "SECRET_KEY=example\n"),
        (work.join(".env.local"), "SECRET_KEY=example\n"),
        (work.join("vault/priv.log"), "v\n"),
    ] {
        fs::write(p, c).expect("w");
    }
    let log = work.join("error.log");
    fs::write(
        &log,
        format!("{}TAIL_SENTINEL_END\n", "이전 로그 줄\n".repeat(500)),
    )
    .expect("w");
    let mut cfg = test_cfg(&[
        ("codex", "openai", "codex", 0),
        ("claude", "anthropic", "claude", 1),
    ]);
    cfg.protected_paths.push(ProtectedPathConfig {
        path: "vault".into(),
        allow_exceptions: vec![],
    });
    let mut ok = base_args(&work);
    ok.error_log = Some(log.clone());
    assert!(build_plan(&ok, &cfg)
        .expect("valid")
        .briefing
        .contains("TAIL_SENTINEL_END"));

    let bads = [
        PathBuf::from("../secret.log"),
        PathBuf::from("receipt.key"),
        PathBuf::from(".env"),
        PathBuf::from(".env.local"),
        work.join(".env"),
        receipt::default_key_path(),
        PathBuf::from("vault/priv.log"),
        outer.0.join("secret.log"),
    ];
    #[cfg(unix)]
    let extra = {
        std::os::unix::fs::symlink(&log, work.join("sym.log")).expect("s1");
        std::os::unix::fs::symlink(&outer.0, work.join("ldir")).expect("s2");
        [work.join("sym.log"), PathBuf::from("ldir/secret.log")]
    };
    #[cfg(not(unix))]
    let extra: [PathBuf; 0] = [];
    for bad in bads.into_iter().chain(extra) {
        let mut a = base_args(&work);
        a.error_log = Some(bad);
        assert_eq!(
            build_plan(&a, &cfg).expect_err("reject").kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}

#[test]
fn wrappers_readonly_verdict_diff_base_and_repo_rules() {
    let dir = TempDir::new();
    let cfg = test_cfg(&[
        ("codex", "openai", "codex", 0),
        ("claude", "anthropic", "claude", 1),
    ]);
    for bad in [
        "--output=/Users/example/out",
        "-p",
        "HEAD --ext-diff",
        "HEAD=1",
        "",
    ] {
        let mut a = base_args(&dir.0);
        a.diff_base = bad.into();
        assert_eq!(
            build_plan(&a, &cfg).expect_err("bad").kind(),
            io::ErrorKind::InvalidInput
        );
    }
    let mk = |cmd: &str, argv: &[&str]| EngineConfig {
        kind: "cli".into(),
        command: cmd.into(),
        args: argv.iter().map(|s| (*s).to_owned()).collect(),
        ..Default::default()
    };
    for (cmd, argv) in [
        ("claude", &["-p"][..]),
        ("env", &["FOO=1", "claude", "-p"]),
        ("sh", &["-c", "claude -p"]),
        ("npx", &["@anthropic-ai/claude-code", "-p"]),
    ] {
        assert_eq!(
            ensure_claude_stateless("c", &mk(cmd, argv))
                .expect_err("st")
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }
    assert!(ensure_claude_stateless(
        "ok",
        &mk("env", &["claude", "-p", "--no-session-persistence"])
    )
    .is_ok());
    assert!(ensure_claude_stateless("agy", &mk("agy", &["--model", "claude-opus-4"])).is_ok());

    init_repo(&dir);
    fs::write(dir.0.join("a.txt"), "one\n").expect("w");
    dir.git(&["add", "a.txt"]);
    dir.git(&["commit", "-m", "init"]);
    let before = capture_readonly_snapshot(&dir.0, Some(&dir.0)).expect("tree");
    assert_eq!(
        verify_readonly_snapshot(&before).expect("ok"),
        "NO_CHANGES_DETECTED"
    );
    fs::write(dir.0.join("a.txt"), "two\n").expect("mut");
    assert_eq!(
        verify_readonly_snapshot(&before).expect("mut"),
        "UNEXPECTED_CHANGES_IN_READONLY"
    );

    let secret = dir.0.join("acme-secret-repo");
    fs::create_dir_all(&secret).expect("mkdir");
    let mut rcfg = test_cfg(&[
        ("codex", "openai", "codex", 0),
        ("claude", "anthropic", "claude", 1),
        ("agy", "agy-gemini", "agy", 2),
    ]);
    if let Some(c) = rcfg.engines.get_mut("claude") {
        c.model = Some("claude-opus-4".into());
    }
    if let Some(a) = rcfg.engines.get_mut("agy") {
        a.model = Some("gemini-4-neon-high".into());
    }
    rcfg.policy
        .repo_model_rules
        .push(crate::policy::RepoModelRule {
            repo_pattern: "*secret*".into(),
            deny_models: vec!["claude-*".into()],
            ..Default::default()
        });
    assert_eq!(
        build_plan(&base_args(&secret), &rcfg).expect("fb").engine,
        "agy"
    );
    rcfg.engines.remove("agy");
    assert_eq!(
        build_plan(&base_args(&secret), &rcfg)
            .expect_err("denied")
            .kind(),
        io::ErrorKind::NotFound
    );
}

#[test]
fn nongit_readonly_snapshot_detects_mutations_and_enforces_bounds() {
    let dir = TempDir::new();
    let sub = dir.0.join("sub");
    fs::create_dir_all(&sub).expect("mkdir");
    let f1 = sub.join("note.txt");
    fs::write(&f1, "alpha\n").expect("w1");

    let snap = capture_readonly_snapshot(&dir.0, None).expect("snap");
    assert_eq!(
        verify_readonly_snapshot(&snap).expect("unchanged"),
        "NO_CHANGES_DETECTED"
    );

    // Content modification
    fs::write(&f1, "beta!\n").expect("mod");
    assert_eq!(
        verify_readonly_snapshot(&snap).expect("modified"),
        "UNEXPECTED_CHANGES_IN_READONLY"
    );

    // Re-snapshot then test file addition
    let snap2 = capture_readonly_snapshot(&dir.0, None).expect("snap2");
    let f2 = dir.0.join("added.txt");
    fs::write(&f2, "new\n").expect("add");
    assert_eq!(
        verify_readonly_snapshot(&snap2).expect("added"),
        "UNEXPECTED_CHANGES_IN_READONLY"
    );

    // Re-snapshot then test file deletion
    let snap3 = capture_readonly_snapshot(&dir.0, None).expect("snap3");
    fs::remove_file(&f2).expect("del");
    assert_eq!(
        verify_readonly_snapshot(&snap3).expect("deleted"),
        "UNEXPECTED_CHANGES_IN_READONLY"
    );

    // Bounded file count & byte size fail closed
    assert!(snapshot_non_git_dir(&dir.0, 1, 1024).is_err());
    assert!(snapshot_non_git_dir(&dir.0, 100, 2).is_err());
}
