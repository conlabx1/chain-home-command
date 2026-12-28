use super::*;

#[test]
fn review_regressions_utf8_xargs_node_python_commit_gutting_and_parent_boundary() -> io::Result<()>
{
    let ws = TempDir::new();
    let cfg = active_cfg();
    let signals = |cmd: &str| {
        let shell = inspect_shell_command(cmd, &ws.0, &cfg);
        inspect_tool_call("Bash", &json!({}), &shell, &ws.0, &ws.0, &cfg)
    };

    // 1. Non-ASCII -c key must not panic and must still parse following alias.! shell command.
    let utf8_alias =
        inspect_shell_command("git -c '가a나=1' -c alias.x='!rm -rf src' x", &ws.0, &cfg);
    assert!(utf8_alias.deletion_signals.iter().any(|s| {
        s.category == DeletionCategory::FsDelete
            && s.targets
                .contains(&crate::paths::resolve_path("src", Some(&ws.0)))
    }));

    // 2. GNU xargs --replace takes =arg only; separate token must not swallow rm.
    assert!(signals("echo a | xargs --replace rm foo").iter().any(|s| {
        s.category == DeletionCategory::FsDelete
            && s.tool == "rm"
            && s.targets
                .contains(&crate::paths::resolve_path("foo", Some(&ws.0)))
    }));

    // 3. node attached -pCODE and combined -pe CODE.
    for cmd in [
        r#"node -p"require(\"fs\").rmSync(\"a\")""#,
        r#"node -pe "require(\"fs\").rmSync(\"a\")""#,
    ] {
        assert!(signals(cmd)
            .iter()
            .any(|s| s.category == DeletionCategory::ScriptDelete));
    }

    // 4. Python subprocess git only flags destructive subcommands.
    assert!(
        signals(r#"python3 -c 'import subprocess; subprocess.run(["git", "status"])'"#).is_empty()
    );
    assert!(signals(
        r#"python3 -c 'import subprocess; subprocess.run(["git", "reset", "--hard"])'"#
    )
    .iter()
    .any(|s| s.category == DeletionCategory::ScriptDelete));

    // 5a. Committed truncation (emptied + threshold shrink) detected once as truncated_tracked.
    let repo = TempDir::new();
    repo.git(&["init", "-q"]);
    repo.git(&["config", "user.email", "test@example.com"]);
    repo.git(&["config", "user.name", "Test"]);
    fs::write(repo.0.join("emptied.txt"), "x".repeat(200))?;
    fs::write(repo.0.join("shrunk.txt"), "y".repeat(2_000))?;
    repo.git(&["add", "emptied.txt", "shrunk.txt"]);
    repo.git(&["commit", "-q", "-m", "init"]);
    let baseline = capture_baseline(&repo.0, &cfg);
    fs::write(repo.0.join("emptied.txt"), "")?;
    fs::write(repo.0.join("shrunk.txt"), "y".repeat(100))?;
    repo.git(&["add", "emptied.txt", "shrunk.txt"]);
    repo.git(&["commit", "-q", "-m", "gut files"]);
    // Also touch unstaged so numstat includes shrunk.txt; must still emit only once.
    fs::write(repo.0.join("shrunk.txt"), "y".repeat(90))?;
    let obs = detect_silent_changes(&baseline, &cfg);
    let emptied: Vec<_> = obs
        .iter()
        .filter(|o| o.target == "emptied.txt" && o.kind == "truncated_tracked")
        .collect();
    assert_eq!(emptied.len(), 1);
    assert_eq!(emptied[0].detail, "file emptied to 0 bytes in commit");
    let shrunk: Vec<_> = obs
        .iter()
        .filter(|o| o.target == "shrunk.txt" && o.kind == "truncated_tracked")
        .collect();
    assert_eq!(shrunk.len(), 1);
    assert_eq!(shrunk[0].detail, "shrunk from 2000 to 90 bytes in commit");

    // 5b. parent_dir_mentioned enforces token boundaries (app != application).
    let bulk: Vec<ObservedDeletion> = (0..12)
        .map(|i| ObservedDeletion {
            target: format!("app/file_{i}.txt"),
            kind: "deleted_file".into(),
            detail: "vanished".into(),
        })
        .collect();
    assert_eq!(
        check_unreported_deletions(&bulk, "deleted 12 files in application").len(),
        12
    );
    assert!(check_unreported_deletions(&bulk, "deleted 12 files under app").is_empty());
    assert!(
        check_unreported_deletions(&bulk, "deleted 12 files including app/file.txt").is_empty()
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn temp_and_cache_rules_reject_workspace_symlinks_into_temp_or_cache() -> io::Result<()> {
    use std::os::unix::fs::symlink;
    let ws = TempDir::new();
    let cfg = active_cfg();
    let tmp_dir = TempDir::new();
    let tmp_target = tmp_dir.0.join("shrunk.csv");
    fs::write(&tmp_target, "id,val\n1,a\n")?;

    let ws_tmp_link = ws.0.join("data.csv");
    symlink(&tmp_target, &ws_tmp_link)?;
    assert!(!is_allowed_temp_or_cache(&ws_tmp_link, &ws.0, &cfg));

    let cache_dir = ws.0.join(".pytest_cache");
    fs::create_dir_all(&cache_dir)?;
    let cache_target = cache_dir.join("shrunk.csv");
    fs::write(&cache_target, "id,val\n1,a\n")?;
    let ws_cache_link = ws.0.join("cached.csv");
    symlink(&cache_target, &ws_cache_link)?;
    assert!(!is_allowed_temp_or_cache(&ws_cache_link, &ws.0, &cfg));

    // ParentDir traversal through an allowed cache segment must not bypass lexical check.
    assert!(!is_allowed_temp_or_cache(
        Path::new(".pytest_cache/../data.csv"),
        &ws.0,
        &cfg
    ));
    assert!(!is_allowed_temp_or_cache(
        Path::new(".pytest_cache/../cached.csv"),
        &ws.0,
        &cfg
    ));

    // Sibling path outside workspace inside a temp root remains recognized as temp.
    let sibling =
        ws.0.parent()
            .expect("temp parent")
            .join("sibling-scratch.txt");
    fs::write(&sibling, "scratch\n")?;
    let sibling_res = is_allowed_temp_or_cache(Path::new("../sibling-scratch.txt"), &ws.0, &cfg);
    let _ = fs::remove_file(&sibling);
    assert!(sibling_res);

    // Case-mismatched workspace prefix must still be recognized as inside workspace.
    #[cfg(any(windows, target_os = "macos"))]
    {
        let upper = PathBuf::from(ws_tmp_link.to_string_lossy().to_uppercase());
        assert!(!is_allowed_temp_or_cache(&upper, &ws.0, &cfg));
    }
    Ok(())
}

#[test]
fn ansi_c_and_locale_quoted_rm_commands_are_detected() {
    let ws = TempDir::new();
    let cfg = active_cfg();
    let expected = crate::paths::resolve_path("src", Some(&ws.0));
    for cmd in [
        "$'rm' -rf src",
        r"$'\x72\x6d' -rf src",
        r"$'\162\155' -rf src",
        r#"$"rm" -rf src"#,
    ] {
        let shell = inspect_shell_command(cmd, &ws.0, &cfg);
        assert!(
            shell
                .deletion_signals
                .iter()
                .any(|s| s.category == DeletionCategory::FsDelete && s.targets.contains(&expected)),
            "expected FsDelete for {cmd}, got {:?}",
            shell.deletion_signals
        );
    }
    let utf8_shell =
        inspect_shell_command(r"$'\x72\x6d' -rf $'\xeb\xac\xb8\xec\x84\x9c'", &ws.0, &cfg);
    assert!(utf8_shell.deletion_signals.iter().any(|s| {
        s.category == DeletionCategory::FsDelete
            && s.targets
                .contains(&crate::paths::resolve_path("문서", Some(&ws.0)))
    }));
    // Malformed ANSI-C inputs must never panic or loop.
    for edge in ["$'rm", r"$'abc\", r"$'\x", r"$'\uD800", r"$'\U00110000"] {
        let _ = inspect_shell_command(edge, &ws.0, &cfg);
    }
}
