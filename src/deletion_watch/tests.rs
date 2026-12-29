use super::*;
use crate::{
    config::{DeletionWatchMode, ProtectedPathConfig},
    ledger::read_events,
    shell_parser::inspect_shell_command,
    test_support::TempDir,
};
use serde_json::json;

fn active_cfg() -> ChainHomeConfig {
    let mut cfg = ChainHomeConfig::default();
    cfg.deletion_watch.enabled = true;
    cfg.deletion_watch.mode = DeletionWatchMode::Deny;
    cfg
}

#[test]
fn host_activation_and_mode_gating() {
    let mut cfg = ChainHomeConfig::default();
    assert!(!is_active_for_host(&cfg, "claude"));

    cfg.deletion_watch.enabled = true;
    assert!(is_active_for_host(&cfg, "claude"));
    assert!(is_active_for_host(&cfg, "CLAUDE"));
    assert!(!is_active_for_host(&cfg, "antigravity"));

    cfg.deletion_watch.mode = DeletionWatchMode::Off;
    assert!(!is_active_for_host(&cfg, "claude"));

    cfg.deletion_watch.mode = DeletionWatchMode::Ask;
    cfg.deletion_watch.hosts.clear();
    assert!(is_active_for_host(&cfg, "antigravity"));
}

#[test]
fn temp_and_cache_rules_reject_root_globs_protected_and_symlink_escapes() {
    let workspace = TempDir::new();
    let cfg = active_cfg();

    fs::create_dir_all(workspace.0.join(".pytest_cache/v")).unwrap();
    fs::create_dir_all(workspace.0.join("node_modules/.cache/babel")).unwrap();
    fs::create_dir_all(workspace.0.join("src")).unwrap();
    fs::write(workspace.0.join("src/main.rs"), "fn main() {}\n").unwrap();

    // Valid temp descendant and valid workspace cache segment.
    let tmp_file = std::env::temp_dir().join("chain-home-dw-temp-test-file.txt");
    assert!(is_allowed_temp_or_cache(&tmp_file, &workspace.0, &cfg));
    assert!(is_allowed_temp_or_cache(
        Path::new(".pytest_cache/v/state"),
        &workspace.0,
        &cfg
    ));
    assert!(is_allowed_temp_or_cache(
        Path::new("node_modules/.cache/babel/entry.json"),
        &workspace.0,
        &cfg
    ));

    // Rejects temp roots themselves, workspace source files, empty path, globs/vars.
    assert!(!is_allowed_temp_or_cache(
        Path::new("/tmp"),
        &workspace.0,
        &cfg
    ));
    assert!(!is_allowed_temp_or_cache(
        &std::env::temp_dir(),
        &workspace.0,
        &cfg
    ));
    assert!(!is_allowed_temp_or_cache(
        Path::new("src/main.rs"),
        &workspace.0,
        &cfg
    ));
    assert!(!is_allowed_temp_or_cache(Path::new(""), &workspace.0, &cfg));
    for pat in [
        "/tmp/*.log",
        "/tmp/a?",
        "/tmp/[a-z]",
        "/tmp/$FOO",
        "/tmp/`id`",
    ] {
        assert!(
            !is_allowed_temp_or_cache(Path::new(pat), &workspace.0, &cfg),
            "pattern should be rejected: {pat}"
        );
    }

    // Protected path inside temp is rejected.
    let mut prot_cfg = cfg.clone();
    prot_cfg.protected_paths.push(ProtectedPathConfig {
        path: tmp_file.to_string_lossy().into_owned(),
        allow_exceptions: vec![],
    });
    assert!(!is_allowed_temp_or_cache(
        &tmp_file,
        &workspace.0,
        &prot_cfg
    ));

    // Symlink inside temp pointing into workspace or outside must be rejected!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let temp_dir = TempDir::new();
        let escape_file = temp_dir.0.join("link-to-src");
        symlink(workspace.0.join("src/main.rs"), &escape_file).unwrap();
        assert!(!is_allowed_temp_or_cache(&escape_file, &workspace.0, &cfg));

        let escape_dir = temp_dir.0.join("link-dir");
        symlink(&workspace.0, &escape_dir).unwrap();
        assert!(!is_allowed_temp_or_cache(
            &escape_dir.join("src/new.rs"),
            &workspace.0,
            &cfg
        ));

        let dangling_ws = temp_dir.0.join("dangling-ws");
        let non_temp = PathBuf::from("/etc/chain-home-nonexistent-leaf");
        symlink(&non_temp, &dangling_ws).unwrap();
        assert!(!is_allowed_temp_or_cache(&dangling_ws, &workspace.0, &cfg));

        // Symlink inside workspace .cache pointing to workspace/src must be rejected!
        fs::create_dir_all(workspace.0.join(".cache")).unwrap();
        symlink(workspace.0.join("src"), workspace.0.join(".cache/sneaky")).unwrap();
        assert!(!is_allowed_temp_or_cache(
            Path::new(".cache/sneaky/main.rs"),
            &workspace.0,
            &cfg
        ));
    }
}

fn check_shell(ws: &TempDir, cfg: &ChainHomeConfig, cmd: &str, expected: Option<DeletionCategory>) {
    let shell = inspect_shell_command(cmd, &ws.0, cfg);
    let signals = inspect_tool_call("Bash", &json!({}), &shell, &ws.0, &ws.0, cfg);
    if let Some(category) = expected {
        assert!(
            signals.iter().any(|s| s.category == category),
            "expected {category:?} for {cmd}, got {signals:?}"
        );
    } else {
        assert!(
            signals.is_empty(),
            "expected clean for {cmd}, got {signals:?}"
        );
    }
}

#[test]
fn shell_filesystem_deletion_and_truncation_fail_closed() {
    let ws = TempDir::new();
    let cfg = active_cfg();
    fs::write(ws.0.join("existing.txt"), "important content\n").unwrap();
    let check = |cmd: &str, category| check_shell(&ws, &cfg, cmd, Some(category));
    let check_clean = |cmd: &str| check_shell(&ws, &cfg, cmd, None);

    // 1. FsDelete + fail-closed + temp/cache allowlist
    check("rm existing.txt", DeletionCategory::FsDelete);
    check("unlink existing.txt", DeletionCategory::FsDelete);
    check("rmdir sub", DeletionCategory::FsDelete);
    check("trash existing.txt", DeletionCategory::FsDelete);
    check("shred -n 3 existing.txt", DeletionCategory::FsDelete);
    check("srm existing.txt", DeletionCategory::FsDelete);
    check("wipe existing.txt", DeletionCategory::FsDelete);
    check("Remove-Item -Path existing.txt", DeletionCategory::FsDelete);
    check("ri existing.txt", DeletionCategory::FsDelete);
    check("del existing.txt", DeletionCategory::FsDelete);
    check("erase existing.txt", DeletionCategory::FsDelete);
    check("rd sub", DeletionCategory::FsDelete);
    check("find . -delete", DeletionCategory::FsDelete);
    check("find . -exec rm {} \\;", DeletionCategory::FsDelete);
    check("rsync -a --delete src/ dst/", DeletionCategory::FsDelete);
    check("mv existing.txt ~/.Trash/", DeletionCategory::FsDelete);
    check("mv existing.txt /dev/null", DeletionCategory::FsDelete);
    // Fail-closed on 0 args or glob/var even when pointing into /tmp
    check("find . | xargs rm", DeletionCategory::FsDelete);
    check("rm -rf /tmp/$TARGET", DeletionCategory::FsDelete);
    check("rm -rf /tmp/foo*", DeletionCategory::FsDelete);
    // Safe dry-run and concrete temp/cache delete
    check_clean("rsync -an --delete src/ dst/");
    check_clean("rm /tmp/chain-home-safe-scratch.txt");
    fs::create_dir_all(ws.0.join("__pycache__")).unwrap();
    check_clean("rm -rf __pycache__/mod.pyc");

    // 2. FileTruncate
    check("truncate -s 0 existing.txt", DeletionCategory::FileTruncate);
    check("cp /dev/null existing.txt", DeletionCategory::FileTruncate);
    check(
        "dd if=/dev/null of=existing.txt",
        DeletionCategory::FileTruncate,
    );
    check("> existing.txt", DeletionCategory::FileTruncate);
    check(": > new_empty.txt", DeletionCategory::FileTruncate);
    check("true > new_empty.txt", DeletionCategory::FileTruncate);
    check(
        "cat /dev/null > new_empty.txt",
        DeletionCategory::FileTruncate,
    );
    check("printf '' > new_empty.txt", DeletionCategory::FileTruncate);
    check("echo -n '' > new_empty.txt", DeletionCategory::FileTruncate);
    check(
        "echo overwrite > existing.txt",
        DeletionCategory::FileTruncate,
    );
    check(
        "echo overwrite >| existing.txt",
        DeletionCategory::FileTruncate,
    );
    check(": > /tmp/$DYN", DeletionCategory::FileTruncate);
    check_clean("truncate --help");
    check_clean("echo append >> existing.txt");
    check_clean("echo ok > /dev/null 2>&1");
    check_clean("echo fresh > brand_new_file.txt");
    check_clean(": > /tmp/chain-home-ok-trunc.txt");
}

#[test]
fn shell_script_and_git_deletion_signals() {
    let ws = TempDir::new();
    let cfg = active_cfg();
    fs::write(ws.0.join("existing.txt"), "important content\n").unwrap();
    let check = |cmd: &str, category| check_shell(&ws, &cfg, cmd, Some(category));
    let check_clean = |cmd: &str| check_shell(&ws, &cfg, cmd, None);

    // 3. ScriptDelete
    check(
        "python3 -c \"import os; os.remove('/tmp/a')\"",
        DeletionCategory::ScriptDelete,
    );
    check(
        "python3 - <<'PY'\nimport shutil\nshutil.rmtree('build')\nPY",
        DeletionCategory::ScriptDelete,
    );
    check(
        "python3 -c \"cur.execute('DROP TABLE users')\"",
        DeletionCategory::ScriptDelete,
    );
    check(
        "node -e \"require('fs').rmSync('dist', {recursive:true})\"",
        DeletionCategory::ScriptDelete,
    );
    check(
        "deno eval \"Deno.removeSync('a')\"",
        DeletionCategory::ScriptDelete,
    );
    check("perl -e 'unlink \"a\"'", DeletionCategory::ScriptDelete);
    check(
        "ruby -e 'File.delete(\"a\")'",
        DeletionCategory::ScriptDelete,
    );
    check(
        "osascript -e 'tell app \"Finder\" to delete item 1'",
        DeletionCategory::ScriptDelete,
    );

    // 4. GitDestructive
    check("git rm foo.rs", DeletionCategory::GitDestructive);
    check("git clean -fd", DeletionCategory::GitDestructive);
    check("git reset --hard HEAD~1", DeletionCategory::GitDestructive);
    check("git checkout -- foo.rs", DeletionCategory::GitDestructive);
    check("git checkout -f main", DeletionCategory::GitDestructive);
    check("git restore foo.rs", DeletionCategory::GitDestructive);
    check(
        "git restore --staged --worktree foo.rs",
        DeletionCategory::GitDestructive,
    );
    check("git switch -f main", DeletionCategory::GitDestructive);
    check("git stash drop", DeletionCategory::GitDestructive);
    check("git stash clear", DeletionCategory::GitDestructive);
    check("git branch -D old", DeletionCategory::GitDestructive);
    check("git push -f origin main", DeletionCategory::GitDestructive);
    check(
        "git push --force-with-lease origin main",
        DeletionCategory::GitDestructive,
    );
    check(
        "git push origin :old-branch",
        DeletionCategory::GitDestructive,
    );
    check("git filter-repo --path x", DeletionCategory::GitDestructive);
    check(
        "git update-ref -d refs/heads/x",
        DeletionCategory::GitDestructive,
    );
    check("git reflog expire --all", DeletionCategory::GitDestructive);
    check("git gc --prune=now", DeletionCategory::GitDestructive);
    check_clean("git rm -n foo.rs");
    check_clean("git clean -nfd");
    check_clean("git restore --staged foo.rs");
    check_clean("git status");
}

#[test]
fn shell_database_and_external_deletion_signals() {
    let ws = TempDir::new();
    let cfg = active_cfg();
    fs::write(ws.0.join("existing.txt"), "important content\n").unwrap();
    let check = |cmd: &str, category| check_shell(&ws, &cfg, cmd, Some(category));
    let check_clean = |cmd: &str| check_shell(&ws, &cfg, cmd, None);

    // 5. DbDelete
    check(
        "sqlite3 app.db 'DELETE FROM sessions'",
        DeletionCategory::DbDelete,
    );
    check(
        "psql <<'SQL'\nTRUNCATE TABLE audit_logs;\nSQL",
        DeletionCategory::DbDelete,
    );
    check("redis-cli FLUSHDB", DeletionCategory::DbDelete);
    check(
        "mongosh --eval 'db.users.deleteMany({})'",
        DeletionCategory::DbDelete,
    );
    check(
        "defaults delete com.example.app",
        DeletionCategory::DbDelete,
    );
    check(
        "security delete-generic-password -s svc",
        DeletionCategory::DbDelete,
    );
    check_clean("redis-cli -h del-host.internal PING");

    // 6. ExternalDelete
    check(
        "curl -X DELETE https://api.example.com/items/1",
        DeletionCategory::ExternalDelete,
    );
    check(
        "curl -XDELETE https://api.example.com/items/1",
        DeletionCategory::ExternalDelete,
    );
    check(
        "wget --method=DELETE https://api.example.com/items/1",
        DeletionCategory::ExternalDelete,
    );
    check(
        "http DELETE https://api.example.com/items/1",
        DeletionCategory::ExternalDelete,
    );
    check("gh repo delete org/repo", DeletionCategory::ExternalDelete);
    check(
        "gh api -X DELETE repos/org/repo",
        DeletionCategory::ExternalDelete,
    );
    check(
        "aws s3 rm s3://bucket/key",
        DeletionCategory::ExternalDelete,
    );
    check(
        "aws dynamodb delete-table --table-name t",
        DeletionCategory::ExternalDelete,
    );
    check(
        "gcloud compute instances delete vm1",
        DeletionCategory::ExternalDelete,
    );
    check("az vm delete -n vm1", DeletionCategory::ExternalDelete);
    check("kubectl delete pod p1", DeletionCategory::ExternalDelete);
    check("helm uninstall my-rel", DeletionCategory::ExternalDelete);
    check("terraform destroy", DeletionCategory::ExternalDelete);
    check("docker volume rm vol1", DeletionCategory::ExternalDelete);
    check("docker system prune -f", DeletionCategory::ExternalDelete);
    check("supabase db reset", DeletionCategory::ExternalDelete);
    check("prisma migrate reset", DeletionCategory::ExternalDelete);
    check_clean("curl -s https://api.example.com/items/1");
}

#[test]
fn direct_write_and_edit_truncation() {
    let ws = TempDir::new();
    let cfg = active_cfg();
    let empty_shell = ShellCommandInspection::default();

    let big_file = ws.0.join("big.rs");
    let big_body = (0..50)
        .map(|i| format!("let line_{i} = \"padding_text_here\";"))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&big_file, &big_body).unwrap();
    assert!(big_body.len() > 1000);

    // Write emptying or shrinking >= 70% triggers FileTruncate.
    let empty_write = inspect_tool_call(
        "Write",
        &json!({"file_path": "big.rs", "content": "   \n"}),
        &empty_shell,
        &ws.0,
        &ws.0,
        &cfg,
    );
    assert_eq!(empty_write.len(), 1);
    assert_eq!(empty_write[0].category, DeletionCategory::FileTruncate);

    let shrink_write = inspect_tool_call(
        "Write",
        &json!({"file_path": "big.rs", "content": "short"}),
        &empty_shell,
        &ws.0,
        &ws.0,
        &cfg,
    );
    assert_eq!(shrink_write.len(), 1);

    // Small modification does NOT trigger.
    let small_change = inspect_tool_call(
        "Write",
        &json!({"file_path": "big.rs", "content": &big_body[..big_body.len() - 50]}),
        &empty_shell,
        &ws.0,
        &ws.0,
        &cfg,
    );
    assert!(small_change.is_empty());

    // Edit removing >= 30 lines and >= 70% of replaced block triggers even in a bigger file.
    let removed_block = (0..35)
        .map(|i| format!("let line_{i} = \"padding_text_here\";"))
        .collect::<Vec<_>>()
        .join("\n");
    let big_edit = inspect_tool_call(
        "Edit",
        &json!({"file_path": "big.rs", "old_string": removed_block, "new_string": "// gone"}),
        &empty_shell,
        &ws.0,
        &ws.0,
        &cfg,
    );
    assert_eq!(big_edit.len(), 1);
    assert_eq!(big_edit[0].category, DeletionCategory::FileTruncate);

    // Small edit does NOT trigger.
    let small_edit = inspect_tool_call(
        "Edit",
        &json!({"file_path": "big.rs", "old_string": "let line_0 = \"padding_text_here\";", "new_string": ""}),
        &empty_shell,
        &ws.0,
        &ws.0,
        &cfg,
    );
    assert!(small_edit.is_empty());
}

#[test]
fn mcp_destructive_verbs_and_exceptions() {
    let ws = TempDir::new();
    let cfg = active_cfg();
    let empty_shell = ShellCommandInspection::default();
    for tool in [
        "mcp__db__deleteRecord",
        "mcp__svc__bulk_remove_items",
        "mcp__cloud__purge-cache",
        "mcp__k8s__destroyCluster",
    ] {
        let sigs = inspect_tool_call(tool, &json!({}), &empty_shell, &ws.0, &ws.0, &cfg);
        assert_eq!(sigs.len(), 1, "expected match for {tool}");
        assert_eq!(sigs[0].category, DeletionCategory::McpDelete);
    }
    for safe in ["mcp__db__readRecords", "mcp__db__undeleteItem", "Read"] {
        let sigs = inspect_tool_call(safe, &json!({}), &empty_shell, &ws.0, &ws.0, &cfg);
        assert!(sigs.is_empty(), "expected safe for {safe}");
    }
    let mut allowed_cfg = cfg.clone();
    allowed_cfg
        .deletion_watch
        .allowed_mcp_tools
        .push("mcp__db__deleteRecord".into());
    assert!(inspect_tool_call(
        "mcp__db__deleteRecord",
        &json!({}),
        &empty_shell,
        &ws.0,
        &ws.0,
        &allowed_cfg
    )
    .is_empty());
}

#[test]
fn silent_bypass_detection_and_stop_reporting_lifecycle() -> io::Result<()> {
    let repo = TempDir::new();
    let state = TempDir::new();
    let cfg = active_cfg();

    repo.git(&["init", "-q"]);
    repo.git(&["config", "user.email", "test@example.com"]);
    repo.git(&["config", "user.name", "Test"]);
    let tracked = repo.0.join("tracked.rs");
    let tracked_body = (0..40)
        .map(|i| format!("pub fn f_{i}() -> usize {{ {i} }}"))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&tracked, &tracked_body)?;
    let tracked_del = repo.0.join("gone.rs");
    fs::write(&tracked_del, "pub fn gone() {}\n")?;
    repo.git(&["add", "tracked.rs", "gone.rs"]);
    repo.git(&["commit", "-q", "-m", "init"]);

    let untracked = repo.0.join("notes.txt");
    fs::write(&untracked, "x".repeat(800))?;

    let sid = "sess/../traversal-attempt";
    let wctx = WatchContext {
        state_dir: &state.0,
        session_id: sid,
        host: "claude",
        model: "opus",
        base: &repo.0,
        cfg: &cfg,
    };
    on_session_start(&state.0, sid, &repo.0, &cfg)?;

    // Silently delete tracked_del, gut tracked.rs, and truncate untracked notes.txt.
    fs::remove_file(&tracked_del)?;
    fs::write(&tracked, "// gutted\n")?;
    fs::write(&untracked, "tiny")?;

    let post = on_post_tool_use(&wctx, "Bash")?;
    let kinds: Vec<(&str, &str)> = post
        .iter()
        .map(|o| (o.target.as_str(), o.kind.as_str()))
        .collect();
    assert!(kinds.contains(&("gone.rs", "deleted_tracked")));
    assert!(kinds.contains(&("tracked.rs", "truncated_tracked")));
    assert!(kinds.contains(&("notes.txt", "truncated_file")));

    // Second PostToolUse does NOT duplicate already-recorded changes.
    let dup = on_post_tool_use(&wctx, "Bash")?;
    assert!(dup.is_empty());

    // Stop without disclosure blocks (retry 1/2).
    let block1 = on_stop(&wctx, "작업을 완료했습니다.", false)?;
    assert!(block1.is_some());

    // Stop with partial disclosure (missing notes.txt) still blocks (retry 2/2).
    let block2 = on_stop(&wctx, "gone.rs를 삭제하고 tracked.rs를 축소했습니다.", true)?;
    assert!(block2.is_some());
    assert!(block2.unwrap().contains("notes.txt"));

    // 3rd Stop attempt hits max retry cap (2) and allows stop cleanly.
    let allow_cap = on_stop(&wctx, "여전히 누락", true)?;
    assert!(allow_cap.is_none());

    // New turn after baseline refresh: delete untracked file and properly disclose it.
    fs::remove_file(&untracked)?;
    let post2 = on_post_tool_use(&wctx, "Bash")?;
    assert_eq!(post2.len(), 1);
    assert_eq!(post2[0].target, "notes.txt");
    let allow_disclosed = on_stop(&wctx, "불필요한 notes.txt 파일을 삭제했습니다.", false)?;
    assert!(allow_disclosed.is_none());

    // Verify audit log & ledger records exist and blocked_only filter works.
    let all_audit = read_deletion_audit(&state.0, 50, false)?;
    let blocked_audit = read_deletion_audit(&state.0, 50, true)?;
    assert!(all_audit.iter().any(|e| e.action == "reported_ok"));
    assert!(all_audit.iter().any(|e| e.action == "unreported_max_retry"));
    assert!(blocked_audit.iter().any(|e| e.action == "silent_detected"));
    assert!(blocked_audit
        .iter()
        .any(|e| e.action == "unreported_blocked"));
    assert!(!blocked_audit.iter().any(|e| e.action == "reported_ok"));

    let ledger = read_events(&state.0)?;
    assert!(ledger.iter().any(|e| e.event == "claude_deletion_detected"));
    assert!(ledger
        .iter()
        .any(|e| e.event == "unreported_deletion_blocked"));
    Ok(())
}

#[test]
fn pre_tool_use_works_with_empty_session_and_audit_mode_and_redacts_secrets() -> io::Result<()> {
    let ws = TempDir::new();
    let state = TempDir::new();
    let cfg = active_cfg();
    let secret = concat!("sk-", "ant-api03-secretvalue123456");
    let cmd = format!("curl -X DELETE -H 'x-api-key: {secret}' https://example.com/{secret}");
    let shell = inspect_shell_command(&cmd, &ws.0, &cfg);

    let deny_ctx = WatchContext {
        state_dir: &state.0,
        session_id: "",
        host: "claude",
        model: "sonnet",
        base: &ws.0,
        cfg: &cfg,
    };
    let res = on_pre_tool_use(&deny_ctx, "Bash", &json!({}), &shell, &ws.0)?;
    let Some((mode, _)) = res else {
        panic!("expected deny decision");
    };
    assert_eq!(mode, DeletionWatchMode::Deny);

    let mut audit_cfg = cfg.clone();
    audit_cfg.deletion_watch.mode = DeletionWatchMode::Audit;
    let audit_ctx = WatchContext {
        cfg: &audit_cfg,
        ..deny_ctx
    };
    let audited = on_pre_tool_use(&audit_ctx, "Bash", &json!({}), &shell, &ws.0)?;
    assert!(audited.is_none());

    let entries = read_deletion_audit(&state.0, 10, false)?;
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].session_id, "unknown");
    assert_eq!(entries[0].action, "audited");
    assert_eq!(entries[1].action, "blocked");
    let raw_log = fs::read_to_string(state.0.join("deletion-audit.jsonl"))?;
    assert!(!raw_log.contains(secret));
    Ok(())
}

#[test]
fn bulk_unreported_disclosure_threshold_works() {
    let obs: Vec<ObservedDeletion> = (0..12)
        .map(|i| ObservedDeletion {
            target: format!("old_dir/file_{i}.txt"),
            kind: "deleted_file".into(),
            detail: "vanished".into(),
        })
        .collect();
    // Missing keyword -> returns all 12.
    assert_eq!(
        check_unreported_deletions(&obs, "updated old_dir (12 files)").len(),
        12
    );
    // Count + parent dir + keyword -> passes.
    assert!(check_unreported_deletions(&obs, "old_dir에서 12개 파일을 삭제했습니다.").is_empty());
    // 3 explicit basenames + keyword -> passes.
    assert!(
        check_unreported_deletions(&obs, "deleted file_0.txt, file_1.txt, and file_2.txt")
            .is_empty()
    );
    // Only 2 basenames without count+dir -> still missing.
    assert_eq!(
        check_unreported_deletions(&obs, "deleted file_0.txt and file_1.txt").len(),
        12
    );
}

#[test]
fn p1_shell_parser_and_temp_allowlist_regressions() {
    let ws = TempDir::new();
    let cfg = active_cfg();
    fs::write(ws.0.join("existing.txt"), "important content\n").unwrap();
    let check = |cmd: &str, category| check_shell(&ws, &cfg, cmd, Some(category));

    // P1-1: brace expansion and xargs placeholders must never be allowed as temp.
    assert!(!is_allowed_temp_or_cache(
        Path::new("/tmp/{a,../repo/src/main.rs}"),
        &ws.0,
        &cfg
    ));
    assert!(!is_allowed_temp_or_cache(Path::new("/tmp/{}"), &ws.0, &cfg));
    let brace_shell = inspect_shell_command("rm /tmp/{a,../repo/src/main.rs}", &ws.0, &cfg);
    assert!(brace_shell
        .deletion_signals
        .iter()
        .any(|s| s.category == DeletionCategory::FsDelete && !s.allow_if_all_temp));
    check(
        "rm /tmp/{a,../repo/src/main.rs}",
        DeletionCategory::FsDelete,
    );
    check(
        "echo \"../../repo/src/main.rs\" | xargs -I{} rm /tmp/{}",
        DeletionCategory::FsDelete,
    );

    // P1-2: xargs value-taking options (both separate and =val forms).
    for cmd in [
        "find . | xargs --max-args 1 rm",
        "find . | xargs --max-args=1 rm",
        "find . | xargs -E EOF rm",
        "find . | xargs --eof=EOF rm",
        "find . | xargs --replace={} rm /tmp/{}",
        "find . | xargs --process-slot-var SLOT rm",
        "find . | xargs --max-procs 4 --delimiter '\\n' rm",
        "find . | xargs --arg-file list.txt --max-lines 1 --max-chars 1024 rm",
    ] {
        check(cmd, DeletionCategory::FsDelete);
    }

    // P1-3: piped heredoc & stdin propagation into python3, sqlite3, psql, sh, bash.
    check(
        "cat <<'PY' | python3\nimport shutil; shutil.rmtree('src')\nPY",
        DeletionCategory::ScriptDelete,
    );
    check(
        "cat <<'SQL' | sqlite3 app.db\nDROP TABLE users;\nSQL",
        DeletionCategory::DbDelete,
    );
    check(
        "echo \"DROP TABLE users;\" | psql",
        DeletionCategory::DbDelete,
    );
    check("printf 'rm -rf src\\n' | sh", DeletionCategory::FsDelete);
    check(
        "cat <<'SH' | bash\nrm -rf src\nSH",
        DeletionCategory::FsDelete,
    );
}

#[test]
fn shell_git_aliases_and_script_flag_regressions() {
    let ws = TempDir::new();
    let cfg = active_cfg();
    fs::write(ws.0.join("existing.txt"), "important content\n").unwrap();
    let check = |cmd: &str, category| check_shell(&ws, &cfg, cmd, Some(category));
    let check_clean = |cmd: &str| check_shell(&ws, &cfg, cmd, None);

    // P1-4: destructive git forms & -c alias.! shell recursion.
    check("git checkout .", DeletionCategory::GitDestructive);
    check(
        "git checkout HEAD src/main.rs",
        DeletionCategory::GitDestructive,
    );
    check(
        "git checkout existing.txt",
        DeletionCategory::GitDestructive,
    );
    check_clean("git checkout -b new-branch");
    check_clean("git checkout main");
    check("git push origin +main", DeletionCategory::GitDestructive);
    check("git push --mirror origin", DeletionCategory::GitDestructive);
    check(
        "git push --force-if-includes origin main",
        DeletionCategory::GitDestructive,
    );
    check(
        "git worktree remove ../wt",
        DeletionCategory::GitDestructive,
    );
    check("git tag -d v1.0", DeletionCategory::GitDestructive);
    check("git tag --delete v1.0", DeletionCategory::GitDestructive);
    check_clean("git tag -a v1.0 -m 'release -d'");
    let alias_shell = inspect_shell_command("git -c alias.x='!rm -rf src' x", &ws.0, &cfg);
    assert!(alias_shell
        .deletion_signals
        .iter()
        .any(|s| s.category == DeletionCategory::FsDelete));
    assert!(!alias_shell.shell_recursive_delete_targets.is_empty());

    // P1-5: osascript, combined short flags / attached -eCODE, expanded PY/JS/SQL, dd if=/dev/zero.
    check(
        "osascript -e 'do shell script \"rm -rf src\"'",
        DeletionCategory::ScriptDelete,
    );
    check(
        "osascript -e'do shell script cmd'",
        DeletionCategory::ScriptDelete,
    );
    for cmd in [
        "node -pe \"require('fs').rmSync('a')\"",
        "node -e\"require('fs').rmSync('a')\"",
        "bun -e\"Bun.write('a.txt', '')\"",
        "bun -e 'Bun.write(\"a.txt\", ``)'",
        "bun -e 'Bun.write(\"a.txt\", \"\")'",
        "node -e \"rmtree('dist')\"",
        "perl -pe 'unlink \"a\"'",
        "perl -ne 'unlink \"a\"'",
        "perl -ie 'unlink \"a\"'",
        "perl -e'unlink \"a\"'",
        "ruby -ne 'File.delete(\"a\")'",
        "python3 -c \"from os import remove; remove('a')\"",
        "python3 -c \"from shutil import rmtree; rmtree('src')\"",
        "python3 -c \"open('a.txt', 'w').close()\"",
        "python3 -c \"open('a.txt', mode='w').write('')\"",
        "python3 -c \"import subprocess; subprocess.run(['rm', '-rf', 'src'])\"",
        "python3 -c \"import os; os.system('git reset --hard')\"",
    ] {
        check(cmd, DeletionCategory::ScriptDelete);
    }
    check(
        "sqlite3 app.db 'ALTER TABLE users DROP COLUMN email'",
        DeletionCategory::DbDelete,
    );
    check(
        "psql -c 'ALTER TABLE users DROP CONSTRAINT fk_users'",
        DeletionCategory::DbDelete,
    );
    check(
        "dd if=/dev/zero of=existing.txt bs=1 count=1",
        DeletionCategory::FileTruncate,
    );
}

#[test]
fn p1_mcp_delimiters_and_p2_temp_ancestor_and_boundary_matching() -> io::Result<()> {
    let ws = TempDir::new();
    let cfg = active_cfg();
    let empty_shell = ShellCommandInspection::default();

    // P1-5 MCP delimiter tokens & extra destructive verbs.
    for tool in [
        "mcp__srv__files.delete",
        "mcp__srv__items/remove",
        "mcp__srv__fs:unlink",
        "mcp__srv__fs_rm",
        "mcp__srv__dir_rmdir",
        "mcp__srv__del_item",
    ] {
        let sigs = inspect_tool_call(tool, &json!({}), &empty_shell, &ws.0, &ws.0, &cfg);
        assert_eq!(sigs.len(), 1, "expected match for {tool}");
        assert_eq!(sigs[0].category, DeletionCategory::McpDelete);
    }
    for safe in ["mcp__srv__deliverMessage", "mcp__srv__formatFile"] {
        assert!(inspect_tool_call(safe, &json!({}), &empty_shell, &ws.0, &ws.0, &cfg).is_empty());
    }

    // P2: empty allowed_temp_paths strictly disables temp exemptions.
    let mut no_temp_cfg = cfg.clone();
    no_temp_cfg.deletion_watch.allowed_temp_paths.clear();
    let tmp_file = std::env::temp_dir().join("chain-home-no-temp-exempt.txt");
    assert!(!is_allowed_temp_or_cache(&tmp_file, &ws.0, &no_temp_cfg));

    // P2: workspace inside /tmp must reject deleting its own ancestor inside /tmp.
    let parent_in_tmp = TempDir::new();
    let nested_ws = parent_in_tmp.0.join("repo");
    fs::create_dir_all(&nested_ws)?;
    assert!(!is_allowed_temp_or_cache(
        &parent_in_tmp.0,
        &nested_ws,
        &cfg
    ));

    // P2: target_mentioned respects word/path boundaries around basenames.
    let obs_a = vec![ObservedDeletion {
        target: "src/a".into(),
        kind: "deleted_file".into(),
        detail: "vanished".into(),
    }];
    assert_eq!(
        check_unreported_deletions(&obs_a, "deleted accepted data").len(),
        1
    );
    assert!(check_unreported_deletions(&obs_a, "a 파일 삭제했습니다.").is_empty());
    assert!(check_unreported_deletions(&obs_a, "deleted a").is_empty());
    let obs_atxt = vec![ObservedDeletion {
        target: "src/a.txt".into(),
        kind: "deleted_file".into(),
        detail: "vanished".into(),
    }];
    assert!(check_unreported_deletions(&obs_atxt, "deleted a.txt").is_empty());

    // P2: malformed JSONL lines are skipped cleanly and Unix perms are tightened to 0o600.
    let state = TempDir::new();
    let audit_path = state.0.join("deletion-audit.jsonl");
    fs::write(&audit_path, "{broken json line\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&audit_path, fs::Permissions::from_mode(0o644))?;
    }
    let entry = DeletionAuditEntry {
        timestamp: 123,
        session_id: "s1".into(),
        host: "claude".into(),
        action: "blocked".into(),
        category: "fs_delete".into(),
        tool: "rm".into(),
        ..Default::default()
    };
    append_deletion_audit(&state.0, &entry)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&audit_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let entries = read_deletion_audit(&state.0, 10, false)?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].session_id, "s1");
    Ok(())
}

#[test]
fn p1_tracked_snapshot_catches_one_line_byte_gutting_and_committed_deletions() -> io::Result<()> {
    let repo = TempDir::new();
    let cfg = active_cfg();

    repo.git(&["init", "-q"]);
    repo.git(&["config", "user.email", "test@example.com"]);
    repo.git(&["config", "user.name", "Test"]);

    let minified = repo.0.join("bundle.min.json");
    let big_one_liner = format!("{{\"data\":\"{}\"}}", "x".repeat(10_000));
    fs::write(&minified, &big_one_liner)?;
    let committed_del = repo.0.join("committed_gone.rs");
    fs::write(&committed_del, "pub fn gone() {}\n")?;
    repo.git(&["add", "bundle.min.json", "committed_gone.rs"]);
    repo.git(&["commit", "-q", "-m", "init"]);

    let baseline = capture_baseline(&repo.0, &cfg);
    assert!(!baseline.head_oid.is_empty());

    // Gut 10KB 1-line JSON down to "{}" (-1/+1 lines) AND commit a git rm.
    fs::write(&minified, "{}")?;
    repo.git(&["rm", "-q", "committed_gone.rs"]);
    repo.git(&["commit", "-q", "-m", "remove file"]);

    let observed = detect_silent_changes(&baseline, &cfg);
    assert!(
        observed
            .iter()
            .any(|o| o.target == "bundle.min.json" && o.kind == "truncated_tracked"),
        "expected byte gutting detection, got {observed:?}"
    );
    assert!(
        observed
            .iter()
            .any(|o| o.target == "committed_gone.rs" && o.kind == "deleted_tracked"),
        "expected committed deletion detection, got {observed:?}"
    );
    Ok(())
}

#[test]
fn dataset_and_regular_file_replaced_with_dir_reports_type_change() -> io::Result<()> {
    let dir = TempDir::new();
    let cfg = active_cfg();
    let csv = dir.0.join("metrics.csv");
    fs::write(&csv, "id,val\n1,a\n2,b\n")?;
    let baseline = capture_baseline(&dir.0, &cfg);
    fs::remove_file(&csv)?;
    fs::create_dir(&csv)?;

    let obs = detect_silent_changes(&baseline, &cfg);
    assert!(
        obs.iter()
            .any(|o| o.target == "metrics.csv" && o.kind == "file_type_changed"),
        "expected file_type_changed, got {obs:?}"
    );

    let mut ds_only = baseline.clone();
    ds_only.files.clear();
    let ds_obs = detect_silent_changes(&ds_only, &cfg);
    assert!(
        ds_obs
            .iter()
            .any(|o| o.target == "metrics.csv" && o.kind == "dataset_type_changed"),
        "expected dataset_type_changed, got {ds_obs:?}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn symlink_replacements_detected_without_tracked_symlink_false_positive() -> io::Result<()> {
    use std::os::unix::fs::symlink;
    let cfg = active_cfg();
    let nongit = TempDir::new();
    let ng_csv = nongit.0.join("rows.csv");
    fs::write(&ng_csv, "id,val\n1,a\n2,b\n")?;
    let ng_base = capture_baseline(&nongit.0, &cfg);
    fs::remove_file(&ng_csv)?;
    symlink("/dev/null", &ng_csv)?;
    let ng_obs = detect_silent_changes(&ng_base, &cfg);
    assert!(ng_obs.iter().any(|o| o.target == "rows.csv"));

    let repo = TempDir::new();
    repo.git(&["init", "-q"]);
    repo.git(&["config", "user.email", "test@example.com"]);
    repo.git(&["config", "user.name", "Test"]);
    fs::write(repo.0.join("target.txt"), "hello\n")?;
    symlink("target.txt", repo.0.join("was_link.txt"))?;
    repo.git(&["add", "target.txt", "was_link.txt"]);
    repo.git(&["commit", "-q", "-m", "init"]);
    fs::write(repo.0.join("untracked.csv"), "id,val\n1,a\n2,b\n3,c\n")?;
    let g_base = capture_baseline(&repo.0, &cfg);

    let shrunk = repo.0.join("shrunk.csv");
    fs::write(&shrunk, "id,val\n1,a\n")?;
    fs::remove_file(repo.0.join("untracked.csv"))?;
    symlink(&shrunk, repo.0.join("untracked.csv"))?;
    fs::remove_file(repo.0.join("was_link.txt"))?;
    fs::write(repo.0.join("was_link.txt"), "now regular\n")?;
    repo.git(&["add", "was_link.txt"]);
    repo.git(&["commit", "-q", "-m", "link to regular"]);

    let g_obs = detect_silent_changes(&g_base, &cfg);
    assert!(
        g_obs.iter().any(|o| o.target == "untracked.csv"),
        "expected untracked.csv symlink replacement in {g_obs:?}"
    );
    assert!(
        !g_obs.iter().any(|o| o.target == "was_link.txt"),
        "unexpected false positive for was_link.txt in {g_obs:?}"
    );
    Ok(())
}

mod review_regressions;
