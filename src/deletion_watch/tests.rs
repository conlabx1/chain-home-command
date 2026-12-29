use super::*;
use crate::{
    config::{DeletionWatchMode, ProtectedPathConfig},
    shell_parser::inspect_shell_command,
    test_support::TempDir,
};
use serde_json::json;

pub(super) fn active_cfg() -> ChainHomeConfig {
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

mod review_regressions;
