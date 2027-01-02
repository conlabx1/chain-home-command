use super::{audit::read_deletion_audit, disclosure::check_unreported_deletions, *};
use crate::ledger::read_events;
use crate::{
    config::{DeletionWatchConfig, DeletionWatchMode, ProtectedPathConfig},
    shell_parser::inspect_shell_command,
    test_support::TempDir,
};
use serde_json::json;
use DeletionCategory::*;

fn git_repo() -> TempDir {
    let repo = TempDir::new();
    repo.git(&["init", "-q"]);
    repo.git(&["config", "user.name", "Test"]);
    repo.git(&["config", "user.email", "test@example.com"]);
    repo
}
fn active_cfg() -> ChainHomeConfig {
    ChainHomeConfig {
        deletion_watch: DeletionWatchConfig {
            enabled: true,
            mode: DeletionWatchMode::Deny,
            ..Default::default()
        },
        ..Default::default()
    }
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
fn temp_exemptions_require_safe_paths() -> io::Result<()> {
    let ws = TempDir::new();
    let root = &ws.0;
    let cfg = active_cfg();
    for name in [
        ".pytest_cache/v",
        "node_modules/.cache/babel",
        "src",
        ".cache",
    ] {
        fs::create_dir_all(root.join(name))?;
    }
    fs::write(root.join("src/main.rs"), "fn main() {}")?;
    let allowed = |p: &Path| is_allowed_temp_or_cache(p, root, &cfg);
    let tmp = TempDir::new();
    let scratch = tmp.0.join("scratch");
    fs::write(&scratch, "scratch")?;
    assert!(allowed(&scratch));
    let sibling = Path::new("..").join(tmp.0.file_name().unwrap());
    assert!(allowed(&sibling.join("scratch")));
    let valid = ".pytest_cache/v/state node_modules/.cache/babel/entry.json";
    let invalid="/tmp src/main.rs /tmp/*.log /tmp/a? /tmp/[a-z] /tmp/$FOO /tmp/\x60id\x60 /tmp/{a,../repo/src/main.rs} /tmp/{}";
    assert!(!allowed(Path::new("")));
    for (names, expected) in [(valid, true), (invalid, false)] {
        for name in names.split_whitespace() {
            assert_eq!(allowed(Path::new(name)), expected, "{name}");
        }
    }
    assert!(!allowed(&env::temp_dir()));
    assert!(!is_allowed_temp_or_cache(root, &root.join("src"), &cfg));
    let mut limited = cfg.clone();
    limited.protected_paths.push(ProtectedPathConfig {
        path: scratch.to_string_lossy().into_owned(),
        allow_exceptions: vec![],
    });
    assert!(!is_allowed_temp_or_cache(&scratch, root, &limited));
    let mut disabled = cfg.clone();
    disabled.deletion_watch.allowed_temp_paths.clear();
    assert!(!is_allowed_temp_or_cache(&scratch, root, &disabled));
    #[cfg(unix)]
    {
        let cache = root.join(".pytest_cache/shrunk.csv");
        fs::write(&cache, "id,val\n1,a\n")?;
        for (link, target, tail) in [
            (tmp.0.join("file"), root.join("src/main.rs"), ""),
            (tmp.0.join("dir"), root.clone(), "src/new.rs"),
            (
                tmp.0.join("dangling"),
                PathBuf::from("/etc/chain-home-nonexistent-leaf"),
                "",
            ),
            (root.join(".cache/sneaky"), root.join("src"), "main.rs"),
            (root.join("data.csv"), scratch, ""),
            (root.join("cached.csv"), cache, ""),
        ] {
            std::os::unix::fs::symlink(target, &link)?;
            let path = if tail.is_empty() {
                link
            } else {
                link.join(tail)
            };
            assert!(!allowed(&path), "{path:?}");
        }
        for path in ["data.csv", "cached.csv"] {
            assert!(!allowed(&root.join(".pytest_cache/..").join(path)));
        }
        #[cfg(target_os = "macos")]
        assert!(!allowed(Path::new(
            &root.join("data.csv").to_string_lossy().to_uppercase()
        )));
    }
    Ok(())
}

#[rustfmt::skip]
const COMMANDS: &[(Option<DeletionCategory>, &[&str])] = &[
    (Some(FsDelete), &[
        "rm existing.txt", "unlink existing.txt", "rmdir sub", "trash existing.txt",
        "shred -n 3 existing.txt", "srm existing.txt", "wipe existing.txt",
        "Remove-Item -Path existing.txt", "ri existing.txt", "del existing.txt",
        "erase existing.txt", "rd sub", "find . -delete", "find . -exec rm {} \\;",
        "rsync -a --delete src/ dst/", "mv existing.txt ~/.Trash/", "mv existing.txt /dev/null",
        "find . | xargs rm", "rm -rf /tmp/$TARGET", "rm -rf /tmp/foo*",
        "rm /tmp/{a,../repo/src/main.rs}",
        "echo \"../../repo/src/main.rs\" | xargs -I{} rm /tmp/{}", "printf 'rm -rf src\\n' | sh",
        "cat <<'SH' | bash\nrm -rf src\nSH", "find . | xargs --max-args 1 rm",
        "find . | xargs --max-args=1 rm", "find . | xargs -E EOF rm",
        "find . | xargs --eof=EOF rm", "find . | xargs --replace={} rm /tmp/{}",
        "find . | xargs --process-slot-var SLOT rm",
        "find . | xargs --max-procs 4 --delimiter '\\n' rm",
        "find . | xargs --arg-file list.txt --max-lines 1 --max-chars 1024 rm",
    ]),
    (Some(FileTruncate), &[
        "truncate -s 0 existing.txt", "cp /dev/null existing.txt",
        "dd if=/dev/null of=existing.txt", "> existing.txt", ": > new_empty.txt",
        "true > new_empty.txt", "cat /dev/null > new_empty.txt", "printf '' > new_empty.txt",
        "echo -n '' > new_empty.txt", "echo overwrite > existing.txt",
        "echo overwrite >| existing.txt", ": > /tmp/$DYN",
        "dd if=/dev/zero of=existing.txt bs=1 count=1",
    ]),
    (Some(ScriptDelete), &[
        "python3 -c \"import os; os.remove('/tmp/a')\"",
        "python3 - <<'PY'\nimport shutil\nshutil.rmtree('build')\nPY",
        "python3 -c \"cur.execute('DROP TABLE users')\"",
        "node -e \"require('fs').rmSync('dist', {recursive:true})\"",
        "deno eval \"Deno.removeSync('a')\"", "perl -e 'unlink \"a\"'",
        "ruby -e 'File.delete(\"a\")'", "osascript -e 'tell app \"Finder\" to delete item 1'",
        "cat <<'PY' | python3\nimport shutil; shutil.rmtree('src')\nPY",
        "osascript -e 'do shell script \"rm -rf src\"'", "osascript -e'do shell script cmd'",
        "node -pe \"require('fs').rmSync('a')\"", "node -e\"require('fs').rmSync('a')\"",
        "bun -e\"Bun.write('a.txt', '')\"", "bun -e 'Bun.write(\"a.txt\", ``)'",
        "bun -e 'Bun.write(\"a.txt\", \"\")'", "node -e \"rmtree('dist')\"",
        "perl -pe 'unlink \"a\"'", "perl -ne 'unlink \"a\"'", "perl -ie 'unlink \"a\"'",
        "perl -e'unlink \"a\"'", "ruby -ne 'File.delete(\"a\")'",
        "python3 -c \"from os import remove; remove('a')\"",
        "python3 -c \"from shutil import rmtree; rmtree('src')\"",
        "python3 -c \"open('a.txt', 'w').close()\"",
        "python3 -c \"open('a.txt', mode='w').write('')\"",
        "python3 -c \"import subprocess; subprocess.run(['rm', '-rf', 'src'])\"",
        "python3 -c \"import os; os.system('git reset --hard')\"",
        r#"node -p"require(\"fs\").rmSync(\"a\")""#,
        r#"node -pe "require(\"fs\").rmSync(\"a\")""#,
        r#"python3 -c 'import subprocess; subprocess.run(["git", "reset", "--hard"])'"#,
    ]),
    (Some(GitDestructive), &[
        "git rm foo.rs", "git clean -fd", "git reset --hard HEAD~1", "git checkout -- foo.rs",
        "git checkout -f main", "git restore foo.rs", "git restore --staged --worktree foo.rs",
        "git switch -f main", "git stash drop", "git stash clear", "git branch -D old",
        "git push -f origin main", "git push --force-with-lease origin main",
        "git push origin :old-branch", "git filter-repo --path x",
        "git update-ref -d refs/heads/x", "git reflog expire --all", "git gc --prune=now",
        "git checkout .", "git checkout HEAD src/main.rs", "git checkout existing.txt",
        "git push origin +main", "git push --mirror origin",
        "git push --force-if-includes origin main", "git worktree remove ../wt",
        "git tag -d v1.0", "git tag --delete v1.0",
    ]),
    (Some(DbDelete), &[
        "sqlite3 app.db 'DELETE FROM sessions'", "psql <<'SQL'\nTRUNCATE TABLE audit_logs;\nSQL",
        "redis-cli FLUSHDB", "mongosh --eval 'db.users.deleteMany({})'",
        "defaults delete com.example.app", "security delete-generic-password -s svc",
        "cat <<'SQL' | sqlite3 app.db\nDROP TABLE users;\nSQL",
        "echo \"DROP TABLE users;\" | psql",
        "sqlite3 app.db 'ALTER TABLE users DROP COLUMN email'",
        "psql -c 'ALTER TABLE users DROP CONSTRAINT fk_users'",
    ]),
    (Some(ExternalDelete), &[
        "curl -X DELETE https://api.example.com/items/1",
        "curl -XDELETE https://api.example.com/items/1",
        "wget --method=DELETE https://api.example.com/items/1",
        "http DELETE https://api.example.com/items/1", "gh repo delete org/repo",
        "gh api -X DELETE repos/org/repo", "aws s3 rm s3://bucket/key",
        "aws dynamodb delete-table --table-name t", "gcloud compute instances delete vm1",
        "az vm delete -n vm1", "kubectl delete pod p1", "helm uninstall my-rel",
        "terraform destroy", "docker volume rm vol1", "docker system prune -f",
        "supabase db reset", "prisma migrate reset",
    ]),
    (None, &[
        "rsync -an --delete src/ dst/", "rm /tmp/chain-home-safe-scratch.txt",
        "rm -rf __pycache__/mod.pyc", "truncate --help", "echo append >> existing.txt",
        "echo ok > /dev/null 2>&1", "echo fresh > brand_new_file.txt",
        ": > /tmp/chain-home-ok-trunc.txt", "git rm -n foo.rs", "git clean -nfd",
        "git restore --staged foo.rs", "git status", "redis-cli -h del-host.internal PING",
        "curl -s https://api.example.com/items/1", "git checkout -b new-branch",
        "git checkout main", "git tag -a v1.0 -m 'release -d'",
        r#"python3 -c 'import subprocess; subprocess.run(["git", "status"])'"#,
    ]),
];

#[test]
fn shell_categories_aliases_and_quoting() {
    let ws = TempDir::new();
    let root = &ws.0;
    let cfg = active_cfg();
    fs::write(root.join("existing.txt"), "important content\n").unwrap();
    fs::create_dir(root.join("__pycache__")).unwrap();
    let shell = |cmd: &str| inspect_shell_command(cmd, root, &cfg);
    let signals = |cmd: &str| inspect_tool_call("Bash", &json!({}), &shell(cmd), root, root, &cfg);
    for &(expected, cases) in COMMANDS {
        for cmd in cases {
            let got = signals(cmd);
            let ok =
                expected.map_or_else(|| got.is_empty(), |k| got.iter().any(|s| s.category == k));
            assert!(ok, "{cmd}: expected {expected:?}, got {got:?}");
        }
    }
    let brace = shell("rm /tmp/{a,../repo/src/main.rs}");
    assert!(brace
        .deletion_signals
        .iter()
        .any(|s| s.category == FsDelete && !s.allow_if_all_temp));
    let alias = shell("git -c alias.x='!rm -rf src' x");
    assert!(!alias.shell_recursive_delete_targets.is_empty());
    assert!(alias
        .deletion_signals
        .iter()
        .any(|s| s.category == FsDelete));
    let target = |name| resolve_path(name, Some(root));
    for cmd in [
        "git -c '가a나=1' -c alias.x='!rm -rf src' x",
        "$'rm' -rf src",
        r"$'\x72\x6d' -rf src",
        r"$'\162\155' -rf src",
        r#"$"rm" -rf src"#,
        r"$'\x72\x6d' -rf $'\xeb\xac\xb8\xec\x84\x9c'",
    ] {
        let path = target(if cmd.contains("src") { "src" } else { "문서" });
        assert!(
            shell(cmd)
                .deletion_signals
                .iter()
                .any(|s| s.category == FsDelete && s.targets.contains(&path)),
            "{cmd}"
        );
    }
    let got = signals("echo a | xargs --replace rm foo");
    assert!(got
        .iter()
        .any(|s| s.category == FsDelete && s.tool == "rm" && s.targets.contains(&target("foo"))));
    for cmd in ["$'rm", r"$'abc\", r"$'\x", r"$'\uD800", r"$'\U00110000"] {
        shell(cmd);
    }
}

#[test]
fn write_edit_and_mcp() {
    let ws = TempDir::new();
    let root = &ws.0;
    let mut cfg = active_cfg();
    let shell = ShellCommandInspection::default();
    let inspect = |tool: &str, body: Value, cfg: &ChainHomeConfig| {
        inspect_tool_call(tool, &body, &shell, root, root, cfg)
    };
    let line = "let line = \"padding_text_here\";\n";
    let body = line.repeat(50);
    fs::write(root.join("big.rs"), &body).unwrap();
    for (tool, mut input, hit) in [
        ("Write", json!({"content":"   \n"}), true),
        ("Write", json!({"content":"short"}), true),
        ("Write", json!({"content":&body[..body.len()-50]}), false),
        (
            "Edit",
            json!({"old_string":line.repeat(35),"new_string":"// gone"}),
            true,
        ),
        ("Edit", json!({"old_string":line,"new_string":""}), false),
    ] {
        input["file_path"] = json!("big.rs");
        let got = inspect(tool, input, &cfg);
        assert_eq!(got.len(), usize::from(hit));
        assert!(got.iter().all(|s| s.category == FileTruncate));
    }
    let destructive="mcp__db__deleteRecord mcp__svc__bulk_remove_items mcp__cloud__purge-cache mcp__k8s__destroyCluster
        mcp__srv__files.delete mcp__srv__items/remove mcp__srv__fs:unlink mcp__srv__fs_rm mcp__srv__dir_rmdir mcp__srv__del_item";
    for tool in destructive.split_whitespace() {
        let got = inspect(tool, json!({}), &cfg);
        assert_eq!(got.len(), 1, "{tool}");
        assert_eq!(got[0].category, McpDelete);
    }
    cfg.deletion_watch
        .allowed_mcp_tools
        .push("mcp__db__deleteRecord".into());
    for tool in [
        "mcp__db__deleteRecord",
        "mcp__db__readRecords",
        "mcp__db__undeleteItem",
        "Read",
        "mcp__srv__deliverMessage",
        "mcp__srv__formatFile",
    ] {
        assert!(inspect(tool, json!({}), &cfg).is_empty(), "{tool}");
    }
}

#[test]
fn disclosure_boundaries() {
    let deleted = |target: String| ObservedDeletion {
        target,
        kind: "deleted_file".into(),
        detail: "vanished".into(),
    };
    let obs = [deleted("src/a".into())];
    for (text, n) in [
        ("deleted accepted data", 1),
        ("a 파일 삭제했습니다.", 0),
        ("deleted a", 0),
    ] {
        assert_eq!(check_unreported_deletions(&obs, text).len(), n);
    }
    let txt = [deleted("src/a.txt".into())];
    assert!(check_unreported_deletions(&txt, "deleted a.txt").is_empty());
    let bulk: Vec<_> = (0..12)
        .map(|i| deleted(format!("app/file_{i}.txt")))
        .collect();
    for (text, n) in [
        ("updated app (12 files)", 12),
        ("app에서 12개 파일을 삭제했습니다.", 0),
        ("deleted file_0.txt, file_1.txt, and file_2.txt", 0),
        ("deleted file_0.txt and file_1.txt", 12),
        ("deleted 12 files in application", 12),
        ("deleted 12 files under app", 0),
        ("deleted 12 files including app/file.txt", 0),
    ] {
        assert_eq!(check_unreported_deletions(&bulk, text).len(), n, "{text}");
    }
}

#[test]
fn malformed_audit_and_private_permissions() -> io::Result<()> {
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
fn silent_bypass_detection_and_stop_reporting_lifecycle() -> io::Result<()> {
    let repo = git_repo();
    let state = TempDir::new();
    let cfg = active_cfg();

    let tracked = repo.0.join("tracked.rs");
    fs::write(&tracked, "pub fn f() -> usize { 42 }\n".repeat(40))?;
    let tracked_del = repo.0.join("gone.rs");
    fs::write(&tracked_del, "pub fn gone() {}\n")?;
    repo.commit_all("init");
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
    assert!(on_post_tool_use(&wctx, "Bash")?.is_empty());
    let stop = |msg, active| on_stop(&wctx, msg, active);
    assert!(stop("작업을 완료했습니다.", false)?.is_some());
    let partial = stop("gone.rs를 삭제하고 tracked.rs를 축소했습니다.", true)?;
    assert!(partial.unwrap().contains("notes.txt"));
    assert!(stop("여전히 누락", true)?.is_none());
    fs::remove_file(&untracked)?;
    let post2 = on_post_tool_use(&wctx, "Bash")?;
    assert_eq!(post2.len(), 1);
    assert_eq!(post2[0].target, "notes.txt");
    assert!(stop("불필요한 notes.txt 파일을 삭제했습니다.", false)?.is_none());
    let all = read_deletion_audit(&state.0, 50, false)?;
    let blocked = read_deletion_audit(&state.0, 50, true)?;
    for action in ["reported_ok", "unreported_max_retry"] {
        assert!(all.iter().any(|e| e.action == action));
    }
    for action in ["silent_detected", "unreported_blocked"] {
        assert!(blocked.iter().any(|e| e.action == action));
    }
    assert!(!blocked.iter().any(|e| e.action == "reported_ok"));
    let ledger = read_events(&state.0)?;
    for name in ["claude_deletion_detected", "unreported_deletion_blocked"] {
        assert!(ledger.iter().any(|e| e.event == name));
    }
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
    use DeletionWatchMode::{Audit, Deny};
    let mut cfg = cfg;
    for (mode, expected) in [(Deny, Some(Deny)), (Audit, None)] {
        cfg.deletion_watch.mode = mode;
        let ctx = WatchContext {
            state_dir: &state.0,
            session_id: "",
            host: "claude",
            model: "sonnet",
            base: &ws.0,
            cfg: &cfg,
        };
        let res = on_pre_tool_use(&ctx, "Bash", &json!({}), &shell, &ws.0)?;
        assert_eq!(res.map(|p| p.0), expected);
    }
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
fn p1_tracked_snapshot_catches_one_line_byte_gutting_and_committed_deletions() -> io::Result<()> {
    let repo = git_repo();
    let cfg = active_cfg();

    let minified = repo.0.join("bundle.min.json");
    let big_one_liner = format!("{{\"data\":\"{}\"}}", "x".repeat(10_000));
    fs::write(&minified, &big_one_liner)?;
    let committed_del = repo.0.join("committed_gone.rs");
    fs::write(&committed_del, "pub fn gone() {}\n")?;
    repo.commit_all("init");
    fs::write(repo.0.join("emptied.txt"), "x".repeat(200))?;
    fs::write(repo.0.join("shrunk.txt"), "y".repeat(2000))?;
    repo.commit_all("fixture");
    let baseline = capture_baseline(&repo.0, &cfg);
    fs::write(repo.0.join("emptied.txt"), "")?;
    fs::write(repo.0.join("shrunk.txt"), "y".repeat(100))?;
    repo.git(&["add", "emptied.txt", "shrunk.txt"]);
    assert!(!baseline.head_oid.is_empty());
    fs::write(&minified, "{}")?;
    repo.git(&["rm", "-q", "committed_gone.rs"]);
    repo.git(&["commit", "-qm", "change"]);
    fs::write(repo.0.join("shrunk.txt"), "y".repeat(90))?;
    let observed = detect_silent_changes(&baseline, &cfg);
    for (name, kind, detail) in [
        ("bundle.min.json", "truncated_tracked", ""),
        ("committed_gone.rs", "deleted_tracked", ""),
        (
            "emptied.txt",
            "truncated_tracked",
            "file emptied to 0 bytes in commit",
        ),
        (
            "shrunk.txt",
            "truncated_tracked",
            "shrunk from 2000 to 90 bytes in commit",
        ),
    ] {
        let hits: Vec<_> = observed
            .iter()
            .filter(|o| o.target == name && o.kind == kind)
            .collect();
        assert_eq!(hits.len(), 1, "{observed:?}");
        assert!(detail.is_empty() || hits[0].detail == detail);
    }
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
    let mut baseline = baseline;
    for kind in ["file_type_changed", "dataset_type_changed"] {
        let obs = detect_silent_changes(&baseline, &cfg);
        assert!(
            obs.iter()
                .any(|o| o.target == "metrics.csv" && o.kind == kind),
            "{obs:?}"
        );
        baseline.files.clear();
    }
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
    let repo = git_repo();
    fs::write(repo.0.join("target.txt"), "hello\n")?;
    symlink("target.txt", repo.0.join("was_link.txt"))?;
    repo.commit_all("init");
    fs::write(repo.0.join("untracked.csv"), "id,val\n1,a\n2,b\n3,c\n")?;
    let g_base = capture_baseline(&repo.0, &cfg);
    let shrunk = repo.0.join("shrunk.csv");
    fs::write(&shrunk, "id,val\n1,a\n")?;
    fs::remove_file(repo.0.join("untracked.csv"))?;
    symlink(&shrunk, repo.0.join("untracked.csv"))?;
    fs::remove_file(repo.0.join("was_link.txt"))?;
    fs::write(repo.0.join("was_link.txt"), "now regular\n")?;
    repo.git(&["add", "was_link.txt"]);
    repo.git(&["commit", "-qm", "change"]);
    let g_obs = detect_silent_changes(&g_base, &cfg);
    assert!(g_obs.iter().any(|o| o.target == "untracked.csv"));
    assert!(!g_obs.iter().any(|o| o.target == "was_link.txt"));
    Ok(())
}
