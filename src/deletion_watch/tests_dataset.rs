use super::{tests::active_cfg, *};
use crate::{
    config::DeletionWatchMode, ledger::read_events, shell_parser::inspect_shell_command,
    test_support::TempDir,
};
use serde_json::json;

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
    assert!(block2.as_deref().is_some_and(|s| s.contains("notes.txt")));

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
