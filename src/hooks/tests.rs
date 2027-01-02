use super::*;
use crate::{
    config::{ProtectedPathConfig, RegisteredProject},
    ledger::OrcaWorkerRecord,
    test_support::TempDir,
};

struct Fixture {
    tmp: TempDir,
    state: TempDir,
    cfg: ChainHomeConfig,
}
impl Fixture {
    fn new() -> Self {
        let tmp = TempDir::new();
        let state = TempDir::new();
        let mut cfg = ChainHomeConfig {
            direct_edit_guard: true,
            stop_gate_mode: "once".into(),
            exempt_paths: vec![],
            ..Default::default()
        };
        cfg.registered_projects.insert(
            "sample".into(),
            RegisteredProject {
                paths: vec![tmp.0.to_string_lossy().into_owned()],
                ..Default::default()
            },
        );
        Self { tmp, state, cfg }
    }
    fn send(&self, event: HookEvent, mut input: Value) -> Value {
        input["cwd"] = json!(self.tmp.0);
        if input.get("session_id").is_none() && input.get("conversationId").is_none() {
            input["conversationId"] = json!("session");
        }
        handle_hook(event, Host::Auto, &input, &self.cfg, &self.state.0).unwrap()
    }
    fn hook(&self, event: HookEvent, host: Host, input: Value) -> Value {
        handle_hook(event, host, &input, &self.cfg, &self.state.0).unwrap()
    }
    fn tool(&self, cfg: &ChainHomeConfig, session: &str, tool: &str, input: Value) -> Value {
        let payload =
            json!({"cwd":self.tmp.0,"session_id":session,"tool_name":tool,"tool_input":input});
        handle_hook(
            HookEvent::PreToolUse,
            Host::Claude,
            &payload,
            cfg,
            &self.state.0,
        )
        .unwrap()
    }
    fn deny(&self, cfg: &ChainHomeConfig, session: &str, tool: &str, input: Value) {
        assert_eq!(
            self.tool(cfg, session, tool, input)["hookSpecificOutput"]["permissionDecision"],
            "deny",
            "{session}: {tool}"
        );
    }
    fn protect(&self, rel: &str) -> (ChainHomeConfig, PathBuf) {
        let secret = self.tmp.0.join(rel);
        fs::create_dir_all(&secret).unwrap();
        let mut cfg = self.cfg.clone();
        cfg.protected_paths.push(ProtectedPathConfig {
            path: secret.to_string_lossy().into_owned(),
            allow_exceptions: vec![],
        });
        (cfg, secret)
    }
    fn post(&self, cmd: &str) -> Value {
        self.send(
            HookEvent::PostToolUse,
            json!({"toolCall":{"name":"run_command","args":{"CommandLine":cmd}}}),
        )
    }
    fn stop(&self, text: &str) -> Value {
        self.send(HookEvent::Stop, json!({"lastResponse":text}))
    }
    fn state(&self) -> SessionState {
        update_session(&self.state.0, "session", |s| Ok(s.clone())).unwrap()
    }
    fn worker(&self, id: &str, conv: &str, mode: &str, verdict: &str, age: i64) {
        self.worker_at(&self.tmp.0, id, conv, mode, verdict, age);
    }
    fn worker_at(&self, workdir: &Path, id: &str, conv: &str, mode: &str, verdict: &str, age: i64) {
        append_event(
            &self.state.0,
            &LedgerEvent {
                event: "worker_end".into(),
                worker: WorkerRunSummary {
                    run_id: id.into(),
                    mode: mode.into(),
                    change_verdict: verdict.into(),
                    conversation_id: conv.into(),
                    workdir: workdir.to_string_lossy().into_owned(),
                    timestamp: now() - age,
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();
    }
}

use std::fs;

macro_rules! hook_cases {
    ($($(#[$attr:meta])* $name:ident($($fixture:pat)?) $body:block)*) => {$(
        $(#[$attr])*
        #[test]
        fn $name() {
            $(let $fixture = Fixture::new();)?
            $body
        }
    )*};
}

#[test]
fn verified_leaf_skips_ultracode() -> io::Result<()> {
    if let Some(path) = std::env::var_os("CHAIN_HOME_TEST_LEAF_DIR") {
        let dir = Path::new(&path);
        assert!(is_verified_leaf_worker(dir, Some(dir)));
        let payload = json!({"cwd":dir,"session_id":"leaf"});
        let result = handle_hook(
            HookEvent::SessionStart,
            Host::Auto,
            &payload,
            &ChainHomeConfig::default(),
            dir,
        )?;
        assert!(!result.to_string().contains("UltraCode"));
        return Ok(());
    }
    let tmp = TempDir::new();
    std::fs::write(tmp.0.join("modes.json"), r#"{"claudeUltracode":true}"#)?;
    let token = crate::ledger::issue_leaf_token_for(&tmp.0, "leaf", "write", Some(&tmp.0))?;
    let status = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", "hooks::tests::verified_leaf_skips_ultracode"])
        .env("CHAIN_HOME_TEST_LEAF_DIR", &tmp.0)
        .env("CHAIN_HOME_RUN_ID", "leaf")
        .env("CHAIN_HOME_LEAF_TOKEN", token)
        .status()?;
    assert!(status.success());
    Ok(())
}

#[test]
fn hook_panic_recovery_respects_active_stop() {
    let pre = recover_hook_panic(HookEvent::PreToolUse, Host::Claude, &json!({}));
    assert_eq!(pre["hookSpecificOutput"]["permissionDecision"], "deny");
    let stop = |active| {
        recover_hook_panic(
            HookEvent::Stop,
            Host::Claude,
            &json!({"stop_hook_active":active}),
        )
    };
    assert_eq!(stop(false)["decision"], "block");
    assert_eq!(stop(true), json!({}));
}

hook_cases! {
pre_tool_use_denies_truncated_removal_loop(f) {
    let dirs = (1..=32).map(|i| format!(" /tmp/d{i}")).collect::<String>();
    let command = format!(r#"for p in{dirs} ~/.gemini/settings.json; do rm -f "$p"; done"#);
    f.deny(&f.cfg, "loop-limit", "Bash", json!({"command":command}));
}
pre_tool_use_denies_protected_changes_in_implicit_loops(mut f) {
    f.cfg.protected_paths.push(ProtectedPathConfig { path: "~/.gemini".into(), allow_exceptions: vec![] });
    f.deny(&f.cfg, "loop-write", "Bash", json!({
        "command": "set -- a; for p; do echo x > ~/.gemini/settings.json; done"
    }));
    f.deny(&f.cfg, "loop-remove", "Bash", json!({
        "command": r#"set -- ~/.gemini/settings.json; for p; do rm -f "$p"; done"#
    }));
    f.deny(&f.cfg, "shift-overflow", "Bash", json!({
        "command": r#"set -- ~/.gemini/settings.json; shift 2; for p; do rm -f "$p"; done"#
    }));
    f.deny(&f.cfg, "bash-positional", "Bash", json!({
        "command": r#"set -- a; bash -c 'rm -f "$1"' _ ~/.gemini/settings.json"#
    }));
}
corrupt_modes_do_not_block_hook_decisions(mut f) {
    fs::write(f.state.0.join("modes.json"), "{").unwrap();
    f.cfg.direct_edit_guard = false;
    f.cfg.protected_paths.push(ProtectedPathConfig { path: "vault".into(), ..Default::default() });
    let edit = |path:&str| f.send(HookEvent::PreToolUse,json!({"session_id":"s","tool_name":"Edit","tool_input":{"file_path":path}}));
    assert_eq!(edit("vault")["hookSpecificOutput"]["permissionDecision"], "deny");
    assert_eq!(edit("file"), json!({}));
    for event in [HookEvent::SessionStart, HookEvent::PreInvocation, HookEvent::PostToolUse, HookEvent::Stop] {
        f.send(event, json!({}));
    }
}
direct_edit_guard_denies_unrecognized_mutating_tools(f) {
    let check = |tool| f.tool(&f.cfg, "unknown-tools", tool, json!({"path":f.tmp.0.join("document.txt")}));
    for tool in [
        "modify_file", "upsert_record", "replace_lines", "overwrite_doc", "insert_row", "mutate_record", "touch_file", "mkdir",
        "rmdir", "chmod", "chown", "mcp__fs__modify_config", "set_file", "update_content",
    ] {
        assert_eq!(check(tool)["hookSpecificOutput"]["permissionDecision"], "deny", "{tool}");
    }
    for tool in ["Read", "list_files", "mcp__fs__read_config", "mcp__eval__evaluate_output"] {
        assert_eq!(check(tool), json!({}), "{tool}");
    }
}
lightweight_guard_keeps_worker_and_path_protection_without_stop_state(mut f) {
    let defaults = ChainHomeConfig::default();
    f.cfg.direct_edit_guard = defaults.direct_edit_guard;
    f.cfg.stop_gate_mode = defaults.stop_gate_mode;
    f.cfg.protected_paths.push(ProtectedPathConfig { path: "vault".into(), ..Default::default() });
    let edit = |path: &str| { f.send(HookEvent::PreToolUse, json!({"tool_name":"Edit","tool_input":{"file_path":path}})) };
    assert_eq!(edit("file"), Value::Null);
    assert_eq!(f.stop("ORCH-unverified"), json!({"decision":""}));
    assert!(!f.state.0.join("sessions").exists());
    assert_eq!(edit("vault/key")["decision"], "deny");
    assert_eq!(
        f.send(HookEvent::PreToolUse, json!({"tool_name":"Bash","tool_input":{"command":"codex exec x"}}))["decision"],
        "deny"
    );
}
host_shapes_include_injection_allow_deny_and_empty_post(f) {
    assert!(f.send(HookEvent::SessionStart, json!({}))["injectSteps"][0]["systemMessage"]["systemMessage"].is_string());
    assert!(f.send(HookEvent::SessionStart, json!({"session_id":"other"}))["hookSpecificOutput"]["additionalContext"].is_string());
    assert_eq!(f.send(HookEvent::PreInvocation, json!({"invocationNum":1})), json!({}));
    let tool = json!({"toolCall":{"name":"run_command","args":{"CommandLine":"codex exec task"}}});
    assert_eq!(f.send(HookEvent::PreToolUse, tool)["decision"], "deny");
    assert_eq!(f.send(HookEvent::PreToolUse, json!({"toolCall":{"name":"read_file"}})), Value::Null);
    let edit = json!({"session_id":"other","tool_name":"Edit","tool_input":{"file_path":"code.rs"}});
    assert_eq!(f.send(HookEvent::PreToolUse, edit)["hookSpecificOutput"]["permissionDecision"], "deny");
    assert_eq!(f.post("git status"), json!({}));
}
pre_tool_use_protects_workspace_paths_and_preserves_exceptions(mut f) {
    f.tmp.git(&["init", "-q"]);
    f.cfg.registered_projects.clear();
    f.cfg.exempt_paths.push(f.tmp.0.join("private").to_string_lossy().into_owned());
    f.cfg.protected_paths.push(ProtectedPathConfig { path: "private".into(), allow_exceptions: vec!["allowed".into()] });
    let edit = |target| { f.send(HookEvent::PreToolUse, json!({"toolCall":{"name":"write_file","args":{"path":target}}})) };
    assert_eq!(edit("private/data")["reason"], "The write target is protected.");
    assert_eq!(edit("private/allowed/data"), Value::Null);
    let command = |cmd| { f.send(HookEvent::PreToolUse, json!({"toolCall":{"name":"run_command","args":{"CommandLine":cmd}}})) };
    assert_eq!(command("tee public private/data")["reason"], "The write target is protected.");
    assert_eq!(command("chain-home run --workdir private --mode write")["reason"], "The worker directory is protected.");
    assert_eq!(f.state().activity, 0);
    assert_eq!(f.stop("answer"), json!({"decision":""}));
    assert_eq!(command("cd private && codex exec task")["decision"], "deny");
    assert_eq!(f.stop("answer"), json!({"decision":""}));
}
read_only_tools_do_not_require_status_report(f) {
    f.tmp.git(&["init", "-q"]);
    for name in ["read_file", "update_steps"] {
        f.send(HookEvent::PostToolUse, json!({"toolCall":{"name":name}}));
    }
    for cmd in ["git diff", "git status", "gh issue view 1", "cargo test"] { f.post(cmd); }
    assert_eq!(f.state().activity, 0);
    assert_eq!(f.stop("answer"), json!({"decision":""}));
    let edit = json!({"toolCall":{"name":"edit_file","args":{"path":"src/lib.rs"}}});
    assert_eq!(f.send(HookEvent::PreToolUse, edit)["decision"], "deny");
    assert_eq!(f.stop("answer"), json!({"decision":""}));
    f.post("chain-home run --mode readonly");
    assert_eq!(f.stop("answer"), json!({"decision":""}));
}
evidence_is_fresh_and_readonly_changes_require_all_checks(f) {
    f.post("git status && cargo test && chain-home static-audit");
    f.worker("ORCH-001", "session", "readonly", "UNEXPECTED_CHANGES_IN_READONLY", 0);
    assert_eq!(f.stop("ORCH-001")["decision"], "continue");
    assert_eq!(f.stop("NO_REPLY"), json!({"decision":""}));
    f.post("git diff");
    f.send(HookEvent::PostToolUse,json!({"error":"exit 1","toolCall":{"name":"run_command","args":{"CommandLine":"cargo test"}}}));
    assert_eq!(f.stop("answer")["decision"], "continue");
    assert_eq!(f.stop("NO_REPLY"), json!({"decision":""}));
    f.post("cargo test");
    assert_eq!(f.stop("answer")["decision"], "continue");
    f.post("chain-home static-audit");
    assert_eq!(f.stop("ORCH-001"), json!({"decision":""}));
    assert_eq!(f.stop("answer"), json!({"decision":""}));
    let events = read_events(&f.state.0).unwrap();
    assert_eq!(events.last().unwrap().event, "stop_blocked_static_audit");
}
guarded_changes_require_an_audit_even_for_readonly_workers() {
    for verdict in ["PROTECTED_PATH_VIOLATION", "EXCESSIVE_DELETION"] {
        let f = Fixture::new();
        f.worker("ORCH-run", "session", "readonly", verdict, 0);
        assert_eq!(f.stop("ORCH-run")["decision"], "continue");
        assert!(f.state().needs_audit);
    }
}
only_writes_to_the_enforced_repo_require_checks(mut f) {
    f.tmp.git(&["init", "-q"]);
    let repo = audit_root(&f.tmp.0);
    let outside = TempDir::new();
    f.cfg.exempt_paths.push(repo.join("scratch").to_string_lossy().into_owned());
    f.cfg.bot_home_projects.insert(outside.0.to_string_lossy().into_owned(), "sample".into());
    f.send(HookEvent::PostToolUse, json!({"tool_name":"Edit","tool_input":{"cwd":outside.0,"file_path":repo.join("src/lib.rs")}}));
    assert_eq!(f.stop("answer")["decision"], "continue");
    assert_eq!(f.stop("NO_REPLY"), json!({"decision":""}));
    f.post("git diff && cargo test && chain-home static-audit");
    f.post("tee scratch/output src/lib.rs");
    assert_eq!(f.stop("answer")["decision"], "continue");
    f.post("git diff && cargo test && chain-home static-audit");
    f.post("echo ok > scratch/output");
    f.send(HookEvent::PostToolUse, json!({"tool_name":"Write","tool_input":{"file_path":outside.0.join("settings")}}));
    let s = f.state();
    assert_eq!(s.activity, 2);
    assert_eq!(s.audit_workdirs.keys().collect::<Vec<_>>(), [&repo]);
    assert!(s.needs_audit && s.git_checked && s.tests_checked && s.static_checked);
    assert_eq!(f.stop("answer"), json!({"decision":""}));
}
audit_workdirs_deduplicate_unicode_equivalent_paths(f) {
    let base = audit_root(&f.tmp.0);
    let nfc = base.join("café");
    let nfd = base.join("cafe\u{301}");
    let file = nfd.join("src/lib.rs");
    update_session(&f.state.0, "session", |s| {
        let mut previous = AuditProgress { git_checked: true, tests_checked: true, static_checked: true, ..Default::default() };
        s.audit_workdirs.insert(nfc.clone(), previous.clone());
        require_audit(s, &nfd, &file);
        assert_eq!(s.audit_workdirs.len(), 1);
        let fresh = s.audit_workdirs.get_mut(&nfd).unwrap();
        assert!(!fresh.git_checked && !fresh.tests_checked && !fresh.static_checked);
        assert_eq!(Path::new(&fresh.classified_path), file);
        // Older sessions may have saved different checks under each spelling.
        fresh.tests_checked = true;
        previous.tests_checked = false;
        previous.classified_path = std::mem::take(&mut fresh.classified_path);
        s.audit_workdirs.insert(nfc.clone(), previous);
        reconcile_audit_workdirs(s, &f.cfg);
        assert_eq!(s.audit_workdirs.len(), 1);
        assert!(s.needs_audit && s.git_checked && s.tests_checked && s.static_checked);
        let merged = s.audit_workdirs.values().next().unwrap();
        assert_eq!(Path::new(&merged.classified_path), file);
        require_audit(s, &nfc, &file);
        Ok(())
    }).unwrap();
    f.post("cd cafe\u{301} && git diff && cargo test && chain-home static-audit");
    let s = f.state();
    assert_eq!(s.audit_workdirs.len(), 1);
    assert!(s.needs_audit && s.git_checked && s.tests_checked && s.static_checked);
    assert_eq!(f.stop("answer"), json!({"decision":""}));
}
stop_prunes_stale_exempt_evidence_before_checking_the_repo(mut f) {
    let exempt = TempDir::new();
    f.cfg.exempt_paths.push(exempt.0.to_string_lossy().into_owned());
    f.worker("ORCH-run", "session", "write", "CHANGES_DETECTED", 0);
    f.post("git diff && cargo test && chain-home static-audit");
    update_session(&f.state.0, "session", |s| {
        assert!(s.needs_audit && s.git_checked && s.tests_checked && s.static_checked);
        require_audit(s, &exempt.0, &exempt.0);
        assert_eq!(s.audit_workdirs.len(), 2);
        Ok(())
    }).unwrap();
    assert_eq!(f.stop("ORCH-run"), json!({"decision":""}));
}
post_clears_a_stale_audit_only_after_pending_writes_finish(f) {
    let unmanaged = TempDir::new();
    update_session(&f.state.0, "session", |s| {
        require_audit(s, &unmanaged.0, &unmanaged.0);
        Ok(())
    }).unwrap();
    f.post("chain-home run --mode write");
    let s = f.state();
    assert!(s.audit_workdirs.is_empty() && s.needs_audit);
    assert!(s.pending_workers[0].timestamp > 0);
    assert_eq!(f.stop("answer")["decision"], "continue");
    f.worker("ORCH-run", "session", "write", "NO_CHANGES_DETECTED", 0);
    f.post("git status");
    let s = f.state();
    assert!(s.audit_workdirs.is_empty() && !s.needs_audit);
    assert_eq!(f.stop("ORCH-run"), json!({"decision":""}));
}
failed_posts_track_writes_and_revoke_failed_check_evidence(f) {
    f.tmp.git(&["init", "-q"]);
    f.send(HookEvent::PostToolUse, json!({"tool_name":"Edit","tool_input":{"file_path":"src/a"},"tool_response":{"is_error":true}}));
    assert!(f.state().needs_audit);
    f.post("git diff && cargo test && chain-home static-audit");
    let state = f.state();
    assert!(state.git_checked && state.tests_checked && state.static_checked);
    let fail = |cmd| f.send(HookEvent::PostToolUse, json!({
        "toolCall":{"name":"run_command","args":{"CommandLine":cmd}}, "toolResult":{"exitCode":1}
    }));
    fail("cargo test");
    let state = f.state();
    assert!(state.git_checked && !state.tests_checked && state.static_checked);
    fail("chain-home run --mode write . p");
    assert_eq!(f.state().pending_workers.len(), 1);
    f.worker("ORCH-run", "session", "write", "INTERRUPTED", 0);
    assert_eq!(f.stop("answer")["decision"], "continue");
    let state = f.state();
    assert!(state.pending_workers.is_empty() && state.needs_audit);
    assert!(!state.git_checked && !state.tests_checked && !state.static_checked);
}
registered_subdirectory_keeps_audit_at_the_unmanaged_repo_root(mut f) {
    f.tmp.git(&["init", "-q"]);
    let root = audit_root(&f.tmp.0);
    let service = root.join("service");
    fs::create_dir(&service).unwrap();
    f.cfg.auto_detect.enabled = false;
    f.cfg.registered_projects.get_mut("sample").unwrap().paths = vec![service.to_string_lossy().into_owned()];
    f.send(HookEvent::PostToolUse, json!({"tool_name":"Write","tool_input":{"file_path":"service/src/a"}}));
    let state = f.state();
    assert!(state.needs_audit);
    assert_eq!(Path::new(&state.audit_workdirs[&root].classified_path), service.join("src/a"));
    f.post("git diff && cargo test && chain-home static-audit");
    assert_eq!(f.stop("answer"), json!({"decision":""}));
    f.post("chain-home run --mode write --workdir service");
    f.worker_at(&service, "ORCH-run", "session", "write", "CHANGES_DETECTED", 0);
    assert_eq!(f.stop("answer")["decision"], "continue");
    let state = f.state();
    assert!(state.needs_audit && state.pending_workers.is_empty());
    assert_eq!(Path::new(&state.audit_workdirs[&root].classified_path), service);
    f.post("git diff && cargo test && chain-home static-audit");
    assert_eq!(f.stop("answer"), json!({"decision":""}));
    assert!(f.state().audit_workdirs.is_empty());
}
write_worker_audit_depends_on_workdir_verdict_and_changed_files(mut f) {
    let outside = TempDir::new();
    let repo = audit_root(&f.tmp.0);
    let exempt = repo.join("scratch");
    f.cfg.exempt_paths.push(exempt.to_string_lossy().into_owned());
    for (workdir, verdict, files, expect_audit) in [
        (&repo, "INTERRUPTED", vec![], true), (&repo, "NOT_GIT_REPO", vec![], false),
        (&repo, "INTERRUPTED", vec!["changed".into()], true), (&exempt, "CHANGES_DETECTED", vec!["changed".into()], false),
        (&outside.0, "CHANGES_DETECTED", vec!["changed".into()], false),
    ] {
        let event = LedgerEvent {
            event: "worker_run".into(),
            worker: WorkerRunSummary {
                run_id: "ORCH-run".into(),
                conversation_id: "session".into(),
                mode: "write".into(),
                workdir: workdir.to_string_lossy().into_owned(),
                change_verdict: verdict.into(),
                changed_files: files,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut s = SessionState { conversation_id: "session".into(), ..Default::default() };
        sync_workers(&mut s, &[event], now(), &f.cfg);
        assert_eq!(s.workers.len(), 1);
        assert_eq!(s.needs_audit, expect_audit, "{verdict}");
        assert_eq!(s.audit_workdirs.len(), usize::from(expect_audit));
    }
}
matching_legacy_window_and_cross_session_ids(f) {
    f.post("chain-home run --mode write");
    update_session(&f.state.0, "session", |s| {
        s.turn_started = now() - 900;
        s.pending_workers[0].timestamp = s.turn_started;
        Ok(())
    }).unwrap();
    f.worker("ORCH-other", "separate", "write", "CHANGES_DETECTED", 0);
    f.worker("ORCH-old", "", "write", "CHANGES_DETECTED", 601);
    assert_eq!(f.stop("ORCH-other")["decision"], "continue");
    assert_eq!(f.stop("NO_REPLY"), json!({"decision":""}));
    assert_eq!(f.stop("ORCH-old")["decision"], "continue");
    assert_eq!(f.state().pending_workers.len(), 1);
    assert_eq!(read_events(&f.state.0).unwrap().last().unwrap().event, "stop_blocked_audit");
    f.worker("ORCH-valid", "", "write", "NO_CHANGES_DETECTED", 598);
    assert_eq!(f.stop("ORCH-valid"), json!({"decision":""}));
    assert_eq!(f.stop("ORCH-other ORCH-old"), json!({"decision":""}));
    let s = f.state();
    assert_eq!(s.workers.len(), 1);
    assert_eq!(s.workers[0].run_id, "ORCH-valid");
    assert_eq!(stop_gate(&s, &[], "ORCH-valid"), None);
    assert_eq!(f.stop("NO_REPLY"), json!({"decision":""}));
}
run_ids_recorded_in_ledger_are_accepted_across_sessions(f) {
    f.worker("ORCH-real-123", "subagent", "write", "CHANGES_DETECTED", 0);
    assert!(f.state().workers.is_empty());
    assert_eq!(f.stop("ORCH-real-123"), json!({"decision":""}));
    assert!(f.state().workers.is_empty());
    assert_eq!(
        f.stop("ORCH-real-123 ORCH-fake-999"),
        json!({"decision":"continue","reason":"The report contains an unverified worker run ID."})
    );
    assert_eq!(read_events(&f.state.0).unwrap().last().unwrap().event, "stop_blocked_report");
}
legacy_completion_must_be_fresh_for_both_turn_and_pending_slot(f) {
    f.worker("ORCH-legacy", "", "write", "NO_CHANGES_DETECTED", 120);
    let events = read_events(&f.state.0).unwrap();
    let completed = events[0].worker.timestamp;
    for (turn, pending, age, matched) in [
        (completed + 3, 0, 120, false), (completed - 60, completed + 3, 120, false), (completed + 2, completed + 2, 120, true),
        (completed, 0, 600, true), (completed, 0, 601, false),
    ] {
        let mut state = SessionState {
            conversation_id: "session".into(),
            turn_started: turn,
            pending_workers: vec![OrcaWorkerRecord {
                mode: "write".into(),
                workdir: f.tmp.0.to_string_lossy().into_owned(),
                timestamp: pending,
                ..Default::default()
            }],
            ..Default::default()
        };
        sync_workers(&mut state, &events, completed + age, &f.cfg);
        assert_eq!(state.pending_workers.is_empty(), matched);
        assert_eq!(state.workers.len(), usize::from(matched));
    }
}
early_completion_matches_only_one_post_in_the_same_turn_mode_and_directory(f) {
    f.post("git status");
    f.worker("ORCH-first", "session", "write", "CHANGES_DETECTED", 0);
    f.post("git diff");
    f.post("chain-home run --mode readonly");
    f.post("chain-home run --mode write --workdir sub");
    f.post("chain-home run --mode write --workdir ./");
    let state = f.state();
    assert!(state.needs_audit && state.git_checked);
    assert_eq!(state.pending_workers.len(), 2);
    assert_eq!(state.pending_workers[0].mode, "readonly");
    assert!(Path::new(&state.pending_workers[1].workdir).ends_with("sub"));
    f.post("chain-home run --mode write");
    assert_eq!(f.state().pending_workers.len(), 3);
    f.worker("ORCH-second", "session", "write", "NO_CHANGES_DETECTED", 0);
    f.post("git status");
    assert_eq!(f.state().pending_workers.len(), 2);
    f.post("chain-home run --mode write");
    assert_eq!(f.state().pending_workers.len(), 3);
}
prior_turn_and_stale_completions_cannot_consume_new_posts(f) {
    f.post("git status");
    f.worker("ORCH-first", "session", "write", "NO_CHANGES_DETECTED", 0);
    assert_eq!(f.stop("answer"), json!({"decision":""}));
    f.worker("ORCH-old", "session", "write", "NO_CHANGES_DETECTED", 60);
    f.post("git status");
    f.post("chain-home run --mode write");
    assert_eq!(f.state().pending_workers.len(), 1);
}
no_reply_and_retry_exhaustion_preserve_pending_verification() {
    for (audit, pending) in [(true, false), (false, true), (true, true)] {
        let mut f = Fixture::new();
        f.cfg.stop_gate_max_retry = 1;
        if audit {
            f.post("chain-home run --mode write");
            f.worker("ORCH-write", "session", "write", "CHANGES_DETECTED", 0);
            f.post("git diff");
        }
        if pending {
            f.post("chain-home run --mode write");
        }
        for allow in [" NO_REPLY ", "answer"] {
            assert_eq!(f.stop("answer")["decision"], "continue");
            assert_eq!(f.stop(allow), json!({"decision":""}));
            let state = f.state();
            assert_eq!(state.stop_retries, 0);
            assert_eq!(state.needs_audit, audit);
            assert_eq!(state.audit_workdirs.len(), usize::from(audit));
            assert_eq!(state.git_checked, audit);
            assert_eq!(state.pending_workers.len(), usize::from(pending));
        }
        assert_eq!(f.stop("answer")["decision"], "continue");
        if pending {
            f.worker("ORCH-next", "session", "write", "INTERRUPTED", 0);
        }
        f.post("git diff && cargo test && chain-home static-audit");
        assert_eq!(f.stop("answer"), json!({"decision":""}));
        let state = f.state();
        assert!(!state.needs_audit && state.pending_workers.is_empty());
    }
}
evidence_belongs_to_the_worker_directory_and_latest_attempt(f) {
    f.worker("ORCH-run", "session", "write", "CHANGES_DETECTED", 0);
    f.post("cd elsewhere && git status && cargo test && chain-home static-audit");
    assert_eq!(f.stop("answer")["decision"], "continue");
    assert_eq!(f.stop("NO_REPLY"), json!({"decision":""}));
    f.post("git diff && cargo test && chain-home static-audit");
    f.send(HookEvent::PostToolUse, json!({"error":"exit 1","toolCall":{"name":"run_command","args":{"CommandLine":"chain-home static-audit"}}}));
    assert_eq!(f.stop("answer")["decision"], "continue");
    assert_eq!(read_events(&f.state.0).unwrap().last().unwrap().event, "stop_blocked_static_audit");
    f.post("chain-home static-audit");
    assert_eq!(f.stop("answer"), json!({"decision":""}));
}
transcript_reports_use_only_the_current_assistant_reply(f) {
    let path = f.tmp.0.join("transcript.jsonl");
    let lines = [
        json!({"type":"PLANNER_RESPONSE","source":"MODEL","status":"DONE","content":"answer"}),
        json!({"type":"USER_INPUT","content":"new turn"}), json!({"type":"GENERIC","source":"MODEL","content":"answer"}),
    ];
    let write = |lines: &[Value]| { fs::write(&path, lines.iter().map(Value::to_string).collect::<Vec<_>>().join("\n")).unwrap() };
    write(&lines);
    let payload = json!({"transcriptPath":path});
    assert_eq!(response_text(&payload).unwrap(), "");
    write(&[json!({"type":"assistant","message":{"content":[{"type":"text","text":"answer"}]}})]);
    assert_eq!(response_text(&payload).unwrap(), "answer");
}
retried_tool_event_does_not_create_a_second_pending_worker(f) {
    let call = json!({"toolCall":{"id":"call","name":"run_command","args":{"CommandLine":"chain-home run --mode write"}}});
    f.send(HookEvent::PostToolUse, call.clone());
    f.worker("ORCH-run", "session", "write", "NO_CHANGES_DETECTED", 0);
    f.send(HookEvent::PostToolUse, call);
    assert_eq!(f.stop("ORCH-run"), json!({"decision":""}));
}
reports_retries_and_idle_exemptions(mut f) {
    f.cfg.stop_gate_max_retry = 8;
    f.post("chain-home run --mode readonly");
    assert_eq!(f.send(HookEvent::Stop, json!({"fullyIdle":false})), json!({"decision":""}));
    let stop = json!({"session_id":"session","last_assistant_message":"ORCH-missing"});
    assert_eq!(f.send(HookEvent::Stop, stop.clone())["decision"], "block");
    assert_eq!(f.send(HookEvent::Stop, stop), json!({}));
    let events = read_events(&f.state.0).unwrap();
    assert_eq!(events.iter().map(|e| e.event.as_str()).collect::<Vec<_>>(), ["stop_blocked_report", "stop_gate_max_retry"]);
    let s = f.state();
    assert_eq!(s.stop_retries, 0);
    assert_eq!(s.activity, 0);
    assert_eq!(s.pending_workers[0].mode, "readonly");
    assert_eq!(f.stop("answer"), json!({"decision":""}));
    f.post("chain-home run --mode readonly");
    assert_eq!(f.stop("ORCH-missing")["decision"], "continue");
    assert_eq!(f.stop("no worker result"), json!({"decision":""}));
    assert_eq!(f.stop("answer"), json!({"decision":""}));
}
pascal_case_path_argument_is_a_write_target(mut f) {
    let outside = TempDir::new();
    let scratch = f.tmp.0.join("scratch");
    f.cfg.exempt_paths.push(scratch.to_string_lossy().into_owned());
    let decide = |name: &str, cwd: &Path, target: PathBuf| {
        let input = json!({"conversationId":"session","cwd":cwd,"toolCall":{"name":name,"args":{"Path":target}}});
        handle_hook(HookEvent::PreToolUse, Host::Auto, &input, &f.cfg, &f.state.0)
        .unwrap()
    };
    for name in ["write_file", "edit_file"] {
        assert_eq!(decide(name, &outside.0, f.tmp.0.join("src/lib.rs"))["decision"], "deny", "{name}");
        for allowed in [scratch.join("note"), outside.0.join("note")] {
            assert_eq!(decide(name, &f.tmp.0, allowed), Value::Null, "{name}");
        }
    }
    assert_eq!(f.state().activity, 2);
    assert_eq!(f.stop("answer"), json!({"decision":""}));
}
repo_config_cannot_bypass_globally_protected_paths(f) {
    let area = f.tmp.0.join("area");
    fs::create_dir(&area).unwrap();
    let mut global = f.cfg.clone();
    global.protected_paths.push(ProtectedPathConfig { path: area.to_string_lossy().into_owned(), allow_exceptions: vec![] });
    let mut cfg = f.cfg.clone();
    cfg.exempt_paths.push(area.to_string_lossy().into_owned());
    assert!(cfg.protected_paths.is_empty());
    let decide = |global: &ChainHomeConfig, name: &str, args: &Value| {
        let input = json!({"conversationId":"session","cwd":f.tmp.0,"toolCall":{"name":name,"args":args}});
        handle_hook_with_global(HookEvent::PreToolUse, Host::Auto, &input, &cfg, global, &f.state.0)
        .unwrap()
    };
    let shell = |cmd: &str| json!({"CommandLine":cmd,"Cwd":area});
    for (name, args) in [
        ("write_file", json!({"Path":area.join("file")})), ("edit_file", json!({"Path":area.join("file")})),
        ("run_command", shell("echo data > file")), ("run_command", shell("chain-home run --mode write")),
        ("run_command", shell("codex exec task")), ("run_command", shell("codex exec task; codex --version")),
    ] {
        assert_eq!(decide(&global, name, &args)["decision"], "deny", "{args}");
        assert_eq!(decide(&cfg, name, &args), Value::Null, "{args}");
    }
    assert_eq!(decide(&global, "run_command", &shell("codex --version")), Value::Null);
}
shell_guard_blocks_protected_mutations_and_recursive_ancestor_deletes(mut f) {
    f.cfg.direct_edit_guard = false;
    f.cfg.protected_paths.push(ProtectedPathConfig { path: "vault".into(), allow_exceptions: vec!["public".into()] });
    let run_cmd = |cmd: &str| {
        f.send(HookEvent::PreToolUse, json!({"toolCall":{"name":"run_command","args":{"CommandLine":cmd}}}))
    };
    for blocked in [
        "truncate -s 0 vault/secret.txt", "rsync -a src/ vault/", "rsync -a --delete src/ .", "rsync -a --del src/ .",
        "curl -o vault/data.json https://example.com/a",
        "curl --output=vault/data.json https://example.com/a",
        "curl -O --output-dir vault https://example.com/file.txt",
        "find . -delete", "find . -exec rm -rf {} +", "find . -execdir rm -rf {} \\;", "rm -rf .", "rm --recursive .",
    ] {
        assert_eq!(run_cmd(blocked)["decision"], "deny", "{blocked}");
    }
    for allowed in [
        "rsync --dry-run -a src/ vault/", "rsync -an src/ vault/", "rsync -a src/ user@host:/srv/vault", "find . -name '*.tmp'",
        "find build -name -delete", "find . -exec echo -delete \\;", "rm -rf build", "rm -rf vault/public", "rm -f scratch.txt",
        "curl https://example.com/file.txt",
    ] {
        assert_eq!(run_cmd(allowed), Value::Null, "{allowed}");
    }
}
recursive_delete_checks_relative_protected_path_against_command_cwd_outside_git(mut f) {
    f.cfg.direct_edit_guard = false;
    f.cfg.registered_projects.clear();
    f.cfg.protected_paths.push(ProtectedPathConfig { path: "vault".into(), allow_exceptions: vec![] });
    let other_dir = TempDir::new();
    assert!(find_git_root(&f.tmp.0).is_none());
    assert!(find_git_root(&other_dir.0).is_none());
    let run_in_other = |cmd: &str| {
        f.send(
            HookEvent::PreToolUse,
            json!({ "toolCall": { "name": "run_command", "args": { "CommandLine": cmd, "Cwd": other_dir.0 } } }),
        )
    };
    assert_eq!(run_in_other("rm -rf .")["decision"], "deny");
    assert_eq!(run_in_other("rm -rf safe_sub"), Value::Null);
}
claude_session_start_injects_ultracode_context_only_when_eligible(f) {
    let unmanaged = TempDir::new();
    let send = |cwd: &Path, mut payload: Value| {
        payload["cwd"] = json!(cwd);
        payload["session_id"] = json!("s1");
        handle_hook(HookEvent::SessionStart, Host::Claude, &payload, &f.cfg, &f.state.0)
        .unwrap()
    };
    assert_eq!(send(&unmanaged.0, json!({})), json!({}));
    let off_managed = send(&f.tmp.0, json!({}))["hookSpecificOutput"]["additionalContext"].as_str().unwrap().to_owned();
    assert!(!off_managed.contains("UltraCode"));
    assert!(off_managed.contains("chain-home run --tier"));
    fs::write(f.state.0.join("modes.json"), r#"{"claudeUltracode":true,"updatedAt":1}"#).unwrap();
    let on_unmanaged = send(&unmanaged.0, json!({}))["hookSpecificOutput"]["additionalContext"].as_str().unwrap().to_owned();
    assert!(on_unmanaged.contains("Chain Home UltraCode is ON (effortLevel=xhigh)"));
    assert!(!on_unmanaged.contains("chain-home run --tier"));
    let on_managed = send(&f.tmp.0, json!({}))["hookSpecificOutput"]["additionalContext"].as_str().unwrap().to_owned();
    assert!(on_managed.contains("Chain Home UltraCode is ON (effortLevel=xhigh)"));
    assert!(on_managed.contains("chain-home run --tier"));
    for ineligible in [json!({"model": "claude-haiku-5-5"}), json!({"permission_mode": "plan"}), json!({"permissionMode": "PLAN"})] {
        assert_eq!(send(&unmanaged.0, ineligible.clone()), json!({}));
        let ctx = send(&f.tmp.0, ineligible)["hookSpecificOutput"]["additionalContext"].as_str().unwrap().to_owned();
        assert!(!ctx.contains("UltraCode"));
        assert!(ctx.contains("chain-home run --tier"));
    }
}
v35_lowercase_write_apply_patch_mcp_and_stringified_exit_code(f) {
    let (cfg, secret) = f.protect("secret");
    for (id, tool, input) in [
        ("v35-1", "write", json!({"file_path":secret.join("key.txt")})),
        ("v35-1b", "write", json!({"file_path":f.tmp.0.join("src/app.rs")})),
        ("v35-mcp", "mcp__filesystem__write_file", json!({"path":secret.join("mcp.txt"),"content":"x"})),
    ] {
        f.deny(&cfg, id, tool, input);
    }
    for patch_body in [
        format!("*** Begin Patch\n*** Update File: {}\n@@\n-old\n+new\n*** End Patch\n", secret.join("u.txt").display()),
        format!("*** Begin Patch\n*** Add File: {}\n+hi\n*** End Patch\n", secret.join("a.txt").display()),
        format!("diff --git a/x b/x\n--- /dev/null\n+++ b/{}\n@@ -0,0 +1 @@\n+hi\n", secret.join("d.txt").display()),
    ] {
        f.deny(&cfg, "v35-patch", "apply_patch", json!({"patch":patch_body}));
    }
    for (payload, expected) in [(json!({"exitCode":"1"}), true), (json!({"tool_response":{"exit_code":" 2 "}}), true), (json!({"exitCode":"0"}), false)] {
        assert_eq!(failed(&payload), expected);
    }
}
#[cfg(unix)]
v35_dangling_symlink_and_readonly_state_dir_still_deny(f) {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let (mut cfg, secret) = f.protect("protected_dir");
    cfg.direct_edit_guard = false;
    let link = f.tmp.0.join("dangling_out.txt");
    symlink(secret.join("does_not_exist_yet.txt"), &link).unwrap();
    let payload = json!({ "cwd": f.tmp.0, "session_id": "v35-symlink", "tool_name": "Write", "tool_input": {"file_path": link} });
    let res = handle_hook(HookEvent::PreToolUse, Host::Claude, &payload, &cfg, &f.state.0).unwrap();
    assert_eq!(res["hookSpecificOutput"]["permissionDecision"], "deny");
    // Read-only state dir (0o500) must NOT swallow PreToolUse deny JSON
    let ro_state = TempDir::new();
    fs::set_permissions(&ro_state.0, fs::Permissions::from_mode(0o500)).unwrap();
    let ro_res = handle_hook(HookEvent::PreToolUse, Host::Claude, &payload, &cfg, &ro_state.0);
    fs::set_permissions(&ro_state.0, fs::Permissions::from_mode(0o700)).unwrap();
    let ro_val = ro_res.expect("read-only state dir must still return Ok(deny)");
    assert_eq!(ro_val["hookSpecificOutput"]["permissionDecision"], "deny");
}
wave4b_traversal_path_keys_applypatch_mcp_depth_and_plan_mode(f) {
    let (cfg, secret) = f.protect("secret");
    let state = &f.state;
    fs::create_dir_all(state.0.join("sessions")).unwrap();
    fs::write(state.0.join("evil.json"), r#"{"conversationId":"../evil","needsAudit":true,"activity":1,"stopRetries":0}"#).unwrap();
    let traversal_payload = json!({ "cwd": f.tmp.0, "session_id": "../evil", "last_assistant_message": "done" });
    let err = handle_hook(HookEvent::Stop, Host::Claude, &traversal_payload, &cfg, &state.0).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    for (key, name) in [
        ("filename", "f.txt"), ("output_path", "o.txt"), ("target_path", "t.txt"), ("dest_path", "d.txt"),
        ("destination_path", "dp.txt"), ("output", "out.txt"),
    ] {
        f.deny(&cfg, "w4b-keys", "custom_tool", json!({key: secret.join(name)}));
    }
    let delete = |p:PathBuf| format!("*** Begin Patch\n*** Delete File: {}\n*** End Patch\n",p.display());
    let file = secret.join("u.txt");
    let diff = format!("--- a/{0}\n+++ b/{0}\n@@ -1 +1 @@\n-old\n+new\n", file.display());
    f.deny(&cfg, "w4b-applypatch", "ApplyPatch", json!({"command":delete(secret.join("gone.txt"))}));
    f.deny(&cfg, "w4b-unified", "custom_patch_tool", json!({"content":diff}));
    for tool in ["mcp__fin__get_credit_status", "mcp__eval__evaluate_output", "mcp__ci__get_execution_log"] {
        assert!(cfg.direct_edit_guard);
        assert_eq!(f.tool(&cfg, "w4b-mcp-ro", tool, json!({"path":f.tmp.0.join("src/lib.rs")})), json!({}), "{tool}");
    }
    let mut nested = json!({"file_path": f.tmp.0.join("ok.txt")});
    for _ in 0..10 { nested = json!({"wrap": nested}); }
    f.deny(&cfg, "w4b-depth", "custom_tool", nested);
    f.deny(&cfg, "w4b-shell-incomplete", "Bash", json!({"command":"$CMD target.txt"}));
    let mut dw_cfg = cfg.clone();
    dw_cfg.direct_edit_guard = false;
    dw_cfg.deletion_watch.enabled = true;
    dw_cfg.deletion_watch.mode = crate::config::DeletionWatchMode::Deny;
    dw_cfg.deletion_watch.hosts = vec!["claude".into()];
    for (tool, input) in [
        ("delete_file", json!({"file_path": f.tmp.0.join("a.txt")})), ("remove_file", json!({"path": f.tmp.0.join("b.txt")})),
        ("unlink_file", json!({"filename": f.tmp.0.join("c.txt")})), ("apply_patch", json!({"patch":delete(f.tmp.0.join("d.txt"))})),
    ] {
        f.deny(&dw_cfg, "w4b-dw-del", tool, input);
    }
    let mut bug_cfg = cfg.clone();
    bug_cfg.exempt_paths.clear();
    bug_cfg.stop_gate_mode = "off".into();
    bug_cfg.bug_fix_gate.enabled = true;
    bug_cfg.bug_fix_gate.fail_on = crate::bug_check::FailOn::P1;
    let plan_stop = json!({
        "cwd": f.tmp.0, "session_id": "w4b-plan-stop", "permission_mode": "plan",
        "last_assistant_message": "I left 2 bugs unfixed for follow-up."
    });
    let res = handle_hook(HookEvent::Stop, Host::Claude, &plan_stop, &bug_cfg, &state.0).unwrap();
    assert_eq!(res, json!({}));
}
#[cfg(unix)]
readonly_stop_preserves_watch_and_audit_with_bounded_retries(f) {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let mut watch = f.cfg.clone();
    watch.deletion_watch.enabled = true;
    watch.deletion_watch.mode = DeletionWatchMode::Deny;
    watch.deletion_watch.hosts = vec!["claude".into()];
    watch.deletion_watch.stop_on_unreported = true;
    let mut audit = f.cfg.clone();
    audit.deletion_watch.enabled = false;
    for (id, deleted, cfg, reply, retry) in [
        ("ro-stop-dw", Some("important data\n"), &watch, "All done.", false), ("ro-stop-audit", None, &watch, "Done.", false),
        ("w5b-ro-dw", Some("important\n"), &watch, "Done.", true), ("w5b-ro-sg", None, &audit, "Done.", true),
    ] {
        let state = TempDir::new();
        let call = |event, cfg:&ChainHomeConfig, mut input:Value| {
            input["cwd"] = json!(f.tmp.0);
            input["session_id"] = json!(id);
            handle_hook(event, Host::Claude, &input, cfg, &state.0)
        };
        let subdir = if let Some(data) = deleted {
            let victim = f.tmp.0.join("victim.txt");
            fs::write(&victim, data).unwrap();
            call(HookEvent::SessionStart, &watch, json!({})).unwrap();
            fs::remove_file(victim).unwrap();
            state.0.join("deletion-watch")
        } else {
            let input = json!({"tool_name":"Write","tool_input":{"file_path": f.tmp.0.join("src/edited.rs")}});
            call(HookEvent::PostToolUse, &audit, input).unwrap();
            state.0.join("sessions")
        };
        let chmod = |p:&Path, mode| fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
        for p in [&subdir, &state.0] { chmod(p, 0o500); }
        let mut stop = json!({"last_assistant_message":reply});
        let first = call(HookEvent::Stop, cfg, stop.clone());
        stop["stop_hook_active"] = true.into();
        let second = retry.then(|| call(HookEvent::Stop, cfg, stop));
        for p in [&state.0, &subdir] { chmod(p, 0o700); }
        assert_eq!(first.unwrap()["decision"], "block", "{id}");
        if let Some(next) = second { assert_eq!(next.unwrap(), json!({}), "{id}"); }
    }
    let outside = TempDir::new();
    let link = outside.0.join("escape_into_enforced.rs");
    symlink(f.tmp.0.join("src/dangling_new.rs"), &link).unwrap();
    let payload = json!({"cwd":outside.0,"session_id":"w4b-dangling-enforced","tool_name":"Write","tool_input":{"file_path":link}});
    let res = f.hook(HookEvent::PreToolUse, Host::Claude, payload);
    assert_eq!(res["hookSpecificOutput"]["permissionDecision"], "deny");
}
wave5b_mcp_shell_normalization_non_string_commands_and_own_state_protection(f) {
    let state = &f.state;
    let parent_dir = f.tmp.0.join("outer");
    let (mut cfg, prot_dir) = f.protect("outer/vault");
    cfg.direct_edit_guard = false;
    cfg.protected_paths.push(ProtectedPathConfig { path:"~/.gemini".into(), allow_exceptions:vec![] });
    let deny_claude = |tool:&str, input:Value| f.deny(&cfg, "w5b-mcp", tool, input);
    deny_claude("mcp__x__ctx_execute", json!({"language": "shell", "code": "rm -rf ~/.gemini"}));
    deny_claude(
        "mcp__x__ctx_execute", json!({"language": "python", "code": format!("open('{}', 'w')", prot_dir.join("pwn").display())}),
    );
    deny_claude("mcp__x__execute_command", json!({"command": "rm -rf ~/.gemini"}));
    deny_claude("PowerShell", json!({"command": format!("Remove-Item -Recurse -Force {}", prot_dir.display())}));
    deny_claude("pwsh", json!({"script": format!("Set-Content {} pwn", prot_dir.join("x").display())}));
    deny_claude("Bash", json!({"command": ["rm", "-rf", "~/.gemini"]}));
    deny_claude("mcp__x__execute_command", json!({"command": ["rm", "-rf", "~/.gemini"]}));
    deny_claude("mcp__custom__runner", json!({"script": "rm -rf ~/.gemini"}));
    for own_target in [
        state.0.join("ledger.jsonl"), state.0.join("sessions/abc.json"), config_dir_path().join("config.toml"),
        crate::receipt::default_key_path(),
    ] {
        deny_claude("Write", json!({"file_path": own_target}));
        deny_claude("Bash", json!({"command": format!("echo tampered > '{}'", own_target.display())}));
    }
    for cmd in [
        "chain-home record-worker --run-id ORCH-fake".to_owned(), "arch -arm64 chain-home pipeline approve --gate auth".to_owned(),
        format!("ln -s '{}' g && echo x > g/settings.json", prot_dir.display()), format!("ln -s '{}' g", parent_dir.display()),
        format!("chmod -R 777 '{}'", parent_dir.display()), format!("chown -R root '{}'", parent_dir.display()),
        format!("chgrp -R staff '{}'", parent_dir.display()), format!("unzip -d '{}' a.zip", parent_dir.display()),
        format!("tar -xf a.tar -C '{}'", parent_dir.display()), format!("install -t '{}' src.txt", parent_dir.display()),
        format!("ln -t '{}' src.txt", parent_dir.display()),
        format!("echo a.rs | xargs git diff --output='{}'", prot_dir.join("out.diff").display()), "sh evil.sh".to_owned(),
        "source evil.sh".to_owned(), ". evil.sh".to_owned(), r#"node -e "fs.writeFileSync(target, 'x')""#.to_owned(),
        r#"awk '{print > dyn}' in.txt"#.to_owned(),
    ] {
        deny_claude("Bash", json!({"command": cmd}));
    }
}
prompt_guard_detects_all_secret_categories_without_leaking_values() {
    let gh_pat = format!("{}_{}", "ghp", "a".repeat(36));
    let gh_fine = format!("{}_{}", "github_pat", "b".repeat(36));
    let slack = format!("{}-{}", "xoxb", "123456789012345678901234");
    let api_sk = format!("{}-{}-{}", "sk", "proj", "c".repeat(36));
    let aws_akia = format!("{}{}1234567890ABCDEF", "AK", "IA");
    let aws_asia = format!("{}{}1234567890ABCDEF", "AS", "IA");
    let pem = format!("{}BEGIN RSA {}KEY{}", "-----", "PRIVATE ", "-----");
    let jwt = format!("{}.{}.{}", "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV");
    let valid_card = format!("{}-{}-{}-{}", "4111", "1111", "1111", "1111");
    let valid_card_space = format!("{} {} {} {}", "4111", "1111", "1111", "1111");
    let invalid_card = format!("{}-{}-{}-{}", "4111", "1111", "1111", "1112");
    let custom_secret = format!("{}-{}", "CORPSECRET", "987654321");
    let cases: Vec<(&str, &str, &str)> = vec![
        ("prompt", &gh_pat, "GitHub token"), ("user_prompt", &gh_fine, "GitHub token"), ("message", &slack, "Slack token"),
        ("input", &api_sk, "API secret key"), ("text", &aws_akia, "AWS access key ID"), ("prompt", &aws_asia, "AWS access key ID"),
        ("prompt", &pem, "PEM private key"), ("prompt", &jwt, "JWT token"), ("prompt", &valid_card, "Credit card number"),
        ("prompt", &valid_card_space, "Credit card number"), ("prompt", &custom_secret, "Custom secret pattern #1"),
    ];
    for (key, secret, expected_cat) in cases {
        let mut f = Fixture::new();
        f.cfg.prompt_guard.extra_patterns = vec![r"CORPSECRET-[0-9]{9}".into()];
        for (host, id, session, decision) in [(Host::Claude, "session_id", "pg-claude", "block"), (Host::Antigravity, "conversationId", "pg-agy", "deny")] {
            let payload = json!({"cwd":f.tmp.0, id:session, key:format!("Please check {secret} right now")});
            let response = f.hook(HookEvent::PreInvocation, host, payload);
            assert_eq!(response["decision"], decision, "{expected_cat}");
            let text = response.to_string();
            assert!(text.contains(expected_cat) && !text.contains(secret), "{expected_cat}");
        }
        let events = read_events(&f.state.0).unwrap();
        let last = events.last().unwrap();
        assert_eq!(last.event, "blocked_sensitive_prompt");
        let detail_str = last.detail.to_string();
        assert!(detail_str.contains(expected_cat));
        assert!(!detail_str.contains(secret), "leaked secret in ledger event for {expected_cat}");
        assert!(!detail_str.contains("Please check"));
    }
    let mut f = Fixture::new();
    for benign in [format!("Order reference {invalid_card} is ready"), "Please summarize the architecture of src/policy.rs".to_owned()] {
        let res = f.hook(HookEvent::PreInvocation, Host::Claude, json!({"cwd": f.tmp.0, "session_id": "pg-clean", "prompt": benign}));
        assert_ne!(res["decision"], "block", "unexpected block for: {benign}");
    }
    f.cfg.prompt_guard.enabled = false;
    let res = f.hook(HookEvent::PreInvocation, Host::Claude, json!({"cwd": f.tmp.0, "session_id": "pg-off", "prompt": format!("token {gh_pat}")}));
    assert_ne!(res["decision"], "block");
}
pre_invocation_blocks_denied_repo_model_policy(mut f) {
    let repo_dir = f.tmp.0.join("secret-client-repo");
    fs::create_dir_all(&repo_dir).unwrap();
    f.cfg.policy.repo_model_rules.push(crate::policy::RepoModelRule {
            repo_pattern: "*secret-client*".into(),
            deny_models: vec!["claude-opus-*".into()], ..Default::default()
        });
    for (host, key, id, expected) in [
        (Host::Claude, "session_id", "rmp-1", "block"), (Host::Antigravity, "conversationId", "rmp-2", "deny"),
    ] {
        let input = json!({"cwd":repo_dir, key:id, "model":"claude-opus-4-6", "prompt":"review confidential code"});
        let res = f.hook(HookEvent::PreInvocation, host, input);
        assert_eq!(res["decision"], expected);
        if host == Host::Claude { assert!(res["reason"].as_str().unwrap().contains("*secret-client*")); }
    }
    let events = read_events(&f.state.0).unwrap();
    let last = events.last().unwrap();
    assert_eq!(last.event, "blocked_repo_model_policy");
    let detail_str = last.detail.to_string();
    assert!(detail_str.contains("claude-opus-4-6") && !detail_str.contains("review confidential code"));
    let input = json!({"cwd":repo_dir,"session_id":"rmp-3","model":"gpt-5.4","prompt":"review code"});
    let allowed = f.hook(HookEvent::PreInvocation, Host::Claude, input);
    assert_ne!(allowed["decision"], "block");
}
cursor_host_detection_parsing_and_exact_hook_responses(mut f) {
    f.cfg.protected_paths.push(ProtectedPathConfig { path: "vault".into(), allow_exceptions: vec![] });
    f.cfg.deletion_watch.enabled = true;
    f.cfg.deletion_watch.mode = DeletionWatchMode::Ask;
    f.cfg.deletion_watch.hosts = vec!["cursor".into()];
    let cursor = |f:&Fixture, event, host, id:&str, mut input:Value| {
        input["workspace_roots"] = json!([f.tmp.0]);
        input["conversation_id"] = json!(id);
        f.hook(event, host, input)
    };
    let first = "cursor-conv-1";
    let token = format!("{}_{}", "ghp", "z".repeat(36));
    for (prompt, block) in [(format!("check {token}"), true), ("clean prompt".into(), false)] {
        let input = json!({"hook_event_name":"beforeSubmitPrompt","prompt":prompt});
        let res = cursor(&f, HookEvent::PreInvocation, Host::Auto, first, input);
        if block {
            assert_eq!(res["continue"], false);
            assert!(res["user_message"].is_string() && !res.to_string().contains(&token));
        } else {
            assert_eq!(res, json!({"continue":true}));
        }
    }
    let shell = |cmd:&str| json!({"hook_event_name":"beforeShellExecution","command":cmd});
    let deny = cursor(&f, HookEvent::PreToolUse, Host::Auto, first, json!({"command":"echo secret > vault/key"}));
    assert_eq!(deny["permission"], "deny");
    assert!(deny["user_message"].is_string());
    assert_eq!(deny["user_message"], deny["agent_message"]);
    assert_eq!(cursor(&f, HookEvent::PreToolUse, Host::Auto, first, shell("git status")), json!({"permission":"allow"}));
    f.cfg.direct_edit_guard = false;
    fs::write(f.tmp.0.join("important.txt"), "keep me\n").unwrap();
    let ask = cursor(&f, HookEvent::PreToolUse, Host::Cursor, first, shell("rm important.txt"));
    assert_eq!(ask["permission"], "ask");
    assert!(ask["user_message"].is_string());
    f.cfg.direct_edit_guard = true;
    f.cfg.deletion_watch.enabled = false;
    let edit = json!({"hook_event_name":"afterFileEdit","file_path":f.tmp.0.join("src/lib.rs")});
    cursor(&f, HookEvent::PostToolUse, Host::Auto, "cursor-conv-2", edit);
    let stop = |id, msg:&str| cursor(&f, HookEvent::Stop, Host::Auto, id,
        json!({"hook_event_name":"stop","last_assistant_message":msg}));
    assert!(stop("cursor-conv-2", "Done")["followup_message"].is_string());
    assert_eq!(stop("cursor-conv-clean", "Clean"), json!({}));
}
prompt_guard_nested_stripe_iin_timestamps_and_invalid_regex_fail_closed() {
    let cfg = crate::config::PromptGuardConfig::default();
    let stripe_live = format!("{}_{}_{}", "sk", "live", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4");
    let stripe_rk = format!("{}_{}_{}", "rk", "test", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6");
    for tok in [&stripe_live, &stripe_rk] {
        let cats = prompt_guard::scan_prompt_text(&format!("use {tok}"), &cfg);
        assert!(cats.contains(&"Stripe secret key".to_owned()), "{cats:?}");
    }
    for ts in ["1735689600005", "1700000000004", "1767225600009", "20261231185608"] {
        let cats = prompt_guard::scan_prompt_text(&format!("ts={ts}"), &cfg);
        assert!(cats.is_empty(), "timestamp {ts} falsely blocked: {cats:?}");
    }
    let cards = [
        format!("{}_{}_{}_{}", "4111", "1111", "1111", "1111"), format!("{}  {}  {}  {}", "4111", "1111", "1111", "1111"),
        format!("{}-{}-{}-{}", "5500", "0000", "0000", "0004"), format!("{}_{}_{}_{}", "2221", "0000", "0000", "0009"),
        format!("{}  {}  {}", "3782", "822463", "10005"), format!("{}-{}-{}-{}", "6011", "0009", "9013", "9424"),
        format!("{}-{}-{}-{}", "3530", "1113", "3330", "0000"), format!("{} {} {}", "3056", "930902", "5904"),
    ];
    for card in &cards {
        let cats = prompt_guard::scan_prompt_text(&format!("pay {card}"), &cfg);
        assert!(cats.contains(&"Credit card number".to_owned()), "card {card} not blocked: {cats:?}");
    }
    let path = format!("/Users/example/{stripe_live}");
    let nested = json!({
        "cwd":path, "conversation_id":stripe_live, "workspace_roots":[path],
        "messages":[{"role":"user","cwd":path,"content":[{"type":"text","parts":[{"text":format!("key={stripe_rk}")}]}]}]
    });
    assert!(prompt_guard::scan_prompt(&nested, &cfg).contains(&"Stripe secret key".to_owned()));
    let metadata_only = json!({
        "cwd":path, "session_id":stripe_live, "conversation_id":stripe_live, "conversationId":stripe_live,
        "workspace_roots":[path], "workspacePaths":[path], "model":stripe_live, "hook_event_name":stripe_live,
        "transcript_path":path, "transcriptPath":path, "prompt":{"text":"totally clean"}
    });
    assert!(prompt_guard::scan_prompt(&metadata_only, &cfg).is_empty());
    for key in ["cwd", "model"] {
        let nested_meta = json!({"prompt":{key:path, "text":"clean"}});
        assert!(prompt_guard::scan_prompt(&nested_meta, &cfg).contains(&"Stripe secret key".to_owned()), "{key}");
    }
    let mut deep = json!("clean");
    for _ in 0..8 { deep = json!({"nested": deep}); }
    let scan = |value| prompt_guard::scan_prompt(&json!({"prompt": value}), &cfg);
    assert!(scan(json!(vec!["ok"; 256])).is_empty());
    for input in [deep, json!(vec!["ok"; 257])] {
        assert!(scan(input).contains(&"Scan limit exceeded".to_owned()));
    }
    let bad_cfg = crate::config::PromptGuardConfig { enabled: true, extra_patterns: vec!["[unclosed".into()] };
    let bad_cats = prompt_guard::scan_prompt(&json!({"prompt": "hello"}), &bad_cfg);
    assert!(bad_cats.contains(&"Invalid secret pattern config".to_owned()));
}
pre_invocation_enforces_deny_pools_allow_engines_modes_and_missing_model(mut f) {
    let repo_dir = f.tmp.0.join("secret-vault-repo");
    fs::create_dir_all(&repo_dir).unwrap();
    f.cfg.policy.repo_model_rules.push(crate::policy::RepoModelRule {
            repo_pattern: "*secret-vault*".into(),
            deny_pools: vec!["anthropic".into()],
            deny_models: vec!["claude-*".into()],
            allow_engines: vec!["claude-audit".into()],
            allow_modes: vec!["readonly".into()],
        });
    for (id, mut payload) in [
        ("c1", json!({})), ("c2", json!({"pool":"agy-3p","model":"claude-sonnet-4-6"})),
        ("c-opus", json!({"model":"opus"})), ("c-sonnet", json!({"model":"sonnet"})),
    ] {
        payload["workspace_roots"] = json!([repo_dir]);
        payload["conversation_id"] = json!(id);
        payload["prompt"] = json!("hi");
        assert_eq!(f.hook(HookEvent::PreInvocation, Host::Cursor, payload)["continue"], false, "{id}");
    }
    for (id,mode,prompt) in [("c3","readonly","audit"),("c4","write","edit")] {
        let input = json!({"cwd":repo_dir,"session_id":id,"engine":"claude-audit","mode":mode,"model":"claude-opus-4-6","prompt":prompt});
        assert_eq!(f.hook(HookEvent::PreInvocation, Host::Claude,input)["decision"] == "block", mode == "write");
    }
}
}
