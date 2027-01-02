use super::*;
use crate::{
    config::{ProtectedPathConfig, RegisteredProject},
    ledger::OrcaWorkerRecord,
    test_support::TempDir,
};

#[test]
fn direct_edit_guard_denies_unrecognized_mutating_tools() {
    let f = Fixture::new();
    let check = |tool| {
        handle_hook(
            HookEvent::PreToolUse,
            Host::Claude,
            &json!({
                "cwd": f.tmp.0,
                "session_id": "unknown-tools",
                "tool_name": tool,
                "tool_input": { "path": f.tmp.0.join("document.txt") }
            }),
            &f.cfg,
            &f.state.0,
        )
        .unwrap()
    };
    for tool in [
        "modify_file",
        "upsert_record",
        "replace_lines",
        "overwrite_doc",
        "insert_row",
        "mutate_record",
        "touch_file",
        "mkdir",
        "rmdir",
        "chmod",
        "chown",
        "mcp__fs__modify_config",
        "set_file",
        "update_content",
    ] {
        assert_eq!(
            check(tool)["hookSpecificOutput"]["permissionDecision"],
            "deny",
            "{tool}"
        );
    }
    for tool in [
        "Read",
        "list_files",
        "mcp__fs__read_config",
        "mcp__eval__evaluate_output",
    ] {
        assert_eq!(check(tool), json!({}), "{tool}");
    }
}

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
        append_event(
            &self.state.0,
            &LedgerEvent {
                event: "worker_end".into(),
                worker: WorkerRunSummary {
                    run_id: id.into(),
                    mode: mode.into(),
                    change_verdict: verdict.into(),
                    conversation_id: conv.into(),
                    workdir: self.tmp.0.to_string_lossy().into_owned(),
                    timestamp: now() - age,
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();
    }
}

#[test]
fn lightweight_guard_keeps_worker_and_path_protection_without_stop_state() {
    let mut f = Fixture::new();
    let defaults = ChainHomeConfig::default();
    f.cfg.direct_edit_guard = defaults.direct_edit_guard;
    f.cfg.stop_gate_mode = defaults.stop_gate_mode;
    f.cfg.protected_paths.push(ProtectedPathConfig {
        path: "vault".into(),
        ..Default::default()
    });
    let edit = |path: &str| {
        f.send(
            HookEvent::PreToolUse,
            json!({"tool_name":"Edit","tool_input":{"file_path":path}}),
        )
    };
    assert_eq!(edit("file"), Value::Null);
    assert_eq!(f.stop("ORCH-unverified"), json!({"decision":""}));
    assert!(!f.state.0.join("sessions").exists());
    assert_eq!(edit("vault/key")["decision"], "deny");
    assert_eq!(
        f.send(
            HookEvent::PreToolUse,
            json!({"tool_name":"Bash","tool_input":{"command":"codex exec x"}})
        )["decision"],
        "deny"
    );
}

#[test]
fn host_shapes_include_injection_allow_deny_and_empty_post() {
    let f = Fixture::new();
    assert!(
        f.send(HookEvent::SessionStart, json!({}))["injectSteps"][0]["systemMessage"]
            ["systemMessage"]
            .is_string()
    );
    assert!(
        f.send(HookEvent::SessionStart, json!({"session_id":"other"}))["hookSpecificOutput"]
            ["additionalContext"]
            .is_string()
    );
    assert_eq!(
        f.send(HookEvent::PreInvocation, json!({"invocationNum":1})),
        json!({})
    );
    let tool = json!({"toolCall":{"name":"run_command","args":{"CommandLine":"codex exec task"}}});
    assert_eq!(f.send(HookEvent::PreToolUse, tool)["decision"], "deny");
    assert_eq!(
        f.send(
            HookEvent::PreToolUse,
            json!({"toolCall":{"name":"read_file"}})
        ),
        Value::Null
    );
    let edit =
        json!({"session_id":"other","tool_name":"Edit","tool_input":{"file_path":"code.rs"}});
    assert_eq!(
        f.send(HookEvent::PreToolUse, edit)["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    assert_eq!(f.post("git status"), json!({}));
}

#[test]
fn pre_tool_use_protects_workspace_paths_and_preserves_exceptions() {
    let mut f = Fixture::new();
    f.tmp.git(&["init", "-q"]);
    f.cfg.registered_projects.clear();
    f.cfg
        .exempt_paths
        .push(f.tmp.0.join("private").to_string_lossy().into_owned());
    f.cfg
        .protected_paths
        .push(crate::config::ProtectedPathConfig {
            path: "private".into(),
            allow_exceptions: vec!["allowed".into()],
        });
    let edit = |target| {
        f.send(
            HookEvent::PreToolUse,
            json!({"toolCall":{"name":"write_file","args":{"path":target}}}),
        )
    };
    assert_eq!(
        edit("private/data")["reason"],
        "The write target is protected."
    );
    assert_eq!(edit("private/allowed/data"), Value::Null);
    let command = |cmd| {
        f.send(
            HookEvent::PreToolUse,
            json!({"toolCall":{"name":"run_command","args":{"CommandLine":cmd}}}),
        )
    };
    assert_eq!(
        command("tee public private/data")["reason"],
        "The write target is protected."
    );
    assert_eq!(
        command("chain-home run --workdir private --mode write")["reason"],
        "The worker directory is protected."
    );
    assert_eq!(f.state().activity, 0);
    assert_eq!(f.stop("answer"), json!({"decision":""}));
    assert_eq!(command("cd private && codex exec task")["decision"], "deny");
    assert_eq!(f.stop("answer"), json!({"decision":""}));
}

#[test]
fn read_only_tools_do_not_require_status_report() {
    let f = Fixture::new();
    f.tmp.git(&["init", "-q"]);
    for name in ["read_file", "update_steps"] {
        f.send(HookEvent::PostToolUse, json!({"toolCall":{"name":name}}));
    }
    for cmd in ["git diff", "git status", "gh issue view 1", "cargo test"] {
        f.post(cmd);
    }
    assert_eq!(f.state().activity, 0);
    assert_eq!(f.stop("answer"), json!({"decision":""}));

    let edit = json!({"toolCall":{"name":"edit_file","args":{"path":"src/lib.rs"}}});
    assert_eq!(f.send(HookEvent::PreToolUse, edit)["decision"], "deny");
    assert_eq!(f.stop("answer"), json!({"decision":""}));
    f.post("chain-home run --mode readonly");
    assert_eq!(f.stop("answer"), json!({"decision":""}));
}

#[test]
fn evidence_is_fresh_and_readonly_changes_require_all_checks() {
    let f = Fixture::new();
    f.post("git status && cargo test && chain-home static-audit");
    f.worker(
        "ORCH-001",
        "session",
        "readonly",
        "UNEXPECTED_CHANGES_IN_READONLY",
        0,
    );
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

#[test]
fn guarded_changes_require_an_audit_even_for_readonly_workers() {
    for verdict in ["PROTECTED_PATH_VIOLATION", "EXCESSIVE_DELETION"] {
        let f = Fixture::new();
        f.worker("ORCH-run", "session", "readonly", verdict, 0);
        assert_eq!(f.stop("ORCH-run")["decision"], "continue");
        assert!(f.state().needs_audit);
    }
}

#[test]
fn only_writes_to_the_enforced_repo_require_checks() {
    let mut f = Fixture::new();
    f.tmp.git(&["init", "-q"]);
    let repo = audit_root(&f.tmp.0);
    let outside = TempDir::new();
    f.cfg
        .exempt_paths
        .push(repo.join("scratch").to_string_lossy().into_owned());
    f.cfg
        .bot_home_projects
        .insert(outside.0.to_string_lossy().into_owned(), "sample".into());

    f.send(
            HookEvent::PostToolUse,
            json!({"tool_name":"Edit","tool_input":{"cwd":outside.0,"file_path":repo.join("src/lib.rs")}}),
        );
    assert_eq!(f.stop("answer")["decision"], "continue");
    assert_eq!(f.stop("NO_REPLY"), json!({"decision":""}));
    f.post("git diff && cargo test && chain-home static-audit");
    f.post("tee scratch/output src/lib.rs");
    assert_eq!(f.stop("answer")["decision"], "continue");
    f.post("git diff && cargo test && chain-home static-audit");
    f.post("echo ok > scratch/output");
    f.send(
        HookEvent::PostToolUse,
        json!({"tool_name":"Write","tool_input":{"file_path":outside.0.join("settings")}}),
    );
    let s = f.state();
    assert_eq!(s.activity, 2);
    assert_eq!(s.audit_workdirs.keys().collect::<Vec<_>>(), [&repo]);
    assert!(s.needs_audit && s.git_checked && s.tests_checked && s.static_checked);
    assert_eq!(f.stop("answer"), json!({"decision":""}));
}

#[test]
fn audit_workdirs_deduplicate_unicode_equivalent_paths() {
    let f = Fixture::new();
    let base = audit_root(&f.tmp.0);
    let nfc = base.join("café");
    let nfd = base.join("cafe\u{301}");
    let file = nfd.join("src/lib.rs");
    update_session(&f.state.0, "session", |s| {
        let mut previous = AuditProgress {
            git_checked: true,
            tests_checked: true,
            static_checked: true,
            ..Default::default()
        };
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
    })
    .unwrap();
    f.post("cd cafe\u{301} && git diff && cargo test && chain-home static-audit");
    let s = f.state();
    assert_eq!(s.audit_workdirs.len(), 1);
    assert!(s.needs_audit && s.git_checked && s.tests_checked && s.static_checked);
    assert_eq!(f.stop("answer"), json!({"decision":""}));
}

#[test]
fn stop_prunes_stale_exempt_evidence_before_checking_the_repo() {
    let mut f = Fixture::new();
    let exempt = TempDir::new();
    f.cfg
        .exempt_paths
        .push(exempt.0.to_string_lossy().into_owned());
    f.worker("ORCH-run", "session", "write", "CHANGES_DETECTED", 0);
    f.post("git diff && cargo test && chain-home static-audit");
    update_session(&f.state.0, "session", |s| {
        assert!(s.needs_audit && s.git_checked && s.tests_checked && s.static_checked);
        require_audit(s, &exempt.0, &exempt.0);
        assert_eq!(s.audit_workdirs.len(), 2);
        Ok(())
    })
    .unwrap();
    assert_eq!(f.stop("ORCH-run"), json!({"decision":""}));
}

#[test]
fn post_clears_a_stale_audit_only_after_pending_writes_finish() {
    let f = Fixture::new();
    let unmanaged = TempDir::new();
    update_session(&f.state.0, "session", |s| {
        require_audit(s, &unmanaged.0, &unmanaged.0);
        Ok(())
    })
    .unwrap();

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

#[test]
fn failed_posts_track_writes_and_revoke_failed_check_evidence() {
    let f = Fixture::new();
    f.tmp.git(&["init", "-q"]);
    f.send(
            HookEvent::PostToolUse,
            json!({"tool_name":"Edit","tool_input":{"file_path":"src/a"},"tool_response":{"is_error":true}}),
        );
    assert!(f.state().needs_audit);
    f.post("git diff && cargo test && chain-home static-audit");
    let state = f.state();
    assert!(state.git_checked && state.tests_checked && state.static_checked);
    let fail = |cmd| {
        f.send(
                HookEvent::PostToolUse,
                json!({"toolCall":{"name":"run_command","args":{"CommandLine":cmd}},"toolResult":{"exitCode":1}}),
            )
    };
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

#[test]
fn registered_subdirectory_keeps_audit_at_the_unmanaged_repo_root() {
    let mut f = Fixture::new();
    f.tmp.git(&["init", "-q"]);
    let root = audit_root(&f.tmp.0);
    let service = root.join("service");
    std::fs::create_dir(&service).unwrap();
    f.cfg.auto_detect.enabled = false;
    f.cfg.registered_projects.get_mut("sample").unwrap().paths =
        vec![service.to_string_lossy().into_owned()];
    f.send(
        HookEvent::PostToolUse,
        json!({"tool_name":"Write","tool_input":{"file_path":"service/src/a"}}),
    );
    let state = f.state();
    assert!(state.needs_audit);
    assert_eq!(
        Path::new(&state.audit_workdirs[&root].classified_path),
        service.join("src/a")
    );
    f.post("git diff && cargo test && chain-home static-audit");
    assert_eq!(f.stop("answer"), json!({"decision":""}));
    f.post("chain-home run --mode write --workdir service");
    append_event(
        &f.state.0,
        &LedgerEvent {
            event: "worker_end".into(),
            worker: WorkerRunSummary {
                conversation_id: "session".into(),
                run_id: "ORCH-run".into(),
                mode: "write".into(),
                change_verdict: "CHANGES_DETECTED".into(),
                workdir: service.to_string_lossy().into_owned(),
                timestamp: now(),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(f.stop("answer")["decision"], "continue");
    let state = f.state();
    assert!(state.needs_audit && state.pending_workers.is_empty());
    assert_eq!(
        Path::new(&state.audit_workdirs[&root].classified_path),
        service
    );
    f.post("git diff && cargo test && chain-home static-audit");
    assert_eq!(f.stop("answer"), json!({"decision":""}));
    assert!(f.state().audit_workdirs.is_empty());
}

#[test]
fn write_worker_audit_depends_on_workdir_verdict_and_changed_files() {
    let mut f = Fixture::new();
    let outside = TempDir::new();
    let repo = audit_root(&f.tmp.0);
    let exempt = repo.join("scratch");
    f.cfg
        .exempt_paths
        .push(exempt.to_string_lossy().into_owned());
    for (workdir, verdict, files, expect_audit) in [
        (&repo, "INTERRUPTED", vec![], true),
        (&repo, "NOT_GIT_REPO", vec![], false),
        (&repo, "INTERRUPTED", vec!["changed".into()], true),
        (&exempt, "CHANGES_DETECTED", vec!["changed".into()], false),
        (
            &outside.0,
            "CHANGES_DETECTED",
            vec!["changed".into()],
            false,
        ),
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
        let mut s = SessionState {
            conversation_id: "session".into(),
            ..Default::default()
        };
        sync_workers(&mut s, &[event], now(), &f.cfg);
        assert_eq!(s.workers.len(), 1);
        assert_eq!(s.needs_audit, expect_audit, "{verdict}");
        assert_eq!(s.audit_workdirs.len(), usize::from(expect_audit));
    }
}

#[test]
fn matching_legacy_window_and_cross_session_ids() {
    let f = Fixture::new();
    f.post("chain-home run --mode write");
    update_session(&f.state.0, "session", |s| {
        s.turn_started = now() - 900;
        s.pending_workers[0].timestamp = s.turn_started;
        Ok(())
    })
    .unwrap();
    f.worker("ORCH-other", "separate", "write", "CHANGES_DETECTED", 0);
    f.worker("ORCH-old", "", "write", "CHANGES_DETECTED", 601);
    assert_eq!(f.stop("ORCH-other")["decision"], "continue");
    assert_eq!(f.stop("NO_REPLY"), json!({"decision":""}));
    assert_eq!(f.stop("ORCH-old")["decision"], "continue");
    assert_eq!(f.state().pending_workers.len(), 1);
    assert_eq!(
        read_events(&f.state.0).unwrap().last().unwrap().event,
        "stop_blocked_audit"
    );

    f.worker("ORCH-valid", "", "write", "NO_CHANGES_DETECTED", 598);
    assert_eq!(f.stop("ORCH-valid"), json!({"decision":""}));
    assert_eq!(f.stop("ORCH-other ORCH-old"), json!({"decision":""}));
    let s = f.state();
    assert_eq!(s.workers.len(), 1);
    assert_eq!(s.workers[0].run_id, "ORCH-valid");
    assert_eq!(stop_gate(&s, &[], "ORCH-valid"), None);
    assert_eq!(f.stop("NO_REPLY"), json!({"decision":""}));
}

#[test]
fn run_ids_recorded_in_ledger_are_accepted_across_sessions() {
    let f = Fixture::new();
    f.worker("ORCH-real-123", "subagent", "write", "CHANGES_DETECTED", 0);
    assert!(f.state().workers.is_empty());
    assert_eq!(f.stop("ORCH-real-123"), json!({"decision":""}));
    assert!(f.state().workers.is_empty());
    assert_eq!(
        f.stop("ORCH-real-123 ORCH-fake-999"),
        json!({"decision":"continue","reason":"The report contains an unverified worker run ID."})
    );
    assert_eq!(
        read_events(&f.state.0).unwrap().last().unwrap().event,
        "stop_blocked_report"
    );
}

#[test]
fn legacy_completion_must_be_fresh_for_both_turn_and_pending_slot() {
    let f = Fixture::new();
    f.worker("ORCH-legacy", "", "write", "NO_CHANGES_DETECTED", 120);
    let events = read_events(&f.state.0).unwrap();
    let completed = events[0].worker.timestamp;
    for (turn, pending, age, matched) in [
        (completed + 3, 0, 120, false),
        (completed - 60, completed + 3, 120, false),
        (completed + 2, completed + 2, 120, true),
        (completed, 0, 600, true),
        (completed, 0, 601, false),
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

#[test]
fn early_completion_matches_only_one_post_in_the_same_turn_mode_and_directory() {
    let f = Fixture::new();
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

#[test]
fn prior_turn_and_stale_completions_cannot_consume_new_posts() {
    let f = Fixture::new();
    f.post("git status");
    f.worker("ORCH-first", "session", "write", "NO_CHANGES_DETECTED", 0);
    assert_eq!(f.stop("answer"), json!({"decision":""}));
    f.worker("ORCH-old", "session", "write", "NO_CHANGES_DETECTED", 60);
    f.post("git status");
    f.post("chain-home run --mode write");
    assert_eq!(f.state().pending_workers.len(), 1);
}

#[test]
fn no_reply_and_retry_exhaustion_preserve_pending_verification() {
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

#[test]
fn evidence_belongs_to_the_worker_directory_and_latest_attempt() {
    let f = Fixture::new();
    f.worker("ORCH-run", "session", "write", "CHANGES_DETECTED", 0);
    f.post("cd elsewhere && git status && cargo test && chain-home static-audit");
    assert_eq!(f.stop("answer")["decision"], "continue");
    assert_eq!(f.stop("NO_REPLY"), json!({"decision":""}));
    f.post("git diff && cargo test && chain-home static-audit");
    f.send(HookEvent::PostToolUse, json!({"error":"exit 1","toolCall":{"name":"run_command","args":{"CommandLine":"chain-home static-audit"}}}));
    assert_eq!(f.stop("answer")["decision"], "continue");
    assert_eq!(
        read_events(&f.state.0).unwrap().last().unwrap().event,
        "stop_blocked_static_audit"
    );
    f.post("chain-home static-audit");
    assert_eq!(f.stop("answer"), json!({"decision":""}));
}

#[test]
fn transcript_reports_use_only_the_current_assistant_reply() {
    let f = Fixture::new();
    let path = f.tmp.0.join("transcript.jsonl");
    let lines = [
        json!({"type":"PLANNER_RESPONSE","source":"MODEL","status":"DONE","content":"answer"}),
        json!({"type":"USER_INPUT","content":"new turn"}),
        json!({"type":"GENERIC","source":"MODEL","content":"answer"}),
    ];
    let write = |lines: &[Value]| {
        std::fs::write(
            &path,
            lines
                .iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .unwrap()
    };
    write(&lines);
    let payload = json!({"transcriptPath":path});
    assert_eq!(response_text(&payload).unwrap(), "");
    write(&[json!({"type":"assistant","message":{"content":[{"type":"text","text":"answer"}]}})]);
    assert_eq!(response_text(&payload).unwrap(), "answer");
}

#[test]
fn retried_tool_event_does_not_create_a_second_pending_worker() {
    let f = Fixture::new();
    let call = json!({"toolCall":{"id":"call","name":"run_command","args":{"CommandLine":"chain-home run --mode write"}}});
    f.send(HookEvent::PostToolUse, call.clone());
    f.worker("ORCH-run", "session", "write", "NO_CHANGES_DETECTED", 0);
    f.send(HookEvent::PostToolUse, call);
    assert_eq!(f.stop("ORCH-run"), json!({"decision":""}));
}

#[test]
fn reports_retries_and_idle_exemptions() {
    let mut f = Fixture::new();
    f.cfg.stop_gate_max_retry = 8;
    f.post("chain-home run --mode readonly");
    assert_eq!(
        f.send(HookEvent::Stop, json!({"fullyIdle":false})),
        json!({"decision":""})
    );
    let stop = json!({"session_id":"session","last_assistant_message":"ORCH-missing"});
    assert_eq!(f.send(HookEvent::Stop, stop.clone())["decision"], "block");
    assert_eq!(f.send(HookEvent::Stop, stop), json!({}));
    let events = read_events(&f.state.0).unwrap();
    assert_eq!(
        events.iter().map(|e| e.event.as_str()).collect::<Vec<_>>(),
        ["stop_blocked_report", "stop_gate_max_retry"]
    );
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

#[test]
fn pascal_case_path_argument_is_a_write_target() {
    let mut f = Fixture::new();
    let outside = TempDir::new();
    let scratch = f.tmp.0.join("scratch");
    f.cfg
        .exempt_paths
        .push(scratch.to_string_lossy().into_owned());
    let decide = |name: &str, cwd: &Path, target: PathBuf| {
        let input = json!({"conversationId":"session","cwd":cwd,"toolCall":{"name":name,"args":{"Path":target}}});
        handle_hook(
            HookEvent::PreToolUse,
            Host::Auto,
            &input,
            &f.cfg,
            &f.state.0,
        )
        .unwrap()
    };
    for name in ["write_file", "edit_file"] {
        assert_eq!(
            decide(name, &outside.0, f.tmp.0.join("src/lib.rs"))["decision"],
            "deny",
            "{name}"
        );
        for allowed in [scratch.join("note"), outside.0.join("note")] {
            assert_eq!(decide(name, &f.tmp.0, allowed), Value::Null, "{name}");
        }
    }
    assert_eq!(f.state().activity, 2);
    assert_eq!(f.stop("answer"), json!({"decision":""}));
}

#[test]
fn repo_config_cannot_bypass_globally_protected_paths() {
    let f = Fixture::new();
    let area = f.tmp.0.join("area");
    std::fs::create_dir(&area).unwrap();
    let mut global = f.cfg.clone();
    global.protected_paths.push(ProtectedPathConfig {
        path: area.to_string_lossy().into_owned(),
        allow_exceptions: vec![],
    });
    let mut cfg = f.cfg.clone();
    cfg.exempt_paths.push(area.to_string_lossy().into_owned());
    assert!(cfg.protected_paths.is_empty());
    let decide = |global: &ChainHomeConfig, name: &str, args: &Value| {
        let input =
            json!({"conversationId":"session","cwd":f.tmp.0,"toolCall":{"name":name,"args":args}});
        handle_hook_with_global(
            HookEvent::PreToolUse,
            Host::Auto,
            &input,
            &cfg,
            global,
            &f.state.0,
        )
        .unwrap()
    };
    let shell = |cmd: &str| json!({"CommandLine":cmd,"Cwd":area});
    for (name, args) in [
        ("write_file", json!({"Path":area.join("file")})),
        ("edit_file", json!({"Path":area.join("file")})),
        ("run_command", shell("echo data > file")),
        ("run_command", shell("chain-home run --mode write")),
        ("run_command", shell("codex exec task")),
        ("run_command", shell("codex exec task; codex --version")),
    ] {
        assert_eq!(decide(&global, name, &args)["decision"], "deny", "{args}");
        assert_eq!(decide(&cfg, name, &args), Value::Null, "{args}");
    }
    assert_eq!(
        decide(&global, "run_command", &shell("codex --version")),
        Value::Null
    );
}

#[test]
fn shell_guard_blocks_protected_mutations_and_recursive_ancestor_deletes() {
    let mut f = Fixture::new();
    f.cfg.direct_edit_guard = false;
    f.cfg.protected_paths.push(ProtectedPathConfig {
        path: "vault".into(),
        allow_exceptions: vec!["public".into()],
    });
    let run_cmd = |cmd: &str| {
        f.send(
            HookEvent::PreToolUse,
            json!({"toolCall":{"name":"run_command","args":{"CommandLine":cmd}}}),
        )
    };
    for blocked in [
        "truncate -s 0 vault/secret.txt",
        "rsync -a src/ vault/",
        "rsync -a --delete src/ .",
        "rsync -a --del src/ .",
        "curl -o vault/data.json https://example.com/a",
        "curl --output=vault/data.json https://example.com/a",
        "curl -O --output-dir vault https://example.com/file.txt",
        "find . -delete",
        "find . -exec rm -rf {} +",
        "find . -execdir rm -rf {} \\;",
        "rm -rf .",
        "rm --recursive .",
    ] {
        assert_eq!(run_cmd(blocked)["decision"], "deny", "{blocked}");
    }
    for allowed in [
        "rsync --dry-run -a src/ vault/",
        "rsync -an src/ vault/",
        "rsync -a src/ user@host:/srv/vault",
        "find . -name '*.tmp'",
        "find build -name -delete",
        "find . -exec echo -delete \\;",
        "rm -rf build",
        "rm -rf vault/public",
        "rm -f scratch.txt",
        "curl https://example.com/file.txt",
    ] {
        assert_eq!(run_cmd(allowed), Value::Null, "{allowed}");
    }
}

#[test]
fn recursive_delete_checks_relative_protected_path_against_command_cwd_outside_git() {
    let mut f = Fixture::new();
    f.cfg.direct_edit_guard = false;
    f.cfg.registered_projects.clear();
    f.cfg.protected_paths.push(ProtectedPathConfig {
        path: "vault".into(),
        allow_exceptions: vec![],
    });
    let other_dir = TempDir::new();
    assert!(find_git_root(&f.tmp.0).is_none());
    assert!(find_git_root(&other_dir.0).is_none());

    let run_in_other = |cmd: &str| {
        f.send(
            HookEvent::PreToolUse,
            json!({
                "toolCall": {
                    "name": "run_command",
                    "args": {
                        "CommandLine": cmd,
                        "Cwd": other_dir.0
                    }
                }
            }),
        )
    };
    assert_eq!(run_in_other("rm -rf .")["decision"], "deny");
    assert_eq!(run_in_other("rm -rf safe_sub"), Value::Null);
}

#[test]
fn corrupt_modes_do_not_block_hook_decisions() -> io::Result<()> {
    let mut f = Fixture::new();
    std::fs::write(f.state.0.join("modes.json"), "{")?;
    f.cfg.direct_edit_guard = false;
    f.cfg.protected_paths.push(ProtectedPathConfig {
        path: "vault".into(),
        ..Default::default()
    });
    let edit = |path: &str| {
        f.send(
            HookEvent::PreToolUse,
            json!({"session_id":"s","tool_name":"Edit","tool_input":{"file_path":path}}),
        )
    };
    assert_eq!(
        edit("vault")["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    assert_eq!(edit("file"), json!({}));
    for event in [
        HookEvent::SessionStart,
        HookEvent::PreInvocation,
        HookEvent::PostToolUse,
        HookEvent::Stop,
    ] {
        f.send(event, json!({}));
    }
    Ok(())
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
fn claude_session_start_injects_ultracode_context_only_when_eligible() {
    let f = Fixture::new();
    let unmanaged = TempDir::new();
    let send = |cwd: &Path, mut payload: Value| {
        payload["cwd"] = json!(cwd);
        payload["session_id"] = json!("s1");
        handle_hook(
            HookEvent::SessionStart,
            Host::Claude,
            &payload,
            &f.cfg,
            &f.state.0,
        )
        .unwrap()
    };

    // UltraCode OFF
    assert_eq!(send(&unmanaged.0, json!({})), json!({}));
    let off_managed = send(&f.tmp.0, json!({}))["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(!off_managed.contains("UltraCode"));
    assert!(off_managed.contains("chain-home run --tier"));

    // UltraCode ON
    std::fs::write(
        f.state.0.join("modes.json"),
        r#"{"claudeUltracode":true,"updatedAt":1}"#,
    )
    .unwrap();
    let on_unmanaged = send(&unmanaged.0, json!({}))["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(on_unmanaged.contains("Chain Home UltraCode is ON (effortLevel=xhigh)"));
    assert!(!on_unmanaged.contains("chain-home run --tier"));

    let on_managed = send(&f.tmp.0, json!({}))["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(on_managed.contains("Chain Home UltraCode is ON (effortLevel=xhigh)"));
    assert!(on_managed.contains("chain-home run --tier"));

    // Ineligible: haiku model or plan permission mode
    for ineligible in [
        json!({"model": "claude-haiku-5-5"}),
        json!({"permission_mode": "plan"}),
        json!({"permissionMode": "PLAN"}),
    ] {
        assert_eq!(send(&unmanaged.0, ineligible.clone()), json!({}));
        let ctx = send(&f.tmp.0, ineligible)["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(!ctx.contains("UltraCode"));
        assert!(ctx.contains("chain-home run --tier"));
    }
}

#[test]
fn v35_lowercase_write_apply_patch_mcp_and_stringified_exit_code() {
    let f = Fixture::new();
    let secret = f.tmp.0.join("secret");
    std::fs::create_dir_all(&secret).unwrap();
    let mut cfg = f.cfg.clone();
    cfg.protected_paths
        .push(crate::config::ProtectedPathConfig {
            path: secret.to_string_lossy().into_owned(),
            allow_exceptions: vec![],
        });
    let state = TempDir::new();

    // Lowercase `write` blocked on protected path and guarded repo
    let lower_protected = json!({
        "cwd": f.tmp.0,
        "session_id": "v35-1",
        "tool_name": "write",
        "tool_input": {"file_path": secret.join("key.txt")}
    });
    let res = handle_hook(
        HookEvent::PreToolUse,
        Host::Claude,
        &lower_protected,
        &cfg,
        &state.0,
    )
    .unwrap();
    assert_eq!(res["hookSpecificOutput"]["permissionDecision"], "deny");

    let lower_guarded = json!({
        "cwd": f.tmp.0,
        "session_id": "v35-1b",
        "tool_name": "write",
        "tool_input": {"file_path": f.tmp.0.join("src/app.rs")}
    });
    let res = handle_hook(
        HookEvent::PreToolUse,
        Host::Claude,
        &lower_guarded,
        &cfg,
        &state.0,
    )
    .unwrap();
    assert_eq!(res["hookSpecificOutput"]["permissionDecision"], "deny");

    // apply_patch body referencing protected paths in update/add/unified headers
    for patch_body in [
        format!(
            "*** Begin Patch\n*** Update File: {}\n@@\n-old\n+new\n*** End Patch\n",
            secret.join("u.txt").display()
        ),
        format!(
            "*** Begin Patch\n*** Add File: {}\n+hi\n*** End Patch\n",
            secret.join("a.txt").display()
        ),
        format!(
            "diff --git a/x b/x\n--- /dev/null\n+++ b/{}\n@@ -0,0 +1 @@\n+hi\n",
            secret.join("d.txt").display()
        ),
    ] {
        let payload = json!({
            "cwd": f.tmp.0,
            "session_id": "v35-patch",
            "tool_name": "apply_patch",
            "tool_input": {"patch": patch_body}
        });
        let res = handle_hook(
            HookEvent::PreToolUse,
            Host::Claude,
            &payload,
            &cfg,
            &state.0,
        )
        .unwrap();
        assert_eq!(
            res["hookSpecificOutput"]["permissionDecision"], "deny",
            "apply_patch body must be denied: {patch_body}"
        );
    }

    // MCP write tool targeting a protected path is denied
    let mcp = json!({
        "cwd": f.tmp.0,
        "session_id": "v35-mcp",
        "tool_name": "mcp__filesystem__write_file",
        "tool_input": {"path": secret.join("mcp.txt"), "content": "x"}
    });
    let res = handle_hook(HookEvent::PreToolUse, Host::Claude, &mcp, &cfg, &state.0).unwrap();
    assert_eq!(res["hookSpecificOutput"]["permissionDecision"], "deny");

    // Stringified non-zero exit codes detected by failed()
    assert!(super::parse::failed(&json!({"exitCode": "1"})));
    assert!(super::parse::failed(
        &json!({"tool_response": {"exit_code": " 2 "}})
    ));
    assert!(!super::parse::failed(&json!({"exitCode": "0"})));
}

#[cfg(unix)]
#[test]
fn v35_dangling_symlink_and_readonly_state_dir_still_deny() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let f = Fixture::new();
    let secret = f.tmp.0.join("protected_dir");
    std::fs::create_dir_all(&secret).unwrap();
    let link = f.tmp.0.join("dangling_out.txt");
    symlink(secret.join("does_not_exist_yet.txt"), &link).unwrap();

    let mut cfg = f.cfg.clone();
    cfg.direct_edit_guard = false;
    cfg.protected_paths
        .push(crate::config::ProtectedPathConfig {
            path: secret.to_string_lossy().into_owned(),
            allow_exceptions: vec![],
        });
    let state = TempDir::new();
    let payload = json!({
        "cwd": f.tmp.0,
        "session_id": "v35-symlink",
        "tool_name": "Write",
        "tool_input": {"file_path": link}
    });
    let res = handle_hook(
        HookEvent::PreToolUse,
        Host::Claude,
        &payload,
        &cfg,
        &state.0,
    )
    .unwrap();
    assert_eq!(res["hookSpecificOutput"]["permissionDecision"], "deny");

    // Read-only state dir (0o500) must NOT swallow PreToolUse deny JSON
    let ro_state = TempDir::new();
    std::fs::set_permissions(&ro_state.0, std::fs::Permissions::from_mode(0o500)).unwrap();
    let ro_res = handle_hook(
        HookEvent::PreToolUse,
        Host::Claude,
        &payload,
        &cfg,
        &ro_state.0,
    );
    std::fs::set_permissions(&ro_state.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    let ro_val = ro_res.expect("read-only state dir must still return Ok(deny)");
    assert_eq!(ro_val["hookSpecificOutput"]["permissionDecision"], "deny");
}

#[test]
fn wave4b_traversal_path_keys_applypatch_mcp_depth_and_plan_mode() {
    let f = Fixture::new();
    let secret = f.tmp.0.join("secret");
    std::fs::create_dir_all(&secret).unwrap();
    let mut cfg = f.cfg.clone();
    cfg.protected_paths
        .push(crate::config::ProtectedPathConfig {
            path: secret.to_string_lossy().into_owned(),
            allow_exceptions: vec![],
        });
    let state = TempDir::new();

    // 1. session_id: "../evil" traversal blocked without reading outside sessions/
    std::fs::create_dir_all(state.0.join("sessions")).unwrap();
    std::fs::write(
        state.0.join("evil.json"),
        r#"{"conversationId":"../evil","needsAudit":true,"activity":1,"stopRetries":0}"#,
    )
    .unwrap();
    let traversal_payload = json!({
        "cwd": f.tmp.0,
        "session_id": "../evil",
        "last_assistant_message": "done"
    });
    let err = handle_hook(
        HookEvent::Stop,
        Host::Claude,
        &traversal_payload,
        &cfg,
        &state.0,
    )
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    // 2. Expanded path keys: filename, output_path, target_path denied on protected paths
    for (key, name) in [
        ("filename", "f.txt"),
        ("output_path", "o.txt"),
        ("target_path", "t.txt"),
        ("dest_path", "d.txt"),
        ("destination_path", "dp.txt"),
        ("output", "out.txt"),
    ] {
        let payload = json!({
            "cwd": f.tmp.0,
            "session_id": "w4b-keys",
            "tool_name": "custom_tool",
            "tool_input": { key: secret.join(name) }
        });
        let res = handle_hook(
            HookEvent::PreToolUse,
            Host::Claude,
            &payload,
            &cfg,
            &state.0,
        )
        .unwrap();
        assert_eq!(
            res["hookSpecificOutput"]["permissionDecision"], "deny",
            "path key `{key}` targeting protected path must be denied"
        );
    }

    // 3. ApplyPatch + "command" key and raw unified diff headers denied
    let apply_patch_cmd = json!({
        "cwd": f.tmp.0,
        "session_id": "w4b-applypatch",
        "tool_name": "ApplyPatch",
        "tool_input": {
            "command": format!(
                "*** Begin Patch\n*** Delete File: {}\n*** End Patch\n",
                secret.join("gone.txt").display()
            )
        }
    });
    let res = handle_hook(
        HookEvent::PreToolUse,
        Host::Claude,
        &apply_patch_cmd,
        &cfg,
        &state.0,
    )
    .unwrap();
    assert_eq!(res["hookSpecificOutput"]["permissionDecision"], "deny");

    let raw_unified = json!({
        "cwd": f.tmp.0,
        "session_id": "w4b-unified",
        "tool_name": "custom_patch_tool",
        "tool_input": {
            "content": format!(
                "--- a/{}\n+++ b/{}\n@@ -1 +1 @@\n-old\n+new\n",
                secret.join("u.txt").display(),
                secret.join("u.txt").display()
            )
        }
    });
    let res = handle_hook(
        HookEvent::PreToolUse,
        Host::Claude,
        &raw_unified,
        &cfg,
        &state.0,
    )
    .unwrap();
    assert_eq!(res["hookSpecificOutput"]["permissionDecision"], "deny");

    // 4. Whole-token has_mutating_verb prevents false positives on read-like MCP tools under direct_edit_guard = true
    let mut guarded_cfg = cfg.clone();
    guarded_cfg.direct_edit_guard = true;
    for tool in [
        "mcp__fin__get_credit_status",
        "mcp__eval__evaluate_output",
        "mcp__ci__get_execution_log",
    ] {
        let payload = json!({
            "cwd": f.tmp.0,
            "session_id": "w4b-mcp-ro",
            "tool_name": tool,
            "tool_input": { "path": f.tmp.0.join("src/lib.rs") }
        });
        let res = handle_hook(
            HookEvent::PreToolUse,
            Host::Claude,
            &payload,
            &guarded_cfg,
            &state.0,
        )
        .unwrap();
        assert_eq!(
            res,
            json!({}),
            "read-like MCP tool `{tool}` must NOT be falsely denied under direct_edit_guard"
        );
    }

    // 5. Deeply nested JSON (> depth 8) on non-read-only tool fails closed
    let mut nested = json!({"file_path": f.tmp.0.join("ok.txt")});
    for _ in 0..10 {
        nested = json!({"wrap": nested});
    }
    let deep_payload = json!({
        "cwd": f.tmp.0,
        "session_id": "w4b-depth",
        "tool_name": "custom_tool",
        "tool_input": nested
    });
    let res = handle_hook(
        HookEvent::PreToolUse,
        Host::Claude,
        &deep_payload,
        &cfg,
        &state.0,
    )
    .unwrap();
    assert_eq!(res["hookSpecificOutput"]["permissionDecision"], "deny");

    // 6. Shell analysis_incomplete fails closed in PreToolUse
    let deep_shell = json!({
        "cwd": f.tmp.0,
        "session_id": "w4b-shell-incomplete",
        "tool_name": "Bash",
        "tool_input": {"command": "$CMD target.txt"}
    });
    let res = handle_hook(
        HookEvent::PreToolUse,
        Host::Claude,
        &deep_shell,
        &cfg,
        &state.0,
    )
    .unwrap();
    assert_eq!(res["hookSpecificOutput"]["permissionDecision"], "deny");

    // 7. deletion_watch detects delete_file, remove_file, unlink_file, and apply_patch Delete File
    let mut dw_cfg = cfg.clone();
    dw_cfg.direct_edit_guard = false;
    dw_cfg.deletion_watch.enabled = true;
    dw_cfg.deletion_watch.mode = crate::config::DeletionWatchMode::Deny;
    dw_cfg.deletion_watch.hosts = vec!["claude".into()];
    for (tool, input) in [
        ("delete_file", json!({"file_path": f.tmp.0.join("a.txt")})),
        ("remove_file", json!({"path": f.tmp.0.join("b.txt")})),
        ("unlink_file", json!({"filename": f.tmp.0.join("c.txt")})),
        (
            "apply_patch",
            json!({"patch": format!("*** Begin Patch\n*** Delete File: {}\n*** End Patch\n", f.tmp.0.join("d.txt").display())}),
        ),
    ] {
        let payload = json!({
            "cwd": f.tmp.0,
            "session_id": "w4b-dw-del",
            "tool_name": tool,
            "tool_input": input
        });
        let res = handle_hook(
            HookEvent::PreToolUse,
            Host::Claude,
            &payload,
            &dw_cfg,
            &state.0,
        )
        .unwrap();
        assert_eq!(
            res["hookSpecificOutput"]["permissionDecision"], "deny",
            "deletion_watch must deny `{tool}`"
        );
    }

    // 8. permission_mode: "plan" bypasses bug_fix_gate on Stop
    let mut bug_cfg = cfg.clone();
    bug_cfg.exempt_paths.clear();
    bug_cfg.stop_gate_mode = "off".into();
    bug_cfg.bug_fix_gate.enabled = true;
    bug_cfg.bug_fix_gate.fail_on = crate::bug_check::FailOn::P1;
    let plan_stop = json!({
        "cwd": f.tmp.0,
        "session_id": "w4b-plan-stop",
        "permission_mode": "plan",
        "last_assistant_message": "I left 2 bugs unfixed for follow-up."
    });
    let res = handle_hook(
        HookEvent::Stop,
        Host::Claude,
        &plan_stop,
        &bug_cfg,
        &state.0,
    )
    .unwrap();
    assert_eq!(res, json!({}));
}

#[cfg(unix)]
#[test]
fn wave4b_readonly_state_dir_stop_with_deletion_watch_and_dangling_symlink_enforced() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let f = Fixture::new();
    let state = TempDir::new();
    let mut cfg = f.cfg.clone();
    cfg.deletion_watch.enabled = true;
    cfg.deletion_watch.mode = crate::config::DeletionWatchMode::Deny;
    cfg.deletion_watch.hosts = vec!["claude".into()];
    cfg.deletion_watch.stop_on_unreported = true;

    // Seed session needing audit + deletion_watch baseline with tracked file, then delete file.
    let victim = f.tmp.0.join("victim.txt");
    std::fs::write(&victim, "important data\n").unwrap();
    handle_hook(
        HookEvent::SessionStart,
        Host::Claude,
        &json!({"cwd": f.tmp.0, "session_id": "ro-stop-dw"}),
        &cfg,
        &state.0,
    )
    .unwrap();
    std::fs::remove_file(&victim).unwrap();

    // Freeze state dir (and deletion-watch subdir) read-only: Stop must STILL block unreported deletion.
    let dw_dir = state.0.join("deletion-watch");
    std::fs::set_permissions(&dw_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    std::fs::set_permissions(&state.0, std::fs::Permissions::from_mode(0o500)).unwrap();
    let dw_res = handle_hook(
        HookEvent::Stop,
        Host::Claude,
        &json!({"cwd": f.tmp.0, "session_id": "ro-stop-dw", "last_assistant_message": "All done."}),
        &cfg,
        &state.0,
    );
    std::fs::set_permissions(&state.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&dw_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let dw_val = dw_res.expect("read-only state dir must still block unreported deletion");
    assert_eq!(dw_val["decision"], "block");

    // Second scenario: fresh read-only state dir with session requiring audit (no deletion-watch state yet).
    // check_stop_watch fails with PermissionDenied, hooks.rs warns and continues to evaluate_stop_readonly!
    let state2 = TempDir::new();
    let mut no_dw_cfg = f.cfg.clone();
    no_dw_cfg.deletion_watch.enabled = false;
    handle_hook(
        HookEvent::PostToolUse,
        Host::Claude,
        &json!({
            "cwd": f.tmp.0,
            "session_id": "ro-stop-audit",
            "tool_name": "Write",
            "tool_input": {"file_path": f.tmp.0.join("src/edited.rs")}
        }),
        &no_dw_cfg,
        &state2.0,
    )
    .unwrap();
    let sessions2 = state2.0.join("sessions");
    std::fs::set_permissions(&sessions2, std::fs::Permissions::from_mode(0o500)).unwrap();
    std::fs::set_permissions(&state2.0, std::fs::Permissions::from_mode(0o500)).unwrap();
    let fallback_res = handle_hook(
        HookEvent::Stop,
        Host::Claude,
        &json!({"cwd": f.tmp.0, "session_id": "ro-stop-audit", "last_assistant_message": "Done."}),
        &cfg,
        &state2.0,
    );
    std::fs::set_permissions(&state2.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&sessions2, std::fs::Permissions::from_mode(0o700)).unwrap();
    let fallback_val =
        fallback_res.expect("check_stop_watch IO error must continue to evaluate_stop_readonly");
    assert_eq!(fallback_val["decision"], "block");

    // Third scenario: dangling symlink from unmanaged dir pointing into enforced repo must be denied by direct_edit_guard.
    let outside = TempDir::new();
    let link = outside.0.join("escape_into_enforced.rs");
    symlink(f.tmp.0.join("src/dangling_new.rs"), &link).unwrap();
    let mut guard_cfg = f.cfg.clone();
    guard_cfg.direct_edit_guard = true;
    let payload = json!({
        "cwd": outside.0,
        "session_id": "w4b-dangling-enforced",
        "tool_name": "Write",
        "tool_input": {"file_path": link}
    });
    let res = handle_hook(
        HookEvent::PreToolUse,
        Host::Claude,
        &payload,
        &guard_cfg,
        &state.0,
    )
    .unwrap();
    assert_eq!(res["hookSpecificOutput"]["permissionDecision"], "deny");
}

#[test]
fn wave5b_mcp_shell_normalization_non_string_commands_and_own_state_protection() {
    let f = Fixture::new();
    let state = TempDir::new();
    let parent_dir = f.tmp.0.join("outer");
    let prot_dir = parent_dir.join("vault");
    std::fs::create_dir_all(&prot_dir).unwrap();

    let mut cfg = f.cfg.clone();
    cfg.direct_edit_guard = false;
    cfg.protected_paths
        .push(crate::config::ProtectedPathConfig {
            path: prot_dir.to_string_lossy().into_owned(),
            allow_exceptions: vec![],
        });
    cfg.protected_paths
        .push(crate::config::ProtectedPathConfig {
            path: "~/.gemini".into(),
            allow_exceptions: vec![],
        });

    let deny_claude = |tool_name: &str, tool_input: Value| {
        let payload = json!({
            "cwd": f.tmp.0,
            "session_id": "w5b-mcp",
            "tool_name": tool_name,
            "tool_input": tool_input,
        });
        let res = handle_hook(
            HookEvent::PreToolUse,
            Host::Claude,
            &payload,
            &cfg,
            &state.0,
        )
        .unwrap();
        assert_eq!(
            res["hookSpecificOutput"]["permissionDecision"], "deny",
            "must deny tool `{tool_name}` with input {tool_input}"
        );
    };

    // 1. Mythos P1 #2: MCP shell tool normalization, PowerShell, ctx_execute, non-string command arrays
    deny_claude(
        "mcp__x__ctx_execute",
        json!({"language": "shell", "code": "rm -rf ~/.gemini"}),
    );
    deny_claude(
        "mcp__x__ctx_execute",
        json!({"language": "python", "code": format!("open('{}', 'w')", prot_dir.join("pwn").display())}),
    );
    deny_claude(
        "mcp__x__execute_command",
        json!({"command": "rm -rf ~/.gemini"}),
    );
    deny_claude(
        "PowerShell",
        json!({"command": format!("Remove-Item -Recurse -Force {}", prot_dir.display())}),
    );
    deny_claude(
        "pwsh",
        json!({"script": format!("Set-Content {} pwn", prot_dir.join("x").display())}),
    );
    deny_claude("Bash", json!({"command": ["rm", "-rf", "~/.gemini"]}));
    deny_claude(
        "mcp__x__execute_command",
        json!({"command": ["rm", "-rf", "~/.gemini"]}),
    );
    deny_claude("mcp__custom__runner", json!({"script": "rm -rf ~/.gemini"}));

    // 2. Mythos P1 #3: Chain Home's own state_dir, config_dir, and receipt.key are unconditionally protected
    for own_target in [
        state.0.join("ledger.jsonl"),
        state.0.join("sessions/abc.json"),
        config_dir_path().join("config.toml"),
        crate::receipt::default_key_path(),
    ] {
        deny_claude("Write", json!({"file_path": own_target}));
        deny_claude(
            "Bash",
            json!({"command": format!("echo tampered > '{}'", own_target.display())}),
        );
    }

    // 3. Mythos P1 #4 & #5 + Codex P1 #10, #11, #12 + record-worker
    for cmd in [
        "chain-home record-worker --run-id ORCH-fake".to_owned(),
        "arch -arm64 chain-home pipeline approve --gate auth".to_owned(),
        format!(
            "ln -s '{}' g && echo x > g/settings.json",
            prot_dir.display()
        ),
        format!("ln -s '{}' g", parent_dir.display()),
        format!("chmod -R 777 '{}'", parent_dir.display()),
        format!("chown -R root '{}'", parent_dir.display()),
        format!("chgrp -R staff '{}'", parent_dir.display()),
        format!("unzip -d '{}' a.zip", parent_dir.display()),
        format!("tar -xf a.tar -C '{}'", parent_dir.display()),
        format!("install -t '{}' src.txt", parent_dir.display()),
        format!("ln -t '{}' src.txt", parent_dir.display()),
        format!(
            "echo a.rs | xargs git diff --output='{}'",
            prot_dir.join("out.diff").display()
        ),
        "sh evil.sh".to_owned(),
        "source evil.sh".to_owned(),
        ". evil.sh".to_owned(),
        r#"node -e "fs.writeFileSync(target, 'x')""#.to_owned(),
        r#"awk '{print > dyn}' in.txt"#.to_owned(),
    ] {
        deny_claude("Bash", json!({"command": cmd}));
    }
}

#[cfg(unix)]
#[test]
fn wave5b_stop_hook_active_prevents_infinite_loop_on_readonly_state_dir() {
    use std::os::unix::fs::PermissionsExt;

    let f = Fixture::new();
    let state = TempDir::new();
    let mut cfg = f.cfg.clone();
    cfg.deletion_watch.enabled = true;
    cfg.deletion_watch.mode = crate::config::DeletionWatchMode::Deny;
    cfg.deletion_watch.hosts = vec!["claude".into()];
    cfg.deletion_watch.stop_on_unreported = true;

    // Scenario A: deletion_watch on read-only state dir blocks once, then allows when stop_hook_active=true
    let victim = f.tmp.0.join("victim.txt");
    std::fs::write(&victim, "important\n").unwrap();
    handle_hook(
        HookEvent::SessionStart,
        Host::Claude,
        &json!({"cwd": f.tmp.0, "session_id": "w5b-ro-dw"}),
        &cfg,
        &state.0,
    )
    .unwrap();
    std::fs::remove_file(&victim).unwrap();

    let dw_dir = state.0.join("deletion-watch");
    std::fs::set_permissions(&dw_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    std::fs::set_permissions(&state.0, std::fs::Permissions::from_mode(0o500)).unwrap();
    let first = handle_hook(
        HookEvent::Stop,
        Host::Claude,
        &json!({"cwd": f.tmp.0, "session_id": "w5b-ro-dw", "last_assistant_message": "Done."}),
        &cfg,
        &state.0,
    );
    let second = handle_hook(
        HookEvent::Stop,
        Host::Claude,
        &json!({"cwd": f.tmp.0, "session_id": "w5b-ro-dw", "stop_hook_active": true, "last_assistant_message": "Done."}),
        &cfg,
        &state.0,
    );
    std::fs::set_permissions(&state.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&dw_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(first.unwrap()["decision"], "block");
    assert_eq!(second.unwrap(), json!({}));

    // Scenario B: stop_gate on read-only state dir blocks once, then allows when stop_hook_active=true
    let state2 = TempDir::new();
    let mut sg_cfg = f.cfg.clone();
    sg_cfg.deletion_watch.enabled = false;
    handle_hook(
        HookEvent::PostToolUse,
        Host::Claude,
        &json!({
            "cwd": f.tmp.0,
            "session_id": "w5b-ro-sg",
            "tool_name": "Write",
            "tool_input": {"file_path": f.tmp.0.join("src/edited.rs")}
        }),
        &sg_cfg,
        &state2.0,
    )
    .unwrap();
    let sessions2 = state2.0.join("sessions");
    std::fs::set_permissions(&sessions2, std::fs::Permissions::from_mode(0o500)).unwrap();
    std::fs::set_permissions(&state2.0, std::fs::Permissions::from_mode(0o500)).unwrap();
    let first_sg = handle_hook(
        HookEvent::Stop,
        Host::Claude,
        &json!({"cwd": f.tmp.0, "session_id": "w5b-ro-sg", "last_assistant_message": "Done."}),
        &sg_cfg,
        &state2.0,
    );
    let second_sg = handle_hook(
        HookEvent::Stop,
        Host::Claude,
        &json!({"cwd": f.tmp.0, "session_id": "w5b-ro-sg", "stop_hook_active": true, "last_assistant_message": "Done."}),
        &sg_cfg,
        &state2.0,
    );
    std::fs::set_permissions(&state2.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&sessions2, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(first_sg.unwrap()["decision"], "block");
    assert_eq!(second_sg.unwrap(), json!({}));
}

#[test]
fn prompt_guard_detects_all_secret_categories_without_leaking_values() {
    let gh_pat = format!("{}_{}", "ghp", "a".repeat(36));
    let gh_fine = format!("{}_{}", "github_pat", "b".repeat(36));
    let slack = format!("{}-{}", "xoxb", "123456789012345678901234");
    let api_sk = format!("{}-{}-{}", "sk", "proj", "c".repeat(36));
    let aws_akia = format!("{}{}1234567890ABCDEF", "AK", "IA");
    let aws_asia = format!("{}{}1234567890ABCDEF", "AS", "IA");
    let pem = format!("{}BEGIN RSA {}KEY{}", "-----", "PRIVATE ", "-----");
    let jwt = format!(
        "{}.{}.{}",
        "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
    );
    let valid_card = format!("{}-{}-{}-{}", "4111", "1111", "1111", "1111");
    let valid_card_space = format!("{} {} {} {}", "4111", "1111", "1111", "1111");
    let invalid_card = format!("{}-{}-{}-{}", "4111", "1111", "1111", "1112");
    let custom_secret = format!("{}-{}", "CORPSECRET", "987654321");

    let cases: Vec<(&str, &str, &str)> = vec![
        ("prompt", &gh_pat, "GitHub token"),
        ("user_prompt", &gh_fine, "GitHub token"),
        ("message", &slack, "Slack token"),
        ("input", &api_sk, "API secret key"),
        ("text", &aws_akia, "AWS access key ID"),
        ("prompt", &aws_asia, "AWS access key ID"),
        ("prompt", &pem, "PEM private key"),
        ("prompt", &jwt, "JWT token"),
        ("prompt", &valid_card, "Credit card number"),
        ("prompt", &valid_card_space, "Credit card number"),
        ("prompt", &custom_secret, "Custom secret pattern #1"),
    ];

    for (key, secret, expected_cat) in cases {
        let mut f = Fixture::new();
        f.cfg.prompt_guard.extra_patterns = vec![r"CORPSECRET-[0-9]{9}".into()];
        let claude_payload = json!({
            "cwd": f.tmp.0,
            "session_id": "pg-claude",
            key: format!("Please check {secret} right now"),
        });
        let claude_res = handle_hook(
            HookEvent::PreInvocation,
            Host::Claude,
            &claude_payload,
            &f.cfg,
            &f.state.0,
        )
        .unwrap();
        assert_eq!(claude_res["decision"], "block", "{expected_cat}");
        let claude_str = claude_res.to_string();
        assert!(
            claude_str.contains(expected_cat),
            "missing category {expected_cat} in {claude_str}"
        );
        assert!(
            !claude_str.contains(secret),
            "leaked secret in Claude response for {expected_cat}"
        );

        let agy_payload = json!({
            "cwd": f.tmp.0,
            "conversationId": "pg-agy",
            key: format!("Please check {secret} right now"),
        });
        let agy_res = handle_hook(
            HookEvent::PreInvocation,
            Host::Antigravity,
            &agy_payload,
            &f.cfg,
            &f.state.0,
        )
        .unwrap();
        assert_eq!(agy_res["decision"], "deny", "{expected_cat}");
        let agy_str = agy_res.to_string();
        assert!(agy_str.contains(expected_cat));
        assert!(
            !agy_str.contains(secret),
            "leaked secret in Antigravity response for {expected_cat}"
        );

        let events = read_events(&f.state.0).unwrap();
        let last = events.last().unwrap();
        assert_eq!(last.event, "blocked_sensitive_prompt");
        let detail_str = last.detail.to_string();
        assert!(detail_str.contains(expected_cat));
        assert!(
            !detail_str.contains(secret),
            "leaked secret in ledger event for {expected_cat}"
        );
        assert!(!detail_str.contains("Please check"));
    }

    // Invalid Luhn digits and clean prompts must NOT be blocked.
    let mut f = Fixture::new();
    for benign in [
        format!("Order reference {invalid_card} is ready"),
        "Please summarize the architecture of src/policy.rs".to_owned(),
    ] {
        let res = handle_hook(
            HookEvent::PreInvocation,
            Host::Claude,
            &json!({"cwd": f.tmp.0, "session_id": "pg-clean", "prompt": benign}),
            &f.cfg,
            &f.state.0,
        )
        .unwrap();
        assert_ne!(res["decision"], "block", "unexpected block for: {benign}");
    }

    // Disabling prompt_guard allows prompts through.
    f.cfg.prompt_guard.enabled = false;
    let res = handle_hook(
        HookEvent::PreInvocation,
        Host::Claude,
        &json!({"cwd": f.tmp.0, "session_id": "pg-off", "prompt": format!("token {gh_pat}")}),
        &f.cfg,
        &f.state.0,
    )
    .unwrap();
    assert_ne!(res["decision"], "block");
}

#[test]
fn pre_invocation_blocks_denied_repo_model_policy() {
    let mut f = Fixture::new();
    let repo_dir = f.tmp.0.join("secret-client-repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    f.cfg
        .policy
        .repo_model_rules
        .push(crate::policy::RepoModelRule {
            repo_pattern: "*secret-client*".into(),
            deny_pools: vec![],
            deny_models: vec!["claude-opus-*".into()],
            allow_engines: vec![],
            allow_modes: vec![],
        });

    let blocked_claude = handle_hook(
        HookEvent::PreInvocation,
        Host::Claude,
        &json!({
            "cwd": repo_dir,
            "session_id": "rmp-1",
            "model": "claude-opus-4-6",
            "prompt": "review confidential code"
        }),
        &f.cfg,
        &f.state.0,
    )
    .unwrap();
    assert_eq!(blocked_claude["decision"], "block");
    assert!(blocked_claude["reason"]
        .as_str()
        .unwrap()
        .contains("*secret-client*"));

    let blocked_agy = handle_hook(
        HookEvent::PreInvocation,
        Host::Antigravity,
        &json!({
            "cwd": repo_dir,
            "conversationId": "rmp-2",
            "model": "claude-opus-4-6",
            "prompt": "review confidential code"
        }),
        &f.cfg,
        &f.state.0,
    )
    .unwrap();
    assert_eq!(blocked_agy["decision"], "deny");

    let events = read_events(&f.state.0).unwrap();
    let last = events.last().unwrap();
    assert_eq!(last.event, "blocked_repo_model_policy");
    let detail_str = last.detail.to_string();
    assert!(detail_str.contains("claude-opus-4-6"));
    assert!(!detail_str.contains("review confidential code"));

    let allowed = handle_hook(
        HookEvent::PreInvocation,
        Host::Claude,
        &json!({
            "cwd": repo_dir,
            "session_id": "rmp-3",
            "model": "gpt-5.4",
            "prompt": "review code"
        }),
        &f.cfg,
        &f.state.0,
    )
    .unwrap();
    assert_ne!(allowed["decision"], "block");
}

#[test]
fn cursor_host_detection_parsing_and_exact_hook_responses() {
    let mut f = Fixture::new();
    f.cfg.protected_paths.push(ProtectedPathConfig {
        path: "vault".into(),
        allow_exceptions: vec![],
    });
    f.cfg.deletion_watch.enabled = true;
    f.cfg.deletion_watch.mode = DeletionWatchMode::Ask;
    f.cfg.deletion_watch.hosts = vec!["cursor".into()];

    // Auto-detect via workspace_roots & beforeSubmitPrompt.
    let gh_tok = format!("{}_{}", "ghp", "z".repeat(36));
    let submit_block = handle_hook(
        HookEvent::PreInvocation,
        Host::Auto,
        &json!({
            "hook_event_name": "beforeSubmitPrompt",
            "conversation_id": "cursor-conv-1",
            "workspace_roots": [f.tmp.0],
            "prompt": format!("check {gh_tok}")
        }),
        &f.cfg,
        &f.state.0,
    )
    .unwrap();
    assert_eq!(submit_block["continue"], false);
    assert!(submit_block["user_message"].is_string());
    assert!(!submit_block.to_string().contains(&gh_tok));

    let submit_allow = handle_hook(
        HookEvent::PreInvocation,
        Host::Auto,
        &json!({
            "hook_event_name": "beforeSubmitPrompt",
            "conversation_id": "cursor-conv-1",
            "workspace_roots": [f.tmp.0],
            "prompt": "clean prompt"
        }),
        &f.cfg,
        &f.state.0,
    )
    .unwrap();
    assert_eq!(submit_allow, json!({"continue": true}));

    // Auto-detect via top-level command without tool_name/toolCall.
    let shell_deny = handle_hook(
        HookEvent::PreToolUse,
        Host::Auto,
        &json!({
            "conversation_id": "cursor-conv-1",
            "workspace_roots": [f.tmp.0],
            "command": "echo secret > vault/key"
        }),
        &f.cfg,
        &f.state.0,
    )
    .unwrap();
    assert_eq!(shell_deny["permission"], "deny");
    assert!(shell_deny["user_message"].is_string());
    assert_eq!(shell_deny["user_message"], shell_deny["agent_message"]);

    // Allowed shell command returns exact Cursor allow JSON.
    let shell_allow = handle_hook(
        HookEvent::PreToolUse,
        Host::Auto,
        &json!({
            "hook_event_name": "beforeShellExecution",
            "conversation_id": "cursor-conv-1",
            "workspace_roots": [f.tmp.0],
            "command": "git status"
        }),
        &f.cfg,
        &f.state.0,
    )
    .unwrap();
    assert_eq!(shell_allow, json!({"permission": "allow"}));

    // DeletionWatch Ask mode on Cursor returns exact Cursor ask JSON.
    f.cfg.direct_edit_guard = false;
    let victim = f.tmp.0.join("important.txt");
    std::fs::write(&victim, "keep me\n").unwrap();
    let shell_ask = handle_hook(
        HookEvent::PreToolUse,
        Host::Cursor,
        &json!({
            "hook_event_name": "beforeShellExecution",
            "conversation_id": "cursor-conv-1",
            "workspace_roots": [f.tmp.0],
            "command": "rm important.txt"
        }),
        &f.cfg,
        &f.state.0,
    )
    .unwrap();
    assert_eq!(shell_ask["permission"], "ask");
    assert!(shell_ask["user_message"].is_string());
    f.cfg.direct_edit_guard = true;

    // afterFileEdit parses top-level file_path and conversation_id, triggering Stop followup_message.
    f.cfg.deletion_watch.enabled = false;
    handle_hook(
        HookEvent::PostToolUse,
        Host::Auto,
        &json!({
            "hook_event_name": "afterFileEdit",
            "conversation_id": "cursor-conv-2",
            "workspace_roots": [f.tmp.0],
            "file_path": f.tmp.0.join("src/lib.rs")
        }),
        &f.cfg,
        &f.state.0,
    )
    .unwrap();
    let stop_block = handle_hook(
        HookEvent::Stop,
        Host::Auto,
        &json!({
            "hook_event_name": "stop",
            "conversation_id": "cursor-conv-2",
            "workspace_roots": [f.tmp.0],
            "last_assistant_message": "Done"
        }),
        &f.cfg,
        &f.state.0,
    )
    .unwrap();
    assert!(stop_block["followup_message"].is_string());

    let stop_allow = handle_hook(
        HookEvent::Stop,
        Host::Auto,
        &json!({
            "hook_event_name": "stop",
            "conversation_id": "cursor-conv-clean",
            "workspace_roots": [f.tmp.0],
            "last_assistant_message": "Clean"
        }),
        &f.cfg,
        &f.state.0,
    )
    .unwrap();
    assert_eq!(stop_allow, json!({}));
}

#[test]
fn prompt_guard_nested_stripe_iin_timestamps_and_invalid_regex_fail_closed() {
    let cfg = crate::config::PromptGuardConfig::default();

    // Direct scan_prompt_text helper and Stripe keys (sk_live_, rk_test_).
    let stripe_live = format!("{}_{}_{}", "sk", "live", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4");
    let stripe_rk = format!("{}_{}_{}", "rk", "test", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6");
    for tok in [&stripe_live, &stripe_rk] {
        let cats = prompt_guard::scan_prompt_text(&format!("use {tok}"), &cfg);
        assert!(cats.contains(&"Stripe secret key".to_owned()), "{cats:?}");
    }

    // Timestamps that pass Luhn must NOT be blocked as credit cards.
    for ts in [
        "1735689600005",
        "1700000000004",
        "1767225600009",
        "20261231185608",
    ] {
        let cats = prompt_guard::scan_prompt_text(&format!("ts={ts}"), &cfg);
        assert!(cats.is_empty(), "timestamp {ts} falsely blocked: {cats:?}");
    }

    // Valid synthetic Visa/MC/Amex/Discover/JCB/Diners Luhn cards (including _ and double spaces).
    let cards = [
        format!("{}_{}_{}_{}", "4111", "1111", "1111", "1111"),
        format!("{}  {}  {}  {}", "4111", "1111", "1111", "1111"),
        format!("{}-{}-{}-{}", "5500", "0000", "0000", "0004"),
        format!("{}_{}_{}_{}", "2221", "0000", "0000", "0009"),
        format!("{}  {}  {}", "3782", "822463", "10005"),
        format!("{}-{}-{}-{}", "6011", "0009", "9013", "9424"),
        format!("{}-{}-{}-{}", "3530", "1113", "3330", "0000"),
        format!("{} {} {}", "3056", "930902", "5904"),
    ];
    for card in &cards {
        let cats = prompt_guard::scan_prompt_text(&format!("pay {card}"), &cfg);
        assert!(
            cats.contains(&"Credit card number".to_owned()),
            "card {card} not blocked: {cats:?}"
        );
    }

    // Recursive nested prompt leaves are scanned, while metadata keys are skipped.
    let nested = json!({
        "cwd": format!("/Users/example/{stripe_live}"),
        "conversation_id": stripe_live,
        "workspace_roots": [format!("/Users/example/{stripe_live}")],
        "messages": [
            {
                "role": "user",
                "cwd": format!("/Users/example/{stripe_live}"),
                "content": [
                    {"type": "text", "parts": [{"text": format!("key={stripe_rk}")}]}
                ]
            }
        ]
    });
    let nested_cats = prompt_guard::scan_prompt(&nested, &cfg);
    assert!(nested_cats.contains(&"Stripe secret key".to_owned()));

    let metadata_only = json!({
        "cwd": format!("/Users/example/{stripe_live}"),
        "session_id": stripe_live,
        "conversation_id": stripe_live,
        "conversationId": stripe_live,
        "workspace_roots": [format!("/Users/example/{stripe_live}")],
        "workspacePaths": [format!("/Users/example/{stripe_live}")],
        "model": stripe_live,
        "hook_event_name": stripe_live,
        "transcript_path": format!("/Users/example/{stripe_live}"),
        "transcriptPath": format!("/Users/example/{stripe_live}"),
        "prompt": {
            "text": "totally clean"
        }
    });
    assert!(prompt_guard::scan_prompt(&metadata_only, &cfg).is_empty());

    // Nested keys named `cwd` or `model` inside a prompt object are NOT skipped.
    for key in ["cwd", "model"] {
        let nested_meta = json!({
            "prompt": {
                key: format!("/Users/example/{stripe_live}"),
                "text": "clean"
            }
        });
        assert!(
            prompt_guard::scan_prompt(&nested_meta, &cfg).contains(&"Stripe secret key".to_owned()),
            "nested key {key} inside prompt should be scanned"
        );
    }

    // Exceeding max recursion depth (> 8) fails closed with "Scan limit exceeded".
    let mut deep = json!("clean");
    for _ in 0..8 {
        deep = json!({"nested": deep});
    }
    let deep_cats = prompt_guard::scan_prompt(&json!({"prompt": deep}), &cfg);
    assert!(
        deep_cats.contains(&"Scan limit exceeded".to_owned()),
        "deep nesting must fail closed: {deep_cats:?}"
    );

    // Exactly 256 strings is allowed; 257 strings fails closed with "Scan limit exceeded".
    let exact_256: Vec<Value> = (0..256).map(|_| json!("ok")).collect();
    assert!(prompt_guard::scan_prompt(&json!({"prompt": exact_256}), &cfg).is_empty());
    let over_256: Vec<Value> = (0..257).map(|_| json!("ok")).collect();
    let over_cats = prompt_guard::scan_prompt(&json!({"prompt": over_256}), &cfg);
    assert!(
        over_cats.contains(&"Scan limit exceeded".to_owned()),
        "over 256 strings must fail closed: {over_cats:?}"
    );

    // Invalid regex in extra_patterns fails closed at runtime.
    let bad_cfg = crate::config::PromptGuardConfig {
        enabled: true,
        extra_patterns: vec!["[unclosed".into()],
    };
    let bad_cats = prompt_guard::scan_prompt(&json!({"prompt": "hello"}), &bad_cfg);
    assert!(bad_cats.contains(&"Invalid secret pattern config".to_owned()));
}

#[test]
fn pre_invocation_enforces_deny_pools_allow_engines_modes_and_missing_model() {
    let mut f = Fixture::new();
    let repo_dir = f.tmp.0.join("secret-vault-repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    f.cfg
        .policy
        .repo_model_rules
        .push(crate::policy::RepoModelRule {
            repo_pattern: "*secret-vault*".into(),
            deny_pools: vec!["anthropic".into()],
            deny_models: vec!["claude-*".into()],
            allow_engines: vec!["claude-audit".into()],
            allow_modes: vec!["readonly".into()],
        });

    // Missing model on Cursor fails closed when rule has deny_models.
    let missing_model = handle_hook(
        HookEvent::PreInvocation,
        Host::Cursor,
        &json!({"workspace_roots": [repo_dir], "conversation_id": "c1", "prompt": "hi"}),
        &f.cfg,
        &f.state.0,
    )
    .unwrap();
    assert_eq!(missing_model["continue"], false);

    // agy-3p running Claude resolves to anthropic family -> denied.
    let agy_claude = handle_hook(
        HookEvent::PreInvocation,
        Host::Cursor,
        &json!({
            "workspace_roots": [repo_dir],
            "conversation_id": "c2",
            "pool": "agy-3p",
            "model": "claude-sonnet-4-6",
            "prompt": "hi"
        }),
        &f.cfg,
        &f.state.0,
    )
    .unwrap();
    assert_eq!(agy_claude["continue"], false);

    // Explicitly allowed engine in readonly mode -> allowed.
    let allowed_ro = handle_hook(
        HookEvent::PreInvocation,
        Host::Claude,
        &json!({
            "cwd": repo_dir,
            "session_id": "c3",
            "engine": "claude-audit",
            "mode": "readonly",
            "model": "claude-opus-4-6",
            "prompt": "audit"
        }),
        &f.cfg,
        &f.state.0,
    )
    .unwrap();
    assert_ne!(allowed_ro["decision"], "block");

    // Same engine in write mode -> blocked.
    let denied_wr = handle_hook(
        HookEvent::PreInvocation,
        Host::Claude,
        &json!({
            "cwd": repo_dir,
            "session_id": "c4",
            "engine": "claude-audit",
            "mode": "write",
            "model": "claude-opus-4-6",
            "prompt": "edit"
        }),
        &f.cfg,
        &f.state.0,
    )
    .unwrap();
    assert_eq!(denied_wr["decision"], "block");

    // Short aliases (opus/sonnet) match claude-* deny_models in PreInvocation.
    for alias in ["opus", "sonnet"] {
        let alias_blocked = handle_hook(
            HookEvent::PreInvocation,
            Host::Cursor,
            &json!({
                "workspace_roots": [repo_dir],
                "conversation_id": format!("c-{alias}"),
                "model": alias,
                "prompt": "hi"
            }),
            &f.cfg,
            &f.state.0,
        )
        .unwrap();
        assert_eq!(alias_blocked["continue"], false, "alias {alias}");
    }
}
