use super::*;
use crate::{
    config::{ProtectedPathConfig, RegisteredProject},
    ledger::OrcaWorkerRecord,
    test_support::TempDir,
};

struct Fixture {
    tmp: TempDir,
    cfg: ChainHomeConfig,
}
impl Fixture {
    fn new() -> Self {
        let tmp = TempDir::new();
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
        Self { tmp, cfg }
    }
    fn send(&self, event: HookEvent, mut input: Value) -> Value {
        input["cwd"] = json!(self.tmp.0);
        if input.get("session_id").is_none() && input.get("conversationId").is_none() {
            input["conversationId"] = json!("session");
        }
        handle_hook(event, Host::Auto, &input, &self.cfg, &self.tmp.0).unwrap()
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
        update_session(&self.tmp.0, "session", |s| Ok(s.clone())).unwrap()
    }
    fn worker(&self, id: &str, conv: &str, mode: &str, verdict: &str, age: i64) {
        append_event(
            &self.tmp.0,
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
    assert!(!f.tmp.0.join("sessions").exists());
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
    let events = read_events(&f.tmp.0).unwrap();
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
    update_session(&f.tmp.0, "session", |s| {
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
    update_session(&f.tmp.0, "session", |s| {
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
    update_session(&f.tmp.0, "session", |s| {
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
        &f.tmp.0,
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
    update_session(&f.tmp.0, "session", |s| {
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
        read_events(&f.tmp.0).unwrap().last().unwrap().event,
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
        read_events(&f.tmp.0).unwrap().last().unwrap().event,
        "stop_blocked_report"
    );
}

#[test]
fn legacy_completion_must_be_fresh_for_both_turn_and_pending_slot() {
    let f = Fixture::new();
    f.worker("ORCH-legacy", "", "write", "NO_CHANGES_DETECTED", 120);
    let events = read_events(&f.tmp.0).unwrap();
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
        read_events(&f.tmp.0).unwrap().last().unwrap().event,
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
    let events = read_events(&f.tmp.0).unwrap();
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
        handle_hook(HookEvent::PreToolUse, Host::Auto, &input, &f.cfg, &f.tmp.0).unwrap()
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
            &f.tmp.0,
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
    std::fs::write(f.tmp.0.join("modes.json"), "{")?;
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
            &f.tmp.0,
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
        f.tmp.0.join("modes.json"),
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
