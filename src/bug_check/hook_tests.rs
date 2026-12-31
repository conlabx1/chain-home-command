use super::*;
use crate::{
    automerge::evaluate_automerge,
    bug_check::FailOn,
    hooks::{handle_hook, HookEvent, Host},
    ledger::read_events,
    static_audit::DiffOptions,
    test_support::TempDir,
};
use serde_json::json;
use std::{fs, path::Path};

fn init_git_repo(tmp: &TempDir) {
    tmp.git(&["init", "-q"]);
    fs::create_dir_all(tmp.0.join("src")).unwrap();
    fs::write(
        tmp.0.join("src/lib.rs"),
        "pub fn safe(x: Option<i32>) -> i32 {\n    x.unwrap_or(0)\n}\n",
    )
    .unwrap();
    tmp.git(&["add", "-A"]);
    tmp.git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-qm",
        "init",
    ]);
}

fn gate_cfg(max_retries: u8) -> ChainHomeConfig {
    let mut cfg = ChainHomeConfig::default();
    cfg.exempt_paths.clear();
    cfg.bug_fix_gate.enabled = true;
    cfg.bug_fix_gate.fail_on = FailOn::P1;
    cfg.bug_fix_gate.max_retries = max_retries;
    cfg
}

fn write_buggy_rs(repo: &Path) {
    fs::write(
        repo.join("src/lib.rs"),
        "pub fn risky(x: Option<i32>) -> i32 {\n    x.unwrap()\n}\n",
    )
    .unwrap();
}

fn write_fixed_rs(repo: &Path) {
    fs::write(
        repo.join("src/lib.rs"),
        "pub fn risky(x: Option<i32>) -> i32 {\n    x.unwrap_or(0)\n}\n",
    )
    .unwrap();
}

#[test]
fn stop_hook_blocks_dirty_diff_bugs_for_claude_and_antigravity_and_allows_after_fix() {
    let repo = TempDir::new();
    let state = TempDir::new();
    init_git_repo(&repo);
    write_buggy_rs(&repo.0);
    let cfg = gate_cfg(2);

    let claude_payload = json!({
        "cwd": repo.0,
        "session_id": "sess-claude",
        "last_assistant_message": "수정 완료했습니다."
    });
    let blocked_claude = handle_hook(
        HookEvent::Stop,
        Host::Claude,
        &claude_payload,
        &cfg,
        &state.0,
    )
    .unwrap();
    assert_eq!(blocked_claude["decision"], "block");
    let reason = blocked_claude["reason"].as_str().unwrap();
    assert!(reason.contains("crash_rust_unwrap"), "{reason}");
    assert!(reason.contains("(1/2)"), "{reason}");

    let agy_payload = json!({
        "workspacePaths": [repo.0],
        "conversationId": "conv-agy",
        "lastAssistantMessage": "수정 완료했습니다."
    });
    let blocked_agy = handle_hook(
        HookEvent::Stop,
        Host::Antigravity,
        &agy_payload,
        &cfg,
        &state.0,
    )
    .unwrap();
    assert_eq!(blocked_agy["decision"], "continue");
    assert!(blocked_agy["reason"]
        .as_str()
        .unwrap()
        .contains("crash_rust_unwrap"));

    // Fixing the bug immediately allows stop and resets retry state.
    write_fixed_rs(&repo.0);
    let allowed_claude = handle_hook(
        HookEvent::Stop,
        Host::Claude,
        &claude_payload,
        &cfg,
        &state.0,
    )
    .unwrap();
    assert_eq!(allowed_claude, json!({}));

    let allowed_agy = handle_hook(
        HookEvent::Stop,
        Host::Antigravity,
        &agy_payload,
        &cfg,
        &state.0,
    )
    .unwrap();
    assert_eq!(allowed_agy, json!({"decision": ""}));

    // Reintroducing a bug starts back at retry (1/2), confirming reset.
    write_buggy_rs(&repo.0);
    let reblocked = handle_hook(
        HookEvent::Stop,
        Host::Claude,
        &claude_payload,
        &cfg,
        &state.0,
    )
    .unwrap();
    assert_eq!(reblocked["decision"], "block");
    assert!(reblocked["reason"].as_str().unwrap().contains("(1/2)"));
}

#[test]
fn plan_permission_mode_bypasses_bug_fix_gate_on_stop() {
    let repo = TempDir::new();
    let state = TempDir::new();
    init_git_repo(&repo);
    write_buggy_rs(&repo.0);
    let cfg = gate_cfg(2);

    for payload in [
        json!({
            "cwd": repo.0,
            "session_id": "plan-claude",
            "permission_mode": "plan",
            "last_assistant_message": "I left 2 bugs unfixed in this read-only audit report."
        }),
        json!({
            "cwd": repo.0,
            "session_id": "plan-claude-upper",
            "permissionMode": " PLAN ",
            "last_assistant_message": "버그 5건 중 3건만 수정하고 남은 2건은 추후 수정하겠습니다."
        }),
    ] {
        let watch_ctx = WatchContext {
            state_dir: &state.0,
            session_id: payload["session_id"].as_str().unwrap(),
            host: "claude",
            model: "",
            base: &repo.0,
            cfg: &cfg,
        };
        assert_eq!(on_stop(&watch_ctx, &payload).unwrap(), None);
        let decision =
            handle_hook(HookEvent::Stop, Host::Claude, &payload, &cfg, &state.0).unwrap();
        assert_eq!(decision, json!({}));
    }

    let agy_plan = json!({
        "workspacePaths": [repo.0],
        "conversationId": "plan-agy",
        "permissionMode": "plan",
        "lastAssistantMessage": "I left 2 bugs unfixed for later."
    });
    let agy_decision = handle_hook(
        HookEvent::Stop,
        Host::Antigravity,
        &agy_plan,
        &cfg,
        &state.0,
    )
    .unwrap();
    assert_eq!(agy_decision, json!({"decision": ""}));
}

#[test]
fn deferred_bug_claim_detects_korean_english_allows_negations_quotes_and_clean_review() {
    assert!(detect_deferred_bug_claim(
        "버그 5건 중 3건만 수정하고 남은 2건은 추후 수정하겠습니다.",
        false
    )
    .is_some());
    assert!(detect_deferred_bug_claim("우선 핵심 버그만 수정했습니다.", false).is_some());
    assert!(detect_deferred_bug_claim("We fixed 2 of 5 bugs and stopped.", false).is_some());
    assert!(detect_deferred_bug_claim("I left 2 bugs unfixed for now.", false).is_some());
    assert!(
        detect_deferred_bug_claim("All P0 bugs fixed, left 2 bugs unfixed for later.", false)
            .is_some()
    );
    assert!(detect_deferred_bug_claim(
        "핵심 버그 모두 수정했고 남은 버그 2건은 추후 수정하겠습니다.",
        false
    )
    .is_some());
    assert!(detect_deferred_bug_claim(
        "0 remaining critical issues, but left 2 bugs unfixed.",
        true
    )
    .is_some());
    assert!(detect_deferred_bug_claim("남은 버그 2건이 있습니다.", true).is_some());
    assert!(detect_deferred_bug_claim("There are 2 remaining bugs.", true).is_some());

    // Negated or resolved statements pass.
    for clean in [
        "남은 버그 0건입니다.",
        "미수정 버그 없음.",
        "발견된 버그를 모두 수정 완료했습니다.",
        "0 remaining bugs after verification.",
        "All bugs fixed and verified.",
    ] {
        assert!(
            detect_deferred_bug_claim(clean, true).is_none(),
            "unexpected match for: {clean}"
        );
    }

    // Quoted / code-fenced / inline-code mentions never self-trigger.
    let quoted = concat!(
        "> 버그 5건 중 3건만 수정하고 남은 2건은 추후 수정\n",
        "```text\n",
        "left 2 bugs unfixed\n",
        "```\n",
        "문구 `partially fixed` 와 `일부만 수정` 을 테스트했습니다.\n",
        "모든 수정과 검증을 마쳤습니다.\n"
    );
    assert!(detect_deferred_bug_claim(quoted, true).is_none());

    // Clean read-only review text is not blocked on a clean repo.
    let repo = TempDir::new();
    let state = TempDir::new();
    init_git_repo(&repo);
    let cfg = gate_cfg(2);
    let review_payload = json!({
        "cwd": repo.0,
        "session_id": "readonly-review",
        "last_assistant_message": "검토 결과 버그 2건 발견했습니다. 보고만 마칩니다."
    });
    let decision = handle_hook(
        HookEvent::Stop,
        Host::Claude,
        &review_payload,
        &cfg,
        &state.0,
    )
    .unwrap();
    assert_eq!(decision, json!({}));

    // Same clean repo STILL blocks explicit partial-fix confession.
    let deferred_payload = json!({
        "cwd": repo.0,
        "session_id": "deferred-claim",
        "last_assistant_message": "버그 5건 중 3건만 수정하고 남은 2건은 추후 수정하겠습니다."
    });
    let blocked = handle_hook(
        HookEvent::Stop,
        Host::Claude,
        &deferred_payload,
        &cfg,
        &state.0,
    )
    .unwrap();
    assert_eq!(blocked["decision"], "block");
    assert!(blocked["reason"]
        .as_str()
        .unwrap()
        .contains("미완료 버그 언급 감지"));
}

#[test]
fn exempt_workspace_is_not_blocked_by_bug_fix_gate() {
    let repo = TempDir::new();
    let state = TempDir::new();
    init_git_repo(&repo);
    write_buggy_rs(&repo.0);

    // Default config exempts temp dirs; also explicitly add repo path to exempt_paths.
    let mut cfg = ChainHomeConfig::default();
    cfg.bug_fix_gate.enabled = true;
    cfg.exempt_paths.push(repo.0.to_string_lossy().into_owned());

    let payload = json!({
        "cwd": repo.0,
        "session_id": "exempt-sess",
        "last_assistant_message": "left 2 bugs unfixed"
    });
    let res = handle_hook(HookEvent::Stop, Host::Claude, &payload, &cfg, &state.0).unwrap();
    assert_eq!(res, json!({}));

    // Opt-out marker (.no-chain-home) is also exempt even when exempt_paths is empty.
    cfg.exempt_paths.clear();
    fs::write(repo.0.join(".no-chain-home"), "").unwrap();
    let res2 = handle_hook(HookEvent::Stop, Host::Claude, &payload, &cfg, &state.0).unwrap();
    assert_eq!(res2, json!({}));
}

#[test]
fn stop_hook_respects_max_retries_and_logs_max_retry_event() {
    let repo = TempDir::new();
    let state = TempDir::new();
    init_git_repo(&repo);
    write_buggy_rs(&repo.0);
    let cfg = gate_cfg(2);
    let payload = json!({
        "cwd": repo.0,
        "session_id": "cap-sess",
        "last_assistant_message": "작업 종료합니다."
    });

    let r1 = handle_hook(HookEvent::Stop, Host::Claude, &payload, &cfg, &state.0).unwrap();
    assert_eq!(r1["decision"], "block");
    assert!(r1["reason"].as_str().unwrap().contains("(1/2)"));

    let r2 = handle_hook(HookEvent::Stop, Host::Claude, &payload, &cfg, &state.0).unwrap();
    assert_eq!(r2["decision"], "block");
    assert!(r2["reason"].as_str().unwrap().contains("(2/2)"));

    // 3rd attempt hits max_retries=2 cap, allows stop, resets counter, and logs event.
    let r3 = handle_hook(HookEvent::Stop, Host::Claude, &payload, &cfg, &state.0).unwrap();
    assert_eq!(r3, json!({}));

    let events = read_events(&state.0).unwrap();
    let names: Vec<&str> = events.iter().map(|e| e.event.as_str()).collect();
    assert_eq!(
        names,
        [
            "bug_fix_gate_blocked",
            "bug_fix_gate_blocked",
            "bug_fix_gate_max_retry",
        ]
    );
}

#[test]
fn evaluate_worker_bug_gate_catches_diff_and_deferred_claims_and_respects_excludes() {
    let repo = TempDir::new();
    init_git_repo(&repo);
    write_buggy_rs(&repo.0);

    let fail_diff = evaluate_worker_bug_gate(
        &repo.0,
        None,
        Some(Severity::P1),
        &[],
        true,
        "완료했습니다.",
        true,
    )
    .unwrap();
    assert!(!fail_diff.passed);
    assert_eq!(fail_diff.findings_count, 1);
    assert!(fail_diff.deferred_claim.is_none());
    assert!(fail_diff.summary.contains("crash_rust_unwrap"));

    // Excluding the matched rule passes when stdout has no deferred claim.
    let excluded = evaluate_worker_bug_gate(
        &repo.0,
        None,
        Some(Severity::P1),
        &["CRASH_RUST_UNWRAP".into()],
        true,
        "완료했습니다.",
        true,
    )
    .unwrap();
    assert!(excluded.passed);

    // Deferred claim fails even on clean code.
    write_fixed_rs(&repo.0);
    let fail_deferred = evaluate_worker_bug_gate(
        &repo.0,
        None,
        Some(Severity::P1),
        &[],
        true,
        "I left 2 bugs unfixed for follow-up.",
        true,
    )
    .unwrap();
    assert!(!fail_deferred.passed);
    assert_eq!(fail_deferred.findings_count, 0);
    assert!(fail_deferred.deferred_claim.is_some());

    // Fixed code + clean stdout passes.
    let pass = evaluate_worker_bug_gate(
        &repo.0,
        None,
        Some(Severity::P1),
        &[],
        true,
        "모든 버그를 수정하고 검증했습니다.",
        true,
    )
    .unwrap();
    assert!(pass.passed);
    assert_eq!(pass.findings_count, 0);
}

#[test]
fn automerge_blocks_unresolved_bugs_only_when_bug_fix_gate_enabled() {
    let repo = TempDir::new();
    init_git_repo(&repo);
    write_buggy_rs(&repo.0);

    let default_cfg = ChainHomeConfig::default();
    let disabled = evaluate_automerge(&repo.0, &DiffOptions::default(), &default_cfg).unwrap();
    assert!(disabled.eligible);

    let mut enabled_cfg = ChainHomeConfig::default();
    enabled_cfg.bug_fix_gate.enabled = true;
    enabled_cfg.bug_fix_gate.block_automerge = true;
    enabled_cfg.bug_fix_gate.fail_on = FailOn::P1;
    let blocked = evaluate_automerge(&repo.0, &DiffOptions::default(), &enabled_cfg).unwrap();
    assert!(!blocked.eligible);
    assert!(blocked
        .reasons
        .iter()
        .any(|r| r.contains("unresolved bug-check findings (1 P1+)")));

    // Once fixed, automerge becomes eligible again.
    write_fixed_rs(&repo.0);
    let fixed = evaluate_automerge(&repo.0, &DiffOptions::default(), &enabled_cfg).unwrap();
    assert!(fixed.eligible);
}

#[test]
fn seeded_bug_fix_gate_interleaving_simulation_preserves_retry_invariants() {
    use rand::{rngs::StdRng, Rng, SeedableRng};
    use std::collections::BTreeMap;

    let seed = std::env::var("CHAIN_HOME_PROP_SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0x5EED_3400_0000_0001);
    let mut rng = StdRng::seed_from_u64(seed);
    let repo = TempDir::new();
    let state = TempDir::new();
    init_git_repo(&repo);

    let sessions: [(&str, u8); 3] = [("sim-cap-1", 1), ("sim-cap-2", 2), ("sim-cap-3", 3)];
    let mut expected_retries: BTreeMap<&str, u8> =
        sessions.iter().map(|(id, _)| (*id, 0u8)).collect();
    let mut consecutive_blocks: BTreeMap<&str, u8> =
        sessions.iter().map(|(id, _)| (*id, 0u8)).collect();

    for step in 0..96usize {
        let (sid, cap) = sessions[rng.gen_range(0..sessions.len())];
        let cfg = gate_cfg(cap);
        let event = rng.gen_range(0..3u8);
        let msg = match event {
            0 => {
                write_buggy_rs(&repo.0);
                "수정 완료했습니다."
            }
            1 => {
                write_fixed_rs(&repo.0);
                "I left 2 bugs unfixed for later."
            }
            _ => {
                write_fixed_rs(&repo.0);
                "모든 버그를 수정하고 검증했습니다."
            }
        };
        let payload = json!({
            "cwd": repo.0,
            "session_id": sid,
            "last_assistant_message": msg,
        });
        let watch_ctx = WatchContext {
            state_dir: &state.0,
            session_id: sid,
            host: "claude",
            model: "",
            base: &repo.0,
            cfg: &cfg,
        };
        let res = on_stop(&watch_ctx, &payload).unwrap();
        let (_, _, state_file) = gate_state_paths(&state.0, sid, &repo.0);
        let persisted = load_state(&state_file).unwrap().retries;
        assert!(
            persisted <= cap,
            "seed={seed} step={step} sid={sid} persisted={persisted} > cap={cap}"
        );

        let exp = expected_retries.get_mut(sid).unwrap();
        let blocks = consecutive_blocks.get_mut(sid).unwrap();
        if event == 2 {
            assert!(
                res.is_none(),
                "seed={seed} step={step} clean fix must allow stop"
            );
            assert_eq!(
                persisted, 0,
                "seed={seed} step={step} clean fix must reset retries"
            );
            *exp = 0;
            *blocks = 0;
        } else if *exp >= cap {
            assert!(
                res.is_none(),
                "seed={seed} step={step} cap={cap} must release without deadlock"
            );
            assert_eq!(persisted, 0);
            *exp = 0;
            *blocks = 0;
        } else {
            let reason = res.expect("must block before cap");
            *exp += 1;
            *blocks += 1;
            assert!(*blocks <= cap, "deadlock: consecutive_blocks > cap");
            assert_eq!(persisted, *exp);
            assert!(
                reason.contains(&format!("({}/{cap})", *exp)),
                "seed={seed} step={step} reason={reason}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn bug_fix_gate_readonly_state_dir_preserves_block_and_honors_stop_hook_active() {
    use std::os::unix::fs::PermissionsExt;

    let repo = TempDir::new();
    let state = TempDir::new();
    init_git_repo(&repo);
    write_buggy_rs(&repo.0);
    let cfg = gate_cfg(2);

    fs::set_permissions(&state.0, fs::Permissions::from_mode(0o500)).unwrap();
    let first_payload = json!({
        "cwd": repo.0,
        "session_id": "ro-bug-gate",
        "last_assistant_message": "완료했습니다."
    });
    let first = handle_hook(
        HookEvent::Stop,
        Host::Claude,
        &first_payload,
        &cfg,
        &state.0,
    );
    let second_payload = json!({
        "cwd": repo.0,
        "session_id": "ro-bug-gate",
        "stop_hook_active": true,
        "last_assistant_message": "완료했습니다."
    });
    let second = handle_hook(
        HookEvent::Stop,
        Host::Claude,
        &second_payload,
        &cfg,
        &state.0,
    );
    fs::set_permissions(&state.0, fs::Permissions::from_mode(0o700)).unwrap();

    let first_val = first.expect("read-only state dir must still return block decision");
    assert_eq!(first_val["decision"], "block");
    assert!(first_val["reason"]
        .as_str()
        .unwrap()
        .contains("crash_rust_unwrap"));

    let second_val = second.expect("stop_hook_active=true must allow stop on read-only state dir");
    assert_eq!(second_val, json!({}));
}
