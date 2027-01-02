use super::*;
use crate::{
    automerge::evaluate_automerge,
    bug_check::FailOn,
    config::BugFixGateConfig,
    hooks::{handle_hook, HookEvent, Host},
    ledger::read_events,
    static_audit::DiffOptions,
    test_support::TempDir,
};

const DONE: &str = "수정 완료했습니다.";
const DEFER: &str = "I left 2 bugs unfixed for later.";
const PARTIAL: &str = "버그 5건 중 3건만 수정하고 남은 2건은 추후 수정하겠습니다.";

struct Gate {
    repo: TempDir,
    state: TempDir,
    cfg: ChainHomeConfig,
}

impl Gate {
    fn new() -> Self {
        let gate = Self {
            repo: TempDir::new(),
            state: TempDir::new(),
            cfg: ChainHomeConfig {
                exempt_paths: vec![],
                bug_fix_gate: BugFixGateConfig {
                    enabled: true,
                    fail_on: FailOn::P1,
                    max_retries: 2,
                    ..Default::default()
                },
                ..Default::default()
            },
        };
        gate.repo.git(&["init", "-q"]);
        fs::create_dir(gate.repo.0.join("src")).unwrap();
        gate.write("safe", "unwrap_or(0)");
        gate.repo.commit_all("init");
        gate
    }
    fn write(&self, name: &str, call: &str) {
        let source = format!("pub fn {name}(x: Option<i32>) -> i32 {{\n    x.{call}\n}}\n");
        fs::write(self.repo.0.join("src/lib.rs"), source).unwrap();
    }
    fn dirty(&self, buggy: bool) {
        self.write("risky", if buggy { "unwrap()" } else { "unwrap_or(0)" });
    }
    fn payload(&self, sid: &str, msg: &str) -> Value {
        json!({"cwd":self.repo.0, "session_id":sid, "last_assistant_message":msg})
    }
    fn stop(&self, host: Host, payload: &Value) -> Value {
        handle_hook(HookEvent::Stop, host, payload, &self.cfg, &self.state.0).unwrap()
    }
    fn direct(&self, sid: &str, payload: &Value) -> Option<String> {
        let ctx = WatchContext {
            state_dir: &self.state.0,
            session_id: sid,
            host: "claude",
            model: "",
            base: &self.repo.0,
            cfg: &self.cfg,
        };
        on_stop(&ctx, payload).unwrap()
    }
}

#[test]
fn stop_host_decisions_retry_reset_plan_and_cap() {
    use Host::{Antigravity, Claude};
    let g = Gate::new();
    let claude = g.payload("claude", DONE);
    let agy =
        json!({"workspacePaths":[g.repo.0],"conversationId":"agy","lastAssistantMessage":DONE});
    g.dirty(true);
    for (host, payload, decision) in [(Claude, &claude, "block"), (Antigravity, &agy, "continue")] {
        let result = g.stop(host, payload);
        assert_eq!(result["decision"], decision);
        let reason = result["reason"].as_str().unwrap();
        assert!(reason.contains("crash_rust_unwrap") && reason.contains("(1/2)"));
    }
    g.dirty(false);
    assert_eq!(g.stop(Claude, &claude), json!({}));
    assert_eq!(g.stop(Antigravity, &agy), json!({"decision":""}));
    g.dirty(true);
    for step in ["(1/2)", "(2/2)"] {
        let result = g.stop(Claude, &claude);
        assert_eq!(result["decision"], "block");
        assert!(result["reason"].as_str().unwrap().contains(step));
    }
    assert_eq!(g.stop(Claude, &claude), json!({}));
    let events = read_events(&g.state.0).unwrap();
    let names: Vec<_> = events
        .iter()
        .rev()
        .take(3)
        .map(|e| e.event.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "bug_fix_gate_max_retry",
            "bug_fix_gate_blocked",
            "bug_fix_gate_blocked"
        ]
    );
    for (key, mode, msg) in [
        (
            "permission_mode",
            "plan",
            "I left 2 bugs unfixed in this read-only audit report.",
        ),
        ("permissionMode", " PLAN ", PARTIAL),
    ] {
        let mut payload = g.payload(key, msg);
        payload[key] = json!(mode);
        assert_eq!(g.direct(key, &payload), None);
        assert_eq!(g.stop(Claude, &payload), json!({}));
    }
    let mut plan = agy;
    plan["permissionMode"] = json!("plan");
    plan["lastAssistantMessage"] = json!(DEFER);
    assert_eq!(g.stop(Antigravity, &plan), json!({"decision":""}));
}

#[test]
fn deferred_claims_and_exemptions() {
    for msg in [
        PARTIAL,
        "우선 핵심 버그만 수정했습니다.",
        "We fixed 2 of 5 bugs and stopped.",
        "I left 2 bugs unfixed for now.",
        "All P0 bugs fixed, left 2 bugs unfixed for later.",
        "핵심 버그 모두 수정했고 남은 버그 2건은 추후 수정하겠습니다.",
    ] {
        assert!(detect_deferred_bug_claim(msg, false).is_some(), "{msg}");
    }
    for msg in [
        "0 remaining critical issues, but left 2 bugs unfixed.",
        "남은 버그 2건이 있습니다.",
        "There are 2 remaining bugs.",
    ] {
        assert!(detect_deferred_bug_claim(msg, true).is_some(), "{msg}");
    }
    for msg in ["남은 버그 0건입니다.","미수정 버그 없음.","발견된 버그를 모두 수정 완료했습니다.",
        "0 remaining bugs after verification.","All bugs fixed and verified.",
        "> 버그 5건 중 3건만 수정하고 남은 2건은 추후 수정\n```text\nleft 2 bugs unfixed\n```\n문구 `partially fixed` 와 `일부만 수정` 을 테스트했습니다.\n모든 수정과 검증을 마쳤습니다.\n"] {
        assert!(detect_deferred_bug_claim(msg,true).is_none(),"{msg}");
    }
    let mut g = Gate::new();
    let review = g.payload(
        "review",
        "검토 결과 버그 2건 발견했습니다. 보고만 마칩니다.",
    );
    assert_eq!(g.stop(Host::Claude, &review), json!({}));
    let blocked = g.stop(Host::Claude, &g.payload("partial", PARTIAL));
    assert_eq!(blocked["decision"], "block");
    assert!(blocked["reason"]
        .as_str()
        .unwrap()
        .contains("미완료 버그 언급 감지"));
    g.dirty(true);
    let exempt = g.payload("exempt", "left 2 bugs unfixed");
    g.cfg
        .exempt_paths
        .push(g.repo.0.to_string_lossy().into_owned());
    assert_eq!(g.stop(Host::Claude, &exempt), json!({}));
    g.cfg.exempt_paths.clear();
    fs::write(g.repo.0.join(".no-chain-home"), "").unwrap();
    assert_eq!(g.stop(Host::Claude, &exempt), json!({}));
}

#[test]
fn worker_and_automerge_gates() {
    let mut g = Gate::new();
    g.cfg.bug_fix_gate.block_automerge = true;
    let run = |exclude: &[String], msg: &str| {
        evaluate_worker_bug_gate(
            &g.repo.0,
            None,
            Some(Severity::P1),
            exclude,
            true,
            msg,
            true,
        )
        .unwrap()
    };
    let disabled = ChainHomeConfig::default();
    let merge = |cfg| evaluate_automerge(&g.repo.0, &DiffOptions::default(), cfg).unwrap();
    g.dirty(true);
    let bad = run(&[], DONE);
    assert!(!bad.passed && bad.deferred_claim.is_none());
    assert_eq!(bad.findings_count, 1);
    assert!(bad.summary.contains("crash_rust_unwrap"));
    assert!(run(&["CRASH_RUST_UNWRAP".into()], DONE).passed);
    assert!(merge(&disabled).eligible);
    let blocked = merge(&g.cfg);
    assert!(!blocked.eligible);
    assert!(blocked
        .reasons
        .iter()
        .any(|r| r.contains("unresolved bug-check findings (1 P1+)")));
    g.dirty(false);
    assert!(merge(&g.cfg).eligible);
    for (msg, pass) in [
        ("I left 2 bugs unfixed for follow-up.", false),
        ("모든 버그를 수정하고 검증했습니다.", true),
    ] {
        let result = run(&[], msg);
        assert_eq!(result.passed, pass);
        assert_eq!(result.findings_count, 0);
        assert_eq!(result.deferred_claim.is_none(), pass);
    }
}

#[test]
fn seeded_bug_fix_gate_interleaving_simulation_preserves_retry_invariants() {
    use rand::{rngs::StdRng, Rng, SeedableRng};
    let seed = std::env::var("CHAIN_HOME_PROP_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0x5EED_3400_0000_0001);
    let mut rng = StdRng::seed_from_u64(seed);
    let mut g = Gate::new();
    let mut retries = [0u8; 3];
    for step in 0..96 {
        let index = rng.gen_range(0..retries.len());
        let cap = index as u8 + 1;
        let sid = &format!("sim-cap-{cap}");
        g.cfg.bug_fix_gate.max_retries = cap;
        let event = rng.gen_range(0..3u8);
        g.dirty(event == 0);
        let msg = [DONE, DEFER, "모든 버그를 수정하고 검증했습니다."][event as usize];
        let reason = g.direct(sid, &g.payload(sid, msg));
        let n = &mut retries[index];
        *n = if event == 2 || *n >= cap { 0 } else { *n + 1 };
        let (_, _, path) = gate_state_paths(&g.state.0, sid, &g.repo.0);
        assert_eq!(
            load_state(&path).unwrap().retries,
            *n,
            "seed={seed} step={step}"
        );
        assert_eq!(reason.is_none(), *n == 0, "seed={seed} step={step}");
        if let Some(reason) = reason {
            assert!(reason.contains(&format!("({n}/{cap})")), "{reason}");
        }
    }
}

#[cfg(unix)]
#[test]
fn readonly_state_blocks_once() {
    use std::os::unix::fs::PermissionsExt;
    let g = Gate::new();
    g.dirty(true);
    let mut payload = g.payload("ro", DONE);
    fs::set_permissions(&g.state.0, fs::Permissions::from_mode(0o500)).unwrap();
    let first = g.stop(Host::Claude, &payload);
    payload["stop_hook_active"] = json!(true);
    let second = g.stop(Host::Claude, &payload);
    fs::set_permissions(&g.state.0, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(first["decision"], "block");
    assert!(first["reason"]
        .as_str()
        .unwrap()
        .contains("crash_rust_unwrap"));
    assert_eq!(second, json!({}));
}
