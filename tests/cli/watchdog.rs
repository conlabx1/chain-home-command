use super::{
    runner::{disable_sandbox, invoke, records},
    *,
};
use chain_home_command::testing::now;
fn workers(script: &str) -> Sandbox {
    let f = Sandbox::new();
    let first = shell_tool(f.0.join("first"), script);
    let second = shell_tool(f.0.join("second"), "echo alternate");
    f.worker_config(format!(
        r#"
exempt_paths=[]
engines.first = {{ command={first:?}, tier="deep", provider_pool="anthropic", idle_timeout_sec=1 }}
engines.second = {{ command={second:?}, tier="deep", provider_pool="openai" }}
"#
    ));
    for (pool, remaining) in [("anthropic", "98"), ("openai", "44")] {
        f.set_quota(pool, remaining);
    }
    f
}

#[test]
fn silent_tier_worker_reroutes() {
    let f = workers("sleep 10");
    let out = invoke(&f, "readonly", &["--tier", "deep"]);
    let logs = stderr(&out);
    assert!(stdout(&out, 0).contains("alternate"));
    assert_text!(logs; "[ORCH-WORKER-STALL]", "[ORCH-STALL-REROUTE]");
    let events = records(&f);
    assert_eq!(events[1]["event"], "worker_stall");
    assert_eq!(events.last().unwrap()["stallRecoveries"], 1);
    assert_eq!(f.json(0, "status --json")["workerStalls"], 1);
}

#[test]
fn explicit_engine_retries_once() {
    let f =
        workers("if test -f ../attempt; then echo recovered; else touch ../attempt; sleep 10; fi");
    disable_sandbox(&f);
    let out = invoke(&f, "readonly", &["--engine", "first"]);
    assert!(stdout(&out, 0).contains("recovered"));
    assert_eq!(stderr(&out).matches("[ORCH-STALL-RETRY]").count(), 1);
}

#[test]
fn edited_worker_halts() {
    let f = workers("echo edited > file; echo captured; sleep 10");
    let out = invoke(&f, "write", &["--tier", "deep"]);
    let text = stdout(&out, 124);
    assert!(
        text.contains("captured") && !text.contains("alternate"),
        "stdout={text:?} stderr={}",
        stderr(&out)
    );
    assert!(stderr(&out).contains("[ORCH-STALL-HALT]"));
    assert_eq!(read(f.repo().join("file")), "edited\n");
    assert_eq!(records(&f).last().unwrap()["stalled"], true);
    assert_eq!(f.json(0, "status --json")["workerStalls"], 1);
}
fn setup() -> Sandbox {
    let f = Sandbox::new();
    shell_tool(
        f.0.join("orca"),
        r#"
case "$1 $2" in
 "worktree ps") cat ../sessions ;;
 "orchestration send")
 test ! -f ../fail || exit 4
 echo "$@" >> ../sent
 echo '{"ok":true,"result":{}}' ;;
 *) exit 3 ;;
esac"#,
    );
    session(&f, now() - 1200);
    f
}
fn session(f: &Sandbox, progress: i64) {
    files!(f.0.join("sessions") => json!({"ok":true,"result":{"worktrees":[{"botName":"owner","agents":[
        {"state":"working","address":"orca_session_id:sample","updatedAt":progress},
        {"state":"working","address":"dispatch:unknown"}
        ]}]}})
        .to_string());
}
fn command(f: &Sandbox) -> Command {
    let mut cmd = f.command();
    cmd.env_remove("CHAIN_HOME_DISABLE_ORCA_PROBE")
        .env_remove("ORCA_SESSION_ID")
        .env_remove("ORCA_TERMINAL_HANDLE")
        .env("ORCA_CLI_COMMAND", f.0.join("orca"))
        .args(["watch", "--json"]);
    cmd
}
fn check(f: &Sandbox, args: &[&str]) -> Value {
    command(f).args(args).json(0)["sessions"][0].clone()
}

#[test]
fn automatic_wakes_stop_until_recovery() {
    let f = setup();
    let sent = f.0.join("sent");
    let store = f.0.join("state/watchdog.json");
    assert_eq!(check(&f, &[])["stage"], "nudge");
    assert_eq!(check(&f, &["--wake", "--dry-run"])["stage"], "nudge");
    assert!(!sent.exists() && !store.exists());
    let wake = || check(&f, &["--wake"]);
    assert_eq!(wake()["stage"], "nudge");
    assert_eq!(wake()["stage"], "cooldown");
    f.worker_config("[watchdog]\nwake_cooldown_sec=0".into());
    assert_eq!(wake()["stage"], "interrupt");
    assert_eq!(wake()["stage"], "escalate");
    assert_eq!(wake()["stage"], "none");
    session(&f, now());
    let recovered = wake();
    fields!(recovered; "wakeCount" => 0, "escalated" => false);
    let events = records(&f);
    fields!(events.last().unwrap(); "event" => "session_stall_recovered");
    let log = read(sent);
    let calls: Vec<_> = log.lines().collect();
    assert_eq!(calls.len(), 3);
    assert!(
        calls[0].contains("--type question --priority normal") && !calls[0].contains("--interrupt")
    );
    assert!(
        calls[1].contains("--type handoff --priority high") && calls[1].contains("--interrupt")
    );
    assert!(
        calls[2].contains("--to bot:owner --type escalation") && !calls[2].contains("--interrupt")
    );
    assert_eq!(f.json(0, "status --json")["sessionWakes"], 3);
}

#[test]
fn manual_target_validates_and_rejects_self() {
    let f = setup();
    let force = |target: &str| {
        command(&f)
            .env("ORCA_SESSION_ID", "sample")
            .env("ORCA_TERMINAL_HANDLE", "dispatch:mine")
            .args(["--target", target])
            .words("--force-wake --interrupt")
            .exec()
    };
    for bad in [
        "orca_session_id:sample",
        "dispatch:mine",
        "dispatch:../bad",
        "--bad",
        "bot:owner",
    ] {
        assert!(!force(bad).status.success());
    }
    let result = command(&f)
        .env("ORCA_SESSION_ID", "sample")
        .arg("--wake")
        .json(0);
    assert_eq!(result["sessions"][0]["stage"], "none");
    assert!(!f.0.join("sent").exists());
    assert_eq!(parsed(&force("dispatch:other"), 0)["stage"], "interrupt");
    let log = read(f.0.join("sent"));
    assert_text!(log; "--to dispatch:other", "--interrupt");
    assert_eq!(records(&f)[0]["event"], "session_stall_wake");
}

#[test]
fn force_wake_defaults_to_interrupt_supports_nudge_term_handles_and_receipts() {
    let f = Sandbox::new();
    shell_tool(
        f.0.join("orca"),
        r#"
case "$1 $2" in
 "orchestration send")
 echo "$@" >> ../sent
 echo '{"ok":true,"result":{"interrupted":false,"delivery":"queued","note":"queued for next turn"}}' ;;
 *) exit 3 ;;
esac"#,
    );
    // 1. Bare --force-wake immediately sends --interrupt and surfaces WakeReceipt fields.
    let immediate = command(&f)
        .words("--target term_abc12345 --force-wake")
        .json(0);
    fields!(immediate; "ok" => true, "address" => "term_abc12345", "stage" => "interrupt",
        "wakeCount" => 1, "interrupted" => false, "delivery" => "queued",
        "note" => "queued for next turn");
    // 2. --force-wake --nudge sends nudge without --interrupt.
    let nudged = command(&f)
        .words("--target term_abc12345 --force-wake --nudge")
        .json(0);
    fields!(nudged; "stage" => "nudge", "wakeCount" => 2);
    // 3. --interrupt and --nudge conflict.
    let conflict = command(&f)
        .words("--target term_abc12345 --force-wake --interrupt --nudge")
        .exec();
    assert!(!conflict.status.success());
    let log = read(f.0.join("sent"));
    let lines: Vec<_> = log.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("--to term_abc12345") && lines[0].contains("--interrupt"));
    assert!(
        lines[1].contains("--to term_abc12345")
            && lines[1].contains("--type question")
            && !lines[1].contains("--interrupt")
    );
}

#[test]
fn transient_failure_does_not_advance_stage() {
    let f = setup();
    write_file(f.0.join("fail"), "");
    let result = check(&f, &["--wake"]);
    fields!(result; "wakeCount" => 0, "executed" => false);
    fs::remove_file(f.0.join("fail")).unwrap();
    assert_eq!(check(&f, &["--wake"])["stage"], "nudge");
}

#[test]
fn watchdog_badges_follow_progress_and_leave_bot_home_unnotified() {
    let f = setup();
    f.worker_config("[watchdog]\nwake_cooldown_sec=0\nmax_wakes_per_session=1".into());
    let update = |time| {
        write_file(f.0.join("sessions"), json!({"result":{"worktrees":[{
 "botHome":true,"bot":"owner","agents":[{"state":"working","address":"dispatch:bot","updatedAt":time,"interrupted":true}]
 }]}}).to_string())
    };
    let snapshot = || {
        f.command()
            .env_remove("CHAIN_HOME_DISABLE_ORCA_PROBE")
            .env("ORCA_CLI_COMMAND", f.0.join("orca"))
            .args(["ui", "--json"])
            .json(0)
    };
    update(now() - 700);
    assert_eq!(check(&f, &["--wake"])["stage"], "nudge");
    let first = snapshot();
    let a = &first["orca"]["worktrees"][0]["agents"][0];
    fields!(a; "stalled" => true, "interrupted" => true, "wakeCount" => 1,
        "wakeStage" => "nudge");
    fields!(first["watchdog"]; "stalledSessions" => 1, "maxWakesPerSession" => 1);
    assert_eq!(check(&f, &["--wake"])["stage"], "escalate");
    let last = snapshot();
    assert_eq!(last["orca"]["worktrees"][0]["agents"][0]["escalated"], true);
    assert_eq!(last["summary"]["sessionWakes"], 2);
    assert_eq!(read(f.0.join("sent")).lines().count(), 1);
    update(now());
    let reset = snapshot();
    assert_eq!(reset["watchdog"]["stalledSessions"], 0);
    assert_eq!(reset["orca"]["worktrees"][0]["agents"][0]["wakeCount"], 0);
}

#[test]
fn active_worker_heartbeat_advances_after_sustained_output() {
    let f = workers(
        r#"
cat ../state/active-runs/*.json > ../start
i=0
while test "$i" -lt 65; do
 echo progress
 sleep 0.25
 i=$((i+1))
done
cat ../state/active-runs/*.json > ../end
"#,
    );
    disable_sandbox(&f);
    files!(f.0.join("settings/local.toml") => "[engines.first]\nidle_timeout_sec=4\ntimeout_sec=30");
    stdout(&invoke(&f, "readonly", &["--engine", "first"]), 0);
    let read = |name: &str| read_json(f.0.join(name));
    let start = read("start");
    let end = read("end");
    let timestamp = |v: &Value| v["lastActivityAt"].as_i64().unwrap();
    assert!(timestamp(&end) >= timestamp(&start) + 15);
    assert_eq!(start["startedAt"], end["startedAt"]);
}
