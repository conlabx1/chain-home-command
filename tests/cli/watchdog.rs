use super::{
    runner::{config, disable_sandbox, invoke, records},
    *,
};
use chain_home_command::ledger::now;

fn workers(script: &str) -> Sandbox {
    let f = Sandbox::new();
    let first = shell_tool(f.0.join("first"), script);
    let second = shell_tool(f.0.join("second"), "echo alternate");
    config(
        &f,
        format!(
            r#"
exempt_paths=[]
[engines.first]
command={first:?}
tier="deep"
provider_pool="anthropic"
idle_timeout_sec=1
[engines.second]
command={second:?}
tier="deep"
provider_pool="openai"
"#
        ),
    );
    for (pool, remaining) in [("anthropic", "98"), ("openai", "44")] {
        stdout(
            &f.run(&[
                "quota",
                "set",
                pool,
                remaining,
                "--until",
                "2099-01-01T00:00:00Z",
            ]),
            0,
        );
    }
    f
}

#[test]
fn silent_tier_worker_reroutes() {
    let f = workers("sleep 10");
    let out = invoke(&f, "readonly", &["--tier", "deep"]);
    let logs = String::from_utf8_lossy(&out.stderr);
    assert!(stdout(&out, 0).contains("alternate"));
    assert!(
        logs.contains("[ORCH-WORKER-STALL]") && logs.contains("[ORCH-STALL-REROUTE]"),
        "{logs}"
    );
    let events = records(&f);
    assert_eq!(events[1]["event"], "worker_stall");
    assert_eq!(events.last().unwrap()["stallRecoveries"], 1);
    assert_eq!(json_output(f.run(&["status", "--json"]))["workerStalls"], 1);
}

#[test]
fn explicit_engine_retries_once() {
    let f =
        workers("if test -f ../attempt; then echo recovered; else touch ../attempt; sleep 10; fi");
    disable_sandbox(&f);
    let out = invoke(&f, "readonly", &["--engine", "first"]);
    assert!(stdout(&out, 0).contains("recovered"));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr)
            .matches("[ORCH-STALL-RETRY]")
            .count(),
        1
    );
}

#[test]
fn edited_worker_halts() {
    let f = workers("echo edited > file; echo captured; sleep 10");
    let out = invoke(&f, "write", &["--tier", "deep"]);
    let text = stdout(&out, 124);
    assert!(text.contains("captured") && !text.contains("alternate"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("[ORCH-STALL-HALT]"));
    assert_eq!(
        fs::read_to_string(f.repo().join("file")).unwrap(),
        "edited\n"
    );
    assert_eq!(records(&f).last().unwrap()["stalled"], true);
    assert_eq!(json_output(f.run(&["status", "--json"]))["workerStalls"], 1);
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
    fs::write(
        f.0.join("sessions"),
        json!({"ok":true,"result":{"worktrees":[{"botName":"owner","agents":[
        {"state":"working","address":"orca_session_id:sample","updatedAt":progress},
        {"state":"working","address":"dispatch:unknown"}
        ]}]}})
        .to_string(),
    )
    .unwrap();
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
    json_output(command(f).args(args).output().unwrap())["sessions"][0].clone()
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
    config(&f, "[watchdog]\nwake_cooldown_sec=0".into());
    assert_eq!(wake()["stage"], "interrupt");
    assert_eq!(wake()["stage"], "escalate");
    assert_eq!(wake()["stage"], "none");
    session(&f, now());
    let recovered = wake();
    assert_eq!(recovered["wakeCount"], 0);
    assert_eq!(recovered["escalated"], false);
    assert_eq!(
        records(&f).last().unwrap()["event"],
        "session_stall_recovered"
    );
    let log = fs::read_to_string(sent).unwrap();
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
    assert_eq!(json_output(f.run(&["status", "--json"]))["sessionWakes"], 3);
}

#[test]
fn manual_target_validates_and_rejects_self() {
    let f = setup();
    let force = |target: &str| {
        command(&f)
            .env("ORCA_SESSION_ID", "sample")
            .env("ORCA_TERMINAL_HANDLE", "dispatch:mine")
            .args(["--target", target, "--force-wake", "--interrupt"])
            .output()
            .unwrap()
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
    let result = json_output(
        command(&f)
            .env("ORCA_SESSION_ID", "sample")
            .arg("--wake")
            .output()
            .unwrap(),
    );
    assert_eq!(result["sessions"][0]["stage"], "none");
    assert!(!f.0.join("sent").exists());
    assert_eq!(json_output(force("dispatch:other"))["stage"], "interrupt");
    let log = fs::read_to_string(f.0.join("sent")).unwrap();
    assert!(log.contains("--to dispatch:other") && log.contains("--interrupt"));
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
    let immediate = json_output(
        command(&f)
            .args(["--target", "term_abc12345", "--force-wake"])
            .output()
            .unwrap(),
    );
    assert_eq!(immediate["ok"], true);
    assert_eq!(immediate["address"], "term_abc12345");
    assert_eq!(immediate["stage"], "interrupt");
    assert_eq!(immediate["wakeCount"], 1);
    assert_eq!(immediate["interrupted"], false);
    assert_eq!(immediate["delivery"], "queued");
    assert_eq!(immediate["note"], "queued for next turn");

    // 2. --force-wake --nudge sends nudge without --interrupt.
    let nudged = json_output(
        command(&f)
            .args(["--target", "term_abc12345", "--force-wake", "--nudge"])
            .output()
            .unwrap(),
    );
    assert_eq!(nudged["stage"], "nudge");
    assert_eq!(nudged["wakeCount"], 2);

    // 3. --interrupt and --nudge conflict.
    let conflict = command(&f)
        .args([
            "--target",
            "term_abc12345",
            "--force-wake",
            "--interrupt",
            "--nudge",
        ])
        .output()
        .unwrap();
    assert!(!conflict.status.success());

    let log = fs::read_to_string(f.0.join("sent")).unwrap();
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
    fs::write(f.0.join("fail"), "").unwrap();
    let result = check(&f, &["--wake"]);
    assert_eq!(result["wakeCount"], 0);
    assert_eq!(result["executed"], false);
    fs::remove_file(f.0.join("fail")).unwrap();
    assert_eq!(check(&f, &["--wake"])["stage"], "nudge");
}

#[test]
fn watchdog_badges_follow_progress_and_leave_bot_home_unnotified() {
    let f = setup();
    config(
        &f,
        "[watchdog]\nwake_cooldown_sec=0\nmax_wakes_per_session=1".into(),
    );
    let update = |time| {
        fs::write(f.0.join("sessions"),json!({"result":{"worktrees":[{
 "botHome":true,"bot":"owner","agents":[{"state":"working","address":"dispatch:bot","updatedAt":time,"interrupted":true}]
 }]}}).to_string()).unwrap()
    };
    let snapshot = || {
        json_output(
            f.command()
                .env_remove("CHAIN_HOME_DISABLE_ORCA_PROBE")
                .env("ORCA_CLI_COMMAND", f.0.join("orca"))
                .args(["ui", "--json"])
                .output()
                .unwrap(),
        )
    };
    update(now() - 700);
    assert_eq!(check(&f, &["--wake"])["stage"], "nudge");
    let first = snapshot();
    let a = &first["orca"]["worktrees"][0]["agents"][0];
    assert_eq!(a["stalled"], true);
    assert_eq!(a["interrupted"], true);
    assert_eq!(a["wakeCount"], 1);
    assert_eq!(a["wakeStage"], "nudge");
    assert_eq!(first["watchdog"]["stalledSessions"], 1);
    assert_eq!(first["watchdog"]["maxWakesPerSession"], 1);
    assert_eq!(check(&f, &["--wake"])["stage"], "escalate");
    let last = snapshot();
    assert_eq!(last["orca"]["worktrees"][0]["agents"][0]["escalated"], true);
    assert_eq!(last["summary"]["sessionWakes"], 2);
    assert_eq!(
        fs::read_to_string(f.0.join("sent"))
            .unwrap()
            .lines()
            .count(),
        1
    );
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
    fs::write(
        f.0.join("settings/local.toml"),
        "[engines.first]\nidle_timeout_sec=4\ntimeout_sec=30",
    )
    .unwrap();
    stdout(&invoke(&f, "readonly", &["--engine", "first"]), 0);
    let read =
        |name: &str| serde_json::from_slice::<Value>(&fs::read(f.0.join(name)).unwrap()).unwrap();
    let start = read("start");
    let end = read("end");
    let timestamp = |v: &Value| v["lastActivityAt"].as_i64().unwrap();
    assert!(timestamp(&end) >= timestamp(&start) + 15);
    assert_eq!(start["startedAt"], end["startedAt"]);
}

#[test]
fn active_claude_workflow_prevents_watchdog_false_stall() {
    let f = setup();
    let now_ts = now();
    let wt_path = f.repo().to_string_lossy().into_owned();
    let slug: String = wt_path
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let wf_dir =
        f.0.join("claude/projects")
            .join(slug)
            .join("sess-watch/subagents/workflows/wf_watch");
    fs::create_dir_all(&wf_dir).unwrap();
    fs::write(
        wf_dir.join("journal.jsonl"),
        format!(
            "{}\n{}\n",
            json!({"type":"launched","name":"Watch WF","timestamp": now_ts - 900}),
            json!({"type":"started","agentId":"sub1","label":"Verify","phase":"Check","timestamp": now_ts - 10})
        ),
    )
    .unwrap();
    fs::write(
        f.0.join("sessions"),
        json!({"ok":true,"result":{"worktrees":[{"botName":"owner","path":wt_path,"agents":[
            {"agentType":"claude","state":"working","address":"orca_session_id:wfwatch","updatedAt":now_ts - 1200}
        ]}]}})
        .to_string(),
    )
    .unwrap();
    let s = check(&f, &[]);
    assert_eq!(s["stalled"], false);
    assert_eq!(s["stage"], "none");
    assert_eq!(s["workflow"]["workflowId"], "wf_watch");
    assert_eq!(s["workflow"]["status"], "running");
}
