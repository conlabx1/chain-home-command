use super::*;
use std::{
    thread,
    time::{Duration, Instant},
};

#[test]
fn aliases_leaf_scope_secret_masking_and_audit_follow_real_changes() {
    let f = Sandbox::new();
    let worker = tool(
        &f,
        "actor",
        r#"
test -z "${ANTIGRAVITY_CONVERSATION_ID-}${CLAUDECODE-}${AGY_SAMPLE-}${CHAIN_HOME_CONVERSATION_ID-}${REMOVE_FOR_TEST-}"
test "$1" = worker-model && test "$2" = "$CHAIN_HOME_RUN_ID" && test "$3" = write
test "$(cat "$4")" = request && test "$(pwd -P)" = "$5"
test -f "$CHAIN_HOME_STATE_DIR/leaf-tokens/$2.json"
test -n "$CHAIN_HOME_LEAF_TOKEN" && test "$FIXTURE_SECRET" = sample-sensitive-value
printf '%s\n' "$FIXTURE_SECRET" "$CHAIN_HOME_LEAF_TOKEN" >&2
printf '%s\n' "$FIXTURE_SECRET"
printf updated > report.txt
"#,
    );
    config(
        &f,
        format!(
            r#"[policy]
sandbox_mode = "off"
[engines.actor]
command = {worker:?}
aliases = ["alias"]
args_write = ["{{model}}","{{run_id}}","{{mode}}","{{prompt_file}}","{{workdir}}"]
secret_cmd = ["printf","sample-sensitive-value"]
secret_env = "FIXTURE_SECRET"
unset_env = ["REMOVE_FOR_TEST"]
leaf_token = true
"#
        ),
    );
    let out = run(&f, "alias", "write");
    let text = stdout(&out, 0);
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        text.contains("[STATIC-DIFF-AUDIT] PASS")
            && text.contains("[WORKER-CHANGE-VERDICT] CHANGES_DETECTED")
    );
    assert!(
        text.contains("[REDACTED]")
            && err.contains("[REDACTED]")
            && !text.contains("sample-sensitive-value")
            && !err.contains("sample-sensitive-value")
    );
    let events = records(&f);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["event"], "worker_start");
    assert_eq!(events[1]["event"], "worker_run");
    assert_eq!(events[1]["engine"], "actor");
    assert_eq!(events[1]["conversationId"], "parent-thread");
    assert_eq!(events[1]["changedFiles"], json!(["report.txt"]));
    assert_eq!(f.0.join("state/leaf-tokens").read_dir().unwrap().count(), 0);
    let id = events[1]["runId"].as_str().unwrap();
    assert!(regex::Regex::new(r"^ORCH-\d{8}-\d{6}-[0-9a-f]{8}$")
        .unwrap()
        .is_match(id));
    assert_eq!(text.matches(id).count(), 2);
    assert!(stdout(&run(&f, "actor", "write"), 0).contains("NO_CHANGES_DETECTED"));
}

#[test]
fn positional_fallback_chain_cycle_and_readonly_verdict() {
    let f = Sandbox::new();
    let one = tool(&f, "one", "echo limit >&2\nexit 7");
    let two = tool(&f, "two", "echo capacity");
    let three = tool(&f, "three", "cat > new.md\nexit 19");
    let conf = format!(
        r#"[policy]
sandbox_mode = "off"
[engines.one]
command={one:?}
limit_pattern="limit"
fallback_engine="two"
[engines.two]
command={two:?}
fallback_on_exit0_pattern="capacity"
fallback_engine="three"
[engines.three]
command={three:?}
"#
    );
    config(&f, conf.clone());
    let prompt = f.0.join("prompt");
    fs::write(&prompt, "hello").unwrap();
    let args = ["run", "one", "readonly", ".", prompt.to_str().unwrap()];
    let out = stdout(&f.run(&args), 19);
    for marker in [
        "[ORCH-FALLBACK] one -> two",
        "[ORCH-FALLBACK] two -> three",
        "[STATIC-DIFF-AUDIT] FAIL",
        "UNEXPECTED_CHANGES_IN_READONLY",
    ] {
        assert!(out.contains(marker));
    }
    assert_eq!(
        fs::read_to_string(f.repo().join("new.md")).unwrap(),
        "hello"
    );
    config(
        &f,
        conf.replace("fallback_engine=\"three\"", "fallback_engine=\"one\""),
    );
    let result = f.run(&args);
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8(result.stderr).unwrap().contains("cycle"));
}

#[test]
fn protected_path_stops_before_engine_key_probe_or_child_launch() {
    let f = Sandbox::new();
    let actor = tool(&f, "actor", "touch ran");
    config(
        &f,
        format!(
            r#"[[protected_paths]]
path={repo:?}
[engines.actor]
command={actor:?}
"#,
            repo = f.repo()
        ),
    );
    let out = run(&f, "actor", "write");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8(out.stderr).unwrap().contains("protected"));
    assert!(!f.repo().join("ran").exists());
    assert!(!f.0.join("state/ledger.jsonl").exists());
}

#[test]
fn protected_prompt_and_its_link_are_refused_before_reading() {
    let f = Sandbox::new();
    let actor = tool(&f, "actor", "touch ran");
    fs::create_dir(f.repo().join("vault")).unwrap();
    fs::write(f.repo().join("vault/prompt"), [0xff]).unwrap();
    std::os::unix::fs::symlink("vault/prompt", f.repo().join("link")).unwrap();
    config(
        &f,
        format!("[[protected_paths]]\npath='vault'\n[engines.actor]\ncommand={actor:?}"),
    );
    fs::write(f.repo().join(".chain-home.toml"), "protected_paths=[]").unwrap();
    for path in ["vault/prompt", "link", "vault/missing"] {
        let out = f.run(&[
            "run",
            "--engine",
            "actor",
            "--mode",
            "readonly",
            "--workdir",
            ".",
            "--prompt-file",
            path,
        ]);
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8(out.stderr)
            .unwrap()
            .contains("prompt file is protected"));
    }
    assert!(!f.repo().join("ran").exists());
    assert!(!f.0.join("state/ledger.jsonl").exists());
}

#[test]
fn protected_worker_changes_are_recorded_and_fail_both_modes() {
    let f = Sandbox::new();
    let actor = tool(&f, "actor", "mkdir -p vault\necho changed >> vault/item");
    config(
        &f,
        format!(
            "[policy]\nsandbox_mode = \"off\"\n[[protected_paths]]\npath='vault'\n[engines.actor]\ncommand={actor:?}"
        ),
    );
    fs::write(f.repo().join(".chain-home.toml"), "protected_paths=[]").unwrap();
    for mode in ["write", "readonly"] {
        let out = run(&f, "actor", mode);
        let text = stdout(&out, 2);
        assert!(String::from_utf8(out.stderr)
            .unwrap()
            .contains("[PROTECTED-PATH-VIOLATION] vault/item"));
        assert!(text.contains("[WORKER-CHANGE-VERDICT] PROTECTED_PATH_VIOLATION"));
        assert!(text.contains("[STATIC-DIFF-AUDIT] PASS"));
        let events = records(&f);
        let last = events.last().unwrap();
        assert_eq!(last["changeVerdict"], "PROTECTED_PATH_VIOLATION");
        assert_eq!(last["exitCode"], 2);
        assert_eq!(last["changedFiles"], json!(["vault/item"]));
    }
    let status: Value = serde_json::from_str(&stdout(&f.run(&["status", "--json"]), 0)).unwrap();
    assert_eq!(status["changedWorkers"], 2);
    assert_eq!(status["unexpectedChanges"], 1);
}

#[test]
fn nested_worker_run_is_refused_without_deadlock() {
    let f = Sandbox::new();
    std::os::unix::fs::symlink(
        env!("CARGO_BIN_EXE_chain-home"),
        f.0.join("nested-chain-home"),
    )
    .unwrap();
    let actor = tool(
        &f,
        "actor",
        r#"
if ../nested-chain-home run --engine actor --mode write --workdir . --prompt nested; then
    echo "nested run unexpectedly succeeded" >&2
    exit 1
fi
echo "outer worker completed"
"#,
    );
    config(
        &f,
        format!("[engines.actor]\ncommand={actor:?}\ntimeout_sec=5"),
    );

    let out = run(&f, "actor", "write");
    assert!(stdout(&out, 0).contains("outer worker completed"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("nested chain-home run is refused"));
    let events = records(&f);
    let mut runs = events.iter().filter(|event| event["event"] == "worker_run");
    assert_eq!(runs.next().unwrap()["exitCode"], 0);
    assert!(runs.next().is_none());
}

#[test]
fn stale_parent_run_id_allows_normal_worker_run() {
    let f = Sandbox::new();
    let actor = tool(&f, "actor", "echo \"worker completed\"");
    config(
        &f,
        format!("[engines.actor]\ncommand={actor:?}\ntimeout_sec=5"),
    );
    let args = |prompt| {
        [
            "run",
            "--engine",
            "actor",
            "--mode",
            "write",
            "--workdir",
            ".",
            "--prompt",
            prompt,
        ]
    };
    let missing = f
        .command()
        .env("CHAIN_HOME_RUN_ID", "ORCH-missing-parent")
        .args(args("missing-parent"))
        .output()
        .unwrap();
    assert!(stdout(&missing, 0).contains("worker completed"));
    assert!(!String::from_utf8_lossy(&missing.stderr).contains("nested chain-home run is refused"));
    let active = f.0.join("state/active-runs");
    fs::create_dir_all(&active).unwrap();
    fs::write(
        active.join("ORCH-dead-parent.json"),
        r#"{"runId":"ORCH-dead-parent","pid":999999999,"startedAt":1}"#,
    )
    .unwrap();
    let dead = f
        .command()
        .env("CHAIN_HOME_RUN_ID", "ORCH-dead-parent")
        .args(args("dead-parent"))
        .output()
        .unwrap();
    assert!(stdout(&dead, 0).contains("worker completed"));
    assert!(!String::from_utf8_lossy(&dead.stderr).contains("nested chain-home run is refused"));
    let events = records(&f);
    let runs: Vec<_> = events
        .iter()
        .filter(|event| event["event"] == "worker_run")
        .collect();
    assert_eq!(runs.len(), 2);
    assert!(runs.iter().all(|event| event["exitCode"] == 0));
}

#[test]
fn parent_credentials_are_filtered_and_worker_output_is_redacted() {
    let f = Sandbox::new();
    let key = tool(
        &f,
        "key",
        r#"
test -z "${OPENAI_API_KEY-}${ANTHROPIC_API_KEY-}${GEMINI_API_KEY-}${GOOGLE_API_KEY-}${XAI_API_KEY-}"
test -z "${CHAIN_HOME_RUN_ID-}${CHAIN_HOME_LEAF_TOKEN-}${PARENT_CONV_ID-}"
printf only-for-worker
"#,
    );
    let actor = tool(
        &f,
        "gemini",
        r#"
test "$GOOGLE_API_KEY" = google-value
test "$XAI_API_KEY" = only-for-worker
test -z "${GEMINI_API_KEY-}${ANTHROPIC_API_KEY-}${OPENAI_API_KEY-}"
test -z "${CHAIN_HOME_LEAF_TOKEN-}${PARENT_CONV_ID-}"
test "$CHAIN_HOME_RUN_ID" != parent-id
printf '%s\n' "$GOOGLE_API_KEY" "$XAI_API_KEY"
printf '%s\n' openai-value anthropic-value gemini-value xai-value >&2
"#,
    );
    config(
        &f,
        format!(
            r#"[engines.actor]
command={actor:?}
secret_cmd=[{key:?}]
secret_env='XAI_API_KEY'
unset_env=['GEMINI_API_KEY']
"#
        ),
    );
    let command = |args: &[&str]| {
        f.command()
            .env("OPENAI_API_KEY", "openai-value")
            .env("ANTHROPIC_API_KEY", "anthropic-value")
            .env("GEMINI_API_KEY", "gemini-value")
            .env("GOOGLE_API_KEY", "google-value")
            .env("XAI_API_KEY", "xai-value")
            .env("CHAIN_HOME_RUN_ID", "parent-id")
            .env("CHAIN_HOME_LEAF_TOKEN", "parent-token")
            .env("PARENT_CONV_ID", "parent")
            .args(args)
            .output()
            .unwrap()
    };
    let rows: Vec<Value> =
        serde_json::from_str(&stdout(&command(&["engines", "--json"]), 0)).unwrap();
    assert!(rows
        .iter()
        .any(|r| r["name"] == "actor" && r["available"] == true));
    let out = command(&[
        "run",
        "--engine",
        "actor",
        "--workdir",
        ".",
        "--mode",
        "readonly",
        "--prompt",
        "inspect",
    ]);
    let text = stdout(&out, 0);
    let errors = String::from_utf8(out.stderr).unwrap();
    assert_eq!(text.matches("[REDACTED]").count(), 2);
    assert_eq!(errors.matches("[REDACTED]").count(), 4);
    assert!(!text.contains("-value") && !text.contains("only-for-worker"));
    assert!(!errors.contains("-value"));
}

#[test]
fn custom_claude_inherits_scoped_tokens_unless_disabled() {
    let f = Sandbox::new();
    let actor = tool(
        &f,
        "actor",
        r#"
if test -n "${CHAIN_HOME_LEAF_TOKEN-}"; then
    cat "$CHAIN_HOME_STATE_DIR/leaf-tokens/$CHAIN_HOME_RUN_ID.json" > ../record
    echo token-present
else
    echo token-absent
fi
"#,
    );
    config(
        &f,
        format!("[policy]\nsandbox_mode = \"off\"\n[engines.claude]\ncommand={actor:?}"),
    );
    assert!(stdout(&run(&f, "claude", "write"), 0).contains("token-present"));
    let record: Value = serde_json::from_slice(&fs::read(f.0.join("record")).unwrap()).unwrap();
    assert_eq!(record["workdir"], json!(f.repo()));
    assert!(record.get("token").is_none());
    assert!(stdout(&run(&f, "claude", "readonly"), 0).contains("token-absent"));
    fs::write(
        f.0.join("settings/local.toml"),
        "[engines.claude]\nleaf_token=false",
    )
    .unwrap();
    assert!(stdout(&run(&f, "claude", "write"), 0).contains("token-absent"));
}

#[test]
fn repository_lock_is_shared_for_readers_and_exclusive_for_writers() {
    let f = Sandbox::new();
    let actor = tool(
        &f,
        "actor",
        "touch ../ready\nwhile [ ! -f ../done ]; do sleep 0.02; done",
    );
    config(
        &f,
        format!(
            "[policy]\nsandbox_mode = \"off\"\n[engines.actor]\ncommand={actor:?}\ntimeout_sec=10"
        ),
    );
    let hash = Sha256::digest(f.repo().as_os_str().as_encoded_bytes());
    let lock = f.0.join(format!("state/repo-locks/{hash:x}.lock"));
    fs::create_dir(f.repo().join("nested")).unwrap();
    for mode in ["readonly", "write"] {
        let child = f
            .command()
            .args([
                "run",
                "--engine",
                "actor",
                "--workdir",
                "nested",
                "--mode",
                mode,
                "--prompt",
                "wait",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        let ready = f.repo().join("ready");
        let done = f.repo().join("done");
        while !ready.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(ready.is_file());
        let probe = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock)
            .unwrap();
        assert!(matches!(
            probe.try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));
        if mode == "readonly" {
            probe.try_lock_shared().unwrap();
            probe.unlock().unwrap();
        } else {
            assert!(matches!(
                probe.try_lock_shared(),
                Err(fs::TryLockError::WouldBlock)
            ));
        }
        fs::write(&done, "").unwrap();
        stdout(&child.wait_with_output().unwrap(), 0);
        probe.try_lock().unwrap();
        fs::remove_file(ready).unwrap();
        fs::remove_file(done).unwrap();
    }
}

#[test]
fn direct_exit_does_not_wait_for_a_grandchild_holding_pipes() {
    let f = Sandbox::new();
    let actor = tool(&f, "actor", "sleep 12 &\necho finished\nexit 0");
    config(&f, format!("[engines.actor]\ncommand={actor:?}"));
    let started = Instant::now();
    let out = run(&f, "actor", "readonly");
    assert!(started.elapsed() < Duration::from_secs(6));
    assert!(stdout(&out, 0).contains("finished"));
    let pid_file = f.0.join("grandchild.pid");
    let timed = tool(
        &f,
        "timed",
        &format!(
            "sleep 30 &\necho $! > \"{}\"\nsleep 0.85\nexit 0",
            pid_file.display()
        ),
    );
    config(
        &f,
        format!(
            "[policy]\nsandbox_mode = \"off\"\n[engines.timed]\ncommand={timed:?}\ntimeout_sec=1"
        ),
    );
    let started = Instant::now();
    stdout(&run(&f, "timed", "readonly"), 124);
    assert!(started.elapsed() < Duration::from_secs(6));
    assert_eq!(records(&f).last().unwrap()["exitCode"], 124);
    let grandchild_pid: u32 = fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while chain_home_command::ledger::process_alive(grandchild_pid) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(!chain_home_command::ledger::process_alive(grandchild_pid));
}

#[test]
fn interrupt_revokes_leaf_and_finishes_one_record() {
    let f = Sandbox::new();
    let worker = tool(
        &f,
        "slow",
        "test -n \"$CHAIN_HOME_LEAF_TOKEN\"\ntouch ready\nexec sleep 30",
    );
    config(
        &f,
        format!("[engines.slow]\ncommand={worker:?}\nleaf_token=true"),
    );
    let child = f
        .command()
        .args([
            "run",
            "--engine",
            "slow",
            "--mode",
            "write",
            "--workdir",
            ".",
            "--prompt",
            "wait",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    while !f.repo().join("ready").is_file() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(f.repo().join("ready").exists());
    assert!(Command::new("/bin/kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap()
        .success());
    stdout(&child.wait_with_output().unwrap(), 130);
    let events = records(&f);
    assert_eq!(events.len(), 2);
    assert_eq!(events[1]["changeVerdict"], "INTERRUPTED");
    assert_eq!(events[1]["exitCode"], 130);
    let active = f.0.join("state/active-runs");
    assert_eq!(active.read_dir().unwrap().count(), 0);
    assert_eq!(f.0.join("state/leaf-tokens").read_dir().unwrap().count(), 0);
}

#[test]
fn engine_readiness_prints_only_public_metadata_and_non_git_runs_complete() {
    let f = Sandbox::new();
    let worker = tool(&f, "worker", "printf '%s' \"$1\"");
    config(
        &f,
        format!(
            r#"[engines.worker]
command={worker:?}
prompt_via='arg'
[engines.review]
kind='cli'
command={worker:?}
model='fixture-model'
provider_pool='custom-pool'
secret_env='FIXTURE_CLI_KEY'
fallback_engine='worker'
[engines.incomplete]
kind='cli'
command='nonexistent-chain-home-binary-v4'
"#
        ),
    );
    let out = f
        .command()
        .env("FIXTURE_CLI_KEY", "opaque-fixture-value")
        .args(["engines", "--json"])
        .output()
        .unwrap();
    let text = stdout(&out, 0);
    assert!(!text.contains("opaque-fixture-value"));
    assert!(!text.contains("FIXTURE_CLI_KEY"));
    let rows: Vec<Value> = serde_json::from_str(&text).unwrap();
    assert!(rows
        .iter()
        .any(|r| r["name"] == "incomplete" && r["available"] == false));
    assert!(rows.iter().any(|r| r["name"] == "review"
        && r["available"] == true
        && r["model"] == "fixture-model"
        && r["provider_pool"] == "custom-pool"
        && r["fallback_engine"] == "worker"));
    let out = f
        .command()
        .current_dir(&f.0)
        .args([
            "run",
            "--engine",
            "worker",
            "--mode",
            "readonly",
            "--workdir",
            ".",
            "--prompt",
            "sample",
        ])
        .output()
        .unwrap();
    let text = stdout(&out, 0);
    assert!(text.contains("sample") && text.contains("[WORKER-CHANGE-VERDICT] NOT_GIT_REPO"));
}
