use super::*;

#[path = "process.rs"]
mod process;

fn tool(f: &Sandbox, name: &str, body: &str) -> PathBuf {
    shell_tool(f.0.join(name), body)
}
pub(super) fn config(f: &Sandbox, text: String) {
    let text = if text.contains("[policy]") {
        text
    } else {
        format!("{text}\n[policy]\nsandbox_mode = \"off\"\n")
    };
    fs::write(f.0.join("settings/config.toml"), text).unwrap();
}
pub(super) fn disable_sandbox(f: &Sandbox) {
    let path = f.0.join("settings/config.toml");
    if fs::read_to_string(&path)
        .unwrap_or_default()
        .contains("[policy]")
    {
        return;
    }
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    writeln!(file, "\n[policy]\nsandbox_mode = \"off\"").unwrap();
}
pub(super) fn records(f: &Sandbox) -> Vec<Value> {
    fs::read_to_string(f.0.join("state/ledger.jsonl"))
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect()
}
fn run(f: &Sandbox, name: &str, mode: &str) -> Output {
    f.command()
        .env("ANTIGRAVITY_CONVERSATION_ID", "parent-thread")
        .env("CLAUDECODE", "parent")
        .env("AGY_SAMPLE", "parent")
        .env("CHAIN_HOME_CONVERSATION_ID", "other")
        .env("REMOVE_FOR_TEST", "parent")
        .args([
            "run",
            "--engine",
            name,
            "--mode",
            mode,
            "--workdir",
            ".",
            "--prompt",
            "request",
            "--model",
            "worker-model",
        ])
        .output()
        .unwrap()
}

fn deep_sandbox(claude_script: &str) -> Sandbox {
    let f = Sandbox::new();
    let claude = tool(&f, "claude", claude_script);
    let codex = tool(&f, "codex", "echo codex-answer");
    config(
        &f,
        format!(
            r#"
exempt_paths = []
[engines.claude]
command = {claude:?}
tier = "deep"
provider_pool = "anthropic"
model = "claude-opus-6-0"
args = ["--output-format", "stream-json"]
[engines.codex]
command = {codex:?}
tier = "deep"
provider_pool = "openai"
model = "codex-model"
"#
        ),
    );
    for (pool, remaining) in [("anthropic", "95"), ("openai", "60")] {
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

pub(super) fn invoke(f: &Sandbox, mode: &str, selection: &[&str]) -> Output {
    f.command()
        .arg("run")
        .args(selection)
        .args(["--mode", mode, "--workdir", ".", "--prompt", "request"])
        .output()
        .unwrap()
}

#[test]
fn exclude_pool_filters_tier_and_blocks_explicit_engine() {
    let f = deep_sandbox(r#"touch "$HOME/claude-started""#);
    let check_codex = |args: &[&str]| {
        let out = invoke(&f, "readonly", args);
        assert!(stdout(&out, 0).contains("codex-answer"));
        assert!(String::from_utf8_lossy(&out.stderr).contains("engine=codex pool=openai"));
    };
    check_codex(&[
        "--tier",
        "deep",
        "--exclude-pool",
        "anthropic",
        "--exclude-pool",
        "agy-3p",
    ]);
    fs::write(
        f.repo().join(".chain-home.toml"),
        r#"excluded_pools = ["anthropic"]"#,
    )
    .unwrap();
    check_codex(&["--tier", "deep"]);
    let blocked = invoke(&f, "readonly", &["--engine", "claude"]);
    assert!(!blocked.status.success());
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("excluded pool"));
    assert!(!f.0.join("home/claude-started").exists());
    let none = invoke(
        &f,
        "readonly",
        &["--tier", "deep", "--exclude-pool", " OpenAI "],
    );
    assert!(!none.status.success());
    assert!(String::from_utf8_lossy(&none.stderr).contains("excluded pools: anthropic, openai"));
}

#[test]
fn project_exclusion_applies_to_auto_and_configured_fallback() {
    let f = deep_sandbox("echo capacity");
    fs::write(
        f.0.join("settings/local.toml"),
        format!(
            r#"
[registered_projects.sample]
paths = [{:?}]
excluded_pools = [" OpenAI "]
[engines.claude]
fallback_engine = "codex"
fallback_on_exit0_pattern = "capacity"
"#,
            f.repo()
        ),
    )
    .unwrap();
    let out = invoke(&f, "readonly", &["--engine", "auto"]);
    let text = stdout(&out, 0);
    assert!(text.contains("capacity") && !text.contains("codex-answer"));
    assert!(String::from_utf8_lossy(&out.stderr)
        .contains("[ORCH-FALLBACK-SKIP] claude -> codex (excluded pool: openai)"));
}

const DOWNGRADE: &str = r#"echo '{"type":"assistant","message":{"model":"claude-opus-5-5"}}'
echo '{"type":"result","result":"claude-answer"}'"#;

#[test]
fn claude_model_downgrade_emits_warning_and_reroutes_when_unchanged() {
    for (mode, explicit, edit) in [
        ("readonly", true, false),
        ("readonly", false, false),
        ("write", false, false),
        ("write", false, true),
    ] {
        let script = if edit {
            format!("echo preserved > edit.txt\n{DOWNGRADE}")
        } else {
            DOWNGRADE.into()
        };
        let f = deep_sandbox(&script);
        let args = if explicit {
            ["--engine", "claude"]
        } else {
            ["--tier", "deep"]
        };
        let out = invoke(&f, mode, &args);
        let text = stdout(&out, 0);
        let errors = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            errors.matches("[ORCH-MODEL-DOWNGRADE]").count(),
            1,
            "{errors}"
        );
        let rescued = !explicit && !edit;
        assert_eq!(
            errors.contains("[ORCH-DOWNGRADE-REROUTE] claude -> codex"),
            rescued
        );
        assert_eq!(text.contains("codex-answer"), rescued);
        assert_eq!(text.contains("claude-answer"), !rescued);
        if edit {
            assert_eq!(
                fs::read_to_string(f.repo().join("edit.txt")).unwrap(),
                "preserved\n"
            );
        }

        let events = records(&f);
        let done = events.last().unwrap();
        assert_eq!(done["event"], "worker_run");
        let downgraded = if rescued {
            assert_eq!(done["engine"], "codex");
            assert_eq!(done["requestedModel"], "codex-model");
            assert!(done.get("modelDowngraded").is_none() && done.get("actualModel").is_none());
            let event = &events[1];
            assert_eq!(event["event"], "worker_model_downgrade");
            assert_eq!(event["runId"], done["runId"]);
            event
        } else {
            done
        };
        assert_eq!(downgraded["engine"], "claude");
        assert_eq!(downgraded["requestedModel"], "claude-opus-6-0");
        assert_eq!(downgraded["actualModel"], "claude-opus-5-5");
        assert_eq!(downgraded["modelDowngraded"], true);
        let status = json_output(f.run(&["status", "--json"]));
        assert_eq!(status["modelDowngrades"], 1);
        assert_eq!(status["completedWorkers"], 1);
        assert!(stdout(&f.run(&["status"]), 0).contains("모델 강등 감지: 1건"));
    }
}

#[test]
fn claude_subagent_frames_do_not_trigger_model_downgrade() {
    let f = deep_sandbox(
        r#"echo '{"type":"assistant","message":{"model":"claude-opus-6-0"}}'
echo '{"type":"assistant","parent_tool_use_id":"toolu_sub","message":{"model":"claude-haiku-5-5"}}'
echo '{"type":"result","result":"claude-answer","modelUsage":{"claude-opus-6-0":{},"claude-haiku-5-5":{}}}'"#,
    );
    let out = invoke(&f, "readonly", &["--tier", "deep"]);
    assert!(stdout(&out, 0).contains("claude-answer"));
    let errors = String::from_utf8_lossy(&out.stderr);
    assert!(!errors.contains("[ORCH-MODEL-DOWNGRADE]"), "{errors}");
    assert!(!errors.contains("[ORCH-DOWNGRADE-REROUTE]"), "{errors}");
    let status = json_output(f.run(&["status", "--json"]));
    assert_eq!(status["modelDowngrades"], 0);
    let events = records(&f);
    let done = events.last().unwrap();
    assert_eq!(done["event"], "worker_run");
    assert_eq!(done["engine"], "claude");
    assert!(done.get("modelDowngraded").is_none());

    let f = deep_sandbox(
        r#"echo '{"type":"assistant","parent_tool_use_id":null,"isSidechain":false,"message":{"model":"claude-haiku-5-5"}}'
echo '{"type":"result","result":"claude-answer"}'"#,
    );
    let out = invoke(&f, "readonly", &["--tier", "deep"]);
    assert!(stdout(&out, 0).contains("codex-answer"));
    let errors = String::from_utf8_lossy(&out.stderr);
    assert!(errors.contains("[ORCH-MODEL-DOWNGRADE]"), "{errors}");
    assert!(
        errors.contains("[ORCH-DOWNGRADE-REROUTE] claude -> codex"),
        "{errors}"
    );
    let status = json_output(f.run(&["status", "--json"]));
    assert_eq!(status["modelDowngrades"], 1);
    assert_eq!(records(&f).last().unwrap()["engine"], "codex");
}

#[test]
fn custom_anthropic_wrapper_detects_downgrades_only_for_stream_json() {
    for (args, expected) in [
        (r#"["--output-format", "stream-json"]"#, true),
        (r#"["--output-format=stream-json"]"#, true),
        (r#"["--output-format", "json"]"#, false),
    ] {
        let f = Sandbox::new();
        let wrapper = tool(&f, "my-wrapper", DOWNGRADE);
        config(
            &f,
            format!(
                r#"
[engines.custom]
command = {wrapper:?}
provider_pool = "anthropic"
model = "claude-opus-6-0"
args = {args}
"#
            ),
        );
        let out = invoke(&f, "readonly", &["--engine", "custom"]);
        stdout(&out, 0);
        let errors = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            errors.contains("[ORCH-MODEL-DOWNGRADE] engine=custom"),
            expected,
            "{errors}"
        );
        let status = json_output(f.run(&["status", "--json"]));
        assert_eq!(status["modelDowngrades"], u64::from(expected));
    }
}

fn deletion_sandbox(script: &str) -> Sandbox {
    let f = deep_sandbox(script);
    for name in ["a.txt", "b.txt", "c.txt"] {
        fs::write(f.repo().join(name), format!("original {name}\n")).unwrap();
    }
    fs::write(f.repo().join("large.txt"), "line\n".repeat(350)).unwrap();
    for args in [
        &["add", "."][..],
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "fixture",
        ],
    ] {
        stdout(&f.isolated("git").args(args).output().unwrap(), 0);
    }
    f
}

fn assert_restored_pair(f: &Sandbox) {
    for name in ["b.txt", "c.txt"] {
        assert_eq!(
            fs::read_to_string(f.repo().join(name)).unwrap(),
            format!("original {name}\n")
        );
    }
}

const DELETE_THREE: &str = "rm a.txt b.txt c.txt";

fn blocked_deletion(f: &Sandbox, mode: &str) -> String {
    let out = invoke(f, mode, &["--tier", "deep"]);
    assert!(stdout(&out, 2).contains("[WORKER-CHANGE-VERDICT] EXCESSIVE_DELETION"));
    let errors = String::from_utf8(out.stderr).unwrap();
    assert!(!errors.contains("[ORCH-DELETION-REROUTE]"), "{errors}");
    let events = records(f);
    let done = events.last().unwrap();
    assert_eq!(done["engine"], "claude");
    assert_eq!(done["deletionGuarded"], true);
    errors
        .lines()
        .find(|line| line.starts_with("[ORCH-DELETION-GUARD]"))
        .unwrap()
        .to_owned()
}

#[test]
fn checkout_failure_keeps_warning_verdict_and_ledger_event() {
    let f = deletion_sandbox(&format!("{DELETE_THREE}\ntouch .git/index.lock"));
    disable_sandbox(&f);
    let line = blocked_deletion(&f, "write");
    assert!(line.contains("restored=0 unrestored=3"), "{line}");
    assert!(
        line.contains(" restore_error=could not restore tracked files: "),
        "{line}"
    );
}

#[test]
fn readonly_deletion_halts_without_restoring_files() {
    let f = deletion_sandbox(DELETE_THREE);
    disable_sandbox(&f);
    let line = blocked_deletion(&f, "readonly");
    assert!(
        line.contains("deleted_files=3 deleted_lines=3 restored=0 unrestored=3"),
        "{line}"
    );
    assert!(!line.contains("restore_error="));
    for name in ["a.txt", "b.txt", "c.txt"] {
        assert!(!f.repo().join(name).exists());
    }
}

#[test]
fn git_rm_then_recreate_restores_only_missing_files() {
    let f = deletion_sandbox("git rm -q a.txt b.txt c.txt && echo replacement > a.txt");
    disable_sandbox(&f);
    let line = blocked_deletion(&f, "write");
    assert!(line.contains("deleted_files=3"), "{line}");
    assert!(line.contains("restored=2 unrestored=1"), "{line}");
    assert_restored_pair(&f);
    assert_eq!(
        fs::read_to_string(f.repo().join("a.txt")).unwrap(),
        "replacement\n"
    );
}

#[test]
fn claude_excessive_deletion_restores_and_reroutes_to_other_pool() {
    let f = deletion_sandbox(DELETE_THREE);
    tool(
        &f,
        "codex",
        "test -f a.txt && test -f b.txt && test -f c.txt || exit 1\necho fixed-by-gpt > a.txt",
    );
    let out = invoke(&f, "write", &["--tier", "deep"]);
    stdout(&out, 0);
    let errors = String::from_utf8_lossy(&out.stderr);
    assert!(errors.contains("[ORCH-DELETION-GUARD]"), "{errors}");
    assert!(errors.contains("[ORCH-DELETION-REROUTE] claude -> codex"));
    assert_restored_pair(&f);
    assert_eq!(
        fs::read_to_string(f.repo().join("a.txt")).unwrap(),
        "fixed-by-gpt\n"
    );
    let status = json_output(f.run(&["status", "--json"]));
    assert_eq!(status["deletionGuards"], 1);
    assert_eq!(status["hookBlocks"], 0);
    assert_eq!(status["completedWorkers"], 1);
    assert!(stdout(&f.run(&["status"]), 0).contains("과도한 삭제 차단: 1건"));
    let events = records(&f);
    assert_eq!(events[1]["event"], "worker_deletion_guard");
    assert_eq!(events[1]["deletionGuarded"], true);
    assert_eq!(events[2]["engine"], "codex");
    assert!(events[2].get("deletionGuarded").is_none());
}

#[test]
fn explicit_claude_excessive_deletion_blocks_gutting_preserves_dirty_and_allows_override() {
    let explicit = ["--engine", "claude"];
    let f = deletion_sandbox(DELETE_THREE);
    fs::write(f.repo().join("a.txt"), "user edits\n").unwrap();
    let out = invoke(&f, "write", &explicit);
    assert!(stdout(&out, 2).contains("[WORKER-CHANGE-VERDICT] EXCESSIVE_DELETION"));
    let errors = String::from_utf8_lossy(&out.stderr);
    assert!(errors.contains("[ORCH-DELETION-GUARD]"));
    assert!(errors.contains("unrestored=1"));
    assert_restored_pair(&f);
    assert!(!f.repo().join("a.txt").exists());
    assert_eq!(
        json_output(f.run(&["status", "--json"]))["deletionGuards"],
        1
    );

    let f = deletion_sandbox("echo line > large.txt");
    let out = invoke(&f, "write", &explicit);
    assert!(stdout(&out, 2).contains("[WORKER-CHANGE-VERDICT] EXCESSIVE_DELETION"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("[ORCH-DELETION-GUARD]"));
    assert_eq!(
        fs::read_to_string(f.repo().join("large.txt")).unwrap(),
        "line\n".repeat(350)
    );

    let f = deletion_sandbox(DELETE_THREE);
    let out = invoke(&f, "write", &["--engine", "claude", "--allow-deletions"]);
    assert!(stdout(&out, 0).contains("[WORKER-CHANGE-VERDICT] CHANGES_DETECTED"));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("[ORCH-DELETION-GUARD]"));
    for name in ["a.txt", "b.txt", "c.txt"] {
        assert!(!f.repo().join(name).exists());
    }
}

#[test]
fn deletion_precedes_downgrade_and_records_both_once() {
    let f = deletion_sandbox(&format!("{DELETE_THREE}\n{DOWNGRADE}"));
    let out = invoke(&f, "write", &["--tier", "deep"]);
    assert!(stdout(&out, 0).contains("codex-answer"));
    let errors = String::from_utf8_lossy(&out.stderr);
    assert!(errors.contains("[ORCH-MODEL-DOWNGRADE]"));
    assert!(errors.contains("[ORCH-DELETION-REROUTE]"));
    assert!(!errors.contains("[ORCH-DOWNGRADE-REROUTE]"));
    let status = json_output(f.run(&["status", "--json"]));
    let dashboard = json_output(f.run(&["ui", "--json", "--no-orca"]));
    assert_eq!(dashboard["summary"]["deletionGuards"], 1);
    assert_eq!(dashboard["summary"]["modelDowngrades"], 1);
    assert_eq!(status["modelDowngrades"], 1);
    assert_eq!(status["deletionGuards"], 1);
    assert_eq!(status["hookBlocks"], 0);
}

#[test]
fn deletion_with_other_edits_halts_before_limit_fallback() {
    let f = deletion_sandbox(&format!(
        "{DELETE_THREE}\necho keep > other.txt\necho 'rate limit' >&2\nexit 1"
    ));
    let out = invoke(&f, "write", &["--tier", "deep"]);
    let text = stdout(&out, 2);
    assert!(text.contains("[WORKER-CHANGE-VERDICT] EXCESSIVE_DELETION"));
    assert!(!text.contains("[ORCH-FALLBACK]"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("rate limit"));
    assert_eq!(
        fs::read_to_string(f.repo().join("other.txt")).unwrap(),
        "keep\n"
    );
    assert_restored_pair(&f);
}

#[test]
fn protected_deletion_overrides_verdict_and_prevents_reroute() {
    let f = deletion_sandbox(DELETE_THREE);
    disable_sandbox(&f);
    fs::write(
        f.repo().join(".chain-home.toml"),
        "[[protected_paths]]\npath='a.txt'\n",
    )
    .unwrap();
    let out = invoke(&f, "write", &["--tier", "deep"]);
    assert!(stdout(&out, 2).contains("[WORKER-CHANGE-VERDICT] PROTECTED_PATH_VIOLATION"));
    let errors = String::from_utf8_lossy(&out.stderr);
    assert!(errors.contains("unrestored=1"));
    assert!(!errors.contains("[ORCH-DELETION-REROUTE]"));
    assert_restored_pair(&f);
    assert!(!f.repo().join("a.txt").exists());
    assert_eq!(
        json_output(f.run(&["status", "--json"]))["deletionGuards"],
        1
    );
}

#[test]
fn non_git_write_downgrade_does_not_reroute() {
    let f = deep_sandbox(&format!("echo preserved > edit.txt\n{DOWNGRADE}"));
    let plain = f.0.join("plain");
    fs::create_dir_all(&plain).unwrap();
    let out = f
        .command()
        .args([
            "run",
            "--tier",
            "deep",
            "--mode",
            "write",
            "--workdir",
            plain.to_str().unwrap(),
            "--prompt",
            "request",
        ])
        .output()
        .unwrap();
    let text = stdout(&out, 0);
    let errors = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        errors.matches("[ORCH-MODEL-DOWNGRADE]").count(),
        1,
        "{errors}"
    );
    assert!(!errors.contains("[ORCH-DOWNGRADE-REROUTE]"), "{errors}");
    assert!(text.contains("claude-answer"));
    assert!(!text.contains("codex-answer"));
    assert_eq!(
        fs::read_to_string(plain.join("edit.txt")).unwrap(),
        "preserved\n"
    );
    let events = records(&f);
    let done = events.last().unwrap();
    assert_eq!(done["engine"], "claude");
    assert_eq!(done["modelDowngraded"], true);
}

#[test]
fn downgrade_skips_related_pools_and_preserves_rejected_cooldown() {
    let rejected = r#"echo '{"type":"rate_limit_event","rate_limit_info":{"status":"rejected"}}'"#;
    let f = deep_sandbox(&format!("{rejected}\n{DOWNGRADE}"));
    let other = tool(&f, "other", "echo related-answer");
    fs::write(
        f.0.join("settings/local.toml"),
        format!(
            r#"
[engines.related]
command = {other:?}
tier = "deep"
provider_pool = "anthropic-mythos"
[engines.third_party]
command = {other:?}
tier = "deep"
provider_pool = "agy-3p"
"#
        ),
    )
    .unwrap();
    for pool in ["anthropic-mythos", "agy-3p"] {
        stdout(
            &f.run(&[
                "quota",
                "set",
                pool,
                "80",
                "--until",
                "2099-01-01T00:00:00Z",
            ]),
            0,
        );
    }
    let out = invoke(&f, "readonly", &["--tier", "deep"]);
    assert!(stdout(&out, 0).contains("codex-answer"));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("[ORCH-DOWNGRADE-REROUTE] claude -> codex")
    );
    let pools = json_output(f.run(&["quota", "status", "--json"]));
    assert_eq!(pools["anthropic"]["inCooldown"], true);
    let dashboard = json_output(f.run(&["ui", "--json", "--no-orca"]));
    assert_eq!(dashboard["summary"]["modelDowngrades"], 1);
}
