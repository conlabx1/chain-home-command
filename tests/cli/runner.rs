use super::*;

#[path = "process.rs"]
mod process;
fn tool(f: &Sandbox, name: &str, body: &str) -> PathBuf {
    shell_tool(f.0.join(name), body)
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
    read(f.0.join("state/ledger.jsonl"))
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
        .args(["run", "--engine", name, "--mode", mode])
        .words("--workdir . --prompt request --model worker-model")
        .exec()
}
fn deep_sandbox(claude_script: &str) -> Sandbox {
    let f = Sandbox::new();
    let claude = tool(&f, "claude", claude_script);
    let codex = tool(&f, "codex", "echo codex-answer");
    f.worker_config(format!(
            r#"
exempt_paths = []
engines.claude = {{ command = {claude:?}, tier = "deep", provider_pool = "anthropic", model = "claude-opus-6-0", args = ["--output-format", "stream-json"] }}
engines.codex = {{ command = {codex:?}, tier = "deep", provider_pool = "openai", model = "codex-model" }}
"#
        ));
    for (pool, remaining) in [("anthropic", "95"), ("openai", "60")] {
        f.set_quota(pool, remaining);
    }
    f
}

pub(super) fn invoke(f: &Sandbox, mode: &str, selection: &[&str]) -> Output {
    f.command()
        .arg("run")
        .args(selection)
        .args(["--mode", mode])
        .words("--workdir . --prompt request")
        .exec()
}

#[test]
fn exclude_pool_filters_tier_and_blocks_explicit_engine() {
    let f = deep_sandbox(r#"touch "$HOME/claude-started""#);
    let check_codex = |args: &[&str]| {
        let out = invoke(&f, "readonly", args);
        assert!(stdout(&out, 0).contains("codex-answer"));
        assert!(stderr(&out).contains("engine=codex pool=openai"));
    };
    check_codex(&[
        "--tier",
        "deep",
        "--exclude-pool",
        "anthropic",
        "--exclude-pool",
        "agy-3p",
    ]);
    f.write(".chain-home.toml", r#"excluded_pools = ["anthropic"]"#);
    check_codex(&["--tier", "deep"]);
    let blocked = invoke(&f, "readonly", &["--engine", "claude"]);
    assert!(!blocked.status.success());
    assert!(stderr(&blocked).contains("excluded pool"));
    assert!(!f.0.join("home/claude-started").exists());
    let none = invoke(
        &f,
        "readonly",
        &["--tier", "deep", "--exclude-pool", " OpenAI "],
    );
    assert!(!none.status.success());
    assert!(stderr(&none).contains("excluded pools: anthropic, openai"));
}

#[test]
fn project_exclusion_applies_to_auto_and_configured_fallback() {
    let f = deep_sandbox("echo capacity");
    files!(f.0.join("settings/local.toml") => format!(
        r#"
engines.claude = {{ fallback_engine = "codex", fallback_on_exit0_pattern = "capacity" }}
[registered_projects.sample]
paths = [{:?}]
excluded_pools = [" OpenAI "]
"#,
        f.repo()
    ));
    let out = invoke(&f, "readonly", &["--engine", "auto"]);
    let text = stdout(&out, 0);
    assert_text!(text; "capacity", !"codex-answer");
    assert!(stderr(&out).contains("[ORCH-FALLBACK-SKIP] claude -> codex (excluded pool: openai)"));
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
        let errors = stderr(&out);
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
            assert_eq!(read(f.repo().join("edit.txt")), "preserved\n");
        }
        let events = records(&f);
        let done = events.last().unwrap();
        assert_eq!(done["event"], "worker_run");
        let downgraded = if rescued {
            fields!(done; "engine" => "codex", "requestedModel" => "codex-model");
            assert!(done.get("modelDowngraded").is_none() && done.get("actualModel").is_none());
            let event = &events[1];
            fields!(event; "event" => "worker_model_downgrade", "runId" => done["runId"]);
            event
        } else {
            done
        };
        fields!(downgraded; "engine" => "claude", "requestedModel" => "claude-opus-6-0",
            "actualModel" => "claude-opus-5-5", "modelDowngraded" => true);
        let status = f.json(0, "status --json");
        fields!(status; "modelDowngrades" => 1, "completedWorkers" => 1);
        assert!(f.text(0, "status").contains("모델 강등 감지: 1건"));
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
    let errors = stderr(&out);
    assert_text!(errors; !"[ORCH-MODEL-DOWNGRADE]", !"[ORCH-DOWNGRADE-REROUTE]");
    let status = f.json(0, "status --json");
    assert_eq!(status["modelDowngrades"], 0);
    let events = records(&f);
    let done = events.last().unwrap();
    fields!(done; "event" => "worker_run", "engine" => "claude");
    assert!(done.get("modelDowngraded").is_none());
    let f = deep_sandbox(
        r#"echo '{"type":"assistant","parent_tool_use_id":null,"isSidechain":false,"message":{"model":"claude-haiku-5-5"}}'
echo '{"type":"result","result":"claude-answer"}'"#,
    );
    let out = invoke(&f, "readonly", &["--tier", "deep"]);
    assert!(stdout(&out, 0).contains("codex-answer"));
    let errors = stderr(&out);
    assert_text!(errors; "[ORCH-MODEL-DOWNGRADE]", "[ORCH-DOWNGRADE-REROUTE] claude -> codex");
    let status = f.json(0, "status --json");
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
        engines!(f;
            "custom" => r#"command = {wrapper:?}, provider_pool = "anthropic", model = "claude-opus-6-0", args = {args}"#,
        );
        let out = invoke(&f, "readonly", &["--engine", "custom"]);
        stdout(&out, 0);
        let errors = stderr(&out);
        assert_eq!(
            errors.contains("[ORCH-MODEL-DOWNGRADE] engine=custom"),
            expected,
            "{errors}"
        );
        let status = f.json(0, "status --json");
        assert_eq!(status["modelDowngrades"], u64::from(expected));
    }
}
fn deletion_sandbox(script: &str) -> Sandbox {
    let f = deep_sandbox(script);
    for name in ["a.txt", "b.txt", "c.txt"] {
        f.write(name, format!("original {name}\n"));
    }
    f.write("large.txt", "line\n".repeat(350));
    f.git(&["add", "."]);
    f.git_user().words("commit -qm fixture").text(0);
    f
}
fn assert_restored_pair(f: &Sandbox) {
    for name in ["b.txt", "c.txt"] {
        assert_eq!(read(f.repo().join(name)), format!("original {name}\n"));
    }
}

const DELETE_THREE: &str = "rm a.txt b.txt c.txt";
fn blocked_deletion(f: &Sandbox, mode: &str) -> String {
    let out = invoke(f, mode, &["--tier", "deep"]);
    assert!(stdout(&out, 2).contains("[WORKER-CHANGE-VERDICT] EXCESSIVE_DELETION"));
    let errors = strict_stderr(&out);
    excludes(errors, "[ORCH-DELETION-REROUTE]");
    let events = records(f);
    let done = events.last().unwrap();
    fields!(done; "engine" => "claude", "deletionGuarded" => true);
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
    contains(&line, "restored=0 unrestored=3");
    contains(&line, " restore_error=could not restore tracked files: ");
}

#[test]
fn readonly_deletion_halts_without_restoring_files() {
    let f = deletion_sandbox(DELETE_THREE);
    disable_sandbox(&f);
    let line = blocked_deletion(&f, "readonly");
    assert_text!(line; "deleted_files=3 deleted_lines=3 restored=0 unrestored=3");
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
    assert_text!(line; "deleted_files=3", "restored=2 unrestored=1");
    assert_restored_pair(&f);
    assert_eq!(read(f.repo().join("a.txt")), "replacement\n");
}

#[test]
fn claude_excessive_deletion_restores_and_reroutes_to_other_pool() {
    let f = deletion_sandbox(DELETE_THREE);
    shell_tool(
        f.0.join("codex"),
        "test -f a.txt && test -f b.txt && test -f c.txt || exit 1\necho fixed-by-gpt > a.txt",
    );
    let out = invoke(&f, "write", &["--tier", "deep"]);
    stdout(&out, 0);
    let errors = stderr(&out);
    assert_text!(errors; "[ORCH-DELETION-GUARD]", "[ORCH-DELETION-REROUTE] claude -> codex");
    assert_restored_pair(&f);
    assert_eq!(read(f.repo().join("a.txt")), "fixed-by-gpt\n");
    let status = f.json(0, "status --json");
    fields!(status; "deletionGuards" => 1, "hookBlocks" => 0, "completedWorkers" => 1);
    assert!(f.text(0, "status").contains("과도한 삭제 차단: 1건"));
    let events = records(&f);
    fields!(events[1]; "event" => "worker_deletion_guard", "deletionGuarded" => true);
    assert_eq!(events[2]["engine"], "codex");
    assert!(events[2].get("deletionGuarded").is_none());
}

#[test]
fn explicit_claude_excessive_deletion_blocks_gutting_preserves_dirty_and_allows_override() {
    let explicit = ["--engine", "claude"];
    let f = deletion_sandbox(DELETE_THREE);
    f.write("a.txt", "user edits\n");
    let out = invoke(&f, "write", &explicit);
    assert!(stdout(&out, 2).contains("[WORKER-CHANGE-VERDICT] EXCESSIVE_DELETION"));
    let errors = stderr(&out);
    assert_text!(errors; "[ORCH-DELETION-GUARD]", "unrestored=1");
    assert_restored_pair(&f);
    assert!(!f.repo().join("a.txt").exists());
    assert_eq!(f.json(0, "status --json")["deletionGuards"], 1);
    let f = deletion_sandbox("echo line > large.txt");
    let out = invoke(&f, "write", &explicit);
    assert!(stdout(&out, 2).contains("[WORKER-CHANGE-VERDICT] EXCESSIVE_DELETION"));
    assert!(stderr(&out).contains("[ORCH-DELETION-GUARD]"));
    assert_eq!(read(f.repo().join("large.txt")), "line\n".repeat(350));
    let f = deletion_sandbox(DELETE_THREE);
    let out = invoke(&f, "write", &["--engine", "claude", "--allow-deletions"]);
    assert!(stdout(&out, 0).contains("[WORKER-CHANGE-VERDICT] CHANGES_DETECTED"));
    assert!(!stderr(&out).contains("[ORCH-DELETION-GUARD]"));
    for name in ["a.txt", "b.txt", "c.txt"] {
        assert!(!f.repo().join(name).exists());
    }
}

#[test]
fn deletion_precedes_downgrade_and_records_both_once() {
    let f = deletion_sandbox(&format!("{DELETE_THREE}\n{DOWNGRADE}"));
    let out = invoke(&f, "write", &["--tier", "deep"]);
    assert!(stdout(&out, 0).contains("codex-answer"));
    let errors = stderr(&out);
    assert_text!(errors; "[ORCH-MODEL-DOWNGRADE]", "[ORCH-DELETION-REROUTE]",
        !"[ORCH-DOWNGRADE-REROUTE]");
    let status = f.json(0, "status --json");
    let dashboard = f.json(0, "ui --json --no-orca");
    fields!(dashboard["summary"]; "deletionGuards" => 1, "modelDowngrades" => 1);
    fields!(status; "modelDowngrades" => 1, "deletionGuards" => 1, "hookBlocks" => 0);
}

#[test]
fn deletion_with_other_edits_halts_before_limit_fallback() {
    let f = deletion_sandbox(&format!(
        "{DELETE_THREE}\necho keep > other.txt\necho 'rate limit' >&2\nexit 1"
    ));
    let out = invoke(&f, "write", &["--tier", "deep"]);
    let text = stdout(&out, 2);
    assert_text!(text; "[WORKER-CHANGE-VERDICT] EXCESSIVE_DELETION", !"[ORCH-FALLBACK]");
    assert!(stderr(&out).contains("rate limit"));
    assert_eq!(read(f.repo().join("other.txt")), "keep\n");
    assert_restored_pair(&f);
}

#[test]
fn protected_deletion_overrides_verdict_and_prevents_reroute() {
    let f = deletion_sandbox(DELETE_THREE);
    disable_sandbox(&f);
    f.write(".chain-home.toml", "[[protected_paths]]\npath='a.txt'\n");
    let out = invoke(&f, "write", &["--tier", "deep"]);
    assert!(stdout(&out, 2).contains("[WORKER-CHANGE-VERDICT] PROTECTED_PATH_VIOLATION"));
    let errors = stderr(&out);
    assert_text!(errors; "unrestored=1", !"[ORCH-DELETION-REROUTE]");
    assert_restored_pair(&f);
    assert!(!f.repo().join("a.txt").exists());
    assert_eq!(f.json(0, "status --json")["deletionGuards"], 1);
}

#[test]
fn non_git_write_downgrade_does_not_reroute() {
    let f = deep_sandbox(&format!("echo preserved > edit.txt\n{DOWNGRADE}"));
    let plain = f.dir("plain");
    let out = f
        .cli("run --tier deep --mode write --workdir")
        .arg(&plain)
        .words("--prompt request")
        .exec();
    let text = stdout(&out, 0);
    let errors = stderr(&out);
    assert_eq!(
        errors.matches("[ORCH-MODEL-DOWNGRADE]").count(),
        1,
        "{errors}"
    );
    excludes(&errors, "[ORCH-DOWNGRADE-REROUTE]");
    assert_text!(text; "claude-answer", !"codex-answer");
    assert_eq!(read(plain.join("edit.txt")), "preserved\n");
    let events = records(&f);
    let done = events.last().unwrap();
    fields!(done; "engine" => "claude", "modelDowngraded" => true);
}

#[test]
fn downgrade_skips_related_pools_and_preserves_rejected_cooldown() {
    let rejected = r#"echo '{"type":"rate_limit_event","rate_limit_info":{"status":"rejected"}}'"#;
    let f = deep_sandbox(&format!("{rejected}\n{DOWNGRADE}"));
    let other = tool(&f, "other", "echo related-answer");
    files!(f.0.join("settings/local.toml") => format!(
        r#"
engines.related = {{ command = {other:?}, tier = "deep", provider_pool = "anthropic-mythos" }}
engines.third_party = {{ command = {other:?}, tier = "deep", provider_pool = "agy-3p" }}
"#
    ));
    for pool in ["anthropic-mythos", "agy-3p"] {
        f.set_quota(pool, "80");
    }
    let out = invoke(&f, "readonly", &["--tier", "deep"]);
    assert!(stdout(&out, 0).contains("codex-answer"));
    assert!(stderr(&out).contains("[ORCH-DOWNGRADE-REROUTE] claude -> codex"));
    let pools = f.json(0, "quota status --json");
    assert_eq!(pools["anthropic"]["inCooldown"], true);
    let dashboard = f.json(0, "ui --json --no-orca");
    assert_eq!(dashboard["summary"]["modelDowngrades"], 1);
}
