use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        let root =
            std::env::temp_dir().join(format!("chain-home-cli-{:032x}", rand::random::<u128>()));
        for dir in ["repo", "home", "plugin", "settings"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let root = chain_home_command::paths::resolve_path(&root.to_string_lossy(), None);
        let status = Command::new("git")
            .arg("-C")
            .arg(root.join("repo"))
            .args(["init", "-q"])
            .status()
            .unwrap();
        assert!(status.success());
        Self(root)
    }
    fn repo(&self) -> PathBuf {
        self.0.join("repo")
    }
    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_chain-home"));
        command
            .current_dir(self.repo())
            .env("HOME", self.0.join("home"))
            .env("USERPROFILE", self.0.join("profile"))
            .env("CHAIN_HOME_PLUGIN_ROOT", self.0.join("plugin"))
            .env("CHAIN_HOME_CONFIG_DIR", self.0.join("settings"))
            .env("CHAIN_HOME_STATE_DIR", self.0.join("state"))
            .env_remove("CHAIN_HOME_RUN_ID")
            .env_remove("CHAIN_HOME_LEAF_TOKEN");
        command
    }
    fn run(&self, args: &[&str]) -> Output {
        self.command().args(args).output().unwrap()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn stdout(output: &Output, code: i32) -> String {
    assert_eq!(
        output.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout.clone()).unwrap()
}
fn hook(mut command: Command, event: &str, payload: &Value) -> Value {
    let mut child = command
        .args(["hook", event])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(payload).unwrap())
        .unwrap();
    serde_json::from_str(&stdout(&child.wait_with_output().unwrap(), 0)).unwrap()
}

#[test]
fn filenames_flags_json_and_exit_statuses() {
    let f = Sandbox::new();
    assert_eq!(
        stdout(&f.run(&["static-audit"]), 0).trim(),
        "[STATIC-DIFF-AUDIT] PASS"
    );
    fs::write(f.repo().join("new file.md"), "plain").unwrap();
    let text = stdout(&f.run(&["static-audit"]), 1);
    assert!(text.contains("FAIL (1건)") && text.contains("new file.md"));
    let value: Value =
        serde_json::from_str(&stdout(&f.run(&["static-audit", "--json"]), 1)).unwrap();
    assert_eq!(value["findings"][0]["rule"], "new_md");
    assert!(stdout(&f.run(&["check-automerge"]), 1).contains("MANUAL_REVIEW_REQUIRED"));
    assert!(stdout(&f.run(&["check-automerge", "--allow-new-md"]), 0)
        .contains("ELIGIBLE (1 files, 1 lines)"));
    assert!(stdout(&f.run(&["static-audit", "--cached"]), 0).contains("PASS"));
    assert!(Command::new("git")
        .current_dir(f.repo())
        .args(["add", "--", "new file.md"])
        .status()
        .unwrap()
        .success());
    assert!(stdout(&f.run(&["static-audit", "--cached"]), 1).contains("new file.md"));
    assert!(stdout(&f.run(&["static-audit", "--cached", "--allow-new-md"]), 0).contains("PASS"));
    assert_eq!(
        f.run(&["static-audit", "--base", "missing"]).status.code(),
        Some(2)
    );
}

#[test]
fn help_lists_everyday_commands_and_internal_commands_still_run() {
    let f = Sandbox::new();
    let help = stdout(&f.run(&["--help"]), 0);
    for (name, description) in [
        ("init", "가드·스킬 설치"),
        ("static-audit", "5종 금지 패턴 검사"),
        ("run", "워커 실행 및 변경 판정·장부 기록"),
        ("status", "차단 건수와 최근 장부 조회"),
    ] {
        assert!(
            help.lines().any(|line| {
                line.split_whitespace().next() == Some(name) && line.contains(description)
            }),
            "{name}: {help}"
        );
    }
    for name in ["leaf-token", "record-worker", "resolve-path", "hook"] {
        assert!(!help.contains(name), "{name}: {help}");
    }
    assert_eq!(
        stdout(&f.run(&["leaf-token", "issue", "worker"]), 0)
            .trim()
            .len(),
        64
    );
    stdout(&f.run(&["leaf-token", "revoke", "worker"]), 0);
    let record = stdout(
        &f.run(&[
            "record-worker",
            "--run-id",
            "worker",
            "--event",
            "worker_start",
        ]),
        0,
    );
    assert_eq!(
        serde_json::from_str::<Value>(&record).unwrap()["event"],
        "worker_start"
    );
    assert_eq!(
        Path::new(stdout(&f.run(&["resolve-path", "."]), 0).trim_end()),
        f.repo()
    );
    assert!(hook(f.command(), "SessionStart", &json!({"cwd":f.repo()})).is_object());
}

#[test]
fn init_without_mode_previews_lite_installation() {
    let f = Sandbox::new();
    let preview = stdout(&f.run(&["init", "--dry-run"]), 0);
    assert_eq!(
        preview,
        stdout(&f.run(&["init", "--mode", "lite", "--dry-run"]), 0)
    );
    assert!(preview.contains("예정") && preview.contains("SKILL.md"));
    assert!(!preview.contains("AGENTS.md") && !preview.contains("settings.json"));
    assert!(!f.repo().join("docs").exists());
}

#[test]
fn environment_precedence_and_real_hook_transactions() {
    let f = Sandbox::new();
    let repo = f.repo();
    let plugin = f.0.join("plugin");
    fs::write(
        plugin.join("projects.json"),
        serde_json::to_vec(
            &json!({"registeredProjects":{"sample":{"paths":[repo]}},"exemptPaths":[]}),
        )
        .unwrap(),
    )
    .unwrap();
    let check: Value = serde_json::from_str(&stdout(&f.run(&["check", ".", "--json"]), 0)).unwrap();
    assert_eq!(check["project"], "sample");
    assert_eq!(check["enforced"], true);
    assert_eq!(
        Path::new(stdout(&f.run(&["resolve-path", "~/new"]), 0).trim_end()),
        f.0.join("home/new")
    );
    let issue = [
        "leaf-token",
        "issue",
        "--run-id",
        "ORCH-sample",
        "--mode",
        "write",
    ];
    let token = stdout(&f.run(&issue), 0);
    let payload = json!({"cwd":repo,"session_id":"session","tool_name":"Edit","tool_input":{"file_path":"src/file"}});
    let allowed = || {
        let mut cmd = f.command();
        cmd.env("CHAIN_HOME_RUN_ID", "ORCH-sample")
            .env("CHAIN_HOME_LEAF_TOKEN", token.trim());
        hook(cmd, "PreToolUse", &payload)
    };
    assert_eq!(allowed(), json!({}));
    stdout(
        &f.run(&["leaf-token", "revoke", "--run-id", "ORCH-sample"]),
        0,
    );
    assert_eq!(
        allowed()["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    stdout(
        &f.run(&[
            "record-worker",
            "--mode",
            "write",
            "--run-id",
            "ORCH-sample",
            "--conversation-id",
            "session",
            "--verdict",
            "NO_CHANGES_DETECTED",
        ]),
        0,
    );
    let report = json!({"cwd":repo,"session_id":"session","last_assistant_message":"[Chain Home Status] ORCH-sample"});
    assert_eq!(hook(f.command(), "Stop", &report), json!({}));
    let status: Value =
        serde_json::from_str(&stdout(&f.run(&["status", "--json", "--limit", "1"]), 0)).unwrap();
    assert_eq!(status["unchangedWorkers"], 1);
    assert!(f.0.join("state/sessions/session.json").is_file());
}

#[test]
fn repo_config_cannot_bypass_globally_protected_paths_in_hooks() {
    let f = Sandbox::new();
    let repo = f.repo();
    let area = repo.join("area");
    fs::create_dir(&area).unwrap();
    fs::write(
        repo.join(".chain-home.toml"),
        format!(
            "protected_paths = []\nexempt_paths = ['{}']\n",
            repo.display()
        ),
    )
    .unwrap();
    let decide = |tool: &str, input: Value| {
        let payload =
            json!({"cwd":repo,"session_id":"session","tool_name":tool,"tool_input":input});
        hook(f.command(), "PreToolUse", &payload)["hookSpecificOutput"]["permissionDecision"]
            .clone()
    };
    let calls = [
        ("Write", json!({"file_path":area.join("file")})),
        ("Bash", json!({"command":"echo data > file","cwd":area})),
        (
            "Bash",
            json!({"command":"chain-home run --mode write","cwd":area}),
        ),
        ("Bash", json!({"command":"codex exec task","cwd":area})),
    ];
    for (tool, input) in &calls {
        assert_eq!(decide(tool, input.clone()), Value::Null, "{input}");
    }
    fs::write(
        f.0.join("settings/config.toml"),
        format!("[[protected_paths]]\npath = '{}'\n", area.display()),
    )
    .unwrap();
    for (tool, input) in &calls {
        assert_eq!(decide(tool, input.clone()), "deny", "{input}");
    }
}

#[test]
fn state_directories_follow_plugin_markers_and_xdg() {
    let f = Sandbox::new();
    let write = |plugin: &Path| {
        let mut cmd = f.command();
        cmd.env_remove("CHAIN_HOME_PLUGIN_ROOT")
            .env("PLUGIN_ROOT", plugin)
            .env_remove("CHAIN_HOME_STATE_DIR")
            .env_remove("CHAIN_HOME_CONFIG_DIR")
            .env("XDG_CONFIG_HOME", f.0.join("xdg"));
        stdout(
            &cmd.args(["leaf-token", "issue", "--run-id", "run"])
                .output()
                .unwrap(),
            0,
        );
    };
    let plugin = f.0.join("plugin");
    write(&plugin);
    assert!(f
        .0
        .join("xdg/chain-home/state/leaf-tokens/run.json")
        .is_file());
    fs::write(plugin.join("hooks.json"), "{}").unwrap();
    write(&plugin);
    assert!(plugin.join("state/leaf-tokens/run.json").is_file());
}

#[test]
fn positional_tokens_and_legacy_events_are_visible_in_both_status_formats() {
    let f = Sandbox::new();
    let token = stdout(&f.run(&["leaf-token", "create", "run", "write"]), 0);
    assert_eq!(token.trim().len(), 64);
    stdout(&f.run(&["leaf-token", "remove", "run"]), 0);
    assert!(!f.0.join("state/leaf-tokens/run.json").exists());
    stdout(
        &f.run(&[
            "record-worker",
            "--event",
            "worker_start",
            "--run-id",
            "run",
            "--engine",
            "",
            "--conversation-id",
            "",
            "--mode",
            "",
            "--exit-code",
            "",
            "--duration",
            "",
            "--branch",
            "",
            "--changed-files",
            "",
        ]),
        0,
    );
    for verdict in ["INTERRUPTED", "NOT_GIT_REPO"] {
        stdout(
            &f.run(&[
                "record-worker",
                "--event",
                "worker_run",
                "--run-id",
                "run",
                "--mode",
                "readonly",
                "--change-verdict",
                verdict,
                "--exit-code",
                "130",
                "--duration",
                "3661",
                "--changed-files",
                "a,b",
                "--branch",
                "main",
            ]),
            0,
        );
    }
    let machine: Value = serde_json::from_str(&stdout(&f.run(&["status", "--json"]), 0)).unwrap();
    assert_eq!(machine["completedWorkers"], 2);
    assert_eq!(machine["interruptedWorkers"], 1);
    assert_eq!(machine["recent"][0]["changedFiles"], json!(["a", "b"]));
    assert_eq!(machine["recent"][0]["exitCode"], 130);
    let human = stdout(&f.run(&["status"]), 0);
    assert!(human.contains("1시간 1분 1초") && human.contains("교차 검증(readonly) 2회"));
    let check = stdout(&f.run(&["check", "."]), 0);
    for label in [
        "입력 경로",
        "정규화 경로",
        "강제 적용",
        "프로젝트",
        "판정 이유",
        "저장소 루트",
        "보호 경로 워커 차단",
    ] {
        assert!(check.contains(label));
    }
    let mut child = f
        .command()
        .args(["hook", "PreToolUse", "--host", "antigravity"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"toolCall":{"name":"read_file"}}"#)
        .unwrap();
    assert_eq!(stdout(&child.wait_with_output().unwrap(), 0), "");
}

#[cfg(unix)]
mod runner {
    use super::*;
    use std::{
        os::unix::fs::PermissionsExt,
        thread,
        time::{Duration, Instant},
    };

    fn tool(f: &Sandbox, name: &str, body: &str) -> PathBuf {
        let path = f.0.join(name);
        fs::write(&path, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }
    fn config(f: &Sandbox, text: String) {
        fs::write(f.0.join("settings/config.toml"), text).unwrap();
    }
    fn records(f: &Sandbox) -> Vec<Value> {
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
                r#"[engines.actor]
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
        assert!(regex::Regex::new(r"^ORCH-\d{8}-\d{6}-[0-9a-f]{4}$")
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
            r#"[engines.one]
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
        assert_eq!(f.0.join("state/leaf-tokens").read_dir().unwrap().count(), 0);
    }

    #[test]
    fn engine_readiness_prints_only_public_metadata_and_non_git_runs_complete() {
        let f = Sandbox::new();
        let worker = tool(&f, "worker", "printf '%s' \"$1\"");
        config(&f,format!("[engines.worker]\ncommand={worker:?}\nprompt_via='arg'\n[engines.review]\nkind='http'\nprovider='openai-compatible'\napi_key_env='FIXTURE_HTTP_KEY'\nfallback_engine='worker'\n"));
        let out = f
            .command()
            .env("FIXTURE_HTTP_KEY", "opaque-fixture-value")
            .args(["engines", "--json"])
            .output()
            .unwrap();
        let text = stdout(&out, 0);
        assert!(!text.contains("opaque-fixture-value"));
        let rows: Vec<Value> = serde_json::from_str(&text).unwrap();
        assert!(rows.iter().any(|r| r["name"] == "review"
            && r["available"] == true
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
}

#[test]
fn full_init_with_an_isolated_home_preserves_existing_host_settings() {
    let f = Sandbox::new();
    let home = f.0.join("home");
    let claude = home.join(".claude");
    fs::create_dir_all(&claude).unwrap();
    let settings = claude.join("settings.json");
    fs::write(&settings, r#"{"permissions":{"allow":["Read"]}}"#).unwrap();
    let args = [
        "init",
        "--mode",
        "full",
        "--host",
        "all",
        "--target-dir",
        ".",
    ];
    let preview = || {
        stdout(
            &f.command().args(args).arg("--dry-run").output().unwrap(),
            0,
        )
    };
    let plan = preview();
    assert!(
        plan.contains("예정")
            && plan.contains("기존 ~/.claude/settings.json 사용자 설정은 보존됩니다.")
    );
    assert!(
        plan.contains("AGENTS.md 규칙 블록 추가")
            && plan.contains("<!-- CHAIN-HOME-START -->\n# Chain Home")
    );
    assert_eq!(
        fs::read_to_string(&settings).unwrap(),
        r#"{"permissions":{"allow":["Read"]}}"#
    );
    assert!(!f.repo().join("AGENTS.md").exists());
    assert!(!f.repo().join(".chain-home.toml").exists());
    assert!(!f.repo().join("docs").exists());
    assert!(!home.join(".agents").exists());
    assert!(!home.join(".gemini").exists());
    assert!(!f.0.join("settings/bin").exists());
    stdout(&f.run(&args), 0);
    let content = fs::read(&settings).unwrap();
    let value: Value = serde_json::from_slice(&content).unwrap();
    assert_eq!(value["permissions"]["allow"], json!(["Read"]));
    let cmd = value["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    assert!(cmd.contains("hook PreToolUse --host claude"));
    for (name, event) in [
        ("SessionStart", "SessionStart"),
        ("UserPromptSubmit", "PreInvocation"),
        ("PreToolUse", "PreToolUse"),
        ("PostToolUse", "PostToolUse"),
        ("Stop", "Stop"),
    ] {
        let installed = value["hooks"][name][0]["hooks"][0]["command"]
            .as_str()
            .unwrap();
        assert!(installed.ends_with(&format!(" hook {event} --host claude")));
        assert!(plan
            .lines()
            .any(|line| line.trim_start() == format!("{name}: {installed}")));
    }
    let binary = format!("chain-home{}", std::env::consts::EXE_SUFFIX);
    assert!(f.0.join("settings/bin").join(&binary).is_file());
    assert!(home
        .join(".gemini/config/plugins/chain-home/bin")
        .join(&binary)
        .is_file());
    assert!(home
        .join(".gemini/config/skills/orchestrate/SKILL.md")
        .is_file());
    let agents = f.repo().join("AGENTS.md");
    let first = fs::read(&agents).unwrap();
    stdout(&f.run(&args), 0);
    assert_eq!(fs::read(&agents).unwrap(), first);
    assert_eq!(fs::read(&settings).unwrap(), content);
    assert!(preview().is_empty());
    let previous = "before\n<!-- CHAIN-HOME-START -->\nold rules\n<!-- CHAIN-HOME-END -->\nafter\n";
    fs::write(&agents, previous).unwrap();
    let update = preview();
    assert!(
        update.contains("AGENTS.md 규칙 블록 갱신")
            && update.contains("<!-- CHAIN-HOME-START -->\n# Chain Home")
    );
    assert!(!update.contains("--host claude"));
    assert_eq!(fs::read_to_string(&agents).unwrap(), previous);
}

#[test]
fn init_can_skip_scaffold_and_start_with_auto_detect_disabled() {
    let f = Sandbox::new();
    stdout(
        &f.run(&["init", "--no-scaffold", "--opt-in", "--host", "claude"]),
        0,
    );
    assert!(!f.repo().join("docs").exists());
    assert_eq!(
        fs::read_to_string(f.0.join("settings/config.toml")).unwrap(),
        "[auto_detect]\nenabled = false\n"
    );
    assert!(f
        .0
        .join("home/.claude/skills/orchestrate/SKILL.md")
        .is_file());
}

#[test]
fn full_init_explains_how_to_enable_a_small_repository() {
    let f = Sandbox::new();
    let config = f.0.join("settings/config.toml");
    fs::write(&config, "exempt_paths = []\n").unwrap();
    let args = ["init", "--mode", "full", "--host", "claude"];
    let notice = stdout(&f.run(&args), 0);
    assert!(notice.contains("30개 미만") && notice.contains("touch .chain-home"));
    fs::write(f.repo().join(".chain-home"), "").unwrap();
    assert!(!stdout(&f.run(&args), 0).contains("touch .chain-home"));
}

#[cfg(unix)]
#[test]
fn auto_selects_a_cli_and_audits_a_workers_first_commit() {
    use std::{
        env,
        os::unix::fs::{symlink, PermissionsExt},
    };
    let f = Sandbox::new();
    let bin = f.0.join("bin");
    fs::create_dir(&bin).unwrap();
    let git = env::split_paths(&env::var_os("PATH").unwrap())
        .map(|dir| dir.join("git"))
        .find(|p| p.is_file())
        .unwrap();
    symlink(git, bin.join("git")).unwrap();
    let worker = bin.join("codex");
    fs::write(&worker,"#!/bin/sh\nset -eu\ntest \"$1\" = exec\nprintf 'text\\n' > feature.md\ngit add feature.md\ngit -c user.name=Test -c user.email=test@example.invalid commit -qm feature").unwrap();
    fs::set_permissions(worker, fs::Permissions::from_mode(0o700)).unwrap();
    let result = f
        .command()
        .env("PATH", &bin)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", f.0.join("gitconfig"))
        .args([
            "run",
            "--engine",
            "auto",
            "--mode",
            "write",
            "--workdir",
            ".",
            "--prompt",
            "edit",
        ])
        .output()
        .unwrap();
    let text = stdout(&result, 0);
    assert!(
        text.contains("[WORKER-CHANGE-VERDICT] CHANGES_DETECTED")
            && text.contains("[STATIC-DIFF-AUDIT] FAIL")
            && text.contains("feature.md [new_md]")
    );
    let events = fs::read_to_string(f.0.join("state/ledger.jsonl")).unwrap();
    let completed: Value = serde_json::from_str(events.lines().last().unwrap()).unwrap();
    assert_eq!(completed["engine"], "codex");
    assert_eq!(completed["changedFiles"], json!(["feature.md"]));
}
