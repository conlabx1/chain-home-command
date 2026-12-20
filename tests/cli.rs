use serde_json::{json, Value};
use sha2::{Digest, Sha256};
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
        let sandbox = Self(root);
        stdout(
            &sandbox
                .isolated("git")
                .args(["init", "-q"])
                .output()
                .unwrap(),
            0,
        );
        sandbox
    }
    fn repo(&self) -> PathBuf {
        self.0.join("repo")
    }
    fn command(&self) -> Command {
        self.isolated(env!("CARGO_BIN_EXE_chain-home"))
    }
    fn isolated(&self, executable: &str) -> Command {
        let mut command = Command::new(executable);
        command
            .current_dir(self.repo())
            .env("HOME", self.0.join("home"))
            .env("USERPROFILE", self.0.join("profile"))
            .env("CHAIN_HOME_PLUGIN_ROOT", self.0.join("plugin"))
            .env("CHAIN_HOME_CONFIG_DIR", self.0.join("settings"))
            .env("CHAIN_HOME_STATE_DIR", self.0.join("state"))
            .env("CHAIN_HOME_DISABLE_AGY_PROBE", "1")
            .env("CHAIN_HOME_DISABLE_ORCA_PROBE", "1")
            .env("CHAIN_HOME_CODEX_HOME", self.0.join("codex"))
            .env("CHAIN_HOME_CLAUDE_HOME", self.0.join("claude"))
            .env("GIT_CONFIG_GLOBAL", self.0.join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("CHAIN_HOME_RUN_ID")
            .env_remove("CHAIN_HOME_LEAF_TOKEN");
        command
    }
    fn prepend_path(&self, executable: &str, first: &Path) -> Command {
        let mut cmd = self.isolated(executable);
        let paths = std::env::join_paths(
            std::iter::once(first.to_owned())
                .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
        )
        .unwrap();
        cmd.env("PATH", paths);
        cmd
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

mod guard {
    use super::*;

    fn managed(subdir: &str) -> Sandbox {
        let f = Sandbox::new();
        let dir = f.repo().join(subdir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            f.0.join("plugin/projects.json"),
            json!({"registeredProjects":{"sample":{"paths":[dir]}},"exemptPaths":[]}).to_string(),
        )
        .unwrap();
        fs::write(
            f.0.join("settings/config.toml"),
            "stop_gate_max_retry = 1\ndirect_edit_guard = true\nstop_gate_mode = 'once'\n",
        )
        .unwrap();
        f
    }

    fn shell(f: &Sandbox, event: &str, script: &str, code: i32) -> Value {
        hook(
            f.command(),
            event,
            &json!({
                "cwd":f.repo(), "session_id":"session", "tool_name":"Bash",
                "tool_input":{"command":script}, "tool_response":{"exit_code":code}
            }),
        )
    }

    fn stop(f: &Sandbox, text: &str) -> Value {
        hook(
            f.command(),
            "Stop",
            &json!({
                "cwd":f.repo(), "session_id":"session", "last_assistant_message":text
            }),
        )
    }

    fn session(f: &Sandbox) -> Value {
        serde_json::from_slice(&fs::read(f.0.join("state/sessions/session.json")).unwrap()).unwrap()
    }

    fn complete(f: &Sandbox, dir: &str, verdict: &str) {
        stdout(
            &f.run(&[
                "record-worker",
                "--workdir",
                dir,
                "--mode",
                "write",
                "--run-id",
                "ORCH-write",
                "--conversation-id",
                "session",
                "--verdict",
                verdict,
            ]),
            0,
        );
    }

    #[test]
    fn pre_tool_denies_shell_changes_and_worker_prompts_but_accepts_queries() {
        let f = managed(".");
        for script in [
            "touch .no-chain-home",
            "touch .no-legacy-orchestrate",
            "mv src/a ../moved",
            "cp ../file src/a",
            "rm -f src/b",
            "unlink src/a",
            "dd if=../data of=src/a",
            "patch -i ../update.patch",
            "sed --in-place 's/a/b/' src/a",
            "git checkout -- src/a",
            "git restore src/a",
            "git reset --hard",
            "git clean -fd",
            "{ echo x > f; }",
            "{ codex exec x; }",
            "if true; then codex exec x; fi",
            r#"for f in *; do sed -i "" s/a/b/ "$f"; done"#,
            r#"(cd /tmp && echo x > "$OLDPWD/src/a")"#,
            "gemini --prompt task",
            "agy --print task",
        ] {
            let decision = shell(&f, "PreToolUse", script, 0);
            assert_eq!(
                decision["hookSpecificOutput"]["permissionDecision"], "deny",
                "{script}"
            );
        }
        for script in [
            "agy usage --json",
            "agy plugin validate .",
            "agy plugin list",
            "gemini models",
            "gemini --version",
            "git checkout -b topic",
            "git restore --staged -- src/a",
            "cp src/a ../copy",
            r#"python3 -c "print('bar')""#,
            r#"python3 -c "print('raw')""#,
        ] {
            assert_eq!(shell(&f, "PreToolUse", script, 0), json!({}), "{script}");
        }
    }

    #[test]
    fn post_tool_requires_full_checks_after_worker_changes() {
        let f = managed(".");
        complete(&f, ".", "CHANGES_DETECTED");
        let post = |cmd| shell(&f, "PostToolUse", cmd, 0);
        post("git status && cargo test && chain-home static-audit && chain-home run --mode write . p");
        let state = session(&f);
        assert_eq!(state["needsAudit"], true);
        assert_eq!(state["pendingWorkers"], json!([]));
        for key in ["gitChecked", "testsChecked", "staticChecked"] {
            assert_eq!(state[key], false, "{key}");
        }
        post("git diff && true --self-test && chain-home --self-test && cargo test --help && chain-home static-audit --allow-new-md");
        let state = session(&f);
        assert_eq!(state["gitChecked"], true);
        assert_eq!(state["testsChecked"], false);
        assert_eq!(state["staticChecked"], false);
        post("./check && chain-home static-audit --cached");
        assert_eq!(session(&f)["testsChecked"], true);
        assert_eq!(stop(&f, "done")["decision"], "block");
        post("chain-home static-audit . --json");
        assert_eq!(stop(&f, "done"), json!({}));
        assert_eq!(session(&f)["needsAudit"], false);
    }

    #[test]
    fn failed_worker_keeps_pending_and_interrupted_audit_across_stops() {
        let f = managed(".");
        let state = f.0.join("state");
        fs::create_dir_all(&state).unwrap();
        let stale = json!({
            "event":"worker_run", "runId":"ORCH-old", "mode":"write", "workdir":f.repo(),
            "changeVerdict":"NO_CHANGES_DETECTED", "timestamp":chain_home_command::ledger::now() - 60
        });
        fs::write(state.join("ledger.jsonl"), format!("{stale}\n")).unwrap();
        shell(&f, "PostToolUse", "chain-home run --mode write . p", 130);
        assert_eq!(stop(&f, "NO_REPLY"), json!({}));
        let s = session(&f);
        assert_eq!(s["pendingWorkers"][0]["mode"], "write");
        assert_eq!(s["workers"], json!([]));
        complete(&f, ".", "INTERRUPTED");
        let report = "ORCH-write";
        for text in ["NO_REPLY", report] {
            assert_eq!(stop(&f, report)["decision"], "block");
            assert_eq!(stop(&f, text), json!({}));
            let s = session(&f);
            assert_eq!(s["pendingWorkers"], json!([]));
            assert_eq!(s["needsAudit"], true);
            assert_eq!(s["auditWorkdirs"].as_object().unwrap().len(), 1);
            assert_eq!(s["stopRetries"], 0);
        }
        shell(
            &f,
            "PostToolUse",
            "git status && cargo test && chain-home static-audit",
            0,
        );
        assert_eq!(stop(&f, report), json!({}));
        assert_eq!(session(&f)["needsAudit"], false);
    }

    #[test]
    fn registered_service_remains_auditable_when_completion_precedes_its_post() {
        let f = managed("service");
        hook(
            f.command(),
            "PostToolUse",
            &json!({
                "cwd":f.repo(), "session_id":"session", "tool_name":"Edit",
                "tool_input":{"file_path":"service/src/a"}, "tool_response":{"is_error":true}
            }),
        );
        assert_eq!(session(&f)["needsAudit"], true);
        complete(&f, "service", "CHANGES_DETECTED");
        shell(&f, "PostToolUse", "git diff", 0);
        let start = "chain-home run --mode write --workdir service";
        shell(&f, "PostToolUse", start, 0);
        let s = session(&f);
        assert_eq!(s["pendingWorkers"], json!([]));
        assert_eq!(s["needsAudit"], true);
        assert_eq!(
            s["auditWorkdirs"][f.repo().to_str().unwrap()]["classifiedPath"],
            json!(f.repo().join("service"))
        );
        assert_eq!(stop(&f, "done")["decision"], "block");
        shell(&f, "PostToolUse", "./check && chain-home static-audit", 0);
        assert_eq!(stop(&f, "done"), json!({}));
        assert_eq!(session(&f)["auditWorkdirs"], json!({}));
        shell(&f, "PostToolUse", start, 0);
        assert_eq!(session(&f)["pendingWorkers"].as_array().unwrap().len(), 1);
    }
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

#[cfg(unix)]
#[test]
fn privacy_scan_reads_staged_blobs_and_never_follows_links() {
    use std::os::unix::fs::symlink;

    let f = Sandbox::new();
    let file = f.repo().join("source file\tone\n");
    let link = f.repo().join("link");
    let outside = f.0.join("outside");
    let marker = ["gh", "p_", "fixture"].concat();
    let stage = || {
        assert!(Command::new("git")
            .current_dir(f.repo())
            .args(["add", "--all"])
            .status()
            .unwrap()
            .success());
    };
    let scan = || {
        Command::new("bash")
            .current_dir(f.repo())
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/pii-scan.sh"))
            .output()
            .unwrap()
    };
    fs::write(&file, &marker).unwrap();
    fs::write(outside, &marker).unwrap();
    symlink("../outside", &link).unwrap();
    stage();
    fs::write(&file, "clean").unwrap();
    let blocked = scan();
    assert_eq!(blocked.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("Privacy match in"));
    stage();
    fs::write(&file, &marker).unwrap();
    assert_eq!(stdout(&scan(), 0), "PASS\n");
    fs::write(&file, "clean").unwrap();
    fs::remove_file(&link).unwrap();
    symlink(marker, &link).unwrap();
    stage();
    fs::remove_file(&link).unwrap();
    assert_eq!(scan().status.code(), Some(1));
}

#[test]
fn help_lists_everyday_commands_and_internal_commands_still_run() {
    let f = Sandbox::new();
    let help = stdout(&f.run(&["--help"]), 0);
    for (name, description) in [
        ("init", "가드·스킬 설치"),
        ("quota", "풀별 잔여 한도"),
        ("static-audit", "6종 금지 패턴 검사"),
        ("verify", "형식 검증 명세"),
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
fn init_pre_commit_audits_the_index_and_keeps_custom_hooks() {
    let f = Sandbox::new();
    let args = ["init", "--pre-commit", "--no-scaffold"];
    let path = f.repo().join(".git/hooks/pre-commit");
    stdout(
        &f.command().args(args).arg("--dry-run").output().unwrap(),
        0,
    );
    assert!(!path.exists());
    stdout(&f.run(&args), 0);
    let script = fs::read_to_string(&path).unwrap();
    assert!(script.contains("# CHAIN-HOME-PRE-COMMIT"));
    let bin = Path::new(env!("CARGO_BIN_EXE_chain-home"))
        .parent()
        .unwrap();
    let git = |args: &[&str]| f.prepend_path("git", bin).args(args).output().unwrap();
    let check = || git(&["hook", "run", "pre-commit"]);
    let added = f.repo().join("untracked.md");
    fs::write(&added, "input").unwrap();
    assert!(check().status.success());
    stdout(&git(&["add", "untracked.md"]), 0);
    fs::remove_file(added).unwrap();
    let failed = check();
    assert_eq!(failed.status.code(), Some(1));
    let console = [failed.stdout, failed.stderr].concat();
    assert!(String::from_utf8_lossy(&console).contains("[STATIC-DIFF-AUDIT] FAIL"));
    fs::write(&path, "other").unwrap();
    assert!(stdout(&f.run(&args), 0).contains("기존 pre-commit 훅을 유지합니다."));
    assert_eq!(fs::read_to_string(&path).unwrap(), "other");
    stdout(&f.command().args(args).arg("--force").output().unwrap(), 0);
    assert_eq!(fs::read_to_string(&path).unwrap(), script);
}

#[test]
fn environment_precedence_and_real_hook_transactions() {
    let f = Sandbox::new();
    fs::write(
        f.0.join("settings/config.toml"),
        "direct_edit_guard=true\nstop_gate_mode='once'",
    )
    .unwrap();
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
    let unverified =
        json!({"cwd":repo, "session_id":"session","last_assistant_message":"ORCH-missing"});
    let mut leaf = f.command();
    leaf.env("CHAIN_HOME_RUN_ID", "ORCH-sample")
        .env("CHAIN_HOME_LEAF_TOKEN", token.trim());
    assert_eq!(hook(leaf, "Stop", &unverified), json!({}));
    assert!(!f.0.join("state/sessions/session.json").exists());
    stdout(
        &f.run(&["leaf-token", "revoke", "--run-id", "ORCH-sample"]),
        0,
    );
    assert_eq!(hook(f.command(), "Stop", &unverified)["decision"], "block");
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
    let report = json!({"cwd":repo,"session_id":"session","last_assistant_message":"ORCH-sample"});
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
fn issued_token_is_limited_to_its_workdir_for_each_hook_target() {
    let f = Sandbox::new();
    let other = f.0.join("other");
    fs::create_dir_all(other.join(".git")).unwrap();
    for path in [f.repo(), other.clone()] {
        fs::write(path.join(".chain-home"), "").unwrap();
    }
    fs::write(
        f.0.join("settings/config.toml"),
        "exempt_paths=[]\ndirect_edit_guard=true",
    )
    .unwrap();
    let token = stdout(
        &f.run(&["leaf-token", "issue", "run.1", "write", "--workdir", "."]),
        0,
    );
    let token = token.trim();
    assert_eq!(token.len(), 64);
    assert!(!f.0.join("state/active_workers").exists());
    let saved = fs::read_to_string(f.0.join("state/leaf-tokens/run.1.json")).unwrap();
    let record: Value = serde_json::from_str(&saved).unwrap();
    assert_eq!(record["workdir"], json!(f.repo()));
    assert!(record.get("token").is_none() && !saved.contains(token));
    assert_eq!(
        record["tokenHash"],
        format!("{:x}", Sha256::digest(token.as_bytes()))
    );
    assert_eq!(record["active"], true);
    let check = |tool: &str, input: Value| {
        let mut command = f.command();
        command
            .env("CHAIN_HOME_RUN_ID", "run.1")
            .env("CHAIN_HOME_LEAF_TOKEN", token);
        hook(
            command,
            "PreToolUse",
            &json!({
                "cwd":f.repo(), "session_id":"session","tool_name":tool,"tool_input":input
            }),
        )
    };
    assert_eq!(check("Edit", json!({"file_path":"nested/item"})), json!({}));
    for denied in [
        check("Edit", json!({"file_path":other.join("item")})),
        check("Bash", json!({"command":"tee inside ../other/item"})),
    ] {
        assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny");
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
    fs::write(f.repo().join("hooks.json"), "{}").unwrap();
    fs::write(f.repo().join("projects.json"), "invalid").unwrap();
    fs::create_dir(f.repo().join("state")).unwrap();
    let mut local = f.command();
    local
        .env_remove("CHAIN_HOME_PLUGIN_ROOT")
        .env_remove("PLUGIN_ROOT")
        .env_remove("CHAIN_HOME_STATE_DIR");
    stdout(
        &local.args(["leaf-token", "issue", "cwd"]).output().unwrap(),
        0,
    );
    assert!(f.0.join("settings/state/leaf-tokens/cwd.json").is_file());
    assert!(!f.repo().join("state/leaf-tokens").exists());
    stdout(
        &f.command()
            .env_remove("CHAIN_HOME_PLUGIN_ROOT")
            .env_remove("PLUGIN_ROOT")
            .args(["check", "."])
            .output()
            .unwrap(),
        0,
    );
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

fn mock(f: &Sandbox, name: &str, unix: &str, windows: &str) -> PathBuf {
    let dir = f.0.join("bin");
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join(name);
    #[cfg(windows)]
    {
        let _ = unix;
        let cmd = file.with_extension("cmd");
        fs::write(&cmd, format!("@echo off\r\n{windows}\r\n")).unwrap();
        cmd
    }
    #[cfg(unix)]
    {
        let _ = windows;
        shell_tool(file, unix)
    }
}

fn json_output(out: Output) -> Value {
    serde_json::from_str(&stdout(&out, 0)).unwrap()
}

#[cfg(unix)]
fn shell_tool(path: PathBuf, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    fs::write(&path, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

#[cfg(unix)]
mod runner {
    use super::*;
    use std::{
        thread,
        time::{Duration, Instant},
    };

    fn tool(f: &Sandbox, name: &str, body: &str) -> PathBuf {
        shell_tool(f.0.join(name), body)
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

    fn invoke(f: &Sandbox, mode: &str, selection: &[&str]) -> Output {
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
        let rejected =
            r#"echo '{"type":"rate_limit_event","rate_limit_info":{"status":"rejected"}}'"#;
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
        assert!(String::from_utf8_lossy(&out.stderr)
            .contains("[ORCH-DOWNGRADE-REROUTE] claude -> codex"));
        let pools = json_output(f.run(&["quota", "status", "--json"]));
        assert_eq!(pools["anthropic"]["inCooldown"], true);
        let dashboard = json_output(f.run(&["ui", "--json", "--no-orca"]));
        assert_eq!(dashboard["summary"]["modelDowngrades"], 1);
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
            format!("[[protected_paths]]\npath='vault'\n[engines.actor]\ncommand={actor:?}"),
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
        let status: Value =
            serde_json::from_str(&stdout(&f.run(&["status", "--json"]), 0)).unwrap();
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
        assert!(
            !String::from_utf8_lossy(&missing.stderr).contains("nested chain-home run is refused")
        );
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
[engines.review]
kind='http'
provider='openai'
endpoint='http://127.0.0.1/v1'
model='fixture-model'
api_key_cmd=[{key:?}]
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
            .any(|r| r["name"] == "review" && r["available"] == true));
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
        config(&f, format!("[engines.claude]\ncommand={actor:?}"));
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
            format!("[engines.actor]\ncommand={actor:?}\ntimeout_sec=10"),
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
        let timed = tool(&f, "timed", "sleep 12 &\nsleep 0.85\nexit 0");
        config(
            &f,
            format!("[engines.timed]\ncommand={timed:?}\ntimeout_sec=1"),
        );
        let started = Instant::now();
        stdout(&run(&f, "timed", "readonly"), 124);
        assert!(started.elapsed() < Duration::from_secs(6));
        assert_eq!(records(&f).last().unwrap()["exitCode"], 124);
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
kind='http'
provider='openai-compatible'
endpoint='http://127.0.0.1/v1'
model='fixture-model'
api_key_env='FIXTURE_HTTP_KEY'
fallback_engine='worker'
[engines.incomplete]
kind='http'
provider='openai-compatible'
api_key_env='FIXTURE_HTTP_KEY'
"#
            ),
        );
        let out = f
            .command()
            .env("FIXTURE_HTTP_KEY", "opaque-fixture-value")
            .args(["engines", "--json"])
            .output()
            .unwrap();
        let text = stdout(&out, 0);
        assert!(!text.contains("opaque-fixture-value"));
        assert!(!text.contains("FIXTURE_HTTP_KEY") && !text.contains("127.0.0.1"));
        let rows: Vec<Value> = serde_json::from_str(&text).unwrap();
        assert!(rows
            .iter()
            .any(|r| r["name"] == "incomplete" && r["available"] == false));
        assert!(rows.iter().any(|r| r["name"] == "review"
            && r["available"] == true
            && r["model"] == "fixture-model"
            && r["provider_pool"] == "openai-compatible"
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
    let settings_hint = Path::new("~").join(".claude").join("settings.json");
    assert!(
        plan.contains("예정")
            && plan.contains(settings.to_str().unwrap())
            && plan.contains(&format!(
                "기존 {} 사용자 설정은 보존됩니다.",
                settings_hint.display()
            ))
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
    let settings_bin = f.0.join("settings").join("bin");
    assert!(!settings_bin.exists());
    stdout(&f.run(&args), 0);
    let content = fs::read(&settings).unwrap();
    let value: Value = serde_json::from_slice(&content).unwrap();
    assert_eq!(value["permissions"]["allow"], json!(["Read"]));
    let cmd = value["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    assert!(cmd.contains("hook PreToolUse --host claude"));
    assert_eq!(value["hooks"].as_object().unwrap().len(), 1);
    assert!(cmd.ends_with(" hook PreToolUse --host claude"));
    assert!(plan
        .lines()
        .any(|line| line.trim_start() == format!("PreToolUse: {cmd}")));
    let binary = format!("chain-home{}", std::env::consts::EXE_SUFFIX);
    assert!(settings_bin.join(&binary).is_file());
    let gemini = home.join(".gemini").join("config");
    assert!(gemini
        .join("plugins")
        .join("chain-home")
        .join("bin")
        .join(&binary)
        .is_file());
    assert!(gemini
        .join("skills")
        .join("orchestrate")
        .join("SKILL.md")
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
    let installed = stdout(
        &f.run(&["init", "--no-scaffold", "--opt-in", "--host", "claude"]),
        0,
    );
    assert!(!f.repo().join("docs").exists());
    assert_eq!(
        fs::read_to_string(f.0.join("settings").join("config.toml")).unwrap(),
        "[auto_detect]\nenabled = false\n"
    );
    let skill =
        f.0.join("home")
            .join(".claude")
            .join("skills")
            .join("orchestrate")
            .join("SKILL.md");
    assert!(installed.contains(skill.to_str().unwrap()));
    assert!(skill.is_file());
}

#[test]
fn full_init_replaces_stale_hook_binaries_without_force() {
    let f = Sandbox::new();
    let name = format!("chain-home{}", std::env::consts::EXE_SUFFIX);
    let binaries = [
        f.0.join("settings").join("bin").join(&name),
        [
            "home",
            ".gemini",
            "config",
            "plugins",
            "chain-home",
            "bin",
            name.as_str(),
        ]
        .into_iter()
        .fold(f.0.clone(), |p, s| p.join(s)),
    ];
    let args = ["init", "--mode", "full"];
    for path in &binaries {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "stale").unwrap();
    }
    let preview = stdout(
        &f.command().args(args).arg("--dry-run").output().unwrap(),
        0,
    );
    for path in &binaries {
        assert!(preview.contains(path.to_str().unwrap()));
        assert_eq!(fs::read(path).unwrap(), b"stale");
    }
    let upgraded = stdout(&f.run(&args), 0);
    let expected = fs::read(env!("CARGO_BIN_EXE_chain-home")).unwrap();
    for path in &binaries {
        assert!(upgraded.contains(path.to_str().unwrap()));
        assert!(fs::read(path).unwrap() == expected);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_ne!(fs::metadata(path).unwrap().permissions().mode() & 0o100, 0);
        }
    }
    assert!(stdout(&f.run(&args), 0).is_empty());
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

    fs::remove_file(f.repo().join(".chain-home")).unwrap();
    fs::write(
        &config,
        "exempt_paths = []\n[auto_detect]\nenabled = false\n",
    )
    .unwrap();
    let notice = stdout(&f.run(&args), 0);
    assert!(notice.contains("자동 감지가 꺼져") && notice.contains("touch .chain-home"));
    assert!(!notice.contains("30개 미만"));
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

#[test]
fn audit_uses_the_index_or_merge_base_policy_for_the_requested_diff() {
    let f = Sandbox::new();
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .current_dir(f.repo())
            .env("GIT_CONFIG_GLOBAL", f.0.join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args(args)
            .output()
            .unwrap();
        stdout(&output, 0);
    };
    let policy = |id: &str| {
        fs::write(
            f.repo().join(".chain-home.toml"),
            format!("[[static_audit.custom_rules]]\nid='{id}'\npattern='^{id}$'\n"),
        )
        .unwrap();
    };
    let inspect = |args: &[&str], expected: &str| {
        let report: Value = serde_json::from_str(&stdout(&f.run(args), 1)).unwrap();
        let audit = report.get("audit").unwrap_or(&report);
        let findings = audit["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1, "{report}");
        assert_eq!(findings[0]["rule"], expected);
        assert_eq!(findings[0]["path"], "code.rs");
    };
    policy("base");
    git(&["add", "."]);
    git(&["commit", "-qm", "base"]);
    git(&["branch", "baseline"]);
    policy("index");
    fs::write(f.repo().join("code.rs"), "base\nindex\nworking\n").unwrap();
    git(&["add", "."]);
    policy("working");
    inspect(&["static-audit", "--json"], "working");
    inspect(&["static-audit", "--cached", "--json"], "index");
    inspect(&["check-automerge", "--cached", "--json"], "index");
    inspect(&["check-automerge", "--json"], "base");
    git(&["commit", "-qm", "feature"]);
    inspect(
        &["check-automerge", "--base", "baseline...HEAD", "--json"],
        "base",
    );
    inspect(
        &["check-automerge", "--base", "baseline^{tree}", "--json"],
        "base",
    );
}

#[test]
fn missing_git_policy_does_not_fall_back_to_untracked_toml() {
    let f = Sandbox::new();
    fs::write(f.repo().join(".chain-home.toml"), "invalid = [").unwrap();
    assert_eq!(f.run(&["static-audit"]).status.code(), Some(2));
    assert!(stdout(&f.run(&["static-audit", "--cached"]), 0).contains("PASS"));
    let report = stdout(&f.run(&["check-automerge"]), 1);
    assert!(report.contains("MANUAL_REVIEW_REQUIRED"));
    assert!(report.contains("high-risk path: .chain-home.toml"));
}

#[test]
fn untracked_binary_and_oversized_files_each_require_manual_review() {
    for (name, contents) in [
        ("binary.bin", b"left\0right".to_vec()),
        ("large.dat", vec![b'a'; 512 * 1024 + 1]),
    ] {
        let f = Sandbox::new();
        fs::write(f.repo().join(name), contents).unwrap();
        let report = stdout(&f.run(&["check-automerge"]), 1);
        assert!(report.contains("MANUAL_REVIEW_REQUIRED (1 files, 0 lines)"));
        assert!(report.contains(&format!(
            "unscanned file (binary or exceeds size limit): {name}"
        )));
        assert!(stdout(&f.run(&["static-audit"]), 0).contains("PASS"));
    }
}

#[path = "cli/checklist.rs"]
mod checklist;
#[path = "cli/quota.rs"]
mod quota;
#[path = "cli/ui.rs"]
mod ui;

#[test]
fn report_exports_anonymized_json_markdown_and_text_without_paths_or_ids() {
    let f = Sandbox::new();
    let state = f.0.join("state");
    fs::create_dir_all(&state).unwrap();
    let now = chain_home_command::ledger::now();
    let event = json!({
        "event":"worker_run", "timestamp":now, "engine":"claude", "mode":"write",
        "modelDowngraded":true, "requestedModel":"claude-opus-6-0", "actualModel":"claude-opus-5-5",
        "changeVerdict":"EXCESSIVE_DELETION", "durationSec":3.5, "runId":"private-run",
        "workdir":f.repo(), "branch":"private-branch", "conversationId":"private-chat",
        "changedFiles":["private-file"], "detail":{"prompt":"private-prompt"}
    });
    fs::write(state.join("ledger.jsonl"), event.to_string()).unwrap();
    let cache = json!({"pools":{"anthropic":{
        "cooldownUntil":now+3600,"resetsAt":now+3600,"note":"private-note"
    }}});
    fs::write(state.join("quota.json"), cache.to_string()).unwrap();
    let markdown = stdout(&f.run(&["report"]), 0);
    assert!(markdown.starts_with("# Chain Home Observability Report"));
    for heading in [
        "Summary",
        "By Engine",
        "Model Downgrade Incidents",
        "Deletion Guard Incidents",
        "Quota Pool Snapshot",
    ] {
        assert!(markdown.contains(&format!("## {heading}")));
    }
    let text = stdout(&f.run(&["report", "--format", "text"]), 0);
    assert!(text.contains("모델 강등 1건"));
    let json = stdout(&f.run(&["report", "--format", "json"]), 0);
    for body in [&markdown, &text, &json] {
        assert!(!body.contains("private-"));
        assert!(!body.contains("chain-home-cli-"));
        assert!(body.contains("claude"));
    }
    let report: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(report["schemaVersion"], "1");
    assert_eq!(report["chainHomeVersion"], env!("CARGO_PKG_VERSION"));
    assert_eq!(report["windowDays"], 30);
    assert_eq!(report["totals"]["poolsInCooldown"], 1);
    assert_eq!(report["totals"]["deletionGuards"], 1);
    assert_eq!(report["byEngine"][0]["avgDurationSec"], 3.5);
    assert_eq!(
        report["downgradeIncidents"][0]["actualModel"],
        "claude-opus-5-5"
    );
    let export = f.run(&[
        "report",
        "--since-days",
        "0",
        "--pool",
        " Anthropic ",
        "--engine",
        " CLAUDE ",
        "--format",
        "json",
        "--output",
        "exports/run.json",
    ]);
    assert!(stdout(&export, 0).is_empty());
    let saved = fs::read(f.repo().join("exports/run.json")).unwrap();
    let data: Value = serde_json::from_slice(&saved).unwrap();
    assert!(data["windowDays"].is_null());
    assert_eq!(data["totals"], report["totals"]);
    assert_eq!(data["pools"].as_array().unwrap().len(), 1);
    fs::write(
        f.repo().join(".chain-home.toml"),
        "protected_paths = [{path='protected'}]",
    )
    .unwrap();
    let blocked = f.run(&["report", "--output", "protected/new/report.md"]);
    assert!(stdout(&blocked, 2).is_empty());
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("protected"));
    assert!(!f.repo().join("protected").exists());
}

#[cfg(unix)]
#[test]
fn report_rejects_protected_paths_on_both_sides_of_symlinks() {
    use std::os::unix::fs::symlink;
    let f = Sandbox::new();
    fs::write(
        f.0.join("settings/config.toml"),
        "protected_paths = [{path='private'}]",
    )
    .unwrap();
    let private = f.repo().join("private");
    fs::create_dir(&private).unwrap();
    fs::write(private.join("existing"), "original").unwrap();
    symlink(private.join("existing"), f.repo().join("link")).unwrap();
    symlink(&private, f.repo().join("alias")).unwrap();
    symlink(f.repo(), private.join("outside")).unwrap();
    for target in ["link", "alias/nested/file", "private/outside/public"] {
        let out = f.run(&["report", "--output", target]);
        assert!(stdout(&out, 2).is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("protected"));
    }
    assert_eq!(
        fs::read_to_string(private.join("existing")).unwrap(),
        "original"
    );
    assert!(!private.join("nested").exists());
    assert!(!f.repo().join("public").exists());
}

#[test]
fn init_provider_neutral_installs_templates_and_agents_in_lite_mode() {
    let f = Sandbox::new();
    let config = f.0.join("settings/config.multi-provider.toml");
    let repo = f.repo().join(".chain-home.example.toml");
    let agents = f.repo().join("AGENTS.md");
    let lock = f.0.join("settings/init-agents.lock");
    let hooks = f.0.join("home/.claude/settings.json");
    let mut args = vec![
        "init",
        "--provider-neutral",
        "--host",
        "claude",
        "--dry-run",
    ];
    let preview = stdout(&f.run(&args), 0);
    for path in [&config, &repo, &agents] {
        assert!(preview.contains(path.file_name().unwrap().to_str().unwrap()));
        assert!(!path.exists());
    }
    assert!(!lock.exists() && !hooks.exists());
    fs::write(&agents, "Repository instructions\n").unwrap();
    args.pop();
    stdout(&f.run(&args), 0);
    assert!(lock.is_file());
    let body = fs::read_to_string(&agents).unwrap();
    assert!(body.starts_with("Repository instructions\n"));
    assert!(body.contains("# Chain Home Command 작업 규칙"));
    assert!(
        body.contains("--exclude-pool") && body.contains("chain-home report --format markdown")
    );
    let config_body = fs::read_to_string(&config).unwrap();
    let repo_body = fs::read_to_string(&repo).unwrap();
    let global: toml::Value = toml::from_str(&config_body).unwrap();
    let project: toml::Value = toml::from_str(&repo_body).unwrap();
    assert_eq!(global["engines"].as_table().unwrap().len(), 10);
    assert_eq!(
        project["deletion_guard"]["max_deleted_files"].as_integer(),
        Some(1)
    );
    assert!(stdout(&f.run(&args), 0).is_empty());
    assert_eq!(fs::read_to_string(&agents).unwrap(), body);
    assert!(!f.repo().join(".chain-home.toml").exists());
    for path in [&config, &repo] {
        fs::write(path, "# keep").unwrap();
    }
    stdout(&f.run(&args), 0);
    for path in [&config, &repo] {
        assert_eq!(fs::read_to_string(path).unwrap(), "# keep");
    }
    args.push("--force");
    stdout(&f.run(&args), 0);
    assert_eq!(fs::read_to_string(config).unwrap(), config_body);
    assert_eq!(fs::read_to_string(repo).unwrap(), repo_body);
    assert!(!hooks.exists());
}

#[test]
fn report_uses_configured_pools_and_rejects_invalid_config_without_echoing_it() {
    let f = Sandbox::new();
    let state = f.0.join("state");
    fs::create_dir_all(&state).unwrap();
    let e = json!({"event":"worker_model_downgrade","engine":"private-engine","timestamp":1});
    fs::write(state.join("ledger.jsonl"), e.to_string()).unwrap();
    let config = f.0.join("settings/config.toml");
    fs::write(
        &config,
        "[engines.private-engine]\ncommand='unused'\nprovider_pool='local'\n",
    )
    .unwrap();
    let args = [
        "report",
        "--format",
        "json",
        "--pool",
        " LOCAL ",
        "--since-days",
        "0",
    ];
    let out = stdout(&f.run(&args), 0);
    assert!(!out.contains("private-engine"));
    let data: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(data["totals"]["modelDowngrades"], 1);
    assert_eq!(data["totals"]["completedRuns"], 0);
    assert_eq!(data["pools"][0]["pool"], "local");
    fs::write(&config, "[private-value").unwrap();
    let failed = f.run(&args);
    assert!(stdout(&failed, 2).is_empty());
    let message = String::from_utf8_lossy(&failed.stderr);
    assert!(message.contains("configuration"));
    assert!(!message.contains("private-value") && !message.contains("chain-home-cli-"));
}

#[test]
fn provider_neutral_requires_agent_lock_for_every_lite_host() {
    for host in ["all", "claude", "codex", "antigravity"] {
        let f = Sandbox::new();
        fs::create_dir(f.0.join("settings/init-agents.lock")).unwrap();
        let failed = f.run(&[
            "init",
            "--provider-neutral",
            "--mode",
            "lite",
            "--host",
            host,
        ]);
        assert!(stdout(&failed, 2).is_empty());
        assert!(!f.repo().join("AGENTS.md").exists());
        assert!(!f.repo().join(".chain-home.example.toml").exists());
        assert!(!f.0.join("settings/config.multi-provider.toml").exists());
    }
}

#[test]
fn verify_empty_repo_reports_zero_checks() {
    let f = Sandbox::new();
    let out = stdout(&f.run(&["verify"]), 0);
    assert!(out.contains("형식 검증 명세가 없습니다."));
    assert!(out.contains("[VERIFY-METRICS]\nspecs_passed=0\nspecs_failed=0\nspecs_skipped=0"));
    let report: Value =
        serde_json::from_str(&stdout(&f.run(&["verify", ".", "--strict", "--json"]), 0)).unwrap();
    assert_eq!(
        report,
        json!({"passed":true,"strict":true,"checks":[],"counts":{"passed":0,"failed":0,"skipped":0}})
    );
}

#[test]
fn verify_lean_rejects_unproved_theorems_before_build() {
    let f = Sandbox::new();
    let dir = f.repo().join("proofs/demo");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("lakefile.toml"), "name = \"demo\"").unwrap();
    fs::write(
        dir.join("Test.lean"),
        concat!("-- sorry\n/- admit -/\ntheorem t : True := by ", "sorry"),
    )
    .unwrap();
    let out = stdout(&f.run(&["verify"]), 1);
    assert!(out.contains("[VERIFY] FAIL lean proofs/demo"));
    assert!(out.contains("Test.lean:3 disallowed sorry"));
}

#[test]
fn verify_kani_rejects_vacuous_proofs_before_execution() {
    let f = Sandbox::new();
    fs::create_dir_all(f.repo().join("tests")).unwrap();
    fs::write(f.repo().join("Cargo.toml"), "[package]").unwrap();
    fs::write(
        f.repo().join("tests/proofs.rs"),
        concat!(
            "  # [ kani::proof ]\nfn check() { kani::assume",
            " ( false ); }"
        ),
    )
    .unwrap();
    let out = stdout(&f.run(&["verify"]), 1);
    assert!(out.contains("[VERIFY] FAIL kani"));
    assert!(out.contains(concat!("vacuous kani::assume", "(false)")));
}

#[test]
fn verify_tla_strict_requires_the_configured_jar() {
    let f = Sandbox::new();
    let dir = f.repo().join("formal/specs");
    fs::create_dir_all(&dir).unwrap();
    for name in [
        "Main.tla",
        "Other.tla",
        "Main.cfg",
        "Main_sAnItY.cfg",
        "OtherBug.cfg",
    ] {
        fs::write(dir.join(name), "").unwrap();
    }
    fs::write(dir.join("Other.cfg"), r"\* @must-fail").unwrap();
    for strict in [false, true] {
        let mut cmd = f.command();
        cmd.env("TLA2TOOLS_JAR", dir.join("absent.jar"))
            .args(["verify", "--tool", "tla", "--json"]);
        if strict {
            cmd.arg("--strict");
        }
        let report: Value =
            serde_json::from_str(&stdout(&cmd.output().unwrap(), i32::from(strict))).unwrap();
        assert_eq!(report["passed"], !strict);
        assert_eq!(report["counts"]["skipped"], 4);
        for check in report["checks"].as_array().unwrap() {
            assert_eq!(check["status"], "SKIP");
            assert_eq!(check["mustFail"], check["name"] != "formal/specs/Main.cfg");
            assert!(check["detail"].as_str().unwrap().contains("tla2tools.jar"));
        }
    }
}

#[test]
fn report_coarse_time_exports_utc_calendar_dates() {
    let f = Sandbox::new();
    let state = f.0.join("state");
    fs::create_dir(&state).unwrap();
    let event = json!({"event":"worker_run","timestamp":86401,"engine":"claude","modelDowngraded":true,"changeVerdict":"EXCESSIVE_DELETION"});
    fs::write(state.join("ledger.jsonl"), event.to_string()).unwrap();
    fs::write(
        state.join("quota.json"),
        json!({"pools":{"anthropic":{"resetsAt":4102444800_i64}}}).to_string(),
    )
    .unwrap();
    let out = stdout(
        &f.run(&[
            "report",
            "--coarse-time",
            "--format",
            "json",
            "--since-days",
            "0",
        ]),
        0,
    );
    let report: Value = serde_json::from_str(&out).unwrap();
    for key in ["downgradeIncidents", "deletionIncidents"] {
        assert_eq!(report[key][0]["timestampUtc"], "1970-01-02");
    }
    assert!(report["pools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["resetAtUtc"] == "2100-01-01"));
}
