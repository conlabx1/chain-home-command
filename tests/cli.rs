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
            .env("XDG_CONFIG_HOME", self.0.join("xdg-config"))
            .env("USERPROFILE", self.0.join("profile"))
            .env("CHAIN_HOME_PLUGIN_ROOT", self.0.join("plugin"))
            .env("CHAIN_HOME_CONFIG_DIR", self.0.join("settings"))
            .env("CHAIN_HOME_STATE_DIR", self.0.join("state"))
            .env("CHAIN_HOME_DISABLE_AGY_PROBE", "1")
            .env("CHAIN_HOME_DISABLE_ORCA_PROBE", "1")
            .env("CHAIN_HOME_DISABLE_CODEX_QUOTA_PROBE", "1")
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
    assert!(stdout(&f.run(&["check-automerge", "--allow-new-md"]), 0).contains(
        "[AUTOMERGE-CHECK] ELIGIBLE (no escalation triggers matched; not a safety proof) (1 files, 1 lines)"
    ));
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
        ("deletion-audit", "삭제 감시 및 차단 감사 로그 조회"),
        ("dataset-diff", "데이터셋의 행·컬럼·필드 축소 비교"),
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
    fs::create_dir_all(other.join(".git/objects")).unwrap();
    fs::write(other.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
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
#[path = "cli/allocate.rs"]
mod allocate;
#[path = "cli/boost.rs"]
mod boost;
#[path = "cli/checklist.rs"]
mod checklist;
#[cfg(unix)]
#[path = "cli/codex_downgrade.rs"]
mod codex_downgrade;
#[path = "cli/commands.rs"]
mod commands;
#[path = "cli/dataset_diff.rs"]
mod dataset_diff;
#[path = "cli/deletion_watch.rs"]
mod deletion_watch;
#[cfg(unix)]
#[path = "cli/modes.rs"]
mod modes;
#[path = "cli/quota.rs"]
mod quota;
#[path = "cli/quota_sync.rs"]
mod quota_sync;
#[cfg(unix)]
#[path = "cli/runner.rs"]
mod runner;
#[path = "cli/ui.rs"]
mod ui;
#[cfg(unix)]
#[path = "cli/v211_guards.rs"]
mod v211_guards;
#[path = "cli/v34_guards.rs"]
mod v34_guards;
#[path = "cli/v3_guards.rs"]
mod v3_guards;
#[cfg(unix)]
#[path = "cli/watchdog.rs"]
mod watchdog;
#[cfg(unix)]
#[path = "cli/workflow.rs"]
mod workflow;
