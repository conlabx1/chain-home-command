use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const POLICY_OFF: &str = "[policy]\nsandbox_mode = \"off\"\n";
macro_rules! engines {
    ($f:expr; $($name:literal => $settings:literal),+ $(,)?) => {{
        let mut config = String::new();
        $(let settings = format!($settings);
          config.push_str(&format!("engines.{} = {{ {} }}\n", $name, settings));)+
        $f.worker_config(config);
    }};
}
macro_rules! mock {
    ($f:ident, $name:expr; $unix:expr $(, $windows:expr)?) => {
        mock(&$f, $name, $unix, mock!(@windows $($windows)?))
    };
    (@windows $windows:expr) => { $windows };
    (@windows) => { "" };
}
macro_rules! files {
    ($($path:expr => $data:expr),+ $(,)?) => { $(write_file($path, $data);)+ };
}
macro_rules! assert_text {
    ($text:expr; $($patterns:tt)*) => {{
        let text: &str = &$text;
        assert_text!(@check text, $($patterns)*);
    }};
    (@check $text:ident, !$part:literal $(, $($rest:tt)*)?) => {{
        excludes($text, $part);
        $(assert_text!(@check $text, $($rest)*);)?
    }};
    (@check $text:ident, $part:literal $(, $($rest:tt)*)?) => {{
        contains($text, $part);
        $(assert_text!(@check $text, $($rest)*);)?
    }};
}
struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        let root =
            std::env::temp_dir().join(format!("chain-home-cli-{:032x}", rand::random::<u128>()));
        for dir in ["repo", "home", "plugin", "settings"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let root = chain_home_command::testing::resolve_path(&root.to_string_lossy(), None);
        let sandbox = Self(root);
        sandbox.git(&["init", "-q"]);
        sandbox
    }
    fn worker_config(&self, text: String) {
        if text.contains("[policy]") {
            self.config(text)
        } else {
            self.config(format!("{text}\n{POLICY_OFF}"))
        }
    }
    fn mock(&self, name: &str, body: &str) -> PathBuf {
        mock(self, name, body, body)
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
            .env("GIT_CONFIG_NOSYSTEM", "1");
        for (key, dir) in [
            ("HOME", "home"),
            ("XDG_CONFIG_HOME", "xdg-config"),
            ("USERPROFILE", "profile"),
            ("CHAIN_HOME_PLUGIN_ROOT", "plugin"),
            ("CHAIN_HOME_CONFIG_DIR", "settings"),
            ("CHAIN_HOME_STATE_DIR", "state"),
            ("CHAIN_HOME_CODEX_HOME", "codex"),
            ("CHAIN_HOME_CLAUDE_HOME", "claude"),
            ("GIT_CONFIG_GLOBAL", "gitconfig"),
        ] {
            command.env(key, self.0.join(dir));
        }
        for name in ["AGY", "ORCA", "CODEX_QUOTA"] {
            command.env(format!("CHAIN_HOME_DISABLE_{name}_PROBE"), "1");
        }
        command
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
        self.command().args(args).exec()
    }
    fn cli(&self, words: &str) -> Command {
        let mut cmd = self.command();
        cmd.words(words);
        cmd
    }
    fn exec(&self, words: &str) -> Output {
        self.cli(words).exec()
    }
    fn text(&self, code: i32, words: &str) -> String {
        self.cli(words).text(code)
    }
    fn json(&self, code: i32, words: &str) -> Value {
        self.cli(words).json(code)
    }
    fn git(&self, args: &[&str]) -> String {
        self.isolated("git").args(args).text(0)
    }
    fn commit(&self, msg: &str) {
        self.git(&["add", "-A"]);
        self.git_user().words("commit -qm").arg(msg).text(0);
    }
    fn git_user(&self) -> Command {
        let mut git = self.isolated("git");
        git.words("-c user.name=Test -c user.email=test@example.invalid");
        git
    }
    fn identity(&self) {
        self.git(&["config", "user.email", "test@example.com"]);
        self.git(&["config", "user.name", "Test"]);
    }
    fn watch_deletions(&self) {
        self.config("stop_gate_mode = \"off\"\n[deletion_watch]\nenabled = true\nmode = \"deny\"\nhosts = [\"claude\"]\nstop_on_unreported = true\n");
    }
    fn event(&self, sid: &str, event: &str, mut payload: Value) -> Value {
        payload["cwd"] = json!(self.repo());
        payload["session_id"] = json!(sid);
        hook(self.command(), event, &payload)
    }
    fn dir(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir_all(&path).unwrap();
        path
    }
    #[cfg(unix)]
    fn set_quota(&self, pool: &str, remaining: &str) {
        self.cli("quota set")
            .args([pool, remaining])
            .words("--until 2099-01-01T00:00:00Z")
            .text(0);
    }
    fn error(&self, code: i32, words: &str) -> String {
        error(&self.exec(words), code)
    }
    fn fails(&self, words: &str) {
        assert!(!self.exec(words).status.success(), "{words}")
    }
    fn worker(&self, selection: &str, mode: &str, prompt: &str) -> Command {
        let mut cmd = self.cli("run");
        cmd.words(selection)
            .args(["--mode", mode, "--workdir", ".", "--prompt", prompt]);
        cmd
    }
    fn orca(&self, path: &Path) -> Command {
        let mut cmd = self.command();
        cmd.env_remove("CHAIN_HOME_DISABLE_ORCA_PROBE")
            .env("ORCA_CLI_COMMAND", path);
        cmd
    }
    #[cfg(unix)]
    fn latest_worker(&self) -> Value {
        read(self.0.join("state/ledger.jsonl"))
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .rfind(|v| v["event"] == "worker_run")
            .unwrap()
    }
    fn config(&self, text: impl AsRef<[u8]>) {
        write_file(self.0.join("settings/config.toml"), text)
    }
    fn write(&self, name: impl AsRef<Path>, text: impl AsRef<[u8]>) {
        write_file(self.repo().join(name), text)
    }
}

trait CommandExt {
    fn piped(&mut self) -> std::process::Child;
    fn errors(&mut self, code: i32) -> String {
        error(&self.exec(), code)
    }
    // Only for literal, whitespace-separated arguments. Pass paths and prompts via arg().
    fn words(&mut self, words: &str) -> &mut Self;
    fn exec(&mut self) -> Output;
    fn text(&mut self, code: i32) -> String {
        stdout(&self.exec(), code)
    }
    fn json(&mut self, code: i32) -> Value {
        parsed(&self.exec(), code)
    }
}
impl CommandExt for Command {
    fn piped(&mut self) -> std::process::Child {
        self.stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }
    fn words(&mut self, words: &str) -> &mut Self {
        self.args(words.split_whitespace())
    }
    fn exec(&mut self) -> Output {
        self.output().unwrap()
    }
}
fn stderr(output: &Output) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(&output.stderr)
}
fn parsed(output: &Output, code: i32) -> Value {
    serde_json::from_str(&stdout(output, code)).unwrap()
}
fn read(path: impl AsRef<Path>) -> String {
    fs::read_to_string(path).unwrap()
}
fn write_file(path: impl AsRef<Path>, data: impl AsRef<[u8]>) {
    fs::write(path, data).unwrap()
}
fn read_json(path: impl AsRef<Path>) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn stdout(output: &Output, code: i32) -> String {
    assert_eq!(output.status.code(), Some(code), "{}", stderr(output));
    String::from_utf8(output.stdout.clone()).unwrap()
}
fn permission(response: &Value) -> &Value {
    &response["hookSpecificOutput"]["permissionDecision"]
}
fn hook(mut command: Command, event: &str, payload: &Value) -> Value {
    send_hook(command.args(["hook", event]), payload)
}
fn send_hook(command: &mut Command, payload: &Value) -> Value {
    let input = serde_json::to_vec(payload).unwrap();
    parsed(&with_input(command, &input), 0)
}
fn with_input(cmd: &mut Command, input: &[u8]) -> Output {
    let mut child = cmd.stdin(Stdio::piped()).piped();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}
fn pool_named<'a>(v: &'a Value, name: &str) -> &'a Value {
    array(&v["pools"])
        .iter()
        .find(|p| p["pool"] == name)
        .unwrap()
}
fn array(value: &Value) -> &[Value] {
    value.as_array().unwrap()
}
fn string(value: &Value) -> &str {
    value.as_str().unwrap()
}
fn strict_stderr(output: &Output) -> &str {
    std::str::from_utf8(&output.stderr).unwrap()
}
fn error(output: &Output, code: i32) -> String {
    stdout(output, code);
    stderr(output).into_owned()
}
#[track_caller]
fn contains(text: &str, pattern: &str) {
    assert!(text.contains(pattern), "missing {pattern:?} in {text}")
}
#[track_caller]
fn excludes(text: &str, pattern: &str) {
    assert!(!text.contains(pattern), "unexpected {pattern:?} in {text}")
}
macro_rules! fields {
    ($value:expr; $($key:literal => $expected:expr),+ $(,)?) => {{
        let value = &$value;
        $(assert_eq!(value[$key], $expected, "field {}", $key);)+
    }};
}

mod guard {
    use super::*;
    fn managed(subdir: &str) -> Sandbox {
        let f = Sandbox::new();
        let dir = f.repo().join(subdir);
        fs::create_dir_all(&dir).unwrap();
        files!(f.0.join("plugin/projects.json") => json!({"registeredProjects":{"sample":{"paths":[dir]}},"exemptPaths":[]}).to_string());
        f.config("stop_gate_max_retry = 1\ndirect_edit_guard = true\nstop_gate_mode = 'once'\n");
        f
    }
    fn shell(f: &Sandbox, event: &str, script: &str, code: i32) -> Value {
        f.event(
            "session",
            event,
            json!({"tool_name":"Bash",
            "tool_input":{"command":script},"tool_response":{"exit_code":code}}),
        )
    }
    fn stop(f: &Sandbox, text: &str) -> Value {
        f.event("session", "Stop", json!({"last_assistant_message":text}))
    }
    fn session(f: &Sandbox) -> Value {
        read_json(f.0.join("state/sessions/session.json"))
    }
    fn complete(f: &Sandbox, dir: &str, verdict: &str) {
        f.command()
            .args(["record-worker", "--workdir", dir])
            .words("--mode write --run-id ORCH-write --conversation-id session --verdict")
            .arg(verdict)
            .text(0);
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
            assert_eq!(permission(&decision), "deny", "{script}");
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
        fields!(state; "needsAudit" => true, "pendingWorkers" => json!([]));
        for key in ["gitChecked", "testsChecked", "staticChecked"] {
            assert_eq!(state[key], false, "{key}");
        }
        post("git diff && true --self-test && chain-home --self-test && cargo test --help && chain-home static-audit --allow-new-md");
        let state = session(&f);
        fields!(state; "gitChecked" => true, "testsChecked" => false, "staticChecked" => false);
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
        let state = f.dir("state");
        let stale = json!({
            "event":"worker_run", "runId":"ORCH-old", "mode":"write", "workdir":f.repo(),
            "changeVerdict":"NO_CHANGES_DETECTED", "timestamp":chain_home_command::testing::now() - 60
        });
        write_file(state.join("ledger.jsonl"), format!("{stale}\n"));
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
            fields!(s; "pendingWorkers" => json!([]), "needsAudit" => true);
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
        fields!(s; "pendingWorkers" => json!([]), "needsAudit" => true);
        fields!(s["auditWorkdirs"][f.repo().to_str().unwrap()]; "classifiedPath" => json!(f.repo().join("service")));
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
    assert_eq!(f.text(0, "static-audit").trim(), "[STATIC-DIFF-AUDIT] PASS");
    f.write("new file.md", "plain");
    let text = f.text(1, "static-audit");
    assert_text!(text; "FAIL (1건)", "new file.md");
    let value = f.json(1, "static-audit --json");
    assert_eq!(value["findings"][0]["rule"], "new_md");
    assert!(f
        .text(1, "check-automerge")
        .contains("MANUAL_REVIEW_REQUIRED"));
    assert!(f.text(0, "check-automerge --allow-new-md").contains(
        "[AUTOMERGE-CHECK] ELIGIBLE (no escalation triggers matched; not a safety proof) (1 files, 1 lines)"
    ));
    assert!(f.text(0, "static-audit --cached").contains("PASS"));
    f.git(&["add", "--", "new file.md"]);
    assert!(f.text(1, "static-audit --cached").contains("new file.md"));
    assert!(f
        .text(0, "static-audit --cached --allow-new-md")
        .contains("PASS"));
    assert_eq!(f.exec("static-audit --base missing").status.code(), Some(2));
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
        f.git(&["add", "--all"]);
    };
    let scan = || {
        Command::new("bash")
            .current_dir(f.repo())
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/pii-scan.sh"))
            .exec()
    };
    write_file(&file, &marker);
    write_file(outside, &marker);
    symlink("../outside", &link).unwrap();
    stage();
    write_file(&file, "clean");
    let blocked = scan();
    assert_eq!(blocked.status.code(), Some(1));
    assert!(stderr(&blocked).contains("Privacy match in"));
    stage();
    write_file(&file, &marker);
    assert_eq!(stdout(&scan(), 0), "PASS\n");
    write_file(&file, "clean");
    fs::remove_file(&link).unwrap();
    symlink(marker, &link).unwrap();
    stage();
    fs::remove_file(&link).unwrap();
    assert_eq!(scan().status.code(), Some(1));
}

#[test]
fn help_lists_everyday_commands_and_internal_commands_still_run() {
    let f = Sandbox::new();
    let help = f.text(0, "--help");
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
    assert_eq!(f.text(0, "leaf-token issue worker").trim().len(), 64);
    f.text(0, "leaf-token revoke worker");
    let record = f.json(0, "record-worker --run-id worker --event worker_start");
    assert_eq!(record["event"], "worker_start");
    assert_eq!(Path::new(f.text(0, "resolve-path .").trim_end()), f.repo());
    assert!(hook(f.command(), "SessionStart", &json!({"cwd":f.repo()})).is_object());
}

#[test]
fn init_without_mode_previews_lite_installation() {
    let f = Sandbox::new();
    let preview = f.text(0, "init --dry-run");
    assert_eq!(preview, f.text(0, "init --mode lite --dry-run"));
    assert_text!(preview; "예정", "SKILL.md");
    assert_text!(preview; !"AGENTS.md", !"settings.json");
    assert!(!f.repo().join("docs").exists());
}

#[test]
fn init_pre_commit_audits_the_index_and_keeps_custom_hooks() {
    let f = Sandbox::new();
    let args = ["init", "--pre-commit", "--no-scaffold"];
    let path = f.repo().join(".git/hooks/pre-commit");
    f.command().args(args).arg("--dry-run").text(0);
    assert!(!path.exists());
    stdout(&f.run(&args), 0);
    let script = read(&path);
    assert!(script.contains("# CHAIN-HOME-PRE-COMMIT"));
    let bin = Path::new(env!("CARGO_BIN_EXE_chain-home"))
        .parent()
        .unwrap();
    let git = |args: &[&str]| f.prepend_path("git", bin).args(args).exec();
    let check = || git(&["hook", "run", "pre-commit"]);
    let added = f.repo().join("untracked.md");
    write_file(&added, "input");
    assert!(check().status.success());
    stdout(&git(&["add", "untracked.md"]), 0);
    fs::remove_file(added).unwrap();
    let failed = check();
    assert_eq!(failed.status.code(), Some(1));
    let console = [failed.stdout, failed.stderr].concat();
    assert!(String::from_utf8_lossy(&console).contains("[STATIC-DIFF-AUDIT] FAIL"));
    write_file(&path, "other");
    assert!(stdout(&f.run(&args), 0).contains("기존 pre-commit 훅을 유지합니다."));
    assert_eq!(read(&path), "other");
    f.command().args(args).arg("--force").text(0);
    assert_eq!(read(&path), script);
}

#[test]
fn environment_precedence_and_real_hook_transactions() {
    let f = Sandbox::new();
    f.config("direct_edit_guard=true\nstop_gate_mode='once'");
    let repo = f.repo();
    let plugin = f.0.join("plugin");
    files!(plugin.join("projects.json") => serde_json::to_vec(
            &json!({"registeredProjects":{"sample":{"paths":[repo]}},"exemptPaths":[]}),
        )
        .unwrap());
    let check = f.json(0, "check . --json");
    fields!(check; "project" => "sample", "enforced" => true);
    assert_eq!(
        Path::new(f.text(0, "resolve-path ~/new").trim_end()),
        f.0.join("home/new")
    );
    let token = f.text(0, "leaf-token issue --run-id ORCH-sample --mode write");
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
    f.text(0, "leaf-token revoke --run-id ORCH-sample");
    assert_eq!(hook(f.command(), "Stop", &unverified)["decision"], "block");
    assert_eq!(permission(&allowed()), "deny");
    f.text(0, "record-worker --mode write --run-id ORCH-sample --conversation-id session --verdict NO_CHANGES_DETECTED");
    let report = json!({"cwd":repo,"session_id":"session","last_assistant_message":"ORCH-sample"});
    assert_eq!(hook(f.command(), "Stop", &report), json!({}));
    let status = f.json(0, "status --json --limit 1");
    assert_eq!(status["unchangedWorkers"], 1);
    assert!(f.0.join("state/sessions/session.json").is_file());
}

#[test]
fn repo_config_cannot_bypass_globally_protected_paths_in_hooks() {
    let f = Sandbox::new();
    let repo = f.repo();
    let area = repo.join("area");
    fs::create_dir(&area).unwrap();
    files!(repo.join(".chain-home.toml") => format!(
        "protected_paths = []\nexempt_paths = ['{}']\n",
        repo.display()
    ));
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
    f.config(format!(
        "[[protected_paths]]\npath = '{}'\n",
        area.display()
    ));
    for (tool, input) in &calls {
        assert_eq!(decide(tool, input.clone()), "deny", "{input}");
    }
}

#[test]
fn issued_token_is_limited_to_its_workdir_for_each_hook_target() {
    let f = Sandbox::new();
    let other = f.0.join("other");
    fs::create_dir_all(other.join(".git/objects")).unwrap();
    write_file(other.join(".git/HEAD"), "ref: refs/heads/main\n");
    for path in [f.repo(), other.clone()] {
        write_file(path.join(".chain-home"), "");
    }
    f.config("exempt_paths=[]\ndirect_edit_guard=true");
    let token = f.text(0, "leaf-token issue run.1 write --workdir .");
    let token = token.trim();
    assert_eq!(token.len(), 64);
    assert!(!f.0.join("state/active_workers").exists());
    let saved = read(f.0.join("state/leaf-tokens/run.1.json"));
    let record: Value = serde_json::from_str(&saved).unwrap();
    assert_eq!(record["workdir"], json!(f.repo()));
    assert!(record.get("token").is_none() && !saved.contains(token));
    fields!(record; "tokenHash" => format!("{:x}", Sha256::digest(token.as_bytes())));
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
        assert_eq!(permission(&denied), "deny");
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
        cmd.words("leaf-token issue --run-id run").text(0);
    };
    let plugin = f.0.join("plugin");
    write(&plugin);
    assert!(f
        .0
        .join("xdg/chain-home/state/leaf-tokens/run.json")
        .is_file());
    write_file(plugin.join("hooks.json"), "{}");
    write(&plugin);
    assert!(plugin.join("state/leaf-tokens/run.json").is_file());
    f.write("hooks.json", "{}");
    f.write("projects.json", "invalid");
    fs::create_dir(f.repo().join("state")).unwrap();
    let local = || {
        let mut cmd = f.command();
        cmd.env_remove("CHAIN_HOME_PLUGIN_ROOT")
            .env_remove("PLUGIN_ROOT");
        cmd
    };
    local()
        .env_remove("CHAIN_HOME_STATE_DIR")
        .words("leaf-token issue cwd")
        .text(0);
    assert!(f.0.join("settings/state/leaf-tokens/cwd.json").is_file());
    assert!(!f.repo().join("state/leaf-tokens").exists());
    local().words("check .").text(0);
}

#[test]
fn positional_tokens_and_legacy_events_are_visible_in_both_status_formats() {
    let f = Sandbox::new();
    let token = f.text(0, "leaf-token create run write");
    assert_eq!(token.trim().len(), 64);
    f.text(0, "leaf-token remove run");
    assert!(!f.0.join("state/leaf-tokens/run.json").exists());
    let mut start = f.cli("record-worker --event worker_start --run-id run");
    let empty = "engine conversation-id mode exit-code duration branch changed-files";
    for field in empty.split_whitespace() {
        start.arg(format!("--{field}")).arg("");
    }
    start.text(0);
    for verdict in ["INTERRUPTED", "NOT_GIT_REPO"] {
        f.cli("record-worker --event worker_run --run-id run --mode readonly --change-verdict")
            .arg(verdict)
            .words("--exit-code 130 --duration 3661 --changed-files a,b --branch main")
            .text(0);
    }
    let machine = f.json(0, "status --json");
    fields!(machine; "completedWorkers" => 2, "interruptedWorkers" => 1);
    fields!(machine["recent"][0]; "changedFiles" => json!(["a", "b"]), "exitCode" => 130);
    let human = f.text(0, "status");
    assert_text!(human; "1시간 1분 1초", "교차 검증(readonly) 2회");
    let check = f.text(0, "check .");
    assert_text!(check; "입력 경로", "정규화 경로", "강제 적용", "프로젝트", "판정 이유", "저장소 루트", "보호 경로 워커 차단");
    let mut cmd = f.cli("hook PreToolUse --host antigravity");
    let out = with_input(&mut cmd, br#"{"toolCall":{"name":"read_file"}}"#);
    assert_eq!(stdout(&out, 0), "");
}
fn mock(f: &Sandbox, name: &str, unix: &str, windows: &str) -> PathBuf {
    let dir = f.dir("bin");
    let file = dir.join(name);
    #[cfg(windows)]
    {
        let _ = unix;
        let cmd = file.with_extension("cmd");
        write_file(&cmd, format!("@echo off\r\n{windows}\r\n"));
        cmd
    }
    #[cfg(unix)]
    {
        let _ = windows;
        shell_tool(file, unix)
    }
}
#[cfg(unix)]
fn shell_tool(path: PathBuf, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    write_file(&path, format!("#!/bin/sh\nset -eu\n{body}\n"));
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
