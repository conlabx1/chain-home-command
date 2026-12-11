use crate::{
    automerge::evaluate_automerge,
    classifier::classify_path,
    config::ChainHomeConfig,
    hooks::{handle_hook, HookEvent, Host},
    init::{Layout, Mode, TargetHost},
    ledger::{append_event, LedgerEvent, WorkerRunSummary},
    paths::resolve_path,
    shell_parser::inspect_shell_command,
    static_audit::evaluate_static_audit,
    status::status,
};
use serde_json::json;
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::Command,
};

fn verify(name: &str, passed: bool) -> io::Result<()> {
    if !passed {
        return Err(io::Error::other(format!("self-test failed: {name}")));
    }
    println!("[SELF-TEST] PASS {name}");
    Ok(())
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn suite(tmp: &Path) -> io::Result<()> {
    let repo = tmp.join("repo");
    fs::create_dir(&repo)?;
    let git = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["init", "-q"])
        .status()?;
    verify("git", git.success())?;
    let cfg = ChainHomeConfig {
        exempt_paths: vec![],
        ..Default::default()
    };
    let root = resolve_path(".", Some(&repo));
    verify("paths", root == resolve_path("a/..", Some(&repo)))?;
    fs::write(repo.join(".chain-home"), "")?;
    verify(
        "classifier",
        classify_path(".", Some(&repo), &cfg, false).enforced,
    )?;
    let shell = inspect_shell_command("git status && cargo test", &repo, &cfg);
    verify(
        "shell",
        shell.has_git_diff_or_status && shell.has_test_command,
    )?;
    fs::create_dir_all(repo.join("docs/verification"))?;
    fs::write(repo.join("docs/verification/feature-map.md"), "Map\n")?;
    fs::write(repo.join("flags.sh"), "# optional --allow-workaround\n")?;
    verify(
        "static audit",
        evaluate_static_audit(&repo, &Default::default(), &cfg.static_audit)?.passed,
    )?;
    verify(
        "automerge",
        evaluate_automerge(&repo, &Default::default(), &cfg)?.eligible,
    )?;
    let dir = tmp.join("state");
    let payload = json!({"cwd":repo,"conversationId":"selftest"});
    let start = |host| handle_hook(HookEvent::SessionStart, host, &payload, &cfg, &dir);
    verify(
        "Antigravity hook",
        start(Host::Antigravity)?["injectSteps"][0]["systemMessage"]["systemMessage"].is_string(),
    )?;
    verify(
        "Claude hook",
        start(Host::Claude)?["hookSpecificOutput"]["additionalContext"].is_string(),
    )?;
    let layout = Layout {
        home: tmp.join("home"),
        config: tmp.join("config"),
        executable: env::current_exe()?,
    };
    layout.init(Mode::Lite, TargetHost::Claude, &repo, false, false)?;
    verify(
        "init and scaffold",
        repo.join("docs/verification/verify-cli.contract.md")
            .is_file()
            && layout
                .home
                .join(".claude/skills/orchestrate/SKILL.md")
                .is_file(),
    )?;
    append_event(
        &dir,
        &LedgerEvent {
            event: "worker_run".into(),
            worker: WorkerRunSummary {
                run_id: "selftest".into(),
                change_verdict: "NO_CHANGES_DETECTED".into(),
                ..Default::default()
            },
            ..Default::default()
        },
    )?;
    verify(
        "ledger and status",
        serde_json::to_value(status(&dir, 1)?)?["unchangedWorkers"] == 1,
    )?;
    Ok(())
}

pub fn run() -> io::Result<()> {
    let path = env::temp_dir().join(format!(
        "chain-home-selftest-{:032x}",
        rand::random::<u128>()
    ));
    fs::create_dir(&path)?;
    let root = Scratch(path);
    suite(&root.0)?;
    println!("[SELF-TEST] PASS");
    Ok(())
}
