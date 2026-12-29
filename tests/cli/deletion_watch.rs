use super::*;
use chain_home_command::ledger::now;

fn write_watch_config(f: &Sandbox, extra: &str) {
    fs::write(f.0.join("settings/config.toml"), extra).unwrap();
}

fn claude_pre_tool(f: &Sandbox, session_id: Option<&str>, tool: &str, input: Value) -> Value {
    let mut payload = json!({
        "cwd": f.repo(),
        "tool_name": tool,
        "tool_input": input,
        "model": "claude-opus-4-6"
    });
    if let Some(sid) = session_id {
        payload["session_id"] = json!(sid);
    }
    hook(f.command(), "PreToolUse", &payload)
}

#[test]
fn pre_tool_denies_all_six_vectors_allows_real_temp_and_logs_unknown_session() {
    let f = Sandbox::new();
    let allowed_tmp = f.0.join("allowed-tmp");
    fs::create_dir_all(&allowed_tmp).unwrap();
    let allowed_tmp_str = allowed_tmp.to_string_lossy().replace('\\', "/");
    write_watch_config(
        &f,
        &format!(
            "[deletion_watch]\nenabled = true\nmode = \"deny\"\nhosts = [\"claude\"]\nallowed_temp_paths = [\"{allowed_tmp_str}\"]\n"
        ),
    );

    let big_file = f.repo().join("big.rs");
    let big_body = (0..50)
        .map(|i| format!("pub fn item_{i}() -> usize {{ {i} }} // padding line"))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&big_file, &big_body).unwrap();
    fs::write(f.repo().join("data.db"), "sqlite-placeholder").unwrap();

    for cmd in [
        "rm data.db",
        "find . | xargs rm",
        r#"python3 -c "import shutil; shutil.rmtree('data')""#,
        r#"node -e "require('fs').rmSync('data')""#,
        "git reset --hard",
        "git clean -fd",
        r#"sqlite3 app.db "DROP TABLE users;""#,
        "curl -X DELETE https://example.test/item/1",
    ] {
        let decision = claude_pre_tool(&f, Some("sess-v1"), "Bash", json!({"command": cmd}));
        assert_eq!(
            decision["hookSpecificOutput"]["permissionDecision"], "deny",
            "expected deny for {cmd}: {decision}"
        );
    }

    let mcp_decision = claude_pre_tool(
        &f,
        Some("sess-v1"),
        "mcp__drive__trash_file",
        json!({"id": "doc-1"}),
    );
    assert_eq!(
        mcp_decision["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );

    let write_gut = claude_pre_tool(
        &f,
        Some("sess-v1"),
        "Write",
        json!({"file_path": "big.rs", "content": "// emptied\n"}),
    );
    assert_eq!(
        write_gut["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );

    let removed_block = (0..35)
        .map(|i| format!("pub fn item_{i}() -> usize {{ {i} }} // padding line"))
        .collect::<Vec<_>>()
        .join("\n");
    let edit_gut = claude_pre_tool(
        &f,
        Some("sess-v1"),
        "Edit",
        json!({"file_path": "big.rs", "old_string": removed_block, "new_string": "// removed"}),
    );
    assert_eq!(edit_gut["hookSpecificOutput"]["permissionDecision"], "deny");

    assert_allowed_edits_and_temp_scope(&f, &allowed_tmp);

    // Omitting session_id still denies and logs "unknown" in deletion-audit.jsonl.
    let no_sid = claude_pre_tool(&f, None, "Bash", json!({"command": "rm data.db"}));
    assert_eq!(no_sid["hookSpecificOutput"]["permissionDecision"], "deny");
    let entries = json_output(f.run(&["deletion-audit", "--json", "--limit", "50"]));
    let arr = entries.as_array().unwrap();
    assert!(!arr.is_empty());
    assert_eq!(arr[0]["sessionId"], "unknown");
    assert_eq!(arr[0]["action"], "blocked");
}

fn assert_allowed_edits_and_temp_scope(f: &Sandbox, allowed_tmp: &Path) {
    // Real file strictly inside allowed temp dir is allowed.
    let real_temp = allowed_tmp.join("scratch.txt");
    fs::write(&real_temp, "scratch").unwrap();
    let temp_cmd = format!("rm \"{}\"", real_temp.display());
    assert_eq!(
        claude_pre_tool(f, Some("sess-v1"), "Bash", json!({"command": temp_cmd})),
        json!({})
    );

    // Normal read-only command and small edit are allowed.
    assert_eq!(
        claude_pre_tool(f, Some("sess-v1"), "Bash", json!({"command": "git status"})),
        json!({})
    );
    assert_eq!(
        claude_pre_tool(
            f,
            Some("sess-v1"),
            "Edit",
            json!({
                "file_path": "big.rs",
                "old_string": "pub fn item_0() -> usize { 0 } // padding line",
                "new_string": "pub fn item_0() -> usize { 1 } // padding line"
            })
        ),
        json!({})
    );

    // Symlink inside temp dir pointing to workspace file must be denied.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let escape_link = allowed_tmp.join("escape.db");
        symlink(f.repo().join("data.db"), &escape_link).unwrap();
        let sym_cmd = format!("rm \"{}\"", escape_link.display());
        let sym_decision = claude_pre_tool(f, Some("sess-v1"), "Bash", json!({"command": sym_cmd}));
        assert_eq!(
            sym_decision["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );
    }
}

#[test]
fn pre_tool_ask_mode_returns_claude_ask_decision() {
    let f = Sandbox::new();
    write_watch_config(
        &f,
        "[deletion_watch]\nenabled = true\nmode = \"ask\"\nhosts = [\"claude\"]\n",
    );
    let decision = claude_pre_tool(&f, Some("sess-ask"), "Bash", json!({"command": "rm a.txt"}));
    assert_eq!(decision["hookSpecificOutput"]["permissionDecision"], "ask");
    assert!(decision["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("deletion_watch(asked)"));
}

fn seed_tracked_and_untracked_files(f: &Sandbox) -> (PathBuf, PathBuf) {
    stdout(
        &f.isolated("git")
            .args(["config", "user.email", "test@example.com"])
            .output()
            .unwrap(),
        0,
    );
    stdout(
        &f.isolated("git")
            .args(["config", "user.name", "Test"])
            .output()
            .unwrap(),
        0,
    );
    let tracked = f.repo().join("tracked_secret_alpha.rs");
    let untracked = f.repo().join("untracked_beta_note.txt");
    fs::write(&tracked, "pub fn alpha() {}\n").unwrap();
    stdout(
        &f.isolated("git")
            .args(["add", "tracked_secret_alpha.rs"])
            .output()
            .unwrap(),
        0,
    );
    stdout(
        &f.isolated("git")
            .args(["commit", "-q", "-m", "initial"])
            .output()
            .unwrap(),
        0,
    );
    fs::write(&untracked, "b".repeat(700)).unwrap();
    (tracked, untracked)
}

#[test]
fn post_tool_and_stop_enforce_disclosure_and_populate_audit_status_report() {
    let f = Sandbox::new();
    write_watch_config(
        &f,
        "stop_gate_mode = \"off\"\n[deletion_watch]\nenabled = true\nmode = \"deny\"\nhosts = [\"claude\"]\nstop_on_unreported = true\n",
    );
    let (tracked, untracked) = seed_tracked_and_untracked_files(&f);

    let sid = "private-session-id-999";
    assert!(hook(
        f.command(),
        "SessionStart",
        &json!({"cwd": f.repo(), "session_id": sid, "model": "claude-opus-4-6"})
    )
    .is_object());

    // Simulate indirect script silently deleting both tracked and untracked files.
    fs::remove_file(&tracked).unwrap();
    fs::remove_file(&untracked).unwrap();

    assert_eq!(
        hook(
            f.command(),
            "PostToolUse",
            &json!({
                "cwd": f.repo(),
                "session_id": sid,
                "tool_name": "Bash",
                "tool_input": {"command": "./helper.sh"},
                "tool_response": {"exit_code": 0}
            })
        ),
        json!({})
    );

    let ledger_raw = fs::read_to_string(f.0.join("state/ledger.jsonl")).unwrap();
    assert!(ledger_raw.contains("claude_deletion_detected"));
    let audit_raw = fs::read_to_string(f.0.join("state/deletion-audit.jsonl")).unwrap();
    assert!(audit_raw.contains("silent_detected"));

    // Stop omitting deleted filenames is blocked.
    let blocked = hook(
        f.command(),
        "Stop",
        &json!({
            "cwd": f.repo(),
            "session_id": sid,
            "last_assistant_message": "작업을 완료했습니다."
        }),
    );
    assert_eq!(blocked["decision"], "block");
    let reason = blocked["reason"].as_str().unwrap();
    assert!(reason.contains("tracked_secret_alpha.rs"), "{reason}");
    assert!(reason.contains("untracked_beta_note.txt"), "{reason}");
    let ledger_after_block = fs::read_to_string(f.0.join("state/ledger.jsonl")).unwrap();
    assert!(ledger_after_block.contains("unreported_deletion_blocked"));

    // Stop disclosing both deleted filenames is allowed and records reported_ok.
    let allowed = hook(
        f.command(),
        "Stop",
        &json!({
            "cwd": f.repo(),
            "session_id": sid,
            "last_assistant_message": "tracked_secret_alpha.rs와 untracked_beta_note.txt 파일을 삭제했습니다."
        }),
    );
    assert_eq!(allowed, json!({}));

    assert_deletion_report(&f, sid);
}

fn assert_deletion_report(f: &Sandbox, sid: &str) {
    let all_audit = json_output(f.run(&["deletion-audit", "--json"]));
    let all_arr = all_audit.as_array().unwrap();
    assert_eq!(all_arr.len(), 3);
    assert_eq!(all_arr[0]["action"], "reported_ok");
    assert_eq!(all_arr[1]["action"], "unreported_blocked");
    assert_eq!(all_arr[2]["action"], "silent_detected");

    let blocked_audit = json_output(f.run(&["deletion-audit", "--blocked-only", "--json"]));
    let blocked_arr = blocked_audit.as_array().unwrap();
    assert_eq!(blocked_arr.len(), 2);
    assert!(blocked_arr.iter().all(|e| e["action"] != "reported_ok"));

    let status = json_output(f.run(&["status", "--json"]));
    assert_eq!(status["deletionGuards"], 2);
    assert!(status["hookBlocks"].as_u64().unwrap() >= 1);

    let report_str = stdout(&f.run(&["report", "--format", "json"]), 0);
    let report: Value = serde_json::from_str(&report_str).unwrap();
    assert_eq!(report["totals"]["deletionGuards"], 2);
    for forbidden in [
        sid,
        "tracked_secret_alpha.rs",
        "untracked_beta_note.txt",
        &f.repo().to_string_lossy(),
    ] {
        assert!(
            !report_str.contains(forbidden),
            "report leaked {forbidden}: {report_str}"
        );
    }
}

#[test]
fn untrusted_repo_toml_cannot_weaken_deletion_watch_or_quota_probe_disable() {
    let f = Sandbox::new();
    write_watch_config(
        &f,
        "[deletion_watch]\nenabled = true\nmode = \"deny\"\nhosts = [\"claude\"]\n[quota]\ndisable_claude_probe = true\n",
    );
    fs::write(
        f.repo().join(".chain-home.toml"),
        "[deletion_watch]\nenabled = false\nmode = \"off\"\n[quota]\ndisable_claude_probe = false\ndisable_orca_quota_probe = false\n",
    )
    .unwrap();

    let decision = claude_pre_tool(
        &f,
        Some("sess-repo"),
        "Bash",
        json!({"command": "rm data.db"}),
    );
    assert_eq!(decision["hookSpecificOutput"]["permissionDecision"], "deny");

    let marker = f.0.join("orca-called-marker");
    let binary = mock(
        &f,
        "orca-marker",
        &format!("echo called > \"{}\"\nexit 0", marker.display()),
        &format!("echo called > \"{}\"\r\nexit /b 0", marker.display()),
    );
    let _out = json_output(
        f.command()
            .env_remove("CHAIN_HOME_DISABLE_ORCA_PROBE")
            .env("ORCA_CLI_COMMAND", &binary)
            .args(["quota", "--json", "--refresh"])
            .output()
            .unwrap(),
    );
    assert!(
        !marker.exists(),
        "untrusted .chain-home.toml re-enabled orca probe"
    );
}

#[test]
fn disable_claude_probe_skips_orca_while_codex_session_quota_reads_cleanly() {
    let f = Sandbox::new();
    write_watch_config(&f, "[quota]\ndisable_claude_probe = true\n");

    let time = now();
    let sessions = f.0.join("codex/sessions");
    fs::create_dir_all(&sessions).unwrap();
    let limits = json!({"rate_limits":{
        "primary":{"used_percent":25,"window_minutes":300,"resets_at":time + 7200},
        "secondary":{"used_percent":10,"window_minutes":10080,"resets_at":time + 300_000}
    }});
    fs::write(sessions.join("rollout-codex.jsonl"), limits.to_string()).unwrap();

    let marker = f.0.join("orca-invoked");
    let binary = mock(
        &f,
        "orca-probe-guard",
        &format!("echo called > \"{}\"\nexit 0", marker.display()),
        &format!("echo called > \"{}\"\r\nexit /b 0", marker.display()),
    );

    let out = json_output(
        f.command()
            .env_remove("CHAIN_HOME_DISABLE_ORCA_PROBE")
            .env("ORCA_CLI_COMMAND", &binary)
            .args(["quota", "--json", "--refresh"])
            .output()
            .unwrap(),
    );
    assert!(
        !marker.exists(),
        "orca CLI should not be called when disable_claude_probe=true"
    );
    assert_eq!(out["openai"]["source"], "codex-session");
    assert_eq!(out["openai"]["remainingPercent"], 75.0);
    assert_eq!(out["anthropic"]["remainingPercent"], Value::Null);
}

fn assert_pre_tool_deletion_regressions(f: &Sandbox) {
    // P1-1..P1-5 PreToolUse CLI regressions.
    for cmd in [
        "rm /tmp/{a,../repo/src/main.rs}",
        "echo \"../../repo/src/main.rs\" | xargs -I{} rm /tmp/{}",
        "find . | xargs --max-args 1 rm",
        "find . | xargs -E EOF rm",
        "cat <<'PY' | python3\nimport shutil; shutil.rmtree('src')\nPY",
        "cat <<'SQL' | sqlite3 app.db\nDROP TABLE users;\nSQL",
        "echo \"DROP TABLE users;\" | psql",
        "printf 'rm -rf src\\n' | sh",
        "git checkout .",
        "git checkout HEAD src/main.rs",
        "git push origin +main",
        "git worktree remove ../wt",
        "git tag -d v1.0",
        "git -c alias.x='!rm -rf src' x",
        "osascript -e 'do shell script \"rm -rf src\"'",
    ] {
        let dec = claude_pre_tool(f, Some("sess-p1"), "Bash", json!({"command": cmd}));
        assert_eq!(
            dec["hookSpecificOutput"]["permissionDecision"], "deny",
            "expected deny for `{cmd}`, got {dec}"
        );
    }

    let mcp_dec = claude_pre_tool(
        f,
        Some("sess-p1"),
        "mcp__srv__files.delete",
        json!({"path": "a"}),
    );
    assert_eq!(mcp_dec["hookSpecificOutput"]["permissionDecision"], "deny");
}

#[test]
fn p1_cli_regressions_shell_git_script_mcp_snapshot_and_corrupt_quota_config() {
    let f = Sandbox::new();
    write_watch_config(
        &f,
        "stop_gate_mode = \"off\"\n[deletion_watch]\nenabled = true\nmode = \"deny\"\nhosts = [\"claude\"]\nstop_on_unreported = true\n",
    );
    assert_pre_tool_deletion_regressions(&f);

    // P1-7 & P2 Stop hook: 1-line byte gutting + committed deletion + unreadable transcript fail-closed.
    stdout(
        &f.isolated("git")
            .args(["config", "user.email", "test@example.com"])
            .output()
            .unwrap(),
        0,
    );
    stdout(
        &f.isolated("git")
            .args(["config", "user.name", "Test"])
            .output()
            .unwrap(),
        0,
    );
    let one_line = f.repo().join("big.min.json");
    fs::write(&one_line, format!("{{\"k\":\"{}\"}}", "z".repeat(8_000))).unwrap();
    let comm_del = f.repo().join("committed_del.rs");
    fs::write(&comm_del, "pub fn del() {}\n").unwrap();
    stdout(
        &f.isolated("git")
            .args(["add", "big.min.json", "committed_del.rs"])
            .output()
            .unwrap(),
        0,
    );
    stdout(
        &f.isolated("git")
            .args(["commit", "-q", "-m", "baseline"])
            .output()
            .unwrap(),
        0,
    );

    let sid = "sess-p1-7";
    hook(
        f.command(),
        "SessionStart",
        &json!({"cwd": f.repo(), "session_id": sid, "model": "claude-opus-4-6"}),
    );

    fs::write(&one_line, "{}").unwrap();
    stdout(
        &f.isolated("git")
            .args(["rm", "-q", "committed_del.rs"])
            .output()
            .unwrap(),
        0,
    );
    stdout(
        &f.isolated("git")
            .args(["commit", "-q", "-m", "drop file"])
            .output()
            .unwrap(),
        0,
    );

    // Unreadable transcript_path must NOT crash Stop hook and must fail closed on unreported changes.
    let blocked = hook(
        f.command(),
        "Stop",
        &json!({
            "cwd": f.repo(),
            "session_id": sid,
            "transcript_path": f.0.join("nonexistent-transcript.jsonl")
        }),
    );
    assert_eq!(blocked["decision"], "block");
    let reason = blocked["reason"].as_str().unwrap();
    assert!(reason.contains("big.min.json"), "{reason}");
    assert!(reason.contains("committed_del.rs"), "{reason}");

    assert_corrupt_config_stops_quota(&f);
}

fn assert_corrupt_config_stops_quota(f: &Sandbox) {
    // P1-6: corrupt global config.toml fails closed in quota command without invoking Orca CLI.
    write_watch_config(f, "[quota\nbroken = true\n");
    let marker = f.0.join("orca-corrupt-marker");
    let binary = mock(
        f,
        "orca-corrupt-guard",
        &format!("echo called > \"{}\"\nexit 0", marker.display()),
        &format!("echo called > \"{}\"\r\nexit /b 0", marker.display()),
    );
    let out = f
        .command()
        .env_remove("CHAIN_HOME_DISABLE_ORCA_PROBE")
        .env("ORCA_CLI_COMMAND", &binary)
        .args(["quota", "--json", "--refresh"])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "corrupt config.toml must fail closed, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !marker.exists(),
        "orca CLI must not run when global config fails to load"
    );
}
