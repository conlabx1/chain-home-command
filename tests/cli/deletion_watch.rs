use super::*;
use chain_home_command::testing::now;
fn probe(f: &Sandbox, name: &str, marker: &Path) -> Output {
    let binary = mock!(f, name; &format!("echo called > \"{}\"\nexit 0", marker.display()),
        &format!("echo called > \"{}\"\r\nexit /b 0", marker.display()));
    f.orca(&binary).words("quota --json --refresh").exec()
}
fn bash(f: &Sandbox, sid: &str, cmd: &str) -> Value {
    claude_pre_tool(f, Some(sid), "Bash", json!({"command":cmd}))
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
    let allowed_tmp = f.dir("allowed-tmp");
    let allowed_tmp_str = allowed_tmp.to_string_lossy().replace('\\', "/");
    f.config(format!(
            "[deletion_watch]\nenabled = true\nmode = \"deny\"\nhosts = [\"claude\"]\nallowed_temp_paths = [\"{allowed_tmp_str}\"]\n"
        ));
    let big_file = f.repo().join("big.rs");
    let big_body = (0..50)
        .map(|i| format!("pub fn item_{i}() -> usize {{ {i} }} // padding line"))
        .collect::<Vec<_>>()
        .join("\n");
    write_file(&big_file, &big_body);
    f.write("data.db", "sqlite-placeholder");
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
        let decision = bash(&f, "sess-v1", cmd);
        assert_eq!(
            permission(&decision),
            "deny",
            "expected deny for {cmd}: {decision}"
        );
    }
    let removed = big_body.lines().take(35).collect::<Vec<_>>().join("\n");
    for (tool, input) in [
        ("mcp__drive__trash_file", json!({"id":"doc-1"})),
        (
            "Write",
            json!({"file_path":"big.rs","content":"// emptied\n"}),
        ),
        (
            "Edit",
            json!({"file_path":"big.rs","old_string":removed,"new_string":"// removed"}),
        ),
    ] {
        let result = claude_pre_tool(&f, Some("sess-v1"), tool, input);
        assert_eq!(permission(&result), "deny", "{tool}");
    }
    assert_allowed_edits_and_temp_scope(&f, &allowed_tmp);
    // Omitting session_id still denies and logs "unknown" in deletion-audit.jsonl.
    let no_sid = claude_pre_tool(&f, None, "Bash", json!({"command": "rm data.db"}));
    assert_eq!(permission(&no_sid), "deny");
    let entries = f.json(0, "deletion-audit --json --limit 50");
    let arr = array(&entries);
    assert!(!arr.is_empty());
    fields!(arr[0]; "sessionId" => "unknown", "action" => "blocked");
}
fn assert_allowed_edits_and_temp_scope(f: &Sandbox, allowed_tmp: &Path) {
    // Real file strictly inside allowed temp dir is allowed.
    let real_temp = allowed_tmp.join("scratch.txt");
    write_file(&real_temp, "scratch");
    let temp_cmd = format!("rm \"{}\"", real_temp.display());
    let pre = |tool, input| claude_pre_tool(f, Some("sess-v1"), tool, input);
    for cmd in [&temp_cmd, "git status"] {
        assert_eq!(pre("Bash", json!({"command":cmd})), json!({}));
    }
    let edit = json!({"file_path":"big.rs",
        "old_string":"pub fn item_0() -> usize { 0 } // padding line",
        "new_string":"pub fn item_0() -> usize { 1 } // padding line"});
    assert_eq!(pre("Edit", edit), json!({}));
    // Symlink inside temp dir pointing to workspace file must be denied.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let escape_link = allowed_tmp.join("escape.db");
        symlink(f.repo().join("data.db"), &escape_link).unwrap();
        let sym_cmd = format!("rm \"{}\"", escape_link.display());
        let sym_decision = pre("Bash", json!({"command":sym_cmd}));
        assert_eq!(permission(&sym_decision), "deny");
    }
}

#[test]
fn pre_tool_ask_mode_returns_claude_ask_decision() {
    let f = Sandbox::new();
    f.config("[deletion_watch]\nenabled = true\nmode = \"ask\"\nhosts = [\"claude\"]\n");
    let decision = bash(&f, "sess-ask", "rm a.txt");
    assert_eq!(permission(&decision), "ask");
    assert!(
        string(&decision["hookSpecificOutput"]["permissionDecisionReason"])
            .contains("deletion_watch(asked)")
    );
}
fn seed_tracked_and_untracked_files(f: &Sandbox) -> (PathBuf, PathBuf) {
    f.identity();
    let tracked = f.repo().join("tracked_secret_alpha.rs");
    let untracked = f.repo().join("untracked_beta_note.txt");
    write_file(&tracked, "pub fn alpha() {}\n");
    f.git(&["add", "tracked_secret_alpha.rs"]);
    f.git(&["commit", "-q", "-m", "initial"]);
    write_file(&untracked, "b".repeat(700));
    (tracked, untracked)
}

#[test]
fn post_tool_and_stop_enforce_disclosure_and_populate_audit_status_report() {
    let f = Sandbox::new();
    f.watch_deletions();
    let (tracked, untracked) = seed_tracked_and_untracked_files(&f);
    let sid = "private-session-id-999";
    assert!(f
        .event(sid, "SessionStart", json!({"model": "claude-opus-4-6"}))
        .is_object());
    // Simulate indirect script silently deleting both tracked and untracked files.
    fs::remove_file(&tracked).unwrap();
    fs::remove_file(&untracked).unwrap();
    assert_eq!(
        f.event(
            sid,
            "PostToolUse",
            json!({"tool_name": "Bash",
                "tool_input": {"command": "./helper.sh"},
                "tool_response": {"exit_code": 0}})
        ),
        json!({})
    );
    let ledger_raw = read(f.0.join("state/ledger.jsonl"));
    assert!(ledger_raw.contains("claude_deletion_detected"));
    let audit_raw = read(f.0.join("state/deletion-audit.jsonl"));
    assert!(audit_raw.contains("silent_detected"));
    // Stop omitting deleted filenames is blocked.
    let blocked = f.event(
        sid,
        "Stop",
        json!({"last_assistant_message": "작업을 완료했습니다."}),
    );
    assert_eq!(blocked["decision"], "block");
    let reason = string(&blocked["reason"]);
    assert_text!(reason; "tracked_secret_alpha.rs", "untracked_beta_note.txt");
    let ledger_after_block = read(f.0.join("state/ledger.jsonl"));
    contains(&ledger_after_block, "unreported_deletion_blocked");
    // Stop disclosing both deleted filenames is allowed and records reported_ok.
    let allowed = f.event(sid, "Stop", json!({"last_assistant_message": "tracked_secret_alpha.rs와 untracked_beta_note.txt 파일을 삭제했습니다."}));
    assert_eq!(allowed, json!({}));
    assert_deletion_report(&f, sid);
}
fn assert_deletion_report(f: &Sandbox, sid: &str) {
    let all_audit = f.json(0, "deletion-audit --json");
    let all_arr = array(&all_audit);
    assert_eq!(all_arr.len(), 3);
    assert_eq!(all_arr[0]["action"], "reported_ok");
    assert_eq!(all_arr[1]["action"], "unreported_blocked");
    assert_eq!(all_arr[2]["action"], "silent_detected");
    let blocked_audit = f.json(0, "deletion-audit --blocked-only --json");
    let blocked_arr = array(&blocked_audit);
    assert_eq!(blocked_arr.len(), 2);
    assert!(blocked_arr.iter().all(|e| e["action"] != "reported_ok"));
    let status = f.json(0, "status --json");
    assert_eq!(status["deletionGuards"], 2);
    assert!(status["hookBlocks"].as_u64().unwrap() >= 1);
    let report_str = f.text(0, "report --format json");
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
    f.config("[deletion_watch]\nenabled = true\nmode = \"deny\"\nhosts = [\"claude\"]\n[quota]\ndisable_claude_probe = true\n");
    f.write(".chain-home.toml", "[deletion_watch]\nenabled = false\nmode = \"off\"\n[quota]\ndisable_claude_probe = false\ndisable_orca_quota_probe = false\n");
    let decision = bash(&f, "sess-repo", "rm data.db");
    assert_eq!(permission(&decision), "deny");
    let marker = f.0.join("orca-called-marker");
    let _out = parsed(&probe(&f, "orca-marker", &marker), 0);
    assert!(
        !marker.exists(),
        "untrusted .chain-home.toml re-enabled orca probe"
    );
}

#[test]
fn disable_claude_probe_skips_orca_while_codex_session_quota_reads_cleanly() {
    let f = Sandbox::new();
    f.config("[quota]\ndisable_claude_probe = true\n");
    let time = now();
    let sessions = f.dir("codex/sessions");
    let limits = json!({"rate_limits":{
        "primary":{"used_percent":25,"window_minutes":300,"resets_at":time + 7200},
        "secondary":{"used_percent":10,"window_minutes":10080,"resets_at":time + 300_000}
    }});
    write_file(sessions.join("rollout-codex.jsonl"), limits.to_string());
    let marker = f.0.join("orca-invoked");
    let out = parsed(&probe(&f, "orca-probe-guard", &marker), 0);
    assert!(
        !marker.exists(),
        "orca CLI should not be called when disable_claude_probe=true"
    );
    fields!(out["openai"]; "source" => "codex-session", "remainingPercent" => 75.0);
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
        let dec = bash(f, "sess-p1", cmd);
        assert_eq!(
            permission(&dec),
            "deny",
            "expected deny for `{cmd}`, got {dec}"
        );
    }
    let mcp_dec = claude_pre_tool(
        f,
        Some("sess-p1"),
        "mcp__srv__files.delete",
        json!({"path": "a"}),
    );
    assert_eq!(permission(&mcp_dec), "deny");
}

#[test]
fn p1_cli_regressions_shell_git_script_mcp_snapshot_and_corrupt_quota_config() {
    let f = Sandbox::new();
    f.watch_deletions();
    assert_pre_tool_deletion_regressions(&f);
    // P1-7 & P2 Stop hook: 1-line byte gutting + committed deletion + unreadable transcript fail-closed.
    f.identity();
    let one_line = f.repo().join("big.min.json");
    write_file(&one_line, format!("{{\"k\":\"{}\"}}", "z".repeat(8_000)));
    let comm_del = f.repo().join("committed_del.rs");
    write_file(&comm_del, "pub fn del() {}\n");
    f.git(&["add", "big.min.json", "committed_del.rs"]);
    f.git(&["commit", "-q", "-m", "baseline"]);
    let sid = "sess-p1-7";
    f.event(sid, "SessionStart", json!({"model": "claude-opus-4-6"}));
    write_file(&one_line, "{}");
    f.git(&["rm", "-q", "committed_del.rs"]);
    f.git(&["commit", "-q", "-m", "drop file"]);
    // Unreadable transcript_path must NOT crash Stop hook and must fail closed on unreported changes.
    let blocked = f.event(
        sid,
        "Stop",
        json!({"transcript_path": f.0.join("nonexistent-transcript.jsonl")}),
    );
    assert_eq!(blocked["decision"], "block");
    let reason = string(&blocked["reason"]);
    assert_text!(reason; "big.min.json", "committed_del.rs");
    assert_corrupt_config_stops_quota(&f);
}
fn assert_corrupt_config_stops_quota(f: &Sandbox) {
    // P1-6: corrupt global config.toml fails closed in quota command without invoking Orca CLI.
    f.config("[quota\nbroken = true\n");
    let marker = f.0.join("orca-corrupt-marker");
    let out = probe(f, "orca-corrupt-guard", &marker);
    assert!(
        !out.status.success(),
        "corrupt config.toml must fail closed, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        stderr(&out)
    );
    assert!(
        !marker.exists(),
        "orca CLI must not run when global config fails to load"
    );
}
