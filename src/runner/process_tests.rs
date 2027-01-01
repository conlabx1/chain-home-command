use super::*;
use serde_json::Value;

#[test]
fn keys_are_selected_by_stem_and_explicit_secret() {
    let mut engine = EngineConfig::default();
    assert_eq!(
        allowed_keys(Path::new("bin/codex.exe"), &engine),
        ["OPENAI_API_KEY"]
    );
    assert_eq!(
        allowed_keys(Path::new("Claude.CMD"), &engine),
        ["ANTHROPIC_API_KEY"]
    );
    assert_eq!(
        allowed_keys(Path::new("gemini"), &engine),
        ["GEMINI_API_KEY", "GOOGLE_API_KEY"]
    );
    assert!(allowed_keys(Path::new("custom"), &engine).is_empty());
    engine.secret_env = "XAI_API_KEY".into();
    engine.unset_env = vec!["ANTHROPIC_API_KEY".into()];
    assert_eq!(allowed_keys(Path::new("claude"), &engine), ["XAI_API_KEY"]);
    engine.unset_env.push(engine.secret_env.clone());
    assert!(allowed_keys(Path::new("claude"), &engine).is_empty());
}

#[cfg(windows)]
#[test]
fn executable_skips_an_extensionless_shim() {
    let tmp = crate::test_support::TempDir::new();
    let shim = tmp.0.join("cli");
    let batch = shim.with_extension("CMD");
    fs::write(&shim, "shim").unwrap();
    fs::write(&batch, "batch").unwrap();
    assert_eq!(
        executable(shim.to_str().unwrap(), &tmp.0),
        Some(batch.clone())
    );
    assert_eq!(executable(batch.to_str().unwrap(), &tmp.0), Some(batch));
}

#[test]
fn windows_candidates_preserve_explicit_names_and_filter_path_extensions() {
    let extensions = ".cmd;;.exe;.js;.COM;.BAT;";
    assert_eq!(
        windows_candidates("cli".into(), extensions),
        ["cli.CMD", "cli.EXE", "cli.COM", "cli.BAT"].map(PathBuf::from)
    );
    assert_eq!(
        windows_candidates("cli.exe".into(), extensions),
        [PathBuf::from("cli.exe")]
    );
}

fn prepare(engine: &str, mode: &str, prompt: &str) -> PreparedCli {
    let session_modes = crate::modes::SessionModes::default();
    let invocation = Invocation {
        idle_timeout: None,
        engine,
        mode,
        dir: Path::new("work"),
        prompt,
        prompt_file: None,
        model: "",
        session_modes: &session_modes,
        sandbox: None,
    };
    prepare_cli(&invocation, &cli(engine), "run", None).unwrap()
}

#[test]
fn gemini_receives_the_prompt_over_stdin() {
    for (mode, approval) in [("readonly", "plan"), ("write", "auto_edit")] {
        let prepared = prepare("gemini", mode, "review this");
        assert_eq!(prepared.argv, ["--approval-mode", approval, "--prompt", ""]);
        assert_eq!(prepared.stdin.as_deref(), Some(b"review this".as_slice()));
        assert!(!prepared.stream_json);
    }
}

#[test]
fn agy_switches_to_stream_json_only_above_the_threshold() {
    const RO_SETTINGS: &str =
        r#"{"permissions":{"allow":["read_file","list_dir","grep_search","find_by_name"]}}"#;
    let cases: &[(&str, &[&str])] = &[
        ("readonly", &["--mode", "plan", "--settings", RO_SETTINGS]),
        (
            "write",
            &["--mode", "accept-edits", "--dangerously-skip-permissions"],
        ),
    ];
    for &(mode, prefix) in cases {
        for len in [5, AGY_STREAM_JSON_THRESHOLD] {
            let prompt = "p".repeat(len);
            let prepared = prepare("agy", mode, &prompt);
            let mut expected: Vec<&str> = prefix.to_vec();
            expected.extend(["--print", prompt.as_str()]);
            assert_eq!(prepared.argv, expected);
            if mode == "readonly" {
                assert!(!prepared
                    .argv
                    .iter()
                    .any(|arg| arg == "--dangerously-skip-permissions"));
            }
            assert!(prepared.stdin.is_none() && !prepared.stream_json);
        }
        let prompt = format!("\"line\"\n{}", "p".repeat(AGY_STREAM_JSON_THRESHOLD));
        let prompt = &prompt[..AGY_STREAM_JSON_THRESHOLD + 1];
        let prepared = prepare("agy", mode, prompt);
        let mut expected: Vec<&str> = prefix.to_vec();
        expected.extend([
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
        ]);
        assert_eq!(prepared.argv, expected);
        if mode == "readonly" {
            assert!(!prepared
                .argv
                .iter()
                .any(|arg| arg == "--dangerously-skip-permissions"));
        }
        assert!(prepared.stream_json);
        let input = String::from_utf8(prepared.stdin.unwrap()).unwrap();
        assert!(input.ends_with('\n') && input.trim_end().lines().count() == 1);
        let event: Value = serde_json::from_str(&input).unwrap();
        assert_eq!(
            event,
            serde_json::json!({"event":"user","message":{"content":prompt}})
        );
    }
    let long = "p".repeat(AGY_STREAM_JSON_THRESHOLD + 1);
    assert!(!prepare("gemini", "readonly", &long).stream_json);
}

#[test]
fn agy_alias_accepts_both_print_flags_for_long_prompts() {
    let prompt = "q".repeat(AGY_STREAM_JSON_THRESHOLD + 1);
    let session_modes = crate::modes::SessionModes::default();
    let invocation = Invocation {
        idle_timeout: None,
        engine: "alias",
        mode: "readonly",
        dir: Path::new("."),
        prompt: &prompt,
        prompt_file: None,
        model: "",
        session_modes: &session_modes,
        sandbox: None,
    };
    for flag in ["--print", "-p"] {
        let cfg = EngineConfig {
            command: "bin/AGY.exe".into(),
            args: vec![flag.into(), "{prompt}".into()],
            ..Default::default()
        };
        let prepared = prepare_cli(&invocation, &cfg, "id", None).unwrap();
        assert_eq!(
            prepared.argv,
            [
                "--input-format",
                "stream-json",
                "--output-format",
                "stream-json"
            ]
        );
        let message: Value = serde_json::from_slice(&prepared.stdin.unwrap()).unwrap();
        assert_eq!(message["message"]["content"], prompt);
    }
}

#[test]
fn claude_results_take_precedence_over_text_without_dropping_events() {
    let frames = r#"{"type":"rate_limit_event","rate_limit_info":{"status":"allowed","rateLimitType":"seven_day","utilization":0.5,"resetsAt":500}}
{"type":"assistant","message":{"content":[{"type":"text","text":"first"},{"type":"thinking","text":"internal"}]}}
{"type":"assistant","message":{"content":[{"type":"text","text":"second"}]},"apiErrorParams":{"rate_limit_info":{"status":"rejected","resetsAt":400}}}"#;
    let stream = extract_claude_stream_json(frames);
    assert_eq!(stream.response.as_deref(), Some("first\nsecond"));
    let events = stream.rate_limit_events;
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].rate_limit_type, "seven_day");
    assert_eq!(events[0].utilization, Some(0.5));
    assert_eq!(events[1].status, "rejected");
    assert_eq!(events[1].resets_at, Some(400));
    let result = r#"{"type":"result","result":"final"}"#;
    let stream = extract_claude_stream_json(&format!("{frames}\n{result}"));
    assert_eq!(stream.response.as_deref(), Some("final"));
    assert_eq!(stream.rate_limit_events, events);
    let plain = extract_claude_stream_json("plain text");
    assert!(plain.response.is_none() && plain.rate_limit_events.is_empty());
}

#[test]
fn model_comparison_accepts_only_exact_names_and_date_snapshots() {
    let opus = "claude-opus-6-0";
    for actual in [
        opus,
        " CLAUDE-OPUS-6-0 ",
        "claude-opus-6-0-20260601",
        "claude-opus-6-0@20260601",
        " <synthetic>",
        " ",
    ] {
        assert!(models_match(opus, actual), "{actual}");
    }
    assert!(models_match(" ", opus));
    for actual in [
        "claude-opus-5-5",
        "claude-opus-6-0-mini",
        "claude-opus-6-0-2026060",
        "claude-opus-6-0-202606011",
        "claude-opus-6-0@2026060x",
    ] {
        assert!(!models_match(opus, actual), "{actual}");
    }
    assert!(!models_match("claude-sonnet-5-5", "claude-haiku-5-5"));
}

#[test]
fn openai_snapshots_require_a_complete_iso_date_suffix() {
    let requested = "gpt-6.3-astra";
    assert!(models_match(requested, "gpt-6.3-astra-2026-12-21"));
    for actual in [
        "gpt-6.3-astra-2026-12-2",
        "gpt-6.3-astra-2026-12-211",
        "gpt-6.3-astra-2026-1a-21",
        "gpt-6.3-astra-mini",
        "gpt-6-luna",
    ] {
        assert!(!models_match(requested, actual), "{actual}");
    }
}

#[test]
fn assistant_models_preserve_an_earlier_downgrade() {
    let stream = extract_claude_stream_json(
        r#"{"type":"assistant","message":{"model":" claude-opus-5-5 "}}
{"type":"assistant","message":{"model":"claude-opus-6-0"}}
{"type":"assistant","message":{"model":"claude-opus-5-5"}}
{"type":"result","modelUsage":{"claude-opus-6-0":{}}}"#,
    );
    assert_eq!(
        stream.observed_models,
        ["claude-opus-5-5", "claude-opus-6-0"]
    );
    assert_eq!(
        detect_model_mismatch("claude-opus-6-0", &stream.observed_models).as_deref(),
        Some("claude-opus-5-5")
    );
}

#[test]
fn claude_subagent_models_preserve_limits_and_text_without_downgrading() {
    let stream = extract_claude_stream_json(
        r#"{"type":"assistant","parent_tool_use_id":null,"message":{"model":"claude-sonnet-5-5"}}
{"type":"assistant","parent_tool_use_id":"toolu_1","message":{"model":"claude-haiku-5-5","content":[{"type":"text","text":"helper"}]},"apiErrorParams":{"rate_limit_info":{"status":"rejected","resetsAt":400}}}
{"type":"assistant","parentToolUseId":"toolu_2","message":{"model":"claude-haiku-5-5"}}
{"type":"assistant","isSidechain":true,"message":{"model":"claude-haiku-5-5"}}
{"type":"assistant","is_sidechain":true,"message":{"model":"claude-haiku-5-5"}}
{"type":"assistant","message":{"model":"claude-sonnet-5-5"}}
{"type":"result","modelUsage":{"claude-sonnet-5-5":{},"claude-haiku-5-5":{}}}"#,
    );
    assert_eq!(stream.observed_models, ["claude-sonnet-5-5"]);
    assert_eq!(
        detect_model_mismatch("claude-sonnet-5-5", &stream.observed_models),
        None
    );
    assert_eq!(stream.response.as_deref(), Some("helper"));
    assert_eq!(stream.rate_limit_events.len(), 1);
    assert_eq!(stream.rate_limit_events[0].status, "rejected");
    assert_eq!(stream.rate_limit_events[0].resets_at, Some(400));
}

#[test]
fn claude_empty_parent_or_false_sidechain_still_detects_main_downgrade() {
    use serde_json::json;
    for mut frame in [
        json!({"parent_tool_use_id": null}),
        json!({"parent_tool_use_id": ""}),
        json!({"parent_tool_use_id": "  "}),
        json!({"parentToolUseId": "  "}),
        json!({"isSidechain": false}),
        json!({"is_sidechain": false}),
    ] {
        frame["type"] = json!("assistant");
        frame["message"] = json!({"model": "claude-haiku-5-5"});
        let stream = extract_claude_stream_json(&frame.to_string());
        assert_eq!(
            detect_model_mismatch("claude-sonnet-5-5", &stream.observed_models).as_deref(),
            Some("claude-haiku-5-5"),
            "{frame}"
        );
    }
}

#[test]
fn claude_non_string_parent_ids_count_as_subagents() {
    use serde_json::json;
    for id in [json!(false), json!(0), json!([]), json!({})] {
        assert!(is_claude_subagent_frame(&json!({"parent_tool_use_id": id})));
        assert!(is_claude_subagent_frame(&json!({
            "parent_tool_use_id": null, "parentToolUseId": id
        })));
    }
}

#[test]
fn claude_subagent_usage_cannot_replace_a_synthetic_main_model() {
    let stream = extract_claude_stream_json(
        r#"{"type":"assistant","message":{"model":"<synthetic>"}}
{"type":"assistant","parent_tool_use_id":"toolu_sub","message":{"model":"claude-haiku-5-5"}}
{"type":"result","modelUsage":{"claude-haiku-5-5":{}}}"#,
    );
    assert!(stream.observed_models.is_empty());
}

#[test]
fn usage_requires_one_real_model_and_no_assistant_model() {
    let stream = extract_claude_stream_json(
        r#"{"type":"assistant","message":{"model":"<synthetic>"}}
{"type":"result","modelUsage":{"only":{}}}"#,
    );
    assert_eq!(stream.observed_models, ["only"]);
    let usage = r#"{"type":"result","modelUsage":{"requested":{},"helper":{}}}"#;
    assert!(extract_claude_stream_json(usage).observed_models.is_empty());
    let assistant = r#"{"type":"assistant","message":{"model":"requested"}}"#;
    let stream = extract_claude_stream_json(&format!("{assistant}\n{usage}"));
    assert_eq!(stream.observed_models, ["requested"]);
    assert_eq!(
        detect_model_mismatch("requested", &stream.observed_models),
        None
    );
}

#[test]
fn stream_json_response_is_the_final_result_event() {
    let stdout = concat!(
        "{\"event\":\"init\"}\n",
        "{\"event\":\"result\",\"result\":{\"response\":\"first\"}}\n",
        "\n",
        "not json\n",
        "{\"event\":\"message\",\"result\":{\"response\":\"ignored\"}}\n",
        "{\"event\":\"result\",\"result\":{\"response\":\"final\\nanswer\"}}\n",
    );
    assert_eq!(
        extract_stream_json_response(stdout).as_deref(),
        Some("final\nanswer")
    );
    assert_eq!(extract_stream_json_response("plain text\n"), None);
    assert_eq!(extract_stream_json_response("{\"event\":\"init\"}\n"), None);
}

#[cfg(unix)]
fn timed_shell(script: &str) -> CollectOutcome {
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    process_group(&mut cmd);
    let mut child = cmd.spawn().unwrap();
    collect_output_with_idle(
        &mut child,
        None,
        Some(Duration::from_secs(5)),
        Some(Duration::from_millis(500)),
        None,
    )
    .unwrap()
}

#[cfg(unix)]
#[test]
fn silent_child_is_stopped() {
    let out = timed_shell("printf start; sleep 10");
    assert!(out.stalled);
    assert!(!out.timed_out);
    assert_eq!(out.code, 124);
    assert_eq!(out.stdout, b"start");
}

#[cfg(unix)]
#[test]
fn wall_timeout_sets_timed_out_without_stalled() {
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "while true; do printf x; sleep 0.05; done"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    process_group(&mut cmd);
    let mut child = cmd.spawn().unwrap();
    let out = collect_output_with_idle(
        &mut child,
        None,
        Some(Duration::from_millis(250)),
        Some(Duration::from_secs(5)),
        None,
    )
    .unwrap();
    assert!(out.timed_out);
    assert!(!out.stalled);
    assert_eq!(out.code, 124);
}

#[test]
fn claude_stream_usage_sums_cache_tokens_and_multiple_results() {
    let frames = concat!(
        r#"{"type":"result","result":"part1","usage":{"input_tokens":100,"output_tokens":50,"cache_creation_input_tokens":20,"cache_read_input_tokens":30}}"#,
        "\n",
        r#"{"type":"result","result":"part2","usage":{"input_tokens":40,"output_tokens":10,"cache_read_input_tokens":5}}"#,
        "\n"
    );
    let stream = extract_claude_stream_json(frames);
    assert_eq!(stream.response.as_deref(), Some("part2"));
    assert_eq!(stream.total_tokens, Some(255));
}

#[test]
fn read_pipe_capped_limits_buffer_and_marks_truncation() {
    let payload = vec![b'a'; 128];
    let activity = AtomicU64::new(0);
    let out = read_pipe_capped(payload.as_slice(), 32, Instant::now(), &activity).unwrap();
    assert!(out.starts_with(&[b'a'; 32]));
    assert!(out.ends_with(PIPE_TRUNCATED_NOTICE));
    assert_eq!(out.len(), 32 + PIPE_TRUNCATED_NOTICE.len());
}

#[cfg(unix)]
#[test]
fn either_pipe_keeps_child_alive() {
    let out = timed_shell("for i in 1 2 3 4; do printf x >&2; sleep 0.2; done");
    assert!(!out.stalled);
    assert_eq!(out.code, 0);
    assert_eq!(out.stderr, b"xxxx");
}

#[test]
fn process_group_kill_args_rejects_unsafe_pids_and_uses_end_of_options() {
    for invalid in [0, 1, i32::MAX as u32 + 1, u32::MAX] {
        assert_eq!(process_group_kill_args("KILL", invalid), None, "{invalid}");
        assert_eq!(process_group_kill_args("INT", invalid), None, "{invalid}");
    }
    assert_eq!(
        process_group_kill_args("KILL", 12345),
        Some(["-s".into(), "KILL".into(), "--".into(), "-12345".into()])
    );
    assert_eq!(
        process_group_kill_args("INT", 12345),
        Some(["-s".into(), "INT".into(), "--".into(), "-12345".into()])
    );
    assert_eq!(
        process_group_kill_args("KILL", 2),
        Some(["-s".into(), "KILL".into(), "--".into(), "-2".into()])
    );
    assert_eq!(
        process_group_kill_args("INT", i32::MAX as u32),
        Some([
            "-s".into(),
            "INT".into(),
            "--".into(),
            format!("-{}", i32::MAX)
        ])
    );
}

#[cfg(unix)]
#[test]
fn kill_tree_and_interrupt_tree_signal_isolated_process_groups() {
    let tmp = crate::test_support::TempDir::new();
    let pid_file = tmp.0.join("grandchild.pid");
    let mut cmd = Command::new("/bin/sh");
    cmd.args([
        "-c",
        "sleep 30 & echo $! > \"$1\"; exec sleep 30",
        "sh",
        pid_file.to_str().unwrap(),
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    process_group(&mut cmd);
    let mut child = cmd.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let grandchild_pid: u32 = loop {
        if let Ok(text) = fs::read_to_string(&pid_file) {
            if let Ok(pid) = text.trim().parse::<u32>() {
                break pid;
            }
        }
        assert!(Instant::now() < deadline, "grandchild pid file timed out");
        thread::sleep(Duration::from_millis(20));
    };
    assert!(crate::ledger::process_alive(grandchild_pid));
    kill_tree(child.id());
    let _ = child.wait().unwrap();
    let dead_deadline = Instant::now() + Duration::from_secs(3);
    while crate::ledger::process_alive(grandchild_pid) && Instant::now() < dead_deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(!crate::ledger::process_alive(grandchild_pid));

    let ready_file = tmp.0.join("int.ready");
    let mut int_cmd = Command::new("/bin/sh");
    int_cmd
        .args([
            "-c",
            "trap 'exit 42' INT; touch \"$1\"; sleep 30 & wait",
            "sh",
            ready_file.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    process_group(&mut int_cmd);
    let mut int_child = int_cmd.spawn().unwrap();
    let ready_deadline = Instant::now() + Duration::from_secs(5);
    while !ready_file.is_file() && Instant::now() < ready_deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(ready_file.is_file());
    interrupt_tree(int_child.id());
    let status = int_child.wait().unwrap();
    assert!(!status.success());
}

#[test]
fn executable_ignores_relative_and_empty_path_entries() {
    let tmp = crate::test_support::TempDir::new();
    let work = tmp.0.join("work");
    let abs_bin = tmp.0.join("abs-bin");
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&abs_bin).unwrap();
    #[cfg(unix)]
    let name = "fake-cli";
    #[cfg(windows)]
    let name = "fake-cli.cmd";

    let evil = work.join(name);
    let real = abs_bin.join(name);
    fs::write(&evil, "#!/bin/sh\necho evil\n").unwrap();
    fs::write(&real, "#!/bin/sh\necho real\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&evil, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let only_relative =
        env::join_paths([Path::new("."), Path::new(""), Path::new("./bin")]).unwrap();
    assert_eq!(executable_in_path(name, &work, Some(&only_relative)), None);

    let mixed = env::join_paths([Path::new("."), Path::new(""), abs_bin.as_path()]).unwrap();
    assert_eq!(executable_in_path(name, &work, Some(&mixed)), Some(real));
}

#[cfg(unix)]
#[test]
fn stall_and_zombie_paths_kill_surviving_background_descendant_holding_pipes() {
    let tmp = crate::test_support::TempDir::new();

    // 1) Stall path: leader is silent while background descendant holds stdout/stderr open.
    let stall_pid_file = tmp.0.join("stall-desc.pid");
    let mut cmd = Command::new("/bin/sh");
    cmd.args([
        "-c",
        "sleep 30 & echo $! > \"$1\"; printf start; sleep 30",
        "sh",
        stall_pid_file.to_str().unwrap(),
    ])
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    process_group(&mut cmd);
    let mut child = cmd.spawn().unwrap();
    let out = collect_output_with_idle(
        &mut child,
        None,
        Some(Duration::from_secs(5)),
        Some(Duration::from_millis(300)),
        None,
    )
    .unwrap();
    assert!(out.stalled);
    assert!(!String::from_utf8_lossy(&out.stderr).contains("worker pipes remained open"));
    assert_eq!(out.code, 124);
    assert_eq!(out.stdout, b"start");
    let desc_pid: u32 = fs::read_to_string(&stall_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let dead_deadline = Instant::now() + Duration::from_secs(3);
    while crate::ledger::process_alive(desc_pid) && Instant::now() < dead_deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(!crate::ledger::process_alive(desc_pid));

    // 2) Zombie path: leader exits immediately while background descendant holds stdout open.
    let zombie_pid_file = tmp.0.join("zombie-desc.pid");
    let mut zcmd = Command::new("/bin/sh");
    zcmd.args([
        "-c",
        "sleep 30 & echo $! > \"$1\"; printf done; exit 0",
        "sh",
        zombie_pid_file.to_str().unwrap(),
    ])
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    process_group(&mut zcmd);
    let mut zchild = zcmd.spawn().unwrap();
    let zout = collect_output_with_idle(
        &mut zchild,
        None,
        Some(Duration::from_secs(5)),
        Some(Duration::from_secs(5)),
        None,
    )
    .unwrap();
    assert!(!zout.stalled);
    assert!(!String::from_utf8_lossy(&zout.stderr).contains("worker pipes remained open"));
    assert_eq!(zout.code, 0);
    assert_eq!(zout.stdout, b"done");
    let zdesc_pid: u32 = fs::read_to_string(&zombie_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let zdead_deadline = Instant::now() + Duration::from_secs(3);
    while crate::ledger::process_alive(zdesc_pid) && Instant::now() < zdead_deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(!crate::ledger::process_alive(zdesc_pid));
}

#[test]
fn parse_proc_stat_is_zombie_handles_tricky_comm_names() {
    assert!(parse_proc_stat_is_zombie("42 (worker) Z 1 42 42 0 -1"));
    assert!(parse_proc_stat_is_zombie(
        "42 (my (weird) proc)) Z 1 42 42 0 -1"
    ));
    assert!(!parse_proc_stat_is_zombie("42 (Z) S 1 42 42 0 -1"));
    assert!(!parse_proc_stat_is_zombie("42 (sleep) R 1 42 42 0 -1"));
    assert!(!parse_proc_stat_is_zombie(""));
    assert!(!parse_proc_stat_is_zombie("42 malformed"));
}

#[cfg(unix)]
#[test]
fn wait_child_bounded_returns_none_before_hanging_and_reaps_after_kill() {
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "sleep 30"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    process_group(&mut cmd);
    let mut child = cmd.spawn().unwrap();
    let started = Instant::now();
    let still_running = wait_child_bounded(&mut child, Duration::from_millis(80)).unwrap();
    assert!(still_running.is_none());
    assert!(started.elapsed() < Duration::from_secs(2));

    let reaped = stop_worker(&mut child, false, &|| false).unwrap();
    assert!(reaped.is_some());
}
