use super::{
    runner::{invoke, records},
    *,
};

const ID: &str = "11111111-1111-1111-1111-111111111111";
const REQUESTED: &str = "gpt-6.3-astra";
const DOWNGRADED: &str = "gpt-6-luna";
fn banner() -> String {
    format!("echo '--------\nmodel: {REQUESTED}\nsession id: {ID}\n--------\nuser\nrequest' >&2\necho codex-answer")
}
fn sandbox(engine: &str, script: &str, usage: Option<&str>) -> Sandbox {
    let f = Sandbox::new();
    let worker = shell_tool(f.0.join("plugin").join(engine), script);
    let neon = shell_tool(f.0.join("agy-neon"), "echo neon-answer");
    let excluded = shell_tool(f.0.join("claude"), "exit 42");
    f.worker_config(format!(
            r#"
exempt_paths = []
engines.{engine} = {{ command = {worker:?}, tier = "deep", provider_pool = "openai", model = "{REQUESTED}" }}
engines.claude = {{ command = {excluded:?}, tier = "deep", provider_pool = "anthropic" }}
engines.agy-neon = {{ command = {neon:?}, tier = "deep", provider_pool = "agy-gemini", model = "neon" }}
"#
        ),
    );
    if let Some(model) = usage {
        let dir = f.dir("codex/sessions/2026/12/21");
        files!(dir.join(format!("rollout-2026-12-21T12-00-00-{ID}.jsonl")) => format!(
            r#"{{"type":"session_meta","payload":{{"id":"{ID}"}}}}
{{"type":"turn_context","payload":{{"model":"{REQUESTED}"}}}}
{{"type":"token_usage_record","payload":{{"model":"{model}"}}}}
"#
        ));
    }
    f
}
fn assert_no_downgrade(f: &Sandbox) {
    let out = invoke(f, "readonly", &["--engine", "codex"]);
    stdout(&out, 0);
    let errors = stderr(&out);
    assert_text!(errors; !"[ORCH-MODEL-DOWNGRADE]", !"[ORCH-DOWNGRADE-REROUTE]");
    assert_eq!(f.json(0, "status --json")["modelDowngrades"], 0);
}

#[test]
fn exact_and_snapshot_models_are_observed_without_warnings() {
    for model in [REQUESTED, "gpt-6.3-astra-2026-12-21"] {
        let f = sandbox("codex", &banner(), Some(model));
        assert_no_downgrade(&f);
        assert_eq!(records(&f).last().unwrap()["actualModel"], model);
    }
}

#[test]
fn missing_session_or_rollout_is_not_a_downgrade() {
    assert_no_downgrade(&sandbox("codex", "echo answer", Some(DOWNGRADED)));
    assert_no_downgrade(&sandbox("codex", &banner(), None));
}

#[test]
fn openai_wrapper_reads_thread_started_from_stdout() {
    let script = format!(r#"echo '{{"type":"thread.started","thread_id":"{ID}"}}'"#);
    let f = sandbox("wrapper", &script, Some(DOWNGRADED));
    let out = invoke(&f, "readonly", &["--engine", "wrapper"]);
    assert!(stdout(&out, 0).contains("thread.started"));
    assert!(stderr(&out).contains("[ORCH-MODEL-DOWNGRADE]"));
    assert_eq!(records(&f).last().unwrap()["actualModel"], DOWNGRADED);
}
fn assert_incident(f: &Sandbox, rerouted: bool) {
    let events = records(f);
    let done = events.last().unwrap();
    assert_eq!(done["event"], "worker_run");
    let incident = if rerouted {
        fields!(done; "engine" => "agy-neon", "requestedModel" => "neon");
        assert!(done.get("modelDowngraded").is_none() && done.get("actualModel").is_none());
        let event = &events[1];
        fields!(event; "event" => "worker_model_downgrade", "runId" => done["runId"]);
        event
    } else {
        done
    };
    fields!(incident; "engine" => "codex", "requestedModel" => REQUESTED,
        "actualModel" => DOWNGRADED, "modelDowngraded" => true);
    let status = f.json(0, "status --json");
    fields!(status; "modelDowngrades" => 1, "completedWorkers" => 1);
    let report = f.json(0, "report --format json");
    assert_eq!(report["totals"]["modelDowngrades"], 1);
    let reported = &report["downgradeIncidents"][0];
    fields!(reported; "engine" => "codex", "rerouted" => rerouted);
}

#[test]
fn silent_downgrade_warns_and_only_reroutes_unchanged_tier_runs() {
    for (mode, explicit, edit) in [
        ("readonly", true, false),
        ("readonly", false, false),
        ("write", false, false),
        ("write", false, true),
    ] {
        let mut script = banner();
        if edit {
            script.push_str("\necho preserved > edit.txt");
        }
        let f = sandbox("codex", &script, Some(DOWNGRADED));
        let args: &[&str] = if explicit {
            &["--engine", "codex"]
        } else {
            for (pool, remaining) in [("openai", "95"), ("anthropic", "80"), ("agy-gemini", "60")] {
                f.set_quota(pool, remaining);
            }
            &["--tier", "deep", "--exclude-pool", "anthropic"]
        };
        let out = invoke(&f, mode, args);
        let text = stdout(&out, 0);
        let errors = stderr(&out);
        assert_eq!(
            errors.matches("[ORCH-MODEL-DOWNGRADE]").count(),
            1,
            "{errors}"
        );
        let rerouted = !explicit && !edit;
        assert_eq!(
            errors.contains("[ORCH-DOWNGRADE-REROUTE]"),
            rerouted,
            "{errors}"
        );
        if rerouted {
            contains(&errors, "[ORCH-DOWNGRADE-REROUTE] codex -> agy-neon");
        }
        assert_eq!(text.contains("neon-answer"), rerouted);
        assert_eq!(text.contains("codex-answer"), !rerouted);
        if edit {
            assert_eq!(read(f.repo().join("edit.txt")), "preserved\n");
        }
        assert_incident(&f, rerouted);
    }
}
