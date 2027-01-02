use super::*;

#[test]
fn hidden_engine_boost_still_reserves_provider_slots() -> io::Result<()> {
    let tmp = TempDir::new();
    let rows = vec![
        EngineRow::test_fixture("claude", "anthropic", true, "", "", false, "claude"),
        EngineRow::test_fixture(
            "claude-opus",
            "anthropic",
            true,
            "claude-opus-5-6",
            "deep",
            true,
            "claude",
        ),
    ];
    let borrowed: Vec<_> = rows.iter().map(EngineRow::engine_pool).collect();
    assert!(borrowed.contains(&("claude", "anthropic")));
    let now_ts = now();
    crate::boost::set_boost(
        &tmp.0,
        Some(crate::boost::BoostScope::Engine),
        "claude",
        Some(25.0),
        Some(4),
        None,
        Some(3600),
        None,
        now_ts,
    )?;
    let boosts = crate::boost::BoostStore::load(&tmp.0, now_ts)?;
    let pool = PoolStatus {
        pool: "anthropic".into(),
        ..Default::default()
    };
    let mut pools = std::collections::BTreeMap::from([(pool.pool.clone(), pool)]);
    crate::allocate::overlay_live_occupancy_with_orca(
        &tmp.0,
        &mut pools,
        &Default::default(),
        &OrcaSnapshot::default(),
        &boosts,
        &borrowed,
    )?;
    let filtered = runner::filter_ui_engines(rows);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].engine_pool().0, "claude-opus");
    assert_eq!(pools["anthropic"].max_slots, Some(4));
    assert_eq!(pools["anthropic"].available_slots, Some(4));

    Ok(())
}

#[test]
fn snapshot_prunes_completed_ids_outside_the_visible_window_and_escapes_data() {
    let dir = TempDir::new();
    for id in ["finished", "live"] {
        write_active_run(
            &dir.0,
            &ActiveRunRecord {
                run_id: id.into(),
                pid: std::process::id(),
                branch: "</script>&\u{2028}\u{2029}".into(),
                ..Default::default()
            },
        )
        .unwrap();
    }
    append_event(
        &dir.0,
        &LedgerEvent {
            event: "worker_run".into(),
            worker: WorkerRunSummary {
                run_id: "finished".into(),
                change_verdict: "CHANGES_DETECTED".into(),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();
    let snapshot = collect_snapshot(&dir.0, &dir.0, 0, Default::default()).unwrap();
    assert_eq!(snapshot.summary["changedWorkers"], 1);
    assert!(snapshot.recent.is_empty());
    let json = serde_json::to_value(&snapshot).unwrap();
    assert!(json.get("controls").is_none());
    assert_eq!(snapshot.active_runs.len(), 1);
    assert_eq!(snapshot.active_runs[0].run_id, "live");
    let html = render_snapshot_html(&snapshot).unwrap();
    let required = "quotaWindow chain-home-quota-window togglePersistent toggleUltracode \
                    opsControls tier-row boostControls event.persisted listenOpts";
    for key in required.split_whitespace() {
        assert!(html.contains(key), "{key}");
    }
    assert!(!html.contains(" onclick=") && !html.contains(MARKER));
    assert!(html.contains(r"\u003c/script\u003e\u0026\u2028\u2029"));
    assert!(!html.contains("innerHTML"));
    assert_eq!(html.matches("</script>").count(), 2);
}

#[test]
fn orca_limits_fields_and_prioritizes_open_work() {
    let mut snapshot = orca::parse_worktrees(&json!({"worktrees":[
        {"workspaceKind":"git","lastActivityAt":120,"linkedPR":{"url":"file:///test"}},
        {"workspaceKind":"git","isArchived":true},
        {"botHome":true,"agents":[{"state":"working"}]},
        {"repo":"alpha","branch":"refs/heads/check","lastActivityAt":100,"agents":[{
            "state":"working","taskTitle":" ","displayName":"editor",
            "stateStartedAt":1700000123000i64,"startedAt":1690000000000i64,
            "lastAssistantMessage":format!("a\n  b {}", "점".repeat(250))
        },{
            "state":"idle","displayName":"fallback","startedAt":1700000050000i64
        }]},
        {"workspaceKind":"git","lastActivityAt":1600000000000i64}
    ]}));
    snapshot.add_items(
        [
            json!({"botName":"one","items":[
                {"number":1,"status":"planned","updatedAt":1},
                {"number":4,"status":"waiting"},
                {"number":7,"status":"in_progress"},
                {"number":9,"status":"in_progress"}
            ]}),
            json!({"botName":"two","items":[
                {"number":1,"status":"needs_you","updatedAt":2,"question":{"ask":"why?"}}
            ]}),
        ]
        .into_iter(),
    );
    let data = serde_json::to_value(snapshot).unwrap();
    let trees = &data["worktrees"];
    assert_eq!(trees.as_array().unwrap().len(), 3);
    assert_eq!(trees[0]["project"], "alpha");
    assert_eq!(trees[0]["branch"], "check");
    assert_eq!(trees[1]["lastActivityAt"], 1600000000);
    assert!(trees[2]["linkedPR"]["url"].is_null());
    let agent = &trees[0]["agents"][0];
    assert_eq!(agent["title"], "editor");
    assert_eq!(agent["startedAt"], 1700000123);
    assert_eq!(trees[0]["agents"][1]["startedAt"], 1700000050);
    let summary = agent["summary"].as_str().unwrap();
    assert!(summary.starts_with("a b "));
    assert_eq!(summary.chars().count(), 240);
    let items = data["items"].as_array().unwrap();
    assert_eq!(items.len(), 4);
    assert_eq!(items[0]["question"], "why?");
    assert_eq!(items[0]["botName"], "two");
    for (row, number) in items.iter().zip([1, 9, 7, 4]) {
        assert_eq!(row["number"], number);
    }
}

#[test]
fn checklist_summary_skips_invalid_state_and_omits_evidence() {
    let tmp = TempDir::new();
    let root = tmp.0.canonicalize().unwrap();
    let state_dir = TempDir::new();
    let key_dir = TempDir::new();
    let key_path = key_dir.0.join("receipt.key");
    let trusted_path = crate::checklist::default_state_path_in(&state_dir.0, &root);

    // Forged in-repo file must never be trusted by snapshot.
    let legacy_in_repo = root.join("docs/verification/launch-checklist-state.json");
    fs::create_dir_all(legacy_in_repo.parent().unwrap()).unwrap();
    fs::write(
        &legacy_in_repo,
        json!({"items":{"1":{"verified_sha":"abc","evidence":"forged"}}}).to_string(),
    )
    .unwrap();
    let snapshot =
        serde_json::to_value(collect_snapshot(&root, &root, 0, Default::default()).unwrap())
            .unwrap();
    assert!(snapshot.get("checklist").is_none());

    // Invalid or unsigned files at trusted path must be rejected.
    fs::create_dir_all(trusted_path.parent().unwrap()).unwrap();
    for invalid in [
        "not json".to_owned(),
        r#"{"items":{"1":false}}"#.to_owned(),
        json!({"items":{"1":{"verified_sha":"abc","evidence":"unsigned"}}}).to_string(),
    ] {
        fs::write(&trusted_path, invalid).unwrap();
        assert!(
            crate::checklist::read_state_summary_with(&root, &state_dir.0, &key_path).is_none()
        );
    }

    // Properly signed state returns counts and omits evidence.
    let item = json!({"verified_sha":"abc","evidence":"local note"});
    let items = std::collections::BTreeMap::from([("1".into(), item)]);
    let write = crate::checklist::write_signed_state_for_test;
    write(&root, &state_dir.0, &key_path, items, Default::default()).unwrap();
    let summary = crate::checklist::read_state_summary_with(&root, &state_dir.0, &key_path)
        .expect("signed checklist summary");
    let value = serde_json::to_value(summary).unwrap();
    assert_eq!(value, json!({"recorded":1,"attestations":0}));
    assert!(!value.to_string().contains("local note"));
}
