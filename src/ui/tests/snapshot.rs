use super::*;

#[test]
fn dashboard_includes_quota_window_switch_controls() {
    let html = render_snapshot_html(&DashboardSnapshot::default()).unwrap();
    for control in [
        r#"id="quotaWindow""#,
        r#"data-window="auto""#,
        r#"data-window="5h""#,
        r#"data-window="weekly""#,
        "chain-home-quota-window",
        "<h2>남은 사용량</h2>",
        "<small>Remaining Usage</small>",
        "남은 사용량입니다.",
    ] {
        assert!(html.contains(control), "missing {control}");
    }
    assert!(!html.contains("4대 풀 잔여 한도"));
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
    let snapshot = collect_snapshot(&dir.0, &dir.0, 0, snapshot_options(&dir.0)).unwrap();
    assert_eq!(snapshot.summary.changed_workers, 1);
    assert!(snapshot.recent.is_empty());
    assert_eq!(snapshot.active_runs.len(), 1);
    assert_eq!(snapshot.active_runs[0].run_id, "live");
    let html = render_snapshot_html(&snapshot).unwrap();
    assert!(!html.contains(MARKER));
    assert!(html.contains(r"\u003c/script\u003e\u0026\u2028\u2029"));
    assert!(!html.contains("innerHTML"));
    assert_eq!(html.matches("</script>").count(), 2);
}

fn boards(dir: &Path, cfg: &ChainHomeConfig) -> Value {
    serde_json::to_value(milestones::discover(dir, cfg).unwrap()).unwrap()
}

#[test]
fn milestones_order_deduplicate_normalize_and_reject_bad_files() {
    let dir = TempDir::new();
    dir.git(&["init", "-q"]);
    let sub = dir.0.join("sub");
    let extra = dir.0.join("extra");
    fs::create_dir(&sub).unwrap();
    fs::create_dir(&extra).unwrap();
    let mut cfg = ChainHomeConfig::default();
    cfg.registered_projects.insert(
        "extra".into(),
        RegisteredProject {
            paths: vec![sub.display().to_string(), extra.display().to_string()],
            ..Default::default()
        },
    );
    fs::write(
        dir.0.join(milestones::FILE),
        json!({"project":"First","updatedAt":"today","milestones":[
            {"progress":180},
            {"steps":[{"done":true},{},{}]},
            {},
            {"progress":10,"status":"waiting"}
        ]})
        .to_string(),
    )
    .unwrap();
    fs::write(sub.join(milestones::FILE), r#"{"updated_at":"now"}"#).unwrap();
    let file = extra.join(milestones::FILE);
    fs::write(&file, "{}").unwrap();
    let result = boards(&sub, &cfg);
    assert_eq!(result.as_array().unwrap().len(), 3);
    assert_eq!(result[0]["project"], "First");
    assert_eq!(result[0]["updatedAt"], "today");
    assert_eq!(result[1]["project"], "sub");
    assert_eq!(result[1]["updatedAt"], "now");
    assert_eq!(result[2]["project"], "extra");
    let entries = &result[0]["milestones"];
    let expected = [
        (100, "done"),
        (33, "in_progress"),
        (0, "planned"),
        (10, "waiting"),
    ];
    for (i, (progress, status)) in expected.into_iter().enumerate() {
        assert_eq!(entries[i]["progress"], progress);
        assert_eq!(entries[i]["status"], status);
    }
    let oversized = format!("{{}}{}", " ".repeat(256 * 1024));
    for invalid in ["bad json", &oversized] {
        fs::write(&file, invalid).unwrap();
        assert_eq!(boards(&sub, &cfg).as_array().unwrap().len(), 2);
    }
}

#[test]
fn protected_directories_and_links_are_excluded() {
    let dir = TempDir::new();
    let secret = dir.0.join("private");
    fs::create_dir(&secret).unwrap();
    let file = secret.join(milestones::FILE);
    fs::write(&file, "{}").unwrap();
    let cfg = ChainHomeConfig {
        protected_paths: vec![ProtectedPathConfig {
            path: secret.display().to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    assert_eq!(boards(&secret, &cfg), json!([]));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(file, dir.0.join(milestones::FILE)).unwrap();
        assert_eq!(boards(&dir.0, &cfg), json!([]));
    }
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
fn server_caches_failures_longer_and_refresh_bypasses_both_ttls() {
    use std::time::{Duration, Instant};
    let tmp = TempDir::new();
    let server = server_without_orca(&tmp);
    for (available, ttl) in [(true, 15), (false, 45)] {
        for (age, refresh, reuse) in [
            (ttl - 1, false, true),
            (ttl, false, false),
            (1, true, false),
        ] {
            let mut data = OrcaSnapshot::default();
            data.available = available;
            let at = Instant::now() - Duration::from_secs(age);
            data.items_at = Some(at);
            *server.cache.lock().unwrap() = Some((at, data));
            let result = server.orca(refresh);
            assert_eq!(
                server
                    .orca_refreshing
                    .load(std::sync::atomic::Ordering::Acquire),
                0
            );
            assert_eq!(result.available, available && reuse);
            assert_eq!(
                server.cache.lock().unwrap().as_ref().unwrap().0 == at,
                reuse
            );
        }
    }
}

#[test]
fn server_returns_stale_orca_snapshot_immediately_during_refresh() {
    use std::{
        sync::atomic::Ordering,
        time::{Duration, Instant},
    };
    let tmp = TempDir::new();
    let server = server_without_orca(&tmp);
    server.orca_refreshing.store(1, Ordering::Release);
    assert!(!server.orca(false).available);
    assert!(server.cache.lock().expect("cache").is_none());

    let mut data = OrcaSnapshot::default();
    data.available = true;
    let at = Instant::now() - Duration::from_secs(60);
    *server.cache.lock().expect("cache") = Some((at, data));
    assert!(server.orca(false).available);
    assert_eq!(
        server.cache.lock().expect("cache").as_ref().map(|v| v.0),
        Some(at)
    );
    assert_eq!(server.orca_refreshing.load(Ordering::Acquire), 1);
    // Single-flight guard also protects forced refreshes while another Orca fetch is running.
    assert!(server.orca(true).available);
    assert_eq!(
        server.cache.lock().expect("cache").as_ref().map(|v| v.0),
        Some(at)
    );
    assert_eq!(server.orca_refreshing.load(Ordering::Acquire), 1);

    server.orca_refreshing.store(0, Ordering::Release);
    let future = Instant::now() + Duration::from_secs(60);
    let mut newer = OrcaSnapshot::default();
    newer.available = true;
    *server.cache.lock().expect("cache") = Some((future, newer));
    assert!(!server.orca(true).available);
    assert!(
        server
            .cache
            .lock()
            .expect("cache")
            .as_ref()
            .unwrap()
            .1
            .available
    );
    assert_eq!(server.orca_refreshing.load(Ordering::Acquire), 0);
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
        serde_json::to_value(collect_snapshot(&root, &root, 0, snapshot_options(&root)).unwrap())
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
    let mut items = std::collections::BTreeMap::new();
    items.insert(
        "1".into(),
        json!({"verified_sha":"abc","evidence":"local note"}),
    );
    crate::checklist::write_signed_state_for_test(
        &root,
        &state_dir.0,
        &key_path,
        items,
        std::collections::BTreeMap::new(),
    )
    .unwrap();
    let summary = crate::checklist::read_state_summary_with(&root, &state_dir.0, &key_path)
        .expect("signed checklist summary");
    let value = serde_json::to_value(summary).unwrap();
    assert_eq!(value, json!({"recorded":1,"attestations":0}));
    assert!(!value.to_string().contains("local note"));
}

#[test]
fn dashboard_boost_controls_are_below_gauge_and_snapshot_has_array() -> io::Result<()> {
    let snapshot = DashboardSnapshot::default();
    assert_eq!(serde_json::to_value(&snapshot)?["boosts"], json!([]));
    let html = render_snapshot_html(&snapshot)?;
    for id in [
        "boostDuration",
        "boostExtendAll",
        "boostClearAll",
        "engineStrip",
    ] {
        assert!(html.contains(&format!(r#"id="{id}""#)));
    }
    assert!(!html.contains("innerHTML"));
    assert!(!html.contains(" onclick="));
    assert_eq!(html.matches("</script>").count(), 2);
    assert!(
        html.find("const gauge = paint").expect("gauge")
            < html.find("boostBadge(load,").expect("footer")
    );
    Ok(())
}

#[test]
fn dashboard_includes_session_mode_toggles_and_strict_html_invariants() -> io::Result<()> {
    let snapshot = DashboardSnapshot::default();
    let value = serde_json::to_value(&snapshot)?;
    assert_eq!(
        value["sessionModes"],
        json!({"claudeUltracode":false,"gptAstraPersistent":false,"updatedAt":0})
    );
    assert_eq!(value["persistentModels"], json!([]));
    let dir = TempDir::new();
    let collected = collect_snapshot(&dir.0, &dir.0, 0, snapshot_options(&dir.0))?;
    assert!(
        !collected.persistent_models.is_empty(),
        "collected persistent_models should default or detect models"
    );
    let html = render_snapshot_html(&snapshot)?;
    for id in ["sessionModes", "toggleUltracode", "togglePersistent"] {
        assert!(html.contains(&format!(r#"id="{id}""#)), "missing {id}");
    }
    assert!(html.contains(r#"id="toggleUltracode" aria-pressed="false" disabled "#));
    assert!(html.contains(r#"id="togglePersistent" aria-pressed="false" disabled "#));
    assert!(html.contains("GPT Persistent · OFF"));
    assert!(!html.contains("innerHTML"));
    assert!(!html.contains(" onclick="));
    assert_eq!(html.matches("</script>").count(), 2);
    Ok(())
}
