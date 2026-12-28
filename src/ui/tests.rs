use super::*;
use crate::{
    config::{ChainHomeConfig, ProtectedPathConfig, RegisteredProject},
    ledger::{append_event, write_active_run, WorkerRunSummary},
    test_support::TempDir,
};
use serde_json::{json, Value};
use server::{route, validate_loopback_host, Route};

fn snapshot_options(root: &std::path::Path) -> SnapshotOptions {
    SnapshotOptions {
        codex_home: Some(root.join("codex")),
        ..Default::default()
    }
}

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
fn server_binds_only_to_numeric_loopback_and_checks_every_host() {
    for host in ["127.0.0.1", "LOCALHOST", "::1", "[::1]"] {
        assert!(validate_loopback_host(host).is_ok());
    }
    for host in ["0.0.0.0", "::", "192.0.2.1", "localhost.", ""] {
        let error = validate_loopback_host(host).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
    for host in [
        "",
        "localhost.example",
        "localhost:",
        "127.0.0.1:65536",
        "[::1]:bad",
        "localhost:80@evil.example",
        "localhost\r\nHost: evil.example",
    ] {
        let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
        assert_eq!(route(&request), Err("403 Forbidden"));
    }
    assert_eq!(route("GET / HTTP/1.0\n\n"), Err("403 Forbidden"));
    assert_eq!(
        route("GET /?p=1 HTTP/1.1\nhost: [::1]:12\n\n"),
        Ok((Route::Home, false))
    );
    let request = |line: &str| route(&format!("{line} HTTP/1.1\r\nHost: LocalHost\r\n\r\n"));
    assert_eq!(request("HEAD /health"), Ok((Route::Health, true)));
    assert_eq!(
        request("GET /api/snapshot"),
        Ok((Route::Snapshot(false), false))
    );
    assert_eq!(
        request("GET /api/snapshot?refresh=1"),
        Ok((Route::Snapshot(true), false))
    );
    assert_eq!(request("POST /"), Err("405 Method Not Allowed"));
    assert_eq!(request("GET /missing"), Err("404 Not Found"));
}

#[test]
fn headers_are_bounded_and_head_keeps_content_length() {
    let mut request = &b"HEAD /health HTTP/1.1\r\nHost: localhost\r\n\r\nbody"[..];
    let header = server::read_header(&mut request).unwrap();
    assert!(!header.contains("body"));
    let (_, head) = route(&header).unwrap();
    let mut output = Vec::new();
    server::respond(&mut output, "200 OK", "application/json", b"{}", head).unwrap();
    let response = String::from_utf8(output).unwrap();
    assert!(response.contains("Content-Length: 2\r\n"));
    assert!(response.ends_with("\r\n\r\n"));
    let mut too_long = vec![b'X'; 8192];
    too_long.extend_from_slice(b"\n\n");
    assert!(server::read_header(&mut too_long.as_slice()).is_err());
    let mut unix = &b"GET / HTTP/1.0\nHost: localhost\n\n"[..];
    assert_eq!(
        route(&server::read_header(&mut unix).unwrap()),
        Ok((Route::Home, false))
    );
}

fn server_without_orca(tmp: &TempDir) -> server::Server {
    use clap::Parser;
    #[derive(Parser)]
    struct Options {
        #[command(flatten)]
        ui: UiArgs,
    }
    let mut server =
        server::Server::new(Options::parse_from(["ui", "--no-orca"]).ui, tmp.0.clone());
    server.mode_paths = modes::ModePaths::isolated(&tmp.0);
    server.state_dir = tmp.0.clone();
    server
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
    assert!(!server.orca(true).available);
    assert_eq!(server.orca_refreshing.load(Ordering::Acquire), 1);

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
    assert_eq!(server.orca_refreshing.load(Ordering::Acquire), 1);
}

#[test]
fn checklist_summary_skips_invalid_state_and_omits_evidence() {
    let tmp = TempDir::new();
    let root = tmp.0.canonicalize().unwrap();
    let path = root.join("docs/verification/launch-checklist-state.json");
    let snapshot = || {
        serde_json::to_value(collect_snapshot(&root, &root, 0, snapshot_options(&root)).unwrap())
            .unwrap()
    };
    assert!(snapshot().get("checklist").is_none());
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    for invalid in ["not json", r#"{"items":{"1":false}}"#] {
        fs::write(&path, invalid).unwrap();
        assert!(snapshot().get("checklist").is_none());
    }
    fs::write(
        &path,
        json!({"items":{"1":{"verified_sha":"abc","evidence":"local note"}}}).to_string(),
    )
    .unwrap();
    assert_eq!(
        snapshot()["checklist"],
        json!({"recorded":1,"attestations":0})
    );
}

#[test]
fn wake_rejects_missing_action_foreign_origins_and_bad_bodies() {
    let base = "POST /api/wake HTTP/1.1\r\nHost: localhost:7420";
    assert_eq!(route(base), Err("403 Forbidden"));
    let request = format!("{base}\r\nx-CHAIN-HOME-Action: wake ");
    for origin in [
        "https://localhost",
        "http://localhost.example",
        "null",
        "http://127.0.0.1:42/path",
        "http://[::1]:+12",
        "http://localhost",
        "http://[::1]:1",
        "http://localhost:3000",
        "http://localhost:7420\r\nOrigin: http://localhost:7420",
    ] {
        assert_eq!(
            route(&format!("{request}\r\nOrigin: {origin}")),
            Err("403 Forbidden")
        );
    }
    for origin in [
        "http://localhost:7420",
        "http://127.0.0.1:7420",
        "http://[::1]:7420",
    ] {
        assert_eq!(
            route(&format!("{request}\r\nOrigin: {origin}")),
            Ok((Route::Wake, false))
        );
    }
    for body in [
        r#"{"address":"dispatch:../test"}"#,
        r#"{"address":"bot:test"}"#,
        "{}",
        r#"{"address":"dispatch:x","interrupt":1}"#,
    ] {
        let header = format!("{request}\r\nContent-Length: {}", body.len());
        assert_eq!(
            server::read_wake(&header, &mut body.as_bytes()).unwrap_err(),
            "400 Bad Request"
        );
    }
    let body = r#"{"address":"dispatch:demo"}"#;
    for len in ["4097", "100", "1", "-1", "27\r\nContent-Length: 27"] {
        assert!(server::read_wake(
            &format!("{request}\r\nContent-Length: {len}"),
            &mut body.as_bytes()
        )
        .is_err());
    }
    let wire = format!("{request}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    let mut reader = io::BufReader::new(wire.as_bytes());
    let header = server::read_header(&mut reader).unwrap();
    assert!(server::read_wake(&header, &mut reader).is_ok());
}

#[test]
fn wake_http_statuses_without_network() {
    let tmp = TempDir::new();
    let server = server_without_orca(&tmp);
    let request = |headers: &str, address: &str| {
        let body = json!({"address":address}).to_string();
        let wire=format!("POST /api/wake HTTP/1.1\r\nHost: localhost\r\n{headers}Content-Length: {}\r\n\r\n{body}",body.len());
        let mut stream = io::Cursor::new(wire.as_bytes().to_vec());
        server.handle(&mut stream).unwrap();
        String::from_utf8(stream.into_inner()[wire.len()..].to_vec()).unwrap()
    };
    let action = "X-Chain-Home-Action: wake\r\n";
    assert!(request("", "dispatch:abc").starts_with("HTTP/1.1 403"));
    assert!(request(
        &format!("{action}Origin: http://other.example\r\n"),
        "dispatch:abc"
    )
    .starts_with("HTTP/1.1 403"));
    assert!(request(action, "dispatch:../x").starts_with("HTTP/1.1 400"));
    assert!(request(action, "dispatch:abc").starts_with("HTTP/1.1 403"));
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
fn boost_http_requires_single_action_local_origin_and_bounded_json() {
    let base = "POST /api/boost HTTP/1.1\r\nHost: localhost:9000";
    let action = "X-Chain-Home-Action: boost";
    for headers in [
        String::new(),
        "X-Chain-Home-Action: wake".into(),
        format!("{action}\r\n{action}"),
        format!("{action}\r\nOrigin: http://localhost.example"),
        format!("{action}\r\nOrigin: http://localhost\r\nOrigin: http://localhost"),
    ] {
        assert_eq!(route(&format!("{base}\r\n{headers}")), Err("403 Forbidden"));
    }
    let header = format!("{base}\r\n{action}\r\nOrigin: http://[::1]:9000");
    assert_eq!(route(&header), Ok((Route::Boost, false)));
    let body = r#"{"action":"clearAll"}"#;
    let len = format!("Content-Length: {}", body.len());
    for fields in [
        "",
        "Content-Length: 0",
        "Content-Length: 4097",
        "Content-Length: 4096",
        &format!("{len}\r\n{len}"),
        &format!("{len}\r\nTransfer-Encoding: chunked"),
    ] {
        assert!(
            server::read_boost(&format!("{header}\r\n{fields}"), &mut body.as_bytes()).is_err()
        );
    }
    let padded = format!("{body:4096}");
    assert!(server::read_boost(
        &format!("{header}\r\nContent-Length: 4096"),
        &mut padded.as_bytes()
    )
    .is_ok());
}

#[test]
fn boost_http_works_without_orca_and_rejects_invalid_actions() -> io::Result<()> {
    let tmp = TempDir::new();
    let mut server = server_without_orca(&tmp);
    server.state_dir = tmp.0.clone();
    let request = |body: &str, code: u16| -> io::Result<Value> {
        let wire=format!("POST /api/boost HTTP/1.1\r\nHost: localhost\r\nX-Chain-Home-Action: boost\r\nContent-Length: {}\r\n\r\n{body}",body.len());
        let mut stream = io::Cursor::new(wire.as_bytes().to_vec());
        server.handle(&mut stream)?;
        let bytes = stream.into_inner();
        let response = std::str::from_utf8(&bytes[wire.len()..]).map_err(io::Error::other)?;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {code} ")),
            "{response}"
        );
        if code != 200 {
            return Ok(Value::Null);
        }
        let value: Value = serde_json::from_str(response.split_once("\r\n\r\n").expect("body").1)?;
        assert_eq!(value["ok"], true);
        Ok(value["boosts"].clone())
    };
    for bad in [
        r#"{"action":"set"}"#,
        r#"{"action":"clear"}"#,
        r#"{"action":"other"}"#,
        r#"{"action":"clearAll","extra":0}"#,
        r#"{"action":"set","target":"openai","durationSec":1}"#,
        r#"{"action":"set","target":"openai","scoreBonus":201}"#,
        r#"{"action":"extend"}"#,
        r#"{"action":"extend","target":"openai","scoreBonus":10}"#,
        r#"{"action":"extend","target":"openai","maxSlots":4}"#,
        r#"{"action":"extend","target":"openai","note":"other"}"#,
        r#"{"action":"extendAll","target":"openai"}"#,
        r#"{"action":"extendAll","scoreBonus":10}"#,
        r#"{"action":"extendAll","maxSlots":4}"#,
        r#"{"action":"extendAll","note":"other"}"#,
        r#"{"action":"extendAll","durationSec":59}"#,
        r#"{"action":"clearAll"}x"#,
    ] {
        request(bad, 400)?;
    }
    let set = r#"{"action":"set","scope":"pool","target":"openai","scoreBonus":42,"maxSlots":5,"durationSec":7200}"#;
    let mut saved = request(set, 200)?;
    assert_eq!(saved[0]["target"], "openai");
    assert_eq!(saved[0]["scoreBonus"], 42.0);
    assert_eq!(saved[0]["maxSlots"], 5);
    assert_eq!(
        saved[0]["expiresAt"].as_i64().expect("expiry")
            - saved[0]["createdAt"].as_i64().expect("start"),
        7200
    );
    let snapshot = collect_snapshot(&tmp.0, &tmp.0, 0, snapshot_options(&tmp.0))?;
    assert_eq!(serde_json::to_value(snapshot)?["boosts"], saved);
    let end = saved[0]["expiresAt"].as_i64().expect("expiry");
    let extend = r#"{"action":"extend","scope":"pool","target":"openai","durationSec":3600}"#;
    saved[0]["expiresAt"] = json!(end + 3600);
    assert_eq!(request(extend, 200)?, saved);
    request(
        r#"{"action":"extend","scope":"pool","target":"openai","until":"30d"}"#,
        400,
    )?;
    saved[0]["expiresAt"] = json!(end + 5400);
    assert_eq!(
        request(r#"{"action":"extendAll","until":"30m"}"#, 200)?,
        saved
    );
    assert_eq!(
        request(r#"{"action":"clear","target":"openai"}"#, 200)?,
        json!([])
    );
    request(set, 200)?;
    assert_eq!(request(r#"{"action":"clearAll"}"#, 200)?, json!([]));
    assert!(!tmp.0.join("quota.json").exists());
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

#[test]
fn modes_http_requires_single_action_local_origin_and_bounded_json() {
    let base = "POST /api/modes HTTP/1.1\r\nHost: localhost:7420";
    let action = "X-Chain-Home-Action: modes";
    for headers in [
        String::new(),
        "X-Chain-Home-Action: boost".into(),
        format!("{action}\r\n{action}"),
        format!("{action}\r\nOrigin: http://localhost.example"),
        format!("{action}\r\nOrigin: http://localhost\r\nOrigin: http://localhost"),
    ] {
        assert_eq!(route(&format!("{base}\r\n{headers}")), Err("403 Forbidden"));
    }
    let header = format!("{base}\r\n{action}\r\nOrigin: http://127.0.0.1:7420");
    assert_eq!(route(&header), Ok((Route::Modes, false)));
    let body = r#"{"claudeUltracode":true}"#;
    let len = format!("Content-Length: {}", body.len());
    for fields in [
        "",
        "Content-Length: 0",
        "Content-Length: 4097",
        "Content-Length: 4096",
        &format!("{len}\r\n{len}"),
        &format!("{len}\r\nTransfer-Encoding: chunked"),
    ] {
        assert!(
            server::read_modes(&format!("{header}\r\n{fields}"), &mut body.as_bytes()).is_err()
        );
    }
    let padded = format!("{body:4096}");
    assert!(server::read_modes(
        &format!("{header}\r\nContent-Length: 4096"),
        &mut padded.as_bytes()
    )
    .is_ok());
}

#[test]
fn modes_http_works_without_orca_validates_payload_and_fails_closed_on_corrupt_file(
) -> io::Result<()> {
    let tmp = TempDir::new();
    let server = server_without_orca(&tmp);
    fs::create_dir(&server.mode_paths.claude_home)?;
    fs::create_dir(&server.mode_paths.codex_home)?;
    let claude = server.mode_paths.claude_home.join("settings.json");
    let codex = server.mode_paths.codex_home.join("config.toml");
    let request = |body: &str, code: u16| -> io::Result<Value> {
        let wire = format!(
            "POST /api/modes HTTP/1.1\r\nHost: localhost\r\nX-Chain-Home-Action: modes\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut stream = io::Cursor::new(wire.as_bytes().to_vec());
        server.handle(&mut stream)?;
        let bytes = stream.into_inner();
        let response = std::str::from_utf8(&bytes[wire.len()..]).map_err(io::Error::other)?;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {code} ")),
            "{response}"
        );
        if code != 200 {
            return Ok(Value::Null);
        }
        let value: Value = serde_json::from_str(response.split_once("\r\n\r\n").expect("body").1)?;
        assert_eq!(value["ok"], true);
        Ok(value["sessionModes"].clone())
    };
    for bad in [
        "{}",
        r#"{"clearAll":true,"claudeUltracode":true}"#,
        r#"{"clearAll":true,"gptAstraPersistent":false}"#,
        r#"{"claudeUltracode":true,"extra":1}"#,
        r#"{"claudeUltracode":"on"}"#,
    ] {
        request(bad, 400)?;
    }
    let saved = request(r#"{"claudeUltracode":true}"#, 200)?;
    assert_eq!(saved["claudeUltracode"], true);
    assert_eq!(saved["gptAstraPersistent"], false);
    assert!(saved["updatedAt"].as_i64().unwrap_or(-1) >= 0);

    let both = request(r#"{"gptAstraPersistent":true}"#, 200)?;
    assert_eq!(both["claudeUltracode"], true);
    assert_eq!(both["gptAstraPersistent"], true);

    let snapshot = collect_snapshot(&tmp.0, &tmp.0, 0, snapshot_options(&tmp.0))?;
    assert_eq!(serde_json::to_value(snapshot)?["sessionModes"], both);

    let settings = fs::read(&claude)?;
    assert_eq!(
        serde_json::from_slice::<Value>(&settings)?["ultracode"],
        true
    );
    let config = fs::read_to_string(&codex)?;
    assert_eq!(config, "model_reasoning_effort = \"persistent\"\n");
    let path = tmp.0.join("modes.json");
    let before = fs::read(&path)?;
    fs::write(&codex, "[broken")?;
    request(r#"{"clearAll":true}"#, 500)?;
    assert_eq!(fs::read(&path)?, before);
    assert_eq!(fs::read(&claude)?, settings);
    assert_eq!(fs::read_to_string(&codex)?, "[broken");
    fs::write(&codex, config)?;
    let cleared = request(r#"{"clearAll":true}"#, 200)?;
    assert_eq!(cleared["claudeUltracode"], false);
    assert_eq!(cleared["gptAstraPersistent"], false);

    let corrupt = "{corrupt-modes";
    fs::write(&path, corrupt)?;
    request(r#"{"claudeUltracode":true}"#, 500)?;
    assert_eq!(fs::read_to_string(&path)?, corrupt);
    Ok(())
}

fn workflow_fixture(home: &Path) -> io::Result<PathBuf> {
    let session = home
        .join("projects")
        .join(workflows::claude_project_slug("/test"))
        .join("session");
    let wf = session.join("subagents/workflows/test");
    fs::create_dir_all(&wf)?;
    fs::create_dir_all(session.join("workflows/scripts"))?;
    fs::write(
        wf.join("journal.jsonl"),
        r#"{"type":"started","agentId":"a"}"#,
    )?;
    Ok(session)
}

#[test]
fn workflow_unclosed_korean_phases_are_safe_even_at_script_limit() -> io::Result<()> {
    let tmp = TempDir::new();
    let script = workflow_fixture(&tmp.0)?.join("workflows/scripts/test.js");
    let long = format!(
        "const meta = {{ name: '한글', phases: [한 /*{}*/ , {{title:'Beyond limit'}}] }}",
        "한".repeat(24000)
    );
    for (source, name) in [("phases: [한", ""), (long.as_str(), "한글")] {
        fs::write(&script, source)?;
        let wf =
            workflows::discover_workflow(&tmp.0, "/test", crate::ledger::now(), false).unwrap();
        assert_eq!(wf.name, name);
        assert!(wf.phases.is_empty());
    }
    Ok(())
}

#[test]
fn workflow_description_preserves_phases_word() -> io::Result<()> {
    let tmp = TempDir::new();
    let script = workflow_fixture(&tmp.0)?.join("workflows/scripts/test.js");
    fs::write(
        script,
        r#"const meta = { description: "Run all phases", phases: [{title:'Plan', name:'inner'}], name:'outer' }"#,
    )?;
    let wf = workflows::discover_workflow(&tmp.0, "/test", crate::ledger::now(), false).unwrap();
    assert_eq!(wf.description, "Run all phases");
    assert_eq!(wf.name, "outer");
    assert_eq!(wf.phases[0].title, "Plan");
    Ok(())
}

#[test]
fn workflow_stop_requires_exact_event_in_any_field() -> io::Result<()> {
    let tmp = TempDir::new();
    let log = workflow_fixture(&tmp.0)?.join("subagents/workflows/test/agent-a.jsonl");
    for (event, status) in [
        (
            json!({"type":"system","subtype":"SubagentStop"}),
            "completed",
        ),
        (
            json!({"type":"system","subtype":"SubagentStopFailed"}),
            "running",
        ),
        (
            json!({"attachment":{"type":"system","subtype":"SubagentStop"}}),
            "completed",
        ),
        (
            json!({"attachment":{"hookEvent":"SubagentStopFailed"}}),
            "running",
        ),
    ] {
        fs::write(&log, event.to_string())?;
        let wf =
            workflows::discover_workflow(&tmp.0, "/test", crate::ledger::now(), false).unwrap();
        assert_eq!(wf.agents[0].status, status, "{event}");
    }
    Ok(())
}

#[test]
fn workflow_recent_completion_outranks_orphan() -> io::Result<()> {
    let tmp = TempDir::new();
    let dirs = workflow_fixture(&tmp.0)?.join("subagents/workflows");
    let now = crate::ledger::now() + 3 * 86400;
    let orphan = workflows::discover_workflow(&tmp.0, "/test", now, false).unwrap();
    assert_eq!(orphan.running_agents, 1);
    assert!(now - orphan.last_activity_at > workflows::RECENCY_SEC);
    fs::create_dir(dirs.join("fresh"))?;
    fs::write(
        dirs.join("fresh/journal.jsonl"),
        json!({"type":"result","agentId":"b","timestamp":now}).to_string(),
    )?;
    let wf = workflows::discover_workflow(&tmp.0, "/test", now, false).unwrap();
    assert_eq!(wf.workflow_id, "fresh");
    assert_eq!(wf.status, "completed");
    Ok(())
}

#[test]
fn workflow_new_live_child_drops_previous_completion() {
    let local = workflows::WorkflowProgress {
        workflow_id: "old".into(),
        status: "completed".into(),
        phases: vec![workflows::WorkflowPhase::default()],
        started_agents: 1,
        completed_agents: 1,
        last_activity_at: 100,
        ..Default::default()
    };
    let child = workflows::WorkflowChildSignal {
        description: "New".into(),
        state: "working".into(),
        observed_at: 101,
        ..Default::default()
    };
    let wf = workflows::merge_with_child(Some(local), &child, 102);
    assert_eq!(wf, workflows::merge_with_child(None, &child, 102));
    assert_eq!(wf.name, "New");
    assert_eq!(wf.status, "running");
}

fn write_sample_workflow(tmp: &TempDir, worktree: &str, now_ts: i64) -> io::Result<PathBuf> {
    let claude_home = tmp.0.join("claude");
    let slug = workflows::claude_project_slug(worktree);
    assert_eq!(slug, "-Users-example--orca-bots-bot");
    let session = claude_home.join("projects").join(&slug).join("sess-1");
    let wf_dir = session.join("subagents/workflows/wf_123");
    let scripts_dir = session.join("workflows/scripts");
    fs::create_dir_all(&wf_dir)?;
    fs::create_dir_all(&scripts_dir)?;
    fs::write(
        scripts_dir.join("demo-wf_123.js"),
        "export const meta = { name: 'Release Audit', description: \"Verify changes\", phases: [{ title: 'Plan' }, { title: \"Implement\" }, { title: 'Test' }] };\n",
    )?;
    let mut journal = vec![
        json!({"type":"launched","timestamp": now_ts - 900}).to_string(),
        json!({"type":"started","agentId":"a01","label":"Plan work","phase":"Plan","timestamp": now_ts - 800}).to_string(),
        json!({"type":"result","agentId":"a01","timestamp": now_ts - 700,"result":{"changedFiles":["a.rs","b.rs"],"toolsUsed":["Read","Edit"]}}).to_string(),
        json!({"type":"started","agentId":"a02","label":"Build core","phase":"Implement","timestamp": now_ts - 650}).to_string(),
    ];
    for i in 3..=19 {
        let id = format!("a{i:02}");
        journal.push(
            json!({"type":"started","agentId":id,"label":format!("Task {i}"),"phase":"Plan","timestamp": now_ts - 750}).to_string(),
        );
        journal.push(
            json!({"type":"result","agentId":id,"timestamp": now_ts - 700,"result":{"changedFiles":[]}}).to_string(),
        );
    }
    journal.push("{malformed line".into());
    fs::write(wf_dir.join("journal.jsonl"), journal.join("\n"))?;
    fs::write(
        wf_dir.join("agent-a02.meta.json"),
        json!({"model":"claude-opus-5-6","description":"Meta desc","workflowPhase":"Implement"})
            .to_string(),
    )?;
    let padding = "x".repeat(70 * 1024);
    let large_log = format!(
        "{}\n{}\n",
        json!({"type":"assistant","timestamp": now_ts - 600,"message":{"content":[{"type":"tool_use","name":"OldTool"},{"type":"text","text":padding}]}}),
        json!({"type":"assistant","timestamp": now_ts - 5,"message":{"content":[{"type":"tool_use","name":"CargoTest"}]}}),
    );
    fs::write(wf_dir.join("agent-a02.jsonl"), large_log)?;
    #[cfg(unix)]
    {
        let external = tmp.0.join("external-wf");
        fs::create_dir_all(&external)?;
        fs::write(
            external.join("journal.jsonl"),
            json!({"type":"launched","name":"EvilLink","timestamp": now_ts}).to_string(),
        )?;
        std::os::unix::fs::symlink(
            &external,
            session.join("subagents/workflows/wf_symlink_skip"),
        )?;
    }
    Ok(claude_home)
}

#[test]
fn workflow_discovery_parses_journal_tail_script_caps_agents_and_prevents_false_stall(
) -> io::Result<()> {
    let tmp = TempDir::new();
    let worktree = "/Users/example/.orca/bots/bot";
    let now_ts = crate::ledger::now();
    let claude_home = write_sample_workflow(&tmp, worktree, now_ts)?;
    let mut snapshot = orca::parse_worktrees(&json!({"worktrees":[
        {
            "workspaceKind":"git","path":worktree,"repo":"bot-repo","agents":[
                {"agentType":"claude","state":"idle","address":"orca_session_id:idle1","updatedAt":now_ts - 10},
                {"agentType":"claude","state":"working","address":"orca_session_id:live1","updatedAt":now_ts - 1200}
            ]
        },
        {
            "workspaceKind":"git","path":"/no/local/files","repo":"child-only","agents":[
                {"agentType":"claude","state":"working","address":"orca_session_id:child1","updatedAt":now_ts - 1200,
                 "workingMode":"workflow",
                 "children":[{"kind":"workflow","description":"Remote WF","state":"working","operation":{"toolName":"Bash"},"observedAt":now_ts - 10}]}
            ]
        }
    ]}));
    snapshot.annotate_workflows(&claude_home, now_ts);
    snapshot.annotate_watchdog(&crate::watchdog::WatchdogStore::default(), 600, now_ts);
    let data = serde_json::to_value(&snapshot)?;
    let trees = data["worktrees"].as_array().expect("worktrees");
    let local_tree = trees
        .iter()
        .find(|t| t["project"] == "bot-repo")
        .expect("bot-repo");
    assert!(local_tree["agents"][0].get("workflow").is_none());
    let live_agent = &local_tree["agents"][1];
    assert_eq!(live_agent["stalled"], false);
    let wf = &live_agent["workflow"];
    assert_eq!(wf["workflowId"], "wf_123");
    assert_eq!(wf["name"], "Release Audit");
    assert_eq!(wf["description"], "Verify changes");
    assert_eq!(wf["status"], "running");
    assert_eq!(wf["currentPhase"], "Implement");
    assert_eq!(wf["startedAgents"], 19);
    assert_eq!(wf["completedAgents"], 18);
    assert_eq!(wf["runningAgents"], 1);
    assert_eq!(wf["agents"].as_array().expect("agents").len(), 16);
    assert_eq!(wf["agents"][0]["agentId"], "a02");
    assert_eq!(wf["agents"][0]["lastTool"], "CargoTest");
    assert_eq!(wf["agents"][0]["model"], "claude-opus-5-6");
    assert_eq!(
        wf["phases"][0],
        json!({"title":"Plan","status":"completed"})
    );
    assert_eq!(
        wf["phases"][1],
        json!({"title":"Implement","status":"running"})
    );
    assert_eq!(wf["phases"][2], json!({"title":"Test","status":"pending"}));
    let child_tree = trees
        .iter()
        .find(|t| t["project"] == "child-only")
        .expect("child-only");
    let child_agent = &child_tree["agents"][0];
    assert_eq!(child_agent["workingMode"], "workflow");
    assert_eq!(child_agent["stalled"], false);
    assert_eq!(child_agent["workflow"]["name"], "Remote WF");
    assert_eq!(child_agent["workflow"]["status"], "running");
    assert_eq!(child_agent["workflow"]["currentPhase"], "Bash");
    Ok(())
}

mod security;
