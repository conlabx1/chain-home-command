use super::*;
use crate::{
    config::{ChainHomeConfig, ProtectedPathConfig, RegisteredProject},
    ledger::{append_event, write_active_run, WorkerRunSummary},
    test_support::TempDir,
};
use serde_json::{json, Value};
use server::{route, validate_loopback_host, Route};

#[test]
fn dashboard_includes_quota_window_switch_controls() {
    let html = render_snapshot_html(&DashboardSnapshot::default()).unwrap();
    for control in [
        r#"id="quotaWindow""#,
        r#"data-window="auto""#,
        r#"data-window="5h""#,
        r#"data-window="weekly""#,
        "chain-home-quota-window",
    ] {
        assert!(html.contains(control), "missing {control}");
    }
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
    server::Server::new(Options::parse_from(["ui", "--no-orca"]).ui, tmp.0.clone())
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
        serde_json::to_value(collect_snapshot(&root, &root, 0, Default::default()).unwrap())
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
        "http://localhost\r\nOrigin: http://localhost",
    ] {
        assert_eq!(
            route(&format!("{request}\r\nOrigin: {origin}")),
            Err("403 Forbidden")
        );
    }
    for origin in [
        "http://localhost",
        "http://127.0.0.1:7420",
        "http://[::1]:1",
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
