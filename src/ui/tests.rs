use super::*;
use crate::{
    config::{ChainHomeConfig, ProtectedPathConfig, RegisteredProject},
    ledger::{append_event, write_active_run, WorkerRunSummary},
    test_support::TempDir,
};
use serde_json::{json, Value};
use server::{route, validate_loopback_host, Route, SnapshotRefresh};

fn snapshot_options(root: &std::path::Path) -> SnapshotOptions {
    SnapshotOptions {
        codex_home: Some(root.join("codex")),
        ..Default::default()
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
        Ok((Route::Snapshot(SnapshotRefresh::Cached), false))
    );
    assert_eq!(
        request("GET /api/snapshot?refresh=orca"),
        Ok((Route::Snapshot(SnapshotRefresh::OrcaOnly), false))
    );
    assert_eq!(
        request("GET /api/snapshot?refresh=1"),
        Ok((Route::Snapshot(SnapshotRefresh::Full), false))
    );
    assert_eq!(
        request("GET /?bootstrap=deadbeef"),
        Ok((Route::Home, false))
    );
    assert_eq!(
        request("HEAD /?bootstrap=deadbeef"),
        Ok((Route::Home, true))
    );
    assert_eq!(request("GET /api/unlock"), Err("405 Method Not Allowed"));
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
        server::Server::new(Options::parse_from(["ui", "--no-orca"]).ui, tmp.0.clone()).unwrap();
    server.mode_paths = modes::ModePaths::isolated(&tmp.0);
    server.state_dir = tmp.0.clone();
    server
}

fn send_http(server: &server::Server, wire: &str) -> String {
    let mut stream = io::Cursor::new(wire.as_bytes().to_vec());
    server.handle(&mut stream).unwrap();
    String::from_utf8(stream.into_inner()[wire.len()..].to_vec()).unwrap()
}

fn bootstrap_session(server: &server::Server) -> (String, String) {
    let nonce = server.issue_open_nonce().unwrap();
    let body = json!({"method":"bootstrap","nonce":nonce}).to_string();
    let wire = format!(
        "POST /api/unlock HTTP/1.1\r\nHost: localhost\r\nX-Chain-Home-Action: unlock\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let resp = send_http(server, &wire);
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
    let cookie = resp
        .split_once("Set-Cookie: chain_home_session=")
        .unwrap()
        .1
        .split_once(';')
        .unwrap()
        .0
        .to_owned();
    assert_eq!(cookie.len(), 64);
    assert!(cookie.bytes().all(|b| b.is_ascii_hexdigit()));
    let parsed: Value = serde_json::from_str(resp.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(parsed["ok"], true);
    let token = parsed["token"].as_str().unwrap().to_owned();
    assert_eq!(token.len(), 64);
    assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));
    (cookie, token)
}

fn auth_headers(cookie: &str, token: &str) -> String {
    format!("Cookie: chain_home_session={cookie}\r\nX-Chain-Home-Token: {token}\r\n")
}

#[test]
fn mutation_token_is_unique_to_server_and_required_only_for_tcp() -> io::Result<()> {
    let tmp = TempDir::new();
    let server = server_without_orca(&tmp);
    let (cookie, token) = bootstrap_session(&server);
    let other_server = server_without_orca(&tmp);
    let (other_cookie, other_token) = bootstrap_session(&other_server);
    assert_ne!(token, other_token);
    assert_ne!(cookie, other_cookie);
    assert_eq!((cookie.clone(), token.clone()), bootstrap_session(&server));
    let post = |action: &str, headers: &str, transport| -> io::Result<String> {
        let body = r#"{"action":"clearAll"}"#;
        let wire = format!(
            "POST /api/{action} HTTP/1.1\r\nHost: localhost\r\nX-Chain-Home-Action: {action}\r\n{headers}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut stream = io::Cursor::new(wire.as_bytes().to_vec());
        server.handle_with_transport(&mut stream, transport)?;
        String::from_utf8(stream.into_inner()[wire.len()..].to_vec()).map_err(io::Error::other)
    };
    let valid_token = format!("x-chain-home-token: {token}\r\n");
    let valid_cookie = format!("Cookie: chain_home_session={cookie}\r\n");
    let valid_both = format!("{valid_cookie}{valid_token}");
    for action in ["wake", "boost", "modes", "controls"] {
        for header in [
            String::new(),
            valid_token.clone(),
            valid_cookie.clone(),
            format!("{valid_cookie}X-Chain-Home-Token: {other_token}\r\n"),
            format!("Cookie: chain_home_session={other_cookie}\r\n{valid_token}"),
            format!("{valid_cookie}{valid_token}X-Chain-Home-Token: {token}\r\n"),
            format!("{valid_cookie}{valid_cookie}{valid_token}"),
            format!(
                "Cookie: chain_home_session={cookie}; chain_home_session={cookie}\r\n{valid_token}"
            ),
        ] {
            let response = post(action, &header, server::Transport::Tcp)?;
            assert!(
                response.starts_with("HTTP/1.1 403 Forbidden"),
                "expected 403 for {action} with {header:?}, got {response}"
            );
            assert!(response.contains("Content-Type: application/json"));
            let json: Value = serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1)?;
            assert_eq!(json["ok"], false);
            assert!(!response.contains(&token));
            assert!(!response.contains(&cookie));
        }
    }
    assert!(post("boost", &valid_both, server::Transport::Tcp)?.starts_with("HTTP/1.1 200 OK"));
    #[cfg(unix)]
    assert!(post("boost", "", server::Transport::UnixSocket)?.starts_with("HTTP/1.1 200 OK"));
    Ok(())
}

#[test]
fn unauthenticated_home_leaks_no_secrets_and_bootstrap_and_unlock_work() -> io::Result<()> {
    let tmp = TempDir::new();
    let server = server_without_orca(&tmp);

    // 1. GET / ALWAYS emits empty meta token and zero secrets, even with a valid session cookie.
    for extra in [
        String::new(),
        format!("Cookie: chain_home_session={}\r\n", server.session_secret()),
    ] {
        let home = send_http(
            &server,
            &format!("GET / HTTP/1.1\r\nHost: localhost\r\n{extra}\r\n"),
        );
        assert!(home.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(home.contains(r#"<meta name="chain-home-token" content="">"#));
        assert!(!home.contains(server.ui_token()));
        assert!(!home.contains(server.session_secret()));
        assert!(!home.contains(server.bootstrap_token()));
        assert!(home.contains(r#"id="unlockBtn""#));
    }

    // 2. Query-string GET /?bootstrap=... sets no cookie and does not consume open_nonce.
    let open_nonce = server.issue_open_nonce()?;
    let query_home = send_http(
        &server,
        &format!("GET /?bootstrap={open_nonce} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
    );
    assert!(query_home.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(!query_home.contains("Set-Cookie:"));
    assert!(query_home.contains(r#"<meta name="chain-home-token" content="">"#));
    assert!(!query_home.contains(server.ui_token()));

    // 3. POST /api/unlock with bootstrap method validates single-use nonce and rejects replay.
    let post_unlock = |extra_headers: &str, body: &str| {
        let wire = format!(
            "POST /api/unlock HTTP/1.1\r\nHost: localhost\r\nX-Chain-Home-Action: unlock\r\n{extra_headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        send_http(&server, &wire)
    };
    for bad_nonce in ["deadbeef", "", "not-hex", server.bootstrap_token()] {
        let bad_boot = json!({"method":"bootstrap","nonce":bad_nonce}).to_string();
        let resp = post_unlock("Content-Type: application/json\r\n", &bad_boot);
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "expected 403 for bootstrap nonce {bad_nonce:?}, got {resp}"
        );
        assert!(!resp.contains("Set-Cookie:"));
        assert!(!resp.contains(server.ui_token()));
    }
    let valid_boot = json!({"method":"bootstrap","nonce":open_nonce}).to_string();
    let booted = post_unlock("Content-Type: application/json\r\n", &valid_boot);
    assert!(booted.starts_with("HTTP/1.1 200 OK\r\n"), "{booted}");
    assert!(booted.contains(&format!(
        "Set-Cookie: chain_home_session={}; HttpOnly; SameSite=Strict; Path=/\r\n",
        server.session_secret()
    )));
    assert!(booted.contains("Content-Security-Policy:"));
    assert!(booted.contains("X-Content-Type-Options: nosniff\r\n"));
    assert!(booted.contains("Cache-Control: no-store\r\n"));
    let booted_json: Value = serde_json::from_str(booted.split_once("\r\n\r\n").unwrap().1)?;
    assert_eq!(booted_json["ok"], true);
    assert_eq!(booted_json["token"], server.ui_token());

    let replayed = post_unlock("Content-Type: application/json\r\n", &valid_boot);
    assert!(
        replayed.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "expected 403 on open_nonce replay, got {replayed}"
    );
    assert!(!replayed.contains("Set-Cookie:"));

    // 4. POST /api/unlock with macos_approval requires 6..=12 ASCII alphanumeric challenge.
    for bad_macos in [
        r#"{"method":"macos_approval"}"#,
        r#"{"method":"macos_approval","challenge":""}"#,
        r#"{"method":"macos_approval","challenge":"12345"}"#,
        r#"{"method":"macos_approval","challenge":"1234567890123"}"#,
        r#"{"method":"macos_approval","challenge":"ABC-123"}"#,
    ] {
        let resp = post_unlock("Content-Type: application/json\r\n", bad_macos);
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "expected 400 for {bad_macos}, got {resp}"
        );
        assert!(!resp.contains("Set-Cookie:"));
    }
    let summary = auth::unlock_dialog_summary("A1B2C3");
    assert!(summary.contains("확인 코드: A1B2C3"), "{summary}");
    assert!(
        summary.contains("브라우저 화면에 표시된 코드와 일치할 때만 [승인]을 누르세요."),
        "{summary}"
    );

    // 5. POST /api/unlock with valid token sets cookie and returns ui_token.
    let ok_body = json!({"method":"token","token":server.bootstrap_token()}).to_string();
    assert!(post_unlock("", &ok_body).starts_with("HTTP/1.1 415"));
    assert!(post_unlock(
        "Content-Type: application/json\r\n",
        r#"{"method":"token","token":"abc","extra":1}"#
    )
    .starts_with("HTTP/1.1 400"));

    let unlocked = post_unlock("Content-Type: application/json\r\n", &ok_body);
    assert!(unlocked.starts_with("HTTP/1.1 200 OK\r\n"), "{unlocked}");
    assert!(unlocked.contains(&format!(
        "Set-Cookie: chain_home_session={}; HttpOnly; SameSite=Strict; Path=/\r\n",
        server.session_secret()
    )));
    let unlocked_json: Value = serde_json::from_str(unlocked.split_once("\r\n\r\n").unwrap().1)?;
    assert_eq!(unlocked_json["ok"], true);
    assert_eq!(unlocked_json["token"], server.ui_token());

    // 6. Bad token returns 403 and triggers 30s cooldown (429 on immediate retry).
    let bad_body = json!({"method":"token","token":"0000"}).to_string();
    let denied = post_unlock("Content-Type: application/json\r\n", &bad_body);
    assert!(denied.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{denied}");
    assert!(!denied.contains("Set-Cookie:"));
    let throttled = post_unlock("Content-Type: application/json\r\n", &bad_body);
    assert!(
        throttled.starts_with("HTTP/1.1 429 Too Many Requests\r\n"),
        "{throttled}"
    );
    assert!(!throttled.contains("Set-Cookie:"));
    let valid = post_unlock("Content-Type: application/json\r\n", &ok_body);
    assert!(valid.starts_with("HTTP/1.1 200 OK\r\n"), "{valid}");
    Ok(())
}

#[test]
fn bootstrap_token_file_sets_private_mode_and_drops_safely() -> io::Result<()> {
    let tmp = TempDir::new();
    let token = auth::new_token()?;
    let guard = auth::BootstrapTokenFile::create(&tmp.0, &token)?;
    let path = guard.path().to_path_buf();
    assert_eq!(fs::read_to_string(&path)?, token);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(path, tmp.0.join("run").join("ui.token"));
        let dir_mode = fs::metadata(path.parent().unwrap())?.permissions().mode() & 0o777;
        let file_mode = fs::metadata(&path)?.permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }
    drop(guard);
    assert!(!path.exists());

    // Replacing ui.token by a newer instance prevents the older guard from deleting it.
    let first = auth::BootstrapTokenFile::create(&tmp.0, &token)?;
    let next_token = auth::new_token()?;
    let second = auth::BootstrapTokenFile::create(&tmp.0, &next_token)?;
    drop(first);
    assert_eq!(fs::read_to_string(second.path())?, next_token);
    drop(second);
    assert!(!path.exists());

    #[cfg(unix)]
    {
        let outside = tmp.0.join("outside.txt");
        fs::write(&outside, "secret")?;
        std::os::unix::fs::symlink(&outside, &path)?;
        assert_eq!(
            auth::BootstrapTokenFile::create(&tmp.0, &token)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }
    Ok(())
}

#[test]
fn server_invalidate_orca_cache_preserves_items_for_fast_refresh() {
    use std::time::Instant;
    let tmp = TempDir::new();
    let server = server_without_orca(&tmp);
    let mut cached = orca::parse_worktrees(&json!({"worktrees":[]}));
    cached.add_items(
        [json!({"botName":"b","items":[{"number":7,"title":"t","status":"in_progress"}]})]
            .into_iter(),
    );
    *server.cache.lock().unwrap() = Some((Instant::now(), cached));
    let before_gen = server
        .orca_generation
        .load(std::sync::atomic::Ordering::Acquire);
    server.invalidate_orca_cache();
    assert_eq!(
        server
            .orca_generation
            .load(std::sync::atomic::Ordering::Acquire),
        before_gen + 1
    );
    assert!(server.cache.lock().unwrap().is_none());
    use std::sync::atomic::Ordering;
    server.orca_refreshing.store(1, Ordering::Release);
    for refresh in [true, false] {
        let fallback = serde_json::to_value(server.orca(refresh)).unwrap();
        assert_eq!(fallback["items"][0]["number"], 7);
        assert_eq!(server.orca_refreshing.load(Ordering::Acquire), 1);
    }
    server.orca_refreshing.store(0, Ordering::Release);
    let resp = send_http(
        &server,
        "GET /api/snapshot?refresh=orca HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
    let body: Value = serde_json::from_str(resp.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["orca"]["available"], true);
    assert_eq!(body["orca"]["items"][0]["number"], 7);
    assert!(server.cache.lock().unwrap().is_none());
}

#[test]
fn cold_orca_fast_failure_does_not_fill_cache() {
    let tmp = TempDir::new();
    let server = server_without_orca(&tmp);
    let resp = send_http(
        &server,
        "GET /api/snapshot?refresh=orca HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 200 OK"));
    assert!(server.cache.lock().unwrap().is_none());
}

#[test]
fn orca_fast_failure_does_not_poison_healthy_cache_and_respects_in_flight_guard() {
    use std::{sync::atomic::Ordering, time::Instant};
    let tmp = TempDir::new();
    let server = server_without_orca(&tmp);
    let mut healthy = orca::parse_worktrees(&json!({"worktrees":[]}));
    healthy.add_items(
        [json!({"botName":"b","items":[{"number":11,"title":"keep","status":"in_progress"}]})]
            .into_iter(),
    );
    assert!(healthy.available);
    let cached_at = Instant::now();
    *server.cache.lock().unwrap() = Some((cached_at, healthy));

    // Failed fast refresh (--no-orca returns available=false) must not overwrite healthy cache.
    let resp = send_http(
        &server,
        "GET /api/snapshot?refresh=orca HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
    let body: Value = serde_json::from_str(resp.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["orca"]["available"], true);
    assert_eq!(body["orca"]["items"][0]["number"], 11);
    {
        let guard = server.cache.lock().unwrap();
        let (at, snap) = guard.as_ref().unwrap();
        assert_eq!(*at, cached_at);
        assert!(snap.available);
    }

    // While another refresh is in flight, orca_fast returns cached snapshot immediately.
    server.orca_refreshing.store(1, Ordering::Release);
    let busy = send_http(
        &server,
        "GET /api/snapshot?refresh=orca HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(busy.starts_with("HTTP/1.1 200 OK\r\n"));
    let busy_body: Value = serde_json::from_str(busy.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(busy_body["orca"]["available"], true);
    assert_eq!(busy_body["orca"]["items"][0]["number"], 11);
    assert_eq!(server.orca_refreshing.load(Ordering::Acquire), 1);
    server.orca_refreshing.store(0, Ordering::Release);
}

#[test]
fn unlock_and_controls_use_isolated_cooldowns_with_unlock_backoff() {
    let _lock = controls::CONTROL_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    controls::reset_approval_cooldown_for_test();
    controls::reset_unlock_cooldown_for_test();

    // /api/controls still enforces its own cooldown without blocking unlock.
    let denied = controls::run_serialized_approval_with(|| {
        Err(controls::ControlError::ApprovalDenied("cancelled".into()))
    });
    assert!(matches!(
        denied,
        Err(controls::ControlError::ApprovalDenied(_))
    ));
    assert!(matches!(
        controls::run_serialized_approval_with(|| Ok(())),
        Err(controls::ControlError::InFlight("approval cooldown active"))
    ));
    assert!(controls::run_serialized_unlock_approval_with(|| Ok(())).is_ok());
    controls::reset_approval_cooldown_for_test();
    controls::reset_unlock_cooldown_for_test();

    // Repeated unlock rejections escalate 30s -> 60s -> 120s -> 240s -> 300s (capped)
    // and never block /api/controls.
    for (idx, expected_secs) in [30u64, 60, 120, 240, 300, 300].into_iter().enumerate() {
        let streak = (idx + 1) as u32;
        let res = controls::run_serialized_unlock_approval_with(|| {
            Err(controls::ControlError::ApprovalDenied("cancelled".into()))
        });
        assert!(matches!(
            res,
            Err(controls::ControlError::ApprovalDenied(_))
        ));
        assert_eq!(controls::unlock_rejection_streak_for_test(), streak);
        let expected = std::time::Duration::from_secs(expected_secs);
        let min_expected = std::time::Duration::from_secs(expected_secs - 5);
        assert_eq!(controls::unlock_rejection_cooldown(streak), expected);
        let remaining = controls::unlock_cooldown_remaining_for_test().unwrap();
        assert!(
            remaining > min_expected && remaining <= expected,
            "expected ~{expected_secs}s cooldown, got {remaining:?}"
        );
        assert!(matches!(
            controls::run_serialized_unlock_approval_with(|| Ok(())),
            Err(controls::ControlError::InFlight("approval cooldown active"))
        ));
        assert!(controls::run_serialized_approval_with(|| Ok(())).is_ok());
        controls::reset_approval_cooldown_for_test();
        controls::clear_unlock_cooldown_deadline_for_test();
    }

    // Successful unlock resets streak to 0 and only cools down unlock, never /api/controls.
    assert!(controls::run_serialized_unlock_approval_with(|| Ok(())).is_ok());
    assert_eq!(controls::unlock_rejection_streak_for_test(), 0);
    assert!(matches!(
        controls::run_serialized_unlock_approval_with(|| Ok(())),
        Err(controls::ControlError::InFlight("approval cooldown active"))
    ));
    assert!(controls::run_serialized_approval_with(|| Ok(())).is_ok());

    controls::reset_approval_cooldown_for_test();
    controls::reset_unlock_cooldown_for_test();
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
        "http://127.0.0.1:7420",
        "http://[::1]:7420",
        "http://localhost:7420\r\nOrigin: http://localhost:7420",
    ] {
        assert_eq!(
            route(&format!("{request}\r\nOrigin: {origin}")),
            Err("403 Forbidden")
        );
    }
    for origin in ["http://localhost:7420", "http://LOCALHOST:7420"] {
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
    let parsed = server::read_wake(&header, &mut reader).unwrap();
    assert!(parsed.interrupt);
}

#[test]
fn wake_http_statuses_without_network() {
    let tmp = TempDir::new();
    let server = server_without_orca(&tmp);
    let (cookie, token) = bootstrap_session(&server);
    let auth = auth_headers(&cookie, &token);
    let request = |headers: &str, address: &str| {
        let body = json!({"address":address}).to_string();
        let wire = format!(
            "POST /api/wake HTTP/1.1\r\nHost: localhost\r\n{auth}{headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        send_http(&server, &wire)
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
    assert_eq!(
        route(&format!("{base}\r\n{action}\r\nOrigin: http://[::1]:9000")),
        Err("403 Forbidden")
    );
    let header = format!("{base}\r\n{action}\r\nOrigin: http://localhost:9000");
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
    let (cookie, token) = bootstrap_session(&server);
    let auth = auth_headers(&cookie, &token);
    let request = |body: &str, code: u16| -> io::Result<Value> {
        let wire = format!(
            "POST /api/boost HTTP/1.1\r\nHost: localhost\r\n{auth}X-Chain-Home-Action: boost\r\nContent-Length: {}\r\n\r\n{body}",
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
    assert_eq!(
        route(&format!(
            "{base}\r\n{action}\r\nOrigin: http://127.0.0.1:7420"
        )),
        Err("403 Forbidden")
    );
    let header = format!("{base}\r\n{action}\r\nOrigin: http://localhost:7420");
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
    let (cookie, token) = bootstrap_session(&server);
    let auth = auth_headers(&cookie, &token);
    let request = |body: &str, code: u16| -> io::Result<Value> {
        let wire = format!(
            "POST /api/modes HTTP/1.1\r\nHost: localhost\r\n{auth}X-Chain-Home-Action: modes\r\nContent-Length: {}\r\n\r\n{body}",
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

#[test]
fn controls_http_requires_action_local_origin_post_method_and_valid_json() -> io::Result<()> {
    let base = "POST /api/controls HTTP/1.1\r\nHost: localhost:7420";
    let action = "X-Chain-Home-Action: controls";
    for headers in [
        String::new(),
        "X-Chain-Home-Action: modes".into(),
        format!("{action}\r\n{action}"),
        format!("{action}\r\nOrigin: http://localhost.example"),
        format!("{action}\r\nOrigin: http://localhost:3000"),
        format!("{action}\r\nOrigin: http://localhost:7420\r\nOrigin: http://localhost:7420"),
    ] {
        assert_eq!(route(&format!("{base}\r\n{headers}")), Err("403 Forbidden"));
    }
    assert_eq!(
        route(&format!(
            "{base}\r\n{action}\r\nOrigin: http://127.0.0.1:7420"
        )),
        Err("403 Forbidden")
    );
    let header = format!("{base}\r\n{action}\r\nOrigin: http://localhost:7420");
    assert_eq!(route(&header), Ok((Route::Controls, false)));
    assert_eq!(
        route("GET /api/controls HTTP/1.1\r\nHost: localhost:7420"),
        Err("405 Method Not Allowed")
    );
    assert_eq!(
        route("HEAD /api/controls HTTP/1.1\r\nHost: localhost:7420"),
        Err("405 Method Not Allowed")
    );

    let tmp = TempDir::new();
    let server = server_without_orca(&tmp);
    let send = |wire: &str| -> io::Result<String> {
        let mut stream = io::Cursor::new(wire.as_bytes().to_vec());
        server.handle(&mut stream)?;
        let bytes = stream.into_inner();
        String::from_utf8(bytes[wire.len()..].to_vec()).map_err(io::Error::other)
    };
    let (cookie, token) = bootstrap_session(&server);
    let auth = auth_headers(&cookie, &token);
    let post = |headers: &str, body: &str| -> io::Result<String> {
        let wire = format!(
            "POST /api/controls HTTP/1.1\r\nHost: localhost\r\n{auth}{headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        send(&wire)
    };

    assert!(
        send("GET /api/controls HTTP/1.1\r\nHost: localhost\r\n\r\n")?.starts_with("HTTP/1.1 405")
    );
    assert!(post(
        "",
        r#"{"action":"set_quota_probes","disableClaudeProbe":true}"#
    )?
    .starts_with("HTTP/1.1 403"));
    assert!(post(
        "X-Chain-Home-Action: controls\r\nOrigin: http://evil.example\r\n",
        r#"{"action":"set_quota_probes","disableClaudeProbe":true}"#
    )?
    .starts_with("HTTP/1.1 403"));

    for bad_body in [
        "{",
        "{}",
        r#"{"action":"set_engine_model","engine":"codex","model":"claude-opus-5-6"}"#,
        r#"{"action":"set_engine_model","engine":"claude-opus","model":"gpt-9"}"#,
        r#"{"action":"set_engine_model","engine":"claude-opus","model":"claude-opus-5-6","extra":1}"#,
        r#"{"action":"set_quota_probes"}"#,
    ] {
        let resp = post(
            "X-Chain-Home-Action: controls\r\nContent-Type: application/json\r\n",
            bad_body,
        )?;
        assert!(
            resp.starts_with("HTTP/1.1 400"),
            "expected 400 for {bad_body}, got {resp}"
        );
    }

    // Offline snapshot must never include interactive controls.
    let offline = collect_snapshot(&tmp.0, &tmp.0, 0, snapshot_options(&tmp.0))?;
    assert!(serde_json::to_value(&offline)?.get("controls").is_none());

    // Content-Type validation on POST /api/controls (missing or non-JSON -> 415).
    let probe_body = r#"{"action":"set_quota_probes","disableClaudeProbe":true}"#;
    let missing_ct = post("X-Chain-Home-Action: controls\r\n", probe_body)?;
    assert!(
        missing_ct.starts_with("HTTP/1.1 415"),
        "expected 415 for missing Content-Type, got {missing_ct}"
    );
    let bad_ct = post(
        "X-Chain-Home-Action: controls\r\nContent-Type: text/plain\r\n",
        probe_body,
    )?;
    assert!(
        bad_ct.starts_with("HTTP/1.1 415"),
        "expected 415, got {bad_ct}"
    );
    assert!(server::read_controls(
        &format!(
            "POST /api/controls HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}",
            probe_body.len()
        ),
        &mut probe_body.as_bytes()
    )
    .is_ok());

    // Cooldown maps to HTTP 429 Too Many Requests with clear message.
    {
        let _lock = controls::CONTROL_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let req = serde_json::from_str(probe_body)?;
        for approve in [false, true] {
            controls::reset_approval_cooldown_for_test();
            let decision = controls::apply_control_with_approver(&server.mode_paths, &req, |_| {
                if approve {
                    Ok(())
                } else {
                    Err(controls::ControlError::ApprovalDenied("cancelled".into()))
                }
            });
            if approve {
                decision.expect("approve probe update");
            } else {
                assert!(matches!(
                    decision,
                    Err(controls::ControlError::ApprovalDenied(_))
                ));
            }
            let resp = post(
                "X-Chain-Home-Action: controls\r\nContent-Type: application/json\r\n",
                probe_body,
            )?;
            assert!(resp.starts_with("HTTP/1.1 429 Too Many Requests"), "{resp}");
            let json: Value = serde_json::from_str(resp.split_once("\r\n\r\n").unwrap().1)?;
            assert_eq!(json["error"], "approval cooldown active");
        }
        controls::reset_approval_cooldown_for_test();
    }
    Ok(())
}

#[test]
fn partition_ui_engines_computes_engine_pools_before_filtering_for_boost_overlay() -> io::Result<()>
{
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
    let (filtered, engine_pools_owned) = partition_ui_engines(rows);
    let filtered_names: Vec<&str> = filtered.iter().map(|r| r.engine_pool().0).collect();
    assert_eq!(filtered_names, vec!["claude-opus"]);
    assert!(engine_pools_owned
        .iter()
        .any(|(engine, pool)| engine == "claude" && pool == "anthropic"));

    let now_ts = crate::ledger::now();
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
    let mut pools = std::collections::BTreeMap::new();
    pools.insert(
        "anthropic".to_owned(),
        PoolStatus {
            pool: "anthropic".into(),
            ..Default::default()
        },
    );
    let borrowed: Vec<(&str, &str)> = engine_pools_owned
        .iter()
        .map(|(e, p)| (e.as_str(), p.as_str()))
        .collect();
    crate::allocate::overlay_live_occupancy_with_orca(
        &tmp.0,
        &mut pools,
        &ChainHomeConfig::default(),
        &OrcaSnapshot::default(),
        &boosts,
        &borrowed,
    )?;
    assert_eq!(pools["anthropic"].max_slots, Some(4));
    assert_eq!(pools["anthropic"].available_slots, Some(4));

    // Verify passing only filtered engines would miss the bare-engine boost.
    let mut filtered_pools = std::collections::BTreeMap::new();
    filtered_pools.insert(
        "anthropic".to_owned(),
        PoolStatus {
            pool: "anthropic".into(),
            ..Default::default()
        },
    );
    let filtered_borrowed: Vec<(&str, &str)> =
        filtered.iter().map(EngineRow::engine_pool).collect();
    crate::allocate::overlay_live_occupancy_with_orca(
        &tmp.0,
        &mut filtered_pools,
        &ChainHomeConfig::default(),
        &OrcaSnapshot::default(),
        &boosts,
        &filtered_borrowed,
    )?;
    assert_ne!(filtered_pools["anthropic"].max_slots, Some(4));
    Ok(())
}

mod security;
mod snapshot;

#[test]
fn cold_orca_fast_snapshot_does_not_satisfy_full_cache() {
    let tmp = TempDir::new();
    let server = server_without_orca(&tmp);
    let snap = orca::parse_worktrees(&json!({"worktrees":[]}));
    assert!(snap.available && snap.items_at.is_none());
    *server.cache.lock().unwrap() = Some((std::time::Instant::now(), snap));
    let full = server.orca(false);
    assert!(!full.available && full.items_at.is_some());
}

#[test]
fn fresh_worktrees_do_not_extend_expired_orca_items() {
    use std::time::{Duration, Instant};
    let tmp = TempDir::new();
    let server = server_without_orca(&tmp);
    let mut snap = orca::parse_worktrees(&json!({"worktrees":[]}));
    snap.items_at = Some(Instant::now() - Duration::from_secs(60));
    *server.cache.lock().unwrap() = Some((Instant::now(), snap));
    assert!(!server.orca(false).available);
}
