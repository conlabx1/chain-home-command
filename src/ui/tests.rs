use super::*;
use crate::{
    ledger::{append_event, write_active_run, WorkerRunSummary},
    test_support::TempDir,
};
use serde_json::{json, Value};
use server::{Server, SnapshotRefresh::*, Transport};
use std::time::{Duration, Instant};

fn route(header: &str) -> Result<(server::Route, bool), &'static str> {
    server::route_with_transport(header, Transport::Tcp)
}

pub(super) fn server_without_orca(tmp: &TempDir) -> server::Server {
    use clap::Parser;
    #[derive(Parser)]
    struct Options {
        #[command(flatten)]
        ui: UiArgs,
    }
    let ui = Options::parse_from(["ui", "--no-orca"]).ui;
    let mut server = Server::new(ui, tmp.0.clone()).unwrap();
    server.mode_paths = modes::ModePaths::isolated(&tmp.0);
    server.state_dir = tmp.0.clone();
    server
}

fn wire(server: &Server, transport: Transport, request: &str, status: u16) -> String {
    let mut stream = io::Cursor::new(request.as_bytes().to_vec());
    server
        .handle_with_transport(&mut stream, transport)
        .unwrap();
    let reply = String::from_utf8(stream.into_inner()[request.len()..].to_vec()).unwrap();
    assert!(
        reply.starts_with(&format!("HTTP/1.1 {status} ")),
        "{request:?}: {reply}"
    );
    reply
}

fn body(reply: &str) -> Value {
    serde_json::from_str(reply.split_once("\r\n\r\n").unwrap().1).unwrap()
}
pub(super) fn post(
    server: &Server,
    action: &str,
    headers: &str,
    data: &str,
    status: u16,
) -> String {
    let request = format!("POST /api/{action} HTTP/1.1\r\nHost: localhost\r\nX-Chain-Home-Action: {action}\r\n{headers}Content-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n\r\n{data}",data.len());
    wire(server, Transport::Tcp, &request, status)
}
pub(super) fn login(server: &Server) -> String {
    let nonce = server.open_nonce.issue().unwrap();
    let payload = json!({"method":"bootstrap","nonce":nonce}).to_string();
    let reply = post(server, "unlock", "", &payload, 200);
    assert!(reply.contains(&format!(
        "Set-Cookie: chain_home_session={}; HttpOnly; SameSite=Strict; Path=/\r\n",
        server.session_secret
    )));
    let result = body(&reply);
    assert_eq!(result, json!({"ok":true,"token":server.ui_token}));
    assert!(!post(server, "unlock", "", &payload, 403).contains("Set-Cookie"));
    format!(
        "Cookie: chain_home_session={}\r\nX-Chain-Home-Token: {}\r\n",
        server.session_secret, server.ui_token
    )
}

#[test]
fn header_limits_host_validation_and_methods() {
    for host in ["127.0.0.1", "LOCALHOST", "::1", "[::1]"] {
        assert!(auth::validate_loopback_host(host).is_ok());
    }
    for host in ["", "0.0.0.0", "::", "localhost.", "192.0.2.1"] {
        assert!(auth::validate_loopback_host(host).is_err());
    }
    for host in [
        "",
        "localhost.example",
        "localhost:",
        "127.0.0.1:65536",
        "[::1]:bad",
        "localhost:80@evil.example",
        "localhost\r\nHost: evil",
        "localhost:0",
        "[::1]:0",
        "localhost:007420",
    ] {
        assert_eq!(
            route(&format!("GET / HTTP/1.1\nHost: {host}")),
            Err("403 Forbidden")
        );
    }
    assert_eq!(route("GET / HTTP/1.0"), Err("403 Forbidden"));
    for line in ["HEAD /api/controls", "GET /api/unlock", "POST /", "PUT /"] {
        assert_eq!(
            route(&format!("{line} HTTP/1.1\nHost: localhost")),
            Err("405 Method Not Allowed")
        );
    }
    for bad in [
        "Host : localhost",
        " Host: localhost",
        "Bare",
        "X:\0",
        "X: a\rb",
        ": bad",
        &"X".repeat(8192),
    ] {
        let request = format!("GET / HTTP/1.1\r\n{bad}\r\n\r\n");
        assert!(auth::read_header(&mut request.as_bytes()).is_err());
    }
    let tmp = TempDir::new();
    let server = server_without_orca(&tmp);
    let reply = wire(
        &server,
        Transport::Tcp,
        "HEAD /health HTTP/1.0\nHost: [::1]:12\n\n",
        200,
    );
    assert!(reply.contains("Content-Length: 11\r\n") && reply.ends_with("\r\n\r\n"));
}

#[test]
fn origin_and_action_matrix() {
    for (line, allow_none) in [
        ("GET /api/policy", true),
        ("GET /api/snapshot", true),
        ("GET /api/snapshot?refresh=1", false),
        ("HEAD /api/snapshot?refresh=orca", false),
        ("POST /api/unlock", false),
        ("POST /api/wake", false),
        ("POST /api/boost", false),
        ("POST /api/modes", false),
        ("POST /api/controls", false),
    ] {
        let mut h = format!("{line} HTTP/1.1\r\nHost: localhost:7420");
        if let Some(action) = line.strip_prefix("POST /api/") {
            assert_eq!(route(&h), Err("403 Forbidden"));
            let extra = format!("\r\nX-Chain-Home-Action: {action}");
            assert!(route(&format!("{h}{extra}{extra}")).is_err());
            h.push_str(&extra);
        }
        assert!(route(&h).is_ok());
        assert!(route(&format!("{h}\r\nOrigin: http://localhost:7420\r\nReferer: http://localhost:7420/x\r\nSec-Fetch-Site: same-origin")).is_ok());
        assert_eq!(
            route(&format!("{h}\r\nSec-Fetch-Site: none")).is_ok(),
            allow_none
        );
        for bad in [
            "Origin: http://127.0.0.1:7420",
            "Origin: http://[::1]:7420",
            "Origin: http://localhost:3000",
            "Origin: http://localhost",
            "Origin: http://localhost:0",
            "Origin: http://evil.example",
            "Origin: http://localhost:7420\r\nOrigin: http://localhost:7420",
            "Referer: http://127.0.0.1:7420/",
            "Referer: http://evil.example/",
            "Referer: https://localhost:7420/",
            "Referer: http://localhost:3000/path",
            "Sec-Fetch-Site: cross-site",
            "Sec-Fetch-Site: same-site",
            "Sec-Fetch-Site: same-origin\r\nSec-Fetch-Site: cross-site",
        ] {
            assert_eq!(
                route(&format!("{h}\r\n{bad}")),
                Err("403 Forbidden"),
                "{line} {bad}"
            );
        }
    }
    for (q, r) in [
        ("", Cached),
        ("?refresh=orca", OrcaOnly),
        ("?refresh=1", Full),
    ] {
        assert_eq!(
            route(&format!(
                "GET /api/snapshot{q} HTTP/1.1\nHost: localhost\nOrigin: http://localhost:80"
            )),
            Ok((server::Route::Snapshot(r), false))
        );
    }
}

#[test]
fn credentials_are_private_single_use_and_server_specific() {
    let tmp = TempDir::new();
    let s = server_without_orca(&tmp);
    let other = server_without_orca(&tmp);
    for endpoint in ["/health", "/api/policy", "/api/snapshot"] {
        let get = format!("GET {endpoint} HTTP/1.1\nHost: localhost\n\n");
        let reply = wire(&s, Transport::Tcp, &get, 200);
        assert!(body(&reply).is_object() && !reply.contains(&s.ui_token));
        if endpoint == "/api/snapshot" {
            assert_eq!(body(&reply)["mode"], "live");
            assert!(body(&reply)["controls"].is_object());
        }
    }
    let nonce = s.open_nonce.issue().unwrap();
    for query in ["", &format!("?bootstrap={nonce}")] {
        let reply = wire(
            &s,
            Transport::Tcp,
            &format!("GET /{query} HTTP/1.1\nHost: localhost\n\n"),
            200,
        );
        for secret in [&nonce, &s.session_secret, &s.ui_token, &s.bootstrap_token] {
            assert!(secret.len() == 64 && secret.bytes().all(|c| c.is_ascii_hexdigit()));
            assert!(!reply.contains(secret));
        }
        assert!(!reply.contains("Set-Cookie:"));
        assert!(
            reply.contains("frame-ancestors 'none'") && reply.contains("Cache-Control: no-store")
        );
    }
    assert!(!s.open_nonce.consume_nonce("short"));
    assert!(!s.open_nonce.consume_nonce(&"g".repeat(64)));
    assert!(s.open_nonce.consume_nonce(&nonce));
    let expired = s.open_nonce.issue().unwrap();
    s.open_nonce.slot.lock().unwrap().as_mut().unwrap().1 -= Duration::from_secs(60);
    assert!(!s.open_nonce.consume_nonce(&expired));
    let h = login(&s);
    assert_eq!(h, login(&s));
    let foreign = login(&other);
    let (cookie, token) = h.split_once("\r\n").unwrap();
    for action in ["modes", "boost", "wake", "controls"] {
        for bad in [
            "",
            &foreign,
            token,
            &format!("{cookie}\r\n"),
            &format!("{h}{token}"),
            &format!("{cookie}\r\n{h}"),
            &format!("{h}Origin: http://evil.test\r\n"),
            &format!("{h}Sec-Fetch-Site: cross-site\r\n"),
        ] {
            let res = post(&s, action, bad, "{}", 403);
            assert_eq!(body(&res)["error"], "forbidden");
        }
    }
    assert!(auth::valid_session_cookie(
        "GET /\nCookie: extra=1; chain_home_session = abc ",
        "abc"
    ));
    for bad in [
        "chain_home_session",
        "chain_home_session; chain_home_session=abc",
        "chain_home_session=abc\x0b; a=b",
        "chain_home_session=abc; chain_home_session=abc",
    ] {
        assert!(!auth::valid_session_cookie(
            &format!("GET /\nCookie: {bad}"),
            "abc"
        ));
    }
    let token = json!({"method":"token","token":s.bootstrap_token}).to_string();
    assert_eq!(
        body(&post(&s, "unlock", "", &token, 200))["token"],
        s.ui_token
    );
    let wrong = r#"{"method":"token","token":"wrong"}"#;
    post(&s, "unlock", "", wrong, 403);
    for attempt in [token.as_str(), wrong] {
        let reply = post(&s, "unlock", "", attempt, 429);
        assert_eq!(body(&reply)["error"], "unlock cooldown active");
    }
}

#[test]
fn bounded_strict_json_and_challenge() {
    let tmp = TempDir::new();
    let s = server_without_orca(&tmp);
    let h = login(&s);
    for action in ["unlock", "controls", "modes", "boost", "wake"] {
        for header in [
            "",
            "Content-Length: 0",
            "Content-Length: +2",
            "Content-Length: 4097",
            "Content-Length: 2\nContent-Length: 2",
            "Content-Length: 2\nTransfer-Encoding: chunked",
            "Content-Length: 10",
        ] {
            let request = format!("POST /api/{action} HTTP/1.1\nHost: localhost\n{h}X-Chain-Home-Action: {action}\nContent-Type: application/json\n{header}\n\n{{}}");
            wire(&s, Transport::Tcp, &request, 400);
        }
        if matches!(action, "controls" | "unlock") {
            for (ct, status) in [
                ("", 415),
                ("Content-Type: text/plain\n", 415),
                (
                    "Content-Type: application/json\nContent-Type: application/json\n",
                    400,
                ),
            ] {
                let req = format!("POST /api/{action} HTTP/1.1\nHost: localhost\n{h}X-Chain-Home-Action: {action}\n{ct}Content-Length: 2\n\n{{}}");
                wire(&s, Transport::Tcp, &req, status);
            }
        }
        post(&s, action, &h, "{", 400);
    }
    for bad in [
        "{}",
        r#"{"action":"set_engine_model","engine":"codex","model":"claude-opus-5-6"}"#,
        r#"{"action":"set_engine_model","engine":"claude-opus","model":"gpt-9"}"#,
        r#"{"action":"set_engine_model","engine":"claude-opus","model":"claude-opus-5-6","extra":1}"#,
        r#"{"action":"set_quota_probes"}"#,
    ] {
        post(&s, "controls", &h, bad, 400);
    }
    for bad in ["12345", "1234567890123", "abc-12", "가나다", "abc\n12"] {
        let req = json!({"method":"macos_approval","challenge":bad});
        post(&s, "unlock", "", &req.to_string(), 400);
    }
    for good in ["abc123", "AABBcc112233"] {
        assert!(auth::valid_unlock_challenge(good));
        assert!(auth::unlock_dialog_summary(good).contains(good));
    }
    assert!(wake_request_default_interrupt());
    for bad in [
        "{}",
        "{\"address\":\"-option\"}",
        "{\"address\":\"dispatch:demo\",\"extra\":1}",
    ] {
        post(&s, "wake", &h, bad, 400);
    }
    for wake in [
        r#"{"address":"dispatch:demo"}"#,
        r#"{"address":"term_demo","interrupt":false}"#,
    ] {
        post(&s, "wake", &h, wake, 403);
    }
}

#[cfg(unix)]
#[test]
fn socket_transport_and_private_bootstrap_files() -> io::Result<()> {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let tmp = TempDir::new();
    let s = server_without_orca(&tmp);
    let uds = Transport::UnixSocket;
    let req = "POST /api/boost HTTP/1.1\nX-Chain-Home-Action: boost\nContent-Length: 21\n\n{\"action\":\"clearAll\"}";
    wire(&s, uds, req, 200);
    wire(&s, uds, &req.replace("Action: boost", "Action: modes"), 403);
    for bad in [
        "Origin: http://evil",
        "Referer: http://evil/",
        "Sec-Fetch-Site: cross-site",
    ] {
        wire(&s, uds, &format!("GET /health HTTP/1.1\n{bad}\n\n"), 403);
    }
    let run = tmp.0.join("run");
    let token = |v| auth::BootstrapTokenFile::create(&tmp.0, v);
    let first = token("old")?;
    let second = token("new")?;
    drop(first);
    let file = second.path().to_owned();
    assert_eq!(fs::read_to_string(&file)?, "new");
    assert_eq!(fs::metadata(&file)?.permissions().mode() & 0o777, 0o600);
    drop(second);
    assert!(!file.exists());
    symlink(tmp.0.join("other"), &file)?;
    assert!(token("bad").is_err());
    let url = "http://localhost:7420/#bootstrap=abc";
    let guard = auth::write_open_redirect_html(&tmp.0, url)?;
    let path = guard.path().to_owned();
    assert!(fs::read_to_string(&path)?.contains(url));
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    drop(guard);
    assert!(!path.exists());
    fs::remove_file(file)?;
    fs::remove_dir(&run)?;
    symlink(&tmp.0, &run)?;
    assert!(auth::write_open_redirect_html(&tmp.0, url).is_err());
    assert!(token("bad").is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn socket_path_stays_under_private_run_directory() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let temp = TempDir::new();
    let state = temp.0.join("state");
    let run = state.join("run");
    for invalid in [
        PathBuf::new(),
        "relative.sock".into(),
        run.join("../escape.sock"),
    ] {
        assert!(auth::validate_unix_socket_path(&state, &invalid).is_err());
        assert!(!run.exists());
    }
    let alias = temp.0.join("alias");
    fs::create_dir(&state).unwrap();
    symlink(&state, &alias).unwrap();
    assert!(auth::validate_unix_socket_path(&alias, &alias.join("run/custom.sock")).is_err());
    assert!(!run.exists());
    fs::create_dir(&run).unwrap();
    fs::set_permissions(&run, fs::Permissions::from_mode(0o755)).unwrap();
    auth::validate_unix_socket_path(&state, &run.join("custom.sock")).unwrap();
    assert_eq!(
        fs::metadata(&run).unwrap().permissions().mode() & 0o777,
        0o700
    );
    auth::validate_unix_socket_path(&state, &run.join("sub/custom.sock")).unwrap();
    symlink(&temp.0, run.join("outside")).unwrap();
    symlink(&run, run.join("inside")).unwrap();
    symlink(temp.0.join("missing"), run.join("link.sock")).unwrap();
    for path in [
        "/tmp/outside.sock".into(),
        run.join("../escape.sock"),
        run.join("outside/nested/custom.sock"),
        run.join("inside/custom.sock"),
        run.join("link.sock"),
        "relative.sock".into(),
        "".into(),
    ] {
        assert_eq!(
            auth::validate_unix_socket_path(&state, &path)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied,
            "{path:?}"
        );
    }
}

fn update<'a>(
    s: &'a Server,
    action: &'a str,
    key: &'a str,
) -> impl Fn(&str, u16) -> io::Result<Value> + 'a {
    let auth = login(s);
    move |data, status| {
        let reply = post(s, action, &auth, data, status);
        if status != 200 {
            return Ok(Value::Null);
        }
        let result = body(&reply);
        assert_eq!(result["ok"], true);
        Ok(result[key].clone())
    }
}

#[test]
fn boost_http_works_without_orca_and_rejects_invalid_actions() -> io::Result<()> {
    let tmp = TempDir::new();
    let server = server_without_orca(&tmp);
    let request = update(&server, "boost", "boosts");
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
    let snapshot = collect_snapshot(&tmp.0, &tmp.0, 0, Default::default())?;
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
fn modes_http_works_without_orca_validates_payload_and_fails_closed_on_corrupt_file(
) -> io::Result<()> {
    let tmp = TempDir::new();
    let server = server_without_orca(&tmp);
    fs::create_dir(&server.mode_paths.claude_home)?;
    fs::create_dir(&server.mode_paths.codex_home)?;
    let claude = server.mode_paths.claude_home.join("settings.json");
    let codex = server.mode_paths.codex_home.join("config.toml");
    let request = update(&server, "modes", "sessionModes");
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

    let snapshot = collect_snapshot(&tmp.0, &tmp.0, 0, Default::default())?;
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

#[test]
fn cached_orca_refresh_preserves_items_and_respects_ttl() {
    let tmp = TempDir::new();
    let server = server_without_orca(&tmp);
    assert!(!server.orca(OrcaOnly).available);
    assert!(server.cache.lock().unwrap().data.is_none());
    for (available, age, fresh) in [
        (true, 1, true),
        (true, 20, false),
        (false, 20, true),
        (false, 46, false),
    ] {
        let mut snap = orca::parse_worktrees(&json!({"worktrees":[]}));
        snap.add_items(std::iter::once(json!({"items":[{"number":42}]})));
        snap.available = available;
        snap.items_at = Some(Instant::now() - Duration::from_secs(age));
        server.cache.lock().unwrap().data = Some(snap);
        let items =
            |mode| serde_json::to_value(server.orca(mode)).unwrap()["items"][0]["number"] == 42;
        let guard = server.refreshing.lock().unwrap();
        assert!(items(Full) && items(Cached) && items(OrcaOnly));
        drop(guard);
        assert!(items(OrcaOnly));
        assert_eq!(items(Cached), fresh);
        server.invalidate_orca_cache();
        assert_eq!(items(OrcaOnly), fresh);
        assert!(!items(Full));
    }
}

#[test]
#[cfg(unix)]
fn unix_socket_is_private_and_cleaned_up() -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    // Keep the path within the platform socket length limit.
    let root = std::env::temp_dir().join(format!("ch{:08x}", rand::random::<u32>()));
    fs::create_dir(&root)?;
    let tmp = TempDir(root);
    let path = crate::ipc::default_socket_path(&tmp.0);
    auth::validate_unix_socket_path(&tmp.0, &path)?;
    let socket = crate::ipc::UnixSocketServer::bind(&path)?;
    assert_eq!(fs::metadata(&path)?.mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(tmp.0.join("run"))?.mode() & 0o777, 0o700);
    drop(socket);
    assert!(!path.exists());
    Ok(())
}

mod snapshot;
