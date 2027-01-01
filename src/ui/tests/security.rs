use super::*;

#[test]
fn post_actions_enforce_same_port_origin_referer_and_sec_fetch_site() {
    for (path, action, expected) in [
        ("/api/unlock", "unlock", Route::Unlock),
        ("/api/wake", "wake", Route::Wake),
        ("/api/boost", "boost", Route::Boost),
        ("/api/modes", "modes", Route::Modes),
        ("/api/controls", "controls", Route::Controls),
    ] {
        let base = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:47821\r\nX-Chain-Home-Action: {action}"
        );
        assert_eq!(route(&base), Ok((expected, false)));
        assert_eq!(
            route(&format!(
                "{base}\r\nOrigin: http://localhost:47821\r\nReferer: http://127.0.0.1:47821/\r\nSec-Fetch-Site: same-origin"
            )),
            Ok((match action {
                "unlock" => Route::Unlock,
                "wake" => Route::Wake,
                "boost" => Route::Boost,
                "modes" => Route::Modes,
                _ => Route::Controls,
            }, false))
        );
        for bad in [
            "Origin: http://127.0.0.1:3000",
            "Origin: http://127.0.0.1",
            "Origin: http://127.0.0.1:0",
            "Referer: http://127.0.0.1:3000/page",
            "Referer: http://evil.example/page",
            "Referer: https://127.0.0.1:47821/",
            "Sec-Fetch-Site: cross-site",
            "Sec-Fetch-Site: same-site",
            "Sec-Fetch-Site: none",
            "Sec-Fetch-Site: same-origin\r\nSec-Fetch-Site: cross-site",
        ] {
            assert_eq!(
                route(&format!("{base}\r\n{bad}")),
                Err("403 Forbidden"),
                "expected 403 for {path} with {bad}"
            );
        }
    }
}

#[test]
fn snapshot_and_refresh_enforce_fetch_metadata_and_same_port() {
    for (query, expected) in [
        ("refresh=1", SnapshotRefresh::Full),
        ("refresh=orca", SnapshotRefresh::OrcaOnly),
    ] {
        let base_refresh = format!("GET /api/snapshot?{query} HTTP/1.1\r\nHost: localhost:7420");
        assert_eq!(route(&base_refresh), Ok((Route::Snapshot(expected), false)));
        assert_eq!(
            route(&format!(
                "{base_refresh}\r\nOrigin: http://127.0.0.1:7420\r\nReferer: http://localhost:7420/\r\nSec-Fetch-Site: same-origin"
            )),
            Ok((Route::Snapshot(expected), false))
        );
        for bad in [
            "Sec-Fetch-Site: cross-site",
            "Sec-Fetch-Site: same-site",
            "Sec-Fetch-Site: none",
            "Origin: http://evil.example",
            "Origin: http://localhost:3000",
            "Referer: http://evil.example/",
            "Referer: http://localhost:3000/",
        ] {
            assert_eq!(
                route(&format!("{base_refresh}\r\n{bad}")),
                Err("403 Forbidden"),
                "expected 403 for {query} with {bad}"
            );
        }
    }

    let base_plain = "GET /api/snapshot HTTP/1.1\r\nHost: localhost:7420";
    assert_eq!(
        route(base_plain),
        Ok((Route::Snapshot(SnapshotRefresh::Cached), false))
    );
    assert_eq!(
        route(&format!("{base_plain}\r\nSec-Fetch-Site: same-origin")),
        Ok((Route::Snapshot(SnapshotRefresh::Cached), false))
    );
    assert_eq!(
        route(&format!("{base_plain}\r\nSec-Fetch-Site: none")),
        Ok((Route::Snapshot(SnapshotRefresh::Cached), false))
    );
    for bad in [
        "Sec-Fetch-Site: cross-site",
        "Sec-Fetch-Site: same-site",
        "Origin: http://localhost:3000",
        "Origin: http://evil.example",
        "Referer: http://evil.example/",
        "Referer: http://localhost:3000/",
    ] {
        assert_eq!(
            route(&format!("{base_plain}\r\n{bad}")),
            Err("403 Forbidden"),
            "expected 403 for plain snapshot with {bad}"
        );
    }
    assert_eq!(
        route(
            "HEAD /api/snapshot?refresh=1 HTTP/1.1\r\nHost: localhost:7420\r\nSec-Fetch-Site: none"
        ),
        Err("403 Forbidden")
    );
    assert_eq!(
        route(
            "HEAD /api/snapshot?refresh=orca HTTP/1.1\r\nHost: localhost:7420\r\nSec-Fetch-Site: none"
        ),
        Err("403 Forbidden")
    );
    assert_eq!(
        route("GET /api/snapshot HTTP/1.1\r\nHost: localhost\r\nOrigin: http://127.0.0.1:80"),
        Ok((Route::Snapshot(SnapshotRefresh::Cached), false))
    );
    for bad_host in ["localhost:0", "[::1]:0", "localhost:007420"] {
        assert_eq!(
            route(&format!("GET / HTTP/1.1\r\nHost: {bad_host}")),
            Err("403 Forbidden"),
            "expected 403 for host {bad_host}"
        );
    }
}

#[test]
fn cookie_and_bootstrap_parsers_reject_duplicates_and_bad_paths() {
    let secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let ok = format!("GET / HTTP/1.1\r\nCookie: other=1; chain_home_session={secret}");
    assert!(auth::valid_session_cookie(&ok, secret));
    let dup_entry = format!(
        "GET / HTTP/1.1\r\nCookie: chain_home_session={secret}; chain_home_session={secret}"
    );
    assert!(!auth::valid_session_cookie(&dup_entry, secret));
    let dup_header =
        format!("GET / HTTP/1.1\r\nCookie: other=1\r\nCookie: chain_home_session={secret}");
    assert!(!auth::valid_session_cookie(&dup_header, secret));
    assert!(!auth::valid_session_cookie("GET / HTTP/1.1", secret));

    assert_eq!(
        auth::extract_bootstrap_query("/?bootstrap=abcd"),
        Some("abcd")
    );
    assert_eq!(
        auth::extract_bootstrap_query("/?p=1&bootstrap=abcd"),
        Some("abcd")
    );
    assert_eq!(auth::extract_bootstrap_query("/other?bootstrap=abcd"), None);
    assert_eq!(
        auth::extract_bootstrap_query("/?bootstrap=ab&bootstrap=cd"),
        None
    );
    assert_eq!(auth::extract_bootstrap_query("/?bootstrap=xyz"), None);
    assert_eq!(auth::extract_bootstrap_query("/?bootstrap="), None);
    assert_eq!(auth::extract_bootstrap_query("/?p=1"), None);
}

#[cfg(unix)]
#[test]
fn unix_socket_transport_allows_local_ipc_and_checks_action_header() {
    use super::server::{route_with_transport, Transport};
    assert_eq!(
        route_with_transport("GET /health HTTP/1.1", Transport::UnixSocket),
        Ok((Route::Health, false))
    );
    assert_eq!(
        route_with_transport("GET /api/policy HTTP/1.1", Transport::UnixSocket),
        Ok((Route::Policy, false))
    );
    assert_eq!(
        route_with_transport("POST /api/boost HTTP/1.1", Transport::UnixSocket),
        Err("403 Forbidden")
    );
    assert_eq!(
        route_with_transport(
            "POST /api/boost HTTP/1.1\r\nX-Chain-Home-Action: boost",
            Transport::UnixSocket
        ),
        Ok((Route::Boost, false))
    );
    assert_eq!(
        route_with_transport(
            "POST /api/boost HTTP/1.1\r\nX-Chain-Home-Action: boost\r\nOrigin: http://127.0.0.1:47821\r\nSec-Fetch-Site: same-origin",
            Transport::UnixSocket
        ),
        Ok((Route::Boost, false))
    );
    for bad in [
        "Sec-Fetch-Site: cross-site",
        "Sec-Fetch-Site: same-site",
        "Origin: http://evil.example",
        "Referer: http://evil.example/",
        "Origin: https://127.0.0.1:47821",
    ] {
        assert_eq!(
            route_with_transport(
                &format!("POST /api/boost HTTP/1.1\r\nX-Chain-Home-Action: boost\r\n{bad}"),
                Transport::UnixSocket
            ),
            Err("403 Forbidden"),
            "expected 403 for UDS request with {bad}"
        );
        assert_eq!(
            route_with_transport(
                &format!("GET /api/policy HTTP/1.1\r\n{bad}"),
                Transport::UnixSocket
            ),
            Err("403 Forbidden"),
            "expected 403 for UDS GET request with {bad}"
        );
    }
    assert_eq!(
        route("GET /api/policy HTTP/1.1\r\nHost: localhost:7420\r\nSec-Fetch-Site: cross-site"),
        Err("403 Forbidden")
    );
}
