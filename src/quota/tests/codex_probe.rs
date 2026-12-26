use super::*;
use crate::config::QuotaConfig;
use crate::quota::codex_probe::{
    apply_codex_rpc_usage, probe_codex_app_server_usage, probe_codex_app_server_usage_with,
    CODEX_CACHE_TTL_SEC,
};
use crate::quota::probes::ProbeOutcome;

#[test]
fn codex_rpc_parses_camel_case_and_snake_case_payloads() {
    let time = 1_700_000_000_i64;
    let camel = json!({
        "rateLimits": {
            "primary": {
                "usedPercent": 28.5,
                "windowDurationMins": 300,
                "resetsAt": time + 7_200
            },
            "secondary": {
                "usedPercent": 45.0,
                "windowDurationMins": 10_080,
                "resetsAt": time + 300_000
            }
        }
    });
    let mut store = QuotaStore::default();
    assert_eq!(
        apply_codex_rpc_usage(&camel, &mut store, time),
        ProbeOutcome::Updated
    );
    let openai = &store.pools["openai"];
    assert_eq!(openai.source, "codex-app-server");
    assert_eq!(openai.updated_at, time);
    assert_eq!(openai.note, "");
    assert_eq!(openai.five_hour_remaining, Some(71.5));
    assert_eq!(openai.weekly_remaining, Some(55.0));
    assert_eq!(openai.remaining_percent, Some(55.0));
    assert_eq!(openai.five_hour_resets_at, Some(time + 7_200));
    assert_eq!(openai.weekly_resets_at, Some(time + 300_000));
    assert_eq!(openai.five_hour_window_sec, Some(18_000));
    assert_eq!(openai.weekly_window_sec, Some(604_800));
    assert_eq!(openai.resets_at, Some(time + 7_200));

    // Re-applying identical payload at same timestamp is Unchanged.
    assert_eq!(
        apply_codex_rpc_usage(&camel, &mut store, time),
        ProbeOutcome::Unchanged
    );

    // snake_case weekly-only Business plan payload.
    let snake = json!({
        "rateLimits": {
            "primary": {
                "used_percent": 35,
                "window_minutes": 10_080,
                "resets_at": time + 400_000
            }
        }
    });
    let mut biz = QuotaStore::default();
    assert_eq!(
        apply_codex_rpc_usage(&snake, &mut biz, time),
        ProbeOutcome::Updated
    );
    let entry = &biz.pools["openai"];
    assert_eq!(entry.five_hour_remaining, None);
    assert_eq!(entry.weekly_remaining, Some(65.0));
    assert_eq!(entry.remaining_percent, Some(65.0));
    assert_eq!(entry.weekly_window_sec, Some(604_800));
    assert_eq!(entry.weekly_resets_at, Some(time + 400_000));
}

#[test]
fn codex_rpc_falls_back_to_rate_limits_by_limit_id_and_strips_pii() {
    let time = 1_700_000_000_i64;
    let by_key = json!({
        "rateLimitsByLimitId": {
            "codex": {
                "limitId": "codex",
                "planType": "pro",
                "email": "secret@example.com",
                "org": "secret-org",
                "accountId": "acct_12345",
                "credits": { "balance": 99.5, "hasCredits": true },
                "primary": {
                    "usedPercent": 20,
                    "windowDurationMins": 300,
                    "resetsAt": time + 3_600
                }
            }
        }
    });
    let mut store = QuotaStore::default();
    assert_eq!(
        apply_codex_rpc_usage(&by_key, &mut store, time),
        ProbeOutcome::Updated
    );
    assert_eq!(store.pools["openai"].five_hour_remaining, Some(80.0));
    assert_eq!(store.pools["openai"].source, "codex-app-server");

    let serialized = serde_json::to_string(&store).unwrap();
    for secret in [
        "secret@example.com",
        "secret-org",
        "acct_12345",
        "99.5",
        "credits",
        "balance",
        "planType",
    ] {
        assert!(!serialized.contains(secret), "leaked {secret}");
    }

    // Also resolves via limitId == "codex" when map key differs.
    let by_field = json!({
        "rateLimitsByLimitId": {
            "other": {
                "limitId": "other-model",
                "primary": { "usedPercent": 99, "resetsAt": time + 3_600 }
            },
            "default": {
                "limitId": "codex",
                "secondary": { "usedPercent": 12, "resetsAt": time + 50_000 }
            }
        }
    });
    let mut store2 = QuotaStore::default();
    assert_eq!(
        apply_codex_rpc_usage(&by_field, &mut store2, time),
        ProbeOutcome::Updated
    );
    assert_eq!(store2.pools["openai"].weekly_remaining, Some(88.0));
}

#[test]
fn codex_rpc_skips_expired_respects_manual_and_replaces_limit_fallback() {
    let time = 1_700_000_000_i64;
    let mixed = json!({
        "rateLimits": {
            "primary": {
                "usedPercent": 90,
                "windowDurationMins": 300,
                "resetsAt": time - 10
            },
            "secondary": {
                "usedPercent": 25,
                "windowDurationMins": 10_080,
                "resetsAt": time + 100_000
            }
        }
    });
    let mut store = QuotaStore::default();
    assert_eq!(
        apply_codex_rpc_usage(&mixed, &mut store, time),
        ProbeOutcome::Updated
    );
    assert_eq!(store.pools["openai"].five_hour_remaining, None);
    assert_eq!(store.pools["openai"].weekly_remaining, Some(75.0));

    // All windows expired -> Failed.
    let all_expired = json!({
        "rateLimits": {
            "primary": { "usedPercent": 50, "resetsAt": time }
        }
    });
    assert_eq!(
        apply_codex_rpc_usage(&all_expired, &mut QuotaStore::default(), time),
        ProbeOutcome::Failed
    );

    // Active manual override is preserved and probe skips execution.
    let mut manual = PoolCache::new("manual", time - 30);
    manual.remaining_percent = Some(42.0);
    let mut manual_store = QuotaStore::default();
    manual_store.pools.insert("openai".into(), manual.clone());
    assert_eq!(
        apply_codex_rpc_usage(&mixed, &mut manual_store, time),
        ProbeOutcome::Unchanged
    );
    assert_eq!(manual_store.pools["openai"], manual);
    let mut called = false;
    assert!(!probe_codex_app_server_usage_with(
        &mut manual_store,
        time,
        false,
        || {
            called = true;
            Some(mixed.clone())
        }
    ));
    assert!(!called);

    // Newer live reading replaces limit-fallback cooldown.
    let mut fallback = PoolCache::new("limit-fallback", time - 10);
    fallback.remaining_percent = Some(0.0);
    fallback.cooldown_until = Some(time + 1_800);
    let mut fb_store = QuotaStore::default();
    fb_store.pools.insert("openai".into(), fallback);
    assert!(probe_codex_app_server_usage_with(
        &mut fb_store,
        time,
        false,
        || Some(mixed.clone())
    ));
    assert_eq!(fb_store.pools["openai"].source, "codex-app-server");
    assert_eq!(fb_store.pools["openai"].cooldown_until, None);
    assert_eq!(fb_store.pools["openai"].remaining_percent, Some(75.0));
}

#[test]
fn codex_probe_clears_stale_orca_codex_under_disable_claude_probe_and_tracks_backoff() {
    let dir = TempDir::new();
    let time = 1_700_000_000_i64;
    let mut store = QuotaStore::default();
    let mut stale_orca = PoolCache::new("orca-codex", time - STALE_PROBE_SEC - 60);
    stale_orca.remaining_percent = Some(30.0);
    stale_orca.resets_at = Some(time + 3_600);
    store.pools.insert("openai".into(), stale_orca);

    // With disable_claude_probe = true, codex_disabled stays false.
    let cfg = QuotaConfig {
        disable_claude_probe: true,
        disable_orca_quota_probe: false,
        disable_codex_probe: false,
    };
    assert_eq!(probe_flags_with(&cfg, |_| None), (true, true, false));

    let payload = json!({
        "rateLimits": {
            "primary": { "usedPercent": 15, "windowDurationMins": 300, "resetsAt": time + 7_200 }
        }
    });
    assert!(probe_codex_app_server_usage_with(
        &mut store,
        time,
        false,
        || Some(payload.clone())
    ));
    let statuses = store
        .clone()
        .statuses(&BTreeMap::new(), &dir.0, time)
        .unwrap();
    assert_eq!(statuses["openai"].source, "codex-app-server");
    assert_eq!(statuses["openai"].remaining_percent, Some(85.0));
    assert!(!statuses["openai"].stale);

    // Fresh codex-app-server skips re-probing when !force_refresh.
    let mut called = false;
    assert!(!probe_codex_app_server_usage_with(
        &mut store,
        time + CODEX_CACHE_TTL_SEC - 1,
        false,
        || {
            called = true;
            Some(payload)
        }
    ));
    assert!(!called);

    // Backoff after failure marks aged codex-app-server reading stale past CODEX_CACHE_TTL_SEC.
    let later = time + CODEX_CACHE_TTL_SEC + 10;
    assert!(probe_codex_app_server_usage_with(
        &mut store,
        later,
        false,
        || None
    ));
    assert!(store.probe_backoff_until["codex-probe"] > later);
    let stale_statuses = store.statuses(&BTreeMap::new(), &dir.0, later).unwrap();
    assert!(stale_statuses["openai"].stale);
    assert!(stale_statuses["openai"].probe_backoff_until.is_some());
}

#[test]
fn disable_codex_probe_and_env_override_skip_probing() {
    let dir = TempDir::new();
    let cfg = QuotaConfig {
        disable_claude_probe: false,
        disable_orca_quota_probe: false,
        disable_codex_probe: true,
    };
    assert_eq!(probe_flags_with(&cfg, |_| None), (false, false, true));
    assert_eq!(
        probe_flags_with(&QuotaConfig::default(), |k| {
            (k == "CHAIN_HOME_DISABLE_CODEX_QUOTA_PROBE").then(|| "1".into())
        }),
        (false, false, true)
    );

    let mut store = QuotaStore::default();
    assert!(!probe_codex_app_server_usage(
        &dir.0,
        &dir.0,
        &mut store,
        1_700_000_000,
        true,
        false,
    ));
    assert!(store.pools.is_empty());
    assert!(store.probe_backoff_until.is_empty());
}

#[test]
fn stale_orca_codex_is_unstuck_by_valid_codex_session_when_orca_disabled() -> io::Result<()> {
    let state = TempDir::new();
    let homes_dir = TempDir::new();
    let codex_home = homes_dir.0.join("codex");
    let claude_home = homes_dir.0.join("claude");
    fs::create_dir_all(codex_home.join("sessions"))?;
    fs::create_dir_all(&claude_home)?;

    let time = now();
    let stale_ts = time - STALE_PROBE_SEC - 120;
    let mut stale_orca = PoolCache::new("orca-codex", stale_ts);
    stale_orca.remaining_percent = Some(25.0);
    stale_orca.resets_at = Some(time + 3_600);
    let mut agy = PoolCache::new("agy-usage", time - 10);
    agy.remaining_percent = Some(90.0);
    agy.resets_at = Some(time + 3_600);
    QuotaStore::update(&state.0, |s| {
        s.pools.insert("openai".into(), stale_orca.clone());
        s.pools.insert("agy-gemini".into(), agy.clone());
        s.pools.insert("agy-3p".into(), agy.clone());
    })?;

    // Local codex-session has an OLDER timestamp than stale_orca, yet unexpired valid window.
    fs::write(
        codex_home.join("sessions/rollout-unstick.jsonl"),
        json!({
            "timestamp": stale_ts - 60,
            "payload": {"rate_limits": {"primary": {"used_percent": 10, "resets_at": time + 7_200}}}
        })
        .to_string(),
    )?;

    let statuses = inspect_pools_with_flags(
        &state.0,
        &state.0,
        &BTreeMap::new(),
        ProbeOptions {
            refresh: true,
            probe_orca: false,
            claude_disabled: true,
            orca_quota_disabled: true,
            codex_disabled: true,
            homes: (codex_home.clone(), claude_home.clone()),
        },
    )?;
    assert_eq!(statuses["openai"].source, "codex-session");
    assert_eq!(statuses["openai"].remaining_percent, Some(90.0));
    assert!(!statuses["openai"].stale);

    // When orca_quota_disabled is false, older session does NOT override stale orca-codex.
    let kept = inspect_pools_with_flags(
        &state.0,
        &state.0,
        &BTreeMap::new(),
        ProbeOptions {
            refresh: true,
            probe_orca: false,
            claude_disabled: false,
            orca_quota_disabled: false,
            codex_disabled: true,
            homes: (codex_home, claude_home),
        },
    )?;
    assert_eq!(kept["openai"].source, "orca-codex");
    assert!(kept["openai"].stale);
    Ok(())
}

#[cfg(unix)]
#[test]
fn codex_rpc_stdio_handshake_handles_notifications_errors_and_timeouts() -> io::Result<()> {
    use crate::quota::codex_probe::query_codex_rpc_with_exe;
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new();
    let codex_home = dir.0.join("codex-home");
    fs::create_dir_all(&codex_home)?;

    let ok_script = dir.0.join("fake-codex-ok.sh");
    fs::write(
        &ok_script,
        r#"#!/bin/sh
if [ "$1" != "app-server" ] || [ -z "$CODEX_HOME" ]; then exit 2; fi
read -r line1
printf '%s\n' '{"jsonrpc":"2.0","method":"status","params":{"ready":false}}'
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"codex"}}}'
read -r line2
read -r line3
printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"rateLimits":{"primary":{"usedPercent":18,"windowDurationMins":300,"resetsAt":2000000000}}}}'
sleep 5
"#,
    )?;
    fs::set_permissions(&ok_script, fs::Permissions::from_mode(0o755))?;
    let val = query_codex_rpc_with_exe(&ok_script, &dir.0, &codex_home, Duration::from_secs(3))
        .expect("rpc result");
    assert_eq!(val["rateLimits"]["primary"]["usedPercent"], 18);

    // Error response fails cleanly.
    let err_script = dir.0.join("fake-codex-err.sh");
    fs::write(
        &err_script,
        r#"#!/bin/sh
read -r _
printf '%s\n' '{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"boom"}}'
"#,
    )?;
    fs::set_permissions(&err_script, fs::Permissions::from_mode(0o755))?;
    assert!(
        query_codex_rpc_with_exe(&err_script, &dir.0, &codex_home, Duration::from_secs(2))
            .is_none()
    );

    // Hanging peer hits deadline cleanly without stalling.
    let hang_script = dir.0.join("fake-codex-hang.sh");
    fs::write(&hang_script, "#!/bin/sh\nsleep 10\n")?;
    fs::set_permissions(&hang_script, fs::Permissions::from_mode(0o755))?;
    let start = Instant::now();
    assert!(query_codex_rpc_with_exe(
        &hang_script,
        &dir.0,
        &codex_home,
        Duration::from_millis(250)
    )
    .is_none());
    assert!(start.elapsed() < Duration::from_secs(2));
    Ok(())
}

#[cfg(unix)]
#[test]
fn codex_rpc_isolates_missing_home_kills_grandchildren_and_sends_pkg_version() -> io::Result<()> {
    use crate::quota::codex_probe::query_codex_rpc_with_exe;
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new();
    let marker = dir.0.join("invoked");
    let captured_init = dir.0.join("init.json");
    let codex_home = dir.0.join("real-codex-home");
    let missing_home = dir.0.join("does-not-exist-home");
    fs::create_dir_all(&codex_home)?;

    let ok_script = dir.0.join("fake-codex-capture.sh");
    fs::write(
        &ok_script,
        format!(
            "#!/bin/sh\nprintf '%s' \"$CODEX_HOME\" > '{}'\nread -r line1\nprintf '%s' \"$line1\" > '{}'\nprintf '%s\\n' '{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{}}}}'\nread -r _\nread -r _\nprintf '%s\\n' '{{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{{\"rateLimits\":{{\"primary\":{{\"usedPercent\":10,\"windowDurationMins\":300,\"resetsAt\":2000000000}}}}}}}}'\n",
            marker.display(),
            captured_init.display(),
        ),
    )?;
    fs::set_permissions(&ok_script, fs::Permissions::from_mode(0o755))?;

    // Missing codex_home returns None early without running stub or inheriting host CODEX_HOME.
    assert!(
        query_codex_rpc_with_exe(&ok_script, &dir.0, &missing_home, Duration::from_secs(2))
            .is_none()
    );
    assert!(
        !marker.exists(),
        "stub must not run when codex_home is missing"
    );

    // Existing codex_home passes CODEX_HOME and sends env!("CARGO_PKG_VERSION").
    let val = query_codex_rpc_with_exe(&ok_script, &dir.0, &codex_home, Duration::from_secs(2))
        .expect("rpc result");
    assert_eq!(val["rateLimits"]["primary"]["usedPercent"], 10);
    assert_eq!(
        fs::read_to_string(&marker)?,
        codex_home.to_string_lossy().as_ref()
    );
    let init_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&captured_init)?).unwrap();
    assert_eq!(
        init_json["params"]["clientInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );

    // Wrapper spawning background sleep inheriting stdout is killed as a process group on timeout.
    let pid_file = dir.0.join("grandchild.pid");
    let tree_script = dir.0.join("fake-codex-tree.sh");
    fs::write(
        &tree_script,
        format!(
            "#!/bin/sh\nsleep 10 &\necho $! > '{}'\nwait\n",
            pid_file.display()
        ),
    )?;
    fs::set_permissions(&tree_script, fs::Permissions::from_mode(0o755))?;
    let start = Instant::now();
    assert!(query_codex_rpc_with_exe(
        &tree_script,
        &dir.0,
        &codex_home,
        Duration::from_millis(250)
    )
    .is_none());
    assert!(start.elapsed() < Duration::from_secs(3));
    if let Ok(pid_str) = fs::read_to_string(&pid_file) {
        let pid = pid_str.trim();
        if !pid.is_empty() {
            std::thread::sleep(Duration::from_millis(50));
            let alive = std::process::Command::new("/bin/kill")
                .args(["-0", pid])
                .status()
                .is_ok_and(|s| s.success());
            assert!(!alive, "grandchild sleep pid {pid} should be terminated");
        }
    }
    Ok(())
}

#[test]
fn codex_probe_rejects_future_skewed_updated_at() {
    let time = 1_700_000_000_i64;
    let mut store = QuotaStore::default();
    let mut future = PoolCache::new("codex-app-server", time + 3_600);
    future.remaining_percent = Some(50.0);
    future.resets_at = Some(time + 7_200);
    store.pools.insert("openai".into(), future);

    let payload = json!({
        "rateLimits": {
            "primary": { "usedPercent": 20, "windowDurationMins": 300, "resetsAt": time + 7_200 }
        }
    });
    let mut called = false;
    assert!(probe_codex_app_server_usage_with(
        &mut store,
        time,
        false,
        || {
            called = true;
            Some(payload)
        }
    ));
    assert!(called, "future updated_at must not be treated as fresh");
    assert_eq!(store.pools["openai"].updated_at, time);
    assert_eq!(store.pools["openai"].remaining_percent, Some(80.0));
}
