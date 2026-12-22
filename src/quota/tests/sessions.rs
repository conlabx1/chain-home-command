use super::*;

#[test]
fn session_cache_reuses_results_until_expiry_and_force_replaces_them() -> io::Result<()> {
    let home = TempDir::new();
    let homes = (home.0.join("codex"), home.0.join("claude"));
    let codex = homes.0.join("sessions");
    let claude = homes.1.join("projects");
    fs::create_dir_all(&codex)?;
    fs::create_dir_all(&claude)?;
    let cache = Mutex::new(SessionCache::new());
    let read = |refresh| session_readings(&cache, homes.clone(), 100, refresh);
    assert_eq!(read(false), (None, vec![]));
    let log = codex.join("rollout-test.jsonl");
    fs::write(&log, r#"{"rate_limits":{"primary":{"used_percent":25}}}"#)?;
    fs::write(
        claude.join("test.jsonl"),
        r#"{"error":"rate_limit","quotaLimits":{"status":"rejected","resetsAt":800}}"#,
    )?;
    assert_eq!(read(false), (None, vec![]));
    let refreshed = read(true);
    assert_eq!(
        refreshed.0.as_ref().and_then(|v| v.remaining_percent),
        Some(75.0)
    );
    assert_eq!(refreshed.1.len(), 1);
    fs::write(log, r#"{"rate_limits":{"primary":{"used_percent":40}}}"#)?;
    assert_eq!(read(false), refreshed);
    cache
        .lock()
        .expect("cache")
        .get_mut(&homes)
        .expect("entry")
        .0 = Instant::now() - Duration::from_secs(30);
    assert_eq!(read(false).0.and_then(|v| v.remaining_percent), Some(60.0));
    Ok(())
}

#[test]
fn session_cache_evicts_the_oldest_of_nine_home_pairs() {
    let home = TempDir::new();
    let cache = Mutex::new(SessionCache::new());
    let key = |i: usize| {
        (
            home.0.join((i / 3).to_string()),
            home.0.join((i % 3).to_string()),
        )
    };
    for i in 0..8 {
        session_readings(&cache, key(i), 100, false);
    }
    cache
        .lock()
        .expect("cache")
        .get_mut(&key(4))
        .expect("entry")
        .0 = Instant::now() - Duration::from_secs(10);
    session_readings(&cache, key(8), 100, false);
    let entries = cache.lock().expect("cache");
    assert_eq!(entries.len(), 8);
    for i in 0..9 {
        assert_eq!(entries.contains_key(&key(i)), i != 4);
    }
}

#[test]
fn large_session_tails_find_late_events_and_only_codex_falls_back() -> io::Result<()> {
    let home = TempDir::new();
    let sessions = home.0.join("sessions");
    let projects = home.0.join("projects");
    fs::create_dir_all(&sessions)?;
    fs::create_dir_all(&projects)?;
    let codex = sessions.join("rollout-large.jsonl");
    let claude = projects.join("large.jsonl");
    let padding = json!({"text": "한".repeat(220_000)});
    let early = json!({"rate_limits":{"primary":{"used_percent":12,"resets_at":800}}});
    let late = json!({"timestamp":250,"payload":{"rate_limits":{"primary":{"used_percent":63,"resets_at":950}}}});
    let rejected =
        |reset| json!({"error":"rate_limit","quotaLimits":{"status":"rejected","resetsAt":reset}});
    fs::write(&codex, format!("{early}\n{padding}\n{late}\n"))?;
    fs::write(
        &claude,
        format!("{}\n{padding}\n{}\n", rejected(900), rejected(650)),
    )?;
    let reading = probe_codex_sessions(&home.0, 400).expect("late Codex reading");
    assert_eq!(reading.updated_at, 250);
    assert_eq!(reading.remaining_percent, Some(37.0));
    assert_eq!(reading.resets_at, Some(950));
    let rows = probe_claude_sessions(&home.0, 400);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "anthropic");
    assert_eq!(rows[0].1.cooldown_until, Some(650));

    let first_line = format!("{}\n", rejected(720));
    let rest = " ".repeat(512 * 1024 - first_line.len() - 3);
    fs::write(claude, format!("{padding}\n{first_line}{{}}{rest}\n"))?;
    let aligned = probe_claude_sessions(&home.0, 400);
    assert_eq!(aligned.len(), 1);
    assert_eq!(aligned[0].1.cooldown_until, Some(720));

    fs::write(
        codex,
        format!("{early}\n{padding}\n{{\"rate_limits\":null}}\n"),
    )?;
    let fallback = probe_codex_sessions(&home.0, 400).expect("early Codex reading");
    assert_eq!(fallback.remaining_percent, Some(88.0));
    assert_eq!(fallback.resets_at, Some(800));
    Ok(())
}

#[test]
fn codex_uses_last_valid_snapshot_and_drops_each_expired_window() {
    let home = TempDir::new();
    let path = home.0.join("sessions/2026/12/14");
    fs::create_dir_all(&path).unwrap();
    let log = path.join("rollout-test.jsonl");
    let first = json!({"rate_limits":{"primary":{"used_percent":25,"resets_at":9000}}});
    let current = json!({"payload":{"rate_limits":{
        "primary":{"used_percent":101.0,"window_minutes":300,"resets_at":1100},
        "secondary":{"used_percent":35,"window_minutes":10080,"resets_at":1200}
    }}});
    fs::write(
        &log,
        format!("{first}\n{current}\n{{\"rate_limits\":null}}\ninvalid\n"),
    )
    .unwrap();
    let probe = |time| probe_codex_sessions(&home.0, time);
    let cache = probe(1000).unwrap();
    assert_eq!(cache.source, "codex-session");
    assert_eq!(cache.remaining_percent, Some(0.0));
    assert_eq!(cache.five_hour_remaining, Some(0.0));
    assert_eq!(cache.weekly_remaining, Some(65.0));
    assert_eq!(cache.five_hour_resets_at, Some(1100));
    assert_eq!(cache.weekly_resets_at, Some(1200));
    assert_eq!(cache.five_hour_window_sec, Some(FIVE_HOUR_WINDOW_SEC));
    assert_eq!(cache.weekly_window_sec, Some(WEEKLY_WINDOW_SEC));
    assert_eq!(cache.resets_at, Some(1100));
    assert_eq!(cache.cooldown_until, Some(1100));
    let later = probe(1100).unwrap();
    assert_eq!(later.remaining_percent, Some(65.0));
    assert_eq!(later.five_hour_remaining, None);
    assert_eq!(later.five_hour_resets_at, None);
    assert_eq!(later.five_hour_window_sec, None);
    assert_eq!(later.weekly_resets_at, Some(1200));
    assert_eq!(later.weekly_window_sec, Some(WEEKLY_WINDOW_SEC));
    assert_eq!(later.cooldown_until, None);
    assert_eq!(later.resets_at, Some(1200));
    assert!(probe(1200).is_none());
    fs::write(log, first.to_string()).unwrap();
    assert_eq!(probe(1200).unwrap().remaining_percent, Some(75.0));
}

#[test]
fn claude_rejections_are_scoped_and_only_future_resets_survive() {
    let home = TempDir::new();
    let dir = home.0.join("projects/app");
    fs::create_dir_all(&dir).unwrap();
    let data = [
        json!({"error":"rate_limit","apiErrorParams":{"rate_limit_info":{"status":"rejected","resetsAt":900}}}),
        json!({"error":"rate_limit","apiErrorParams":{"rate_limit_info":{"status":"rejected","resetsAt":500}}}),
        json!({"error":"rate_limit","apiErrorParams":{"plan_limit_line":"FaBle","quotaLimits":[{"status":"rejected","resetsAt":600}]}}),
        json!({"error":"rate_limit","apiErrorParams":{"plan_limit_line":"Mythos"},"quotaLimits":{"status":"rejected","resetsAt":700}}),
        json!({"error":"rate_limit","quotaLimits":{"status":"allowed","resetsAt":1500}}),
        json!({"error":"other","quotaLimits":{"status":"rejected","resetsAt":1600}}),
        json!({"type":"api-request-blob","error":"rate_limit","quotaLimits":{"status":"rejected","resetsAt":1800}}),
    ];
    fs::write(
        dir.join("log.jsonl"),
        data.map(|v| v.to_string()).join("\n"),
    )
    .unwrap();
    let rows = probe_claude_sessions(&home.0, 400);
    assert_eq!(rows.len(), 2);
    for ((pool, cache), (name, t)) in rows
        .iter()
        .zip([("anthropic", 900), ("anthropic-mythos", 700)])
    {
        assert_eq!(pool, name);
        assert_eq!(cache.remaining_percent, Some(0.0));
        assert_eq!(cache.source, "claude-session");
        assert_eq!(cache.resets_at, Some(t));
        assert_eq!(cache.cooldown_until, Some(t));
    }
    assert!(probe_claude_sessions(&home.0, 900).is_empty());
}
