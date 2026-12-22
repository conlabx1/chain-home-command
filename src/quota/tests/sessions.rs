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

#[test]
fn partial_claude_stream_preserves_orca_stream_and_manual_overrides() -> io::Result<()> {
    let dir = TempDir::new();
    let time = now();
    let mut orca = PoolCache::new("orca-claude", time - 90);
    orca.window_with_reset(
        "weekly",
        61.0,
        Some(time + 302_400),
        Some(WEEKLY_WINDOW_SEC),
    );
    orca.resets_at = Some(time + 302_400);
    let mut stream = PoolCache::new("claude-stream", time - 60);
    stream.window_with_reset("5h", 82.0, Some(time + 7_200), Some(FIVE_HOUR_WINDOW_SEC));
    stream.resets_at = Some(time + 7_200);
    let mut manual = PoolCache::new("manual", time - 30);
    manual.remaining_percent = Some(42.0);
    manual.resets_at = Some(time + 3_600);
    manual.note = "pinned".into();
    QuotaStore::update(&dir.0, |store| {
        store.pools.insert("anthropic-mythos".into(), orca.clone());
        store.pools.insert("anthropic".into(), stream.clone());
        store.pools.insert("manual-pool".into(), manual.clone());
    })?;

    let partial = ClaudeRateLimitEvent {
        rate_limit_type: "seven_day".into(),
        status: "allowed".into(),
        utilization: None,
        resets_at: Some(time + 200_000),
    };
    record_claude_stream_events(&dir.0, "anthropic-mythos", std::slice::from_ref(&partial))?;
    record_claude_stream_events(&dir.0, "anthropic", std::slice::from_ref(&partial))?;
    record_claude_stream_events(&dir.0, "manual-pool", std::slice::from_ref(&partial))?;

    let rejected = ClaudeRateLimitEvent {
        rate_limit_type: "five_hour".into(),
        status: "rejected".into(),
        utilization: Some(1.0),
        resets_at: Some(time + 1_800),
    };
    record_claude_stream_events(&dir.0, "manual-pool", &[rejected])?;

    let saved = QuotaStore::load(&dir.0)?;
    assert_eq!(saved.pools["anthropic-mythos"], orca);
    assert_eq!(saved.pools["anthropic"], stream);
    assert_eq!(saved.pools["manual-pool"], manual);
    Ok(())
}

#[test]
fn partial_claude_stream_backfills_missing_reset_and_ignores_non_finite() -> io::Result<()> {
    let dir = TempDir::new();
    let time = now();
    let mut no_reset = PoolCache::new("orca-claude", time - 45);
    no_reset.window_with_reset("weekly", 61.0, None, Some(WEEKLY_WINDOW_SEC));
    let mut with_reset = PoolCache::new("orca-claude", time - 45);
    with_reset.window_with_reset(
        "weekly",
        61.0,
        Some(time + 302_400),
        Some(WEEKLY_WINDOW_SEC),
    );
    with_reset.resets_at = Some(time + 302_400);
    QuotaStore::update(&dir.0, |store| {
        store.pools.insert("no-reset".into(), no_reset.clone());
        store.pools.insert("with-reset".into(), with_reset.clone());
    })?;

    let backfill = ClaudeRateLimitEvent {
        rate_limit_type: "seven_day".into(),
        status: "allowed".into(),
        utilization: None,
        resets_at: Some(time + 10_000),
    };
    record_claude_stream_events(&dir.0, "no-reset", &[backfill])?;
    let updated = QuotaStore::load(&dir.0)?.pools["no-reset"].clone();
    assert_eq!(updated.source, "orca-claude");
    assert_eq!(updated.remaining_percent, Some(61.0));
    assert_eq!(updated.weekly_remaining, Some(61.0));
    assert_eq!(updated.weekly_window_sec, Some(WEEKLY_WINDOW_SEC));
    assert_eq!(updated.updated_at, no_reset.updated_at);
    assert_eq!(updated.resets_at, Some(time + 10_000));

    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let non_finite = ClaudeRateLimitEvent {
            rate_limit_type: "seven_day".into(),
            status: "allowed".into(),
            utilization: Some(bad),
            resets_at: Some(time + 12_000),
        };
        record_claude_stream_events(&dir.0, "with-reset", &[non_finite])?;
    }
    assert_eq!(QuotaStore::load(&dir.0)?.pools["with-reset"], with_reset);
    Ok(())
}

#[test]
fn five_hour_claude_stream_preserves_orca_weekly_window_and_duration() -> io::Result<()> {
    let dir = TempDir::new();
    let time = now();
    let weekly_reset = time + 302_400;
    let five_reset = time + 9_000;
    let mut orca = PoolCache::new("orca-claude", time - 60);
    orca.window_with_reset("weekly", 61.0, Some(weekly_reset), Some(WEEKLY_WINDOW_SEC));
    orca.resets_at = Some(weekly_reset);
    QuotaStore::update(&dir.0, |store| {
        store.pools.insert("anthropic-mythos".into(), orca);
    })?;

    let event = ClaudeRateLimitEvent {
        rate_limit_type: "five_hour".into(),
        status: "allowed".into(),
        utilization: Some(0.25),
        resets_at: Some(five_reset),
    };
    record_claude_stream_events(&dir.0, "anthropic-mythos", &[event])?;

    let saved = QuotaStore::load(&dir.0)?.pools["anthropic-mythos"].clone();
    assert_eq!(saved.source, "claude-stream");
    assert_eq!(saved.five_hour_remaining, Some(75.0));
    assert_eq!(saved.five_hour_resets_at, Some(five_reset));
    assert_eq!(saved.weekly_remaining, Some(61.0));
    assert_eq!(saved.weekly_resets_at, Some(weekly_reset));
    assert_eq!(saved.weekly_window_sec, Some(WEEKLY_WINDOW_SEC));
    assert_eq!(saved.remaining_percent, Some(61.0));
    assert_eq!(saved.resets_at, Some(five_reset));
    Ok(())
}

#[test]
fn orca_probe_recovers_partial_mythos_on_fresh_anthropic_without_looping() {
    let time = 1_700_000_000_i64;
    let make_store = || {
        let mut anth = PoolCache::new("orca-claude", time - 60);
        anth.window_with_reset("5h", 80.0, Some(time + 9_000), Some(FIVE_HOUR_WINDOW_SEC));
        anth.resets_at = Some(time + 9_000);
        let mut mythos = PoolCache::new("claude-stream", time - 10);
        mythos.resets_at = Some(time + 302_400);
        let mut store = QuotaStore::default();
        store.pools.insert("anthropic".into(), anth);
        store.pools.insert("anthropic-mythos".into(), mythos);
        store
    };

    let mut store = make_store();
    let mut calls = 0;
    let payload = json!({"rateLimits":{"claude":{
        "status":"ok","updatedAt":(time - 20) * 1000,
        "session":{"usedPercent":20,"windowMinutes":300,"resetsAt":time + 9_000},
        "fableWeekly":{"usedPercent":39,"windowMinutes":10080,"resetsAt":time + 302_400}
    }}});
    assert!(probes::probe_orca_claude_usage_with(
        &mut store,
        time,
        false,
        || {
            calls += 1;
            Some(payload.clone())
        }
    ));
    assert_eq!(calls, 1);
    let recovered = &store.pools["anthropic-mythos"];
    assert_eq!(recovered.source, "orca-claude");
    assert_eq!(recovered.remaining_percent, Some(61.0));
    assert_eq!(recovered.weekly_remaining, Some(61.0));
    assert_eq!(recovered.weekly_window_sec, Some(WEEKLY_WINDOW_SEC));
    assert!(!probes::probe_orca_claude_usage_with(
        &mut store,
        time + 5,
        false,
        || {
            calls += 1;
            Some(payload.clone())
        }
    ));
    assert_eq!(calls, 1);

    let mut no_fable_store = make_store();
    let mut no_fable_calls = 0;
    let no_fable = json!({"rateLimits":{"claude":{
        "status":"ok","updatedAt":time * 1000,
        "session":{"usedPercent":20,"windowMinutes":300,"resetsAt":time + 9_000}
    }}});
    assert!(probes::probe_orca_claude_usage_with(
        &mut no_fable_store,
        time,
        false,
        || {
            no_fable_calls += 1;
            Some(no_fable.clone())
        }
    ));
    assert_eq!(no_fable_calls, 1);
    assert_eq!(no_fable_store.pools["anthropic"].updated_at, time);
    assert_eq!(
        no_fable_store.pools["anthropic-mythos"].remaining_percent,
        None
    );
    assert!(!probes::probe_orca_claude_usage_with(
        &mut no_fable_store,
        time + 5,
        false,
        || {
            no_fable_calls += 1;
            Some(no_fable.clone())
        }
    ));
    assert_eq!(no_fable_calls, 1);

    let mut skewed_store = make_store();
    skewed_store
        .pools
        .get_mut("anthropic-mythos")
        .unwrap()
        .updated_at = time + 500;
    let mut skewed_calls = 0;
    assert!(!probes::probe_orca_claude_usage_with(
        &mut skewed_store,
        time + 5,
        false,
        || {
            skewed_calls += 1;
            Some(no_fable.clone())
        }
    ));
    assert_eq!(skewed_calls, 0);

    let mut manual_store = make_store();
    let mut manual = PoolCache::new("manual", time + 10);
    manual.resets_at = Some(time + 3_600);
    manual_store.pools.insert("anthropic-mythos".into(), manual);
    let mut manual_calls = 0;
    assert!(!probes::probe_orca_claude_usage_with(
        &mut manual_store,
        time + 5,
        false,
        || {
            manual_calls += 1;
            Some(payload.clone())
        }
    ));
    assert_eq!(manual_calls, 0);
}

#[test]
fn allowed_five_hour_stream_preserves_zero_weekly_cooldown() {
    let dir = TempDir::new();
    let time = now();
    let mut weekly_zero = PoolCache::new("orca-claude", time - 10);
    weekly_zero.window_with_reset("weekly", 0.0, Some(time + 600), Some(WEEKLY_WINDOW_SEC));
    weekly_zero.resets_at = Some(time + 600);
    weekly_zero.cool_if_empty();
    QuotaStore::update(&dir.0, |s| {
        s.pools.insert("anthropic-mythos".into(), weekly_zero);
    })
    .unwrap();

    let five_hour = ClaudeRateLimitEvent {
        rate_limit_type: "five_hour".into(),
        status: "allowed".into(),
        utilization: Some(0.2),
        resets_at: Some(time + 300),
    };
    record_claude_stream_events(&dir.0, "anthropic-mythos", &[five_hour]).unwrap();

    let saved = QuotaStore::load(&dir.0).unwrap().pools["anthropic-mythos"].clone();
    assert_eq!(saved.remaining_percent, Some(0.0));
    assert_eq!(saved.weekly_remaining, Some(0.0));
    assert_eq!(saved.five_hour_remaining, Some(80.0));
    assert_eq!(saved.cooldown_until, Some(time + 600));
}
