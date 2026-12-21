use super::*;
use crate::{
    ledger::{append_event, LedgerEvent, WorkerRunSummary},
    test_support::TempDir,
};
use serde_json::json;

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
fn stream_and_limit_hits_persist_window_values_and_expire() {
    let dir = TempDir::new();
    let time = now();
    let event = |kind: &str, used: f64, offset| ClaudeRateLimitEvent {
        rate_limit_type: kind.into(),
        status: "allowed".into(),
        utilization: Some(used),
        resets_at: Some(time + offset),
    };
    let mut events = vec![event("five_hour", 0.25, 60), event("seven_day", 0.75, 100)];
    let read = || QuotaStore::load(&dir.0).unwrap().pools["anthropic"].clone();
    record_claude_stream_events(&dir.0, "anthropic", &events[..1]).unwrap();
    assert_eq!(read().remaining_percent, Some(75.0));
    record_claude_stream_events(&dir.0, "anthropic", &events[1..]).unwrap();
    let cache = read();
    assert_eq!(cache.remaining_percent, Some(25.0));
    assert_eq!(cache.five_hour_remaining, Some(75.0));
    assert_eq!(cache.weekly_remaining, Some(25.0));
    assert_eq!(cache.five_hour_resets_at, Some(time + 60));
    assert_eq!(cache.weekly_resets_at, Some(time + 100));
    assert_eq!(cache.resets_at, Some(time + 60));
    record_limit_hit(&dir.0, "anthropic", None, "busy").unwrap();
    let fallback = read();
    assert_eq!(fallback.remaining_percent, Some(25.0));
    assert_eq!(fallback.source, "limit-fallback");
    assert!(fallback.cooldown_until.unwrap() >= time + DEFAULT_COOLDOWN_SEC);
    events[1].status = "rejected".into();
    record_claude_stream_events(&dir.0, "anthropic", &events).unwrap();
    assert_eq!(read().cooldown_until, Some(time + 100));
    assert_eq!(read().remaining_percent, Some(0.0));
    let expired = read().status("anthropic".into(), time + 100);
    assert!(!expired.in_cooldown);
    assert_eq!(expired.five_hour_resets_at, None);
    assert_eq!(expired.weekly_resets_at, None);
    assert_eq!(expired.pace, PoolPace::default());
    assert!(expired.remaining_percent.is_none() && expired.weekly_remaining.is_none());
    events[0].status = "rejected".into();
    record_claude_stream_events(&dir.0, "anthropic", &events).unwrap();
    assert_eq!(read().resets_at, Some(time + 100));
    assert_eq!(read().cooldown_until, Some(time + 100));
    record_limit_hit(&dir.0, "new", None, "busy").unwrap();
    let limited = &QuotaStore::load(&dir.0).unwrap().pools["new"];
    let expired = limited
        .clone()
        .status("new".into(), limited.cooldown_until.unwrap());
    assert!(!expired.in_cooldown && expired.remaining_percent.is_none());
}

#[test]
fn agy_expires_windows_independently_of_limiting_bucket() {
    let mut store = QuotaStore::default();
    let data = json!({"command":{"data":{"groups":[
        {"name":"Gemini","buckets":[
            {"window":"weekly","remaining_fraction":0.4,"reset_time":"1970-01-01T00:30:00Z"},
            {"window":"5h","remaining_fraction":0.7,"reset_time":"1970-01-01T00:20:00Z"},
            {"window":"5h","remaining_fraction":0.8,"reset_time":"1970-01-01T00:19:00Z"}
        ]},
        {"name":"Claude","buckets":[
            {"window":"weekly","remaining_fraction":0.5,"reset_time":"1970-01-01T00:20:00Z"},
            {"window":"5h","remaining_fraction":0.3,"reset_time":"1970-01-01T00:30:00Z"}
        ]}
    ]}}});
    assert!(probes::apply_usage(&data, &mut store, 1000));
    let short = store.pools.get_mut("agy-gemini").unwrap();
    assert_eq!(short.five_hour_remaining, Some(70.0));
    assert_eq!(short.five_hour_resets_at, Some(1140));
    assert_eq!(short.weekly_resets_at, Some(1800));
    assert_eq!(short.resets_at, Some(1800));
    short.expire(1140);
    assert_eq!(short.five_hour_remaining, None);
    assert_eq!(short.five_hour_resets_at, None);
    assert_eq!(short.weekly_remaining, Some(40.0));
    assert_eq!(short.remaining_percent, Some(40.0));
    let weekly = store.pools.get_mut("agy-3p").unwrap();
    assert_eq!(weekly.weekly_resets_at, Some(1200));
    assert_eq!(weekly.resets_at, Some(1800));
    weekly.expire(1200);
    assert_eq!(weekly.weekly_remaining, None);
    assert_eq!(weekly.weekly_resets_at, None);
    assert_eq!(weekly.five_hour_resets_at, Some(1800));
    assert_eq!(weekly.five_hour_remaining, Some(30.0));
    let mut limited_five = PoolCache::new("agy-usage", 1000);
    limited_five.window_with_reset("5h", 20.0, Some(1140), None);
    limited_five.window_with_reset("weekly", 60.0, Some(1800), None);
    limited_five.resets_at = Some(1140);
    limited_five.expire(1140);
    assert_eq!(limited_five.five_hour_remaining, None);
    assert_eq!(limited_five.five_hour_resets_at, None);
    assert_eq!(limited_five.weekly_remaining, Some(60.0));
    assert_eq!(limited_five.weekly_resets_at, Some(1800));
    assert_eq!(limited_five.remaining_percent, Some(60.0));
    assert_eq!(limited_five.resets_at, Some(1800));
}

#[test]
fn stream_replaces_one_reset_and_preserves_the_other_windows_duration() {
    let dir = TempDir::new();
    let time = now();
    let mut cache = PoolCache::new("claude-stream", time);
    cache.window_with_reset("5h", 60.0, Some(time + 60), Some(3600));
    cache.window_with_reset("weekly", 15.0, Some(time + 600), Some(86400));
    cache.resets_at = Some(time + 60);
    QuotaStore::update(&dir.0, |s| {
        s.pools.insert("anthropic".into(), cache);
    })
    .unwrap();
    let event = ClaudeRateLimitEvent {
        rate_limit_type: "five_hour".into(),
        status: "allowed".into(),
        utilization: Some(0.25),
        resets_at: Some(time + 300),
    };
    record_claude_stream_events(&dir.0, "anthropic", &[event]).unwrap();
    let mut saved = QuotaStore::load(&dir.0).unwrap().pools["anthropic"].clone();
    assert_eq!(saved.resets_at, Some(time + 300));
    assert_eq!(saved.five_hour_window_sec, None);
    assert_eq!(saved.weekly_resets_at, Some(time + 600));
    assert_eq!(saved.weekly_window_sec, Some(86400));
    saved.expire(time + 300);
    assert_eq!(saved.five_hour_remaining, None);
    assert_eq!(saved.five_hour_resets_at, None);
    assert_eq!(saved.weekly_remaining, Some(15.0));
    assert_eq!(saved.weekly_resets_at, Some(time + 600));
    assert_eq!(saved.weekly_window_sec, Some(86400));
    assert_eq!(saved.remaining_percent, Some(15.0));
    assert_eq!(saved.resets_at, Some(time + 600));
    assert!(
        saved
            .clone()
            .status("anthropic".into(), time + 300)
            .pace
            .weekly_protected
    );
    saved.expire(time + 600);
    assert_eq!(saved, PoolCache::new("claude-stream", saved.updated_at));
}

#[test]
fn pace_requires_valid_elapsed_time_and_matching_window_resets() {
    for (kind, duration, minimum) in [
        ("5h", FIVE_HOUR_WINDOW_SEC, 1800),
        ("weekly", WEEKLY_WINDOW_SEC, 21600),
        ("5h", 300, 30),
        ("weekly", 2800, 100),
    ] {
        let pace = |left| window_pace(kind, Some(60.0), Some(left), duration, 0);
        assert!(pace(duration - minimum).is_some());
        for left in [
            -1,
            0,
            duration - minimum + 1,
            duration,
            duration + 1,
            4070908800,
        ] {
            assert!(pace(left).is_none());
        }
    }
    assert!(window_pace("5h", Some(90.0), Some(1), 0, 0).is_none());
    let legacy: PoolCache = serde_json::from_value(json!({
        "remainingPercent":60,"fiveHourRemaining":60,"weeklyRemaining":80,"resetsAt":2700
    }))
    .unwrap();
    assert_eq!(compute_pool_pace("openai", &legacy, 0), PoolPace::default());
    assert_eq!(PoolStatus::default().pace.status, "unknown");
    let mut cache = legacy;
    cache.weekly_resets_at = Some(4070908800);
    assert_eq!(compute_pool_pace("openai", &cache, 0), PoolPace::default());
    cache.five_hour_resets_at = Some(2700);
    cache.cooldown_until = Some(3000);
    assert_eq!(compute_pool_pace("openai", &cache, 0), PoolPace::default());
    cache.cooldown_until = None;
    cache.remaining_percent = Some(0.0);
    assert_eq!(compute_pool_pace("openai", &cache, 0), PoolPace::default());
}

#[test]
fn pace_thresholds_urgency_rounding_and_caps() {
    let pace = |kind, remaining, left, duration| {
        let mut cache = PoolCache::default();
        cache.window_with_reset(kind, remaining, Some(left), duration);
        compute_pool_pace("openai", &cache, 0)
    };
    let p = pace("5h", 60.0, 2700, None);
    assert_eq!(p.status, "surplus");
    assert_eq!(p.burn_rate, Some(0.47));
    assert_eq!(p.slack_percent, Some(45.0));
    assert_eq!(p.remaining_time_percent, Some(15.0));
    assert_eq!(p.routing_adjustment, PACE_SCORE_CAP);
    assert_eq!(pace("5h", 62.0, 9000, None).routing_adjustment, 3.6);
    assert_eq!(pace("5h", 61.9, 9000, None).status, "balanced");
    assert_eq!(pace("5h", 42.1, 9000, None).routing_adjustment, 0.0);
    assert_eq!(pace("5h", 42.0, 9000, None).routing_adjustment, -3.6);
    assert_eq!(
        pace("5h", 10.0, 9000, None).routing_adjustment,
        -PACE_SCORE_CAP
    );
    assert_eq!(pace("5h", 40.0, 3600, None).routing_adjustment, 8.0);
    assert_eq!(pace("weekly", 70.0, 302400, None).routing_adjustment, 5.0);
    assert_eq!(pace("weekly", 35.0, 86400, None).routing_adjustment, 8.2);
    assert_eq!(pace("5h", 50.0, 1800, Some(3600)).status, "balanced");
}

#[test]
fn governing_window_respects_weekly_protection_and_short_window_pace() {
    for (short, weekly, window, status, adjustment) in [
        (50.0, 70.0, "weekly", "surplus", 5.0),
        (40.0, 70.0, "5h", "fast", -4.5),
        (40.0, 30.0, "weekly", "fast", -9.0),
        (30.0, 40.0, "weekly", "fast", -4.5),
        (65.0, 70.0, "5h", "surplus", 4.5),
    ] {
        let mut cache = PoolCache::default();
        cache.window_with_reset("5h", short, Some(9000), None);
        cache.window_with_reset("weekly", weekly, Some(302400), None);
        let pace = compute_pool_pace("openai", &cache, 0);
        assert_eq!(pace.window, window);
        assert_eq!(pace.status, status);
        assert_eq!(pace.routing_adjustment, adjustment);
    }
}

#[test]
fn weekly_protection_prevents_short_window_boosts() {
    for (remaining, reset, status, adjustment) in [
        (20.0, None, "unknown", 0.0),
        (20.0, Some(30240), "surplus", 0.0),
        (15.0, Some(90720), "balanced", 0.0),
        (60.0, Some(483840), "fast", -9.0),
    ] {
        let mut cache = PoolCache::default();
        cache.window_with_reset("5h", 60.0, Some(2700), None);
        cache.window_with_reset("weekly", remaining, reset, None);
        let pace = compute_pool_pace("openai", &cache, 0);
        assert!(pace.weekly_protected);
        assert_eq!(pace.status, status);
        assert_eq!(pace.routing_adjustment, adjustment);
        if reset.is_some() {
            assert_eq!(pace.window, "weekly");
            assert!(pace_summary(&pace).ends_with("[주간 보호]"));
        }
    }
}

#[test]
fn pace_changes_only_same_tier_order_and_never_security_scores() {
    let mut short = PoolCache::default();
    short.window_with_reset("5h", 60.0, Some(2700), None);
    let mut weekly = PoolCache::default();
    weekly.window_with_reset("weekly", 74.0, Some(483840), None);
    let mut store = QuotaStore::default();
    store.pools.insert("openai".into(), short.clone());
    store.pools.insert("anthropic-mythos".into(), short);
    store.pools.insert("agy-gemini".into(), weekly);
    let pools = store
        .statuses(&Default::default(), &TempDir::new().0, 0)
        .unwrap();
    assert_eq!(pools["anthropic-mythos"].pace.status, "surplus");
    assert_eq!(pools["anthropic-mythos"].pace.routing_adjustment, 0.0);
    let engine = |tier: &str, pool: &str| EngineConfig {
        tier: tier.into(),
        provider_pool: pool.into(),
        ..Default::default()
    };
    let engines = [
        ("boosted", &engine("fast", "openai")),
        ("balanced", &engine("fast", "agy-gemini")),
        ("unknown", &engine("fast", "anthropic")),
        ("small", &engine("lite", "openai")),
        ("large", &engine("deep", "openai")),
        ("guard", &engine("security", "openai")),
        ("guard2", &engine("security", "agy-gemini")),
    ];
    let select = |tier| select_tier_candidates(tier, "readonly", false, &engines, &pools).unwrap();
    let fast = select("fast");
    assert_eq!(
        fast.iter().map(|c| c.engine.as_str()).collect::<Vec<_>>(),
        ["boosted", "balanced", "unknown"]
    );
    assert_eq!(fast[0].pace_adjustment, 15.0);
    assert_eq!(fast[2].pace_status, "unknown");
    assert_eq!(fast[2].pace_adjustment, 0.0);
    assert_eq!(select("lite").len(), 1);
    assert_eq!(select("deep").len(), 1);
    let security = select("security");
    assert_eq!(security.len(), 2);
    assert_eq!(security[0].engine, "guard2");
    assert!(security.iter().all(|c| c.pace_adjustment == 0.0));
}

#[test]
fn manual_quota_without_a_deadline_survives_newer_readings() {
    let mut manual = PoolCache::new("manual", 1);
    assert!(!manual.active_manual(20));
    manual.remaining_percent = Some(35.0);
    assert!(manual.active_manual(20));
    let mut store = QuotaStore::default();
    let mut reading = PoolCache::new("agy-usage", 20);
    reading.remaining_percent = Some(80.0);
    let pool = "agy-gemini";
    store.pools.insert(pool.into(), manual.clone());
    store.merge_session(pool.into(), reading.clone(), 20);
    assert_eq!(store.pools[pool], manual);

    for (reset, cooldown) in [(Some(20), None), (None, Some(20))] {
        manual.resets_at = reset;
        manual.cooldown_until = cooldown;
        assert!(manual.active_manual(19));
        assert!(!manual.active_manual(20));
        store.pools.insert(pool.into(), manual.clone());
        store.merge_session(pool.into(), reading.clone(), 20);
        assert_eq!(store.pools[pool], reading);
    }
}

#[test]
fn session_merge_respects_active_manual_and_more_recent_cooldowns() {
    let mut store = QuotaStore::default();
    let mut reading = PoolCache::new("codex-session", 10);
    reading.remaining_percent = Some(65.0);
    for (src, updated) in [("manual", 1), ("limit-fallback", 11)] {
        let mut entry = PoolCache::new(src, updated);
        entry.cooldown_until = Some(20);
        store.pools.insert("openai".into(), entry);
        store.merge_session("openai".into(), reading.clone(), 15);
        assert_eq!(store.pools["openai"].source, src);
        store.merge_session("openai".into(), reading.clone(), 20);
        assert_eq!(store.pools["openai"], reading);
    }
}

#[test]
fn ledger_counts_only_completed_runs_within_each_window_per_pool() {
    let dir = TempDir::new();
    let time = now();
    let mut engines = BTreeMap::new();
    for name in ["one", "two"] {
        engines.insert(
            name.into(),
            EngineConfig {
                command: "codex".into(),
                ..Default::default()
            },
        );
    }
    for (name, age, event) in [
        ("one", 0, "worker_start"),
        ("one", 1, "worker_run"),
        ("two", 18000, "worker_run"),
        ("one", 18001, "worker_run"),
        ("one", 604800, "worker_run"),
        ("two", 604801, "worker_run"),
        ("two", -10, "worker_run"),
    ] {
        append_event(
            &dir.0,
            &LedgerEvent {
                event: event.into(),
                worker: WorkerRunSummary {
                    engine: name.into(),
                    timestamp: time - age,
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();
    }
    let status = QuotaStore::default()
        .statuses(&engines, &dir.0, time)
        .unwrap();
    assert_eq!(status.len(), 4);
    assert_eq!(status["openai"].runs_5h, 2);
    assert_eq!(status["openai"].runs_7d, 4);
}

#[test]
fn ranking_applies_thresholds_penalties_priority_and_stable_ties() {
    let base = EngineConfig {
        tier: "deep".into(),
        ..Default::default()
    };
    let api = EngineConfig {
        kind: "http".into(),
        ..base.clone()
    };
    let degraded = EngineConfig {
        quota_threshold: Some(30),
        priority: -90,
        ..base.clone()
    };
    let preferred = EngineConfig {
        priority: -5,
        ..base.clone()
    };
    let mut pools = BTreeMap::new();
    for (pool, remaining, runs) in [
        ("a", Some(70.0), 20),
        ("b", None, 0),
        ("low", Some(20.0), 0),
        ("busy", None, 12),
        ("api", Some(95.0), 0),
        ("custom", Some(70.0), 0),
        ("idle", Some(48.0), 0),
    ] {
        pools.insert(
            pool.into(),
            PoolStatus {
                remaining_percent: remaining,
                runs_5h: runs,
                ..Default::default()
            },
        );
    }
    let engines = [
        ("b", &base),
        ("a", &base),
        ("low", &base),
        ("busy", &base),
        ("api", &api),
        ("custom", &degraded),
        ("idle", &preferred),
    ];
    let rank = |patch| {
        select_tier_candidates("deep", "write", patch, &engines, &pools)
            .unwrap()
            .into_iter()
            .map(|c| c.engine)
            .collect::<Vec<_>>()
    };
    assert_eq!(rank(false), ["idle", "a", "b", "busy", "custom", "low"]);
    assert_eq!(rank(true)[0], "api");
    assert!(
        select_tier_candidates("security", "readonly", false, &engines, &pools)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        select_tier_candidates("other", "readonly", false, &engines, &pools)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn concurrent_updates_retain_distinct_pools() {
    let dir = TempDir::new();
    std::thread::scope(|scope| {
        for i in 0..8 {
            let state = &dir.0;
            scope.spawn(move || record_limit_hit(state, &i.to_string(), None, "busy").unwrap());
        }
    });
    assert_eq!(QuotaStore::load(&dir.0).unwrap().pools.len(), 8);
}

#[test]
fn orca_maps_only_claude_windows_and_keeps_pool_ids() {
    let time = 1_700_000_000_i64;
    let result = json!({
        "accounts":[{"email":"excluded","home":"excluded"}],
        "rateLimits":{"claude":{
            "status":"ok","organizationName":"excluded","organizationUuid":"excluded",
            "usageMetadata":{"note":"excluded"},"planType":"excluded",
            "session":{"usedPercent":35.5,"resetsAt":(time+900)*1000,"windowMinutes":300},
            "weekly":{"usedPercent":40,"resetsAt":"2099-01-01T00:00:00Z","windowMinutes":10080},
            "fableSession":{"usedPercent":100,"resetsAt":(time+200)*1000},
            "fableWeekly":{"usedPercent":15,"resetsAt":time+600}
        }}
    });
    let mut store = QuotaStore::default();
    assert!(probes::apply_orca_claude_usage(&result, &mut store, time));
    assert_eq!(store.pools.len(), 2);
    let regular = &store.pools["anthropic"];
    assert_eq!(regular.source, "orca-claude");
    assert_eq!(regular.updated_at, time);
    assert_eq!(regular.remaining_percent, Some(60.0));
    assert_eq!(regular.five_hour_remaining, Some(64.5));
    assert_eq!(regular.five_hour_resets_at, Some(time + 900));
    assert_eq!(regular.five_hour_window_sec, Some(FIVE_HOUR_WINDOW_SEC));
    assert_eq!(regular.weekly_remaining, Some(60.0));
    assert_eq!(regular.weekly_resets_at, Some(4070908800));
    assert_eq!(regular.weekly_window_sec, Some(WEEKLY_WINDOW_SEC));
    assert_eq!(regular.resets_at, Some(time + 900));
    let fable = &store.pools["anthropic-mythos"];
    assert_eq!(fable.source, "orca-claude");
    assert_eq!(fable.five_hour_remaining, Some(0.0));
    assert_eq!(fable.weekly_remaining, Some(85.0));
    assert_eq!(fable.remaining_percent, Some(0.0));
    assert_eq!(fable.cooldown_until, Some(time + 200));
    assert!(!serde_json::to_string(&store).unwrap().contains("excluded"));
    assert_eq!(display_pool("anthropic-mythos"), "Fable/Mythos");
    assert_eq!(display_pool("anthropic"), "anthropic");
}

#[test]
fn orca_skips_bad_status_invalid_and_expired_windows() {
    let mut store = QuotaStore::default();
    let mut result = json!({"rateLimits":{"claude":{
        "status":"error","session":{"usedPercent":5,"resetsAt":101},
        "weekly":null,"fableSession":"bad","fableWeekly":{"usedPercent":"100"}
    }}});
    assert!(!probes::apply_orca_claude_usage(&result, &mut store, 100));
    result["rateLimits"]["claude"]["status"] = json!("ok");
    assert!(!probes::apply_orca_claude_usage(&result, &mut store, 101));
    assert!(store.pools.is_empty());
    result["rateLimits"]["claude"]["weekly"] = json!({"usedPercent":-5,"windowMinutes":60});
    assert!(probes::apply_orca_claude_usage(&result, &mut store, 101));
    let cache = &store.pools["anthropic"];
    assert_eq!(cache.five_hour_remaining, Some(100.0));
    assert_eq!(cache.five_hour_window_sec, Some(3600));
    assert_eq!(cache.weekly_remaining, None);
    assert_eq!(store.pools.len(), 1);
}

#[test]
fn orca_preserves_active_overrides_and_recent_stream_per_pool() {
    let time = 1_700_000_000_i64;
    let result = json!({"rateLimits":{"claude":{
        "status":"ok","updatedAt":(time-10)*1000,
        "session":{"usedPercent":50},"fableWeekly":{"usedPercent":60}
    }}});
    for (source, age, until, keep) in [
        ("manual", 30, None, true),
        ("manual", 30, Some(time), false),
        ("limit-fallback", 30, Some(time + 1), true),
        ("limit-fallback", 30, Some(time), false),
        ("claude-stream", 10, None, true),
        ("claude-stream", 9, Some(time + 1), true),
        ("claude-stream", 9, Some(time), false),
        ("claude-stream", 11, None, false),
    ] {
        let mut saved = PoolCache::new(source, time - age);
        saved.remaining_percent = Some(0.0);
        saved.cooldown_until = until;
        saved.resets_at = until;
        let mut store = QuotaStore::default();
        store.pools.insert("anthropic-mythos".into(), saved.clone());
        assert!(probes::apply_orca_claude_usage(&result, &mut store, time));
        assert_eq!(store.pools["anthropic"].source, "orca-claude");
        let actual = &store.pools["anthropic-mythos"];
        if keep {
            assert_eq!(actual, &saved);
        } else {
            assert_eq!(actual.source, "orca-claude");
            assert_eq!(actual.remaining_percent, Some(40.0));
        }
    }
}

#[test]
fn failed_probe_expires_at_45_seconds_and_forced_success_clears_only_its_key() {
    use probes::probe_with_backoff;
    let mut store = QuotaStore::default();
    for key in ["agy-usage", "orca-claude"] {
        assert!(probe_with_backoff(&mut store, key, 100, false, |_| false));
        assert_eq!(store.probe_backoff_until[key], 145);
        assert!(!probe_with_backoff(
            &mut store,
            key,
            144,
            false,
            |_| panic!()
        ));
        assert!(probe_with_backoff(&mut store, key, 145, false, |_| false));
    }
    assert!(probe_with_backoff(
        &mut store,
        "agy-usage",
        146,
        true,
        |_| true
    ));
    assert_eq!(
        serde_json::to_value(store).unwrap(),
        json!({"pools":{},"probeBackoffUntil":{"orca-claude":190}})
    );
}

#[test]
fn alias_completions_count_under_canonical_pool() {
    let dir = crate::test_support::TempDir::new();
    let time = 1_000_000;
    for (id, engine) in [("ORCH-ALIAS-1", "agy-hydrogen"), ("ORCH-EXACT-1", "beta")] {
        crate::ledger::append_event(
            &dir.0,
            &crate::ledger::LedgerEvent {
                event: "worker_run".into(),
                worker: crate::ledger::WorkerRunSummary {
                    run_id: id.into(),
                    engine: engine.into(),
                    change_verdict: "CHANGES_DETECTED".into(),
                    timestamp: time - 60,
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();
    }
    let engines = BTreeMap::from([
        (
            "alpha".into(),
            crate::config::EngineConfig {
                aliases: vec!["Beta".into()],
                provider_pool: "alpha-pool".into(),
                ..Default::default()
            },
        ),
        (
            "beta".into(),
            crate::config::EngineConfig {
                provider_pool: "beta-pool".into(),
                ..Default::default()
            },
        ),
        (
            "agy-helium".into(),
            crate::config::EngineConfig {
                aliases: vec!["agy-hydrogen".into()],
                provider_pool: "agy-gemini".into(),
                ..Default::default()
            },
        ),
    ]);
    let statuses = QuotaStore::default()
        .statuses(&engines, &dir.0, time)
        .unwrap();
    assert!(!statuses.contains_key("agy-hydrogen"));
    assert_eq!(statuses["agy-gemini"].runs_5h, 1);
    assert_eq!(statuses["agy-gemini"].runs_7d, 1);
    assert_eq!(statuses["beta-pool"].runs_5h, 1);
    assert_eq!(statuses["alpha-pool"].runs_5h, 0);
}

#[cfg(test)]
mod freshness_tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn probe_age_and_shared_backoff_boundaries() {
        let tmp = TempDir::new();
        let time = 5000;
        for (name, source) in [
            ("agy-gemini", "agy-usage"),
            ("agy-3p", "agy-usage"),
            ("anthropic", "orca-claude"),
            ("anthropic-mythos", "orca-claude"),
        ] {
            for (age, backoff, stale) in [
                (1800, false, false),
                (1801, false, true),
                (300, true, false),
                (301, true, true),
            ] {
                let mut store = QuotaStore::default();
                store.pools.insert(
                    name.into(),
                    PoolCache {
                        remaining_percent: Some(95.0),
                        five_hour_remaining: Some(95.0),
                        five_hour_resets_at: Some(time + 3600),
                        ..PoolCache::new(source, time - age)
                    },
                );
                store
                    .probe_backoff_until
                    .insert(source.into(), time + i64::from(backoff));
                let statuses = store.statuses(&BTreeMap::new(), &tmp.0, time).unwrap();
                let s = &statuses[name];
                assert_eq!(s.stale, stale);
                assert_eq!(s.probe_backoff_until, backoff.then_some(time + 1));
                assert_eq!(s.remaining_percent, Some(95.0));
                let json = serde_json::to_value(s).unwrap();
                assert_eq!(json["updatedAt"], time - age);
                assert_eq!(json.get("stale").is_some(), stale);
                if stale {
                    assert_eq!(s.pace.routing_adjustment, 0.0);
                }
            }
        }
    }

    #[test]
    fn stale_values_are_unknown_unless_cooling() {
        let engine = EngineConfig {
            tier: "deep".into(),
            ..Default::default()
        };
        for remaining in [0.0, 95.0] {
            for cooling in [false, true] {
                let mut old = PoolStatus {
                    stale: true,
                    in_cooldown: cooling,
                    remaining_percent: Some(remaining),
                    ..Default::default()
                };
                old.pace.routing_adjustment = 15.0;
                let fresh = PoolStatus {
                    remaining_percent: Some(70.0),
                    ..Default::default()
                };
                let pools = BTreeMap::from([("old".into(), old), ("fresh".into(), fresh)]);
                let ranked = select_tier_candidates(
                    "deep",
                    "write",
                    false,
                    &[("old", &engine), ("fresh", &engine)],
                    &pools,
                )
                .unwrap();
                assert_eq!(ranked[0].engine, "fresh");
                assert_eq!(ranked.len(), if cooling { 1 } else { 2 });
                if !cooling {
                    assert_eq!(ranked[1].remaining_percent, None);
                    assert_eq!(ranked[1].pace_adjustment, 0.0);
                }
            }
        }
    }
}

#[test]
fn routing_accounts_for_live_load_and_saturation() -> io::Result<()> {
    let engine = EngineConfig {
        tier: "deep".into(),
        ..Default::default()
    };
    let first = |workers, reserved, available, remaining| -> io::Result<String> {
        let pools = BTreeMap::from([
            (
                "a".into(),
                PoolStatus {
                    remaining_percent: Some(remaining),
                    active_workers: workers,
                    reserved_slots: reserved,
                    available_slots: available,
                    ..Default::default()
                },
            ),
            (
                "b".into(),
                PoolStatus {
                    remaining_percent: Some(78.0),
                    ..Default::default()
                },
            ),
        ]);
        let result = select_tier_candidates(
            "deep",
            "write",
            false,
            &[("b", &engine), ("a", &engine)],
            &pools,
        )?;
        Ok(result[0].engine.clone())
    };
    assert_eq!(first(0, 0, None, 89.0)?, "a");
    assert_eq!(first(1, 0, Some(2), 89.0)?, "b");
    assert_eq!(first(0, 1, Some(2), 89.0)?, "b");
    assert_eq!(first(1, 1, Some(1), 100.0)?, "b");
    assert_eq!(first(0, 0, Some(0), 100.0)?, "b");
    Ok(())
}

#[test]
fn idle_scores_keep_original_pace_and_run_adjustments() {
    let e = EngineConfig {
        tier: "deep".into(),
        ..Default::default()
    };
    for runs in [0, 1, 7, 8, 9, 20] {
        for remaining in [None, Some(64.5)] {
            let mut s = PoolStatus {
                remaining_percent: remaining,
                runs_5h: runs,
                ..Default::default()
            };
            s.pace.routing_adjustment = 3.4;
            let pools = BTreeMap::from([("pool".into(), s)]);
            let c = TierCandidate::from_engine("pool", &e, &pools);
            let expected = match remaining {
                Some(r) => r - (runs as f64 * 2.5).min(20.0) + 3.4,
                None => 50.0 - (runs as f64 * 4.0).min(35.0),
            };
            assert_eq!(c.base_score(pools.get("pool")), expected);
        }
    }
}

#[test]
fn custom_load_penalty_and_cap_apply_consistently() {
    assert_eq!(load_penalty(3, 12), 36.0);
    assert_eq!(load_penalty(4, 12), 48.0);
    assert_eq!(load_penalty(9, 12), 48.0);
    assert_eq!(load_penalty(2, 20), 40.0);
    assert_eq!(load_penalty(5, 20), 80.0);
    let e = EngineConfig {
        tier: "deep".into(),
        ..Default::default()
    };
    let busy = PoolStatus {
        remaining_percent: Some(80.0),
        active_workers: 1,
        ..Default::default()
    };
    let idle = PoolStatus {
        remaining_percent: Some(65.0),
        ..Default::default()
    };
    let pools = BTreeMap::from([("busy".into(), busy), ("idle".into(), idle)]);
    let default_ranked = select_tier_candidates(
        "deep",
        "write",
        false,
        &[("busy", &e), ("idle", &e)],
        &pools,
    )
    .unwrap();
    assert_eq!(default_ranked[0].engine, "busy");
    let custom_ranked = select_tier_candidates_with_penalty(
        "deep",
        "write",
        false,
        &[("busy", &e), ("idle", &e)],
        &pools,
        20,
    )
    .unwrap();
    assert_eq!(custom_ranked[0].engine, "idle");
}
