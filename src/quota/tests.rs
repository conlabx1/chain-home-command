use super::*;
use crate::{
    ledger::{append_event, LedgerEvent, WorkerRunSummary},
    test_support::TempDir,
};
use serde_json::json;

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
    assert_eq!(cache.resets_at, Some(1100));
    assert_eq!(cache.cooldown_until, Some(1100));
    let later = probe(1100).unwrap();
    assert_eq!(later.remaining_percent, Some(65.0));
    assert_eq!(later.five_hour_remaining, None);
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
