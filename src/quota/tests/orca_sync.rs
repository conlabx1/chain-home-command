use super::*;
use probes::{
    apply_orca_usage, apply_usage_outcome, probe_agy_usage_with, probe_orca_claude_usage_with,
    ProbeOutcome,
};
use std::time::UNIX_EPOCH;

#[test]
fn record_limit_hit_aligns_matching_window_and_preserves_others() -> io::Result<()> {
    let dir = TempDir::new();
    let time = now();
    let five_reset = time + 3_600;
    let weekly_reset = time + 200_000;
    let seed = |pool: &str| -> io::Result<()> {
        let mut cache = PoolCache::new("orca-claude", time - 30);
        cache.window_with_reset("5h", 80.0, Some(five_reset), Some(FIVE_HOUR_WINDOW_SEC));
        cache.window_with_reset("weekly", 25.0, Some(weekly_reset), Some(WEEKLY_WINDOW_SEC));
        cache.resets_at = Some(five_reset);
        QuotaStore::update(&dir.0, |s| {
            s.pools.insert(pool.into(), cache);
        })?;
        Ok(())
    };

    seed("exact-weekly")?;
    record_limit_hit(&dir.0, "exact-weekly", Some(weekly_reset), "weekly hit")?;
    let w = &QuotaStore::load(&dir.0)?.pools["exact-weekly"];
    assert_eq!(w.remaining_percent, Some(0.0));
    assert_eq!(w.weekly_remaining, Some(0.0));
    assert_eq!(w.five_hour_remaining, Some(80.0));

    seed("approx-weekly")?;
    record_limit_hit(&dir.0, "approx-weekly", Some(weekly_reset + 60), "drift")?;
    let aw = &QuotaStore::load(&dir.0)?.pools["approx-weekly"];
    assert_eq!(aw.weekly_remaining, Some(0.0));
    assert_eq!(aw.weekly_resets_at, Some(weekly_reset + 60));
    assert_eq!(aw.five_hour_remaining, Some(80.0));

    seed("short-hit")?;
    record_limit_hit(&dir.0, "short-hit", Some(five_reset), "5h hit")?;
    let s = &QuotaStore::load(&dir.0)?.pools["short-hit"];
    assert_eq!(s.five_hour_remaining, Some(0.0));
    assert_eq!(s.weekly_remaining, Some(25.0));

    seed("no-reset")?;
    record_limit_hit(&dir.0, "no-reset", None, "generic")?;
    let n = &QuotaStore::load(&dir.0)?.pools["no-reset"];
    assert_eq!(n.weekly_remaining, Some(25.0));
    assert_eq!(n.five_hour_remaining, Some(80.0));
    Ok(())
}

#[test]
fn newer_orca_claude_overwrites_limit_fallback_while_older_or_missing_preserves() {
    let time = 1_700_000_000_i64;
    let make_fallback = |updated_at: i64| {
        let mut cache = PoolCache::new("limit-fallback", updated_at);
        cache.remaining_percent = Some(0.0);
        cache.weekly_remaining = Some(25.0);
        cache.resets_at = Some(time + 86_400);
        cache.cooldown_until = Some(time + 86_400);
        cache
    };

    // Newer Orca fixes stale weekly 25% -> 0%.
    let mut store = QuotaStore::default();
    store
        .pools
        .insert("anthropic".into(), make_fallback(time - 60));
    let zero_weekly = json!({"rateLimits":{"claude":{
        "status":"ok","updatedAt":(time - 10) * 1000,
        "weekly":{"usedPercent":100,"windowMinutes":10080,"resetsAt":time + 86_400}
    }}});
    assert_eq!(
        apply_orca_usage(&zero_weekly, &mut store, time),
        ProbeOutcome::Updated
    );
    let updated = &store.pools["anthropic"];
    assert_eq!(updated.source, "orca-claude");
    assert_eq!(updated.weekly_remaining, Some(0.0));
    assert_eq!(updated.cooldown_until, Some(time + 86_400));

    // Newer Orca recovers early reset credit > 0%.
    let mut recover_store = QuotaStore::default();
    recover_store
        .pools
        .insert("anthropic".into(), make_fallback(time - 60));
    let credit = json!({"rateLimits":{"claude":{
        "status":"ok","updatedAt":(time - 5) * 1000,
        "weekly":{"usedPercent":40,"windowMinutes":10080,"resetsAt":time + 86_400}
    }}});
    assert_eq!(
        apply_orca_usage(&credit, &mut recover_store, time),
        ProbeOutcome::Updated
    );
    let recovered = &recover_store.pools["anthropic"];
    assert_eq!(recovered.source, "orca-claude");
    assert_eq!(recovered.weekly_remaining, Some(60.0));
    assert_eq!(recovered.cooldown_until, None);

    // Older or missing updatedAt preserves limit-fallback.
    for updated_at in [json!((time - 90) * 1000), json!(null)] {
        let mut keep_store = QuotaStore::default();
        let saved = make_fallback(time - 60);
        keep_store.pools.insert("anthropic".into(), saved.clone());
        let stale = json!({"rateLimits":{"claude":{
            "status":"ok","updatedAt":updated_at,
            "weekly":{"usedPercent":10,"windowMinutes":10080,"resetsAt":time + 86_400}
        }}});
        assert_eq!(
            apply_orca_usage(&stale, &mut keep_store, time),
            ProbeOutcome::Unchanged
        );
        assert_eq!(keep_store.pools["anthropic"], saved);
    }
}

#[test]
fn orca_codex_maps_openai_respects_session_freshness_and_drops_pii() {
    let time = 1_700_000_000_i64;
    let payload = json!({
        "accounts":[{"email":"user@example.com","home":"/Users/example"}],
        "rateLimits":{"codex":{
            "status":"ok","updatedAt":(time - 20) * 1000,
            "organizationName":"secret-org","planType":"pro",
            "claudeResetGrants":{"amount":10},"rateLimitResetCredits":{"amount":5},
            "usageMetadata":{"note":"private"},
            "session":{"usedPercent":30,"windowMinutes":300,"resetsAt":(time + 7_200) * 1000},
            "weekly":{"usedPercent":15,"windowMinutes":10080,"resetsAt":time + 300_000}
        }}
    });

    // Overwrites older codex-session.
    let mut store = QuotaStore::default();
    let mut older = PoolCache::new("codex-session", time - 5_000);
    older.remaining_percent = Some(40.0);
    store.pools.insert("openai".into(), older);
    assert_eq!(
        apply_orca_usage(&payload, &mut store, time),
        ProbeOutcome::Updated
    );
    let openai = &store.pools["openai"];
    assert_eq!(openai.source, "orca-codex");
    assert_eq!(openai.updated_at, time - 20);
    assert_eq!(openai.five_hour_remaining, Some(70.0));
    assert_eq!(openai.weekly_remaining, Some(85.0));
    let serialized = serde_json::to_string(&store).unwrap();
    for pii in [
        "user@example.com",
        "/Users/example",
        "secret-org",
        "claudeResetGrants",
        "rateLimitResetCredits",
        "usageMetadata",
        "planType",
    ] {
        assert!(!serialized.contains(pii));
    }

    // Preserves newer codex-session.
    let mut newer_store = QuotaStore::default();
    let mut newer = PoolCache::new("codex-session", time - 10);
    newer.remaining_percent = Some(55.0);
    newer_store.pools.insert("openai".into(), newer.clone());
    assert_eq!(
        apply_orca_usage(&payload, &mut newer_store, time),
        ProbeOutcome::Unchanged
    );
    assert_eq!(newer_store.pools["openai"], newer);
}

#[test]
fn orca_antigravity_acts_as_fallback_without_overwriting_fresh_agy_usage() {
    let time = 1_700_000_000_i64;
    let payload = json!({"rateLimits":{"antigravity":{
        "status":"ok","updatedAt":(time - 15) * 1000,
        "buckets":[
            {"id":"gemini-5h","windowName":"5h","windowMinutes":300,"usedPercent":20,"resetsAt":time + 3_600},
            {"id":"3p-weekly","windowName":"weekly","windowMinutes":10080,"usedPercent":45,"resetsAt":time + 200_000}
        ]
    }}});

    // Absent agy-usage: populates both agy pools from Orca.
    let mut store = QuotaStore::default();
    assert_eq!(
        apply_orca_usage(&payload, &mut store, time),
        ProbeOutcome::Updated
    );
    assert_eq!(store.pools["agy-gemini"].source, "orca-antigravity");
    assert_eq!(store.pools["agy-gemini"].five_hour_remaining, Some(80.0));
    assert_eq!(store.pools["agy-3p"].source, "orca-antigravity");
    assert_eq!(store.pools["agy-3p"].weekly_remaining, Some(55.0));

    // Fresh agy-usage on agy-gemini is preserved; stale agy-usage on agy-3p is replaced.
    let mut mixed = QuotaStore::default();
    let mut fresh_agy = PoolCache::new("agy-usage", time - 30);
    fresh_agy.remaining_percent = Some(92.0);
    fresh_agy.resets_at = Some(time + 3_600);
    let mut stale_agy = PoolCache::new("agy-usage", time - AGY_CACHE_TTL_SEC - 10);
    stale_agy.remaining_percent = Some(10.0);
    stale_agy.resets_at = Some(time + 3_600);
    mixed.pools.insert("agy-gemini".into(), fresh_agy.clone());
    mixed.pools.insert("agy-3p".into(), stale_agy);
    assert_eq!(
        apply_orca_usage(&payload, &mut mixed, time),
        ProbeOutcome::Updated
    );
    assert_eq!(mixed.pools["agy-gemini"], fresh_agy);
    assert_eq!(mixed.pools["agy-3p"].source, "orca-antigravity");
    assert!(!mixed.probe_checked_at.contains_key("orca-claude"));
}

#[test]
fn unchanged_orca_after_claude_stream_sets_checked_at_without_backoff_and_throttles() {
    let time = 1_700_000_000_i64;
    let mut store = QuotaStore::default();
    let mut stream = PoolCache::new("claude-stream", time - 5);
    stream.window_with_reset("5h", 75.0, Some(time + 9_000), Some(FIVE_HOUR_WINDOW_SEC));
    stream.resets_at = Some(time + 9_000);
    store.pools.insert("anthropic".into(), stream.clone());

    let older_orca = json!({"rateLimits":{"claude":{
        "status":"ok","updatedAt":(time - 20) * 1000,
        "session":{"usedPercent":30,"windowMinutes":300,"resetsAt":time + 9_000}
    }}});
    let mut calls = 0;
    assert!(probe_orca_claude_usage_with(
        &mut store,
        time,
        false,
        || {
            calls += 1;
            Some(older_orca.clone())
        }
    ));
    assert_eq!(calls, 1);
    assert_eq!(store.pools["anthropic"], stream);
    assert!(!store.probe_backoff_until.contains_key("orca-claude"));
    assert_eq!(store.probe_checked_at.get("orca-claude"), Some(&time));

    // Throttled within ORCA_RECHECK_SEC.
    assert!(!probe_orca_claude_usage_with(
        &mut store,
        time + ORCA_RECHECK_SEC - 1,
        false,
        || {
            calls += 1;
            Some(older_orca.clone())
        }
    ));
    assert_eq!(calls, 1);

    // Allowed again once ORCA_RECHECK_SEC elapses.
    assert!(probe_orca_claude_usage_with(
        &mut store,
        time + ORCA_RECHECK_SEC,
        false,
        || {
            calls += 1;
            Some(older_orca.clone())
        }
    ));
    assert_eq!(calls, 2);
}

#[test]
fn probe_codex_sessions_picks_newest_snapshot_across_top_five_rollouts() -> io::Result<()> {
    let home = TempDir::new();
    let dir = home.0.join("sessions/2026/12/23");
    fs::create_dir_all(&dir)?;

    let valid = json!({
        "timestamp": 950,
        "payload": {"rate_limits": {"primary": {"used_percent": 25, "resets_at": 2_000}}}
    });
    let expired_older = json!({
        "timestamp": 500,
        "payload": {"rate_limits": {"primary": {"used_percent": 90, "resets_at": 900}}}
    });
    let a_path = dir.join("rollout-a.jsonl");
    let b_path = dir.join("rollout-b.jsonl");
    fs::write(&a_path, format!("{valid}\n"))?;
    fs::write(&b_path, format!("{expired_older}\n"))?;
    // Deterministic mtimes: rollout-b is newer on disk while carrying an older expired reading.
    let base = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    fs::File::options()
        .write(true)
        .open(&a_path)?
        .set_modified(base)?;
    fs::File::options()
        .write(true)
        .open(&b_path)?
        .set_modified(base + Duration::from_secs(10))?;

    let found = probe_codex_sessions(&home.0, 1_000).expect("newer valid snapshot");
    assert_eq!(found.updated_at, 950);
    assert_eq!(found.remaining_percent, Some(75.0));

    // On equal updated_at, prefer remaining_percent.is_some().
    let expired_tie = json!({
        "timestamp": 950,
        "payload": {"rate_limits": {"primary": {"used_percent": 90, "resets_at": 900}}}
    });
    fs::write(&b_path, format!("{expired_tie}\n"))?;
    let tied = probe_codex_sessions(&home.0, 1_000).expect("tie prefers valid snapshot");
    assert_eq!(tied.updated_at, 950);
    assert_eq!(tied.remaining_percent, Some(75.0));

    // A strictly newer expired snapshot intentionally masks an older valid snapshot.
    let expired_newer = json!({
        "timestamp": 980,
        "payload": {"rate_limits": {"primary": {"used_percent": 90, "resets_at": 990}}}
    });
    fs::write(&b_path, format!("{expired_newer}\n"))?;
    assert!(probe_codex_sessions(&home.0, 1_000).is_none());
    Ok(())
}

#[test]
fn agy_usage_overwrites_stale_or_zero_limit_fallback_and_keeps_fresh_without_backoff() {
    let time = 1_700_000_000_i64;
    let payload = |frac: f64| {
        json!({"command":{"data":{"groups":[
            {"name":"Gemini","buckets":[
                {"window":"5h","remaining_fraction":frac,"reset_time":"2099-01-01T00:00:00Z"}
            ]}
        ]}}})
    };
    let make_fallback = |age: i64| {
        let mut c = PoolCache::new("limit-fallback", time - age);
        c.remaining_percent = Some(0.0);
        c.cooldown_until = Some(time + 1_800);
        c
    };

    // Fresh (< 60s) non-zero reading keeps limit-fallback and returns Unchanged (no failure).
    let mut fresh = QuotaStore::default();
    let saved = make_fallback(20);
    fresh.pools.insert("agy-gemini".into(), saved.clone());
    assert_eq!(
        apply_usage_outcome(&payload(0.8), &mut fresh, time, false),
        ProbeOutcome::Unchanged
    );
    assert_eq!(fresh.pools["agy-gemini"], saved);

    // Zero reading overwrites even fresh limit-fallback.
    assert_eq!(
        apply_usage_outcome(&payload(0.0), &mut fresh, time, false),
        ProbeOutcome::Updated
    );
    assert_eq!(fresh.pools["agy-gemini"].source, "agy-usage");
    assert_eq!(fresh.pools["agy-gemini"].remaining_percent, Some(0.0));

    // Stale (>= 60s) limit-fallback is overwritten by non-zero reading.
    let mut stale = QuotaStore::default();
    stale.pools.insert("agy-gemini".into(), make_fallback(60));
    assert_eq!(
        apply_usage_outcome(&payload(0.75), &mut stale, time, false),
        ProbeOutcome::Updated
    );
    assert_eq!(stale.pools["agy-gemini"].source, "agy-usage");
    assert_eq!(stale.pools["agy-gemini"].remaining_percent, Some(75.0));

    // Force refresh overwrites fresh limit-fallback.
    let mut forced = QuotaStore::default();
    forced.pools.insert("agy-gemini".into(), make_fallback(10));
    assert_eq!(
        apply_usage_outcome(&payload(0.9), &mut forced, time, true),
        ProbeOutcome::Updated
    );
    assert_eq!(forced.pools["agy-gemini"].source, "agy-usage");
}

#[test]
fn expired_pool_bypasses_throttle_once_then_throttles_until_recheck_window() {
    let time = 1_700_000_000_i64;
    let expired_at = time + 30;
    let mut store = QuotaStore::default();
    let mut anth = PoolCache::new("orca-claude", time - 10);
    anth.remaining_percent = Some(50.0);
    anth.resets_at = Some(expired_at);
    store.pools.insert("anthropic".into(), anth);
    store.probe_checked_at.insert("orca-claude".into(), time);

    let unchanged = json!({"rateLimits":{"claude":{
        "status":"ok","updatedAt":(time - 10) * 1000,
        "session":{"usedPercent":50,"windowMinutes":300,"resetsAt":time + 9_000}
    }}});
    // Keep anthropic unreplaced by using a fresh manual entry on codex only? Simpler:
    // keep anthropic unreplaced by returning codex only (unchanged) while anthropic stays expired.
    let mut codex = PoolCache::new("orca-codex", time - 10);
    codex.window_with_reset("5h", 80.0, Some(time + 9_000), Some(FIVE_HOUR_WINDOW_SEC));
    codex.resets_at = Some(time + 9_000);
    store.pools.insert("openai".into(), codex);
    let same_codex = json!({"rateLimits":{"codex":{
        "status":"ok","updatedAt":(time - 10) * 1000,
        "session":{"usedPercent":20,"windowMinutes":300,"resetsAt":time + 9_000}
    }}});

    let mut calls = 0;
    // checked (time) < expired_at (time + 30): bypasses throttle once at time + 35.
    assert!(probe_orca_claude_usage_with(
        &mut store,
        time + 35,
        false,
        || {
            calls += 1;
            Some(same_codex.clone())
        }
    ));
    assert_eq!(calls, 1);
    assert_eq!(
        store.probe_checked_at.get("orca-claude"),
        Some(&(time + 35))
    );

    // checked (time + 35) >= expired_at (time + 30): stays throttled at time + 40.
    assert!(!probe_orca_claude_usage_with(
        &mut store,
        time + 40,
        false,
        || {
            calls += 1;
            Some(unchanged.clone())
        }
    ));
    assert_eq!(calls, 1);

    // Same boundary behavior for agy-usage.
    let mut agy_store = QuotaStore::default();
    let mut agy = PoolCache::new("agy-usage", time - 10);
    agy.remaining_percent = Some(0.0);
    agy.cooldown_until = Some(expired_at);
    agy_store.pools.insert("agy-gemini".into(), agy);
    let mut agy_manual = PoolCache::new("manual", time - 10);
    agy_manual.remaining_percent = Some(50.0);
    agy_store.pools.insert("agy-3p".into(), agy_manual);
    agy_store.probe_checked_at.insert("agy-usage".into(), time);
    let agy_only_3p = json!({"command":{"data":{"groups":[
        {"name":"Claude","buckets":[
            {"window":"5h","remaining_fraction":0.8,"reset_time":"2099-01-01T00:00:00Z"}
        ]}
    ]}}});
    let mut agy_calls = 0;
    assert!(probe_agy_usage_with(
        &mut agy_store,
        time + 35,
        false,
        || {
            agy_calls += 1;
            Some(agy_only_3p.clone())
        }
    ));
    assert_eq!(agy_calls, 1);
    assert_eq!(
        agy_store.probe_checked_at.get("agy-usage"),
        Some(&(time + 35))
    );
    assert!(!probe_agy_usage_with(
        &mut agy_store,
        time + 40,
        false,
        || {
            agy_calls += 1;
            Some(agy_only_3p.clone())
        }
    ));
    assert_eq!(agy_calls, 1);
}

#[test]
fn future_orca_updated_at_clamps_to_now_and_preserves_newer_local_entries() {
    let time = 1_700_000_000_i64;
    let future_payload = json!({"rateLimits":{
        "claude":{
            "status":"ok","updatedAt":(time + 3_600) * 1000,
            "session":{"usedPercent":10,"windowMinutes":300,"resetsAt":time + 9_000}
        },
        "codex":{
            "status":"ok","updatedAt":(time + 3_600) * 1000,
            "session":{"usedPercent":15,"windowMinutes":300,"resetsAt":time + 9_000}
        }
    }});

    let mut store = QuotaStore::default();
    let mut fallback = PoolCache::new("limit-fallback", time);
    fallback.remaining_percent = Some(0.0);
    fallback.cooldown_until = Some(time + 1_800);
    let mut stream = PoolCache::new("codex-session", time);
    stream.remaining_percent = Some(60.0);
    store.pools.insert("anthropic".into(), fallback.clone());
    store.pools.insert("openai".into(), stream.clone());

    assert_eq!(
        apply_orca_usage(&future_payload, &mut store, time),
        ProbeOutcome::Unchanged
    );
    assert_eq!(store.pools["anthropic"], fallback);
    assert_eq!(store.pools["openai"], stream);

    // Also verify claude-stream at now_ts is preserved against future Orca clock.
    let mut stream_store = QuotaStore::default();
    let mut cs = PoolCache::new("claude-stream", time);
    cs.remaining_percent = Some(72.0);
    stream_store.pools.insert("anthropic".into(), cs.clone());
    assert_eq!(
        apply_orca_usage(&future_payload, &mut stream_store, time),
        ProbeOutcome::Updated
    );
    assert_eq!(stream_store.pools["anthropic"], cs);
    assert_eq!(stream_store.pools["openai"].updated_at, time);
}

#[test]
fn future_probe_checked_at_is_ignored_and_pruned_by_inspect() -> io::Result<()> {
    let time = 1_700_000_000_i64;
    let mut store = QuotaStore::default();
    store
        .probe_checked_at
        .insert("orca-claude".into(), time + 3_600);
    let mut calls = 0;
    let payload = json!({"rateLimits":{"claude":{
        "status":"ok","updatedAt":(time - 5) * 1000,
        "session":{"usedPercent":25,"windowMinutes":300,"resetsAt":time + 9_000}
    }}});
    assert!(probe_orca_claude_usage_with(
        &mut store,
        time,
        false,
        || {
            calls += 1;
            Some(payload.clone())
        }
    ));
    assert_eq!(calls, 1);

    let mut agy_store = QuotaStore::default();
    agy_store
        .probe_checked_at
        .insert("agy-usage".into(), time + 3_600);
    let mut agy_calls = 0;
    assert!(probe_agy_usage_with(&mut agy_store, time, false, || {
        agy_calls += 1;
        None
    }));
    assert_eq!(agy_calls, 1);

    // inspect_pools_with_orca prunes future probe_checked_at entries from quota.json.
    let dir = TempDir::new();
    let real_now = now();
    QuotaStore::update(&dir.0, |s| {
        s.probe_checked_at
            .insert("orca-claude".into(), real_now + 3_600);
        s.probe_checked_at.insert("agy-usage".into(), real_now - 10);
    })?;
    let engines = BTreeMap::new();
    inspect_pools_with_orca(&dir.0, &dir.0, &engines, false, false)?;
    let reloaded = QuotaStore::load(&dir.0)?;
    assert!(!reloaded.probe_checked_at.contains_key("orca-claude"));
    assert_eq!(
        reloaded.probe_checked_at.get("agy-usage"),
        Some(&(real_now - 10))
    );
    Ok(())
}

#[test]
fn clear_quota_on_orca_antigravity_clears_orca_claude_probe_keys() -> io::Result<()> {
    let dir = TempDir::new();
    let time = now();
    QuotaStore::update(&dir.0, |s| {
        s.pools.insert(
            "agy-gemini".into(),
            PoolCache::new("orca-antigravity", time),
        );
        s.pools
            .insert("agy-3p".into(), PoolCache::new("agy-usage", time));
        s.probe_backoff_until
            .insert("orca-claude".into(), time + 45);
        s.probe_checked_at.insert("orca-claude".into(), time);
        s.probe_backoff_until.insert("agy-usage".into(), time + 45);
        s.probe_checked_at.insert("agy-usage".into(), time);
    })?;

    // Clearing plain agy-usage pool leaves orca-claude keys intact.
    clear_quota_in(&dir.0, Some("agy-3p"), false)?;
    let after_agy = QuotaStore::load(&dir.0)?;
    assert!(!after_agy.probe_backoff_until.contains_key("agy-usage"));
    assert!(!after_agy.probe_checked_at.contains_key("agy-usage"));
    assert!(after_agy.probe_backoff_until.contains_key("orca-claude"));
    assert!(after_agy.probe_checked_at.contains_key("orca-claude"));

    // Clearing orca-antigravity pool clears both agy-usage and orca-claude keys.
    clear_quota_in(&dir.0, Some("agy-gemini"), false)?;
    let after_orca_ag = QuotaStore::load(&dir.0)?;
    assert!(!after_orca_ag.pools.contains_key("agy-gemini"));
    assert!(!after_orca_ag
        .probe_backoff_until
        .contains_key("orca-claude"));
    assert!(!after_orca_ag.probe_checked_at.contains_key("orca-claude"));
    Ok(())
}

#[test]
fn apply_orca_usage_with_ok_status_and_zero_valid_buckets_fails() {
    let time = 1_700_000_000_i64;
    let empty_ok = json!({"rateLimits":{
        "claude":{"status":"ok","updatedAt":time * 1000,
            "session":{"usedPercent":50,"resetsAt":time - 10}},
        "codex":{"status":"ok","updatedAt":time * 1000},
        "antigravity":{"status":"ok","updatedAt":time * 1000,"buckets":[
            {"id":"gemini-5h","disabled":true,"usedPercent":10,"resetsAt":time + 3_600}
        ]}
    }});
    let mut store = QuotaStore::default();
    store
        .probe_backoff_until
        .insert("orca-claude".into(), time - 1);
    assert_eq!(
        apply_orca_usage(&empty_ok, &mut store, time),
        ProbeOutcome::Failed
    );
    assert!(probe_orca_claude_usage_with(
        &mut store,
        time,
        false,
        || { Some(empty_ok.clone()) }
    ));
    assert_eq!(
        store.probe_backoff_until.get("orca-claude"),
        Some(&(time + PROBE_FAILURE_BACKOFF_SEC))
    );
    assert!(!store.probe_checked_at.contains_key("orca-claude"));
}

#[test]
fn record_limit_hit_proximity_handles_window_drift_and_extreme_resets() -> io::Result<()> {
    let dir = TempDir::new();
    let time = now();
    let seed = |pool: &str, five: i64, weekly: i64| -> io::Result<()> {
        let mut cache = PoolCache::new("orca-claude", time - 30);
        cache.window_with_reset("5h", 80.0, Some(five), Some(FIVE_HOUR_WINDOW_SEC));
        cache.window_with_reset("weekly", 40.0, Some(weekly), Some(WEEKLY_WINDOW_SEC));
        cache.resets_at = Some(five);
        QuotaStore::update(&dir.0, |s| {
            s.pools.insert(pool.into(), cache);
        })?;
        Ok(())
    };

    // 5h reset drifts just past FIVE_HOUR_WINDOW_SEC (+30s): proximity still hits 5h, not weekly.
    let five_edge = time + FIVE_HOUR_WINDOW_SEC - 10;
    let weekly_far = time + 200_000;
    seed("drift-5h-over", five_edge, weekly_far)?;
    record_limit_hit(
        &dir.0,
        "drift-5h-over",
        Some(time + FIVE_HOUR_WINDOW_SEC + 30),
        "5h drift",
    )?;
    let d5 = &QuotaStore::load(&dir.0)?.pools["drift-5h-over"];
    assert_eq!(d5.five_hour_remaining, Some(0.0));
    assert_eq!(d5.weekly_remaining, Some(40.0));

    // Weekly reset is within FIVE_HOUR_WINDOW_SEC (-60s): proximity still hits weekly, not 5h.
    let five_short = time + 3_600;
    let weekly_soon = time + FIVE_HOUR_WINDOW_SEC - 60;
    seed("drift-weekly-under", five_short, weekly_soon)?;
    record_limit_hit(
        &dir.0,
        "drift-weekly-under",
        Some(time + FIVE_HOUR_WINDOW_SEC - 30),
        "weekly soon",
    )?;
    let dw = &QuotaStore::load(&dir.0)?.pools["drift-weekly-under"];
    assert_eq!(dw.weekly_remaining, Some(0.0));
    assert_eq!(dw.five_hour_remaining, Some(80.0));

    // Extreme i64::MAX reset does not overflow.
    seed("extreme-max", five_short, weekly_far)?;
    record_limit_hit(&dir.0, "extreme-max", Some(i64::MAX), "max")?;
    let mx = &QuotaStore::load(&dir.0)?.pools["extreme-max"];
    assert_eq!(mx.weekly_remaining, Some(0.0));
    assert_eq!(mx.weekly_resets_at, Some(i64::MAX));
    assert_eq!(mx.five_hour_remaining, Some(80.0));
    Ok(())
}

#[test]
fn orca_antigravity_replaces_expired_cooldown_agy_and_throttles_missing_primary() {
    let time = 1_700_000_000_i64;
    let payload = json!({"rateLimits":{"antigravity":{
        "status":"ok","updatedAt":(time - 10) * 1000,
        "buckets":[
            {"id":"gemini-5h","windowName":"5h","windowMinutes":300,"usedPercent":20,"resetsAt":time + 3_600}
        ]
    }}});

    let mut store = QuotaStore::default();
    let mut expired_cd = PoolCache::new("agy-usage", time - 30);
    expired_cd.remaining_percent = Some(0.0);
    expired_cd.cooldown_until = Some(time - 5);
    expired_cd.resets_at = Some(time + 3_600);
    store.pools.insert("agy-gemini".into(), expired_cd);

    let mut stale_anth = PoolCache::new("orca-claude", time - ORCA_CACHE_TTL_SEC - 60);
    stale_anth.remaining_percent = Some(50.0);
    store.pools.insert("anthropic".into(), stale_anth);

    assert_eq!(
        apply_orca_usage(&payload, &mut store, time),
        ProbeOutcome::Updated
    );
    assert_eq!(store.pools["agy-gemini"].source, "orca-antigravity");
    assert_eq!(store.pools["agy-gemini"].five_hour_remaining, Some(80.0));
    // Existing stale anthropic absent from response triggers throttle.
    assert_eq!(store.probe_checked_at.get("orca-claude"), Some(&time));

    // openai_ready does not lock out limit-fallback for 300s.
    let mut oai_store = QuotaStore::default();
    let mut anth = PoolCache::new("orca-claude", time - 10);
    anth.remaining_percent = Some(80.0);
    anth.resets_at = Some(time + 9_000);
    let mut oai_fb = PoolCache::new("limit-fallback", time - 10);
    oai_fb.remaining_percent = Some(0.0);
    oai_fb.cooldown_until = Some(time + 1_800);
    oai_store.pools.insert("anthropic".into(), anth);
    oai_store.pools.insert("openai".into(), oai_fb);
    let mut calls = 0;
    let codex_ok = json!({"rateLimits":{"codex":{
        "status":"ok","updatedAt":(time - 5) * 1000,
        "session":{"usedPercent":10,"windowMinutes":300,"resetsAt":time + 9_000}
    }}});
    assert!(probe_orca_claude_usage_with(
        &mut oai_store,
        time,
        false,
        || {
            calls += 1;
            Some(codex_ok.clone())
        }
    ));
    assert_eq!(calls, 1);
    assert_eq!(oai_store.pools["openai"].source, "orca-codex");
}
