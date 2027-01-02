use super::*;
fn logs(dir: &Path, t: i64) -> io::Result<()> {
    let codex = json!({"timestamp":t-2000,"payload":{"rate_limits":{"primary":{"used_percent":20,"resets_at":t+3600}}}});
    let claude =
        json!({"error":"rate_limit","quotaLimits":{"status":"rejected","resetsAt":t+3600}});
    write_private_json(&dir.join("sessions/rollout-live.jsonl"), &codex)?;
    write_private_json(&dir.join("projects/app/log.jsonl"), &claude)
}
#[test]
fn toggles_and_local_sources() -> io::Result<()> {
    for (name, c, o, x) in [
        ("", false, false, false),
        ("CLAUDE", true, false, false),
        ("ORCA", false, true, false),
        ("CODEX", false, false, true),
    ] {
        let cfg = QuotaConfig {
            disable_claude_probe: c,
            disable_orca_quota_probe: o,
            disable_codex_probe: x,
        };
        let key = format!("CHAIN_HOME_DISABLE_{name}_QUOTA_PROBE");
        let flags = (c, c || o, x);
        assert_eq!(probe_flags_with(&cfg, |_| None), flags);
        let env = |k: &str| (k == key).then(|| "1".into());
        assert_eq!(probe_flags_with(&QuotaConfig::default(), env), flags);
    }
    let d = &TempDir::new().0;
    let mut empty = QuotaStore::default();
    let probe = probe_codex_app_server_usage;
    assert!(!probe(d, d, &mut empty, T, true, false));
    assert!(empty.pools.is_empty() && empty.probe_backoff_until.is_empty());
    let t = now();
    logs(d, t)?;
    let inspect = |disabled, orca_off, refresh| {
        let opts = ProbeOptions {
            refresh,
            probe_orca: !refresh,
            claude_disabled: disabled,
            orca_quota_disabled: orca_off,
            codex_disabled: true,
            homes: (d.clone(), d.clone()),
        };
        inspect_pools_with_flags(d, d, &BTreeMap::new(), opts)
    };
    let put = |a: PoolCache, b| {
        QuotaStore::update(d, |s| {
            for p in [AG, THIRD] {
                s.pools
                    .insert(p.into(), cache(USAGE, t - 10, 91., Some(t + 3600)));
            }
            s.probe_checked_at.insert(USAGE.into(), t);
            if a.source != OC {
                s.probe_checked_at.insert(OC.into(), t + 3600);
            }
            s.pools.insert(AN.into(), a);
            s.pools.insert(MY.into(), b);
        })
    };
    for (a, b) in [(OC, OC), ("claude-session", "claude-stream")] {
        let before = put(
            cache(a, t - 10, 0., Some(t + 3600)),
            cache(b, t - 10, 88., Some(t + 3600)),
        )?;
        let p = inspect(true, true, false)?;
        assert_eq!(p[AN].remaining_percent, None);
        assert!(p[AN].source.is_empty() && !p[AN].in_cooldown && !p.contains_key(MY));
        fields!(p[AI], source: "codex-session", remaining_percent: Some(80.));
        for k in [AG, THIRD] {
            fields!(p[k], source: USAGE, remaining_percent: Some(91.));
        }
        let saved = QuotaStore::load(d)?;
        assert_eq!(saved.pools, before.pools);
        assert_eq!(saved.probe_checked_at, BTreeMap::from([(USAGE.into(), t)]));
    }
    fs::remove_file(d.join("sessions/rollout-live.jsonl"))?;
    put(
        cache("manual", t, 42., None),
        cache(FB, t, 0., Some(t + 1800)),
    )?;
    let p = inspect(true, true, false)?;
    fields!(p[AN], source: "manual", remaining_percent: Some(42.));
    assert_eq!(p[MY].source, FB);
    assert!(p[MY].in_cooldown);
    assert_eq!(p[AI].remaining_percent, Some(80.));
    QuotaStore::update(d, |s| {
        s.pools.remove(AN);
        s.pools.remove(MY);
    })?;
    let p = inspect(false, true, false)?;
    assert_eq!(p[AN].source, "claude-session");
    assert!(p[AN].in_cooldown);
    assert_eq!(p[AI].remaining_percent, Some(80.));
    assert!(!QuotaStore::load(d)?.probe_backoff_until.contains_key(OC));
    logs(d, t)?;
    QuotaStore::update(d, |s| {
        let stale = cache("orca-codex", t - 1920, 25., Some(t + 3600));
        s.pools.insert(AI.into(), stale);
    })?;
    for (off, src) in [(true, "codex-session"), (false, "orca-codex")] {
        let p = inspect(off, off, true)?;
        assert_eq!(p[AI].source, src);
        assert_ne!(p[AI].stale, off);
        assert_eq!(p[AI].remaining_percent, Some(if off { 80. } else { 25. }));
    }
    Ok(())
}
#[test]
fn cache_expiry_partial_population_refresh_and_eviction() -> io::Result<()> {
    let d = &TempDir::new().0;
    let homes = (d.clone(), d.clone());
    let map = Mutex::default();
    let read = |force, disabled| session_readings(&map, homes.clone(), 100, force, disabled);
    assert_eq!(read(false, false), (None, vec![]));
    logs(d, 3000)?;
    assert_eq!(read(false, false), (None, vec![]));
    let first = read(true, false);
    assert_eq!(first.0.as_ref().unwrap().remaining_percent, Some(80.));
    assert_eq!(first.1.len(), 1);
    let update = json!({"rate_limits":{"primary":{"used_percent":40}}});
    write_private_json(&d.join("sessions/rollout-live.jsonl"), &update)?;
    assert_eq!(read(false, false), first);
    let age = |secs| {
        let at = Instant::now() - Duration::from_secs(secs);
        map.lock().unwrap().get_mut(&homes).unwrap().0 = at;
        at
    };
    age(30);
    let codex = read(false, true).0;
    assert_eq!(codex.as_ref().unwrap().remaining_percent, Some(60.));
    let at = age(5);
    assert_eq!(read(false, false), (codex, first.1));
    let entries = map.lock().unwrap();
    assert_eq!(entries[&homes].0, at);
    assert!(entries[&homes].2.is_some());
    drop(entries);
    let key = |i: usize| (d.join((i / 3).to_string()), d.join((i % 3).to_string()));
    let map = Mutex::default();
    for i in 0..9 {
        session_readings(&map, key(i), 100, false, false);
        if i == 4 {
            map.lock().unwrap().get_mut(&key(i)).unwrap().0 -= Duration::from_secs(10);
        }
    }
    let entries = map.lock().unwrap();
    assert_eq!(entries.len(), 8);
    for i in 0..9 {
        assert_eq!(entries.contains_key(&key(i)), i != 4);
    }
    Ok(())
}
#[test]
fn large_session_tails_find_late_events_and_only_codex_falls_back() -> io::Result<()> {
    let home = TempDir::new();
    let codex = home.0.join("sessions/rollout-large.jsonl");
    let claude = home.0.join("projects/large.jsonl");
    let padding = json!({"text": "한".repeat(220_000)});
    let early = json!({"rate_limits":{"primary":{"used_percent":12,"resets_at":800}}});
    let late = json!({"timestamp":250,"payload":{"rate_limits":{"primary":{"used_percent":63,"resets_at":950}}}});
    let rejected =
        |reset| json!({"error":"rate_limit","quotaLimits":{"status":"rejected","resetsAt":reset}});
    let log = |file: &Path, first: Value, last: Value| {
        let text = format!("{first}\n{padding}\n{last}\n");
        crate::fs_util::atomic_write_bytes(file, text.as_bytes(), None)
    };
    log(&codex, early.clone(), late)?;
    log(&claude, rejected(900), rejected(650))?;
    let read = || probe_codex_sessions(&home.0, 400).unwrap();
    let reading = read();
    assert_eq!(reading.updated_at, 250);
    fields!(reading, remaining_percent: Some(37.), resets_at: Some(950));
    let check_claude = |t| {
        let rows = probe_claude_sessions(&home.0, 400);
        assert_eq!(rows.len(), 1);
        assert_eq!((&*rows[0].0, rows[0].1.cooldown_until), (AN, Some(t)));
    };
    check_claude(650);
    let first_line = format!("{}\n", rejected(720));
    let rest = " ".repeat(512 * 1024 - first_line.len() - 3);
    fs::write(claude, format!("{padding}\n{first_line}{{}}{rest}\n"))?;
    check_claude(720);
    log(&codex, early, json!({"rate_limits":null}))?;
    fields!(read(), remaining_percent: Some(88.), resets_at: Some(800));
    Ok(())
}

#[test]
fn codex_uses_last_valid_snapshot_and_drops_each_expired_window() {
    let home = TempDir::new();
    let log = home.0.join("sessions/2026/12/14/rollout-test.jsonl");
    let first = json!({"rate_limits":{"primary":{"used_percent":25,"resets_at":9000}}});
    let current = json!({"payload":{"rate_limits":{
        "primary":{"used_percent":101.0,"window_minutes":300,"resets_at":1100},
        "secondary":{"used_percent":35,"window_minutes":10080,"resets_at":1200}
    }}});
    let text = format!("{first}\n{current}\n{{\"rate_limits\":null}}\ninvalid\n");
    crate::fs_util::atomic_write_bytes(&log, text.as_bytes(), None).unwrap();
    let probe = |time| probe_codex_sessions(&home.0, time);
    for (time, short, reset) in [(1000, Some(0.), Some(1100)), (1100, None, None)] {
        let c = probe(time).unwrap();
        windows(&c, short, Some(65.), short.unwrap_or(65.));
        resets(&c, reset, Some(1200), reset.unwrap_or(1200));
        fields!(c, source: "codex-session", cooldown_until: reset);
        fields!(c, five_hour_window_sec: short.map(|_|18000), weekly_window_sec: Some(604800));
    }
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
    let log = data.map(|v| v.to_string()).join("\n");
    fs::write(dir.join("log.jsonl"), log).unwrap();
    let rows = probe_claude_sessions(&home.0, 400);
    assert_eq!(rows.len(), 2);
    for ((pool, c), (name, t)) in rows.iter().zip([(AN, 900), (MY, 700)]) {
        assert_eq!(pool, name);
        assert_eq!(*c, cache("claude-session", c.updated_at, 0., Some(t)));
    }
    assert!(probe_claude_sessions(&home.0, 900).is_empty());
}
