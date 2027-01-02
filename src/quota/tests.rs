#[cfg(unix)]
use super::codex_probe::query_codex_rpc_with_exe as query_rpc;
use super::select_tier_candidates_with_boosts as rank;
use super::*;
use super::{
    codex_probe::{apply_codex_rpc_usage as rpc, probe_codex_app_server_usage_with as codex},
    probes::{ProbeOutcome::*, *},
    sessions::{probe_claude_sessions, probe_codex_sessions, session_readings},
};
use crate::{
    config::QuotaConfig,
    ledger::{append_event, LedgerEvent},
    test_support::TempDir,
};
use serde_json::{json, Value};
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};
macro_rules! fields {
    ($row:expr, $($field:ident: $want:expr),+ $(,)?) => {{
        let row = &$row;
        $(assert_eq!(row.$field, $want, stringify!($field));)+
    }};
}
mod orca_sync;
mod sessions;
const T: i64 = 1700000000;
const AI: &str = "openai";
const AN: &str = "anthropic";
const MY: &str = "anthropic-mythos";
const THIRD: &str = "agy-3p";
const USAGE: &str = "agy-usage";
const AG: &str = "agy-gemini";
const FB: &str = "limit-fallback";
const OC: &str = "orca-claude";
const RPC: &str = "codex-app-server";
fn cache(source: &str, time: i64, left: f64, reset: Option<i64>) -> PoolCache {
    let mut c = PoolCache::new(source, time);
    c.remaining_percent = Some(left);
    c.resets_at = reset;
    c.cool_if_empty();
    c
}
fn seeded(pool: &str, c: PoolCache) -> QuotaStore {
    let mut s = QuotaStore::default();
    s.pools.insert(pool.into(), c);
    s
}
fn windows(c: &PoolCache, short: Option<f64>, week: Option<f64>, left: f64) {
    fields!(c, five_hour_remaining: short, weekly_remaining: week, remaining_percent: Some(left));
}
fn resets(c: &PoolCache, short: Option<i64>, week: Option<i64>, first: i64) {
    fields!(c, five_hour_resets_at: short, weekly_resets_at: week, resets_at: Some(first));
}
fn status(s: &QuotaStore, pool: &str, t: i64) -> PoolStatus {
    let dir = TempDir::new();
    s.clone().statuses(&BTreeMap::new(), &dir.0, t).unwrap()[pool].clone()
}
#[test]
fn rpc_shapes_windows_and_privacy() {
    let mut s = QuotaStore::default();
    let data = json!({"rateLimits":{
            "primary":{"usedPercent":28.5,"windowDurationMins":300,"resetsAt":T+7200},
            "secondary":{"usedPercent":45,"windowDurationMins":10080,"resetsAt":T+300000}}});
    for result in [Updated, Unchanged] {
        assert_eq!(rpc(&data, &mut s, T), result);
    }
    let c = &s.pools[AI];
    fields!(c, source: RPC, updated_at: T);
    assert!(c.note.is_empty());
    windows(c, Some(71.5), Some(55.), 55.);
    resets(c, Some(T + 7200), Some(T + 300000), T + 7200);
    fields!(c, five_hour_window_sec: Some(18000), weekly_window_sec: Some(604800));
    let snake = json!({"rateLimits":{"primary":{"used_percent":35,"window_minutes":10080,"resets_at":T+400000}}});
    assert_eq!(rpc(&snake, &mut s, T), Updated);
    let c = &s.pools[AI];
    windows(c, None, Some(65.), 65.);
    fields!(c, weekly_window_sec: Some(604800), weekly_resets_at: Some(T + 400000));
    for (key, field) in [("codex", "unrelated"), ("default", "codex")] {
        let payload = json!({"rateLimitsByLimitId":{
        "other":{"limitId":"other","primary":{"usedPercent":99}},
        (key):{"limitId":field,"email":"secret@example.com","org":"secret-org","accountId":"acct_12345",
        "credits":{"balance":99.5},"planType":"pro","primary":{"usedPercent":20},"secondary":{"usedPercent":12}}
        }});
        let mut s = QuotaStore::default();
        assert_eq!(rpc(&payload, &mut s, T), Updated);
        fields!(s.pools[AI], five_hour_remaining: Some(80.), weekly_remaining: Some(88.), source: RPC);
        let saved = serde_json::to_string(&s).unwrap();
        for secret in ["secret", "acct_", "99.5", "credits", "balance", "planType"] {
            assert!(!saved.contains(secret));
        }
    }
}
#[test]
fn rpc_precedence_age_and_backoff() {
    let data = json!({"rateLimits":{"primary":{"usedPercent":90,"resetsAt":T-10},
            "secondary":{"usedPercent":25,"resetsAt":T+100000}}});
    let manual = cache("manual", T - 30, 42., None);
    let mut s = seeded(AI, manual.clone());
    let expired = json!({"rateLimits":{"primary":{"usedPercent":50,"resetsAt":T}}});
    assert_eq!(rpc(&expired, &mut s, T), Failed);
    assert_eq!(rpc(&data, &mut s, T), Unchanged);
    assert_eq!(s.pools[AI], manual);
    assert!(!codex(&mut s, T, false, || panic!()));
    for (src, age, left) in [(FB, 10, 0.), ("orca-codex", 1860, 30.), (RPC, -3600, 50.)] {
        let mut s = seeded(AI, cache(src, T - age, left, Some(T + 3600)));
        assert!(codex(&mut s, T, false, || Some(data.clone())));
        let c = &s.pools[AI];
        windows(c, None, Some(75.), 75.);
        fields!(c, cooldown_until: None, updated_at: T);
        let fresh = status(&s, AI, T);
        assert_eq!(fresh.source, RPC);
        assert!(!fresh.stale);
        assert!(!codex(&mut s, T + 299, false, || panic!()));
        assert!(codex(&mut s, T + 310, false, || None));
        let old = status(&s, AI, T + 310);
        assert!(old.stale);
        assert_eq!(old.probe_backoff_until, Some(T + 355));
    }
}
#[cfg(unix)]
#[test]
fn rpc_handshake_notifications_and_errors() -> io::Result<()> {
    let dir = &TempDir::new().0;
    let home = dir.join("home");
    let run = |script: &str| fake_rpc(dir, script, 3000);
    let ok = r#"test "$1" = app-server || exit 2
printf '%s' "$CODEX_HOME" > invoked
read -r init
printf '%s' "$init" > init.json
echo '{"method":"status","params":{"ready":false}}'
echo '{"id":1,"result":{}}'
read -r notify
read -r query
echo "$notify" | grep -q initialized || exit 3
echo "$query" | grep -q account/rateLimits/read || exit 4
echo '{"id":2,"result":{"rateLimits":{"primary":{"usedPercent":18}}}}'"#;
    assert!(run(ok)?.is_none());
    assert!(!dir.join("invoked").exists());
    fs::create_dir(&home)?;
    for tail in ["", "sleep 5"] {
        let data = run(&format!("{ok}\n{tail}"))?.unwrap();
        assert_eq!(data["rateLimits"]["primary"]["usedPercent"], 18);
        let invoked = fs::read_to_string(dir.join("invoked"))?;
        assert_eq!(invoked, home.to_string_lossy());
        let init: Value = serde_json::from_slice(&fs::read(dir.join("init.json"))?)?;
        let version = &init["params"]["clientInfo"]["version"];
        assert_eq!(version, env!("CARGO_PKG_VERSION"));
    }
    assert!(run(r#"read -r init
echo '{"id":1,"error":{"code":-32000}}'"#)?
    .is_none());
    Ok(())
}
#[cfg(unix)]
fn fake_rpc(dir: &Path, script: &str, ms: u64) -> io::Result<Option<Value>> {
    let exe = dir.join("codex");
    let data = format!("#!/bin/sh\n{script}\n");
    crate::fs_util::atomic_write_bytes(&exe, data.as_bytes(), Some(0o700))?;
    let deadline = Duration::from_millis(ms);
    let home = dir.join("home");
    Ok(query_rpc(&exe, dir, &home, deadline))
}
#[cfg(unix)]
#[test]
fn rpc_timeout_and_group_cleanup() -> io::Result<()> {
    let dir = &TempDir::new().0;
    let pid_file = dir.join("pid");
    fs::create_dir(dir.join("home"))?;
    let bg_script = format!(
        "sleep 10 &\nprintf '%s' \"$!\" > '{}'\nwait",
        pid_file.display()
    );
    for script in ["sleep 10", bg_script.as_str()] {
        let start = Instant::now();
        assert!(fake_rpc(dir, script, 600)?.is_none());
        assert!(start.elapsed() < Duration::from_secs(3));
    }
    let pid = fs::read_to_string(&pid_file)?;
    std::thread::sleep(Duration::from_millis(50));
    let mut kill = std::process::Command::new("/bin/kill");
    assert!(!kill.args(["-0", pid.trim()]).output()?.status.success());
    Ok(())
}

#[test]
fn newest_rollout_wins() -> io::Result<()> {
    let home = TempDir::new();
    let dir = home.0.join("sessions/2026/12/23");
    let a = dir.join("rollout-a.jsonl");
    let b = dir.join("rollout-b.jsonl");
    let entry = |time, reset| json!({"timestamp":time,"payload":{"rate_limits":{"primary":{"used_percent":25,"resets_at":reset}}}});
    write_private_json(&a, &entry(950, 2000))?;
    let file = fs::OpenOptions::new().write(true).open(a)?;
    file.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(T as u64))?;
    for stamp in [500, 950, 980] {
        write_private_json(&b, &entry(stamp, 900))?;
        let got = probe_codex_sessions(&home.0, 1000).map(|c| (c.updated_at, c.remaining_percent));
        assert_eq!(got, (stamp <= 950).then_some((950, Some(75.))));
    }
    Ok(())
}
#[test]
fn limit_hits_align_by_nearest_reset() -> io::Result<()> {
    let d = &TempDir::new().0;
    let t = now();
    for (short, long, hit, a, b) in [
        (3600, 200000, Some(t + 200000), 80., 0.),
        (3600, 200000, Some(t + 200060), 80., 0.),
        (3600, 200000, Some(t + 3600), 0., 25.),
        (3600, 200000, None, 80., 25.),
        (17990, 200000, Some(t + 18030), 0., 25.),
        (3600, 17940, Some(t + 17970), 80., 0.),
        (3600, 200000, Some(i64::MAX), 80., 0.),
    ] {
        let mut c = PoolCache::new(OC, t - 30);
        c.window_with_reset("5h", 80., Some(t + short), Some(18000));
        c.window_with_reset("weekly", 25., Some(t + long), Some(604800));
        c.resets_at = Some(t + short);
        QuotaStore::update(d, |s| {
            s.pools.insert(AN.into(), c);
        })?;
        record_limit_hit(d, AN, hit, "busy")?;
        let c = &QuotaStore::load(d)?.pools[AN];
        windows(c, Some(a), Some(b), if hit.is_some() { 0. } else { 25. });
        assert_eq!(c.source, FB);
        if b == 0. {
            assert_eq!(c.weekly_resets_at, hit);
        }
        if hit.is_none() {
            assert!(c.cooldown_until.unwrap() >= t + 1800);
        }
    }
    std::thread::scope(|scope| {
        for i in 0..8 {
            scope.spawn(move || record_limit_hit(d, &i.to_string(), None, "busy").unwrap());
        }
    });
    let s = QuotaStore::load(d)?;
    assert_eq!(s.pools.len(), 9);
    let mut c = s.pools["1"].clone();
    c.expire(c.cooldown_until.unwrap());
    assert!(c.cooldown_until.is_none() && c.remaining_percent.is_none());
    Ok(())
}
#[test]
fn stream_windows_and_partial_updates() -> io::Result<()> {
    let d = &TempDir::new().0;
    let t = now();
    let event = |kind: &str, status: &str, utilization, offset| ClaudeRateLimitEvent {
        rate_limit_type: kind.into(),
        status: status.into(),
        utilization,
        resets_at: Some(t + offset),
    };
    let send = |events: &[_]| -> io::Result<_> {
        record_claude_stream_events(d, AN, events)?;
        Ok(QuotaStore::load(d)?.pools[AN].clone())
    };
    let mut short = event("five_hour", "allowed", Some(0.25), 300);
    let mut long = event("seven_day", "allowed", Some(0.75), 600);
    assert_eq!(send(&[short.clone()])?.remaining_percent, Some(75.));
    let both = send(&[long.clone()])?;
    windows(&both, Some(75.), Some(25.), 25.);
    resets(&both, Some(t + 300), Some(t + 600), t + 300);
    long.status = "rejected".into();
    for status in ["allowed", "rejected"] {
        short.status = status.into();
        let mut c = send(&[short.clone(), long.clone()])?;
        fields!(c, remaining_percent: Some(0.), cooldown_until: Some(t + 600), resets_at: c.cooldown_until);
        c.expire(t + 600);
        assert_eq!(c, PoolCache::new("claude-stream", c.updated_at));
    }
    for (src, left, reset, duration) in [
        (OC, 61., Some(t + 600), 604800),
        (OC, 0., Some(t + 600), 604800),
        ("claude-stream", 15., Some(t + 600), 86400),
        (OC, 61., None, 604800),
        ("manual", 42., Some(t + 600), 604800),
    ] {
        let mut saved = cache(src, t - 45, left, reset);
        saved.window_with_reset("weekly", left, reset, Some(duration));
        if src == "claude-stream" {
            saved.window_with_reset("5h", 60., Some(t + 60), Some(3600));
            saved.resets_at = Some(t + 60);
        }
        QuotaStore::update(d, |s| {
            s.pools.insert(AN.into(), saved.clone());
        })?;
        let invalid = [f64::NAN, f64::INFINITY, f64::NEG_INFINITY];
        for u in std::iter::once(None).chain(invalid.map(Some)) {
            let c = send(&[event("seven_day", "allowed", u, 10000)])?;
            saved.resets_at.get_or_insert(t + 10000);
            assert_eq!(c, saved);
        }
        if src == "manual" {
            assert_eq!(send(&[long.clone()])?, saved);
            continue;
        }
        if reset.is_none() {
            continue;
        }
        let mut c = send(&[event("five_hour", "allowed", Some(0.25), 300)])?;
        assert_eq!(c.source, "claude-stream");
        windows(&c, Some(75.), Some(left), left);
        resets(&c, Some(t + 300), reset, t + 300);
        assert_eq!(c.cooldown_until, if left == 0. { reset } else { None });
        assert_eq!(c.five_hour_window_sec, None);
        assert_eq!(c.weekly_window_sec, Some(duration));
        c.expire(t + 300);
        windows(&c, None, Some(left), left);
        resets(&c, None, reset, t + 600);
        assert_eq!(c.weekly_window_sec, Some(duration));
        if left == 15. {
            assert!(compute_pool_pace(AN, &c, t + 300).weekly_protected);
        }
        c.expire(t + 600);
        assert_eq!(c, PoolCache::new("claude-stream", c.updated_at));
    }
    Ok(())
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
    assert_eq!(apply_usage_outcome(&data, &mut store, 1000, false), Updated);
    let short = store.pools.get_mut(AG).unwrap();
    windows(short, Some(70.), Some(40.), 40.);
    resets(short, Some(1140), Some(1800), 1800);
    short.expire(1140);
    windows(short, None, Some(40.), 40.);
    resets(short, None, Some(1800), 1800);
    let weekly = store.pools.get_mut("agy-3p").unwrap();
    resets(weekly, Some(1800), Some(1200), 1800);
    weekly.expire(1200);
    windows(weekly, Some(30.), None, 30.);
    resets(weekly, Some(1800), None, 1800);
    let mut c = cache("agy-usage", 1000, 20., Some(1140));
    c.window_with_reset("5h", 20., Some(1140), None);
    c.window_with_reset("weekly", 60., Some(1800), None);
    c.expire(1140);
    windows(&c, None, Some(60.), 60.);
    resets(&c, None, Some(1800), 1800);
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
        let min = duration - minimum;
        assert!(pace(min).is_some());
        for left in [-1, 0, min + 1, duration, duration + 1, 4070908800] {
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
    for (end, cool, left) in [
        (None, None, 60.),
        (Some(2700), Some(3000), 60.),
        (Some(2700), None, 0.),
    ] {
        let mut c = legacy.clone();
        c.weekly_resets_at = Some(4070908800);
        c.five_hour_resets_at = end;
        c.cooldown_until = cool;
        c.remaining_percent = Some(left);
        assert_eq!(compute_pool_pace(AI, &c, 0), PoolPace::default());
    }
}

#[test]
fn governing_window_and_weekly_protection() {
    for (short, weekly, end, window, status, score) in [
        (50., 70., Some(302400), "weekly", "surplus", 5.),
        (40., 70., Some(302400), "5h", "fast", -4.5),
        (40., 30., Some(302400), "weekly", "fast", -9.),
        (30., 40., Some(302400), "weekly", "fast", -4.5),
        (65., 70., Some(302400), "5h", "surplus", 4.5),
        (60., 20., None, "", "unknown", 0.),
        (60., 20., Some(30240), "weekly", "surplus", 0.),
        (60., 15., Some(90720), "weekly", "balanced", 0.),
        (60., 60., Some(483840), "weekly", "fast", -9.),
    ] {
        let mut c = PoolCache::default();
        let reset = if short == 60. { 2700 } else { 9000 };
        c.window_with_reset("5h", short, Some(reset), None);
        c.window_with_reset("weekly", weekly, end, None);
        let p = compute_pool_pace(AI, &c, 0);
        fields!(p, window: window, status: status, routing_adjustment: score);
        if short == 60. {
            assert!(p.weekly_protected);
            if end.is_some() {
                assert!(pace_summary(&p).ends_with("[주간 보호]"));
            }
        }
    }
}

fn engine(tier: &str, pool: &str) -> EngineConfig {
    EngineConfig {
        tier: tier.into(),
        provider_pool: pool.into(),
        ..Default::default()
    }
}
#[test]
fn pace_changes_only_same_tier_order_and_never_security_scores() {
    let mut short = PoolCache::default();
    short.window_with_reset("5h", 60.0, Some(2700), None);
    let mut weekly = PoolCache::default();
    weekly.window_with_reset("weekly", 74.0, Some(483840), None);
    let mut store = seeded(AI, short.clone());
    store.pools.insert(MY.into(), short);
    store.pools.insert(AG.into(), weekly);
    let pools = store
        .statuses(&Default::default(), &TempDir::new().0, 0)
        .unwrap();
    fields!(pools[MY].pace, status: "surplus", routing_adjustment: 0.0);
    let engines = [
        ("boosted", &engine("fast", AI)),
        ("balanced", &engine("fast", AG)),
        ("unknown", &engine("fast", AN)),
        ("small", &engine("lite", AI)),
        ("large", &engine("deep", AI)),
        ("guard", &engine("security", AI)),
        ("guard2", &engine("security", AG)),
    ];
    let select = |tier| select_tier_candidates(tier, &engines, &pools).unwrap();
    let fast = select("fast");
    let names: Vec<_> = fast.iter().map(|c| &*c.engine).collect();
    assert_eq!(names, ["boosted", "balanced", "unknown"]);
    assert_eq!(fast[0].pace_adjustment, 15.0);
    fields!(fast[2], pace_status: "unknown", pace_adjustment: 0.0);
    assert_eq!(select("lite").len(), 1);
    assert_eq!(select("deep").len(), 1);
    let security = select("security");
    assert_eq!(security.len(), 2);
    assert_eq!(security[0].engine, "guard2");
    assert!(security.iter().all(|c| c.pace_adjustment == 0.0));
}

#[test]
fn ranking_applies_thresholds_penalties_priority_and_stable_ties() {
    let rows = [
        ("b", None, 0, 0, None),
        ("a", Some(70.), 20, 0, None),
        ("low", Some(20.), 0, 0, None),
        ("busy", None, 12, 0, None),
        ("custom", Some(70.), 0, -90, Some(30)),
        ("idle", Some(48.), 0, -5, None),
    ];
    let mut pools = BTreeMap::new();
    let configs = rows.map(|(name, left, runs, priority, threshold)| {
        let p = PoolStatus {
            remaining_percent: left,
            runs_5h: runs,
            ..Default::default()
        };
        pools.insert(name.into(), p);
        let mut e = engine("deep", name);
        e.quota_threshold = threshold;
        e.priority = priority;
        e
    });
    let engines: Vec<_> = rows.iter().map(|r| r.0).zip(&configs).collect();
    let rank = |tier| select_tier_candidates(tier, &engines, &pools);
    let deep = rank("deep").unwrap();
    let names: Vec<_> = deep.iter().map(|c| &*c.engine).collect();
    assert_eq!(names, ["idle", "a", "b", "busy", "custom", "low"]);
    assert!(rank("security").unwrap().is_empty());
    let err = rank("other").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn idle_scores_keep_original_pace_and_run_adjustments() {
    let e = engine("deep", "pool");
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
fn pace_thresholds() {
    for (kind, left, end, duration, score) in [
        ("5h", 60., 2700, None, 15.),
        ("5h", 62., 9000, None, 3.6),
        ("5h", 61.9, 9000, None, 0.),
        ("5h", 42.1, 9000, None, 0.),
        ("5h", 42., 9000, None, -3.6),
        ("5h", 10., 9000, None, -15.),
        ("5h", 40., 3600, None, 8.),
        ("weekly", 70., 302400, None, 5.),
        ("weekly", 35., 86400, None, 8.2),
        ("5h", 50., 1800, Some(3600), 0.),
    ] {
        let mut c = PoolCache::default();
        c.window_with_reset(kind, left, Some(end), duration);
        let p = compute_pool_pace(AI, &c, 0);
        assert_eq!(p.routing_adjustment, score);
        let label = match score.total_cmp(&0.) {
            std::cmp::Ordering::Greater => "surplus",
            std::cmp::Ordering::Less => "fast",
            _ => "balanced",
        };
        assert_eq!(p.status, label);
        if end == 2700 {
            fields!(p, burn_rate: Some(0.47), slack_percent: Some(45.), remaining_time_percent: Some(15.));
        }
    }
}
#[test]
fn manual_ttl_and_until_validation() -> io::Result<()> {
    let dir = TempDir::new();
    let set = |until| cli::set_quota_in(&dir.0, AI, 50., until, Some("default ttl"), T);
    let future = Some("2099-01-01T00:00:00Z");
    for (until, end) in [(None, T + 86400), (future, 4070908800)] {
        set(until)?;
        assert_eq!(QuotaStore::load(&dir.0)?.pools[AI].resets_at, Some(end));
    }
    for bad in ["1", "1700000000", "2020-01-01T00:00:00Z"] {
        let err = set(Some(bad)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{bad}");
        assert!(err.to_string().contains("--until must be in the future"));
    }
    Ok(())
}
#[test]
fn manual_and_fallback_precedence() {
    assert!(!PoolCache::new("manual", 1).active_manual(20));
    let reading = cache("codex-session", 10, 65., None);
    for (src, updated, reset, cool) in [
        ("manual", 1, None, None),
        ("manual", 1, Some(20), None),
        ("manual", 1, None, Some(20)),
        (FB, 11, None, Some(20)),
    ] {
        let mut old = cache(src, updated, 35., reset);
        old.cooldown_until = cool;
        if src == FB {
            old.remaining_percent = None;
        }
        if src == "manual" {
            assert!(old.active_manual(19));
        }
        let mut s = seeded(AI, old.clone());
        s.merge_session(AI.into(), reading.clone(), 15, false);
        assert_eq!(s.pools[AI], old);
        s.merge_session(AI.into(), reading.clone(), 20, false);
        let replace = reset.or(cool).is_some();
        assert_eq!(s.pools[AI], if replace { reading.clone() } else { old });
    }
}
#[test]
fn ledger_counts_and_alias_priority() -> io::Result<()> {
    let tmp = TempDir::new();
    let mut engines = BTreeMap::new();
    for (name, pool, alias) in [
        ("one", AI, "a"),
        ("two", AI, "b"),
        ("alpha", "alpha-pool", "Beta"),
        ("beta", "beta-pool", "c"),
        ("helium", AG, "hydrogen"),
    ] {
        let mut e = engine("", pool);
        e.aliases.push(alias.into());
        engines.insert(name.into(), e);
    }
    let ages = [0, 1, 18000, 18001, 604800, 604801, -10, 60, 60];
    let names = "one one two one one two two beta hydrogen".split_whitespace();
    for (i, (engine, age)) in names.zip(ages).enumerate() {
        let mut e = LedgerEvent {
            event: if i == 0 { "worker_start" } else { "worker_run" }.into(),
            ..Default::default()
        };
        e.worker.run_id = format!("ORCH-{i}");
        e.worker.engine = engine.into();
        e.worker.timestamp = T - age;
        append_event(&tmp.0, &e)?;
    }
    let p = QuotaStore::default().statuses(&engines, &tmp.0, T)?;
    assert_eq!(p.len(), 6);
    assert!(!p.contains_key("hydrogen"));
    let cases = [
        (AI, 2, 4),
        (AG, 1, 1),
        ("alpha-pool", 0, 0),
        ("beta-pool", 1, 1),
    ];
    for (name, h, w) in cases {
        assert_eq!((p[name].runs_5h, p[name].runs_7d), (h, w));
    }
    Ok(())
}
#[test]
fn backoff_and_stale_boundaries() {
    let mut s = QuotaStore::default();
    use probes::probe_with_backoff_outcome as call;
    for key in ["agy-usage", OC] {
        for t in [100, 145] {
            assert!(call(&mut s, key, t, false, |_| Failed));
            assert_eq!(s.probe_backoff_until[key], t + 45);
            assert!(!call(&mut s, key, t + 44, false, |_| panic!()));
        }
    }
    assert!(call(&mut s, "agy-usage", 146, true, |_| Updated));
    let expected = json!({"pools":{},"probeBackoffUntil":{"orca-claude":190}});
    assert_eq!(serde_json::to_value(s).unwrap(), expected);
    let sources = [(AG, USAGE), (THIRD, USAGE), (AN, OC), (MY, OC)];
    for (pool, src) in sources {
        for (backoff, ttl) in [(false, 1800), (true, 300)] {
            for (age, stale) in [(ttl, false), (ttl + 1, true)] {
                let mut c = PoolCache::new(src, T - age);
                c.window_with_reset("5h", 95., Some(T + 3600), None);
                let mut s = seeded(pool, c);
                s.probe_backoff_until
                    .insert(src.into(), T + i64::from(backoff));
                let p = status(&s, pool, T);
                fields!(p, stale: stale, probe_backoff_until: backoff.then_some(T + 1), remaining_percent: Some(95.));
                let value = serde_json::to_value(&p).unwrap();
                assert_eq!(value["updatedAt"], T - age);
                assert_eq!(value.get("stale").is_some(), stale);
                if stale {
                    assert_eq!(p.pace.routing_adjustment, 0.);
                }
            }
        }
    }
}
#[test]
fn load_slots_and_boost_limits() -> io::Result<()> {
    for (n, capped) in [(2, 2.), (3, 3.), (4, 4.), (5, 4.), (9, 4.)] {
        for unit in [12, 20] {
            assert_eq!(load_penalty(n, unit), capped * f64::from(unit));
        }
    }
    let e = engine("deep", "");
    let mut a = PoolStatus::default();
    let mut b = PoolStatus::default();
    let pools = |a: &PoolStatus, b: &PoolStatus| {
        BTreeMap::from([("a".into(), a.clone()), ("b".into(), b.clone())])
    };
    for (left, workers, reserved, slots, other, unit, winner) in [
        (89., 0, 0, None, 78., 12, "a"),
        (89., 1, 0, Some(2), 78., 12, "b"),
        (89., 0, 1, Some(2), 78., 12, "b"),
        (100., 1, 1, Some(1), 78., 12, "b"),
        (100., 0, 0, Some(0), 78., 12, "b"),
        (80., 1, 0, None, 65., 12, "a"),
        (80., 1, 0, None, 65., 20, "b"),
    ] {
        a.remaining_percent = Some(left);
        a.active_workers = workers;
        a.reserved_slots = reserved;
        a.available_slots = slots;
        b.remaining_percent = Some(other);
        let engines = [("a", &e), ("b", &e)];
        let p = pools(&a, &b);
        let rank = rank("deep", &engines, &p, unit, &Default::default())?;
        assert_eq!(rank[0].engine, winner);
    }
    let mut low = e.clone();
    low.quota_threshold = Some(75);
    low.provider_pool = "a".into();
    for (left, cool, priority, other, bonus, stale, winner, boost) in [
        (10., false, 100, 85., 80., false, "a", true),
        (10., false, -10, 95., 80., false, "a", true),
        (10., false, 0, 95., 80., false, "b", true),
        (5.5, false, 100, 85., 80., false, "a", true),
        (5., false, 100, 85., 80., false, "b", false),
        (0., false, 0, 85., 80., false, "b", false),
        (99., true, 0, 85., 80., false, "b", false),
        (20., false, -90, 50., 0., false, "b", true),
        (99., false, 100, 50., 0., false, "b", true),
        (0., false, 0, 70., 80., true, "b", false),
        (95., false, 0, 70., 80., true, "b", false),
        (0., true, 0, 70., 80., true, "b", false),
        (95., true, 0, 70., 80., true, "b", false),
        (90., false, 100, 60., 80., true, "b", false),
    ] {
        let mut a = PoolStatus {
            pool: "a".into(),
            remaining_percent: Some(left),
            stale,
            in_cooldown: cool,
            ..Default::default()
        };
        if stale {
            a.pace.routing_adjustment = 15.;
        }
        low.priority = priority;
        b.remaining_percent = Some(other);
        let item = |kind| json!({"scope":kind,"target":"a","pool":"a","scoreBonus":bonus,"maxSlots":8,"createdAt":1,"expiresAt":3600});
        let items = if stale {
            vec![item("engine"), item("pool")]
        } else {
            vec![item("engine")]
        };
        let boosts = serde_json::from_value(json!({"boosts":items}))?;
        let p = pools(&a, &b);
        let rank = rank("deep", &[("a", &low), ("b", &e)], &p, 12, &boosts)?;
        assert_eq!(rank[0].engine, winner);
        assert_eq!(p["a"].remaining_percent, Some(left));
        if cool || (left == 0. && !stale) {
            assert_eq!(rank.len(), 1);
            continue;
        }
        let c = rank.iter().find(|c| c.engine == "a").unwrap();
        assert_eq!(c.boosted, boost);
        assert_eq!(c.boost_bonus, if boost { bonus } else { 0. });
        assert_eq!(c.remaining_percent, (!stale).then_some(left));
        assert_eq!(c.pace_adjustment, 0.);
    }
    Ok(())
}
