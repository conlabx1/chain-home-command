use super::*;
use probes::{
    apply_orca_usage as apply, probe_agy_usage_with as agy, probe_orca_claude_usage_with as orca,
};
const FALLBACK: &str = "orca-antigravity";
const STREAM: &str = "claude-stream";
fn claude(updated: Option<i64>, used: i64) -> Value {
    json!({"rateLimits":{"claude":{"status":"ok","updatedAt":updated,
                "weekly":{"usedPercent":used,"windowMinutes":10080,"resetsAt":T+86400},
                "fableWeekly":{"usedPercent":60}}}})
}
#[test]
fn provider_windows_and_privacy() {
    let data = json!({"accounts":[{"home":"secret","email":"secret"}],"rateLimits":{
            "claude":{"status":"ok","organizationName":"secret","organizationUuid":"secret","usageMetadata":{"note":"secret"},"planType":"secret",
                "session":{"usedPercent":35.5,"windowMinutes":300,"resetsAt":(T+900)*1000},
                "weekly":{"usedPercent":40,"windowMinutes":10080,"resetsAt":"2099-01-01T00:00:00Z"},
                "fableSession":{"usedPercent":100,"resetsAt":(T+200)*1000},"fableWeekly":{"usedPercent":15,"resetsAt":T+600}},
            "codex":{"status":"ok","updatedAt":(T-20)*1000,"organizationName":"secret","planType":"secret","usageMetadata":{"note":"secret"},
                "claudeResetGrants":{"amount":10},"rateLimitResetCredits":{"amount":5},
                "session":{"usedPercent":30,"windowMinutes":300,"resetsAt":(T+7200)*1000},
                "weekly":{"usedPercent":15,"windowMinutes":10080,"resetsAt":T+300000}}}});
    let mut s = seeded(AI, cache("codex-session", T - 5000, 40., None));
    assert_eq!(apply(&data, &mut s, T), Updated);
    assert_eq!(s.pools.len(), 3);
    let a = &s.pools[AN];
    windows(a, Some(64.5), Some(60.), 60.);
    resets(a, Some(T + 900), Some(4070908800), T + 900);
    assert_eq!((a.source.as_str(), a.updated_at), (OC, T));
    fields!(a, five_hour_window_sec: Some(18000), weekly_window_sec: Some(604800));
    windows(&s.pools[MY], Some(0.), Some(85.), 0.);
    fields!(s.pools[MY], cooldown_until: Some(T + 200), source: OC);
    assert_eq!(display_pool(MY), "Fable/Mythos");
    assert_eq!(display_pool(AN), AN);
    let c = &s.pools[AI];
    windows(c, Some(70.), Some(85.), 70.);
    assert_eq!((c.source.as_str(), c.updated_at), ("orca-codex", T - 20));
    let saved = serde_json::to_string(&s).unwrap();
    let keys = [
        "secret",
        "claudeResetGrants",
        "rateLimitResetCredits",
        "usageMetadata",
        "planType",
    ];
    for k in keys {
        assert!(!saved.contains(k));
    }
    let newer = cache("codex-session", T - 10, 55., None);
    s.pools.insert(AI.into(), newer.clone());
    assert_eq!(apply(&data, &mut s, T), Unchanged);
    assert_eq!(s.pools[AI], newer);
}
#[test]
fn invalid_empty_expired_and_disabled() {
    let mut s = QuotaStore::default();
    let mut data = json!({"rateLimits":{
            "claude":{"status":"error","session":{"usedPercent":5,"resetsAt":T},"weekly":null,"fableSession":"bad","fableWeekly":{"usedPercent":"100"}},
            "codex":{"status":"ok"},"antigravity":{"status":"ok","buckets":[{"id":"gemini-5h","disabled":true,"usedPercent":10}]}}});
    assert_eq!(apply(&data, &mut s, T - 1), Failed);
    data["rateLimits"]["claude"]["status"] = json!("ok");
    assert_eq!(apply(&data, &mut s, T), Failed);
    assert!(s.pools.is_empty());
    s.probe_backoff_until.insert(OC.into(), T - 1);
    assert!(orca(&mut s, T, false, || Some(data.clone())));
    assert_eq!(s.probe_backoff_until[OC], T + 45);
    assert!(s.probe_checked_at.is_empty());
    data["rateLimits"]["claude"]["weekly"] = json!({"usedPercent":-5,"windowMinutes":60});
    assert_eq!(apply(&data, &mut s, T), Updated);
    assert_eq!(s.pools.len(), 1);
    windows(&s.pools[AN], Some(100.), None, 100.);
    assert_eq!(s.pools[AN].five_hour_window_sec, Some(3600));
}
#[test]
fn precedence_and_clock_skew() {
    for (src, age, until, keep) in [
        ("manual", 30, None, true),
        ("manual", 30, Some(T), false),
        (FB, 30, Some(T + 1), false),
        (FB, 5, Some(T + 1), true),
        (FB, 30, Some(T), false),
        (STREAM, 10, None, true),
        (STREAM, 9, Some(T + 1), true),
        (STREAM, 9, Some(T), false),
        (STREAM, 11, None, false),
    ] {
        let saved = cache(src, T - age, 0., until);
        let mut s = seeded(MY, saved.clone());
        let data = claude(Some((T - 10) * 1000), 50);
        assert_eq!(apply(&data, &mut s, T), Updated);
        assert_eq!(s.pools[AN].source, OC);
        if keep {
            assert_eq!(s.pools[MY], saved);
        } else {
            fields!(s.pools[MY], source: OC, remaining_percent: Some(40.));
        }
    }
    for (stamp, used, expected) in [
        (Some(T - 10), 100, Some(0.)),
        (Some(T - 5), 40, Some(60.)),
        (Some(T - 90), 10, None),
        (None, 10, None),
    ] {
        let mut saved = cache(FB, T - 60, 0., Some(T + 86400));
        saved.weekly_remaining = Some(25.);
        let mut s = seeded(AN, saved.clone());
        let mut payload = claude(stamp, used);
        payload["rateLimits"]["claude"]["fableWeekly"] = Value::Null;
        let result = apply(&payload, &mut s, T);
        let c = &s.pools[AN];
        if let Some(left) = expected {
            assert_eq!(result, Updated);
            fields!(c, source: OC, weekly_remaining: Some(left), cooldown_until: (left == 0.).then_some(T + 86400));
        } else {
            assert_eq!(result, Unchanged);
            assert_eq!(c, &saved);
        }
    }
    let future = json!({"status":"ok","updatedAt":(T+3600)*1000,"session":{"usedPercent":10}});
    let skew = json!({"rateLimits":{"claude":future,"codex":future}});
    for src in [FB, STREAM] {
        let local = cache(src, T, 0., Some(T + 1800));
        let mut s = seeded(AN, local.clone());
        let latest = cache("codex-session", T, 60., None);
        s.pools.insert(AI.into(), latest.clone());
        assert_eq!(apply(&skew, &mut s, T), Unchanged);
        assert_eq!(s.pools[AI], latest);
        s.pools.remove(AI);
        assert_eq!(apply(&skew, &mut s, T), Updated);
        assert_eq!(s.pools[AN], local);
        assert_eq!(s.pools[AI].updated_at, T);
    }
}
#[test]
fn partial_and_stale_sources_recheck_once() {
    for (src, at, has_fable, call) in [
        (STREAM, T - 10, true, true),
        (STREAM, T - 10, false, true),
        (STREAM, T + 500, false, false),
        ("manual", T + 10, true, false),
    ] {
        let mut s = seeded(AN, cache(OC, T - 60, 80., Some(T + 9000)));
        let mut partial = PoolCache::new(src, at);
        partial.resets_at = Some(T + 302400);
        s.pools.insert(MY.into(), partial);
        let data = json!({"rateLimits":{"claude":{"status":"ok","updatedAt":if has_fable{T-20}else{T},
"session":{"usedPercent":20},"fableWeekly":has_fable.then(||json!({"usedPercent":39,"windowMinutes":10080}))}}});
        assert_eq!(orca(&mut s, T, false, || Some(data)), call);
        let c = &s.pools[MY];
        if call && has_fable {
            assert_eq!(c.source, OC);
            windows(c, None, Some(61.), 61.);
            assert_eq!(c.weekly_window_sec, Some(604800));
        } else if call {
            assert_eq!(s.pools[AN].updated_at, T);
            assert_eq!(c.remaining_percent, None);
        }
        assert!(!orca(&mut s, T + 5, false, || panic!()));
    }
    let local = cache(STREAM, T - 5, 75., Some(T + 9000));
    let mut s = seeded(AN, local.clone());
    let mut old = claude(Some(T - 20), 30);
    old["rateLimits"]["claude"]["fableWeekly"] = Value::Null;
    assert!(orca(&mut s, T, false, || Some(old.clone())));
    assert_eq!(s.pools[AN], local);
    assert_eq!(s.probe_checked_at[OC], T);
    assert!(s.probe_backoff_until.is_empty());
    assert!(!orca(&mut s, T + 59, false, || panic!()));
    assert!(orca(&mut s, T + 60, false, || Some(old)));
}
#[test]
fn agy_precedence_and_missing_primaries() {
    let data = json!({"rateLimits":{"antigravity":{"status":"ok","updatedAt":T-15,"buckets":[
                    {"id":"gemini-5h","usedPercent":20,"resetsAt":T+3600},
                    {"id":"3p-weekly","windowMinutes":10080,"usedPercent":45,"resetsAt":T+200000}]}}});
    for kind in ["missing", "fresh", "expired"] {
        let mut s = QuotaStore::default();
        let mut local = cache(USAGE, T - 30, 92., Some(T + 3600));
        if kind == "expired" {
            local.cooldown_until = Some(T - 5);
            s.pools.insert(AN.into(), cache(OC, T - 360, 50., None));
        }
        if kind != "missing" {
            s.pools.insert(AG.into(), local.clone());
            s.pools
                .insert(THIRD.into(), cache(USAGE, T - 310, 10., Some(T + 3600)));
        }
        assert_eq!(apply(&data, &mut s, T), Updated);
        fields!(s.pools[THIRD], source: FALLBACK, weekly_remaining: Some(55.));
        if kind == "fresh" {
            assert_eq!(s.pools[AG], local);
        } else {
            fields!(s.pools[AG], source: FALLBACK, five_hour_remaining: Some(80.));
        }
        let check = (kind == "expired").then_some(T);
        assert_eq!(s.probe_checked_at.get(OC).copied(), check);
    }
    for (age, frac, force, expected) in [
        (20, 0.8, false, Unchanged),
        (20, 0., false, Updated),
        (60, 0.75, false, Updated),
        (10, 0.9, true, Updated),
    ] {
        let saved = cache(FB, T - age, 0., Some(T + 1800));
        let mut s = seeded(AG, saved.clone());
        let data = json!({"command":{"data":{"groups":[{"name":"Gemini","buckets":[{"window":"5h","remaining_fraction":frac,"reset_time":"2099-01-01T00:00:00Z"}]}]}}});
        assert_eq!(apply_usage_outcome(&data, &mut s, T, force), expected);
        if expected == Unchanged {
            assert_eq!(s.pools[AG], saved);
        } else {
            fields!(s.pools[AG], source: USAGE, remaining_percent: Some(frac * 100.));
        }
    }
}
#[test]
fn throttle_boundaries_and_clear() -> io::Result<()> {
    let data = json!({"rateLimits":{"codex":{"status":"ok","updatedAt":T-5,"session":{"usedPercent":10,"resetsAt":T+9000}}}});
    let usage = json!({"command":{"data":{"groups":[{"name":"Claude","buckets":[{"window":"5h","remaining_fraction":0.8}]}]}}});
    let mut s = seeded(AN, cache(OC, T - 10, 80., Some(T + 9000)));
    s.pools
        .insert(AI.into(), cache(FB, T - 10, 0., Some(T + 1800)));
    assert!(orca(&mut s, T, false, || Some(data.clone())));
    assert_eq!(s.pools[AI].source, "orca-codex");
    s.pools
        .insert(AN.into(), cache(OC, T - 10, 50., Some(T + 30)));
    s.pools
        .insert(AG.into(), cache(USAGE, T - 10, 0., Some(T + 30)));
    s.pools
        .insert(THIRD.into(), cache("manual", T - 10, 50., None));
    for key in [OC, USAGE] {
        s.probe_checked_at.insert(key.into(), T);
    }
    for (offset, call) in [(35, true), (40, false), (41, true)] {
        if offset == 41 {
            for key in [OC, USAGE] {
                s.probe_checked_at.insert(key.into(), T + 3600);
            }
        }
        assert_eq!(orca(&mut s, T + offset, false, || Some(data.clone())), call);
        assert_eq!(agy(&mut s, T + offset, false, || Some(usage.clone())), call);
        if call {
            for key in [OC, USAGE] {
                assert_eq!(s.probe_checked_at[key], T + offset);
            }
        }
    }
    let tmp = TempDir::new();
    QuotaStore::update(&tmp.0, |s| {
        for (pool, src, key) in [(AG, FALLBACK, OC), (THIRD, USAGE, USAGE)] {
            s.pools.insert(pool.into(), PoolCache::new(src, T));
            s.probe_checked_at.insert(key.into(), T);
            s.probe_backoff_until.insert(key.into(), T + 45);
        }
    })?;
    for pool in [THIRD, AG] {
        clear_quota_in(&tmp.0, Some(pool), false)?;
        let s = QuotaStore::load(&tmp.0)?;
        assert!(!s.pools.contains_key(pool));
        for map in [s.probe_checked_at, s.probe_backoff_until] {
            assert!(!map.contains_key(USAGE));
            assert_eq!(map.contains_key(OC), pool == THIRD);
        }
    }
    Ok(())
}
