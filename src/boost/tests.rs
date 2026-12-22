use super::*;
use crate::test_support::TempDir;
use BoostScope::{Engine, Pool};

#[test]
fn atomic_roundtrip_replaces_prunes_sorts_and_preserves_quota() -> io::Result<()> {
    let tmp = TempDir::new();
    let dir = &tmp.0;
    fs::write(dir.join("quota.json"), b"unchanged")?;
    assert!(BoostStore::load(dir, 10)?.boosts.is_empty());
    let add = |target, until| {
        set_boost(
            dir,
            Some(Pool),
            target,
            None,
            None,
            until,
            None,
            Some(" note "),
            10,
        )
    };
    let first = add(" OpenAI ", None)?;
    assert_eq!(first[0].target, "openai");
    assert_eq!(first[0].pool.as_deref(), Some("openai"));
    assert_eq!(first[0].note, "note");
    assert_eq!(first[0].expires_at, 14410);
    assert_eq!(first[0].score_bonus, 80.0);
    assert_eq!(first[0].max_slots, Some(8));
    add("anthropic", Some("2h"))?;
    let saved = add("OPENAI", Some("1m"))?;
    assert_eq!(saved.len(), 2);
    assert_eq!(saved[0].target, "anthropic");
    assert_eq!(BoostStore::load(dir, 69)?.boosts, saved);
    assert_eq!(BoostStore::load(dir, 70)?.boosts, saved[..1]);
    assert!(clear_boost(dir, None, "ANTHROPIC", 70)?.is_empty());
    add("openai", None)?;
    assert!(clear_all_boosts(dir, 80)?.is_empty());
    for target in ["", "../bad", "missing-boost-test-target"] {
        assert_eq!(
            clear_boost(dir, None, target, 80)
                .expect_err("invalid target")
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert_eq!(fs::read(dir.join("quota.json"))?, b"unchanged");
    fs::write(dir.join("boosts.json"), b"{")?;
    assert!(add("openai", None).is_err());
    assert_eq!(fs::read(dir.join("boosts.json"))?, b"{");
    Ok(())
}

#[test]
fn resolution_prefers_exact_aliases_and_shared_pools() -> io::Result<()> {
    let entry = |pool: &str, alias: &str| EngineConfig {
        provider_pool: pool.into(),
        aliases: vec![alias.into()],
        ..Default::default()
    };
    let mut entries = BTreeMap::from([
        ("claude".into(), entry("anthropic", "claude-fast")),
        ("agy-helium".into(), entry("agy-gemini", "agy-fast")),
        ("shared".into(), entry("shared", "one")),
    ]);
    assert_eq!(resolve(&entries, None, " CLAUDE-FAST ")?.target, "claude");
    let agy = resolve(&entries, Some(Engine), "AGY-fast")?;
    assert_eq!(agy.target, "agy-helium");
    assert_eq!(agy.pool, "agy-gemini");
    assert_eq!(resolve(&entries, None, "shared")?.scope, Engine);
    entries.insert("other".into(), entry("shared", "ONE"));
    assert_eq!(resolve(&entries, None, "shared")?.scope, Pool);
    assert_eq!(resolve(&entries, Some(Engine), "shared")?.scope, Engine);
    assert_eq!(resolve(&entries, None, "ONE")?.target, "other");
    assert!(resolve(&entries, None, "One").is_err());
    assert!(resolve(&entries, Some(Pool), "claude-fast").is_err());
    assert!(resolve(&entries, Some(Engine), "anthropic").is_err());
    assert!(resolve(&entries, None, "unknown").is_err());
    assert!(valid_target(&"a".repeat(64)).is_ok());
    for bad in ["", "  ", "../foo", "my pool", "한글", &"a".repeat(65)] {
        assert_eq!(
            valid_target(bad).expect_err("invalid").kind(),
            io::ErrorKind::InvalidInput
        );
    }
    Ok(())
}

#[test]
fn preset_note_and_time_boundaries() -> io::Result<()> {
    assert_eq!(preset(None, None)?, (80.0, Some(8)));
    assert_eq!(preset(Some(200.0), None)?, (200.0, None));
    assert_eq!(preset(None, Some(16))?, (0.0, Some(16)));
    assert_eq!(preset(Some(0.0), Some(1))?, (0.0, Some(1)));
    for score in [f64::NAN, f64::INFINITY, -1.0, 0.0, 200.1] {
        assert!(preset(Some(score), None).is_err());
    }
    for n in [0, 17, usize::MAX] {
        assert!(preset(None, Some(n)).is_err());
    }
    assert!(checked_note(&"한".repeat(160)).is_ok());
    for bad in ["bad\nnote", "bad\t", &"한".repeat(161)] {
        assert!(checked_note(bad).is_err());
    }
    for (s, d) in [
        ("1M", 60),
        ("2H", 7200),
        ("30d", 2592000),
        ("160", 60),
        ("1970-01-01T00:02:40Z", 60),
        ("2592100", 2592000),
    ] {
        assert_eq!(expiration(100, Some(s), None)?, 100 + d);
    }
    for s in [
        "",
        "0m",
        "-1h",
        "1.5d",
        "1s",
        "31D",
        "100",
        "101",
        "159",
        "1970-01-01T00:01:41Z",
        "1970-01-01T00:02:39Z",
        "2592101",
        "9223372036854775807h",
        "한",
    ] {
        assert!(expiration(100, Some(s), None).is_err());
    }
    for n in [-1, 0, 59, 2592001, i64::MAX] {
        assert!(expiration(0, None, Some(n)).is_err());
    }
    for n in [60, 2592000] {
        assert_eq!(expiration(0, None, Some(n))?, n);
    }
    assert!(expiration(i64::MAX, None, None).is_err());
    assert!(expiration(0, Some("1m"), Some(60)).is_err());
    Ok(())
}

#[test]
fn merge_clamps_score_and_filters_engines_for_slots() -> io::Result<()> {
    let mut s = BoostStore::default();
    let boost = |scope, target: &str, n| RuntimeBoost {
        scope,
        target: target.into(),
        pool: Some("shared".into()),
        score_bonus: 120.0,
        max_slots: Some(n),
        created_at: 1,
        expires_at: 61,
        note: String::new(),
    };
    s.upsert(boost(Pool, "shared", 3))?;
    s.upsert(boost(Engine, "alpha", 9))?;
    assert_eq!(
        s.effective_for_engine("ALPHA", "Shared"),
        EffectiveBoost {
            active: true,
            score_bonus: 200.0,
            max_slots: Some(9)
        }
    );
    assert_eq!(s.effective_for_engine("beta", "shared").score_bonus, 120.0);
    assert!(!s.effective_for_engine("beta", "else").active);
    let registry = [("Alpha", "shared"), ("beta", "shared")];
    assert_eq!(s.pool_slot_boost("shared", &registry[1..]), Some(3));
    assert_eq!(s.pool_slot_boost("SHARED", &registry[..1]), Some(9));
    assert_eq!(s.pool_slot_boost("shared", &registry), Some(9));
    assert_eq!(s.pool_slot_boost("shared", &[]), Some(3));
    assert_eq!(s.pool_slot_boost("else", &registry), None);
    for i in 2..MAX_BOOST_ENTRIES {
        s.upsert(boost(Engine, &format!("e{i}"), 1))?;
    }
    s.upsert(boost(Engine, "alpha", 4))?;
    assert!(s.upsert(boost(Engine, "new", 1)).is_err());
    assert_eq!(s.boosts.len(), 64);
    Ok(())
}

fn stored_engine() -> RuntimeBoost {
    RuntimeBoost {
        scope: Engine,
        target: "alpha".into(),
        pool: Some("old-pool".into()),
        score_bonus: 0.0,
        max_slots: Some(8),
        created_at: 1,
        expires_at: 61,
        note: String::new(),
    }
}

#[test]
fn stored_engine_slots_follow_only_the_live_pool() -> io::Result<()> {
    let tmp = TempDir::new();
    let store = BoostStore {
        boosts: vec![stored_engine()],
    };
    ledger::atomic_json(&tmp.0.join("boosts.json"), &store)?;
    let loaded = BoostStore::load(&tmp.0, 10)?;
    let active = [("ALPHA", "New-Pool"), ("beta", "old-pool")];
    assert_eq!(loaded.pool_slot_boost("new-pool", &active), Some(8));
    assert_eq!(loaded.pool_slot_boost("old-pool", &active), None);
    assert_eq!(loaded.pool_slot_boost("old-pool", &[]), None);
    Ok(())
}

#[test]
fn invalid_records_fail_before_pruning_and_are_never_overwritten() -> io::Result<()> {
    use serde_json::json;
    let tmp = TempDir::new();
    let path = tmp.0.join("boosts.json");
    for (field, value) in [
        ("scoreBonus", json!(-1)),
        ("scoreBonus", json!(201)),
        ("maxSlots", json!(0)),
        ("maxSlots", json!(17)),
        ("maxSlots", json!(null)),
        ("target", json!("../bad")),
        ("pool", json!("bad pool")),
        ("note", json!("bad\nnote")),
        ("createdAt", json!(0)),
        ("expiresAt", json!(1)),
        ("expiresAt", json!(60)),
        ("expiresAt", json!(MAX_BOOST_DURATION_SEC + 2)),
        ("expiresAt", json!(i64::MIN)),
    ] {
        let mut record = json!(stored_engine());
        record[field] = value;
        let bytes = serde_json::to_vec(&json!({"boosts":[record]}))?;
        fs::write(&path, &bytes)?;
        for now in [10, i64::MAX] {
            let err = BoostStore::load(&tmp.0, now).expect_err(field);
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
        assert_eq!(
            clear_all_boosts(&tmp.0, 10).expect_err(field).kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(fs::read(&path)?, bytes);
    }
    Ok(())
}

#[test]
fn entry_limit_counts_only_active_records() -> io::Result<()> {
    let tmp = TempDir::new();
    let mut boosts: Vec<_> = (0..=MAX_BOOST_ENTRIES)
        .map(|i| RuntimeBoost {
            target: format!("engine{i}"),
            expires_at: 120,
            ..stored_engine()
        })
        .collect();
    boosts[0].expires_at = 61;
    ledger::atomic_json(&tmp.0.join("boosts.json"), &BoostStore { boosts })?;
    assert_eq!(
        BoostStore::load(&tmp.0, 60).expect_err("limit").kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        BoostStore::load(&tmp.0, 61)?.boosts.len(),
        MAX_BOOST_ENTRIES
    );
    Ok(())
}
