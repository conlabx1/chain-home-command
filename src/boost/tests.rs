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
fn extension_checks_both_the_increment_and_remaining_duration() -> io::Result<()> {
    assert_eq!(extended_expiration(100, 90, Some(" 1M "), None)?, 160);
    assert_eq!(
        extended_expiration(100, 200, None, None)?,
        200 + DEFAULT_BOOST_DURATION_SEC
    );
    assert_eq!(
        extended_expiration(100, 200, Some(" 1970-01-01T00:03:21Z "), None)?,
        201
    );
    for bad in [
        "0m",
        "m",
        "+1h",
        "1.5d",
        "１h",
        "31D",
        "9223372036854775807D",
    ] {
        assert!(parse_relative_duration(bad).is_err(), "{bad}");
    }
    assert!(extended_expiration(100, 200, None, Some(59)).is_err());
    assert!(extended_expiration(100, 200, Some("2592101"), None).is_err());
    assert!(extended_expiration(100, i64::MAX, Some("1h"), None).is_err());
    assert!(extended_expiration(i64::MIN, 200, Some("201"), None).is_err());
    assert!(extended_expiration(i64::MIN, 200, None, Some(60)).is_err());
    Ok(())
}

#[test]
fn extend_boost_preserves_settings_and_never_shortens_expiry() -> io::Result<()> {
    let tmp = TempDir::new();
    let dir = &tmp.0;
    let mut expected = set_boost(
        dir,
        Some(Pool),
        "openai",
        Some(41.5),
        Some(6),
        Some("1h"),
        None,
        Some("custom"),
        100,
    )?;
    let extend =
        |target, until, duration| extend_boost(dir, Some(Pool), target, until, duration, 200);
    expected[0].expires_at += 7200;
    assert_eq!(extend(" OpenAI ", Some(" 2H "), None)?, expected);
    assert_eq!(expected[0].expires_at, 10900);
    for (target, until, duration) in [
        ("openai", "10899", None),
        ("openai", "10900", None),
        ("openai", "1h", Some(3600)),
        ("missing-boost-test-pool", "1h", None),
    ] {
        let error = extend(target, Some(until), duration).expect_err("invalid extension");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
    assert_eq!(BoostStore::load(dir, 200)?.boosts, expected);
    expected[0].expires_at += 1;
    assert_eq!(extend("openai", Some("10901"), None)?, expected);
    Ok(())
}

#[test]
fn extend_boost_refreshes_creation_time_only_when_lifetime_exceeds_limit() -> io::Result<()> {
    let tmp = TempDir::new();
    let dir = &tmp.0;
    let extend = |at| extend_boost(dir, Some(Pool), "openai", None, Some(60), at);
    let initial = set_boost(
        dir,
        Some(Pool),
        "openai",
        None,
        None,
        Some("30D"),
        None,
        Some("keep"),
        100,
    )?;
    assert_eq!(
        extend(159).expect_err("over 30d").kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(BoostStore::load(dir, 159)?.boosts, initial);
    let saved = extend(160)?;
    assert_eq!(saved[0].created_at, 160);
    assert_eq!(saved[0].expires_at, 160 + MAX_BOOST_DURATION_SEC);
    assert_eq!(saved[0].note, "keep");
    assert_eq!(BoostStore::load(dir, 160)?.boosts, saved);
    Ok(())
}

#[test]
fn extend_boost_restarts_a_just_expired_target_with_defaults() -> io::Result<()> {
    let tmp = TempDir::new();
    let dir = &tmp.0;
    set_boost(
        dir,
        Some(Engine),
        "claude",
        Some(31.0),
        Some(5),
        Some("1m"),
        None,
        Some("old"),
        100,
    )?;
    let saved = extend_boost(dir, Some(Engine), "claude", None, Some(7200), 160)?;
    assert_eq!(saved.len(), 1);
    let boost = &saved[0];
    assert_eq!((boost.scope, boost.target.as_str()), (Engine, "claude"));
    assert_eq!((boost.created_at, boost.expires_at), (160, 7360));
    assert_eq!(boost.score_bonus, DEFAULT_BOOST_SCORE);
    assert_eq!(boost.max_slots, Some(DEFAULT_BOOST_MAX_SLOTS));
    assert!(boost.note.is_empty());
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
fn extend_all_filters_by_scope_and_aborts_before_any_write_on_overflow() -> io::Result<()> {
    let tmp = TempDir::new();
    let dir = &tmp.0;
    let path = dir.join("boosts.json");
    fs::write(dir.join("quota.json"), b"unchanged")?;
    let engine = RuntimeBoost {
        expires_at: 1 + MAX_BOOST_DURATION_SEC,
        note: "keep".into(),
        ..stored_engine()
    };
    ledger::atomic_json(
        &path,
        &BoostStore {
            boosts: vec![engine],
        },
    )?;
    let mut expected = set_boost(
        dir,
        Some(Pool),
        "openai",
        Some(17.0),
        None,
        Some("1h"),
        None,
        None,
        10,
    )?;
    assert_eq!(expected[0].scope, Pool);
    assert_eq!(expected[1].scope, Engine);
    let before = fs::read(&path)?;
    let error =
        extend_all_boosts(dir, None, Some("1m"), None, 10).expect_err("second entry exceeds limit");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(fs::read(&path)?, before);

    expected[0].expires_at += 7200;
    assert_eq!(
        extend_all_boosts(dir, Some(Pool), Some("2h"), None, 10)?,
        expected
    );
    expected[1].expires_at += 60;
    expected[1].created_at = 61;
    assert_eq!(
        extend_all_boosts(dir, Some(Engine), None, Some(60), 61)?,
        expected
    );
    assert_eq!(BoostStore::load(dir, 61)?.boosts, expected);
    assert_eq!(fs::read(dir.join("quota.json"))?, b"unchanged");
    Ok(())
}

#[test]
fn extend_all_validates_empty_requests_and_preserves_corrupt_files() -> io::Result<()> {
    let tmp = TempDir::new();
    let path = tmp.0.join("boosts.json");
    for (until, duration) in [
        (None, Some(59)),
        (Some("31d"), None),
        (Some("1h"), Some(60)),
    ] {
        let err = extend_all_boosts(&tmp.0, None, until, duration, 10).expect_err("invalid input");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
    assert!(!path.exists());
    assert!(extend_all_boosts(&tmp.0, None, None, None, 10)?.is_empty());
    fs::write(&path, b"{")?;
    let err = extend_all_boosts(&tmp.0, None, None, None, 10).expect_err("corrupt store");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(fs::read(path)?, b"{");
    assert!(!tmp.0.join("quota.json").exists());
    Ok(())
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
