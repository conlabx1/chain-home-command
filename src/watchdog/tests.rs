use super::*;
use crate::test_support::TempDir;

#[test]
fn graduated_episode_and_recovery() {
    let mut s = OrcaSession {
        address: "dispatch:unit_watch".into(),
        state: "working".into(),
        started_at: 100,
        ..Default::default()
    };
    let cfg = WatchdogConfig::default();
    let mut state = SessionWatchState::default();
    for (time, expected) in [
        (700, WakeStage::Nudge),
        (999, WakeStage::Cooldown),
        (1000, WakeStage::Interrupt),
        (1300, WakeStage::Escalate),
        (1600, WakeStage::None),
    ] {
        let (stage, recovered) = state.observe(&s, &cfg, time);
        assert_eq!(stage, expected);
        assert!(!recovered);
        if matches!(
            stage,
            WakeStage::Nudge | WakeStage::Interrupt | WakeStage::Escalate
        ) {
            state.mark(stage, time);
        }
    }
    assert!(state.escalated);
    assert_eq!(state.wake_count, 2);
    s.updated_at = 1601;
    assert_eq!(state.observe(&s, &cfg, 1601), (WakeStage::None, true));
    assert_eq!(state.wake_count, 0);
    assert!(!state.escalated && state.last_stage.is_empty());
    assert_eq!(state.stall_episode_started_at, 0);
    state.mark(WakeStage::Nudge, 1602);
    s.state = "idle".into();
    assert_eq!(state.observe(&s, &cfg, 1603), (WakeStage::None, true));
    assert_eq!(state.last_wake_at, 0);
}

#[test]
fn address_and_caller_boundaries() {
    for valid in [
        "orca_session_id:a_B-9",
        "dispatch:x",
        "term_abc12345",
        &format!("dispatch:{}", "a".repeat(119)),
        &format!("term_{}", "a".repeat(123)),
    ] {
        assert!(
            orca::is_valid_orca_address(valid),
            "expected valid: {valid}"
        );
    }
    for invalid in [
        "",
        "orca_session_id:",
        "dispatch:",
        "term_",
        "term_ab",
        "term_../x",
        "term_a b",
        " term_abc12345",
        "bot:demo",
        "--help",
        "dispatch:../x",
        "dispatch:a;b",
        "dispatch:x\n",
        " dispatch:a",
        "dispatch:a b",
        "dispatch:a$()",
        "dispatch:한",
        &format!("dispatch:{}", "a".repeat(120)),
        &format!("term_{}", "a".repeat(124)),
    ] {
        assert!(
            !orca::is_valid_orca_address(invalid),
            "expected invalid: {invalid}"
        );
    }
    assert!(matches_caller("orca_session_id:x", Some("x"), None));
    assert!(matches_caller("dispatch:y", None, Some("dispatch:y")));
    assert!(!matches_caller("dispatch:x", Some("x"), None));
    assert_eq!(elapsed(10, 11), 0);
    assert_eq!(elapsed(10, 0), 0);
}

#[test]
fn store_replaces_atomically_and_keeps_recent_state() {
    let dir = TempDir::new();
    let mut store = WatchdogStore::load(&dir.0).unwrap();
    store.save(&dir.0).unwrap();
    for n in 1..=140 {
        let address = format!("dispatch:{n}");
        store.sessions.insert(
            address.clone(),
            SessionWatchState {
                address,
                last_observed_progress_at: n,
                ..Default::default()
            },
        );
    }
    store.save(&dir.0).unwrap();
    let saved = WatchdogStore::load(&dir.0).unwrap();
    assert_eq!(saved.sessions.len(), 128);
    assert!(saved.sessions.contains_key("dispatch:13"));
    assert!(!saved.sessions.contains_key("dispatch:12"));
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
}

#[test]
fn parse_includes_bot_home_and_skips_archive() {
    let agents = json!([{"orcaSessionId":"demo","state":"working","updatedAt":100,"lastActivityAt":110,"interrupted":true}]);
    let rows = orca::parse_sessions(&json!({"worktrees":[
    {"isArchived":true,"agents":agents},
    {"botHome":true,"botName":"owner","agents":agents},
    {"agents":[{"address":"dispatch:check","state":"idle"}]}
    ]}));
    assert_eq!(rows.len(), 2);
    assert!(rows[0].bot_home && rows[0].interrupted);
    assert_eq!(rows[0].address, "orca_session_id:demo");
    assert_eq!(rows[0].progress(), 110);
    assert_eq!(rows[1].address, "dispatch:check");
}

#[test]
fn readonly_pass_preserves_records_and_uses_latest_activity() {
    let dir = TempDir::new();
    let time = now();
    for (id, pid, last) in [
        ("inactive", 0, 0),
        ("recent", std::process::id(), time),
        ("legacy", std::process::id(), 0),
    ] {
        ledger::write_active_run(
            &dir.0,
            &ledger::ActiveRunRecord {
                run_id: id.into(),
                pid,
                started_at: time - 1200,
                last_activity_at: last,
                ..Default::default()
            },
        )
        .unwrap();
    }
    let report = run_pass(
        &dir.0,
        &dir.0,
        &WatchdogConfig::default(),
        WatchOptions {
            no_orca: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(report.workers.len(), 2);
    assert!(report
        .workers
        .iter()
        .any(|w| w.run_id == "legacy" && w.stalled));
    assert!(report
        .workers
        .iter()
        .any(|w| w.run_id == "recent" && !w.stalled));
    assert!(dir.0.join("active-runs/inactive.json").exists());
    assert!(!dir.0.join("watchdog.json").exists());
}

#[test]
fn wake_receipt_parses_and_sanitizes_delivery_fields() {
    let long_msg = format!("hello\x1b[31m\nworld\x00 {}", "a".repeat(250));
    let receipt = orca::parse_wake_receipt(&json!({
        "interruptDelivered": false,
        "deliveryMode": "queued\r\n",
        "warning": long_msg,
    }));
    assert_eq!(receipt.interrupted, Some(false));
    assert_eq!(receipt.delivery, "queued");
    assert!(!receipt.note.chars().any(|c| c.is_control()));
    assert!(receipt.note.starts_with("hello[31m world "));
    assert_eq!(receipt.note.chars().count(), 200);

    let result = WakeActionResult {
        ok: true,
        persisted: true,
        address: "term_abc12345".into(),
        stage: "interrupt",
        wake_count: 1,
        interrupted: receipt.interrupted,
        delivery: receipt.delivery,
        note: receipt.note,
    };
    let serialized = serde_json::to_value(&result).unwrap();
    assert_eq!(serialized["ok"], true);
    assert_eq!(serialized["persisted"], true);
    assert_eq!(
        orca::sanitize_receipt_text("a\u{202E}b\u{200B}c", 200),
        "abc"
    );
    assert_eq!(serialized["wakeCount"], 1);
    assert_eq!(serialized["interrupted"], false);
    assert_eq!(serialized["delivery"], "queued");
    assert!(serialized["note"].as_str().unwrap().len() == 200);
}

#[test]
fn manual_wake_claim_clears_and_save_survives_ledger_failure() {
    let tmp = TempDir::new();
    let address = "dispatch:manual";
    fs::create_dir(tmp.0.join("ledger.jsonl")).unwrap();
    let result = wake_target_with(&tmp.0, address, WakeStage::Nudge, || {
        let store = locked(&tmp.0, || WatchdogStore::load(&tmp.0))?;
        let state = &store.sessions[address];
        assert_ne!(state.in_flight_id, 0);
        assert!(state.in_flight_until > now());
        let concurrent = wake_target_with(&tmp.0, address, WakeStage::Nudge, || {
            panic!("concurrent manual wake reached delivery")
        });
        assert_eq!(concurrent.err().unwrap().kind(), io::ErrorKind::WouldBlock);
        Ok(orca::WakeReceipt {
            interrupted: Some(false),
            delivery: "queued".into(),
            note: "sent".into(),
        })
    })
    .unwrap();
    assert!(result.persisted);
    assert_eq!(result.wake_count, 1);
    assert_eq!(result.note, "sent");
    let store = WatchdogStore::load(&tmp.0).unwrap();
    let state = &store.sessions[address];
    assert_eq!(state.in_flight_id, 0);
    assert_eq!(state.in_flight_until, 0);
    assert_eq!(state.wake_count, 1);
}

#[test]
fn failed_manual_wake_without_matching_claim_does_not_recreate_session() {
    let tmp = TempDir::new();
    let address = "dispatch:removed";
    let result = wake_target_with(&tmp.0, address, WakeStage::Nudge, || {
        locked(&tmp.0, || {
            let mut store = WatchdogStore::load(&tmp.0)?;
            assert_eq!(store.sessions.remove(address).unwrap().address, address);
            store.save(&tmp.0)
        })?;
        Err(io::Error::other("delivery failed"))
    });
    assert!(result.is_err());
    assert!(WatchdogStore::load(&tmp.0).unwrap().sessions.is_empty());
}

#[test]
fn manual_wake_rejects_active_claim_before_delivery() {
    let tmp = TempDir::new();
    let address = "dispatch:auto";
    let expires = now() + 60;
    let mut store = WatchdogStore::default();
    store.sessions.insert(
        address.into(),
        SessionWatchState {
            address: address.into(),
            in_flight_id: 42,
            in_flight_until: expires,
            ..Default::default()
        },
    );
    store.save(&tmp.0).unwrap();
    let result = wake_target_with(&tmp.0, address, WakeStage::Nudge, || {
        panic!("duplicate wake reached delivery")
    });
    assert_eq!(result.err().unwrap().kind(), io::ErrorKind::WouldBlock);
    let saved = WatchdogStore::load(&tmp.0).unwrap();
    assert_eq!(saved.sessions[address].in_flight_id, 42);
    assert_eq!(saved.sessions[address].in_flight_until, expires);
}

#[test]
fn manual_wake_success_does_not_commit_over_a_new_claim() {
    let tmp = TempDir::new();
    let address = "dispatch:reclaimed";
    let result = wake_target_with(&tmp.0, address, WakeStage::Nudge, || {
        locked(&tmp.0, || {
            let mut store = WatchdogStore::load(&tmp.0)?;
            let state = store.sessions.get_mut(address).unwrap();
            state.in_flight_id = if state.in_flight_id == 42 { 43 } else { 42 };
            state.in_flight_until = now() + 60;
            store.save(&tmp.0)
        })?;
        Ok(orca::WakeReceipt {
            interrupted: Some(false),
            delivery: "queued".into(),
            note: "sent".into(),
        })
    })
    .unwrap();
    assert!(!result.persisted);
    let store = WatchdogStore::load(&tmp.0).unwrap();
    let state = &store.sessions[address];
    assert_ne!(state.in_flight_id, 0);
    assert_eq!(state.wake_count, 0);
}

#[test]
fn stale_manual_wake_after_claim_cleared_does_not_overwrite_wake_count() {
    let tmp = TempDir::new();
    let address = "dispatch:stale-cleared";
    let result = wake_target_with(&tmp.0, address, WakeStage::Nudge, || {
        locked(&tmp.0, || {
            let mut store = WatchdogStore::load(&tmp.0)?;
            let state = store.sessions.get_mut(address).unwrap();
            assert_ne!(state.in_flight_id, 0);
            state.in_flight_id = 0;
            state.in_flight_until = 0;
            state.mark(WakeStage::Interrupt, now());
            store.save(&tmp.0)
        })?;
        Ok(orca::WakeReceipt {
            interrupted: Some(false),
            delivery: "queued".into(),
            note: "sent".into(),
        })
    })
    .unwrap();
    assert!(!result.persisted);
    assert_eq!(result.wake_count, 0);
    let store = WatchdogStore::load(&tmp.0).unwrap();
    let state = &store.sessions[address];
    assert_eq!(state.in_flight_id, 0);
    assert_eq!(state.in_flight_until, 0);
    assert_eq!(state.wake_count, 1);
    assert_eq!(state.last_stage, "interrupt");
}

#[test]
fn active_claim_suppresses_duplicate_automatic_wakes() {
    let tmp = TempDir::new();
    let expires = now() + 60;
    let address = "dispatch:claimed".to_owned();
    let session = OrcaSession {
        address: address.clone(),
        state: "working".into(),
        started_at: 100,
        ..Default::default()
    };
    let mut store = WatchdogStore::default();
    store.sessions.insert(
        address.clone(),
        SessionWatchState {
            in_flight_id: 42,
            in_flight_until: expires,
            ..Default::default()
        },
    );
    store.save(&tmp.0).unwrap();
    let latest = BTreeMap::from([(address.clone(), session)]);
    let checks = execute_pass(&tmp.0, &tmp.0, &WatchdogConfig::default(), 700, &latest).unwrap();
    assert_eq!(checks[0].stage, "cooldown");
    assert!(!checks[0].executed);
    let saved = WatchdogStore::load(&tmp.0).unwrap();
    assert_eq!(saved.sessions[&address].in_flight_id, 42);
    assert_eq!(saved.sessions[&address].in_flight_until, expires);
}

#[test]
fn claims_only_current_session_and_respects_superseding_wake() {
    let tmp = TempDir::new();
    let latest = ["dispatch:a", "dispatch:b", "dispatch:c"]
        .into_iter()
        .map(|address| {
            (
                address.to_owned(),
                OrcaSession {
                    address: address.to_owned(),
                    state: "working".into(),
                    started_at: 100,
                    ..Default::default()
                },
            )
        })
        .collect();
    let checks = execute_pass_with(
        &tmp.0,
        &WatchdogConfig::default(),
        700,
        &latest,
        |s, stage, _, _| {
            assert_eq!(stage, WakeStage::Nudge);
            locked(&tmp.0, || {
                let mut store = WatchdogStore::load(&tmp.0)?;
                let current = &store.sessions[&s.address];
                assert!(current.in_flight_until > now());
                assert_ne!(current.in_flight_id, 0);
                assert_eq!(
                    store
                        .sessions
                        .values()
                        .filter(|v| v.in_flight_id != 0)
                        .count(),
                    1
                );
                if s.address == "dispatch:a" {
                    assert!(!store.sessions.contains_key("dispatch:b"));
                } else {
                    assert_eq!(store.sessions["dispatch:a"].wake_count, 1);
                }
                if s.address == "dispatch:b" {
                    let state = store.sessions.get_mut(&s.address).unwrap();
                    state.in_flight_id = 0;
                    state.in_flight_until = 0;
                    state.mark(WakeStage::Interrupt, now());
                    store.save(&tmp.0)?;
                }
                Ok(())
            })
            .unwrap();
            s.address != "dispatch:c"
        },
    )
    .unwrap();
    assert!(checks[0].executed);
    assert!(!checks[1].executed && !checks[2].executed);
    let saved = WatchdogStore::load(&tmp.0).unwrap();
    assert_eq!(saved.sessions["dispatch:b"].last_stage, "interrupt");
    assert_eq!(saved.sessions["dispatch:b"].wake_count, 1);
    assert_eq!(saved.sessions["dispatch:c"].wake_count, 0);
    assert!(saved
        .sessions
        .values()
        .all(|v| v.in_flight_id == 0 && v.in_flight_until == 0));
}
