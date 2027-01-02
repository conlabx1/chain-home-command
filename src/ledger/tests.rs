use super::*;
use crate::test_support::TempDir;

#[test]
fn atomic_json_rejects_missing_parent() {
    let err = atomic_json(Path::new(""), &true).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn active_runs_prune_stale_entries_and_keep_live_order() {
    let dir = TempDir::new();
    let completed = BTreeSet::from(["done".to_owned()]);
    let read = || read_active_runs(&dir.0, &completed).unwrap();
    assert!(read().is_empty());
    assert!(!process_alive(0) && !process_alive(u32::MAX) && !process_alive(i32::MAX as u32 + 1));
    let pid = std::process::id();
    for (id, pid, time) in [
        ("b", pid, 1),
        ("a", pid, 1),
        ("new", pid, 2),
        ("done", pid, 3),
        ("dead", 999_999_999, 4),
    ] {
        let record = ActiveRunRecord {
            run_id: id.into(),
            pid,
            started_at: time,
            ..Default::default()
        };
        write_active_run(&dir.0, &record).unwrap();
    }
    let active = dir.0.join("active-runs");
    fs::write(active.join("bad.json"), "{").unwrap();
    let ids: Vec<_> = read().into_iter().map(|r| r.run_id).collect();
    assert_eq!(ids, ["new", "a", "b"]);
    assert!(!active.join("dead.json").exists());
    assert!(!active.join("done.json").exists());
    remove_active_run(&dir.0, "a").unwrap();
    remove_active_run(&dir.0, "a").unwrap();
    assert_eq!(read().len(), 2);
    assert!(remove_active_run(&dir.0, "../a").is_err());
}

#[test]
fn is_active_run_alive_validates_record_identity_and_pid() {
    let dir = TempDir::new();
    let live_pid = std::process::id();
    let other_caller = if live_pid == u32::MAX {
        1
    } else {
        live_pid + 1
    };
    let put = |id: &str, pid: u32| {
        let record = ActiveRunRecord {
            run_id: id.into(),
            pid,
            started_at: 1,
            ..Default::default()
        };
        write_active_run(&dir.0, &record).unwrap();
    };
    let alive = |id: &str| is_active_run_alive_for_caller(&dir.0, id, other_caller);
    put("live", live_pid);
    assert!(alive("live"));
    assert!(!is_active_run_alive(&dir.0, "live"));
    put("dead", 999_999_999);
    assert!(!is_active_run_alive(&dir.0, "dead"));
    put("zero", 0);
    let mismatch = ActiveRunRecord {
        run_id: "other".into(),
        pid: live_pid,
        started_at: 1,
        ..Default::default()
    };
    let active = dir.0.join("active-runs");
    fs::write(
        active.join("mismatch.json"),
        serde_json::to_vec(&mismatch).unwrap(),
    )
    .unwrap();
    fs::write(active.join("corrupt.json"), "{").unwrap();
    assert!(!is_active_run_alive(&dir.0, "corrupt"));
    for id in ["dead", "zero", "mismatch", "corrupt", "missing", "../live"] {
        assert!(!alive(id), "{id}");
    }
    #[cfg(unix)]
    {
        let parent_pid = std::os::unix::process::parent_id();
        if parent_pid > 1 && parent_pid != live_pid {
            put("parent", parent_pid);
            assert!(is_active_run_alive(&dir.0, "parent"));
        }
    }
}

#[test]
fn swift_token_records_use_sanitized_names_and_require_matching_identity() {
    let tmp = TempDir::new();
    let path = tmp.0.join("active_workers/run_test.json");
    let exp = now() + DEFAULT_LEAF_TOKEN_TTL_SEC;
    let mut rec = serde_json::json!({
        "runId": "run.test", "token": "fixture", "mode": "write", "expiresAt": exp
    });
    atomic_json(&path, &rec).unwrap();
    assert!(verify(&tmp.0, "run.test", "fixture", None));
    assert!(!verify(&tmp.0, "run_test", "fixture", None));
    assert!(!verify(&tmp.0, "run.test", "other", None));
    rec["tokenHash"] = serde_json::json!("invalid");
    rec["active"] = serde_json::json!(true);
    atomic_json(&path, &rec).unwrap();
    assert!(!verify(&tmp.0, "run.test", "fixture", None));
    revoke_leaf_token(&tmp.0, "run.test").unwrap();
    assert!(!path.exists());
}

#[test]
fn partial_legacy_records_and_session_edits_roundtrip() {
    let tmp = TempDir::new();
    let event: LedgerEvent =
        serde_json::from_str(r#"{"type":"worker_end","runId":"run","ts":"2020-01-01T00:00:00Z"}"#)
            .unwrap();
    assert_eq!(event.worker.timestamp, 1577836800);
    append_event(&tmp.0, &event).unwrap();
    assert_eq!(read_events(&tmp.0).unwrap()[0].worker.run_id, "run");
    fs::create_dir(tmp.0.join("sessions")).unwrap();
    fs::write(tmp.0.join("sessions/session.json"), r#"{"extension":17}"#).unwrap();
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                update_session(&tmp.0, "session", |s| {
                    s.activity += 1;
                    Ok(())
                })
                .unwrap()
            });
        }
    });
    update_session(&tmp.0, "session", |s| {
        assert_eq!(s.activity, 8);
        assert_eq!(s.extra["extension"], 17);
        Ok(())
    })
    .unwrap();
}

#[test]
fn damaged_ledger_lines_are_skipped_and_the_last_line_is_terminated() {
    let tmp = TempDir::new();
    let path = tmp.0.join("ledger.jsonl");
    let broken = b"{\"event\":\"first\"}\nnot json\n\xff\n{\"event\":\"next\"}\n{\"event\":\"part";
    fs::write(&path, broken).unwrap();
    let names = || {
        read_events(&tmp.0)
            .unwrap()
            .into_iter()
            .map(|e| e.event)
            .collect::<Vec<_>>()
    };
    assert_eq!(names(), ["first", "next"]);
    for name in ["after", "last"] {
        append_event(
            &tmp.0,
            &LedgerEvent {
                event: name.into(),
                ..Default::default()
            },
        )
        .unwrap();
    }
    let bytes = fs::read(path).unwrap();
    assert!(bytes.starts_with(broken));
    assert!(bytes[broken.len()..].starts_with(b"\n{"));
    assert!(bytes.ends_with(b"\n"));
    assert_eq!(bytes.iter().filter(|&&b| b == b'\n').count(), 7);
    assert_eq!(names(), ["first", "next", "after", "last"]);
}

#[test]
fn scoped_tokens_store_only_hashes_and_require_targets_inside_the_workdir() {
    let tmp = TempDir::new();
    let project = tmp.0.join("project");
    let other = tmp.0.join("project-other");
    fs::create_dir_all(project.join("nested")).unwrap();
    fs::create_dir(&other).unwrap();
    let token =
        issue_leaf_token_for(&tmp.0, "run.1", "write", Some(&project.join("nested/.."))).unwrap();
    assert!(!tmp.0.join("active_workers").exists());
    let text = fs::read_to_string(tmp.0.join("leaf-tokens/run.1.json")).unwrap();
    let record: Value = serde_json::from_str(&text).unwrap();
    let expected_dir = resolve_path(".", Some(&project))
        .to_string_lossy()
        .into_owned();
    let expected_hash = format!("{:x}", Sha256::digest(token.as_bytes()));
    assert_eq!(record["runId"], "run.1");
    assert_eq!(record["mode"], "write");
    assert_eq!(record["workdir"], expected_dir);
    assert_eq!(record["tokenHash"], expected_hash);
    assert_eq!(record["active"], true);
    assert!(record.get("token").is_none());
    assert!(!text.contains(&token));
    let allows = |path: Option<&Path>| verify(&tmp.0, "run.1", &token, path);
    assert!(!allows(None));
    assert!(allows(Some(&project)));
    assert!(allows(Some(&project.join("nested/new"))));
    assert!(!allows(Some(&other.join("new"))));
    assert!(!allows(Some(&project.join("../project-other/new"))));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&other, project.join("link")).unwrap();
        assert!(!allows(Some(&project.join("link/new"))));
    }
    let active = tmp.0.join("active_workers/run_1.json");
    let mut stale: LeafTokenRecord = serde_json::from_value(record).unwrap();
    stale.workdir.clear();
    atomic_json(&active, &stale).unwrap();
    assert!(!allows(Some(&other)));
    revoke_leaf_token(&tmp.0, "run.1").unwrap();
    assert!(!active.exists());
    assert!(!allows(Some(&project)));
}

#[test]
fn leaf_tokens_require_active_matching_write_record() {
    let tmp = TempDir::new();
    let read = issue_leaf_token(&tmp.0, "run", "readonly").unwrap();
    assert!(!verify(&tmp.0, "run", &read, None));
    let write = issue_leaf_token(&tmp.0, "run", "write").unwrap();
    assert!(!tmp.0.join("active_workers").exists());
    assert!(verify(&tmp.0, "run", &write, None));
    assert!(!verify(&tmp.0, "run", &read, None));
    assert!(!verify(&tmp.0, "../run", &write, None));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(tmp.0.join("leaf-tokens/run.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    revoke_leaf_token(&tmp.0, "run").unwrap();
    assert!(!verify(&tmp.0, "run", &write, None));
}

#[test]
fn expired_and_missing_expiry_leaf_tokens_are_rejected() {
    let tmp = TempDir::new();
    let token = issue_leaf_token(&tmp.0, "ttl", "write").unwrap();
    let path = tmp.0.join("leaf-tokens/ttl.json");
    let mut rec: LeafTokenRecord = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(rec.expires_at, rec.issued_at + DEFAULT_LEAF_TOKEN_TTL_SEC);
    assert!(verify(&tmp.0, "ttl", &token, None));
    for bad_exp in [0, now() - 1, now()] {
        rec.expires_at = bad_exp;
        atomic_json(&path, &rec).unwrap();
        assert!(!verify(&tmp.0, "ttl", &token, None), "exp={bad_exp}");
    }
}

#[cfg(unix)]
#[test]
fn with_lock_rejects_symlink_and_nofollow_blocks_race() {
    let tmp = TempDir::new();
    let real = tmp.0.join("real.lock");
    fs::write(&real, "").unwrap();
    let link = tmp.0.join("link.lock");
    std::os::unix::fs::symlink(&real, &link).unwrap();

    let err = with_lock(&link, || Ok(())).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    let mut opts = private_options();
    opts.read(true).create(true).truncate(false);
    apply_no_follow(&mut opts);
    assert!(opts.open(&link).is_err());

    let other = tmp.0.join("other.lock");
    fs::write(&other, "").unwrap();
    let pre = fs::symlink_metadata(&real).unwrap();
    let f = File::open(&other).unwrap();
    let mismatch = verify_opened_regular(&other, &f, Some(&pre)).unwrap_err();
    assert_eq!(mismatch.kind(), io::ErrorKind::PermissionDenied);
}
