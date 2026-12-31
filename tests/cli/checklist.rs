use super::*;

fn commit_fixture(f: &Sandbox) {
    for args in [
        &["add", "-f", "."][..],
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-qm",
            "fixture",
        ],
    ] {
        stdout(&f.isolated("git").args(args).output().unwrap(), 0);
    }
}
#[test]
fn tracked_env_blocks_release_only_and_state_is_read_only_by_default() {
    let f = Sandbox::new();
    fs::write(f.repo().join(".env"), "hidden-fixture-value").unwrap();
    fs::write(f.repo().join("tests.rs"), "").unwrap();
    commit_fixture(&f);
    for (mode, code) in [("release", 2), ("dev", 0)] {
        let text = stdout(
            &f.run(&[
                "checklist",
                "--repo",
                ".",
                "--mode",
                mode,
                "--format",
                "json",
            ]),
            code,
        );
        assert!(!text.contains("hidden-fixture-value"));
        let report: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(report["items"][10]["status"], "DET_FAIL");
        assert_eq!(report["counts"]["det_fail"], 1);
        assert_eq!(report["release_blocked"], code == 2);
    }
    assert!(!f.repo().join("docs").exists());
    for name in [".env", "secrets.json", "key.pem"] {
        assert!(!f
            .run(&["checklist", "--state", name, "--attest", "39"])
            .status
            .success());
    }
    assert_eq!(
        fs::read_to_string(f.repo().join(".env")).unwrap(),
        "hidden-fixture-value"
    );
}

#[test]
fn checklist_records_only_requested_ids_and_routes_brief() {
    let f = Sandbox::new();
    fs::write(f.repo().join("schema.sql"), "").unwrap();
    fs::write(f.repo().join("tests.rs"), "").unwrap();
    commit_fixture(&f);
    let state = f.0.join("state/checklist").join(format!(
        "{}.json",
        chain_home_command::runner::attestation::repo_hash(&f.repo())
    ));
    let brief = stdout(
        &f.run(&["checklist", "--mode", "release", "--format", "ai-brief"]),
        0,
    );
    assert!(brief.contains("[AI-BRIEF]"));
    assert!(brief.contains("#06 [P0][security]"));
    assert!(!state.exists());
    assert!(stdout(
        &f.run(&["checklist", "--mode", "release", "--strict-p0"]),
        2
    )
    .contains("릴리스 차단"));
    assert!(!f
        .run(&["checklist", "--record-pass", "6,51"])
        .status
        .success());
    assert!(!state.exists());
    stdout(
        &f.run(&[
            "checklist",
            "--record-pass",
            "6,13",
            "--evidence",
            "checked",
        ]),
        0,
    );
    stdout(
        &f.run(&[
            "checklist",
            "--attest",
            "39",
            "--by",
            "reviewer",
            "--ttl-days",
            "30",
        ]),
        0,
    );
    let saved: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    assert_eq!(saved["items"]["6"]["evidence"], "checked");
    assert_eq!(saved["attestations"]["39"]["ttl_days"], 30);
    assert!(saved["state_sig"].is_string());
    assert!(saved["state_key_id"].is_string());
    assert!(!f.repo().join("docs").exists());
    let r = json_output(f.run(&["checklist", "--mode", "release", "--format", "json"]));
    assert_eq!(r["items"][5]["status"], "CACHED_PASS");
    assert_eq!(r["items"][12]["status"], "CACHED_PASS");
    assert_eq!(r["items"][38]["status"], "ATTESTED_PASS");
    assert_eq!(r["head_sha"], saved["items"]["6"]["verified_sha"]);
    let snapshot = json_output(f.run(&["ui", "--json", "--no-orca"]));
    assert_eq!(
        snapshot["checklist"],
        json!({"recorded":2,"attestations":1})
    );
    assert!(!snapshot.to_string().contains("reviewer"));
    fs::write(f.repo().join("db.sql"), "").unwrap();
    let r = json_output(f.run(&["checklist", "--diff", "WORKTREE", "--format", "json"]));
    assert_eq!(r["items"][5]["status"], "AI_NEEDED");
}

#[cfg(unix)]
#[test]
fn state_links_are_never_followed() {
    let f = Sandbox::new();
    fs::write(f.repo().join(".env"), "{}").unwrap();
    std::os::unix::fs::symlink(".env", f.repo().join("cache.json")).unwrap();
    for args in [
        &["checklist", "--state", "cache.json"][..],
        &["checklist", "--state", "cache.json", "--attest", "39"],
    ] {
        assert!(!f.run(args).status.success());
    }
}

#[test]
fn separate_state_path_is_atomic_and_preserves_concurrent_records() {
    let f = Sandbox::new();
    let state = f.0.join("cache/state.json");
    // Unborn git repo (no HEAD SHA) must reject --attest.
    assert!(!f
        .command()
        .args(["checklist", "--state"])
        .arg(&state)
        .args(["--attest", "37"])
        .output()
        .unwrap()
        .status
        .success());
    fs::write(f.repo().join("README.md"), "# demo\n").unwrap();
    commit_fixture(&f);
    let mut children: Vec<_> = ["37", "39", "41", "42"]
        .into_iter()
        .map(|id| {
            f.command()
                .args(["checklist", "--state"])
                .arg(&state)
                .args(["--attest", id])
                .stdout(Stdio::null())
                .spawn()
                .unwrap()
        })
        .collect();
    for child in &mut children {
        assert!(child.wait().unwrap().success());
    }
    let before = fs::read(&state).unwrap();
    let saved: Value = serde_json::from_slice(&before).unwrap();
    assert_eq!(saved["attestations"].as_object().unwrap().len(), 4);
    assert!(!f.repo().join("docs").exists());
    let read = f
        .command()
        .args(["checklist", "--state"])
        .arg(&state)
        .output()
        .unwrap();
    assert!(stdout(&read, 0).contains("[LAUNCH-CHECKLIST]"));
    assert_eq!(fs::read(state).unwrap(), before);
}

#[test]
fn checklist_blocks_worker_attest_out_of_range_ttl_and_tampered_state() {
    let f = Sandbox::new();
    fs::write(f.repo().join("schema.sql"), "").unwrap();
    fs::write(f.repo().join("tests.rs"), "").unwrap();
    commit_fixture(&f);

    // 1. Out-of-range ttl-days rejected by CLI
    for bad_ttl in ["0", "366", "999999"] {
        let res = f.run(&["checklist", "--attest", "39", "--ttl-days", bad_ttl]);
        assert!(!res.status.success(), "expected failure for ttl={bad_ttl}");
    }

    // 2. Worker cannot invoke --attest OR --record-pass
    let token = chain_home_command::ledger::issue_leaf_token_for(
        &f.0.join("state"),
        "ORCH-LEAF-1",
        "write",
        Some(&f.repo()),
    )
    .unwrap();
    for worker_args in [
        &["checklist", "--attest", "39"][..],
        &["checklist", "--record-pass", "6"][..],
    ] {
        let blocked = f
            .command()
            .env("CHAIN_HOME_RUN_ID", "ORCH-LEAF-1")
            .env("CHAIN_HOME_LEAF_TOKEN", &token)
            .args(worker_args)
            .output()
            .unwrap();
        assert!(
            !blocked.status.success(),
            "worker should be blocked for {worker_args:?}"
        );
    }

    // 3. Valid record + attest, then tamper JSON on disk -> rejected
    stdout(&f.run(&["checklist", "--record-pass", "6"]), 0);
    stdout(
        &f.run(&["checklist", "--attest", "39", "--ttl-days", "30"]),
        0,
    );
    let state_path = f.0.join("state/checklist").join(format!(
        "{}.json",
        chain_home_command::runner::attestation::repo_hash(&f.repo())
    ));
    let mut tampered: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    tampered["attestations"]["39"]["ttl_days"] = json!(90);
    fs::write(&state_path, serde_json::to_vec(&tampered).unwrap()).unwrap();

    let r = json_output(f.run(&["checklist", "--mode", "release", "--format", "json"]));
    assert_eq!(r["items"][5]["status"], "AI_NEEDED");
    assert_eq!(r["items"][38]["status"], "ATTESTATION_PENDING");
    assert_eq!(r["items"][38]["reason"], "상태 파일 서명 검증 실패");
}
