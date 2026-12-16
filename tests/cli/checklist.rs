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
    let state = f
        .repo()
        .join("docs/verification/launch-checklist-state.json");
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
    let saved: Value = serde_json::from_slice(&fs::read(state).unwrap()).unwrap();
    assert_eq!(saved["items"]["6"]["evidence"], "checked");
    assert_eq!(saved["attestations"]["39"]["ttl_days"], 30);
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
