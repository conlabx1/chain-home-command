use super::*;
use chain_home_command::deletion_watch::DeletionAuditEntry;

fn parse_commands(help: &str) -> Vec<String> {
    let mut in_commands = false;
    let mut commands = Vec::new();
    for line in help.lines() {
        if line.trim() == "Commands:" {
            in_commands = true;
            continue;
        }
        if !in_commands {
            continue;
        }
        if line.trim().is_empty() {
            break;
        }
        if let Some(rest) = line.strip_prefix("  ") {
            if !rest.starts_with(char::is_whitespace) {
                if let Some(name) = rest.split_whitespace().next() {
                    if name != "help" {
                        commands.push(name.to_owned());
                    }
                }
            }
        }
    }
    commands
}

#[test]
fn top_level_help_exposes_24_public_commands_and_hides_legacy_audits() {
    let f = Sandbox::new();
    let help = stdout(&f.run(&["--help"]), 0);
    let commands = parse_commands(&help);
    assert_eq!(commands.len(), 24, "unexpected commands: {commands:?}");
    assert!(
        commands.iter().any(|c| c == "audit"),
        "missing audit in {commands:?}"
    );
    for legacy in [
        "audit-history",
        "slop-audit",
        "test-audit",
        "skill-audit",
        "garden",
        "deletion-audit",
        "dataset-diff",
    ] {
        assert!(
            !commands.iter().any(|c| c == legacy),
            "legacy command {legacy} visible in {commands:?}"
        );
        assert!(
            !help.contains(legacy),
            "legacy command {legacy} appeared in --help:\n{help}"
        );
    }

    let audit_help = stdout(&f.run(&["audit", "--help"]), 0);
    let audit_commands = parse_commands(&audit_help);
    for sub in [
        "all",
        "history",
        "slop",
        "tests",
        "skills",
        "deletions",
        "dataset",
    ] {
        assert!(
            audit_commands.iter().any(|c| c == sub),
            "missing audit subcommand {sub} in {audit_commands:?}\n{audit_help}"
        );
    }
}

#[test]
fn audit_subcommands_match_hidden_legacy_aliases_and_preserve_features() {
    let f = Sandbox::new();
    fs::create_dir_all(f.repo().join("src")).unwrap();
    fs::write(f.repo().join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    let skill_dir = f.repo().join(".agents/skills/demo");
    fs::create_dir_all(&skill_dir).unwrap();
    fs::write(
        skill_dir.join("SKILL.md"),
        "---\nname: demo\ndescription: demo skill\n---\n\n# Demo\n\nKeep checks minimal.\n",
    )
    .unwrap();
    let git = |args: &[&str]| {
        stdout(
            &f.isolated("git")
                .args([
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.invalid",
                ])
                .args(args)
                .output()
                .unwrap(),
            0,
        );
    };
    git(&["add", "-A"]);
    git(&["commit", "-qm", "seed audit fixture"]);

    let all_json: Value = serde_json::from_str(&stdout(
        &f.run(&["audit", "all", ".", "--days", "7", "--json"]),
        0,
    ))
    .unwrap();
    let audit_garden_json: Value = serde_json::from_str(&stdout(
        &f.run(&["audit", "garden", ".", "--days", "7", "--json"]),
        0,
    ))
    .unwrap();
    let legacy_garden_json: Value = serde_json::from_str(&stdout(
        &f.run(&["garden", ".", "--days", "7", "--json"]),
        0,
    ))
    .unwrap();
    for report in [&all_json, &audit_garden_json, &legacy_garden_json] {
        assert_eq!(report["reportOnly"], true);
        assert_eq!(report["claudeHistoryExcluded"], true);
    }
    for key in [
        "summary",
        "history",
        "slop",
        "tests",
        "bugCheck",
        "skillAudit",
    ] {
        assert!(all_json[key].is_object(), "missing report section {key}");
        assert_eq!(all_json[key], audit_garden_json[key], "audit garden {key}");
        assert_eq!(all_json[key], legacy_garden_json[key], "garden {key}");
    }

    for (new_args, legacy_args) in [
        (
            &["audit", "history", "--days", "30", "--json"][..],
            &["audit-history", "--days", "30", "--json"][..],
        ),
        (
            &["audit", "slop", ".", "--json"][..],
            &["slop-audit", ".", "--json"][..],
        ),
        (
            &["audit", "tests", ".", "--days", "30", "--json"][..],
            &["test-audit", ".", "--days", "30", "--json"][..],
        ),
        (
            &["audit", "skills", ".", "--json"][..],
            &["skill-audit", ".", "--json"][..],
        ),
    ] {
        let new_json: Value = serde_json::from_str(&stdout(&f.run(new_args), 0)).unwrap();
        let legacy_json: Value = serde_json::from_str(&stdout(&f.run(legacy_args), 0)).unwrap();
        assert_eq!(
            new_json, legacy_json,
            "mismatch between {new_args:?} and {legacy_args:?}"
        );
    }

    let state_dir = f.0.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let entry = DeletionAuditEntry {
        timestamp: 1,
        session_id: "audit-fixture".into(),
        action: "blocked".into(),
        category: "fs_delete".into(),
        ..Default::default()
    };
    fs::write(
        state_dir.join("deletion-audit.jsonl"),
        format!("{}\n", serde_json::to_string(&entry).unwrap()),
    )
    .unwrap();
    let new_deletions: Value = serde_json::from_str(&stdout(
        &f.run(&[
            "audit",
            "deletions",
            "--limit",
            "10",
            "--blocked-only",
            "--json",
        ]),
        0,
    ))
    .unwrap();
    let legacy_deletions: Value = serde_json::from_str(&stdout(
        &f.run(&[
            "deletion-audit",
            "--limit",
            "10",
            "--blocked-only",
            "--json",
        ]),
        0,
    ))
    .unwrap();
    assert_eq!(new_deletions, json!([entry]));
    assert_eq!(new_deletions, legacy_deletions);
}

#[test]
fn audit_dataset_propagates_exit_codes_and_hyphen_paths() {
    let f = Sandbox::new();
    let before = f.repo().join("before.csv");
    let after = f.repo().join("after.csv");
    fs::write(&before, "id,name\n1,a\n2,b\n").unwrap();
    fs::write(&after, "id,name\n1,a\n").unwrap();

    let equal: Value = serde_json::from_str(&stdout(
        &f.run(&["audit", "dataset", "before.csv", "before.csv", "--json"]),
        0,
    ))
    .unwrap();
    assert_eq!(equal["passed"], true);

    let dropped_new: Value = serde_json::from_str(&stdout(
        &f.run(&["audit", "dataset", "before.csv", "after.csv", "--json"]),
        1,
    ))
    .unwrap();
    let dropped_legacy: Value = serde_json::from_str(&stdout(
        &f.run(&["dataset-diff", "before.csv", "after.csv", "--json"]),
        1,
    ))
    .unwrap();
    assert_eq!(dropped_new["passed"], false);
    assert_eq!(dropped_new, dropped_legacy);

    let missing = f.run(&[
        "audit",
        "dataset",
        "missing_before.csv",
        "missing_after.csv",
        "--json",
    ]);
    assert_eq!(missing.status.code(), Some(2));

    fs::copy(&before, f.repo().join("-before.csv")).unwrap();
    fs::copy(&after, f.repo().join("-after.csv")).unwrap();
    let hyphen_new: Value = serde_json::from_str(&stdout(
        &f.run(&[
            "audit",
            "dataset",
            "--json",
            "--",
            "-before.csv",
            "-after.csv",
        ]),
        1,
    ))
    .unwrap();
    let hyphen_legacy: Value = serde_json::from_str(&stdout(
        &f.run(&["dataset-diff", "--json", "--", "-before.csv", "-after.csv"]),
        1,
    ))
    .unwrap();
    assert_eq!(hyphen_new["passed"], false);
    assert_eq!(hyphen_new["issues"][0]["kind"], "dataset_row_loss");
    assert_eq!(hyphen_new, hyphen_legacy);
}
