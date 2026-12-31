use super::*;
use crate::test_support::TempDir;

fn new_file(path: &str, lines: &[String]) -> Change {
    Change {
        path: path.into(),
        old_path: None,
        new_file: true,
        deleted_file: false,
        scan: true,
        skip_reason: None,
        content: lines.to_vec(),
        added: (1..=lines.len()).collect(),
        removed: 0,
    }
}

fn rules(changes: &[Change], cfg: &StaticAuditConfig) -> Vec<(String, Option<usize>)> {
    audit_changes(changes, cfg)
        .unwrap()
        .findings
        .into_iter()
        .map(|f| (f.rule, f.line))
        .collect()
}

#[test]
fn proof_rules_inspect_only_additions_and_respect_line_comments() {
    let mut cfg = StaticAuditConfig::default();
    for (path, bad, good) in [
        ("A.lean", concat!("by sor", "ry"), concat!("-- sor", "ry")),
        ("B.lean", concat!("by ad", "mit"), concat!("ad", "mitted")),
        (
            "C.lean",
            concat!("  axi", "om X : Prop"),
            concat!("-- axi", "om"),
        ),
        (
            "D.lean",
            concat!("by native_", "decide"),
            concat!("-- native_", "decide"),
        ),
        (
            "a.rs",
            concat!("kani::assume", " ( false );"),
            concat!("// kani::assume", "(false)"),
        ),
        (
            "A.tla",
            concat!("ASSUME ", "FALSE"),
            concat!(r"\* ASSUME ", "FALSE"),
        ),
        (
            "A.cfg",
            concat!(r"  \* ", "INVARIANTS"),
            concat!("INVARIANT ", "TypeOK"),
        ),
        (
            "B.cfg",
            concat!(r"\*", "INVARIANT TypeOK"),
            concat!(r"\* ", "@must-fail"),
        ),
    ] {
        let mut file = new_file(path, &[bad.into(), good.into(), bad.into()]);
        file.added.remove(&1);
        cfg.proof_weakening = true;
        assert_eq!(
            rules(std::slice::from_ref(&file), &cfg),
            [("proof_weakening".into(), Some(3))]
        );
        cfg.proof_weakening = false;
        assert!(rules(&[file], &cfg).is_empty());
    }
}

#[test]
fn forbidden_style_only_applies_to_prose_files() {
    let s = "*".repeat(2);
    let dashes = "a \u{2013} b \u{2014} c".to_owned();
    let globs = format!(r#""{s}/*.rs", "{s}/*.toml""#);
    let code = [
        ("calc.py", format!("2 {s} 3 + 4 {s} 5")),
        ("pointer.c", format!("int {s}a, {s}b;")),
        ("globs.json", globs.clone()),
        ("src/globs.rs", globs.clone()),
        ("Cargo.toml", globs),
        ("calc.rs", "a - b".into()),
        ("dash.py", dashes.clone()),
        ("dash.rs", dashes.clone()),
    ]
    .map(|(path, line)| new_file(path, &[line]));
    let cfg = StaticAuditConfig {
        new_md: false,
        ..Default::default()
    };
    assert!(rules(&code, &cfg).is_empty());

    let bold = format!("{s}bold{s}");
    for (name, prefix) in [
        ("calc.py", "#"),
        ("src/lib.rs", "//"),
        ("pointer.c", "//"),
        ("Cargo.toml", "#"),
    ] {
        let lines = [format!("  {prefix} {bold}"), format!("{prefix} `{bold}`")];
        assert_eq!(
            rules(&[new_file(name, &lines)], &cfg),
            [("forbidden_style".to_owned(), Some(1))],
            "{name}"
        );
    }
    for name in [
        "a.md",
        "a.txt",
        "a.rst",
        "a.adoc",
        "a.markdown",
        "a.mdx",
        "A.MD",
    ] {
        let lines = [bold.clone(), dashes.clone(), "plain".into()];
        assert_eq!(
            rules(&[new_file(name, &lines)], &cfg),
            [
                ("forbidden_style".to_owned(), Some(1)),
                ("forbidden_style".to_owned(), Some(2))
            ],
            "{name}"
        );
    }
    for name in ["a.md", "a.markdown", "a.mdx"] {
        let lines = [
            "```text".to_owned(),
            bold.clone(),
            dashes.clone(),
            "```".into(),
            format!("`{bold}` and `{dashes}`"),
        ];
        assert!(rules(&[new_file(name, &lines)], &cfg).is_empty(), "{name}");
    }
}

#[test]
fn allowed_new_md_prefixes_normalize_separators_and_windows_case() {
    let audit = |path: &str, prefix: &str| {
        let cfg = StaticAuditConfig {
            allowed_new_md_prefixes: vec![prefix.into()],
            ..Default::default()
        };
        rules(&[new_file(path, &["plain".into()])], &cfg)
    };
    let flagged = [("new_md".to_owned(), None::<usize>)];
    assert!(audit("docs/verification/README.md", r"docs\verification\").is_empty());
    assert!(audit(r"docs\verification\README.md", "docs/verification/").is_empty());
    assert_eq!(audit("docs/other/README.md", "docs/verification/"), flagged);
    assert_eq!(audit("docs/README.md", ""), flagged);
    for prefix in ["docs/verification/", r"docs\verification\"] {
        let found = audit("Docs/verification/README.md", prefix);
        #[cfg(windows)]
        assert!(found.is_empty(), "{prefix}");
        #[cfg(not(windows))]
        assert_eq!(found, flagged, "{prefix}");
    }
    // 접두사 길이가 문자 경계 중간에 걸려도 패닉하지 않아야 한다
    assert_eq!(audit("한글/file.md", "ab"), flagged);
    assert!(audit("한글/file.md", "한글/").is_empty());
}

#[test]
fn tracked_and_index_binary_or_large_files_never_supply_added_lines() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    fs::write(tmp.0.join(".gitattributes"), "opaque.bin -diff\n").unwrap();
    let names = ["binary.md", "large.md", "opaque.bin"];
    for name in names {
        fs::write(tmp.0.join(name), "before\n").unwrap();
    }
    tmp.git(&["add", "."]);
    tmp.git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-qm",
        "base",
    ]);
    let mut binary = vec![b'a'; 16 * 1024];
    binary.push(0);
    fs::write(tmp.0.join(names[0]), binary).unwrap();
    fs::write(tmp.0.join(names[1]), vec![b'a'; FILE_LIMIT as usize + 1]).unwrap();
    fs::write(tmp.0.join(names[2]), "marked binary\n").unwrap();
    let inspect = |cached| {
        changes(
            &tmp.0,
            &DiffOptions {
                cached,
                ..Default::default()
            },
        )
        .unwrap()
    };
    let check = |changes: Vec<Change>| {
        assert_eq!(changes.len(), names.len());
        for change in changes {
            assert!(names.contains(&change.path.as_str()));
            assert!(!change.scan, "{}", change.path);
            assert!(change.content.is_empty() && change.added.is_empty());
        }
    };
    check(inspect(false));
    tmp.git(&["add", "."]);
    fs::write(tmp.0.join(names[0]), "after\n").unwrap();
    fs::write(tmp.0.join(names[1]), vec![b'a'; FILE_LIMIT as usize]).unwrap();
    check(inspect(true));
    let working = inspect(false);
    for name in &names[..2] {
        let change = working.iter().find(|c| c.path == *name).unwrap();
        assert!(change.scan);
        assert_eq!(change.added, BTreeSet::from([1]));
    }
}

#[test]
fn rust_test_blocks_include_unchanged_context_and_end_at_the_matching_brace() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    let path = tmp.0.join("lib.rs");
    let weak = format!("{}({});", "assert!", "true");
    let ignored = format!("#[{}]", "ignore");
    let initial = [
        "fn quote(c: char) -> bool { c == '\"' }",
        "#[cfg(test)]",
        "mod suite",
        "{",
        "    fn nested() { let _ = \"}\"; let _ = r#\"\" }\"#; } // }",
        "    fn check() {}",
        "}",
    ]
    .join("\n");
    fs::write(&path, &initial).unwrap();
    tmp.git(&["add", "."]);
    tmp.git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-qm",
        "base",
    ]);
    let changed = initial.replace(
        "    fn check() {}",
        &format!("    {ignored}\n    fn check() {{ {weak} }}"),
    );
    fs::write(&path, format!(
            "{changed}\nfn production() {{ {weak} }}\n#[cfg(test)] mod next {{ {ignored} fn more() {{}} }}\n#[cfg(test)] mod external;\nfn other() {{ {weak} }}\n"
        )).unwrap();
    let audit = evaluate_static_audit(&tmp.0, &Default::default(), &Default::default()).unwrap();
    assert_eq!(
        audit
            .findings
            .iter()
            .map(|f| (f.rule.as_str(), f.line))
            .collect::<Vec<_>>(),
        [
            ("test_weakening", Some(6)),
            ("test_weakening", Some(7)),
            ("test_weakening", Some(10)),
        ]
    );
}

#[test]
fn timers_stop_at_the_second_argument_including_trailing_commas() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    let calls = ["cb, 0, extra", "cb,0,", "cb, 1, 0", "wrap(a,b),\n0,\nother"];
    let code = calls.map(|args| format!("setTimeout({args});")).join("\n");
    fs::write(tmp.0.join("timer.js"), code).unwrap();
    let audit = evaluate_static_audit(&tmp.0, &Default::default(), &Default::default()).unwrap();
    assert_eq!(
        audit
            .findings
            .iter()
            .map(|f| (f.rule.as_str(), f.line))
            .collect::<Vec<_>>(),
        [
            ("workaround_comment", Some(1)),
            ("workaround_comment", Some(2)),
            ("workaround_comment", Some(4)),
        ]
    );
}

#[test]
fn style_applies_to_prose_and_comments_without_flagging_source_expressions() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    let stars = "*".repeat(2);
    let prose = format!("{stars}notice{stars}");
    let docs = ["md", "markdown", "mdx", "TXT", "rst", "adoc"];
    for ext in docs {
        fs::write(tmp.0.join(format!("doc.{ext}")), &prose).unwrap();
    }
    let mut source = format!("f({stars}a, {stars}b)\n[\"{stars}/*.rs\", \"{stars}/*.py\"]\n");
    let prefixes = ["//", "///", "/*", "*", "#", "<!--", "--", ";"];
    for prefix in prefixes {
        source.push_str(&format!("  {prefix} {prose}\n"));
    }
    fs::write(tmp.0.join("source.py"), source).unwrap();
    let cfg = StaticAuditConfig {
        new_md: false,
        ..Default::default()
    };
    let findings = evaluate_static_audit(&tmp.0, &Default::default(), &cfg)
        .unwrap()
        .findings;
    assert_eq!(findings.len(), docs.len() + prefixes.len());
    assert!(findings.iter().all(|f| f.rule == "forbidden_style"));
    assert_eq!(
        findings
            .iter()
            .filter(|f| f.path == "source.py")
            .map(|f| f.line.unwrap())
            .collect::<Vec<_>>(),
        (3..3 + prefixes.len()).collect::<Vec<_>>()
    );
}

#[test]
fn verification_prefix_only_exempts_file_creation() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    let folder = tmp.0.join("docs/verification");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("feature-map.md"), "map").unwrap();
    let mut cfg = StaticAuditConfig::default();
    let audit =
        |cfg: &StaticAuditConfig| evaluate_static_audit(&tmp.0, &Default::default(), cfg).unwrap();
    assert!(audit(&cfg).passed);
    fs::write(
        folder.join("feature-map.md"),
        format!("{0}map{0}", "*".repeat(2)),
    )
    .unwrap();
    let findings = audit(&cfg).findings;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule, "forbidden_style");
    cfg.allowed_new_md_prefixes.clear();
    assert!(audit(&cfg).findings.iter().any(|f| f.rule == "new_md"));
}

#[test]
fn documented_flags_and_attributes_preserve_comment_detection() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    fs::write(tmp.0.join("options.sh"), "#!/bin/workaround\n# pass --allow-workaround\n// see allow_workaround and allowWorkaround\n#![doc = \"workaround\"]\n#[doc = \"workaround\"]\n# workaround for race\n# --allow-workaround: quick fix").unwrap();
    let findings = evaluate_static_audit(&tmp.0, &Default::default(), &Default::default())
        .unwrap()
        .findings;
    assert_eq!(
        findings
            .iter()
            .map(|f| (f.rule.as_str(), f.line))
            .collect::<Vec<_>>(),
        [
            ("workaround_comment", Some(6)),
            ("workaround_comment", Some(7))
        ]
    );
}

#[test]
fn staged_content_and_unchanged_fence_context() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    fs::write(tmp.0.join("doc.md"), "```text\nold\n```\n").unwrap();
    tmp.git(&["add", "."]);
    tmp.git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-qm",
        "base",
    ]);
    fs::write(
        tmp.0.join("doc.md"),
        format!("```text\n{0}code{0}\n```\n`{0}inline{0}`\n", "*".repeat(2)),
    )
    .unwrap();
    tmp.git(&["add", "."]);
    fs::write(
        tmp.0.join("doc.md"),
        format!("{0}prose{0}\n", "*".repeat(2)),
    )
    .unwrap();
    fs::write(tmp.0.join("extra.md"), "plain").unwrap();
    let cfg = StaticAuditConfig::default();
    let staged = DiffOptions {
        cached: true,
        ..Default::default()
    };
    let cached = || evaluate_static_audit(&tmp.0, &staged, &cfg).unwrap();
    assert!(cached().findings.is_empty());
    tmp.git(&["add", "extra.md"]);
    let cached = cached();
    assert_eq!(cached.findings.len(), 1);
    assert_eq!(cached.findings[0].path, "extra.md");
    assert_eq!(cached.findings[0].rule, "new_md");
    let result = evaluate_static_audit(&tmp.0, &Default::default(), &cfg).unwrap();
    assert_eq!(result.findings.len(), 2);
    assert_eq!(result.findings[0].path, "doc.md");
    assert_eq!(result.findings[0].rule, "forbidden_style");
    assert_eq!(result.findings[0].line, Some(1));
    assert_eq!(result.findings[1].rule, "new_md");
}

#[test]
fn diverged_branches_only_report_findings_since_the_merge_base() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q", "-b", "main"]);
    tmp.git(&["config", "user.name", "Test"]);
    tmp.git(&["config", "user.email", "test@example.invalid"]);
    fs::write(tmp.0.join("existing.md"), "shared\n").unwrap();
    tmp.git(&["add", "existing.md"]);
    tmp.git(&["commit", "-qm", "shared base"]);
    tmp.git(&["branch", "feature"]);
    tmp.git(&["rm", "existing.md"]);
    tmp.git(&["commit", "-qm", "remove document on main"]);
    tmp.git(&["checkout", "-q", "feature"]);
    fs::write(tmp.0.join("clean.txt"), "clean\n").unwrap();
    tmp.git(&["add", "clean.txt"]);
    tmp.git(&["commit", "-qm", "clean change"]);
    fs::write(tmp.0.join("feature.md"), "new\n").unwrap();
    tmp.git(&["add", "feature.md"]);
    tmp.git(&["commit", "-qm", "add feature document"]);

    let audit = |base: &str| {
        evaluate_static_audit(
            &tmp.0,
            &DiffOptions {
                base_ref: Some(base.into()),
                cached: false,
            },
            &Default::default(),
        )
        .unwrap()
        .findings
    };
    for base in ["main", "main...HEAD", "main...", "...main"] {
        let findings = audit(base);
        assert_eq!(findings.len(), 1, "{base}: {findings:?}");
        assert_eq!(findings[0].rule, "new_md");
        assert_eq!(findings[0].path, "feature.md");
    }
    let tree_findings = audit("main^{tree}");
    assert_eq!(tree_findings.len(), 2);
    assert!(tree_findings.iter().any(|f| f.path == "existing.md"));
    assert!(audit("...").is_empty());
}

#[test]
fn missing_base_refs_return_an_error() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    tmp.git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "--allow-empty",
        "-qm",
        "initial",
    ]);
    for base in ["missing", "missing...HEAD", "HEAD...missing"] {
        let error = diff_base(&tmp.0, Some(base)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{base}");
    }
}

#[test]
fn skip_reasons_cover_large_binary_deleted_and_unreadable_entries() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    fs::write(tmp.0.join(".gitattributes"), "opaque.bin -diff\n").unwrap();
    fs::write(tmp.0.join("deleted.txt"), "bye\n").unwrap();
    fs::write(tmp.0.join("opaque.bin"), "before\n").unwrap();
    fs::write(tmp.0.join("normal.rs"), "fn a() {}\n").unwrap();
    tmp.git(&["add", "."]);
    tmp.git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-qm",
        "base",
    ]);
    fs::remove_file(tmp.0.join("deleted.txt")).unwrap();
    fs::write(tmp.0.join("opaque.bin"), "after\n").unwrap();
    fs::write(tmp.0.join("normal.rs"), "fn a() {}\nfn b() {}\n").unwrap();
    fs::write(tmp.0.join("huge.dat"), vec![b'x'; FILE_LIMIT as usize + 1]).unwrap();
    fs::write(tmp.0.join("nul.bin"), b"abc\0def").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("missing-target", tmp.0.join("untracked-link")).unwrap();

    let result = evaluate_static_audit(&tmp.0, &Default::default(), &Default::default()).unwrap();
    assert!(!result.passed);
    assert!(result.findings.is_empty());
    assert_eq!(result.scanned_files, 2);
    assert!(!result.coverage_complete);
    assert!(result.skipped_files.contains(&SkippedFile {
        path: "opaque.bin".into(),
        reason: SkipReason::Binary
    }));
    assert!(result.skipped_files.contains(&SkippedFile {
        path: "nul.bin".into(),
        reason: SkipReason::Binary
    }));
    assert!(result.skipped_files.contains(&SkippedFile {
        path: "huge.dat".into(),
        reason: SkipReason::TooLarge
    }));
    assert_eq!(result.skip_reasons.get(&SkipReason::Binary), Some(&2));
    assert_eq!(result.skip_reasons.get(&SkipReason::TooLarge), Some(&1));
    #[cfg(unix)]
    {
        assert!(result.skipped_files.contains(&SkippedFile {
            path: "untracked-link".into(),
            reason: SkipReason::Unreadable,
        }));
        assert_eq!(result.skip_reasons.get(&SkipReason::Unreadable), Some(&1));
    }
    assert!(!result.skipped_files.iter().any(|f| f.path == "deleted.txt"));
}
