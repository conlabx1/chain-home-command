use super::*;
use crate::{config::CustomAuditRule, test_support::TempDir};

#[test]
fn test_rules_recognize_multiple_languages_and_respect_toggles() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    let weak = include_str!("fixtures/weakening.txt");
    assert_eq!(weak.lines().count(), 13);
    fs::write(tmp.0.join("unit.spec.txt"), weak).unwrap();
    fs::write(
        tmp.0.join("timer.js"),
        ["setTimeout(", "  () => { work(); },", "  0", ")"].join("\n"),
    )
    .unwrap();
    let mut cfg = StaticAuditConfig::default();
    let changes = changes(&tmp.0, &DiffOptions::default()).unwrap();
    let result = audit_changes(&changes, &cfg).unwrap();
    assert_eq!(
        result
            .findings
            .iter()
            .filter(|f| f.rule == "test_weakening")
            .count(),
        weak.lines().count()
    );
    assert_eq!(
        result
            .findings
            .iter()
            .filter(|f| f.rule == "workaround_comment")
            .count(),
        1
    );
    cfg.test_weakening = false;
    cfg.workaround_comment = false;
    assert!(audit_changes(&changes, &cfg).unwrap().passed);
}

#[test]
fn all_rules_and_binary_size_limits_on_unborn_repository() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    fs::write(
        tmp.0.join("logic.spec.js"),
        ["it.", "skip('case')\n// quick", " fix\n"].concat(),
    )
    .unwrap();
    fs::write(
        tmp.0.join("main.js"),
        [
            "setTimeout(task, ",
            "0)\n",
            "generated with ",
            "claude\n",
            "unique_marker",
        ]
        .concat(),
    )
    .unwrap();
    fs::write(tmp.0.join("large.md"), vec![b'a'; FILE_LIMIT as usize + 1]).unwrap();
    fs::write(tmp.0.join("binary.md"), b"a\0b").unwrap();
    let mut cfg = StaticAuditConfig::default();
    cfg.custom_rules.push(CustomAuditRule {
        id: "custom".into(),
        pattern: "unique_marker".into(),
        message: "marker".into(),
        path_pattern: Some(r"\.js$".into()),
    });
    let result = evaluate_static_audit(&tmp.0, &Default::default(), &cfg).unwrap();
    assert_eq!(
        result
            .findings
            .iter()
            .map(|f| f.rule.as_str())
            .collect::<Vec<_>>(),
        [
            "test_weakening",
            "workaround_comment",
            "workaround_comment",
            "branding_injection",
            "custom"
        ]
    );
    assert!(!result.passed);
    assert_eq!(result.scanned_files, 2);
    assert!(!result.coverage_complete);
    assert_eq!(
        result.skip_reasons,
        BTreeMap::from([(SkipReason::TooLarge, 1), (SkipReason::Binary, 1)])
    );
    assert!(evaluate_static_audit(
        &tmp.0,
        &DiffOptions {
            base_ref: Some("missing".into()),
            cached: false
        },
        &cfg
    )
    .is_err());
}

#[test]
fn incomplete_coverage_fails_closed_even_when_findings_are_empty() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    fs::write(tmp.0.join("clean.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(tmp.0.join("payload.bin"), b"abc\0def").unwrap();
    let result = evaluate_static_audit(&tmp.0, &Default::default(), &Default::default()).unwrap();
    assert!(result.findings.is_empty());
    assert!(!result.coverage_complete);
    assert!(!result.passed);
}
