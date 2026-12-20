use crate::{
    config::ChainHomeConfig,
    static_audit::{audit_changes, changes, AuditResult, DiffOptions},
};
use regex::RegexBuilder;
use serde::Serialize;
use std::{io, path::Path};

#[derive(Debug, Serialize)]
pub struct AutoMergeResult {
    pub eligible: bool,
    pub files: usize,
    pub lines: usize,
    pub reasons: Vec<String>,
    pub audit: AuditResult,
}

fn verification_template(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    let Some(file) = normalized.strip_prefix("docs/verification/") else {
        return false;
    };
    match file.split_once('/') {
        Some(("specs", name)) => {
            !name.contains('/') && (name.ends_with(".tla") || name.ends_with(".cfg"))
        }
        Some(("statecharts", name)) => !name.contains('/') && name.ends_with(".md"),
        Some(_) => false,
        None => matches!(
            file,
            "README.md"
                | "feature-map.md"
                | "feature-map.template.md"
                | "rust-kani-contracts.template.md"
                | "verify-cli.contract.md"
                | "lint-boundary.md"
                | "lint-boundary.checklist.md"
        ),
    }
}

pub fn evaluate_automerge(
    dir: &Path,
    options: &DiffOptions,
    config: &ChainHomeConfig,
) -> io::Result<AutoMergeResult> {
    let changes = changes(dir, options)?;
    let audit = audit_changes(&changes, &config.static_audit)?;
    let rules = &config.automerge;
    let files = changes
        .iter()
        .map(|c| &c.path)
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    let lines: usize = changes.iter().map(|c| c.added.len() + c.removed).sum();
    let mut reasons = vec![];
    if !audit.passed {
        reasons.push("static audit failed".into());
    }
    if files > rules.max_files {
        reasons.push(format!("{files} files exceed limit {}", rules.max_files));
    }
    if lines > rules.max_lines {
        reasons.push(format!("{lines} lines exceed limit {}", rules.max_lines));
    }
    if changes
        .iter()
        .filter(|c| c.new_file && verification_template(&c.path))
        .count()
        >= 4
    {
        reasons.push("verification bootstrap requires manual review".into());
    }
    let paths: Vec<_> = rules
        .high_risk_paths
        .iter()
        .chain(&rules.extra_high_risk_paths)
        .filter(|p| !p.is_empty())
        .map(|p| p.to_lowercase())
        .collect();
    let symbols = rules
        .high_risk_symbols
        .iter()
        .chain(&rules.extra_high_risk_symbols)
        .map(|s| {
            RegexBuilder::new(s)
                .case_insensitive(true)
                .build()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
        })
        .collect::<io::Result<Vec<_>>>()?;
    for change in &changes {
        if !change.scan {
            reasons.push(format!(
                "unscanned file (binary or exceeds size limit): {}",
                change.path
            ));
        }
        for path in [Some(&change.path), change.old_path.as_ref()]
            .into_iter()
            .flatten()
        {
            let lower = path.replace('\\', "/").to_lowercase();
            if paths.iter().any(|p| lower.contains(p)) {
                reasons.push(format!("high-risk path: {path}"));
            }
        }
        for n in &change.added {
            if change
                .content
                .get(n - 1)
                .is_some_and(|line| symbols.iter().any(|re| re.is_match(line)))
            {
                reasons.push(format!("high-risk symbol: {}:{n}", change.path));
            }
        }
    }
    Ok(AutoMergeResult {
        eligible: crate::contracts::automerge_eligible(
            files,
            lines,
            rules.max_files,
            rules.max_lines,
            audit.passed,
            !reasons.is_empty(),
        ),
        files,
        lines,
        reasons,
        audit,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use std::fs;

    #[test]
    fn verification_map_is_eligible_until_a_guard_marker_is_added() {
        let tmp = TempDir::new();
        tmp.git(&["init", "-q"]);
        fs::create_dir_all(tmp.0.join("docs/verification")).unwrap();
        fs::write(tmp.0.join("docs/verification/feature-map.md"), "Map\n").unwrap();
        let report =
            || evaluate_automerge(&tmp.0, &Default::default(), &Default::default()).unwrap();
        assert!(report().eligible);
        fs::write(tmp.0.join(".chain-home"), "").unwrap();
        let flagged = report();
        assert!(!flagged.eligible);
        assert_eq!(flagged.reasons, ["high-risk path: .chain-home"]);
    }

    #[test]
    fn includes_additions_deletions_untracked_and_exact_limits() {
        let tmp = TempDir::new();
        tmp.git(&["init", "-q"]);
        fs::write(tmp.0.join("code"), "before\n").unwrap();
        tmp.git(&["add", "code"]);
        tmp.git(&[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "base",
        ]);
        fs::write(tmp.0.join("code"), "after\n").unwrap();
        fs::write(tmp.0.join("new"), "one\ntwo").unwrap();
        let mut cfg = ChainHomeConfig::default();
        cfg.automerge.max_files = 2;
        cfg.automerge.max_lines = 4;
        let inspect =
            |cfg: &ChainHomeConfig| evaluate_automerge(&tmp.0, &Default::default(), cfg).unwrap();
        let report = inspect(&cfg);
        assert_eq!((report.files, report.lines, report.eligible), (2, 4, true));
        cfg.automerge.max_files -= 1;
        cfg.automerge.max_lines -= 1;
        assert_eq!(inspect(&cfg).reasons.len(), 2);
        cfg.automerge.extra_high_risk_paths.push("new".into());
        cfg.automerge.extra_high_risk_symbols.push("^after$".into());
        assert_eq!(inspect(&cfg).reasons.len(), 4);
    }

    #[test]
    fn binary_paths_still_contribute_to_file_limits_and_risk() {
        let tmp = TempDir::new();
        tmp.git(&["init", "-q"]);
        fs::write(tmp.0.join("credential.bin"), b"data\0binary").unwrap();
        let report =
            evaluate_automerge(&tmp.0, &DiffOptions::default(), &ChainHomeConfig::default())
                .unwrap();
        assert_eq!((report.files, report.lines), (1, 0));
        assert!(report.audit.passed);
        assert!(!report.eligible);
        assert_eq!(
            report.reasons,
            [
                "unscanned file (binary or exceeds size limit): credential.bin",
                "high-risk path: credential.bin",
            ]
        );
    }

    #[test]
    fn verification_files_include_tlc_configs_and_rust_contracts() {
        assert!(verification_template(
            "docs/verification/specs/ModelBug.cfg"
        ));
        assert!(verification_template(
            "docs/verification/rust-kani-contracts.template.md"
        ));
        assert!(!verification_template(
            "docs/verification/specs/other/nested.cfg"
        ));
    }

    #[test]
    fn verification_bootstrap_counts_only_new_template_files() {
        let tmp = TempDir::new();
        tmp.git(&["init", "-q"]);
        let dir = tmp.0.join("docs/verification");
        fs::create_dir_all(dir.join("specs")).unwrap();
        fs::create_dir_all(dir.join("statecharts")).unwrap();
        fs::write(dir.join("README.md"), "initial").unwrap();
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
        fs::write(dir.join("README.md"), "updated").unwrap();
        let inspect =
            || evaluate_automerge(&tmp.0, &Default::default(), &Default::default()).unwrap();
        fs::write(dir.join("feature-map.md"), "map").unwrap();
        assert!(inspect().eligible);
        fs::write(dir.join("specs/flow.tla"), "spec").unwrap();
        fs::write(dir.join("statecharts/flow.md"), "chart").unwrap();
        assert!(inspect().eligible);
        fs::write(dir.join("lint-boundary.checklist.md"), "list").unwrap();
        let result = inspect();
        assert!(!result.eligible && result.audit.passed);
        assert_eq!(
            result.reasons,
            ["verification bootstrap requires manual review"]
        );
        for path in [
            "README.md",
            "feature-map.template.md",
            "verify-cli.contract.md",
            "lint-boundary.md",
        ] {
            assert!(verification_template(&format!("docs/verification/{path}")));
        }
        for path in ["other.md", "statecharts/other.tla", "specs/more/file.tla"] {
            assert!(!verification_template(&format!("docs/verification/{path}")));
        }
    }

    #[test]
    fn risk_and_static_audit_independently_prevent_merge() {
        let tmp = TempDir::new();
        tmp.git(&["init", "-q"]);
        fs::write(tmp.0.join("Payment.js"), "chargeCard()").unwrap();
        fs::write(tmp.0.join("notes.md"), "note").unwrap();
        let report = evaluate_automerge(&tmp.0, &Default::default(), &Default::default()).unwrap();
        assert!(!report.eligible && !report.audit.passed);
        assert_eq!(report.reasons.len(), 3);
    }
}
