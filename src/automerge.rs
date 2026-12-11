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
        eligible: reasons.is_empty(),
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
