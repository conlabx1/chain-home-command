use crate::{
    config::{AutoMergeConfig, ChainHomeConfig, ProtectedPathConfig},
    paths::{find_git_root, resolve_path},
    runner::is_protected_path,
    static_audit::{audit_changes, changes, AuditResult, Change, DiffOptions},
};
use regex::{Regex, RegexBuilder};
use serde::Serialize;
use std::{collections::BTreeSet, io, path::Path};

const SAFETY_NOTE_MANUAL_REVIEW: &str = "manual review required";
const SAFETY_NOTE_NO_TRIGGERS: &str = "no escalation triggers matched; not a safety proof";

#[derive(Debug, Serialize)]
pub struct AutoMergeResult {
    pub eligible: bool,
    pub escalated_to_manual_review: bool,
    pub files: usize,
    pub lines: usize,
    pub deleted_files: usize,
    pub deleted_lines: usize,
    pub safety_note: &'static str,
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

fn compile_high_risk_symbols(rules: &AutoMergeConfig) -> io::Result<Vec<Regex>> {
    rules
        .high_risk_symbols
        .iter()
        .chain(&rules.extra_high_risk_symbols)
        .map(|s| {
            RegexBuilder::new(s)
                .case_insensitive(true)
                .build()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
        })
        .collect()
}

fn push_risk_token(tokens: &mut Vec<String>, word: &str) {
    let word = word.to_lowercase();
    let stem = word.trim_end_matches(|c: char| c.is_ascii_digit());
    let stem = (stem.len() != word.len() && stem.chars().count() >= 2).then(|| stem.to_owned());
    tokens.push(word);
    tokens.extend(stem);
}

fn path_risk_tokens(path: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for part in path
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
    {
        let whole = part.to_lowercase();
        let mut start = 0;
        let mut chars = part.char_indices().peekable();
        let mut prev_upper = false;
        let mut prev_digit = false;
        let mut split_any = false;
        while let Some((i, c)) = chars.next() {
            let next_lower = chars.peek().is_some_and(|(_, next)| next.is_lowercase());
            if i > 0
                && ((c.is_uppercase() && (!prev_upper || next_lower))
                    || (prev_digit && c.is_alphabetic()))
            {
                if let Some(slice) = part.get(start..i) {
                    push_risk_token(&mut tokens, slice);
                }
                start = i;
                split_any = true;
            }
            prev_upper = c.is_uppercase();
            prev_digit = c.is_ascii_digit();
        }
        if let Some(slice) = part.get(start..) {
            push_risk_token(&mut tokens, slice);
        }
        if split_any && !tokens.contains(&whole) {
            tokens.push(whole);
        }
    }
    tokens
}

fn contains_path_segments(lower_path: &str, pattern: &str) -> bool {
    let segments: Vec<_> = lower_path.split('/').filter(|s| !s.is_empty()).collect();
    let required: Vec<_> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    !required.is_empty() && segments.windows(required.len()).any(|w| w == required)
}

fn contains_token_seq(tokens: &[String], required: &[String]) -> bool {
    !required.is_empty()
        && tokens
            .windows(required.len())
            .any(|w| w.iter().eq(required.iter()))
}

fn high_risk_path_matches(path: &str, pattern: &str) -> bool {
    let normalized = path.replace('\\', "/");
    let lower = normalized.to_lowercase();
    let pat = pattern.trim().replace('\\', "/").to_lowercase();
    if pat.is_empty() {
        return false;
    }
    if pat.contains('/') {
        let trimmed = pat.trim_start_matches('/');
        if trimmed.is_empty() {
            return false;
        }
        return contains_path_segments(&lower, trimmed);
    }
    let segments: Vec<_> = lower.split('/').filter(|s| !s.is_empty()).collect();
    if pat.starts_with('.') {
        let dot_prefix = format!("{pat}.");
        return segments
            .iter()
            .any(|seg| *seg == pat || seg.starts_with(&dot_prefix));
    }
    if pat.starts_with('-') {
        return segments.iter().any(|seg| {
            seg.match_indices(&pat).any(|(idx, _)| {
                seg.get(idx + pat.len()..)
                    .is_some_and(|after| after.chars().next().is_none_or(|c| !c.is_alphanumeric()))
            })
        });
    }
    let tokens = path_risk_tokens(&normalized);
    if pat.chars().any(|c| !c.is_alphanumeric()) {
        if segments.iter().any(|seg| *seg == pat) {
            return true;
        }
        let pat_tokens = path_risk_tokens(&pat);
        return contains_token_seq(&tokens, &pat_tokens);
    }
    let plural = format!("{pat}s");
    tokens.iter().any(|tok| *tok == pat || *tok == plural)
}

fn check_change_risks(
    changes: &[Change],
    resolved_dir: &Path,
    root: Option<&Path>,
    protected_paths: &[ProtectedPathConfig],
    risk_paths: &[String],
    symbols: &[Regex],
    reasons: &mut Vec<String>,
) {
    let base = root.unwrap_or(resolved_dir);
    for change in changes {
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
            let joined = base.join(path);
            let resolved = resolve_path(&joined.to_string_lossy(), None);
            if is_protected_path(&joined, resolved_dir, root, protected_paths)
                || is_protected_path(&resolved, resolved_dir, root, protected_paths)
            {
                reasons.push(format!("protected path: {path}"));
            }
            if risk_paths.iter().any(|p| high_risk_path_matches(path, p)) {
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
}

fn check_bug_fix_gate(
    base: &Path,
    options: &DiffOptions,
    config: &ChainHomeConfig,
    reasons: &mut Vec<String>,
) -> io::Result<()> {
    if !config.bug_fix_gate.enabled || !config.bug_fix_gate.block_automerge {
        return Ok(());
    }
    let Some(min_sev) = config.bug_fix_gate.fail_on.threshold() else {
        return Ok(());
    };
    let findings = crate::bug_check::hook::evaluate_filtered_diff(
        base,
        options.base_ref.as_deref(),
        options.cached,
        min_sev,
        &config.bug_fix_gate.exclude_rules,
    )?;
    if !findings.is_empty() {
        reasons.push(format!(
            "unresolved bug-check findings ({} {}+)",
            findings.len(),
            min_sev.as_str()
        ));
    }
    Ok(())
}

pub fn evaluate_automerge(
    dir: &Path,
    options: &DiffOptions,
    config: &ChainHomeConfig,
) -> io::Result<AutoMergeResult> {
    let resolved_dir = resolve_path(&dir.to_string_lossy(), None);
    let root = find_git_root(&resolved_dir);
    let mut base_block_reason: Option<String> = None;
    let effective_options = if !options.cached {
        if let Some(repo_root) = root.as_deref() {
            match crate::pipeline::resolve_effective_base(repo_root, options.base_ref.as_deref())? {
                crate::pipeline::EffectiveBase::Ref(base_ref) => DiffOptions {
                    base_ref: Some(base_ref),
                    cached: false,
                },
                crate::pipeline::EffectiveBase::WorktreeOnly => options.clone(),
                crate::pipeline::EffectiveBase::MissingBaseCleanTree => {
                    base_block_reason = Some(
                        "base_ref_required: clean working tree without --base cannot certify committed changes"
                            .into(),
                    );
                    options.clone()
                }
                crate::pipeline::EffectiveBase::BaseEqualsHead => {
                    base_block_reason = Some(
                        "base_ref_equals_head: --base resolves to HEAD and cannot certify committed changes"
                            .into(),
                    );
                    options.clone()
                }
            }
        } else {
            options.clone()
        }
    } else {
        options.clone()
    };
    let mut owned_cfg;
    let effective_config = if let (Some(repo_root), Some(_)) =
        (root.as_deref(), effective_options.base_ref.as_deref())
    {
        if !effective_options.cached {
            if let Some(base_toml) =
                crate::static_audit::repo_toml_at(repo_root, &effective_options)?
            {
                owned_cfg = config.clone();
                crate::config::merge_repo_toml(&mut owned_cfg, repo_root, &base_toml)?;
                &owned_cfg
            } else {
                config
            }
        } else {
            config
        }
    } else {
        config
    };
    let changes = changes(dir, &effective_options)?;
    let audit = audit_changes(&changes, &effective_config.static_audit)?;
    let rules = &effective_config.automerge;
    let files = changes
        .iter()
        .map(|c| &c.path)
        .collect::<BTreeSet<_>>()
        .len();
    let lines: usize = changes.iter().map(|c| c.added.len() + c.removed).sum();
    let deleted_files = changes.iter().filter(|c| c.deleted_file).count();
    let deleted_lines: usize = changes.iter().map(|c| c.removed).sum();
    let mut reasons = vec![];
    if let Some(reason) = base_block_reason {
        reasons.push(reason);
    }
    if !audit.passed {
        reasons.push("static audit failed".into());
    }
    if files > rules.max_files {
        reasons.push(format!("{files} files exceed limit {}", rules.max_files));
    }
    if lines > rules.max_lines {
        reasons.push(format!("{lines} lines exceed limit {}", rules.max_lines));
    }
    if effective_config.deletion_guard.enabled
        && (deleted_files > effective_config.deletion_guard.max_deleted_files
            || deleted_lines > effective_config.deletion_guard.max_deleted_lines)
    {
        reasons.push(format!(
            "mass deletion requires manual review ({deleted_files} deleted files, {deleted_lines} deleted lines)"
        ));
    }
    if changes
        .iter()
        .filter(|c| c.new_file && verification_template(&c.path))
        .count()
        >= 4
    {
        reasons.push("verification bootstrap requires manual review".into());
    }
    let risk_paths: Vec<_> = rules
        .high_risk_paths
        .iter()
        .chain(&rules.extra_high_risk_paths)
        .filter(|p| !p.is_empty())
        .map(|p| p.to_lowercase())
        .collect();
    let symbols = compile_high_risk_symbols(rules)?;
    check_change_risks(
        &changes,
        &resolved_dir,
        root.as_deref(),
        &effective_config.protected_paths,
        &risk_paths,
        &symbols,
        &mut reasons,
    );
    check_bug_fix_gate(
        root.as_deref().unwrap_or(&resolved_dir),
        &effective_options,
        effective_config,
        &mut reasons,
    )?;
    let eligible = crate::contracts::automerge_eligible(
        files,
        lines,
        rules.max_files,
        rules.max_lines,
        audit.passed,
        !reasons.is_empty(),
    );
    Ok(AutoMergeResult {
        eligible,
        escalated_to_manual_review: !eligible,
        files,
        lines,
        deleted_files,
        deleted_lines,
        safety_note: if eligible {
            SAFETY_NOTE_NO_TRIGGERS
        } else {
            SAFETY_NOTE_MANUAL_REVIEW
        },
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
        assert!(!report.audit.passed);
        assert!(!report.audit.coverage_complete);
        assert!(!report.eligible);
        assert_eq!(
            report.reasons,
            [
                "static audit failed",
                "unscanned file (binary or exceeds size limit): credential.bin",
                "high-risk path: credential.bin",
            ]
        );
    }

    #[test]
    fn clean_committed_tree_without_base_ref_fails_closed() {
        let tmp = TempDir::new();
        tmp.git(&["init", "-q"]);
        fs::create_dir_all(tmp.0.join("src")).unwrap();
        fs::write(tmp.0.join("src/login.rs"), "pub fn login() {}\n").unwrap();
        tmp.git(&["add", "-A"]);
        tmp.git(&[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "add login",
        ]);
        let report =
            evaluate_automerge(&tmp.0, &DiffOptions::default(), &ChainHomeConfig::default())
                .unwrap();
        assert!(!report.eligible);
        assert!(report
            .reasons
            .iter()
            .any(|r| r.starts_with("base_ref_required:")));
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
        assert!(report.escalated_to_manual_review);
        assert_eq!(report.safety_note, "manual review required");
        assert_eq!(report.reasons.len(), 3);
    }

    #[test]
    fn protected_paths_and_allow_exceptions_control_escalation() {
        let tmp = TempDir::new();
        tmp.git(&["init", "-q"]);
        fs::create_dir_all(tmp.0.join("vault/public")).unwrap();
        fs::write(tmp.0.join("vault/public/info.txt"), "allowed\n").unwrap();
        let mut cfg = ChainHomeConfig::default();
        cfg.protected_paths.push(ProtectedPathConfig {
            path: "vault".into(),
            allow_exceptions: vec!["public".into()],
        });
        let allowed = evaluate_automerge(&tmp.0, &Default::default(), &cfg).unwrap();
        assert!(allowed.eligible);
        assert!(!allowed.escalated_to_manual_review);
        assert_eq!(
            allowed.safety_note,
            "no escalation triggers matched; not a safety proof"
        );

        fs::write(tmp.0.join("vault/private.txt"), "restricted\n").unwrap();
        let blocked = evaluate_automerge(&tmp.0, &Default::default(), &cfg).unwrap();
        assert!(!blocked.eligible);
        assert!(blocked.escalated_to_manual_review);
        assert_eq!(blocked.safety_note, "manual review required");
        assert!(blocked
            .reasons
            .iter()
            .any(|r| r == "protected path: vault/private.txt"));
    }

    #[test]
    fn mass_deletion_escalates_on_file_and_line_thresholds_unless_disabled() {
        let tmp = TempDir::new();
        tmp.git(&["init", "-q"]);
        for name in ["a.txt", "b.txt", "c.txt"] {
            fs::write(tmp.0.join(name), "line\n").unwrap();
        }
        fs::write(tmp.0.join("big.txt"), "row\n".repeat(12)).unwrap();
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

        // File-count threshold breach (3 deleted files > max_deleted_files=2).
        for name in ["a.txt", "b.txt", "c.txt"] {
            fs::remove_file(tmp.0.join(name)).unwrap();
        }
        let mut cfg = ChainHomeConfig::default();
        cfg.automerge.max_files = 10;
        cfg.automerge.max_lines = 500;
        let by_files = evaluate_automerge(&tmp.0, &Default::default(), &cfg).unwrap();
        assert!(!by_files.eligible);
        assert!(by_files.escalated_to_manual_review);
        assert_eq!(by_files.deleted_files, 3);
        assert_eq!(by_files.deleted_lines, 3);
        assert_eq!(by_files.safety_note, "manual review required");
        assert_eq!(
            by_files.reasons,
            ["mass deletion requires manual review (3 deleted files, 3 deleted lines)"]
        );

        // Disabled deletion guard allows the same deletion within automerge limits.
        let mut disabled = cfg.clone();
        disabled.deletion_guard.enabled = false;
        let ok = evaluate_automerge(&tmp.0, &Default::default(), &disabled).unwrap();
        assert!(ok.eligible);
        assert!(!ok.escalated_to_manual_review);
        assert_eq!(ok.deleted_files, 3);
        assert_eq!(ok.deleted_lines, 3);
        assert_eq!(
            ok.safety_note,
            "no escalation triggers matched; not a safety proof"
        );

        // Line-count threshold breach without exceeding deleted-file limit.
        tmp.git(&["checkout", "--", "a.txt", "b.txt", "c.txt"]);
        fs::write(tmp.0.join("big.txt"), "row\n").unwrap();
        cfg.deletion_guard.max_deleted_lines = 10;
        let by_lines = evaluate_automerge(&tmp.0, &Default::default(), &cfg).unwrap();
        assert!(!by_lines.eligible);
        assert!(by_lines.escalated_to_manual_review);
        assert_eq!(by_lines.deleted_files, 0);
        assert_eq!(by_lines.deleted_lines, 11);
        assert_eq!(
            by_lines.reasons,
            ["mass deletion requires manual review (0 deleted files, 11 deleted lines)"]
        );
    }

    #[test]
    fn high_risk_path_matching_uses_identifier_boundaries_without_false_positives() {
        let tmp = TempDir::new();
        tmp.git(&["init", "-q"]);
        fs::create_dir_all(tmp.0.join("src/auth")).unwrap();
        fs::write(tmp.0.join("src/tokenizer.rs"), "pub fn lex() {}\n").unwrap();
        let clean = evaluate_automerge(&tmp.0, &Default::default(), &Default::default()).unwrap();
        assert!(
            clean.eligible,
            "src/tokenizer.rs should not be flagged as high-risk: {:?}",
            clean.reasons
        );

        fs::write(tmp.0.join("src/token.rs"), "pub fn issue() {}\n").unwrap();
        let token_file =
            evaluate_automerge(&tmp.0, &Default::default(), &Default::default()).unwrap();
        assert!(!token_file.eligible);
        assert!(token_file
            .reasons
            .iter()
            .any(|r| r == "high-risk path: src/token.rs"));

        fs::remove_file(tmp.0.join("src/token.rs")).unwrap();
        fs::write(tmp.0.join("src/auth/token.rs"), "pub fn verify() {}\n").unwrap();
        let auth_token =
            evaluate_automerge(&tmp.0, &Default::default(), &Default::default()).unwrap();
        assert!(!auth_token.eligible);
        assert!(auth_token
            .reasons
            .iter()
            .any(|r| r == "high-risk path: src/auth/token.rs"));

        assert!(high_risk_path_matches(
            ".github/workflows/ci.yml",
            ".github/"
        ));
        assert!(high_risk_path_matches(
            "pkg/.github/workflows/ci.yml",
            ".github/"
        ));
        assert!(high_risk_path_matches("src/auth", "src/auth"));
        assert!(high_risk_path_matches("src/auth/login.rs", "src/auth"));
        assert!(high_risk_path_matches("pkg/src/auth/login.rs", "src/auth"));
        assert!(!high_risk_path_matches("src/author.rs", "src/auth"));
        assert!(!high_risk_path_matches("src/author/bio.rs", "src/auth"));
        assert!(!high_risk_path_matches("pkg/src/author.rs", "src/auth"));
        assert!(!high_risk_path_matches("src/tokenizer.rs", "token"));
        assert!(high_risk_path_matches("src/token.rs", "token"));
        assert!(high_risk_path_matches("src/auth/token.rs", "token"));
    }

    #[test]
    fn explicit_base_head_and_descendant_fail_closed_in_automerge() {
        let tmp = TempDir::new();
        tmp.git(&["init", "-q"]);
        fs::create_dir_all(tmp.0.join("src")).unwrap();
        fs::write(tmp.0.join("src/a.rs"), "pub fn a() {}\n").unwrap();
        tmp.git(&["add", "-A"]);
        tmp.git(&[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "first",
        ]);
        tmp.git(&["branch", "base-branch"]);
        fs::write(tmp.0.join("src/b.rs"), "pub fn b() {}\n").unwrap();
        tmp.git(&["add", "-A"]);
        tmp.git(&[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "second",
        ]);
        tmp.git(&["branch", "descendant"]);

        let head_opts = DiffOptions {
            base_ref: Some("HEAD".into()),
            cached: false,
        };
        let head_report =
            evaluate_automerge(&tmp.0, &head_opts, &ChainHomeConfig::default()).unwrap();
        assert!(!head_report.eligible);
        assert!(head_report
            .reasons
            .iter()
            .any(|r| r.starts_with("base_ref_equals_head:")));

        // Checking out ancestor commit and passing a descendant branch as --base also fails closed.
        tmp.git(&["checkout", "-q", "base-branch"]);
        let desc_opts = DiffOptions {
            base_ref: Some("descendant".into()),
            cached: false,
        };
        let desc_report =
            evaluate_automerge(&tmp.0, &desc_opts, &ChainHomeConfig::default()).unwrap();
        assert!(!desc_report.eligible);
        assert!(desc_report
            .reasons
            .iter()
            .any(|r| r.starts_with("base_ref_equals_head:")));
    }
}
