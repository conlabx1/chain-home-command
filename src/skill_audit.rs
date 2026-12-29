use crate::{
    paths::resolve_path,
    receipt::read_regular_file_bounded,
    status::{print_json, write_stdout},
};
use clap::Args;
use regex::Regex;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs, io,
    path::{Path, PathBuf},
    sync::LazyLock,
};

const MAX_SKILL_BYTES: u64 = 512 * 1024;
const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules"];

#[derive(Args)]
pub struct SkillAuditArgs {
    #[arg(default_value = ".", help = "감사할 저장소 경로(리포트 전용)")]
    pub path: PathBuf,
    #[arg(long, default_value_t = 100, help = "최대 스캔 파일 수")]
    pub max_files: usize,
    #[arg(long, default_value_t = 120, help = "단일 파일 권장 최대 줄 수")]
    pub max_lines: usize,
    #[arg(
        long,
        default_value_t = 1500,
        help = "단일 파일 권장 최대 추정 토큰 수"
    )]
    pub max_tokens: usize,
    #[arg(long, help = "JSON으로 출력")]
    pub json: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillFileStat {
    pub path: String,
    pub lines: usize,
    pub est_tokens: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillAuditFinding {
    pub kind: String,
    pub path: String,
    pub line: usize,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillAuditReport {
    pub report_only: bool,
    pub files_scanned: usize,
    pub truncated: bool,
    pub total_lines: usize,
    pub total_est_tokens: usize,
    pub files: Vec<SkillFileStat>,
    pub findings: Vec<SkillAuditFinding>,
}

fn collect_md_dir(
    root: &Path,
    dir: &Path,
    max_files: usize,
    out: &mut Vec<PathBuf>,
    trunc: &mut bool,
) {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if !meta.file_type().is_dir() {
        return;
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        let mut children: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
        children.sort();
        for child in children {
            let Ok(ft) = fs::symlink_metadata(&child).map(|m| m.file_type()) else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                let skip = child
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| SKIP_DIRS.contains(&n));
                if !skip {
                    stack.push(child);
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let is_md = child
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("md"));
            if !is_md {
                continue;
            }
            if out.len() >= max_files {
                *trunc = true;
                return;
            }
            if child.strip_prefix(root).is_ok() {
                out.push(child);
            }
        }
    }
}

fn collect_skill_files(root: &Path, max_files: usize) -> (Vec<PathBuf>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    for rel_dir in ["skills", ".agents/skills", ".claude/skills", "rules"] {
        if truncated {
            break;
        }
        collect_md_dir(
            root,
            &root.join(rel_dir),
            max_files,
            &mut out,
            &mut truncated,
        );
    }
    for root_file in ["AGENTS.md", "CLAUDE.md"] {
        let candidate = root.join(root_file);
        if fs::symlink_metadata(&candidate).is_ok_and(|m| m.file_type().is_file()) {
            if out.len() >= max_files {
                truncated = true;
                break;
            }
            out.push(candidate);
        }
    }
    out.sort();
    out.dedup();
    (out, truncated)
}

fn mechanical_rule_match(line: &str) -> Option<&'static str> {
    static PATTERNS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
        [
            ("cargo fmt", r"(?i)\bcargo\s+fmt\b"),
            ("clippy", r"(?i)\bclippy\b"),
            ("unwrap", r"(?i)\.unwrap\s*\(\)|\bunwrap\s*\(\)"),
            (
                "1000-line limit",
                r"(?i)(?:\b1,?000\b\s*(?:줄|lines?)|(?:줄|lines?)\s*(?:<=|이하|limit|max|under)\s*1,?000\b)",
            ),
            ("pre-commit", r"(?i)\bpre-commit\b"),
            (".env", r#"(?i)(?:^|[\s`'"(])\.env(?:\b|[\s`'")])"#),
            ("static-audit", r"(?i)\bstatic[-_]audit\b"),
        ]
        .into_iter()
        .filter_map(|(label, pat)| Regex::new(pat).ok().map(|re| (label, re)))
        .collect()
    });
    for (label, re) in PATTERNS.iter() {
        if re.is_match(line) {
            return Some(label);
        }
    }
    None
}

fn normalize_directive(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with("---")
        || trimmed.starts_with("<!--")
        || trimmed.starts_with('|')
    {
        return None;
    }
    let without_bullet = trimmed
        .strip_prefix("- ")
        .or_else(|| trimmed.strip_prefix("* "))
        .unwrap_or_else(|| {
            let bytes = trimmed.as_bytes();
            let digits = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
            if digits > 0
                && bytes.get(digits) == Some(&b'.')
                && bytes.get(digits + 1) == Some(&b' ')
            {
                &trimmed[digits + 2..]
            } else {
                trimmed
            }
        });
    let collapsed: String = without_bullet
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    if collapsed.chars().count() < 20 {
        return None;
    }
    Some(collapsed)
}

fn scan_file_lines(
    rel: &str,
    content: &str,
    max_lines: usize,
    max_tokens: usize,
    findings: &mut Vec<SkillAuditFinding>,
    directives: &mut BTreeMap<String, Vec<(String, usize)>>,
) -> SkillFileStat {
    let lines = content.lines().count();
    let est_tokens = content.chars().count() / 4;
    if lines > max_lines || est_tokens > max_tokens {
        findings.push(SkillAuditFinding {
            kind: "skill_bloat".into(),
            path: rel.to_owned(),
            line: 1,
            detail: format!(
                "파일 비대화: {lines}줄(기준 {max_lines}) / 추정 {est_tokens}토큰(기준 {max_tokens})"
            ),
        });
    }
    let mut in_fence = false;
    let mut in_frontmatter = false;
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if line_no == 1 && trimmed == "---" {
            in_frontmatter = true;
            continue;
        }
        if in_frontmatter {
            if trimmed == "---" {
                in_frontmatter = false;
            }
            continue;
        }
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if let Some(mech) = mechanical_rule_match(line) {
            findings.push(SkillAuditFinding {
                kind: "mechanical_rule_in_prose".into(),
                path: rel.to_owned(),
                line: line_no,
                detail: format!("기계적 규칙({mech})이 산문 지침에 포함됨 (린트·훅으로 강제 권장)"),
            });
        }
        if let Some(norm) = normalize_directive(line) {
            directives
                .entry(norm)
                .or_default()
                .push((rel.to_owned(), line_no));
        }
    }
    SkillFileStat {
        path: rel.to_owned(),
        lines,
        est_tokens,
    }
}

pub fn scan_repo(
    root: &Path,
    max_files: usize,
    max_lines: usize,
    max_tokens: usize,
) -> SkillAuditReport {
    let cap = max_files.clamp(1, 500);
    let (paths, truncated) = collect_skill_files(root, cap);
    let mut files = Vec::new();
    let mut findings = Vec::new();
    let mut directives: BTreeMap<String, Vec<(String, usize)>> = BTreeMap::new();
    let mut total_lines = 0usize;
    let mut total_est_tokens = 0usize;

    for full in paths {
        let Ok(bytes) = read_regular_file_bounded(&full, MAX_SKILL_BYTES, false) else {
            continue;
        };
        let Ok(content) = String::from_utf8(bytes) else {
            continue;
        };
        let rel = full
            .strip_prefix(root)
            .unwrap_or(&full)
            .to_string_lossy()
            .replace('\\', "/");
        let stat = scan_file_lines(
            &rel,
            &content,
            max_lines,
            max_tokens,
            &mut findings,
            &mut directives,
        );
        total_lines = total_lines.saturating_add(stat.lines);
        total_est_tokens = total_est_tokens.saturating_add(stat.est_tokens);
        files.push(stat);
    }

    for (norm, locs) in directives {
        let distinct_files: BTreeSet<&str> = locs.iter().map(|(p, _)| p.as_str()).collect();
        if distinct_files.len() >= 2 {
            let preview: String = norm.chars().take(60).collect();
            let others: Vec<&str> = distinct_files.into_iter().collect();
            if let Some((first_path, first_line)) = locs.first() {
                findings.push(SkillAuditFinding {
                    kind: "duplicate_directive".into(),
                    path: first_path.clone(),
                    line: *first_line,
                    detail: format!(
                        "중복 지침({}개 파일: {}): \"{}\"",
                        others.len(),
                        others.join(", "),
                        preview
                    ),
                });
            }
        }
    }

    SkillAuditReport {
        report_only: true,
        files_scanned: files.len(),
        truncated,
        total_lines,
        total_est_tokens,
        files,
        findings,
    }
}

pub fn format_human_report(report: &SkillAuditReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "[SKILL-AUDIT] report_only=true files={} lines={} est_tokens={} findings={} truncated={}",
        report.files_scanned,
        report.total_lines,
        report.total_est_tokens,
        report.findings.len(),
        report.truncated
    );
    for f in &report.findings {
        let _ = writeln!(out, "  - [{}] {}:{} {}", f.kind, f.path, f.line, f.detail);
    }
    out
}

pub fn run(args: SkillAuditArgs) -> io::Result<()> {
    let root = resolve_path(&args.path.to_string_lossy(), None);
    let report = scan_repo(&root, args.max_files, args.max_lines, args.max_tokens);
    if args.json {
        print_json(&report)?;
    } else {
        write_stdout(&format_human_report(&report))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn detects_bloat_mechanical_rules_and_duplicate_directives() {
        let tmp = TempDir::new();
        fs::create_dir_all(tmp.0.join(".agents/skills/demo")).unwrap();
        fs::create_dir_all(tmp.0.join("rules")).unwrap();
        let bloated = (0..130)
            .map(|i| format!("- durable guideline line number {i} for architecture"))
            .collect::<Vec<_>>()
            .join("\n");
        let shared = "Always validate untrusted boundaries before persisting state.";
        fs::write(
            tmp.0.join(".agents/skills/demo/SKILL.md"),
            format!("{bloated}\n- {shared}\n- Run cargo fmt and clippy before pushing.\n"),
        )
        .unwrap();
        fs::write(
            tmp.0.join("rules/team.md"),
            format!("# Rules\n- {shared}\n- Keep files under 1,000 lines and avoid .unwrap().\n"),
        )
        .unwrap();

        let report = scan_repo(&tmp.0, 50, 120, 1500);
        assert!(report.report_only);
        assert_eq!(report.files_scanned, 2);
        assert!(report.findings.iter().any(|f| f.kind == "skill_bloat"));
        assert!(report
            .findings
            .iter()
            .any(|f| f.kind == "mechanical_rule_in_prose"));
        assert!(report
            .findings
            .iter()
            .any(|f| f.kind == "duplicate_directive"));
    }

    #[test]
    fn bundled_judgment_skills_pass_skill_audit_cleanly() {
        let tmp = TempDir::new();
        crate::init::scaffold_judgment_skills(&tmp.0, false, false).unwrap();
        let report = scan_repo(&tmp.0, 50, 120, 1500);
        assert_eq!(report.files_scanned, 3);
        assert!(
            report.findings.is_empty(),
            "unexpected findings: {:?}",
            report.findings
        );
    }
}
