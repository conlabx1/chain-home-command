use crate::{paths::resolve_path, status::print_json};
use clap::Args;
use regex::Regex;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs, io,
    path::{Component, Path, PathBuf},
    process::Command,
    sync::LazyLock,
};

const MAX_SCAN_FILE_BYTES: u64 = 256 * 1024;
const MAX_DEFENDER_FILES: usize = 2_000;
const MAX_DUPLICATE_WINDOWS: usize = 25_000;
const SOURCE_EXTS: &[&str] = &["rs", "ts", "tsx", "js", "jsx", "py", "swift", "go", "sh"];
const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", "dist", "build", "vendor"];

#[derive(Args)]
pub struct SlopAuditArgs {
    #[arg(default_value = ".", help = "검사할 저장소 또는 디렉터리(읽기 전용)")]
    pub path: PathBuf,
    #[arg(long, default_value_t = 500, help = "최대 스캔 파일 수")]
    pub max_files: usize,
    #[arg(long, default_value_t = 8, help = "중복 블록 판정 최소 연속 줄 수")]
    pub min_dup_lines: usize,
    #[arg(long, help = "JSON으로 출력")]
    pub json: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DefenderVerdict {
    SafeToReview,
    ProtectedByReference,
    NeedsManualProof,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SlopFinding {
    pub kind: String,
    pub path: String,
    pub line: usize,
    pub symbol: Option<String>,
    pub detail: String,
    pub win_size: &'static str,
    pub risk: &'static str,
    pub defender_verdict: DefenderVerdict,
    pub defender_refs: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SlopAuditReport {
    pub report_only: bool,
    pub scanned_files: usize,
    pub truncated: bool,
    pub findings: Vec<SlopFinding>,
}

fn split_top_level_args(inner: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in inner.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(inner[start..idx].trim());
                start = idx + 1;
            }
            _ => (),
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn is_self_equal_assert_eq(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix("assert_eq!") else {
        return false;
    };
    let Some(open_rest) = rest.trim_start().strip_prefix('(') else {
        return false;
    };
    let mut depth = 1usize;
    let mut end = None;
    for (idx, ch) in open_rest.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(idx);
                    break;
                }
            }
            _ => (),
        }
    }
    let Some(close_idx) = end else {
        return false;
    };
    let args = split_top_level_args(&open_rest[..close_idx]);
    args.len() >= 2 && !args[0].is_empty() && args[0] == args[1]
}

pub(crate) fn count_tautological_assertions(content: &str) -> usize {
    static RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(r"assert!\s*\(\s*true\s*\)|expect\s*\(\s*true\s*\)\s*\.toBe\s*\(\s*true\s*\)|\bassert\s+True\b").ok()
    });
    let mut count = 0usize;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }
        let matched = RE.as_ref().is_some_and(|re| re.is_match(trimmed));
        if matched || is_self_equal_assert_eq(trimmed) {
            count += 1;
        }
    }
    count
}

fn is_safe_rel_path(rel: &str) -> bool {
    let p = Path::new(rel);
    !rel.is_empty()
        && !rel.contains('\0')
        && !p.is_absolute()
        && p.components().all(|c| matches!(c, Component::Normal(_)))
}

fn is_source_file(rel: &str) -> bool {
    Path::new(rel)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| SOURCE_EXTS.contains(&ext.to_ascii_lowercase().as_str()))
}

fn is_entry_or_config(rel: &str) -> bool {
    let norm = rel.replace('\\', "/");
    let file = Path::new(&norm)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    matches!(
        file,
        "Cargo.toml"
            | "package.json"
            | "Makefile"
            | "plugin.json"
            | "hooks.json"
            | "main.rs"
            | "lib.rs"
            | "index.ts"
            | "index.js"
    ) || norm.starts_with(".github/workflows/")
}

fn collect_repo_files(root: &Path) -> Vec<String> {
    if let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "ls-files",
            "-z",
        ])
        .output()
    {
        if out.status.success() {
            return out
                .stdout
                .split(|&b| b == 0)
                .filter(|b| !b.is_empty())
                .filter_map(|b| std::str::from_utf8(b).ok())
                .filter(|s| is_safe_rel_path(s))
                .map(str::to_owned)
                .take(MAX_DEFENDER_FILES)
                .collect();
        }
    }
    let mut out = Vec::new();
    let mut queue = VecDeque::from([(root.to_owned(), String::new())]);
    while let Some((dir, prefix)) = queue.pop_front() {
        if out.len() >= MAX_DEFENDER_FILES {
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            let rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            if ft.is_dir() {
                queue.push_back((entry.path(), rel));
            } else if ft.is_file() && is_safe_rel_path(&rel) {
                out.push(rel);
            }
        }
    }
    out
}

fn read_bounded_text(root: &Path, rel: &str) -> Option<String> {
    if !is_safe_rel_path(rel) {
        return None;
    }
    let mut cur = root.to_owned();
    for comp in Path::new(rel).components() {
        cur.push(comp);
        let meta = fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
    }
    let bytes = crate::receipt::read_regular_file_bounded(&cur, MAX_SCAN_FILE_BYTES, false).ok()?;
    String::from_utf8(bytes).ok()
}

fn detect_noop_wrappers(rel: &str, lines: &[&str], out: &mut Vec<SlopFinding>) {
    static RUST_WRAP: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(r"^\s*(?:pub(?:\([^)]+\))?\s+)?fn\s+([a-zA-Z_]\w*)\s*\(([^)]*)\)[^{]*\{\s*([a-zA-Z_]\w*)\s*\(([^)]*)\)\s*\}\s*$").ok()
    });
    static PY_WRAP: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(r"^\s*def\s+([a-zA-Z_]\w*)\s*\(([^)]*)\)\s*:\s*return\s+([a-zA-Z_]\w*)\s*\(([^)]*)\)\s*$").ok()
    });
    for (idx, line) in lines.iter().enumerate() {
        let matched = RUST_WRAP
            .as_ref()
            .and_then(|re| re.captures(line))
            .or_else(|| PY_WRAP.as_ref().and_then(|re| re.captures(line)));
        if let Some(cap) = matched {
            let name = cap[1].to_owned();
            let target = cap[3].to_owned();
            if name != target {
                out.push(SlopFinding {
                    kind: "noop_wrapper".into(),
                    path: rel.into(),
                    line: idx + 1,
                    symbol: Some(name.clone()),
                    detail: format!("trivial wrapper {name} delegates directly to {target}"),
                    win_size: "low",
                    risk: "low",
                    defender_verdict: DefenderVerdict::NeedsManualProof,
                    defender_refs: Vec::new(),
                });
            }
        }
    }
}

fn detect_comment_and_markers(rel: &str, lines: &[&str], out: &mut Vec<SlopFinding>) {
    let suppress_rs = concat!("#[", "allow(");
    let expect_rs = concat!("#[", "expect(");
    let marker_a = concat!("TO", "DO");
    let marker_b = concat!("FIX", "ME");
    let marker_c = concat!("HA", "CK");
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.contains(suppress_rs)
            || trimmed.contains(expect_rs)
            || trimmed.contains(marker_a)
            || trimmed.contains(marker_b)
            || trimmed.contains(marker_c)
        {
            out.push(SlopFinding {
                kind: "suppression_or_marker".into(),
                path: rel.into(),
                line: idx + 1,
                symbol: None,
                detail: "warning suppression or unresolved work marker".into(),
                win_size: "low",
                risk: "low",
                defender_verdict: DefenderVerdict::SafeToReview,
                defender_refs: Vec::new(),
            });
        }
        if let Some(comment) = trimmed
            .strip_prefix("// ")
            .or_else(|| trimmed.strip_prefix("# "))
        {
            let lower_c = comment.trim().to_ascii_lowercase();
            let next = lines
                .get(idx + 1)
                .map(|l| l.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let restates = (lower_c.starts_with("return ") && next.starts_with("return "))
                || (lower_c.starts_with("increment ") && next.contains("+= 1"));
            if restates {
                out.push(SlopFinding {
                    kind: "comment_restates_code".into(),
                    path: rel.into(),
                    line: idx + 1,
                    symbol: None,
                    detail: "comment restates the immediately following statement".into(),
                    win_size: "low",
                    risk: "low",
                    defender_verdict: DefenderVerdict::SafeToReview,
                    defender_refs: Vec::new(),
                });
            }
        }
    }
}

fn detect_tautological_lines(rel: &str, content: &str, out: &mut Vec<SlopFinding>) {
    for (idx, line) in content.lines().enumerate() {
        if count_tautological_assertions(line) > 0 {
            out.push(SlopFinding {
                kind: "tautological_test".into(),
                path: rel.into(),
                line: idx + 1,
                symbol: None,
                detail: "always-true assertion does not verify behavior".into(),
                win_size: "medium",
                risk: "low",
                defender_verdict: DefenderVerdict::SafeToReview,
                defender_refs: Vec::new(),
            });
        }
    }
}

fn detect_duplicates(
    file_texts: &[(String, String)],
    min_dup_lines: usize,
    out: &mut Vec<SlopFinding>,
) -> bool {
    let window = min_dup_lines.clamp(4, 40);
    let mut truncated = false;
    let mut index: BTreeMap<String, Vec<(String, usize, usize)>> = BTreeMap::new();
    for (rel, text) in file_texts {
        let meaningful: Vec<(usize, String)> = text
            .lines()
            .enumerate()
            .filter_map(|(i, line)| {
                let t = line.trim();
                if t.len() >= 3 && !t.starts_with("//") && !t.starts_with('#') {
                    Some((i + 1, t.to_owned()))
                } else {
                    None
                }
            })
            .collect();
        if meaningful.len() < window {
            continue;
        }
        for (pos, chunk) in meaningful.windows(window).enumerate() {
            if index.len() >= MAX_DUPLICATE_WINDOWS {
                truncated = true;
                break;
            }
            let key = chunk
                .iter()
                .map(|(_, s)| s.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            let entry = index.entry(key).or_default();
            // Require non-overlapping windows within the same file.
            let overlaps = entry
                .iter()
                .any(|(p, prev_pos, _)| p == rel && pos.abs_diff(*prev_pos) < window);
            if !overlaps && entry.len() < 5 {
                entry.push((rel.clone(), pos, chunk[0].0));
            }
        }
    }
    let mut reported = BTreeSet::new();
    for locs in index.into_values() {
        let distinct: BTreeSet<&String> = locs.iter().map(|(p, _, _)| p).collect();
        if locs.len() >= 3 && distinct.len() >= 2 {
            let (first_path, _, first_line) = &locs[0];
            if reported.insert((first_path.clone(), *first_line)) {
                let refs: Vec<String> = locs
                    .iter()
                    .map(|(p, _, line)| format!("{p}:{line}"))
                    .collect();
                out.push(SlopFinding {
                    kind: "duplicated_block".into(),
                    path: first_path.clone(),
                    line: *first_line,
                    symbol: None,
                    detail: format!("{window}-line block repeated at {} locations", locs.len()),
                    win_size: "high",
                    risk: "medium",
                    defender_verdict: DefenderVerdict::NeedsManualProof,
                    defender_refs: refs,
                });
            }
        }
    }
    truncated
}

fn contains_identifier(haystack: &str, ident: &str) -> bool {
    let bytes = haystack.as_bytes();
    let needle = ident.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut start = 0usize;
    while let Some(pos) = haystack[start..].find(ident) {
        let abs = start + pos;
        let end = abs + needle.len();
        let left_ok = abs == 0 || !is_word(bytes[abs - 1]);
        let right_ok = end == bytes.len() || !is_word(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn defender_verify(
    findings: &mut [SlopFinding],
    all_texts: &[(String, String)],
    entry_texts: &[(String, String)],
) {
    for finding in findings {
        let Some(sym) = finding.symbol.as_deref() else {
            continue;
        };
        let mut refs = Vec::new();
        for (rel, text) in entry_texts {
            if rel != &finding.path && contains_identifier(text, sym) {
                refs.push(format!("entry:{rel}"));
            }
        }
        for (rel, text) in all_texts {
            if rel != &finding.path && contains_identifier(text, sym) {
                refs.push(rel.clone());
                if refs.len() >= 8 {
                    break;
                }
            }
        }
        if !refs.is_empty() {
            finding.defender_verdict = DefenderVerdict::ProtectedByReference;
            finding.defender_refs = refs;
            finding.risk = "high";
        } else {
            finding.defender_verdict = DefenderVerdict::SafeToReview;
        }
    }
}

pub fn scan_repo(root: &Path, max_files: usize, min_dup_lines: usize) -> SlopAuditReport {
    let candidates = collect_repo_files(root);
    let mut truncated = candidates.len() >= MAX_DEFENDER_FILES;
    let mut source_texts = Vec::new();
    let mut all_ref_texts = Vec::new();
    let mut entry_texts = Vec::new();
    let mut findings = Vec::new();
    let cap = max_files.max(1);
    for rel in candidates {
        let Some(text) = read_bounded_text(root, &rel) else {
            continue;
        };
        if is_entry_or_config(&rel) {
            entry_texts.push((rel.clone(), text.clone()));
        }
        if is_source_file(&rel) {
            if source_texts.len() < cap {
                let lines: Vec<&str> = text.lines().collect();
                detect_tautological_lines(&rel, &text, &mut findings);
                detect_noop_wrappers(&rel, &lines, &mut findings);
                detect_comment_and_markers(&rel, &lines, &mut findings);
                source_texts.push((rel.clone(), text.clone()));
            } else {
                truncated = true;
            }
        }
        all_ref_texts.push((rel, text));
    }
    truncated |= detect_duplicates(&source_texts, min_dup_lines, &mut findings);
    defender_verify(&mut findings, &all_ref_texts, &entry_texts);
    SlopAuditReport {
        report_only: true,
        scanned_files: source_texts.len(),
        truncated,
        findings,
    }
}

pub fn run(args: SlopAuditArgs) -> io::Result<()> {
    let root = resolve_path(&args.path.to_string_lossy(), None);
    let report = scan_repo(&root, args.max_files, args.min_dup_lines);
    if args.json {
        print_json(&report)?;
    } else {
        println!(
            "[SLOP-AUDIT] report_only=true scanned_files={} truncated={} findings={}",
            report.scanned_files,
            report.truncated,
            report.findings.len()
        );
        for f in &report.findings {
            let refs = if f.defender_refs.is_empty() {
                String::new()
            } else {
                format!(" refs={}", f.defender_refs.join(","))
            };
            println!(
                "- {}:{} [{}] ({:?}, win={}) {}{refs}",
                f.path, f.line, f.kind, f.defender_verdict, f.win_size, f.detail
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn detects_slop_and_defender_uses_word_boundaries() {
        let temp = TempDir::new();
        let bad_assert = concat!("assert", "!(true);");
        let bad_eq = concat!("assert_eq!", "(foo(1, 2), foo(1, 2), \"msg\");");
        let bad_marker = concat!("// ", "TO", "DO: later");
        let src_a = format!(
            "pub fn wrap_used(x: u8) -> u8 {{ inner(x) }}\n\
             pub fn wrap(x: u8) -> u8 {{ inner(x) }}\n\
             {bad_marker}\n\
             // return x\n\
             return x;\n\
             fn inner(x: u8) -> u8 {{ x }}\n\
             fn t() {{ {bad_assert} {bad_eq} }}\n"
        );
        fs::write(temp.0.join("a.rs"), src_a).unwrap();
        fs::write(
            temp.0.join("main.rs"),
            "fn main() { let _ = wrap_used(1); }\n",
        )
        .unwrap();

        let report = scan_repo(&temp.0, 50, 8);
        assert!(report.report_only);
        assert_eq!(
            report
                .findings
                .iter()
                .filter(|f| f.kind == "tautological_test")
                .count(),
            1
        );
        assert!(count_tautological_assertions(bad_eq) == 1);
        let used = report
            .findings
            .iter()
            .find(|f| f.symbol.as_deref() == Some("wrap_used"))
            .unwrap();
        assert_eq!(used.defender_verdict, DefenderVerdict::ProtectedByReference);
        // "wrap" must NOT match substring inside "wrap_used".
        let unused = report
            .findings
            .iter()
            .find(|f| f.symbol.as_deref() == Some("wrap"))
            .unwrap();
        assert_eq!(unused.defender_verdict, DefenderVerdict::SafeToReview);
    }

    #[test]
    fn detects_three_way_duplicated_blocks() {
        let temp = TempDir::new();
        let block = (0..8)
            .map(|i| format!("let v{i} = compute_step_{i}(input);"))
            .collect::<Vec<_>>()
            .join("\n");
        let prefix = "// lead comment\n\n// second comment\n\nfn f1() {\n";
        fs::write(temp.0.join("one.rs"), format!("{prefix}{block}\n}}\n")).unwrap();
        fs::write(temp.0.join("two.rs"), format!("{prefix}{block}\n}}\n")).unwrap();
        fs::write(temp.0.join("three.rs"), format!("{prefix}{block}\n}}\n")).unwrap();

        let report = scan_repo(&temp.0, 50, 8);
        let dup = report
            .findings
            .iter()
            .find(|f| f.kind == "duplicated_block")
            .unwrap();
        assert_eq!(dup.line, 5);
    }
}
