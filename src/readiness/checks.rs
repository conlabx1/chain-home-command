use super::{CheckVerdict, EvidenceStrength, ReadinessCheck};
use crate::{
    bug_check::{self, BugCheckOptions, BugCheckReport},
    child_env::scrub_git_env,
    fault_inject::{
        is_safe_rel_path,
        runner::{
            copy_workspace_isolated, run_isolated_probe_command, TempWorkDir, SKIP_COPY_DIRS,
        },
    },
    paths::find_git_root,
    receipt::read_regular_file_bounded,
    runner::gate::detect_zero_work_output,
    skill_audit::{self, SkillAuditReport},
};
use regex::Regex;
use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
    process::Command,
    sync::LazyLock,
    time::Duration,
};

const MAX_DOC_BYTES: u64 = 256 * 1024;
const MAX_SCAN_FILES: usize = 300;
const REPLAY_TIMEOUT_SECS: u64 = 120;
const REPO_PATH_PREFIXES: &[&str] = &[
    "scripts/",
    "docs/",
    "templates/",
    "skills/",
    "agents/",
    "src/",
    "tests/",
];
const RECOGNIZED_EXTS: &[&str] = &[
    ".rs", ".md", ".sh", ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".json", ".toml", ".yml",
    ".yaml", ".go", ".sql", ".tla", ".lean",
];
const SKILL_DIRS: &[&str] = &["skills", ".agents/skills", ".cursor/skills"];

pub(crate) struct StaticHygieneOutcome {
    pub check: ReadinessCheck,
    pub bug_p0: usize,
    pub bug_p1: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScanPresence {
    Found,
    NotFound,
    Truncated,
}

fn mk_check(
    id: &str,
    verdict: CheckVerdict,
    evidence: EvidenceStrength,
    required_evidence: EvidenceStrength,
    detail: impl Into<String>,
) -> ReadinessCheck {
    ReadinessCheck {
        id: id.into(),
        verdict,
        evidence,
        required_evidence,
        detail: detail.into(),
    }
}

fn static_check(id: &str, verdict: CheckVerdict, detail: impl Into<String>) -> ReadinessCheck {
    mk_check(
        id,
        verdict,
        EvidenceStrength::Static,
        EvidenceStrength::Static,
        detail,
    )
}

fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
}

fn is_dir_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
}

fn read_text_bounded(path: &Path, max_bytes: u64) -> Option<String> {
    let bytes = read_regular_file_bounded(path, max_bytes, false).ok()?;
    String::from_utf8(bytes).ok()
}

fn walk_files_bounded(
    roots: Vec<PathBuf>,
    max_entries: usize,
    skip_walk_dirs: bool,
    mut pred: impl FnMut(&Path, &str) -> bool,
) -> ScanPresence {
    let mut stack = roots;
    let mut visited_dirs = BTreeSet::new();
    let mut scanned = 0usize;
    while let Some(cur) = stack.pop() {
        if !is_dir_non_symlink(&cur) || !visited_dirs.insert(cur.clone()) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            scanned += 1;
            if scanned > max_entries {
                return ScanPresence::Truncated;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if meta.file_type().is_dir() {
                if !skip_walk_dirs || !SKIP_COPY_DIRS.contains(&name.as_str()) {
                    stack.push(path);
                }
            } else if meta.file_type().is_file() && pred(&path, &name.to_ascii_lowercase()) {
                return ScanPresence::Found;
            }
        }
    }
    ScanPresence::NotFound
}

fn dir_has_regular_file(dir: &Path, max_entries: usize) -> bool {
    walk_files_bounded(vec![dir.to_path_buf()], max_entries, false, |_, _| true)
        == ScanPresence::Found
}

fn has_ext_ci(path: &Path, exts: &[&str]) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| exts.iter().any(|x| e.eq_ignore_ascii_case(x)))
}

fn has_root_csproj(root: &Path) -> bool {
    fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| is_regular_non_symlink(&e.path()) && has_ext_ci(&e.path(), &["csproj"]))
}

fn detect_toolchain_pin(root: &Path) -> Option<String> {
    const PINS: &[&str] = &[
        "rust-toolchain.toml",
        "rust-toolchain",
        ".nvmrc",
        ".node-version",
        ".python-version",
        ".tool-versions",
    ];
    if let Some(f) = PINS.iter().find(|f| is_regular_non_symlink(&root.join(f))) {
        return Some((*f).to_owned());
    }
    let has_line = |file: &str, pred: fn(&str) -> bool| {
        read_text_bounded(&root.join(file), MAX_DOC_BYTES)
            .is_some_and(|c| c.lines().map(str::trim).any(pred))
    };
    if has_line("Cargo.toml", |l| {
        !l.starts_with('#')
            && l.strip_prefix("rust-version")
                .is_some_and(|r| r.trim_start().starts_with('='))
    }) {
        return Some("Cargo.toml(rust-version)".into());
    }
    if has_line("go.mod", |l| {
        l.strip_prefix("go ")
            .and_then(|v| v.trim_start().bytes().next())
            .is_some_and(|b| b.is_ascii_digit())
    }) {
        return Some("go.mod(go)".into());
    }
    read_text_bounded(&root.join("package.json"), MAX_DOC_BYTES)
        .and_then(|p| serde_json::from_str::<serde_json::Value>(&p).ok())
        .is_some_and(|v| v.get("engines").is_some_and(serde_json::Value::is_object))
        .then(|| "package.json(engines)".into())
}

pub(crate) fn check_lockfile_pinned(root: &Path) -> ReadinessCheck {
    const MANIFESTS: &[(&str, &[&str])] = &[
        ("Cargo.toml", &["Cargo.lock"]),
        (
            "package.json",
            &[
                "package-lock.json",
                "pnpm-lock.yaml",
                "yarn.lock",
                "bun.lockb",
                "bun.lock",
            ],
        ),
        (
            "pyproject.toml",
            &["uv.lock", "poetry.lock", "requirements.txt"],
        ),
        ("go.mod", &["go.sum"]),
        ("Gemfile", &["Gemfile.lock"]),
        ("composer.json", &["composer.lock"]),
    ];
    let (mut detected, mut missing) = (Vec::new(), Vec::new());
    for &(manifest, locks) in MANIFESTS {
        if is_regular_non_symlink(&root.join(manifest)) {
            detected.push(manifest);
            if !locks.iter().any(|l| is_regular_non_symlink(&root.join(l))) {
                missing.push(format!("{manifest} -> {}", locks.join("|")));
            }
        }
    }
    if has_root_csproj(root) {
        detected.push("*.csproj");
        if !is_regular_non_symlink(&root.join("packages.lock.json")) {
            missing.push("*.csproj -> packages.lock.json".into());
        }
    }
    let id = "bootstrap.lockfile_pinned";
    if detected.is_empty() {
        return static_check(
            id,
            CheckVerdict::Exempt,
            "no supported package manifest at repository root",
        );
    }
    if !missing.is_empty() {
        return static_check(
            id,
            CheckVerdict::NotMet,
            format!("missing committed lockfile(s): {}", missing.join(", ")),
        );
    }
    let list = detected.join(", ");
    match detect_toolchain_pin(root) {
        Some(pin) => static_check(
            id,
            CheckVerdict::Met,
            format!("manifests [{list}] lockfile-pinned with toolchain pin {pin}"),
        ),
        None => static_check(
            id,
            CheckVerdict::NotMet,
            format!("lockfile present for [{list}], but no toolchain pin found"),
        ),
    }
}

fn collect_instruction_files(root: &Path) -> (Vec<(String, PathBuf)>, bool) {
    let mut files = Vec::new();
    let mut truncated = false;
    for top in ["README.md", "AGENTS.md", "CLAUDE.md"] {
        let p = root.join(top);
        if is_regular_non_symlink(&p) {
            files.push((top.to_owned(), p));
        }
    }
    for base in SKILL_DIRS {
        let Ok(entries) = fs::read_dir(root.join(base)) else {
            continue;
        };
        let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        children.sort();
        if children.len() > MAX_SCAN_FILES {
            truncated = true;
        }
        for child in children.into_iter().take(MAX_SCAN_FILES) {
            let skill = child.join("SKILL.md");
            if is_dir_non_symlink(&child) && is_regular_non_symlink(&skill) {
                if let Ok(rel) = skill.strip_prefix(root) {
                    files.push((rel.to_string_lossy().replace('\\', "/"), skill));
                }
            }
        }
    }
    (files, truncated)
}

fn extract_inline_backtick_spans(line: &str) -> Vec<&str> {
    let bytes = line.as_bytes();
    let (mut spans, mut i) = (Vec::new(), 0usize);
    while i < bytes.len() {
        if bytes[i] != b'`' {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i] == b'`' {
            i += 1;
        }
        let (run_len, content_start) = (i - start, i);
        let mut found_end = None;
        while i < bytes.len() {
            if bytes[i] == b'`' {
                let close = i;
                while i < bytes.len() && bytes[i] == b'`' {
                    i += 1;
                }
                if i - close == run_len {
                    found_end = Some(close);
                    break;
                }
            } else {
                i += 1;
            }
        }
        let Some(end) = found_end else { break };
        if run_len == 1 {
            if let Some(slice) = line.get(content_start..end) {
                spans.push(slice);
            }
        }
    }
    spans
}

fn normalize_repo_ref(raw: &str) -> Option<(String, bool)> {
    let t = raw.trim();
    if t.is_empty()
        || t.contains(char::is_whitespace)
        || t.contains("://")
        || t.starts_with("mailto:")
        || t.starts_with("file://")
        || t.starts_with(['-', '$', '/', '~'])
        || t.contains([
            '<', '>', '{', '}', '*', '?', '[', ']', '\\', '\0', ':', '"', '\'',
        ])
        || t.contains("...")
    {
        return None;
    }
    let no_frag = t.split('#').next().unwrap_or(t);
    let rel = no_frag.strip_prefix("./").unwrap_or(no_frag);
    if !REPO_PATH_PREFIXES.iter().any(|p| rel.starts_with(p)) {
        return None;
    }
    let (is_dir, clean) = (rel.ends_with('/'), rel.trim_end_matches('/'));
    if clean.is_empty() || !is_safe_rel_path(clean) {
        return None;
    }
    let ext_ok = is_dir
        || RECOGNIZED_EXTS
            .iter()
            .any(|e| clean.to_ascii_lowercase().ends_with(e));
    ext_ok.then(|| (clean.to_owned(), is_dir))
}

fn safe_path_exists_under(root: &Path, rel: &str, expect_dir: bool) -> bool {
    if !is_safe_rel_path(rel) {
        return false;
    }
    let mut cur = root.to_path_buf();
    for comp in Path::new(rel).components() {
        cur.push(comp);
        if !fs::symlink_metadata(&cur).is_ok_and(|m| !m.file_type().is_symlink()) {
            return false;
        }
    }
    fs::symlink_metadata(&cur).is_ok_and(|m| {
        if expect_dir {
            m.file_type().is_dir()
        } else {
            m.file_type().is_file() || m.file_type().is_dir()
        }
    })
}

pub(crate) fn check_instructions_verified(root: &Path) -> ReadinessCheck {
    let id = "context.instructions_verified";
    let (files, truncated) = collect_instruction_files(root);
    if files.is_empty() {
        return static_check(
            id,
            CheckVerdict::NotMet,
            "no instruction files found (README.md, AGENTS.md, CLAUDE.md, or SKILL.md)",
        );
    }
    let (mut checked_refs, mut stale_refs, mut seen_stale) = (0usize, Vec::new(), BTreeSet::new());
    let mut unread_files = Vec::new();
    for (rel_doc, full_path) in &files {
        let Some(text) = read_text_bounded(full_path, MAX_DOC_BYTES) else {
            unread_files.push(rel_doc.clone());
            continue;
        };
        let mut in_fence = false;
        for line in text.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
                in_fence = !in_fence;
                continue;
            }
            if in_fence {
                continue;
            }
            for (target, is_dir) in extract_inline_backtick_spans(line)
                .into_iter()
                .filter_map(normalize_repo_ref)
            {
                checked_refs += 1;
                if !safe_path_exists_under(root, &target, is_dir) {
                    let key = format!("{rel_doc} -> {target}");
                    if seen_stale.insert(key.clone()) {
                        stale_refs.push(key);
                    }
                }
            }
        }
    }
    if !stale_refs.is_empty() {
        let preview: Vec<&str> = stale_refs.iter().take(5).map(String::as_str).collect();
        return static_check(
            id,
            CheckVerdict::NotMet,
            format!(
                "stale instruction references ({}): {}",
                stale_refs.len(),
                preview.join(", ")
            ),
        );
    }
    if !unread_files.is_empty() {
        return static_check(
            id,
            CheckVerdict::NotProven,
            format!(
                "instruction file(s) unreadable or exceeded {MAX_DOC_BYTES} bytes: {}",
                unread_files.join(", ")
            ),
        );
    }
    if truncated {
        return static_check(id, CheckVerdict::NotProven, "scan truncated at limit");
    }
    static_check(
        id,
        CheckVerdict::Met,
        format!(
            "verified {checked_refs} local path reference(s) across {} instruction file(s)",
            files.len()
        ),
    )
}

fn list_workflow_files(root: &Path) -> Vec<(String, PathBuf)> {
    let dir = root.join(".github/workflows");
    if !is_dir_non_symlink(&dir) {
        return Vec::new();
    }
    let mut out: Vec<(String, PathBuf)> = fs::read_dir(&dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| is_regular_non_symlink(p) && has_ext_ci(p, &["yml", "yaml"]))
        .map(|p| {
            let name = p
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            (format!(".github/workflows/{name}"), p)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn has_verify_skill(root: &Path) -> bool {
    SKILL_DIRS.iter().any(|base| {
        let dir = root.join(base);
        is_dir_non_symlink(&dir)
            && fs::read_dir(&dir).into_iter().flatten().flatten().any(|e| {
                let p = e.path();
                is_dir_non_symlink(&p)
                    && e.file_name()
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .starts_with("verify-")
                    && is_regular_non_symlink(&p.join("SKILL.md"))
            })
    })
}

fn is_named_test_file(name_lower: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "_test.py", ".test.ts", ".spec.ts", ".test.js", ".spec.js", "_test.go",
    ];
    (name_lower.starts_with("test_") && name_lower.ends_with(".py"))
        || SUFFIXES.iter().any(|s| name_lower.ends_with(s))
}

fn has_test_surface(root: &Path) -> ScanPresence {
    let tests_dir =
        walk_files_bounded(vec![root.join("tests")], MAX_SCAN_FILES, false, |_, _| true);
    if tests_dir == ScanPresence::Found {
        return ScanPresence::Found;
    }
    let found = walk_files_bounded(
        vec![root.to_path_buf()],
        MAX_SCAN_FILES,
        true,
        |p, lower| {
            is_named_test_file(lower)
                || (lower.ends_with(".rs")
                    && read_text_bounded(p, MAX_DOC_BYTES)
                        .is_some_and(|t| t.contains("#[test]") || t.contains("#[cfg(test)]")))
        },
    );
    if found == ScanPresence::NotFound {
        tests_dir
    } else {
        found
    }
}

pub(crate) fn check_test_and_lint_surface(root: &Path) -> ReadinessCheck {
    let id = "verify.test_and_lint_surface";
    let test_presence = has_test_surface(root);
    let workflows = list_workflow_files(root);
    let mut surfaces = Vec::new();
    if !workflows.is_empty() {
        surfaces.push(format!("ci-workflows({})", workflows.len()));
    }
    if dir_has_regular_file(&root.join("docs/verification"), 100) {
        surfaces.push("docs/verification".into());
    }
    if has_verify_skill(root) {
        surfaces.push("verify-skill".into());
    }
    if !surfaces.is_empty() {
        if test_presence == ScanPresence::Found {
            return static_check(
                id,
                CheckVerdict::Met,
                format!("tests detected with {}", surfaces.join(", ")),
            );
        }
        if test_presence == ScanPresence::Truncated {
            return static_check(id, CheckVerdict::NotProven, "scan truncated at limit");
        }
    }
    let mut missing = Vec::new();
    if test_presence != ScanPresence::Found {
        missing.push("test files or inline #[test]/#[cfg(test)]");
    }
    if surfaces.is_empty() {
        missing
            .push("CI workflow (.github/workflows/*.yml), docs/verification/, or verify-* skill");
    }
    static_check(
        id,
        CheckVerdict::NotMet,
        format!("missing {}", missing.join(" and ")),
    )
}

fn is_env_gitignore_pattern(pattern: &str) -> bool {
    matches!(
        pattern.trim(),
        ".env" | "/.env" | "**/.env" | ".env*" | "*.env"
    )
}

fn gitignore_covers_env(root: &Path) -> bool {
    if find_git_root(root).is_some() {
        let mut cmd = Command::new("git");
        scrub_git_env(&mut cmd);
        return cmd
            .arg("-C")
            .arg(root)
            .args([
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.excludesFile=/dev/null",
                "check-ignore",
                "-q",
                "--no-index",
                ".env",
            ])
            .status()
            .is_ok_and(|s| s.success());
    }
    let Some(text) = read_text_bounded(&root.join(".gitignore"), MAX_DOC_BYTES) else {
        return false;
    };
    let mut covered = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(neg) = line.strip_prefix('!') {
            if matches!(neg.trim(), ".env" | "/.env" | "**/.env") {
                covered = false;
            }
            continue;
        }
        if is_env_gitignore_pattern(line) {
            covered = true;
        }
    }
    covered
}

fn strip_yaml_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            return &raw[..i];
        }
    }
    raw
}

fn is_valid_perm_entry(entry: &str) -> bool {
    let Some((k, v)) = entry.split_once(':') else {
        return false;
    };
    let key = k.trim().trim_matches(|c| c == '\'' || c == '"');
    let val = v.trim().trim_matches(|c| c == '\'' || c == '"');
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && (val.eq_ignore_ascii_case("read")
            || val.eq_ignore_ascii_case("write")
            || val.eq_ignore_ascii_case("none"))
}

fn line_indent(raw: &str) -> usize {
    raw.len() - raw.trim_start_matches([' ', '\t']).len()
}

fn parse_perm_block(lines: &[&str], start: usize, base_indent: usize) -> Option<usize> {
    let (mut count, mut j) = (0usize, start);
    while j < lines.len() {
        let trimmed = lines[j].trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            j += 1;
            continue;
        }
        if line_indent(lines[j]) <= base_indent {
            break;
        }
        if !is_valid_perm_entry(strip_yaml_comment(trimmed).trim()) {
            return None;
        }
        count += 1;
        j += 1;
    }
    (count > 0).then_some(j)
}

fn workflow_declares_permissions(path: &Path) -> bool {
    let Some(text) = read_text_bounded(path, MAX_DOC_BYTES) else {
        return false;
    };
    let lines: Vec<&str> = text.lines().collect();
    let (mut has_valid_scoped, mut block_scalar_indent, mut idx) = (false, None, 0usize);
    while idx < lines.len() {
        let trimmed = lines[idx].trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            idx += 1;
            continue;
        }
        let indent = line_indent(lines[idx]);
        if let Some(bs) = block_scalar_indent {
            if indent > bs {
                idx += 1;
                continue;
            }
            block_scalar_indent = None;
        }
        if let Some((key, rest)) = strip_yaml_comment(trimmed).trim_end().split_once(':') {
            let val = rest.trim();
            if matches!(val, "|" | ">" | "|-" | "|+" | ">-" | ">+") {
                block_scalar_indent = Some(indent);
            }
            if key.trim().eq_ignore_ascii_case("permissions") {
                let u = val.trim_matches(|c| c == '\'' || c == '"').trim();
                if u.eq_ignore_ascii_case("write-all") {
                    return false;
                } else if u == "{}" {
                    has_valid_scoped = true;
                } else if let Some(inner) = u.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                    let items: Vec<&str> = inner
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if items.is_empty() || !items.iter().all(|i| is_valid_perm_entry(i)) {
                        return false;
                    }
                    has_valid_scoped = true;
                } else if u.is_empty() {
                    let Some(next) = parse_perm_block(&lines, idx + 1, indent) else {
                        return false;
                    };
                    has_valid_scoped = true;
                    idx = next;
                    continue;
                } else {
                    return false;
                }
            }
        }
        idx += 1;
    }
    has_valid_scoped
}

pub(crate) fn check_blast_radius(root: &Path) -> ReadinessCheck {
    let workflows = list_workflow_files(root);
    let missing_perms: Vec<String> = workflows
        .iter()
        .filter(|(_, p)| !workflow_declares_permissions(p))
        .map(|(rel, _)| rel.clone())
        .collect();
    let has_gov = ["CODEOWNERS", ".github/CODEOWNERS", ".chain-home.toml"]
        .iter()
        .any(|p| is_regular_non_symlink(&root.join(p)));
    let gov = if has_gov {
        "governance=present"
    } else {
        "governance=absent(CODEOWNERS/.chain-home.toml)"
    };
    let mut gaps = Vec::new();
    if !gitignore_covers_env(root) {
        gaps.push(".gitignore does not cover .env secret pattern".into());
    }
    if !missing_perms.is_empty() {
        gaps.push(format!(
            "workflow(s) missing explicit scoped permissions: {}",
            missing_perms.join(", ")
        ));
    }
    let (verdict, detail) = if gaps.is_empty() {
        (
            CheckVerdict::Met,
            format!(
                ".gitignore covers .env; {} workflow(s) declare scoped permissions; {gov}",
                workflows.len()
            ),
        )
    } else {
        (CheckVerdict::NotMet, format!("{}; {gov}", gaps.join("; ")))
    };
    static_check("safety.blast_radius", verdict, detail)
}

pub(crate) fn static_hygiene_from(
    bugs: &BugCheckReport,
    skills: &SkillAuditReport,
) -> StaticHygieneOutcome {
    let (p0, p1, p2, notes) = (
        bugs.summary.p0,
        bugs.summary.p1,
        bugs.summary.p2,
        skills.findings.len(),
    );
    let (verdict, detail) = if p0 > 0 || p1 > 0 {
        (
            CheckVerdict::NotMet,
            format!(
                "bug findings detected: P0={p0}, P1={p1}, P2={p2}; skill_audit advisories={notes}"
            ),
        )
    } else if bugs.truncated || skills.truncated {
        (CheckVerdict::NotProven, format!("scan truncated at limit (bug_files={}, skill_files={}); 0 P0/P1 in scanned subset; skill_audit advisories={notes}", bugs.summary.files_scanned, skills.files_scanned))
    } else {
        (
            CheckVerdict::Met,
            format!("0 P0/P1 bug findings (P2={p2}); skill_audit advisories={notes}"),
        )
    };
    StaticHygieneOutcome {
        check: static_check("verify.static_hygiene", verdict, detail),
        bug_p0: p0,
        bug_p1: p1,
    }
}

pub(crate) fn check_static_hygiene(root: &Path) -> io::Result<StaticHygieneOutcome> {
    let bugs = bug_check::evaluate(
        root,
        &BugCheckOptions {
            full: true,
            tools: false,
            max_files: MAX_SCAN_FILES,
            ..Default::default()
        },
    )?;
    let skills = skill_audit::scan_repo(root, 100, 120, 1500);
    Ok(static_hygiene_from(&bugs, &skills))
}

fn is_trivial_noop_cmd(cmd: &str) -> bool {
    let segments: Vec<&str> = cmd
        .split([';', '\n'])
        .flat_map(|s| s.split("&&"))
        .flat_map(|s| s.split("||"))
        .map(|s| {
            s.trim()
                .trim_start_matches('(')
                .trim_end_matches(')')
                .trim()
        })
        .filter(|s| !s.is_empty())
        .collect();
    !segments.is_empty()
        && segments.iter().all(|s| {
            let toks: Vec<&str> = s.split_whitespace().collect();
            matches!(
                toks.as_slice(),
                ["true" | "/bin/true" | "/usr/bin/true" | ":" | "exit"] | ["exit", "0"]
            )
        })
}

fn has_recognized_positive_summary(output: &str) -> bool {
    static SUMMARY_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?i)\btest\s+result:\s*ok\.\s*[1-9][0-9]*\s+passed\b",
            r"|(?i)\btests:\s*(?:[0-9]+\s+\w+,\s*)*[1-9][0-9]*\s+passed\b",
            r"|(?i)\b[1-9][0-9]*\s+(?:passed|passing|tests?\s+completed|examples?,\s*0\s+failures?)\b",
            r"|\b(?:Ran|Executed)\s+[1-9][0-9]*\s+tests?\b",
            r"|(?i)\b(?:Tests\s+run|Passed):\s*[1-9][0-9]*\b",
            r"|Success:\s+no issues found in [1-9][0-9]* source files?\b",
        ))
        .ok()
    });
    SUMMARY_RE.as_ref().is_some_and(|re| re.is_match(output))
        || output.lines().any(|l| l.trim().starts_with("--- PASS:"))
}

fn detect_replay_zero_work(cmd: &str, output: &str) -> Option<&'static str> {
    const PROBES: &[&str] = &[
        "cargo test",
        "pytest",
        "python3 -m unittest",
        "go test",
        "jest",
        "swift test",
        "gradlew test",
    ];
    detect_zero_work_output(cmd, output).or_else(|| {
        PROBES
            .iter()
            .find_map(|p| detect_zero_work_output(p, output))
    })
}

pub(crate) fn check_isolated_replay(root: &Path, cmd: Option<&str>) -> io::Result<ReadinessCheck> {
    let mk = |verdict, evidence, detail: String| {
        mk_check(
            "verify.isolated_replay",
            verdict,
            evidence,
            EvidenceStrength::CleanReplay,
            detail,
        )
    };
    let Some(raw_cmd) = cmd else {
        return Ok(mk(
            CheckVerdict::NotProven,
            EvidenceStrength::Asserted,
            "isolated replay not executed (--cmd required)".into(),
        ));
    };
    if raw_cmd.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--cmd cannot be empty",
        ));
    }
    if is_trivial_noop_cmd(raw_cmd) {
        return Ok(mk(
            CheckVerdict::NotMet,
            EvidenceStrength::Asserted,
            "isolated replay rejected trivial no-op command".into(),
        ));
    }

    let work_dir = TempWorkDir::new("chain-home-readiness-work")?;
    copy_workspace_isolated(root, work_dir.path())?;
    let probe_env = TempWorkDir::new("chain-home-readiness-env")?;
    let run = run_isolated_probe_command(
        work_dir.path(),
        probe_env.path(),
        raw_cmd,
        Duration::from_secs(REPLAY_TIMEOUT_SECS),
    )?;
    drop((probe_env, work_dir));

    let failure = if run.pipe_open_error {
        Some("isolated replay output pipe collection failed".into())
    } else if run.timed_out {
        Some(format!(
            "isolated replay timed out ({REPLAY_TIMEOUT_SECS}s)"
        ))
    } else if run.exit_code != 0 {
        Some(format!("isolated replay failed (exit {})", run.exit_code))
    } else if let Some(reason) = detect_replay_zero_work(raw_cmd, &run.combined_output) {
        Some(format!(
            "isolated replay tripped zero-work guard ({reason})"
        ))
    } else if !has_recognized_positive_summary(&run.combined_output) {
        Some("isolated replay lacked recognized test/check runner summary with count > 0".into())
    } else {
        None
    };

    if let Some(detail) = failure {
        return Ok(mk(CheckVerdict::NotMet, EvidenceStrength::Executed, detail));
    }
    Ok(mk(
        CheckVerdict::Met,
        EvidenceStrength::CleanReplay,
        format!("isolated clean replay passed ({:.2}s)", run.duration_sec),
    ))
}

fn any_code_line(
    text: &str,
    line_cmt: &str,
    open_blk: &str,
    close_blk: &str,
    mut pred: impl FnMut(&str) -> bool,
) -> bool {
    let mut in_block = false;
    for raw in text.lines() {
        let s = raw.trim();
        if in_block {
            if s.contains(close_blk) {
                in_block = false;
            }
            continue;
        }
        if s.starts_with(open_blk) {
            in_block = !s.contains(close_blk);
            continue;
        }
        if !s.is_empty() && !s.starts_with(line_cmt) && pred(s) {
            return true;
        }
    }
    false
}

fn has_lean_declaration(text: &str) -> bool {
    const KW: &[&str] = &["theorem ", "lemma ", "def ", "inductive ", "structure "];
    any_code_line(text, "--", "/-", "-/", |mut s| {
        for p in ["private ", "protected ", "noncomputable ", "partial "] {
            if let Some(rest) = s.strip_prefix(p) {
                s = rest.trim_start();
            }
        }
        KW.iter().any(|k| s.starts_with(k))
    })
}

fn is_formal_artifact_file(path: &Path, name_lower: &str) -> bool {
    if name_lower.ends_with(".tla") {
        let cfg = path.with_extension("cfg");
        return is_regular_non_symlink(&cfg)
            && read_text_bounded(path, MAX_DOC_BYTES)
                .is_some_and(|t| any_code_line(&t, r"\*", "(*", "*)", |s| s.contains("MODULE ")))
            && read_text_bounded(&cfg, MAX_DOC_BYTES).is_some_and(|c| !c.trim().is_empty());
    }
    if name_lower.ends_with(".lean") {
        return read_text_bounded(path, MAX_DOC_BYTES).is_some_and(|t| has_lean_declaration(&t));
    }
    name_lower.ends_with(".rs")
        && read_text_bounded(path, MAX_DOC_BYTES).is_some_and(|t| {
            any_code_line(&t, "//", "/*", "*/", |s| s.starts_with("#[kani::proof]"))
        })
}

pub(crate) fn has_formal_or_verification_artifacts(root: &Path) -> bool {
    let mut roots = vec![root.to_path_buf()];
    let tla_dir = root.join("tla");
    if is_dir_non_symlink(&tla_dir) {
        roots.push(tla_dir);
    }
    walk_files_bounded(roots, MAX_SCAN_FILES, true, is_formal_artifact_file) == ScanPresence::Found
}
