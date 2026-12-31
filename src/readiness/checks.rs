use super::{CheckVerdict, EvidenceStrength, ReadinessCheck};
use crate::{
    bug_check::{self, BugCheckOptions},
    fault_inject::{
        is_safe_rel_path,
        runner::{copy_workspace_isolated, run_isolated_probe_command, TempWorkDir},
    },
    receipt::read_regular_file_bounded,
    runner::gate::detect_zero_work_output,
    skill_audit,
};
use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
    time::Duration,
};

const MAX_DOC_BYTES: u64 = 256 * 1024;
const MAX_WORKFLOW_BYTES: u64 = 256 * 1024;
const MAX_SCAN_FILES: usize = 300;
const REPLAY_TIMEOUT_SECS: u64 = 120;
const SKIP_WALK_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".build",
    "dist",
    "build",
    ".venv",
];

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

pub(crate) struct StaticHygieneOutcome {
    pub check: ReadinessCheck,
    pub bug_p0: usize,
    pub bug_p1: usize,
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

fn dir_has_regular_file(dir: &Path, max_entries: usize) -> bool {
    if !is_dir_non_symlink(dir) {
        return false;
    }
    let mut stack = vec![dir.to_path_buf()];
    let mut visited = 0usize;
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > max_entries {
                return false;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.file_type().is_file() {
                return true;
            }
            if meta.file_type().is_dir() {
                stack.push(path);
            }
        }
    }
    false
}

fn has_root_csproj(root: &Path) -> bool {
    let Ok(entries) = fs::read_dir(root) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let p = entry.path();
        is_regular_non_symlink(&p)
            && p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("csproj"))
    })
}

fn detect_toolchain_pin(root: &Path) -> Option<String> {
    const PIN_FILES: &[&str] = &[
        "rust-toolchain.toml",
        "rust-toolchain",
        ".nvmrc",
        ".node-version",
        ".python-version",
        ".tool-versions",
    ];
    for file in PIN_FILES {
        if is_regular_non_symlink(&root.join(file)) {
            return Some((*file).to_owned());
        }
    }
    if let Some(cargo) = read_text_bounded(&root.join("Cargo.toml"), MAX_DOC_BYTES) {
        for raw in cargo.lines() {
            let line = raw.trim();
            if line.starts_with('#') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("rust-version") {
                let rest = rest.trim_start();
                if rest.starts_with('=') {
                    return Some("Cargo.toml(rust-version)".to_owned());
                }
            }
        }
    }
    if let Some(gomod) = read_text_bounded(&root.join("go.mod"), MAX_DOC_BYTES) {
        for raw in gomod.lines() {
            let line = raw.trim();
            if let Some(ver) = line.strip_prefix("go ") {
                if ver
                    .trim_start()
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_digit())
                {
                    return Some("go.mod(go)".to_owned());
                }
            }
        }
    }
    if let Some(pkg) = read_text_bounded(&root.join("package.json"), MAX_DOC_BYTES) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&pkg) {
            if val
                .as_object()
                .and_then(|obj| obj.get("engines"))
                .is_some_and(|v| v.is_object())
            {
                return Some("package.json(engines)".to_owned());
            }
        }
    }
    None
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

    let mut detected = Vec::new();
    let mut missing_locks = Vec::new();
    for &(manifest, locks) in MANIFESTS {
        if is_regular_non_symlink(&root.join(manifest)) {
            detected.push(manifest);
            if !locks.iter().any(|l| is_regular_non_symlink(&root.join(l))) {
                missing_locks.push(format!("{manifest} -> {}", locks.join("|")));
            }
        }
    }
    if has_root_csproj(root) {
        detected.push("*.csproj");
        if !is_regular_non_symlink(&root.join("packages.lock.json")) {
            missing_locks.push("*.csproj -> packages.lock.json".to_owned());
        }
    }

    if detected.is_empty() {
        return ReadinessCheck {
            id: "bootstrap.lockfile_pinned".into(),
            verdict: CheckVerdict::Exempt,
            evidence: EvidenceStrength::Static,
            required_evidence: EvidenceStrength::Static,
            detail: "no supported package manifest at repository root".into(),
        };
    }
    if !missing_locks.is_empty() {
        return ReadinessCheck {
            id: "bootstrap.lockfile_pinned".into(),
            verdict: CheckVerdict::NotMet,
            evidence: EvidenceStrength::Static,
            required_evidence: EvidenceStrength::Static,
            detail: format!(
                "missing committed lockfile(s): {}",
                missing_locks.join(", ")
            ),
        };
    }
    match detect_toolchain_pin(root) {
        Some(pin) => ReadinessCheck {
            id: "bootstrap.lockfile_pinned".into(),
            verdict: CheckVerdict::Met,
            evidence: EvidenceStrength::Static,
            required_evidence: EvidenceStrength::Static,
            detail: format!(
                "manifests [{}] lockfile-pinned with toolchain pin {}",
                detected.join(", "),
                pin
            ),
        },
        None => ReadinessCheck {
            id: "bootstrap.lockfile_pinned".into(),
            verdict: CheckVerdict::NotMet,
            evidence: EvidenceStrength::Static,
            required_evidence: EvidenceStrength::Static,
            detail: format!(
                "lockfile present for [{}], but no toolchain pin found",
                detected.join(", ")
            ),
        },
    }
}

fn collect_instruction_files(root: &Path) -> Vec<(String, PathBuf)> {
    let mut files = Vec::new();
    for top in ["README.md", "AGENTS.md", "CLAUDE.md"] {
        let p = root.join(top);
        if is_regular_non_symlink(&p) {
            files.push((top.to_owned(), p));
        }
    }
    for base in ["skills", ".agents/skills", ".cursor/skills"] {
        let base_dir = root.join(base);
        if !is_dir_non_symlink(&base_dir) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&base_dir) else {
            continue;
        };
        let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        children.sort();
        for child in children.into_iter().take(100) {
            if !is_dir_non_symlink(&child) {
                continue;
            }
            let skill = child.join("SKILL.md");
            if is_regular_non_symlink(&skill) {
                if let Ok(rel) = skill.strip_prefix(root) {
                    files.push((rel.to_string_lossy().replace('\\', "/"), skill));
                }
            }
        }
    }
    files
}

fn extract_inline_backtick_spans(line: &str) -> Vec<&str> {
    let bytes = line.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'`' {
            i += 1;
            continue;
        }
        let run_start = i;
        while i < bytes.len() && bytes[i] == b'`' {
            i += 1;
        }
        let run_len = i - run_start;
        let content_start = i;
        let mut found_end = None;
        while i < bytes.len() {
            if bytes[i] == b'`' {
                let close_start = i;
                while i < bytes.len() && bytes[i] == b'`' {
                    i += 1;
                }
                if i - close_start == run_len {
                    found_end = Some(close_start);
                    break;
                }
            } else {
                i += 1;
            }
        }
        if let Some(end) = found_end {
            if run_len == 1 {
                if let Some(slice) = line.get(content_start..end) {
                    spans.push(slice);
                }
            }
        } else {
            break;
        }
    }
    spans
}

fn normalize_repo_ref(raw: &str) -> Option<(String, bool)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains(char::is_whitespace)
        || trimmed.contains("://")
        || trimmed.starts_with("mailto:")
        || trimmed.starts_with("file://")
        || trimmed.starts_with('-')
        || trimmed.starts_with('$')
        || trimmed.starts_with('/')
        || trimmed.starts_with('~')
        || trimmed.contains([
            '<', '>', '{', '}', '*', '?', '[', ']', '\\', '\0', ':', '"', '\'',
        ])
        || trimmed.contains("...")
    {
        return None;
    }
    let without_anchor = trimmed.split('#').next().unwrap_or(trimmed);
    let rel = without_anchor.strip_prefix("./").unwrap_or(without_anchor);
    if !REPO_PATH_PREFIXES.iter().any(|p| rel.starts_with(p)) {
        return None;
    }
    let is_dir_ref = rel.ends_with('/');
    let clean = rel.trim_end_matches('/');
    if clean.is_empty() || !is_safe_rel_path(clean) {
        return None;
    }
    if !is_dir_ref {
        let lower = clean.to_ascii_lowercase();
        if !RECOGNIZED_EXTS.iter().any(|ext| lower.ends_with(ext)) {
            return None;
        }
    }
    Some((clean.to_owned(), is_dir_ref))
}

fn safe_path_exists_under(root: &Path, rel: &str, expect_dir: bool) -> bool {
    if !is_safe_rel_path(rel) {
        return false;
    }
    let mut cur = root.to_path_buf();
    for comp in Path::new(rel).components() {
        cur.push(comp);
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            return false;
        };
        if meta.file_type().is_symlink() {
            return false;
        }
    }
    let Ok(meta) = fs::symlink_metadata(&cur) else {
        return false;
    };
    if expect_dir {
        meta.file_type().is_dir()
    } else {
        meta.file_type().is_file() || meta.file_type().is_dir()
    }
}

pub(crate) fn check_instructions_verified(root: &Path) -> ReadinessCheck {
    let files = collect_instruction_files(root);
    if files.is_empty() {
        return ReadinessCheck {
            id: "context.instructions_verified".into(),
            verdict: CheckVerdict::NotMet,
            evidence: EvidenceStrength::Static,
            required_evidence: EvidenceStrength::Static,
            detail: "no instruction files found (README.md, AGENTS.md, CLAUDE.md, or SKILL.md)"
                .into(),
        };
    }

    let mut checked_refs = 0usize;
    let mut stale_refs = Vec::new();
    let mut seen_stale = BTreeSet::new();

    for (rel_doc, full_path) in &files {
        let Some(text) = read_text_bounded(full_path, MAX_DOC_BYTES) else {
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
            for span in extract_inline_backtick_spans(line) {
                let Some((target, is_dir)) = normalize_repo_ref(span) else {
                    continue;
                };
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
        return ReadinessCheck {
            id: "context.instructions_verified".into(),
            verdict: CheckVerdict::NotMet,
            evidence: EvidenceStrength::Static,
            required_evidence: EvidenceStrength::Static,
            detail: format!(
                "stale instruction references ({}): {}",
                stale_refs.len(),
                preview.join(", ")
            ),
        };
    }

    ReadinessCheck {
        id: "context.instructions_verified".into(),
        verdict: CheckVerdict::Met,
        evidence: EvidenceStrength::Static,
        required_evidence: EvidenceStrength::Static,
        detail: format!(
            "verified {} local path reference(s) across {} instruction file(s)",
            checked_refs,
            files.len()
        ),
    }
}

fn list_workflow_files(root: &Path) -> Vec<(String, PathBuf)> {
    let dir = root.join(".github").join("workflows");
    if !is_dir_non_symlink(&dir) {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !is_regular_non_symlink(&path) {
            continue;
        }
        let is_yaml = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml"));
        if is_yaml {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            out.push((format!(".github/workflows/{name}"), path));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn has_verify_skill(root: &Path) -> bool {
    for base in ["skills", ".agents/skills", ".cursor/skills"] {
        let dir = root.join(base);
        if !is_dir_non_symlink(&dir) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !is_dir_non_symlink(&path) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name.starts_with("verify-") && is_regular_non_symlink(&path.join("SKILL.md")) {
                return true;
            }
        }
    }
    false
}

fn is_named_test_file(name_lower: &str) -> bool {
    (name_lower.starts_with("test_") && name_lower.ends_with(".py"))
        || name_lower.ends_with("_test.py")
        || name_lower.ends_with(".test.ts")
        || name_lower.ends_with(".spec.ts")
        || name_lower.ends_with(".test.js")
        || name_lower.ends_with(".spec.js")
        || name_lower.ends_with("_test.go")
}

fn has_test_surface(root: &Path) -> bool {
    if dir_has_regular_file(&root.join("tests"), MAX_SCAN_FILES) {
        return true;
    }
    let mut stack = vec![root.to_path_buf()];
    let mut scanned = 0usize;
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            scanned += 1;
            if scanned > MAX_SCAN_FILES {
                return false;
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
                if !SKIP_WALK_DIRS.contains(&name.as_str()) {
                    stack.push(path);
                }
                continue;
            }
            if !meta.file_type().is_file() {
                continue;
            }
            let lower = name.to_ascii_lowercase();
            if is_named_test_file(&lower) {
                return true;
            }
            if lower.ends_with(".rs") {
                if let Some(text) = read_text_bounded(&path, MAX_DOC_BYTES) {
                    if text.contains("#[test]") || text.contains("#[cfg(test)]") {
                        return true;
                    }
                }
            }
        }
    }
    false
}

pub(crate) fn check_test_and_lint_surface(root: &Path) -> ReadinessCheck {
    let has_tests = has_test_surface(root);
    let workflows = list_workflow_files(root);
    let has_ci = !workflows.is_empty();
    let has_docs_verify = dir_has_regular_file(&root.join("docs").join("verification"), 100);
    let has_skill_verify = has_verify_skill(root);
    let has_verify_surface = has_ci || has_docs_verify || has_skill_verify;

    if has_tests && has_verify_surface {
        let mut surfaces = Vec::new();
        if has_ci {
            surfaces.push(format!("ci-workflows({})", workflows.len()));
        }
        if has_docs_verify {
            surfaces.push("docs/verification".into());
        }
        if has_skill_verify {
            surfaces.push("verify-skill".into());
        }
        return ReadinessCheck {
            id: "verify.test_and_lint_surface".into(),
            verdict: CheckVerdict::Met,
            evidence: EvidenceStrength::Static,
            required_evidence: EvidenceStrength::Static,
            detail: format!("tests detected with {}", surfaces.join(", ")),
        };
    }

    let mut missing = Vec::new();
    if !has_tests {
        missing.push("test files or inline #[test]/#[cfg(test)]");
    }
    if !has_verify_surface {
        missing
            .push("CI workflow (.github/workflows/*.yml), docs/verification/, or verify-* skill");
    }
    ReadinessCheck {
        id: "verify.test_and_lint_surface".into(),
        verdict: CheckVerdict::NotMet,
        evidence: EvidenceStrength::Static,
        required_evidence: EvidenceStrength::Static,
        detail: format!("missing {}", missing.join(" and ")),
    }
}

fn gitignore_covers_env(root: &Path) -> bool {
    let Some(text) = read_text_bounded(&root.join(".gitignore"), MAX_DOC_BYTES) else {
        return false;
    };
    text.lines().any(|raw| {
        let line = raw.trim();
        !line.is_empty()
            && !line.starts_with('#')
            && !line.starts_with('!')
            && line.contains(".env")
    })
}

fn workflow_declares_permissions(path: &Path) -> bool {
    let Some(text) = read_text_bounded(path, MAX_WORKFLOW_BYTES) else {
        return false;
    };
    text.lines().any(|raw| {
        let trimmed = raw.trim_start();
        !trimmed.starts_with('#') && trimmed.starts_with("permissions:")
    })
}

pub(crate) fn check_blast_radius(root: &Path) -> ReadinessCheck {
    let env_ignored = gitignore_covers_env(root);
    let workflows = list_workflow_files(root);
    let missing_perms: Vec<String> = workflows
        .iter()
        .filter(|(_, p)| !workflow_declares_permissions(p))
        .map(|(rel, _)| rel.clone())
        .collect();
    let has_governance = is_regular_non_symlink(&root.join("CODEOWNERS"))
        || is_regular_non_symlink(&root.join(".github").join("CODEOWNERS"))
        || is_regular_non_symlink(&root.join(".chain-home.toml"));

    let mut gaps = Vec::new();
    if !env_ignored {
        gaps.push(".gitignore does not cover .env secret pattern".to_owned());
    }
    if !missing_perms.is_empty() {
        gaps.push(format!(
            "workflow(s) missing explicit permissions: {}",
            missing_perms.join(", ")
        ));
    }

    let gov_note = if has_governance {
        "governance=present"
    } else {
        "governance=absent(CODEOWNERS/.chain-home.toml)"
    };

    if gaps.is_empty() {
        ReadinessCheck {
            id: "safety.blast_radius".into(),
            verdict: CheckVerdict::Met,
            evidence: EvidenceStrength::Static,
            required_evidence: EvidenceStrength::Static,
            detail: format!(
                ".gitignore covers .env; {} workflow(s) declare permissions; {}",
                workflows.len(),
                gov_note
            ),
        }
    } else {
        ReadinessCheck {
            id: "safety.blast_radius".into(),
            verdict: CheckVerdict::NotMet,
            evidence: EvidenceStrength::Static,
            required_evidence: EvidenceStrength::Static,
            detail: format!("{}; {}", gaps.join("; "), gov_note),
        }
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
    let bug_p0 = bugs.summary.p0;
    let bug_p1 = bugs.summary.p1;
    let skill_notes = skills.findings.len();

    let (verdict, detail) = if bug_p0 == 0 && bug_p1 == 0 {
        (
            CheckVerdict::Met,
            format!(
                "0 P0/P1 bug findings (P2={}); skill_audit advisories={skill_notes}",
                bugs.summary.p2
            ),
        )
    } else {
        (
            CheckVerdict::NotMet,
            format!(
                "bug findings detected: P0={bug_p0}, P1={bug_p1}, P2={}; skill_audit advisories={skill_notes}",
                bugs.summary.p2
            ),
        )
    };
    Ok(StaticHygieneOutcome {
        check: ReadinessCheck {
            id: "verify.static_hygiene".into(),
            verdict,
            evidence: EvidenceStrength::Static,
            required_evidence: EvidenceStrength::Static,
            detail,
        },
        bug_p0,
        bug_p1,
    })
}

fn detect_replay_zero_work(cmd: &str, output: &str) -> Option<&'static str> {
    if let Some(reason) = detect_zero_work_output(cmd, output) {
        return Some(reason);
    }
    for probe in [
        "cargo test",
        "pytest",
        "python3 -m unittest",
        "go test",
        "jest",
        "swift test",
        "gradlew test",
    ] {
        if let Some(reason) = detect_zero_work_output(probe, output) {
            return Some(reason);
        }
    }
    None
}

pub(crate) fn check_isolated_replay(root: &Path, cmd: Option<&str>) -> io::Result<ReadinessCheck> {
    let Some(raw_cmd) = cmd else {
        return Ok(ReadinessCheck {
            id: "verify.isolated_replay".into(),
            verdict: CheckVerdict::NotProven,
            evidence: EvidenceStrength::Asserted,
            required_evidence: EvidenceStrength::CleanReplay,
            detail: "isolated replay not executed (--cmd required)".into(),
        });
    };
    if raw_cmd.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--cmd cannot be empty",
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
    drop(probe_env);
    drop(work_dir);

    if run.pipe_open_error {
        return Ok(ReadinessCheck {
            id: "verify.isolated_replay".into(),
            verdict: CheckVerdict::NotMet,
            evidence: EvidenceStrength::Executed,
            required_evidence: EvidenceStrength::CleanReplay,
            detail: "isolated replay output pipe collection failed".into(),
        });
    }
    if run.timed_out {
        return Ok(ReadinessCheck {
            id: "verify.isolated_replay".into(),
            verdict: CheckVerdict::NotMet,
            evidence: EvidenceStrength::Executed,
            required_evidence: EvidenceStrength::CleanReplay,
            detail: format!("isolated replay timed out ({REPLAY_TIMEOUT_SECS}s)"),
        });
    }
    if run.exit_code != 0 {
        return Ok(ReadinessCheck {
            id: "verify.isolated_replay".into(),
            verdict: CheckVerdict::NotMet,
            evidence: EvidenceStrength::Executed,
            required_evidence: EvidenceStrength::CleanReplay,
            detail: format!("isolated replay failed (exit {})", run.exit_code),
        });
    }
    if let Some(reason) = detect_replay_zero_work(raw_cmd, &run.combined_output) {
        return Ok(ReadinessCheck {
            id: "verify.isolated_replay".into(),
            verdict: CheckVerdict::NotMet,
            evidence: EvidenceStrength::Executed,
            required_evidence: EvidenceStrength::CleanReplay,
            detail: format!("isolated replay tripped zero-work guard ({reason})"),
        });
    }

    Ok(ReadinessCheck {
        id: "verify.isolated_replay".into(),
        verdict: CheckVerdict::Met,
        evidence: EvidenceStrength::CleanReplay,
        required_evidence: EvidenceStrength::CleanReplay,
        detail: format!("isolated clean replay passed ({:.2}s)", run.duration_sec),
    })
}

pub(crate) fn has_formal_or_verification_artifacts(root: &Path) -> bool {
    if dir_has_regular_file(&root.join("tla"), 100)
        || dir_has_regular_file(&root.join("docs").join("verification"), 100)
    {
        return true;
    }
    let mut stack = vec![root.to_path_buf()];
    let mut scanned = 0usize;
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            scanned += 1;
            if scanned > MAX_SCAN_FILES {
                return false;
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
                if !SKIP_WALK_DIRS.contains(&name.as_str()) {
                    stack.push(path);
                }
                continue;
            }
            if !meta.file_type().is_file() {
                continue;
            }
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".tla") || lower.ends_with(".lean") {
                return true;
            }
            if lower.ends_with(".rs") {
                if let Some(text) = read_text_bounded(&path, MAX_DOC_BYTES) {
                    if text.contains("kani::proof") {
                        return true;
                    }
                }
            }
        }
    }
    false
}
