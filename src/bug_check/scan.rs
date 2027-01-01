use super::{
    detectors::{self, FileCtx},
    rules::{self, Language},
    BugCheckOptions, BugFinding,
};
use crate::{paths::find_git_root, receipt::read_regular_file_bounded, static_audit::is_test_file};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    io::{self, Read},
    path::{Component, Path},
    process::Stdio,
};

const MAX_SCAN_FILE_BYTES: u64 = 512 * 1024;
const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".build",
    "dist",
    "build",
    ".venv",
    "__pycache__",
    "vendor",
];

pub struct ScanOutput {
    pub scope: String,
    pub files_scanned: usize,
    pub scanned_paths: Vec<String>,
    pub findings: Vec<BugFinding>,
    pub truncated: bool,
}

fn is_safe_rel_path(rel: &str) -> bool {
    let p = Path::new(rel);
    !rel.is_empty()
        && !rel.contains('\0')
        && !p.is_absolute()
        && p.components().all(|c| matches!(c, Component::Normal(_)))
}

fn git_cmd_with(
    root: &Path,
    args: &[&str],
    preserve_index: bool,
) -> io::Result<std::process::Output> {
    let mut cmd = if preserve_index {
        crate::paths::git_command_preserving_index()
    } else {
        crate::paths::git_command()
    };
    cmd.arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.quotepath=false",
        ])
        .args(args)
        .output()
}

fn git_cmd(root: &Path, args: &[&str]) -> io::Result<std::process::Output> {
    git_cmd_with(root, args, false)
}

fn has_git_head(root: &Path) -> bool {
    crate::paths::git_command()
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "rev-parse",
            "--verify",
            "HEAD",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn parse_unified0_diff(stdout: &[u8]) -> BTreeMap<String, BTreeSet<usize>> {
    let mut map: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    let mut current: Option<String> = None;
    for raw in String::from_utf8_lossy(stdout).lines() {
        if let Some(rest) = raw.strip_prefix("+++ b/") {
            let p = rest.strip_suffix('\r').unwrap_or(rest).replace('\\', "/");
            current = if is_safe_rel_path(&p) { Some(p) } else { None };
        } else if raw.starts_with("+++ /dev/null") {
            current = None;
        } else if let Some(rest) = raw.strip_prefix("@@ ") {
            let Some(path) = current.as_ref() else {
                continue;
            };
            if let Some(field) = rest
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.strip_prefix('+'))
            {
                let (a, b) = field.split_once(',').unwrap_or((field, "1"));
                if let (Ok(start), Ok(count)) = (a.parse::<usize>(), b.parse::<usize>()) {
                    if count > 0 {
                        map.entry(path.clone())
                            .or_default()
                            .extend(start..start + count);
                    }
                }
            }
        }
    }
    map
}

fn collect_diff_targets(
    root: &Path,
    opts: &BugCheckOptions<'_>,
) -> io::Result<BTreeMap<String, Option<BTreeSet<usize>>>> {
    let mut targets: BTreeMap<String, Option<BTreeSet<usize>>> = BTreeMap::new();
    let mut args = vec![
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "--unified=0",
        "--relative",
    ];
    if opts.cached {
        args.push("--cached");
    } else if let Some(base) = opts.base {
        if base.is_empty() || base.starts_with('-') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid --base ref: {base}"),
            ));
        }
        args.push("--end-of-options");
        args.push(base);
    } else if has_git_head(root) {
        args.push("HEAD");
    }
    let out = git_cmd_with(root, &args, opts.cached)?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let msg = stderr.lines().next().unwrap_or("git diff failed");
        return Err(io::Error::other(format!(
            "bug-check git diff failed: {msg}"
        )));
    }
    for (path, lines) in parse_unified0_diff(&out.stdout) {
        if !lines.is_empty() {
            targets.insert(path, Some(lines));
        }
    }
    if !opts.cached {
        let untracked = git_cmd(root, &["ls-files", "--others", "--exclude-standard", "-z"])?;
        if !untracked.status.success() {
            let stderr = String::from_utf8_lossy(&untracked.stderr);
            let msg = stderr.lines().next().unwrap_or("git ls-files failed");
            return Err(io::Error::other(format!(
                "bug-check git ls-files failed: {msg}"
            )));
        }
        for b in untracked
            .stdout
            .split(|&c| c == 0)
            .filter(|s| !s.is_empty())
        {
            if let Ok(s) = std::str::from_utf8(b) {
                let norm = s.replace('\\', "/");
                if is_safe_rel_path(&norm) {
                    targets.entry(norm).or_insert(None);
                }
            }
        }
    }
    Ok(targets)
}

fn collect_full_targets(root: &Path, max_files: usize) -> (Vec<String>, bool) {
    let mut files = Vec::new();
    let mut queue = VecDeque::from([(root.to_owned(), String::new())]);
    while let Some((dir, prefix)) = queue.pop_front() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut names: Vec<_> = entries.flatten().collect();
        names.sort_by_key(|e| e.file_name());
        for entry in names {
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
                if files.len() >= max_files {
                    return (files, true);
                }
                files.push(rel);
            }
        }
    }
    (files, false)
}

fn read_text_file(root: &Path, rel: &str) -> Option<String> {
    let norm = rel.replace('\\', "/");
    if !is_safe_rel_path(&norm) {
        return None;
    }
    let mut cur = root.to_owned();
    for comp in Path::new(&norm).components() {
        cur.push(comp);
        if fs::symlink_metadata(&cur)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(true)
        {
            return None;
        }
    }
    let bytes = read_regular_file_bounded(&cur, MAX_SCAN_FILE_BYTES, false).ok()?;
    if bytes.contains(&0) {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn read_cached_file(root: &Path, rel: &str) -> Option<String> {
    let norm = rel.replace('\\', "/");
    if !is_safe_rel_path(&norm) {
        return None;
    }
    let spec = format!(":{norm}");
    let mut child = crate::paths::git_command_preserving_index()
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "show",
            &spec,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut bytes = Vec::new();
    let read_ok = child
        .stdout
        .take()?
        .take(MAX_SCAN_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_ok();
    let status = child.wait().ok()?;
    if !read_ok
        || !status.success()
        || bytes.len() as u64 > MAX_SCAN_FILE_BYTES
        || bytes.contains(&0)
    {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn brace_delta(masked_line: &str) -> isize {
    masked_line.chars().fold(0isize, |d, ch| match ch {
        '{' => d + 1,
        '}' => d - 1,
        _ => d,
    })
}

fn is_cfg_test_attr(code_line: &str) -> bool {
    let compact: String = code_line.chars().filter(|c| !c.is_whitespace()).collect();
    compact.starts_with("#[cfg(test)]") || compact.starts_with("#[cfg(all(test,")
}

fn rust_cfg_test_lines(code: &[String], masked: &[String]) -> BTreeSet<usize> {
    let mut skip = BTreeSet::new();
    let mut i = 0usize;
    while i < code.len() {
        if is_cfg_test_attr(&code[i]) {
            let start = i;
            let attr_tail = code[i].find(']').map_or("", |pos| &code[i][pos + 1..]);
            let inline_code = !attr_tail.trim().is_empty();
            if !inline_code {
                i += 1;
                while i < code.len() {
                    let t = code[i].trim();
                    if t.is_empty() || t.starts_with("#[") {
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            let (mut depth, mut saw_brace) = (0isize, false);
            while i < code.len() {
                let m = masked[i].trim();
                let seg = if i == start && inline_code {
                    m.find(']').map_or(m, |pos| m[pos + 1..].trim())
                } else {
                    m
                };
                saw_brace |= seg.contains('{');
                depth += brace_delta(seg);
                i += 1;
                if (saw_brace && depth <= 0) || (!saw_brace && seg.ends_with(';')) {
                    break;
                }
            }
            skip.extend(start..i);
        } else {
            i += 1;
        }
    }
    skip
}

fn rust_async_lines(masked: &[String]) -> BTreeSet<usize> {
    let mut inside = BTreeSet::new();
    let (mut depth, mut async_depth, mut spawn_block_depth) = (0isize, None, None);
    for (i, line) in masked.iter().enumerate() {
        if line.contains("spawn_blocking") && spawn_block_depth.is_none() {
            spawn_block_depth = Some(depth);
        }
        let starts_async =
            line.contains("async fn ") || line.contains("async move") || line.contains("async {");
        if starts_async && async_depth.is_none() {
            async_depth = Some(depth);
        }
        if async_depth.is_some() && spawn_block_depth.is_none() {
            inside.insert(i);
        }
        depth += brace_delta(line);
        if starts_async
            && !line.contains('{')
            && line.trim_end().ends_with(';')
            && async_depth.is_some_and(|ad| depth == ad)
        {
            async_depth = None;
        }
        if async_depth.is_some_and(|ad| line.contains('}') && depth <= ad) {
            async_depth = None;
        }
        if spawn_block_depth.is_some_and(|sd| line.contains('}') && depth <= sd) {
            spawn_block_depth = None;
        }
    }
    inside
}

fn python_async_lines(raw: &[&str], code: &[String]) -> BTreeSet<usize> {
    let mut inside = BTreeSet::new();
    let mut base_indent: Option<usize> = None;
    for (i, line) in code.iter().enumerate() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let indent = raw[i].len() - raw[i].trim_start().len();
        if base_indent.is_some_and(|bi| indent <= bi) {
            base_indent = None;
        }
        if t.starts_with("async def ") {
            base_indent = Some(indent);
        }
        if base_indent.is_some() {
            inside.insert(i);
        }
    }
    inside
}

fn scan_file(
    rel: &str,
    text: &str,
    changed: Option<&BTreeSet<usize>>,
    categories: &BTreeSet<String>,
    out: &mut Vec<BugFinding>,
) -> bool {
    let raw: Vec<&str> = text.lines().collect();
    let Some(lang) = Language::from_path(rel, raw.first().copied()) else {
        return false;
    };
    let code = detectors::strip_comments(&raw, lang);
    let masked = detectors::mask_strings_for_lang(&code, lang);
    let cfg_test = if lang == Language::Rust {
        rust_cfg_test_lines(&code, &masked)
    } else {
        BTreeSet::new()
    };
    let async_lines = match lang {
        Language::Rust => rust_async_lines(&masked),
        Language::Python => python_async_lines(&raw, &code),
        _ => BTreeSet::new(),
    };
    let ctx = FileCtx {
        rel,
        lang,
        is_test: is_test_file(rel),
        raw: &raw,
        code: &code,
        masked: &masked,
        changed,
        categories,
    };
    detectors::check_file_rules(&ctx, out);
    for i in 0..raw.len() {
        if cfg_test.contains(&i) || changed.is_some_and(|set| !set.contains(&(i + 1))) {
            continue;
        }
        detectors::check_line(&ctx, i, &async_lines, out);
    }
    true
}

fn is_fix_commit_subject(subject: &str) -> bool {
    let lower = subject.to_ascii_lowercase();
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| matches!(tok, "fix" | "bug" | "hotfix" | "regress" | "bugfix"))
        || subject.contains("버그")
        || subject.contains("수정")
}

fn check_fix_without_tests(
    root: &Path,
    opts: &BugCheckOptions<'_>,
    diff_files: Option<&BTreeSet<String>>,
    categories: &BTreeSet<String>,
    out: &mut Vec<BugFinding>,
) {
    let Some(rule) = rules::rule_by_id("dbg_fix_without_tests") else {
        return;
    };
    if (!categories.is_empty() && !categories.contains(rule.category))
        || find_git_root(root).is_none()
    {
        return;
    }
    let emit_if_missing = |paths: &[String], snippet: String, out: &mut Vec<BugFinding>| {
        let prod = paths
            .iter()
            .find(|p| !is_test_file(p) && Language::from_path(p, None).is_some());
        if let Some(first) = prod.filter(|_| !paths.iter().any(|p| is_test_file(p))) {
            out.push(BugFinding {
                rule_id: rule.id.into(),
                category: rule.category.into(),
                severity: rule.severity,
                language: "git".into(),
                file: first.clone(),
                line: 1,
                snippet,
                title_ko: rule.title_ko.into(),
                why_ko: rule.why_ko.into(),
                fix_ko: rule.fix_ko.into(),
            });
        }
    };
    if opts.require_tests || opts.base.is_some() || opts.cached {
        if let Some(files) = diff_files.filter(|f| !f.is_empty()) {
            if opts.require_tests {
                let list: Vec<String> = files.iter().cloned().collect();
                emit_if_missing(&list, "require-tests: diff without test files".into(), out);
            }
        }
        if opts.require_tests || opts.base.is_some() || opts.cached {
            return;
        }
    }
    if !has_git_head(root) {
        return;
    }
    let Ok(subj_out) = git_cmd(root, &["log", "-1", "--pretty=%s"]) else {
        return;
    };
    let subject = String::from_utf8_lossy(&subj_out.stdout).trim().to_owned();
    if !subj_out.status.success() || (!opts.require_tests && !is_fix_commit_subject(&subject)) {
        return;
    }
    let Ok(files_out) = git_cmd(
        root,
        &[
            "diff-tree",
            "--no-commit-id",
            "--name-only",
            "-r",
            "--root",
            "HEAD",
        ],
    ) else {
        return;
    };
    if !files_out.status.success() {
        return;
    }
    let files: Vec<String> = String::from_utf8_lossy(&files_out.stdout)
        .lines()
        .map(|l| l.trim().replace('\\', "/"))
        .filter(|l| !l.is_empty())
        .collect();
    emit_if_missing(
        &files,
        detectors::truncate_snippet(&format!("HEAD: {subject}")),
        out,
    );
}

pub fn scan_repository(
    root: &Path,
    opts: &BugCheckOptions<'_>,
    categories: &BTreeSet<String>,
) -> io::Result<ScanOutput> {
    let is_git = find_git_root(root).is_some();
    let mut findings = Vec::new();
    let mut scanned_paths = Vec::new();
    if opts.full || !is_git {
        let (files, truncated) = collect_full_targets(root, opts.max_files.max(1));
        for rel in files {
            if let Some(text) = read_text_file(root, &rel) {
                if scan_file(&rel, &text, None, categories, &mut findings) {
                    scanned_paths.push(rel);
                }
            }
        }
        check_fix_without_tests(root, opts, None, categories, &mut findings);
        return Ok(ScanOutput {
            scope: "full".into(),
            files_scanned: scanned_paths.len(),
            scanned_paths,
            findings,
            truncated,
        });
    }
    let scope = if opts.cached {
        "diff(cached)".into()
    } else if let Some(b) = opts.base {
        format!("diff({b})")
    } else {
        "diff".into()
    };
    let targets = collect_diff_targets(root, opts)?;
    if targets.is_empty() && !opts.require_tests {
        return Ok(ScanOutput {
            scope,
            files_scanned: 0,
            scanned_paths,
            findings,
            truncated: false,
        });
    }
    let diff_keys: BTreeSet<String> = targets.keys().cloned().collect();
    for (rel, changed) in &targets {
        let content = if opts.cached {
            read_cached_file(root, rel)
        } else {
            read_text_file(root, rel)
        };
        if let Some(text) = content {
            if scan_file(rel, &text, changed.as_ref(), categories, &mut findings) {
                scanned_paths.push(rel.clone());
            }
        }
    }
    check_fix_without_tests(root, opts, Some(&diff_keys), categories, &mut findings);
    Ok(ScanOutput {
        scope,
        files_scanned: scanned_paths.len(),
        scanned_paths,
        findings,
        truncated: false,
    })
}
