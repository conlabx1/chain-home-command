use crate::config::StaticAuditConfig;
use regex::Regex;
use serde::Serialize;
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs, io,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const FILE_LIMIT: u64 = 512 * 1024;

#[derive(Debug, Clone, Default)]
pub struct DiffOptions {
    pub base_ref: Option<String>,
    pub cached: bool,
}

#[derive(Debug, Serialize)]
pub struct Finding {
    pub rule: String,
    pub path: String,
    pub line: Option<usize>,
    pub message: String,
}

#[derive(Debug, Serialize)]
pub struct AuditResult {
    pub passed: bool,
    pub findings: Vec<Finding>,
}

pub(crate) struct Change {
    pub path: String,
    pub old_path: Option<String>,
    pub new_file: bool,
    pub scan: bool,
    pub content: Vec<String>,
    pub added: BTreeSet<usize>,
    pub removed: usize,
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn git(dir: &Path, args: &[&OsStr]) -> io::Result<Output> {
    Command::new("git")
        .arg("--literal-pathspecs")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
}

fn checked(dir: &Path, args: &[&OsStr]) -> io::Result<Vec<u8>> {
    let out = git(dir, args)?;
    if !out.status.success() {
        return Err(invalid(format!(
            "git: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(out.stdout)
}

#[cfg(unix)]
pub(crate) fn os_path(bytes: &[u8]) -> io::Result<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    Ok(PathBuf::from(OsStr::from_bytes(bytes)))
}
#[cfg(not(unix))]
pub(crate) fn os_path(bytes: &[u8]) -> io::Result<PathBuf> {
    Ok(PathBuf::from(
        std::str::from_utf8(bytes).map_err(|e| invalid(e.to_string()))?,
    ))
}

fn content(bytes: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .map(str::to_owned)
        .collect()
}

fn diff_base(root: &Path, base: Option<&str>) -> io::Result<String> {
    let oid = |args: &[&OsStr]| {
        let bytes = checked(root, args)?;
        let value = std::str::from_utf8(&bytes)
            .map_err(|e| invalid(e.to_string()))?
            .trim();
        if value.is_empty() {
            return Err(invalid("git returned an empty object ID"));
        }
        Ok(value.to_owned())
    };
    let verify = |rev: &str, kind: &str| {
        oid(&[
            "rev-parse".as_ref(),
            "--verify".as_ref(),
            "--end-of-options".as_ref(),
            format!("{rev}^{{{kind}}}").as_ref(),
        ])
    };
    let merge_base = |left: &str, right: &str| {
        let left = verify(left, "commit")?;
        let right = verify(right, "commit")?;
        oid(&[
            "merge-base".as_ref(),
            "--".as_ref(),
            left.as_ref(),
            right.as_ref(),
        ])
    };
    let Some(raw) = base else {
        return verify("HEAD", "tree")
            .or_else(|_| oid(&["hash-object", "-t", "tree", "--stdin"].map(OsStr::new)));
    };
    if let Some((left, right)) = raw.split_once("...") {
        return merge_base(
            if left.is_empty() { "HEAD" } else { left },
            if right.is_empty() { "HEAD" } else { right },
        );
    }
    let tree = verify(raw, "tree")?;
    Ok(merge_base(raw, "HEAD").unwrap_or(tree))
}

pub fn repo_toml_at(root: &Path, options: &DiffOptions) -> io::Result<Option<String>> {
    let base = if options.cached {
        String::new()
    } else {
        diff_base(root, options.base_ref.as_deref())?
    };
    let object = format!("{base}:.chain-home.toml");
    match checked(root, &["show", &object, "--"].map(OsStr::new)) {
        Ok(bytes) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| invalid(".chain-home.toml is not UTF-8")),
        Err(err) => {
            let entries = if options.cached {
                checked(
                    root,
                    &["ls-files", "--stage", "--", ".chain-home.toml"].map(OsStr::new),
                )?
            } else {
                checked(
                    root,
                    &["ls-tree", &base, "--", ".chain-home.toml"].map(OsStr::new),
                )?
            };
            if entries.is_empty() {
                Ok(None)
            } else {
                Err(err)
            }
        }
    }
}

fn added_ranges(patch: &[u8]) -> io::Result<(BTreeSet<usize>, usize)> {
    fn range(word: Option<&str>, prefix: char) -> io::Result<(usize, usize)> {
        let field = word
            .and_then(|s| s.strip_prefix(prefix))
            .ok_or_else(|| invalid("invalid diff range"))?;
        let (a, b) = field.split_once(',').unwrap_or((field, "1"));
        Ok((
            a.parse().map_err(|_| invalid("invalid diff start"))?,
            b.parse().map_err(|_| invalid("invalid diff count"))?,
        ))
    }
    let mut added = BTreeSet::new();
    let mut removed = 0;
    for header in patch
        .split(|&c| c == b'\n')
        .filter_map(|l| l.strip_prefix(b"@@ "))
    {
        let header = String::from_utf8_lossy(header);
        let mut fields = header.split_whitespace();
        removed += range(fields.next(), '-')?.1;
        let (start, count) = range(fields.next(), '+')?;
        added.extend(start..start + count);
    }
    Ok((added, removed))
}

fn blob_bytes(root: &Path, oid: &str) -> io::Result<Option<Vec<u8>>> {
    let size = checked(root, &["cat-file", "-s", oid].map(OsStr::new))?;
    let size = String::from_utf8_lossy(&size)
        .trim()
        .parse::<u64>()
        .map_err(|_| invalid("invalid blob size"))?;
    if size > FILE_LIMIT {
        return Ok(None);
    }
    checked(root, &["cat-file", "blob", oid].map(OsStr::new)).map(Some)
}

fn working_bytes(file: &Path, tracked: bool) -> io::Result<Option<Vec<u8>>> {
    let meta = fs::symlink_metadata(file)?;
    if meta.is_file() && meta.len() <= FILE_LIMIT {
        fs::read(file).map(Some)
    } else if tracked && meta.is_symlink() {
        Ok(Some(
            fs::read_link(file)?
                .as_os_str()
                .as_encoded_bytes()
                .to_owned(),
        ))
    } else {
        Ok(None)
    }
}

fn scannable(bytes: &[u8]) -> bool {
    bytes.len() as u64 <= FILE_LIMIT && !bytes.contains(&0)
}

pub(crate) fn changes(dir: &Path, options: &DiffOptions) -> io::Result<Vec<Change>> {
    let root = checked(dir, &["rev-parse".as_ref(), "--show-toplevel".as_ref()])?;
    let root = os_path(root.strip_suffix(b"\n").unwrap_or(&root))?;
    let base = diff_base(&root, options.base_ref.as_deref())?;
    let mut common: Vec<&OsStr> = [
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--find-renames",
        "--ignore-submodules=none",
    ]
    .into_iter()
    .map(OsStr::new)
    .collect();
    if options.cached {
        common.push("--cached".as_ref());
    }
    common.push(base.as_ref());
    let mut args = common.clone();
    args.extend(["--raw", "--no-abbrev", "-z", "--"].map(OsStr::new));
    let names = checked(&root, &args)?;
    let mut fields = names.split(|&b| b == 0);
    let mut result = Vec::new();
    while let Some(header) = fields.next().filter(|s| !s.is_empty()) {
        let header = std::str::from_utf8(header).map_err(|_| invalid("invalid diff header"))?;
        let parts: Vec<_> = header.split(' ').collect();
        let &[from, to, old_id, new_id, status] = parts.as_slice() else {
            return Err(invalid("invalid diff header"));
        };
        let mut next_path = || {
            fields
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| invalid("missing diff path"))
                .and_then(os_path)
        };
        let first = next_path()?;
        let (old, path) = if status.starts_with(['R', 'C']) {
            (Some(first), next_path()?)
        } else {
            (None, first)
        };
        let data = if from == ":160000" || to == "160000" || status == "U" {
            None
        } else if status == "D" {
            blob_bytes(&root, old_id)?
        } else if options.cached {
            blob_bytes(&root, new_id)?
        } else {
            working_bytes(&root.join(&path), true)?
        };
        let mut change = Change {
            path: path.to_string_lossy().into_owned(),
            old_path: old.as_ref().map(|p| p.to_string_lossy().into_owned()),
            new_file: status == "A",
            scan: false,
            content: vec![],
            added: BTreeSet::new(),
            removed: 0,
        };
        if let Some(data) = data.filter(|b| scannable(b)) {
            let mut args = common.clone();
            args.extend(
                [
                    "--numstat",
                    "-z",
                    "--patch",
                    "--unified=0",
                    "--inter-hunk-context=0",
                    "--no-color",
                    "--",
                ]
                .map(OsStr::new),
            );
            if let Some(ref p) = old {
                args.push(p.as_os_str());
            }
            args.push(path.as_os_str());
            let diff = checked(&root, &args)?;
            if !diff.starts_with(b"-\t-\t") {
                change.scan = true;
                let patch = diff
                    .windows(2)
                    .position(|p| p == b"\0\0")
                    .map_or(diff.as_slice(), |i| &diff[i + 2..]);
                (change.added, change.removed) = added_ranges(patch)?;
                if !change.added.is_empty() {
                    change.content = content(&data);
                }
            }
        }
        result.push(change);
    }
    if !options.cached {
        let untracked = checked(
            &root,
            &[
                "ls-files".as_ref(),
                "--others".as_ref(),
                "--exclude-standard".as_ref(),
                "-z".as_ref(),
            ],
        )?;
        for name in untracked.split(|&b| b == 0).filter(|s| !s.is_empty()) {
            let path = os_path(name)?;
            let data = working_bytes(&root.join(&path), false)?.filter(|b| scannable(b));
            let lines = data.as_deref().map(content).unwrap_or_default();
            result.push(Change {
                path: path.to_string_lossy().into_owned(),
                old_path: None,
                new_file: true,
                scan: data.is_some(),
                added: (1..=lines.len()).collect(),
                removed: 0,
                content: lines,
            });
        }
    }
    Ok(result)
}

fn test_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let normalized = lower.replace('\\', "/");
    let p = Path::new(&normalized);
    let name = p.file_stem().unwrap_or_default().to_string_lossy();
    p.ancestors().any(|d| {
        d.file_name().is_some_and(|n| {
            ["tests", "test", "spec", "specs", "__tests__"]
                .iter()
                .any(|s| n == *s)
        })
    }) || ["test", "tests", "spec"].iter().any(|s| name.ends_with(s))
        || name.starts_with("test_")
        || name.starts_with("spec_")
}

fn matches_allowed_prefix(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    let prefix = prefix.replace('\\', "/");
    #[cfg(windows)]
    {
        path.get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(&prefix))
    }
    #[cfg(not(windows))]
    {
        path.starts_with(&prefix)
    }
}

fn inline_prose(line: &str) -> String {
    let mut rest = line;
    let mut output = String::new();
    while let Some(i) = rest.find('`') {
        output.push_str(&rest[..i]);
        let run = rest[i..].bytes().take_while(|&b| b == b'`').count();
        let tail = &rest[i + run..];
        let mut offset = 0;
        let mut closed = false;
        while let Some(j) = tail[offset..].find('`') {
            let j = j + offset;
            let n = tail[j..].bytes().take_while(|&b| b == b'`').count();
            offset = j + n;
            if n == run {
                closed = true;
                break;
            }
        }
        if closed {
            output.push(' ');
            rest = &tail[offset..];
        } else {
            output.push_str(&rest[i..i + run]);
            rest = tail;
        }
    }
    output.push_str(rest);
    output
}

fn fence_line(line: &str, fence: &mut Option<(u8, usize)>) -> bool {
    let text = line.trim_start();
    let first = text.as_bytes().first().copied();
    if let Some(c @ (b'`' | b'~')) = first {
        let n = text.bytes().take_while(|b| *b == c).count();
        if n >= 3 {
            match *fence {
                None => {
                    *fence = Some((c, n));
                    return true;
                }
                Some((kind, min)) if c == kind && n >= min && text[n..].trim().is_empty() => {
                    *fence = None;
                    return true;
                }
                _ => (),
            }
        }
    }
    fence.is_some()
}

fn line_starts(source: &str) -> Vec<usize> {
    let mut starts = vec![0];
    starts.extend(source.match_indices('\n').map(|(i, _)| i + 1));
    starts
}

fn rust_test_lines(change: &Change, tokens: &Regex) -> BTreeSet<usize> {
    let source = change.content.join("\n");
    let starts = line_starts(&source);
    let mut lines = BTreeSet::new();
    let mut start = None;
    let mut depth = 0usize;
    let mut offset = 0;
    while let Some(token) = tokens.find_at(&source, offset) {
        offset = token.end();
        if token.as_str().starts_with('r') {
            let hashes = &source[token.start() + 1..offset - 1];
            let closing = format!("\"{hashes}");
            if let Some(end) = source[offset..].find(&closing) {
                offset += end + closing.len();
            }
            continue;
        }
        let Some(first) = start else {
            if token.as_str().starts_with('#') {
                start = Some(starts.partition_point(|&n| n <= token.start()));
            }
            continue;
        };
        match token.as_str() {
            "{" => depth += 1,
            "}" => depth = depth.saturating_sub(1),
            ";" => (),
            _ => continue,
        }
        if depth == 0 {
            let last = starts.partition_point(|&n| n <= token.start());
            lines.extend(change.added.range(first..=last));
            start = None;
        }
    }
    if let Some(first) = start {
        lines.extend(change.added.range(first..));
    }
    lines
}

fn zero_delay_timers(change: &Change, timer: &Regex) -> BTreeSet<usize> {
    let source = change.content.join("\n");
    let starts = line_starts(&source);
    let mut flagged = BTreeSet::new();
    for call in timer.find_iter(&source) {
        let mut depth = 1;
        let mut quote = None;
        let mut escaped = false;
        let mut delay = None;
        for (offset, c) in source[call.end()..].char_indices() {
            let pos = call.end() + offset;
            if escaped {
                escaped = false;
                continue;
            }
            if let Some(q) = quote {
                if c == '\\' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
                continue;
            }
            if depth == 1 && (matches!(c, ')' | ']' | '}') || (c == ',' && delay.is_some())) {
                if delay.is_some_and(|start| source[start..pos].trim() == "0") {
                    let lines = starts.partition_point(|&n| n <= call.start())
                        ..=starts.partition_point(|&n| n <= pos);
                    if let Some(line) = change.added.range(lines).next() {
                        flagged.insert(*line);
                    }
                }
                break;
            }
            match c {
                '\'' | '"' | '`' => quote = Some(c),
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth -= 1,
                ',' if depth == 1 => delay = Some(pos + 1),
                _ => (),
            }
        }
    }
    flagged
}

fn regex(pattern: &str) -> io::Result<Regex> {
    Regex::new(pattern).map_err(|e| invalid(e.to_string()))
}

struct AuditPatterns {
    style: Regex,
    comment_start: Regex,
    comment: Regex,
    rust_tokens: Regex,
    option_name: Regex,
    timeout: Regex,
    weakening: Regex,
    branding: Regex,
    proof: crate::verify::trust::ProofRules,
}

impl AuditPatterns {
    fn context(
        &self,
        change: &Change,
        config: &StaticAuditConfig,
        test: bool,
        md: bool,
        lower: &str,
    ) -> (BTreeSet<usize>, BTreeSet<usize>) {
        let timers = if config.workaround_comment && !test && !md {
            zero_delay_timers(change, &self.timeout)
        } else {
            BTreeSet::new()
        };
        let test_lines = if config.test_weakening && !test && lower.ends_with(".rs") {
            rust_test_lines(change, &self.rust_tokens)
        } else {
            BTreeSet::new()
        };
        (timers, test_lines)
    }

    fn new() -> io::Result<Self> {
        let style = regex(r"\x{2013}|\x{2014}|\*\*[^*]+\*\*")?;
        let comment_start = regex(r"^\s*(?://+|/\*|\*|#|<!--|--|;)")?;
        let comment = regex(
            r"(?i)work[ -]?around|quick[ -]?fix|\bhack\b|temp(?:orary)?[ -]?fix|우회|임시\s*(?:방편|수정|처리|조치|해결|패치)|땜빵|꼼수",
        )?;
        let rust_tokens = regex(
            r#"//[^\n]*|(?s:/\*.*?\*/)|r#+"|"(?:\\.|[^"\\])*"|'["{};]'|#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]|[{};]"#,
        )?;
        let option_name = regex(
            r"(?i)(?:--allow-workaround(?:-comment)?|\ballow_workaround|\ballowWorkaround)\b",
        )?;
        let timeout = regex(r"\bsetTimeout\s*\(")?;
        let weakening = regex(
            r"XCTSkip|#\s*\[\s*ignore\b|\.skip\s*\(|\b(?:test|it|describe)\.skip\b|@Disabled|pytest\.mark\.skip|XCTAssertTrue\(\s*true\s*\)|#expect\(\s*true\s*\)|assert!\(\s*true\s*\)|\bassert\s+True\b|expect\(\s*true\s*\)\.toBe\(\s*true\s*\)",
        )?;
        let branding = regex(
            r"(?i)co-authored-by\s*:.*(?:claude|anthropic|copilot|gpt)|generated\s+with.*(?:claude|anthropic)|as\s+an\s+ai\s+language\s+model|cannot\s+fulfill.*safety\s+guidelines|ethical\s+disclaimer",
        )?;
        Ok(Self {
            style,
            comment_start,
            comment,
            rust_tokens,
            option_name,
            timeout,
            weakening,
            branding,
            proof: crate::verify::trust::ProofRules::new()?,
        })
    }
}

pub(crate) fn audit_changes(
    changes: &[Change],
    config: &StaticAuditConfig,
) -> io::Result<AuditResult> {
    let patterns = AuditPatterns::new()?;
    let mut custom = vec![];
    for rule in &config.custom_rules {
        if rule.pattern.is_empty() {
            return Err(invalid("custom rule requires a pattern"));
        }
        custom.push((
            rule,
            regex(&rule.pattern)?,
            rule.path_pattern.as_deref().map(regex).transpose()?,
        ));
    }
    let mut findings = vec![];
    for change in changes.iter().filter(|c| c.scan) {
        let lower = change.path.to_ascii_lowercase();
        let ext = lower.rsplit_once('.').map_or("", |(_, ext)| ext);
        let md = lower.ends_with(".md");
        let markdown = md || lower.ends_with(".markdown") || lower.ends_with(".mdx");
        let prose = markdown || matches!(ext, "txt" | "rst" | "adoc");
        let test = test_file(&change.path);
        let mut add = |rule: &str, line: Option<usize>, message: &str| {
            findings.push(Finding {
                rule: rule.into(),
                path: change.path.clone(),
                line,
                message: message.into(),
            })
        };
        let normalized = change.path.replace('\\', "/");
        if config.new_md
            && change.new_file
            && md
            && !config
                .allowed_new_md_prefixes
                .iter()
                .any(|prefix| matches_allowed_prefix(&normalized, prefix))
        {
            add("new_md", None, "New Markdown file");
        }
        let (timers, test_lines) = patterns.context(change, config, test, md, &lower);
        let mut fence = None;
        for (i, line) in change.content.iter().enumerate() {
            let in_fence = markdown && fence_line(line, &mut fence);
            let n = i + 1;
            if !change.added.contains(&n) {
                continue;
            }
            if config.proof_weakening && patterns.proof.violation(ext, line) {
                add(
                    "proof_weakening",
                    Some(n),
                    "Weakened proof or disabled invariant",
                );
            }
            let is_comment = patterns.comment_start.is_match(line);
            if config.forbidden_style
                && (prose || is_comment)
                && !in_fence
                && patterns.style.is_match(&inline_prose(line))
            {
                add("forbidden_style", Some(n), "Restricted prose formatting");
            }
            if config.workaround_comment
                && ((is_comment
                    && !line.trim_start().starts_with("#[")
                    && !line.trim_start().starts_with("#!")
                    && patterns
                        .comment
                        .is_match(&patterns.option_name.replace_all(line, "")))
                    || timers.contains(&n))
            {
                add("workaround_comment", Some(n), "Temporary fix marker");
            }
            if config.test_weakening
                && (test || test_lines.contains(&n))
                && patterns.weakening.is_match(line)
            {
                add("test_weakening", Some(n), "Skipped or unconditional test");
            }
            if config.branding_injection && patterns.branding.is_match(line) {
                add("branding_injection", Some(n), "Attribution or disclaimer");
            }
            for (rule, re, scope) in &custom {
                if scope.as_ref().is_none_or(|p| p.is_match(&change.path)) && re.is_match(line) {
                    add(&rule.id, Some(n), &rule.message);
                }
            }
        }
    }
    Ok(AuditResult {
        passed: findings.is_empty(),
        findings,
    })
}

pub fn evaluate_static_audit(
    dir: &Path,
    options: &DiffOptions,
    config: &StaticAuditConfig,
) -> io::Result<AuditResult> {
    audit_changes(&changes(dir, options)?, config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::CustomAuditRule, test_support::TempDir};

    fn new_file(path: &str, lines: &[String]) -> Change {
        Change {
            path: path.into(),
            old_path: None,
            new_file: true,
            scan: true,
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
        let audit =
            evaluate_static_audit(&tmp.0, &Default::default(), &Default::default()).unwrap();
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
        let audit =
            evaluate_static_audit(&tmp.0, &Default::default(), &Default::default()).unwrap();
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
        let audit = |cfg: &StaticAuditConfig| {
            evaluate_static_audit(&tmp.0, &Default::default(), cfg).unwrap()
        };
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
    fn test_rules_recognize_multiple_languages_and_respect_toggles() {
        let tmp = TempDir::new();
        tmp.git(&["init", "-q"]);
        let weak = [
            "XCTSkip()".to_owned(),
            format!("#[{}]", "ignore"),
            "suite.skip()".into(),
            "test.skip".into(),
            "it.skip".into(),
            "describe.skip".into(),
            "@Disabled".into(),
            "pytest.mark.skip".into(),
            "XCTAssertTrue(true)".into(),
            "#expect(true)".into(),
            format!("{}({})", "assert!", "true"),
            "assert True".into(),
            "expect(true).toBe(true)".into(),
        ];
        fs::write(tmp.0.join("unit.spec.txt"), weak.join("\n")).unwrap();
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
            weak.len()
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
}
