use crate::config::StaticAuditConfig;
use regex::Regex;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    TooLarge,
    Binary,
    Submodule,
    Unmerged,
    Unreadable,
}

impl SkipReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::Binary => "binary",
            Self::Submodule => "submodule",
            Self::Unmerged => "unmerged",
            Self::Unreadable => "unreadable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkippedFile {
    pub path: String,
    pub reason: SkipReason,
}

#[derive(Debug, Serialize)]
pub struct AuditResult {
    pub passed: bool,
    pub findings: Vec<Finding>,
    pub scanned_files: usize,
    pub skipped_files: Vec<SkippedFile>,
    pub skip_reasons: BTreeMap<SkipReason, usize>,
    pub coverage_complete: bool,
}

pub(crate) struct Change {
    pub path: String,
    pub old_path: Option<String>,
    pub new_file: bool,
    pub scan: bool,
    pub skip_reason: Option<SkipReason>,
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

fn classify_bytes(bytes: Vec<u8>) -> Result<Vec<u8>, SkipReason> {
    if bytes.len() as u64 > FILE_LIMIT {
        Err(SkipReason::TooLarge)
    } else if bytes.contains(&0) {
        Err(SkipReason::Binary)
    } else {
        Ok(bytes)
    }
}

fn blob_bytes(root: &Path, oid: &str) -> io::Result<Result<Vec<u8>, SkipReason>> {
    let size = checked(root, &["cat-file", "-s", oid].map(OsStr::new))?;
    let size = String::from_utf8_lossy(&size)
        .trim()
        .parse::<u64>()
        .map_err(|_| invalid("invalid blob size"))?;
    if size > FILE_LIMIT {
        return Ok(Err(SkipReason::TooLarge));
    }
    checked(root, &["cat-file", "blob", oid].map(OsStr::new)).map(classify_bytes)
}

fn working_bytes(file: &Path, tracked: bool) -> Result<Vec<u8>, SkipReason> {
    let Ok(meta) = fs::symlink_metadata(file) else {
        return Err(SkipReason::Unreadable);
    };
    if meta.is_file() {
        if meta.len() > FILE_LIMIT {
            return Err(SkipReason::TooLarge);
        }
        fs::read(file)
            .map_err(|_| SkipReason::Unreadable)
            .and_then(classify_bytes)
    } else if tracked && meta.is_symlink() {
        fs::read_link(file)
            .map(|p| p.as_os_str().as_encoded_bytes().to_owned())
            .map_err(|_| SkipReason::Unreadable)
            .and_then(classify_bytes)
    } else {
        Err(SkipReason::Unreadable)
    }
}

fn collect_untracked_changes(root: &Path) -> io::Result<Vec<Change>> {
    let untracked = checked(
        root,
        &[
            "ls-files".as_ref(),
            "--others".as_ref(),
            "--exclude-standard".as_ref(),
            "-z".as_ref(),
        ],
    )?;
    let mut out = Vec::new();
    for name in untracked.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let path = os_path(name)?;
        match working_bytes(&root.join(&path), false) {
            Ok(bytes) => {
                let lines = content(&bytes);
                out.push(Change {
                    path: path.to_string_lossy().into_owned(),
                    old_path: None,
                    new_file: true,
                    scan: true,
                    skip_reason: None,
                    added: (1..=lines.len()).collect(),
                    removed: 0,
                    content: lines,
                });
            }
            Err(reason) => out.push(Change {
                path: path.to_string_lossy().into_owned(),
                old_path: None,
                new_file: true,
                scan: false,
                skip_reason: Some(reason),
                added: BTreeSet::new(),
                removed: 0,
                content: vec![],
            }),
        }
    }
    Ok(out)
}

fn populate_tracked_diff(
    root: &Path,
    common: &[&OsStr],
    old: Option<&Path>,
    path: &Path,
    data: Vec<u8>,
    change: &mut Change,
) -> io::Result<()> {
    let mut args = common.to_vec();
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
    if let Some(p) = old {
        args.push(p.as_os_str());
    }
    args.push(path.as_os_str());
    let diff = checked(root, &args)?;
    if diff.starts_with(b"-\t-\t") {
        change.skip_reason = Some(SkipReason::Binary);
        return Ok(());
    }
    change.scan = true;
    let patch = diff
        .windows(2)
        .position(|p| p == b"\0\0")
        .map_or(diff.as_slice(), |i| &diff[i + 2..]);
    (change.added, change.removed) = added_ranges(patch)?;
    if !change.added.is_empty() {
        change.content = content(&data);
    }
    Ok(())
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
        let data = if status == "U" {
            Err(SkipReason::Unmerged)
        } else if from == ":160000" || to == "160000" {
            Err(SkipReason::Submodule)
        } else if status == "D" {
            blob_bytes(&root, old_id)?
        } else if options.cached {
            blob_bytes(&root, new_id)?
        } else {
            working_bytes(&root.join(&path), true)
        };
        let mut change = Change {
            path: path.to_string_lossy().into_owned(),
            old_path: old.as_ref().map(|p| p.to_string_lossy().into_owned()),
            new_file: status == "A",
            scan: false,
            skip_reason: None,
            content: vec![],
            added: BTreeSet::new(),
            removed: 0,
        };
        match data {
            Ok(bytes) => {
                populate_tracked_diff(&root, &common, old.as_deref(), &path, bytes, &mut change)?
            }
            Err(reason) => change.skip_reason = Some(reason),
        }
        result.push(change);
    }
    if !options.cached {
        result.extend(collect_untracked_changes(&root)?);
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

fn audit_one_change(
    change: &Change,
    config: &StaticAuditConfig,
    patterns: &AuditPatterns,
    custom: &[(&crate::config::CustomAuditRule, Regex, Option<Regex>)],
    findings: &mut Vec<Finding>,
) {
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
        for (rule, re, scope) in custom {
            if scope.as_ref().is_none_or(|p| p.is_match(&change.path)) && re.is_match(line) {
                add(&rule.id, Some(n), &rule.message);
            }
        }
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
    let mut scanned_files = 0;
    let mut skipped_files = vec![];
    let mut skip_reasons = BTreeMap::new();
    for change in changes {
        if !change.scan {
            let reason = change.skip_reason.unwrap_or(SkipReason::Unreadable);
            skipped_files.push(SkippedFile {
                path: change.path.clone(),
                reason,
            });
            *skip_reasons.entry(reason).or_default() += 1;
            continue;
        }
        scanned_files += 1;
        audit_one_change(change, config, &patterns, &custom, &mut findings);
    }
    let coverage_complete = skipped_files.is_empty();
    Ok(AuditResult {
        passed: findings.is_empty(),
        findings,
        scanned_files,
        skipped_files,
        skip_reasons,
        coverage_complete,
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
mod rule_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::CustomAuditRule, test_support::TempDir};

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
}
