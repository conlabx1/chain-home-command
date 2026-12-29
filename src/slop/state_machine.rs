use super::{DefenderVerdict, SlopFinding};
use regex::Regex;
use std::{path::Path, sync::LazyLock};

fn parse_type_decl(trimmed: &str, ext: &str) -> Option<(String, bool)> {
    static RS_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(r"^(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)\b[^;]*\{").ok()
    });
    static TS_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(
            r"^(?:export\s+)?(?:default\s+)?(?:interface|class|type)\s+([A-Za-z_][A-Za-z0-9_]*)\b[^{;]*\{",
        )
        .ok()
    });
    static GO_RE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"^type\s+([A-Za-z_][A-Za-z0-9_]*)\s+struct\s*\{").ok());
    static PY_RE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"^class\s+([A-Za-z_][A-Za-z0-9_]*)\b.*:\s*$").ok());
    match ext {
        "rs" => RS_RE
            .as_ref()
            .and_then(|re| re.captures(trimmed))
            .map(|c| (c[1].to_owned(), false)),
        "ts" | "tsx" | "js" | "jsx" => TS_RE
            .as_ref()
            .and_then(|re| re.captures(trimmed))
            .map(|c| (c[1].to_owned(), false)),
        "go" => GO_RE
            .as_ref()
            .and_then(|re| re.captures(trimmed))
            .map(|c| (c[1].to_owned(), false)),
        "py" => PY_RE
            .as_ref()
            .and_then(|re| re.captures(trimmed))
            .map(|c| (c[1].to_owned(), true)),
        _ => None,
    }
}

fn is_bool_field_line(trimmed: &str, ext: &str) -> bool {
    static COLON_BOOL: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*\??\s*:\s*bool(?:ean)?\b").ok());
    static GO_BOOL: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*\s+bool\b").ok());
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
    {
        return false;
    }
    let mut body = trimmed;
    loop {
        if let Some(rest) = body.strip_prefix("pub(") {
            if let Some((_, after)) = rest.split_once(')') {
                body = after.trim_start();
                continue;
            }
            break;
        }
        let next = [
            "pub ",
            "public ",
            "private ",
            "protected ",
            "readonly ",
            "static ",
            "declare ",
        ]
        .iter()
        .find_map(|p| body.strip_prefix(p));
        match next {
            Some(rest) => body = rest.trim_start(),
            None => break,
        }
    }
    if ext == "go" {
        GO_BOOL.as_ref().is_some_and(|re| re.is_match(body))
    } else {
        COLON_BOOL.as_ref().is_some_and(|re| re.is_match(body))
    }
}

fn brace_delta(line: &str) -> isize {
    let mut delta = 0isize;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' && q != '`' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '/' if chars.peek() == Some(&'/') => break,
            '"' | '\'' | '`' => in_quote = Some(ch),
            '{' => delta += 1,
            '}' => delta -= 1,
            _ => (),
        }
    }
    delta
}

fn skip_rust_cfg_test_item(lines: &[&str], start: usize) -> usize {
    let mut i = start + 1;
    while i < lines.len() {
        let t = lines[i].trim();
        if t.is_empty() || t.starts_with("#[") || t.starts_with("//") {
            i += 1;
            continue;
        }
        break;
    }
    if i >= lines.len() {
        return lines.len();
    }
    let mut depth = 0isize;
    let mut saw_brace = false;
    while i < lines.len() {
        let t = lines[i].trim();
        let d = brace_delta(t);
        if t.contains('{') {
            saw_brace = true;
        }
        depth += d;
        i += 1;
        if saw_brace && depth <= 0 {
            return i;
        }
        if !saw_brace && t.ends_with(';') {
            return i;
        }
    }
    lines.len()
}

fn count_python_class_bools(lines: &[&str], start: usize) -> (usize, usize) {
    let base_indent = lines[start].len() - lines[start].trim_start().len();
    let mut bool_count = 0usize;
    let mut skip_indent: Option<usize> = None;
    let mut in_docstring: Option<&str> = None;
    let mut j = start + 1;
    while j < lines.len() {
        let raw = lines[j];
        let t = raw.trim();
        let indent = raw.len() - raw.trim_start().len();
        if t.is_empty() {
            j += 1;
            continue;
        }
        if indent <= base_indent {
            break;
        }
        if let Some(delim) = in_docstring {
            if t.contains(delim) {
                in_docstring = None;
            }
            j += 1;
            continue;
        }
        if let Some(si) = skip_indent {
            if indent > si {
                j += 1;
                continue;
            }
            skip_indent = None;
        }
        if t.starts_with("def ") || t.starts_with("async def ") || t.starts_with("class ") {
            skip_indent = Some(indent);
            j += 1;
            continue;
        }
        if let Some(delim) = ["\"\"\"", "'''"].iter().copied().find(|d| t.starts_with(d)) {
            if t.matches(delim).count() < 2 {
                in_docstring = Some(delim);
            }
            j += 1;
            continue;
        }
        if is_bool_field_line(t, "py") {
            bool_count += 1;
        }
        j += 1;
    }
    (bool_count, j)
}

fn count_inline_bools(trimmed: &str, ext: &str) -> usize {
    let Some((_, rest)) = trimmed.split_once('{') else {
        return 0;
    };
    let Some((inner, _)) = rest.rsplit_once('}') else {
        return 0;
    };
    inner
        .split([',', ';'])
        .filter(|part| is_bool_field_line(part.trim(), ext))
        .count()
}

fn push_implicit_sm_finding(
    rel: &str,
    line: usize,
    symbol: String,
    bool_count: usize,
    out: &mut Vec<SlopFinding>,
) {
    if bool_count < 4 {
        return;
    }
    let states = 1usize
        .checked_shl(u32::try_from(bool_count).unwrap_or(63))
        .unwrap_or(usize::MAX);
    out.push(SlopFinding {
        kind: "implicit_state_machine".into(),
        path: rel.into(),
        line,
        symbol: Some(symbol),
        detail: format!(
            "type has {bool_count} boolean fields (up to {states} implicit states); consider an explicit enum/state machine"
        ),
        win_size: "medium",
        risk: "medium",
        defender_verdict: DefenderVerdict::NeedsManualProof,
        defender_refs: Vec::new(),
    });
}

pub(super) fn detect_implicit_state_machines(
    rel: &str,
    lines: &[&str],
    out: &mut Vec<SlopFinding>,
) {
    let ext = Path::new(rel)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if ext == "rs" && trimmed.starts_with("#[cfg(test)]") {
            i = skip_rust_cfg_test_item(lines, i);
            continue;
        }
        let Some((name, is_py)) = parse_type_decl(trimmed, &ext) else {
            i += 1;
            continue;
        };
        let decl_line = i + 1;
        let (bool_count, next_i) = if is_py {
            count_python_class_bools(lines, i)
        } else {
            let mut depth = brace_delta(trimmed);
            if depth == 0 && trimmed.contains('{') && trimmed.contains('}') {
                (count_inline_bools(trimmed, &ext), i + 1)
            } else {
                let mut count = 0usize;
                let mut j = i + 1;
                while j < lines.len() && depth > 0 {
                    let t = lines[j].trim();
                    if depth == 1 && is_bool_field_line(t, &ext) {
                        count += 1;
                    }
                    depth += brace_delta(t);
                    j += 1;
                }
                (count, j)
            }
        };
        i = next_i;
        push_implicit_sm_finding(rel, decl_line, name, bool_count, out);
    }
}
