use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MutantCandidate {
    pub file: String,
    pub line: usize,
    pub operator: &'static str,
    pub original: String,
    pub mutated: String,
    pub original_line: String,
    pub mutated_line: String,
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_python_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".py") || lower.ends_with(".pyi")
}

fn is_rust_file(path: &str) -> bool {
    path.to_ascii_lowercase().ends_with(".rs")
}

fn is_hash_comment_lang(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".py")
        || lower.ends_with(".pyi")
        || lower.ends_with(".sh")
        || lower.ends_with(".bash")
        || lower.ends_with(".zsh")
        || lower.ends_with(".rb")
        || lower.ends_with(".pl")
        || lower.ends_with(".r")
}

fn skip_quoted(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == quote {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn try_skip_rust_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'r') {
        return None;
    }
    if start > 0 && is_ident_byte(bytes[start - 1]) {
        return None;
    }
    let mut i = start + 1;
    let mut hashes = 0usize;
    while i < bytes.len() && bytes[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    i += 1;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && bytes.get(i + 1 + matched) == Some(&b'#') {
                matched += 1;
            }
            if matched == hashes {
                return Some(i + 1 + hashes);
            }
        }
        i += 1;
    }
    Some(bytes.len())
}

fn try_skip_rust_char(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'\'') {
        return None;
    }
    let next = *bytes.get(start + 1)?;
    if next == b'\\' {
        let mut i = start + 2;
        if i < bytes.len() {
            i += 1;
        }
        while i < bytes.len() && i <= start + 12 {
            if bytes[i] == b'\'' {
                return Some(i + 1);
            }
            i += 1;
        }
        return None;
    }
    if bytes.get(start + 2) == Some(&b'\'') {
        return Some(start + 3);
    }
    None
}

fn match_cfg_test_attr(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'#') {
        return None;
    }
    let rest = std::str::from_utf8(&bytes[start + 1..]).ok()?;
    let rest = rest.trim_start_matches([' ', '\t']);
    let rest = rest.strip_prefix('[')?.trim_start_matches([' ', '\t']);
    let rest = rest.strip_prefix("cfg")?.trim_start_matches([' ', '\t']);
    let rest = rest.strip_prefix('(')?.trim_start_matches([' ', '\t']);
    let rest = rest.strip_prefix("test")?.trim_start_matches([' ', '\t']);
    let rest = rest.strip_prefix(')')?.trim_start_matches([' ', '\t']);
    let rest = rest.strip_prefix(']')?;
    Some(bytes.len() - rest.len())
}

pub(crate) fn rust_cfg_test_lines(source: &str) -> BTreeSet<usize> {
    let bytes = source.as_bytes();
    let mut lines = BTreeSet::new();
    let mut i = 0usize;
    let mut line_no = 1usize;
    let mut block_comment = 0usize;
    let mut in_cfg_test = false;
    let mut brace_depth = 0usize;
    let mut saw_brace = false;
    while i < bytes.len() {
        if in_cfg_test {
            lines.insert(line_no);
        }
        let b = bytes[i];
        if b == b'\n' {
            line_no += 1;
            i += 1;
            continue;
        }
        if block_comment > 0 {
            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                block_comment += 1;
                i += 2;
            } else if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
                block_comment -= 1;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            block_comment = 1;
            i += 2;
            continue;
        }
        if let Some(end) = try_skip_rust_raw_string(bytes, i) {
            line_no += bytes[i..end].iter().filter(|&&c| c == b'\n').count();
            i = end;
            continue;
        }
        if b == b'"' {
            let end = skip_quoted(bytes, i, b'"');
            line_no += bytes[i..end].iter().filter(|&&c| c == b'\n').count();
            i = end;
            continue;
        }
        if let Some(end) = try_skip_rust_char(bytes, i) {
            i = end;
            continue;
        }
        if !in_cfg_test {
            if let Some(end) = match_cfg_test_attr(bytes, i) {
                in_cfg_test = true;
                brace_depth = 0;
                saw_brace = false;
                lines.insert(line_no);
                i = end;
                continue;
            }
        } else {
            match b {
                b'{' => {
                    brace_depth += 1;
                    saw_brace = true;
                }
                b'}' => {
                    brace_depth = brace_depth.saturating_sub(1);
                    if saw_brace && brace_depth == 0 {
                        in_cfg_test = false;
                    }
                }
                b';' if !saw_brace => {
                    in_cfg_test = false;
                }
                _ => {}
            }
        }
        i += 1;
    }
    lines
}

fn is_comment_only_line(trimmed: &str, hash_comment: bool) -> bool {
    trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("<!--")
        || trimmed.starts_with("--")
        || (hash_comment && trimmed.starts_with('#'))
        || (!hash_comment && (trimmed.starts_with("#[") || trimmed.starts_with("#![")))
}

fn code_spans_in_line(
    line: &str,
    hash_comment: bool,
    is_rust: bool,
    in_block_comment: &mut bool,
) -> Vec<(usize, usize)> {
    let bytes = line.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0usize;
    let mut span_start: Option<usize> = None;
    let flush = |spans: &mut Vec<(usize, usize)>, start: &mut Option<usize>, end: usize| {
        if let Some(s) = start.take() {
            if s < end {
                spans.push((s, end));
            }
        }
    };
    while i < bytes.len() {
        if *in_block_comment {
            if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                *in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        let b = bytes[i];
        if !hash_comment && b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            flush(&mut spans, &mut span_start, i);
            break;
        }
        if hash_comment && b == b'#' {
            flush(&mut spans, &mut span_start, i);
            break;
        }
        if !hash_comment && b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            flush(&mut spans, &mut span_start, i);
            *in_block_comment = true;
            i += 2;
            continue;
        }
        if is_rust {
            if let Some(end) = try_skip_rust_raw_string(bytes, i) {
                flush(&mut spans, &mut span_start, i);
                i = end;
                continue;
            }
            if let Some(end) = try_skip_rust_char(bytes, i) {
                flush(&mut spans, &mut span_start, i);
                i = end;
                continue;
            }
        }
        if b == b'"' || b == b'`' || (!is_rust && b == b'\'') {
            flush(&mut spans, &mut span_start, i);
            i = skip_quoted(bytes, i, b);
            continue;
        }
        if span_start.is_none() {
            span_start = Some(i);
        }
        i += 1;
    }
    flush(&mut spans, &mut span_start, bytes.len());
    spans
}

fn word_before(bytes: &[u8], end: usize) -> Option<(usize, &str)> {
    if end == 0 || !is_ident_byte(bytes[end - 1]) {
        return None;
    }
    let mut start = end;
    while start > 0 && is_ident_byte(bytes[start - 1]) {
        start -= 1;
    }
    std::str::from_utf8(&bytes[start..end])
        .ok()
        .map(|w| (start, w))
}

fn is_generic_decl_keyword(word: &str) -> bool {
    matches!(
        word,
        "fn" | "fun"
            | "func"
            | "struct"
            | "enum"
            | "trait"
            | "impl"
            | "type"
            | "class"
            | "interface"
            | "protocol"
            | "actor"
            | "record"
            | "extends"
            | "implements"
            | "new"
            | "as"
            | "is"
            | "where"
    )
}

fn is_generic_open_context(bytes: &[u8], pos: usize) -> bool {
    if pos >= 2 && &bytes[pos - 2..pos] == b"::" {
        return true;
    }
    if bytes.get(pos + 1) == Some(&b'\'') {
        return true;
    }
    if let Some((word_start, word)) = word_before(bytes, pos) {
        if word.bytes().next().is_some_and(|c| c.is_ascii_uppercase())
            || is_generic_decl_keyword(word)
        {
            return true;
        }
        let mut prev_end = word_start;
        while prev_end > 0 && bytes[prev_end - 1].is_ascii_whitespace() {
            prev_end -= 1;
        }
        if let Some((_, prev_word)) = word_before(bytes, prev_end) {
            if is_generic_decl_keyword(prev_word) {
                return true;
            }
        }
        if prev_end > 0 && matches!(bytes[prev_end - 1], b':' | b'.') {
            return true;
        }
        if prev_end >= 2 && &bytes[prev_end - 2..prev_end] == b"->" {
            return true;
        }
    }
    let mut ws = pos;
    while ws > 0 && bytes[ws - 1].is_ascii_whitespace() {
        ws -= 1;
    }
    if let Some((_, prev_word)) = word_before(bytes, ws) {
        if matches!(prev_word, "fun" | "impl" | "fn" | "where" | "include")
            && bytes
                .get(pos + 1)
                .is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_')
        {
            return true;
        }
    }
    false
}

fn find_matching_generic_close(bytes: &[u8], is_code: &[bool], open: usize) -> Option<Vec<usize>> {
    let mut depth = 0usize;
    let mut angles = Vec::new();
    let mut i = open;
    while i < bytes.len() {
        if !is_code[i] {
            i += 1;
            continue;
        }
        let b = bytes[i];
        if matches!(b, b';' | b'{' | b'}') {
            return None;
        }
        if matches!(b, b'&' | b'|') && bytes.get(i + 1) == Some(&b) {
            return None;
        }
        if (b == b'=' || b == b'!') && bytes.get(i + 1) == Some(&b'=') {
            return None;
        }
        if (b == b'-' || b == b'=') && bytes.get(i + 1) == Some(&b'>') {
            i += 2;
            continue;
        }
        if b == b'<' {
            depth += 1;
            angles.push(i);
        } else if b == b'>' {
            angles.push(i);
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(angles);
            }
        }
        i += 1;
    }
    None
}

fn generic_angle_mask(line: &str, spans: &[(usize, usize)]) -> Vec<bool> {
    let bytes = line.as_bytes();
    let mut is_code = vec![false; bytes.len()];
    for &(s, e) in spans {
        for flag in &mut is_code[s..e] {
            *flag = true;
        }
    }
    let mut mask = vec![false; bytes.len()];
    for i in 0..bytes.len() {
        if !is_code[i] || mask[i] || bytes[i] != b'<' {
            continue;
        }
        if bytes.get(i + 1).is_some_and(|&c| c == b'=' || c == b'<') {
            continue;
        }
        if !is_generic_open_context(bytes, i) {
            continue;
        }
        if let Some(angles) = find_matching_generic_close(bytes, &is_code, i) {
            for idx in angles {
                mask[idx] = true;
            }
        } else {
            mask[i] = true;
        }
    }
    mask
}

fn push_mutant(
    out: &mut Vec<MutantCandidate>,
    file: &str,
    line_no: usize,
    line: &str,
    operator: &'static str,
    range: (usize, usize),
    replacement: &str,
) {
    let (Some(prefix), Some(suffix)) = (line.get(..range.0), line.get(range.1..)) else {
        return;
    };
    let mut mutated_line = String::with_capacity(line.len() + replacement.len());
    mutated_line.push_str(prefix);
    mutated_line.push_str(replacement);
    mutated_line.push_str(suffix);
    if mutated_line == line {
        return;
    }
    out.push(MutantCandidate {
        file: file.to_owned(),
        line: line_no,
        operator,
        original: line.trim().to_owned(),
        mutated: mutated_line.trim().to_owned(),
        original_line: line.to_owned(),
        mutated_line,
    });
}

fn collect_eq_and_cmp(
    file: &str,
    line_no: usize,
    line: &str,
    span: (usize, usize),
    generic_mask: &[bool],
    out: &mut Vec<MutantCandidate>,
) {
    let bytes = line.as_bytes();
    let (start, end) = span;
    let mut i = start;
    while i < end {
        let rest = &bytes[i..end];
        if rest.starts_with(b"===") {
            push_mutant(out, file, line_no, line, "eq_flip", (i, i + 3), "!==");
            i += 3;
        } else if rest.starts_with(b"!==") {
            push_mutant(out, file, line_no, line, "eq_flip", (i, i + 3), "===");
            i += 3;
        } else if rest.starts_with(b"==") {
            push_mutant(out, file, line_no, line, "eq_flip", (i, i + 2), "!=");
            i += 2;
        } else if rest.starts_with(b"!=") {
            push_mutant(out, file, line_no, line, "eq_flip", (i, i + 2), "==");
            i += 2;
        } else if rest.starts_with(b"<=>") {
            i += 3;
        } else if rest.starts_with(b"<=") {
            push_mutant(out, file, line_no, line, "cmp_boundary", (i, i + 2), "<");
            i += 2;
        } else if rest.starts_with(b">=") {
            push_mutant(out, file, line_no, line, "cmp_boundary", (i, i + 2), ">");
            i += 2;
        } else if rest.starts_with(b"<<")
            || rest.starts_with(b">>")
            || rest.starts_with(b"->")
            || rest.starts_with(b"=>")
            || rest.starts_with(b"<-")
            || rest.starts_with(b"<>")
        {
            i += 2;
        } else if bytes[i] == b'<' && !generic_mask[i] {
            push_mutant(out, file, line_no, line, "cmp_boundary", (i, i + 1), "<=");
            i += 1;
        } else if bytes[i] == b'>' && !generic_mask[i] {
            push_mutant(out, file, line_no, line, "cmp_boundary", (i, i + 1), ">=");
            i += 1;
        } else {
            i += 1;
        }
    }
}

fn mutate_keyword(
    file: &str,
    line_no: usize,
    line: &str,
    word_range: (usize, usize),
    span_end: usize,
    is_python: bool,
    out: &mut Vec<MutantCandidate>,
) {
    let bytes = line.as_bytes();
    let (word_start, word_end) = word_range;
    let preceded_by_member = (word_start > 0 && bytes[word_start - 1] == b'.')
        || (word_start >= 2 && &bytes[word_start - 2..word_start] == b"::");
    if preceded_by_member {
        return;
    }
    let Some(word) = line.get(word_start..word_end) else {
        return;
    };
    match word {
        "true" => push_mutant(out, file, line_no, line, "bool_flip", word_range, "false"),
        "false" => push_mutant(out, file, line_no, line, "bool_flip", word_range, "true"),
        "True" if is_python => {
            push_mutant(out, file, line_no, line, "bool_flip", word_range, "False")
        }
        "False" if is_python => {
            push_mutant(out, file, line_no, line, "bool_flip", word_range, "True")
        }
        "and" if is_python => push_mutant(out, file, line_no, line, "logic_flip", word_range, "or"),
        "or" if is_python => push_mutant(out, file, line_no, line, "logic_flip", word_range, "and"),
        "if" => {
            let mut j = word_end;
            while j < span_end && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            if j > word_end && j < span_end && bytes[j] == b'!' && bytes.get(j + 1) != Some(&b'=') {
                let Some(replacement) = line.get(word_start..j) else {
                    return;
                };
                push_mutant(
                    out,
                    file,
                    line_no,
                    line,
                    "guard_invert",
                    (word_start, j + 1),
                    replacement,
                );
            }
        }
        _ => {}
    }
}

fn collect_logic_bool_guard(
    file: &str,
    line_no: usize,
    line: &str,
    span: (usize, usize),
    is_python: bool,
    out: &mut Vec<MutantCandidate>,
) {
    let bytes = line.as_bytes();
    let (start, end) = span;
    let mut i = start;
    while i < end {
        let rest = &bytes[i..end];
        if rest.starts_with(b"&&") {
            push_mutant(out, file, line_no, line, "logic_flip", (i, i + 2), "||");
            i += 2;
        } else if rest.starts_with(b"||") {
            push_mutant(out, file, line_no, line, "logic_flip", (i, i + 2), "&&");
            i += 2;
        } else if is_ident_byte(bytes[i]) {
            let word_start = i;
            while i < end && is_ident_byte(bytes[i]) {
                i += 1;
            }
            mutate_keyword(file, line_no, line, (word_start, i), end, is_python, out);
        } else {
            i += 1;
        }
    }
}

pub fn generate_mutants_for_file(
    file: &str,
    source: &str,
    target_lines: Option<&BTreeSet<usize>>,
) -> Vec<MutantCandidate> {
    let is_rust = is_rust_file(file);
    let is_python = is_python_file(file);
    let hash_comment = is_hash_comment_lang(file);
    let cfg_test_lines = if is_rust {
        rust_cfg_test_lines(source)
    } else {
        BTreeSet::new()
    };
    let mut in_block_comment = false;
    let mut out = Vec::new();
    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let spans = code_spans_in_line(line, hash_comment, is_rust, &mut in_block_comment);
        if cfg_test_lines.contains(&line_no) {
            continue;
        }
        if let Some(targets) = target_lines {
            if !targets.contains(&line_no) {
                continue;
            }
        }
        let trimmed = line.trim();
        if is_comment_only_line(trimmed, hash_comment) || spans.is_empty() {
            continue;
        }
        let generic_mask = generic_angle_mask(line, &spans);
        for &span in &spans {
            collect_eq_and_cmp(file, line_no, line, span, &generic_mask, &mut out);
            collect_logic_bool_guard(file, line_no, line, span, is_python, &mut out);
        }
    }
    out
}

pub fn apply_line_mutation(source: &str, line_no: usize, mutated_line: &str) -> Option<String> {
    if line_no == 0 {
        return None;
    }
    let mut offset = 0usize;
    for (cur, segment) in (1usize..).zip(source.split_inclusive('\n')) {
        if cur == line_no {
            let ending = if segment.ends_with("\r\n") {
                "\r\n"
            } else if segment.ends_with('\n') {
                "\n"
            } else {
                ""
            };
            let (Some(before), Some(after)) =
                (source.get(..offset), source.get(offset + segment.len()..))
            else {
                return None;
            };
            let mut updated = String::with_capacity(source.len() + mutated_line.len());
            updated.push_str(before);
            updated.push_str(mutated_line);
            updated.push_str(ending);
            updated.push_str(after);
            return Some(updated);
        }
        offset += segment.len();
    }
    None
}
