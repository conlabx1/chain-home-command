use regex::Regex;
use std::{io, sync::LazyLock};

pub(crate) struct ProofRules {
    lean: &'static Regex,
    kani: &'static Regex,
    tla: &'static Regex,
    cfg: &'static Regex,
}

fn strip_line_comment(line: &str, marker: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.char_indices().peekable();
    let mut quoted = false;
    let first = marker.chars().next();
    while let Some((i, c)) = chars.next() {
        if quoted {
            out.push(' ');
            if c == '\\' {
                chars.next();
            } else if c == '"' {
                quoted = false;
            }
            continue;
        }
        if c == '\'' {
            if let Some(after) = skip_char_literal(&line[i..]) {
                for _ in 0..after.saturating_sub(1) {
                    chars.next();
                }
                out.push(' ');
                continue;
            }
        }
        if c == '"' {
            quoted = true;
            out.push(' ');
            continue;
        }
        if Some(c) == first && line[i..].starts_with(marker) {
            break;
        }
        out.push(c);
    }
    out
}

fn skip_char_literal(rest: &str) -> Option<usize> {
    let mut chars = rest.chars();
    if chars.next() != Some('\'') {
        return None;
    }
    match chars.next()? {
        '\\' => {
            chars.next()?;
            (chars.next() == Some('\'')).then_some(4)
        }
        '\'' => None,
        _ => (chars.next() == Some('\'')).then_some(3),
    }
}

impl ProofRules {
    pub(crate) fn new() -> io::Result<Self> {
        static LEAN: LazyLock<Regex> = LazyLock::new(|| {
            super::built_in_regex(concat!(
                r"\b(sorry|admit|native_decide)\b|",
                r"^\s*(?:(?:private|protected|noncomputable|unsafe)\s+)*(axiom)\b"
            ))
        });
        static KANI: LazyLock<Regex> =
            LazyLock::new(|| super::built_in_regex(r"\bkani::assume\s*\(\s*false\s*\)"));
        static TLA: LazyLock<Regex> =
            LazyLock::new(|| super::built_in_regex(r"\bASSUME\s+FALSE\b"));
        static CFG: LazyLock<Regex> =
            LazyLock::new(|| super::built_in_regex(r"^\s*\\\*\s*INVARIANTS?\b"));
        Ok(Self {
            lean: &LEAN,
            kani: &KANI,
            tla: &TLA,
            cfg: &CFG,
        })
    }

    pub(crate) fn lean_violation<'a>(&self, line: &'a str) -> Option<&'a str> {
        let caps = self.lean.captures(line)?;
        caps.get(1).or_else(|| caps.get(2)).map(|m| m.as_str())
    }

    pub(crate) fn violation(&self, ext: &str, line: &str) -> bool {
        match ext {
            "lean" => self.lean.is_match(&strip_line_comment(line, "--")),
            "rs" => self.kani.is_match(&strip_line_comment(line, "//")),
            "tla" => self.tla.is_match(&strip_line_comment(line, r"\*")),
            "cfg" => self.cfg.is_match(line),
            _ => false,
        }
    }
}

// Lean block comments can nest and strings can span lines. Preserve line numbers and boundaries.
pub(super) fn lean_code(source: &str) -> String {
    let mut code = String::new();
    let mut depth = 0usize;
    let mut quoted = false;
    for line in source.lines() {
        let mut chars = line.char_indices().peekable();
        while let Some((i, c)) = chars.next() {
            if quoted {
                if c == '\\' {
                    chars.next();
                } else if c == '"' {
                    quoted = false;
                }
                continue;
            }
            if depth == 0 && c == '\'' {
                if let Some(len) = skip_char_literal(&line[i..]) {
                    for _ in 0..len.saturating_sub(1) {
                        chars.next();
                    }
                    code.push(' ');
                    continue;
                }
            }
            match (c, chars.peek().map(|(_, ch)| *ch)) {
                ('"', _) if depth == 0 => {
                    quoted = true;
                    code.push(' ');
                }
                ('-', Some('-')) if depth == 0 => break,
                ('/', Some('-')) => {
                    chars.next();
                    depth += 1;
                    code.push(' ');
                }
                ('-', Some('/')) if depth > 0 => {
                    chars.next();
                    depth -= 1;
                }
                _ if depth == 0 => code.push(c),
                _ => continue,
            }
        }
        code.push('\n');
    }
    code
}

// Strip Rust line/block comments and string literals while preserving line numbers.
pub(super) fn rust_code(source: &str) -> String {
    let mut code = String::with_capacity(source.len());
    let bytes = source.as_bytes();
    let mut i = 0;
    let mut depth = 0usize;
    while i < bytes.len() {
        if depth > 0 {
            if bytes[i] == b'\n' {
                code.push('\n');
            }
            if bytes[i..].starts_with(b"/*") {
                depth += 1;
                i += 2;
            } else if bytes[i..].starts_with(b"*/") {
                depth -= 1;
                i += 2;
                code.push(' ');
            } else {
                i += 1;
            }
            continue;
        }
        if bytes[i..].starts_with(b"//") {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i..].starts_with(b"/*") {
            depth = 1;
            i += 2;
            code.push(' ');
            continue;
        }
        if bytes[i] == b'r' {
            let mut hashes = 0usize;
            while i + 1 + hashes < bytes.len() && bytes[i + 1 + hashes] == b'#' {
                hashes += 1;
            }
            if i + 1 + hashes < bytes.len() && bytes[i + 1 + hashes] == b'"' {
                let end_marker = format!("\"{}", "#".repeat(hashes));
                i += 2 + hashes;
                code.push(' ');
                while i < bytes.len() && !bytes[i..].starts_with(end_marker.as_bytes()) {
                    if bytes[i] == b'\n' {
                        code.push('\n');
                    }
                    i += 1;
                }
                i = (i + end_marker.len()).min(bytes.len());
                continue;
            }
        }
        if bytes[i] == b'"' {
            i += 1;
            code.push(' ');
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                        code.push('\n');
                    }
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    if bytes[i] == b'\n' {
                        code.push('\n');
                    }
                    i += 1;
                }
            }
            continue;
        }
        if bytes[i] == b'\'' {
            if let Some(len) = source[i..]
                .is_char_boundary(0)
                .then(|| skip_char_literal(&source[i..]))
                .flatten()
            {
                i += source[i..]
                    .chars()
                    .take(len)
                    .map(char::len_utf8)
                    .sum::<usize>();
                code.push(' ');
                continue;
            }
        }
        let ch = source[i..].chars().next().unwrap_or(' ');
        code.push(ch);
        i += ch.len_utf8();
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lean_modifiers_and_keyword_matching() {
        let rules = ProofRules::new().unwrap();
        for line in [
            "private axiom bad : True",
            "protected axiom bad : True",
            "noncomputable axiom bad : True",
            "unsafe axiom bad : True",
            "private noncomputable axiom bad : True",
        ] {
            assert!(rules.violation("lean", line), "{line}");
            assert_eq!(rules.lean_violation(line), Some("axiom"));
        }
        let mixed = concat!("def axiom_name := sor", "ry");
        assert_eq!(rules.lean_violation(mixed), Some(concat!("sor", "ry")));
    }

    #[test]
    fn strings_and_char_literals_do_not_hide_violations() {
        let rules = ProofRules::new().unwrap();
        let rs_url = concat!(
            "let _ = \"https://example.invalid\"; kani::assume",
            "(false);"
        );
        assert!(rules.violation("rs", rs_url));
        assert!(rules.violation("rs", &rust_code(rs_url)));
        let rs_block = concat!("/* kani::assume", "(false) */\nfn ok() {}");
        assert!(!rust_code(rs_block)
            .lines()
            .any(|l| rules.violation("rs", l)));

        let lean_dash = concat!("let s := \"--\"; by sor", "ry");
        assert!(rules.violation("lean", lean_dash));
        assert!(lean_code(lean_dash)
            .lines()
            .any(|l| rules.violation("lean", l)));

        let lean_char = concat!("def q := '\"'; by sor", "ry");
        assert!(lean_code(lean_char)
            .lines()
            .any(|l| rules.violation("lean", l)));

        let lean_multi = concat!("def msg := \"line1\nsor", "ry\n\"; by sor", "ry");
        let parsed = lean_code(lean_multi);
        assert_eq!(
            parsed.lines().position(|l| rules.violation("lean", l)),
            Some(2)
        );
    }
}
