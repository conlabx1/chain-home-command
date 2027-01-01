use crate::child_env::PROVIDER_KEYS;
use regex::Regex;
use std::{borrow::Cow, env, sync::LazyLock};

const MAX_ENV_SECRETS: usize = 256;
const MIN_SECRET_LEN: usize = 8;
pub(super) const MAX_REASON_CHARS: usize = 120;

const SECRET_SUFFIXES: [&str; 7] = [
    "_API_KEY",
    "_ACCESS_KEY",
    "_SECRET",
    "_TOKEN",
    "_PASSWORD",
    "_CREDENTIAL",
    "_CREDENTIALS",
];

fn is_secret_env_key(key: &str) -> bool {
    if PROVIDER_KEYS.iter().any(|k| k.eq_ignore_ascii_case(key)) {
        return true;
    }
    let upper = key.to_ascii_uppercase();
    upper == "DATABASE_URL"
        || upper.ends_with("_DATABASE_URL")
        || SECRET_SUFFIXES.iter().any(|suf| upper.ends_with(suf))
}

pub(super) fn collect_env_secrets(vars: impl IntoIterator<Item = (String, String)>) -> Vec<String> {
    let mut secrets: Vec<String> = vars
        .into_iter()
        .filter(|(key, val)| val.len() >= MIN_SECRET_LEN && is_secret_env_key(key))
        .map(|(_, val)| val)
        .collect();
    sort_secrets(&mut secrets);
    secrets.truncate(MAX_ENV_SECRETS);
    secrets
}

pub(super) fn env_secrets() -> Vec<String> {
    collect_env_secrets(env::vars())
}

static TOKEN_PATTERNS: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"sk[-]ant-[A-Za-z0-9_-]{12,}",
        r"|sk-[A-Za-z0-9_-]{20,}",
        r"|gh[p]_[A-Za-z0-9]{20,}",
        r"|github_pat_[A-Za-z0-9_]{20,}",
        r"|AK[I]A[0-9A-Z]{16}",
        r"|xox[baprs]-[A-Za-z0-9-]{10,}",
        r"|AIza[0-9A-Za-z_-]{20,}"
    ))
    .ok()
});

fn sort_secrets(secrets: &mut Vec<String>) {
    secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    secrets.dedup();
}

pub(super) fn redactor(mut secrets: Vec<String>) -> impl Fn(String) -> String {
    sort_secrets(&mut secrets);
    move |mut s| {
        for key in secrets.iter().filter(|k| !k.is_empty()) {
            s = s.replace(key, "[REDACTED]");
        }
        if let Some(re) = TOKEN_PATTERNS.as_ref() {
            s = re.replace_all(&s, "[REDACTED]").into_owned();
        }
        s
    }
}

pub(crate) fn redact_text(text: &str) -> String {
    redactor(env_secrets())(text.to_owned())
}

fn redact_ignoring_sentinel(text: &str, mut secrets: Vec<String>, sentinel: char) -> String {
    sort_secrets(&mut secrets);
    // Match without terminal boundaries, then replace spans in the original UTF-8 text.
    let mut plain = String::with_capacity(text.len());
    let mut map = Vec::new();
    for (orig_start, ch) in text.char_indices() {
        if ch != sentinel {
            let plain_start = plain.len();
            plain.push(ch);
            map.push((
                plain_start,
                plain.len(),
                orig_start,
                orig_start + ch.len_utf8(),
            ));
        }
    }
    let mut spans = Vec::new();
    let mut record = |start: usize, end: usize| {
        if start < end {
            if let (Ok(i), Ok(j)) = (
                map.binary_search_by_key(&start, |entry| entry.0),
                map.binary_search_by_key(&end, |entry| entry.1),
            ) {
                spans.push((map[i].2, map[j].3));
            }
        }
    };
    for key in secrets.iter().filter(|key| !key.is_empty()) {
        for (start, matched) in plain.match_indices(key.as_str()) {
            record(start, start + matched.len());
        }
    }
    if let Some(re) = TOKEN_PATTERNS.as_ref() {
        for m in re.find_iter(&plain) {
            record(m.start(), m.end());
        }
    }

    spans.sort_unstable();
    let mut out = String::with_capacity(text.len());
    let mut last_end = 0;
    for (start, end) in spans {
        if last_end == 0 || start > last_end {
            let Some(gap) = text.get(last_end..start) else {
                return "[REDACTED]".into();
            };
            out.push_str(gap);
            out.push_str("[REDACTED]");
        }
        last_end = last_end.max(end);
    }
    let Some(tail) = text.get(last_end..) else {
        return "[REDACTED]".into();
    };
    out.push_str(tail);
    out
}

fn strip_absolute_paths(text: &str) -> String {
    static WIN_PATH: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"[A-Za-z]:\\[^\s:'\x22(),]+").ok());
    static UNIX_PATH: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(
            r"(?P<prefix>^|[\s:'\x22(=`\[,;{<\]}>|\\~])/(?:[^/\s:'\x22(),]+/)+[^\s:'\x22(),]*",
        )
        .ok()
    });
    let (Some(win), Some(unix)) = (&*WIN_PATH, &*UNIX_PATH) else {
        return "<path>".into();
    };
    let text = win.replace_all(text, "<path>");
    unix.replace_all(&text, |caps: &regex::Captures<'_>| {
        let suffix = if caps[0].ends_with("=[REDACTED]") {
            "=[REDACTED]"
        } else {
            ""
        };
        format!("{}<path>{suffix}", &caps["prefix"])
    })
    .into_owned()
}

fn starts_like_abs_path(s: &str) -> bool {
    let s = s.trim_start_matches([
        '\'', '"', '(', '=', ':', '`', '[', ',', ';', '{', '<', ']', '}', '>', '|', '~',
    ]);
    let bytes = s.as_bytes();
    s.starts_with('/')
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/'))
}

// Preserve a boundary before a new path, but reassemble split paths and secrets.
fn rejoin_ansi_boundaries(token: &str) -> String {
    let mut parts = token.split('\x1f').filter(|part| !part.is_empty());
    let Some(first) = parts.next() else {
        return String::new();
    };
    let mut out = first.to_owned();
    let mut in_path = starts_like_abs_path(first);
    for part in parts {
        if !in_path && starts_like_abs_path(part) {
            out.push(' ');
            in_path = true;
        }
        out.push_str(part);
    }
    out
}

pub(in crate::runner) fn sanitize_reason(raw: &str) -> String {
    sanitize_reason_with_secrets(raw, env_secrets())
}

pub(in crate::runner) fn sanitize_reason_with_secrets(raw: &str, secrets: Vec<String>) -> String {
    static ANSI_SEQ: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?:\x1b\[|\x9b)[0-9:;<=>?]*[ -/]*[@-~]",
            r"|\x1b[ -/]+[0-~]",
            r"|\x1b[0-9A-OQ-WYZa-z=>]",
        ))
        .ok()
    });
    static ANSI_STR: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?:\x1b\]|\x9d|\x1b[PX^_]|[\x90\x98\x9e\x9f])",
            r"[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)",
        ))
        .ok()
    });
    static ANSI_END: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f]").ok());
    let (Some(seq), Some(ctrl), Some(end)) = (&*ANSI_SEQ, &*ANSI_STR, &*ANSI_END) else {
        return "<redacted>".into();
    };
    // Handle ASCII separately because the shared filter also removes ESC and BEL.
    let precleaned: String = raw
        .chars()
        .filter(|&c| {
            let b = c as u32;
            !(b == 0x7f
                || (b < 0x20 && !c.is_whitespace() && !matches!(b, 0x07 | 0x18 | 0x1a | 0x1b))
                || (!c.is_ascii() && crate::hooks::prompt_guard::is_invisible_or_format_char(c)))
        })
        .collect();
    let mut stripped = seq.replace_all(&precleaned, "\x1f").into_owned();
    for _ in 0..4 {
        match ctrl.replace_all(&stripped, "\x1f") {
            Cow::Borrowed(_) => break,
            Cow::Owned(next) => stripped = next,
        }
    }
    if let Some(m) = end.find(&stripped) {
        stripped.truncate(m.start());
    }
    let mut stripped = seq.replace_all(&stripped, "\x1f").into_owned();
    stripped.retain(|c| {
        c == '\x1f'
            || c.is_whitespace()
            || !(c.is_control() || crate::hooks::prompt_guard::is_invisible_or_format_char(c))
    });
    let with_sentinels = stripped
        .split_whitespace()
        .filter(|token| !token.chars().all(|c| c == '\x1f'))
        .collect::<Vec<_>>()
        .join(" ");
    let redacted = redact_ignoring_sentinel(&with_sentinels, secrets, '\x1f');
    let mut collapsed = redacted
        .split_whitespace()
        .map(rejoin_ansi_boundaries)
        .filter(|token| !token.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    collapsed.retain(|c| {
        !(c.is_control() || crate::hooks::prompt_guard::is_invisible_or_format_char(c))
    });
    strip_absolute_paths(&collapsed)
        .chars()
        .take(MAX_REASON_CHARS)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_env_secrets_exceeds_old_cap_and_matches_all_suffixes() {
        let mut vars = Vec::new();
        for i in 0..45 {
            vars.push((
                format!("SVC_{i:02}_API_KEY"),
                format!("secret-val-{i:04}-xyz"),
            ));
        }
        vars.extend([
            ("AWS_ACCESS_KEY".into(), "access-value-1234".into()),
            ("DB_PASSWORD".into(), "hunter2-password".into()),
            ("APP_CREDENTIAL".into(), "cred-single-1234".into()),
            ("GCP_CREDENTIALS".into(), "creds-plural-1234".into()),
            ("DATABASE_URL".into(), "postgres://user:pass@host/db".into()),
            ("SHORT_TOKEN".into(), "1234567".into()),
            ("UNRELATED_VAR".into(), "not-a-secret-value".into()),
        ]);
        let collected = collect_env_secrets(vars);
        assert_eq!(collected.len(), 50);
        assert!(collected.contains(&"postgres://user:pass@host/db".to_owned()));
        assert!(collected.contains(&"access-value-1234".to_owned()));
        assert!(collected.contains(&"hunter2-password".to_owned()));
        assert!(collected.contains(&"cred-single-1234".to_owned()));
        assert!(collected.contains(&"creds-plural-1234".to_owned()));
        assert!(!collected.contains(&"1234567".to_owned()));
        assert!(!collected.contains(&"not-a-secret-value".to_owned()));
        assert_eq!(collected[0], "postgres://user:pass@host/db");
    }

    #[test]
    fn redactor_masks_known_token_prefixes_without_env() {
        let redact = redactor(Vec::new());
        let samples = [
            concat!("sk-", "ant-api03-abcdefgh123456"),
            "sk-proj-1234567890abcdefghij",
            concat!("ghp", "_1234567890abcdefghij"),
            "github_pat_1234567890_abcdefghij",
            concat!("AK", "IAIOSFODNN7EXAMPLE"),
            "xoxb-1234567890-abcdef",
            "AIzaSyD1234567890abcdefghij",
        ];
        for token in samples {
            let out = redact(format!("leaked {token} end"));
            assert_eq!(out, "leaked [REDACTED] end", "failed for {token}");
        }
    }
}
