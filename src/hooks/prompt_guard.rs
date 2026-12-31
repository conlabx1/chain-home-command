use crate::config::PromptGuardConfig;
use regex::Regex;
use serde_json::Value;
use std::{collections::BTreeSet, sync::LazyLock};

const PROMPT_KEYS: [&str; 5] = ["prompt", "user_prompt", "message", "input", "text"];

struct SecretDetector {
    category: &'static str,
    regex: Regex,
}

static BUILTIN_DETECTORS: LazyLock<Vec<SecretDetector>> = LazyLock::new(|| {
    let specs: [(&'static str, &'static str); 6] = [
        (
            "GitHub token",
            r"(?:^|[^A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{30,})(?:[^A-Za-z0-9_]|$)",
        ),
        (
            "Slack token",
            r"(?:^|[^A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{20,}(?:[^A-Za-z0-9_-]|$)",
        ),
        (
            "API secret key",
            r"(?:^|[^A-Za-z0-9_-])sk-(?:proj-|ant-api\d+-|live_|test_)?[A-Za-z0-9_-]{32,}(?:[^A-Za-z0-9_-]|$)",
        ),
        (
            "AWS access key ID",
            r"(?:^|[^A-Za-z0-9_])(?:A[KS]IA)[A-Z0-9]{16}(?:[^A-Za-z0-9_]|$)",
        ),
        (
            "PEM private key",
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----",
        ),
        (
            "JWT token",
            r"(?:^|[^A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:[^A-Za-z0-9_-]|$)",
        ),
    ];
    specs
        .into_iter()
        .map(|(category, pattern)| SecretDetector {
            category,
            regex: Regex::new(pattern)
                .unwrap_or_else(|e| panic!("invalid builtin secret regex for {category}: {e}")),
        })
        .collect()
});

fn luhn_valid(digits: &[u8]) -> bool {
    if !(13..=19).contains(&digits.len()) || digits.iter().all(|&d| d == 0) {
        return false;
    }
    let mut sum = 0u32;
    for (idx, &d) in digits.iter().rev().enumerate() {
        let mut val = u32::from(d);
        if idx % 2 == 1 {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
    }
    sum.is_multiple_of(10)
}

fn contains_luhn_credit_card(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut groups: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            groups.push((start, i));
        } else {
            i += 1;
        }
    }

    for start_idx in 0..groups.len() {
        let (g_start, g_end) = groups[start_idx];
        if g_start > 0 && bytes[g_start - 1].is_ascii_alphanumeric() {
            continue;
        }

        // Single contiguous digit sequence.
        let single_len = g_end - g_start;
        if (13..=19).contains(&single_len)
            && (g_end == bytes.len() || !bytes[g_end].is_ascii_alphanumeric())
        {
            let digits: Vec<u8> = bytes[g_start..g_end].iter().map(|b| b - b'0').collect();
            if luhn_valid(&digits) {
                return true;
            }
        }

        // Separated digit groups using single ' ' or '-' separator.
        if start_idx + 1 >= groups.len() {
            continue;
        }
        let next_start = groups[start_idx + 1].0;
        if next_start != g_end + 1 {
            continue;
        }
        let sep = bytes[g_end];
        if sep != b' ' && sep != b'-' {
            continue;
        }
        if start_idx > 0 {
            let prev_end = groups[start_idx - 1].1;
            if g_start == prev_end + 1 && bytes[prev_end] == sep {
                continue;
            }
        }

        let mut digits = Vec::with_capacity(20);
        let mut group_count = 0usize;
        let mut max_group_len = 0usize;
        let mut end_idx = start_idx;
        loop {
            let (s, e) = groups[end_idx];
            let len = e - s;
            if digits.len() + len > 19 {
                break;
            }
            digits.extend(bytes[s..e].iter().map(|b| b - b'0'));
            group_count += 1;
            max_group_len = max_group_len.max(len);
            let bounded_end = e == bytes.len() || !bytes[e].is_ascii_alphanumeric();
            let more_same_sep =
                end_idx + 1 < groups.len() && groups[end_idx + 1].0 == e + 1 && bytes[e] == sep;
            if !more_same_sep {
                if bounded_end
                    && (2..=5).contains(&group_count)
                    && max_group_len >= 3
                    && (13..=19).contains(&digits.len())
                    && luhn_valid(&digits)
                {
                    return true;
                }
                break;
            }
            end_idx += 1;
        }
    }
    false
}

fn scan_text(text: &str, cfg: &PromptGuardConfig, out: &mut BTreeSet<String>) {
    if text.is_empty() {
        return;
    }
    for detector in BUILTIN_DETECTORS.iter() {
        if detector.regex.is_match(text) {
            out.insert(detector.category.to_owned());
        }
    }
    if contains_luhn_credit_card(text) {
        out.insert("Credit card number".to_owned());
    }
    for (idx, pattern) in cfg.extra_patterns.iter().enumerate() {
        if pattern.is_empty() || pattern.len() > 256 {
            continue;
        }
        if let Ok(re) = Regex::new(pattern) {
            if re.is_match(text) {
                out.insert(format!("Custom secret pattern #{}", idx + 1));
            }
        }
    }
}

pub(super) fn scan_prompt(payload: &Value, cfg: &PromptGuardConfig) -> Vec<String> {
    let mut categories = BTreeSet::new();
    for key in PROMPT_KEYS {
        if let Some(text) = payload.get(key).and_then(Value::as_str) {
            scan_text(text, cfg, &mut categories);
        }
    }
    categories.into_iter().collect()
}
