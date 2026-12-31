use crate::config::PromptGuardConfig;
use regex::Regex;
use serde_json::Value;
use std::{collections::BTreeSet, sync::LazyLock};

const PROMPT_KEYS: [&str; 8] = [
    "prompt",
    "user_prompt",
    "message",
    "messages",
    "input",
    "text",
    "content",
    "parts",
];

const SKIP_METADATA_KEYS: [&str; 10] = [
    "cwd",
    "session_id",
    "conversation_id",
    "conversationId",
    "workspace_roots",
    "workspacePaths",
    "model",
    "hook_event_name",
    "transcript_path",
    "transcriptPath",
];

const MAX_SCAN_DEPTH: usize = 8;
const MAX_SCAN_STRINGS: usize = 256;
const INVALID_PATTERN_CATEGORY: &str = "Invalid secret pattern config";
const SCAN_LIMIT_CATEGORY: &str = "Scan limit exceeded";

struct SecretDetector {
    category: &'static str,
    regex: Regex,
}

static BUILTIN_DETECTORS: LazyLock<Vec<SecretDetector>> = LazyLock::new(|| {
    let specs: [(&'static str, &'static str); 7] = [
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
            "Stripe secret key",
            r"(?:^|[^A-Za-z0-9_-])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{24,}(?:[^A-Za-z0-9_-]|$)",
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

struct CompiledExtras {
    patterns: Vec<(usize, Regex)>,
    has_invalid: bool,
}

fn compile_extra_patterns(cfg: &PromptGuardConfig) -> CompiledExtras {
    let mut patterns = Vec::with_capacity(cfg.extra_patterns.len());
    let mut has_invalid = false;
    for (idx, pattern) in cfg.extra_patterns.iter().enumerate() {
        if pattern.is_empty() || pattern.len() > 256 {
            has_invalid = true;
            continue;
        }
        match Regex::new(pattern) {
            Ok(re) => patterns.push((idx + 1, re)),
            Err(_) => has_invalid = true,
        }
    }
    CompiledExtras {
        patterns,
        has_invalid,
    }
}

fn prefix_num(digits: &[u8], len: usize) -> Option<u32> {
    let prefix = digits.get(..len)?;
    let mut value = 0u32;
    for &d in prefix {
        value = value * 10 + u32::from(d);
    }
    Some(value)
}

fn is_valid_card_iin_and_length(digits: &[u8]) -> bool {
    let len = digits.len();
    let (Some(p1), Some(p2), Some(p3), Some(p4)) = (
        prefix_num(digits, 1),
        prefix_num(digits, 2),
        prefix_num(digits, 3),
        prefix_num(digits, 4),
    ) else {
        return false;
    };
    // Visa: starts with 4, len 13, 16, or 19
    if p1 == 4 && matches!(len, 13 | 16 | 19) {
        return true;
    }
    // Mastercard: 51..=55 or 2221..=2720, len 16
    if len == 16 && ((51..=55).contains(&p2) || (2221..=2720).contains(&p4)) {
        return true;
    }
    // Amex: 34 or 37, len 15
    if len == 15 && matches!(p2, 34 | 37) {
        return true;
    }
    // Discover: 6011, 65, or 644..=649, len 16 or 19
    if matches!(len, 16 | 19) && (p4 == 6011 || p2 == 65 || (644..=649).contains(&p3)) {
        return true;
    }
    // JCB: 3528..=3589, len 16
    if len == 16 && (3528..=3589).contains(&p4) {
        return true;
    }
    // Diners: 300..=305, 36, or 38..=39, len 14 or 16
    if matches!(len, 14 | 16) && ((300..=305).contains(&p3) || p2 == 36 || (38..=39).contains(&p2))
    {
        return true;
    }
    false
}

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

fn is_valid_credit_card(digits: &[u8]) -> bool {
    is_valid_card_iin_and_length(digits) && luhn_valid(digits)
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
            if is_valid_credit_card(&digits) {
                return true;
            }
        }

        // Separated digit groups normalizing ' ', '-', '_' separators.
        let mut digits = Vec::with_capacity(20);
        let mut group_count = 0usize;
        let mut max_group_len = 0usize;
        let mut end_idx = start_idx;
        while end_idx < groups.len() && group_count < 5 {
            let (s, e) = groups[end_idx];
            let len = e - s;
            if digits.len() + len > 19 {
                break;
            }
            digits.extend(bytes[s..e].iter().map(|b| b - b'0'));
            group_count += 1;
            max_group_len = max_group_len.max(len);

            let bounded_end = e == bytes.len() || !bytes[e].is_ascii_alphanumeric();
            if bounded_end
                && (2..=5).contains(&group_count)
                && max_group_len >= 3
                && (13..=19).contains(&digits.len())
                && is_valid_credit_card(&digits)
            {
                return true;
            }

            let Some(&(next_start, _)) = groups.get(end_idx + 1) else {
                break;
            };
            let gap = &bytes[e..next_start];
            let valid_sep = (1..=3).contains(&gap.len())
                && gap.iter().all(|&b| matches!(b, b' ' | b'-' | b'_'));
            if !valid_sep {
                break;
            }
            end_idx += 1;
        }
    }
    false
}

fn scan_text_compiled(text: &str, extras: &CompiledExtras, out: &mut BTreeSet<String>) {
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
    for (one_based, re) in &extras.patterns {
        if re.is_match(text) {
            out.insert(format!("Custom secret pattern #{one_based}"));
        }
    }
}

fn walk_prompt_value(
    val: &Value,
    depth: usize,
    scanned: &mut usize,
    extras: &CompiledExtras,
    out: &mut BTreeSet<String>,
) {
    if depth > MAX_SCAN_DEPTH {
        out.insert(SCAN_LIMIT_CATEGORY.to_owned());
        return;
    }
    match val {
        Value::String(text) => {
            if *scanned >= MAX_SCAN_STRINGS {
                out.insert(SCAN_LIMIT_CATEGORY.to_owned());
                return;
            }
            *scanned += 1;
            scan_text_compiled(text, extras, out);
        }
        Value::Array(items) => {
            for item in items {
                walk_prompt_value(item, depth + 1, scanned, extras, out);
                if out.contains(SCAN_LIMIT_CATEGORY) {
                    return;
                }
            }
        }
        Value::Object(map) => {
            for (key, child) in map {
                if depth == 0 && SKIP_METADATA_KEYS.contains(&key.as_str()) {
                    continue;
                }
                walk_prompt_value(child, depth + 1, scanned, extras, out);
                if out.contains(SCAN_LIMIT_CATEGORY) {
                    return;
                }
            }
        }
        _ => {}
    }
}

pub(crate) fn scan_prompt_text(text: &str, cfg: &PromptGuardConfig) -> Vec<String> {
    let extras = compile_extra_patterns(cfg);
    let mut categories = BTreeSet::new();
    if extras.has_invalid {
        categories.insert(INVALID_PATTERN_CATEGORY.to_owned());
    }
    scan_text_compiled(text, &extras, &mut categories);
    categories.into_iter().collect()
}

pub(super) fn scan_prompt(payload: &Value, cfg: &PromptGuardConfig) -> Vec<String> {
    if let Value::String(text) = payload {
        return scan_prompt_text(text, cfg);
    }
    let extras = compile_extra_patterns(cfg);
    let mut categories = BTreeSet::new();
    if extras.has_invalid {
        categories.insert(INVALID_PATTERN_CATEGORY.to_owned());
    }
    let mut scanned = 0usize;
    if let Some(obj) = payload.as_object() {
        for key in PROMPT_KEYS {
            if let Some(val) = obj.get(key) {
                walk_prompt_value(val, 1, &mut scanned, &extras, &mut categories);
                if categories.contains(SCAN_LIMIT_CATEGORY) {
                    break;
                }
            }
        }
    }
    categories.into_iter().collect()
}
