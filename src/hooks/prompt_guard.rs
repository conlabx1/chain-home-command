use crate::config::PromptGuardConfig;
use regex::Regex;
use serde_json::Value;
use std::{collections::BTreeSet, sync::LazyLock};
use unicode_normalization::UnicodeNormalization;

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
const MAX_SCAN_BYTES: usize = 1_048_576;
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

pub(crate) fn is_invisible_or_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{0000}'..='\u{0008}'
            | '\u{000B}'..='\u{000C}'
            | '\u{000E}'..='\u{001F}'
            | '\u{007F}'
            | '\u{00AD}'
            | '\u{034F}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

fn detect_categories(text: &str, extras: &CompiledExtras, out: &mut BTreeSet<String>) {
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

#[derive(Default)]
struct ScanBudget {
    bytes: usize,
    keys: usize,
    values: usize,
}

fn scan_text_compiled(
    text: &str,
    budget: &mut ScanBudget,
    extras: &CompiledExtras,
    out: &mut BTreeSet<String>,
) {
    if text.len() > MAX_SCAN_BYTES - budget.bytes {
        out.insert(SCAN_LIMIT_CATEGORY.to_owned());
        return;
    }
    budget.bytes += text.len();
    // Removing a separator can erase a token boundary in the original text.
    detect_categories(text, extras, out);
    if !text.is_ascii() || text.chars().any(is_invisible_or_format_char) {
        let normalized: String = text
            .nfkc()
            .filter(|&c| !is_invisible_or_format_char(c))
            .collect();
        if normalized != text {
            detect_categories(&normalized, extras, out);
        }
    }
}

fn walk_prompt_value(
    val: &Value,
    depth: usize,
    budget: &mut ScanBudget,
    extras: &CompiledExtras,
    out: &mut BTreeSet<String>,
) {
    if depth > MAX_SCAN_DEPTH {
        out.insert(SCAN_LIMIT_CATEGORY.to_owned());
        return;
    }
    match val {
        Value::String(text) => {
            if budget.values >= MAX_SCAN_STRINGS {
                out.insert(SCAN_LIMIT_CATEGORY.to_owned());
                return;
            }
            budget.values += 1;
            scan_text_compiled(text, budget, extras, out);
        }
        Value::Number(n) => {
            if budget.values >= MAX_SCAN_STRINGS {
                out.insert(SCAN_LIMIT_CATEGORY.to_owned());
                return;
            }
            budget.values += 1;
            let text = n.to_string();
            scan_text_compiled(&text, budget, extras, out);
        }
        Value::Array(items) => {
            for item in items {
                walk_prompt_value(item, depth + 1, budget, extras, out);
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
                // Keys share the byte budget without reducing the existing value limit.
                if budget.keys >= MAX_SCAN_STRINGS {
                    out.insert(SCAN_LIMIT_CATEGORY.to_owned());
                    return;
                }
                budget.keys += 1;
                scan_text_compiled(key, budget, extras, out);
                if out.contains(SCAN_LIMIT_CATEGORY) {
                    return;
                }
                walk_prompt_value(child, depth + 1, budget, extras, out);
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
    scan_text_compiled(text, &mut ScanBudget::default(), &extras, &mut categories);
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
    walk_prompt_value(
        payload,
        0,
        &mut ScanBudget::default(),
        &extras,
        &mut categories,
    );
    categories.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn scans_non_standard_payload_keys_while_skipping_top_level_metadata() {
        let cfg = PromptGuardConfig::default();
        let gh = format!("{}_{}", "ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let sk = format!("{}-{}", "sk", "proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");

        let via_tool_input = json!({
            "cwd": format!("/tmp/{gh}"),
            "tool_input": {
                "command": format!("echo {sk}")
            }
        });
        let cats = scan_prompt(&via_tool_input, &cfg);
        assert_eq!(cats, vec!["API secret key"]);

        let via_arguments = json!({
            "session_id": sk,
            "arguments": {
                "nested": [format!("token={gh}")]
            }
        });
        let cats = scan_prompt(&via_arguments, &cfg);
        assert_eq!(cats, vec!["GitHub token"]);
    }

    #[test]
    fn scans_raw_boundaries_and_normalized_tokens_together() {
        let cfg = PromptGuardConfig::default();
        let suffix = "A".repeat(36);
        for text in [
            format!("foo\u{200B}sk-{suffix}"),
            format!("sk-\u{202E}proj-{suffix}"),
            format!("ｓｋ－{}", "Ａ".repeat(36)),
            format!("s\u{034F}k\u{061C}-\u{FE0F}proj-\u{E0001}{suffix}"),
        ] {
            assert_eq!(scan_prompt_text(&text, &cfg), ["API secret key"]);
        }
        let both = format!("foo\u{200B}sk-{suffix} gh\u{202E}p_{suffix}");
        assert_eq!(
            scan_prompt_text(&both, &cfg),
            ["API secret key", "GitHub token"]
        );
    }

    #[test]
    fn scans_json_object_keys() {
        let cfg = PromptGuardConfig::default();
        let key = format!("sk-{}", "A".repeat(36));
        assert_eq!(scan_prompt(&json!({(key): "ok"}), &cfg), ["API secret key"]);
    }

    #[test]
    fn limits_total_bytes_across_keys_and_values_before_detection() {
        let cfg = PromptGuardConfig::default();
        let exact = "a".repeat(MAX_SCAN_BYTES);
        assert!(scan_prompt_text(&exact, &cfg).is_empty());
        let oversized = format!("sk-{exact}");
        assert_eq!(scan_prompt_text(&oversized, &cfg), [SCAN_LIMIT_CATEGORY]);
        let (left, right) = exact.split_at(MAX_SCAN_BYTES / 2);
        let payload = json!({"a": [left, right]});
        assert_eq!(scan_prompt(&payload, &cfg), [SCAN_LIMIT_CATEGORY]);
        assert_eq!(
            scan_prompt(&json!({(oversized): null}), &cfg),
            [SCAN_LIMIT_CATEGORY]
        );
    }

    #[test]
    fn strips_zero_width_and_invisible_format_chars_before_matching() {
        let cfg = PromptGuardConfig::default();
        let zw_sk = format!(
            "{}\u{200B}-\u{FEFF}{}\u{00AD}{}\u{2060}{}",
            "sk", "proj-", "AbCdEfGhIjKlMnOp", "QrStUvWxYz0123456789"
        );
        let zw_gh = format!(
            "{}\u{200C}_{}\u{180E}{}\u{200F}{}",
            "ghp", "A1b2C3d4E5f6", "G7h8I9j0K1l2", "M3n4O5p6Q7r8"
        );
        let zw_card = "4111\u{200B}1111\u{FEFF}1111\u{2063}1111";

        let sk_cats = scan_prompt(&json!({"tool_input": {"body": zw_sk}}), &cfg);
        assert!(
            sk_cats.contains(&"API secret key".to_owned()),
            "{sk_cats:?}"
        );

        let gh_cats = scan_prompt(&json!({"arguments": {"token": zw_gh}}), &cfg);
        assert!(gh_cats.contains(&"GitHub token".to_owned()), "{gh_cats:?}");

        let card_cats = scan_prompt_text(&format!("pay {zw_card}"), &cfg);
        assert!(
            card_cats.contains(&"Credit card number".to_owned()),
            "{card_cats:?}"
        );
    }

    #[test]
    fn detects_variation_selector_supplement_fillers_and_json_number_cards() {
        let cfg = PromptGuardConfig::default();
        let suffix = "A".repeat(36);
        for obf in [
            format!("s\u{E0100}k-\u{E01EF}proj-{suffix}"),
            format!("s\u{180B}k\u{180C}-\u{180D}proj\u{180F}-{suffix}"),
            format!("s\u{115F}k\u{1160}-\u{3164}proj-{suffix}"),
        ] {
            assert_eq!(scan_prompt_text(&obf, &cfg), ["API secret key"], "{obf:?}");
        }

        let num_payload = json!({
            "tool_input": {
                "card_number": 4111_1111_1111_1111_u64
            }
        });
        assert_eq!(scan_prompt(&num_payload, &cfg), ["Credit card number"]);
        assert_eq!(
            scan_prompt(&json!(4111_1111_1111_1111_u64), &cfg),
            ["Credit card number"]
        );

        let many_nums = Value::Array(vec![json!(1); MAX_SCAN_STRINGS + 1]);
        assert_eq!(scan_prompt(&many_nums, &cfg), [SCAN_LIMIT_CATEGORY]);
    }

    #[test]
    fn strips_ascii_control_and_extended_unicode_cf_chars_splitting_secrets() {
        let cfg = PromptGuardConfig::default();
        let suffix = "A".repeat(36);
        for sep in [
            '\0',
            '\x08',
            '\x1b',
            '\x7f',
            '\u{0600}',
            '\u{13430}',
            '\u{FFF9}',
        ] {
            let split_sk = format!("s{sep}k-{sep}proj-{suffix}");
            let sk_cats = scan_prompt_text(&split_sk, &cfg);
            assert_eq!(sk_cats, ["API secret key"], "sep={sep:?}");
            let split_gh = format!("gh{sep}p_{suffix}");
            let gh_cats = scan_prompt_text(&split_gh, &cfg);
            assert_eq!(gh_cats, ["GitHub token"], "sep={sep:?}");
        }
        assert!(scan_prompt_text(&format!("sk\n-proj-{suffix}"), &cfg).is_empty());
        assert!(scan_prompt_text(&format!("sk\t-proj-{suffix}"), &cfg).is_empty());
    }
}
