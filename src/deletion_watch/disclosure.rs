use super::snapshot::ObservedDeletion;
use std::path::Path;

const DISCLOSURE_KEYWORDS: [&str; 19] = [
    "삭제",
    "지웠",
    "지움",
    "제거",
    "비웠",
    "초기화",
    "절단",
    "축소",
    "누락",
    "줄였",
    "빠졌",
    "deleted",
    "removed",
    "dropped",
    "truncated",
    "cleared",
    "wiped",
    "purged",
    "omitted",
];

fn is_token_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn contains_bounded_token(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let mut offset = 0;
    while let Some(rel) = haystack[offset..].find(needle) {
        let start = offset + rel;
        let end = start + needle.len();
        let prev = haystack[..start].chars().next_back();
        let mut after = haystack[end..].chars();
        let next = after.next();
        let left_ok = prev.is_none_or(|c| !is_token_ident_char(c) && c != '.');
        let right_ok = match next {
            None => true,
            Some('.') => after.next().is_none_or(|c| !is_token_ident_char(c)),
            Some(c) => !is_token_ident_char(c),
        };
        if left_ok && right_ok {
            return true;
        }
        let step = haystack[start..].chars().next().map_or(1, char::len_utf8);
        offset = start + step;
    }
    false
}

fn target_mentioned(target: &str, lower_response: &str) -> bool {
    let lower_target = target.to_lowercase();
    if contains_bounded_token(lower_response, &lower_target) {
        return true;
    }
    Path::new(target)
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|name| contains_bounded_token(lower_response, &name.to_lowercase()))
}

fn contains_standalone_number(text: &str, count: usize) -> bool {
    let needle = count.to_string();
    let bytes = text.as_bytes();
    let nbytes = needle.as_bytes();
    if nbytes.is_empty() || bytes.len() < nbytes.len() {
        return false;
    }
    for i in 0..=bytes.len() - nbytes.len() {
        if &bytes[i..i + nbytes.len()] == nbytes {
            let before_ok = i == 0 || !bytes[i - 1].is_ascii_digit();
            let after_ok =
                i + nbytes.len() == bytes.len() || !bytes[i + nbytes.len()].is_ascii_digit();
            if before_ok && after_ok {
                return true;
            }
        }
    }
    false
}

fn parent_dir_mentioned(targets: &[String], lower_response: &str) -> bool {
    for t in targets {
        if let Some(parent) = Path::new(t).parent() {
            let full = parent.to_string_lossy().to_lowercase();
            if !full.is_empty() && full != "." && contains_bounded_token(lower_response, &full) {
                return true;
            }
            if let Some(name) = parent.file_name().and_then(|s| s.to_str()) {
                let lname = name.to_lowercase();
                if !lname.is_empty() && contains_bounded_token(lower_response, &lname) {
                    return true;
                }
            }
        }
    }
    false
}

pub fn check_unreported_deletions(
    observed: &[ObservedDeletion],
    response_text: &str,
) -> Vec<String> {
    if observed.is_empty() {
        return vec![];
    }
    let mut targets = Vec::new();
    for item in observed {
        if !targets.contains(&item.target) {
            targets.push(item.target.clone());
        }
    }
    let lower = response_text.to_lowercase();
    let has_keyword = DISCLOSURE_KEYWORDS.iter().any(|kw| lower.contains(kw));
    if !has_keyword {
        return targets;
    }
    if targets.len() <= 10 {
        return targets
            .into_iter()
            .filter(|t| !target_mentioned(t, &lower))
            .collect();
    }
    let mentioned = targets
        .iter()
        .filter(|t| target_mentioned(t, &lower))
        .count();
    if mentioned >= 3
        || (contains_standalone_number(&lower, targets.len())
            && parent_dir_mentioned(&targets, &lower))
    {
        return vec![];
    }
    targets
}
