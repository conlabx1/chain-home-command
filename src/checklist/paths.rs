use super::repo::test_path;
use regex::Regex;

#[derive(Debug)]
pub(super) enum Pattern {
    Word(String),
    Expression(Regex),
}
impl Pattern {
    pub fn compile(value: &str) -> Result<Self, regex::Error> {
        if !value.is_empty()
            && value
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            Ok(Self::Word(value.to_owned()))
        } else {
            Regex::new(&format!("(?i){value}")).map(Self::Expression)
        }
    }
    fn matches(&self, path: &str) -> bool {
        match self {
            Self::Word(word) => word_matches(word.as_bytes(), path.as_bytes()),
            Self::Expression(rx) => rx.is_match(path),
        }
    }
}

// All boundaries are ASCII. Non-ASCII bytes separate tokens and never need slicing as UTF-8.
pub(super) fn word_matches(word: &[u8], path: &[u8]) -> bool {
    path.windows(word.len()).enumerate().any(|(i, part)| {
        let start = i == 0
            || !path[i - 1].is_ascii_alphanumeric()
            || (path[i - 1].is_ascii_lowercase() && part[0] == word[0].to_ascii_uppercase());
        if !start || !part.eq_ignore_ascii_case(word) {
            return false;
        }
        let tail = &path[i + word.len()..];
        [b"".as_slice(), b"s", b"es"].iter().any(|suffix| {
            tail.get(..suffix.len())
                .is_some_and(|v| v.eq_ignore_ascii_case(suffix))
                && tail
                    .get(suffix.len())
                    .is_none_or(|c| !c.is_ascii_alphanumeric() || c.is_ascii_uppercase())
        })
    })
}

pub(super) fn matches_item_paths<'a>(
    id: u8,
    patterns: &[Pattern],
    paths: impl Iterator<Item = &'a str>,
) -> Vec<String> {
    let docs = matches!(id, 11 | 17 | 38 | 43 | 44 | 49 | 50);
    let tests = matches!(id, 11 | 34 | 35 | 36 | 38);
    paths
        .filter(|p| {
            (docs || !rx!(r"(?i)\.(md|txt|tla|cfg)$|^(docs|skills|specs|templates)/").is_match(p))
                && (tests || !test_path(p))
                && patterns.iter().any(|rx| rx.matches(p))
        })
        .map(str::to_owned)
        .collect()
}
