use crate::paths::{find_git_root, resolve_path};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, io, path::Path, process::Command};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RepoModelRule {
    pub repo_pattern: String,
    pub deny_pools: Vec<String>,
    pub deny_models: Vec<String>,
    pub allow_engines: Vec<String>,
    pub allow_modes: Vec<String>,
}

pub(crate) fn validate_repo_model_rules(rules: &[RepoModelRule]) -> io::Result<()> {
    for (idx, rule) in rules.iter().enumerate() {
        if rule.repo_pattern.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("policy.repo_model_rules[{idx}].repo_pattern must not be empty"),
            ));
        }
        let has_pool = rule.deny_pools.iter().any(|s| !s.trim().is_empty());
        let has_model = rule.deny_models.iter().any(|s| !s.trim().is_empty());
        let has_allow = rule.allow_engines.iter().any(|s| !s.trim().is_empty());
        if !has_pool && !has_model && !has_allow {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "policy.repo_model_rules[{idx}] must set at least one of deny_pools, deny_models, or allow_engines"
                ),
            ));
        }
    }
    Ok(())
}

impl RepoModelRule {
    pub fn allows_engine_in_mode(&self, engine_name: &str, mode: &str) -> bool {
        let engine_norm = engine_name.trim();
        let mode_norm = mode.trim();
        !engine_norm.is_empty()
            && self
                .allow_engines
                .iter()
                .any(|e| e.trim().eq_ignore_ascii_case(engine_norm))
            && (self.allow_modes.is_empty()
                || (!mode_norm.is_empty()
                    && self
                        .allow_modes
                        .iter()
                        .any(|m| m.trim().eq_ignore_ascii_case(mode_norm))))
    }
}

pub fn matches_pattern(pattern: &str, value: &str) -> bool {
    let p: Vec<char> = pattern.trim().to_lowercase().chars().collect();
    if p.is_empty() {
        return false;
    }
    let v: Vec<char> = value.trim().to_lowercase().chars().collect();
    let (mut pi, mut vi) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;
    while vi < v.len() {
        if pi < p.len() && p[pi] == v[vi] {
            pi += 1;
            vi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = vi;
            pi += 1;
        } else if let Some(star) = star_idx {
            pi = star + 1;
            match_idx += 1;
            vi = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn percent_decode(raw: &str) -> String {
    let mut bytes = Vec::with_capacity(raw.len());
    let mut remaining = raw.as_bytes();
    while let Some((&b, rest)) = remaining.split_first() {
        if b == b'%' {
            if let [hi, lo, tail @ ..] = rest {
                let hex = [*hi, *lo];
                if let Some(n) = std::str::from_utf8(&hex)
                    .ok()
                    .and_then(|s| u8::from_str_radix(s, 16).ok())
                {
                    bytes.push(n);
                    remaining = tail;
                    continue;
                }
            }
        }
        bytes.push(b);
        remaining = rest;
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn clean_remote_url(url: &str) -> Option<String> {
    let mut trimmed = url.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(pos) = trimmed.find(['?', '#']) {
        trimmed = &trimmed[..pos];
    }
    let decoded = percent_decode(trimmed).replace('\\', "/");
    let mut cleaned = decoded.trim().trim_end_matches('/');
    if cleaned.is_empty() {
        return None;
    }
    if cleaned.to_ascii_lowercase().ends_with(".git") {
        cleaned = cleaned[..cleaned.len() - 4].trim_end_matches('/');
    }
    (!cleaned.is_empty()).then(|| cleaned.to_owned())
}

pub(crate) fn extract_origin_repo_name(url: &str) -> Option<String> {
    let cleaned = clean_remote_url(url)?;
    let segment = cleaned
        .rsplit(['/', ':'])
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    Some(segment.to_lowercase())
}

fn extract_remote_repo_slugs(url: &str) -> Vec<String> {
    let Some(cleaned) = clean_remote_url(url) else {
        return Vec::new();
    };
    let path_part: Option<&str> = if let Some((scheme, after_scheme)) = cleaned.split_once("://") {
        if scheme.eq_ignore_ascii_case("file") {
            Some(after_scheme.trim_start_matches('/'))
        } else {
            after_scheme
                .split_once('/')
                .map(|(_, path)| path.trim_start_matches('/'))
        }
    } else {
        let is_win_drive = cleaned.len() >= 2
            && cleaned.as_bytes()[0].is_ascii_alphabetic()
            && cleaned.as_bytes()[1] == b':';
        if is_win_drive {
            Some(cleaned[2..].trim_start_matches('/'))
        } else if let Some((host, path)) = cleaned.split_once(':') {
            if !host.is_empty() && !host.contains('/') {
                Some(path.trim_start_matches('/'))
            } else {
                None
            }
        } else {
            Some(cleaned.trim_start_matches('/'))
        }
    };
    let Some(path) = path_part else {
        return Vec::new();
    };
    let segments: Vec<String> = path
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .collect();
    if segments.len() < 2 {
        return Vec::new();
    }
    let mut slugs = Vec::new();
    push_unique(&mut slugs, segments[segments.len() - 2..].join("/"));
    if segments.len() > 2
        && cleaned.contains("://")
        && !cleaned.to_ascii_lowercase().starts_with("file://")
        || (segments.len() > 2
            && !cleaned.contains("://")
            && cleaned.contains(':')
            && !(cleaned.len() >= 2
                && cleaned.as_bytes()[0].is_ascii_alphabetic()
                && cleaned.as_bytes()[1] == b':'))
    {
        push_unique(&mut slugs, segments.join("/"));
    }
    slugs
}

fn parse_remote_v_line(line: &str) -> Option<&str> {
    let (_, rest) = line.split_once('\t')?;
    let trimmed = rest.trim();
    let url = trimmed
        .strip_suffix(" (fetch)")
        .or_else(|| trimmed.strip_suffix(" (push)"))
        .unwrap_or(trimmed)
        .trim();
    (!url.is_empty()).then_some(url)
}

fn push_unique(candidates: &mut Vec<String>, value: String) {
    if !value.is_empty() && !candidates.contains(&value) {
        candidates.push(value);
    }
}

fn push_basename(candidates: &mut Vec<String>, path: &Path) {
    if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
        push_unique(candidates, name.trim().to_lowercase());
    }
}

fn repo_candidates(workdir: &Path) -> Vec<String> {
    let mut candidates = Vec::new();
    let resolved = resolve_path(&workdir.to_string_lossy(), None);
    let git_dir = if resolved.is_dir() {
        Some(resolved.as_path())
    } else if workdir.is_dir() {
        Some(workdir)
    } else {
        None
    };
    if let Some(dir) = git_dir {
        let mut cmd = Command::new("git");
        crate::child_env::scrub_git_env(&mut cmd);
        if let Ok(output) = cmd
            .arg("-C")
            .arg(dir)
            .args([
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.hooksPath=/dev/null",
                "remote",
                "-v",
            ])
            .output()
        {
            if output.status.success() {
                if let Ok(stdout) = std::str::from_utf8(&output.stdout) {
                    for line in stdout.lines() {
                        if let Some(url) = parse_remote_v_line(line) {
                            for slug in extract_remote_repo_slugs(url) {
                                push_unique(&mut candidates, slug);
                            }
                            if let Some(name) = extract_origin_repo_name(url) {
                                push_unique(&mut candidates, name);
                            }
                        }
                    }
                }
            }
        }
    }
    push_basename(&mut candidates, workdir);
    push_basename(&mut candidates, &resolved);
    if let Some(root) = find_git_root(&resolved) {
        push_basename(&mut candidates, &root);
    }
    candidates
}

pub fn matched_repo_model_rules<'a>(
    workdir: &Path,
    rules: &'a [RepoModelRule],
) -> Vec<&'a RepoModelRule> {
    if rules.is_empty() {
        return Vec::new();
    }
    let candidates = repo_candidates(workdir);
    rules
        .iter()
        .filter(|rule| {
            candidates
                .iter()
                .any(|cand| matches_pattern(&rule.repo_pattern, cand))
        })
        .collect()
}

pub fn repo_rule_denied_pools(workdir: &Path, rules: &[RepoModelRule]) -> Vec<String> {
    let mut pools = BTreeSet::new();
    for rule in matched_repo_model_rules(workdir, rules) {
        if !rule.allow_engines.is_empty() {
            continue;
        }
        for pool in &rule.deny_pools {
            let norm = pool.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                pools.insert(norm);
            }
        }
    }
    pools.into_iter().collect()
}

fn is_unclassified_proxy_pool(pool_lower: &str) -> bool {
    matches!(
        pool_lower,
        "openrouter" | "litellm" | "proxy" | "bedrock" | "vertex"
    ) || ["openrouter-", "litellm-", "proxy-", "bedrock-", "vertex-"]
        .iter()
        .any(|prefix| pool_lower.starts_with(prefix))
}

fn alias_matches(s: &str, alias: &str, strict_num: bool) -> bool {
    let Some(rest) = s.strip_prefix(alias) else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    let first = rest.as_bytes()[0];
    if strict_num {
        !first.is_ascii_alphanumeric()
    } else {
        !first.is_ascii_alphabetic()
    }
}

fn classify_model_alias_family(model: &str) -> Option<&'static str> {
    let lower = model.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let tail = lower.rsplit('/').next().unwrap_or(&lower);
    if lower.starts_with("anthropic/")
        || ["claude", "opus", "sonnet", "haiku", "fable", "mythos"]
            .iter()
            .any(|a| alias_matches(tail, a, false))
    {
        Some("anthropic")
    } else if lower.starts_with("openai/")
        || ["codex", "gpt"]
            .iter()
            .any(|a| alias_matches(tail, a, false))
        || ["o1", "o3", "o4"]
            .iter()
            .any(|a| alias_matches(tail, a, true))
    {
        Some("openai")
    } else if lower.starts_with("google/")
        || ["gemini", "neon", "helium", "hydrogen", "carbon"]
            .iter()
            .any(|a| alias_matches(tail, a, false))
    {
        Some("google")
    } else {
        None
    }
}

fn normalized_model_candidates(model: &str) -> Vec<String> {
    let lower = model.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return Vec::new();
    }
    let mut out = vec![lower.clone()];
    let tail = lower.rsplit('/').next().unwrap_or(&lower);
    if tail != lower {
        push_unique(&mut out, tail.to_owned());
    }
    if let Some(fam) = classify_model_alias_family(&lower) {
        push_unique(&mut out, format!("{fam}/{tail}"));
        push_unique(&mut out, format!("{fam}-{tail}"));
        match fam {
            "anthropic" => {
                if tail == "claude" {
                    push_unique(&mut out, "claude-".to_owned());
                } else if !alias_matches(tail, "claude", false) {
                    push_unique(&mut out, format!("claude-{tail}"));
                    push_unique(&mut out, format!("anthropic/claude-{tail}"));
                    if matches!(tail, "opus" | "sonnet" | "haiku" | "fable" | "mythos") {
                        push_unique(&mut out, format!("claude-{tail}-"));
                    }
                }
            }
            "openai" => {
                if matches!(tail, "codex" | "gpt" | "o1" | "o3" | "o4") {
                    push_unique(&mut out, format!("{tail}-"));
                }
            }
            "google" => {
                if tail == "gemini" {
                    push_unique(&mut out, "gemini-".to_owned());
                } else if !alias_matches(tail, "gemini", false) {
                    push_unique(&mut out, format!("gemini-{tail}"));
                    push_unique(&mut out, format!("google/gemini-{tail}"));
                    if matches!(tail, "neon" | "helium") {
                        push_unique(&mut out, format!("gemini-{tail}-"));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn model_matches_pattern(pattern: &str, model: &str) -> bool {
    normalized_model_candidates(model)
        .iter()
        .any(|cand| matches_pattern(pattern, cand))
}

fn effective_family(engine_name: &str, pool: &str, model: Option<&str>) -> String {
    let pool_norm = pool.trim().to_ascii_lowercase();
    let model_hint = model.unwrap_or("").trim();
    if !pool_norm.is_empty() {
        let hint = if model_hint.is_empty() {
            engine_name.trim()
        } else {
            model_hint
        };
        if (pool_norm == "agy-3p"
            || pool_norm.starts_with("agy-3p-")
            || is_unclassified_proxy_pool(&pool_norm))
            && !hint.is_empty()
        {
            if let Some(fam) = classify_model_alias_family(hint) {
                return fam.to_owned();
            }
        }
        return crate::pipeline::effective_model_family(&pool_norm, hint);
    }
    if !model_hint.is_empty() {
        if let Some(fam) = classify_model_alias_family(model_hint) {
            return fam.to_owned();
        }
        let inferred = crate::pipeline::effective_model_family("proxy", model_hint);
        if inferred != "proxy" {
            return inferred;
        }
    }
    if !engine_name.trim().is_empty() {
        if let Some(fam) = classify_model_alias_family(engine_name) {
            return fam.to_owned();
        }
        return crate::pipeline::provider_family(engine_name);
    }
    String::new()
}

pub fn repo_rule_denies_engine(
    workdir: &Path,
    rules: &[RepoModelRule],
    engine_name: &str,
    pool: &str,
    model: Option<&str>,
    mode: &str,
) -> Option<String> {
    let pool_norm = pool.trim().to_ascii_lowercase();
    let model_norm = model.map(str::trim).filter(|m| !m.is_empty());
    let engine_norm = engine_name.trim();
    let mode_norm = mode.trim();
    let family_norm = effective_family(engine_norm, &pool_norm, model_norm);
    let known_family = matches!(family_norm.as_str(), "anthropic" | "openai" | "google");
    let unclassified_proxy = is_unclassified_proxy_pool(&pool_norm) && !known_family;
    for rule in matched_repo_model_rules(workdir, rules) {
        let explicit_pool_denied = rule.deny_pools.iter().any(|pat| {
            (!pool_norm.is_empty() && matches_pattern(pat, &pool_norm))
                || (!family_norm.is_empty() && matches_pattern(pat, &family_norm))
        });
        let unknown_pool_denial =
            !rule.deny_pools.is_empty() && (family_norm.is_empty() || unclassified_proxy);
        let pool_denied = explicit_pool_denied || unknown_pool_denial;
        let (model_denied, missing_model_denial) = match model_norm {
            Some(m) => (
                rule.deny_models
                    .iter()
                    .any(|pat| model_matches_pattern(pat, m)),
                false,
            ),
            None if !rule.deny_models.is_empty() => {
                let engine_matches = !engine_norm.is_empty()
                    && rule
                        .deny_models
                        .iter()
                        .any(|pat| model_matches_pattern(pat, engine_norm));
                (true, !engine_matches)
            }
            None => (false, false),
        };
        if !pool_denied && !model_denied {
            continue;
        }
        let engine_allowed = !engine_norm.is_empty()
            && rule
                .allow_engines
                .iter()
                .any(|e| e.trim().eq_ignore_ascii_case(engine_norm));
        let mode_allowed = rule.allow_modes.is_empty()
            || (!mode_norm.is_empty()
                && rule
                    .allow_modes
                    .iter()
                    .any(|m| m.trim().eq_ignore_ascii_case(mode_norm)));
        if engine_allowed && mode_allowed {
            continue;
        }
        let mut reasons = Vec::new();
        if pool_denied {
            if unknown_pool_denial && !explicit_pool_denied {
                if unclassified_proxy {
                    reasons.push(format!(
                        "unclassified proxy pool '{pool}' with unknown model family"
                    ));
                } else {
                    reasons.push("unknown pool/model family with deny_pools rule".to_owned());
                }
            } else if !pool_norm.is_empty() && !family_norm.is_empty() && family_norm != pool_norm {
                reasons.push(format!("pool '{pool}' (family '{family_norm}')"));
            } else if !pool_norm.is_empty() {
                reasons.push(format!("pool '{pool}'"));
            } else {
                reasons.push(format!("family '{family_norm}'"));
            }
        }
        if model_denied {
            if let Some(m) = model_norm {
                reasons.push(format!("model '{m}'"));
            } else if missing_model_denial {
                reasons.push("unspecified model with deny_models rule".to_owned());
            } else {
                reasons.push(format!("engine '{engine_name}' matches deny_models"));
            }
        }
        let mode_hint = if engine_allowed && !mode_allowed {
            format!(" in mode '{mode}'")
        } else {
            String::new()
        };
        let subject = if engine_norm.is_empty() {
            "request"
        } else {
            engine_norm
        };
        return Some(format!(
            "repo policy rule '{}' denies engine '{subject}' ({}){mode_hint}",
            rule.repo_pattern,
            reasons.join(", ")
        ));
    }
    None
}

pub fn repo_rule_denies_model(
    workdir: &Path,
    rules: &[RepoModelRule],
    model: &str,
) -> Option<String> {
    let model = model.trim();
    if model.is_empty() {
        return None;
    }
    for rule in matched_repo_model_rules(workdir, rules) {
        if rule
            .deny_models
            .iter()
            .any(|pat| model_matches_pattern(pat, model))
        {
            return Some(format!(
                "Model '{model}' is denied by repo policy rule '{}'.",
                rule.repo_pattern
            ));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn extract_remote_repo_name_handles_queries_fragments_percent_and_windows_paths() {
        assert_eq!(
            extract_origin_repo_name("https://github.com/org/Client-App.git/").as_deref(),
            Some("client-app")
        );
        assert_eq!(
            extract_origin_repo_name("https://github.com/org/Client-App.git?ref=main#readme")
                .as_deref(),
            Some("client-app")
        );
        assert_eq!(
            extract_origin_repo_name("https://github.com/org/Secret%20Vault.git").as_deref(),
            Some("secret vault")
        );
        assert_eq!(
            extract_origin_repo_name("https://github.com/org%2FVault-Core%2Egit").as_deref(),
            Some("vault-core")
        );
        assert_eq!(
            extract_origin_repo_name("git@github.com:org/Vault-Core.git").as_deref(),
            Some("vault-core")
        );
        assert_eq!(
            extract_origin_repo_name(r"C:\Users\example\repos\Secret-Win.git\").as_deref(),
            Some("secret-win")
        );
        assert_eq!(extract_origin_repo_name("   "), None);
    }

    #[test]
    fn inspects_all_git_remotes_not_only_origin() {
        let tmp = TempDir::new();
        let repo = tmp.0.join("neutral-dir");
        std::fs::create_dir_all(&repo).unwrap();
        let run_git = |args: &[&str]| {
            assert!(Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .status()
                .unwrap()
                .success());
        };
        run_git(&["init", "-q"]);
        run_git(&[
            "remote",
            "add",
            "origin",
            "https://github.com/example/public-mirror.git",
        ]);
        run_git(&[
            "remote",
            "add",
            "upstream",
            "https://github.com/example/Secret%20Billing.git?token=x#top",
        ]);
        let rules = vec![RepoModelRule {
            repo_pattern: "*secret billing*".into(),
            deny_pools: vec!["anthropic".into()],
            ..Default::default()
        }];
        assert_eq!(matched_repo_model_rules(&repo, &rules).len(), 1);
    }

    #[test]
    fn conditional_rules_are_not_stripped_from_denied_pools_and_family_matching_applies() {
        let tmp = TempDir::new();
        let repo = tmp.0.join("client-billing");
        std::fs::create_dir_all(&repo).unwrap();
        let conditional = vec![RepoModelRule {
            repo_pattern: "*billing*".into(),
            deny_pools: vec!["anthropic".into()],
            deny_models: vec!["claude-*".into()],
            allow_engines: vec!["claude-audit".into()],
            allow_modes: vec!["readonly".into()],
        }];
        assert!(repo_rule_denied_pools(&repo, &conditional).is_empty());
        assert!(repo_rule_denies_engine(
            &repo,
            &conditional,
            "claude-audit",
            "anthropic",
            Some("claude-opus-4"),
            "readonly"
        )
        .is_none());
        let write_deny = repo_rule_denies_engine(
            &repo,
            &conditional,
            "claude-audit",
            "anthropic",
            Some("claude-opus-4"),
            "write",
        )
        .unwrap();
        assert!(write_deny.contains("*billing*") && write_deny.contains("write"));

        let unconditional = vec![RepoModelRule {
            repo_pattern: "*billing*".into(),
            deny_pools: vec!["anthropic".into()],
            deny_models: vec![],
            allow_engines: vec![],
            allow_modes: vec![],
        }];
        assert_eq!(
            repo_rule_denied_pools(&repo, &unconditional),
            vec!["anthropic"]
        );
        // agy-3p running Claude belongs to anthropic family and must be denied.
        let agy_claude = repo_rule_denies_engine(
            &repo,
            &unconditional,
            "agy-claude",
            "agy-3p",
            Some("claude-sonnet-4-6"),
            "readonly",
        );
        assert!(agy_claude.is_some());
        // agy-3p running GPT belongs to openai family and is allowed.
        assert!(repo_rule_denies_engine(
            &repo,
            &unconditional,
            "agy-gpt",
            "agy-3p",
            Some("gpt-5.4"),
            "readonly",
        )
        .is_none());
    }

    #[test]
    fn missing_model_fails_closed_when_deny_models_is_set() {
        let tmp = TempDir::new();
        let repo = tmp.0.join("secret-app");
        std::fs::create_dir_all(&repo).unwrap();
        let rules = vec![RepoModelRule {
            repo_pattern: "*secret*".into(),
            deny_pools: vec![],
            deny_models: vec!["claude-*".into()],
            allow_engines: vec!["approved-engine".into()],
            allow_modes: vec!["readonly".into()],
        }];
        assert!(repo_rule_denies_engine(
            &repo,
            &rules,
            "claude-opus",
            "anthropic",
            None,
            "readonly"
        )
        .is_some());
        assert!(
            repo_rule_denies_engine(&repo, &rules, "unknown-cli", "custom", None, "readonly")
                .is_some()
        );
        assert!(repo_rule_denies_engine(
            &repo,
            &rules,
            "approved-engine",
            "custom",
            None,
            "readonly"
        )
        .is_none());
        assert!(
            repo_rule_denies_engine(&repo, &rules, "approved-engine", "custom", None, "write")
                .is_some()
        );
        assert!(repo_rule_denies_engine(
            &repo,
            &rules,
            "codex",
            "openai",
            Some("gpt-5.4"),
            "write"
        )
        .is_none());
    }

    #[test]
    fn empty_family_and_unclassified_proxies_fail_closed_for_deny_pools() {
        let tmp = TempDir::new();
        let repo = tmp.0.join("secret-core");
        std::fs::create_dir_all(&repo).unwrap();
        let rules = vec![RepoModelRule {
            repo_pattern: "*secret*".into(),
            deny_pools: vec!["anthropic".into()],
            deny_models: vec![],
            allow_engines: vec![],
            allow_modes: vec![],
        }];
        // Empty engine/pool/model -> empty family -> fails closed.
        assert!(repo_rule_denies_engine(&repo, &rules, "", "", None, "readonly").is_some());
        // Multi-vendor proxies with unknown model family -> fail closed.
        for proxy in [
            "openrouter",
            "openrouter-main",
            "litellm",
            "proxy",
            "bedrock",
            "vertex",
        ] {
            assert!(
                repo_rule_denies_engine(&repo, &rules, "custom", proxy, None, "readonly").is_some(),
                "{proxy} with no model should fail closed"
            );
            assert!(
                repo_rule_denies_engine(
                    &repo,
                    &rules,
                    "custom",
                    proxy,
                    Some("unknown-model-v1"),
                    "readonly"
                )
                .is_some(),
                "{proxy} with unknown model should fail closed"
            );
            // Known non-denied OpenAI model over proxy is allowed.
            assert!(
                repo_rule_denies_engine(
                    &repo,
                    &rules,
                    "custom",
                    proxy,
                    Some("gpt-5.4"),
                    "readonly"
                )
                .is_none(),
                "{proxy} with gpt-5.4 should be allowed"
            );
            // Known denied Anthropic alias over proxy is denied.
            assert!(
                repo_rule_denies_engine(&repo, &rules, "custom", proxy, Some("fable"), "readonly")
                    .is_some(),
                "{proxy} with fable should be denied"
            );
        }
    }

    #[test]
    fn deny_models_normalizes_family_aliases() {
        let tmp = TempDir::new();
        let repo = tmp.0.join("secret-vault");
        std::fs::create_dir_all(&repo).unwrap();
        let claude_rules = vec![RepoModelRule {
            repo_pattern: "*secret*".into(),
            deny_pools: vec![],
            deny_models: vec!["claude-*".into()],
            allow_engines: vec![],
            allow_modes: vec![],
        }];
        for alias in [
            "opus",
            "opus-4-6",
            "sonnet",
            "haiku",
            "fable",
            "mythos",
            "anthropic/opus",
        ] {
            assert!(
                repo_rule_denies_engine(
                    &repo,
                    &claude_rules,
                    "claude",
                    "anthropic",
                    Some(alias),
                    "readonly"
                )
                .is_some(),
                "claude-* must catch {alias}"
            );
            assert!(
                repo_rule_denies_model(&repo, &claude_rules, alias).is_some(),
                "repo_rule_denies_model must catch {alias}"
            );
        }
        assert!(repo_rule_denies_model(&repo, &claude_rules, "gpt-5.4").is_none());

        let openai_rules = vec![RepoModelRule {
            repo_pattern: "*secret*".into(),
            deny_pools: vec![],
            deny_models: vec!["openai-*".into()],
            allow_engines: vec![],
            allow_modes: vec![],
        }];
        for alias in ["codex", "gpt", "gpt-5.4", "o1", "o3", "o3-mini", "o4-mini"] {
            assert!(
                repo_rule_denies_model(&repo, &openai_rules, alias).is_some(),
                "openai-* must catch {alias}"
            );
        }

        let google_rules = vec![RepoModelRule {
            repo_pattern: "*secret*".into(),
            deny_pools: vec![],
            deny_models: vec!["gemini-*".into()],
            allow_engines: vec![],
            allow_modes: vec![],
        }];
        for alias in ["gemini", "neon", "helium", "google/neon"] {
            assert!(
                repo_rule_denies_model(&repo, &google_rules, alias).is_some(),
                "gemini-* must catch {alias}"
            );
        }
    }

    #[test]
    fn rejects_unknown_fields_and_invalid_rules_and_matches_owner_repo_after_rename() {
        assert!(toml::from_str::<RepoModelRule>(
            "repo_patern = \"*secret*\"\ndeny_pools = [\"anthropic\"]\n"
        )
        .is_err());
        assert!(validate_repo_model_rules(&[RepoModelRule {
            repo_pattern: "   ".into(),
            deny_pools: vec!["anthropic".into()],
            ..Default::default()
        }])
        .is_err());
        assert!(validate_repo_model_rules(&[RepoModelRule {
            repo_pattern: "acme/billing".into(),
            ..Default::default()
        }])
        .is_err());

        assert_eq!(
            extract_remote_repo_slugs("https://github.com/AcmeCorp/Secret-App.git"),
            vec!["acmecorp/secret-app"]
        );
        assert_eq!(
            extract_remote_repo_slugs("git@github.com:AcmeCorp/Secret-App.git"),
            vec!["acmecorp/secret-app"]
        );
        assert_eq!(
            extract_remote_repo_slugs("https://gitlab.com/Acme/Payments/Core.git"),
            vec!["payments/core", "acme/payments/core"]
        );

        let tmp = TempDir::new();
        let original = tmp.0.join("secret-app");
        std::fs::create_dir_all(&original).unwrap();
        let run_git = |dir: &Path, args: &[&str]| {
            assert!(Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .status()
                .unwrap()
                .success());
        };
        run_git(&original, &["init", "-q"]);
        run_git(
            &original,
            &[
                "remote",
                "add",
                "origin",
                "https://github.com/AcmeCorp/Secret-App.git",
            ],
        );
        let renamed = tmp.0.join("totally-benign-folder");
        std::fs::rename(&original, &renamed).unwrap();

        let owner_rule = vec![RepoModelRule {
            repo_pattern: "acmecorp/secret-app".into(),
            deny_pools: vec!["anthropic".into()],
            ..Default::default()
        }];
        assert_eq!(matched_repo_model_rules(&renamed, &owner_rule).len(), 1);
        let other_owner = vec![RepoModelRule {
            repo_pattern: "otherorg/secret-app".into(),
            deny_pools: vec!["anthropic".into()],
            ..Default::default()
        }];
        assert!(matched_repo_model_rules(&renamed, &other_owner).is_empty());
        let bare_rule = vec![RepoModelRule {
            repo_pattern: "secret-app".into(),
            deny_pools: vec!["anthropic".into()],
            ..Default::default()
        }];
        assert_eq!(matched_repo_model_rules(&renamed, &bare_rule).len(), 1);
    }
}
