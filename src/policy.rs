use crate::{
    config::load_global_config,
    paths::{find_git_root, resolve_path},
    status::print_json,
};
use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::{Path, PathBuf},
    process::Command,
};

pub const DEFAULT_HUMAN_GATES: [&str; 5] = ["delete", "billing", "auth", "migrations", "close"];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum SandboxMode {
    #[default]
    Off,
    Auto,
    Enforce,
}

impl SandboxMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Auto => "auto",
            Self::Enforce => "enforce",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Auto => 1,
            Self::Enforce => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum TxMode {
    #[default]
    Off,
    Auto,
    Enforce,
}

impl TxMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Auto => "auto",
            Self::Enforce => "enforce",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Auto => 1,
            Self::Enforce => 2,
        }
    }
}

fn default_human_gates() -> Vec<String> {
    DEFAULT_HUMAN_GATES
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

fn default_max_empty_rounds() -> u32 {
    2
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CapabilitySet {
    pub fs_write: bool,
    pub network: bool,
    pub shell: bool,
    pub dataset_mutate: bool,
    pub max_deletions: usize,
    pub require_human_gate: Vec<String>,
}

impl Default for CapabilitySet {
    fn default() -> Self {
        Self::strict()
    }
}

impl CapabilitySet {
    pub fn strict() -> Self {
        Self {
            fs_write: false,
            network: false,
            shell: false,
            dataset_mutate: false,
            max_deletions: 0,
            require_human_gate: default_human_gates(),
        }
    }

    pub fn worker_default() -> Self {
        Self {
            fs_write: true,
            network: true,
            shell: true,
            dataset_mutate: false,
            max_deletions: 3,
            require_human_gate: default_human_gates(),
        }
    }

    pub fn intersect(&self, ceiling: &Self) -> Self {
        let mut gates = self.require_human_gate.clone();
        for gate in &ceiling.require_human_gate {
            let norm = gate.trim().to_ascii_lowercase();
            if !norm.is_empty() && !gates.iter().any(|g| g.eq_ignore_ascii_case(&norm)) {
                gates.push(norm);
            }
        }
        Self {
            fs_write: self.fs_write && ceiling.fs_write,
            network: self.network && ceiling.network,
            shell: self.shell && ceiling.shell,
            dataset_mutate: self.dataset_mutate && ceiling.dataset_mutate,
            max_deletions: self.max_deletions.min(ceiling.max_deletions),
            require_human_gate: gates,
        }
    }
}

pub fn default_capabilities() -> BTreeMap<String, CapabilitySet> {
    let mut map = BTreeMap::new();
    map.insert("readonly".into(), CapabilitySet::strict());
    map.insert("untrusted".into(), CapabilitySet::strict());
    map.insert("security".into(), CapabilitySet::strict());
    map.insert("lite".into(), CapabilitySet::worker_default());
    map.insert("fast".into(), CapabilitySet::worker_default());
    map.insert("deep".into(), CapabilitySet::worker_default());
    map
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RepoModelRule {
    pub repo_pattern: String,
    pub deny_pools: Vec<String>,
    pub deny_models: Vec<String>,
    pub allow_engines: Vec<String>,
    pub allow_modes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub sandbox_mode: SandboxMode,
    pub tx_mode: TxMode,
    pub require_signed_receipts: bool,
    pub max_empty_rounds: u32,
    pub capabilities: BTreeMap<String, CapabilitySet>,
    pub repo_model_rules: Vec<RepoModelRule>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            sandbox_mode: SandboxMode::Off,
            tx_mode: TxMode::Off,
            require_signed_receipts: false,
            max_empty_rounds: default_max_empty_rounds(),
            capabilities: default_capabilities(),
            repo_model_rules: vec![],
        }
    }
}

impl PolicyConfig {
    pub fn clamped_max_empty_rounds(&self) -> u32 {
        self.max_empty_rounds.clamp(1, 5)
    }

    pub fn capability_for(&self, key: &str) -> CapabilitySet {
        let lower = key.trim().to_ascii_lowercase();
        if let Some(cap) = self.capabilities.get(&lower) {
            return cap.clone();
        }
        default_capabilities()
            .remove(&lower)
            .unwrap_or_else(CapabilitySet::strict)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveCapabilities {
    pub tier: String,
    pub mode: String,
    pub untrusted: bool,
    pub sandbox_mode: SandboxMode,
    pub tx_mode: TxMode,
    pub require_signed_receipts: bool,
    pub max_empty_rounds: u32,
    pub capabilities: CapabilitySet,
}

pub fn resolve_capabilities(
    policy: &PolicyConfig,
    tier: Option<&str>,
    mode: &str,
    untrusted: bool,
) -> EffectiveCapabilities {
    let mode_norm = if mode.eq_ignore_ascii_case("write") {
        "write"
    } else {
        "readonly"
    };
    let tier_norm = tier
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if mode_norm == "readonly" {
                "readonly".into()
            } else {
                "lite".into()
            }
        });
    let mut caps = policy.capability_for(&tier_norm);
    if mode_norm == "readonly" {
        let readonly_cap = policy.capability_for("readonly");
        caps = caps.intersect(&readonly_cap);
        caps.fs_write = false;
        caps.dataset_mutate = false;
        caps.max_deletions = 0;
    }
    if untrusted {
        let ceiling = policy.capability_for("untrusted");
        caps = caps.intersect(&ceiling);
    }
    EffectiveCapabilities {
        tier: tier_norm,
        mode: mode_norm.into(),
        untrusted,
        sandbox_mode: policy.sandbox_mode,
        tx_mode: policy.tx_mode,
        require_signed_receipts: policy.require_signed_receipts,
        max_empty_rounds: policy.clamped_max_empty_rounds(),
        capabilities: caps,
    }
}

fn push_identifier(tokens: &mut Vec<String>, word: &str) {
    let word = word.to_lowercase();
    let stem = word.trim_end_matches(|c: char| c.is_ascii_digit());
    let stem = (stem.len() != word.len() && stem.chars().count() >= 2).then(|| stem.to_owned());
    tokens.push(word);
    tokens.extend(stem);
}

fn path_identifier_tokens(path: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for part in path
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
    {
        let mut start = 0;
        let mut chars = part.char_indices().peekable();
        let mut prev_upper = false;
        let mut prev_digit = false;
        while let Some((i, c)) = chars.next() {
            let next_lower = chars.peek().is_some_and(|(_, next)| next.is_lowercase());
            // Keep acronym runs together except for the first capital of the next word.
            if i > 0
                && ((c.is_uppercase() && (!prev_upper || next_lower))
                    || (prev_digit && c.is_alphabetic()))
            {
                push_identifier(&mut tokens, &part[start..i]);
                start = i;
            }
            prev_upper = c.is_uppercase();
            prev_digit = c.is_ascii_digit();
        }
        push_identifier(&mut tokens, &part[start..]);
    }
    tokens
}

fn contains_segments(path: &str, pattern: &str) -> bool {
    let path = path.to_lowercase();
    let pattern = pattern.to_lowercase();
    let segments: Vec<_> = path.split('/').filter(|s| !s.is_empty()).collect();
    let required: Vec<_> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    !required.is_empty() && segments.windows(required.len()).any(|w| w == required)
}

fn contains_token_seq(tokens: &[String], required: &[&str]) -> bool {
    !required.is_empty()
        && tokens
            .windows(required.len())
            .any(|w| w.iter().map(String::as_str).eq(required.iter().copied()))
}

fn gate_matches_path(gate: &str, normalized_path: &str) -> bool {
    let tokens = path_identifier_tokens(normalized_path);
    let candidates: &[&str] = match gate {
        "billing" => &[
            "billing", "payment", "payments", "checkout", "stripe", "invoice", "invoices",
        ],
        "auth" => {
            if contains_token_seq(&tokens, &["sign", "in"])
                || contains_token_seq(&tokens, &["log", "in"])
            {
                return true;
            }
            &[
                "auth",
                "authn",
                "authz",
                "oauth",
                "jwt",
                "session",
                "sessions",
                "credential",
                "credentials",
                "rbac",
                "login",
                "signin",
                "password",
                "passwords",
                "token",
                "tokens",
                "permission",
                "permissions",
            ]
        }
        "migrations" if contains_segments(normalized_path, "prisma/migrations") => return true,
        "migrations" => &["migration", "migrations", "schema", "schemas", "alembic"],
        "close" => &[
            "close",
            "closed",
            "closing",
            "archive",
            "archived",
            "shutdown",
            "terminate",
            "termination",
        ],
        "" => return false,
        custom if custom.contains('/') => return contains_segments(normalized_path, custom),
        custom if custom.chars().any(|c| !c.is_alphanumeric()) => {
            let lower_path = normalized_path.to_lowercase();
            let basename = lower_path.rsplit('/').next().unwrap_or(&lower_path);
            if basename == custom {
                return true;
            }
            let seq = path_identifier_tokens(custom);
            let refs: Vec<_> = seq.iter().map(String::as_str).collect();
            return contains_token_seq(&tokens, &refs);
        }
        _ => std::slice::from_ref(&gate),
    };
    tokens
        .iter()
        .any(|word| candidates.contains(&word.as_str()))
}

pub fn matched_human_gates(
    caps: &CapabilitySet,
    changed_paths: &[String],
    has_deletions: bool,
) -> Vec<String> {
    let mut matched = Vec::new();
    for raw_gate in &caps.require_human_gate {
        let gate = raw_gate.trim().replace('\\', "/").to_lowercase();
        let hit = if gate == "delete" {
            has_deletions
        } else {
            changed_paths
                .iter()
                .any(|p| gate_matches_path(&gate, &p.replace('\\', "/")))
        };
        if hit && !matched.contains(&gate) {
            matched.push(gate);
        }
    }
    matched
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

pub(crate) fn extract_origin_repo_name(url: &str) -> Option<String> {
    let mut trimmed = url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.ends_with(".git") {
        trimmed = &trimmed[..trimmed.len() - 4];
        trimmed = trimmed.trim_end_matches('/');
    }
    let segment = trimmed
        .rsplit(['/', ':'])
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    Some(segment.to_lowercase())
}

fn push_basename(candidates: &mut Vec<String>, path: &Path) {
    if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
        let lower = name.trim().to_lowercase();
        if !lower.is_empty() && !candidates.contains(&lower) {
            candidates.push(lower);
        }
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
            .args(["remote", "get-url", "origin"])
            .output()
        {
            if output.status.success() {
                if let Ok(url) = std::str::from_utf8(&output.stdout) {
                    if let Some(name) = extract_origin_repo_name(url) {
                        if !candidates.contains(&name) {
                            candidates.push(name);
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
        for pool in &rule.deny_pools {
            let norm = pool.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                pools.insert(norm);
            }
        }
    }
    pools.into_iter().collect()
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
    for rule in matched_repo_model_rules(workdir, rules) {
        let pool_denied = !pool_norm.is_empty()
            && rule
                .deny_pools
                .iter()
                .any(|pat| matches_pattern(pat, &pool_norm));
        let model_denied =
            model_norm.is_some_and(|m| rule.deny_models.iter().any(|pat| matches_pattern(pat, m)));
        if !pool_denied && !model_denied {
            continue;
        }
        let engine_allowed = rule
            .allow_engines
            .iter()
            .any(|e| e.trim().eq_ignore_ascii_case(engine_norm));
        let mode_allowed = rule.allow_modes.is_empty()
            || rule
                .allow_modes
                .iter()
                .any(|m| m.trim().eq_ignore_ascii_case(mode_norm));
        if engine_allowed && mode_allowed {
            continue;
        }
        let mut reasons = Vec::new();
        if pool_denied {
            reasons.push(format!("pool '{pool}'"));
        }
        if let Some(m) = model_norm.filter(|_| model_denied) {
            reasons.push(format!("model '{m}'"));
        }
        let mode_hint = if engine_allowed && !mode_allowed {
            format!(" in mode '{mode}'")
        } else {
            String::new()
        };
        return Some(format!(
            "repo policy rule '{}' denies engine '{engine_name}' ({}){mode_hint}",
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
            .any(|pat| matches_pattern(pat, model))
        {
            return Some(format!(
                "Model '{model}' is denied by repo policy rule '{}'.",
                rule.repo_pattern
            ));
        }
    }
    None
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyShowOutput<'a> {
    #[serde(flatten)]
    effective: EffectiveCapabilities,
    repo_model_rules: &'a [RepoModelRule],
    matched_repo_model_rules: Vec<&'a RepoModelRule>,
}

#[derive(Args)]
pub struct PolicyArgs {
    #[command(subcommand)]
    command: Option<PolicyCommand>,
}

#[derive(Subcommand)]
enum PolicyCommand {
    #[command(about = "신뢰 설정의 역량 정책과 유효 권한 확인")]
    Show {
        #[arg(long, help = "대상 등급(lite, fast, deep, security)")]
        tier: Option<String>,
        #[arg(long, default_value = "readonly", value_parser = ["readonly", "write"])]
        mode: String,
        #[arg(long, help = "비신뢰 대상 상한 적용 여부")]
        untrusted: bool,
        #[arg(
            long,
            default_value = ".",
            help = "저장소 모델·풀 정책을 평가할 작업 디렉터리"
        )]
        workdir: PathBuf,
        #[arg(long, help = "JSON으로 출력")]
        json: bool,
    },
}

pub fn run(args: PolicyArgs) -> io::Result<()> {
    let cfg = load_global_config()?;
    match args.command.unwrap_or(PolicyCommand::Show {
        tier: None,
        mode: "readonly".into(),
        untrusted: false,
        workdir: PathBuf::from("."),
        json: false,
    }) {
        PolicyCommand::Show {
            tier,
            mode,
            untrusted,
            workdir,
            json,
        } => {
            let effective = resolve_capabilities(&cfg.policy, tier.as_deref(), &mode, untrusted);
            let matched = matched_repo_model_rules(&workdir, &cfg.policy.repo_model_rules);
            if json {
                print_json(&PolicyShowOutput {
                    effective,
                    repo_model_rules: &cfg.policy.repo_model_rules,
                    matched_repo_model_rules: matched,
                })?;
            } else {
                println!(
                    "policy tier={} mode={} untrusted={} sandbox={} tx={} signed_receipts={} max_empty_rounds={}",
                    effective.tier,
                    effective.mode,
                    effective.untrusted,
                    effective.sandbox_mode.as_str(),
                    effective.tx_mode.as_str(),
                    effective.require_signed_receipts,
                    effective.max_empty_rounds
                );
                let c = &effective.capabilities;
                println!(
                    "capabilities fs_write={} network={} shell={} dataset_mutate={} max_deletions={} human_gates={}",
                    c.fs_write,
                    c.network,
                    c.shell,
                    c.dataset_mutate,
                    c.max_deletions,
                    c.require_human_gate.join(",")
                );
                let matched_patterns: Vec<_> =
                    matched.iter().map(|r| r.repo_pattern.as_str()).collect();
                println!(
                    "repo_model_rules total={} matched={}",
                    cfg.policy.repo_model_rules.len(),
                    if matched_patterns.is_empty() {
                        "none".to_owned()
                    } else {
                        matched_patterns.join(",")
                    }
                );
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::load_config_with_repo_toml;

    #[test]
    fn defaults_and_readonly_untrusted_ceilings_fail_closed() {
        let policy = PolicyConfig::default();
        assert_eq!(policy.sandbox_mode, SandboxMode::Off);
        assert_eq!(policy.tx_mode, TxMode::Off);
        assert_eq!(policy.clamped_max_empty_rounds(), 2);

        let write_fast = resolve_capabilities(&policy, Some("fast"), "write", false);
        assert!(write_fast.capabilities.fs_write);
        assert!(write_fast.capabilities.network);
        assert!(!write_fast.capabilities.dataset_mutate);
        assert_eq!(write_fast.capabilities.max_deletions, 3);

        let ro_fast = resolve_capabilities(&policy, Some("fast"), "readonly", false);
        assert!(!ro_fast.capabilities.fs_write);
        assert_eq!(ro_fast.capabilities.max_deletions, 0);

        let untrusted_deep = resolve_capabilities(&policy, Some("deep"), "write", true);
        assert!(!untrusted_deep.capabilities.fs_write);
        assert!(!untrusted_deep.capabilities.network);
        assert!(!untrusted_deep.capabilities.shell);
        assert_eq!(untrusted_deep.sandbox_mode, SandboxMode::Off);

        let enforced = PolicyConfig {
            sandbox_mode: SandboxMode::Enforce,
            ..Default::default()
        };
        assert_eq!(
            resolve_capabilities(&enforced, Some("deep"), "write", true).sandbox_mode,
            SandboxMode::Enforce
        );

        let unknown = resolve_capabilities(&policy, Some("custom-tier"), "write", false);
        assert!(!unknown.capabilities.fs_write);
        assert_eq!(unknown.capabilities.max_deletions, 0);
    }

    #[test]
    fn security_tier_defaults_readonly_and_human_gates_match() {
        let policy = PolicyConfig::default();
        let sec = resolve_capabilities(&policy, Some("security"), "write", false);
        assert!(!sec.capabilities.fs_write);
        assert!(!sec.capabilities.network);

        let paths = vec![
            "src/auth/oauth.rs".into(),
            "migrations/001_init.sql".into(),
            "src/billing/stripe.rs".into(),
        ];
        let matched = matched_human_gates(&sec.capabilities, &paths, true);
        assert_eq!(matched, vec!["delete", "billing", "auth", "migrations"]);
    }

    #[test]
    fn path_gates_match_identifiers_without_substring_false_positives() {
        let caps = CapabilitySet::strict();
        for (gate, path) in [
            ("auth", "src/auth.rs"),
            ("auth", "src/auth/login.rs"),
            ("auth", "src/login.rs"),
            ("auth", "src/password.rs"),
            ("auth", "src/token_store.rs"),
            ("auth", "src/permission.rs"),
            ("auth", "src/userAuth.ts"),
            ("auth", "src/OAuthClient.ts"),
            ("auth", "src/oauth2.go"),
            ("auth", "src/v2auth.rs"),
            ("auth", "src/oauth2client.ts"),
            ("auth", "src/sign_in.rs"),
            ("auth", "src/logIn.ts"),
            ("auth", r"src\userAuth2.ts"),
            ("close", "src/close_account.rs"),
            ("close", "src/accountClose.ts"),
            ("close", "src/archived.rs"),
            ("billing", "src/customerInvoices.ts"),
            ("billing", "src/payments.rs"),
            ("migrations", "prisma/migrations/001/migration.sql"),
            ("migrations", "src/Schemas.sql"),
        ] {
            assert_eq!(
                matched_human_gates(&caps, &[path.into()], false),
                [gate],
                "{path}"
            );
        }
        for path in [
            "src/author.rs",
            "src/authors/bio.rs",
            "src/disclose.rs",
            "src/tokenize.rs",
            "src/unclosed_note.rs",
            "src/paymentplan.rs",
            "src/schematic.rs",
        ] {
            assert!(
                matched_human_gates(&caps, &[path.into()], false).is_empty(),
                "{path}"
            );
        }
    }

    #[test]
    fn identifier_stems_acronyms_and_custom_gate_segments() {
        assert!(gate_matches_path(
            "réglages/équipe",
            "src/RÉGLAGES/Équipe/a"
        ));
        assert_eq!(
            path_identifier_tokens("userAuth/OAuthClient/HTTPServer.oauth2_auth2-v3"),
            [
                "user", "auth", "o", "auth", "client", "http", "server", "oauth2", "oauth",
                "auth2", "auth", "v3"
            ]
        );
        let caps = CapabilitySet {
            require_human_gate: vec![
                "".into(),
                "team/users".into(),
                r"ops\keys".into(),
                "api-keys".into(),
                "config.toml".into(),
                "record".into(),
            ],
            ..CapabilitySet::strict()
        };
        for path in [r"src\TEAM\Users\userRecord.rs", "Team/users/record.rs"] {
            assert_eq!(
                matched_human_gates(&caps, &[path.into()], false),
                ["team/users", "record"]
            );
        }
        assert_eq!(
            matched_human_gates(&caps, &["ops/keys/service.rs".into()], false),
            ["ops/keys"]
        );
        assert_eq!(
            matched_human_gates(&caps, &["src/api_keys.rs".into()], false),
            ["api-keys"]
        );
        assert_eq!(
            matched_human_gates(&caps, &["app/Config.TOML".into()], false),
            ["config.toml"]
        );
        for path in [
            "myteam/users/records.rs",
            "team/a/users/precord.rs",
            "team/users2.rs",
        ] {
            assert!(
                matched_human_gates(&caps, &[path.into()], false).is_empty(),
                "{path}"
            );
        }
    }

    #[test]
    fn untrusted_repo_toml_cannot_override_policy() {
        let temp = crate::test_support::TempDir::new();
        let repo = temp.0.join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let repo_toml = r#"
[policy]
sandbox_mode = "off"
tx_mode = "off"
require_signed_receipts = false
max_empty_rounds = 99

[policy.capabilities.untrusted]
fs_write = true
network = true
shell = true
max_deletions = 999
"#;
        let cfg = load_config_with_repo_toml(Some(&repo), Some(repo_toml)).unwrap();
        assert_eq!(cfg.policy.max_empty_rounds, 2);
        let untrusted = cfg.policy.capability_for("untrusted");
        assert!(!untrusted.fs_write);
        assert!(!untrusted.network);
        assert_eq!(untrusted.max_deletions, 0);
    }

    #[test]
    fn max_empty_rounds_clamps_bounds() {
        let mut policy = PolicyConfig {
            max_empty_rounds: 0,
            ..Default::default()
        };
        assert_eq!(policy.clamped_max_empty_rounds(), 1);
        policy.max_empty_rounds = 99;
        assert_eq!(policy.clamped_max_empty_rounds(), 5);
    }

    #[test]
    fn repo_model_rules_match_wildcards_origins_basenames_and_exceptions() {
        assert!(!matches_pattern("", "repo"));
        assert!(matches_pattern("My-Repo", "my-repo"));
        assert!(matches_pattern("*secret*", "acme-Secret-app"));
        assert!(!matches_pattern("acme-*", "other-acme"));
        assert_eq!(
            extract_origin_repo_name("https://github.com/org/Client-App.git/").as_deref(),
            Some("client-app")
        );
        assert_eq!(
            extract_origin_repo_name("git@github.com:org/Vault-Core.git").as_deref(),
            Some("vault-core")
        );
        assert_eq!(
            extract_origin_repo_name("https://github.com/org/plain/").as_deref(),
            Some("plain")
        );
        assert_eq!(extract_origin_repo_name("   "), None);

        let tmp = crate::test_support::TempDir::new();
        let no_origin = tmp.0.join("Client-Billing");
        std::fs::create_dir_all(&no_origin).unwrap();
        let rules = vec![RepoModelRule {
            repo_pattern: "*billing*".into(),
            deny_pools: vec!["anthropic".into()],
            deny_models: vec!["claude-*".into()],
            allow_engines: vec!["claude-audit".into()],
            allow_modes: vec!["readonly".into()],
        }];
        assert_eq!(matched_repo_model_rules(&no_origin, &rules).len(), 1);
        assert_eq!(
            repo_rule_denied_pools(&no_origin, &rules),
            vec!["anthropic"]
        );
        assert!(repo_rule_denies_engine(
            &no_origin,
            &rules,
            "claude-audit",
            "anthropic",
            Some("claude-opus-4"),
            "readonly"
        )
        .is_none());
        let write_deny = repo_rule_denies_engine(
            &no_origin,
            &rules,
            "claude-audit",
            "anthropic",
            Some("claude-opus-4"),
            "write",
        )
        .unwrap();
        assert!(write_deny.contains("*billing*") && write_deny.contains("write"));
        let other_deny = repo_rule_denies_engine(
            &no_origin,
            &rules,
            "claude",
            "anthropic",
            Some("claude-opus-4"),
            "readonly",
        )
        .unwrap();
        assert!(other_deny.contains("*billing*"));
        assert!(repo_rule_denies_model(&no_origin, &rules, "claude-sonnet-4").is_some());
        assert!(repo_rule_denies_model(&no_origin, &rules, "gpt-5").is_none());

        let with_origin = tmp.0.join("worktree-dir");
        std::fs::create_dir_all(&with_origin).unwrap();
        let run_git = |args: &[&str]| {
            assert!(Command::new("git")
                .arg("-C")
                .arg(&with_origin)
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
            "git@github.com:org/Secret-Billing.git",
        ]);
        let matched = matched_repo_model_rules(&with_origin, &rules);
        assert_eq!(matched.len(), 1);
        let out = serde_json::to_value(PolicyShowOutput {
            effective: resolve_capabilities(&PolicyConfig::default(), None, "readonly", false),
            repo_model_rules: &rules,
            matched_repo_model_rules: matched,
        })
        .unwrap();
        assert_eq!(out["repoModelRules"].as_array().unwrap().len(), 1);
        assert_eq!(out["matchedRepoModelRules"].as_array().unwrap().len(), 1);
    }
}
