mod repo_rules;
pub use repo_rules::*;

use crate::{config::load_global_config, status::print_json};
use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io, path::PathBuf};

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
#[serde(default, deny_unknown_fields)]
pub struct CapabilitySet {
    pub fs_write: bool,
    pub network: bool,
    pub allow_loopback: bool,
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
            allow_loopback: false,
            shell: false,
            dataset_mutate: false,
            max_deletions: 0,
            require_human_gate: default_human_gates(),
        }
    }

    pub fn readonly_default() -> Self {
        Self {
            fs_write: false,
            network: true,
            allow_loopback: false,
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
            allow_loopback: false,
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
            allow_loopback: self.allow_loopback && ceiling.allow_loopback,
            shell: self.shell && ceiling.shell,
            dataset_mutate: self.dataset_mutate && ceiling.dataset_mutate,
            max_deletions: self.max_deletions.min(ceiling.max_deletions),
            require_human_gate: gates,
        }
    }
}

pub fn default_capabilities() -> BTreeMap<String, CapabilitySet> {
    let mut map = BTreeMap::new();
    map.insert("readonly".into(), CapabilitySet::readonly_default());
    map.insert("untrusted".into(), CapabilitySet::strict());
    map.insert("security".into(), CapabilitySet::readonly_default());
    map.insert("lite".into(), CapabilitySet::worker_default());
    map.insert("fast".into(), CapabilitySet::worker_default());
    map.insert("deep".into(), CapabilitySet::worker_default());
    map
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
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
            sandbox_mode: SandboxMode::Auto,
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
    let sandbox_mode = if untrusted && policy.sandbox_mode == SandboxMode::Off {
        SandboxMode::Auto
    } else {
        policy.sandbox_mode
    };
    EffectiveCapabilities {
        tier: tier_norm,
        mode: mode_norm.into(),
        untrusted,
        sandbox_mode,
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

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PromptGuardSummary {
    enabled: bool,
    extra_patterns_count: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyShowOutput<'a> {
    #[serde(flatten)]
    effective: EffectiveCapabilities,
    prompt_guard: PromptGuardSummary,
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
            let prompt_guard = PromptGuardSummary {
                enabled: cfg.prompt_guard.enabled,
                extra_patterns_count: cfg.prompt_guard.extra_patterns.len(),
            };
            if json {
                print_json(&PolicyShowOutput {
                    effective,
                    prompt_guard,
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
                    "capabilities fs_write={} network={} allow_loopback={} shell={} dataset_mutate={} max_deletions={} human_gates={}",
                    c.fs_write,
                    c.network,
                    c.allow_loopback,
                    c.shell,
                    c.dataset_mutate,
                    c.max_deletions,
                    c.require_human_gate.join(",")
                );
                println!(
                    "prompt_guard enabled={} extra_patterns={}",
                    prompt_guard.enabled, prompt_guard.extra_patterns_count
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
        assert_eq!(policy.sandbox_mode, SandboxMode::Auto);
        assert_eq!(policy.tx_mode, TxMode::Off);
        assert_eq!(policy.clamped_max_empty_rounds(), 2);
        let write_fast = resolve_capabilities(&policy, Some("fast"), "write", false);
        assert!(write_fast.capabilities.fs_write && write_fast.capabilities.network);
        assert!(
            !write_fast.capabilities.dataset_mutate && write_fast.capabilities.max_deletions == 3
        );
        let ro_fast = resolve_capabilities(&policy, Some("fast"), "readonly", false);
        assert!(
            !ro_fast.capabilities.fs_write
                && ro_fast.capabilities.network
                && !ro_fast.capabilities.shell
                && ro_fast.capabilities.max_deletions == 0
        );
        let ro_untrusted = resolve_capabilities(&policy, Some("fast"), "readonly", true);
        assert!(
            !ro_untrusted.capabilities.fs_write
                && !ro_untrusted.capabilities.network
                && !ro_untrusted.capabilities.shell
        );
        let untrusted_deep = resolve_capabilities(&policy, Some("deep"), "write", true);
        assert!(!untrusted_deep.capabilities.fs_write && !untrusted_deep.capabilities.network);
        assert!(
            !untrusted_deep.capabilities.shell && untrusted_deep.sandbox_mode == SandboxMode::Auto
        );
        let explicit_off = PolicyConfig {
            sandbox_mode: SandboxMode::Off,
            ..Default::default()
        };
        assert_eq!(
            resolve_capabilities(&explicit_off, Some("deep"), "write", false).sandbox_mode,
            SandboxMode::Off
        );
        assert_eq!(
            resolve_capabilities(&explicit_off, Some("deep"), "write", true).sandbox_mode,
            SandboxMode::Auto
        );
        assert!(!write_fast.capabilities.allow_loopback);
        let loopback_on = CapabilitySet {
            allow_loopback: true,
            ..CapabilitySet::worker_default()
        };
        assert!(
            !loopback_on
                .intersect(&CapabilitySet::worker_default())
                .allow_loopback
        );
        assert!(loopback_on.intersect(&loopback_on).allow_loopback);
        let enforced = PolicyConfig {
            sandbox_mode: SandboxMode::Enforce,
            ..Default::default()
        };
        assert_eq!(
            resolve_capabilities(&enforced, Some("deep"), "write", true).sandbox_mode,
            SandboxMode::Enforce
        );
        let unknown = resolve_capabilities(&policy, Some("custom-tier"), "write", false);
        assert!(!unknown.capabilities.fs_write && unknown.capabilities.max_deletions == 0);
    }

    #[test]
    fn security_tier_defaults_readonly_and_human_gates_match() {
        let policy = PolicyConfig::default();
        let sec = resolve_capabilities(&policy, Some("security"), "write", false);
        assert!(
            !sec.capabilities.fs_write
                && sec.capabilities.network
                && !sec.capabilities.shell
                && sec.capabilities.max_deletions == 0
        );
        let untrusted_sec = resolve_capabilities(&policy, Some("security"), "readonly", true);
        assert!(!untrusted_sec.capabilities.fs_write && !untrusted_sec.capabilities.network);
        let paths = vec![
            "src/auth/oauth.rs".into(),
            "migrations/001_init.sql".into(),
            "src/billing/stripe.rs".into(),
        ];
        assert_eq!(
            matched_human_gates(&sec.capabilities, &paths, true),
            vec!["delete", "billing", "auth", "migrations"]
        );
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
        for (path, expected) in [
            (
                r"src\TEAM\Users\userRecord.rs",
                vec!["team/users", "record"],
            ),
            ("Team/users/record.rs", vec!["team/users", "record"]),
            ("ops/keys/service.rs", vec!["ops/keys"]),
            ("src/api_keys.rs", vec!["api-keys"]),
            ("app/Config.TOML", vec!["config.toml"]),
        ] {
            assert_eq!(matched_human_gates(&caps, &[path.into()], false), expected);
        }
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
        let repo_toml = "[policy]\nsandbox_mode=\"off\"\ntx_mode=\"off\"\nrequire_signed_receipts=false\nmax_empty_rounds=99\n[policy.capabilities.untrusted]\nfs_write=true\nnetwork=true\nshell=true\nmax_deletions=999\n";
        let cfg = load_config_with_repo_toml(Some(&repo), Some(repo_toml)).unwrap();
        assert_eq!(cfg.policy.max_empty_rounds, 2);
        let untrusted = cfg.policy.capability_for("untrusted");
        assert!(!untrusted.fs_write && !untrusted.network && untrusted.max_deletions == 0);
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
    fn policy_show_output_includes_prompt_guard_and_repo_model_rules() {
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
        let matched = matched_repo_model_rules(&no_origin, &rules);
        assert_eq!(matched.len(), 1);
        let out = serde_json::to_value(PolicyShowOutput {
            effective: resolve_capabilities(&PolicyConfig::default(), None, "readonly", false),
            prompt_guard: PromptGuardSummary {
                enabled: true,
                extra_patterns_count: 2,
            },
            repo_model_rules: &rules,
            matched_repo_model_rules: matched,
        })
        .unwrap();
        assert_eq!(out["promptGuard"]["enabled"], true);
        assert_eq!(out["promptGuard"]["extraPatternsCount"], 2);
        assert_eq!(out["repoModelRules"].as_array().unwrap().len(), 1);
        assert_eq!(out["matchedRepoModelRules"].as_array().unwrap().len(), 1);
    }
}
