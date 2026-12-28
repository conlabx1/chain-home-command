use crate::{config::load_global_config, status::print_json};
use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io};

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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub sandbox_mode: SandboxMode,
    pub tx_mode: TxMode,
    pub require_signed_receipts: bool,
    pub max_empty_rounds: u32,
    pub capabilities: BTreeMap<String, CapabilitySet>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            sandbox_mode: SandboxMode::Off,
            tx_mode: TxMode::Off,
            require_signed_receipts: false,
            max_empty_rounds: default_max_empty_rounds(),
            capabilities: default_capabilities(),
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

fn gate_matches_path(gate: &str, lower_path: &str) -> bool {
    let tokens: &[&str] = match gate {
        "billing" => &["billing", "payment", "checkout", "stripe", "invoice"],
        "auth" => &["auth", "oauth", "jwt", "session", "credential", "rbac"],
        "migrations" => &["migration", "schema", "alembic", "prisma/migrations"],
        "close" => &["close", "archive", "shutdown", "terminate"],
        custom => return !custom.is_empty() && lower_path.contains(custom),
    };
    tokens.iter().any(|tok| lower_path.contains(tok))
}

pub fn matched_human_gates(
    caps: &CapabilitySet,
    changed_paths: &[String],
    has_deletions: bool,
) -> Vec<String> {
    let mut matched = Vec::new();
    for raw_gate in &caps.require_human_gate {
        let gate = raw_gate.trim().to_ascii_lowercase();
        let hit = if gate == "delete" {
            has_deletions
        } else {
            changed_paths
                .iter()
                .any(|p| gate_matches_path(&gate, &p.replace('\\', "/").to_ascii_lowercase()))
        };
        if hit && !matched.contains(&gate) {
            matched.push(gate);
        }
    }
    matched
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
        json: false,
    }) {
        PolicyCommand::Show {
            tier,
            mode,
            untrusted,
            json,
        } => {
            let effective = resolve_capabilities(&cfg.policy, tier.as_deref(), &mode, untrusted);
            if json {
                print_json(&effective)?;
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
}
