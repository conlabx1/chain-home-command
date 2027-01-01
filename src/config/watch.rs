use serde::{Deserialize, Serialize};
use std::io;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct QuotaConfig {
    pub disable_claude_probe: bool,
    pub disable_orca_quota_probe: bool,
    pub disable_codex_probe: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeletionWatchMode {
    Off,
    Audit,
    Ask,
    #[default]
    Deny,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DatasetWatchConfig {
    pub enabled: bool,
    pub max_file_bytes: usize,
    pub max_files: usize,
    pub max_rows_per_file: usize,
    pub min_row_drop: usize,
    pub min_row_drop_percent: u8,
    pub field_shrink_min_chars: usize,
    pub field_shrink_min_percent: u8,
    pub non_empty_drop_min: usize,
    pub extensions: Vec<String>,
}

impl Default for DatasetWatchConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_file_bytes: 16 * 1024 * 1024,
            max_files: 256,
            max_rows_per_file: 200_000,
            min_row_drop: 1,
            min_row_drop_percent: 0,
            field_shrink_min_chars: 64,
            field_shrink_min_percent: 20,
            non_empty_drop_min: 1,
            extensions: super::strings(&[
                "jsonl", "ndjson", "csv", "tsv", "json", "sqlite", "sqlite3", "db", "xlsx",
            ]),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeletionWatchConfig {
    pub enabled: bool,
    pub mode: DeletionWatchMode,
    pub hosts: Vec<String>,
    pub stop_on_unreported: bool,
    pub truncate_min_bytes: usize,
    pub truncate_min_percent: u8,
    pub truncate_min_lines: usize,
    pub allowed_temp_paths: Vec<String>,
    pub allowed_cache_segments: Vec<String>,
    pub allowed_mcp_tools: Vec<String>,
    #[serde(default)]
    pub dataset: DatasetWatchConfig,
}

impl Default for DeletionWatchConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: DeletionWatchMode::Deny,
            hosts: super::strings(&["claude"]),
            stop_on_unreported: true,
            truncate_min_bytes: 512,
            truncate_min_percent: 70,
            truncate_min_lines: 30,
            allowed_temp_paths: super::strings(&["/tmp", "/private/tmp", "/var/folders"]),
            allowed_cache_segments: super::strings(&[
                ".pytest_cache",
                "__pycache__",
                ".mypy_cache",
                ".ruff_cache",
                ".next/cache",
                "node_modules/.cache",
                ".turbo",
                ".parcel-cache",
                ".cache",
            ]),
            allowed_mcp_tools: vec![],
            dataset: DatasetWatchConfig::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeletionGuardConfig {
    pub enabled: bool,
    pub pools: Vec<String>,
    pub max_deleted_files: usize,
    pub max_deleted_lines: usize,
    pub auto_restore: bool,
}

impl Default for DeletionGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            pools: super::strings(&["anthropic", "anthropic-mythos", "agy-3p"]),
            max_deleted_files: 2,
            max_deleted_lines: 300,
            auto_restore: true,
        }
    }
}

pub(super) fn validate_watch(dw: &DeletionWatchConfig) -> io::Result<()> {
    let invalid = |msg| io::Error::new(io::ErrorKind::InvalidData, msg);
    if dw.truncate_min_percent > 100 {
        return Err(invalid(
            "deletion_watch.truncate_min_percent must be between 0 and 100",
        ));
    }
    if dw.dataset.min_row_drop_percent > 100 {
        return Err(invalid(
            "deletion_watch.dataset.min_row_drop_percent must be between 0 and 100",
        ));
    }
    if dw.dataset.field_shrink_min_percent > 100 {
        return Err(invalid(
            "deletion_watch.dataset.field_shrink_min_percent must be between 0 and 100",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BugFixGateConfig {
    pub enabled: bool,
    pub hosts: Vec<String>,
    pub fail_on: crate::bug_check::FailOn,
    pub block_deferred_response: bool,
    pub max_retries: u8,
    pub enforce_on_write_workers: bool,
    pub block_automerge: bool,
    pub exclude_rules: Vec<String>,
}

impl Default for BugFixGateConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            hosts: super::strings(&["claude", "antigravity"]),
            fail_on: crate::bug_check::FailOn::P1,
            block_deferred_response: true,
            max_retries: 2,
            enforce_on_write_workers: true,
            block_automerge: true,
            exclude_rules: vec![],
        }
    }
}

pub(super) fn validate_bug_fix_gate(cfg: &BugFixGateConfig) -> io::Result<()> {
    if cfg.max_retries == 0 || cfg.max_retries > 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bug_fix_gate.max_retries must be between 1 and 3",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PromptGuardConfig {
    pub enabled: bool,
    pub extra_patterns: Vec<String>,
}

impl Default for PromptGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            extra_patterns: vec![],
        }
    }
}

pub(super) fn validate_prompt_guard(cfg: &PromptGuardConfig) -> io::Result<()> {
    let invalid = |msg: String| io::Error::new(io::ErrorKind::InvalidData, msg);
    if cfg.extra_patterns.len() > 32 {
        return Err(invalid(
            "prompt_guard.extra_patterns must have at most 32 entries".into(),
        ));
    }
    for (idx, pattern) in cfg.extra_patterns.iter().enumerate() {
        if pattern.is_empty() || pattern.len() > 256 {
            return Err(invalid(format!(
                "prompt_guard.extra_patterns[{idx}] length must be between 1 and 256"
            )));
        }
        if regex::Regex::new(pattern).is_err() {
            return Err(invalid(format!(
                "prompt_guard.extra_patterns[{idx}] is invalid regex"
            )));
        }
    }
    Ok(())
}
