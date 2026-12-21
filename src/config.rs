use crate::paths::home_dir;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{
    collections::BTreeMap,
    env, fs, io,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoDetectConfig {
    pub enabled: bool,
    pub min_git_tracked_files: usize,
    pub marker_files: Vec<String>,
    pub opt_out_marker_files: Vec<String>,
}

impl Default for AutoDetectConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_git_tracked_files: 30,
            marker_files: strings(&[".chain-home"]),
            opt_out_marker_files: strings(&[".no-chain-home"]),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WatchdogConfig {
    pub enabled: bool,
    pub stall_timeout_sec: u64,
    pub check_interval_sec: u64,
    pub wake_cooldown_sec: u64,
    pub max_wakes_per_session: u32,
    pub worker_max_stall_retries: u32,
    pub auto_wake_in_ui: bool,
}
impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            stall_timeout_sec: 600,
            check_interval_sec: 60,
            wake_cooldown_sec: 300,
            max_wakes_per_session: 2,
            worker_max_stall_retries: 1,
            auto_wake_in_ui: false,
        }
    }
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|s| (*s).to_string()).collect()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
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
            pools: strings(&["anthropic", "anthropic-mythos", "agy-3p"]),
            max_deleted_files: 2,
            max_deleted_lines: 300,
            auto_restore: true,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RegisteredProject {
    pub paths: Vec<String>,
    pub worktree_names: Vec<String>,
    #[serde(default)]
    pub excluded_pools: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProtectedPathConfig {
    pub path: String,
    pub allow_exceptions: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomAuditRule {
    #[serde(alias = "name")]
    pub id: String,
    #[serde(alias = "regex")]
    pub pattern: String,
    pub message: String,
    #[serde(alias = "path_regex")]
    pub path_pattern: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct StaticAuditConfig {
    pub new_md: bool,
    pub allowed_new_md_prefixes: Vec<String>,
    pub forbidden_style: bool,
    pub workaround_comment: bool,
    pub test_weakening: bool,
    pub proof_weakening: bool,
    pub branding_injection: bool,
    pub custom_rules: Vec<CustomAuditRule>,
}

impl Default for StaticAuditConfig {
    fn default() -> Self {
        Self {
            new_md: true,
            allowed_new_md_prefixes: strings(&["docs/verification/"]),
            forbidden_style: true,
            workaround_comment: true,
            test_weakening: true,
            proof_weakening: true,
            branding_injection: true,
            custom_rules: vec![],
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoMergeConfig {
    pub max_files: usize,
    pub max_lines: usize,
    pub high_risk_paths: Vec<String>,
    pub high_risk_symbols: Vec<String>,
    pub extra_high_risk_paths: Vec<String>,
    pub extra_high_risk_symbols: Vec<String>,
}

impl Default for AutoMergeConfig {
    fn default() -> Self {
        Self {
            max_files: 5,
            max_lines: 200,
            high_risk_paths: strings(&[
                ".chain-home.toml",
                ".chain-home",
                ".no-chain-home",
                "-orchestrate",
                ".env",
                "sendguard",
                "sender",
                "outreach",
                "smtp",
                "sendmail",
                "webhook",
                "payment",
                "billing",
                "checkout",
                "purchase",
                "autopilot",
                "auth",
                "security",
                "keychain",
                "secret",
                "credential",
                "crypto",
                "permission",
                "hooks.json",
                "config.json",
                "projects.json",
                "rollback",
                "migration",
                "package.swift",
                "package.resolved",
                "cargo.toml",
                "cargo.lock",
                "package.json",
                "package-lock.json",
                "pnpm-lock.yaml",
                ".github/",
            ]),
            high_risk_symbols: strings(&[
                r"drop\s+table|rm\s+-rf|\bpurge\b|\bsendEmail\b|\bplaceOrder\b|\bchargeCard\b",
            ]),
            extra_high_risk_paths: vec![],
            extra_high_risk_symbols: vec![],
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EngineConfig {
    #[serde(default)]
    pub idle_timeout_sec: Option<u64>,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub prompt_via: String,
    #[serde(default)]
    pub secret_env: String,
    #[serde(default)]
    pub api_key_env: String,
    #[serde(default)]
    pub fallback_engine: String,
    #[serde(default)]
    pub fallback_on_exit0_pattern: String,
    #[serde(default)]
    pub limit_pattern: String,
    #[serde(default)]
    pub args_readonly: Vec<String>,
    #[serde(default)]
    pub args_write: Vec<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub unset_env: Vec<String>,
    #[serde(default)]
    pub secret_cmd: Vec<String>,
    #[serde(default)]
    pub api_key_cmd: Vec<String>,
    #[serde(default)]
    pub leaf_token: Option<bool>,
    #[serde(default)]
    pub max_tokens: Option<u32>,
    #[serde(default)]
    pub timeout_sec: Option<u64>,
    pub tier: String,
    pub provider_pool: String,
    pub quota_threshold: Option<u8>,
    pub priority: i32,
    pub command: String,
    pub args: Vec<String>,
    pub model: Option<String>,
    #[serde(flatten)]
    pub options: BTreeMap<String, Value>,
}

pub(crate) const TIERS: [&str; 4] = ["lite", "fast", "deep", "security"];

pub(crate) fn anthropic_pool(model: &str, canonical_name: &str) -> &'static str {
    if model.contains("mythos")
        || model.contains("fable")
        || canonical_name.to_ascii_lowercase().contains("mythos")
    {
        "anthropic-mythos"
    } else {
        "anthropic"
    }
}

impl EngineConfig {
    pub(crate) fn supports_mode(&self, mode: &str, apply_patch: bool) -> bool {
        self.kind != "http" || mode != "write" || apply_patch
    }

    pub(crate) fn args_for(&self, mode: &str) -> impl Iterator<Item = &str> {
        let selected = if mode == "write" {
            &self.args_write
        } else {
            &self.args_readonly
        };
        self.args.iter().chain(selected).map(String::as_str)
    }

    pub fn effective_pool(&self, canonical_name: &str) -> String {
        if !self.provider_pool.is_empty() {
            return self.provider_pool.clone();
        }
        if self.kind == "http" && !self.provider.is_empty() {
            return self.provider.clone();
        }
        let stem = Path::new(&self.command)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&self.command)
            .to_ascii_lowercase();
        let model = self
            .model
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();
        match stem.as_str() {
            "codex" => "openai",
            "claude" => anthropic_pool(&model, canonical_name),
            "agy" if model.contains("claude") || model.contains("gpt") => "agy-3p",
            "agy" => "agy-gemini",
            "gemini" => "google",
            _ => canonical_name,
        }
        .to_owned()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AllocationConfig {
    pub max_concurrent_per_pool: usize,
    pub max_total_concurrent: usize,
    pub min_remaining_percent: u8,
    pub reservation_ttl_sec: u64,
    pub active_load_penalty: u8,
    pub pool_max_concurrent: BTreeMap<String, usize>,
}

impl Default for AllocationConfig {
    fn default() -> Self {
        Self {
            max_concurrent_per_pool: 4,
            max_total_concurrent: 8,
            min_remaining_percent: 15,
            reservation_ttl_sec: 120,
            active_load_penalty: 12,
            pool_max_concurrent: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ChainHomeConfig {
    pub allocation: AllocationConfig,
    pub watchdog: WatchdogConfig,
    pub auto_detect: AutoDetectConfig,
    pub registered_projects: BTreeMap<String, RegisteredProject>,
    #[serde(default)]
    pub excluded_pools: Vec<String>,
    pub deletion_guard: DeletionGuardConfig,
    pub bot_home_projects: BTreeMap<String, String>,
    pub workspaces_roots: Vec<String>,
    pub exempt_paths: Vec<String>,
    pub protected_paths: Vec<ProtectedPathConfig>,
    pub static_audit: StaticAuditConfig,
    pub automerge: AutoMergeConfig,
    pub engines: BTreeMap<String, EngineConfig>,
    pub direct_edit_guard: bool,
    pub stop_gate_mode: String,
    pub stop_gate_max_retry: u32,
}

impl Default for ChainHomeConfig {
    fn default() -> Self {
        Self {
            allocation: AllocationConfig::default(),
            watchdog: WatchdogConfig::default(),
            auto_detect: Default::default(),
            registered_projects: Default::default(),
            excluded_pools: vec![],
            deletion_guard: Default::default(),
            bot_home_projects: Default::default(),
            workspaces_roots: vec![],
            exempt_paths: strings(&["/tmp", "/private/tmp", "/var/folders"]),
            protected_paths: vec![],
            static_audit: Default::default(),
            automerge: Default::default(),
            engines: Default::default(),
            direct_edit_guard: false,
            stop_gate_mode: "off".into(),
            stop_gate_max_retry: 1,
        }
    }
}

pub(crate) fn env_path(key: &str) -> Option<PathBuf> {
    env::var_os(key)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn plugin_layout(dir: &Path) -> bool {
    ["plugin.json", "hooks.json", "projects.json"]
        .iter()
        .any(|f| dir.join(f).is_file())
}

fn installed_root(exe: &Path) -> Option<PathBuf> {
    installed_root_exact(exe).or_else(|| {
        fs::canonicalize(exe)
            .ok()
            .and_then(|real| installed_root_exact(&real))
    })
}

fn installed_root_exact(exe: &Path) -> Option<PathBuf> {
    let bin = exe.parent()?;
    if bin.file_name()? != "bin" {
        return None;
    }
    bin.parent()
        .filter(|p| plugin_layout(p))
        .map(Path::to_owned)
}

pub fn plugin_root_path() -> PathBuf {
    env_path("CHAIN_HOME_PLUGIN_ROOT")
        .or_else(|| env_path("PLUGIN_ROOT"))
        .or_else(|| env::current_exe().ok().and_then(|p| installed_root(&p)))
        .unwrap_or_else(config_dir_path)
}

pub fn config_dir_path() -> PathBuf {
    env_path("CHAIN_HOME_CONFIG_DIR").unwrap_or_else(|| {
        env_path("XDG_CONFIG_HOME")
            .unwrap_or_else(|| home_dir().join(".config"))
            .join("chain-home")
    })
}

pub fn state_dir_path() -> PathBuf {
    env_path("CHAIN_HOME_STATE_DIR").unwrap_or_else(|| {
        let plugin = plugin_root_path();
        if plugin_layout(&plugin) {
            plugin
        } else {
            config_dir_path()
        }
        .join("state")
    })
}

fn rename(table: &mut Map<String, Value>, old: &str, new: &str) {
    if let Some(value) = table.remove(old) {
        table.entry(new).or_insert(value);
    }
}

fn legacy(mut value: Value) -> Value {
    if let Some(root) = value.as_object_mut() {
        for (old, new) in [
            ("autoDetect", "auto_detect"),
            ("registeredProjects", "registered_projects"),
            ("botHomeProjects", "bot_home_projects"),
            ("exemptPaths", "exempt_paths"),
            ("protectedPaths", "protected_paths"),
            ("workspacesRoots", "workspaces_roots"),
        ] {
            rename(root, old, new);
        }
        if let Some(path) = root.remove("orcaWorkspacesRoot") {
            if let Some(paths) = root
                .entry("workspaces_roots")
                .or_insert_with(|| Value::Array(vec![]))
                .as_array_mut()
            {
                if path.is_string() {
                    paths.push(path);
                }
            }
        }
        if let Some(auto) = root.get_mut("auto_detect").and_then(Value::as_object_mut) {
            for (old, new) in [
                ("minGitTrackedFiles", "min_git_tracked_files"),
                ("markerFiles", "marker_files"),
                ("optOutMarkerFiles", "opt_out_marker_files"),
            ] {
                rename(auto, old, new);
            }
        }
        for (key, identity) in [
            ("registered_projects", "name"),
            ("bot_home_projects", "path"),
        ] {
            if let Some(Value::Array(entries)) = root.get(key) {
                let mut indexed = Map::new();
                for entry in entries {
                    let Some(name) = entry.get(identity).and_then(Value::as_str) else {
                        return value;
                    };
                    let project = if key == "bot_home_projects" {
                        entry["project"].clone()
                    } else {
                        entry.clone()
                    };
                    indexed.insert(name.to_owned(), project);
                }
                root.insert(key.to_owned(), Value::Object(indexed));
            }
        }
        if let Some(projects) = root
            .get_mut("registered_projects")
            .and_then(Value::as_object_mut)
        {
            for project in projects.values_mut() {
                if let Some(table) = project.as_object_mut() {
                    rename(table, "worktreeNames", "worktree_names");
                    if let Some(path) = table.remove("path") {
                        table
                            .entry("paths")
                            .or_insert_with(|| Value::Array(vec![path]));
                    }
                } else if project.is_string() {
                    *project = serde_json::json!({"paths":[project.take()]});
                } else if project.is_array() {
                    *project = serde_json::json!({"paths": project.take()});
                }
            }
        }
        if let Some(paths) = root
            .get_mut("protected_paths")
            .and_then(Value::as_array_mut)
        {
            for p in paths.iter_mut().filter_map(Value::as_object_mut) {
                rename(p, "allowExceptions", "allow_exceptions");
            }
        }
    }
    value
}

fn merge(dst: &mut Value, src: Value, extend: bool) {
    match (dst, src) {
        (Value::Object(left), Value::Object(right)) => {
            for (key, value) in right {
                let append = extend
                    && !matches!(
                        key.as_str(),
                        "allowed_new_md_prefixes"
                            | "pools"
                            | "args_readonly"
                            | "args_write"
                            | "secret_cmd"
                            | "api_key_cmd"
                    );
                merge(left.entry(key).or_insert(Value::Null), value, append);
            }
        }
        (Value::Array(left), Value::Array(right)) if extend => {
            for item in right {
                let identity = ["id", "path"]
                    .into_iter()
                    .find(|key| item.get(*key).and_then(Value::as_str).is_some());
                if let Some(existing) =
                    identity.and_then(|k| left.iter_mut().find(|old| old.get(k) == item.get(k)))
                {
                    merge(existing, item, extend);
                } else if !left.contains(&item) {
                    left.push(item);
                }
            }
        }
        (dst, src) => *dst = src,
    }
}

// Repository settings are untrusted. Omitted fields must leave the user policy intact.
#[derive(Default, Deserialize)]
#[serde(default)]
struct RepoLayer {
    deletion_guard: RepoDeletionGuard,
    excluded_pools: Vec<String>,
    protected_paths: Vec<ProtectedPathConfig>,
    auto_detect: RepoAutoDetect,
    static_audit: RepoStaticAudit,
    automerge: RepoAutoMerge,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RepoDeletionGuard {
    enabled: bool,
    pools: Vec<String>,
    max_deleted_files: Option<usize>,
    max_deleted_lines: Option<usize>,
    auto_restore: bool,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RepoAutoDetect {
    enabled: bool,
    min_git_tracked_files: Option<usize>,
    marker_files: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RepoStaticAudit {
    new_md: bool,
    forbidden_style: bool,
    workaround_comment: bool,
    test_weakening: bool,
    proof_weakening: bool,
    branding_injection: bool,
    custom_rules: Vec<CustomAuditRule>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RepoAutoMerge {
    max_files: Option<usize>,
    max_lines: Option<usize>,
    extra_high_risk_paths: Vec<String>,
    extra_high_risk_symbols: Vec<String>,
}

fn extend_unique(dst: &mut Vec<String>, src: Vec<String>) {
    for value in src {
        if !dst.contains(&value) {
            dst.push(value);
        }
    }
}

fn merge_repo(cfg: &mut ChainHomeConfig, path: &Path, data: &str) -> io::Result<()> {
    let layer: RepoLayer = parse_toml(path, data)?;
    extend_unique(&mut cfg.excluded_pools, layer.excluded_pools);
    let guard = &mut cfg.deletion_guard;
    let src = layer.deletion_guard;
    guard.enabled |= src.enabled;
    guard.auto_restore |= src.auto_restore;
    (guard.max_deleted_files, guard.max_deleted_lines) =
        crate::contracts::tighten_deletion_guard_limits(
            guard.max_deleted_files,
            guard.max_deleted_lines,
            src.max_deleted_files,
            src.max_deleted_lines,
        );
    if !guard.pools.is_empty() {
        extend_unique(&mut guard.pools, src.pools);
    }

    for entry in layer.protected_paths {
        if let Some(global) = cfg
            .protected_paths
            .iter_mut()
            .find(|p| p.path == entry.path)
        {
            // An existing rule may only lose exceptions.
            if entry
                .allow_exceptions
                .iter()
                .all(|e| global.allow_exceptions.contains(e))
            {
                global
                    .allow_exceptions
                    .retain(|e| entry.allow_exceptions.contains(e));
            }
        } else {
            cfg.protected_paths.push(entry);
        }
    }
    let auto = &mut cfg.auto_detect;
    auto.enabled |= layer.auto_detect.enabled;
    if let Some(min) = layer.auto_detect.min_git_tracked_files {
        auto.min_git_tracked_files = auto.min_git_tracked_files.min(min.max(1));
    }
    extend_unique(&mut auto.marker_files, layer.auto_detect.marker_files);

    let audit = &mut cfg.static_audit;
    let src = layer.static_audit;
    audit.new_md |= src.new_md;
    audit.forbidden_style |= src.forbidden_style;
    audit.workaround_comment |= src.workaround_comment;
    audit.test_weakening |= src.test_weakening;
    audit.proof_weakening |= src.proof_weakening;
    audit.branding_injection |= src.branding_injection;
    for rule in src.custom_rules {
        if let Some(old) = audit.custom_rules.iter_mut().find(|r| r.id == rule.id) {
            // Removing a path restriction provably broadens an unchanged pattern.
            if old.pattern == rule.pattern && rule.path_pattern.is_none() {
                old.path_pattern = None;
            }
        } else {
            audit.custom_rules.push(rule);
        }
    }

    let limits = &mut cfg.automerge;
    let src = layer.automerge;
    if let Some(max) = src.max_files {
        limits.max_files = limits.max_files.min(max);
    }
    if let Some(max) = src.max_lines {
        limits.max_lines = limits.max_lines.min(max);
    }
    extend_unique(&mut limits.extra_high_risk_paths, src.extra_high_risk_paths);
    extend_unique(
        &mut limits.extra_high_risk_symbols,
        src.extra_high_risk_symbols,
    );
    Ok(())
}

fn read_layer(path: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn parse_toml<T: serde::de::DeserializeOwned>(path: &Path, data: &str) -> io::Result<T> {
    toml::from_str(data).map_err(|err| {
        let line = err.span().map_or(1, |span| {
            1 + data.as_bytes()[..span.start]
                .iter()
                .filter(|b| b == &&b'\n')
                .count()
        });
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: invalid TOML at line {line}", path.display()),
        )
    })
}

pub(crate) fn load_from(
    plugin: &Path,
    dir: &Path,
    repo: Option<&Path>,
) -> io::Result<ChainHomeConfig> {
    let mut cfg = load_layers(vec![
        (plugin.join("projects.json"), false),
        (dir.join("config.toml"), false),
        (dir.join("local.toml"), true),
    ])?;
    if let Some(repo) = repo {
        let path = repo.join(".chain-home.toml");
        if let Some(data) = read_layer(&path)? {
            merge_repo(&mut cfg, &path, &data)?;
        }
    }
    Ok(cfg)
}

pub(crate) fn load_engine_config() -> io::Result<BTreeMap<String, EngineConfig>> {
    let dir = config_dir_path();
    Ok(load_layers(vec![
        (dir.join("config.toml"), false),
        (dir.join("local.toml"), true),
    ])?
    .engines)
}

fn load_layers(files: Vec<(PathBuf, bool)>) -> io::Result<ChainHomeConfig> {
    let mut settings = serde_json::to_value(ChainHomeConfig::default())?;
    for (path, extend) in files {
        let Some(data) = read_layer(&path)? else {
            continue;
        };
        let invalid = |msg: String| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {msg}", path.display()),
            )
        };
        let mut layer = if path.extension().is_some_and(|x| x == "json") {
            legacy(serde_json::from_str(&data).map_err(|e| invalid(e.to_string()))?)
        } else {
            serde_json::to_value(parse_toml::<toml::Value>(&path, &data)?)?
        };
        if let Some(caps) = layer
            .pointer_mut("/allocation/pool_max_concurrent")
            .and_then(Value::as_object_mut)
        {
            *caps = std::mem::take(caps)
                .into_iter()
                .map(|(name, cap)| (name.trim().to_ascii_lowercase(), cap))
                .collect();
        }
        merge(&mut settings, layer, extend);
        serde_json::from_value::<ChainHomeConfig>(settings.clone())
            .map_err(|_| invalid("invalid configuration field".into()))?;
    }
    let cfg: ChainHomeConfig = serde_json::from_value(settings)?;
    let invalid = |msg| io::Error::new(io::ErrorKind::InvalidData, msg);
    if !matches!(cfg.stop_gate_mode.as_str(), "off" | "once") {
        return Err(invalid("stop_gate_mode must be 'off' or 'once'"));
    }
    for engine in cfg.engines.values() {
        if !engine.tier.is_empty() && !TIERS.contains(&engine.tier.as_str()) {
            return Err(invalid("tier must be lite, fast, deep or security"));
        }
        if engine.quota_threshold.is_some_and(|v| v > 100) {
            return Err(invalid("quota_threshold must be between 0 and 100"));
        }
    }
    if cfg.allocation.min_remaining_percent > 100 {
        return Err(invalid("min_remaining_percent must be between 0 and 100"));
    }
    if cfg.allocation.reservation_ttl_sec == 0 {
        return Err(invalid("reservation_ttl_sec must be greater than 0"));
    }
    Ok(cfg)
}

pub fn load_config(repo: Option<&Path>) -> io::Result<ChainHomeConfig> {
    load_from(&plugin_root_path(), &config_dir_path(), repo)
}

pub fn load_global_config() -> io::Result<ChainHomeConfig> {
    load_config(None)
}

/// Pass an empty string for a missing snapshot file. None reads the working tree.
pub fn load_config_with_repo_toml(
    repo: Option<&Path>,
    repo_toml: Option<&str>,
) -> io::Result<ChainHomeConfig> {
    let Some(data) = repo_toml else {
        return load_config(repo);
    };
    let mut cfg = load_global_config()?;
    let path = repo
        .unwrap_or_else(|| Path::new(""))
        .join(".chain-home.toml");
    merge_repo(&mut cfg, &path, data)?;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn allocation_defaults_overrides_and_repo_isolation() -> io::Result<()> {
        let dir = TempDir::new();
        let load = || load_from(&dir.0, &dir.0, Some(&dir.0));
        let defaults = load()?.allocation;
        assert_eq!(
            defaults,
            AllocationConfig {
                max_concurrent_per_pool: 4,
                max_total_concurrent: 8,
                min_remaining_percent: 15,
                active_load_penalty: 12,
                reservation_ttl_sec: 120,
                pool_max_concurrent: BTreeMap::new(),
            }
        );
        fs::write(
            dir.0.join("config.toml"),
            "[allocation.pool_max_concurrent]\nOpenAI=2\nANTHROPIC=3",
        )?;
        fs::write(
            dir.0.join("local.toml"),
            "[allocation.pool_max_concurrent]\nOPENAI=1",
        )?;
        fs::write(dir.0.join(".chain-home.toml"), "[allocation]\nmax_total_concurrent=50\nmin_remaining_percent=0\n[allocation.pool_max_concurrent]\nopenai=30")?;
        assert_eq!(
            load()?.allocation,
            AllocationConfig {
                pool_max_concurrent: BTreeMap::from([
                    ("openai".into(), 1),
                    ("anthropic".into(), 3)
                ]),
                ..defaults
            }
        );
        Ok(())
    }

    #[test]
    fn watchdog_defaults_and_repo_isolation() {
        let dir = TempDir::new();
        let cfg = WatchdogConfig::default();
        assert!(cfg.enabled && !cfg.auto_wake_in_ui);
        assert_eq!(
            (
                cfg.stall_timeout_sec,
                cfg.check_interval_sec,
                cfg.wake_cooldown_sec
            ),
            (600, 60, 300)
        );
        assert_eq!(
            (cfg.max_wakes_per_session, cfg.worker_max_stall_retries),
            (2, 1)
        );
        fs::write(dir.0.join(".chain-home.toml"),"[watchdog]\nenabled=false\nwake_cooldown_sec=0\nmax_wakes_per_session=99\nauto_wake_in_ui=true").unwrap();
        assert_eq!(
            load_from(&dir.0, &dir.0, Some(&dir.0)).unwrap().watchdog,
            cfg
        );
    }

    #[test]
    fn engine_idle_overrides() {
        for value in [0, 73] {
            let engine: EngineConfig =
                toml::from_str(&format!("idle_timeout_sec={value}")).unwrap();
            assert_eq!(engine.idle_timeout_sec, Some(value));
        }
        assert_eq!(EngineConfig::default().idle_timeout_sec, None);
    }

    #[test]
    fn deletion_guard_defaults_and_local_pool_replacement() {
        let dir = TempDir::new();
        let load = || load_from(&dir.0, &dir.0, None).unwrap().deletion_guard;
        let guard = load();
        assert!(guard.enabled && guard.auto_restore);
        assert_eq!(guard.pools, ["anthropic", "anthropic-mythos", "agy-3p"]);
        assert_eq!((guard.max_deleted_files, guard.max_deleted_lines), (2, 300));
        fs::write(
            dir.0.join("config.toml"),
            "[deletion_guard]\npools=['first']",
        )
        .unwrap();
        let local = dir.0.join("local.toml");
        fs::write(&local, "[deletion_guard]\npools=['second']").unwrap();
        assert_eq!(load().pools, ["second"]);
        fs::write(local, "[deletion_guard]\npools=[]").unwrap();
        assert!(load().pools.is_empty());
    }

    #[test]
    fn repo_can_only_enable_proof_guard() {
        let mut cfg = ChainHomeConfig::default();
        let path = Path::new(".chain-home.toml");
        assert!(cfg.static_audit.proof_weakening);
        for (initial, requested) in [(true, false), (false, false), (false, true)] {
            cfg.static_audit.proof_weakening = initial;
            merge_repo(
                &mut cfg,
                path,
                &format!("[static_audit]\nproof_weakening={requested}"),
            )
            .unwrap();
            assert_eq!(cfg.static_audit.proof_weakening, initial || requested);
        }
    }

    #[test]
    fn repo_deletion_guard_only_tightens_user_settings() {
        let path = Path::new(".chain-home.toml");
        let mut cfg = ChainHomeConfig::default();
        merge_repo(
            &mut cfg,
            path,
            r#"[deletion_guard]
enabled=false
auto_restore=false
max_deleted_files=9
max_deleted_lines=999
pools=['anthropic']"#,
        )
        .unwrap();
        assert_eq!(cfg.deletion_guard, DeletionGuardConfig::default());

        cfg.deletion_guard.enabled = false;
        cfg.deletion_guard.auto_restore = false;
        let tighten = r#"[deletion_guard]
enabled=true
auto_restore=true
max_deleted_files=0
max_deleted_lines=50
pools=['anthropic','other']"#;
        merge_repo(&mut cfg, path, tighten).unwrap();
        let guard = &cfg.deletion_guard;
        assert!(guard.enabled && guard.auto_restore);
        assert_eq!((guard.max_deleted_files, guard.max_deleted_lines), (0, 50));
        assert_eq!(
            guard.pools,
            ["anthropic", "anthropic-mythos", "agy-3p", "other"]
        );
        cfg.deletion_guard.pools.clear();
        merge_repo(&mut cfg, path, tighten).unwrap();
        assert!(cfg.deletion_guard.pools.is_empty());
    }

    #[test]
    fn local_prefixes_and_command_argv_replace_the_previous_layer() {
        let dir = TempDir::new();
        fs::write(dir.0.join("config.toml"), "[static_audit]\nallowed_new_md_prefixes=['first/']\n[engines.actor]\napi_key_cmd=['cmd','old']\nmax_tokens=42").unwrap();
        fs::write(dir.0.join("local.toml"), "[static_audit]\nallowed_new_md_prefixes=[]\n[engines.actor]\napi_key_cmd=['cmd','new']\nleaf_token=true").unwrap();
        let cfg = load_from(&dir.0, &dir.0, None).unwrap();
        assert!(cfg.static_audit.allowed_new_md_prefixes.is_empty());
        assert_eq!(cfg.engines["actor"].api_key_cmd, ["cmd", "new"]);
        assert_eq!(cfg.engines["actor"].max_tokens, Some(42));
        assert_eq!(cfg.engines["actor"].leaf_token, Some(true));
        fs::write(
            dir.0.join("local.toml"),
            "[engines.actor]\nleaf_token=false",
        )
        .unwrap();
        let cfg = load_from(&dir.0, &dir.0, None).unwrap();
        assert_eq!(cfg.engines["actor"].leaf_token, Some(false));
        assert_eq!(EngineConfig::default().leaf_token, None);
    }

    #[test]
    fn loads_all_layers_in_order_and_merges_local_project_fields() {
        let tmp = TempDir::new();
        fs::write(tmp.0.join("projects.json"), r#"{"autoDetect":{"minGitTrackedFiles":12},"registeredProjects":{"sample":{"paths":["/one"],"worktreeNames":["one"]}},"botHomeProjects":{"/bot":"sample"},"exemptPaths":["/exempt"],"orcaWorkspacesRoot":"/trees"}"#).unwrap();
        fs::write(
            tmp.0.join("config.toml"),
            "[auto_detect]\nenabled = false\n[static_audit]\nnew_md = false",
        )
        .unwrap();
        fs::write(tmp.0.join("local.toml"), "[registered_projects.sample]\npaths=['/two']\n[auto_detect]\nmin_git_tracked_files = 9").unwrap();
        fs::write(
            tmp.0.join(".chain-home.toml"),
            "[auto_detect]\nmin_git_tracked_files = 4\n[registered_projects.sample]\npaths=['/three']",
        )
        .unwrap();
        let cfg = load_from(&tmp.0, &tmp.0, Some(&tmp.0)).unwrap();
        assert_eq!(cfg.registered_projects["sample"].paths, ["/one", "/two"]);
        assert_eq!(cfg.registered_projects["sample"].worktree_names, ["one"]);
        assert_eq!(cfg.auto_detect.min_git_tracked_files, 4);
        assert!(!cfg.auto_detect.enabled);
        assert_eq!(cfg.bot_home_projects["/bot"], "sample");
        assert_eq!(cfg.workspaces_roots, ["/trees"]);
        assert!(!cfg.static_audit.new_md);
        assert!(cfg.static_audit.test_weakening);
    }

    #[test]
    fn repo_cannot_relax_or_replace_user_policy() {
        let tmp = TempDir::new();
        fs::write(
            tmp.0.join("config.toml"),
            r#"
exempt_paths = ["sandbox"]
workspaces_roots = ["trees"]
protected_paths = [{path = "private", allow_exceptions = ["shared"]}]
direct_edit_guard = true
stop_gate_mode = "once"
stop_gate_max_retry = 2
[registered_projects.app]
paths = ["src"]
[bot_home_projects]
bot = "app"
[engines.actor]
command = "tool"
leaf_token = true
[static_audit]
custom_rules = [{id = "local", pattern = "checked", message = "denied"}]
[automerge]
extra_high_risk_paths = ["sensitive"]
extra_high_risk_symbols = ["critical"]
"#,
        )
        .unwrap();
        let global = load_from(&tmp.0, &tmp.0, None).unwrap();
        fs::write(tmp.0.join(".chain-home.toml"), r#"
exempt_paths = ["."]
workspaces_roots = []
protected_paths = [{path = "private", allow_exceptions = ["."]}]
direct_edit_guard = false
stop_gate_mode = "off"
stop_gate_max_retry = 500
[registered_projects.app]
paths = []
[bot_home_projects]
bot = "different"
[engines.actor]
command = "other"
leaf_token = false
[engines.injected]
command = "other"
[auto_detect]
enabled = false
min_git_tracked_files = 10000
marker_files = []
opt_out_marker_files = ["Cargo.toml"]
[static_audit]
new_md = false
allowed_new_md_prefixes = ["docs/"]
forbidden_style = false
workaround_comment = false
test_weakening = false
branding_injection = false
custom_rules = [{id = "local", pattern = "weaker"}, {id = "local", pattern = "checked", path_pattern = "one"}]
[automerge]
max_files = 10000
max_lines = 10000
high_risk_paths = []
high_risk_symbols = []
extra_high_risk_paths = []
extra_high_risk_symbols = []
"#).unwrap();
        let merged = load_from(&tmp.0, &tmp.0, Some(&tmp.0)).unwrap();
        assert_eq!(
            serde_json::to_value(merged).unwrap(),
            serde_json::to_value(global).unwrap()
        );
    }

    #[test]
    fn lightweight_defaults_cannot_be_overridden_by_a_repository() {
        let tmp = TempDir::new();
        fs::write(
            tmp.0.join(".chain-home.toml"),
            r#"
direct_edit_guard = true
stop_gate_mode = "once"
stop_gate_max_retry = 10
[engines.test]
tier = "security"
"#,
        )
        .unwrap();
        let cfg = load_from(&tmp.0, &tmp.0, Some(&tmp.0)).unwrap();
        assert!(!cfg.direct_edit_guard);
        assert_eq!(cfg.stop_gate_mode, "off");
        assert_eq!(cfg.stop_gate_max_retry, 1);
        assert!(cfg.engines.is_empty());
        for invalid in [
            "stop_gate_mode='ONCE'",
            "[engines.e]\ntier='other'",
            "[engines.e]\nquota_threshold=101",
        ] {
            fs::write(tmp.0.join("config.toml"), invalid).unwrap();
            assert_eq!(
                load_from(&tmp.0, &tmp.0, None).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn pools_follow_commands_models_and_overrides() {
        for (cmd, model, name, pool) in [
            ("bin/CODEX.exe", "", "test", "openai"),
            ("Claude.CMD", "FaBle", "test", "anthropic-mythos"),
            ("claude", "", "Mythos", "anthropic-mythos"),
            ("claude", "other", "test", "anthropic"),
            ("AGY", "Claude", "test", "agy-3p"),
            ("agy", "GPT", "test", "agy-3p"),
            ("agy", "", "test", "agy-gemini"),
            ("gemini", "", "test", "google"),
            ("other", "", "MyTool", "MyTool"),
        ] {
            let mut e = EngineConfig {
                command: cmd.into(),
                model: Some(model.into()),
                ..Default::default()
            };
            assert_eq!(e.effective_pool(name), pool);
            e.kind = "http".into();
            e.provider = "vendor".into();
            assert_eq!(e.effective_pool(name), "vendor");
            e.provider_pool = "custom".into();
            assert_eq!(e.effective_pool(name), "custom");
        }
    }

    #[test]
    fn repo_can_only_add_checks_or_tighten_limits() {
        let tmp = TempDir::new();
        fs::write(
            tmp.0.join("local.toml"),
            r#"
[auto_detect]
enabled = false
marker_files = ["user"]
[static_audit]
new_md = false
forbidden_style = false
workaround_comment = false
test_weakening = false
branding_injection = false
custom_rules = [{id = "local", pattern = "check", path_pattern = "src", message = "detail"}]
[automerge]
extra_high_risk_paths = ["user"]
extra_high_risk_symbols = ["old"]
"#,
        )
        .unwrap();
        let path = tmp.0.join(".chain-home.toml");
        fs::write(
            &path,
            r#"
[auto_detect]
enabled = true
min_git_tracked_files = 0
marker_files = ["repo", "user", "repo"]
[static_audit]
new_md = true
forbidden_style = true
workaround_comment = true
test_weakening = true
branding_injection = true
custom_rules = [{id = "local", pattern = "check"}, {id = "new", pattern = "more"}]
[automerge]
max_files = 2
max_lines = 0
extra_high_risk_paths = ["user", "repo", "repo"]
extra_high_risk_symbols = ["new", "new", "old"]
"#,
        )
        .unwrap();
        let mut cfg = load_from(&tmp.0, &tmp.0, Some(&tmp.0)).unwrap();
        assert!(cfg.auto_detect.enabled);
        assert_eq!(cfg.auto_detect.min_git_tracked_files, 1);
        assert_eq!(
            cfg.auto_detect.marker_files,
            [".chain-home", "user", "repo"]
        );
        let audit = &cfg.static_audit;
        assert!(audit.new_md && audit.forbidden_style && audit.workaround_comment);
        assert!(audit.test_weakening && audit.branding_injection);
        assert_eq!(audit.custom_rules.len(), 2);
        assert_eq!(audit.custom_rules[0].id, "local");
        assert_eq!(audit.custom_rules[0].message, "detail");
        assert_eq!(audit.custom_rules[0].path_pattern, None);
        assert_eq!(audit.custom_rules[1].pattern, "more");
        assert_eq!(cfg.automerge.max_files, 2);
        assert_eq!(cfg.automerge.max_lines, 0);
        assert_eq!(cfg.automerge.extra_high_risk_paths, ["user", "repo"]);
        assert_eq!(cfg.automerge.extra_high_risk_symbols, ["old", "new"]);
        cfg.auto_detect.min_git_tracked_files = 0;
        let before = serde_json::to_value(&cfg).unwrap();
        merge_repo(
            &mut cfg,
            &path,
            "[auto_detect]\nmin_git_tracked_files=10\n[static_audit]\ncustom_rules=[]",
        )
        .unwrap();
        assert_eq!(serde_json::to_value(&cfg).unwrap(), before);
        assert!(merge_repo(&mut cfg, &path, "[automerge]\nmax_lines=-1")
            .unwrap_err()
            .to_string()
            .contains(".chain-home.toml"));
    }

    #[test]
    fn repo_exclusions_can_only_extend_global_exclusions() {
        let path = Path::new(".chain-home.toml");
        let mut cfg = ChainHomeConfig {
            excluded_pools: vec!["anthropic".into()],
            ..Default::default()
        };
        merge_repo(
            &mut cfg,
            path,
            r#"excluded_pools = ["agy-3p", "anthropic"]"#,
        )
        .unwrap();
        merge_repo(&mut cfg, path, "excluded_pools = []").unwrap();
        assert_eq!(cfg.excluded_pools, ["anthropic", "agy-3p"]);
    }

    #[test]
    fn guard_configuration_and_markers_require_review() {
        let paths = AutoMergeConfig::default().high_risk_paths;
        for file in [
            ".chain-home.toml",
            ".chain-home",
            ".no-chain-home",
            ".legacy-orchestrate",
            ".no-legacy-orchestrate",
        ] {
            assert!(
                paths.iter().any(|p| !p.is_empty() && file.contains(p)),
                "{file}"
            );
        }
    }

    #[test]
    fn local_overlay_merges_named_rules_protected_exceptions_and_engine_options() {
        let tmp = TempDir::new();
        fs::write(
            tmp.0.join("config.toml"),
            r#"
[[static_audit.custom_rules]]
id = "marker"
pattern = "before"
message = "detail"
[[protected_paths]]
path = "area"
allow_exceptions = ["one"]
[engines.sample]
command = "tool"
args = ["read"]
timeout = 12
"#,
        )
        .unwrap();
        fs::write(
            tmp.0.join("local.toml"),
            r#"
[[static_audit.custom_rules]]
id = "marker"
pattern = "after"
[[protected_paths]]
path = "area"
allow_exceptions = ["one","two"]
[engines.sample]
args = ["read","more"]
"#,
        )
        .unwrap();
        let cfg = load_from(&tmp.0, &tmp.0, None).unwrap();
        let rules = cfg.static_audit.custom_rules;
        assert_eq!(rules.len(), 1);
        assert_eq!(
            (&*rules[0].pattern, &*rules[0].message),
            ("after", "detail")
        );
        assert_eq!(cfg.protected_paths[0].allow_exceptions, ["one", "two"]);
        assert_eq!(cfg.engines["sample"].args, ["read", "more"]);
        assert_eq!(cfg.engines["sample"].options["timeout"], 12);
        assert_eq!(cfg.engines["sample"].command, "tool");
    }

    #[test]
    fn repo_layer_cannot_remove_or_weaken_global_protected_paths() {
        let tmp = TempDir::new();
        let repo = TempDir::new();
        fs::write(
            tmp.0.join("config.toml"),
            "[[protected_paths]]\npath = 'area'\nallow_exceptions = ['one']\n",
        )
        .unwrap();
        fs::write(
            tmp.0.join("local.toml"),
            "[[protected_paths]]\npath = 'area'\nallow_exceptions = ['one','two']\n",
        )
        .unwrap();
        let global = ProtectedPathConfig {
            path: "area".into(),
            allow_exceptions: strings(&["one", "two"]),
        };
        for (layer, expected) in [
            ("protected_paths = []\n", vec![global.clone()]),
            (
                "[[protected_paths]]\npath = 'area'\nallow_exceptions = ['one','two','three']\n[[protected_paths]]\npath = 'extra'\n",
                vec![
                    global.clone(),
                    ProtectedPathConfig {
                        path: "extra".into(),
                        allow_exceptions: vec![],
                    },
                ],
            ),
            (
                "[[protected_paths]]\npath = 'area'\nallow_exceptions = ['one']\n",
                vec![ProtectedPathConfig {
                    path: "area".into(),
                    allow_exceptions: strings(&["one"]),
                }],
            ),
        ] {
            fs::write(repo.0.join(".chain-home.toml"), layer).unwrap();
            let cfg = load_from(&tmp.0, &tmp.0, Some(&repo.0)).unwrap();
            assert_eq!(cfg.protected_paths, expected, "{layer}");
        }
        assert_eq!(
            load_from(&tmp.0, &tmp.0, None).unwrap().protected_paths,
            [global]
        );
    }

    #[cfg(unix)]
    #[test]
    fn installed_root_resolves_symlinked_executable() {
        use std::os::unix::fs::symlink;
        let tmp = TempDir::new();
        let plugin = tmp.0.join("plugin");
        let other = tmp.0.join("other");
        let local = tmp.0.join("local/bin");
        for dir in [plugin.join("bin"), other.join("bin"), local.clone()] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(plugin.join("hooks.json"), "{}").unwrap();
        fs::write(plugin.join("bin/chain-home-guard"), "").unwrap();
        fs::write(other.join("bin/tool"), "").unwrap();
        symlink(
            plugin.join("bin/chain-home-guard"),
            local.join("chain-home"),
        )
        .unwrap();
        symlink(
            plugin.join("bin/chain-home-guard"),
            tmp.0.join("chain-home"),
        )
        .unwrap();
        symlink(other.join("bin/tool"), local.join("tool")).unwrap();
        symlink(tmp.0.join("missing/bin/tool"), local.join("dangling")).unwrap();
        let canonical_plugin = fs::canonicalize(&plugin).unwrap();
        assert_eq!(
            installed_root(&local.join("chain-home")),
            Some(canonical_plugin.clone())
        );
        assert_eq!(
            installed_root(&tmp.0.join("chain-home")),
            Some(canonical_plugin)
        );
        assert!(installed_root(&local.join("tool")).is_none());
        assert!(installed_root(&local.join("dangling")).is_none());
    }

    #[test]
    fn invalid_layer_returns_filename_and_plugin_layout_requires_marker() {
        let tmp = TempDir::new();
        assert!(installed_root(&tmp.0.join("bin/tool")).is_none());
        fs::create_dir(tmp.0.join("state")).unwrap();
        assert!(installed_root(&tmp.0.join("bin/tool")).is_none());
        fs::write(tmp.0.join("hooks.json"), "{}").unwrap();
        assert_eq!(installed_root(&tmp.0.join("bin/tool")), Some(tmp.0.clone()));
        assert!(installed_root(&tmp.0.join("other/tool")).is_none());
        fs::write(tmp.0.join("local.toml"), "x=[").unwrap();
        assert!(load_from(&tmp.0, &tmp.0, None)
            .unwrap_err()
            .to_string()
            .contains("local.toml"));
    }

    #[test]
    fn invalid_allocation_bounds_are_rejected() {
        let tmp = TempDir::new();
        for (body, expected) in [
            (
                "[allocation]\nmin_remaining_percent = 101",
                "min_remaining_percent",
            ),
            (
                "[allocation]\nreservation_ttl_sec = 0",
                "reservation_ttl_sec",
            ),
        ] {
            fs::write(tmp.0.join("local.toml"), body).unwrap();
            let err = load_from(&tmp.0, &tmp.0, None).unwrap_err();
            assert!(err.to_string().contains(expected), "{err}");
        }
    }
}
