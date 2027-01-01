mod watch;

pub use watch::*;

use crate::{hooks::prompt_guard::is_invisible_or_format_char, paths::home_dir};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs, io,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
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
#[serde(default, deny_unknown_fields)]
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

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RegisteredProject {
    pub paths: Vec<String>,
    pub worktree_names: Vec<String>,
    #[serde(default)]
    pub excluded_pools: Vec<String>,
    #[serde(default)]
    pub verify_cmd: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WorkflowConfig {
    pub preflight_probe: bool,
    pub preflight_timeout_sec: u64,
    pub broken_engine_cooldown_sec: i64,
    pub turn0_snapshot: bool,
    pub turn0_max_lines: usize,
    pub gate_timeout_sec: u64,
    pub gate_log_max_chars: usize,
    pub max_gate_retries: u32,
    pub escalate_on_gate_fail: bool,
    pub gate_network: bool,
    pub gate_allow_loopback: bool,
}

impl Default for WorkflowConfig {
    fn default() -> Self {
        Self {
            preflight_probe: false,
            preflight_timeout_sec: 5,
            broken_engine_cooldown_sec: 300,
            turn0_snapshot: false,
            turn0_max_lines: 20,
            gate_timeout_sec: 300,
            gate_log_max_chars: 4000,
            max_gate_retries: 1,
            escalate_on_gate_fail: false,
            gate_network: false,
            gate_allow_loopback: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProtectedPathConfig {
    pub path: String,
    pub allow_exceptions: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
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
#[serde(default, deny_unknown_fields)]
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
#[serde(default, deny_unknown_fields)]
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
                "login",
                "password",
                "token",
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
    pub prompt_via: String,
    #[serde(default)]
    pub secret_env: String,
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
    pub leaf_token: Option<bool>,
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
#[serde(default, deny_unknown_fields)]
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
    pub quota: QuotaConfig,
    pub watchdog: WatchdogConfig,
    pub workflow: WorkflowConfig,
    pub policy: crate::policy::PolicyConfig,
    pub auto_detect: AutoDetectConfig,
    pub registered_projects: BTreeMap<String, RegisteredProject>,
    #[serde(default)]
    pub excluded_pools: Vec<String>,
    pub deletion_guard: DeletionGuardConfig,
    pub deletion_watch: DeletionWatchConfig,
    pub bug_fix_gate: BugFixGateConfig,
    pub prompt_guard: PromptGuardConfig,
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
            quota: QuotaConfig::default(),
            watchdog: WatchdogConfig::default(),
            workflow: WorkflowConfig::default(),
            policy: crate::policy::PolicyConfig::default(),
            auto_detect: Default::default(),
            registered_projects: Default::default(),
            excluded_pools: vec![],
            deletion_guard: Default::default(),
            deletion_watch: Default::default(),
            bug_fix_gate: Default::default(),
            prompt_guard: PromptGuardConfig::default(),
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
                            | "hosts"
                            | "allowed_temp_paths"
                            | "allowed_cache_segments"
                            | "allowed_mcp_tools"
                            | "extensions"
                            | "exclude_rules"
                            | "args_readonly"
                            | "args_write"
                            | "secret_cmd"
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
            let safe = crate::paths::is_safe_repo_relative_path;
            if !safe(&entry.path) || !entry.allow_exceptions.iter().all(|e| safe(e)) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "repo protected_paths must be safe relative paths",
                ));
            }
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
        if let Some(data) = crate::paths::read_regular_string_nofollow(&path, 1024 * 1024)? {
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

fn sanitize_config_key(key: &str) -> String {
    key.chars()
        .take(64)
        .map(|c| {
            if c.is_control() || is_invisible_or_format_char(c) {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn sanitize_serde_error(err: &serde_json::Error) -> String {
    let mut message = err.to_string();
    message.retain(|c| !c.is_control() && !is_invisible_or_format_char(c));
    for prefix in ["unknown variant `", "unknown field `"] {
        if let Some(rest) = message.strip_prefix(prefix) {
            let suffix = rest
                .rsplit_once("`, expected ")
                .map_or(String::new(), |(_, expected)| {
                    format!(", expected {expected}")
                });
            return format!("{prefix}<redacted>`{suffix}");
        }
    }
    let mut remaining = message.as_str();
    let mut clean = String::new();
    while let Some((prefix, value)) = remaining.split_once("string \"") {
        clean.push_str(prefix);
        clean.push_str("string \"<redacted>\"");
        let mut chars = value.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    chars.next();
                }
                '"' => break,
                _ => {}
            }
        }
        remaining = chars.as_str();
    }
    clean.push_str(remaining);
    static NUMBER: std::sync::LazyLock<Option<regex::Regex>> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(integer|floating point) (`[^`]*`|[-+]?[0-9][0-9.eE+-]*)").ok()
    });
    match NUMBER.as_ref() {
        Some(re) => re.replace_all(&clean, "$1 <redacted>").into_owned(),
        None => "invalid configuration value".into(),
    }
}

fn load_layers(files: Vec<(PathBuf, bool)>) -> io::Result<ChainHomeConfig> {
    let mut settings = serde_json::to_value(ChainHomeConfig::default())?;
    let known_top_level: BTreeSet<String> = settings
        .as_object()
        .map(|obj| obj.keys().cloned().collect())
        .unwrap_or_default();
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
            legacy(serde_json::from_str(&data).map_err(|e| invalid(sanitize_serde_error(&e)))?)
        } else {
            let val = serde_json::to_value(parse_toml::<toml::Value>(&path, &data)?)?;
            if let Some(obj) = val.as_object() {
                if let Some(unknown) = obj.keys().find(|k| !known_top_level.contains(k.as_str())) {
                    return Err(invalid(format!(
                        "unknown top-level key '{}'",
                        sanitize_config_key(unknown)
                    )));
                }
            }
            val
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
        serde_json::from_value::<ChainHomeConfig>(settings.clone()).map_err(|e| {
            invalid(format!(
                "invalid configuration field: {}",
                sanitize_serde_error(&e)
            ))
        })?;
    }
    let cfg: ChainHomeConfig = serde_json::from_value(settings)?;
    let invalid = |msg| io::Error::new(io::ErrorKind::InvalidData, msg);
    if !matches!(cfg.stop_gate_mode.as_str(), "off" | "once") {
        return Err(invalid("stop_gate_mode must be 'off' or 'once'"));
    }
    for (name, engine) in &cfg.engines {
        if engine.kind.eq_ignore_ascii_case("http") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "engine '{name}': kind = \"http\" was removed in v4.0.0; migrate to a CLI engine (kind = \"cli\") or remove this section"
                ),
            ));
        }
        if !engine.kind.is_empty() && engine.kind != "cli" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "engine '{name}': unsupported engine kind '{}' (only 'cli' is supported in v4.0.0)",
                    engine.kind
                ),
            ));
        }
        const LEGACY_HTTP_OPTION_KEYS: [&str; 5] = [
            "provider",
            "endpoint",
            "api_key_env",
            "api_key_cmd",
            "max_tokens",
        ];
        if let Some(legacy_key) = engine.options.keys().find(|key| {
            LEGACY_HTTP_OPTION_KEYS
                .iter()
                .any(|legacy| key.eq_ignore_ascii_case(legacy))
        }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "engine '{name}': legacy HTTP option '{legacy_key}' was removed in v4.0.0; migrate credentials to 'secret_env'/'secret_cmd' on a CLI engine or remove '{legacy_key}'"
                ),
            ));
        }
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
    watch::validate_watch(&cfg.deletion_watch)?;
    watch::validate_bug_fix_gate(&cfg.bug_fix_gate)?;
    watch::validate_prompt_guard(&cfg.prompt_guard)?;
    crate::policy::validate_repo_model_rules(&cfg.policy.repo_model_rules)?;
    if cfg.allocation.reservation_ttl_sec == 0 {
        return Err(invalid("reservation_ttl_sec must be greater than 0"));
    }
    if cfg.workflow.preflight_timeout_sec == 0 {
        return Err(invalid(
            "workflow.preflight_timeout_sec must be greater than 0",
        ));
    }
    if cfg.workflow.gate_timeout_sec == 0 {
        return Err(invalid("workflow.gate_timeout_sec must be greater than 0"));
    }
    if cfg.workflow.max_gate_retries > 3 {
        return Err(invalid("workflow.max_gate_retries must be at most 3"));
    }
    if cfg.workflow.broken_engine_cooldown_sec < 0 {
        return Err(invalid(
            "workflow.broken_engine_cooldown_sec must be non-negative",
        ));
    }
    if !(5..=60).contains(&cfg.workflow.turn0_max_lines) {
        return Err(invalid("workflow.turn0_max_lines must be between 5 and 60"));
    }
    if !(400..=20000).contains(&cfg.workflow.gate_log_max_chars) {
        return Err(invalid(
            "workflow.gate_log_max_chars must be between 400 and 20000",
        ));
    }
    Ok(cfg)
}

pub fn load_config(repo: Option<&Path>) -> io::Result<ChainHomeConfig> {
    load_from(&plugin_root_path(), &config_dir_path(), repo)
}

pub fn load_global_config() -> io::Result<ChainHomeConfig> {
    load_config(None)
}

pub(crate) fn merge_repo_toml(
    cfg: &mut ChainHomeConfig,
    repo: &Path,
    data: &str,
) -> io::Result<()> {
    let path = repo.join(".chain-home.toml");
    merge_repo(cfg, &path, data)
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
mod policy_tests;
#[cfg(test)]
mod tests;
