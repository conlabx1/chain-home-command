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

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|s| (*s).to_string()).collect()
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RegisteredProject {
    pub paths: Vec<String>,
    pub worktree_names: Vec<String>,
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
    pub leaf_token: bool,
    #[serde(default)]
    pub max_tokens: Option<u32>,
    #[serde(default)]
    pub timeout_sec: Option<u64>,
    pub command: String,
    pub args: Vec<String>,
    pub model: Option<String>,
    #[serde(flatten)]
    pub options: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ChainHomeConfig {
    pub auto_detect: AutoDetectConfig,
    pub registered_projects: BTreeMap<String, RegisteredProject>,
    pub bot_home_projects: BTreeMap<String, String>,
    pub workspaces_roots: Vec<String>,
    pub exempt_paths: Vec<String>,
    pub protected_paths: Vec<ProtectedPathConfig>,
    pub static_audit: StaticAuditConfig,
    pub automerge: AutoMergeConfig,
    pub engines: BTreeMap<String, EngineConfig>,
    pub stop_gate_max_retry: u32,
}

impl Default for ChainHomeConfig {
    fn default() -> Self {
        Self {
            auto_detect: Default::default(),
            registered_projects: Default::default(),
            bot_home_projects: Default::default(),
            workspaces_roots: vec![],
            exempt_paths: strings(&["/tmp", "/private/tmp", "/var/folders"]),
            protected_paths: vec![],
            static_audit: Default::default(),
            automerge: Default::default(),
            engines: Default::default(),
            stop_gate_max_retry: 3,
        }
    }
}

fn env_path(key: &str) -> Option<PathBuf> {
    env::var_os(key)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn plugin_layout(dir: &Path) -> bool {
    ["plugin.json", "hooks.json", "projects.json"]
        .iter()
        .any(|f| dir.join(f).is_file())
        || dir.join("state").is_dir()
}

fn installed_root(exe: &Path) -> Option<PathBuf> {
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
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| home_dir()))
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
            if let Some(entries) = root.get_mut(key).filter(|v| v.is_array()) {
                let mut indexed = Map::new();
                for entry in entries.as_array().expect("array layer") {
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
                *entries = Value::Object(indexed);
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

pub(crate) fn load_from(
    plugin: &Path,
    dir: &Path,
    repo: Option<&Path>,
) -> io::Result<ChainHomeConfig> {
    let mut settings = serde_json::to_value(ChainHomeConfig::default())?;
    apply_layers(
        &mut settings,
        vec![
            (plugin.join("projects.json"), false),
            (dir.join("config.toml"), false),
            (dir.join("local.toml"), true),
        ],
    )?;
    let global_protected =
        serde_json::from_value::<ChainHomeConfig>(settings.clone())?.protected_paths;
    if let Some(repo) = repo {
        apply_layers(&mut settings, vec![(repo.join(".chain-home.toml"), false)])?;
    }
    let mut cfg: ChainHomeConfig = serde_json::from_value(settings)?;
    // 저장소 설정은 전역 보호 경로를 지우거나 약화할 수 없다
    for entry in global_protected {
        if !cfg.protected_paths.contains(&entry) {
            cfg.protected_paths.push(entry);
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
    apply_layers(&mut settings, files)?;
    Ok(serde_json::from_value(settings)?)
}

fn apply_layers(settings: &mut Value, files: Vec<(PathBuf, bool)>) -> io::Result<()> {
    for (path, extend) in files {
        let data = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let invalid = |msg: String| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {msg}", path.display()),
            )
        };
        let layer = if path.extension().is_some_and(|x| x == "json") {
            legacy(serde_json::from_str(&data).map_err(|e| invalid(e.to_string()))?)
        } else {
            serde_json::to_value(toml::from_str::<toml::Value>(&data).map_err(|err| {
                let line = err
                    .span()
                    .map(|span| {
                        1 + data.as_bytes()[..span.start]
                            .iter()
                            .filter(|b| b == &&b'\n')
                            .count()
                    })
                    .unwrap_or(1)
                    .max(1);
                invalid(format!("invalid TOML at line {line}"))
            })?)?
        };
        merge(settings, layer, extend);
        serde_json::from_value::<ChainHomeConfig>(settings.clone())
            .map_err(|_| invalid("invalid configuration field".into()))?;
    }
    Ok(())
}

pub fn load_config(repo: Option<&Path>) -> io::Result<ChainHomeConfig> {
    load_from(&plugin_root_path(), &config_dir_path(), repo)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn local_prefixes_and_command_argv_replace_the_previous_layer() {
        let dir = TempDir::new();
        fs::write(dir.0.join("config.toml"), "[static_audit]\nallowed_new_md_prefixes=['first/']\n[engines.actor]\napi_key_cmd=['cmd','old']\nmax_tokens=42").unwrap();
        fs::write(dir.0.join("local.toml"), "[static_audit]\nallowed_new_md_prefixes=[]\n[engines.actor]\napi_key_cmd=['cmd','new']\nleaf_token=true").unwrap();
        let cfg = load_from(&dir.0, &dir.0, None).unwrap();
        assert!(cfg.static_audit.allowed_new_md_prefixes.is_empty());
        assert_eq!(cfg.engines["actor"].api_key_cmd, ["cmd", "new"]);
        assert_eq!(cfg.engines["actor"].max_tokens, Some(42));
        assert!(cfg.engines["actor"].leaf_token);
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
            "[auto_detect]\nmin_git_tracked_files = 4",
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
                    ProtectedPathConfig {
                        path: "area".into(),
                        allow_exceptions: strings(&["one", "two", "three"]),
                    },
                    ProtectedPathConfig {
                        path: "extra".into(),
                        allow_exceptions: vec![],
                    },
                    global.clone(),
                ],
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

    #[test]
    fn invalid_layer_returns_filename_and_plugin_layout_requires_marker() {
        let tmp = TempDir::new();
        assert!(installed_root(&tmp.0.join("bin/tool")).is_none());
        fs::create_dir(tmp.0.join("state")).unwrap();
        assert_eq!(installed_root(&tmp.0.join("bin/tool")), Some(tmp.0.clone()));
        assert!(installed_root(&tmp.0.join("other/tool")).is_none());
        fs::write(tmp.0.join("local.toml"), "x=[").unwrap();
        assert!(load_from(&tmp.0, &tmp.0, None)
            .unwrap_err()
            .to_string()
            .contains("local.toml"));
    }
}
