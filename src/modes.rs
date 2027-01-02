use crate::{
    config::{config_dir_path, state_dir_path, EngineConfig},
    contracts, ledger, status,
};
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

const MAX_MODELS_CACHE_BYTES: u64 = 8 * 1024 * 1024;

mod sync;
#[cfg(test)]
mod sync_tests;
#[cfg(test)]
mod tests;

pub fn claude_home_dir() -> PathBuf {
    crate::config::env_path("CHAIN_HOME_CLAUDE_HOME")
        .unwrap_or_else(|| crate::paths::home_dir().join(".claude"))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModePaths {
    pub config_dir: PathBuf,
    pub legacy_state_dir: PathBuf,
    pub claude_home: PathBuf,
    pub codex_home: PathBuf,
}

impl ModePaths {
    pub fn from_env() -> Self {
        Self {
            config_dir: config_dir_path(),
            legacy_state_dir: state_dir_path(),
            claude_home: claude_home_dir(),
            codex_home: codex_home_dir(),
        }
    }

    pub fn isolated(root: &Path) -> Self {
        Self {
            config_dir: root.to_owned(),
            legacy_state_dir: root.to_owned(),
            claude_home: root.join("claude"),
            codex_home: root.join("codex"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ClaudePreviousUltracode {
    Absent,
    False,
    True,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionModes {
    pub claude_ultracode: bool,
    pub gpt_astra_persistent: bool,
    pub updated_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claude_previous_ultracode: Option<ClaudePreviousUltracode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claude_previous_effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_previous_effort: Option<String>,
}

fn invalid_data(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn valid_effort(value: &str) -> bool {
    value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

impl SessionModes {
    fn read(dir: &Path) -> io::Result<Self> {
        let modes: Self =
            serde_json::from_slice(&fs::read(dir.join("modes.json"))?).map_err(invalid_data)?;
        if modes.updated_at < 0 {
            return Err(invalid_data("negative updatedAt in modes.json"));
        }
        if modes
            .claude_previous_effort
            .as_deref()
            .is_some_and(|s| !valid_effort(s))
        {
            return Err(invalid_data("invalid claudePreviousEffort in modes.json"));
        }
        if modes
            .codex_previous_effort
            .as_deref()
            .is_some_and(|s| !valid_effort(s))
        {
            return Err(invalid_data("invalid codexPreviousEffort in modes.json"));
        }
        Ok(modes)
    }

    pub fn load(dir: &Path) -> io::Result<Self> {
        if entry_exists(&dir.join("modes.json"))? {
            Self::read(dir)
        } else {
            Ok(Self::default())
        }
    }

    pub fn load_persistent(config_dir: &Path, legacy_state_dir: &Path) -> io::Result<Self> {
        if config_dir == legacy_state_dir {
            return Self::load(config_dir);
        }
        if entry_exists(&config_dir.join("modes.json"))? {
            return Self::read(config_dir);
        }
        Self::load(legacy_state_dir)
    }
}

fn entry_exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn set_modes_and_sync(
    paths: &ModePaths,
    claude_ultracode: Option<bool>,
    gpt_astra_persistent: Option<bool>,
    clear_all: bool,
    now: i64,
) -> io::Result<SessionModes> {
    let has_toggle = claude_ultracode.is_some() || gpt_astra_persistent.is_some();
    if clear_all == has_toggle {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "specify at least one mode toggle or --clear-all alone",
        ));
    }
    update_modes(
        paths,
        claude_ultracode.or(clear_all.then_some(false)),
        gpt_astra_persistent.or(clear_all.then_some(false)),
        Some(now),
    )
}

pub fn reconcile_modes_sync(paths: &ModePaths) -> io::Result<SessionModes> {
    if !entry_exists(&paths.config_dir.join("modes.json"))?
        && (paths.legacy_state_dir == paths.config_dir
            || !entry_exists(&paths.legacy_state_dir.join("modes.json"))?)
    {
        return Ok(SessionModes::default());
    }
    update_modes(paths, None, None, None)
}

fn update_modes(
    paths: &ModePaths,
    claude: Option<bool>,
    codex: Option<bool>,
    now: Option<i64>,
) -> io::Result<SessionModes> {
    crate::fs_util::ensure_private_dir(&paths.config_dir)?;
    ledger::with_lock(&paths.config_dir.join("modes.lock"), || {
        let current = SessionModes::load_persistent(&paths.config_dir, &paths.legacy_state_dir)?;
        let mut modes = current.clone();
        modes.claude_ultracode = claude.unwrap_or(current.claude_ultracode);
        modes.gpt_astra_persistent = codex.unwrap_or(current.gpt_astra_persistent);
        if let Some(time) = now {
            modes.updated_at = time.max(0);
        }

        // An omitted toggle reconciles its CLI without claiming an unrelated manual setting.
        let edits = [
            sync::prepare_claude_sync(paths, &mut modes, claude.is_none())?,
            sync::prepare_codex_sync(paths, &mut modes, codex.is_none())?,
        ];
        let file = paths.config_dir.join("modes.json");
        let save = now.is_some() || modes != current || !entry_exists(&file)?;
        let applied = sync::apply(&paths.config_dir, edits)?;
        if save {
            if let Err(e) = ledger::atomic_json(&file, &modes) {
                applied.rollback();
                return Err(e);
            }
        }
        if paths.legacy_state_dir != paths.config_dir {
            if let Err(e) = remove_legacy(paths) {
                eprintln!("chain-home: could not remove legacy modes.json: {e}");
            }
        }
        Ok(modes)
    })
}

fn remove_legacy(paths: &ModePaths) -> io::Result<()> {
    let legacy = paths.legacy_state_dir.join("modes.json");
    if !legacy.try_exists()?
        || fs::canonicalize(&paths.legacy_state_dir)? == fs::canonicalize(&paths.config_dir)?
    {
        return Ok(());
    }
    match fs::remove_file(legacy) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn cli_stem_is(engine: &EngineConfig, expected: &str) -> bool {
    engine.kind == "cli"
        && Path::new(&engine.command)
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|stem| stem.eq_ignore_ascii_case(expected))
}

pub fn is_claude_cli(engine: &EngineConfig) -> bool {
    cli_stem_is(engine, "claude")
}

pub fn is_codex_cli(engine: &EngineConfig) -> bool {
    cli_stem_is(engine, "codex")
}

pub fn is_haiku_model(model: &str) -> bool {
    model.trim().to_ascii_lowercase().contains("haiku")
}

pub fn is_gpt_6_3_astra(model: &str) -> bool {
    let lower = model.trim().to_ascii_lowercase();
    lower == "gpt-6.3-astra"
        || lower
            .strip_prefix("gpt-6.3-astra")
            .is_some_and(|rest| rest.starts_with(['-', '@']))
}

pub fn codex_home_dir() -> PathBuf {
    crate::config::env_path("CHAIN_HOME_CODEX_HOME")
        .unwrap_or_else(|| crate::paths::home_dir().join(".codex"))
}

#[derive(Deserialize)]
struct ModelsCache {
    #[serde(default)]
    models: Vec<CachedModel>,
}

#[derive(Deserialize)]
struct CachedModel {
    #[serde(default)]
    slug: String,
    #[serde(default)]
    supported_reasoning_levels: Vec<ReasoningLevel>,
}

#[derive(Deserialize)]
struct ReasoningLevel {
    #[serde(default)]
    effort: String,
}

impl CachedModel {
    fn supports_persistent(&self) -> bool {
        self.supported_reasoning_levels
            .iter()
            .any(|l| l.effort.trim().eq_ignore_ascii_case("persistent"))
    }
}

fn load_models_cache(codex_home: &Path) -> Option<ModelsCache> {
    let file = fs::File::open(codex_home.join("models_cache.json")).ok()?;
    if file.metadata().ok()?.len() > MAX_MODELS_CACHE_BYTES {
        return None;
    }
    let mut buf = Vec::new();
    file.take(MAX_MODELS_CACHE_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_MODELS_CACHE_BYTES {
        return None;
    }
    serde_json::from_slice(&buf).ok()
}

pub fn codex_model_supports_persistent_in(codex_home: &Path, model: &str) -> bool {
    let trimmed = model.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(cache) = load_models_cache(codex_home) {
        let matched = cache
            .models
            .iter()
            .find(|entry| entry.slug.trim().eq_ignore_ascii_case(trimmed))
            .or_else(|| {
                (!trimmed.starts_with('<')).then(|| {
                    cache.models.iter().find(|entry| {
                        let slug = entry.slug.trim();
                        !slug.is_empty() && crate::runner::process::models_match(slug, trimmed)
                    })
                })?
            });
        if let Some(entry) = matched {
            return entry.supports_persistent();
        }
    }
    is_gpt_6_3_astra(trimmed)
}

pub fn codex_model_supports_persistent(model: &str) -> bool {
    codex_model_supports_persistent_in(&codex_home_dir(), model)
}

pub fn detected_persistent_models(codex_home: &Path) -> Vec<String> {
    let mut slugs: BTreeSet<String> = load_models_cache(codex_home)
        .into_iter()
        .flat_map(|cache| cache.models)
        .filter(CachedModel::supports_persistent)
        .map(|entry| entry.slug.trim().to_owned())
        .filter(|slug| !slug.is_empty())
        .collect();
    if slugs.is_empty() {
        slugs.insert("gpt-6.3-astra".to_owned());
    }
    slugs.into_iter().collect()
}

enum SettingsSlot {
    Separate(usize),
    Inline(usize),
    MissingValue,
}

fn find_last_settings_slot(args: &[String]) -> Option<SettingsSlot> {
    let mut found = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--settings" {
            if i + 1 < args.len() {
                found = Some(SettingsSlot::Separate(i + 1));
                i += 2;
            } else {
                found = Some(SettingsSlot::MissingValue);
                i += 1;
            }
        } else if args[i].starts_with("--settings=") {
            found = Some(SettingsSlot::Inline(i));
            i += 1;
        } else {
            i += 1;
        }
    }
    found
}

fn merge_claude_setting_json(raw: &str, key: &str, val: Value) -> Option<String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let Value::Object(mut map) = serde_json::from_str::<Value>(trimmed).ok()? else {
        return None;
    };
    map.insert(key.into(), val);
    serde_json::to_string(&Value::Object(map)).ok()
}

fn merge_ultracode_json(raw: &str, enabled: bool) -> Option<String> {
    merge_claude_setting_json(raw, "ultracode", Value::Bool(enabled))
}

pub(crate) fn apply_claude_disable_hooks(argv: &mut Vec<String>) -> bool {
    let end = argv.iter().position(|a| a == "--").unwrap_or(argv.len());
    let merge = |raw: &str| merge_claude_setting_json(raw, "disableAllHooks", Value::Bool(true));
    match find_last_settings_slot(&argv[..end]) {
        Some(SettingsSlot::MissingValue) => return false,
        Some(SettingsSlot::Separate(idx)) => {
            if let Some(merged) = merge(&argv[idx]) {
                argv[idx] = merged;
                return true;
            }
        }
        Some(SettingsSlot::Inline(idx)) => {
            if let Some(merged) = argv[idx].strip_prefix("--settings=").and_then(merge) {
                argv[idx] = format!("--settings={merged}");
                return true;
            }
        }
        None => {}
    }
    argv.splice(
        end..end,
        ["--settings".into(), r#"{"disableAllHooks":true}"#.into()],
    );
    true
}

fn is_reasoning_effort_override(pair: &str) -> bool {
    pair.split_once('=')
        .is_some_and(|(key, _)| key.trim() == "model_reasoning_effort")
}

fn normalize_claude_effort(argv: &mut Vec<String>) {
    let end = argv.iter().position(|a| a == "--").unwrap_or(argv.len());
    let mut cleaned = Vec::with_capacity(argv.len() + 2);
    let mut i = 0;
    while i < end {
        if argv[i] == "--effort" {
            i += if i + 1 < end && !argv[i + 1].starts_with('-') {
                2
            } else {
                1
            };
            continue;
        }
        if argv[i].starts_with("--effort=") {
            i += 1;
            continue;
        }
        cleaned.push(argv[i].clone());
        i += 1;
    }
    cleaned.extend_from_slice(&argv[end..]);
    *argv = cleaned;
    let insert_at = argv.iter().position(|a| a == "--").unwrap_or(argv.len());
    argv.splice(
        insert_at..insert_at,
        ["--effort".to_owned(), "xhigh".to_owned()],
    );
}

fn apply_claude_ultracode(argv: &mut Vec<String>, engine: &EngineConfig, enabled: bool) -> bool {
    let end = argv.iter().position(|a| a == "--").unwrap_or(argv.len());
    let applied = match find_last_settings_slot(&argv[..end]) {
        None => {
            argv.splice(
                end..end,
                [
                    "--settings".to_owned(),
                    serde_json::json!({"ultracode":enabled}).to_string(),
                ],
            );
            true
        }
        Some(SettingsSlot::Separate(idx)) => merge_ultracode_json(&argv[idx], enabled)
            .map(|merged| argv[idx] = merged)
            .is_some(),
        Some(SettingsSlot::Inline(idx)) => argv[idx]
            .strip_prefix("--settings=")
            .and_then(|raw| merge_ultracode_json(raw, enabled))
            .map(|merged| argv[idx] = format!("--settings={merged}"))
            .is_some(),
        Some(SettingsSlot::MissingValue) => false,
    };
    if applied && enabled {
        normalize_claude_effort(argv);
    }
    if !applied {
        eprintln!(
            "[ORCH-MODE-SKIP] engine_cmd={} mode={} reason=non-inline-settings",
            engine.command,
            if enabled {
                "ultracode"
            } else {
                "ultracode-off"
            }
        );
    }
    applied
}

fn apply_gpt_astra_persistent(argv: &mut Vec<String>) {
    let end = argv.iter().position(|a| a == "--").unwrap_or(argv.len());
    let mut cleaned = Vec::with_capacity(argv.len() + 2);
    let mut i = 0;
    while i < end {
        let arg = &argv[i];
        if (arg == "-c" || arg == "--config") && i + 1 < end {
            if is_reasoning_effort_override(&argv[i + 1]) {
                i += 2;
                continue;
            }
            cleaned.push(argv[i].clone());
            cleaned.push(argv[i + 1].clone());
            i += 2;
            continue;
        }
        if arg
            .strip_prefix("--config=")
            .or_else(|| arg.strip_prefix("-c="))
            .or_else(|| arg.strip_prefix("-c"))
            .is_some_and(is_reasoning_effort_override)
        {
            i += 1;
            continue;
        }
        cleaned.push(arg.clone());
        i += 1;
    }
    cleaned.extend_from_slice(&argv[end..]);
    *argv = cleaned;
    let insert_at = argv.iter().position(|a| a == "--").unwrap_or(argv.len());
    argv.splice(
        insert_at..insert_at,
        [
            "-c".to_owned(),
            r#"model_reasoning_effort="persistent""#.to_owned(),
        ],
    );
}

pub fn apply_to_argv(
    argv: &mut Vec<String>,
    engine: &EngineConfig,
    mode: &str,
    model: &str,
    modes: &SessionModes,
) -> Vec<String> {
    apply_to_argv_in(argv, engine, mode, model, modes, &codex_home_dir())
}

fn apply_to_argv_in(
    argv: &mut Vec<String>,
    engine: &EngineConfig,
    mode: &str,
    model: &str,
    modes: &SessionModes,
    codex_home: &Path,
) -> Vec<String> {
    let mut applied = Vec::new();
    let is_write = mode.eq_ignore_ascii_case("write");
    let enabled = modes.claude_ultracode;
    let claude = is_claude_cli(engine);
    let haiku = is_haiku_model(model);
    if contracts::should_apply_claude_ultracode(enabled, is_write, claude, haiku) {
        if apply_claude_ultracode(argv, engine, true) {
            applied.push("ultracode".into());
        }
    } else if contracts::should_suppress_claude_ultracode(enabled, is_write, claude, haiku) {
        apply_claude_ultracode(argv, engine, false);
    }
    let codex = is_codex_cli(engine);
    let supports_persistent = codex
        && is_write
        && modes.gpt_astra_persistent
        && codex_model_supports_persistent_in(codex_home, model);
    if contracts::should_apply_gpt_astra_persistent(
        modes.gpt_astra_persistent,
        is_write,
        codex,
        supports_persistent,
    ) {
        apply_gpt_astra_persistent(argv);
        applied.push("persistent".into());
    }
    applied
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Toggle {
    On,
    Off,
}

impl Toggle {
    fn as_bool(self) -> bool {
        matches!(self, Self::On)
    }
}

#[derive(Args)]
pub struct ModesArgs {
    #[arg(
        long,
        value_enum,
        conflicts_with = "clear_all",
        help = "Claude UltraCode 모드를 영구 저장하고 전역 설정 ~/.claude/settings.json에 동기화"
    )]
    pub claude_ultracode: Option<Toggle>,
    #[arg(
        long,
        visible_alias = "gpt-persistent",
        value_enum,
        conflicts_with = "clear_all",
        help = "GPT Persistent 모드를 영구 저장하고 전역 설정 ~/.codex/config.toml에 동기화"
    )]
    pub gpt_astra_persistent: Option<Toggle>,
    #[arg(
        long,
        conflicts_with_all = ["claude_ultracode", "gpt_astra_persistent"],
        help = "모든 세션 자동 적용 모드 해제"
    )]
    pub clear_all: bool,
    #[arg(long, conflicts_with_all = ["claude_ultracode", "gpt_astra_persistent", "clear_all"], help = "저장된 세션 모드를 config 디렉터리로 이관하고 전역 Claude/Codex 설정과 재동기화")]
    pub sync: bool,
    #[arg(long, help = "세션 모드 상태를 JSON으로 출력")]
    pub json: bool,
}

pub fn run_modes(args: ModesArgs) -> io::Result<()> {
    let paths = ModePaths::from_env();
    let modes = if args.sync {
        reconcile_modes_sync(&paths)?
    } else if args.clear_all
        || args.claude_ultracode.is_some()
        || args.gpt_astra_persistent.is_some()
    {
        set_modes_and_sync(
            &paths,
            args.claude_ultracode.map(Toggle::as_bool),
            args.gpt_astra_persistent.map(Toggle::as_bool),
            args.clear_all,
            ledger::now(),
        )?
    } else {
        SessionModes::load_persistent(&paths.config_dir, &paths.legacy_state_dir)?
    };
    if args.json {
        return status::print_json(&modes);
    }
    let state = |on: bool| if on { "ON" } else { "OFF" };
    let detected = detected_persistent_models(&paths.codex_home);
    println!("Claude UltraCode: {}", state(modes.claude_ultracode));
    println!(
        "GPT Astra Persistent: {}",
        state(modes.gpt_astra_persistent)
    );
    println!("Persistent 자동 감지 모델: {}", detected.join(", "));
    Ok(())
}
