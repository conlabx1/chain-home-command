use crate::{
    config::{state_dir_path, EngineConfig},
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

#[cfg(test)]
mod tests;

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionModes {
    pub claude_ultracode: bool,
    pub gpt_astra_persistent: bool,
    pub updated_at: i64,
}

fn invalid_data(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

impl SessionModes {
    pub fn load(state_dir: &Path) -> io::Result<Self> {
        let modes: Self = match fs::read(state_dir.join("modes.json")) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(invalid_data)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e),
        };
        if modes.updated_at < 0 {
            return Err(invalid_data("negative updatedAt in modes.json"));
        }
        Ok(modes)
    }
}

pub fn set_modes(
    state_dir: &Path,
    claude_ultracode: Option<bool>,
    gpt_astra_persistent: Option<bool>,
    clear_all: bool,
    now: i64,
) -> io::Result<SessionModes> {
    let has_toggle = claude_ultracode.is_some() || gpt_astra_persistent.is_some();
    if (clear_all && has_toggle) || (!clear_all && !has_toggle) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "specify at least one mode toggle or --clear-all alone",
        ));
    }
    fs::create_dir_all(state_dir)?;
    ledger::with_lock(&state_dir.join("modes.lock"), || {
        let mut modes = SessionModes::load(state_dir)?;
        if clear_all {
            modes.claude_ultracode = false;
            modes.gpt_astra_persistent = false;
        } else {
            if let Some(value) = claude_ultracode {
                modes.claude_ultracode = value;
            }
            if let Some(value) = gpt_astra_persistent {
                modes.gpt_astra_persistent = value;
            }
        }
        modes.updated_at = now.max(0);
        ledger::atomic_json(&state_dir.join("modes.json"), &modes)?;
        Ok(modes)
    })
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

fn merge_ultracode_json(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let Value::Object(mut map) = serde_json::from_str::<Value>(trimmed).ok()? else {
        return None;
    };
    map.insert("ultracode".into(), Value::Bool(true));
    serde_json::to_string(&Value::Object(map)).ok()
}

fn is_reasoning_effort_override(pair: &str) -> bool {
    pair.split_once('=')
        .is_some_and(|(key, _)| key.trim() == "model_reasoning_effort")
}

fn apply_claude_ultracode(argv: &mut Vec<String>, engine: &EngineConfig) -> bool {
    let end = argv.iter().position(|a| a == "--").unwrap_or(argv.len());
    let applied = match find_last_settings_slot(&argv[..end]) {
        None => {
            argv.splice(
                end..end,
                ["--settings".to_owned(), r#"{"ultracode":true}"#.to_owned()],
            );
            true
        }
        Some(SettingsSlot::Separate(idx)) => merge_ultracode_json(&argv[idx])
            .map(|merged| argv[idx] = merged)
            .is_some(),
        Some(SettingsSlot::Inline(idx)) => argv[idx]
            .strip_prefix("--settings=")
            .and_then(merge_ultracode_json)
            .map(|merged| argv[idx] = format!("--settings={merged}"))
            .is_some(),
        Some(SettingsSlot::MissingValue) => false,
    };
    if !applied {
        eprintln!(
            "[ORCH-MODE-SKIP] engine_cmd={} mode=ultracode reason=non-inline-settings",
            engine.command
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
    let mut applied = Vec::new();
    let is_write = mode.eq_ignore_ascii_case("write");
    if contracts::should_apply_claude_ultracode(
        modes.claude_ultracode,
        is_write,
        is_claude_cli(engine),
        is_haiku_model(model),
    ) && apply_claude_ultracode(argv, engine)
    {
        applied.push("ultracode".into());
    }
    if contracts::should_apply_gpt_astra_persistent(
        modes.gpt_astra_persistent,
        is_write,
        is_codex_cli(engine),
        codex_model_supports_persistent(model),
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
        help = "write 세션 claude CLI(haiku 제외)에 ultracode 자동 주입 전환"
    )]
    pub claude_ultracode: Option<Toggle>,
    #[arg(
        long,
        visible_alias = "gpt-persistent",
        value_enum,
        conflicts_with = "clear_all",
        help = "write 세션 Persistent 지원 GPT 모델(자동 감지, 기본 gpt-6.3-astra)에 persistent 자동 주입 전환"
    )]
    pub gpt_astra_persistent: Option<Toggle>,
    #[arg(
        long,
        conflicts_with_all = ["claude_ultracode", "gpt_astra_persistent"],
        help = "모든 세션 자동 적용 모드 해제"
    )]
    pub clear_all: bool,
    #[arg(long, help = "세션 모드 상태를 JSON으로 출력")]
    pub json: bool,
}

pub fn run_modes(args: ModesArgs) -> io::Result<()> {
    let dir = state_dir_path();
    let modes =
        if args.clear_all || args.claude_ultracode.is_some() || args.gpt_astra_persistent.is_some()
        {
            set_modes(
                &dir,
                args.claude_ultracode.map(Toggle::as_bool),
                args.gpt_astra_persistent.map(Toggle::as_bool),
                args.clear_all,
                ledger::now(),
            )?
        } else {
            SessionModes::load(&dir)?
        };
    if args.json {
        return status::print_json(&modes);
    }
    let state = |on: bool| if on { "ON" } else { "OFF" };
    let detected = detected_persistent_models(&codex_home_dir());
    println!("Claude UltraCode: {}", state(modes.claude_ultracode));
    println!(
        "GPT Astra Persistent: {}",
        state(modes.gpt_astra_persistent)
    );
    println!("Persistent 자동 감지 모델: {}", detected.join(", "));
    Ok(())
}
