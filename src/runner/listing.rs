use super::{
    env, io, load_engine_config, print_json, quota, state_dir_path, BTreeMap, BTreeSet,
    EngineConfig, Engines, Path,
};
use serde::Serialize;

#[derive(Serialize)]
pub(crate) struct EngineRow {
    name: String,
    kind: String,
    available: bool,
    aliases: Vec<String>,
    fallback_engine: String,
    model: String,
    tier: String,
    provider_pool: String,
    remaining_percent: Option<f64>,
    in_cooldown: bool,
    #[serde(skip)]
    configured: bool,
    #[serde(skip)]
    command_stem: String,
}

impl EngineRow {
    pub(crate) fn engine_pool(&self) -> (&str, &str) {
        (&self.name, &self.provider_pool)
    }

    #[cfg(test)]
    pub(crate) fn test_fixture(
        name: &str,
        provider_pool: &str,
        available: bool,
        model: &str,
        tier: &str,
        configured: bool,
        command_stem: &str,
    ) -> Self {
        Self {
            name: name.into(),
            kind: "cli".into(),
            available,
            aliases: Vec::new(),
            fallback_engine: String::new(),
            model: model.into(),
            tier: tier.into(),
            provider_pool: provider_pool.into(),
            remaining_percent: None,
            in_cooldown: false,
            configured,
            command_stem: command_stem.into(),
        }
    }
}

pub(crate) fn engine_list(dir: &Path) -> io::Result<Vec<EngineRow>> {
    let cfg_engines = load_engine_config()?;
    let entries = Engines::new(&cfg_engines)?.entries;
    Ok(entries
        .into_iter()
        .map(|(name, e)| {
            let configured = cfg_engines.contains_key(&name);
            let command_stem = Path::new(&e.command)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            EngineRow {
                available: Engines::ready(&e, dir),
                provider_pool: e.effective_pool(&name),
                name,
                kind: e.kind,
                aliases: e.aliases,
                fallback_engine: e.fallback_engine,
                model: e.model.unwrap_or_default(),
                tier: e.tier,
                remaining_percent: None,
                in_cooldown: false,
                configured,
                command_stem,
            }
        })
        .collect())
}

pub(crate) fn filter_ui_engines(rows: Vec<EngineRow>) -> Vec<EngineRow> {
    let configured_stems: BTreeSet<String> = rows
        .iter()
        .filter(|row| {
            row.kind == "cli"
                && row.configured
                && row.available
                && !row.tier.is_empty()
                && row.tier != "security"
                && !row.command_stem.is_empty()
        })
        .map(|row| row.command_stem.clone())
        .collect();
    rows.into_iter()
        .filter(|row| {
            let unconfigured_unavailable = !row.configured && !row.available;
            let bare_shadowed = row.kind == "cli"
                && !row.configured
                && row.tier.is_empty()
                && row.model.is_empty()
                && configured_stems.contains(&row.command_stem);
            !unconfigured_unavailable && !bare_shadowed
        })
        .collect()
}

pub(crate) fn inspect_engine_pools(
    state_dir: &Path,
    dir: &Path,
    rows: &mut [EngineRow],
    refresh: bool,
    probe_orca: bool,
) -> io::Result<BTreeMap<String, quota::PoolStatus>> {
    let entries = rows
        .iter()
        .map(|row| {
            let engine = EngineConfig {
                provider_pool: row.provider_pool.clone(),
                ..Default::default()
            };
            (row.name.clone(), engine)
        })
        .collect();
    let pools = quota::inspect_pools_with_orca(state_dir, dir, &entries, refresh, probe_orca)?;
    for row in rows {
        if let Some(pool) = pools.get(&row.provider_pool) {
            row.remaining_percent = pool.remaining_percent;
            row.in_cooldown = pool.in_cooldown;
        }
    }
    Ok(pools)
}

pub fn engines(json: bool) -> io::Result<()> {
    let dir = env::current_dir()?;
    let mut rows = engine_list(&dir)?;
    if let Err(e) = inspect_engine_pools(&state_dir_path(), &dir, &mut rows, false, true) {
        eprintln!("chain-home: {e}");
    }
    if json {
        return print_json(&rows);
    }
    for r in rows {
        println!(
            "{} ({}) {}  모델 {}  등급 {}  풀 {}  잔여 {}  대기 {}  별칭 {}  폴백 {}",
            r.name,
            r.kind,
            r.available,
            r.model,
            r.tier,
            quota::display_pool(&r.provider_pool),
            quota::percent(r.remaining_percent),
            r.in_cooldown,
            r.aliases.join(", "),
            r.fallback_engine
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(
        name: &str,
        kind: &str,
        available: bool,
        model: &str,
        tier: &str,
        configured: bool,
        command_stem: &str,
    ) -> EngineRow {
        EngineRow {
            name: name.into(),
            kind: kind.into(),
            available,
            aliases: Vec::new(),
            fallback_engine: String::new(),
            model: model.into(),
            tier: tier.into(),
            provider_pool: name.into(),
            remaining_percent: None,
            in_cooldown: false,
            configured,
            command_stem: command_stem.into(),
        }
    }

    #[test]
    fn filter_ui_engines_removes_unconfigured_unavailable_and_shadowed_bare_clis() {
        let rows = vec![
            row("openai-api", "http", false, "gpt-5", "", false, ""),
            row(
                "anthropic-api",
                "http",
                false,
                "claude-sonnet-4-5",
                "",
                false,
                "",
            ),
            row("gemini-api", "http", false, "gemini-2.5-pro", "", false, ""),
            row("gemini", "cli", false, "", "", false, "gemini"),
            row("agy", "cli", true, "", "", false, "agy"),
            row("agy-neon", "cli", true, "gemini-neon", "deep", true, "agy"),
            row("claude", "cli", true, "", "", false, "claude"),
            row(
                "claude-opus",
                "cli",
                true,
                "claude-opus-5-6",
                "deep",
                true,
                "claude",
            ),
            row(
                "claude-opus-api",
                "http",
                false,
                "claude-opus-5-6",
                "deep",
                true,
                "",
            ),
            row("codex", "cli", true, "", "", false, "codex"),
        ];

        let kept = filter_ui_engines(rows);
        let names: Vec<&str> = kept.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["agy-neon", "claude-opus", "claude-opus-api", "codex"]
        );

        let serialized = serde_json::to_value(&kept[0]).expect("serialize engine row");
        assert!(serialized.get("configured").is_none());
        assert!(serialized.get("command_stem").is_none());
        assert!(serialized.get("commandStem").is_none());
    }

    #[test]
    fn filter_ui_engines_keeps_bare_cli_when_only_unavailable_or_security_tier_configured() {
        let rows = vec![
            row("codex", "cli", true, "", "", false, "codex"),
            row(
                "codex-sec",
                "cli",
                true,
                "gpt-5-sec",
                "security",
                true,
                "codex",
            ),
            row("codex-down", "cli", false, "gpt-5", "deep", true, "codex"),
        ];
        let kept = filter_ui_engines(rows);
        let names: Vec<&str> = kept.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["codex", "codex-sec", "codex-down"]);

        let rows_with_active = vec![
            row("codex", "cli", true, "", "", false, "codex"),
            row(
                "codex-sec",
                "cli",
                true,
                "gpt-5-sec",
                "security",
                true,
                "codex",
            ),
            row("codex-deep", "cli", true, "gpt-5", "deep", true, "codex"),
        ];
        let kept_active = filter_ui_engines(rows_with_active);
        let active_names: Vec<&str> = kept_active.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(active_names, vec!["codex-sec", "codex-deep"]);
    }
}
