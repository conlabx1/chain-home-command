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

    #[test]
    fn ui_keeps_configured_engines_and_unshadowed_available_clis() {
        let check = |rows: &[(&str, bool, &str, &str)], expected: &[&str]| {
            let rows = rows.iter().map(|&(name, available, model, tier)| {
                let stem = name.split('-').next().unwrap();
                EngineRow::test_fixture(name, name, available, model, tier, !tier.is_empty(), stem)
            });
            let kept = filter_ui_engines(rows.collect());
            let names: Vec<_> = kept.iter().map(|r| r.name.as_str()).collect();
            assert_eq!(names, expected);
            let serialized = serde_json::to_value(&kept[0]).unwrap();
            for key in ["configured", "command_stem", "commandStem"] {
                assert!(serialized.get(key).is_none());
            }
        };
        let bare = ("codex", true, "", "");
        let security = ("codex-sec", true, "gpt-5-sec", "security");
        check(
            &[
                ("gemini", false, "", ""),
                ("agy", true, "", ""),
                ("agy-neon", true, "gemini-neon", "deep"),
                ("claude", true, "", ""),
                ("claude-opus", true, "claude-opus-5-6", "deep"),
                ("claude-opus-api", false, "claude-opus-5-6", "deep"),
                bare,
            ],
            &["agy-neon", "claude-opus", "claude-opus-api", "codex"],
        );
        check(
            &[bare, security, ("codex-down", false, "gpt-5", "deep")],
            &["codex", "codex-sec", "codex-down"],
        );
        check(
            &[bare, security, ("codex-deep", true, "gpt-5", "deep")],
            &["codex-sec", "codex-deep"],
        );
    }
}
