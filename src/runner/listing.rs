use super::{
    engine_entries, env, io, print_json, quota, state_dir_path, BTreeMap, EngineConfig, Engines,
    Path,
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
}

impl EngineRow {
    pub(crate) fn engine_pool(&self) -> (&str, &str) {
        (&self.name, &self.provider_pool)
    }
}

pub(crate) fn engine_list(dir: &Path) -> io::Result<Vec<EngineRow>> {
    Ok(engine_entries()?
        .into_iter()
        .map(|(name, e)| EngineRow {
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
        })
        .collect())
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
