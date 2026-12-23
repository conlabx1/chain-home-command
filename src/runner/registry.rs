use super::{preflight::EngineHealthStore, process, RunContext};
use crate::{
    config::{load_engine_config, state_dir_path, EngineConfig},
    http_api,
    ledger::now,
    quota::{self, TierCandidate},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
};

pub(crate) const CLIS: [&str; 4] = ["codex", "claude", "agy", "gemini"];

pub(crate) struct Engines {
    pub(super) entries: BTreeMap<String, EngineConfig>,
    aliases: BTreeMap<String, String>,
}

fn unavailable(message: &str, excluded: &BTreeSet<String>) -> io::Error {
    if excluded.is_empty() {
        io::Error::other(message.to_owned())
    } else {
        let pools: Vec<_> = excluded.iter().map(String::as_str).collect();
        io::Error::other(format!("{message} (excluded pools: {})", pools.join(", ")))
    }
}

fn merge_builtin(name: &str, cfg: &EngineConfig, builtin: &EngineConfig) -> EngineConfig {
    let mut custom = cfg.clone();
    if custom.leaf_token.is_none() {
        custom.leaf_token = builtin.leaf_token;
    }
    if custom.kind.is_empty() {
        custom.kind = builtin.kind.clone();
    }
    if custom.kind == "http" {
        for (field, default) in [
            (&mut custom.endpoint, &builtin.endpoint),
            (&mut custom.provider, &builtin.provider),
            (&mut custom.api_key_env, &builtin.api_key_env),
        ] {
            if field.is_empty() {
                field.clone_from(default);
            }
        }
        if custom.model.is_none() {
            custom.model.clone_from(&builtin.model);
        }
    } else if custom.command.is_empty() {
        custom.command = builtin.command.clone();
        if custom.args.is_empty() {
            custom.args = builtin.args.clone();
        }
        if custom.args_readonly.is_empty() {
            custom.args_readonly = builtin.args_readonly.clone();
        }
        if custom.args_write.is_empty() {
            custom.args_write = builtin.args_write.clone();
        }
    }
    custom.provider_pool = custom.effective_pool(name).trim().to_ascii_lowercase();
    custom
}

impl Engines {
    pub(super) fn new(cfg: &BTreeMap<String, EngineConfig>) -> io::Result<Self> {
        let mut entries: BTreeMap<String, _> = CLIS
            .into_iter()
            .map(|name| (name.into(), process::cli(name)))
            .collect();
        for name in http_api::BUILTINS {
            let builtin = http_api::builtin(name)
                .ok_or_else(|| io::Error::other("unknown built-in HTTP engine"))?;
            entries.insert(name.into(), builtin);
        }
        for (name, cfg) in cfg {
            let mut custom = match entries.get(name) {
                Some(builtin) => merge_builtin(name, cfg, builtin),
                None => cfg.clone(),
            };
            if custom.kind.is_empty() {
                custom.kind = "cli".into();
            }
            if !matches!(custom.kind.as_str(), "cli" | "http") {
                return Err(io::Error::other("unknown engine kind"));
            }
            custom.provider_pool = custom.effective_pool(name).trim().to_ascii_lowercase();
            entries.insert(name.clone(), custom);
        }
        let mut aliases = BTreeMap::new();
        for (name, engine) in &entries {
            for alias in &engine.aliases {
                if alias == "auto"
                    || entries.contains_key(alias)
                    || aliases.insert(alias.clone(), name.clone()).is_some()
                {
                    return Err(io::Error::other("duplicate engine alias"));
                }
            }
        }
        Ok(Self { entries, aliases })
    }

    pub(super) fn resolve(&self, name: &str) -> io::Result<(&str, &EngineConfig)> {
        let key = self.aliases.get(name).map_or(name, String::as_str);
        self.entries
            .get_key_value(key)
            .map(|(n, e)| (n.as_str(), e))
            .ok_or_else(|| io::Error::other("unknown worker engine"))
    }

    pub(crate) fn ready(engine: &EngineConfig, dir: &Path) -> bool {
        if engine.kind == "http" {
            http_api::ready(engine, dir)
        } else {
            process::executable(&engine.command, dir).is_some()
        }
    }

    pub(super) fn auto(
        &self,
        mode: &str,
        dir: &Path,
        untiered_only: bool,
        excluded: &BTreeSet<String>,
        health: Option<&EngineHealthStore>,
        now_ts: i64,
    ) -> io::Result<&str> {
        let mut skipped_unhealthy = Vec::new();
        for (kind, defaults) in [
            ("cli", CLIS.as_slice()),
            ("http", http_api::BUILTINS.as_slice()),
        ] {
            if kind == "http" && mode == "write" {
                break;
            }
            let custom = self
                .entries
                .keys()
                .map(String::as_str)
                .filter(|name| !defaults.contains(name));
            for name in defaults.iter().copied().chain(custom) {
                let e = &self.entries[name];
                if e.kind == kind
                    && e.tier != "security"
                    && (!untiered_only || e.tier.is_empty())
                    && !excluded.contains(&e.effective_pool(name).trim().to_ascii_lowercase())
                    && Self::ready(e, dir)
                {
                    if health.is_some_and(|store| store.is_unhealthy(name, now_ts).is_some()) {
                        skipped_unhealthy.push(name);
                        continue;
                    }
                    return Ok(name);
                }
            }
        }
        if !skipped_unhealthy.is_empty() {
            return Err(io::Error::other(format!(
                "all ready worker engines are temporarily unhealthy: {}",
                skipped_unhealthy.join(", ")
            )));
        }
        Err(unavailable("no available worker engine", excluded))
    }

    pub(super) fn route(
        &self,
        tier: &str,
        ctx: &RunContext,
        patch: bool,
    ) -> io::Result<Vec<TierCandidate>> {
        let (mode, dir, excluded) = (ctx.mode.as_str(), ctx.dir.as_path(), &ctx.excluded);
        let state = state_dir_path();
        let current = now();
        let health = if ctx.cfg.workflow.broken_engine_cooldown_sec > 0 {
            Some(EngineHealthStore::load(&state, current)?)
        } else {
            None
        };
        let mut pools = quota::inspect_pools(&state, dir, &self.entries, false)?;
        let boosts = crate::boost::BoostStore::load(&state, current)?;
        let tiered = self.entries.values().any(|e| e.tier == tier);
        let mut skipped_unhealthy = Vec::new();
        let mut ready = Vec::new();
        for (name, e) in &self.entries {
            let matches = !tiered
                || (e.tier == tier
                    && e.supports_mode(mode, patch)
                    && !excluded.contains(&e.effective_pool(name).trim().to_ascii_lowercase())
                    && Self::ready(e, dir));
            if !matches {
                continue;
            }
            if tiered
                && health
                    .as_ref()
                    .is_some_and(|h| h.is_unhealthy(name, current).is_some())
            {
                skipped_unhealthy.push(name.as_str());
                continue;
            }
            ready.push((name.as_str(), e));
        }
        if tiered && ready.is_empty() && !skipped_unhealthy.is_empty() {
            return Err(io::Error::other(format!(
                "all ready {tier} tier engines are temporarily unhealthy: {}",
                skipped_unhealthy.join(", ")
            )));
        }
        let engine_pools: Vec<_> = ready
            .iter()
            .map(|(name, e)| e.effective_pool(name))
            .collect();
        let active_engines: Vec<_> = ready
            .iter()
            .zip(&engine_pools)
            .map(|((name, _), pool)| (*name, pool.as_str()))
            .collect();
        crate::allocate::overlay_live_occupancy(
            &state,
            dir,
            &mut pools,
            &ctx.cfg,
            &boosts,
            &active_engines,
        )?;
        if !tiered {
            if tier == "security" {
                return Err(io::Error::other("no security tier engine configured"));
            }
            let name = self.auto(mode, dir, true, excluded, health.as_ref(), current)?;
            let mut candidate = TierCandidate::from_engine(name, &self.entries[name], &pools);
            candidate.pace_adjustment = 0.0;
            return Ok(vec![candidate]);
        }
        let ranked = quota::select_tier_candidates_with_boosts(
            tier,
            mode,
            patch,
            &ready,
            &pools,
            ctx.cfg.allocation.active_load_penalty,
            &boosts,
        )
        .map_err(|err| unavailable(&err.to_string(), excluded))?;
        if ranked.is_empty() {
            return Err(unavailable(
                &format!("no ready {tier} tier engine for {mode} mode"),
                excluded,
            ));
        }
        Ok(ranked)
    }
}

pub(crate) fn engine_entries() -> io::Result<BTreeMap<String, EngineConfig>> {
    Ok(Engines::new(&load_engine_config()?)?.entries)
}
