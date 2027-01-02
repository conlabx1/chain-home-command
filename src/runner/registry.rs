use super::{
    matched_project,
    preflight::{self, EngineHealthStore},
    process, resolve_excluded_pools, RunArgs, RunContext, SandboxRef,
};
use crate::{
    config::{load_engine_config, state_dir_path, EngineConfig},
    ledger::now,
    quota::{self, TierCandidate},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
    time::Duration,
};

pub(crate) const CLIS: [&str; 4] = ["codex", "claude", "agy", "gemini"];

pub(crate) struct Engines {
    pub(crate) entries: BTreeMap<String, EngineConfig>,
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

fn merge_builtin(cfg: &EngineConfig, builtin: &EngineConfig) -> EngineConfig {
    let mut custom = cfg.clone();
    if custom.leaf_token.is_none() {
        custom.leaf_token = builtin.leaf_token;
    }
    if custom.kind.is_empty() {
        custom.kind = builtin.kind.clone();
    }
    if custom.command.is_empty() {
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
    custom
}

impl Engines {
    pub(crate) fn new(cfg: &BTreeMap<String, EngineConfig>) -> io::Result<Self> {
        let mut entries: BTreeMap<String, _> = CLIS
            .into_iter()
            .map(|name| (name.into(), process::cli(name)))
            .collect();
        for (name, cfg) in cfg {
            if cfg.kind.eq_ignore_ascii_case("http") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "engine '{name}': kind = \"http\" was removed in v4.0.0; migrate to a CLI engine (kind = \"cli\") or remove this section"
                    ),
                ));
            }
            let mut custom = match entries.get(name) {
                Some(builtin) => merge_builtin(cfg, builtin),
                None => cfg.clone(),
            };
            if custom.kind.is_empty() {
                custom.kind = "cli".into();
            }
            if custom.kind != "cli" {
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

    pub(crate) fn resolve(&self, name: &str) -> io::Result<(&str, &EngineConfig)> {
        let key = self.aliases.get(name).map_or(name, String::as_str);
        self.entries
            .get_key_value(key)
            .map(|(n, e)| (n.as_str(), e))
            .ok_or_else(|| io::Error::other("unknown worker engine"))
    }

    pub(crate) fn ready(engine: &EngineConfig, dir: &Path) -> bool {
        process::executable(&engine.command, dir).is_some()
    }

    fn auto(
        &self,
        ctx: &RunContext,
        untiered_only: bool,
        health: &EngineHealthStore,
        denial: impl Fn(&str, &str, &EngineConfig) -> Option<String>,
    ) -> io::Result<&str> {
        let mut first_denial = None;
        let mut skipped_unhealthy = Vec::new();
        let defaults = CLIS.as_slice();
        let custom = self
            .entries
            .keys()
            .map(String::as_str)
            .filter(|name| !defaults.contains(name));
        for name in defaults.iter().copied().chain(custom) {
            let e = &self.entries[name];
            let pool = e.effective_pool(name);
            if e.kind == "cli"
                && e.tier != "security"
                && (!untiered_only || e.tier.is_empty())
                && !ctx.excluded.contains(&pool.trim().to_ascii_lowercase())
                && Self::ready(e, &ctx.dir)
            {
                if let Some(reason) = denial(name, &pool, e) {
                    first_denial.get_or_insert(reason);
                    continue;
                }
                if health.unhealthy.contains_key(name) {
                    skipped_unhealthy.push(name);
                    continue;
                }
                return Ok(name);
            }
        }
        if !skipped_unhealthy.is_empty() {
            return Err(io::Error::other(format!(
                "all ready worker engines are temporarily unhealthy: {}",
                skipped_unhealthy.join(", ")
            )));
        }
        Err(first_denial
            .map(io::Error::other)
            .unwrap_or_else(|| unavailable("no available worker engine", &ctx.excluded)))
    }

    pub(super) fn route(&self, tier: &str, ctx: &RunContext) -> io::Result<Vec<TierCandidate>> {
        let (mode, dir, excluded) = (ctx.mode.as_str(), ctx.dir.as_path(), &ctx.excluded);
        let state = state_dir_path();
        let current = now();
        let health = ctx.routing_health(&state, current)?;
        let mut pools = quota::inspect_pools(&state, dir, &self.entries, false)?;
        let boosts = crate::boost::BoostStore::load(&state, current)?;
        let tiered = self.entries.values().any(|e| e.tier == tier);
        let mut skipped_unhealthy = Vec::new();
        let mut ready = Vec::new();
        for (name, e) in &self.entries {
            let matches = !tiered
                || (e.tier == tier
                    && !excluded.contains(&e.effective_pool(name).trim().to_ascii_lowercase())
                    && Self::ready(e, dir));
            if !matches {
                continue;
            }
            if tiered && health.is_unhealthy(name, current).is_some() {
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
            let name = self.auto(ctx, true, &health, |_, _, _| None)?;
            let mut candidate = TierCandidate::from_engine(name, &self.entries[name], &pools);
            candidate.pace_adjustment = 0.0;
            return Ok(vec![candidate]);
        }
        let ranked = quota::select_tier_candidates_with_boosts(
            tier,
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

impl RunContext {
    pub(super) fn routing_health(&self, dir: &Path, time: i64) -> io::Result<EngineHealthStore> {
        if self.cfg.workflow.broken_engine_cooldown_sec > 0 {
            // load prunes expired entries at the same timestamp used for routing.
            EngineHealthStore::load(dir, time)
        } else {
            Ok(EngineHealthStore::default())
        }
    }

    pub(super) fn probe(
        &self,
        name: &str,
        engine: &EngineConfig,
        dir: &Path,
        sandbox: Option<SandboxRef<'_>>,
    ) -> Result<bool, String> {
        let wf = &self.cfg.workflow;
        let timeout = Duration::from_secs(wf.preflight_timeout_sec);
        let cooldown = wf.broken_engine_cooldown_sec;
        preflight::probe_engine_binary(
            &state_dir_path(),
            name,
            engine,
            dir,
            timeout,
            cooldown,
            sandbox,
        )
    }
}

pub(super) fn filter_queue_preflight(
    ctx: &RunContext,
    registry: &Engines,
    mut queue: Vec<TierCandidate>,
    exec_dir: &Path,
    sandbox: Option<SandboxRef<'_>>,
) -> io::Result<Vec<TierCandidate>> {
    for (idx, cand) in queue.iter().enumerate() {
        let Some(engine) = registry.entries.get(&cand.engine) else {
            continue;
        };
        match ctx.probe(&cand.engine, engine, exec_dir, sandbox) {
            Ok(_) => return Ok(queue.split_off(idx)),
            Err(reason) => eprintln!(
                "[ORCH-PREFLIGHT-SKIP] engine={} reason={reason}",
                cand.engine
            ),
        }
    }
    Err(io::Error::other("all candidate engines failed preflight"))
}

fn effective_engine_model<'a>(
    model_override: Option<&'a str>,
    engine: &'a EngineConfig,
) -> Option<&'a str> {
    model_override
        .filter(|s| !s.trim().is_empty())
        .or(engine.model.as_deref())
}

fn repo_denial(ctx: &RunContext, name: &str, pool: &str, model: Option<&str>) -> Option<String> {
    crate::policy::repo_rule_denies_engine(
        &ctx.dir,
        &ctx.cfg.policy.repo_model_rules,
        name,
        pool,
        model,
        &ctx.mode,
    )
}

pub(super) fn filter_queue_repo_policy(
    ctx: &RunContext,
    registry: &Engines,
    mut queue: Vec<TierCandidate>,
    model_override: Option<&str>,
) -> io::Result<Vec<TierCandidate>> {
    if ctx.cfg.policy.repo_model_rules.is_empty() || queue.is_empty() {
        return Ok(queue);
    }
    let mut denied = None;
    queue.retain(|cand| {
        let model = registry
            .entries
            .get(&cand.engine)
            .and_then(|e| effective_engine_model(model_override, e));
        if let Some(reason) = repo_denial(ctx, &cand.engine, &cand.pool, model) {
            denied.get_or_insert(reason);
            return false;
        }
        true
    });
    if let Some(reason) = denied.filter(|_| queue.is_empty()) {
        return Err(io::Error::other(reason));
    }
    Ok(queue)
}

fn select_auto_engine<'a>(
    ctx: &RunContext,
    registry: &'a Engines,
    model_override: Option<&str>,
    untiered_only: bool,
) -> io::Result<&'a str> {
    let health = ctx.routing_health(&state_dir_path(), now())?;
    registry.auto(ctx, untiered_only, &health, |name, pool, e| {
        repo_denial(ctx, name, pool, effective_engine_model(model_override, e))
    })
}

pub(super) fn select_engine<'a>(
    ctx: &RunContext,
    registry: &'a Engines,
    tier_queue: &[TierCandidate],
    args: &RunArgs,
) -> io::Result<(&'a str, &'a EngineConfig)> {
    let name = if let (Some(tier), Some(first)) = (&args.tier, tier_queue.first()) {
        let pace = if !first.pace_status.is_empty() && first.pace_status != "unknown" {
            format!(" pace={}({:+.1})", first.pace_status, first.pace_adjustment)
        } else {
            String::new()
        };
        let boost = if first.boosted {
            format!(" boost=+{:.0}", first.boost_bonus)
        } else {
            String::new()
        };
        eprintln!(
            "[ORCH-ROUTE] tier={tier} engine={} pool={} remaining={}{}{boost}",
            first.engine,
            first.pool,
            quota::percent(first.remaining_percent),
            pace
        );
        &first.engine
    } else if ctx.name == "auto" {
        select_auto_engine(ctx, registry, args.model.as_deref(), false)?
    } else {
        &ctx.name
    };
    let (name, engine) = registry.resolve(name)?;
    let pool = engine.effective_pool(name);
    let base_excluded = resolve_excluded_pools(
        &ctx.cfg,
        matched_project(&ctx.cfg, &ctx.dir),
        &args.exclude_pool,
    );
    if base_excluded.contains(&pool.trim().to_ascii_lowercase()) {
        return Err(io::Error::other(format!(
            "engine '{name}' uses excluded pool '{pool}'"
        )));
    }
    let model = effective_engine_model(args.model.as_deref(), engine);
    if let Some(reason) = repo_denial(ctx, name, &pool, model) {
        return Err(io::Error::other(reason));
    }
    Ok((name, engine))
}

pub(super) fn initial_queue(
    ctx: &RunContext,
    registry: &Engines,
    args: &RunArgs,
) -> io::Result<Vec<TierCandidate>> {
    let Some(tier) = args.tier.as_deref() else {
        return Ok(Vec::new());
    };
    let queue = registry.route(tier, ctx)?;
    let model = args.model.as_deref();
    match filter_queue_repo_policy(ctx, registry, queue, model) {
        Err(_) if !registry.entries.values().any(|e| e.tier == tier) => {
            let name = select_auto_engine(ctx, registry, model, true)?;
            let engine = &registry.entries[name];
            Ok(vec![TierCandidate::from_engine(
                name,
                engine,
                &BTreeMap::new(),
            )])
        }
        result => result,
    }
}
