use super::{
    cli::display_time, is_false, PoolCache, PoolStatus, DEFAULT_QUOTA_THRESHOLD,
    FIVE_HOUR_MIN_ELAPSED_SEC, FIVE_HOUR_WINDOW_SEC, PACE_SCORE_CAP, WEEKLY_MIN_ELAPSED_SEC,
    WEEKLY_WINDOW_SEC,
};
use crate::{
    config::{EngineConfig, TIERS},
    contracts::{boost_overrides_priority, is_boost_hard_floored},
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io};

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PoolPace {
    pub window: String,
    pub status: String,
    pub burn_rate: Option<f64>,
    pub slack_percent: Option<f64>,
    pub remaining_time_percent: Option<f64>,
    pub routing_adjustment: f64,
    pub weekly_protected: bool,
}

impl Default for PoolPace {
    fn default() -> Self {
        Self {
            window: String::new(),
            status: "unknown".into(),
            burn_rate: None,
            slack_percent: None,
            remaining_time_percent: None,
            routing_adjustment: 0.0,
            weekly_protected: false,
        }
    }
}

pub(super) struct WindowPace<'a> {
    pub(super) kind: &'a str,
    pub(super) status: &'static str,
    pub(super) left_sec: i64,
    pub(super) burn_rate: f64,
    pub(super) slack_pct: f64,
    pub(super) remaining_time_pct: f64,
}

pub(super) fn window_pace(
    kind: &str,
    remaining_pct: Option<f64>,
    resets_at: Option<i64>,
    window_sec: i64,
    now_ts: i64,
) -> Option<WindowPace<'_>> {
    let remaining = remaining_pct?;
    let left_sec = resets_at?.checked_sub(now_ts)?;
    if left_sec <= 0 || left_sec > window_sec {
        return None;
    }
    let elapsed_sec = window_sec - left_sec;
    let min_elapsed = match kind {
        "5h" => (window_sec / 10).clamp(1, FIVE_HOUR_MIN_ELAPSED_SEC),
        _ => (window_sec / 28).clamp(1, WEEKLY_MIN_ELAPSED_SEC),
    };
    if elapsed_sec < min_elapsed {
        return None;
    }
    let remaining_time_pct = left_sec as f64 / window_sec as f64 * 100.0;
    let elapsed_ratio = elapsed_sec as f64 / window_sec as f64;
    let used_ratio = ((100.0 - remaining) / 100.0).clamp(0.0, 1.0);
    let slack_pct = remaining - remaining_time_pct;
    let status = if slack_pct >= 12.0 {
        "surplus"
    } else if slack_pct <= -8.0 {
        "fast"
    } else {
        "balanced"
    };
    Some(WindowPace {
        kind,
        status,
        left_sec,
        burn_rate: used_ratio / elapsed_ratio,
        slack_pct,
        remaining_time_pct,
    })
}

pub(crate) fn compute_pool_pace(pool: &str, cache: &PoolCache, now_ts: i64) -> PoolPace {
    if cache.cooldown_until.is_some() || matches!(cache.remaining_percent, None | Some(0.0)) {
        return PoolPace::default();
    }
    let w5 = window_pace(
        "5h",
        cache.five_hour_remaining,
        cache.five_hour_resets_at,
        cache.five_hour_window_sec.unwrap_or(FIVE_HOUR_WINDOW_SEC),
        now_ts,
    );
    let w7 = window_pace(
        "weekly",
        cache.weekly_remaining,
        cache.weekly_resets_at,
        cache.weekly_window_sec.unwrap_or(WEEKLY_WINDOW_SEC),
        now_ts,
    );
    let weekly_protected = cache.weekly_remaining.is_some_and(|r| r <= 20.0)
        || w7.as_ref().is_some_and(|p| p.status == "fast");
    let governing = if weekly_protected {
        w7
    } else {
        // A weekly deficit larger than a fast short-window deficit already triggers protection.
        match w5 {
            Some(short) if short.status != "balanced" => Some(short),
            _ => w7.or(w5),
        }
    };
    let Some(p) = governing else {
        return PoolPace {
            weekly_protected,
            ..Default::default()
        };
    };
    let adjustment = match p.status {
        _ if pool == "anthropic-mythos" => 0.0,
        "fast" => p.slack_pct * 0.45,
        "surplus" if weekly_protected => 0.0,
        "surplus" if p.kind == "5h" => {
            let urgency = (1.0 - p.left_sec as f64 / 7200.0).max(0.0) * 4.0;
            p.slack_pct * 0.30 + urgency
        }
        "surplus" => p.slack_pct * 0.25 + if p.left_sec <= 86_400 { 3.0 } else { 0.0 },
        _ => 0.0,
    };
    let tenth = |v: f64| (v * 10.0).round() / 10.0;
    PoolPace {
        window: p.kind.into(),
        status: p.status.into(),
        burn_rate: Some((p.burn_rate * 100.0).round() / 100.0),
        slack_percent: Some(tenth(p.slack_pct)),
        remaining_time_percent: Some(tenth(p.remaining_time_pct)),
        routing_adjustment: tenth(adjustment.clamp(-PACE_SCORE_CAP, PACE_SCORE_CAP)),
        weekly_protected,
    }
}

fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TierCandidate {
    #[serde(default, skip_serializing_if = "is_false")]
    pub boosted: bool,
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub boost_bonus: f64,
    pub engine: String,
    pub pool: String,
    pub remaining_percent: Option<f64>,
    pub in_cooldown: bool,
    pub pace_status: String,
    pub pace_adjustment: f64,
}

impl TierCandidate {
    pub(crate) fn base_score(&self, status: Option<&PoolStatus>) -> f64 {
        let runs = status.map_or(0, |s| s.runs_5h) as f64;
        match self.remaining_percent {
            Some(r) => r - (runs * 2.5).min(20.0) + self.pace_adjustment,
            None => 50.0 - (runs * 4.0).min(35.0),
        }
    }

    pub(crate) fn from_engine(
        name: &str,
        engine: &EngineConfig,
        pools: &BTreeMap<String, PoolStatus>,
    ) -> Self {
        let pool = engine.effective_pool(name);
        let status = pools.get(&pool);
        let effective_remaining = status
            .filter(|s| !s.stale || s.in_cooldown)
            .and_then(|s| s.remaining_percent);
        let in_cooldown = status.is_some_and(|s| s.in_cooldown);
        let pace_adjustment =
            if engine.tier == "security" || effective_remaining.is_none() || in_cooldown {
                0.0
            } else {
                status.map_or(0.0, |s| s.pace.routing_adjustment)
            };
        Self {
            boosted: false,
            boost_bonus: 0.0,
            engine: name.into(),
            pool,
            remaining_percent: effective_remaining,
            in_cooldown,
            pace_status: status.map_or("unknown", |s| &s.pace.status).into(),
            pace_adjustment,
        }
    }
}

pub(crate) fn validate_tier(tier: &str) -> io::Result<()> {
    if TIERS.contains(&tier) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown tier: {tier}"),
        ))
    }
}

pub(crate) fn load_penalty(load: usize, per_worker: u8) -> f64 {
    let unit = f64::from(per_worker);
    (load as f64 * unit).min(unit * 4.0)
}

pub fn select_tier_candidates(
    tier: &str,
    mode: &str,
    apply_patch: bool,
    candidates: &[(&str, &EngineConfig)],
    pools: &BTreeMap<String, PoolStatus>,
) -> io::Result<Vec<TierCandidate>> {
    select_tier_candidates_with_penalty(tier, mode, apply_patch, candidates, pools, 12)
}

pub(crate) fn select_tier_candidates_with_penalty(
    tier: &str,
    mode: &str,
    apply_patch: bool,
    candidates: &[(&str, &EngineConfig)],
    pools: &BTreeMap<String, PoolStatus>,
    active_load_penalty: u8,
) -> io::Result<Vec<TierCandidate>> {
    select_tier_candidates_with_boosts(
        tier,
        mode,
        apply_patch,
        candidates,
        pools,
        active_load_penalty,
        &crate::boost::BoostStore::default(),
    )
}

pub(crate) fn select_tier_candidates_with_boosts(
    tier: &str,
    mode: &str,
    apply_patch: bool,
    candidates: &[(&str, &EngineConfig)],
    pools: &BTreeMap<String, PoolStatus>,
    active_load_penalty: u8,
    boosts: &crate::boost::BoostStore,
) -> io::Result<Vec<TierCandidate>> {
    validate_tier(tier)?;
    let mut ranked = Vec::new();
    let mut blocked = BTreeMap::new();
    for &(name, e) in candidates {
        if e.tier != tier || !e.supports_mode(mode, apply_patch) {
            continue;
        }
        let mut candidate = TierCandidate::from_engine(name, e, pools);
        let status = pools.get(&candidate.pool);
        let remaining = candidate.remaining_percent;
        if candidate.in_cooldown || remaining == Some(0.0) {
            let until = status.and_then(|s| s.cooldown_until.or(s.resets_at));
            blocked.insert(candidate.pool, until);
            continue;
        }
        let threshold = f64::from(e.quota_threshold.unwrap_or(DEFAULT_QUOTA_THRESHOLD));
        let eff = boosts.effective_for_engine(name, &candidate.pool);
        let boost_active = eff.active && !is_boost_hard_floored(remaining);
        let overrides_priority = boost_overrides_priority(boost_active, eff.score_bonus);
        candidate.boosted = boost_active;
        candidate.boost_bonus = if boost_active { eff.score_bonus } else { 0.0 };
        let degraded = remaining.is_some_and(|r| r <= 100.0 - threshold) && !overrides_priority;
        let effective_priority = if overrides_priority {
            e.priority.min(0)
        } else {
            e.priority
        };
        let saturated = status.and_then(|s| s.available_slots) == Some(0);
        let active_load = status.map_or(0, |s| s.active_workers.saturating_add(s.reserved_slots));
        let score = candidate.base_score(status) + candidate.boost_bonus
            - f64::from(effective_priority)
            - load_penalty(active_load, active_load_penalty);
        ranked.push(((degraded || saturated, degraded), score, candidate));
    }
    if ranked.is_empty() && !blocked.is_empty() {
        let details = blocked
            .into_iter()
            .map(|(pool, t)| format!("{pool} until {}", display_time(t)))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(io::Error::other(format!(
            "all {tier} tier pools unavailable: {details}"
        )));
    }
    ranked.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| b.1.total_cmp(&a.1))
            .then_with(|| a.2.engine.cmp(&b.2.engine))
    });
    Ok(ranked.into_iter().map(|(_, _, c)| c).collect())
}
