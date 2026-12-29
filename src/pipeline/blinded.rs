use super::{is_pool_excluded, provider_family};
use crate::{
    config::{state_dir_path, ChainHomeConfig},
    quota::{self, TierCandidate},
    runner,
};
use serde::Serialize;
use std::{collections::BTreeSet, io, path::Path};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BlindedSlot {
    pub slot: String,
    pub engine: String,
    pub pool: String,
    pub family: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BlindedReviewerContext {
    pub diff_only: bool,
    pub hide_builder_identity: bool,
    pub require_live_repro: bool,
    pub max_review_rounds: u32,
    pub allowed_inputs: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BlindedPipelinePlan {
    pub tier: String,
    pub blinded: bool,
    pub self_review_forbidden: bool,
    pub require_live_repro: bool,
    pub max_review_rounds: u32,
    pub max_empty_rounds: u32,
    pub builders: Vec<BlindedSlot>,
    pub reviewers: Vec<BlindedSlot>,
    pub blinded_reviewer_context: BlindedReviewerContext,
    pub human_gates: Vec<String>,
    pub excluded_pools: Vec<String>,
}

fn pick_slots(
    ranked: &[TierCandidate],
    allowed_families: &BTreeSet<String>,
    prefix: &str,
) -> Vec<BlindedSlot> {
    let mut picked: Vec<&TierCandidate> = Vec::new();
    let mut seen_families = BTreeSet::new();
    let mut seen_engines = BTreeSet::new();
    for cand in ranked {
        let fam = provider_family(&cand.pool);
        if allowed_families.contains(&fam) && seen_families.insert(fam) {
            seen_engines.insert(cand.engine.clone());
            picked.push(cand);
            if picked.len() == 2 {
                break;
            }
        }
    }
    if picked.len() < 2 {
        for cand in ranked {
            let fam = provider_family(&cand.pool);
            if allowed_families.contains(&fam) && seen_engines.insert(cand.engine.clone()) {
                picked.push(cand);
                if picked.len() == 2 {
                    break;
                }
            }
        }
    }
    picked
        .into_iter()
        .enumerate()
        .map(|(idx, cand)| BlindedSlot {
            slot: format!("{prefix}-{}", idx + 1),
            engine: cand.engine.clone(),
            pool: cand.pool.clone(),
            family: provider_family(&cand.pool),
        })
        .collect()
}

pub fn build_blinded_plan_from_ranked(
    cfg: &ChainHomeConfig,
    tier: &str,
    ranked: &[TierCandidate],
    excluded: &BTreeSet<String>,
) -> io::Result<BlindedPipelinePlan> {
    let mut families = Vec::new();
    for cand in ranked {
        let fam = provider_family(&cand.pool);
        if !fam.is_empty() && !families.contains(&fam) {
            families.push(fam);
        }
    }
    if families.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "blinded cross-vendor review requires at least 2 distinct vendor families for tier '{tier}'"
            ),
        ));
    }
    let builder_family_count = if families.len() >= 4 { 2 } else { 1 };
    let builder_families: BTreeSet<String> = families
        .iter()
        .take(builder_family_count)
        .cloned()
        .collect();
    let reviewer_families: BTreeSet<String> = families
        .iter()
        .skip(builder_family_count)
        .cloned()
        .collect();
    let builders = pick_slots(ranked, &builder_families, "builder");
    let reviewers = pick_slots(ranked, &reviewer_families, "reviewer");
    if builders.is_empty() || reviewers.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("unable to assign disjoint builder and reviewer slots for tier '{tier}'"),
        ));
    }
    let caps = cfg.policy.capability_for(tier);
    Ok(BlindedPipelinePlan {
        tier: tier.to_owned(),
        blinded: true,
        self_review_forbidden: true,
        require_live_repro: true,
        max_review_rounds: 2,
        max_empty_rounds: cfg.policy.clamped_max_empty_rounds(),
        builders,
        reviewers,
        blinded_reviewer_context: BlindedReviewerContext {
            diff_only: true,
            hide_builder_identity: true,
            require_live_repro: true,
            max_review_rounds: 2,
            allowed_inputs: vec![
                "git_diff".into(),
                "failing_tests".into(),
                "repro_command".into(),
            ],
        },
        human_gates: caps.require_human_gate,
        excluded_pools: excluded.iter().cloned().collect(),
    })
}

pub fn select_blinded_plan(
    cfg: &ChainHomeConfig,
    dir: &Path,
    tier: &str,
    excluded: &BTreeSet<String>,
) -> io::Result<BlindedPipelinePlan> {
    quota::validate_tier(tier)?;
    let entries = runner::engine_entries()?;
    let mut rows = runner::engine_list(dir)?;
    let pools = runner::inspect_engine_pools(&state_dir_path(), dir, &mut rows, false, false)?;
    let allowed_pairs: Vec<(&str, &crate::config::EngineConfig)> = entries
        .iter()
        .filter(|(name, e)| {
            let pool = e.effective_pool(name).trim().to_ascii_lowercase();
            let fam = provider_family(&pool);
            !is_pool_excluded(&pool, &fam, excluded)
        })
        .map(|(name, e)| (name.as_str(), e))
        .collect();
    let ranked = quota::select_tier_candidates(tier, "readonly", false, &allowed_pairs, &pools)?;
    build_blinded_plan_from_ranked(cfg, tier, &ranked, excluded)
}

pub(super) fn format_blinded_plan(plan: &BlindedPipelinePlan) -> String {
    let fmt_slots = |slots: &[BlindedSlot]| {
        slots
            .iter()
            .map(|s| format!("{}={}({}/{})", s.slot, s.engine, s.pool, s.family))
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "[PIPELINE-PLAN-BLINDED] tier={} blinded=true self_review_forbidden=true require_live_repro=true max_review_rounds={} max_empty_rounds={}\n  builders: {}\n  reviewers: {}\n",
        plan.tier,
        plan.max_review_rounds,
        plan.max_empty_rounds,
        fmt_slots(&plan.builders),
        fmt_slots(&plan.reviewers),
    )
}
