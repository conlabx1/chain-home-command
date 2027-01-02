use super::VerifiedRunEvidence;
use crate::{
    ledger,
    paths::{find_git_root, resolve_path, same_path},
    pipeline::{effective_model_family, provider_family},
    receipt,
    runner::{self, attestation::capture_tree_fingerprint},
};
use std::{collections::BTreeSet, io, path::Path};

fn is_known_pool(pool: &str, known_pools: &BTreeSet<String>) -> bool {
    const BUILTIN_POOLS: [&str; 6] = [
        "openai",
        "agy-gemini",
        "google",
        "anthropic",
        "anthropic-mythos",
        "agy-3p",
    ];
    let lower = pool.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    BUILTIN_POOLS.contains(&lower.as_str())
        || known_pools.contains(&lower)
        || matches!(
            provider_family(&lower).as_str(),
            "openai" | "google" | "anthropic"
        )
}

fn event_model(worker: &ledger::WorkerRunSummary) -> String {
    if !worker.actual_model.trim().is_empty() {
        worker.actual_model.trim().to_owned()
    } else {
        worker.requested_model.trim().to_owned()
    }
}

fn pool_matches(actual_pool: &str, actual_model: &str, requested_pool: &str) -> bool {
    let req = requested_pool.trim().to_ascii_lowercase();
    if actual_pool == req {
        return true;
    }
    let req_fam = provider_family(&req);
    !req_fam.is_empty() && effective_model_family(actual_pool, actual_model) == req_fam
}

struct LedgerRunCandidate {
    run_id: String,
    pool: Option<String>,
    model: String,
    tree_hash: String,
    mode: String,
    change_verdict: String,
    timestamp: i64,
    sig_valid: bool,
}

fn candidate_error(
    cand: &LedgerRunCandidate,
    expected_tree: &str,
    req_pool: &str,
    is_audit: bool,
) -> Option<String> {
    let prefix = if is_audit {
        "unverified_cross_vendor_audit"
    } else {
        "unverified_impl_run"
    };
    let role = if is_audit { "audit" } else { "impl" };
    if !cand.sig_valid {
        return Some(format!(
            "{prefix}: ledger run '{}' has missing or invalid signature",
            cand.run_id
        ));
    }
    let Some(pool) = cand.pool.as_deref() else {
        return Some(format!(
            "{prefix}: ledger run '{}' has unknown or empty provider pool",
            cand.run_id
        ));
    };
    if expected_tree.is_empty() || cand.tree_hash != expected_tree {
        return Some(format!(
            "{prefix}: ledger run '{}' tree_hash does not match current working tree",
            cand.run_id
        ));
    }
    let req_mode = if is_audit { "readonly" } else { "write" };
    if !cand.mode.eq_ignore_ascii_case(req_mode) {
        return Some(format!(
            "{prefix}: ledger run '{}' must run in {req_mode} mode",
            cand.run_id
        ));
    }
    if is_audit && cand.change_verdict != "NO_CHANGES_DETECTED" {
        return Some(format!(
            "{prefix}: ledger run '{}' verdict '{}' is not NO_CHANGES_DETECTED",
            cand.run_id, cand.change_verdict
        ));
    }
    if !pool_matches(pool, &cand.model, req_pool) {
        return Some(format!(
            "{prefix}: ledger run '{}' pool '{pool}' does not match requested {role} pool '{req_pool}'",
            cand.run_id
        ));
    }
    None
}

pub fn verify_ledger_runs(
    state_dir: &Path,
    root: &Path,
    impl_pool: &str,
    audit_pool: &str,
    impl_run_id: Option<&str>,
    audit_run_id: Option<&str>,
) -> io::Result<VerifiedRunEvidence> {
    let key_path = receipt::default_key_path();
    let fp = capture_tree_fingerprint(root)?;
    verify_ledger_runs_with_context(
        RunContext {
            state_dir,
            key_path: &key_path,
            root,
            fp: &fp,
        },
        impl_pool,
        audit_pool,
        impl_run_id,
        audit_run_id,
    )
}

struct SlotSelection<'a> {
    explicit: Option<&'a str>,
    disallowed_id: Option<&'a str>,
    min_ts: Option<i64>,
    expected_tree: &'a str,
    req_pool: &'a str,
    is_audit: bool,
}

struct SlotOutput<'a> {
    verified: &'a mut bool,
    run_id_out: &'a mut Option<String>,
    eff_pool: &'a mut String,
    eff_model: &'a mut String,
}

fn select_run_slot(
    matching: &[LedgerRunCandidate],
    sel: &SlotSelection<'_>,
    output: SlotOutput<'_>,
    reasons: &mut Vec<String>,
) -> Option<i64> {
    let SlotOutput {
        verified,
        run_id_out,
        eff_pool,
        eff_model,
    } = output;
    let prefix = if sel.is_audit {
        "unverified_cross_vendor_audit"
    } else {
        "unverified_impl_run"
    };
    let flag = if sel.is_audit {
        "--audit-run-id"
    } else {
        "--impl-run-id"
    };
    let trimmed = sel.explicit.map(str::trim).filter(|s| !s.is_empty());
    match (sel.explicit, trimmed) {
        (Some(_), None) => {
            reasons.push(format!("{prefix}: {flag} cannot be empty"));
            None
        }
        (Some(_), Some(req_id)) if sel.is_audit && sel.disallowed_id == Some(req_id) => {
            reasons.push(format!(
                "{prefix}: audit_run_id must differ from impl_run_id"
            ));
            None
        }
        (Some(_), Some(req_id)) => match matching.iter().find(|c| c.run_id == req_id) {
            Some(cand) => {
                if cand.sig_valid {
                    if let Some(pool) = cand.pool.as_deref() {
                        *eff_pool = pool.to_owned();
                        *eff_model = cand.model.clone();
                    }
                }
                if let Some(err) =
                    candidate_error(cand, sel.expected_tree, sel.req_pool, sel.is_audit)
                {
                    reasons.push(err);
                    None
                } else {
                    *verified = true;
                    *run_id_out = Some(cand.run_id.clone());
                    Some(cand.timestamp)
                }
            }
            None => {
                reasons.push(format!(
                    "{prefix}: ledger run '{req_id}' not found or not completed for this repo"
                ));
                None
            }
        },
        (None, _) => {
            if let Some(cand) = matching.iter().find(|c| {
                sel.disallowed_id.is_none_or(|id| id != c.run_id)
                    && sel.min_ts.is_none_or(|ts| c.timestamp >= ts)
                    && candidate_error(c, sel.expected_tree, sel.req_pool, sel.is_audit).is_none()
            }) {
                if let Some(pool) = cand.pool.as_deref() {
                    *verified = true;
                    *run_id_out = Some(cand.run_id.clone());
                    *eff_pool = pool.to_owned();
                    *eff_model = cand.model.clone();
                    return Some(cand.timestamp);
                }
            }
            let role = if sel.is_audit { "audit" } else { "impl" };
            reasons.push(format!("{prefix}: no matching ledger {role} run found"));
            None
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct RunContext<'a> {
    pub(super) state_dir: &'a Path,
    pub(super) key_path: &'a Path,
    pub(super) root: &'a Path,
    pub(super) fp: &'a super::TreeFingerprint,
}

fn matching_runs(ctx: &RunContext<'_>) -> io::Result<Vec<LedgerRunCandidate>> {
    let RunContext {
        state_dir,
        key_path,
        root,
        ..
    } = *ctx;
    let mut known_pools = BTreeSet::new();
    if let Ok(entries) = runner::engine_entries() {
        for (name, cfg) in entries {
            let pool = cfg.effective_pool(&name).trim().to_ascii_lowercase();
            if !pool.is_empty() {
                known_pools.insert(pool);
            }
        }
    }
    let key = receipt::load_key_strict(key_path).ok();
    let canon_root = resolve_path(&root.to_string_lossy(), None);
    let mut events = ledger::read_events(state_dir)?;
    events.sort_by_key(|e| e.worker.timestamp);
    let matching: Vec<LedgerRunCandidate> = events
        .into_iter()
        .rev()
        .filter(|ev| {
            ev.is_completion()
                && ev.worker.exit_code == Some(0)
                && !ev.worker.run_id.trim().is_empty()
                && !ev.worker.workdir.trim().is_empty()
                && {
                    let ev_dir = resolve_path(&ev.worker.workdir, None);
                    match find_git_root(&ev_dir) {
                        Some(ev_root) => same_path(&ev_root, &canon_root),
                        None => same_path(&ev_dir, &canon_root),
                    }
                }
        })
        .map(|ev| {
            let raw_pool = ev.worker.provider_pool.trim().to_ascii_lowercase();
            LedgerRunCandidate {
                run_id: ev.worker.run_id.trim().to_owned(),
                pool: (!raw_pool.is_empty() && is_known_pool(&raw_pool, &known_pools))
                    .then_some(raw_pool),
                model: event_model(&ev.worker),
                tree_hash: ev.worker.tree_hash.trim().to_owned(),
                mode: ev.worker.mode.trim().to_owned(),
                change_verdict: ev.worker.change_verdict.trim().to_owned(),
                timestamp: ev.worker.timestamp,
                sig_valid: key
                    .as_ref()
                    .is_some_and(|k| ledger::verify_worker_summary(&ev.worker, k)),
            }
        })
        .collect();

    Ok(matching)
}

pub(super) fn verify_ledger_runs_with_context(
    ctx: RunContext<'_>,
    impl_pool: &str,
    audit_pool: &str,
    impl_run_id: Option<&str>,
    audit_run_id: Option<&str>,
) -> io::Result<VerifiedRunEvidence> {
    let matching = matching_runs(&ctx)?;
    let expected_tree_hash = &ctx.fp.tree_hash;
    let mut out = VerifiedRunEvidence {
        effective_impl_pool: impl_pool.trim().to_ascii_lowercase(),
        effective_audit_pool: audit_pool.trim().to_ascii_lowercase(),
        ..Default::default()
    };
    let req_impl_trimmed = impl_run_id.map(str::trim).filter(|s| !s.is_empty());
    let req_audit_trimmed = audit_run_id.map(str::trim).filter(|s| !s.is_empty());
    let impl_ts = select_run_slot(
        &matching,
        &SlotSelection {
            explicit: impl_run_id,
            disallowed_id: req_audit_trimmed,
            min_ts: None,
            expected_tree: expected_tree_hash,
            req_pool: impl_pool,
            is_audit: false,
        },
        SlotOutput {
            verified: &mut out.impl_verified,
            run_id_out: &mut out.impl_run_id,
            eff_pool: &mut out.effective_impl_pool,
            eff_model: &mut out.effective_impl_model,
        },
        &mut out.reasons,
    );
    let impl_id_ref = out
        .impl_run_id
        .clone()
        .or_else(|| req_impl_trimmed.map(str::to_owned));
    let audit_ts = select_run_slot(
        &matching,
        &SlotSelection {
            explicit: audit_run_id,
            disallowed_id: impl_id_ref.as_deref(),
            min_ts: impl_ts,
            expected_tree: expected_tree_hash,
            req_pool: audit_pool,
            is_audit: true,
        },
        SlotOutput {
            verified: &mut out.audit_verified,
            run_id_out: &mut out.audit_run_id,
            eff_pool: &mut out.effective_audit_pool,
            eff_model: &mut out.effective_audit_model,
        },
        &mut out.reasons,
    );
    if let (Some(i_ts), Some(a_ts)) = (impl_ts, audit_ts) {
        if a_ts < i_ts {
            out.audit_verified = false;
            out.reasons.push(format!(
                "unverified_cross_vendor_audit: audit run timestamp ({a_ts}) predates impl run timestamp ({i_ts})"
            ));
        }
    }
    Ok(out)
}
