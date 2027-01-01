use super::{
    active::{selected_model, Run},
    attestation::{GateSource, VerificationAttestation},
    gate,
    guard::{AttemptOutcome, AttemptPolicy},
    handoff::{self, HandoffBundle, HandoffReason},
    preflight::{self, EngineHealthStore},
    process::{Invocation, Output},
    registry::{Engines, CLIS},
    tree::Tree,
    RunContext,
};
use crate::{
    config::EngineConfig,
    ledger::now,
    quota::{self, TierCandidate},
};
use std::{
    collections::BTreeSet,
    io,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub(super) struct WorkflowLoopConfig<'a> {
    pub ctx: &'a RunContext,
    pub base_prompt: &'a str,
    pub initial_tier: Option<&'a str>,
    pub gate_cmd: Option<&'a str>,
    pub gate_source: Option<GateSource>,
    pub clean_verify: bool,
    pub allow_zero_work: bool,
    pub max_gate_retries: u32,
    pub escalate_enabled: bool,
    pub preflight_enabled: bool,
    pub preflight_sandbox: Option<super::SandboxRef<'a>>,
    pub defer_attestation: Option<std::sync::Mutex<Option<VerificationAttestation>>>,
    pub has_tx: bool,
    pub bug_gate_threshold: Option<crate::bug_check::Severity>,
    pub bug_gate_check_deferred: bool,
}

impl WorkflowLoopConfig<'_> {
    fn bug_gate_active(&self) -> bool {
        self.bug_gate_threshold.is_some() || self.bug_gate_check_deferred
    }
}

fn execute_attempt(
    canonical: &str,
    engine: &EngineConfig,
    request: &Invocation<'_>,
    run: &Run,
    model: &str,
    pool: &str,
) -> io::Result<Output> {
    run.update_active(canonical, model, pool, None);
    let mut owned;
    let engine = if CLIS.contains(&canonical)
        && !model.is_empty()
        && !engine.args_for(request.mode).any(|s| s.contains("{model}"))
    {
        owned = engine.clone();
        owned.args.extend(["--model".into(), model.into()]);
        &owned
    } else {
        engine
    };
    Invocation {
        engine: canonical,
        model,
        ..*request
    }
    .cli(engine, run)
}

fn record_limits(
    output: &Output,
    state_dir: &Path,
    pool: &str,
    engine: &EngineConfig,
    routed: bool,
) -> io::Result<bool> {
    if !output.rate_limit_events.is_empty() {
        quota::record_claude_stream_events(state_dir, pool, &output.rate_limit_events)?;
    }
    let limited = output.limit_hit(engine, routed)?;
    if limited {
        quota::record_limit_hit(
            state_dir,
            pool,
            output.reset_time(now()),
            "limit hit during worker run",
        )?;
    }
    Ok(limited)
}

fn next_escalation_tier(tier: &str) -> Option<&'static str> {
    match tier {
        "lite" => Some("fast"),
        "fast" => Some("deep"),
        _ => None,
    }
}

fn next_healthy_candidate(
    queue: &[TierCandidate],
    seen: &BTreeSet<String>,
    state_dir: &Path,
    cooldown_sec: i64,
) -> io::Result<Option<String>> {
    let current = now();
    let health = if cooldown_sec > 0 {
        Some(EngineHealthStore::load(state_dir, current)?)
    } else {
        None
    };
    Ok(queue
        .iter()
        .find(|c| {
            !seen.contains(&c.engine)
                && health
                    .as_ref()
                    .is_none_or(|store| store.is_unhealthy(&c.engine, current).is_none())
        })
        .map(|c| c.engine.clone()))
}

fn build_handoff_bundle(
    run: &Run,
    policy: &AttemptPolicy<'_>,
    reason: HandoffReason,
    engine: &str,
    gate_cmd: Option<&str>,
    gate_res: Option<&gate::GateResult>,
    note: &str,
) -> io::Result<HandoffBundle> {
    let (run_id, mode, branch) = {
        let st = run.lock();
        (
            st.worker.run_id.clone(),
            st.worker.mode.clone(),
            st.worker.branch.clone(),
        )
    };
    let (changed_files, diff_stat) = match (policy.root, policy.before) {
        (Some(root), Some(before)) => {
            let owned_after;
            let after = match &policy.after {
                Some(tree) => tree,
                None => {
                    owned_after = Tree::read(root)?;
                    &owned_after
                }
            };
            let diff_stat = if policy.untrusted {
                String::new()
            } else {
                Tree::stat(root, &before.base)?
            };
            (after.changed_files(root, before)?, diff_stat)
        }
        _ => (Vec::new(), String::new()),
    };
    let changed_file_hashes = handoff::compute_changed_file_hashes(policy.root, &changed_files);
    Ok(HandoffBundle {
        run_id,
        timestamp: now(),
        reason,
        engine: engine.to_owned(),
        mode,
        untrusted_target: policy.untrusted,
        branch,
        changed_files,
        changed_file_hashes,
        diff_stat,
        gate_cmd: gate_cmd.map(str::to_owned),
        gate_exit_code: gate_res.map(|g| g.exit_code),
        gate_output: gate_res
            .map(|g| g.output_summary.clone())
            .unwrap_or_default(),
        note: note.to_owned(),
    })
}

fn save_handoff_logged(state_dir: &Path, bundle: &HandoffBundle) {
    if let Err(e) = handoff::save_handoff(state_dir, bundle) {
        eprintln!("chain-home: could not save handoff bundle: {e}");
    }
}

fn tree_unchanged(policy: &mut AttemptPolicy<'_>, mode: &str) -> io::Result<bool> {
    match (policy.root, policy.before) {
        (Some(root), Some(before)) => {
            let after = match policy.after.take() {
                Some(tree) => policy.after.insert(tree),
                None => policy.after.insert(Tree::read(root)?),
            };
            Ok(after.hash == before.hash)
        }
        _ => Ok(mode != "write"),
    }
}

enum GateStep {
    Passed,
    Retry(Box<HandoffBundle>),
    Exhausted,
}

fn evaluate_gate(
    cfg: &WorkflowLoopConfig<'_>,
    state_dir: &Path,
    run: &Run,
    policy: &AttemptPolicy<'_>,
    canonical: &str,
    gate_cmd: &str,
    retries_used: u32,
) -> io::Result<GateStep> {
    let timeout = Duration::from_secs(cfg.ctx.cfg.workflow.gate_timeout_sec);
    let max_chars = cfg.ctx.cfg.workflow.gate_log_max_chars.clamp(400, 20000);
    let (result, dirty_during_verify) =
        gate::run_gate_with_attestation(cfg, state_dir, run, policy, gate_cmd, timeout, max_chars)?;
    let zero_work_reason = (!cfg.allow_zero_work)
        .then_some(result.zero_work_reason)
        .flatten();
    if let Some(reason) = zero_work_reason {
        eprintln!("[ORCH-GATE-ZERO-WORK] reason={reason}");
    }
    let gate_passed = result.passed && !dirty_during_verify && zero_work_reason.is_none();
    eprintln!(
        "[ORCH-GATE] status={} exit_code={} duration={:.2}s",
        if gate_passed { "PASS" } else { "FAIL" },
        result.exit_code,
        result.duration_sec
    );
    if gate_passed {
        run.lock().worker.gate_passed = Some(true);
        return Ok(GateStep::Passed);
    }
    if !result.output_summary.is_empty() {
        if cfg.ctx.untrusted {
            eprintln!(
                "[ORCH-GATE-OUTPUT-SUPPRESSED] untrusted_target=true exit_code={} timed_out={}",
                result.exit_code, result.timed_out
            );
        } else {
            eprintln!("{}", result.output_summary);
        }
    }
    let note = if dirty_during_verify {
        "working tree mutated during gate verification".to_owned()
    } else if let Some(reason) = zero_work_reason {
        format!("deterministic gate executed zero tests ({reason})")
    } else if result.timed_out {
        "deterministic gate timed out".to_owned()
    } else {
        "deterministic gate failed".to_owned()
    };
    let bundle = build_handoff_bundle(
        run,
        policy,
        HandoffReason::GateFailed,
        canonical,
        Some(gate_cmd),
        Some(&result),
        &note,
    )?;
    save_handoff_logged(state_dir, &bundle);
    if retries_used < cfg.max_gate_retries {
        return Ok(GateStep::Retry(Box::new(bundle)));
    }
    run.lock().worker.gate_passed = Some(false);
    Ok(GateStep::Exhausted)
}

fn evaluate_bug_gate(
    env: &AttemptEnv<'_>,
    policy: &AttemptPolicy<'_>,
    canonical: &str,
    after_tree: &Tree,
    worker_stdout: &str,
    retries_used: u32,
) -> io::Result<GateStep> {
    let (Some(root), Some(before)) = (policy.root, policy.before) else {
        return Ok(GateStep::Passed);
    };
    let base = (!before.base.is_empty()).then_some(before.base.as_str());
    let tree_changed = after_tree.hash != before.hash;
    let res = crate::bug_check::hook::evaluate_worker_bug_gate(
        root,
        base,
        env.wf.bug_gate_threshold,
        &env.wf.ctx.cfg.bug_fix_gate.exclude_rules,
        env.wf.bug_gate_check_deferred,
        worker_stdout,
        tree_changed,
    )?;
    if res.passed {
        eprintln!("[ORCH-BUG-GATE] status=PASS");
        return Ok(GateStep::Passed);
    }
    eprintln!(
        "[ORCH-BUG-GATE] status=FAIL findings={} deferred={}",
        res.findings_count,
        res.deferred_claim.is_some()
    );
    if !env.wf.ctx.untrusted && !res.summary.is_empty() {
        eprintln!("{}", res.summary);
    }
    if let Some(slot) = &env.wf.defer_attestation {
        *slot.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
    {
        let mut active = env.run.lock();
        active.worker.attestation_official = None;
        active.worker.test_files_changed = false;
    }
    let mut bundle = build_handoff_bundle(
        env.run,
        policy,
        HandoffReason::BugGateFailed,
        canonical,
        None,
        None,
        &res.note,
    )?;
    bundle.gate_output = res.summary;
    save_handoff_logged(&env.state_dir, &bundle);
    if retries_used < env.wf.max_gate_retries {
        return Ok(GateStep::Retry(Box::new(bundle)));
    }
    env.run.lock().worker.gate_passed = Some(false);
    Ok(GateStep::Exhausted)
}

fn escalate_capabilities(
    policy_cfg: &crate::policy::PolicyConfig,
    current_caps: &mut crate::policy::EffectiveCapabilities,
    max_deletions_cap: &mut Option<usize>,
    next_tier: &str,
    mode: &str,
    untrusted: bool,
) {
    *current_caps = super::tx_flow::tighten_capabilities_for_tier(
        policy_cfg,
        current_caps,
        next_tier,
        mode,
        untrusted,
    );
    if mode == "write" {
        let cap = current_caps.capabilities.max_deletions;
        *max_deletions_cap = Some(max_deletions_cap.map_or(cap, |prev| prev.min(cap)));
    }
}

fn apply_gate_retry(
    env: &AttemptEnv<'_>,
    st: &mut LoopState,
    engine: &EngineConfig,
    bundle: &HandoffBundle,
    suffix: Option<&str>,
) -> StepAction {
    st.gate_ever_failed = true;
    st.gate_retries_used += 1;
    {
        let mut active = env.run.lock();
        active.worker.gate_retries = st.gate_retries_used;
        active.worker.gate_passed = None;
    }
    if env.wf.escalate_enabled && !st.escalated {
        let from = st.current_tier.as_deref().unwrap_or(&engine.tier);
        if let Some((next_eng, next_tier, upper_queue)) = try_escalate(env, st, from) {
            escalate_capabilities(
                &env.wf.ctx.cfg.policy,
                &mut st.current_caps,
                &mut st.max_deletions_cap,
                &next_tier,
                env.request.mode,
                env.wf.ctx.untrusted,
            );
            st.current_engine = next_eng;
            st.current_tier = Some(next_tier);
            st.active_queue = upper_queue;
            st.escalated = true;
            env.run.lock().worker.escalated = true;
        }
    }
    let mut prompt = handoff::build_retry_prompt(env.wf.base_prompt, bundle);
    if let Some(extra) = suffix {
        prompt.push('\n');
        prompt.push_str(extra);
    }
    st.current_prompt = prompt;
    st.current_prompt_file = None;
    StepAction::Continue
}

fn try_escalate(
    env: &AttemptEnv<'_>,
    st: &LoopState,
    from_tier: &str,
) -> Option<(String, String, Vec<TierCandidate>)> {
    let ctx = env.wf.ctx;
    let to_tier = next_escalation_tier(from_tier)?;
    let model_opt = (!env.request.model.is_empty()).then_some(env.request.model);
    let queue = match env
        .registry
        .route(to_tier, ctx)
        .and_then(|q| super::filter_queue_repo_policy(ctx, env.registry, q, model_opt))
    {
        Ok(q) => q,
        Err(e) => {
            eprintln!("[ORCH-ESCALATE-SKIP] {from_tier} -> {to_tier} ({e})");
            return None;
        }
    };
    let mut ordered = Vec::with_capacity(queue.len());
    ordered.extend(
        queue
            .iter()
            .filter(|c| !st.seen.contains(&c.engine))
            .cloned(),
    );
    ordered.extend(
        queue
            .iter()
            .filter(|c| st.seen.contains(&c.engine))
            .cloned(),
    );
    let escalated_sandbox = env.wf.preflight_sandbox.map(|(spec, mode)| {
        let mut tightened = spec.clone();
        tightened.capabilities = super::tx_flow::tighten_capabilities_for_tier(
            &ctx.cfg.policy,
            &st.current_caps,
            to_tier,
            env.request.mode,
            ctx.untrusted,
        );
        (tightened, mode)
    });
    if let Some((spec, mode)) = escalated_sandbox.as_ref() {
        if *mode != crate::policy::SandboxMode::Off
            && env.request.mode == "write"
            && !spec.capabilities.capabilities.fs_write
        {
            eprintln!("[ORCH-ESCALATE-SKIP] {from_tier} -> {to_tier} (policy denies fs_write)");
            return None;
        }
    }
    let queue = if env.wf.preflight_enabled {
        match super::filter_queue_preflight(
            ctx,
            env.registry,
            ordered,
            env.request.dir,
            escalated_sandbox.as_ref().map(|(s, m)| (s, *m)),
        ) {
            Ok(q) => q,
            Err(e) => {
                eprintln!("[ORCH-ESCALATE-SKIP] {from_tier} -> {to_tier} ({e})");
                return None;
            }
        }
    } else {
        ordered
    };
    let next = queue.first()?;
    let tag = if st.seen.contains(&next.engine) {
        "ORCH-ESCALATE-REUSE"
    } else {
        "ORCH-ESCALATE"
    };
    eprintln!("[{tag}] {from_tier} -> {to_tier} engine={}", next.engine);
    Some((next.engine.clone(), to_tier.to_owned(), queue))
}

struct LoopState {
    active_queue: Vec<TierCandidate>,
    current_engine: String,
    current_prompt: String,
    current_prompt_file: Option<PathBuf>,
    current_tier: Option<String>,
    current_caps: crate::policy::EffectiveCapabilities,
    max_deletions_cap: Option<usize>,
    stall_retries: u32,
    gate_retries_used: u32,
    gate_ever_failed: bool,
    escalated: bool,
    seen: BTreeSet<String>,
}

struct AttemptEnv<'a> {
    registry: &'a Engines,
    request: &'a Invocation<'a>,
    run: &'a Run,
    wf: &'a WorkflowLoopConfig<'a>,
    state_dir: PathBuf,
}

struct AttemptTarget<'a> {
    canonical: &'a str,
    engine: &'a EngineConfig,
    model: &'a str,
    pool: &'a str,
}

enum StepAction {
    Continue,
    Done(AttemptOutcome),
}

fn handle_stall(
    env: &AttemptEnv<'_>,
    state: &mut LoopState,
    canonical: &str,
    pool: &str,
    output: &Output,
    policy: &mut AttemptPolicy<'_>,
) -> io::Result<StepAction> {
    let (idle_sec, mode) = (output.idle_sec, env.request.mode);
    eprintln!("[ORCH-WORKER-STALL] engine={canonical} idle_sec={idle_sec} mode={mode}");
    if let Some(trip) = policy.inspect_deletion(mode, pool)? {
        trip.warn(canonical, pool, policy.untrusted);
        eprintln!("[ORCH-STALL-HALT] engine={canonical} idle_sec={idle_sec} mode={mode}");
        env.run.lock().worker.stalled = true;
        let bundle = build_handoff_bundle(
            env.run,
            policy,
            HandoffReason::DeletionGuard,
            canonical,
            None,
            None,
            "stalled with excessive deletion",
        )?;
        save_handoff_logged(&env.state_dir, &bundle);
        output.print();
        return Ok(StepAction::Done(AttemptOutcome::DeletionBlocked));
    }
    let note = format!("worker stalled after {idle_sec}s");
    let bundle = build_handoff_bundle(
        env.run,
        policy,
        HandoffReason::WorkerStall,
        canonical,
        None,
        None,
        &note,
    )?;
    save_handoff_logged(&env.state_dir, &bundle);
    let Some(recovery) = policy.stall_recovery(
        mode,
        pool,
        &state.active_queue,
        &state.seen,
        state.stall_retries,
    )?
    else {
        eprintln!("[ORCH-STALL-HALT] engine={canonical} idle_sec={idle_sec} mode={mode}");
        env.run.lock().worker.stalled = true;
        output.print();
        return Ok(StepAction::Done(AttemptOutcome::Completed(
            output.code,
            policy.after.take(),
        )));
    };
    env.run.lock().record_stall()?;
    state.stall_retries += 1;
    state.current_engine = recovery
        .next_engine(
            canonical,
            idle_sec,
            state.stall_retries,
            policy.max_stall_retries,
        )
        .to_owned();
    Ok(StepAction::Continue)
}

fn handle_launch_failure(
    env: &AttemptEnv<'_>,
    st: &mut LoopState,
    canonical: &str,
    reason: &str,
    output: &Output,
    policy: &mut AttemptPolicy<'_>,
) -> io::Result<StepAction> {
    let cooldown = env.wf.ctx.cfg.workflow.broken_engine_cooldown_sec;
    EngineHealthStore::record_unhealthy(&env.state_dir, canonical, cooldown, reason, now())?;
    eprintln!("[ORCH-ENGINE-UNHEALTHY] engine={canonical} reason={reason}");
    let bundle = build_handoff_bundle(
        env.run,
        policy,
        HandoffReason::LaunchFailure,
        canonical,
        None,
        None,
        reason,
    )?;
    save_handoff_logged(&env.state_dir, &bundle);
    if !st.active_queue.is_empty() {
        if let Some(next) =
            next_healthy_candidate(&st.active_queue, &st.seen, &env.state_dir, cooldown)?
        {
            st.current_engine = next;
            return Ok(StepAction::Continue);
        }
    }
    output.print();
    Ok(StepAction::Done(AttemptOutcome::Completed(
        output.code,
        policy.after.take(),
    )))
}

fn handle_completed_attempt(
    env: &AttemptEnv<'_>,
    st: &mut LoopState,
    canonical: &str,
    engine: &EngineConfig,
    output: &Output,
    policy: &mut AttemptPolicy<'_>,
) -> io::Result<StepAction> {
    if env.request.mode == "write" && output.code == 0 {
        let mut checked_after = None;
        if let (Some(root), Some(before)) = (policy.root, policy.before) {
            let after_tree = Tree::read(root)?;
            if super::review_changes(env.wf.ctx, root, &after_tree, before)?.blocked() {
                return Ok(StepAction::Done(AttemptOutcome::Completed(
                    2,
                    Some(after_tree),
                )));
            }
            if env.wf.gate_cmd.is_none() && !env.wf.bug_gate_active() {
                policy.after = Some(after_tree);
            } else {
                checked_after = Some(after_tree);
            }
        }
        if let Some(gate_cmd) = env.wf.gate_cmd {
            match evaluate_gate(
                env.wf,
                &env.state_dir,
                env.run,
                policy,
                canonical,
                gate_cmd,
                st.gate_retries_used,
            )? {
                GateStep::Passed => (),
                GateStep::Exhausted => {
                    st.gate_ever_failed = true;
                    gate::flush_deferred_attestation(env.wf, &env.state_dir, env.run)?;
                    return Ok(StepAction::Done(AttemptOutcome::Completed(1, None)));
                }
                GateStep::Retry(bundle) => {
                    return Ok(apply_gate_retry(env, st, engine, &bundle, None));
                }
            }
        }
        if env.wf.bug_gate_active() && policy.root.is_some() && policy.before.is_some() {
            if let Some(after_tree) = checked_after.as_ref() {
                match evaluate_bug_gate(
                    env,
                    policy,
                    canonical,
                    after_tree,
                    &output.stdout,
                    st.gate_retries_used,
                )? {
                    GateStep::Passed => {
                        gate::flush_deferred_attestation(env.wf, &env.state_dir, env.run)?;
                        if env.wf.gate_cmd.is_none() {
                            policy.after = checked_after.take();
                        }
                    }
                    GateStep::Exhausted => {
                        st.gate_ever_failed = true;
                        env.run.lock().worker.gate_passed = Some(false);
                        return Ok(StepAction::Done(AttemptOutcome::Completed(1, None)));
                    }
                    GateStep::Retry(bundle) => {
                        return Ok(apply_gate_retry(
                            env,
                            st,
                            engine,
                            &bundle,
                            Some("발견된 버그를 하나도 빠짐없이 모두 수정한 뒤 다시 검증하세요."),
                        ));
                    }
                }
            }
        }
        return Ok(StepAction::Done(AttemptOutcome::Completed(
            0,
            policy.after.take(),
        )));
    } else if output.code != 0 {
        let bundle = build_handoff_bundle(
            env.run,
            policy,
            HandoffReason::NonZeroExit,
            canonical,
            None,
            None,
            &format!("worker exited with code {}", output.code),
        )?;
        save_handoff_logged(&env.state_dir, &bundle);
    }
    Ok(StepAction::Done(AttemptOutcome::Completed(
        output.code,
        policy.after.take(),
    )))
}

fn handle_deletion_and_downgrade(
    env: &AttemptEnv<'_>,
    st: &mut LoopState,
    target: &AttemptTarget<'_>,
    mismatch: Option<&str>,
    output: &Output,
    policy: &mut AttemptPolicy<'_>,
) -> io::Result<Option<StepAction>> {
    let (canonical, model, pool) = (target.canonical, target.model, target.pool);
    let routed = !st.active_queue.is_empty();
    if let Some(trip) = policy.inspect_deletion(env.request.mode, pool)? {
        trip.warn(canonical, pool, policy.untrusted);
        let bundle = build_handoff_bundle(
            env.run,
            policy,
            HandoffReason::DeletionGuard,
            canonical,
            None,
            None,
            "excessive deletion guard triggered",
        )?;
        save_handoff_logged(&env.state_dir, &bundle);
        if routed && trip.clean_rollback {
            if let Some(next) = policy.alternate_pool_target(pool, &st.active_queue, &st.seen) {
                if mismatch.is_some() {
                    env.run.lock().record_downgrade()?;
                }
                env.run.lock().record_deletion_guard()?;
                eprintln!(
                    "[ORCH-DELETION-REROUTE] {canonical} -> {} (deleted_files={} deleted_lines={} restored={})",
                    next.engine,
                    trip.deleted_files.len(),
                    trip.deleted_lines,
                    trip.restored_files.len()
                );
                st.current_engine = next.engine.clone();
                return Ok(Some(StepAction::Continue));
            }
        }
        output.print();
        return Ok(Some(StepAction::Done(AttemptOutcome::DeletionBlocked)));
    }
    if let Some(actual) = mismatch {
        if routed && policy.safe_to_retry(env.request.mode)? {
            if let Some(next) = policy.alternate_pool_target(pool, &st.active_queue, &st.seen) {
                let bundle = build_handoff_bundle(
                    env.run,
                    policy,
                    HandoffReason::ModelDowngrade,
                    canonical,
                    None,
                    None,
                    &format!("model downgraded from {model} to {actual}"),
                )?;
                save_handoff_logged(&env.state_dir, &bundle);
                env.run.lock().record_downgrade()?;
                eprintln!(
                    "[ORCH-DOWNGRADE-REROUTE] {canonical} -> {} (requested={model} actual={actual})",
                    next.engine
                );
                st.current_engine = next.engine.clone();
                return Ok(Some(StepAction::Continue));
            }
        }
    }
    Ok(None)
}

fn handle_guards_and_finish(
    env: &AttemptEnv<'_>,
    st: &mut LoopState,
    target: &AttemptTarget<'_>,
    output: &Output,
    elapsed: Duration,
    policy: &mut AttemptPolicy<'_>,
) -> io::Result<StepAction> {
    let (canonical, engine, model, pool) =
        (target.canonical, target.engine, target.model, target.pool);
    let routed = !st.active_queue.is_empty();
    let mismatch = env
        .run
        .lock()
        .observe_models(model, &output.observed_models);
    let limited = record_limits(output, &env.state_dir, pool, engine, routed)?;
    if !limited && output.code != 0 {
        let unchanged = tree_unchanged(policy, env.request.mode)?;
        if let Some(reason) = preflight::detect_launch_failure(output, elapsed, unchanged) {
            return handle_launch_failure(env, st, canonical, &reason, output, policy);
        }
    }
    if let Some(actual) = &mismatch {
        eprintln!("[ORCH-MODEL-DOWNGRADE] engine={canonical} requested={model} actual={actual}");
    }
    if let Some(action) =
        handle_deletion_and_downgrade(env, st, target, mismatch.as_deref(), output, policy)?
    {
        return Ok(action);
    }
    output.print();
    if limited {
        let cooldown = env.wf.ctx.cfg.workflow.broken_engine_cooldown_sec;
        let current = now();
        let health = if cooldown > 0 {
            Some(EngineHealthStore::load(&env.state_dir, current)?)
        } else {
            None
        };
        if let Some(next) = policy.limit_fallback(
            env.registry,
            canonical,
            engine,
            &st.active_queue,
            &st.seen,
            health.as_ref().map(|store| (store, current)),
        )? {
            if mismatch.is_some() {
                env.run.lock().record_downgrade()?;
            }
            println!("[ORCH-FALLBACK] {canonical} -> {next}");
            st.current_engine = next.to_owned();
            return Ok(StepAction::Continue);
        }
    }
    handle_completed_attempt(env, st, canonical, engine, output, policy)
}

fn sandbox_spec_for_attempt(
    base_spec: &crate::sandbox::SandboxSpec,
    capabilities: &crate::policy::EffectiveCapabilities,
    home: &Path,
    state_dir: &Path,
    exec_dir: &Path,
    canonical: &str,
    pool: &str,
) -> crate::sandbox::SandboxSpec {
    let mut spec = base_spec.clone();
    spec.capabilities = capabilities.clone();
    spec.deny_read_paths = crate::sandbox::default_deny_read_paths(
        home,
        state_dir,
        exec_dir,
        Some(canonical),
        Some(pool),
    );
    spec
}

pub(super) fn attempts(
    registry: &Engines,
    tier_queue: &[TierCandidate],
    request: &Invocation<'_>,
    run: &Run,
    mut policy: AttemptPolicy<'_>,
    wf: &WorkflowLoopConfig<'_>,
    max_deletions_cap: &mut Option<usize>,
) -> io::Result<AttemptOutcome> {
    let env = AttemptEnv {
        registry,
        request,
        run,
        wf,
        state_dir: run.lock().dir.clone(),
    };
    let initial_caps = request
        .sandbox
        .map(|(spec, _)| spec.capabilities.clone())
        .unwrap_or_else(|| {
            crate::policy::resolve_capabilities(
                &wf.ctx.cfg.policy,
                wf.initial_tier,
                request.mode,
                wf.ctx.untrusted,
            )
        });
    let mut st = LoopState {
        active_queue: tier_queue.to_vec(),
        current_engine: request.engine.to_owned(),
        current_prompt: request.prompt.to_owned(),
        current_prompt_file: request.prompt_file.map(Path::to_path_buf),
        current_tier: wf.initial_tier.map(str::to_owned),
        current_caps: initial_caps,
        max_deletions_cap: *max_deletions_cap,
        stall_retries: 0,
        gate_retries_used: 0,
        gate_ever_failed: false,
        escalated: false,
        seen: BTreeSet::new(),
    };
    loop {
        policy.after = None;
        let (canonical, engine) = registry.resolve(&st.current_engine)?;
        let canonical = canonical.to_owned();
        if let Some(reason) = policy.repo_policy_denial(&canonical, engine) {
            return Err(io::Error::other(reason));
        }
        st.seen.insert(canonical.clone());
        let model = selected_model(engine, request.model);
        let pool = engine.effective_pool(&canonical);
        let attempt_sandbox = match request.sandbox {
            Some((base_spec, mode)) => {
                if mode != crate::policy::SandboxMode::Off
                    && request.mode == "write"
                    && !st.current_caps.capabilities.fs_write
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "policy denies fs_write for sandboxed write run (tier={}, untrusted={})",
                            st.current_caps.tier, st.current_caps.untrusted
                        ),
                    ));
                }
                Some((
                    sandbox_spec_for_attempt(
                        base_spec,
                        &st.current_caps,
                        &crate::paths::home_dir(),
                        &env.state_dir,
                        request.dir,
                        &canonical,
                        &pool,
                    ),
                    mode,
                ))
            }
            None => None,
        };
        let attempt = Invocation {
            engine: &canonical,
            idle_timeout: policy.effective_idle_timeout(engine),
            prompt: &st.current_prompt,
            prompt_file: st.current_prompt_file.as_deref(),
            sandbox: attempt_sandbox.as_ref().map(|(s, m)| (s, *m)),
            ..*request
        };
        let attempt_started = Instant::now();
        let output = execute_attempt(&canonical, engine, &attempt, run, model, &pool)?;
        if let Some(tokens) = output.total_tokens {
            let mut active = run.lock();
            active.worker.total_tokens = Some(
                active
                    .worker
                    .total_tokens
                    .unwrap_or(0)
                    .saturating_add(tokens),
            );
        }
        let step = if output.stalled {
            handle_stall(&env, &mut st, &canonical, &pool, &output, &mut policy)?
        } else {
            let target = AttemptTarget {
                canonical: &canonical,
                engine,
                model,
                pool: &pool,
            };
            handle_guards_and_finish(
                &env,
                &mut st,
                &target,
                &output,
                attempt_started.elapsed(),
                &mut policy,
            )?
        };
        if let StepAction::Done(outcome) = step {
            *max_deletions_cap = st.max_deletions_cap;
            if st.gate_ever_failed {
                let mut active = run.lock();
                if active.worker.gate_passed.is_none() {
                    active.worker.gate_passed = Some(false);
                }
            }
            return Ok(outcome);
        }
    }
}

#[cfg(test)]
#[path = "attempts_tests.rs"]
mod tests;
