//! Total policy decisions over snapshots. Callers handle filesystem effects.
pub(crate) fn tighten_deletion_guard_limits(
    global_files: usize,
    global_lines: usize,
    repo_files: Option<usize>,
    repo_lines: Option<usize>,
) -> (usize, usize) {
    let out = (
        repo_files.map_or(global_files, |m| global_files.min(m)),
        repo_lines.map_or(global_lines, |m| global_lines.min(m)),
    );
    debug_assert!(out.0 <= global_files && out.1 <= global_lines);
    out
}

pub(crate) fn should_restore_path(
    auto_restore: bool,
    is_write_mode: bool,
    was_dirty: bool,
    is_protected: bool,
    is_untracked: bool,
) -> bool {
    let out = auto_restore && is_write_mode && !was_dirty && !is_protected && !is_untracked;
    debug_assert!(
        !out || (auto_restore && is_write_mode && !was_dirty && !is_protected && !is_untracked)
    );
    out
}

pub(crate) fn can_reroute_after_deletion(
    routed: bool,
    restore_failed: bool,
    touched_protected: bool,
    has_unrestored: bool,
    tree_matches_before: bool,
) -> bool {
    let out =
        routed && !restore_failed && !touched_protected && !has_unrestored && tree_matches_before;
    debug_assert!(
        !out || (routed
            && !restore_failed
            && !touched_protected
            && !has_unrestored
            && tree_matches_before)
    );
    out
}

pub(crate) fn is_safe_reroute_pool(
    current_is_anthropic: bool,
    target_is_anthropic: bool,
    target_excluded: bool,
    same_pool: bool,
    already_seen: bool,
) -> bool {
    let out = !target_excluded
        && !same_pool
        && !already_seen
        && !(current_is_anthropic && target_is_anthropic);
    debug_assert!(
        !out || (!target_excluded
            && !same_pool
            && !already_seen
            && !(current_is_anthropic && target_is_anthropic))
    );
    out
}

pub(crate) fn automerge_eligible(
    files: usize,
    lines: usize,
    max_files: usize,
    max_lines: usize,
    audit_passed: bool,
    has_risk_reasons: bool,
) -> bool {
    let out = audit_passed && files <= max_files && lines <= max_lines && !has_risk_reasons;
    debug_assert!(
        !out || (audit_passed && files <= max_files && lines <= max_lines && !has_risk_reasons)
    );
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeStage {
    None,
    Cooldown,
    Nudge,
    Interrupt,
    Escalate,
}

pub(crate) fn decide_wake_stage(
    is_working: bool,
    idle_exceeded: bool,
    in_cooldown: bool,
    already_escalated: bool,
    wake_count: u32,
    max_wakes: u32,
) -> WakeStage {
    use WakeStage::*;
    let stage = if !is_working || !idle_exceeded || already_escalated {
        None
    } else if in_cooldown {
        Cooldown
    } else if wake_count >= max_wakes {
        Escalate
    } else if wake_count == 0 {
        Nudge
    } else {
        Interrupt
    };
    debug_assert_eq!(
        stage == None,
        !is_working || !idle_exceeded || already_escalated
    );
    debug_assert!(match stage {
        None => true,
        Cooldown => in_cooldown,
        Escalate => !in_cooldown && wake_count >= max_wakes,
        Nudge => !in_cooldown && wake_count == 0 && max_wakes > 0,
        Interrupt => !in_cooldown && wake_count > 0 && wake_count < max_wakes,
    });
    stage
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn wake_stage_respects_bounds_and_escalation() {
        let (working, idle, cool, done, count, max) = kani::any();
        let stage = decide_wake_stage(working, idle, cool, done, count, max);
        let ready = working && idle && !done;
        kani::assert((stage == WakeStage::None) == !ready, "inactive");
        kani::assert(
            (stage == WakeStage::Cooldown) == (ready && cool),
            "cooldown",
        );
        kani::assert(
            (stage == WakeStage::Escalate) == (ready && !cool && count >= max),
            "limit",
        );
        kani::assert(
            (stage == WakeStage::Nudge) == (ready && !cool && count == 0 && max > 0),
            "first",
        );
        kani::assert(
            (stage == WakeStage::Interrupt) == (ready && !cool && count > 0 && count < max),
            "retry",
        );
    }

    #[kani::proof]
    fn limits_are_exact_minima() {
        let (files, lines, rf, rl) = kani::any();
        let out = tighten_deletion_guard_limits(files, lines, rf, rl);
        kani::assert(out.0 == files.min(rf.unwrap_or(usize::MAX)), "file bound");
        kani::assert(out.1 == lines.min(rl.unwrap_or(usize::MAX)), "line bound");
    }

    #[kani::proof]
    fn restore_only_clean_tracked_paths() {
        let (auto, write, dirty, protected, untracked) = kani::any();
        let restore = should_restore_path(auto, write, dirty, protected, untracked);
        kani::assert(
            restore == (auto && write && !(dirty || protected || untracked)),
            "restore eligibility",
        );
    }

    #[kani::proof]
    fn require_clean_rollback() {
        let (routed, failed, protected, pending, matches) = kani::any();
        let retry = can_reroute_after_deletion(routed, failed, protected, pending, matches);
        kani::assert(
            retry == (routed && matches && !(failed || protected || pending)),
            "rollback eligibility",
        );
    }

    #[kani::proof]
    fn require_distinct_allowed_pool() {
        let (current, target, excluded, same, seen) = kani::any();
        let safe = is_safe_reroute_pool(current, target, excluded, same, seen);
        kani::assert(
            safe == !(excluded || same || seen || (current && target)),
            "target eligibility",
        );
    }

    #[kani::proof]
    fn merge_only_within_limits() {
        let (files, lines, mf, ml, passed, risk) = kani::any();
        let eligible = automerge_eligible(files, lines, mf, ml, passed, risk);
        kani::assert(
            eligible == !(files > mf || lines > ml || !passed || risk),
            "merge eligibility",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_wake_inputs() {
        for mask in 0..16 {
            let [w, i, c, e] = [1, 2, 4, 8].map(|b| mask & b != 0);
            for n in 0..=3 {
                for max in 0..=3 {
                    let expected = match mask {
                        7 => WakeStage::Cooldown,
                        3 if n >= max => WakeStage::Escalate,
                        3 if n == 0 => WakeStage::Nudge,
                        3 => WakeStage::Interrupt,
                        _ => WakeStage::None,
                    };
                    assert_eq!(decide_wake_stage(w, i, c, e, n, max), expected);
                }
            }
        }
    }

    #[test]
    fn all_guard_inputs() {
        for mask in 0..32 {
            let [a, b, c, d, e] = [1, 2, 4, 8, 16].map(|bit| mask & bit != 0);
            assert_eq!(should_restore_path(a, b, c, d, e), mask == 3);
            assert_eq!(can_reroute_after_deletion(a, b, c, d, e), mask == 17);
            assert_eq!(is_safe_reroute_pool(a, b, c, d, e), mask < 3);
        }
    }

    #[test]
    fn all_merge_inputs() {
        for mask in 0..64 {
            let [a, b, c, d, passed, risk] = [1, 2, 4, 8, 16, 32].map(|bit| mask & bit != 0);
            let [f, l, mf, ml] =
                [a, b, c, d].map(|high| if high { usize::MAX } else { usize::MIN });
            assert_eq!(
                automerge_eligible(f, l, mf, ml, passed, risk),
                passed && !risk && (!a || c) && (!b || d)
            );
        }
    }

    #[test]
    fn limits_at_boundaries() {
        let bounds = [usize::MIN, 1, usize::MAX];
        let options = [None, Some(usize::MIN), Some(1), Some(usize::MAX)];
        for f in bounds {
            for l in bounds {
                for rf in options {
                    for rl in options {
                        let (x, y) = tighten_deletion_guard_limits(f, l, rf, rl);
                        assert_eq!(x, f.min(rf.unwrap_or(usize::MAX)));
                        assert_eq!(y, l.min(rl.unwrap_or(usize::MAX)));
                    }
                }
            }
        }
    }
}
