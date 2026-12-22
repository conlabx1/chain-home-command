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

#[expect(
    clippy::too_many_arguments,
    reason = "Keep the contract inputs individually symbolic"
)]
pub(crate) fn compute_pool_slot_cap(
    in_cooldown: bool,
    stale: bool,
    remaining_known: bool,
    remaining_pct: u8,
    min_remaining_pct: u8,
    weekly_protected: bool,
    pace_surplus: bool,
    pace_fast: bool,
    base_max: usize,
) -> usize {
    let out = if in_cooldown || base_max == 0 {
        0
    } else if stale || !remaining_known {
        1.min(base_max)
    } else if remaining_pct == 0 || remaining_pct <= min_remaining_pct {
        0
    } else if remaining_pct <= 25 || weekly_protected {
        1.min(base_max)
    } else if remaining_pct <= 45 {
        (if pace_fast { 1 } else { 2 }).min(base_max)
    } else if remaining_pct <= 70 {
        (if pace_fast {
            2
        } else if pace_surplus {
            4
        } else {
            3
        })
        .min(base_max)
    } else if pace_fast {
        2.min(base_max)
    } else if pace_surplus {
        base_max
    } else {
        4.min(base_max)
    };
    debug_assert!(out <= base_max && (!in_cooldown || out == 0));
    out
}

pub(crate) const MAX_BOOST_SLOTS: usize = 16;
pub(crate) const BOOST_HARD_FLOOR_PCT: u8 = 5;

// Rounding up preserves comparisons against inclusive integer thresholds.
pub(crate) fn remaining_pct_u8(remaining: Option<f64>) -> (bool, u8) {
    match remaining {
        Some(v) if v.is_finite() => (true, v.clamp(0.0, 100.0).ceil() as u8),
        _ => (false, 0),
    }
}

pub(crate) fn is_boost_hard_floored(remaining: Option<f64>) -> bool {
    let (known, pct) = remaining_pct_u8(remaining);
    known && pct <= BOOST_HARD_FLOOR_PCT
}

pub(crate) fn boost_overrides_priority(boost_active: bool, score_bonus: f64) -> bool {
    boost_active && score_bonus.is_finite() && score_bonus > 0.0
}

pub(crate) fn compute_boosted_pool_slot_cap(
    base_cap: usize,
    in_cooldown: bool,
    stale: bool,
    remaining_known: bool,
    remaining_pct: u8,
    boost_max_slots: Option<usize>,
    hard_ceiling: usize,
) -> usize {
    let Some(requested) = boost_max_slots else {
        return base_cap;
    };
    let fresh = remaining_known && !stale;
    let floor = fresh && remaining_pct <= BOOST_HARD_FLOOR_PCT;
    let target = requested.min(hard_ceiling);
    let out = if in_cooldown || hard_ceiling == 0 || floor {
        0
    } else if requested == 0 {
        base_cap
    } else if fresh && remaining_pct <= 15 {
        base_cap.max(target.min(2))
    } else {
        base_cap.max(target)
    };
    debug_assert!(!in_cooldown || out == 0);
    debug_assert!(!floor || out == 0);
    debug_assert!(out <= base_cap.max(hard_ceiling));
    out
}

pub(crate) fn available_worker_slots(
    cap: usize,
    active_workers: usize,
    reserved_slots: usize,
) -> usize {
    let out = cap.saturating_sub(active_workers.saturating_add(reserved_slots));
    debug_assert!(out <= cap);
    out
}

pub(crate) fn should_apply_claude_ultracode(
    enabled: bool,
    is_write_mode: bool,
    is_claude_cli: bool,
    is_haiku_model: bool,
) -> bool {
    let out = enabled && is_write_mode && is_claude_cli && !is_haiku_model;
    debug_assert!(!out || (enabled && is_write_mode && is_claude_cli && !is_haiku_model));
    out
}

pub(crate) fn should_suppress_claude_ultracode(
    enabled: bool,
    is_write_mode: bool,
    is_claude_cli: bool,
    is_haiku_model: bool,
) -> bool {
    let suppress = enabled && is_claude_cli && (!is_write_mode || is_haiku_model);
    debug_assert!(
        !suppress
            || !should_apply_claude_ultracode(
                enabled,
                is_write_mode,
                is_claude_cli,
                is_haiku_model
            )
    );
    suppress
}

pub(crate) fn should_apply_gpt_astra_persistent(
    enabled: bool,
    is_write_mode: bool,
    is_codex_cli: bool,
    is_gpt_6_3_astra: bool,
) -> bool {
    let out = enabled && is_write_mode && is_codex_cli && is_gpt_6_3_astra;
    debug_assert!(!out || (enabled && is_write_mode && is_codex_cli && is_gpt_6_3_astra));
    out
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn claude_ultracode_partition() {
        let (enabled, write, claude, haiku) = kani::any();
        let apply = should_apply_claude_ultracode(enabled, write, claude, haiku);
        let suppress = should_suppress_claude_ultracode(enabled, write, claude, haiku);
        kani::assert(!(apply && suppress), "mutually exclusive");
        kani::assert(
            (apply || suppress) == (enabled && claude),
            "exact partition",
        );
    }

    #[kani::proof]
    fn boosted_pool_slots_respect_cooldown_hard_floor_and_ceiling() {
        let (base, cool, stale, known, pct, slots, ceiling) = kani::any();
        let out = compute_boosted_pool_slot_cap(base, cool, stale, known, pct, slots, ceiling);
        assert!(out <= base.max(ceiling));
        if slots.is_none() {
            assert_eq!(out, base);
        } else if cool || ceiling == 0 || (known && !stale && pct <= BOOST_HARD_FLOOR_PCT) {
            assert_eq!(out, 0);
        } else {
            assert!(out >= base);
            if known && !stale && pct <= 15 {
                assert!(out <= base.max(2));
            }
        }
    }

    #[kani::proof]
    fn pool_slots_respect_cooldown_reserve_and_cap() {
        let (cool, stale, known, pct, floor, weekly, surplus, fast, max) = kani::any();
        let cap = compute_pool_slot_cap(cool, stale, known, pct, floor, weekly, surplus, fast, max);
        let (active, reserved) = kani::any();
        let available = available_worker_slots(cap, active, reserved);
        assert!(available <= cap && cap <= max);
        assert_eq!(
            available,
            cap.saturating_sub(active).saturating_sub(reserved)
        );
        if cool || (known && !stale && pct <= floor) {
            assert_eq!(cap, 0);
        }
        if stale || !known || weekly {
            assert!(cap <= 1);
        }
    }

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

    #[kani::proof]
    fn session_mode_eligibility_respects_boundaries() {
        let (enabled, write, claude, haiku) = kani::any();
        let ultra = should_apply_claude_ultracode(enabled, write, claude, haiku);
        kani::assert(
            ultra == (enabled && write && claude && !haiku),
            "ultracode eligibility",
        );
        let (enabled, write, codex, astra) = kani::any();
        let persistent = should_apply_gpt_astra_persistent(enabled, write, codex, astra);
        kani::assert(
            persistent == (enabled && write && codex && astra),
            "persistent eligibility",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remaining_percent_preserves_inclusive_boundaries() {
        for (value, pct) in [
            (-1.0, 0),
            (0.0, 0),
            (5.0, 5),
            (5.1, 6),
            (5.5, 6),
            (15.0, 15),
            (15.1, 16),
            (15.5, 16),
            (100.0, 100),
            (101.0, 100),
        ] {
            assert_eq!(remaining_pct_u8(Some(value)), (true, pct));
            assert_eq!(is_boost_hard_floored(Some(value)), value <= 5.0);
        }
        for remaining in [
            None,
            Some(f64::NAN),
            Some(f64::INFINITY),
            Some(f64::NEG_INFINITY),
        ] {
            assert_eq!(remaining_pct_u8(remaining), (false, 0));
            assert!(!is_boost_hard_floored(remaining));
        }
    }

    #[test]
    fn only_an_active_positive_finite_bonus_overrides_priority() {
        assert!(boost_overrides_priority(true, 0.1));
        assert!(!boost_overrides_priority(false, 80.0));
        for bonus in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            assert!(!boost_overrides_priority(true, bonus));
        }
    }

    #[test]
    fn boosted_slots_all_percentages_and_flags() {
        let bounds = [0, 1, 2, 4, 8, 16, 17, usize::MAX];
        for pct in 0..=u8::MAX {
            for flags in 0..8 {
                let [cool, stale, known] = [1, 2, 4].map(|bit| flags & bit != 0);
                for slots in std::iter::once(None).chain(bounds.map(Some)) {
                    for ceiling in bounds {
                        for base in bounds {
                            let expected = match slots {
                                None => base,
                                Some(_) if cool || ceiling == 0 || (known && !stale && pct < 6) => {
                                    0
                                }
                                Some(n) => {
                                    let limit = if known && !stale && pct < 16 {
                                        2
                                    } else {
                                        usize::MAX
                                    };
                                    base.max(n.min(limit).min(ceiling))
                                }
                            };
                            assert_eq!(
                                compute_boosted_pool_slot_cap(
                                    base, cool, stale, known, pct, slots, ceiling
                                ),
                                expected
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn pool_capacity_boundaries() {
        for pct in 0..=u8::MAX {
            let limits = match pct {
                0..=15 => [0, 0, 0, 0],
                16..=25 => [1, 1, 1, 1],
                26..=45 => [2, 2, 1, 1],
                46..=70 => [3, 4, 2, 2],
                _ => [4, usize::MAX, 2, 2],
            };
            for flags in 0..64 {
                let bit = |mask: i32| flags & mask != 0;
                let (surplus, fast, weekly, known, stale, cool) =
                    (bit(1), bit(2), bit(4), bit(8), bit(16), bit(32));
                let expected = if cool {
                    0
                } else if !known || stale {
                    1
                } else if weekly {
                    usize::from(pct > 15)
                } else {
                    limits[(flags & 3) as usize]
                };
                for max in [0, 1, 2, 3, 4, 5, usize::MAX] {
                    assert_eq!(
                        compute_pool_slot_cap(
                            cool, stale, known, pct, 15, weekly, surplus, fast, max
                        ),
                        expected.min(max)
                    );
                }
            }
            assert_eq!(
                compute_pool_slot_cap(false, false, true, pct, pct, false, true, false, 8),
                0
            );
        }
    }

    #[test]
    fn availability_never_wraps() {
        let values = [0, 1, 2, 4, usize::MAX - 1, usize::MAX];
        for cap in values {
            for active in values {
                for reserved in values {
                    assert_eq!(
                        available_worker_slots(cap, active, reserved),
                        cap.saturating_sub(active).saturating_sub(reserved)
                    );
                }
            }
        }
    }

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

    #[test]
    fn all_session_mode_inputs() {
        for mask in 0..16 {
            let [enabled, write, cli, model_flag] = [1, 2, 4, 8].map(|bit| mask & bit != 0);
            assert_eq!(
                should_apply_claude_ultracode(enabled, write, cli, model_flag),
                mask == 7
            );
            assert_eq!(
                should_suppress_claude_ultracode(enabled, write, cli, model_flag),
                enabled && cli && mask != 7
            );
            assert_eq!(
                should_apply_gpt_astra_persistent(enabled, write, cli, model_flag),
                mask == 15
            );
        }
    }
}
