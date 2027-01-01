use super::{inspect_pools_with_orca, PoolCache, PoolPace, QuotaStore};
use crate::{
    config::state_dir_path,
    ledger::{now, parse_timestamp},
    runner,
    status::print_json,
};
use std::{env, io, path::Path};

pub(crate) fn display_pool(pool: &str) -> &str {
    match pool {
        "anthropic-mythos" => "Fable/Mythos",
        _ => pool,
    }
}

pub(crate) fn percent(value: Option<f64>) -> String {
    value.map_or_else(|| "unknown".into(), |r| format!("{r:.0}%"))
}

pub(super) fn display_time(value: Option<i64>) -> String {
    value.map_or_else(|| "unknown".into(), |t| t.to_string())
}

pub(super) fn pace_summary(pace: &PoolPace) -> String {
    let label = match pace.status.as_str() {
        "surplus" => "잉여",
        "balanced" => "적정",
        "fast" => "빠름",
        _ => return String::new(),
    };
    let window = if pace.window == "5h" {
        "5시간"
    } else {
        "주간"
    };
    let protection = if pace.weekly_protected {
        " [주간 보호]"
    } else {
        ""
    };
    match (pace.burn_rate, pace.slack_percent) {
        (Some(rate), Some(slack)) => {
            format!("  페이스 {label}({rate:.2}x, 여유 {slack:+.1}%p, {window}){protection}")
        }
        _ => String::new(),
    }
}

pub fn run_quota_status(json: bool, refresh: bool) -> io::Result<()> {
    run_quota_status_with_options(json, refresh, true)
}

pub fn run_quota_status_with_options(
    json: bool,
    refresh: bool,
    probe_orca: bool,
) -> io::Result<()> {
    let engines = runner::engine_entries()?;
    let pools = inspect_pools_with_orca(
        &state_dir_path(),
        &env::current_dir()?,
        &engines,
        refresh,
        probe_orca,
    )?;
    if json {
        return print_json(&pools);
    }
    crate::boost::summary(&crate::boost::BoostStore::load(&state_dir_path(), now())?.boosts);
    for (name, s) in pools {
        let updated = if s.updated_at > 0 {
            format!("  조회 {}", s.updated_at)
        } else {
            String::new()
        };
        let stale = if s.stale { " [오래됨]" } else { "" };
        println!(
            "{}  잔여 {}  5시간 {}회  7일 {}회  초기화 {}  대기 종료 {}  {} {}{}{updated}{stale}",
            display_pool(&name),
            percent(s.remaining_percent),
            s.runs_5h,
            s.runs_7d,
            display_time(s.resets_at),
            display_time(s.cooldown_until),
            s.source,
            s.note,
            pace_summary(&s.pace)
        );
    }
    Ok(())
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

pub const DEFAULT_MANUAL_QUOTA_TTL_SEC: i64 = 86_400;

fn resolve_manual_resets_at(until: Option<&str>, current_time: i64) -> io::Result<i64> {
    match until {
        Some(s) => {
            let ts = parse_timestamp(s)
                .ok_or_else(|| invalid("expected Unix seconds or RFC3339 for --until"))?;
            if ts <= current_time {
                return Err(invalid("--until must be in the future"));
            }
            Ok(ts)
        }
        None => Ok(current_time.saturating_add(DEFAULT_MANUAL_QUOTA_TTL_SEC)),
    }
}

pub(super) fn set_quota_in(
    state_dir: &Path,
    pool: &str,
    remaining_percent: f64,
    until: Option<&str>,
    note: Option<&str>,
    current_time: i64,
) -> io::Result<()> {
    if pool.trim().is_empty() || !(0.0..=100.0).contains(&remaining_percent) {
        return Err(invalid(
            "provide a pool and remaining percent between 0 and 100",
        ));
    }
    let resets_at = Some(resolve_manual_resets_at(until, current_time)?);
    let mut cache = PoolCache::new("manual", current_time);
    cache.remaining_percent = Some(remaining_percent);
    cache.resets_at = resets_at;
    cache.cool_if_empty();
    cache.note = note.unwrap_or_default().into();
    QuotaStore::update(state_dir, |store| {
        store.pools.insert(pool.into(), cache);
    })?;
    Ok(())
}

pub fn run_quota_set(
    pool: &str,
    remaining_percent: f64,
    until: Option<&str>,
    note: Option<&str>,
) -> io::Result<()> {
    set_quota_in(
        &state_dir_path(),
        pool,
        remaining_percent,
        until,
        note,
        now(),
    )
}

pub fn run_quota_clear(pool: Option<&str>, all: bool) -> io::Result<()> {
    clear_quota_in(&state_dir_path(), pool, all)
}

pub(super) fn clear_quota_in(state_dir: &Path, pool: Option<&str>, all: bool) -> io::Result<()> {
    if pool.is_some() == all || pool.is_some_and(|s| s.trim().is_empty()) {
        return Err(invalid("specify a pool or --all"));
    }
    QuotaStore::update(state_dir, |store| {
        if let Some(pool) = pool {
            let removed_source = store.pools.remove(pool).map(|p| p.source);
            let clear_key = |s: &mut QuotaStore, key: &str| {
                s.probe_backoff_until.remove(key);
                s.probe_checked_at.remove(key);
            };
            if matches!(pool, "agy-gemini" | "agy-3p") {
                clear_key(store, "agy-usage");
            }
            if matches!(pool, "anthropic" | "anthropic-mythos" | "openai")
                || removed_source.as_deref() == Some("orca-antigravity")
            {
                clear_key(store, "orca-claude");
            }
        } else {
            store.pools.clear();
            store.probe_backoff_until.clear();
            store.probe_checked_at.clear();
        }
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn quota_set_defaults_to_24h_ttl_and_rejects_past_until() -> io::Result<()> {
        let dir = TempDir::new();
        let t0 = 1_700_000_000_i64;
        set_quota_in(&dir.0, "openai", 50.0, None, Some("default ttl"), t0)?;
        let saved = QuotaStore::load(&dir.0)?;
        let resets_at = saved.pools["openai"].resets_at;
        assert_eq!(resets_at, Some(t0 + DEFAULT_MANUAL_QUOTA_TTL_SEC));
        for bad in ["1", "1700000000", "2020-01-01T00:00:00Z"] {
            let err = set_quota_in(&dir.0, "openai", 50.0, Some(bad), None, t0).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{bad}");
            let msg = err.to_string();
            assert!(msg.contains("--until must be in the future"), "{msg}");
        }
        set_quota_in(
            &dir.0,
            "openai",
            75.0,
            Some("2099-01-01T00:00:00Z"),
            None,
            t0,
        )?;
        let updated = QuotaStore::load(&dir.0)?;
        assert_eq!(updated.pools["openai"].resets_at, Some(4_070_908_800));
        Ok(())
    }
}
