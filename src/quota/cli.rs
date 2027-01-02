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
    let state = state_dir_path();
    let dir = env::current_dir()?;
    let pools = inspect_pools_with_orca(&state, &dir, &engines, refresh, probe_orca)?;
    if json {
        return print_json(&pools);
    }
    crate::boost::summary(&crate::boost::BoostStore::load(&state, now())?.boosts);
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
    let resets_at = match until {
        None => current_time.saturating_add(DEFAULT_MANUAL_QUOTA_TTL_SEC),
        Some(s) => match parse_timestamp(s) {
            None => return Err(invalid("expected Unix seconds or RFC3339 for --until")),
            Some(t) if t <= current_time => return Err(invalid("--until must be in the future")),
            Some(t) => t,
        },
    };
    let mut cache = PoolCache::new("manual", current_time);
    cache.remaining_percent = Some(remaining_percent);
    cache.resets_at = Some(resets_at);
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
    let state = state_dir_path();
    set_quota_in(&state, pool, remaining_percent, until, note, now())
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
            *store = QuotaStore::default();
        }
    })?;
    Ok(())
}
