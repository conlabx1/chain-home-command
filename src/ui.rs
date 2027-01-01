mod auth;
mod controls;
mod milestones;
pub(crate) mod orca;
mod server;
#[cfg(test)]
pub(crate) use server::fuzz_parse_and_route;
pub(crate) use server::wake_request_default_interrupt;
#[cfg(test)]
mod tests;
pub(crate) mod workflows;

use crate::{
    checklist,
    config::load_config,
    ledger::{now, ActiveRunRecord, LedgerEvent},
    modes,
    paths::{find_git_root, resolve_path},
    quota::{self, PoolStatus},
    runner::{self, EngineRow},
    status,
};
use clap::Args;
use orca::OrcaSnapshot;
use serde::Serialize;
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

pub(crate) fn dashboard() -> &'static str {
    static HTML: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        include_str!("../assets/dashboard.html")
            .replace(
                "/* CHAIN_HOME_CSS */",
                include_str!("../assets/dashboard.css"),
            )
            .replace(
                "/* CHAIN_HOME_JS */",
                include_str!("../assets/dashboard.js"),
            )
    });
    &HTML
}

fn dashboard_html(ui_token: &str) -> String {
    dashboard().replace("__CHAIN_HOME_UI_TOKEN__", ui_token)
}

const MARKER: &str = "<!-- CHAIN_HOME_SNAPSHOT_JSON -->";

#[derive(Args)]
pub struct UiArgs {
    #[arg(
        long,
        default_value = "127.0.0.1",
        help = "바인딩할 루프백 호스트(127.0.0.1, ::1, localhost만 허용)"
    )]
    host: String,
    #[arg(
        long,
        default_value_t = 7420,
        help = "수신 포트(0이면 빈 포트 자동 할당)"
    )]
    port: u16,
    #[arg(long, default_value = ".", help = "기준 저장소 또는 작업 디렉터리")]
    workdir: String,
    #[arg(long, default_value_t = 40, help = "최근 장부 항목 최대 표시 수")]
    limit: usize,
    #[arg(long, help = "서버를 시작하고 기본 브라우저 열기")]
    open: bool,
    #[arg(long, help = "Orca CLI 자동 연동 비활성화")]
    no_orca: bool,
    #[arg(long, help = "백그라운드 세션 공회전 감시 및 자동 기상 활성화")]
    pub(super) watch: bool,
    #[arg(long, help = "외부 쿼터 프로브를 포함해 즉시 새로고침")]
    refresh: bool,
    #[arg(long, value_name = "FILE", help = "Unix 도메인 소켓 제어 채널 경로")]
    socket: Option<PathBuf>,
    #[arg(long, help = "Unix 도메인 소켓 제어 채널 비활성화")]
    no_socket: bool,
    #[arg(long, help = "TCP 루프백 리스너를 끄고 Unix 소켓만 수신(Unix 전용)")]
    no_tcp: bool,
    #[arg(
        long,
        conflicts_with = "snapshot",
        help = "대시보드 스냅샷을 JSON으로 출력하고 종료"
    )]
    json: bool,
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with = "json",
        help = "단독 실행 가능한 오프라인 HTML 파일로 저장하고 종료"
    )]
    snapshot: Option<PathBuf>,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(Default))]
#[serde(rename_all = "camelCase")]
struct DashboardSummary {
    total_events: usize,
    completed_workers: usize,
    changed_workers: usize,
    unchanged_workers: usize,
    readonly_workers: usize,
    interrupted_workers: usize,
    unexpected_changes: usize,
    model_downgrades: usize,
    deletion_guards: usize,
    worker_stalls: usize,
    session_wakes: usize,
    blocked_stops: usize,
    hook_blocks: usize,
    duration_sec: f64,
    active_workers: usize,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(Default))]
#[serde(rename_all = "camelCase")]
pub(crate) struct DashboardSnapshot {
    version: &'static str,
    generated_at: i64,
    mode: &'static str,
    workdir: PathBuf,
    summary: DashboardSummary,
    watchdog: WatchdogSummary,
    #[serde(default)]
    session_modes: crate::modes::SessionModes,
    #[serde(default)]
    persistent_models: Vec<String>,
    #[serde(default)]
    boosts: Vec<crate::boost::RuntimeBoost>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    controls: Option<controls::UiControlsState>,
    pools: Vec<PoolStatus>,
    engines: Vec<EngineRow>,
    active_runs: Vec<ActiveRunRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    checklist: Option<checklist::ChecklistStateSummary>,
    milestones: Vec<milestones::Board>,
    orca: OrcaSnapshot,
    recent: Vec<LedgerEvent>,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct WatchdogSummary {
    enabled: bool,
    stall_timeout_sec: u64,
    auto_wake: bool,
    stalled_sessions: usize,
    stalled_workers: usize,
    max_wakes_per_session: u32,
}

#[derive(Default)]
pub(crate) struct SnapshotOptions {
    pub(crate) modes_dir: Option<PathBuf>,
    pub(crate) claude_home: Option<PathBuf>,
    pub(crate) codex_home: Option<PathBuf>,
    pub(crate) disable_orca: bool,
    live: bool,
    watch: bool,
    refresh: Option<bool>,
    orca: OrcaSnapshot,
}

fn watchdog_summary(
    policy: &crate::config::WatchdogConfig,
    options: &SnapshotOptions,
    active_runs: &[ActiveRunRecord],
    generated_at: i64,
) -> WatchdogSummary {
    let limit = if policy.enabled {
        policy.stall_timeout_sec
    } else {
        0
    };
    WatchdogSummary {
        enabled: policy.enabled,
        stall_timeout_sec: limit,
        auto_wake: options.live
            && !options.disable_orca
            && !orca::disabled()
            && policy.enabled
            && (options.watch || policy.auto_wake_in_ui),
        stalled_sessions: options.orca.stalled_count(),
        stalled_workers: active_runs
            .iter()
            .filter(|r| {
                limit > 0
                    && crate::watchdog::elapsed(generated_at, r.last_activity_at.max(r.started_at))
                        >= limit
            })
            .count(),
        max_wakes_per_session: policy.max_wakes_per_session,
    }
}

fn partition_ui_engines(rows: Vec<EngineRow>) -> (Vec<EngineRow>, Vec<(String, String)>) {
    let engine_pools = rows
        .iter()
        .map(|row| {
            let (engine, pool) = row.engine_pool();
            (engine.to_owned(), pool.to_owned())
        })
        .collect();
    (runner::filter_ui_engines(rows), engine_pools)
}

pub(crate) fn collect_snapshot(
    workdir: &Path,
    state_dir: &Path,
    limit: usize,
    mut options: SnapshotOptions,
) -> io::Result<DashboardSnapshot> {
    let (cfg, mut pools, engines, engine_pools_owned) = if let Some(refresh) = options.refresh {
        let cfg = load_config(find_git_root(workdir).as_deref())?;
        let mut rows = runner::engine_list(workdir)?;
        let pools = runner::inspect_engine_pools(
            state_dir,
            workdir,
            &mut rows,
            refresh,
            !options.disable_orca,
        )?;
        let (rows, engine_pools) = partition_ui_engines(rows);
        (cfg, pools, rows, engine_pools)
    } else {
        let pools =
            quota::QuotaStore::load(state_dir)?.statuses(&Default::default(), state_dir, now())?;
        (Default::default(), pools, Vec::new(), Vec::new())
    };
    let mythos = "anthropic-mythos";
    pools.entry(mythos.into()).or_insert_with(|| PoolStatus {
        pool: mythos.into(),
        ..Default::default()
    });
    let generated_at = now();
    let session_modes = match options.modes_dir.as_deref() {
        Some(dir) => modes::SessionModes::load_persistent(dir, state_dir)?,
        None => modes::SessionModes::load(state_dir)?,
    };
    let persistent_models = match options.codex_home.as_deref() {
        Some(home) => modes::detected_persistent_models(home),
        None => modes::detected_persistent_models(&modes::codex_home_dir()),
    };
    let boosts = crate::boost::BoostStore::load(state_dir, generated_at)?;
    let engine_pools: Vec<(&str, &str)> = engine_pools_owned
        .iter()
        .map(|(engine, pool)| (engine.as_str(), pool.as_str()))
        .collect();
    let (mut s, active_runs) = crate::allocate::overlay_live_occupancy_with_orca(
        state_dir,
        &mut pools,
        &cfg,
        &options.orca,
        &boosts,
        &engine_pools,
    )?;
    s.recent.truncate(limit);
    let milestones = milestones::discover(workdir, &cfg)?;
    let store = crate::watchdog::WatchdogStore::load(state_dir)?;
    let stall_limit = if cfg.watchdog.enabled {
        cfg.watchdog.stall_timeout_sec
    } else {
        0
    };
    if let Some(claude_home) = options.claude_home.as_deref() {
        options.orca.annotate_workflows(claude_home, generated_at);
    }
    options
        .orca
        .annotate_watchdog(&store, stall_limit, generated_at);
    let watchdog = watchdog_summary(&cfg.watchdog, &options, &active_runs, generated_at);
    let controls = if options.live && options.refresh.is_some() {
        let config_dir = options
            .modes_dir
            .clone()
            .unwrap_or_else(crate::config::config_dir_path);
        let claude_home = options
            .claude_home
            .clone()
            .unwrap_or_else(modes::claude_home_dir);
        Some(controls::collect_controls_state(
            &cfg,
            &config_dir,
            &claude_home,
        ))
    } else {
        None
    };
    Ok(DashboardSnapshot {
        watchdog,
        session_modes,
        persistent_models,
        version: env!("CARGO_PKG_VERSION"),
        generated_at,
        mode: if options.live { "live" } else { "snapshot" },
        workdir: workdir.to_owned(),
        summary: DashboardSummary {
            total_events: s.total_events,
            completed_workers: s.completed_workers,
            changed_workers: s.changed_workers,
            unchanged_workers: s.unchanged_workers,
            readonly_workers: s.readonly_workers,
            interrupted_workers: s.interrupted_workers,
            unexpected_changes: s.unexpected_changes,
            model_downgrades: s.model_downgrades,
            deletion_guards: s.deletion_guards,
            worker_stalls: s.worker_stalls,
            session_wakes: s.session_wakes,
            blocked_stops: s.blocked_stops,
            hook_blocks: s.hook_blocks,
            duration_sec: s.duration_sec,
            active_workers: active_runs.len(),
        },
        boosts: boosts.boosts,
        controls,
        pools: pools.into_values().collect(),
        engines,
        active_runs,
        checklist: checklist::read_state_summary(workdir),
        milestones,
        orca: options.orca,
        recent: s.recent,
    })
}

impl UiArgs {
    fn collect(
        &self,
        dir: &Path,
        refresh: bool,
        orca: OrcaSnapshot,
        paths: &modes::ModePaths,
    ) -> io::Result<DashboardSnapshot> {
        collect_snapshot(
            dir,
            &paths.legacy_state_dir,
            self.limit,
            SnapshotOptions {
                modes_dir: Some(paths.config_dir.clone()),
                claude_home: Some(paths.claude_home.clone()),
                codex_home: Some(paths.codex_home.clone()),
                disable_orca: self.no_orca,
                watch: self.watch,
                live: !self.json && self.snapshot.is_none(),
                refresh: Some(refresh),
                orca,
            },
        )
    }
}

pub(crate) fn render_snapshot_html(snapshot: &DashboardSnapshot) -> io::Result<String> {
    let html = dashboard_html("");
    let (head, tail) = html
        .split_once(MARKER)
        .ok_or_else(|| io::Error::other("missing dashboard snapshot marker"))?;
    let json = serde_json::to_string(snapshot)?
        .replace('<', r"\u003c")
        .replace('>', r"\u003e")
        .replace('&', r"\u0026")
        .replace('\u{2028}', r"\u2028")
        .replace('\u{2029}', r"\u2029");
    Ok(format!(
        r#"{head}<script id="chain-home-snapshot" type="application/json">{json}</script>{tail}"#
    ))
}

pub fn run_ui(args: UiArgs) -> io::Result<()> {
    #[cfg(not(unix))]
    if args.socket.is_some() || args.no_tcp {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "--socket and --no-tcp require a Unix platform",
        ));
    }
    if args.no_tcp && args.no_socket {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot combine --no-tcp with --no-socket",
        ));
    }
    let dir = resolve_path(&args.workdir, None);
    if !dir.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ui directory unavailable",
        ));
    }
    if !args.json && args.snapshot.is_none() {
        return server::serve(args, dir);
    }
    let snapshot = args.collect(
        &dir,
        args.refresh,
        orca::inspect(&dir, args.no_orca),
        &modes::ModePaths::from_env(),
    )?;
    if let Some(path) = args.snapshot {
        let html = render_snapshot_html(&snapshot)?;
        let mut file = fs::File::create_new(path)?;
        file.write_all(html.as_bytes())
    } else {
        status::print_json(&snapshot)
    }
}
