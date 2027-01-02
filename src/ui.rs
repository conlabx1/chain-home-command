mod auth;
mod controls;
pub(crate) mod orca;
mod server;
#[cfg(not(test))]
pub(crate) use server::wake_request_default_interrupt;
#[cfg(test)]
pub(crate) use server::{fuzz_parse_and_route, wake_request_default_interrupt};
#[cfg(test)]
mod tests;

use crate::{
    checklist,
    config::load_config,
    fs_util::{atomic_write_bytes, ensure_private_dir},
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
    const CSS: &str = include_str!("../assets/dashboard.css");
    const JS: &str = concat!(
        include_str!("../assets/dashboard-core.js"),
        "\n",
        include_str!("../assets/dashboard-controls.js"),
        "\nstartDashboard();"
    );
    static HTML: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        include_str!("../assets/dashboard.html")
            .replace("/* CHAIN_HOME_CSS */", CSS)
            .replace("/* CHAIN_HOME_JS */", JS)
    });
    &HTML
}

fn write_checked(path: &Path, contents: &str, mode: u32) -> io::Result<()> {
    auth::regular_file(path)?;
    atomic_write_bytes(path, contents.as_bytes(), Some(mode))
}

const MARKER: &str = "<!-- CHAIN_HOME_SNAPSHOT_JSON -->";

#[derive(Args)]
pub struct UiArgs {
    /// 바인딩할 루프백 호스트(127.0.0.1, ::1, localhost만 허용)
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    /// 수신 포트(0이면 빈 포트 자동 할당)
    #[arg(long, default_value_t = 7420)]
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
    /// 대시보드 스냅샷을 JSON으로 출력하고 종료
    #[arg(long, conflicts_with = "snapshot")]
    json: bool,
    /// 단독 실행 가능한 오프라인 HTML 파일로 저장하고 종료
    #[arg(long, value_name = "FILE", conflicts_with = "json")]
    snapshot: Option<PathBuf>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DashboardSnapshot {
    version: &'static str,
    generated_at: i64,
    mode: &'static str,
    workdir: PathBuf,
    summary: serde_json::Value,
    watchdog: WatchdogSummary,
    session_modes: crate::modes::SessionModes,
    persistent_models: Vec<String>,
    boosts: Vec<crate::boost::RuntimeBoost>,
    #[serde(skip_serializing_if = "Option::is_none")]
    controls: Option<controls::UiControlsState>,
    pools: Vec<PoolStatus>,
    engines: Vec<EngineRow>,
    active_runs: Vec<ActiveRunRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    checklist: Option<checklist::ChecklistStateSummary>,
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
pub(crate) struct SnapshotOptions<'a> {
    paths: Option<&'a modes::ModePaths>,
    disable_orca: bool,
    live: bool,
    watch: bool,
    refresh: Option<bool>,
    orca: OrcaSnapshot,
}

fn watchdog_summary(
    policy: &crate::config::WatchdogConfig,
    options: &mut SnapshotOptions,
    store: &crate::watchdog::WatchdogStore,
    active_runs: &[ActiveRunRecord],
    generated_at: i64,
) -> WatchdogSummary {
    let limit = if policy.enabled {
        policy.stall_timeout_sec
    } else {
        0
    };
    let stalled_sessions = options.orca.annotate_watchdog(store, limit, generated_at);
    WatchdogSummary {
        enabled: policy.enabled,
        stall_timeout_sec: limit,
        auto_wake: options.live
            && !options.disable_orca
            && !orca::disabled()
            && policy.enabled
            && (options.watch || policy.auto_wake_in_ui),
        stalled_sessions,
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

pub(crate) fn collect_snapshot(
    workdir: &Path,
    state_dir: &Path,
    limit: usize,
    mut options: SnapshotOptions,
) -> io::Result<DashboardSnapshot> {
    let (cfg, mut pools, engines) = if let Some(refresh) = options.refresh {
        let cfg = load_config(find_git_root(workdir).as_deref())?;
        let mut rows = runner::engine_list(workdir)?;
        let pools = runner::inspect_engine_pools(
            state_dir,
            workdir,
            &mut rows,
            refresh,
            !options.disable_orca,
        )?;
        (cfg, pools, rows)
    } else {
        let pools =
            quota::QuotaStore::load(state_dir)?.statuses(&Default::default(), state_dir, now())?;
        (Default::default(), pools, Vec::new())
    };
    let mythos = "anthropic-mythos";
    pools.entry(mythos.into()).or_insert_with(|| PoolStatus {
        pool: mythos.into(),
        ..Default::default()
    });
    let generated_at = now();
    let session_modes = match options.paths {
        Some(paths) => modes::SessionModes::load_persistent(&paths.config_dir, state_dir)?,
        None => modes::SessionModes::load(state_dir)?,
    };
    let persistent_models = match options.paths {
        Some(paths) => modes::detected_persistent_models(&paths.codex_home),
        None => modes::detected_persistent_models(&modes::codex_home_dir()),
    };
    let boosts = crate::boost::BoostStore::load(state_dir, generated_at)?;
    // Boosts on hidden aliases still reserve slots in their provider pool.
    let engine_pools: Vec<_> = engines.iter().map(EngineRow::engine_pool).collect();
    let (mut s, active_runs) = crate::allocate::overlay_live_occupancy_with_orca(
        state_dir,
        &mut pools,
        &cfg,
        &options.orca,
        &boosts,
        &engine_pools,
    )?;
    s.recent.truncate(limit);
    let store = crate::watchdog::WatchdogStore::load(state_dir)?;
    let policy = &cfg.watchdog;
    let watchdog = watchdog_summary(policy, &mut options, &store, &active_runs, generated_at);
    let controls = options
        .paths
        .filter(|_| options.live && options.refresh.is_some())
        .map(|p| controls::collect_controls_state(&cfg, &p.config_dir, &p.claude_home));
    Ok(DashboardSnapshot {
        watchdog,
        session_modes,
        persistent_models,
        version: env!("CARGO_PKG_VERSION"),
        generated_at,
        mode: if options.live { "live" } else { "snapshot" },
        workdir: workdir.to_owned(),
        summary: serde_json::json!({
            "totalEvents": s.total_events, "completedWorkers": s.completed_workers,
            "changedWorkers": s.changed_workers, "unchangedWorkers": s.unchanged_workers,
            "readonlyWorkers": s.readonly_workers, "interruptedWorkers": s.interrupted_workers,
            "unexpectedChanges": s.unexpected_changes, "modelDowngrades": s.model_downgrades,
            "deletionGuards": s.deletion_guards, "workerStalls": s.worker_stalls,
            "sessionWakes": s.session_wakes, "blockedStops": s.blocked_stops,
            "hookBlocks": s.hook_blocks, "durationSec": s.duration_sec,
            "activeWorkers": active_runs.len(),
        }),
        boosts: boosts.boosts,
        controls,
        pools: pools.into_values().collect(),
        engines: runner::filter_ui_engines(engines),
        active_runs,
        checklist: checklist::read_state_summary(workdir),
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
        let options = SnapshotOptions {
            paths: Some(paths),
            disable_orca: self.no_orca,
            watch: self.watch,
            live: !self.json && self.snapshot.is_none(),
            refresh: Some(refresh),
            orca,
        };
        collect_snapshot(dir, &paths.legacy_state_dir, self.limit, options)
    }
}

pub(crate) fn render_snapshot_html(snapshot: &DashboardSnapshot) -> io::Result<String> {
    let (head, tail) = dashboard()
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
    let invalid = |msg| io::Error::new(io::ErrorKind::InvalidInput, msg);
    if args.no_tcp && args.no_socket {
        return Err(invalid("cannot combine --no-tcp with --no-socket"));
    }
    let dir = resolve_path(&args.workdir, None);
    if !dir.is_dir() {
        return Err(invalid("ui directory unavailable"));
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
        // An export is exclusive. Never replace an existing file or follow a link.
        let mut file = fs::File::create_new(path)?;
        file.write_all(html.as_bytes())
    } else {
        status::print_json(&snapshot)
    }
}
