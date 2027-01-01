use crate::{
    config::{load_global_config, state_dir_path, WatchdogConfig},
    contracts::{decide_wake_stage, WakeStage},
    ledger::{self, now, LedgerEvent, WorkerRunSummary},
    modes,
    paths::resolve_path,
    status::print_json,
    ui::{
        orca::{self, OrcaSession},
        workflows::WorkflowProgress,
    },
};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::BTreeMap,
    env, fs, io,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Args)]
pub struct WatchArgs {
    #[arg(
        long,
        default_value = ".",
        value_name = "DIR",
        help = "조회 기준 작업 폴더"
    )]
    workdir: String,
    #[arg(long, help = "공회전 세션에 단계별 기상 요청 전송")]
    wake: bool,
    #[arg(long, help = "전송과 저장 없이 기상 계획 표시")]
    dry_run: bool,
    #[arg(long, help = "종료 신호까지 반복")]
    daemon: bool,
    #[arg(long, value_name = "N", help = "반복 점검 간격(초, 최소 10)")]
    interval_sec: Option<u64>,
    #[arg(long, value_name = "N", help = "공회전 판정 시간(초, 최소 1)")]
    timeout_sec: Option<u64>,
    #[arg(
        long,
        requires = "force_wake",
        value_name = "ADDRESS",
        help = "기상 대상 세션 주소"
    )]
    target: Option<String>,
    #[arg(long, requires = "target", conflicts_with_all = ["no_orca", "daemon", "wake"], help="대상 세션에 즉시 기상 요청")]
    force_wake: bool,
    #[arg(long, requires = "force_wake", help = "수동 기상 시 중단 신호 포함")]
    interrupt: bool,
    #[arg(
        long,
        requires = "force_wake",
        conflicts_with = "interrupt",
        help = "수동 기상 시 중단 없이 일반 점검 메시지만 전송"
    )]
    nudge: bool,
    #[arg(long, help = "Orca 조회 없이 CLI 워커만 점검")]
    no_orca: bool,
    #[arg(long, help = "결과를 JSON으로 출력")]
    json: bool,
}

#[derive(Default, Clone, Copy)]
pub struct WatchOptions {
    pub wake: bool,
    pub dry_run: bool,
    pub no_orca: bool,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Default, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct SessionWatchState {
    address: String,
    pub(crate) last_observed_progress_at: i64,
    stall_episode_started_at: i64,
    pub(crate) wake_count: u32,
    last_wake_at: i64,
    pub(crate) last_stage: String,
    pub(crate) escalated: bool,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub(crate) in_flight_until: i64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub(crate) in_flight_id: u64,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct WatchdogStore {
    pub(crate) sessions: BTreeMap<String, SessionWatchState>,
}

impl WatchdogStore {
    pub(crate) fn load(dir: &Path) -> io::Result<Self> {
        match fs::read(dir.join("watchdog.json")) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }
    fn save(&mut self, dir: &Path) -> io::Result<()> {
        if self.sessions.len() > 128 {
            let mut recent: Vec<_> = self
                .sessions
                .iter()
                .map(|(key, s)| {
                    (
                        s.last_observed_progress_at
                            .max(s.last_wake_at)
                            .max(s.stall_episode_started_at),
                        key.clone(),
                    )
                })
                .collect();
            recent.sort_unstable();
            for (_, key) in recent.iter().take(recent.len() - 128) {
                self.sessions.remove(key);
            }
        }
        ledger::atomic_json(&dir.join("watchdog.json"), self)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WorkerCheck {
    run_id: String,
    idle_sec: u64,
    stalled: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionCheck {
    address: String,
    idle_sec: u64,
    stalled: bool,
    stage: &'static str,
    wake_count: u32,
    escalated: bool,
    executed: bool,
    recovered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    workflow: Option<WorkflowProgress>,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchReport {
    workers: Vec<WorkerCheck>,
    orca_available: bool,
    sessions: Vec<SessionCheck>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WakeActionResult {
    ok: bool,
    pub persisted: bool,
    address: String,
    stage: &'static str,
    wake_count: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    interrupted: Option<bool>,
    #[serde(skip_serializing_if = "String::is_empty")]
    delivery: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    note: String,
}

pub(crate) fn elapsed(now_ts: i64, progress: i64) -> u64 {
    if progress <= 0 {
        0
    } else {
        now_ts.saturating_sub(progress).max(0) as u64
    }
}

fn matches_caller(address: &str, id: Option<&str>, handle: Option<&str>) -> bool {
    handle == Some(address)
        || id
            .is_some_and(|id| address.strip_prefix("orca_session_id:") == Some(id) || address == id)
}

fn is_self(address: &str) -> bool {
    matches_caller(
        address,
        env::var("ORCA_SESSION_ID").ok().as_deref(),
        env::var("ORCA_TERMINAL_HANDLE").ok().as_deref(),
    )
}

fn label(stage: WakeStage) -> &'static str {
    match stage {
        WakeStage::None => "none",
        WakeStage::Cooldown => "cooldown",
        WakeStage::Nudge => "nudge",
        WakeStage::Interrupt => "interrupt",
        WakeStage::Escalate => "escalate",
    }
}

impl SessionWatchState {
    fn observe(&mut self, s: &OrcaSession, cfg: &WatchdogConfig, time: i64) -> (WakeStage, bool) {
        let progress = s.progress();
        let working = s.state == "working";
        let mut recovered = false;
        if progress > self.last_observed_progress_at || !working {
            recovered = self.wake_count > 0 || self.escalated;
            *self = Self::default();
        }
        self.address.clone_from(&s.address);
        self.last_observed_progress_at = self.last_observed_progress_at.max(progress);
        let stalled = cfg.enabled
            && cfg.stall_timeout_sec > 0
            && elapsed(time, progress) >= cfg.stall_timeout_sec;
        if working && stalled && self.stall_episode_started_at == 0 {
            self.stall_episode_started_at = time;
        }
        let cooldown =
            self.last_wake_at > 0 && elapsed(time, self.last_wake_at) < cfg.wake_cooldown_sec;
        (
            decide_wake_stage(
                working && !is_self(&s.address),
                stalled,
                cooldown,
                self.escalated,
                self.wake_count,
                cfg.max_wakes_per_session,
            ),
            recovered,
        )
    }

    fn mark(&mut self, stage: WakeStage, time: i64) {
        if stage == WakeStage::Escalate {
            self.escalated = true;
            self.last_stage = "escalated".into();
        } else {
            self.wake_count = self.wake_count.saturating_add(1);
            self.last_wake_at = time;
            self.last_stage = label(stage).into();
        }
    }

    fn event(&self, dir: &Path, event: &str, time: i64, idle: u64) -> io::Result<()> {
        ledger::append_event(
            dir,
            &LedgerEvent {
                event: event.into(),
                worker: WorkerRunSummary {
                    timestamp: time,
                    ..Default::default()
                },
                detail: json!({"address":self.address,"stage":self.last_stage,"idleSec":idle,"wakeCount":self.wake_count}),
            },
        )
    }
}

fn send(dir: &Path, address: &str, stage: WakeStage) -> io::Result<orca::WakeReceipt> {
    let body =
        "현재 작업 상태와 진행 상황을 확인하고, 안전하게 계속할 수 있으면 작업을 재개하세요.";
    match stage {
        WakeStage::Nudge => orca::send_wake(
            dir,
            address,
            "question",
            false,
            "normal",
            "세션 공회전 점검",
            body,
        ),
        WakeStage::Interrupt => orca::send_wake(
            dir,
            address,
            "handoff",
            true,
            "high",
            "세션 강제 기상",
            body,
        ),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid wake stage",
        )),
    }
}

fn escalate(workdir: &Path, s: &OrcaSession, idle: u64, wakes: u32) {
    eprintln!(
        "[ORCH-STALL-ESCALATE] address={} idle_sec={idle} wakes={wakes}",
        s.address
    );
    if !s.bot_home && !s.bot.is_empty() {
        let target = format!("bot:{}", s.bot);
        if is_self(&target) {
            return;
        }
        let body = format!(
            "{} 세션의 공회전이 {idle}초 지속되어 자동 기상을 중단했습니다.",
            s.address
        );
        if let Err(e) = orca::send_wake(
            workdir,
            &target,
            "escalation",
            false,
            "urgent",
            "세션 공회전 확인 요청",
            &body,
        ) {
            eprintln!("chain-home: escalation notice failed: {e}");
        }
    }
}

struct PlannedSession<'a> {
    session: &'a OrcaSession,
    idle: u64,
    stage: WakeStage,
    wake_count_snapshot: u32,
    claim_id: u64,
    recovered_on_claim: bool,
}

fn execute_pass(
    workdir: &Path,
    state_dir: &Path,
    cfg: &WatchdogConfig,
    check_time: i64,
    latest: &BTreeMap<String, OrcaSession>,
) -> io::Result<Vec<SessionCheck>> {
    // Reserve deliveries before releasing the lock for IPC.
    let plans = locked(state_dir, || {
        let mut store = WatchdogStore::load(state_dir)?;
        let mut dirty = false;
        let mut plans = Vec::with_capacity(latest.len());
        for s in latest.values() {
            let mut state = store.sessions.get(&s.address).cloned().unwrap_or_default();
            let (stage, recovered) = if state.in_flight_until > check_time {
                (WakeStage::Cooldown, false)
            } else {
                state.observe(s, cfg, check_time)
            };
            let mut claim_id = 0;
            if matches!(
                stage,
                WakeStage::Nudge | WakeStage::Interrupt | WakeStage::Escalate
            ) {
                claim_id = rand::random::<u64>().max(1);
                state.in_flight_until = check_time.saturating_add(60);
                state.in_flight_id = claim_id;
                store.sessions.insert(s.address.clone(), state.clone());
                dirty = true;
            }
            plans.push(PlannedSession {
                session: s,
                idle: elapsed(check_time, s.progress()),
                stage,
                wake_count_snapshot: state.wake_count,
                claim_id,
                recovered_on_claim: claim_id != 0 && recovered,
            });
        }
        if dirty {
            store.save(state_dir)?;
        }
        Ok(plans)
    })?;

    // Phase 2: perform all network/IPC send() and escalate() calls outside watchdog.lock.
    let mut outcomes = Vec::with_capacity(plans.len());
    for plan in &plans {
        if plan.claim_id == 0 {
            outcomes.push(None);
            continue;
        }
        let address = &plan.session.address;
        let mut sent_at = None;
        match plan.stage {
            WakeStage::Interrupt | WakeStage::Nudge => match send(workdir, address, plan.stage) {
                Ok(receipt) => {
                    sent_at = Some(now());
                    eprintln!(
                        "[ORCH-SESSION-WAKE] stage={} address={address} idle_sec={}",
                        label(plan.stage),
                        plan.idle
                    );
                    if receipt.interrupted == Some(false) || receipt.delivery == "queued" {
                        eprintln!(
                                "[ORCH-SESSION-WAKE-NOTE] address={address} interrupted={:?} delivery={} note={}",
                                receipt.interrupted, receipt.delivery, receipt.note
                            );
                    }
                }
                Err(e) => eprintln!("chain-home: wake failed for {address}: {e}"),
            },
            WakeStage::Escalate => {
                escalate(workdir, plan.session, plan.idle, plan.wake_count_snapshot);
            }
            WakeStage::Cooldown | WakeStage::None => (),
        }
        outcomes.push(sent_at);
    }

    // Phase 3: re-acquire watchdog.lock briefly to persist WatchdogStore and append ledger events.
    locked(state_dir, || {
        let mut store = WatchdogStore::load(state_dir)?;
        let mut checks = Vec::with_capacity(plans.len());
        for (plan, sent_at) in plans.iter().zip(outcomes) {
            let s = plan.session;
            let address = &s.address;
            let mut state = store.sessions.get(address).cloned().unwrap_or_default();
            let owns_claim = plan.claim_id != 0 && state.in_flight_id == plan.claim_id;
            let superseded = plan.claim_id != 0 && !owns_claim;
            let mut observed = state.clone();
            let (fresh_stage, mut recovered) = observed.observe(s, cfg, check_time);
            if superseded || (!owns_claim && state.in_flight_until > check_time) {
                // A manual wake or another pass owns the persisted state.
                recovered = false;
            } else {
                state = observed;
                recovered |= plan.recovered_on_claim;
            }
            if recovered {
                state.event(state_dir, "session_stall_recovered", check_time, plan.idle)?;
            }
            let mut executed = false;
            if owns_claim {
                state.in_flight_until = 0;
                state.in_flight_id = 0;
                if let Some(at) = sent_at {
                    state.mark(plan.stage, at);
                    executed = true;
                } else if plan.stage == WakeStage::Escalate && fresh_stage == WakeStage::Escalate {
                    state.mark(WakeStage::Escalate, check_time);
                    executed = true;
                }
            }
            if !superseded && store.sessions.get(address) != Some(&state) {
                store.sessions.insert(address.clone(), state.clone());
                store.save(state_dir)?;
            }
            if executed {
                let event = if plan.stage == WakeStage::Escalate {
                    "session_stall_escalated"
                } else {
                    "session_stall_wake"
                };
                state.event(state_dir, event, now(), plan.idle)?;
            }
            checks.push(SessionCheck {
                address: address.clone(),
                idle_sec: plan.idle,
                stalled: s.state == "working"
                    && cfg.enabled
                    && cfg.stall_timeout_sec > 0
                    && plan.idle >= cfg.stall_timeout_sec,
                stage: label(plan.stage),
                wake_count: state.wake_count,
                escalated: state.escalated,
                executed,
                recovered,
                workflow: s.workflow.clone(),
            });
        }
        Ok(checks)
    })
}

fn locked<T>(dir: &Path, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    fs::create_dir_all(dir)?;
    ledger::with_lock(&dir.join("watchdog.lock"), f)
}

pub fn run_pass(
    workdir: &Path,
    state_dir: &Path,
    cfg: &WatchdogConfig,
    opts: WatchOptions,
) -> io::Result<WatchReport> {
    let time = now();
    let mut report = WatchReport::default();
    for run in ledger::inspect_active_runs(state_dir, &Default::default(), false)? {
        let idle_sec = elapsed(time, run.last_activity_at.max(run.started_at));
        report.workers.push(WorkerCheck {
            run_id: run.run_id,
            idle_sec,
            stalled: cfg.enabled && cfg.stall_timeout_sec > 0 && idle_sec >= cfg.stall_timeout_sec,
        });
    }
    if opts.no_orca || orca::disabled() {
        return Ok(report);
    }
    let Some(mut sessions) = orca::inspect_sessions(workdir, false) else {
        return Ok(report);
    };
    report.orca_available = true;
    let check_time = now();
    orca::annotate_session_workflows(&mut sessions, &modes::claude_home_dir(), check_time);
    let mut latest = BTreeMap::<String, OrcaSession>::new();
    for s in sessions {
        if s.progress() <= 0 || !orca::is_valid_orca_address(&s.address) {
            continue;
        }
        if latest
            .get(&s.address)
            .is_none_or(|prev| s.progress() >= prev.progress())
        {
            latest.insert(s.address.clone(), s);
        }
    }
    let execute = opts.wake && !opts.dry_run && cfg.enabled;
    if execute {
        report.sessions = execute_pass(workdir, state_dir, cfg, check_time, &latest)?;
    } else {
        let store = WatchdogStore::load(state_dir)?;
        for s in latest.values() {
            let mut state = store.sessions.get(&s.address).cloned().unwrap_or_default();
            let idle = elapsed(check_time, s.progress());
            let (stage, recovered) = state.observe(s, cfg, check_time);
            report.sessions.push(SessionCheck {
                address: s.address.clone(),
                idle_sec: idle,
                stalled: s.state == "working"
                    && cfg.enabled
                    && cfg.stall_timeout_sec > 0
                    && idle >= cfg.stall_timeout_sec,
                stage: label(stage),
                wake_count: state.wake_count,
                escalated: state.escalated,
                executed: false,
                recovered,
                workflow: s.workflow.clone(),
            });
        }
    }
    Ok(report)
}

fn validate_target(address: &str) -> io::Result<()> {
    if !orca::is_valid_orca_address(address) || is_self(address) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid or self wake target",
        ));
    }
    Ok(())
}

fn manual_stage(interrupt: bool) -> WakeStage {
    if interrupt {
        WakeStage::Interrupt
    } else {
        WakeStage::Nudge
    }
}

pub(crate) fn wake_target(
    workdir: &Path,
    state_dir: &Path,
    address: &str,
    interrupt: bool,
) -> io::Result<WakeActionResult> {
    validate_target(address)?;
    let stage = manual_stage(interrupt);
    let receipt = send(workdir, address, stage)?;
    let mut persisted = true;
    let mut wake_count = 0;
    let mut note = receipt.note;
    if let Err(e) = locked(state_dir, || {
        let mut store = WatchdogStore::load(state_dir)?;
        let mut state = store.sessions.get(address).cloned().unwrap_or_default();
        let time = now();
        state.address = address.into();
        let idle = elapsed(time, state.last_observed_progress_at);
        // A manual wake has no fresh session snapshot. Ignore older observations until new progress.
        state.last_observed_progress_at = time;
        state.in_flight_until = 0;
        state.in_flight_id = 0;
        state.mark(stage, time);
        store.sessions.insert(address.into(), state.clone());
        store.save(state_dir)?;
        state.event(state_dir, "session_stall_wake", time, idle)?;
        wake_count = state.wake_count;
        Ok(())
    }) {
        eprintln!("chain-home: wake delivered but state persistence failed: {e}");
        persisted = false;
        const SUFFIX: &str = " (state persistence failed)";
        note = orca::sanitize_receipt_text(&note, 200 - SUFFIX.len());
        note.push_str(SUFFIX);
    }
    Ok(WakeActionResult {
        ok: true,
        persisted,
        address: address.into(),
        stage: label(stage),
        wake_count,
        interrupted: receipt.interrupted,
        delivery: receipt.delivery,
        note,
    })
}

pub(crate) fn wait_interval(shutdown: &AtomicBool, seconds: u64) {
    let start = Instant::now();
    while !shutdown.load(Ordering::Relaxed) && start.elapsed().as_secs() < seconds.max(10) {
        thread::sleep(Duration::from_millis(250));
    }
}

fn display(report: &WatchReport, opts: WatchOptions) {
    println!(
        "워커 {}개, Orca 세션 {}개",
        report.workers.len(),
        report.sessions.len()
    );
    if !opts.no_orca && !report.orca_available {
        println!("Orca 조회 불가");
    }
    for w in &report.workers {
        println!(
            "{} 무출력 {}초 공회전 {}",
            w.run_id,
            w.idle_sec,
            if w.stalled { "감지" } else { "없음" }
        );
    }
    for s in &report.sessions {
        let action = if s.executed {
            "실행"
        } else if opts.wake && !opts.dry_run && matches!(s.stage, "nudge" | "interrupt") {
            "전송 실패"
        } else {
            "판정"
        };
        println!(
            "{} 활동 없음 {}초 {action} {} 기상 {}회",
            s.address, s.idle_sec, s.stage, s.wake_count
        );
        if let Some(wf) = &s.workflow {
            let label = if wf.name.is_empty() {
                wf.workflow_id.as_str()
            } else {
                wf.name.as_str()
            };
            let phase = if wf.current_phase.is_empty() {
                wf.status.as_str()
            } else {
                wf.current_phase.as_str()
            };
            println!(
                "  workflow {label} [{phase}] {}/{}",
                wf.completed_agents, wf.started_agents
            );
        }
    }
}

pub fn run(args: WatchArgs) -> io::Result<()> {
    let workdir = resolve_path(&args.workdir, None);
    if !workdir.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "watch directory unavailable",
        ));
    }
    let dir = state_dir_path();
    if let Some(address) = args.target {
        validate_target(&address)?;
        let interrupt = args.interrupt || !args.nudge;
        let result = if args.dry_run {
            WakeActionResult {
                ok: false,
                persisted: true,
                address,
                stage: label(manual_stage(interrupt)),
                wake_count: 0,
                interrupted: None,
                delivery: String::new(),
                note: String::new(),
            }
        } else {
            wake_target(&workdir, &dir, &address, interrupt)?
        };
        if args.json {
            return print_json(&result);
        }
        println!(
            "{} 기상 {} {}",
            result.address,
            if result.ok { "전송" } else { "계획" },
            result.stage
        );
        return Ok(());
    }
    let mut cfg = load_global_config()?.watchdog;
    if let Some(limit) = args.timeout_sec {
        cfg.stall_timeout_sec = limit.max(1);
    }
    let opts = WatchOptions {
        wake: args.wake,
        dry_run: args.dry_run,
        no_orca: args.no_orca,
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    if args.daemon {
        let flag = shutdown.clone();
        ctrlc::set_handler(move || flag.store(true, Ordering::Relaxed))
            .map_err(io::Error::other)?;
    }
    while !shutdown.load(Ordering::Relaxed) {
        match run_pass(&workdir, &dir, &cfg, opts) {
            Ok(report) if args.json => print_json(&report)?,
            Ok(report) => display(&report, opts),
            Err(e) if args.daemon => eprintln!("chain-home: watchdog: {e}"),
            Err(e) => return Err(e),
        }
        if !args.daemon {
            break;
        }
        wait_interval(
            &shutdown,
            args.interval_sec.unwrap_or(cfg.check_interval_sec),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests;
