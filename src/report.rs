use crate::{
    classifier::{combined_protected_paths, protected},
    config::{self, EngineConfig},
    ledger::{self, LedgerEvent},
    paths::{absolute_path, find_git_root, resolve_path},
    quota::{display_pool, percent, QuotaStore},
    runner,
};
use chrono::{DateTime, Datelike};
use clap::{Args, ValueEnum};
use regex::Regex;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
    sync::LazyLock,
};

#[derive(Clone, Copy, ValueEnum)]
pub enum ReportFormat {
    Text,
    Markdown,
    Json,
}

#[derive(Args)]
pub struct ReportArgs {
    #[arg(long, value_enum, default_value_t = ReportFormat::Markdown, help = "출력 형식")]
    pub format: ReportFormat,
    #[arg(
        long,
        help = "사건 시각과 초기화 시각을 UTC 날짜(YYYY-MM-DD) 단위로 축약"
    )]
    pub coarse_time: bool,
    #[arg(long, default_value_t = 30, help = "최근 집계 일수 (0은 전체 기간)")]
    pub since_days: u64,
    #[arg(long, help = "한도 풀과 해당 풀의 엔진만 집계")]
    pub pool: Option<String>,
    #[arg(long, help = "지정한 엔진의 이벤트만 집계")]
    pub engine: Option<String>,
    #[arg(long, help = "표준 출력 대신 파일로 저장")]
    pub output: Option<PathBuf>,
}

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct ObservabilityReport {
    schema_version: &'static str,
    chain_home_version: &'static str,
    generated_at: String,
    window_days: Option<u64>,
    totals: ReportTotals,
    by_engine: Vec<EngineReportRow>,
    downgrade_incidents: Vec<DowngradeIncident>,
    deletion_incidents: Vec<DeletionIncident>,
    pools: Vec<PoolReportRow>,
}
fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct ReportTotals {
    completed_runs: usize,
    model_downgrades: usize,
    deletion_guards: usize,
    unexpected_readonly_changes: usize,
    pools_in_cooldown: usize,
    #[serde(skip_serializing_if = "is_zero_usize")]
    gate_runs: usize,
    #[serde(skip_serializing_if = "is_zero_usize")]
    gate_passed: usize,
    #[serde(skip_serializing_if = "is_zero_usize")]
    gate_retries: usize,
    #[serde(skip_serializing_if = "is_zero_usize")]
    escalations: usize,
    #[serde(skip_serializing_if = "is_zero_u64")]
    total_tokens: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    avg_tokens_per_pass: Option<f64>,
}
#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct EngineReportRow {
    engine: String,
    completed_runs: usize,
    model_downgrades: usize,
    deletion_guards: usize,
    unexpected_readonly_changes: usize,
    avg_duration_sec: f64,
    #[serde(skip_serializing_if = "is_zero_usize")]
    gate_runs: usize,
    #[serde(skip_serializing_if = "is_zero_usize")]
    gate_passed: usize,
    #[serde(skip_serializing_if = "is_zero_usize")]
    gate_retries: usize,
    #[serde(skip_serializing_if = "is_zero_usize")]
    escalations: usize,
    #[serde(skip_serializing_if = "is_zero_u64")]
    total_tokens: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    avg_tokens_per_pass: Option<f64>,
    #[serde(skip)]
    measured_gate_passed: usize,
    #[serde(skip)]
    measured_pass_tokens: u64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DowngradeIncident {
    timestamp_utc: String,
    engine: String,
    mode: &'static str,
    requested_model: String,
    actual_model: String,
    rerouted: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeletionIncident {
    timestamp_utc: String,
    engine: String,
    mode: &'static str,
    verdict: &'static str,
    rerouted: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PoolReportRow {
    pool: String,
    display_pool: String,
    remaining_percent: Option<f64>,
    five_hour_remaining_percent: Option<f64>,
    weekly_remaining_percent: Option<f64>,
    in_cooldown: bool,
    reset_at_utc: String,
    pace_status: String,
}

fn format_utc(ts: i64, coarse: bool) -> String {
    let format = if coarse {
        "%Y-%m-%d"
    } else {
        "%Y-%m-%dT%H:%M:%SZ"
    };
    DateTime::from_timestamp(ts, 0)
        .filter(|t| ts > 0 && (0..=9999).contains(&t.year()))
        .map(|t| t.format(format).to_string())
        .unwrap_or_else(|| "-".into())
}

fn matches_filter(filter: Option<&str>, value: &str) -> bool {
    filter.is_none_or(|s| s.trim().eq_ignore_ascii_case(value.trim()))
}

// Never copy arbitrary configuration or ledger labels into shared output.
fn label(raw: &str, kind: &str, index: usize) -> String {
    let name = raw.trim().to_ascii_lowercase();
    match name.as_str() {
        "codex" | "codex-lite" | "codex-fast" | "agy" | "agy-lite" | "agy-fast" | "agy-deep"
        | "claude" | "claude-lite" | "claude-opus" | "claude-mythos" | "gemini" | "local-llm"
        | "openai-api" | "anthropic-api" | "gemini-api" | "openai" | "anthropic" | "google"
        | "agy-gemini" | "agy-3p" | "anthropic-mythos" | "local" | "openai-compatible" => name,
        "" => "unknown".into(),
        _ => format!("custom-{kind}-{index}"),
    }
}

impl ObservabilityReport {
    fn record(
        &mut self,
        event: &LedgerEvent,
        row: &mut EngineReportRow,
        models: &Regex,
        coarse: bool,
    ) {
        let w = &event.worker;
        let mode = match w.mode.as_str() {
            "readonly" => "readonly",
            "write" => "write",
            _ => "unknown",
        };
        let downgrade = event.event == "worker_model_downgrade";
        let deletion = event.event == "worker_deletion_guard";
        let rerouted = downgrade || deletion;
        if !rerouted {
            row.completed_runs += 1;
            let duration = if w.duration_sec.is_finite() {
                w.duration_sec.max(0.0)
            } else {
                0.0
            };
            row.avg_duration_sec += (duration - row.avg_duration_sec) / row.completed_runs as f64;
            if w.change_verdict == "UNEXPECTED_CHANGES_IN_READONLY"
                || (w.change_verdict == "PROTECTED_PATH_VIOLATION" && mode == "readonly")
            {
                row.unexpected_readonly_changes += 1;
            }
            if let Some(passed) = w.gate_passed {
                row.gate_runs += 1;
                row.gate_passed += usize::from(passed);
                if passed {
                    if let Some(tokens) = w.total_tokens {
                        row.measured_gate_passed += 1;
                        row.measured_pass_tokens = row.measured_pass_tokens.saturating_add(tokens);
                    }
                }
            }
            row.gate_retries += w.gate_retries as usize;
            row.escalations += usize::from(w.escalated);
            if let Some(tokens) = w.total_tokens {
                row.total_tokens = row.total_tokens.saturating_add(tokens);
            }
        }
        if downgrade || (!rerouted && w.model_downgraded) {
            row.model_downgrades += 1;
            if self.downgrade_incidents.len() < 50 {
                let model = |s: &str| models.find(s).map_or("unknown", |m| m.as_str()).to_owned();
                self.downgrade_incidents.push(DowngradeIncident {
                    timestamp_utc: format_utc(w.timestamp, coarse),
                    engine: row.engine.clone(),
                    mode,
                    requested_model: model(&w.requested_model),
                    actual_model: model(&w.actual_model),
                    rerouted,
                });
            }
        }
        let guarded = w.deletion_guarded || w.change_verdict == "EXCESSIVE_DELETION";
        if deletion || (!rerouted && guarded) {
            row.deletion_guards += 1;
            if self.deletion_incidents.len() < 50 {
                let verdict = if rerouted {
                    "REROUTED"
                } else {
                    "EXCESSIVE_DELETION"
                };
                self.deletion_incidents.push(DeletionIncident {
                    timestamp_utc: format_utc(w.timestamp, coarse),
                    engine: row.engine.clone(),
                    mode,
                    verdict,
                    rerouted,
                });
            }
        }
    }

    fn record_watch_deletion(
        &mut self,
        event: &LedgerEvent,
        args: &ReportArgs,
        pools: &BTreeMap<String, String>,
    ) {
        let host = event
            .detail
            .get("host")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let engine_key = if host.eq_ignore_ascii_case("claude") {
            "claude"
        } else if host.eq_ignore_ascii_case("antigravity") {
            "agy"
        } else {
            ""
        };
        let pool_key = if engine_key.is_empty() {
            ""
        } else {
            pools
                .get(engine_key)
                .map(String::as_str)
                .unwrap_or(if engine_key == "claude" {
                    "anthropic"
                } else {
                    "agy-gemini"
                })
        };
        if !matches_filter(args.engine.as_deref(), engine_key)
            || !matches_filter(args.pool.as_deref(), pool_key)
        {
            return;
        }
        self.totals.deletion_guards += 1;
        if self.deletion_incidents.len() < 50 {
            let verdict = match event.event.as_str() {
                "claude_deletion_blocked" => "CLAUDE_DELETION_BLOCKED",
                "claude_deletion_detected" => "CLAUDE_DELETION_DETECTED",
                _ => "UNREPORTED_DELETION_BLOCKED",
            };
            self.deletion_incidents.push(DeletionIncident {
                timestamp_utc: format_utc(event.worker.timestamp, args.coarse_time),
                engine: if engine_key.is_empty() {
                    "unknown"
                } else {
                    engine_key
                }
                .into(),
                mode: "hook",
                verdict,
                rerouted: false,
            });
        }
    }

    fn finalize_totals(&mut self) {
        let mut total_measured_gate_passed = 0usize;
        let mut total_measured_pass_tokens = 0u64;
        for r in &mut self.by_engine {
            if r.measured_gate_passed > 0 {
                r.avg_tokens_per_pass =
                    Some(r.measured_pass_tokens as f64 / r.measured_gate_passed as f64);
            }
            total_measured_gate_passed += r.measured_gate_passed;
            total_measured_pass_tokens =
                total_measured_pass_tokens.saturating_add(r.measured_pass_tokens);
            self.totals.completed_runs += r.completed_runs;
            self.totals.model_downgrades += r.model_downgrades;
            self.totals.deletion_guards += r.deletion_guards;
            self.totals.unexpected_readonly_changes += r.unexpected_readonly_changes;
            self.totals.gate_runs += r.gate_runs;
            self.totals.gate_passed += r.gate_passed;
            self.totals.gate_retries += r.gate_retries;
            self.totals.escalations += r.escalations;
            self.totals.total_tokens = self.totals.total_tokens.saturating_add(r.total_tokens);
        }
        if total_measured_gate_passed > 0 {
            self.totals.avg_tokens_per_pass =
                Some(total_measured_pass_tokens as f64 / total_measured_gate_passed as f64);
        }
    }
}

fn collect(
    dir: &Path,
    args: &ReportArgs,
    engines: &BTreeMap<String, EngineConfig>,
    now: i64,
) -> io::Result<ObservabilityReport> {
    let mut report = ObservabilityReport {
        schema_version: "1",
        chain_home_version: env!("CARGO_PKG_VERSION"),
        generated_at: format_utc(now, false),
        window_days: (args.since_days != 0).then_some(args.since_days),
        ..Default::default()
    };
    let pool = args.pool.as_deref();
    let statuses = QuotaStore::load(dir)?.statuses(engines, dir, now)?;
    for (i, (name, p)) in statuses.into_iter().enumerate() {
        if !matches_filter(pool, &name) {
            continue;
        }
        let pool = label(&name, "pool", i + 1);
        report.totals.pools_in_cooldown += usize::from(p.in_cooldown);
        report.pools.push(PoolReportRow {
            display_pool: display_pool(&pool).into(),
            pool,
            remaining_percent: p.remaining_percent,
            five_hour_remaining_percent: p.five_hour_remaining,
            weekly_remaining_percent: p.weekly_remaining,
            in_cooldown: p.in_cooldown,
            reset_at_utc: format_utc(p.resets_at.unwrap_or_default(), args.coarse_time),
            pace_status: p.pace.status,
        });
    }
    let pools: BTreeMap<_, _> = engines
        .iter()
        .map(|(k, e)| (k.trim().to_ascii_lowercase(), e.effective_pool(k)))
        .collect();
    let mut events = ledger::read_events(dir)?;
    events.sort_by_key(|e| e.worker.timestamp);
    let mut rows = BTreeMap::new();
    static MODELS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"^(?:(?:claude-)?(?:haiku|sonnet|opus|mythos|fable)|gpt|gemini|qwen)",
            r"(?:-?[0-9]{1,2}(?:[.-][0-9]{1,2})?)?(?:-(?:mini|flash|lite|pro|codex|coder)){0,2}",
            r"(?:[-@][0-9]{8}|:[0-9]{1,3}b)?$"
        ))
        .unwrap_or_else(|e| panic!("invalid built-in pattern: {e}"))
    });
    for e in events.into_iter().rev() {
        let w = &e.worker;
        let age = now.saturating_sub(w.timestamp);
        if report
            .window_days
            .is_some_and(|d| age < 0 || age as u64 > d.saturating_mul(86400))
        {
            continue;
        }
        if matches!(
            e.event.as_str(),
            "claude_deletion_blocked" | "claude_deletion_detected" | "unreported_deletion_blocked"
        ) {
            report.record_watch_deletion(&e, args, &pools);
            continue;
        }
        let key = w.engine.trim().to_ascii_lowercase();
        let rerouted = e.event == "worker_model_downgrade" || e.event == "worker_deletion_guard";
        if e.event == "worker_start"
            || (e.event.starts_with("stop_") && !rerouted)
            || (w.change_verdict.is_empty() && !rerouted)
            || !matches_filter(args.engine.as_deref(), &key)
            || !matches_filter(pool, pools.get(&key).unwrap_or(&key))
        {
            continue;
        }
        let index = rows.len() + 1;
        let row = rows.entry(key.clone()).or_insert_with(|| EngineReportRow {
            engine: label(&key, "engine", index),
            ..Default::default()
        });
        report.record(&e, row, &MODELS, args.coarse_time);
    }
    report.by_engine = rows.into_values().collect();
    report.by_engine.sort_by(|a, b| a.engine.cmp(&b.engine));
    report.finalize_totals();
    Ok(report)
}

impl ObservabilityReport {
    fn text(&self) -> String {
        let t = &self.totals;
        let days = self.window_days.map_or("전체".into(), |d| format!("{d}일"));
        let mut out = format!("Chain Home 익명 감사 리포트 {} ({days})\n완료 {}회  모델 강등 {}건  과도한 삭제 차단 {}건  읽기 전용 변경 {}건  대기 중인 풀 {}개\n",
            self.generated_at, t.completed_runs, t.model_downgrades, t.deletion_guards,
            t.unexpected_readonly_changes, t.pools_in_cooldown);
        if t.gate_runs > 0 || t.escalations > 0 || t.total_tokens > 0 {
            let avg = t
                .avg_tokens_per_pass
                .map_or("-".into(), |v| format!("{v:.0}"));
            out.push_str(&format!(
                "게이트 통과 {}/{}회  게이트 재시도 {}회  등급 승격 {}회  기록 토큰 {} (통과당 평균 {avg})\n",
                t.gate_passed, t.gate_runs, t.gate_retries, t.escalations, t.total_tokens
            ));
        }
        for r in &self.by_engine {
            out.push_str(&format!("{}  완료 {}회  모델 강등 {}건  과도한 삭제 차단 {}건  읽기 전용 변경 {}건  평균 실행 시간 {:.1}초\n",
                r.engine, r.completed_runs, r.model_downgrades, r.deletion_guards,
                r.unexpected_readonly_changes, r.avg_duration_sec));
        }
        for p in &self.pools {
            let state = if p.in_cooldown { "대기" } else { "없음" };
            let remaining = percent(p.remaining_percent);
            out.push_str(&format!(
                "{}  잔여 {remaining}  대기 상태 {state}  {}\n",
                p.display_pool, p.pace_status
            ));
        }
        out.push_str("외부 공유 전 사건 시각과 엔진별 건수를 확인하세요. 날짜 단위 축약은 --coarse-time 옵션을 사용하세요.\n");
        out
    }

    fn markdown(&self) -> String {
        let t = &self.totals;
        let days = self.window_days.map_or("all".into(), |n| n.to_string());
        let at = &self.generated_at;
        let mut out =
            format!("# Chain Home Observability Report\n\nGenerated {at} | Window (days) {days}\n");
        macro_rules! row {
            ($($cell:expr),+) => {{
                let cells = [$($cell.to_string().replace('|', "\\|")),+];
                out.push_str(&format!("| {} |\n", cells.join(" | ")));
            }};
        }
        out.push_str("\n## Summary\n\n| Completed | Downgrades | Deletion guards | Readonly changes | Pools in cooldown |\n|---|---|---|---|---|\n");
        row!(
            t.completed_runs,
            t.model_downgrades,
            t.deletion_guards,
            t.unexpected_readonly_changes,
            t.pools_in_cooldown
        );
        if t.gate_runs > 0 || t.escalations > 0 || t.total_tokens > 0 {
            let avg = t
                .avg_tokens_per_pass
                .map_or("-".into(), |v| format!("{v:.1}"));
            out.push_str("\n## Workflow Efficiency\n\n| Gate passed | Gate runs | Gate retries | Escalations | Total tokens | Avg tokens per pass |\n|---|---|---|---|---|---|\n");
            row!(
                t.gate_passed,
                t.gate_runs,
                t.gate_retries,
                t.escalations,
                t.total_tokens,
                avg
            );
        }
        out.push_str("\n## By Engine\n\n| Engine | Completed | Downgrades | Deletion guards | Readonly changes | Avg seconds |\n|---|---|---|---|---|---|\n");
        for r in &self.by_engine {
            row!(
                r.engine,
                r.completed_runs,
                r.model_downgrades,
                r.deletion_guards,
                r.unexpected_readonly_changes,
                format_args!("{:.2}", r.avg_duration_sec)
            );
        }
        out.push_str("\n## Model Downgrade Incidents\n\n| UTC | Engine | Mode | Requested | Actual | Rerouted |\n|---|---|---|---|---|---|\n");
        for r in &self.downgrade_incidents {
            row!(
                r.timestamp_utc,
                r.engine,
                r.mode,
                r.requested_model,
                r.actual_model,
                r.rerouted
            );
        }
        out.push_str("\n## Deletion Guard Incidents\n\n| UTC | Engine | Mode | Verdict | Rerouted |\n|---|---|---|---|---|\n");
        for r in &self.deletion_incidents {
            row!(r.timestamp_utc, r.engine, r.mode, r.verdict, r.rerouted);
        }
        out.push_str("\n## Quota Pool Snapshot\n\n| Pool | Remaining | 5h | Weekly | Cooldown | Reset UTC | Pace |\n|---|---|---|---|---|---|---|\n");
        for p in &self.pools {
            row!(
                p.display_pool,
                percent(p.remaining_percent),
                percent(p.five_hour_remaining_percent),
                percent(p.weekly_remaining_percent),
                p.in_cooldown,
                p.reset_at_utc,
                p.pace_status
            );
        }
        out.push_str("\nAnonymized report: excludes local paths, prompts, source code, branches, notes, and run IDs.\n");
        out.push_str("Review event timestamps and engine counts before external sharing. Use --coarse-time to round timestamps to UTC dates.\n");
        out
    }
}

fn save(path: &Path, data: &str) -> io::Result<()> {
    let input = path
        .to_str()
        .ok_or_else(|| io::Error::other("invalid output path"))?;
    let raw = absolute_path(input, None);
    let resolved = resolve_path(input, None);
    for base in [std::env::current_dir()?, raw.clone(), resolved.clone()] {
        let root = find_git_root(&base);
        let paths = config::load_config(root.as_deref())
            .and_then(|cfg| combined_protected_paths(&cfg))
            .map_err(|_| io::Error::other("cannot verify protected output paths"))?;
        for dir in [None, root.as_deref()] {
            if protected(&raw, dir, &paths) || protected(&resolved, dir, &paths) {
                return Err(io::Error::other("protected output path"));
            }
        }
    }
    match raw.symlink_metadata() {
        Ok(meta) if !meta.is_file() => return Err(io::Error::other("unsafe output target")),
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => (),
    }
    crate::fs_util::atomic_write_bytes(&resolved, data.as_bytes(), Some(0o600))
}

pub(crate) fn render(
    dir: &Path,
    args: &ReportArgs,
    engines: &BTreeMap<String, EngineConfig>,
) -> io::Result<String> {
    let report = collect(dir, args, engines, ledger::now())?;
    Ok(match args.format {
        ReportFormat::Json => serde_json::to_string_pretty(&report)? + "\n",
        ReportFormat::Text => report.text(),
        ReportFormat::Markdown => report.markdown(),
    })
}

pub fn run(args: ReportArgs) -> io::Result<()> {
    let engines =
        runner::engine_entries().map_err(|_| io::Error::other("invalid engine configuration"))?;
    let data = render(&config::state_dir_path(), &args, &engines)
        .map_err(|_| io::Error::other("cannot read local report data"))?;
    match args.output {
        Some(path) => save(&path, &data),
        None => crate::status::write_stdout(&data),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ledger::WorkerRunSummary, test_support::TempDir};
    use serde_json::json;

    fn args() -> ReportArgs {
        ReportArgs {
            format: ReportFormat::Markdown,
            coarse_time: false,
            since_days: 0,
            pool: None,
            engine: None,
            output: None,
        }
    }

    fn event(kind: &str, verdict: &str, timestamp: i64) -> LedgerEvent {
        LedgerEvent {
            event: kind.into(),
            worker: WorkerRunSummary {
                engine: "claude".into(),
                mode: "readonly".into(),
                requested_model: "claude-opus-6-0".into(),
                actual_model: "claude-opus-5-5".into(),
                change_verdict: verdict.into(),
                duration_sec: 2.0,
                timestamp,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn coarse_dates_and_sharing_reminders() {
        let tmp = TempDir::new();
        let mut e = event("worker_run", "EXCESSIVE_DELETION", 86401);
        e.worker.model_downgraded = true;
        ledger::append_event(&tmp.0, &e).unwrap();
        std::fs::write(
            tmp.0.join("quota.json"),
            json!({"pools":{"openai":{"resetsAt":172800}}}).to_string(),
        )
        .unwrap();
        let report = collect(
            &tmp.0,
            &ReportArgs {
                coarse_time: true,
                ..args()
            },
            &BTreeMap::new(),
            86402,
        )
        .unwrap();
        assert_eq!(report.downgrade_incidents[0].timestamp_utc, "1970-01-02");
        assert_eq!(report.deletion_incidents[0].timestamp_utc, "1970-01-02");
        assert!(report.pools.iter().any(|p| p.reset_at_utc == "1970-01-03"));
        assert_eq!(report.generated_at, "1970-01-02T00:00:02Z");
        assert_eq!(format_utc(-1, true), "-");
        assert!(report.markdown().contains("Review event timestamps"));
        assert!(report.text().contains("외부 공유 전"));
    }

    #[test]
    fn invalid_durations_count_as_zero() {
        let mut report = ObservabilityReport::default();
        let mut row = EngineReportRow::default();
        let models = Regex::new("model").unwrap();
        for duration in [f64::NAN, f64::INFINITY, -1.0, 8.0] {
            let mut e = event("worker_run", "OK", 10);
            e.worker.duration_sec = duration;
            report.record(&e, &mut row, &models, false);
        }
        assert_eq!(row.completed_runs, 4);
        assert_eq!(row.avg_duration_sec, 2.0);
    }

    #[test]
    fn stop_verdicts_do_not_generate_incidents() {
        let tmp = TempDir::new();
        for name in ["stop_blocked", "stop_allowed"] {
            let mut e = event(name, "EXCESSIVE_DELETION", 10);
            e.worker.model_downgraded = true;
            ledger::append_event(&tmp.0, &e).unwrap();
        }
        let report = collect(&tmp.0, &args(), &BTreeMap::new(), 11).unwrap();
        assert!(report.by_engine.is_empty());
        assert!(report.downgrade_incidents.is_empty());
        assert!(report.deletion_incidents.is_empty());
    }

    #[test]
    fn all_formats_exclude_private_ledger_quota_and_label_data() {
        let tmp = TempDir::new();
        let mut e = event("worker_run", "EXCESSIVE_DELETION", ledger::now());
        let w = &mut e.worker;
        w.workdir = "/private-work/repo".into();
        w.branch = "private-branch".into();
        w.run_id = "private-run".into();
        w.conversation_id = "private-chat".into();
        w.changed_files = vec!["private-file.rs".into()];
        w.model_downgraded = true;
        w.engine = "private-host.example".into();
        w.mode = "private-user".into();
        w.requested_model = "private-token|secret".into();
        w.actual_model = "gpt-5/private-path".into();
        e.detail = json!({"prompt":"private-prompt", "code":"private-code"});
        ledger::append_event(&tmp.0, &e).unwrap();
        ledger::atomic_json(
            &tmp.0.join("quota.json"),
            &json!({"pools":{
                "private-pool":{"source":"private-source"},
                "openai":{"note":"private-note", "remainingPercent":34.0}
            }}),
        )
        .unwrap();
        for format in [
            ReportFormat::Json,
            ReportFormat::Markdown,
            ReportFormat::Text,
        ] {
            let out = render(
                &tmp.0,
                &ReportArgs { format, ..args() },
                &Default::default(),
            )
            .unwrap();
            assert!(!out.contains("private-"));
            assert!(!out.contains("secret"));
            assert!(out.contains("custom-engine-"));
            assert!(out.contains("34"));
        }
        assert_eq!(format_utc(0, false), "-");
        assert_eq!(format_utc(i64::MAX, false), "-");
    }

    #[test]
    fn filters_and_counts_only_final_verdicts_as_completions() {
        let tmp = TempDir::new();
        let now = 2_000_000_000;
        let mut engines = BTreeMap::new();
        for (name, pool) in [("claude", "local"), ("codex", "openai")] {
            engines.insert(
                name.into(),
                EngineConfig {
                    provider_pool: pool.into(),
                    ..Default::default()
                },
            );
        }
        for kind in [
            "worker_start",
            "worker_model_downgrade",
            "worker_deletion_guard",
            "worker_run",
        ] {
            let mut e = event(kind, "EXCESSIVE_DELETION", now);
            e.worker.model_downgraded = true;
            e.worker.deletion_guarded = true;
            ledger::append_event(&tmp.0, &e).unwrap();
        }
        for verdict in ["PROTECTED_PATH_VIOLATION", "UNEXPECTED_CHANGES_IN_READONLY"] {
            let mut e = event("worker_run", verdict, now - 86400);
            e.worker.duration_sec = 5.0;
            ledger::append_event(&tmp.0, &e).unwrap();
        }
        let old = event("worker_run", "EXCESSIVE_DELETION", now - 86401);
        ledger::append_event(&tmp.0, &old).unwrap();
        let mut other = event("worker_run", "PROTECTED_PATH_VIOLATION", now);
        other.worker.engine = "codex".into();
        other.worker.mode = "write".into();
        ledger::append_event(&tmp.0, &other).unwrap();
        let all = collect(&tmp.0, &args(), &engines, now).unwrap();
        assert_eq!(all.totals.completed_runs, 5);
        assert_eq!(all.totals.deletion_guards, 3);
        assert_eq!(all.totals.unexpected_readonly_changes, 2);
        assert_eq!(all.by_engine[0].engine, "claude");
        let mut filters = ReportArgs {
            since_days: 1,
            engine: Some(" ClAuDe ".into()),
            ..args()
        };
        let r = collect(&tmp.0, &filters, &engines, now).unwrap();
        assert_eq!(r.by_engine.len(), 1);
        assert_eq!(r.by_engine[0].avg_duration_sec, 4.0);
        assert_eq!(r.totals.completed_runs, 3);
        assert_eq!(r.totals.deletion_guards, 2);
        assert_eq!(r.totals.model_downgrades, 2);
        assert_eq!(r.totals.unexpected_readonly_changes, 2);
        assert_eq!(
            r.downgrade_incidents.iter().filter(|i| i.rerouted).count(),
            1
        );
        assert_eq!(
            r.deletion_incidents.iter().filter(|i| i.rerouted).count(),
            1
        );
        assert_eq!(r.deletion_incidents[0].verdict, "EXCESSIVE_DELETION");
        assert_eq!(r.deletion_incidents[1].verdict, "REROUTED");
        filters.pool = Some(" OPENAI ".into());
        let none = collect(&tmp.0, &filters, &engines, now).unwrap();
        assert_eq!(none.totals.completed_runs, 0);
        assert!(none.downgrade_incidents.is_empty() && none.deletion_incidents.is_empty());
        assert_eq!(none.pools.len(), 1);
        filters.engine = None;
        filters.pool = Some(" LoCal ".into());
        let local = collect(&tmp.0, &filters, &engines, now).unwrap();
        assert_eq!(local.pools[0].pool, "local");
        assert_eq!(local.totals.completed_runs, 3);
    }

    #[test]
    fn incident_caps_preserve_totals_and_order_by_timestamp() {
        let tmp = TempDir::new();
        for n in (1..=60).map(|i| (i * 7) % 60 + 1) {
            let mut e = event("worker_run", "EXCESSIVE_DELETION", n);
            e.worker.model_downgraded = true;
            ledger::append_event(&tmp.0, &e).unwrap();
        }
        let r = collect(&tmp.0, &args(), &Default::default(), 100).unwrap();
        assert_eq!(r.totals.model_downgrades, 60);
        assert_eq!(r.totals.deletion_guards, 60);
        assert_eq!(r.downgrade_incidents.len(), 50);
        assert_eq!(r.deletion_incidents.len(), 50);
        for i in 0..50 {
            let expected = format_utc(60 - i as i64, false);
            assert_eq!(r.downgrade_incidents[i].timestamp_utc, expected);
            assert_eq!(r.deletion_incidents[i].timestamp_utc, expected);
        }
    }

    #[test]
    fn efficiency_metrics_aggregate_without_pii() {
        let tmp = TempDir::new();
        let mut e1 = event("worker_run", "CHANGES_DETECTED", ledger::now());
        e1.worker.engine = "codex".into();
        e1.worker.workdir = "/Users/example/private-repo".into();
        e1.worker.gate_passed = Some(true);
        e1.worker.gate_retries = 1;
        e1.worker.escalated = true;
        e1.worker.total_tokens = Some(1500);
        ledger::append_event(&tmp.0, &e1).unwrap();

        let mut e2 = event("worker_run", "CHANGES_DETECTED", ledger::now());
        e2.worker.engine = "codex".into();
        e2.worker.gate_passed = Some(false);
        e2.worker.gate_retries = 2;
        e2.worker.total_tokens = Some(500);
        ledger::append_event(&tmp.0, &e2).unwrap();

        let r = collect(&tmp.0, &args(), &Default::default(), ledger::now()).unwrap();
        assert_eq!(r.totals.gate_runs, 2);
        assert_eq!(r.totals.gate_passed, 1);
        assert_eq!(r.totals.gate_retries, 3);
        assert_eq!(r.totals.escalations, 1);
        assert_eq!(r.totals.total_tokens, 2000);
        assert_eq!(r.totals.avg_tokens_per_pass, Some(1500.0));
        assert_eq!(r.by_engine[0].gate_runs, 2);
        assert_eq!(r.by_engine[0].avg_tokens_per_pass, Some(1500.0));

        for format in [
            ReportFormat::Json,
            ReportFormat::Markdown,
            ReportFormat::Text,
        ] {
            let rendered = render(
                &tmp.0,
                &ReportArgs { format, ..args() },
                &Default::default(),
            )
            .unwrap();
            assert!(!rendered.contains("private-repo"));
            assert!(!rendered.contains("/Users/example"));
            assert!(rendered.contains("2000"));
        }
    }

    #[test]
    fn avg_tokens_per_pass_uses_only_measured_passing_runs() {
        let tmp = TempDir::new();
        let mut codex_pass_unmeasured = event("worker_run", "CHANGES_DETECTED", ledger::now());
        codex_pass_unmeasured.worker.engine = "codex".into();
        codex_pass_unmeasured.worker.gate_passed = Some(true);
        codex_pass_unmeasured.worker.total_tokens = None;
        ledger::append_event(&tmp.0, &codex_pass_unmeasured).unwrap();

        let mut claude_fail_measured = event("worker_run", "CHANGES_DETECTED", ledger::now());
        claude_fail_measured.worker.engine = "claude".into();
        claude_fail_measured.worker.gate_passed = Some(false);
        claude_fail_measured.worker.total_tokens = Some(10_000);
        ledger::append_event(&tmp.0, &claude_fail_measured).unwrap();

        let r1 = collect(&tmp.0, &args(), &Default::default(), ledger::now()).unwrap();
        assert_eq!(r1.totals.gate_passed, 1);
        assert_eq!(r1.totals.total_tokens, 10_000);
        assert_eq!(r1.totals.avg_tokens_per_pass, None);

        let mut claude_pass_measured = event("worker_run", "CHANGES_DETECTED", ledger::now());
        claude_pass_measured.worker.engine = "claude".into();
        claude_pass_measured.worker.gate_passed = Some(true);
        claude_pass_measured.worker.total_tokens = Some(3_000);
        ledger::append_event(&tmp.0, &claude_pass_measured).unwrap();

        let r2 = collect(&tmp.0, &args(), &Default::default(), ledger::now()).unwrap();
        assert_eq!(r2.totals.gate_passed, 2);
        assert_eq!(r2.totals.total_tokens, 13_000);
        assert_eq!(r2.totals.avg_tokens_per_pass, Some(3_000.0));
    }
}
