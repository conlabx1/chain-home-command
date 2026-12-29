use crate::{
    config::state_dir_path,
    deletion_watch::DeletionAuditEntry,
    ledger::{now, read_events, LedgerEvent},
    receipt::read_regular_file_bounded,
    status::{print_json, write_stdout},
};
use clap::Args;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    io,
    path::{Path, PathBuf},
};

const MAX_DELETION_AUDIT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Args)]
pub struct HistoryAuditArgs {
    #[arg(long, default_value_t = 30, help = "분석할 최근 일수(1~365)")]
    pub days: i64,
    #[arg(long, default_value_t = 15, help = "출력할 상위 병목 개수")]
    pub limit: usize,
    #[arg(long, help = "조회할 Chain Home 상태 디렉터리(기본값 사용)")]
    pub state_dir: Option<PathBuf>,
    #[arg(long, help = "JSON으로 출력")]
    pub json: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WinSize {
    Low = 1,
    Medium = 2,
    High = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low = 1,
    Medium = 2,
    High = 3,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BucketStats {
    pub key: String,
    pub runs: usize,
    pub write_runs: usize,
    pub total_duration_sec: f64,
    pub avg_duration_sec: f64,
    pub p95_duration_sec: f64,
    pub no_change_count: usize,
    pub no_change_rate_pct: f64,
    pub failure_count: usize,
    pub stall_count: usize,
    pub downgrade_count: usize,
    pub deletion_guard_count: usize,
    pub total_tokens: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletionHotspot {
    pub host: String,
    pub category: String,
    pub action: String,
    pub count: usize,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BottleneckFinding {
    pub id: String,
    pub title: String,
    pub category: String,
    pub win_size: WinSize,
    pub risk: RiskLevel,
    pub baseline_metric: String,
    pub evidence: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryAuditReport {
    pub data_sources: Vec<String>,
    pub claude_history_excluded: bool,
    pub window_days: i64,
    pub total_runs: usize,
    pub total_write_runs: usize,
    pub total_no_change_count: usize,
    pub total_deletion_audit_entries: usize,
    pub skipped_malformed_lines: usize,
    pub by_engine: Vec<BucketStats>,
    pub by_workdir: Vec<BucketStats>,
    pub deletion_hotspots: Vec<DeletionHotspot>,
    pub findings: Vec<BottleneckFinding>,
}

#[derive(Default)]
struct Accum {
    durations: Vec<f64>,
    runs: usize,
    write_runs: usize,
    no_change: usize,
    failures: usize,
    stalls: usize,
    downgrades: usize,
    deletion_guards: usize,
    tokens: u64,
}

impl Accum {
    fn push_event(&mut self, ev: &LedgerEvent) {
        self.runs += 1;
        if ev.worker.mode == "write" {
            self.write_runs += 1;
            if ev.worker.change_verdict == "NO_CHANGES_DETECTED" {
                self.no_change += 1;
            }
        }
        let d = ev.worker.duration_sec;
        if d.is_finite() && d >= 0.0 {
            self.durations.push(d);
        }
        if ev.worker.exit_code.is_some_and(|c| c != 0)
            || ev.worker.gate_passed == Some(false)
            || ev.worker.change_verdict == "TX_ROLLED_BACK"
        {
            self.failures += 1;
        }
        if ev.worker.stalled {
            self.stalls += 1;
        }
        if ev.worker.model_downgraded {
            self.downgrades += 1;
        }
        if ev.worker.deletion_guarded || ev.worker.change_verdict == "EXCESSIVE_DELETION" {
            self.deletion_guards += 1;
        }
        if let Some(t) = ev.worker.total_tokens {
            self.tokens = self.tokens.saturating_add(t);
        }
    }

    fn finish(mut self, key: String) -> BucketStats {
        self.durations
            .sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let total: f64 = self.durations.iter().sum();
        let avg = if self.durations.is_empty() {
            0.0
        } else {
            total / self.durations.len() as f64
        };
        let p95 = if self.durations.is_empty() {
            0.0
        } else {
            let idx = ((self.durations.len() as f64 * 0.95).ceil() as usize)
                .saturating_sub(1)
                .min(self.durations.len() - 1);
            self.durations[idx]
        };
        let no_change_rate_pct = if self.write_runs == 0 {
            0.0
        } else {
            (self.no_change as f64 / self.write_runs as f64) * 100.0
        };
        BucketStats {
            key,
            runs: self.runs,
            write_runs: self.write_runs,
            total_duration_sec: (total * 100.0).round() / 100.0,
            avg_duration_sec: (avg * 100.0).round() / 100.0,
            p95_duration_sec: (p95 * 100.0).round() / 100.0,
            no_change_count: self.no_change,
            no_change_rate_pct: (no_change_rate_pct * 10.0).round() / 10.0,
            failure_count: self.failures,
            stall_count: self.stalls,
            downgrade_count: self.downgrades,
            deletion_guard_count: self.deletion_guards,
            total_tokens: self.tokens,
        }
    }
}

fn read_deletion_audit_since(
    path: &Path,
    cutoff: i64,
) -> io::Result<(Vec<DeletionAuditEntry>, usize)> {
    let bytes = match read_regular_file_bounded(path, MAX_DELETION_AUDIT_BYTES, false) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((Vec::new(), 0)),
        Err(e) => return Err(e),
    };
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "deletion audit must be UTF-8"))?;
    let mut entries = Vec::new();
    let mut malformed = 0usize;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<DeletionAuditEntry>(line) {
            Ok(entry) if entry.timestamp >= cutoff => entries.push(entry),
            Ok(_) => (),
            Err(_) => malformed += 1,
        }
    }
    Ok((entries, malformed))
}

fn push_bucket_findings(
    prefix: &str,
    buckets: &[BucketStats],
    findings: &mut Vec<BottleneckFinding>,
) {
    for b in buckets {
        if b.write_runs >= 3 && b.no_change_rate_pct >= 30.0 {
            findings.push(BottleneckFinding {
                id: format!("{prefix}no-change:{}", b.key),
                title: format!("{} 쓰기 무변경률 과다", b.key),
                category: "wasted_run".into(),
                win_size: if b.no_change_rate_pct >= 50.0 {
                    WinSize::High
                } else {
                    WinSize::Medium
                },
                risk: RiskLevel::Low,
                baseline_metric: format!("no_change_rate={:.1}%", b.no_change_rate_pct),
                evidence: format!(
                    "write_runs={} no_change={} total_duration={:.1}s",
                    b.write_runs, b.no_change_count, b.total_duration_sec
                ),
            });
        }
        if b.stall_count > 0 || b.p95_duration_sec >= 300.0 {
            findings.push(BottleneckFinding {
                id: format!("{prefix}latency:{}", b.key),
                title: format!("{} 지연 및 공회전 병목", b.key),
                category: "latency".into(),
                win_size: if b.stall_count >= 2 || b.p95_duration_sec >= 600.0 {
                    WinSize::High
                } else {
                    WinSize::Medium
                },
                risk: RiskLevel::Medium,
                baseline_metric: format!("p95={:.1}s stalls={}", b.p95_duration_sec, b.stall_count),
                evidence: format!(
                    "runs={} avg={:.1}s total={:.1}s",
                    b.runs, b.avg_duration_sec, b.total_duration_sec
                ),
            });
        }
        if b.downgrade_count > 0 || b.deletion_guard_count > 0 {
            findings.push(BottleneckFinding {
                id: format!("{prefix}guard:{}", b.key),
                title: format!("{} 강등 또는 삭제 가드 발동", b.key),
                category: "safety_friction".into(),
                win_size: WinSize::High,
                risk: RiskLevel::High,
                baseline_metric: format!(
                    "downgrades={} deletion_guards={}",
                    b.downgrade_count, b.deletion_guard_count
                ),
                evidence: format!("runs={} failures={}", b.runs, b.failure_count),
            });
        }
    }
}

fn build_findings(
    by_engine: &[BucketStats],
    by_workdir: &[BucketStats],
    hotspots: &[DeletionHotspot],
) -> Vec<BottleneckFinding> {
    let mut findings = Vec::new();
    push_bucket_findings("", by_engine, &mut findings);
    push_bucket_findings("workdir:", by_workdir, &mut findings);
    for h in hotspots.iter().take(5) {
        if h.count >= 2 && h.action != "allow" {
            findings.push(BottleneckFinding {
                id: format!("del:{}:{}:{}", h.host, h.category, h.action),
                title: format!("삭제 감시 반복 차단 ({}/{})", h.host, h.category),
                category: "deletion_watch".into(),
                win_size: if h.count >= 5 {
                    WinSize::High
                } else {
                    WinSize::Medium
                },
                risk: RiskLevel::Low,
                baseline_metric: format!("count={}", h.count),
                evidence: format!(
                    "host={} category={} action={}",
                    h.host, h.category, h.action
                ),
            });
        }
    }
    findings.sort_by(|a, b| {
        b.win_size
            .cmp(&a.win_size)
            .then_with(|| a.risk.cmp(&b.risk))
            .then_with(|| a.id.cmp(&b.id))
    });
    findings
}

pub fn analyze_history(
    state_dir: &Path,
    days: i64,
    limit: usize,
    now_ts: i64,
) -> io::Result<HistoryAuditReport> {
    let window_days = days.clamp(1, 365);
    let cutoff = now_ts.saturating_sub(window_days.saturating_mul(86_400));
    let ledger_path = state_dir.join("ledger.jsonl");
    let del_path = state_dir.join("deletion-audit.jsonl");

    // Explicitly reads only Chain Home state logs; never inspects Claude history/memory.
    let events = read_events(state_dir)?;
    let mut engine_map: BTreeMap<String, Accum> = BTreeMap::new();
    let mut workdir_map: BTreeMap<String, Accum> = BTreeMap::new();
    let mut total_runs = 0usize;
    for ev in &events {
        if !ev.is_completion() || ev.worker.timestamp < cutoff {
            continue;
        }
        total_runs += 1;
        let eng = if ev.worker.engine.is_empty() {
            "unknown"
        } else {
            &ev.worker.engine
        };
        let wd = if ev.worker.workdir.is_empty() {
            "unknown"
        } else {
            &ev.worker.workdir
        };
        engine_map.entry(eng.to_owned()).or_default().push_event(ev);
        workdir_map.entry(wd.to_owned()).or_default().push_event(ev);
    }

    let (del_entries, skipped_malformed_lines) = read_deletion_audit_since(&del_path, cutoff)?;
    let mut hotspot_map: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    for entry in &del_entries {
        *hotspot_map
            .entry((
                entry.host.clone(),
                entry.category.clone(),
                entry.action.clone(),
            ))
            .or_insert(0) += 1;
    }

    let mut by_engine: Vec<BucketStats> =
        engine_map.into_iter().map(|(k, v)| v.finish(k)).collect();
    let total_write_runs: usize = by_engine.iter().map(|b| b.write_runs).sum();
    let total_no_change_count: usize = by_engine.iter().map(|b| b.no_change_count).sum();
    by_engine.sort_by(|a, b| {
        b.total_duration_sec
            .partial_cmp(&a.total_duration_sec)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let mut by_workdir: Vec<BucketStats> =
        workdir_map.into_iter().map(|(k, v)| v.finish(k)).collect();
    by_workdir.sort_by(|a, b| {
        b.total_duration_sec
            .partial_cmp(&a.total_duration_sec)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let mut deletion_hotspots: Vec<DeletionHotspot> = hotspot_map
        .into_iter()
        .map(|((host, category, action), count)| DeletionHotspot {
            host,
            category,
            action,
            count,
        })
        .collect();
    deletion_hotspots.sort_by_key(|a| std::cmp::Reverse(a.count));

    let mut findings = build_findings(&by_engine, &by_workdir, &deletion_hotspots);
    let cap = limit.max(1);
    by_engine.truncate(cap);
    by_workdir.truncate(cap);
    deletion_hotspots.truncate(cap);
    findings.truncate(cap);

    Ok(HistoryAuditReport {
        data_sources: vec![
            ledger_path.to_string_lossy().into_owned(),
            del_path.to_string_lossy().into_owned(),
        ],
        claude_history_excluded: true,
        window_days,
        total_runs,
        total_write_runs,
        total_no_change_count,
        total_deletion_audit_entries: del_entries.len(),
        skipped_malformed_lines,
        by_engine,
        by_workdir,
        deletion_hotspots,
        findings,
    })
}

pub fn run(args: HistoryAuditArgs) -> io::Result<()> {
    let dir = args.state_dir.unwrap_or_else(state_dir_path);
    let report = analyze_history(&dir, args.days, args.limit, now())?;
    if args.json {
        print_json(&report)?;
    } else {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "[AUDIT-HISTORY] days={} runs={} deletion_audit={} malformed={} claude_history_excluded={}",
            report.window_days,
            report.total_runs,
            report.total_deletion_audit_entries,
            report.skipped_malformed_lines,
            report.claude_history_excluded
        );
        for f in &report.findings {
            let _ = writeln!(
                out,
                "- [{:?}/{:?}] {} ({}) | {}",
                f.win_size, f.risk, f.title, f.baseline_metric, f.evidence
            );
        }
        if report.findings.is_empty() {
            out.push_str("No threshold bottlenecks detected in the selected window.\n");
        }
        write_stdout(&out)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use std::fs;

    #[test]
    fn analyzes_ledger_and_deletion_audit_without_claude_history() {
        let temp = TempDir::new();
        let now_ts = 1_700_100_000i64;
        let recent = now_ts - 1000;
        let old = now_ts - 40 * 86_400;
        let ledger = [
            serde_json::json!({
                "event": "worker_run", "engine": "codex", "mode": "write",
                "workdir": "/tmp/repo", "changeVerdict": "NO_CHANGES_DETECTED",
                "durationSec": 100.0, "exitCode": 0, "timestamp": recent
            }),
            serde_json::json!({
                "event": "worker_run", "engine": "codex", "mode": "write",
                "workdir": "/tmp/repo", "changeVerdict": "NO_CHANGES_DETECTED",
                "durationSec": 200.0, "exitCode": 0, "timestamp": recent
            }),
            serde_json::json!({
                "event": "worker_run", "engine": "codex", "mode": "write",
                "workdir": "/tmp/repo", "changeVerdict": "CHANGES_DETECTED",
                "durationSec": 650.0, "exitCode": 0, "stalled": true, "timestamp": recent
            }),
            serde_json::json!({
                "event": "worker_run", "engine": "codex", "mode": "readonly",
                "workdir": "/tmp/repo", "changeVerdict": "NO_CHANGES_DETECTED",
                "durationSec": 5.0, "exitCode": 0, "timestamp": recent
            }),
            serde_json::json!({
                "event": "worker_run", "engine": "agy-helium", "mode": "write",
                "workdir": "/tmp/repo", "changeVerdict": "CHANGES_DETECTED",
                "durationSec": 10.0, "exitCode": 0, "timestamp": old
            }),
        ]
        .iter()
        .map(|v| serde_json::to_string(v).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
        fs::write(temp.0.join("ledger.jsonl"), format!("{ledger}\n")).unwrap();

        let del_lines = [
            serde_json::to_string(&serde_json::json!({
                "timestamp": recent, "host": "codex", "category": "fs_delete", "action": "deny"
            }))
            .unwrap(),
            "{corrupt".into(),
            serde_json::to_string(&serde_json::json!({
                "timestamp": recent, "host": "codex", "category": "fs_delete", "action": "deny"
            }))
            .unwrap(),
        ]
        .join("\n");
        fs::write(
            temp.0.join("deletion-audit.jsonl"),
            format!("{del_lines}\n"),
        )
        .unwrap();

        let report = analyze_history(&temp.0, 30, 10, now_ts).unwrap();
        assert!(report.claude_history_excluded);
        assert_eq!(report.total_runs, 4);
        assert_eq!(report.total_deletion_audit_entries, 2);
        assert_eq!(report.skipped_malformed_lines, 1);
        let codex = &report.by_engine[0];
        assert_eq!(codex.write_runs, 3);
        assert_eq!(codex.no_change_count, 2);
        assert!((codex.no_change_rate_pct - 66.7).abs() < 0.2);
        assert!(report
            .findings
            .iter()
            .any(|f| f.id == "workdir:no-change:/tmp/repo"));
        assert!(report
            .findings
            .iter()
            .any(|f| f.id == "del:codex:fs_delete:deny"));
        assert!(report.data_sources.iter().all(|s| !s.contains(".claude")));
    }
}
