use crate::{
    classifier::classify_configured,
    config::state_dir_path,
    ledger::{
        append_event, issue_leaf_token_for, now, read_events, revoke_leaf_token, LedgerEvent,
        WorkerRunSummary,
    },
    paths::resolve_path,
};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    io::{self, Write},
    path::Path,
};

pub fn write_stdout(text: &str) -> io::Result<()> {
    io::stdout().lock().write_all(text.as_bytes())
}

pub fn print_json(value: &impl Serialize) -> io::Result<()> {
    let json = serde_json::to_string_pretty(value)?;
    let mut out = io::stdout().lock();
    writeln!(out, "{json}")
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Status {
    pub(crate) total_events: usize,
    pub(crate) completed_workers: usize,
    pub(crate) changed_workers: usize,
    pub(crate) unchanged_workers: usize,
    pub(crate) readonly_workers: usize,
    pub(crate) interrupted_workers: usize,
    pub(crate) unexpected_changes: usize,
    pub(crate) model_downgrades: usize,
    pub(crate) worker_stalls: usize,
    pub(crate) session_wakes: usize,
    pub(crate) deletion_guards: usize,
    pub(crate) blocked_stops: usize,
    pub(crate) hook_blocks: usize,
    pub(crate) duration_sec: f64,
    pub(crate) changed_sec: f64,
    pub(crate) unchanged_sec: f64,
    pub(crate) readonly_sec: f64,
    pub(crate) interrupted_sec: f64,
    pub(crate) recent: Vec<LedgerEvent>,
    #[serde(skip)]
    pub(crate) completed_ids: BTreeSet<String>,
}

fn change_category(worker: &WorkerRunSummary) -> &str {
    match worker.change_verdict.as_str() {
        "PROTECTED_PATH_VIOLATION" if worker.mode == "readonly" => "UNEXPECTED_CHANGES_IN_READONLY",
        "PROTECTED_PATH_VIOLATION" => "CHANGES_DETECTED",
        verdict => verdict,
    }
}

pub(crate) fn status(dir: &Path, limit: usize) -> io::Result<Status> {
    let events = read_events(dir)?;
    let completed: Vec<_> = events
        .iter()
        .filter(|e| !e.worker.change_verdict.is_empty() && e.event != "worker_start")
        .map(|e| &e.worker)
        .collect();
    let count = |verdict: &str| {
        completed
            .iter()
            .filter(|w| change_category(w) == verdict)
            .count()
    };
    let seconds = |verdict: &str| {
        completed
            .iter()
            .filter(|w| change_category(w) == verdict)
            .map(|w| w.duration_sec)
            .sum()
    };
    let blocked = events
        .iter()
        .filter(|e| e.event.starts_with("stop_blocked_"))
        .count();
    Ok(Status {
        total_events: events.len(),
        completed_workers: completed.len(),
        changed_workers: count("CHANGES_DETECTED") + count("UNEXPECTED_CHANGES_IN_READONLY"),
        unchanged_workers: count("NO_CHANGES_DETECTED"),
        readonly_workers: completed.iter().filter(|w| w.mode == "readonly").count(),
        interrupted_workers: count("INTERRUPTED"),
        unexpected_changes: count("UNEXPECTED_CHANGES_IN_READONLY"),
        model_downgrades: events
            .iter()
            .filter(|e| {
                e.event == "worker_model_downgrade"
                    || (!e.worker.change_verdict.is_empty()
                        && e.event != "worker_start"
                        && e.worker.model_downgraded)
            })
            .count(),
        worker_stalls: events
            .iter()
            .filter(|e| e.event == "worker_stall" || e.is_completion() && e.worker.stalled)
            .count(),
        session_wakes: events
            .iter()
            .filter(|e| {
                matches!(
                    e.event.as_str(),
                    "session_stall_wake" | "session_stall_escalated"
                )
            })
            .count(),
        deletion_guards: events
            .iter()
            .filter(|e| {
                matches!(
                    e.event.as_str(),
                    "worker_deletion_guard"
                        | "claude_deletion_blocked"
                        | "claude_deletion_detected"
                        | "unreported_deletion_blocked"
                ) || (!e.worker.change_verdict.is_empty()
                    && e.event != "worker_start"
                    && (e.worker.deletion_guarded
                        || e.worker.change_verdict == "EXCESSIVE_DELETION"))
            })
            .count(),
        blocked_stops: blocked,
        hook_blocks: events
            .iter()
            .filter(|e| e.event.contains("blocked"))
            .count(),
        changed_sec: seconds("CHANGES_DETECTED"),
        unchanged_sec: seconds("NO_CHANGES_DETECTED"),
        readonly_sec: completed
            .iter()
            .filter(|w| w.mode == "readonly")
            .map(|w| w.duration_sec)
            .sum(),
        interrupted_sec: seconds("INTERRUPTED"),
        duration_sec: completed.iter().map(|w| w.duration_sec).sum(),
        completed_ids: events
            .iter()
            .filter(|e| e.is_completion())
            .map(|e| e.worker.run_id.clone())
            .collect(),
        recent: events.into_iter().rev().take(limit).collect(),
    })
}

fn duration(seconds: f64) -> String {
    if seconds <= 0.0 {
        return String::new();
    }
    let total = seconds as u64;
    format!(
        " ({}시간 {}분 {}초)",
        total / 3600,
        total / 60 % 60,
        total % 60
    )
}

pub fn run_status(limit: usize, json: bool) -> io::Result<()> {
    let s = status(&state_dir_path(), limit)?;
    if json {
        return print_json(&s);
    }
    println!("Chain Home 상태");
    for (label, count, seconds) in [
        ("총 워커 실행", s.completed_workers, s.duration_sec),
        (
            "실제 변경(CHANGES_DETECTED)",
            s.changed_workers - s.unexpected_changes,
            s.changed_sec,
        ),
        (
            "무변경(NO_CHANGES_DETECTED)",
            s.unchanged_workers,
            s.unchanged_sec,
        ),
        ("교차 검증(readonly)", s.readonly_workers, s.readonly_sec),
        (
            "중단(INTERRUPTED)",
            s.interrupted_workers,
            s.interrupted_sec,
        ),
    ] {
        println!("{label} {count}회{}", duration(seconds));
    }
    if s.worker_stalls > 0 {
        println!("워커 공회전 감지: {}건", s.worker_stalls);
    }
    if s.session_wakes > 0 {
        println!("세션 기상 및 에스컬레이션: {}건", s.session_wakes);
    }
    if s.deletion_guards > 0 {
        println!("과도한 삭제 차단: {}건", s.deletion_guards);
    }
    if s.model_downgrades > 0 {
        println!("모델 강등 감지: {}건", s.model_downgrades);
    }
    println!(
        "읽기 전용에서 발생한 변경 {}회\n훅 마찰 {}회\n최근 이벤트",
        s.unexpected_changes, s.hook_blocks
    );
    for e in &s.recent {
        println!(
            "{} {} {} {}{}",
            e.worker.timestamp,
            e.event,
            e.worker.run_id,
            e.worker.change_verdict,
            duration(e.worker.duration_sec)
        );
    }
    Ok(())
}

pub fn run_check(path: &str, json: bool) -> io::Result<()> {
    let c = classify_configured(path, None, true)?;
    if json {
        return print_json(&c);
    }
    let yes = |b: bool| if b { "예" } else { "아니요" };
    println!("입력 경로 {path}\n정규화 경로 {}\n강제 적용 {}\n프로젝트 {}\n판정 이유 {}\n저장소 루트 {}\n보호 경로 워커 차단 {}",
        c.resolved_path.display(), yes(c.enforced), c.project.as_deref().unwrap_or("없음"), c.reason,
        c.repo_root.as_deref().map_or_else(|| "없음".into(), |p| p.display().to_string()), yes(c.worker_blocked_protected_path));
    Ok(())
}

pub fn run_resolve_path(path: &str) {
    println!("{}", resolve_path(path, None).display());
}

pub fn run_record_worker(event_name: &str, mut worker: WorkerRunSummary) -> io::Result<()> {
    let verdict = worker.change_verdict.as_str();
    if worker.run_id.trim().is_empty()
        || !matches!(worker.mode.as_str(), "" | "write" | "readonly")
        || !matches!(event_name, "worker_start" | "worker_run")
        || !(matches!(
            verdict,
            "CHANGES_DETECTED"
                | "UNEXPECTED_CHANGES_IN_READONLY"
                | "PROTECTED_PATH_VIOLATION"
                | "EXCESSIVE_DELETION"
                | "NO_CHANGES_DETECTED"
                | "NOT_GIT_REPO"
                | "INTERRUPTED"
        ) || verdict.is_empty() && event_name == "worker_start")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid worker summary",
        ));
    }
    if !worker.workdir.is_empty() {
        worker.workdir = resolve_path(&worker.workdir, None)
            .to_string_lossy()
            .into_owned();
    }
    worker.timestamp = now();
    // Manual CLI records must never carry a trusted ledger signature.
    worker.event_sig.clear();
    worker.event_key_id.clear();
    let event = LedgerEvent {
        event: event_name.into(),
        worker,
        ..Default::default()
    };
    append_event(&state_dir_path(), &event)?;
    print_json(&event)
}

pub fn run_leaf_token(
    issue: bool,
    run_id: &str,
    mode: &str,
    workdir: Option<&Path>,
) -> io::Result<()> {
    if issue {
        println!(
            "{}",
            issue_leaf_token_for(&state_dir_path(), run_id, mode, workdir)?
        );
    } else {
        revoke_leaf_token(&state_dir_path(), run_id)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    #[test]
    fn limit_only_changes_recent_entries() {
        let dir = TempDir::new();
        assert!(status(&dir.0, 3).unwrap().recent.is_empty());
        for (event, change) in [
            ("worker_end", "NO_CHANGES_DETECTED"),
            ("worker_end", "CHANGES_DETECTED"),
            ("stop_blocked_report", ""),
        ] {
            append_event(
                &dir.0,
                &LedgerEvent {
                    event: event.into(),
                    worker: WorkerRunSummary {
                        change_verdict: change.into(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .unwrap();
        }
        let s = status(&dir.0, 1).unwrap();
        assert_eq!(
            (
                s.total_events,
                s.completed_workers,
                s.changed_workers,
                s.unchanged_workers,
                s.blocked_stops
            ),
            (3, 2, 1, 1, 1)
        );
        assert_eq!(s.recent.len(), 1);
        assert_eq!(s.recent[0].event, "stop_blocked_report");
    }
}
