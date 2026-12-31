#[cfg(unix)]
use crate::ledger::apply_no_follow;
use crate::{
    child_env::scrub_git_env,
    config::{load_config, state_dir_path},
    ledger::{
        check_regular_pre, read_events, verify_opened_regular, verify_worker_summary, with_lock,
        LedgerEvent,
    },
    paths::{
        find_git_root, is_path_equal_or_inside, resolve_path, same_path, strip_verbatim_prefix,
    },
    receipt::{default_key_path, load_key_strict},
    status::{print_json, write_stdout},
};
use chrono::{DateTime, SecondsFormat, Utc};
use clap::{Args, Subcommand};
use regex::Regex;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
    process::Command,
};

pub const TRAIL_HEADER: &str = "ts\tphase\tdecision\twhy\tevidence\tresult";
const MAX_TRAIL_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Args)]
pub struct TrailArgs {
    #[command(subcommand)]
    pub command: TrailCommand,
}

#[derive(Subcommand)]
pub enum TrailCommand {
    #[command(about = "의사결정 TSV 행을 원자적으로 기록")]
    Log(TrailLogArgs),
    #[command(about = "의사결정 TSV 헤더·타임스탬프·증거 참조를 검증")]
    Verify(TrailVerifyArgs),
}

#[derive(Args, Clone, Debug)]
pub struct TrailLogArgs {
    #[arg(
        long,
        default_value = "decisions.tsv",
        value_name = "PATH",
        help = "의사결정 TSV 파일 경로"
    )]
    pub file: PathBuf,
    #[arg(
        long,
        value_name = "STR",
        allow_hyphen_values = true,
        help = "작업 단계"
    )]
    pub phase: String,
    #[arg(
        long,
        value_name = "STR",
        allow_hyphen_values = true,
        help = "내린 결정"
    )]
    pub decision: String,
    #[arg(
        long,
        value_name = "STR",
        allow_hyphen_values = true,
        help = "결정 사유"
    )]
    pub why: String,
    #[arg(
        long,
        value_name = "STR",
        allow_hyphen_values = true,
        help = "검증 근거"
    )]
    pub evidence: String,
    #[arg(
        long,
        value_name = "STR",
        allow_hyphen_values = true,
        help = "결과 요약"
    )]
    pub result: String,
}

#[derive(Args, Clone, Debug)]
pub struct TrailVerifyArgs {
    #[arg(
        long,
        default_value = "decisions.tsv",
        value_name = "PATH",
        help = "검증할 의사결정 TSV 파일 경로"
    )]
    pub file: PathBuf,
    #[arg(
        long,
        default_value = ".",
        value_name = "DIR",
        help = "Git 커밋과 상대 파일 참조를 검증할 작업 디렉터리"
    )]
    pub workdir: PathBuf,
    #[arg(
        long,
        value_name = "DIR",
        help = "ORCH 실행 ID 검증용 상태 디렉터리(기본값: Chain Home 상태 경로)"
    )]
    pub state_dir: Option<PathBuf>,
    #[arg(long, help = "JSON으로 출력")]
    pub json: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrailVerifyReport {
    pub passed: bool,
    pub rows_checked: usize,
    pub issues: Vec<String>,
    pub unverified_refs: Vec<String>,
    pub weak_evidence_rows: Vec<usize>,
}

fn is_stripped_cell_char(c: char) -> bool {
    matches!(
        c,
        '\u{0000}'..='\u{001F}'
            | '\u{007F}'..='\u{009F}'
            | '\u{FEFF}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
    )
}

pub fn sanitize_cell(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    for c in raw.chars() {
        if matches!(c, '\t' | '\r' | '\n') {
            cleaned.push(' ');
        } else if !is_stripped_cell_char(c) {
            cleaned.push(c);
        }
    }
    if cleaned.trim_start().starts_with([
        '=', '+', '-', '@', '\u{FF1D}', '\u{FF0B}', '\u{FF0D}', '\u{FF20}',
    ]) {
        let mut guarded = String::with_capacity(cleaned.len() + 1);
        guarded.push('\'');
        guarded.push_str(&cleaned);
        guarded
    } else {
        cleaned
    }
}

fn lock_path_for(path: &Path) -> io::Result<PathBuf> {
    let Some(file_name) = path.file_name() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid trail file path: {}", path.display()),
        ));
    };
    let mut lock_name = OsString::from(file_name);
    lock_name.push(".lock");
    Ok(match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(lock_name),
        _ => PathBuf::from(lock_name),
    })
}

pub fn log_decision(args: &TrailLogArgs) -> io::Result<()> {
    let path = &args.file;
    check_regular_pre(path, true)?;
    let lock_path = lock_path_for(path)?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    check_regular_pre(&lock_path, true)?;
    let ts = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let cols = [
        &args.phase,
        &args.decision,
        &args.why,
        &args.evidence,
        &args.result,
    ];
    let row = format!("{ts}\t{}\n", cols.map(|c| sanitize_cell(c)).join("\t"));
    with_lock(&lock_path, || {
        let pre = check_regular_pre(path, true)?;
        let mut opts = OpenOptions::new();
        opts.read(true).append(true).create(true);
        #[cfg(unix)]
        apply_no_follow(&mut opts);
        let mut file = opts.open(path)?;
        let meta = verify_opened_regular(path, &file, pre.as_ref())?;
        if meta.len() == 0 {
            file.write_all(TRAIL_HEADER.as_bytes())?;
            file.write_all(b"\n")?;
        } else {
            file.seek(SeekFrom::End(-1))?;
            let mut last = [0u8; 1];
            file.read_exact(&mut last)?;
            if last[0] != b'\n' {
                file.write_all(b"\n")?;
            }
        }
        file.write_all(row.as_bytes())?;
        file.sync_data()
    })
}

fn read_regular_text(path: &Path) -> io::Result<String> {
    let pre = check_regular_pre(path, false)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    apply_no_follow(&mut opts);
    let file = opts.open(path)?;
    let meta = verify_opened_regular(path, &file, pre.as_ref())?;
    let too_big = || {
        let msg = format!(
            "trail file exceeds maximum size ({MAX_TRAIL_FILE_BYTES} bytes): {}",
            path.display()
        );
        io::Error::new(io::ErrorKind::InvalidData, msg)
    };
    if meta.len() > MAX_TRAIL_FILE_BYTES {
        return Err(too_big());
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_TRAIL_FILE_BYTES + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_TRAIL_FILE_BYTES {
        return Err(too_big());
    }
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn is_weak_evidence(ev_clean: &str) -> bool {
    let lower = ev_clean
        .trim()
        .trim_start_matches('\'')
        .trim()
        .to_ascii_lowercase();
    lower.is_empty() || matches!(lower.as_str(), "-" | "n/a" | "none" | "ok" | "pass" | "tbd")
}

fn verify_git_commit(workdir: &Path, sha: &str) -> bool {
    let mut cmd = Command::new("git");
    scrub_git_env(&mut cmd);
    cmd.arg("-C")
        .arg(workdir)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "cat-file",
            "-e",
            "--end-of-options",
        ])
        .arg(format!("{sha}^{{commit}}"))
        .output()
        .is_ok_and(|out| out.status.success())
}

fn normalize_file_token(raw: &str) -> &str {
    if raw.ends_with('.') && !raw.ends_with("..") && raw != "." && !raw.ends_with("/.") {
        raw.strip_suffix('.').unwrap_or(raw)
    } else {
        raw
    }
}

fn verify_relative_file(workdir_real: &Path, rel: &str) -> Result<(), &'static str> {
    let rel_path = Path::new(rel);
    if rel.is_empty() || rel.starts_with(['/', '\\']) || rel_path.is_absolute() {
        return Err("path must be strictly relative");
    }
    let mut has_normal = false;
    for comp in rel_path.components() {
        match comp {
            Component::ParentDir => return Err("path traversal is forbidden"),
            Component::RootDir | Component::Prefix(_) => {
                return Err("path must be strictly relative")
            }
            Component::Normal(_) => has_normal = true,
            Component::CurDir => (),
        }
    }
    if !has_normal {
        return Err("path must reference a file under workdir");
    }
    let candidate = workdir_real.join(rel_path);
    if fs::symlink_metadata(&candidate).is_err() {
        return Err("referenced file does not exist");
    }
    let canon = strip_verbatim_prefix(
        fs::canonicalize(&candidate).map_err(|_| "referenced file cannot be resolved")?,
    );
    if !is_path_equal_or_inside(&canon, workdir_real) {
        return Err("symlink escapes workdir");
    }
    if !fs::metadata(&canon)
        .map_err(|_| "referenced file cannot be resolved")?
        .file_type()
        .is_file()
    {
        return Err("referenced path is not a regular file");
    }
    Ok(())
}

enum LedgerIndex {
    Unloaded,
    Missing,
    Loaded {
        by_run_id: BTreeMap<String, Vec<LedgerEvent>>,
        key: Option<[u8; 32]>,
    },
}

fn workdir_matches(ev_workdir: &str, target_root: &Path) -> bool {
    let trimmed = ev_workdir.trim();
    if trimmed.is_empty() {
        return false;
    }
    let ev_dir = resolve_path(trimmed, None);
    let ev_root = find_git_root(&ev_dir).unwrap_or(ev_dir);
    same_path(&ev_root, target_root)
}

impl LedgerIndex {
    fn verify_run_id(
        &mut self,
        state_dir: &Path,
        target_root: &Path,
        run_id: &str,
        require_signed: bool,
        key_path: &Path,
    ) -> Result<(), &'static str> {
        if matches!(self, Self::Unloaded) {
            let ledger_file = state_dir.join("ledger.jsonl");
            if !ledger_file.is_file() {
                *self = Self::Missing;
            } else {
                match read_events(state_dir) {
                    Ok(events) => {
                        let mut by_run_id: BTreeMap<String, Vec<LedgerEvent>> = BTreeMap::new();
                        for ev in events {
                            let id = ev.worker.run_id.trim();
                            if !id.is_empty() {
                                by_run_id.entry(id.to_owned()).or_default().push(ev);
                            }
                        }
                        *self = Self::Loaded {
                            by_run_id,
                            key: load_key_strict(key_path).ok(),
                        };
                    }
                    Err(_) => *self = Self::Missing,
                }
            }
        }
        let Self::Loaded { by_run_id, key } = self else {
            return Err("ledger missing");
        };
        let Some(events) = by_run_id.get(run_id) else {
            return Err("not found in ledger");
        };
        let mut best_err = "not a completed worker run";
        for ev in events {
            if !ev.is_completion() {
                continue;
            }
            if ev.worker.exit_code != Some(0) {
                best_err = if ev.worker.exit_code.is_none() {
                    "worker run missing exit code"
                } else {
                    "worker run failed with non-zero exit"
                };
                continue;
            }
            if !workdir_matches(&ev.worker.workdir, target_root) {
                best_err = "workdir does not match repository";
                continue;
            }
            let has_sig = !ev.worker.event_sig.is_empty() || !ev.worker.event_key_id.is_empty();
            if has_sig {
                if !key
                    .as_ref()
                    .is_some_and(|k| verify_worker_summary(&ev.worker, k))
                {
                    best_err = "invalid event signature";
                    continue;
                }
            } else if require_signed {
                best_err = "unsigned ledger event";
                continue;
            }
            return Ok(());
        }
        Err(best_err)
    }
}

pub fn verify_trail(args: &TrailVerifyArgs) -> io::Result<TrailVerifyReport> {
    let workdir_real = strip_verbatim_prefix(fs::canonicalize(&args.workdir).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid workdir {}: {e}", args.workdir.display()),
        )
    })?);
    let cfg = load_config(find_git_root(&workdir_real).as_deref())?;
    verify_trail_with_policy(
        args,
        &workdir_real,
        cfg.policy.require_signed_receipts,
        &default_key_path(),
    )
}

fn verify_trail_with_policy(
    args: &TrailVerifyArgs,
    workdir_real: &Path,
    require_signed: bool,
    key_path: &Path,
) -> io::Result<TrailVerifyReport> {
    let text = read_regular_text(&args.file)?;
    if !workdir_real.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("workdir is not a directory: {}", args.workdir.display()),
        ));
    }
    let target_root = find_git_root(workdir_real)
        .unwrap_or_else(|| resolve_path(&workdir_real.to_string_lossy(), None));
    let effective_require_signed = require_signed || args.state_dir.is_some();
    let state_dir = args.state_dir.clone().unwrap_or_else(state_dir_path);

    let compile_re = |p: &str| Regex::new(p).map_err(|e| io::Error::other(e.to_string()));
    let orch_re = compile_re(r"\bORCH-[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)*\b")?;
    let commit_re = compile_re(r"(?i)\bcommit\s+([0-9a-f]{7,40})\b")?;
    let file_re = compile_re(r#"\bfile:(?:"([^"\r\n]*)"|([^\s,;)\]>\"'`]+))"#)?;

    let (mut issues, mut unverified_refs, mut weak_evidence_rows) =
        (Vec::new(), Vec::new(), Vec::new());
    let (mut rows_checked, mut lines) = (0usize, text.lines());

    match lines.next() {
        None => {
            issues.push("empty trail file: missing header".into());
            return Ok(TrailVerifyReport {
                passed: false,
                rows_checked: 0,
                issues,
                unverified_refs,
                weak_evidence_rows,
            });
        }
        Some(h) if h != TRAIL_HEADER => issues.push(format!(
            "line 1: invalid header (expected `{TRAIL_HEADER}`, found `{h}`)"
        )),
        Some(_) => (),
    }

    let (mut prev_ts, mut ledger, mut commit_cache) = (
        None::<DateTime<Utc>>,
        LedgerIndex::Unloaded,
        BTreeMap::new(),
    );

    for (idx, line) in lines.enumerate() {
        let line_no = idx + 2;
        if line.is_empty() {
            continue;
        }
        rows_checked += 1;
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() != 6 {
            issues.push(format!(
                "line {line_no}: expected 6 tab-separated columns, found {}",
                cols.len()
            ));
            continue;
        }
        let ts_raw = cols[0].trim();
        match DateTime::parse_from_rfc3339(ts_raw) {
            Ok(parsed) => {
                let utc = parsed.with_timezone(&Utc);
                if prev_ts.is_some_and(|prev| utc < prev) {
                    issues.push(format!(
                        "line {line_no}: timestamp regression (`{ts_raw}` precedes previous row)"
                    ));
                } else {
                    prev_ts = Some(utc);
                }
            }
            Err(_) => issues.push(format!(
                "line {line_no}: invalid RFC3339 timestamp `{ts_raw}`"
            )),
        }

        let ev_raw = cols[4].trim();
        let ev_clean = ev_raw.strip_prefix('\'').unwrap_or(ev_raw).trim();
        if is_weak_evidence(ev_clean) {
            weak_evidence_rows.push(line_no);
            issues.push(format!(
                "line {line_no}: weak or empty evidence `{ev_clean}`"
            ));
        }

        for m in orch_re.find_iter(ev_clean) {
            let id = m.as_str();
            if let Err(reason) = ledger.verify_run_id(
                &state_dir,
                &target_root,
                id,
                effective_require_signed,
                key_path,
            ) {
                unverified_refs.push(format!("line {line_no}: {id}"));
                issues.push(format!(
                    "line {line_no}: unverified run ID `{id}` ({reason})"
                ));
            }
        }

        for sha in commit_re
            .captures_iter(ev_clean)
            .filter_map(|c| c.get(1).map(|m| m.as_str()))
        {
            let ok = *commit_cache
                .entry(sha.to_ascii_lowercase())
                .or_insert_with(|| verify_git_commit(workdir_real, sha));
            if !ok {
                unverified_refs.push(format!("line {line_no}: commit {sha}"));
                issues.push(format!(
                    "line {line_no}: commit `{sha}` not found in repository"
                ));
            }
        }

        for cap in file_re.captures_iter(ev_clean) {
            let Some(rel) = cap
                .get(1)
                .map(|m| m.as_str())
                .or_else(|| cap.get(2).map(|m| normalize_file_token(m.as_str())))
            else {
                continue;
            };
            if let Err(reason) = verify_relative_file(workdir_real, rel) {
                unverified_refs.push(format!("line {line_no}: file:{rel}"));
                issues.push(format!(
                    "line {line_no}: invalid file reference `file:{rel}` ({reason})"
                ));
            }
        }
    }

    if rows_checked == 0 {
        issues.push("trail file contains no data rows".into());
    }

    let passed = issues.is_empty() && unverified_refs.is_empty() && weak_evidence_rows.is_empty();
    Ok(TrailVerifyReport {
        passed,
        rows_checked,
        issues,
        unverified_refs,
        weak_evidence_rows,
    })
}

pub fn format_verify_report(report: &TrailVerifyReport) -> String {
    let status = if report.passed { "PASS" } else { "FAIL" };
    let mut out = format!(
        "[TRAIL-VERIFY] {status} (rows={}, issues={}, unverifiedRefs={}, weakEvidenceRows={})\n",
        report.rows_checked,
        report.issues.len(),
        report.unverified_refs.len(),
        report.weak_evidence_rows.len(),
    );
    for issue in &report.issues {
        out.push_str(&format!("  - {issue}\n"));
    }
    out
}

pub fn run(args: TrailArgs) -> io::Result<i32> {
    match args.command {
        TrailCommand::Log(log_args) => {
            log_decision(&log_args)?;
            Ok(0)
        }
        TrailCommand::Verify(verify_args) => {
            let report = verify_trail(&verify_args)?;
            if verify_args.json {
                print_json(&report)?;
            } else {
                write_stdout(&format_verify_report(&report))?;
            }
            Ok(i32::from(!report.passed))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ledger::{append_event, LedgerEvent, WorkerRunSummary},
        test_support::TempDir,
    };

    fn mk_log(file: PathBuf, [phase, decision, why, evidence, result]: [&str; 5]) -> TrailLogArgs {
        TrailLogArgs {
            file,
            phase: phase.into(),
            decision: decision.into(),
            why: why.into(),
            evidence: evidence.into(),
            result: result.into(),
        }
    }

    fn mk_verify(file: PathBuf, workdir: &Path, state: &Path) -> TrailVerifyArgs {
        TrailVerifyArgs {
            file,
            workdir: workdir.to_path_buf(),
            state_dir: Some(state.to_path_buf()),
            json: false,
        }
    }

    fn mk_event(event: &str, run_id: &str, workdir: &Path, exit_code: Option<i32>) -> LedgerEvent {
        LedgerEvent {
            event: event.into(),
            worker: WorkerRunSummary {
                run_id: run_id.into(),
                workdir: workdir.to_string_lossy().into_owned(),
                exit_code,
                change_verdict: if event == "worker_start" {
                    String::new()
                } else {
                    "CHANGES_DETECTED".into()
                },
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn init_git_repo_with_file(tmp: &TempDir, rel: &str, body: &str) -> String {
        for args in [
            &["init", "-q"][..],
            &["config", "user.email", "test@example.com"],
            &["config", "user.name", "Test"],
        ] {
            tmp.git(args);
        }
        let target = tmp.0.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&target, body).unwrap();
        tmp.git(&["add", rel]);
        tmp.git(&["commit", "-q", "-m", "initial commit"]);
        let out = Command::new("git")
            .arg("-C")
            .arg(&tmp.0)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    #[test]
    fn sanitize_cell_neutralizes_formulas_and_strips_controls() {
        for (raw, expected) in [
            ("=cmd()", "'=cmd()"),
            ("+1", "'+1"),
            ("-2", "'-2"),
            ("@SUM(A1:A2)", "'@SUM(A1:A2)"),
            ("a\tb\rc\nd", "a b c d"),
            ("\x00\x07hello\x1fworld\x7f", "helloworld"),
            ("\x01=EVIL()", "'=EVIL()"),
            ("  +42", "'  +42"),
            ("\u{FEFF}=cmd()", "'=cmd()"),
            ("\u{200B}\u{202E}\u{0085}+1", "'+1"),
            ("\u{FF1D}SUM(A1)", "'\u{FF1D}SUM(A1)"),
            ("\u{FF0B}1", "'\u{FF0B}1"),
            ("\u{FF0D}2", "'\u{FF0D}2"),
            ("\u{FF20}SUM", "'\u{FF20}SUM"),
            ("normal value", "normal value"),
        ] {
            assert_eq!(sanitize_cell(raw), expected, "raw={raw:?}");
        }
        assert!(is_weak_evidence("''-") && is_weak_evidence("'''n/a"));
    }

    #[test]
    fn log_creates_header_appends_rows_and_sanitizes_fields() {
        let tmp = TempDir::new();
        let trail = tmp.0.join("nested/decisions.tsv");
        log_decision(&mk_log(
            trail.clone(),
            [
                "plan",
                "=cmd()",
                "+1\treason\nline",
                "-2\x00\x1f@SUM",
                "@SUM(A1)",
            ],
        ))
        .unwrap();
        log_decision(&mk_log(
            trail.clone(),
            ["verify", "ship", "tests green", "file:src/lib.rs", "done"],
        ))
        .unwrap();
        let text = fs::read_to_string(&trail).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!((lines.len(), lines[0]), (3, TRAIL_HEADER));
        let first: Vec<&str> = lines[1].split('\t').collect();
        assert!(first.len() == 6 && DateTime::parse_from_rfc3339(first[0]).is_ok());
        assert_eq!(
            &first[1..],
            ["plan", "'=cmd()", "'+1 reason line", "'-2@SUM", "'@SUM(A1)"]
        );
        let second: Vec<&str> = lines[2].split('\t').collect();
        assert_eq!(
            (second.len(), second[1], second[4]),
            (6, "verify", "file:src/lib.rs")
        );
    }

    fn sign_ev(ev: &mut LedgerEvent, key: &[u8; 32]) {
        crate::ledger::sign_worker_summary(&mut ev.worker, key).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn log_and_verify_reject_symlinks_and_toctou() {
        let tmp = TempDir::new();
        let real = tmp.0.join("real.tsv");
        write_tsv(&real, "");
        let link = tmp.0.join("decisions.tsv");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let row = ["p", "d", "w", "file:src/lib.rs", "r"];
        fn kind<T: std::fmt::Debug>(r: io::Result<T>) -> io::ErrorKind {
            r.unwrap_err().kind()
        }
        assert_eq!(
            kind(log_decision(&mk_log(link.clone(), row))),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(verify_trail(&mk_verify(link.clone(), &tmp.0, &tmp.0))),
            io::ErrorKind::InvalidInput
        );
        let lock_target = tmp.0.join("other.tsv");
        std::os::unix::fs::symlink(&real, tmp.0.join("other.tsv.lock")).unwrap();
        assert_eq!(
            kind(log_decision(&mk_log(lock_target, row))),
            io::ErrorKind::InvalidInput
        );
        let mut opts = OpenOptions::new();
        opts.read(true);
        apply_no_follow(&mut opts);
        assert!(opts.open(&link).is_err());
    }

    #[test]
    fn verify_passes_for_valid_orch_commit_and_file_references() {
        let (tmp, state) = (TempDir::new(), TempDir::new());
        let sha = init_git_repo_with_file(&tmp, "src/lib.rs", "pub fn ok() {}\n");
        let key_path = state.0.join("receipt.key");
        let key = crate::receipt::ensure_or_load_key(&key_path).unwrap();
        let mut ev_signed = mk_event("worker_end", "ORCH-20260101-0001", &tmp.0, Some(0));
        sign_ev(&mut ev_signed, &key);
        append_event(&state.0, &ev_signed).unwrap();
        let trail = tmp.0.join("decisions.tsv");
        let short_sha = &sha[..10];
        let ev = format!("ORCH-20260101-0001 commit {short_sha} file:src/lib.rs");
        log_decision(&mk_log(
            trail.clone(),
            ["implement", "add trail", "auditability", &ev, "verified"],
        ))
        .unwrap();
        let wd = fs::canonicalize(&tmp.0).unwrap();
        let report =
            verify_trail_with_policy(&mk_verify(trail, &tmp.0, &state.0), &wd, false, &key_path)
                .unwrap();
        assert!(
            report.passed && report.rows_checked == 1,
            "{:?}",
            report.issues
        );
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(
            (json["passed"].as_bool(), json["rowsChecked"].as_u64()),
            (Some(true), Some(1))
        );
        let cli_trail = tmp.0.join("cli.tsv");
        let cli_ev = format!("commit {short_sha} file:src/lib.rs");
        log_decision(&mk_log(
            cli_trail.clone(),
            ["verify", "ship", "refs ok", &cli_ev, "ok"],
        ))
        .unwrap();
        let cli = TrailVerifyArgs {
            json: true,
            ..mk_verify(cli_trail, &tmp.0, &state.0)
        };
        assert_eq!(
            run(TrailArgs {
                command: TrailCommand::Verify(cli)
            })
            .unwrap(),
            0
        );
    }

    fn has(list: &[String], needle: &str) -> bool {
        list.iter().any(|s| s.contains(needle))
    }

    fn write_tsv(path: &Path, body: &str) {
        fs::write(path, format!("{TRAIL_HEADER}\n{body}")).unwrap();
    }

    #[test]
    fn verify_flags_bad_header_columns_and_timestamp_regression() {
        let (tmp, state) = (TempDir::new(), TempDir::new());
        let bad_header = tmp.0.join("bad_header.tsv");
        fs::write(&bad_header, "wrong\theader\n").unwrap();
        let rep = verify_trail(&mk_verify(bad_header, &tmp.0, &state.0)).unwrap();
        assert!(!rep.passed && has(&rep.issues, "invalid header"));

        let bad_rows = tmp.0.join("bad_rows.tsv");
        write_tsv(
            &bad_rows,
            "2026-01-02T10:00:00Z\tp1\td1\tw1\tchecked tests\tr1\n\
             2026-01-02T09:00:00Z\tp2\td2\tw2\tchecked tests\tr2\n\
             2026-01-02T11:00:00Z\tonly-two-cols\n",
        );
        let rep = verify_trail(&mk_verify(bad_rows, &tmp.0, &state.0)).unwrap();
        assert!(!rep.passed && rep.rows_checked == 3);
        assert!(has(&rep.issues, "timestamp regression"));
        assert!(has(&rep.issues, "expected 6 tab-separated columns"));
    }

    #[test]
    fn verify_flags_weak_evidence_missing_refs_and_path_traversal() {
        let (tmp, state) = (TempDir::new(), TempDir::new());
        let _sha = init_git_repo_with_file(&tmp, "src/lib.rs", "pub fn ok() {}\n");
        let trail = tmp.0.join("issues.tsv");
        write_tsv(
            &trail,
            "2026-01-02T10:00:00Z\tp1\td1\tw1\t'-\tr1\n\
             2026-01-02T10:01:00Z\tp2\td2\tw2\tN/A\tr2\n\
             2026-01-02T10:01:30Z\tp2b\td2b\tw2b\tTBD\tr2b\n\
             2026-01-02T10:02:00Z\tp3\td3\tw3\tORCH-MISSING-99 commit deadbeef1234 file:../secret file:/etc/hosts file:missing.rs\tr3\n",
        );
        let rep = verify_trail(&mk_verify(trail.clone(), &tmp.0, &state.0)).unwrap();
        assert!(!rep.passed && rep.rows_checked == 4 && rep.weak_evidence_rows == vec![2, 3, 4]);
        for needle in [
            "ORCH-MISSING-99",
            "commit deadbeef1234",
            "file:../secret",
            "file:/etc/hosts",
            "file:missing.rs",
        ] {
            assert!(has(&rep.unverified_refs, needle));
        }
        append_event(
            &state.0,
            &mk_event("worker_end", "ORCH-OTHER-1", &tmp.0, Some(0)),
        )
        .unwrap();
        let rep_l = verify_trail(&mk_verify(trail.clone(), &tmp.0, &state.0)).unwrap();
        assert!(has(&rep_l.issues, "not found in ledger"));
        let cmd = TrailCommand::Verify(mk_verify(trail, &tmp.0, &state.0));
        assert_eq!(run(TrailArgs { command: cmd }).unwrap(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn verify_rejects_symlink_escape_in_file_ref() {
        let (outside, repo) = (TempDir::new(), TempDir::new());
        let secret = outside.0.join("secret.txt");
        fs::write(&secret, "top-secret\n").unwrap();
        std::os::unix::fs::symlink(&secret, repo.0.join("escape.txt")).unwrap();
        let trail = repo.0.join("decisions.tsv");
        write_tsv(
            &trail,
            "2026-01-02T10:00:00Z\tp1\td1\tw1\tfile:escape.txt\tr1\n",
        );
        let rep = verify_trail(&mk_verify(trail, &repo.0, &repo.0)).unwrap();
        assert!(!rep.passed && has(&rep.unverified_refs, "file:escape.txt"));
        assert!(has(&rep.issues, "symlink escapes workdir"));
    }

    #[test]
    fn verify_rejects_header_only_dir_double_quote_weak_and_invalid_orch() {
        let (repo, other, state) = (TempDir::new(), TempDir::new(), TempDir::new());
        fs::create_dir_all(repo.0.join("src")).unwrap();
        fs::create_dir_all(repo.0.join("dir with space")).unwrap();
        fs::write(repo.0.join("dir with space/a.txt"), "ok\n").unwrap();

        let header_only = repo.0.join("empty.tsv");
        write_tsv(&header_only, "");
        let empty_rep = verify_trail(&mk_verify(header_only, &repo.0, &state.0)).unwrap();
        assert!(!empty_rep.passed && empty_rep.rows_checked == 0);

        let key_path = state.0.join("receipt.key");
        let key = crate::receipt::ensure_or_load_key(&key_path).unwrap();
        let mut signed_ev = mk_event("worker_end", "ORCH-SIGNED-1", &repo.0, Some(0));
        sign_ev(&mut signed_ev, &key);
        let mut bad_sig = signed_ev.clone();
        bad_sig.worker.run_id = "ORCH-BADSIG-1".into();
        let mut signed_none_exit = mk_event("worker_end", "ORCH-NONE-EXIT", &repo.0, None);
        sign_ev(&mut signed_none_exit, &key);
        for ev in [
            mk_event("worker_start", "ORCH-START-1", &repo.0, None),
            mk_event("worker_end", "ORCH-FAIL-1", &repo.0, Some(1)),
            mk_event("worker_end", "ORCH-OTHER-REPO", &other.0, Some(0)),
            mk_event("worker_end", "ORCH-UNSIGNED-1", &repo.0, Some(0)),
            signed_ev,
            bad_sig,
            signed_none_exit,
        ] {
            append_event(&state.0, &ev).unwrap();
        }
        let wd = fs::canonicalize(&repo.0).unwrap();

        let good_quoted = repo.0.join("quoted.tsv");
        write_tsv(
            &good_quoted,
            "2026-01-02T10:00:00Z\tp\td\tw\tORCH-SIGNED-1 file:\"dir with space/a.txt\"\tr\n",
        );
        let ok_rep = verify_trail_with_policy(
            &mk_verify(good_quoted, &repo.0, &state.0),
            &wd,
            true,
            &key_path,
        )
        .unwrap();
        assert!(ok_rep.passed, "unexpected: {:?}", ok_rep.issues);

        let bad = repo.0.join("bad.tsv");
        write_tsv(
            &bad,
            "2026-01-02T10:00:00Z\tp\td\tw\t''-\tr\n\
             2026-01-02T10:01:00Z\tp\td\tw\tfile:src ORCH-START-1 ORCH-FAIL-1 ORCH-NONE-EXIT ORCH-OTHER-REPO ORCH-BADSIG-1 ORCH-UNSIGNED-1\tr\n",
        );
        // Even with require_signed = false, overridden --state-dir enforces signed events and exit_code == Some(0).
        let bad_rep =
            verify_trail_with_policy(&mk_verify(bad, &repo.0, &state.0), &wd, false, &key_path)
                .unwrap();
        assert!(!bad_rep.passed && bad_rep.weak_evidence_rows == vec![2]);
        for needle in [
            "file:src",
            "ORCH-START-1",
            "ORCH-FAIL-1",
            "ORCH-NONE-EXIT",
            "ORCH-OTHER-REPO",
            "ORCH-BADSIG-1",
            "ORCH-UNSIGNED-1",
        ] {
            assert!(
                has(&bad_rep.unverified_refs, needle),
                "missing {needle}: {:?}",
                bad_rep.unverified_refs
            );
        }
        assert!(has(&bad_rep.issues, "missing exit code"));
        assert!(has(&bad_rep.issues, "unsigned ledger event"));
    }

    #[test]
    fn verify_fails_closed_on_malformed_repo_config() {
        let tmp = TempDir::new();
        let _sha = init_git_repo_with_file(&tmp, "src/lib.rs", "pub fn ok() {}\n");
        fs::write(tmp.0.join(".chain-home.toml"), "invalid = [\n").unwrap();
        let trail = tmp.0.join("decisions.tsv");
        write_tsv(
            &trail,
            "2026-01-02T10:00:00Z\tp\td\tw\tfile:src/lib.rs\tr\n",
        );
        assert!(verify_trail(&mk_verify(trail, &tmp.0, &tmp.0)).is_err());
    }
}
