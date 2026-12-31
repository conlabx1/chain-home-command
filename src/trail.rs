use crate::{
    child_env::scrub_git_env,
    config::state_dir_path,
    ledger::{read_events, with_lock},
    paths::is_path_equal_or_inside,
    status::{print_json, write_stdout},
};
use chrono::{DateTime, SecondsFormat, Utc};
use clap::{Args, Subcommand};
use regex::Regex;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{self, File, OpenOptions},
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

pub fn sanitize_cell(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    for c in raw.chars() {
        if matches!(c, '\t' | '\r' | '\n') {
            cleaned.push(' ');
        } else if !c.is_ascii_control() {
            cleaned.push(c);
        }
    }
    if cleaned.trim_start().starts_with(['=', '+', '-', '@']) {
        let mut guarded = String::with_capacity(cleaned.len() + 1);
        guarded.push('\'');
        guarded.push_str(&cleaned);
        guarded
    } else {
        cleaned
    }
}

fn reject_non_regular(path: &Path, allow_missing: bool) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing symlink or non-regular file: {}", path.display()),
                ));
            }
            Ok(())
        }
        Err(e) if allow_missing && e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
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
    reject_non_regular(path, true)?;
    let lock_path = lock_path_for(path)?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    reject_non_regular(&lock_path, true)?;
    let ts = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let row = format!(
        "{}\t{}\t{}\t{}\t{}\t{}\n",
        ts,
        sanitize_cell(&args.phase),
        sanitize_cell(&args.decision),
        sanitize_cell(&args.why),
        sanitize_cell(&args.evidence),
        sanitize_cell(&args.result),
    );
    with_lock(&lock_path, || {
        reject_non_regular(path, true)?;
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing non-regular file: {}", path.display()),
            ));
        }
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
    reject_non_regular(path, false)?;
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing non-regular file: {}", path.display()),
        ));
    }
    if meta.len() > MAX_TRAIL_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "trail file exceeds maximum size ({} bytes): {}",
                MAX_TRAIL_FILE_BYTES,
                path.display()
            ),
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_TRAIL_FILE_BYTES + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_TRAIL_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("trail file exceeds maximum size: {}", path.display()),
        ));
    }
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn is_weak_evidence(ev_clean: &str) -> bool {
    let lower = ev_clean.to_ascii_lowercase();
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
        .arg(format!("{sha}^{{commit}}"));
    cmd.output().is_ok_and(|out| out.status.success())
}

fn normalize_file_token(raw: &str) -> &str {
    if raw.ends_with('.') && !raw.ends_with("..") && raw != "." && !raw.ends_with("/.") {
        raw.strip_suffix('.').unwrap_or(raw)
    } else {
        raw
    }
}

fn verify_relative_file(workdir_real: &Path, rel: &str) -> Result<(), &'static str> {
    if rel.is_empty() || rel.starts_with('/') || rel.starts_with('\\') {
        return Err("path must be strictly relative");
    }
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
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
    let canon = fs::canonicalize(&candidate).map_err(|_| "referenced file cannot be resolved")?;
    if !is_path_equal_or_inside(&canon, workdir_real) {
        return Err("symlink escapes workdir");
    }
    Ok(())
}

enum LedgerIndex {
    Unloaded,
    Missing,
    Loaded(BTreeSet<String>),
}

impl LedgerIndex {
    fn contains(&mut self, state_dir: &Path, run_id: &str) -> (bool, bool) {
        if matches!(self, Self::Unloaded) {
            let ledger_file = state_dir.join("ledger.jsonl");
            if !ledger_file.is_file() {
                *self = Self::Missing;
            } else {
                match read_events(state_dir) {
                    Ok(events) => {
                        let ids = events
                            .into_iter()
                            .map(|e| e.worker.run_id)
                            .filter(|id| !id.is_empty())
                            .collect();
                        *self = Self::Loaded(ids);
                    }
                    Err(_) => *self = Self::Missing,
                }
            }
        }
        match self {
            Self::Loaded(ids) => (ids.contains(run_id), false),
            Self::Missing | Self::Unloaded => (false, true),
        }
    }
}

pub fn verify_trail(args: &TrailVerifyArgs) -> io::Result<TrailVerifyReport> {
    let text = read_regular_text(&args.file)?;
    let workdir_real = fs::canonicalize(&args.workdir).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid workdir {}: {e}", args.workdir.display()),
        )
    })?;
    if !workdir_real.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("workdir is not a directory: {}", args.workdir.display()),
        ));
    }
    let state_dir = args.state_dir.clone().unwrap_or_else(state_dir_path);

    let orch_re = Regex::new(r"\bORCH-[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)*\b")
        .map_err(|e| io::Error::other(e.to_string()))?;
    let commit_re = Regex::new(r"(?i)\bcommit\s+([0-9a-f]{7,40})\b")
        .map_err(|e| io::Error::other(e.to_string()))?;
    let file_re =
        Regex::new(r#"\bfile:([^\s,;)\]>\"'`]+)"#).map_err(|e| io::Error::other(e.to_string()))?;

    let mut issues = Vec::new();
    let mut unverified_refs = Vec::new();
    let mut weak_evidence_rows = Vec::new();
    let mut rows_checked = 0usize;
    let mut lines = text.lines();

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
        Some(header) if header != TRAIL_HEADER => {
            issues.push(format!(
                "line 1: invalid header (expected `{TRAIL_HEADER}`, found `{header}`)"
            ));
        }
        Some(_) => (),
    }

    let mut prev_ts: Option<DateTime<Utc>> = None;
    let mut ledger = LedgerIndex::Unloaded;
    let mut commit_cache: BTreeMap<String, bool> = BTreeMap::new();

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
            Err(_) => {
                issues.push(format!(
                    "line {line_no}: invalid RFC3339 timestamp `{ts_raw}`"
                ));
            }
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
            let (found, ledger_missing) = ledger.contains(&state_dir, id);
            if !found {
                unverified_refs.push(format!("line {line_no}: {id}"));
                let detail = if ledger_missing {
                    format!("line {line_no}: unverified run ID `{id}` (ledger missing)")
                } else {
                    format!("line {line_no}: unverified run ID `{id}` (not found in ledger)")
                };
                issues.push(detail);
            }
        }

        for cap in commit_re.captures_iter(ev_clean) {
            let Some(sha_match) = cap.get(1) else {
                continue;
            };
            let sha = sha_match.as_str();
            let ok = *commit_cache
                .entry(sha.to_ascii_lowercase())
                .or_insert_with(|| verify_git_commit(&workdir_real, sha));
            if !ok {
                unverified_refs.push(format!("line {line_no}: commit {sha}"));
                issues.push(format!(
                    "line {line_no}: commit `{sha}` not found in repository"
                ));
            }
        }

        for cap in file_re.captures_iter(ev_clean) {
            let Some(path_match) = cap.get(1) else {
                continue;
            };
            let rel = normalize_file_token(path_match.as_str());
            if let Err(reason) = verify_relative_file(&workdir_real, rel) {
                unverified_refs.push(format!("line {line_no}: file:{rel}"));
                issues.push(format!(
                    "line {line_no}: invalid file reference `file:{rel}` ({reason})"
                ));
            }
        }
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
            if report.passed {
                Ok(0)
            } else {
                Ok(1)
            }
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

    fn init_git_repo_with_file(tmp: &TempDir, rel: &str, body: &str) -> String {
        tmp.git(&["init", "-q"]);
        tmp.git(&["config", "user.email", "test@example.com"]);
        tmp.git(&["config", "user.name", "Test"]);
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
        assert_eq!(sanitize_cell("=cmd()"), "'=cmd()");
        assert_eq!(sanitize_cell("+1"), "'+1");
        assert_eq!(sanitize_cell("-2"), "'-2");
        assert_eq!(sanitize_cell("@SUM(A1:A2)"), "'@SUM(A1:A2)");
        assert_eq!(sanitize_cell("a\tb\rc\nd"), "a b c d");
        assert_eq!(sanitize_cell("\x00\x07hello\x1fworld\x7f"), "helloworld");
        assert_eq!(sanitize_cell("\x01=EVIL()"), "'=EVIL()");
        assert_eq!(sanitize_cell("  +42"), "'  +42");
        assert_eq!(sanitize_cell("normal value"), "normal value");
    }

    #[test]
    fn log_creates_header_appends_rows_and_sanitizes_fields() {
        let tmp = TempDir::new();
        let trail = tmp.0.join("nested/decisions.tsv");
        log_decision(&TrailLogArgs {
            file: trail.clone(),
            phase: "plan".into(),
            decision: "=cmd()".into(),
            why: "+1\treason\nline".into(),
            evidence: "-2\x00\x1f@SUM".into(),
            result: "@SUM(A1)".into(),
        })
        .unwrap();
        log_decision(&TrailLogArgs {
            file: trail.clone(),
            phase: "verify".into(),
            decision: "ship".into(),
            why: "tests green".into(),
            evidence: "file:src/lib.rs".into(),
            result: "done".into(),
        })
        .unwrap();

        let text = fs::read_to_string(&trail).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], TRAIL_HEADER);

        let first: Vec<&str> = lines[1].split('\t').collect();
        assert_eq!(first.len(), 6);
        assert!(DateTime::parse_from_rfc3339(first[0]).is_ok());
        assert_eq!(first[1], "plan");
        assert_eq!(first[2], "'=cmd()");
        assert_eq!(first[3], "'+1 reason line");
        assert_eq!(first[4], "'-2@SUM");
        assert_eq!(first[5], "'@SUM(A1)");

        let second: Vec<&str> = lines[2].split('\t').collect();
        assert_eq!(second.len(), 6);
        assert_eq!(second[1], "verify");
        assert_eq!(second[4], "file:src/lib.rs");
    }

    #[cfg(unix)]
    #[test]
    fn log_and_verify_reject_symlink_targets() {
        let tmp = TempDir::new();
        let real = tmp.0.join("real.tsv");
        fs::write(&real, format!("{TRAIL_HEADER}\n")).unwrap();
        let link = tmp.0.join("decisions.tsv");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let log_err = log_decision(&TrailLogArgs {
            file: link.clone(),
            phase: "p".into(),
            decision: "d".into(),
            why: "w".into(),
            evidence: "file:src/lib.rs".into(),
            result: "r".into(),
        })
        .unwrap_err();
        assert_eq!(log_err.kind(), io::ErrorKind::InvalidInput);

        let verify_err = verify_trail(&TrailVerifyArgs {
            file: link,
            workdir: tmp.0.clone(),
            state_dir: Some(tmp.0.clone()),
            json: false,
        })
        .unwrap_err();
        assert_eq!(verify_err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn verify_passes_for_valid_orch_commit_and_file_references() {
        let tmp = TempDir::new();
        let sha = init_git_repo_with_file(&tmp, "src/lib.rs", "pub fn ok() {}\n");
        let state_dir = TempDir::new();
        append_event(
            &state_dir.0,
            &LedgerEvent {
                event: "worker_end".into(),
                worker: WorkerRunSummary {
                    run_id: "ORCH-20260101-0001".into(),
                    change_verdict: "CHANGES_DETECTED".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();

        let trail = tmp.0.join("decisions.tsv");
        let short_sha = &sha[..10];
        log_decision(&TrailLogArgs {
            file: trail.clone(),
            phase: "implement".into(),
            decision: "add trail".into(),
            why: "auditability".into(),
            evidence: format!("ORCH-20260101-0001 commit {short_sha} file:src/lib.rs"),
            result: "verified".into(),
        })
        .unwrap();

        let report = verify_trail(&TrailVerifyArgs {
            file: trail.clone(),
            workdir: tmp.0.clone(),
            state_dir: Some(state_dir.0.clone()),
            json: false,
        })
        .unwrap();
        assert!(report.passed, "unexpected issues: {:?}", report.issues);
        assert_eq!(report.rows_checked, 1);
        assert!(report.issues.is_empty());
        assert!(report.unverified_refs.is_empty());
        assert!(report.weak_evidence_rows.is_empty());

        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["passed"], true);
        assert_eq!(json["rowsChecked"], 1);
        assert_eq!(json["issues"], serde_json::json!([]));
        assert_eq!(json["unverifiedRefs"], serde_json::json!([]));
        assert_eq!(json["weakEvidenceRows"], serde_json::json!([]));

        assert_eq!(
            run(TrailArgs {
                command: TrailCommand::Verify(TrailVerifyArgs {
                    file: trail,
                    workdir: tmp.0.clone(),
                    state_dir: Some(state_dir.0.clone()),
                    json: true,
                }),
            })
            .unwrap(),
            0
        );
    }

    #[test]
    fn verify_flags_bad_header_columns_and_timestamp_regression() {
        let tmp = TempDir::new();
        let state_dir = TempDir::new();

        let bad_header = tmp.0.join("bad_header.tsv");
        fs::write(&bad_header, "wrong\theader\n").unwrap();
        let rep = verify_trail(&TrailVerifyArgs {
            file: bad_header,
            workdir: tmp.0.clone(),
            state_dir: Some(state_dir.0.clone()),
            json: false,
        })
        .unwrap();
        assert!(!rep.passed);
        assert!(rep.issues.iter().any(|i| i.contains("invalid header")));

        let bad_rows = tmp.0.join("bad_rows.tsv");
        fs::write(
            &bad_rows,
            format!(
                "{TRAIL_HEADER}\n\
                 2026-01-02T10:00:00Z\tp1\td1\tw1\tchecked tests\tr1\n\
                 2026-01-02T09:00:00Z\tp2\td2\tw2\tchecked tests\tr2\n\
                 2026-01-02T11:00:00Z\tonly-two-cols\n"
            ),
        )
        .unwrap();
        let rep = verify_trail(&TrailVerifyArgs {
            file: bad_rows,
            workdir: tmp.0.clone(),
            state_dir: Some(state_dir.0.clone()),
            json: false,
        })
        .unwrap();
        assert!(!rep.passed);
        assert_eq!(rep.rows_checked, 3);
        assert!(rep
            .issues
            .iter()
            .any(|i| i.contains("timestamp regression")));
        assert!(rep
            .issues
            .iter()
            .any(|i| i.contains("expected 6 tab-separated columns")));
    }

    #[test]
    fn verify_flags_weak_evidence_missing_refs_and_path_traversal() {
        let tmp = TempDir::new();
        let _sha = init_git_repo_with_file(&tmp, "src/lib.rs", "pub fn ok() {}\n");
        let state_dir = TempDir::new();
        let trail = tmp.0.join("issues.tsv");
        fs::write(
            &trail,
            format!(
                "{TRAIL_HEADER}\n\
                 2026-01-02T10:00:00Z\tp1\td1\tw1\t'-\tr1\n\
                 2026-01-02T10:01:00Z\tp2\td2\tw2\tN/A\tr2\n\
                 2026-01-02T10:01:30Z\tp2b\td2b\tw2b\tTBD\tr2b\n\
                 2026-01-02T10:02:00Z\tp3\td3\tw3\tORCH-MISSING-99 commit deadbeef1234 file:../secret file:/etc/hosts file:missing.rs\tr3\n"
            ),
        )
        .unwrap();

        let rep = verify_trail(&TrailVerifyArgs {
            file: trail.clone(),
            workdir: tmp.0.clone(),
            state_dir: Some(state_dir.0.clone()),
            json: false,
        })
        .unwrap();
        assert!(!rep.passed);
        assert_eq!(rep.rows_checked, 4);
        assert_eq!(rep.weak_evidence_rows, vec![2, 3, 4]);
        assert!(rep
            .unverified_refs
            .iter()
            .any(|r| r.contains("ORCH-MISSING-99")));
        assert!(rep
            .unverified_refs
            .iter()
            .any(|r| r.contains("commit deadbeef1234")));
        assert!(rep
            .unverified_refs
            .iter()
            .any(|r| r.contains("file:../secret")));
        assert!(rep
            .unverified_refs
            .iter()
            .any(|r| r.contains("file:/etc/hosts")));
        assert!(rep
            .unverified_refs
            .iter()
            .any(|r| r.contains("file:missing.rs")));

        // Also verify when ledger exists but does not contain the cited ORCH ID.
        append_event(
            &state_dir.0,
            &LedgerEvent {
                event: "worker_end".into(),
                worker: WorkerRunSummary {
                    run_id: "ORCH-OTHER-1".into(),
                    change_verdict: "NO_CHANGES_DETECTED".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();
        let rep_with_ledger = verify_trail(&TrailVerifyArgs {
            file: trail.clone(),
            workdir: tmp.0.clone(),
            state_dir: Some(state_dir.0.clone()),
            json: false,
        })
        .unwrap();
        assert!(!rep_with_ledger.passed);
        assert!(rep_with_ledger
            .issues
            .iter()
            .any(|i| i.contains("ORCH-MISSING-99") && i.contains("not found in ledger")));

        assert_eq!(
            run(TrailArgs {
                command: TrailCommand::Verify(TrailVerifyArgs {
                    file: trail,
                    workdir: tmp.0.clone(),
                    state_dir: Some(state_dir.0.clone()),
                    json: false,
                }),
            })
            .unwrap(),
            1
        );
    }

    #[cfg(unix)]
    #[test]
    fn verify_rejects_symlink_escape_in_file_ref() {
        let outside = TempDir::new();
        let secret = outside.0.join("secret.txt");
        fs::write(&secret, "top-secret\n").unwrap();

        let repo = TempDir::new();
        std::os::unix::fs::symlink(&secret, repo.0.join("escape.txt")).unwrap();

        let trail = repo.0.join("decisions.tsv");
        fs::write(
            &trail,
            format!(
                "{TRAIL_HEADER}\n\
                 2026-01-02T10:00:00Z\tp1\td1\tw1\tfile:escape.txt\tr1\n"
            ),
        )
        .unwrap();

        let rep = verify_trail(&TrailVerifyArgs {
            file: trail,
            workdir: repo.0.clone(),
            state_dir: Some(repo.0.clone()),
            json: false,
        })
        .unwrap();
        assert!(!rep.passed);
        assert!(rep
            .unverified_refs
            .iter()
            .any(|r| r.contains("file:escape.txt")));
        assert!(rep
            .issues
            .iter()
            .any(|i| i.contains("symlink escapes workdir")));
    }
}
