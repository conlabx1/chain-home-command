mod checks;

use crate::{
    bug_check::BugCheckReport,
    child_env::scrub_git_env,
    ledger::now,
    paths::resolve_path,
    receipt::{default_key_path, ensure_or_load_key, sign_canonical_json, verify_canonical_json},
    skill_audit::SkillAuditReport,
    status::{print_json, write_stdout},
};
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use std::{
    fmt::Write as _,
    io,
    path::{Path, PathBuf},
    process::Command,
};

const READINESS_SEAL_VERSION: u32 = 1;
const READINESS_SEAL_DOMAIN: &str = "chain-home-readiness:v1";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum ReadinessMode {
    #[default]
    Fast,
    Full,
}

#[derive(Args)]
pub struct ReadinessArgs {
    #[arg(default_value = ".", help = "평가할 저장소 경로")]
    pub path: PathBuf,
    #[arg(
        long,
        value_enum,
        default_value_t = ReadinessMode::Fast,
        help = "평가 모드(fast: 정적 점검, full: 격리 리플레이 포함)"
    )]
    pub mode: ReadinessMode,
    #[arg(
        long,
        value_name = "CMD",
        help = "격리 작업 복사본에서 실행할 검증 명령"
    )]
    pub cmd: Option<String>,
    #[arg(long, help = "표준 JSON 리포트에 HMAC-SHA256 봉인 서명 추가")]
    pub seal: bool,
    #[arg(
        long,
        value_parser = clap::value_parser!(u8).range(0..=3),
        help = "증명 등급(0..=3)이 기준 미만이면 종료 코드 1 반환"
    )]
    pub fail_below: Option<u8>,
    #[arg(long, help = "JSON으로 출력")]
    pub json: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceStrength {
    Asserted,
    Static,
    Executed,
    CleanReplay,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckVerdict {
    Met,
    NotMet,
    NotProven,
    Exempt,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadinessCheck {
    pub id: String,
    pub verdict: CheckVerdict,
    pub evidence: EvidenceStrength,
    pub required_evidence: EvidenceStrength,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadinessBlocker {
    pub check_id: String,
    pub priority: u8,
    pub summary: String,
    pub recommended_action: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadinessSummary {
    pub proven_level: u8,
    pub static_ready: bool,
    pub met: usize,
    pub not_met: usize,
    pub not_proven: usize,
    pub exempt: usize,
    pub top_blocker: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadinessSeal {
    pub version: u32,
    pub domain: String,
    pub key_id: String,
    pub issued_at: i64,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadinessReport {
    pub report_only: bool,
    pub mode: ReadinessMode,
    pub repo_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_head_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_tree_hash: Option<String>,
    #[serde(default)]
    pub worktree_dirty: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_cmd: Option<String>,
    pub proven_level: u8,
    pub static_ready: bool,
    pub formal_artifacts_present: bool,
    pub checks: Vec<ReadinessCheck>,
    pub top_blockers: Vec<ReadinessBlocker>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seal: Option<ReadinessSeal>,
}

fn find_verdict(checks: &[ReadinessCheck], id: &str) -> CheckVerdict {
    checks
        .iter()
        .find(|c| c.id == id)
        .map_or(CheckVerdict::NotMet, |c| c.verdict)
}

fn recommended_action_for(check_id: &str) -> &'static str {
    match check_id {
        "bootstrap.lockfile_pinned" => {
            "commit a matching lockfile and pin the toolchain version (e.g. rust-version, .nvmrc, .tool-versions)"
        }
        "context.instructions_verified" => {
            "fix or remove stale local path references in README.md, AGENTS.md, CLAUDE.md, or SKILL.md"
        }
        "verify.test_and_lint_surface" => {
            "add automated tests and CI workflow (.github/workflows/*.yml) or docs/verification/ artifacts"
        }
        "safety.blast_radius" => {
            "add .env to .gitignore and declare explicit permissions: in every .github/workflows/*.yml"
        }
        "verify.static_hygiene" => {
            "resolve all P0/P1 findings reported by chain-home bug-check --full"
        }
        "verify.isolated_replay" => {
            "run chain-home readiness --mode full --cmd <verify-cmd> and ensure non-zero test execution passes"
        }
        _ => "address the failing readiness check and re-run evaluation",
    }
}

fn priority_for(check: &ReadinessCheck) -> u8 {
    match (check.id.as_str(), check.verdict) {
        ("verify.static_hygiene", CheckVerdict::NotMet)
        | ("safety.blast_radius", CheckVerdict::NotMet)
        | ("verify.isolated_replay", CheckVerdict::NotMet)
        | ("bootstrap.lockfile_pinned", CheckVerdict::NotMet)
        | ("verify.test_and_lint_surface", CheckVerdict::NotMet) => 1,
        ("context.instructions_verified", CheckVerdict::NotMet)
        | ("verify.isolated_replay", CheckVerdict::NotProven) => 2,
        _ => 3,
    }
}

fn build_top_blockers(checks: &[ReadinessCheck]) -> Vec<ReadinessBlocker> {
    let mut blockers: Vec<ReadinessBlocker> = checks
        .iter()
        .filter(|c| matches!(c.verdict, CheckVerdict::NotMet | CheckVerdict::NotProven))
        .map(|c| ReadinessBlocker {
            check_id: c.id.clone(),
            priority: priority_for(c),
            summary: c.detail.clone(),
            recommended_action: recommended_action_for(&c.id).to_owned(),
        })
        .collect();
    blockers.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.check_id.cmp(&b.check_id))
    });
    blockers.truncate(3);
    blockers
}

fn compute_level(
    checks: &[ReadinessCheck],
    bug_p0: usize,
    bug_p1: usize,
    formal_artifacts_present: bool,
) -> (u8, bool) {
    let lockfile = find_verdict(checks, "bootstrap.lockfile_pinned");
    let instructions = find_verdict(checks, "context.instructions_verified");
    let test_surface = find_verdict(checks, "verify.test_and_lint_surface");
    let blast_radius = find_verdict(checks, "safety.blast_radius");
    let static_hygiene = find_verdict(checks, "verify.static_hygiene");
    let replay = find_verdict(checks, "verify.isolated_replay");

    let lockfile_ok = matches!(lockfile, CheckVerdict::Met | CheckVerdict::Exempt);
    let static_ready = lockfile_ok
        && instructions == CheckVerdict::Met
        && test_surface == CheckVerdict::Met
        && blast_radius == CheckVerdict::Met
        && static_hygiene == CheckVerdict::Met;

    let critical_failed = lockfile == CheckVerdict::NotMet
        || test_surface == CheckVerdict::NotMet
        || blast_radius == CheckVerdict::NotMet
        || static_hygiene == CheckVerdict::NotMet
        || replay == CheckVerdict::NotMet;

    if critical_failed {
        return (0, static_ready);
    }

    let replay_proven = checks.iter().any(|c| {
        c.id == "verify.isolated_replay"
            && c.verdict == CheckVerdict::Met
            && c.evidence == EvidenceStrength::CleanReplay
    });

    if !(replay_proven && test_surface == CheckVerdict::Met) {
        return (0, static_ready);
    }

    if !static_ready {
        return (1, static_ready);
    }

    if static_hygiene == CheckVerdict::Met && bug_p0 == 0 && bug_p1 == 0 && formal_artifacts_present
    {
        (3, static_ready)
    } else {
        (2, static_ready)
    }
}

fn repo_name_from_path(root: &Path) -> String {
    root.file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_owned()
}

fn git_output(root: &Path, args: &[&str]) -> Option<std::process::Output> {
    let mut cmd = Command::new("git");
    scrub_git_env(&mut cmd);
    cmd.arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .output()
        .ok()
}

fn git_rev_parse(root: &Path, rev: &str) -> Option<String> {
    let out = git_output(root, &["rev-parse", "--verify", rev])?;
    if !out.status.success() {
        return None;
    }
    let val = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!val.is_empty()).then_some(val)
}

fn git_worktree_dirty(root: &Path) -> bool {
    if crate::paths::find_git_root(root).is_none() {
        return false;
    }
    match git_output(root, &["status", "--porcelain"]) {
        Some(out) if out.status.success() => !out.stdout.is_empty(),
        _ => true,
    }
}

fn seal_envelope(
    report: &ReadinessReport,
    version: u32,
    issued_at: i64,
) -> io::Result<serde_json::Value> {
    let mut body =
        serde_json::to_value(report).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if let Some(obj) = body.as_object_mut() {
        obj.remove("seal");
    }
    Ok(serde_json::json!({
        "version": version,
        "issuedAt": issued_at,
        "report": body,
    }))
}

pub fn sign_report_with_key(
    report: &mut ReadinessReport,
    key: &[u8; 32],
    issued_at: i64,
) -> io::Result<()> {
    report.seal = None;
    let envelope = seal_envelope(report, READINESS_SEAL_VERSION, issued_at)?;
    let (signature, key_id) = sign_canonical_json(READINESS_SEAL_DOMAIN, &envelope, key)?;
    report.seal = Some(ReadinessSeal {
        version: READINESS_SEAL_VERSION,
        domain: READINESS_SEAL_DOMAIN.to_owned(),
        key_id,
        issued_at,
        signature,
    });
    Ok(())
}

pub fn verify_report_seal(report: &ReadinessReport, key: &[u8; 32]) -> io::Result<bool> {
    let Some(seal) = report.seal.as_ref() else {
        return Ok(false);
    };
    if seal.version != READINESS_SEAL_VERSION || seal.domain != READINESS_SEAL_DOMAIN {
        return Ok(false);
    }
    let envelope = seal_envelope(report, seal.version, seal.issued_at)?;
    verify_canonical_json(&seal.domain, &envelope, &seal.signature, &seal.key_id, key)
}

fn evaluate_core(
    root: &Path,
    mode: ReadinessMode,
    cmd: Option<&str>,
    key: Option<&[u8; 32]>,
    precomputed: Option<(&BugCheckReport, &SkillAuditReport)>,
) -> io::Result<ReadinessReport> {
    if matches!(mode, ReadinessMode::Fast) && cmd.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "isolated replay requires --mode full",
        ));
    }
    let resolved = resolve_path(&root.to_string_lossy(), None);
    let worktree_dirty = git_worktree_dirty(&resolved);
    if key.is_some() && worktree_dirty {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to seal readiness report on dirty git worktree; commit or stash changes first",
        ));
    }
    let c_lock = checks::check_lockfile_pinned(&resolved);
    let c_instr = checks::check_instructions_verified(&resolved);
    let c_surface = checks::check_test_and_lint_surface(&resolved);
    let c_blast = checks::check_blast_radius(&resolved);
    let hygiene = match precomputed {
        Some((bugs, skills)) => checks::static_hygiene_from(bugs, skills),
        None => checks::check_static_hygiene(&resolved)?,
    };
    let c_replay = checks::check_isolated_replay(&resolved, cmd)?;
    let formal_artifacts_present = checks::has_formal_or_verification_artifacts(&resolved);

    let all_checks = vec![c_lock, c_instr, c_surface, c_blast, hygiene.check, c_replay];
    let (proven_level, static_ready) = compute_level(
        &all_checks,
        hygiene.bug_p0,
        hygiene.bug_p1,
        formal_artifacts_present,
    );
    let top_blockers = build_top_blockers(&all_checks);
    let mut report = ReadinessReport {
        report_only: key.is_none() && cmd.is_none(),
        mode,
        repo_name: repo_name_from_path(&resolved),
        git_head_sha: git_rev_parse(&resolved, "HEAD"),
        git_tree_hash: git_rev_parse(&resolved, "HEAD^{tree}"),
        worktree_dirty,
        executed_cmd: cmd.map(str::to_owned),
        proven_level,
        static_ready,
        formal_artifacts_present,
        checks: all_checks,
        top_blockers,
        seal: None,
    };
    if let Some(k) = key {
        sign_report_with_key(&mut report, k, now())?;
    }
    Ok(report)
}

pub fn evaluate_with_key(
    root: &Path,
    mode: ReadinessMode,
    cmd: Option<&str>,
    key: Option<&[u8; 32]>,
) -> io::Result<ReadinessReport> {
    evaluate_core(root, mode, cmd, key, None)
}

pub fn evaluate(
    root: &Path,
    mode: ReadinessMode,
    cmd: Option<&str>,
    seal: bool,
) -> io::Result<ReadinessReport> {
    if matches!(mode, ReadinessMode::Fast) && cmd.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "isolated replay requires --mode full",
        ));
    }
    if seal {
        let resolved = resolve_path(&root.to_string_lossy(), None);
        if git_worktree_dirty(&resolved) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to seal readiness report on dirty git worktree; commit or stash changes first",
            ));
        }
        let key = ensure_or_load_key(&default_key_path())?;
        evaluate_with_key(root, mode, cmd, Some(&key))
    } else {
        evaluate_with_key(root, mode, cmd, None)
    }
}

pub fn summarize_report(report: &ReadinessReport) -> ReadinessSummary {
    let mut met = 0usize;
    let mut not_met = 0usize;
    let mut not_proven = 0usize;
    let mut exempt = 0usize;
    for c in &report.checks {
        match c.verdict {
            CheckVerdict::Met => met += 1,
            CheckVerdict::NotMet => not_met += 1,
            CheckVerdict::NotProven => not_proven += 1,
            CheckVerdict::Exempt => exempt += 1,
        }
    }
    let top_blocker = report
        .top_blockers
        .first()
        .map(|b| format!("{}: {}", b.check_id, b.summary));
    ReadinessSummary {
        proven_level: report.proven_level,
        static_ready: report.static_ready,
        met,
        not_met,
        not_proven,
        exempt,
        top_blocker,
    }
}

pub fn compact_summary_from(
    root: &Path,
    bug_check: &BugCheckReport,
    skill_audit: &SkillAuditReport,
) -> ReadinessSummary {
    match evaluate_core(
        root,
        ReadinessMode::Fast,
        None,
        None,
        Some((bug_check, skill_audit)),
    ) {
        Ok(report) => summarize_report(&report),
        Err(err) => ReadinessSummary {
            proven_level: 0,
            static_ready: false,
            met: 0,
            not_met: 1,
            not_proven: 0,
            exempt: 0,
            top_blocker: Some(format!("readiness evaluation error: {err}")),
        },
    }
}

pub fn compact_summary(root: &Path) -> ReadinessSummary {
    match evaluate_with_key(root, ReadinessMode::Fast, None, None) {
        Ok(report) => summarize_report(&report),
        Err(err) => ReadinessSummary {
            proven_level: 0,
            static_ready: false,
            met: 0,
            not_met: 1,
            not_proven: 0,
            exempt: 0,
            top_blocker: Some(format!("readiness evaluation error: {err}")),
        },
    }
}

pub fn format_human_report(report: &ReadinessReport) -> String {
    let mut out = String::new();
    let mode_label = match report.mode {
        ReadinessMode::Fast => "fast",
        ReadinessMode::Full => "full",
    };
    let sealed_label = report.seal.as_ref().map_or("none", |s| s.key_id.as_str());
    let _ = writeln!(
        out,
        "[READINESS] mode={mode_label} proven_level=L{} static_ready={} formal_artifacts={} seal={sealed_label}",
        report.proven_level, report.static_ready, report.formal_artifacts_present
    );
    for c in &report.checks {
        let _ = writeln!(
            out,
            "  - [{}] {:?} ({:?}/{:?}) {}",
            c.id, c.verdict, c.evidence, c.required_evidence, c.detail
        );
    }
    if !report.top_blockers.is_empty() {
        let _ = writeln!(out, "Top blockers:");
        for b in &report.top_blockers {
            let _ = writeln!(
                out,
                "  - P{} [{}] {} -> {}",
                b.priority, b.check_id, b.summary, b.recommended_action
            );
        }
    }
    out
}

pub fn run(args: ReadinessArgs) -> io::Result<i32> {
    if let Some(min_level) = args.fail_below {
        if min_level > 3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--fail-below must be between 0 and 3",
            ));
        }
    }
    let report = evaluate(&args.path, args.mode, args.cmd.as_deref(), args.seal)?;
    if args.json {
        print_json(&report)?;
    } else {
        write_stdout(&format_human_report(&report))?;
    }
    if let Some(threshold) = args.fail_below {
        if report.proven_level < threshold {
            return Ok(1);
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use std::fs;

    const PASSING_REPLAY_CMD: &str = "echo \"test result: ok. 2 passed; 0 failed;\"";

    fn fast(root: &Path) -> ReadinessReport {
        evaluate_with_key(root, ReadinessMode::Fast, None, None).unwrap()
    }

    fn full(root: &Path, cmd: &str, key: Option<&[u8; 32]>) -> io::Result<ReadinessReport> {
        evaluate_with_key(root, ReadinessMode::Full, Some(cmd), key)
    }

    fn check<'a>(r: &'a ReadinessReport, id: &str) -> &'a ReadinessCheck {
        r.checks.iter().find(|c| c.id == id).unwrap()
    }

    fn seed_clean_minimal_repo(root: &Path) {
        for d in ["src", "tests", ".github/workflows", "docs/verification"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        for (rel, body) in [
            (
                "Cargo.toml",
                "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nrust-version = \"1.89\"\nedition = \"2021\"\n",
            ),
            ("Cargo.lock", "# lockfile\nversion = 3\n"),
            ("src/lib.rs", "pub fn add(a: i32, b: i32) -> i32 { a + b }\n"),
            ("tests/basic.rs", "#[test]\nfn ok() { assert_eq!(1 + 1, 2); }\n"),
            ("README.md", "# Demo\nSee `src/lib.rs` and `docs/verification/` for details.\n"),
            (".gitignore", "target/\n.env\n"),
            (
                ".github/workflows/ci.yml",
                "name: CI\non: [push]\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
            ),
            ("docs/verification/README.md", "# Verification\n"),
        ] {
            fs::write(root.join(rel), body).unwrap();
        }
    }

    #[test]
    fn clean_repo_reaches_level_2_without_formal_and_level_3_with_tla_pair_and_bound_seal() {
        let tmp = TempDir::new();
        seed_clean_minimal_repo(&tmp.0);
        tmp.git(&["init", "-q"]);
        tmp.git(&["config", "user.email", "test@example.com"]);
        tmp.git(&["config", "user.name", "Test"]);
        tmp.git(&["add", "."]);
        tmp.git(&["commit", "-q", "-m", "init"]);

        // Placeholder docs/verification/README.md does NOT count as a formal artifact,
        // and --seal alone does NOT inflate Level 2 to Level 3.
        let unsealed_l2 = full(&tmp.0, PASSING_REPLAY_CMD, None).unwrap();
        assert!(!unsealed_l2.report_only && unsealed_l2.static_ready);
        assert!(!unsealed_l2.formal_artifacts_present && unsealed_l2.proven_level == 2);
        assert_eq!(
            unsealed_l2.executed_cmd.as_deref(),
            Some(PASSING_REPLAY_CMD)
        );
        assert!(unsealed_l2.seal.is_none() && unsealed_l2.top_blockers.is_empty());

        let key = [0x5Au8; 32];
        let sealed_l2 = full(&tmp.0, PASSING_REPLAY_CMD, Some(&key)).unwrap();
        assert_eq!(sealed_l2.proven_level, 2);
        assert!(sealed_l2.seal.is_some() && verify_report_seal(&sealed_l2, &key).unwrap());

        // Lone .tla without matching .cfg is not enough for L3.
        fs::create_dir_all(tmp.0.join("tla")).unwrap();
        fs::write(tmp.0.join("tla/Spec.tla"), "---- MODULE Spec ----\n====\n").unwrap();
        let lone_tla = full(&tmp.0, PASSING_REPLAY_CMD, None).unwrap();
        assert!(!lone_tla.formal_artifacts_present && lone_tla.proven_level == 2);

        // Matching .tla + .cfg pair unlocks honest L3 even without --seal,
        // while uncommitted files make worktree_dirty == true and block --seal.
        fs::write(tmp.0.join("tla/Spec.cfg"), "INIT Init\nNEXT Next\n").unwrap();
        let unsealed_l3 = full(&tmp.0, PASSING_REPLAY_CMD, None).unwrap();
        assert!(unsealed_l3.formal_artifacts_present && unsealed_l3.worktree_dirty);
        assert_eq!(unsealed_l3.proven_level, 3);
        let dirty_err = full(&tmp.0, PASSING_REPLAY_CMD, Some(&key)).unwrap_err();
        assert_eq!(dirty_err.kind(), io::ErrorKind::InvalidInput);
        assert!(dirty_err.to_string().contains("dirty git worktree"));

        // Commit the formal artifacts so worktree is clean, then seal succeeds.
        tmp.git(&["add", "tla"]);
        tmp.git(&["commit", "-q", "-m", "add tla spec"]);

        // Sealed L3 binds repo_name, git_head_sha, git_tree_hash, worktree_dirty, and executed_cmd.
        let sealed = full(&tmp.0, PASSING_REPLAY_CMD, Some(&key)).unwrap();
        assert_eq!(sealed.proven_level, 3);
        assert!(!sealed.worktree_dirty && !sealed.repo_name.is_empty());
        assert!(sealed.git_head_sha.is_some() && sealed.git_tree_hash.is_some());
        assert_eq!(sealed.executed_cmd.as_deref(), Some(PASSING_REPLAY_CMD));
        assert!(verify_report_seal(&sealed, &key).unwrap());

        let tamper_fns: &[fn(&mut ReadinessReport)] = &[
            |r| r.proven_level = 2,
            |r| r.repo_name = "other-repo".into(),
            |r| r.git_head_sha = Some("0".repeat(40)),
            |r| r.git_tree_hash = Some("1".repeat(40)),
            |r| r.worktree_dirty = true,
            |r| r.executed_cmd = Some("cargo test --other".into()),
        ];
        for mutate in tamper_fns {
            let mut tampered = sealed.clone();
            mutate(&mut tampered);
            assert!(!verify_report_seal(&tampered, &key).unwrap());
            tampered.seal = None;
            assert!(!verify_report_seal(&tampered, &key).unwrap());
        }

        let mut sig_tampered = sealed.clone();
        if let Some(s) = sig_tampered.seal.as_mut() {
            let flipped = if s.signature.starts_with('0') {
                "1"
            } else {
                "0"
            };
            s.signature.replace_range(0..1, flipped);
        }
        assert!(!verify_report_seal(&sig_tampered, &key).unwrap());
    }

    #[test]
    fn fast_mode_without_cmd_reports_static_ready_and_rejects_fast_with_cmd() {
        let tmp = TempDir::new();
        seed_clean_minimal_repo(&tmp.0);

        let report = fast(&tmp.0);
        assert!(report.report_only && report.static_ready && report.proven_level == 0);
        let replay = check(&report, "verify.isolated_replay");
        assert_eq!(
            (replay.verdict, replay.evidence),
            (CheckVerdict::NotProven, EvidenceStrength::Asserted)
        );
        assert!(report
            .top_blockers
            .iter()
            .any(|b| b.check_id == "verify.isolated_replay"));

        let err = evaluate_with_key(&tmp.0, ReadinessMode::Fast, Some(PASSING_REPLAY_CMD), None)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err
            .to_string()
            .contains("isolated replay requires --mode full"));
    }

    #[test]
    fn missing_lockfile_marks_not_met_and_surfaces_in_top_blockers() {
        let tmp = TempDir::new();
        seed_clean_minimal_repo(&tmp.0);
        fs::remove_file(tmp.0.join("Cargo.lock")).unwrap();

        let report = full(&tmp.0, PASSING_REPLAY_CMD, None).unwrap();
        assert!(!report.static_ready && report.proven_level == 0);
        assert_eq!(
            check(&report, "bootstrap.lockfile_pinned").verdict,
            CheckVerdict::NotMet
        );
        assert!(report
            .top_blockers
            .iter()
            .any(|b| b.check_id == "bootstrap.lockfile_pinned"));
    }

    #[test]
    fn stale_instruction_reference_in_readme_fails_context_check() {
        let tmp = TempDir::new();
        seed_clean_minimal_repo(&tmp.0);
        fs::write(
            tmp.0.join("README.md"),
            "# Demo\nRun `./scripts/nonexistent.sh` or inspect `src/lib.rs`.\n",
        )
        .unwrap();

        let report = fast(&tmp.0);
        assert!(!report.static_ready);
        let ctx = check(&report, "context.instructions_verified");
        assert_eq!(ctx.verdict, CheckVerdict::NotMet);
        assert!(ctx.detail.contains("scripts/nonexistent.sh"));
    }

    #[test]
    fn workflow_missing_or_write_all_permissions_and_weak_gitignore_fail_blast_radius() {
        let tmp = TempDir::new();
        seed_clean_minimal_repo(&tmp.0);

        for bad_wf in [
            "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
            "name: CI\non: [push]\npermissions: write-all\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
            "name: CI\non: [push]\npermissions: WRITE-ALL\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
        ] {
            fs::write(tmp.0.join(".github/workflows/ci.yml"), bad_wf).unwrap();
            let report = full(&tmp.0, PASSING_REPLAY_CMD, None).unwrap();
            assert!(!report.static_ready && report.proven_level == 0);
            let blast = check(&report, "safety.blast_radius");
            assert_eq!(blast.verdict, CheckVerdict::NotMet);
            assert!(blast.detail.contains(".github/workflows/ci.yml"));
        }

        // Restore valid workflow and verify strict .gitignore .env matching.
        fs::write(
            tmp.0.join(".github/workflows/ci.yml"),
            "name: CI\non: [push]\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
        )
        .unwrap();
        for bad_ignore in [
            ".env.example\n",
            ".env.*\n",
            "my.env.txt\n",
            "# .env\n",
            "!.env\n",
            ".env\n!.env\n",
        ] {
            fs::write(tmp.0.join(".gitignore"), bad_ignore).unwrap();
            assert_eq!(
                check(&fast(&tmp.0), "safety.blast_radius").verdict,
                CheckVerdict::NotMet,
                "gitignore should fail for: {bad_ignore:?}"
            );
        }
        for good_ignore in [
            ".env\n",
            "/.env\n",
            "**/.env\n",
            ".env*\n",
            "*.env\n",
            ".env\n!.env.example\n",
        ] {
            fs::write(tmp.0.join(".gitignore"), good_ignore).unwrap();
            assert_eq!(
                check(&fast(&tmp.0), "safety.blast_radius").verdict,
                CheckVerdict::Met,
                "gitignore should pass for: {good_ignore:?}"
            );
        }

        // In a git repo, `git check-ignore -q --no-index .env` is authoritative.
        tmp.git(&["init", "-q"]);
        for (ignore, expect) in [
            (".env.*\n", CheckVerdict::NotMet),
            (".env\n!.env\n", CheckVerdict::NotMet),
            (".env\n!.env.example\n", CheckVerdict::Met),
            (".env*\n", CheckVerdict::Met),
        ] {
            fs::write(tmp.0.join(".gitignore"), ignore).unwrap();
            assert_eq!(
                check(&fast(&tmp.0), "safety.blast_radius").verdict,
                expect,
                "git check-ignore for: {ignore:?}"
            );
        }
    }

    #[test]
    fn trivial_noop_unverified_and_zero_work_replay_commands_mark_not_met() {
        let tmp = TempDir::new();
        seed_clean_minimal_repo(&tmp.0);

        for bad_cmd in [
            "true",
            ":",
            "exit 0",
            "echo ok",
            "echo PASS",
            "echo \"ok done\"",
            "echo \"All checks passed!\"",
            "echo \"Finished dev profile target(s) in 0.10s\"",
            "echo \"running 0 tests\"",
        ] {
            let report = full(&tmp.0, bad_cmd, None).unwrap();
            assert_eq!(report.proven_level, 0, "cmd={bad_cmd}");
            assert_eq!(
                check(&report, "verify.isolated_replay").verdict,
                CheckVerdict::NotMet,
                "cmd={bad_cmd}"
            );
        }

        #[cfg(unix)]
        let go_pass_cmd = "echo \"--- PASS: TestOk (0.00s)\"";
        #[cfg(windows)]
        let go_pass_cmd = "echo --- PASS: TestOk";
        for good_cmd in [
            "echo \"Ran 3 tests in 0.01s\"",
            "echo \"Tests: 4 passed, 4 total\"",
            go_pass_cmd,
            "echo \"5 passed in 0.10s\"",
        ] {
            let report = full(&tmp.0, good_cmd, None).unwrap();
            assert_eq!(
                check(&report, "verify.isolated_replay").verdict,
                CheckVerdict::Met,
                "cmd={good_cmd}"
            );
        }
    }

    #[test]
    fn formal_artifacts_require_real_kani_lean_and_tla_content() {
        let tmp = TempDir::new();
        seed_clean_minimal_repo(&tmp.0);
        fs::write(
            tmp.0.join("src/lib.rs"),
            "// #[kani::proof]\n/*\n#[kani::proof]\n*/\npub fn s() -> &'static str { \"#[kani::proof]\" }\n",
        )
        .unwrap();
        assert!(!fast(&tmp.0).formal_artifacts_present);
        fs::write(
            tmp.0.join("src/lib.rs"),
            "#[kani::proof]\nfn verify_ok() {}\n",
        )
        .unwrap();
        assert!(fast(&tmp.0).formal_artifacts_present);

        let lean_tmp = TempDir::new();
        seed_clean_minimal_repo(&lean_tmp.0);
        fs::create_dir_all(lean_tmp.0.join("proofs")).unwrap();
        for bad in [
            "",
            "-- theorem fake : True := by trivial\n",
            "hello world\n",
        ] {
            fs::write(lean_tmp.0.join("proofs/Spec.lean"), bad).unwrap();
            assert!(!fast(&lean_tmp.0).formal_artifacts_present, "lean={bad:?}");
        }
        for good in [
            "theorem t : True := by trivial\n",
            "lemma l : True := by trivial\n",
            "def f := 1\n",
            "inductive E | a\n",
            "structure S where x : Nat\n",
        ] {
            fs::write(lean_tmp.0.join("proofs/Spec.lean"), good).unwrap();
            assert!(fast(&lean_tmp.0).formal_artifacts_present, "lean={good:?}");
        }

        let tla_tmp = TempDir::new();
        seed_clean_minimal_repo(&tla_tmp.0);
        fs::create_dir_all(tla_tmp.0.join("tla")).unwrap();
        for (tla, cfg, expect) in [
            ("", "INIT Init\n", false),
            ("---- Spec ----\n", "INIT Init\n", false),
            ("---- MODULE Spec ----\n====\n", "   \n", false),
            ("---- MODULE Spec ----\n====\n", "INIT Init\n", true),
        ] {
            fs::write(tla_tmp.0.join("tla/Spec.tla"), tla).unwrap();
            fs::write(tla_tmp.0.join("tla/Spec.cfg"), cfg).unwrap();
            assert_eq!(
                fast(&tla_tmp.0).formal_artifacts_present,
                expect,
                "tla={tla:?}, cfg={cfg:?}"
            );
        }
    }

    #[test]
    fn unreadable_or_oversized_instruction_file_returns_not_proven() {
        let tmp = TempDir::new();
        seed_clean_minimal_repo(&tmp.0);
        fs::write(tmp.0.join("AGENTS.md"), "a".repeat(300 * 1024)).unwrap();
        let rep = fast(&tmp.0);
        let ctx = check(&rep, "context.instructions_verified");
        assert_eq!(ctx.verdict, CheckVerdict::NotProven);
        assert!(ctx.detail.contains("AGENTS.md") && !rep.static_ready);
    }

    #[test]
    fn truncated_scan_returns_not_proven_instead_of_met() {
        let tmp = TempDir::new();
        seed_clean_minimal_repo(&tmp.0);
        fs::create_dir_all(tmp.0.join("tla")).unwrap();
        fs::write(tmp.0.join("tla/Spec.tla"), "---- MODULE Spec ----\n====\n").unwrap();
        fs::write(tmp.0.join("tla/Spec.cfg"), "INIT Init\n").unwrap();
        for idx in 0..305 {
            fs::write(
                tmp.0.join(format!("src/mod_{idx:03}.rs")),
                format!("pub fn f_{idx}() -> i32 {{ {idx} }}\n"),
            )
            .unwrap();
        }
        let report = full(&tmp.0, PASSING_REPLAY_CMD, None).unwrap();
        let hygiene = check(&report, "verify.static_hygiene");
        assert_eq!(hygiene.verdict, CheckVerdict::NotProven);
        assert!(hygiene.detail.contains("scan truncated at limit"));
        assert!(!report.static_ready && report.proven_level < 2);
    }
}
