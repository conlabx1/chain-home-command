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

fn git_rev_parse(root: &Path, rev: &str) -> Option<String> {
    let mut cmd = Command::new("git");
    scrub_git_env(&mut cmd);
    let out = cmd
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "rev-parse",
            "--verify",
            rev,
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let val = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!val.is_empty()).then_some(val)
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

    fn seed_clean_minimal_repo(root: &Path) {
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::create_dir_all(root.join(".github/workflows")).unwrap();
        fs::create_dir_all(root.join("docs/verification")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nrust-version = \"1.89\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(root.join("Cargo.lock"), "# lockfile\nversion = 3\n").unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/basic.rs"),
            "#[test]\nfn ok() { assert_eq!(1 + 1, 2); }\n",
        )
        .unwrap();
        fs::write(
            root.join("README.md"),
            "# Demo\nSee `src/lib.rs` and `docs/verification/` for details.\n",
        )
        .unwrap();
        fs::write(root.join(".gitignore"), "target/\n.env\n").unwrap();
        fs::write(
            root.join(".github/workflows/ci.yml"),
            "name: CI\non: [push]\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
        )
        .unwrap();
        fs::write(root.join("docs/verification/README.md"), "# Verification\n").unwrap();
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
        let unsealed_l2 =
            evaluate_with_key(&tmp.0, ReadinessMode::Full, Some(PASSING_REPLAY_CMD), None).unwrap();
        assert!(!unsealed_l2.report_only);
        assert!(unsealed_l2.static_ready);
        assert!(!unsealed_l2.formal_artifacts_present);
        assert_eq!(unsealed_l2.proven_level, 2);
        assert_eq!(
            unsealed_l2.executed_cmd.as_deref(),
            Some(PASSING_REPLAY_CMD)
        );
        assert!(unsealed_l2.seal.is_none());
        assert!(unsealed_l2.top_blockers.is_empty());

        let key = [0x5Au8; 32];
        let sealed_l2 = evaluate_with_key(
            &tmp.0,
            ReadinessMode::Full,
            Some(PASSING_REPLAY_CMD),
            Some(&key),
        )
        .unwrap();
        assert_eq!(sealed_l2.proven_level, 2);
        assert!(sealed_l2.seal.is_some());
        assert!(verify_report_seal(&sealed_l2, &key).unwrap());

        // Lone .tla without matching .cfg is not enough for L3.
        fs::create_dir_all(tmp.0.join("tla")).unwrap();
        fs::write(tmp.0.join("tla/Spec.tla"), "---- MODULE Spec ----\n====\n").unwrap();
        let lone_tla =
            evaluate_with_key(&tmp.0, ReadinessMode::Full, Some(PASSING_REPLAY_CMD), None).unwrap();
        assert!(!lone_tla.formal_artifacts_present);
        assert_eq!(lone_tla.proven_level, 2);

        // Matching .tla + .cfg pair unlocks honest L3 even without --seal.
        fs::write(tmp.0.join("tla/Spec.cfg"), "INIT Init\nNEXT Next\n").unwrap();
        let unsealed_l3 =
            evaluate_with_key(&tmp.0, ReadinessMode::Full, Some(PASSING_REPLAY_CMD), None).unwrap();
        assert!(unsealed_l3.formal_artifacts_present);
        assert_eq!(unsealed_l3.proven_level, 3);

        // Sealed L3 binds repo_name, git_head_sha, git_tree_hash, and executed_cmd.
        let sealed = evaluate_with_key(
            &tmp.0,
            ReadinessMode::Full,
            Some(PASSING_REPLAY_CMD),
            Some(&key),
        )
        .unwrap();
        assert_eq!(sealed.proven_level, 3);
        assert!(!sealed.repo_name.is_empty());
        assert!(sealed.git_head_sha.is_some());
        assert!(sealed.git_tree_hash.is_some());
        assert_eq!(sealed.executed_cmd.as_deref(), Some(PASSING_REPLAY_CMD));
        assert!(verify_report_seal(&sealed, &key).unwrap());

        for mut tampered in [
            {
                let mut r = sealed.clone();
                r.proven_level = 2;
                r
            },
            {
                let mut r = sealed.clone();
                r.repo_name = "other-repo".into();
                r
            },
            {
                let mut r = sealed.clone();
                r.git_head_sha = Some("0000000000000000000000000000000000000000".into());
                r
            },
            {
                let mut r = sealed.clone();
                r.git_tree_hash = Some("1111111111111111111111111111111111111111".into());
                r
            },
            {
                let mut r = sealed.clone();
                r.executed_cmd = Some("cargo test --other".into());
                r
            },
        ] {
            assert!(!verify_report_seal(&tampered, &key).unwrap());
            tampered.seal = None;
            assert!(!verify_report_seal(&tampered, &key).unwrap());
        }

        let mut sig_tampered = sealed.clone();
        if let Some(s) = sig_tampered.seal.as_mut() {
            let flipped = if s.signature.starts_with('0') {
                '1'
            } else {
                '0'
            };
            s.signature.replace_range(0..1, &flipped.to_string());
        }
        assert!(!verify_report_seal(&sig_tampered, &key).unwrap());
    }

    #[test]
    fn fast_mode_without_cmd_reports_static_ready_and_rejects_fast_with_cmd() {
        let tmp = TempDir::new();
        seed_clean_minimal_repo(&tmp.0);

        let report = evaluate_with_key(&tmp.0, ReadinessMode::Fast, None, None).unwrap();
        assert!(report.report_only);
        assert!(report.static_ready);
        assert_eq!(report.proven_level, 0);
        let replay = report
            .checks
            .iter()
            .find(|c| c.id == "verify.isolated_replay")
            .unwrap();
        assert_eq!(replay.verdict, CheckVerdict::NotProven);
        assert_eq!(replay.evidence, EvidenceStrength::Asserted);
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

        let report =
            evaluate_with_key(&tmp.0, ReadinessMode::Full, Some(PASSING_REPLAY_CMD), None).unwrap();
        assert!(!report.static_ready);
        assert_eq!(report.proven_level, 0);
        let lock = report
            .checks
            .iter()
            .find(|c| c.id == "bootstrap.lockfile_pinned")
            .unwrap();
        assert_eq!(lock.verdict, CheckVerdict::NotMet);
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

        let report = evaluate_with_key(&tmp.0, ReadinessMode::Fast, None, None).unwrap();
        assert!(!report.static_ready);
        let ctx = report
            .checks
            .iter()
            .find(|c| c.id == "context.instructions_verified")
            .unwrap();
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
            let report =
                evaluate_with_key(&tmp.0, ReadinessMode::Full, Some(PASSING_REPLAY_CMD), None)
                    .unwrap();
            assert!(!report.static_ready);
            assert_eq!(report.proven_level, 0);
            let blast = report
                .checks
                .iter()
                .find(|c| c.id == "safety.blast_radius")
                .unwrap();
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
            "my.env.txt\n",
            "# .env\n",
            "!.env\n",
            ".env\n!.env\n",
        ] {
            fs::write(tmp.0.join(".gitignore"), bad_ignore).unwrap();
            let rep = evaluate_with_key(&tmp.0, ReadinessMode::Fast, None, None).unwrap();
            let blast = rep
                .checks
                .iter()
                .find(|c| c.id == "safety.blast_radius")
                .unwrap();
            assert_eq!(
                blast.verdict,
                CheckVerdict::NotMet,
                "gitignore should fail for: {bad_ignore:?}"
            );
        }
        for good_ignore in [
            ".env\n",
            "/.env\n",
            "**/.env\n",
            ".env*\n",
            ".env.*\n",
            "*.env\n",
            ".env\n!.env.example\n",
        ] {
            fs::write(tmp.0.join(".gitignore"), good_ignore).unwrap();
            let rep = evaluate_with_key(&tmp.0, ReadinessMode::Fast, None, None).unwrap();
            let blast = rep
                .checks
                .iter()
                .find(|c| c.id == "safety.blast_radius")
                .unwrap();
            assert_eq!(
                blast.verdict,
                CheckVerdict::Met,
                "gitignore should pass for: {good_ignore:?}"
            );
        }
    }

    #[test]
    fn trivial_noop_unverified_and_zero_work_replay_commands_mark_not_met() {
        let tmp = TempDir::new();
        seed_clean_minimal_repo(&tmp.0);

        for bad_cmd in ["true", ":", "exit 0", "echo ok", "echo \"running 0 tests\""] {
            let report =
                evaluate_with_key(&tmp.0, ReadinessMode::Full, Some(bad_cmd), None).unwrap();
            assert_eq!(report.proven_level, 0, "cmd={bad_cmd}");
            let replay = report
                .checks
                .iter()
                .find(|c| c.id == "verify.isolated_replay")
                .unwrap();
            assert_eq!(replay.verdict, CheckVerdict::NotMet, "cmd={bad_cmd}");
        }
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
        let report =
            evaluate_with_key(&tmp.0, ReadinessMode::Full, Some(PASSING_REPLAY_CMD), None).unwrap();
        let hygiene = report
            .checks
            .iter()
            .find(|c| c.id == "verify.static_hygiene")
            .unwrap();
        assert_eq!(hygiene.verdict, CheckVerdict::NotProven);
        assert!(hygiene.detail.contains("scan truncated at limit"));
        assert!(!report.static_ready);
        assert!(report.proven_level < 2);
    }
}
