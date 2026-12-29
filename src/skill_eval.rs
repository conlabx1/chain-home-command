use crate::{
    child_env::{clean_with_credentials, PROVIDER_KEYS},
    config::{load_engine_config, EngineConfig},
    paths::resolve_path,
    pipeline::provider_family,
    quota,
    receipt::read_regular_file_bounded,
    runner::{process, Engines},
    status::{print_json, write_stdout},
};
use clap::Args;
use rand::{rngs::StdRng, Rng, SeedableRng};
use serde::{Deserialize, Serialize};
use std::{
    fmt::Write as _,
    io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

const MAX_INPUT_BYTES: u64 = 512 * 1024;
const MAX_CASES: usize = 50;
const EXEC_TIMEOUT_SEC: u64 = 120;

#[derive(Args)]
pub struct SkillEvalArgs {
    #[arg(long, value_name = "PATH", help = "기준(baseline) 스킬·규칙 파일 경로")]
    pub baseline: PathBuf,
    #[arg(
        long,
        value_name = "PATH",
        conflicts_with = "ablate_line",
        help = "비교할 후보(candidate) 스킬·규칙 파일 경로"
    )]
    pub candidate: Option<PathBuf>,
    #[arg(
        long,
        value_name = "LINE",
        conflicts_with = "candidate",
        help = "1-based 줄 번호를 제거한 후보로 규칙 효용성(ablation) 검증"
    )]
    pub ablate_line: Option<usize>,
    #[arg(long, value_name = "JSON_PATH", help = "평가 케이스 JSON 파일 경로")]
    pub cases: PathBuf,
    #[arg(long, value_name = "ENG", help = "평가 대상 엔진 이름")]
    pub engine: Option<String>,
    #[arg(
        long,
        value_name = "TIER",
        help = "평가 대상 등급(lite|fast|deep|security)"
    )]
    pub tier: Option<String>,
    #[arg(
        long,
        value_name = "ENG",
        help = "블라인드 심사 엔진 이름(이종 벤더 계열 필수)"
    )]
    pub judge_engine: Option<String>,
    #[arg(
        long,
        value_name = "TIER",
        help = "블라인드 심사 등급(이종 벤더 계열 필수)"
    )]
    pub judge_tier: Option<String>,
    #[arg(long, default_value_t = 42, help = "블라인드 슬롯 배정 난수 시드")]
    pub seed: u64,
    #[arg(long, default_value = ".", help = "작업 디렉터리")]
    pub workdir: PathBuf,
    #[arg(long, help = "모델 호출 없이 블라인드 평가 계획만 출력")]
    pub dry_run: bool,
    #[arg(long, help = "JSON으로 출력")]
    pub json: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvalCase {
    pub id: String,
    pub prompt: String,
    #[serde(default)]
    pub rubric: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseEvalOutcome {
    pub id: String,
    pub response_1_slot: String,
    pub response_2_slot: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub winner: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillEvalReport {
    pub verdict: String,
    pub dry_run: bool,
    pub seed: u64,
    pub ablate_mode: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ablated_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ablated_line_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ablation_recommendation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ablation_note_ko: Option<String>,
    pub subject_engine: String,
    pub subject_pool: String,
    pub subject_family: String,
    pub judge_engine: String,
    pub judge_pool: String,
    pub judge_family: String,
    pub baseline_wins: usize,
    pub candidate_wins: usize,
    pub ties: usize,
    pub cases: Vec<CaseEvalOutcome>,
}

fn read_utf8_bounded(path: &Path, label: &str) -> io::Result<String> {
    let bytes = read_regular_file_bounded(path, MAX_INPUT_BYTES, false).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("{label} 읽기 실패 ({}): {e}", path.display()),
        )
    })?;
    String::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("{label} is not UTF-8")))
}

fn ablate_one_based_line(text: &str, one_based: usize) -> io::Result<(String, String)> {
    let lines: Vec<&str> = text.lines().collect();
    if one_based == 0 || one_based > lines.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "--ablate-line {one_based} 범위를 벗어났습니다 (1..={})",
                lines.len()
            ),
        ));
    }
    let removed = lines[one_based - 1].to_owned();
    let mut kept = Vec::with_capacity(lines.len().saturating_sub(1));
    for (idx, line) in lines.iter().enumerate() {
        if idx + 1 != one_based {
            kept.push(*line);
        }
    }
    let mut out = kept.join("\n");
    if text.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    Ok((out, removed))
}

fn load_cases(path: &Path) -> io::Result<Vec<EvalCase>> {
    let raw = read_utf8_bounded(path, "--cases")?;
    let cases: Vec<EvalCase> = serde_json::from_str(&raw).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid --cases JSON: {e}"),
        )
    })?;
    if cases.is_empty() || cases.len() > MAX_CASES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "--cases must contain 1..={MAX_CASES} cases (got {})",
                cases.len()
            ),
        ));
    }
    for (idx, c) in cases.iter().enumerate() {
        if c.id.trim().is_empty() || c.prompt.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("case #{idx} must have non-empty id and prompt"),
            ));
        }
    }
    Ok(cases)
}

struct ResolvedEngine {
    name: String,
    pool: String,
    family: String,
    cfg: EngineConfig,
}

fn pick_from_registry(
    registry: &Engines,
    explicit: Option<&str>,
    tier: Option<&str>,
    avoid_family: Option<&str>,
    fallback_names: &[&str],
) -> io::Result<ResolvedEngine> {
    if let Some(name) = explicit {
        let (canonical, cfg) = registry.resolve(name)?;
        let pool = cfg.effective_pool(canonical);
        return Ok(ResolvedEngine {
            name: canonical.to_owned(),
            family: provider_family(&pool),
            pool,
            cfg: cfg.clone(),
        });
    }
    if let Some(t) = tier {
        quota::validate_tier(t)?;
        for (name, cfg) in &registry.entries {
            if cfg.tier == t && cfg.kind == "cli" {
                let pool = cfg.effective_pool(name);
                let fam = provider_family(&pool);
                if avoid_family.is_none_or(|a| a != fam) {
                    return Ok(ResolvedEngine {
                        name: name.clone(),
                        family: fam,
                        pool,
                        cfg: cfg.clone(),
                    });
                }
            }
        }
    }
    for name in fallback_names {
        if let Ok((canonical, cfg)) = registry.resolve(name) {
            let pool = cfg.effective_pool(canonical);
            let fam = provider_family(&pool);
            if avoid_family.is_none_or(|a| a != fam) {
                return Ok(ResolvedEngine {
                    name: canonical.to_owned(),
                    family: fam,
                    pool,
                    cfg: cfg.clone(),
                });
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "적합한 CLI 평가/심사 엔진을 찾을 수 없습니다",
    ))
}

fn resolve_subject_and_judge(args: &SkillEvalArgs) -> io::Result<(ResolvedEngine, ResolvedEngine)> {
    let registry = Engines::new(&load_engine_config()?)?;
    let subject = pick_from_registry(
        &registry,
        args.engine.as_deref(),
        args.tier.as_deref(),
        None,
        &["codex", "claude", "agy", "gemini"],
    )?;
    let judge = pick_from_registry(
        &registry,
        args.judge_engine.as_deref(),
        args.judge_tier.as_deref(),
        Some(&subject.family),
        &["claude", "codex", "agy", "gemini"],
    )?;
    if subject.family == judge.family {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "심사 엔진({})은 대상 엔진({})과 다른 벤더 계열이어야 합니다 (둘 다 '{}')",
                judge.name, subject.name, subject.family
            ),
        ));
    }
    Ok((subject, judge))
}

fn run_readonly_cli(engine: &ResolvedEngine, workdir: &Path, prompt: &str) -> io::Result<String> {
    if engine.cfg.kind != "cli" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "skill-eval supports CLI engines only (got '{}')",
                engine.cfg.kind
            ),
        ));
    }
    let bin = process::executable(&engine.cfg.command, workdir).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("engine binary '{}' unavailable", engine.cfg.command),
        )
    })?;
    let dir_str = workdir.to_string_lossy();
    let model = engine.cfg.model.as_deref().unwrap_or_default();
    let raw_args: Vec<String> = engine.cfg.args_for("readonly").map(str::to_owned).collect();
    let templated = raw_args.iter().any(|a| a.contains("{prompt}"));
    let mut argv: Vec<String> = raw_args
        .into_iter()
        .map(|arg| {
            arg.replace("{workdir}", &dir_str)
                .replace("{model}", model)
                .replace("{prompt}", prompt)
                .replace("{mode}", "readonly")
        })
        .collect();
    let use_stdin = !templated && engine.cfg.prompt_via != "arg";
    if !templated && !use_stdin {
        argv.push(prompt.to_owned());
    }
    let mut cmd = Command::new(&bin);
    cmd.args(&argv)
        .current_dir(workdir)
        .stdin(if use_stdin {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let allowed: Vec<&str> = PROVIDER_KEYS
        .into_iter()
        .filter(|k| {
            !engine
                .cfg
                .unset_env
                .iter()
                .any(|u| u.eq_ignore_ascii_case(k))
        })
        .collect();
    clean_with_credentials(&mut cmd, &engine.cfg.unset_env, &allowed);
    process::process_group(&mut cmd);
    let mut child = cmd.spawn()?;
    let timeout = Duration::from_secs(engine.cfg.timeout_sec.unwrap_or(EXEC_TIMEOUT_SEC));
    let (code, stdout, stderr) = process::collect_output(
        &mut child,
        use_stdin.then(|| prompt.as_bytes().to_vec()),
        Some(timeout),
    )?;
    if code != 0 {
        let err_tail: String = String::from_utf8_lossy(&stderr).chars().take(300).collect();
        return Err(io::Error::other(format!(
            "engine '{}' exited with {code}: {err_tail}",
            engine.name
        )));
    }
    Ok(String::from_utf8_lossy(&stdout).into_owned())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JudgePick {
    One,
    Two,
    Tie,
}

pub(crate) fn parse_judge_winner(output: &str) -> io::Result<JudgePick> {
    for line in output.lines().rev() {
        let upper = line.trim().to_ascii_uppercase();
        if let Some(rest) = upper.strip_prefix("WINNER:") {
            let token = rest.split_whitespace().next().unwrap_or("");
            match token {
                "1" | "RESPONSE1" => return Ok(JudgePick::One),
                "2" | "RESPONSE2" => return Ok(JudgePick::Two),
                "TIE" | "DRAW" => return Ok(JudgePick::Tie),
                _ => {}
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "judge output missing valid WINNER: line (fail-closed)",
    ))
}

fn build_blinded_judge_prompt(case: &EvalCase, response_1: &str, response_2: &str) -> String {
    format!(
        "You are an independent blinded evaluator. Compare Response 1 and Response 2 strictly on task quality and rubric adherence.\n\
         Task:\n{}\n\n\
         Rubric:\n{}\n\n\
         === Response 1 ===\n{}\n\n\
         === Response 2 ===\n{}\n\n\
         Output one final line in the exact format: WINNER: 1, WINNER: 2, or WINNER: TIE\n",
        case.prompt,
        if case.rubric.trim().is_empty() {
            "Accuracy, completeness, and clarity."
        } else {
            case.rubric.as_str()
        },
        response_1,
        response_2
    )
}

fn build_subject_prompt(skill_text: &str, case_prompt: &str) -> String {
    format!("Follow these instructions:\n\n{skill_text}\n\n---\nTask:\n{case_prompt}\n")
}

fn build_ablation_note(
    ablate_line: Option<usize>,
    dry_run: bool,
    baseline_wins: usize,
) -> (Option<String>, Option<String>) {
    let Some(line_no) = ablate_line else {
        return (None, None);
    };
    if dry_run {
        return (
            None,
            Some(format!(
                "줄 {line_no} 제거(ablation) 드라이런 계획입니다. 실제 실행 시 품질 저하가 없으면 DROP_RULE, 저하가 있으면 KEEP_RULE을 권고합니다."
            )),
        );
    }
    if baseline_wins == 0 {
        (
            Some("DROP_RULE".into()),
            Some(format!(
                "줄 {line_no}를 제거해도 품질 저하가 없었습니다 (DROP_RULE: 불필요 규칙 삭제 권장)."
            )),
        )
    } else {
        (
            Some("KEEP_RULE".into()),
            Some(format!(
                "줄 {line_no}를 제거하자 기준선 대비 회귀({baseline_wins}건)가 발생했습니다 (KEEP_RULE: 규칙 유지 권장)."
            )),
        )
    }
}

fn execute_eval_case(
    subject: &ResolvedEngine,
    judge: &ResolvedEngine,
    workdir: &Path,
    baseline_text: &str,
    candidate_text: &str,
    case: &EvalCase,
    candidate_first: bool,
) -> io::Result<&'static str> {
    let base_out = run_readonly_cli(
        subject,
        workdir,
        &build_subject_prompt(baseline_text, &case.prompt),
    )?;
    let cand_out = run_readonly_cli(
        subject,
        workdir,
        &build_subject_prompt(candidate_text, &case.prompt),
    )?;
    let (resp1, resp2) = if candidate_first {
        (cand_out.as_str(), base_out.as_str())
    } else {
        (base_out.as_str(), cand_out.as_str())
    };
    let judge_prompt = build_blinded_judge_prompt(case, resp1, resp2);
    let judge_out = run_readonly_cli(judge, workdir, &judge_prompt)?;
    let (r1_slot, r2_slot) = if candidate_first {
        ("candidate", "baseline")
    } else {
        ("baseline", "candidate")
    };
    Ok(match parse_judge_winner(&judge_out)? {
        JudgePick::One => r1_slot,
        JudgePick::Two => r2_slot,
        JudgePick::Tie => "tie",
    })
}

pub fn evaluate(args: &SkillEvalArgs) -> io::Result<SkillEvalReport> {
    let baseline_text = read_utf8_bounded(&args.baseline, "--baseline")?;
    let (candidate_text, ablated_line_text) = match (&args.candidate, args.ablate_line) {
        (Some(cand_path), None) => (read_utf8_bounded(cand_path, "--candidate")?, None),
        (None, Some(line_no)) => {
            let (ablated, removed) = ablate_one_based_line(&baseline_text, line_no)?;
            (ablated, Some(removed))
        }
        (None, None) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--candidate 또는 --ablate-line 중 하나를 지정해야 합니다",
            ));
        }
        (Some(_), Some(_)) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--candidate and --ablate-line are mutually exclusive",
            ));
        }
    };
    let cases = load_cases(&args.cases)?;
    let (subject, judge) = resolve_subject_and_judge(args)?;
    let workdir = resolve_path(&args.workdir.to_string_lossy(), None);

    let mut rng = StdRng::seed_from_u64(args.seed);
    let mut outcomes = Vec::with_capacity(cases.len());
    let (mut baseline_wins, mut candidate_wins, mut ties) = (0usize, 0usize, 0usize);

    for case in &cases {
        let candidate_first: bool = rng.gen();
        let (r1_slot, r2_slot) = if candidate_first {
            ("candidate", "baseline")
        } else {
            ("baseline", "candidate")
        };
        let winner = if args.dry_run {
            None
        } else {
            let mapped = execute_eval_case(
                &subject,
                &judge,
                &workdir,
                &baseline_text,
                &candidate_text,
                case,
                candidate_first,
            )?;
            match mapped {
                "baseline" => baseline_wins += 1,
                "candidate" => candidate_wins += 1,
                _ => ties += 1,
            }
            Some(mapped.to_owned())
        };
        outcomes.push(CaseEvalOutcome {
            id: case.id.clone(),
            response_1_slot: r1_slot.into(),
            response_2_slot: r2_slot.into(),
            winner,
        });
    }

    let verdict = if args.dry_run {
        "DRY_RUN"
    } else if candidate_wins > baseline_wins && baseline_wins == 0 {
        "SHIP"
    } else {
        "DROP"
    };
    let (ablation_recommendation, ablation_note_ko) =
        build_ablation_note(args.ablate_line, args.dry_run, baseline_wins);

    Ok(SkillEvalReport {
        verdict: verdict.into(),
        dry_run: args.dry_run,
        seed: args.seed,
        ablate_mode: args.ablate_line.is_some(),
        ablated_line: args.ablate_line,
        ablated_line_text,
        ablation_recommendation,
        ablation_note_ko,
        subject_engine: subject.name,
        subject_pool: subject.pool,
        subject_family: subject.family,
        judge_engine: judge.name,
        judge_pool: judge.pool,
        judge_family: judge.family,
        baseline_wins,
        candidate_wins,
        ties,
        cases: outcomes,
    })
}

pub fn format_human_report(report: &SkillEvalReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "[SKILL-EVAL] verdict={} seed={} subject={}({}) judge={}({}) wins(cand={}, base={}, tie={})",
        report.verdict,
        report.seed,
        report.subject_engine,
        report.subject_family,
        report.judge_engine,
        report.judge_family,
        report.candidate_wins,
        report.baseline_wins,
        report.ties
    );
    if let Some(note) = &report.ablation_note_ko {
        let _ = writeln!(out, "  ablation: {note}");
    }
    for c in &report.cases {
        let win = c.winner.as_deref().unwrap_or("pending");
        let _ = writeln!(
            out,
            "  - case={} R1={} R2={} winner={win}",
            c.id, c.response_1_slot, c.response_2_slot
        );
    }
    out
}

pub fn run(args: SkillEvalArgs) -> io::Result<i32> {
    let report = evaluate(&args)?;
    if args.json {
        print_json(&report)?;
    } else {
        write_stdout(&format_human_report(&report))?;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use std::fs;

    #[test]
    fn dry_run_blinded_plan_is_deterministic_and_enforces_vendor_diversity() {
        let tmp = TempDir::new();
        let base = tmp.0.join("base.md");
        let cand = tmp.0.join("cand.md");
        let cases = tmp.0.join("cases.json");
        fs::write(&base, "line 1\nline 2\nline 3\n").unwrap();
        fs::write(&cand, "line 1\nline 2 improved\n").unwrap();
        fs::write(
            &cases,
            r#"[{"id":"c1","prompt":"p1","rubric":"r1"},{"id":"c2","prompt":"p2","rubric":"r2"}]"#,
        )
        .unwrap();

        let make_args = |judge: &str, ablate: Option<usize>| SkillEvalArgs {
            baseline: base.clone(),
            candidate: ablate.is_none().then(|| cand.clone()),
            ablate_line: ablate,
            cases: cases.clone(),
            engine: Some("codex".into()),
            tier: None,
            judge_engine: Some(judge.into()),
            judge_tier: None,
            seed: 42,
            workdir: tmp.0.clone(),
            dry_run: true,
            json: false,
        };

        let r1 = evaluate(&make_args("claude", None)).unwrap();
        let r2 = evaluate(&make_args("claude", None)).unwrap();
        assert_eq!(r1.verdict, "DRY_RUN");
        assert_eq!(r1.cases, r2.cases);
        assert_ne!(r1.subject_family, r1.judge_family);

        // Same-family judge must fail closed.
        let same_fam = evaluate(&make_args("codex", None));
        assert!(same_fam.is_err());

        // Ablation mode extracts exact 1-based line.
        let ablated = evaluate(&make_args("claude", Some(2))).unwrap();
        assert!(ablated.ablate_mode);
        assert_eq!(ablated.ablated_line, Some(2));
        assert_eq!(ablated.ablated_line_text.as_deref(), Some("line 2"));
    }

    #[test]
    fn blinded_judge_prompt_leaks_no_labels_and_parses_winner() {
        let case = EvalCase {
            id: "c1".into(),
            prompt: "Summarize X".into(),
            rubric: "Clarity".into(),
        };
        let prompt = build_blinded_judge_prompt(&case, "alpha", "beta");
        assert!(!prompt.to_ascii_lowercase().contains("baseline"));
        assert!(!prompt.to_ascii_lowercase().contains("candidate"));
        assert_eq!(
            parse_judge_winner("Analysis...\nWINNER: 1\n").unwrap(),
            JudgePick::One
        );
        assert_eq!(parse_judge_winner("winner: 2").unwrap(), JudgePick::Two);
        assert_eq!(parse_judge_winner("WINNER: TIE").unwrap(), JudgePick::Tie);
        assert!(parse_judge_winner("unclear").is_err());
    }
}
