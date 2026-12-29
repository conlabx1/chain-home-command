mod blinded;
pub use blinded::{
    build_blinded_plan_from_ranked, select_blinded_plan, BlindedPipelinePlan,
    BlindedReviewerContext, BlindedSlot,
};

use crate::{
    automerge::evaluate_automerge,
    config::{load_config, state_dir_path, ChainHomeConfig},
    paths::{find_git_root, resolve_path},
    policy::matched_human_gates,
    quota,
    receipt::{self, ReceiptKind},
    runner::{
        self,
        attestation::{
            capture_tree_fingerprint, check_attestation_freshness_with_policy, repo_hash,
            AttestationFreshness,
        },
        guard::resolve_excluded_pools,
    },
    static_audit::{evaluate_static_audit, DiffOptions},
    status::{print_json, write_stdout},
    verify::{self, VerifyArgs, VerifyTool},
};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipelineStage {
    Planned,
    Implement,
    DeterministicGate,
    CrossVendorAudit,
    FormalVerify,
    HumanGateWait,
    SignedMergeReady,
    Halted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MergeReceiptPayload {
    pub pipeline_id: String,
    pub repo_hash: String,
    pub tree_hash: String,
    pub exclude_hash: String,
    pub implement_pool: String,
    pub implement_family: String,
    pub audit_pool: String,
    pub audit_family: String,
    pub static_audit_passed: bool,
    pub attestation_fresh: bool,
    pub formal_verify_passed: Option<bool>,
    pub human_gates_required: Vec<String>,
    pub human_gates_approved: Vec<String>,
    pub human_approval_mode: String,
    pub consecutive_empty_rounds: u32,
}

#[derive(Clone, Debug)]
pub struct PipelineEvalInput {
    pub implement_pool: String,
    pub audit_pool: String,
    pub excluded_pools: BTreeSet<String>,
    pub static_audit_passed: bool,
    pub require_attestation: bool,
    pub attestation_fresh: bool,
    pub require_formal_verify: bool,
    pub formal_verify_passed: bool,
    pub required_human_gates: Vec<String>,
    pub approved_human_gates: BTreeSet<String>,
    pub consecutive_empty_rounds: u32,
    pub max_empty_rounds: u32,
    pub require_live_repro: bool,
    pub unverified_findings: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PipelineVerdict {
    pub stage: PipelineStage,
    pub ready: bool,
    pub implement_family: String,
    pub audit_family: String,
    pub missing_human_gates: Vec<String>,
    pub reasons: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CrossVendorPlan {
    pub tier: String,
    pub implement_engine: String,
    pub implement_pool: String,
    pub implement_family: String,
    pub audit_engine: String,
    pub audit_pool: String,
    pub audit_family: String,
    pub max_empty_rounds: u32,
    pub human_gates: Vec<String>,
    pub excluded_pools: Vec<String>,
}

pub fn provider_family(pool: &str) -> String {
    let lower = pool.trim().to_ascii_lowercase();
    if lower == "openai"
        || lower.starts_with("openai-")
        || lower == "codex"
        || lower.starts_with("codex-")
    {
        "openai".into()
    } else if lower == "agy-gemini"
        || lower.starts_with("agy-gemini-")
        || lower == "google"
        || lower.starts_with("google-")
        || lower == "gemini"
        || lower.starts_with("gemini-")
    {
        "google".into()
    } else if lower == "anthropic"
        || lower.starts_with("anthropic-")
        || lower == "claude"
        || lower.starts_with("claude-")
        || lower == "agy-3p"
        || lower.starts_with("agy-3p-")
    {
        "anthropic".into()
    } else {
        lower
    }
}

fn is_pool_excluded(pool: &str, family: &str, excluded: &BTreeSet<String>) -> bool {
    excluded.contains(pool)
        || excluded.iter().any(|ex| {
            let ex_low = ex.trim().to_ascii_lowercase();
            ex_low == family
                || pool.starts_with(&format!("{ex_low}-"))
                || (ex_low == "agy-3p" && family == "anthropic")
                || (ex_low == "agy-gemini" && family == "google")
        })
}

fn validate_pools_and_rounds(
    input: &PipelineEvalInput,
    impl_pool: &str,
    audit_pool: &str,
    impl_family: &str,
    audit_family: &str,
) -> Vec<String> {
    let max_empty = input.max_empty_rounds.clamp(1, 5);
    let mut reasons = Vec::new();
    if input.consecutive_empty_rounds >= max_empty {
        reasons.push(format!(
            "max_empty_rounds_reached ({} >= {})",
            input.consecutive_empty_rounds, max_empty
        ));
    }
    if impl_pool.is_empty() || audit_pool.is_empty() {
        reasons.push("implement and audit pools are required".into());
    }
    if is_pool_excluded(impl_pool, impl_family, &input.excluded_pools) {
        reasons.push(format!("implement pool '{impl_pool}' is excluded"));
    }
    if is_pool_excluded(audit_pool, audit_family, &input.excluded_pools) {
        reasons.push(format!("audit pool '{audit_pool}' is excluded"));
    }
    if !impl_family.is_empty() && impl_family == audit_family {
        reasons.push(format!(
            "cross-vendor audit violation: both pools belong to family '{impl_family}'"
        ));
    }
    reasons
}

fn halted_verdict(
    impl_family: String,
    audit_family: String,
    reasons: Vec<String>,
) -> PipelineVerdict {
    PipelineVerdict {
        stage: PipelineStage::Halted,
        ready: false,
        implement_family: impl_family,
        audit_family,
        missing_human_gates: Vec::new(),
        reasons,
    }
}

pub fn evaluate_pipeline_readiness(input: &PipelineEvalInput) -> PipelineVerdict {
    let impl_pool = input.implement_pool.trim().to_ascii_lowercase();
    let audit_pool = input.audit_pool.trim().to_ascii_lowercase();
    let impl_family = provider_family(&impl_pool);
    let audit_family = provider_family(&audit_pool);
    let halt_reasons =
        validate_pools_and_rounds(input, &impl_pool, &audit_pool, &impl_family, &audit_family);
    if !halt_reasons.is_empty() {
        return halted_verdict(impl_family, audit_family, halt_reasons);
    }
    if input.require_live_repro {
        match input.unverified_findings {
            None => {
                return halted_verdict(
                    impl_family,
                    audit_family,
                    vec!["unverified_findings_count_required_for_live_repro".into()],
                );
            }
            Some(1..) => {
                return halted_verdict(
                    impl_family,
                    audit_family,
                    vec!["unverified_review_findings_without_live_repro".into()],
                );
            }
            Some(0) => (),
        }
    }
    if !input.static_audit_passed {
        return PipelineVerdict {
            stage: PipelineStage::DeterministicGate,
            ready: false,
            implement_family: impl_family,
            audit_family,
            missing_human_gates: Vec::new(),
            reasons: vec!["deterministic static audit failed".into()],
        };
    }
    if input.require_attestation && !input.attestation_fresh {
        return PipelineVerdict {
            stage: PipelineStage::DeterministicGate,
            ready: false,
            implement_family: impl_family,
            audit_family,
            missing_human_gates: Vec::new(),
            reasons: vec!["official fresh signed attestation required".into()],
        };
    }
    if input.require_formal_verify && !input.formal_verify_passed {
        return PipelineVerdict {
            stage: PipelineStage::FormalVerify,
            ready: false,
            implement_family: impl_family,
            audit_family,
            missing_human_gates: Vec::new(),
            reasons: vec!["formal verification failed".into()],
        };
    }
    let missing_human_gates: Vec<String> = input
        .required_human_gates
        .iter()
        .map(|g| g.trim().to_ascii_lowercase())
        .filter(|g| !input.approved_human_gates.contains(g))
        .collect();
    if !missing_human_gates.is_empty() {
        let joined = missing_human_gates.join(", ");
        return PipelineVerdict {
            stage: PipelineStage::HumanGateWait,
            ready: false,
            implement_family: impl_family,
            audit_family,
            missing_human_gates,
            reasons: vec![format!("human gate approval required: {joined}")],
        };
    }
    PipelineVerdict {
        stage: PipelineStage::SignedMergeReady,
        ready: true,
        implement_family: impl_family,
        audit_family,
        missing_human_gates: Vec::new(),
        reasons: Vec::new(),
    }
}

pub fn select_cross_vendor_pair(
    cfg: &ChainHomeConfig,
    dir: &Path,
    tier: &str,
    excluded: &BTreeSet<String>,
) -> io::Result<CrossVendorPlan> {
    quota::validate_tier(tier)?;
    let entries = runner::engine_entries()?;
    let mut rows = runner::engine_list(dir)?;
    let pools = runner::inspect_engine_pools(&state_dir_path(), dir, &mut rows, false, false)?;
    let allowed_pairs: Vec<(&str, &crate::config::EngineConfig)> = entries
        .iter()
        .filter(|(name, e)| {
            let pool = e.effective_pool(name).trim().to_ascii_lowercase();
            let fam = provider_family(&pool);
            !is_pool_excluded(&pool, &fam, excluded)
        })
        .map(|(name, e)| (name.as_str(), e))
        .collect();
    let ranked = quota::select_tier_candidates(tier, "readonly", false, &allowed_pairs, &pools)?;
    let impl_cand = ranked.first().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("no eligible implement engine for tier '{tier}'"),
        )
    })?;
    let impl_family = provider_family(&impl_cand.pool);
    let audit_cand = ranked
        .iter()
        .find(|c| provider_family(&c.pool) != impl_family)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "cross-vendor audit requires an eligible '{tier}' engine distinct from family '{impl_family}'"
                ),
            )
        })?;
    let caps = cfg.policy.capability_for(tier);
    Ok(CrossVendorPlan {
        tier: tier.to_owned(),
        implement_engine: impl_cand.engine.clone(),
        implement_pool: impl_cand.pool.clone(),
        implement_family: impl_family,
        audit_engine: audit_cand.engine.clone(),
        audit_pool: audit_cand.pool.clone(),
        audit_family: provider_family(&audit_cand.pool),
        max_empty_rounds: cfg.policy.clamped_max_empty_rounds(),
        human_gates: caps.require_human_gate,
        excluded_pools: excluded.iter().cloned().collect(),
    })
}

fn parse_porcelain_z(data: &[u8]) -> (Vec<String>, bool) {
    let mut paths = Vec::new();
    let mut has_deletions = false;
    let mut records = data.split(|&b| b == 0).filter(|b| !b.is_empty());
    while let Some(rec) = records.next() {
        if rec.len() <= 3 {
            continue;
        }
        let code = &rec[..2];
        if code.contains(&b'D') {
            has_deletions = true;
        }
        if let Ok(rel) = std::str::from_utf8(&rec[3..]) {
            paths.push(rel.to_owned());
        }
        // Rename/copy emits a second NUL-delimited record containing the full old path.
        if code.contains(&b'R') || code.contains(&b'C') {
            if let Some(old_rec) = records.next() {
                if let Ok(old_rel) = std::str::from_utf8(old_rec) {
                    paths.push(old_rel.to_owned());
                }
            }
        }
    }
    (paths, has_deletions)
}

fn parse_name_status_z(data: &[u8], paths: &mut Vec<String>, has_deletions: &mut bool) {
    let mut records = data.split(|&b| b == 0).filter(|b| !b.is_empty());
    while let Some(status) = records.next() {
        let code = status.first().copied().unwrap_or_default();
        if code == b'D' {
            *has_deletions = true;
        }
        if matches!(code, b'R' | b'C') {
            if let Some(old_p) = records.next().and_then(|b| std::str::from_utf8(b).ok()) {
                paths.push(old_p.to_owned());
            }
            if let Some(new_p) = records.next().and_then(|b| std::str::from_utf8(b).ok()) {
                paths.push(new_p.to_owned());
            }
        } else if let Some(p) = records.next().and_then(|b| std::str::from_utf8(b).ok()) {
            paths.push(p.to_owned());
        }
    }
}

fn changed_paths_for_gates(root: &Path, base: Option<&str>) -> io::Result<(Vec<String>, bool)> {
    let status_out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "status",
            "--porcelain=v1",
            "-z",
            "-uall",
        ])
        .output()?;
    if !status_out.status.success() {
        return Err(io::Error::other(
            "git status failed while checking human gates",
        ));
    }
    let (mut paths, mut has_deletions) = parse_porcelain_z(&status_out.stdout);
    if let Some(base_ref) = base.filter(|s| !s.trim().is_empty()) {
        validate_base_ref(base_ref)?;
        let range = format!("{base_ref}...HEAD");
        let diff_out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args([
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.hooksPath=/dev/null",
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--name-status",
                "-z",
                &range,
                "--",
            ])
            .output()?;
        if !diff_out.status.success() {
            return Err(io::Error::other(format!(
                "git diff {range} failed while checking human gates"
            )));
        }
        parse_name_status_z(&diff_out.stdout, &mut paths, &mut has_deletions);
    }
    Ok((paths, has_deletions))
}

fn validate_base_ref(base_ref: &str) -> io::Result<()> {
    if base_ref.is_empty()
        || base_ref.starts_with('-')
        || base_ref.contains(['\0', '\r', '\n', '='])
        || base_ref.chars().any(char::is_whitespace)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid --base reference",
        ));
    }
    Ok(())
}

fn validate_registered_pool(pool: &str) -> io::Result<()> {
    const BUILTIN_POOLS: [&str; 6] = [
        "openai",
        "agy-gemini",
        "google",
        "anthropic",
        "anthropic-mythos",
        "agy-3p",
    ];
    let lower = pool.trim().to_ascii_lowercase();
    if BUILTIN_POOLS.contains(&lower.as_str()) {
        return Ok(());
    }
    let known = runner::engine_entries()?
        .into_iter()
        .any(|(name, e)| e.effective_pool(&name).eq_ignore_ascii_case(&lower));
    if known {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unregistered provider pool '{pool}'"),
        ))
    }
}

#[derive(Args)]
pub struct PipelineArgs {
    #[command(subcommand)]
    command: PipelineCommand,
}

#[derive(Subcommand)]
enum PipelineCommand {
    #[command(about = "이종 벤더 구현/감사 페어와 휴먼 게이트 계획 계산")]
    Plan {
        #[arg(long, default_value = ".", help = "대상 작업 디렉터리")]
        workdir: PathBuf,
        #[arg(
            long,
            default_value = "deep",
            help = "워커 등급(lite, fast, deep, security)"
        )]
        tier: String,
        #[arg(long = "exclude-pool", help = "제외할 프로바이더 풀(반복 가능)")]
        exclude_pool: Vec<String>,
        #[arg(
            long,
            help = "최대 2개 구현 슬롯 + 2개 블라인드 리뷰어 슬롯 교차 계획 생성"
        )]
        blinded: bool,
        #[arg(long, help = "JSON으로 출력")]
        json: bool,
    },
    #[command(about = "파이프라인 관문 통과 여부를 판정하고 준비 시 서명된 MergeReceipt 발급")]
    Check {
        #[arg(long, default_value = ".", help = "대상 Git 저장소 경로")]
        workdir: PathBuf,
        #[arg(long, default_value = "deep", help = "역량 정책 조회 등급")]
        tier: String,
        #[arg(long, help = "커밋된 변경분 휴먼 게이트 비교 기준 ref")]
        base: Option<String>,
        #[arg(long, help = "구현 단계 프로바이더 풀")]
        impl_pool: String,
        #[arg(long, help = "교차 감사 단계 프로바이더 풀")]
        audit_pool: String,
        #[arg(long = "exclude-pool", help = "제외할 프로바이더 풀(반복 가능)")]
        exclude_pool: Vec<String>,
        #[arg(long, default_value_t = 0, help = "연속 무진전 라운드 수")]
        empty_rounds: u32,
        #[arg(
            long = "approve-gate",
            help = "호출자가 승인 선언한 휴먼 게이트 이름(반복 가능)"
        )]
        approve_gate: Vec<String>,
        #[arg(long, help = "서명된 최신 공식 attestation 필수 여부")]
        require_attestation: bool,
        #[arg(long, help = "형식 검증(chain-home verify --strict) 통과 필수 여부")]
        require_verify: bool,
        #[arg(long, help = "리뷰 지적 사항의 실행 재현(live repro) 검증 필수 여부")]
        require_live_repro: bool,
        #[arg(long, help = "실행 재현이 검증되지 않은 리뷰 지적 건수")]
        unverified_findings: Option<u32>,
        #[arg(long, help = "SignedMergeReady 시 서명된 영수증을 저장할 JSON 경로")]
        emit_receipt: Option<PathBuf>,
        #[arg(long, help = "JSON으로 출력")]
        json: bool,
    },
}

fn run_plan(
    workdir: PathBuf,
    tier: String,
    exclude_pool: Vec<String>,
    blinded: bool,
    json: bool,
) -> io::Result<i32> {
    let dir = resolve_path(&workdir.to_string_lossy(), None);
    let root = find_git_root(&dir);
    let cfg = load_config(root.as_deref())?;
    let project = crate::classifier::registered_match(&dir, None, &cfg)
        .and_then(|(name, _)| cfg.registered_projects.get(name));
    let excluded = resolve_excluded_pools(&cfg, project, &exclude_pool);
    if blinded {
        let plan = select_blinded_plan(&cfg, &dir, &tier, &excluded)?;
        if json {
            print_json(&plan)?;
        } else {
            write_stdout(&blinded::format_blinded_plan(&plan))?;
        }
        return Ok(0);
    }
    let plan = select_cross_vendor_pair(&cfg, &dir, &tier, &excluded)?;
    if json {
        print_json(&plan)?;
    } else {
        write_stdout(&format!(
            "[PIPELINE-PLAN] tier={} impl={} ({}/{}) audit={} ({}/{}) max_empty_rounds={}\n",
            plan.tier,
            plan.implement_engine,
            plan.implement_pool,
            plan.implement_family,
            plan.audit_engine,
            plan.audit_pool,
            plan.audit_family,
            plan.max_empty_rounds
        ))?;
    }
    Ok(0)
}

struct CheckOptions {
    workdir: PathBuf,
    tier: String,
    base: Option<String>,
    impl_pool: String,
    audit_pool: String,
    exclude_pool: Vec<String>,
    empty_rounds: u32,
    approve_gate: Vec<String>,
    require_attestation: bool,
    require_verify: bool,
    require_live_repro: bool,
    unverified_findings: Option<u32>,
    emit_receipt: Option<PathBuf>,
    json: bool,
}

struct MergeReceiptContext<'a> {
    root: &'a Path,
    opts: &'a CheckOptions,
    verdict: &'a PipelineVerdict,
    static_audit_passed: bool,
    attestation_fresh: bool,
    formal_verify_result: Option<bool>,
    required_human_gates: Vec<String>,
    approved_human_gates: BTreeSet<String>,
    key_path: &'a Path,
}

fn maybe_emit_merge_receipt(
    out_path: Option<PathBuf>,
    ctx: MergeReceiptContext<'_>,
) -> io::Result<()> {
    let Some(path) = out_path.filter(|_| ctx.verdict.ready) else {
        return Ok(());
    };
    let fp = capture_tree_fingerprint(ctx.root)?;
    let approval_mode = if ctx.required_human_gates.is_empty() {
        "none"
    } else {
        "cli_attested"
    };
    let payload = MergeReceiptPayload {
        pipeline_id: format!("PIPE-{:08x}", rand::random::<u32>()),
        repo_hash: repo_hash(ctx.root),
        tree_hash: fp.tree_hash,
        exclude_hash: fp.exclude_hash,
        implement_pool: ctx.opts.impl_pool.clone(),
        implement_family: ctx.verdict.implement_family.clone(),
        audit_pool: ctx.opts.audit_pool.clone(),
        audit_family: ctx.verdict.audit_family.clone(),
        static_audit_passed: ctx.static_audit_passed,
        attestation_fresh: ctx.attestation_fresh,
        formal_verify_passed: ctx.formal_verify_result,
        human_gates_required: ctx.required_human_gates,
        human_gates_approved: ctx.approved_human_gates.into_iter().collect(),
        human_approval_mode: approval_mode.into(),
        consecutive_empty_rounds: ctx.opts.empty_rounds,
    };
    receipt::save_signed_receipt(&path, ReceiptKind::MergeReceipt, payload, ctx.key_path)?;
    Ok(())
}

fn run_check(opts: CheckOptions) -> io::Result<i32> {
    validate_registered_pool(&opts.impl_pool)?;
    validate_registered_pool(&opts.audit_pool)?;
    let dir = resolve_path(&opts.workdir.to_string_lossy(), None);
    let root = find_git_root(&dir).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "pipeline check requires a git repository",
        )
    })?;
    let cfg = load_config(Some(&root))?;
    let project = crate::classifier::registered_match(&dir, None, &cfg)
        .and_then(|(name, _)| cfg.registered_projects.get(name));
    let excluded = resolve_excluded_pools(&cfg, project, &opts.exclude_pool);
    let diff_opts = DiffOptions {
        base_ref: opts.base.clone(),
        cached: false,
    };
    let static_audit = evaluate_static_audit(&root, &diff_opts, &cfg.static_audit)?;
    let auto = evaluate_automerge(&root, &diff_opts, &cfg)?;
    let (changed, git_deletions) = changed_paths_for_gates(&root, opts.base.as_deref())?;
    let caps = cfg.policy.capability_for(&opts.tier);
    let required_human_gates =
        matched_human_gates(&caps, &changed, git_deletions || auto.deleted_files > 0);
    let approved_human_gates: BTreeSet<String> = opts
        .approve_gate
        .iter()
        .map(|s| s.trim().replace('\\', "/").to_lowercase())
        .collect();
    let verify_cmd = project.and_then(|p| p.verify_cmd.as_deref());
    let key_path = receipt::default_key_path();
    let require_signed = opts.require_attestation || cfg.policy.require_signed_receipts;
    let att_status = check_attestation_freshness_with_policy(
        &state_dir_path(),
        Some(&key_path),
        &root,
        verify_cmd,
        require_signed,
    )?;
    let attestation_fresh = matches!(att_status, AttestationFreshness::FreshOfficial);
    let formal_verify_result = if opts.require_verify {
        Some(
            verify::evaluate(&VerifyArgs {
                path: root.clone(),
                tool: VerifyTool::Auto,
                strict: true,
                json: false,
            })?
            .passed,
        )
    } else {
        None
    };
    let verdict = evaluate_pipeline_readiness(&PipelineEvalInput {
        implement_pool: opts.impl_pool.clone(),
        audit_pool: opts.audit_pool.clone(),
        excluded_pools: excluded,
        static_audit_passed: static_audit.passed,
        require_attestation: require_signed,
        attestation_fresh,
        require_formal_verify: opts.require_verify,
        formal_verify_passed: formal_verify_result.unwrap_or(false),
        required_human_gates: required_human_gates.clone(),
        approved_human_gates: approved_human_gates.clone(),
        consecutive_empty_rounds: opts.empty_rounds,
        max_empty_rounds: cfg.policy.clamped_max_empty_rounds(),
        require_live_repro: opts.require_live_repro,
        unverified_findings: opts.unverified_findings,
    });
    maybe_emit_merge_receipt(
        opts.emit_receipt.clone(),
        MergeReceiptContext {
            root: &root,
            opts: &opts,
            verdict: &verdict,
            static_audit_passed: static_audit.passed,
            attestation_fresh,
            formal_verify_result,
            required_human_gates,
            approved_human_gates,
            key_path: &key_path,
        },
    )?;
    if opts.json {
        print_json(&verdict)?;
    } else {
        let mut text = format!(
            "[PIPELINE-CHECK] stage={:?} ready={} impl_family={} audit_family={}\n",
            verdict.stage, verdict.ready, verdict.implement_family, verdict.audit_family
        );
        for reason in &verdict.reasons {
            text.push_str(&format!("- {reason}\n"));
        }
        write_stdout(&text)?;
    }
    Ok(if verdict.ready { 0 } else { 1 })
}

pub fn run(args: PipelineArgs) -> io::Result<i32> {
    match args.command {
        PipelineCommand::Plan {
            workdir,
            tier,
            exclude_pool,
            blinded,
            json,
        } => run_plan(workdir, tier, exclude_pool, blinded, json),
        PipelineCommand::Check {
            workdir,
            tier,
            base,
            impl_pool,
            audit_pool,
            exclude_pool,
            empty_rounds,
            approve_gate,
            require_attestation,
            require_verify,
            require_live_repro,
            unverified_findings,
            emit_receipt,
            json,
        } => run_check(CheckOptions {
            workdir,
            tier,
            base,
            impl_pool,
            audit_pool,
            exclude_pool,
            empty_rounds,
            approve_gate,
            require_attestation,
            require_verify,
            require_live_repro,
            unverified_findings,
            emit_receipt,
            json,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_input() -> PipelineEvalInput {
        PipelineEvalInput {
            implement_pool: "openai".into(),
            audit_pool: "agy-gemini".into(),
            excluded_pools: BTreeSet::new(),
            static_audit_passed: true,
            require_attestation: true,
            attestation_fresh: true,
            require_formal_verify: true,
            formal_verify_passed: true,
            required_human_gates: Vec::new(),
            approved_human_gates: BTreeSet::new(),
            consecutive_empty_rounds: 0,
            max_empty_rounds: 2,
            require_live_repro: false,
            unverified_findings: None,
        }
    }

    #[test]
    fn enforces_cross_vendor_diversity_aliases_and_exclusions() {
        for (p1, p2) in [
            ("anthropic", "agy-3p"),
            ("agy-3p-alt", "claude-sonnet"),
            ("agy-gemini-pro", "gemini"),
            ("codex-fast", "openai"),
        ] {
            let mut same = base_input();
            same.implement_pool = p1.into();
            same.audit_pool = p2.into();
            assert_eq!(
                evaluate_pipeline_readiness(&same).stage,
                PipelineStage::Halted
            );
        }
        let mut excl = base_input();
        excl.excluded_pools.insert("agy-gemini".into());
        excl.audit_pool = "google-pro".into();
        assert_eq!(
            evaluate_pipeline_readiness(&excl).stage,
            PipelineStage::Halted
        );
    }

    #[test]
    fn parses_porcelain_z_rename_records_without_slicing_old_path() {
        let data = b"R  src/new.rs\0src/auth/login.rs\0";
        let (paths, deleted) = parse_porcelain_z(data);
        assert!(!deleted);
        assert_eq!(paths, vec!["src/new.rs", "src/auth/login.rs"]);
    }

    #[test]
    fn enforces_empty_round_stop_and_human_gates() {
        let mut stalled = base_input();
        stalled.consecutive_empty_rounds = 2;
        assert_eq!(
            evaluate_pipeline_readiness(&stalled).stage,
            PipelineStage::Halted
        );

        let mut gated = base_input();
        gated.required_human_gates = vec!["billing".into(), "delete".into()];
        let wait = evaluate_pipeline_readiness(&gated);
        assert_eq!(wait.stage, PipelineStage::HumanGateWait);
        assert_eq!(wait.missing_human_gates, vec!["billing", "delete"]);

        gated.approved_human_gates.insert("billing".into());
        gated.approved_human_gates.insert("delete".into());
        let ok = evaluate_pipeline_readiness(&gated);
        assert_eq!(ok.stage, PipelineStage::SignedMergeReady);
        assert!(ok.ready);
    }

    #[test]
    fn rejects_option_injection_base_ref_and_unregistered_pool() {
        assert!(validate_base_ref("--output=/tmp/evil").is_err());
        assert!(validate_base_ref("main --exec=id").is_err());
        assert!(validate_base_ref("origin/main").is_ok());
        assert!(validate_registered_pool("unregistered-fake-pool").is_err());
        assert!(validate_registered_pool("openai").is_ok());
    }

    #[test]
    fn blinded_plan_omits_builder_identity_and_forbids_self_review() {
        let cfg = ChainHomeConfig::default();
        let make_cand = |engine: &str, pool: &str| quota::TierCandidate {
            boosted: false,
            boost_bonus: 0.0,
            engine: engine.into(),
            pool: pool.into(),
            remaining_percent: Some(80.0),
            in_cooldown: false,
            pace_status: String::new(),
            pace_adjustment: 0.0,
        };
        let ranked = vec![
            make_cand("codex", "openai"),
            make_cand("codex-2", "openai"),
            make_cand("agy-deep", "agy-gemini"),
            make_cand("claude-opus", "anthropic"),
        ];
        let plan = build_blinded_plan_from_ranked(&cfg, "deep", &ranked, &BTreeSet::new()).unwrap();
        assert!(plan.blinded);
        assert!(plan.self_review_forbidden);
        assert!(plan.require_live_repro);
        assert_eq!(plan.max_review_rounds, 2);
        assert_eq!(plan.builders.len(), 2);
        assert_eq!(plan.reviewers.len(), 2);
        let b_fams: BTreeSet<&str> = plan.builders.iter().map(|b| b.family.as_str()).collect();
        for rev in &plan.reviewers {
            assert!(!b_fams.contains(rev.family.as_str()));
        }
        let ctx_json = serde_json::to_string(&plan.blinded_reviewer_context).unwrap();
        assert!(!ctx_json.contains("implementEngine"));
        assert!(!ctx_json.contains("implementModel"));
        assert!(!ctx_json.contains("codex"));
    }

    #[test]
    fn require_live_repro_halts_on_unverified_findings() {
        let mut missing = base_input();
        missing.require_live_repro = true;
        missing.unverified_findings = None;
        let missing_v = evaluate_pipeline_readiness(&missing);
        assert_eq!(missing_v.stage, PipelineStage::Halted);
        assert!(missing_v
            .reasons
            .iter()
            .any(|r| r == "unverified_findings_count_required_for_live_repro"));

        let mut unverified = base_input();
        unverified.require_live_repro = true;
        unverified.unverified_findings = Some(2);
        let verdict = evaluate_pipeline_readiness(&unverified);
        assert_eq!(verdict.stage, PipelineStage::Halted);
        assert!(!verdict.ready);
        assert!(verdict
            .reasons
            .iter()
            .any(|r| r == "unverified_review_findings_without_live_repro"));

        unverified.unverified_findings = Some(0);
        let ok = evaluate_pipeline_readiness(&unverified);
        assert_eq!(ok.stage, PipelineStage::SignedMergeReady);
        assert!(ok.ready);
    }
}
