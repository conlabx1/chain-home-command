mod blinded;
pub mod evidence;
pub use blinded::{
    build_blinded_plan_from_ranked, select_blinded_plan, BlindedPipelinePlan,
    BlindedReviewerContext, BlindedSlot,
};
pub use evidence::{
    approve_human_gate, resolve_effective_base, sanitize_gate_filename, verify_ledger_runs,
    verify_signed_human_approvals, EffectiveBase, HumanApprovalPayload, VerifiedRunEvidence,
    HUMAN_APPROVAL_TTL_SEC,
};

use crate::{
    config::{load_config, state_dir_path, ChainHomeConfig},
    paths::{find_git_root, resolve_path},
    quota,
    runner::{self, guard::resolve_excluded_pools},
    status::{print_json, write_stdout},
};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io,
    path::{Path, PathBuf},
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impl_run_id: Option<String>,
    pub audit_pool: String,
    pub audit_family: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_run_id: Option<String>,
    pub static_audit_passed: bool,
    pub attestation_fresh: bool,
    pub formal_verify_passed: Option<bool>,
    pub human_gates_required: Vec<String>,
    pub human_gates_approved: Vec<String>,
    pub human_approval_mode: String,
    pub consecutive_empty_rounds: u32,
}

#[derive(Clone, Debug, Default)]
pub struct PipelineEvidenceInput {
    pub base_missing: bool,
    pub base_reason: Option<String>,
    pub impl_run_verified: bool,
    pub audit_run_verified: bool,
    pub impl_model: Option<String>,
    pub audit_model: Option<String>,
    pub audit_evidence_reasons: Vec<String>,
    pub unverified_approved_gates: BTreeSet<String>,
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

fn is_multi_vendor_proxy_pool(pool_lower: &str) -> bool {
    matches!(
        pool_lower,
        "agy-3p" | "openrouter" | "litellm" | "proxy" | "bedrock" | "vertex"
    ) || pool_lower.starts_with("agy-3p-")
        || pool_lower.starts_with("openrouter-")
        || pool_lower.starts_with("litellm-")
        || pool_lower.starts_with("proxy-")
        || pool_lower.starts_with("bedrock-")
        || pool_lower.starts_with("vertex-")
}

fn classify_model_family(model: &str) -> Option<&'static str> {
    let lower = model.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let tail = lower.rsplit('/').next().unwrap_or(&lower);
    if tail.starts_with("gpt-")
        || tail.starts_with("o1")
        || tail.starts_with("o3")
        || tail.starts_with("o4")
        || tail.starts_with("codex")
        || lower.starts_with("openai/")
    {
        Some("openai")
    } else if tail.starts_with("claude-")
        || tail == "claude"
        || tail.starts_with("sonnet")
        || tail.starts_with("opus")
        || tail.starts_with("haiku")
        || tail.starts_with("mythos")
        || lower.starts_with("anthropic/")
    {
        Some("anthropic")
    } else if tail.starts_with("gemini-")
        || tail == "gemini"
        || tail.starts_with("gemini ")
        || tail.starts_with("helium")
        || tail.starts_with("neon")
        || tail.starts_with("hydrogen")
        || tail.starts_with("carbon")
        || lower.starts_with("google/")
    {
        Some("google")
    } else {
        None
    }
}

pub fn effective_model_family(pool: &str, model: &str) -> String {
    let lower = pool.trim().to_ascii_lowercase();
    if is_multi_vendor_proxy_pool(&lower) {
        if let Some(fam) = classify_model_family(model) {
            return fam.into();
        }
    }
    provider_family(&lower)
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
    evaluate_pipeline_readiness_with_evidence(input, &PipelineEvidenceInput::default())
}

pub fn evaluate_pipeline_readiness_with_evidence(
    input: &PipelineEvalInput,
    evidence: &PipelineEvidenceInput,
) -> PipelineVerdict {
    let impl_pool = input.implement_pool.trim().to_ascii_lowercase();
    let audit_pool = input.audit_pool.trim().to_ascii_lowercase();
    let impl_family = match evidence.impl_model.as_deref() {
        Some(m) if !m.trim().is_empty() => effective_model_family(&impl_pool, m),
        _ => provider_family(&impl_pool),
    };
    let audit_family = match evidence.audit_model.as_deref() {
        Some(m) if !m.trim().is_empty() => effective_model_family(&audit_pool, m),
        _ => provider_family(&audit_pool),
    };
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
    if evidence.base_missing {
        let reason = evidence.base_reason.clone().unwrap_or_else(|| {
            "base_ref_required: clean working tree cannot certify committed changes without --base"
                .into()
        });
        return PipelineVerdict {
            stage: PipelineStage::DeterministicGate,
            ready: false,
            implement_family: impl_family,
            audit_family,
            missing_human_gates: Vec::new(),
            reasons: vec![reason],
        };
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
    if !(evidence.impl_run_verified && evidence.audit_run_verified) {
        let reasons = if evidence.audit_evidence_reasons.is_empty() {
            let mut defaults = Vec::new();
            if !evidence.impl_run_verified {
                defaults.push("unverified_impl_run: no matching ledger impl run found".into());
            }
            if !evidence.audit_run_verified {
                defaults.push(
                    "unverified_cross_vendor_audit: no matching ledger audit run found".into(),
                );
            }
            defaults
        } else {
            evidence.audit_evidence_reasons.clone()
        };
        return PipelineVerdict {
            stage: PipelineStage::CrossVendorAudit,
            ready: false,
            implement_family: impl_family,
            audit_family,
            missing_human_gates: Vec::new(),
            reasons,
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
        .map(|g| evidence::normalize_gate(g))
        .filter(|g| !input.approved_human_gates.contains(g))
        .collect();
    if !missing_human_gates.is_empty() {
        let mut reasons = Vec::new();
        if missing_human_gates
            .iter()
            .any(|g| evidence.unverified_approved_gates.contains(g))
        {
            reasons.push("human_gate_approval_unverified: run chain-home pipeline approve".into());
        } else {
            let joined = missing_human_gates.join(", ");
            reasons.push(format!("human gate approval required: {joined}"));
        }
        return PipelineVerdict {
            stage: PipelineStage::HumanGateWait,
            ready: false,
            implement_family: impl_family,
            audit_family,
            missing_human_gates,
            reasons,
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
    let ranked = quota::select_tier_candidates(tier, &allowed_pairs, &pools)?;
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

pub(super) fn validate_base_ref(base_ref: &str) -> io::Result<()> {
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

pub(super) fn validate_registered_pool(pool: &str) -> io::Result<()> {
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
    #[command(
        about = "현재 작업 트리 지문에 묶인 서명된 휴먼 게이트 승인 영수증 발급(워커 내부 실행 차단)"
    )]
    Approve {
        #[arg(long, default_value = ".", help = "대상 Git 저장소 경로")]
        workdir: PathBuf,
        #[arg(long, help = "승인할 휴먼 게이트 이름(예: auth, billing, delete)")]
        gate: String,
        #[arg(long, help = "승인 사유 메모")]
        reason: Option<String>,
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
        #[arg(
            long,
            value_name = "ID",
            help = "구현 단계 장부 실행 ID(지정 시 정확한 runId와 풀 일치 검증)"
        )]
        impl_run_id: Option<String>,
        #[arg(
            long,
            value_name = "ID",
            help = "교차 감사 단계 장부 실행 ID(지정 시 정확한 runId와 풀 일치 검증)"
        )]
        audit_run_id: Option<String>,
        #[arg(long = "exclude-pool", help = "제외할 프로바이더 풀(반복 가능)")]
        exclude_pool: Vec<String>,
        #[arg(long, default_value_t = 0, help = "연속 무진전 라운드 수")]
        empty_rounds: u32,
        #[arg(
            long = "approve-gate",
            help = "레거시 플래그(서명된 pipeline approve 영수증 없이는 승인 불가)"
        )]
        approve_gate: Vec<String>,
        #[arg(
            long,
            help = "서명된 최신 공식 attestation 필수 여부(기본 활성화, 호환용 플래그)"
        )]
        require_attestation: bool,
        #[arg(
            long,
            conflicts_with = "require_attestation",
            help = "서명된 최신 공식 attestation 검증을 명시적으로 건너뜀"
        )]
        allow_unattested: bool,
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

pub(super) struct CheckOptions {
    pub workdir: PathBuf,
    pub tier: String,
    pub base: Option<String>,
    pub impl_pool: String,
    pub audit_pool: String,
    pub impl_run_id: Option<String>,
    pub audit_run_id: Option<String>,
    pub exclude_pool: Vec<String>,
    pub empty_rounds: u32,
    pub approve_gate: Vec<String>,
    pub require_attestation: bool,
    pub require_verify: bool,
    pub require_live_repro: bool,
    pub unverified_findings: Option<u32>,
    pub emit_receipt: Option<PathBuf>,
    pub json: bool,
}

pub(super) fn print_verdict(verdict: &PipelineVerdict, json: bool) -> io::Result<()> {
    if json {
        print_json(verdict)?;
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
    Ok(())
}

fn run_approve(
    workdir: PathBuf,
    gate: String,
    reason: Option<String>,
    json: bool,
) -> io::Result<i32> {
    let dir = resolve_path(&workdir.to_string_lossy(), None);
    let root = find_git_root(&dir).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "pipeline approve requires a git repository",
        )
    })?;
    let (path, receipt) = approve_human_gate(
        &state_dir_path(),
        &crate::receipt::default_key_path(),
        &root,
        &gate,
        reason.as_deref(),
    )?;
    if json {
        print_json(&serde_json::json!({ "approved": true, "path": path, "receipt": receipt }))?;
    } else {
        write_stdout(&format!(
            "[PIPELINE-APPROVE] gate={} tree={} key_id={} -> {}\n",
            receipt.payload.gate,
            receipt.payload.tree_hash,
            receipt.key_id,
            path.display()
        ))?;
    }
    Ok(0)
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
        PipelineCommand::Approve {
            workdir,
            gate,
            reason,
            json,
        } => run_approve(workdir, gate, reason, json),
        PipelineCommand::Check {
            workdir,
            tier,
            base,
            impl_pool,
            audit_pool,
            impl_run_id,
            audit_run_id,
            exclude_pool,
            empty_rounds,
            approve_gate,
            require_attestation: _,
            allow_unattested,
            require_verify,
            require_live_repro,
            unverified_findings,
            emit_receipt,
            json,
        } => evidence::run_check(CheckOptions {
            workdir,
            tier,
            base,
            impl_pool,
            audit_pool,
            impl_run_id,
            audit_run_id,
            exclude_pool,
            empty_rounds,
            approve_gate,
            require_attestation: !allow_unattested,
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

    fn verified_evidence() -> PipelineEvidenceInput {
        PipelineEvidenceInput {
            impl_run_verified: true,
            audit_run_verified: true,
            ..Default::default()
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
                evaluate_pipeline_readiness_with_evidence(&same, &verified_evidence()).stage,
                PipelineStage::Halted
            );
        }
        let mut excl = base_input();
        excl.excluded_pools.insert("agy-gemini".into());
        excl.audit_pool = "google-pro".into();
        assert_eq!(
            evaluate_pipeline_readiness_with_evidence(&excl, &verified_evidence()).stage,
            PipelineStage::Halted
        );
    }

    #[test]
    fn fails_closed_without_verified_ledger_audit_run() {
        let verdict = evaluate_pipeline_readiness(&base_input());
        assert_eq!(verdict.stage, PipelineStage::CrossVendorAudit);
        assert!(!verdict.ready);
        assert!(verdict
            .reasons
            .iter()
            .any(|r| r == "unverified_cross_vendor_audit: no matching ledger audit run found"));
    }

    #[test]
    fn parses_porcelain_z_rename_records_without_slicing_old_path() {
        let data = b"R  src/new.rs\0src/auth/login.rs\0";
        let (paths, deleted) = evidence::parse_porcelain_z(data).unwrap();
        assert!(!deleted);
        assert_eq!(paths, vec!["src/new.rs", "src/auth/login.rs"]);

        let bad = b"M  src/\xffinvalid.rs\0";
        let err = evidence::parse_porcelain_z(bad).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn effective_model_family_classifies_multi_vendor_proxy_models() {
        assert_eq!(effective_model_family("agy-3p", "gpt-5.4"), "openai");
        assert_eq!(effective_model_family("agy-3p", "o3-mini"), "openai");
        assert_eq!(effective_model_family("agy-3p", "o4-mini"), "openai");
        assert_eq!(effective_model_family("agy-3p", "codex-mini"), "openai");
        assert_eq!(
            effective_model_family("agy-3p", "claude-sonnet-4-6"),
            "anthropic"
        );
        assert_eq!(effective_model_family("agy-3p", "mythos-1"), "anthropic");
        assert_eq!(effective_model_family("agy-3p", "gemini-3-pro"), "google");
        assert_eq!(effective_model_family("agy-3p", "neon-high"), "google");
        assert_eq!(effective_model_family("agy-3p", ""), "anthropic");
        assert_eq!(effective_model_family("openai", "gpt-5.4"), "openai");

        let mut same = base_input();
        same.implement_pool = "openai".into();
        same.audit_pool = "agy-3p".into();
        let mut ev = verified_evidence();
        ev.impl_model = Some("gpt-5.4".into());
        ev.audit_model = Some("gpt-5.4".into());
        assert_eq!(
            evaluate_pipeline_readiness_with_evidence(&same, &ev).stage,
            PipelineStage::Halted
        );

        ev.audit_model = Some("claude-sonnet-4-6".into());
        assert_eq!(
            evaluate_pipeline_readiness_with_evidence(&same, &ev).stage,
            PipelineStage::SignedMergeReady
        );
    }

    #[test]
    fn enforces_empty_round_stop_and_human_gates() {
        let mut stalled = base_input();
        stalled.consecutive_empty_rounds = 2;
        assert_eq!(
            evaluate_pipeline_readiness_with_evidence(&stalled, &verified_evidence()).stage,
            PipelineStage::Halted
        );

        let mut gated = base_input();
        gated.required_human_gates = vec!["billing".into(), "delete".into()];
        let wait = evaluate_pipeline_readiness_with_evidence(&gated, &verified_evidence());
        assert_eq!(wait.stage, PipelineStage::HumanGateWait);
        assert_eq!(wait.missing_human_gates, vec!["billing", "delete"]);

        let mut unverified_ev = verified_evidence();
        unverified_ev
            .unverified_approved_gates
            .insert("billing".into());
        let unverified_wait = evaluate_pipeline_readiness_with_evidence(&gated, &unverified_ev);
        assert_eq!(unverified_wait.stage, PipelineStage::HumanGateWait);
        assert!(unverified_wait
            .reasons
            .iter()
            .any(|r| r == "human_gate_approval_unverified: run chain-home pipeline approve"));

        gated.approved_human_gates.insert("billing".into());
        gated.approved_human_gates.insert("delete".into());
        let ok = evaluate_pipeline_readiness_with_evidence(&gated, &verified_evidence());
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
        let ok = evaluate_pipeline_readiness_with_evidence(&unverified, &verified_evidence());
        assert_eq!(ok.stage, PipelineStage::SignedMergeReady);
        assert!(ok.ready);
    }
}
