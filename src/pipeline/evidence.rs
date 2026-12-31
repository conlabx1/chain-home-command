use super::{
    evaluate_pipeline_readiness_with_evidence, provider_family, validate_base_ref,
    validate_registered_pool, CheckOptions, MergeReceiptPayload, PipelineEvalInput,
    PipelineEvidenceInput, PipelineStage, PipelineVerdict,
};
use crate::{
    automerge::evaluate_automerge,
    config::{load_config, state_dir_path},
    ledger::{self, is_active_run_alive, is_verified_leaf_worker, LedgerEvent},
    paths::{
        find_git_root, is_path_equal_or_inside, resolve_path,
        resolve_path_following_dangling_symlinks, same_path,
    },
    policy::matched_human_gates,
    receipt::{self, ReceiptKind, SignedReceipt},
    runner::{
        self,
        attestation::{
            capture_tree_fingerprint, check_attestation_freshness_with_policy, repo_hash,
            AttestationFreshness, TreeFingerprint,
        },
        guard::resolve_excluded_pools,
    },
    static_audit::{evaluate_static_audit, DiffOptions},
    status::{print_json, write_stdout},
    verify::{self, VerifyArgs, VerifyTool},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{self, Write as _},
    path::{Path, PathBuf},
    process::{Command, Output},
};

pub const HUMAN_APPROVAL_TTL_SEC: i64 = 86_400;

const BASE_CANDIDATES: &[&str] = &[
    "@{upstream}",
    "origin/HEAD",
    "refs/remotes/origin/main",
    "refs/remotes/origin/master",
    "refs/heads/main",
    "refs/heads/master",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HumanApprovalPayload {
    pub repo_hash: String,
    pub gate: String,
    pub tree_hash: String,
    pub exclude_hash: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EffectiveBase {
    Ref(String),
    WorktreeOnly,
    MissingBaseCleanTree,
    BaseEqualsHead,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedRunEvidence {
    pub impl_run_id: Option<String>,
    pub audit_run_id: Option<String>,
    pub impl_verified: bool,
    pub audit_verified: bool,
    pub effective_impl_pool: String,
    pub effective_audit_pool: String,
    pub reasons: Vec<String>,
}

fn git_cmd(root: &Path, args: &[&str]) -> io::Result<Output> {
    let mut cmd = Command::new("git");
    crate::child_env::scrub_git_env(&mut cmd);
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
}

pub(crate) fn is_inside_worker(state_dir: &Path, root: Option<&Path>) -> bool {
    if is_verified_leaf_worker(state_dir, root) {
        return true;
    }
    if let Ok(run_id) = std::env::var("CHAIN_HOME_RUN_ID") {
        let trimmed = run_id.trim();
        if !trimmed.is_empty() && is_active_run_alive(state_dir, trimmed) {
            return true;
        }
    }
    false
}

pub(crate) fn normalize_gate(gate: &str) -> String {
    gate.trim().replace('\\', "/").to_lowercase()
}

pub fn sanitize_gate_filename(gate: &str) -> String {
    let norm = normalize_gate(gate);
    let digest = Sha256::digest(norm.as_bytes());
    let mut hash_hex = String::with_capacity(8);
    for b in digest.iter().take(4) {
        let _ = write!(&mut hash_hex, "{b:02x}");
    }
    let sanitized: String = norm
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let prefix = if sanitized.is_empty() {
        "gate"
    } else {
        sanitized.as_str()
    };
    format!("{prefix}-{hash_hex}")
}

pub(crate) fn approval_path(state_dir: &Path, repo_h: &str, gate: &str) -> PathBuf {
    state_dir
        .join("human-approvals")
        .join(format!("{repo_h}-{}.json", sanitize_gate_filename(gate)))
}

pub fn approve_human_gate(
    state_dir: &Path,
    key_path: &Path,
    root: &Path,
    gate: &str,
    reason: Option<&str>,
) -> io::Result<(PathBuf, SignedReceipt<HumanApprovalPayload>)> {
    if is_inside_worker(state_dir, Some(root)) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "human gate approval cannot be executed inside a worker",
        ));
    }
    let norm_gate = normalize_gate(gate);
    if norm_gate.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "human gate name cannot be empty",
        ));
    }
    let fp = capture_tree_fingerprint(root)?;
    let repo_h = repo_hash(root);
    let path = approval_path(state_dir, &repo_h, &norm_gate);
    let payload = HumanApprovalPayload {
        repo_hash: repo_h,
        gate: norm_gate,
        tree_hash: fp.tree_hash,
        exclude_hash: fp.exclude_hash,
        reason: reason.unwrap_or_default().trim().to_owned(),
    };
    let receipt =
        receipt::save_signed_receipt(&path, ReceiptKind::HumanApproval, payload, key_path)?;
    Ok((path, receipt))
}

pub fn verify_signed_human_approvals(
    state_dir: &Path,
    key_path: &Path,
    root: &Path,
    fp: &TreeFingerprint,
    requested_gates: &[String],
) -> BTreeSet<String> {
    let mut verified = BTreeSet::new();
    let Ok(key) = receipt::load_key_strict(key_path) else {
        return verified;
    };
    let expected_repo = repo_hash(root);
    let now_ts = ledger::now();
    for raw_gate in requested_gates {
        let norm_gate = normalize_gate(raw_gate);
        if norm_gate.is_empty() {
            continue;
        }
        let path = approval_path(state_dir, &expected_repo, &norm_gate);
        let Ok(raw_val) = receipt::read_bounded_json(&path) else {
            continue;
        };
        let Ok(val_receipt) = serde_json::from_value::<SignedReceipt<Value>>(raw_val) else {
            continue;
        };
        let check = receipt::verify_receipt_value(&val_receipt, &key);
        if !check.valid || check.kind != Some(ReceiptKind::HumanApproval) {
            continue;
        }
        let Some(age) = now_ts.checked_sub(val_receipt.issued_at) else {
            continue;
        };
        if !(0..=HUMAN_APPROVAL_TTL_SEC).contains(&age) {
            continue;
        }
        let Ok(payload) = serde_json::from_value::<HumanApprovalPayload>(val_receipt.payload)
        else {
            continue;
        };
        if payload.repo_hash == expected_repo
            && payload.gate == norm_gate
            && payload.tree_hash == fp.tree_hash
            && payload.exclude_hash == fp.exclude_hash
        {
            verified.insert(norm_gate);
        }
    }
    verified
}

fn infer_pool_from_engine(engine: &str, model: &str) -> Option<String> {
    let lower = engine.trim().to_ascii_lowercase();
    let model_low = model.trim().to_ascii_lowercase();
    if lower == "codex"
        || lower.starts_with("codex-")
        || lower == "openai"
        || lower.starts_with("openai-")
    {
        Some("openai".into())
    } else if lower == "claude"
        || lower.starts_with("claude-")
        || lower == "anthropic"
        || lower.starts_with("anthropic-")
    {
        Some(crate::config::anthropic_pool(&model_low, &lower).into())
    } else if lower == "agy-3p" || lower.starts_with("agy-3p-") {
        Some("agy-3p".into())
    } else if lower == "agy" || lower.starts_with("agy-") {
        if model_low.contains("claude") || model_low.contains("gpt") {
            Some("agy-3p".into())
        } else {
            Some("agy-gemini".into())
        }
    } else if lower == "gemini"
        || lower.starts_with("gemini-")
        || lower == "google"
        || lower.starts_with("google-")
    {
        Some("google".into())
    } else {
        None
    }
}

fn is_known_pool(pool: &str, known_pools: &BTreeSet<String>) -> bool {
    const BUILTIN_POOLS: [&str; 6] = [
        "openai",
        "agy-gemini",
        "google",
        "anthropic",
        "anthropic-mythos",
        "agy-3p",
    ];
    let lower = pool.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    BUILTIN_POOLS.contains(&lower.as_str())
        || known_pools.contains(&lower)
        || matches!(
            provider_family(&lower).as_str(),
            "openai" | "google" | "anthropic"
        )
}

fn resolve_event_pool(
    ev: &LedgerEvent,
    engine_pools: &BTreeMap<String, String>,
    known_pools: &BTreeSet<String>,
) -> Option<String> {
    if let Some(pool) = ev
        .detail
        .get("providerPool")
        .or_else(|| ev.detail.get("provider_pool"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let lower = pool.to_ascii_lowercase();
        return is_known_pool(&lower, known_pools).then_some(lower);
    }
    let engine_key = ev.worker.engine.trim().to_ascii_lowercase();
    if let Some(pool) = engine_pools.get(&engine_key) {
        return is_known_pool(pool, known_pools).then(|| pool.clone());
    }
    let model = if !ev.worker.actual_model.is_empty() {
        ev.worker.actual_model.as_str()
    } else {
        ev.worker.requested_model.as_str()
    };
    infer_pool_from_engine(&engine_key, model).filter(|p| is_known_pool(p, known_pools))
}

fn pool_matches(actual_pool: &str, requested_pool: &str) -> bool {
    let req = requested_pool.trim().to_ascii_lowercase();
    if actual_pool == req {
        return true;
    }
    let req_fam = provider_family(&req);
    !req_fam.is_empty() && provider_family(actual_pool) == req_fam
}

struct LedgerRunCandidate {
    run_id: String,
    pool: Option<String>,
    timestamp: i64,
    mode: String,
}

fn is_write_mode(mode: &str) -> bool {
    let trimmed = mode.trim();
    !trimmed.is_empty() && trimmed.eq_ignore_ascii_case("write")
}

pub fn verify_ledger_runs(
    state_dir: &Path,
    root: &Path,
    impl_pool: &str,
    audit_pool: &str,
    impl_run_id: Option<&str>,
    audit_run_id: Option<&str>,
) -> io::Result<VerifiedRunEvidence> {
    let mut engine_pools = BTreeMap::new();
    let mut known_pools = BTreeSet::new();
    if let Ok(entries) = runner::engine_entries() {
        for (name, cfg) in entries {
            let pool = cfg.effective_pool(&name).trim().to_ascii_lowercase();
            if !pool.is_empty() {
                known_pools.insert(pool.clone());
            }
            engine_pools.insert(name.trim().to_ascii_lowercase(), pool.clone());
            for alias in &cfg.aliases {
                engine_pools.insert(alias.trim().to_ascii_lowercase(), pool.clone());
            }
        }
    }
    let canon_root = resolve_path(&root.to_string_lossy(), None);
    let mut events = ledger::read_events(state_dir)?;
    events.sort_by_key(|e| e.worker.timestamp);
    let matching: Vec<LedgerRunCandidate> = events
        .into_iter()
        .rev()
        .filter(|ev| {
            if !(ev.is_completion()
                && ev.worker.exit_code == Some(0)
                && !ev.worker.run_id.trim().is_empty()
                && !ev.worker.workdir.trim().is_empty())
            {
                return false;
            }
            let ev_dir = resolve_path(&ev.worker.workdir, None);
            match find_git_root(&ev_dir) {
                Some(ev_root) => same_path(&ev_root, &canon_root),
                None => same_path(&ev_dir, &canon_root),
            }
        })
        .map(|ev| {
            let pool = resolve_event_pool(&ev, &engine_pools, &known_pools);
            LedgerRunCandidate {
                run_id: ev.worker.run_id.trim().to_owned(),
                pool,
                timestamp: ev.worker.timestamp,
                mode: ev.worker.mode.trim().to_owned(),
            }
        })
        .collect();

    let mut out = VerifiedRunEvidence {
        effective_impl_pool: impl_pool.trim().to_ascii_lowercase(),
        effective_audit_pool: audit_pool.trim().to_ascii_lowercase(),
        ..Default::default()
    };

    let req_impl_supplied = impl_run_id.is_some();
    let req_impl_trimmed = impl_run_id.map(str::trim).filter(|s| !s.is_empty());
    let req_audit_supplied = audit_run_id.is_some();
    let req_audit_trimmed = audit_run_id.map(str::trim).filter(|s| !s.is_empty());

    let mut impl_ts: Option<i64> = None;
    if req_impl_supplied {
        match req_impl_trimmed {
            None => {
                out.reasons
                    .push("unverified_impl_run: --impl-run-id cannot be empty".into());
            }
            Some(req_impl) => {
                if let Some(cand) = matching.iter().find(|c| c.run_id == req_impl) {
                    match cand.pool.as_deref() {
                        None => {
                            out.reasons.push(format!(
                                "unverified_impl_run: ledger run '{req_impl}' has unknown or empty provider pool"
                            ));
                        }
                        Some(pool) => {
                            out.effective_impl_pool = pool.to_owned();
                            if pool_matches(pool, impl_pool) {
                                out.impl_verified = true;
                                out.impl_run_id = Some(cand.run_id.clone());
                                impl_ts = Some(cand.timestamp);
                            } else {
                                out.reasons.push(format!(
                                    "unverified_impl_run: ledger run '{req_impl}' pool '{pool}' does not match requested impl pool '{impl_pool}'"
                                ));
                            }
                        }
                    }
                } else {
                    out.reasons.push(format!(
                        "unverified_impl_run: ledger run '{req_impl}' not found or not completed for this repo"
                    ));
                }
            }
        }
    } else if let Some(cand) = matching.iter().find(|c| {
        c.pool
            .as_deref()
            .is_some_and(|p| pool_matches(p, impl_pool))
            && req_audit_trimmed.is_none_or(|req_a| req_a != c.run_id)
    }) {
        if let Some(pool) = cand.pool.as_deref() {
            out.impl_verified = true;
            out.impl_run_id = Some(cand.run_id.clone());
            out.effective_impl_pool = pool.to_owned();
            impl_ts = Some(cand.timestamp);
        }
    } else {
        out.reasons
            .push("unverified_impl_run: no matching ledger impl run found".into());
    }

    let impl_id_ref = out.impl_run_id.as_deref().or(req_impl_trimmed);
    let mut audit_ts: Option<i64> = None;
    if req_audit_supplied {
        match req_audit_trimmed {
            None => {
                out.reasons
                    .push("unverified_cross_vendor_audit: --audit-run-id cannot be empty".into());
            }
            Some(req_audit) => {
                if impl_id_ref.is_some_and(|id| id == req_audit) {
                    out.reasons.push(
                        "unverified_cross_vendor_audit: audit_run_id must differ from impl_run_id"
                            .into(),
                    );
                } else if let Some(cand) = matching.iter().find(|c| c.run_id == req_audit) {
                    if is_write_mode(&cand.mode) {
                        out.reasons.push(format!(
                            "unverified_cross_vendor_audit: ledger run '{req_audit}' ran in write mode and cannot serve as audit"
                        ));
                    } else if let Some(pool) = cand.pool.as_deref() {
                        out.effective_audit_pool = pool.to_owned();
                        if pool_matches(pool, audit_pool) {
                            out.audit_verified = true;
                            out.audit_run_id = Some(cand.run_id.clone());
                            audit_ts = Some(cand.timestamp);
                        } else {
                            out.reasons.push(format!(
                                "unverified_cross_vendor_audit: ledger run '{req_audit}' pool '{pool}' does not match requested audit pool '{audit_pool}'"
                            ));
                        }
                    } else {
                        out.reasons.push(format!(
                            "unverified_cross_vendor_audit: ledger run '{req_audit}' has unknown or empty provider pool"
                        ));
                    }
                } else {
                    out.reasons.push(format!(
                        "unverified_cross_vendor_audit: ledger run '{req_audit}' not found or not completed for this repo"
                    ));
                }
            }
        }
    } else if let Some(cand) = matching.iter().find(|c| {
        !is_write_mode(&c.mode)
            && c.pool
                .as_deref()
                .is_some_and(|p| pool_matches(p, audit_pool))
            && impl_id_ref.is_none_or(|impl_id| impl_id != c.run_id)
            && impl_ts.is_none_or(|ts| c.timestamp >= ts)
    }) {
        if let Some(pool) = cand.pool.as_deref() {
            out.audit_verified = true;
            out.audit_run_id = Some(cand.run_id.clone());
            out.effective_audit_pool = pool.to_owned();
            audit_ts = Some(cand.timestamp);
        }
    } else {
        out.reasons
            .push("unverified_cross_vendor_audit: no matching ledger audit run found".into());
    }

    if let (Some(i_ts), Some(a_ts)) = (impl_ts, audit_ts) {
        if a_ts < i_ts {
            out.audit_verified = false;
            out.reasons.push(format!(
                "unverified_cross_vendor_audit: audit run timestamp ({a_ts}) predates impl run timestamp ({i_ts})"
            ));
        }
    }

    Ok(out)
}

pub fn resolve_effective_base(
    root: &Path,
    explicit_base: Option<&str>,
) -> io::Result<EffectiveBase> {
    if let Some(raw) = explicit_base {
        let trimmed = raw.trim();
        validate_base_ref(trimmed)?;
        let head = git_cmd(root, &["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])?;
        if head.status.success() {
            let head_oid = String::from_utf8_lossy(&head.stdout).trim().to_owned();
            let base_commit = format!("{trimmed}^{{commit}}");
            let base_res = git_cmd(
                root,
                &[
                    "rev-parse",
                    "--verify",
                    "--quiet",
                    "--end-of-options",
                    &base_commit,
                ],
            )?;
            if base_res.status.success() {
                let base_oid = String::from_utf8_lossy(&base_res.stdout).trim().to_owned();
                if !head_oid.is_empty() && base_oid == head_oid {
                    return Ok(EffectiveBase::BaseEqualsHead);
                }
            }
        }
        return Ok(EffectiveBase::Ref(trimmed.to_owned()));
    }
    let status = git_cmd(root, &["status", "--porcelain=v1", "-z", "-uall"])?;
    if !status.status.success() {
        return Err(io::Error::other(
            "git status failed while resolving effective base",
        ));
    }
    let dirty = !status.stdout.is_empty();
    let head = git_cmd(root, &["rev-parse", "--verify", "--quiet", "HEAD"])?;
    if !head.status.success() {
        return Ok(EffectiveBase::WorktreeOnly);
    }
    let head_oid = String::from_utf8_lossy(&head.stdout).trim().to_owned();
    for target in BASE_CANDIDATES {
        let commit_ref = format!("{target}^{{commit}}");
        let exists = git_cmd(root, &["rev-parse", "--verify", "--quiet", &commit_ref])?;
        if exists.status.success() {
            let mb = git_cmd(root, &["merge-base", target, "HEAD"])?;
            if mb.status.success() {
                let oid = String::from_utf8_lossy(&mb.stdout).trim().to_owned();
                if !oid.is_empty() && oid != head_oid {
                    return Ok(EffectiveBase::Ref(oid));
                }
            }
        }
    }
    if dirty {
        Ok(EffectiveBase::WorktreeOnly)
    } else {
        Ok(EffectiveBase::MissingBaseCleanTree)
    }
}

pub(super) fn parse_porcelain_z(data: &[u8]) -> (Vec<String>, bool) {
    let mut paths = Vec::new();
    let mut has_deletions = false;
    let mut records = data.split(|&b| b == 0).filter(|b| !b.is_empty());
    while let Some(rec) = records.next() {
        let (Some(code), Some(path_bytes)) = (rec.get(..2), rec.get(3..)) else {
            continue;
        };
        if path_bytes.is_empty() {
            continue;
        }
        if code.contains(&b'D') {
            has_deletions = true;
        }
        if let Ok(rel) = std::str::from_utf8(path_bytes) {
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

pub(super) fn changed_paths_for_gates(
    root: &Path,
    base: Option<&str>,
) -> io::Result<(Vec<String>, bool)> {
    let status_out = git_cmd(root, &["status", "--porcelain=v1", "-z", "-uall"])?;
    if !status_out.status.success() {
        return Err(io::Error::other(
            "git status failed while checking human gates",
        ));
    }
    let (mut paths, mut has_deletions) = parse_porcelain_z(&status_out.stdout);
    if let Some(base_ref) = base.filter(|s| !s.trim().is_empty()) {
        validate_base_ref(base_ref)?;
        let range = format!("{base_ref}...HEAD");
        let diff_out = git_cmd(
            root,
            &[
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--name-status",
                "-z",
                &range,
                "--",
            ],
        )?;
        if !diff_out.status.success() {
            return Err(io::Error::other(format!(
                "git diff {range} failed while checking human gates"
            )));
        }
        parse_name_status_z(&diff_out.stdout, &mut paths, &mut has_deletions);
    }
    Ok((paths, has_deletions))
}

struct MergeReceiptContext<'a> {
    root: &'a Path,
    fp: &'a TreeFingerprint,
    opts: &'a CheckOptions,
    run_evidence: &'a VerifiedRunEvidence,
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
    let canon_root = resolve_path(&ctx.root.to_string_lossy(), None);
    let resolved_out = resolve_path(&path.to_string_lossy(), None);
    let dangling_out = resolve_path_following_dangling_symlinks(&path.to_string_lossy(), None)?;
    if is_path_equal_or_inside(&resolved_out, &canon_root)
        || is_path_equal_or_inside(&dangling_out, &canon_root)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "merge receipt output path must be outside the certified repository",
        ));
    }
    if fs::symlink_metadata(&path).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "refusing to overwrite existing merge receipt: {}",
                path.display()
            ),
        ));
    }
    let approval_mode = if ctx.required_human_gates.is_empty() {
        "none"
    } else {
        "signed_approval"
    };
    let payload = MergeReceiptPayload {
        pipeline_id: format!("PIPE-{:08x}", rand::random::<u32>()),
        repo_hash: repo_hash(ctx.root),
        tree_hash: ctx.fp.tree_hash.clone(),
        exclude_hash: ctx.fp.exclude_hash.clone(),
        implement_pool: ctx.run_evidence.effective_impl_pool.clone(),
        implement_family: ctx.verdict.implement_family.clone(),
        impl_run_id: ctx.run_evidence.impl_run_id.clone(),
        audit_pool: ctx.run_evidence.effective_audit_pool.clone(),
        audit_family: ctx.verdict.audit_family.clone(),
        audit_run_id: ctx.run_evidence.audit_run_id.clone(),
        static_audit_passed: ctx.static_audit_passed,
        attestation_fresh: ctx.attestation_fresh,
        formal_verify_passed: ctx.formal_verify_result,
        human_gates_required: ctx.required_human_gates,
        human_gates_approved: ctx.approved_human_gates.into_iter().collect(),
        human_approval_mode: approval_mode.into(),
        consecutive_empty_rounds: ctx.opts.empty_rounds,
    };
    let key = receipt::ensure_or_load_key(ctx.key_path)?;
    let signed = receipt::sign_receipt(ReceiptKind::MergeReceipt, payload, ledger::now(), &key)?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut encoded = serde_json::to_vec_pretty(&signed)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    encoded.push(b'\n');
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&path)?;
    if let Err(err) = file.write_all(&encoded).and_then(|()| file.sync_all()) {
        drop(file);
        if let Err(cleanup_err) = fs::remove_file(&path) {
            return Err(io::Error::new(
                err.kind(),
                format!(
                    "{err}; cleanup of {} also failed: {cleanup_err}",
                    path.display()
                ),
            ));
        }
        return Err(err);
    }
    Ok(())
}

pub(super) fn run_approve(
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
    let state_dir = state_dir_path();
    let key_path = receipt::default_key_path();
    let (path, receipt) =
        approve_human_gate(&state_dir, &key_path, &root, &gate, reason.as_deref())?;
    if json {
        print_json(&serde_json::json!({
            "approved": true,
            "path": path,
            "receipt": receipt,
        }))?;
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

fn print_verdict(verdict: &PipelineVerdict, json: bool) -> io::Result<()> {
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

pub(super) fn run_check(opts: CheckOptions) -> io::Result<i32> {
    validate_registered_pool(&opts.impl_pool)?;
    validate_registered_pool(&opts.audit_pool)?;
    let dir = resolve_path(&opts.workdir.to_string_lossy(), None);
    let root = find_git_root(&dir).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "pipeline check requires a git repository",
        )
    })?;
    let before_fp = capture_tree_fingerprint(&root)?;
    let cfg = load_config(Some(&root))?;
    let project = crate::classifier::registered_match(&dir, None, &cfg)
        .and_then(|(name, _)| cfg.registered_projects.get(name));
    let excluded = resolve_excluded_pools(&cfg, project, &opts.exclude_pool);
    let state_dir = state_dir_path();
    let key_path = receipt::default_key_path();

    let effective_base = resolve_effective_base(&root, opts.base.as_deref())?;
    let (resolved_base_ref, base_missing, base_reason) = match &effective_base {
        EffectiveBase::Ref(r) => (Some(r.clone()), false, None),
        EffectiveBase::WorktreeOnly => (None, false, None),
        EffectiveBase::MissingBaseCleanTree => (None, true, None),
        EffectiveBase::BaseEqualsHead => (
            None,
            true,
            Some(
                "base_ref_equals_head: --base resolves to HEAD and cannot certify committed changes"
                    .into(),
            ),
        ),
    };

    let run_evidence = verify_ledger_runs(
        &state_dir,
        &root,
        &opts.impl_pool,
        &opts.audit_pool,
        opts.impl_run_id.as_deref(),
        opts.audit_run_id.as_deref(),
    )?;

    let diff_opts = DiffOptions {
        base_ref: resolved_base_ref.clone(),
        cached: false,
    };
    let static_audit = evaluate_static_audit(&root, &diff_opts, &cfg.static_audit)?;
    let auto = evaluate_automerge(&root, &diff_opts, &cfg)?;
    let (changed, git_deletions) = changed_paths_for_gates(&root, resolved_base_ref.as_deref())?;
    let caps = cfg.policy.capability_for(&opts.tier);
    let required_human_gates =
        matched_human_gates(&caps, &changed, git_deletions || auto.deleted_files > 0);
    let verified_human_gates = verify_signed_human_approvals(
        &state_dir,
        &key_path,
        &root,
        &before_fp,
        &required_human_gates,
    );
    let unverified_approved_gates: BTreeSet<String> = opts
        .approve_gate
        .iter()
        .map(|s| normalize_gate(s))
        .filter(|g| !g.is_empty() && !verified_human_gates.contains(g))
        .collect();

    let verify_cmd = project.and_then(|p| p.verify_cmd.as_deref());
    let require_signed = opts.require_attestation || cfg.policy.require_signed_receipts;
    let att_status = check_attestation_freshness_with_policy(
        &state_dir,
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

    let mut verdict = evaluate_pipeline_readiness_with_evidence(
        &PipelineEvalInput {
            implement_pool: run_evidence.effective_impl_pool.clone(),
            audit_pool: run_evidence.effective_audit_pool.clone(),
            excluded_pools: excluded,
            static_audit_passed: static_audit.passed && static_audit.coverage_complete,
            require_attestation: require_signed,
            attestation_fresh,
            require_formal_verify: opts.require_verify,
            formal_verify_passed: formal_verify_result.unwrap_or(false),
            required_human_gates: required_human_gates.clone(),
            approved_human_gates: verified_human_gates.clone(),
            consecutive_empty_rounds: opts.empty_rounds,
            max_empty_rounds: cfg.policy.clamped_max_empty_rounds(),
            require_live_repro: opts.require_live_repro,
            unverified_findings: opts.unverified_findings,
        },
        &PipelineEvidenceInput {
            base_missing,
            base_reason,
            impl_run_verified: run_evidence.impl_verified,
            audit_run_verified: run_evidence.audit_verified,
            audit_evidence_reasons: run_evidence.reasons.clone(),
            unverified_approved_gates,
        },
    );

    if verdict.ready {
        let after_fp = capture_tree_fingerprint(&root)?;
        if before_fp != after_fp {
            verdict.stage = PipelineStage::Halted;
            verdict.ready = false;
            verdict.reasons.push(
                "tree_fingerprint_changed_during_check: working tree mutated during verification"
                    .into(),
            );
        } else {
            maybe_emit_merge_receipt(
                opts.emit_receipt.clone(),
                MergeReceiptContext {
                    root: &root,
                    fp: &after_fp,
                    opts: &opts,
                    run_evidence: &run_evidence,
                    verdict: &verdict,
                    static_audit_passed: static_audit.passed && static_audit.coverage_complete,
                    attestation_fresh,
                    formal_verify_result,
                    required_human_gates,
                    approved_human_gates: verified_human_gates,
                    key_path: &key_path,
                },
            )?;
        }
    }

    print_verdict(&verdict, opts.json)?;
    Ok(if verdict.ready { 0 } else { 1 })
}
