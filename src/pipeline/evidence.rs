mod runs;
use super::{
    evaluate_pipeline_readiness_with_evidence, print_verdict, validate_base_ref,
    validate_registered_pool, CheckOptions, MergeReceiptPayload, PipelineEvalInput,
    PipelineEvidenceInput, PipelineStage, PipelineVerdict,
};
use crate::{
    automerge::evaluate_automerge,
    config::{load_config, load_config_with_repo_toml, state_dir_path, ChainHomeConfig},
    ledger::{self, is_active_run_alive, is_verified_leaf_worker},
    paths::{
        find_git_root, is_path_equal_or_inside, resolve_path,
        resolve_path_following_dangling_symlinks,
    },
    policy::matched_human_gates,
    receipt::{self, ReceiptKind, SignedReceipt},
    runner::{
        attestation::{
            capture_tree_fingerprint, check_attestation_freshness_with_policy, repo_hash,
            AttestationFreshness, TreeFingerprint,
        },
        guard::resolve_excluded_pools,
    },
    static_audit::{evaluate_static_audit, DiffOptions},
    verify::{self, VerifyArgs, VerifyTool},
};
pub use runs::verify_ledger_runs;
use runs::{verify_ledger_runs_with_context, RunContext};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{self, Write as _},
    path::{Path, PathBuf},
    process::Output,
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
    pub effective_impl_model: String,
    pub effective_audit_model: String,
    pub reasons: Vec<String>,
}

fn git_cmd(root: &Path, args: &[&str]) -> io::Result<Output> {
    crate::paths::git_command()
        .arg("-C")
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

fn rev_parse_commit(root: &Path, rev: &str) -> io::Result<Option<String>> {
    let spec = format!("{rev}^{{commit}}");
    let out = git_cmd(
        root,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            &spec,
        ],
    )?;
    if !out.status.success() {
        return Ok(None);
    }
    let oid = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    Ok((!oid.is_empty()).then_some(oid))
}

pub fn resolve_effective_base(
    root: &Path,
    explicit_base: Option<&str>,
) -> io::Result<EffectiveBase> {
    if let Some(raw) = explicit_base {
        let trimmed = raw.trim();
        validate_base_ref(trimmed)?;
        if let Some(head_oid) = rev_parse_commit(root, "HEAD")? {
            let (left_ref, right_ref) = match trimmed.split_once("...") {
                Some((l, r)) => (
                    if l.is_empty() { "HEAD" } else { l },
                    if r.is_empty() { "HEAD" } else { r },
                ),
                None => (trimmed, "HEAD"),
            };
            if let (Some(left_oid), Some(right_oid)) = (
                rev_parse_commit(root, left_ref)?,
                rev_parse_commit(root, right_ref)?,
            ) {
                if left_oid == head_oid && right_oid == head_oid {
                    return Ok(EffectiveBase::BaseEqualsHead);
                }
                let mb = git_cmd(root, &["merge-base", "--", &left_oid, &right_oid])?;
                if mb.status.success() {
                    let mb_oid = String::from_utf8_lossy(&mb.stdout).trim().to_owned();
                    if mb_oid == head_oid {
                        return Ok(EffectiveBase::BaseEqualsHead);
                    }
                    if !mb_oid.is_empty() {
                        return Ok(EffectiveBase::Ref(mb_oid));
                    }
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

fn require_utf8_path(bytes: &[u8]) -> io::Result<String> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 path in git output"))
}

pub(super) fn parse_porcelain_z(data: &[u8]) -> io::Result<(Vec<String>, bool)> {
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
        paths.push(require_utf8_path(path_bytes)?);
        // Rename/copy emits a second NUL-delimited record containing the full old path.
        if code.contains(&b'R') || code.contains(&b'C') {
            if let Some(old_rec) = records.next() {
                paths.push(require_utf8_path(old_rec)?);
            }
        }
    }
    Ok((paths, has_deletions))
}

fn parse_name_status_z(
    data: &[u8],
    paths: &mut Vec<String>,
    has_deletions: &mut bool,
) -> io::Result<()> {
    let mut records = data.split(|&b| b == 0).filter(|b| !b.is_empty());
    while let Some(status) = records.next() {
        let code = status.first().copied().unwrap_or_default();
        if code == b'D' {
            *has_deletions = true;
        }
        if matches!(code, b'R' | b'C') {
            if let Some(old_p) = records.next() {
                paths.push(require_utf8_path(old_p)?);
            }
            if let Some(new_p) = records.next() {
                paths.push(require_utf8_path(new_p)?);
            }
        } else if let Some(p) = records.next() {
            paths.push(require_utf8_path(p)?);
        }
    }
    Ok(())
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
    let (mut paths, mut has_deletions) = parse_porcelain_z(&status_out.stdout)?;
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
        parse_name_status_z(&diff_out.stdout, &mut paths, &mut has_deletions)?;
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
    let target_path = resolve_path_following_dangling_symlinks(&path.to_string_lossy(), None)?;
    if is_path_equal_or_inside(&resolved_out, &canon_root)
        || is_path_equal_or_inside(&target_path, &canon_root)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "merge receipt output path must be outside the certified repository",
        ));
    }
    if fs::symlink_metadata(&resolved_out).is_ok() || fs::symlink_metadata(&target_path).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "refusing to overwrite existing merge receipt: {}",
                target_path.display()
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
    if let Some(parent) = target_path.parent().filter(|p| !p.as_os_str().is_empty()) {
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
    let mut file = opts.open(&target_path)?;
    if let Err(err) = file.write_all(&encoded).and_then(|()| file.sync_all()) {
        drop(file);
        if let Err(cleanup_err) = fs::remove_file(&target_path) {
            return Err(io::Error::new(
                err.kind(),
                format!(
                    "{err}; cleanup of {} also failed: {cleanup_err}",
                    target_path.display()
                ),
            ));
        }
        return Err(err);
    }
    Ok(())
}

impl VerifiedRunEvidence {
    fn evaluation_input(
        &self,
        base_missing: bool,
        base_reason: Option<String>,
        unverified_approved_gates: BTreeSet<String>,
    ) -> PipelineEvidenceInput {
        PipelineEvidenceInput {
            base_missing,
            base_reason,
            impl_run_verified: self.impl_verified,
            audit_run_verified: self.audit_verified,
            impl_model: (!self.effective_impl_model.is_empty())
                .then(|| self.effective_impl_model.clone()),
            audit_model: (!self.effective_audit_model.is_empty())
                .then(|| self.effective_audit_model.clone()),
            audit_evidence_reasons: self.reasons.clone(),
            unverified_approved_gates,
        }
    }
}

struct GateChecks {
    static_audit_passed: bool,
    required_human_gates: Vec<String>,
    verified_human_gates: BTreeSet<String>,
    unverified_approved_gates: BTreeSet<String>,
}

fn check_gates(
    opts: &CheckOptions,
    cfg: &mut ChainHomeConfig,
    ctx: RunContext<'_>,
    resolved_base_ref: Option<&str>,
    base_missing: bool,
) -> io::Result<GateChecks> {
    let RunContext {
        root,
        state_dir,
        key_path,
        fp: before_fp,
    } = ctx;
    let diff_opts = DiffOptions {
        base_ref: resolved_base_ref.map(str::to_owned),
        cached: false,
    };
    if !base_missing {
        if let Some(base_toml) = crate::static_audit::repo_toml_at(root, &diff_opts)? {
            let mut base_cfg = load_config_with_repo_toml(Some(root), Some(&base_toml))?;
            if let Some(work_toml) = crate::paths::read_regular_string_nofollow(
                &root.join(".chain-home.toml"),
                1024 * 1024,
            )? {
                crate::config::merge_repo_toml(&mut base_cfg, root, &work_toml)?;
            }
            *cfg = base_cfg;
        }
    }
    let static_audit = evaluate_static_audit(root, &diff_opts, &cfg.static_audit)?;
    let auto = evaluate_automerge(root, &diff_opts, cfg)?;
    let (changed, git_deletions) = changed_paths_for_gates(root, resolved_base_ref)?;
    let caps = cfg.policy.capability_for(&opts.tier);
    let required_human_gates =
        matched_human_gates(&caps, &changed, git_deletions || auto.deleted_files > 0);
    let verified_human_gates =
        verify_signed_human_approvals(state_dir, key_path, root, before_fp, &required_human_gates);
    let unverified_approved_gates: BTreeSet<String> = opts
        .approve_gate
        .iter()
        .map(|s| normalize_gate(s))
        .filter(|g| !g.is_empty() && !verified_human_gates.contains(g))
        .collect();

    Ok(GateChecks {
        static_audit_passed: static_audit.passed && static_audit.coverage_complete,
        required_human_gates,
        verified_human_gates,
        unverified_approved_gates,
    })
}

fn formal_verification(root: &Path, required: bool) -> io::Result<Option<bool>> {
    if !required {
        return Ok(None);
    }
    Ok(Some(
        verify::evaluate(&VerifyArgs {
            path: root.to_owned(),
            tool: VerifyTool::Auto,
            strict: true,
            json: false,
        })?
        .passed,
    ))
}

fn check_base(
    root: &Path,
    base: Option<&str>,
) -> io::Result<(Option<String>, bool, Option<String>)> {
    Ok(match resolve_effective_base(root, base)? {
        EffectiveBase::Ref(r) => (Some(r), false, None),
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
    })
}

fn fresh_attestation(
    ctx: RunContext<'_>,
    verify_cmd: Option<&str>,
    require_signed: bool,
) -> io::Result<bool> {
    let status = check_attestation_freshness_with_policy(
        ctx.state_dir,
        Some(ctx.key_path),
        ctx.root,
        verify_cmd,
        require_signed,
    )?;
    Ok(matches!(status, AttestationFreshness::FreshOfficial))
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
    let mut cfg = load_config(Some(&root))?;
    let project = crate::classifier::registered_match(&dir, None, &cfg)
        .and_then(|(name, _)| cfg.registered_projects.get(name))
        .cloned();
    let excluded = resolve_excluded_pools(&cfg, project.as_ref(), &opts.exclude_pool);
    let state_dir = state_dir_path();
    let key_path = receipt::default_key_path();

    let (resolved_base_ref, base_missing, base_reason) = check_base(&root, opts.base.as_deref())?;
    let ctx = RunContext {
        root: &root,
        state_dir: &state_dir,
        key_path: &key_path,
        fp: &before_fp,
    };
    let run_evidence = verify_ledger_runs_with_context(
        ctx,
        &opts.impl_pool,
        &opts.audit_pool,
        opts.impl_run_id.as_deref(),
        opts.audit_run_id.as_deref(),
    )?;

    let gates = check_gates(
        &opts,
        &mut cfg,
        ctx,
        resolved_base_ref.as_deref(),
        base_missing,
    )?;
    let verify_cmd = project.as_ref().and_then(|p| p.verify_cmd.as_deref());
    let require_signed = opts.require_attestation || cfg.policy.require_signed_receipts;
    let attestation_fresh = fresh_attestation(ctx, verify_cmd, require_signed)?;
    let formal_verify_result = formal_verification(&root, opts.require_verify)?;
    let mut verdict = evaluate_pipeline_readiness_with_evidence(
        &PipelineEvalInput {
            implement_pool: run_evidence.effective_impl_pool.clone(),
            audit_pool: run_evidence.effective_audit_pool.clone(),
            excluded_pools: excluded,
            static_audit_passed: gates.static_audit_passed,
            require_attestation: require_signed,
            attestation_fresh,
            require_formal_verify: opts.require_verify,
            formal_verify_passed: formal_verify_result.unwrap_or(false),
            required_human_gates: gates.required_human_gates.clone(),
            approved_human_gates: gates.verified_human_gates.clone(),
            consecutive_empty_rounds: opts.empty_rounds,
            max_empty_rounds: cfg.policy.clamped_max_empty_rounds(),
            require_live_repro: opts.require_live_repro,
            unverified_findings: opts.unverified_findings,
        },
        &run_evidence.evaluation_input(base_missing, base_reason, gates.unverified_approved_gates),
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
                    static_audit_passed: gates.static_audit_passed,
                    attestation_fresh,
                    formal_verify_result,
                    required_human_gates: gates.required_human_gates,
                    approved_human_gates: gates.verified_human_gates,
                    key_path: &key_path,
                },
            )?;
        }
    }

    print_verdict(&verdict, opts.json)?;
    Ok(if verdict.ready { 0 } else { 1 })
}
