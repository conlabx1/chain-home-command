use super::{attestation, guard::AttemptOutcome, RunContext};
use crate::{config::state_dir_path, paths::resolve_path, policy};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

pub(super) type TxSandboxSetup = (
    Option<crate::tx::WorkspaceTx>,
    policy::SandboxMode,
    crate::sandbox::SandboxSpec,
    Option<usize>,
    Option<PathBuf>,
    PathBuf,
);

pub(super) fn prepare_tx_and_sandbox(
    ctx: &RunContext,
    cli_sandbox: Option<policy::SandboxMode>,
    cli_tx: Option<policy::TxMode>,
    tier: &str,
    run_id: &str,
) -> io::Result<TxSandboxSetup> {
    let effective_caps =
        policy::resolve_capabilities(&ctx.cfg.policy, Some(tier), &ctx.mode, ctx.untrusted);
    let sandbox_mode = match cli_sandbox {
        Some(m) if !ctx.untrusted || m.rank() >= effective_caps.sandbox_mode.rank() => m,
        Some(_) => effective_caps.sandbox_mode,
        None => effective_caps.sandbox_mode,
    };
    let tx_mode = match cli_tx {
        Some(m) if !ctx.untrusted || m.rank() >= effective_caps.tx_mode.rank() => m,
        Some(_) => effective_caps.tx_mode,
        None => effective_caps.tx_mode,
    };
    if sandbox_mode != policy::SandboxMode::Off
        && ctx.mode == "write"
        && !effective_caps.capabilities.fs_write
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "policy denies fs_write for sandboxed write run (tier={tier}, untrusted={})",
                ctx.untrusted
            ),
        ));
    }
    let tx = start_workspace_tx(ctx, tx_mode, run_id)?;
    let (exec_root, exec_dir) = match &tx {
        Some(active_tx) => {
            let live_root = ctx.root.as_deref().unwrap_or(&ctx.dir);
            let cloned_dir = ctx
                .dir
                .strip_prefix(live_root)
                .ok()
                .map(|rel| active_tx.workdir().join(rel))
                .filter(|p| p.is_dir())
                .unwrap_or_else(|| active_tx.workdir().to_path_buf());
            (Some(active_tx.workdir().to_path_buf()), cloned_dir)
        }
        None => (ctx.root.clone(), ctx.dir.clone()),
    };
    let max_deletions_cap =
        (ctx.mode == "write").then_some(effective_caps.capabilities.max_deletions);
    let sandbox_spec = build_sandbox_spec(ctx, exec_root.as_deref(), &exec_dir, effective_caps);
    Ok((
        tx,
        sandbox_mode,
        sandbox_spec,
        max_deletions_cap,
        exec_root,
        exec_dir,
    ))
}

fn build_sandbox_spec(
    ctx: &RunContext,
    exec_root: Option<&Path>,
    exec_dir: &Path,
    capabilities: policy::EffectiveCapabilities,
) -> crate::sandbox::SandboxSpec {
    let base = exec_root.unwrap_or(exec_dir);
    let state_dir = state_dir_path();
    let mut protected_paths = Vec::new();
    for entry in ctx.protected_paths.iter().filter(|p| !p.path.is_empty()) {
        let p = resolve_path(&entry.path, Some(base));
        if !protected_paths.contains(&p) {
            protected_paths.push(p);
        }
        if let Some(live_root) = ctx.root.as_deref().filter(|r| *r != base) {
            let live_p = resolve_path(&entry.path, Some(live_root));
            if !protected_paths.contains(&live_p) {
                protected_paths.push(live_p);
            }
        }
    }
    let mut deny_write_paths = vec![state_dir.clone()];
    let base_git = base.join(".git");
    if base_git.exists() {
        deny_write_paths.push(base_git);
    }
    if let Some(live_root) = ctx.root.as_deref().filter(|r| *r != base) {
        let live_git = live_root.join(".git");
        if live_git.exists() {
            deny_write_paths.push(live_git);
        }
    }
    crate::sandbox::SandboxSpec {
        workdir: exec_dir.to_owned(),
        allowed_paths: ctx
            .allowed_paths
            .iter()
            .map(|p| base.join(&p.display))
            .collect(),
        protected_paths,
        deny_write_paths,
        deny_read_paths: vec![state_dir.join("leaf-tokens")],
        deny_ipc_dirs: vec![state_dir.join("run")],
        receipt_key_path: crate::receipt::default_key_path(),
        capabilities,
        temp_dir: None,
    }
}

fn start_workspace_tx(
    ctx: &RunContext,
    tx_mode: policy::TxMode,
    run_id: &str,
) -> io::Result<Option<crate::tx::WorkspaceTx>> {
    if tx_mode == policy::TxMode::Off || ctx.mode != "write" {
        return Ok(None);
    }
    let Some(root) = ctx.root.as_deref() else {
        return if tx_mode == policy::TxMode::Enforce {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--tx enforce requires a git repository",
            ))
        } else {
            Ok(None)
        };
    };
    match crate::tx::WorkspaceTx::begin(root, &state_dir_path(), run_id, &ctx.cfg) {
        Ok(tx) => {
            eprintln!("[ORCH-TX] started strategy={}", tx.strategy().as_str());
            Ok(Some(tx))
        }
        Err(e) if tx_mode == policy::TxMode::Enforce => Err(e),
        Err(e) => {
            eprintln!("[ORCH-TX] fallback=in_place reason={e}");
            Ok(None)
        }
    }
}

fn persist_tx_receipt(
    state_dir: &Path,
    run_id: &str,
    signed: Option<&crate::receipt::SignedReceipt<crate::tx::TxCommitReceipt>>,
) -> Option<PathBuf> {
    let receipt = signed?;
    let dir = state_dir.join("receipts");
    if let Err(e) = fs::create_dir_all(&dir) {
        eprintln!("chain-home: warning: failed to create receipts dir: {e}");
        return None;
    }
    let path = dir.join(format!("tx-{run_id}.json"));
    if let Err(e) = crate::ledger::atomic_json(&path, receipt) {
        eprintln!("chain-home: warning: failed to persist tx receipt: {e}");
        return None;
    }
    Some(path)
}

pub(super) fn finish_workspace_tx(
    tx: Option<crate::tx::WorkspaceTx>,
    ctx: &RunContext,
    run_id: &str,
    allow_deletions: bool,
    max_deletions_cap: Option<usize>,
    pending_att: Option<attestation::VerificationAttestation>,
    outcome: io::Result<AttemptOutcome>,
) -> io::Result<AttemptOutcome> {
    let Some(tx) = tx else {
        return outcome;
    };
    let state_dir = state_dir_path();
    let key_path = crate::receipt::default_key_path();
    match outcome {
        Ok(AttemptOutcome::Completed(0, _)) => {
            let verif = tx.verify_before_commit(
                &ctx.cfg,
                &ctx.protected_paths,
                allow_deletions,
                max_deletions_cap,
            )?;
            if !verif.passed {
                eprintln!(
                    "[ORCH-TX] status=ROLLED_BACK reasons={}",
                    verif.reasons.join("; ")
                );
                tx.rollback();
                return Ok(AttemptOutcome::TxRolledBack);
            }
            let strategy = tx.strategy().as_str();
            let changed = verif.changed_files.len() + verif.deleted_files.len();
            match tx.commit(&verif, Some(&key_path)) {
                Ok(committed) => {
                    let saved = persist_tx_receipt(&state_dir, run_id, committed.signed.as_ref());
                    let suffix = saved
                        .map(|p| format!(" receipt={}", p.display()))
                        .unwrap_or_default();
                    eprintln!(
                        "[ORCH-TX] status=COMMITTED strategy={strategy} changed={changed}{suffix}"
                    );
                    if let Some(att) = pending_att {
                        if let Err(e) =
                            attestation::save_signed_attestation(&state_dir, &key_path, &att)
                        {
                            eprintln!("[ORCH-ATTESTATION] status=DEFERRED_SAVE_FAILED error={e}");
                            if ctx.cfg.policy.require_signed_receipts {
                                return Ok(AttemptOutcome::Completed(2, None));
                            }
                        }
                    }
                    Ok(AttemptOutcome::Completed(0, None))
                }
                Err(e) => {
                    eprintln!("[ORCH-TX] status=ROLLED_BACK error={e}");
                    Ok(AttemptOutcome::TxRolledBack)
                }
            }
        }
        other => {
            eprintln!("[ORCH-TX] status=ROLLED_BACK reason=worker_non_success");
            tx.rollback();
            other
        }
    }
}
