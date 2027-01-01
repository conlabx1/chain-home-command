use super::{attestation, guard::AttemptOutcome, RunContext};
use crate::{
    config::state_dir_path,
    paths::{home_dir, resolve_path},
    policy,
};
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
    engine_name: &str,
    cli_sandbox: Option<policy::SandboxMode>,
    cli_tx: Option<policy::TxMode>,
    tier: &str,
    run_id: &str,
) -> io::Result<TxSandboxSetup> {
    let effective_caps =
        policy::resolve_capabilities(&ctx.cfg.policy, Some(tier), &ctx.mode, ctx.untrusted);
    let mut sandbox_mode = match cli_sandbox {
        Some(m) if !ctx.untrusted || m.rank() >= effective_caps.sandbox_mode.rank() => m,
        Some(_) => effective_caps.sandbox_mode,
        None => effective_caps.sandbox_mode,
    };
    if ctx.untrusted && sandbox_mode == policy::SandboxMode::Off {
        sandbox_mode = policy::SandboxMode::Auto;
    }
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
    let sandbox_spec = build_sandbox_spec(
        ctx,
        engine_name,
        exec_root.as_deref(),
        &exec_dir,
        effective_caps,
    );
    Ok((
        tx,
        sandbox_mode,
        sandbox_spec,
        max_deletions_cap,
        exec_root,
        exec_dir,
    ))
}

pub(super) fn tighten_capabilities_for_tier(
    policy_cfg: &policy::PolicyConfig,
    prior: &policy::EffectiveCapabilities,
    next_tier: &str,
    mode: &str,
    untrusted: bool,
) -> policy::EffectiveCapabilities {
    let mut escalated = policy::resolve_capabilities(policy_cfg, Some(next_tier), mode, untrusted);
    escalated.capabilities = escalated.capabilities.intersect(&prior.capabilities);
    if prior.sandbox_mode.rank() > escalated.sandbox_mode.rank() {
        escalated.sandbox_mode = prior.sandbox_mode;
    }
    if prior.tx_mode.rank() > escalated.tx_mode.rank() {
        escalated.tx_mode = prior.tx_mode;
    }
    escalated.require_signed_receipts |= prior.require_signed_receipts;
    escalated.untrusted |= prior.untrusted;
    escalated
}

fn default_deny_read_paths(
    home: &Path,
    state_dir: &Path,
    exec_dir: &Path,
    engine_name: &str,
    pool: Option<&str>,
) -> Vec<PathBuf> {
    crate::sandbox::default_deny_read_paths(home, state_dir, exec_dir, Some(engine_name), pool)
}

impl crate::sandbox::SandboxSpec {
    fn restrict_offline_home_reads(&mut self, home: &Path) {
        if self.capabilities.untrusted && !self.capabilities.capabilities.network {
            let private = [
                ".claude",
                ".claude.json",
                ".gemini",
                ".config/antigravity",
                ".config/agy",
            ]
            .map(|rel| resolve_path(rel, Some(home)));
            self.home_read_allows.retain(|p| !private.contains(p));
        }
    }

    pub(crate) fn isolate_staged_codex_home(&mut self, home: &Path, exec_dir: &Path) {
        self.isolate_staged_codex_home_with_env(home, exec_dir, |key| std::env::var_os(key));
    }

    fn isolate_staged_codex_home_with_env(
        &mut self,
        home: &Path,
        exec_dir: &Path,
        get_env: impl Fn(&str) -> Option<std::ffi::OsString>,
    ) {
        const CODEX_SENSITIVE_ENTRIES: &[&str] = &[
            "auth.json",
            "config.toml",
            "history.jsonl",
            "sessions",
            "archived_sessions",
            "log",
            "shell_snapshots",
        ];
        if !self.ephemeral_codex_home {
            return;
        }
        let exec_dir = resolve_path(&exec_dir.to_string_lossy(), None);
        let relocated = ["CODEX_HOME", "CHAIN_HOME_CODEX_HOME"]
            .into_iter()
            .filter_map(get_env)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        for candidate in std::iter::once(home.join(".codex")).chain(relocated) {
            let path = resolve_path(&candidate.to_string_lossy(), None);
            self.home_read_allows.retain(|p| p != &path);
            if !crate::paths::is_path_equal_or_inside(&exec_dir, &path) {
                if !self.deny_read_paths.contains(&path) {
                    self.deny_read_paths.push(path);
                }
                continue;
            }
            // Keep the execution directory and its ancestors readable.
            let mut deny_child = |child: PathBuf| {
                if !crate::paths::is_path_equal_or_inside(&exec_dir, &child)
                    && !self.deny_read_paths.contains(&child)
                {
                    self.deny_read_paths.push(child);
                }
            };
            for name in CODEX_SENSITIVE_ENTRIES {
                deny_child(path.join(name));
            }
            if !crate::paths::same_path(&exec_dir, &path) {
                if let Ok(entries) = fs::read_dir(&path) {
                    for entry in entries.flatten() {
                        deny_child(resolve_path(&entry.path().to_string_lossy(), None));
                    }
                }
            }
        }
    }
}

fn build_sandbox_spec(
    ctx: &RunContext,
    engine_name: &str,
    exec_root: Option<&Path>,
    exec_dir: &Path,
    capabilities: policy::EffectiveCapabilities,
) -> crate::sandbox::SandboxSpec {
    let base = exec_root.unwrap_or(exec_dir);
    let state_dir = state_dir_path();
    let home = home_dir();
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
    let mut deny_write_paths = vec![state_dir.clone(), base.join(".git")];
    if let Some(live_root) = ctx.root.as_deref().filter(|r| *r != base) {
        deny_write_paths.push(live_root.join(".git"));
    }
    let pool = ctx
        .cfg
        .engines
        .get(engine_name)
        .map(|cfg| cfg.effective_pool(engine_name));
    let (cred_engine, cred_pool) =
        crate::sandbox::credential_provider(&capabilities, engine_name, pool.as_deref());
    let deny_read_paths = crate::sandbox::default_deny_read_paths(
        &home,
        &state_dir,
        exec_dir,
        cred_engine,
        cred_pool,
    );
    let home_read_allows = crate::sandbox::default_home_read_allows(
        &home,
        exec_dir,
        exec_root,
        Some(engine_name),
        pool.as_deref(),
    );
    let deny_ipc_dirs = crate::sandbox::default_deny_ipc_paths(&home, &state_dir);
    let deny_loopback = !capabilities.capabilities.allow_loopback;
    let allow_read_files = crate::sandbox::default_allow_read_files(
        &home,
        Some(engine_name),
        pool.as_deref(),
        ctx.untrusted,
    );
    let ephemeral_codex_home = crate::sandbox::should_use_ephemeral_codex_home(
        Some(engine_name),
        pool.as_deref(),
        ctx.untrusted,
    );
    let mut spec = crate::sandbox::SandboxSpec {
        workdir: exec_dir.to_owned(),
        allowed_paths: ctx
            .allowed_paths
            .iter()
            .map(|p| base.join(&p.display))
            .collect(),
        protected_paths,
        deny_write_paths,
        deny_read_paths,
        home_read_allows,
        allow_read_files,
        deny_ipc_dirs,
        deny_loopback,
        receipt_key_path: crate::receipt::default_key_path(),
        capabilities,
        temp_dir: None,
        ephemeral_codex_home,
        workspace_root: exec_root.map(Path::to_owned),
        codex_staging_root: Some(state_dir.join("ephemeral-codex")),
    };
    spec.restrict_offline_home_reads(&home);
    spec.isolate_staged_codex_home(&home, exec_dir);
    spec
}

pub(super) fn sandbox_spec_for_attempt(
    base_spec: &crate::sandbox::SandboxSpec,
    capabilities: &policy::EffectiveCapabilities,
    home: &Path,
    state_dir: &Path,
    exec_dir: &Path,
    canonical: &str,
    pool: &str,
) -> crate::sandbox::SandboxSpec {
    let mut spec = base_spec.clone();
    spec.capabilities = capabilities.clone();
    spec.deny_loopback = !capabilities.capabilities.allow_loopback;
    let (cred_engine, cred_pool) =
        crate::sandbox::credential_provider(capabilities, canonical, Some(pool));
    spec.deny_read_paths =
        crate::sandbox::default_deny_read_paths(home, state_dir, exec_dir, cred_engine, cred_pool);
    let exec_root = base_spec
        .home_read_allows
        .iter()
        .find(|p| exec_dir != p.as_path() && exec_dir.starts_with(p))
        .map(PathBuf::as_path);
    spec.home_read_allows = crate::sandbox::default_home_read_allows(
        home,
        exec_dir,
        exec_root,
        Some(canonical),
        Some(pool),
    );
    spec.allow_read_files = crate::sandbox::default_allow_read_files(
        home,
        Some(canonical),
        Some(pool),
        capabilities.untrusted,
    );
    spec.ephemeral_codex_home = crate::sandbox::should_use_ephemeral_codex_home(
        Some(canonical),
        Some(pool),
        capabilities.untrusted,
    );
    spec.restrict_offline_home_reads(home);
    spec.isolate_staged_codex_home(home, exec_dir);
    spec.codex_staging_root = Some(state_dir.join("ephemeral-codex"));
    spec
}

pub(super) fn build_gate_sandbox_spec(
    ctx: &RunContext,
    state_dir: &Path,
    run_dir: &Path,
    root: Option<&Path>,
    temp_dir: Option<PathBuf>,
    sandbox_mode: policy::SandboxMode,
) -> crate::sandbox::SandboxSpec {
    let home = home_dir();
    let base = root.unwrap_or(run_dir);
    let mut protected_paths = Vec::new();
    for entry in ctx.protected_paths.iter().filter(|p| !p.path.is_empty()) {
        for a in [Some(base), ctx.root.as_deref()].into_iter().flatten() {
            let p = resolve_path(&entry.path, Some(a));
            if !protected_paths.contains(&p) {
                protected_paths.push(p);
            }
        }
    }
    let mut deny_write_paths = vec![state_dir.to_owned()];
    let mut deny_read_paths =
        crate::sandbox::default_deny_read_paths(&home, state_dir, run_dir, None, None);
    for dir in [Some(run_dir), root, ctx.root.as_deref()]
        .into_iter()
        .flatten()
    {
        let git = dir.join(".git");
        if ctx.untrusted && git.exists() && !deny_read_paths.contains(&git) {
            deny_read_paths.push(git.clone());
        }
        if !deny_write_paths.contains(&git) {
            deny_write_paths.push(git);
        }
    }
    let allow_loopback = !ctx.untrusted && ctx.cfg.workflow.gate_allow_loopback;
    let mut caps = policy::resolve_capabilities(&ctx.cfg.policy, None, "write", ctx.untrusted);
    caps.sandbox_mode = sandbox_mode;
    if !ctx.untrusted {
        caps.capabilities.fs_write = true;
    }
    caps.capabilities.network = !ctx.untrusted && ctx.cfg.workflow.gate_network;
    caps.capabilities.allow_loopback = allow_loopback;
    let allowed_paths = if caps.capabilities.fs_write {
        ctx.allowed_paths
            .iter()
            .map(|p| base.join(&p.display))
            .collect()
    } else {
        Vec::new()
    };
    crate::sandbox::SandboxSpec {
        workdir: run_dir.to_owned(),
        allowed_paths,
        protected_paths,
        deny_write_paths,
        deny_read_paths,
        home_read_allows: crate::sandbox::default_home_read_allows(
            &home, run_dir, root, None, None,
        ),
        allow_read_files: Vec::new(),
        deny_ipc_dirs: crate::sandbox::default_deny_ipc_paths(&home, state_dir),
        deny_loopback: !allow_loopback,
        receipt_key_path: crate::receipt::default_key_path(),
        capabilities: caps,
        temp_dir,
        ephemeral_codex_home: false,
        workspace_root: root.map(Path::to_owned),
        codex_staging_root: Some(state_dir.join("ephemeral-codex")),
    }
}

pub(super) fn preflight_spec(
    cfg: &crate::config::ChainHomeConfig,
    protected_paths: &[crate::config::ProtectedPathConfig],
    dir: &Path,
    base: &Path,
    engine_name: &str,
) -> Option<crate::sandbox::SandboxSpec> {
    if cfg.policy.sandbox_mode == policy::SandboxMode::Off {
        return None;
    }
    let state_dir = state_dir_path();
    let home = home_dir();
    let mut protected = Vec::new();
    for entry in protected_paths.iter().filter(|p| !p.path.is_empty()) {
        let p = resolve_path(&entry.path, Some(base));
        if !protected.contains(&p) {
            protected.push(p);
        }
    }
    let (pool, tier) = cfg
        .engines
        .get(engine_name)
        .map(|e| (e.effective_pool(engine_name), e.tier.as_str()))
        .unwrap_or_else(|| (engine_name.to_owned(), "readonly"));
    let caps = policy::resolve_capabilities(&cfg.policy, Some(tier), "readonly", false);
    let home_read_allows = crate::sandbox::default_home_read_allows(
        &home,
        dir,
        (base != dir).then_some(base),
        Some(engine_name),
        Some(&pool),
    );
    let deny_ipc_dirs = crate::sandbox::default_deny_ipc_paths(&home, &state_dir);
    let deny_loopback = !caps.capabilities.allow_loopback;
    let allow_read_files =
        crate::sandbox::default_allow_read_files(&home, Some(engine_name), Some(&pool), false);
    let ephemeral_codex_home =
        crate::sandbox::should_use_ephemeral_codex_home(Some(engine_name), Some(&pool), false);
    let mut spec = crate::sandbox::SandboxSpec {
        workdir: dir.to_owned(),
        allowed_paths: Vec::new(),
        protected_paths: protected,
        deny_write_paths: vec![state_dir.clone(), base.join(".git")],
        deny_read_paths: default_deny_read_paths(&home, &state_dir, dir, engine_name, Some(&pool)),
        home_read_allows,
        allow_read_files,
        deny_ipc_dirs,
        deny_loopback,
        receipt_key_path: crate::receipt::default_key_path(),
        capabilities: caps,
        temp_dir: None,
        ephemeral_codex_home,
        workspace_root: None,
        codex_staging_root: Some(state_dir.join("ephemeral-codex")),
    };
    spec.isolate_staged_codex_home(&home, dir);
    Some(spec)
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
                if ctx.untrusted {
                    eprintln!(
                        "[ORCH-TX] status=ROLLED_BACK reasons_count={}",
                        verif.reasons.len()
                    );
                } else {
                    let reasons = verif
                        .reasons
                        .iter()
                        .map(|reason| {
                            crate::runner::handoff::sanitize_untrusted_field(reason, false)
                        })
                        .collect::<Vec<_>>();
                    eprintln!(
                        "[ORCH-TX] status=ROLLED_BACK reasons={}",
                        reasons.join("; ")
                    );
                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn default_deny_read_paths_respects_engine_and_skips_workdir_ancestors() {
        let tmp = TempDir::new();
        let home = tmp.0.join("home");
        let state = tmp.0.join("state");
        let work = tmp.0.join("work");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&state).unwrap();
        fs::create_dir_all(&work).unwrap();

        let claude = default_deny_read_paths(&home, &state, &work, "claude-opus", None);
        assert!(claude.contains(&resolve_path(".ssh", Some(&home))));
        assert!(claude.contains(&resolve_path(".aws", Some(&home))));
        assert!(claude.contains(&resolve_path("leaf-tokens", Some(&state))));
        assert!(!claude.contains(&resolve_path(".claude/.credentials.json", Some(&home))));
        assert!(claude.contains(&resolve_path(".codex/auth.json", Some(&home))));
        assert!(claude.contains(&resolve_path(".gemini", Some(&home))));

        let anthropic_alias =
            default_deny_read_paths(&home, &state, &work, "custom-writer", Some("anthropic"));
        assert!(anthropic_alias.contains(&resolve_path(".claude/.credentials.json", Some(&home))));
        assert!(anthropic_alias.contains(&resolve_path(".codex/auth.json", Some(&home))));
        assert!(anthropic_alias.contains(&resolve_path(".gemini", Some(&home))));

        let codex = default_deny_read_paths(&home, &state, &work, "codex", None);
        assert!(codex.contains(&resolve_path(".claude/.credentials.json", Some(&home))));
        assert!(!codex.contains(&resolve_path(".codex/auth.json", Some(&home))));
        assert!(codex.contains(&resolve_path(".gemini", Some(&home))));

        let openai_alias =
            default_deny_read_paths(&home, &state, &work, "openai-deep", Some("openai"));
        assert!(openai_alias.contains(&resolve_path(".claude/.credentials.json", Some(&home))));
        assert!(!openai_alias.contains(&resolve_path(".codex/auth.json", Some(&home))));
        assert!(openai_alias.contains(&resolve_path(".gemini", Some(&home))));

        let agy = default_deny_read_paths(&home, &state, &work, "agy-pro", Some("agy-gemini"));
        assert!(agy.contains(&resolve_path(".claude/.credentials.json", Some(&home))));
        assert!(agy.contains(&resolve_path(".codex/auth.json", Some(&home))));
        assert!(!agy.contains(&resolve_path(".gemini", Some(&home))));

        let agy_3p = default_deny_read_paths(&home, &state, &work, "agy-3p", Some("agy-3p"));
        assert!(agy_3p.contains(&resolve_path(".claude/.credentials.json", Some(&home))));
        assert!(agy_3p.contains(&resolve_path(".codex/auth.json", Some(&home))));
        assert!(!agy_3p.contains(&resolve_path(".gemini", Some(&home))));

        for (eng, pool) in [("gemini", None), ("google-pro", Some("google"))] {
            let gem = default_deny_read_paths(&home, &state, &work, eng, pool);
            assert!(gem.contains(&resolve_path(".claude/.credentials.json", Some(&home))));
            assert!(gem.contains(&resolve_path(".codex/auth.json", Some(&home))));
            assert!(
                !gem.contains(&resolve_path(".gemini", Some(&home))),
                "{eng} must not be locked out of ~/.gemini"
            );
        }

        // Working inside ~/.aws skips ~/.aws so the worker isn't locked out of its own workdir.
        let inside_aws = home.join(".aws/project");
        fs::create_dir_all(&inside_aws).unwrap();
        let skipped = default_deny_read_paths(&home, &state, &inside_aws, "gemini", None);
        assert!(!skipped.contains(&resolve_path(".aws", Some(&home))));
        assert!(skipped.contains(&resolve_path(".ssh", Some(&home))));
    }

    #[test]
    fn preflight_isolates_default_and_relocated_codex_homes() {
        let tmp = TempDir::new();
        let mut cfg = crate::config::ChainHomeConfig::default();
        cfg.policy.sandbox_mode = policy::SandboxMode::Auto;
        let home = home_dir();
        let work = tmp.0.join("work");
        let mut spec = preflight_spec(&cfg, &[], &work, &work, "codex").unwrap();
        let default = resolve_path(".codex", Some(&home));
        assert!(spec.ephemeral_codex_home);
        assert!(!spec.home_read_allows.contains(&default));
        assert!(spec.deny_read_paths.contains(&default));

        let relocated = resolve_path("relocated", Some(&tmp.0));
        let chain = resolve_path("chain", Some(&tmp.0));
        spec.home_read_allows
            .extend([relocated.clone(), chain.clone()]);
        spec.isolate_staged_codex_home_with_env(&home, &work, |key| match key {
            "CODEX_HOME" => Some(relocated.clone().into_os_string()),
            "CHAIN_HOME_CODEX_HOME" => Some(chain.clone().into_os_string()),
            _ => None,
        });
        for path in [relocated, chain] {
            assert!(!spec.home_read_allows.contains(&path));
            assert!(spec.deny_read_paths.contains(&path));
        }
        spec.isolate_staged_codex_home_with_env(&home, &work, |_| {
            Some(tmp.0.clone().into_os_string())
        });
        assert!(!spec
            .deny_read_paths
            .contains(&resolve_path(".", Some(&tmp.0))));

        let home = resolve_path("home", Some(&tmp.0));
        let relocated = resolve_path("codex_home", Some(&tmp.0));
        for path in [home.join(".codex"), relocated.clone()] {
            let exec_dir = path.join("sub");
            fs::create_dir_all(&exec_dir).unwrap();
            fs::write(path.join("state.sqlite"), "").unwrap();
            let mut nested = spec.clone();
            nested.home_read_allows = vec![path.clone()];
            nested.deny_read_paths.clear();
            nested.isolate_staged_codex_home_with_env(&home, &exec_dir, |key| {
                (key == "CODEX_HOME").then(|| relocated.clone().into_os_string())
            });
            assert!(!nested.home_read_allows.contains(&path));
            assert!(!nested.deny_read_paths.contains(&path));
            assert!(!nested.deny_read_paths.contains(&exec_dir));
            for name in [
                "auth.json",
                "config.toml",
                "history.jsonl",
                "sessions",
                "archived_sessions",
                "log",
                "shell_snapshots",
                "state.sqlite",
            ] {
                assert!(nested.deny_read_paths.contains(&path.join(name)), "{name}");
            }
        }
    }

    #[test]
    fn build_sandbox_spec_always_denies_dot_git_even_when_missing() {
        let tmp = TempDir::new();
        let non_git = tmp.0.join("plain-dir");
        fs::create_dir_all(&non_git).unwrap();
        let ctx = RunContext {
            name: "codex".into(),
            mode: "write".into(),
            dir: non_git.clone(),
            root: None,
            _repo_lock: None,
            cfg: crate::config::ChainHomeConfig::default(),
            excluded: std::collections::BTreeSet::new(),
            protected_paths: vec![],
            prompt_file: None,
            verify_cmd: None,
            untrusted: false,
            allowed_paths: vec![],
        };
        let caps = policy::resolve_capabilities(&ctx.cfg.policy, Some("fast"), "write", false);
        let spec = build_sandbox_spec(&ctx, "codex", None, &non_git, caps);
        assert!(spec.deny_write_paths.contains(&non_git.join(".git")));
        let profile = crate::sandbox::render_seatbelt_profile(&spec).unwrap();
        assert!(profile.contains(&format!(
            "(deny file-write* (subpath {}))",
            crate::sandbox::seatbelt_quote(&non_git.join(".git")).unwrap()
        )));
    }

    #[test]
    fn untrusted_off_policy_enforces_auto_sandbox_and_gate_spec_has_zero_provider_creds() {
        let tmp = TempDir::new();
        let work = tmp.0.join("work");
        let state = tmp.0.join("state");
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&state).unwrap();
        let mut cfg = crate::config::ChainHomeConfig::default();
        cfg.policy.sandbox_mode = policy::SandboxMode::Off;
        let ctx = RunContext {
            name: "codex".into(),
            mode: "readonly".into(),
            dir: work.clone(),
            root: Some(work.clone()),
            _repo_lock: None,
            cfg,
            excluded: std::collections::BTreeSet::new(),
            protected_paths: vec![],
            prompt_file: None,
            verify_cmd: None,
            untrusted: true,
            allowed_paths: vec![],
        };
        let (_tx, sb_mode, spec, _max_del, _root, _dir) = prepare_tx_and_sandbox(
            &ctx,
            "codex",
            Some(policy::SandboxMode::Off),
            None,
            "fast",
            "ORCH-test-untrusted",
        )
        .unwrap();
        assert_eq!(sb_mode, policy::SandboxMode::Auto);
        assert!(spec.ephemeral_codex_home);
        assert!(spec.deny_loopback);
        assert!(spec
            .deny_ipc_dirs
            .contains(&PathBuf::from("/var/run/docker.sock")));

        let home = home_dir();
        let claude = build_sandbox_spec(&ctx, "claude", None, &work, spec.capabilities.clone());
        assert!(claude
            .deny_read_paths
            .contains(&resolve_path(".claude/.credentials.json", Some(&home))));
        for rel in [".claude", ".claude.json"] {
            assert!(!claude
                .home_read_allows
                .contains(&resolve_path(rel, Some(&home))));
        }
        assert!(claude
            .home_read_allows
            .contains(&resolve_path(".local/share/claude", Some(&home))));
        let gemini = sandbox_spec_for_attempt(
            &claude,
            &spec.capabilities,
            &home,
            &state,
            &work,
            "gemini",
            "google",
        );
        for rel in [".gemini", ".config/antigravity", ".config/agy"] {
            assert!(gemini
                .deny_read_paths
                .contains(&resolve_path(rel, Some(&home))));
            assert!(!gemini
                .home_read_allows
                .contains(&resolve_path(rel, Some(&home))));
        }

        let clone_root = tmp.0.join("clone");
        let run_dir = clone_root.join("subdir");
        fs::create_dir_all(&run_dir).unwrap();
        fs::create_dir(work.join(".git")).unwrap();
        fs::write(clone_root.join(".git"), "gitdir: ../work/.git").unwrap();
        let gate_spec = build_gate_sandbox_spec(
            &ctx,
            &state,
            &run_dir,
            Some(&clone_root),
            None,
            policy::SandboxMode::Auto,
        );
        assert!(!gate_spec.deny_read_paths.contains(&run_dir.join(".git")));
        assert!(gate_spec.deny_write_paths.contains(&run_dir.join(".git")));
        for dir in [&clone_root, &work] {
            assert!(gate_spec.deny_read_paths.contains(&dir.join(".git")));
            assert!(gate_spec.deny_write_paths.contains(&dir.join(".git")));
        }
        assert!(!gate_spec.capabilities.capabilities.fs_write);
        assert!(gate_spec.allowed_paths.is_empty());
        assert!(!gate_spec.capabilities.capabilities.network);
        assert!(!gate_spec.capabilities.capabilities.allow_loopback);
        assert!(gate_spec.deny_loopback);
        assert_eq!(
            gate_spec.codex_staging_root,
            Some(state.join("ephemeral-codex"))
        );
        for cred in [".claude", ".claude.json", ".codex", ".gemini"] {
            assert!(
                !gate_spec
                    .home_read_allows
                    .contains(&resolve_path(cred, Some(&home))),
                "gate must not allow reading {cred}"
            );
        }
        assert!(gate_spec
            .deny_read_paths
            .contains(&resolve_path(".claude/.credentials.json", Some(&home))));
        assert!(gate_spec
            .deny_read_paths
            .contains(&resolve_path(".codex/auth.json", Some(&home))));
        assert!(gate_spec
            .deny_read_paths
            .contains(&resolve_path(".gemini", Some(&home))));
        assert!(!gate_spec.ephemeral_codex_home);

        // Trusted gate_allow_loopback enables loopback only when !untrusted, and preserves allowed_paths.
        let mut trusted_ctx = ctx;
        trusted_ctx.untrusted = false;
        trusted_ctx.cfg.workflow.gate_allow_loopback = true;
        trusted_ctx.allowed_paths = vec![crate::runner::scope::NormalizedRepoPath {
            display: "src".into(),
            key_components: vec!["src".into()],
        }];
        let trusted_gate = build_gate_sandbox_spec(
            &trusted_ctx,
            &state,
            &work,
            Some(&work),
            None,
            policy::SandboxMode::Auto,
        );
        assert!(trusted_gate.capabilities.capabilities.fs_write);
        assert!(!trusted_gate.deny_read_paths.contains(&work.join(".git")));
        assert_eq!(trusted_gate.allowed_paths, vec![work.join("src")]);
        assert!(trusted_gate.capabilities.capabilities.allow_loopback);
        assert!(!trusted_gate.deny_loopback);
    }
}
