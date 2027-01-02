use super::{attestation, guard::AttemptOutcome, RunContext};
use crate::sandbox::{self, SandboxSpec};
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
    SandboxSpec,
    Option<usize>,
    Option<PathBuf>,
    PathBuf,
);

pub(super) fn check_sandbox_write(
    sandbox: policy::SandboxMode,
    mode: &str,
    caps: &policy::EffectiveCapabilities,
) -> io::Result<()> {
    if sandbox != policy::SandboxMode::Off && mode == "write" && !caps.capabilities.fs_write {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "policy denies fs_write for sandboxed write run (tier={}, untrusted={})",
                caps.tier, caps.untrusted
            ),
        ));
    }
    Ok(())
}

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
        _ => effective_caps.sandbox_mode,
    };
    if ctx.untrusted && sandbox_mode == policy::SandboxMode::Off {
        sandbox_mode = policy::SandboxMode::Auto;
    }
    let tx_mode = match cli_tx {
        Some(m) if !ctx.untrusted || m.rank() >= effective_caps.tx_mode.rank() => m,
        _ => effective_caps.tx_mode,
    };
    check_sandbox_write(sandbox_mode, &ctx.mode, &effective_caps)?;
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

impl SandboxSpec {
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

fn protected_paths(
    entries: &[crate::config::ProtectedPathConfig],
    base: &Path,
    live: Option<&Path>,
) -> Vec<PathBuf> {
    let mut paths = vec![];
    for entry in entries.iter().filter(|e| !e.path.is_empty()) {
        for root in [Some(base), live].into_iter().flatten() {
            let p = resolve_path(&entry.path, Some(root));
            if !paths.contains(&p) {
                paths.push(p);
            }
        }
    }
    paths
}

pub(super) fn base_spec(
    dir: &Path,
    root: Option<&Path>,
    state: &Path,
    home: &Path,
    caps: policy::EffectiveCapabilities,
) -> SandboxSpec {
    SandboxSpec {
        workdir: dir.into(),
        workspace_root: root.map(Path::to_owned),
        protected_paths: vec![],
        allowed_paths: vec![],
        deny_write_paths: vec![state.into()],
        deny_read_paths: vec![],
        home_read_allows: vec![],
        allow_read_files: vec![],
        deny_ipc_dirs: sandbox::default_deny_ipc_paths(home, state),
        deny_loopback: !caps.capabilities.allow_loopback,
        receipt_key_path: crate::receipt::default_key_path(),
        capabilities: caps,
        temp_dir: None,
        ephemeral_codex_home: false,
        codex_staging_root: Some(state.join("ephemeral-codex")),
    }
}

impl SandboxSpec {
    fn configure_worker(
        &mut self,
        home: &Path,
        state: &Path,
        dir: &Path,
        root: Option<&Path>,
        engine: &str,
        pool: Option<&str>,
    ) {
        let caps = &self.capabilities;
        let (name, provider) = sandbox::credential_provider(caps, engine, pool);
        self.deny_read_paths = sandbox::default_deny_read_paths(home, state, dir, name, provider);
        let name = Some(engine);
        self.home_read_allows = sandbox::default_home_read_allows(home, dir, root, name, pool);
        self.allow_read_files = sandbox::default_allow_read_files(home, name, pool, caps.untrusted);
        self.ephemeral_codex_home =
            sandbox::should_use_ephemeral_codex_home(name, pool, caps.untrusted);
        self.deny_loopback = !caps.capabilities.allow_loopback;
        self.restrict_offline_home_reads(home);
        self.isolate_staged_codex_home(home, dir);
    }
}

impl RunContext {
    fn allowed_paths_in(&self, base: &Path) -> Vec<PathBuf> {
        self.allowed_paths
            .iter()
            .map(|p| base.join(&p.display))
            .collect()
    }
}
fn build_sandbox_spec(
    ctx: &RunContext,
    engine: &str,
    root: Option<&Path>,
    dir: &Path,
    caps: policy::EffectiveCapabilities,
) -> SandboxSpec {
    let base = root.unwrap_or(dir);
    let live = ctx.root.as_deref().filter(|r| *r != base);
    let (state, home) = (state_dir_path(), home_dir());
    let mut spec = base_spec(dir, root, &state, &home, caps);
    spec.protected_paths = protected_paths(&ctx.protected_paths, base, live);
    spec.allowed_paths = ctx.allowed_paths_in(base);
    for path in [Some(base), live].into_iter().flatten() {
        spec.deny_write_paths.push(path.join(".git"));
    }
    let pool = ctx
        .cfg
        .engines
        .get(engine)
        .map(|e| e.effective_pool(engine));
    spec.configure_worker(&home, &state, dir, root, engine, pool.as_deref());
    spec
}

pub(super) fn sandbox_spec_for_attempt(
    base: &SandboxSpec,
    caps: &policy::EffectiveCapabilities,
    home: &Path,
    state: &Path,
    dir: &Path,
    engine: &str,
    pool: &str,
) -> SandboxSpec {
    let mut spec = base.clone();
    spec.capabilities = caps.clone();
    let root = base
        .home_read_allows
        .iter()
        .find(|p| dir != p.as_path() && dir.starts_with(p))
        .map(PathBuf::as_path);
    spec.configure_worker(home, state, dir, root, engine, Some(pool));
    spec.codex_staging_root = Some(state.join("ephemeral-codex"));
    spec
}

pub(super) fn build_gate_sandbox_spec(
    ctx: &RunContext,
    state_dir: &Path,
    run_dir: &Path,
    root: Option<&Path>,
    temp_dir: Option<PathBuf>,
    sandbox_mode: policy::SandboxMode,
) -> SandboxSpec {
    let home = home_dir();
    let base = root.unwrap_or(run_dir);
    let mut caps = policy::resolve_capabilities(&ctx.cfg.policy, None, "write", ctx.untrusted);
    caps.sandbox_mode = sandbox_mode;
    caps.capabilities.fs_write |= !ctx.untrusted;
    caps.capabilities.network = !ctx.untrusted && ctx.cfg.workflow.gate_network;
    caps.capabilities.allow_loopback = !ctx.untrusted && ctx.cfg.workflow.gate_allow_loopback;
    let mut spec = base_spec(run_dir, root, state_dir, &home, caps);
    spec.temp_dir = temp_dir;
    spec.protected_paths = protected_paths(&ctx.protected_paths, base, ctx.root.as_deref());
    if spec.capabilities.capabilities.fs_write {
        spec.allowed_paths = ctx.allowed_paths_in(base);
    }
    spec.home_read_allows = sandbox::default_home_read_allows(&home, run_dir, root, None, None);
    spec.deny_read_paths = sandbox::default_deny_read_paths(&home, state_dir, run_dir, None, None);
    for dir in [Some(run_dir), root, ctx.root.as_deref()]
        .into_iter()
        .flatten()
    {
        let git = dir.join(".git");
        if ctx.untrusted && git.exists() && !spec.deny_read_paths.contains(&git) {
            spec.deny_read_paths.push(git.clone());
        }
        if !spec.deny_write_paths.contains(&git) {
            spec.deny_write_paths.push(git);
        }
    }
    spec
}

pub(super) fn preflight_spec(
    cfg: &crate::config::ChainHomeConfig,
    protected_paths: &[crate::config::ProtectedPathConfig],
    dir: &Path,
    base: &Path,
    engine_name: &str,
) -> Option<SandboxSpec> {
    if cfg.policy.sandbox_mode == policy::SandboxMode::Off {
        return None;
    }
    let state_dir = state_dir_path();
    let home = home_dir();
    let (pool, tier) = cfg
        .engines
        .get(engine_name)
        .map(|e| (e.effective_pool(engine_name), e.tier.as_str()))
        .unwrap_or_else(|| (engine_name.to_owned(), "readonly"));
    let caps = policy::resolve_capabilities(&cfg.policy, Some(tier), "readonly", false);
    let mut spec = base_spec(dir, None, &state_dir, &home, caps);
    spec.protected_paths = self::protected_paths(protected_paths, base, None);
    spec.deny_write_paths.push(base.join(".git"));
    let name = Some(engine_name);
    let pool = Some(pool.as_str());
    let root = (base != dir).then_some(base);
    spec.deny_read_paths = sandbox::default_deny_read_paths(&home, &state_dir, dir, name, pool);
    spec.home_read_allows = sandbox::default_home_read_allows(&home, dir, root, name, pool);
    spec.allow_read_files = sandbox::default_allow_read_files(&home, name, pool, false);
    spec.ephemeral_codex_home = sandbox::should_use_ephemeral_codex_home(name, pool, false);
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
    let path = dir.join(format!("tx-{run_id}.json"));
    if let Err(e) = crate::fs_util::write_private_json(&path, receipt) {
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

        let paths = [
            ".claude/.credentials.json",
            ".codex/auth.json",
            ".gemini",
            ".ssh",
            ".aws",
        ];
        for (name, pool, allowed) in [
            ("claude-opus", None, Some(0)),
            ("custom-writer", Some("anthropic"), None),
            ("codex", None, Some(1)),
            ("openai-deep", Some("openai"), Some(1)),
            ("agy-pro", Some("agy-gemini"), Some(2)),
            ("agy-3p", Some("agy-3p"), Some(2)),
            ("gemini", None, Some(2)),
            ("google-pro", Some("google"), Some(2)),
        ] {
            let deny = sandbox::default_deny_read_paths(&home, &state, &work, Some(name), pool);
            assert!(deny.contains(&resolve_path("leaf-tokens", Some(&state))));
            for (i, path) in paths.iter().enumerate() {
                let p = resolve_path(path, Some(&home));
                assert_eq!(deny.contains(&p), Some(i) != allowed, "{name} {path}");
            }
        }
        // Working inside ~/.aws skips ~/.aws so the worker isn't locked out of its own workdir.
        let inside_aws = home.join(".aws/project");
        fs::create_dir_all(&inside_aws).unwrap();
        let skipped =
            sandbox::default_deny_read_paths(&home, &state, &inside_aws, Some("gemini"), None);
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
            ..Default::default()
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
            cfg,
            untrusted: true,
            ..Default::default()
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
        let path = |s: &str| resolve_path(s, Some(&home));
        assert!(claude
            .deny_read_paths
            .contains(&path(".claude/.credentials.json")));
        for rel in [".claude", ".claude.json"] {
            assert!(!claude.home_read_allows.contains(&path(rel)));
        }
        assert!(claude
            .home_read_allows
            .contains(&path(".local/share/claude")));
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
            assert!(gemini.deny_read_paths.contains(&path(rel)));
            assert!(!gemini.home_read_allows.contains(&path(rel)));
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
            assert!(!gate_spec.home_read_allows.contains(&path(cred)), "{cred}");
        }
        for cred in [".claude/.credentials.json", ".codex/auth.json", ".gemini"] {
            assert!(gate_spec.deny_read_paths.contains(&path(cred)), "{cred}");
        }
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
