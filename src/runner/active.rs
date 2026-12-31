use super::process;
use crate::{
    config::{state_dir_path, EngineConfig},
    ledger::{
        append_event, now, remove_active_run, revoke_leaf_token, write_active_run, ActiveRunRecord,
        LedgerEvent, WorkerRunSummary,
    },
};
use std::{
    env, fs,
    io::{self, Write},
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
    time::Instant,
};

pub(super) struct Active {
    pub(super) dir: PathBuf,
    pub(super) worker: WorkerRunSummary,
    pub(super) active_record: ActiveRunRecord,
    pub(super) started: Instant,
    pub(super) pending: bool,
    pub(super) pid: Option<u32>,
    pub(super) temp: Option<PathBuf>,
}

impl Active {
    pub(super) fn track_child(&mut self, pid: Option<u32>) {
        self.pid = pid;
        self.active_record.child_pid = pid;
        self.touch_activity();
    }

    pub(super) fn record_stall(&mut self) -> io::Result<()> {
        self.worker.timestamp = now();
        self.worker.stall_recoveries = self.worker.stall_recoveries.saturating_add(1);
        self.event("worker_stall")
    }

    pub(super) fn touch_activity(&mut self) {
        self.active_record.last_activity_at = now();
        if let Err(e) = write_active_run(&self.dir, &self.active_record) {
            eprintln!("chain-home: {e}");
        }
    }

    fn cleanup(&mut self) -> io::Result<()> {
        if let Some(pid) = self.pid.take() {
            process::kill_tree(pid);
        }
        if let Err(e) = remove_active_run(&self.dir, &self.worker.run_id) {
            eprintln!("chain-home: {e}");
        }
        if let Some(p) = self.temp.take() {
            fs::remove_file(p)?;
        }
        revoke_leaf_token(&self.dir, &self.worker.run_id)
    }

    pub(super) fn event(&self, name: &str) -> io::Result<()> {
        append_event(
            &self.dir,
            &LedgerEvent {
                event: name.into(),
                worker: self.worker.clone(),
                ..Default::default()
            },
        )
    }

    pub(super) fn finish(&mut self, verdict: &str, code: i32) -> io::Result<()> {
        self.cleanup()?;
        self.worker.change_verdict = verdict.into();
        self.worker.exit_code = Some(code);
        self.worker.timestamp = now();
        self.worker.duration_sec = self.started.elapsed().as_secs_f64();
        self.worker.provider_pool = self.active_record.provider_pool.clone();
        if self.worker.requested_model.is_empty() && !self.active_record.model.is_empty() {
            self.worker.requested_model = self.active_record.model.clone();
        }
        let workdir = std::path::Path::new(&self.worker.workdir);
        self.worker.tree_hash = crate::paths::find_git_root(workdir)
            .and_then(|root| super::attestation::capture_tree_fingerprint(&root).ok())
            .map(|fp| fp.tree_hash)
            .unwrap_or_default();
        self.worker.event_sig.clear();
        self.worker.event_key_id.clear();
        let key_path = crate::receipt::default_key_path();
        if let Err(e) =
            crate::ledger::sign_worker_summary_with_key_path(&mut self.worker, &key_path)
        {
            eprintln!("chain-home: warning: failed to sign ledger event: {e}");
        }
        self.event("worker_run")?;
        self.pending = false;
        Ok(())
    }

    pub(super) fn observe_models(&mut self, model: &str, observed: &[String]) -> Option<String> {
        let mismatch = process::detect_model_mismatch(model, observed);
        self.worker.requested_model = model.into();
        self.worker.actual_model = mismatch
            .as_ref()
            .or(observed.last())
            .cloned()
            .unwrap_or_default();
        self.worker.model_downgraded = mismatch.is_some();
        mismatch
    }

    pub(super) fn record_deletion_guard(&mut self) -> io::Result<()> {
        self.worker.timestamp = now();
        self.worker.deletion_guarded = true;
        self.event("worker_deletion_guard")?;
        self.worker.deletion_guarded = false;
        Ok(())
    }

    pub(super) fn record_downgrade(&mut self) -> io::Result<()> {
        self.worker.timestamp = now();
        self.event("worker_model_downgrade")?;
        self.worker.model_downgraded = false;
        self.worker.actual_model.clear();
        Ok(())
    }
}

pub(super) struct Run(pub(super) Arc<Mutex<Active>>);

impl Run {
    pub(super) fn lock(&self) -> MutexGuard<'_, Active> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(super) fn id(&self) -> String {
        self.lock().worker.run_id.clone()
    }

    pub(super) fn update_active(
        &self,
        engine: &str,
        model: &str,
        pool: &str,
        child_pid: Option<u32>,
    ) {
        let mut state = self.lock();
        state.worker.engine = engine.into();
        state.worker.requested_model.clear();
        state.worker.actual_model.clear();
        state.worker.provider_pool = pool.into();
        state.worker.model_downgraded = false;
        state.worker.deletion_guarded = false;
        state.active_record.engine = engine.into();
        state.active_record.model = model.into();
        state.active_record.provider_pool = pool.into();
        state.active_record.session_modes.clear();
        state.track_child(child_pid);
    }

    pub(super) fn set_session_modes(&self, modes: Vec<String>) {
        let mut state = self.lock();
        state.active_record.session_modes = modes;
        if let Err(e) = write_active_run(&state.dir, &state.active_record) {
            eprintln!("chain-home: {e}");
        }
    }

    pub(super) fn start(
        worker: WorkerRunSummary,
        tier: &str,
        engine: &EngineConfig,
        model: &str,
    ) -> io::Result<Self> {
        let active_record = ActiveRunRecord {
            run_id: worker.run_id.clone(),
            conversation_id: worker.conversation_id.clone(),
            engine: worker.engine.clone(),
            model: selected_model(engine, model).into(),
            tier: tier.into(),
            provider_pool: engine.effective_pool(&worker.engine),
            mode: worker.mode.clone(),
            workdir: worker.workdir.clone(),
            branch: worker.branch.clone(),
            pid: std::process::id(),
            child_pid: None,
            started_at: worker.timestamp,
            last_activity_at: worker.timestamp,
            session_modes: Vec::new(),
        };
        let active = Arc::new(Mutex::new(Active {
            dir: state_dir_path(),
            worker,
            active_record,
            started: Instant::now(),
            pending: false,
            pid: None,
            temp: None,
        }));
        let signal = Arc::clone(&active);
        ctrlc::set_handler(move || {
            let mut s = signal.lock().unwrap_or_else(|p| p.into_inner());
            if s.pending {
                if let Err(e) = s.finish("INTERRUPTED", 130) {
                    eprintln!("chain-home: {e}");
                }
                eprintln!(
                    "[WORKER-CHANGE-VERDICT] INTERRUPTED\n[ORCH-RUN-ID] {}",
                    s.worker.run_id
                );
            }
            std::process::exit(130);
        })
        .map_err(|_| io::Error::other("could not register interrupt handler"))?;
        let run = Self(active);
        {
            let mut s = run.lock();
            s.event("worker_start")?;
            s.pending = true;
            s.track_child(None);
        }
        Ok(run)
    }

    pub(super) fn prompt_file(&self, text: &str) -> io::Result<PathBuf> {
        let mut state = self.lock();
        if let Some(path) = state.temp.clone() {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).truncate(true);
            let mut file = opts.open(&path)?;
            file.write_all(text.as_bytes())?;
            return Ok(path);
        }
        let path =
            env::temp_dir().join(format!("chain-home-prompt-{:032x}", rand::random::<u128>()));
        let mut opts = fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path)?;
        state.temp = Some(path.clone());
        file.write_all(text.as_bytes())?;
        Ok(path)
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let mut state = self.lock();
        if state.pending {
            if let Err(e) = state.finish("INTERRUPTED", 2) {
                eprintln!("chain-home: {e}");
            }
        }
    }
}

pub(super) fn selected_model<'a>(engine: &'a EngineConfig, requested: &'a str) -> &'a str {
    if requested.is_empty() {
        engine.model.as_deref().unwrap_or_default()
    } else {
        requested
    }
}
