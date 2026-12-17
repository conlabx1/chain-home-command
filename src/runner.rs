pub(crate) mod process;
mod tree;

use crate::{
    classifier::{combined_protected_paths, protected},
    config::{load_config, load_engine_config, state_dir_path, EngineConfig, ProtectedPathConfig},
    http_api,
    ledger::{
        append_event, now, remove_active_run, revoke_leaf_token, write_active_run, ActiveRunRecord,
        LedgerEvent, WorkerRunSummary,
    },
    paths::{find_git_root, resolve_path},
    quota::{self, TierCandidate},
    static_audit::{evaluate_static_audit, DiffOptions},
    status::print_json,
};
use chrono::Utc;
use clap::Args;
pub(crate) use process::{
    claude_error_limits, collect_output, executable, process_group, ClaudeRateLimitEvent,
};
use process::{Invocation, Output};
use regex::Regex;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::Instant,
};
use tree::Tree;

pub(crate) const CLIS: [&str; 4] = ["codex", "claude", "agy", "gemini"];

#[derive(Args)]
pub struct RunArgs {
    #[arg(long, help = "워커 엔진 이름 또는 별칭(auto는 자동 선택)")]
    engine: Option<String>,
    #[arg(
        long,
        value_name = "lite|fast|deep|security",
        help = "잔여 한도와 최근 사용량으로 등급 내 엔진 자동 선택"
    )]
    tier: Option<String>,
    #[arg(long, help = "워커 모드: readonly(검토) 또는 write(수정)")]
    mode: Option<String>,
    #[arg(long, help = "워커를 실행할 작업 디렉터리")]
    workdir: Option<String>,
    #[arg(
        long,
        conflicts_with = "prompt",
        help = "워커에게 전달할 프롬프트 파일"
    )]
    prompt_file: Option<String>,
    #[arg(long, help = "워커에게 전달할 프롬프트 문구")]
    prompt: Option<String>,
    #[arg(long, help = "HTTP 쓰기 워커가 반환한 패치를 검사한 뒤 적용")]
    apply_patch: bool,
    #[arg(long, help = "실행 장부에 연결할 대화 ID")]
    conversation_id: Option<String>,
    #[arg(long, help = "워커에서 사용할 모델 이름")]
    model: Option<String>,
    #[arg(
        num_args = 4,
        value_names = ["ENGINE", "MODE", "WORKDIR", "PROMPT_FILE"],
        conflicts_with_all = ["engine", "tier", "mode", "workdir", "prompt", "prompt_file"],
        help = "엔진, 모드, 작업 디렉터리, 프롬프트 파일을 순서대로 지정"
    )]
    positional: Vec<String>,
}

fn cli(name: &str) -> EngineConfig {
    let (common, ro, rw): (&[&str], &[&str], &[&str]) = match name {
        "codex" => (
            &["exec", "--skip-git-repo-check"],
            &["--sandbox", "read-only"],
            &["--sandbox", "workspace-write"],
        ),
        "claude" => (
            &["-p"],
            &["--permission-mode", "plan", "--tools", "Read,Grep,Glob"],
            &["--permission-mode", "acceptEdits"],
        ),
        "agy" => (
            &[],
            &[
                "--mode",
                "plan",
                "--settings",
                r#"{"permissions":{"allow":["read_file","list_dir","grep_search","find_by_name"]}}"#,
                "--print",
                "{prompt}",
            ],
            &[
                "--mode",
                "accept-edits",
                "--dangerously-skip-permissions",
                "--print",
                "{prompt}",
            ],
        ),
        _ => (
            &[],
            &["--approval-mode", "plan", "--prompt", ""],
            &["--approval-mode", "auto_edit", "--prompt", ""],
        ),
    };
    let strings = |s: &[&str]| s.iter().map(|s| s.to_string()).collect();
    EngineConfig {
        kind: "cli".into(),
        leaf_token: Some(name == "claude"),
        command: name.into(),
        args: strings(common),
        args_readonly: strings(ro),
        args_write: strings(rw),
        ..Default::default()
    }
}

struct Engines {
    entries: BTreeMap<String, EngineConfig>,
    aliases: BTreeMap<String, String>,
}
impl Engines {
    fn new(cfg: &BTreeMap<String, EngineConfig>) -> io::Result<Self> {
        let mut entries: BTreeMap<String, _> = CLIS
            .into_iter()
            .map(|name| (name.into(), cli(name)))
            .chain(
                http_api::BUILTINS
                    .into_iter()
                    .map(|name| (name.into(), http_api::builtin(name).unwrap())),
            )
            .collect();
        for (name, cfg) in cfg {
            let mut custom = cfg.clone();
            if let Some(builtin) = entries.get(name) {
                if custom.leaf_token.is_none() {
                    custom.leaf_token = builtin.leaf_token;
                }
                if custom.kind.is_empty() {
                    custom.kind = builtin.kind.clone();
                }
                if custom.kind == "http" {
                    for (field, default) in [
                        (&mut custom.endpoint, &builtin.endpoint),
                        (&mut custom.provider, &builtin.provider),
                        (&mut custom.api_key_env, &builtin.api_key_env),
                    ] {
                        if field.is_empty() {
                            field.clone_from(default);
                        }
                    }
                    if custom.model.is_none() {
                        custom.model.clone_from(&builtin.model);
                    }
                } else if custom.command.is_empty() {
                    custom.command = builtin.command.clone();
                    if custom.args.is_empty() {
                        custom.args = builtin.args.clone();
                    }
                    if custom.args_readonly.is_empty() {
                        custom.args_readonly = builtin.args_readonly.clone();
                    }
                    if custom.args_write.is_empty() {
                        custom.args_write = builtin.args_write.clone();
                    }
                }
            }
            if custom.kind.is_empty() {
                custom.kind = "cli".into();
            }
            if !matches!(custom.kind.as_str(), "cli" | "http") {
                return Err(io::Error::other("unknown engine kind"));
            }
            entries.insert(name.clone(), custom);
        }
        let mut aliases = BTreeMap::new();
        for (name, engine) in &entries {
            for alias in &engine.aliases {
                if alias == "auto"
                    || entries.contains_key(alias)
                    || aliases.insert(alias.clone(), name.clone()).is_some()
                {
                    return Err(io::Error::other("duplicate engine alias"));
                }
            }
        }
        Ok(Self { entries, aliases })
    }
    fn resolve(&self, name: &str) -> io::Result<(&str, &EngineConfig)> {
        let key = self.aliases.get(name).map_or(name, String::as_str);
        self.entries
            .get_key_value(key)
            .map(|(n, e)| (n.as_str(), e))
            .ok_or_else(|| io::Error::other("unknown worker engine"))
    }
    fn ready(engine: &EngineConfig, dir: &Path) -> bool {
        if engine.kind == "http" {
            http_api::ready(engine, dir)
        } else {
            executable(&engine.command, dir).is_some()
        }
    }
    fn auto(&self, mode: &str, dir: &Path, untiered_only: bool) -> io::Result<&str> {
        for (kind, defaults) in [
            ("cli", CLIS.as_slice()),
            ("http", http_api::BUILTINS.as_slice()),
        ] {
            if kind == "http" && mode == "write" {
                break;
            }
            let custom = self
                .entries
                .keys()
                .map(String::as_str)
                .filter(|name| !defaults.contains(name));
            for name in defaults.iter().copied().chain(custom) {
                let e = &self.entries[name];
                if e.kind == kind
                    && e.tier != "security"
                    && (!untiered_only || e.tier.is_empty())
                    && Self::ready(e, dir)
                {
                    return Ok(name);
                }
            }
        }
        Err(io::Error::other("no available worker engine"))
    }
    fn route(
        &self,
        tier: &str,
        mode: &str,
        dir: &Path,
        patch: bool,
    ) -> io::Result<Vec<TierCandidate>> {
        let pools = quota::inspect_pools(&state_dir_path(), dir, &self.entries, false)?;
        if !self.entries.values().any(|e| e.tier == tier) {
            if tier == "security" {
                return Err(io::Error::other("no security tier engine configured"));
            }
            let name = self.auto(mode, dir, true)?;
            let mut candidate = TierCandidate::from_engine(name, &self.entries[name], &pools);
            candidate.pace_adjustment = 0.0;
            return Ok(vec![candidate]);
        }
        let ready: Vec<_> = self
            .entries
            .iter()
            .filter(|(_, e)| e.tier == tier && e.supports_mode(mode, patch) && Self::ready(e, dir))
            .map(|(n, e)| (n.as_str(), e))
            .collect();
        let ranked = quota::select_tier_candidates(tier, mode, patch, &ready, &pools)?;
        if ranked.is_empty() {
            return Err(io::Error::other(format!(
                "no ready {tier} tier engine for {mode} mode"
            )));
        }
        Ok(ranked)
    }
}

pub(crate) fn engine_entries() -> io::Result<BTreeMap<String, EngineConfig>> {
    Ok(Engines::new(&load_engine_config()?)?.entries)
}

#[derive(Serialize)]
pub(crate) struct EngineRow {
    name: String,
    kind: String,
    available: bool,
    aliases: Vec<String>,
    fallback_engine: String,
    model: String,
    tier: String,
    provider_pool: String,
    remaining_percent: Option<f64>,
    in_cooldown: bool,
}

pub(crate) fn engine_list(dir: &Path) -> io::Result<Vec<EngineRow>> {
    Ok(engine_entries()?
        .into_iter()
        .map(|(name, e)| EngineRow {
            available: Engines::ready(&e, dir),
            provider_pool: e.effective_pool(&name),
            name,
            kind: e.kind,
            aliases: e.aliases,
            fallback_engine: e.fallback_engine,
            model: e.model.unwrap_or_default(),
            tier: e.tier,
            remaining_percent: None,
            in_cooldown: false,
        })
        .collect())
}

pub(crate) fn inspect_engine_pools(
    state_dir: &Path,
    dir: &Path,
    rows: &mut [EngineRow],
    refresh: bool,
    probe_orca: bool,
) -> io::Result<BTreeMap<String, quota::PoolStatus>> {
    let entries = rows
        .iter()
        .map(|row| {
            let engine = EngineConfig {
                provider_pool: row.provider_pool.clone(),
                ..Default::default()
            };
            (row.name.clone(), engine)
        })
        .collect();
    let pools = quota::inspect_pools_with_orca(state_dir, dir, &entries, refresh, probe_orca)?;
    for row in rows {
        if let Some(pool) = pools.get(&row.provider_pool) {
            row.remaining_percent = pool.remaining_percent;
            row.in_cooldown = pool.in_cooldown;
        }
    }
    Ok(pools)
}

pub fn engines(json: bool) -> io::Result<()> {
    let dir = env::current_dir()?;
    let mut rows = engine_list(&dir)?;
    let _ = inspect_engine_pools(&state_dir_path(), &dir, &mut rows, false, true);
    if json {
        return print_json(&rows);
    }
    for r in rows {
        println!(
            "{} ({}) {}  모델 {}  등급 {}  풀 {}  잔여 {}  대기 {}  별칭 {}  폴백 {}",
            r.name,
            r.kind,
            r.available,
            r.model,
            r.tier,
            quota::display_pool(&r.provider_pool),
            quota::percent(r.remaining_percent),
            r.in_cooldown,
            r.aliases.join(", "),
            r.fallback_engine
        );
    }
    Ok(())
}

struct Active {
    dir: PathBuf,
    worker: WorkerRunSummary,
    active_record: ActiveRunRecord,
    started: Instant,
    pending: bool,
    pid: Option<u32>,
    temp: Option<PathBuf>,
}
impl Active {
    fn track_child(&mut self, pid: Option<u32>) {
        self.pid = pid;
        self.active_record.child_pid = pid;
        let _ = write_active_run(&self.dir, &self.active_record);
    }

    fn cleanup(&mut self) -> io::Result<()> {
        if let Some(pid) = self.pid.take() {
            process::kill_tree(pid);
        }
        let _ = remove_active_run(&self.dir, &self.worker.run_id);
        if let Some(p) = self.temp.take() {
            fs::remove_file(p)?;
        }
        revoke_leaf_token(&self.dir, &self.worker.run_id)
    }
    fn event(&self, name: &str) -> io::Result<()> {
        append_event(
            &self.dir,
            &LedgerEvent {
                event: name.into(),
                worker: self.worker.clone(),
                ..Default::default()
            },
        )
    }
    fn finish(&mut self, verdict: &str, code: i32) -> io::Result<()> {
        self.cleanup()?;
        self.worker.change_verdict = verdict.into();
        self.worker.exit_code = Some(code);
        self.worker.timestamp = now();
        self.worker.duration_sec = self.started.elapsed().as_secs_f64();
        self.event("worker_run")?;
        self.pending = false;
        Ok(())
    }
}

struct Run(Arc<Mutex<Active>>);
impl Run {
    fn lock(&self) -> MutexGuard<'_, Active> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }
    fn id(&self) -> String {
        self.lock().worker.run_id.clone()
    }
    fn update_active(&self, engine: &str, model: &str, pool: &str, child_pid: Option<u32>) {
        let mut state = self.lock();
        state.worker.engine = engine.into();
        state.active_record.engine = engine.into();
        state.active_record.model = model.into();
        state.active_record.provider_pool = pool.into();
        state.track_child(child_pid);
    }

    fn start(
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

    fn prompt_file(&self, text: &str) -> io::Result<PathBuf> {
        let mut state = self.lock();
        if let Some(path) = &state.temp {
            return Ok(path.clone());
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
            let _ = state.finish("INTERRUPTED", 2);
        }
    }
}

fn matches_output(pattern: &str, output: &Output) -> io::Result<bool> {
    if pattern.is_empty() {
        return Ok(false);
    }
    let regex = Regex::new(pattern).map_err(|_| io::Error::other("invalid fallback pattern"))?;
    Ok(regex.is_match(&output.stdout) || regex.is_match(&output.stderr))
}

const RATE_LIMIT_PATTERN: &str = r"(?i)(rate[ -]?limit|usage[ -]?limit|limit reached|hit your limit|quota|too many requests|status[: =]*429|HTTP[/0-9. ]*429|overloaded)";

fn limit_hit(engine: &EngineConfig, output: &Output, routed: bool) -> io::Result<bool> {
    let pattern = if output.code == 0 {
        &engine.fallback_on_exit0_pattern
    } else if routed && engine.limit_pattern.is_empty() {
        RATE_LIMIT_PATTERN
    } else {
        &engine.limit_pattern
    };
    Ok(matches_output(pattern, output)?
        || output
            .rate_limit_events
            .iter()
            .any(ClaudeRateLimitEvent::rejected))
}

fn selected_model<'a>(engine: &'a EngineConfig, requested: &'a str) -> &'a str {
    if requested.is_empty() {
        engine.model.as_deref().unwrap_or_default()
    } else {
        requested
    }
}

fn attempts(
    registry: &Engines,
    tier_queue: &[TierCandidate],
    request: &Invocation<'_>,
    patch: bool,
    run: &Run,
    protected_paths: &[ProtectedPathConfig],
) -> io::Result<i32> {
    let state_dir = run.lock().dir.clone();
    let mut name = request.engine;
    let mut seen = BTreeSet::new();
    let routed = !tier_queue.is_empty();
    loop {
        let (canonical, engine) = registry.resolve(name)?;
        seen.insert(canonical.to_string());
        let model = selected_model(engine, request.model);
        let pool = engine.effective_pool(canonical);
        run.update_active(canonical, model, &pool, None);
        let output = if engine.kind == "http" {
            match http_api::execute(
                engine,
                request.mode,
                request.dir,
                request.prompt,
                model,
                patch,
                protected_paths,
            ) {
                Ok(text) => Output {
                    code: 0,
                    stdout: text + "\n",
                    ..Default::default()
                },
                Err(e) => Output {
                    code: 2,
                    stderr: format!("{e}\n"),
                    ..Default::default()
                },
            }
        } else {
            let mut engine = engine.clone();
            if CLIS.contains(&canonical)
                && !model.is_empty()
                && !engine.args_for(request.mode).any(|s| s.contains("{model}"))
            {
                engine.args.extend(["--model".into(), model.into()]);
            }
            Invocation {
                engine: canonical,
                model,
                ..*request
            }
            .cli(&engine, run)?
        };
        print!("{}", output.stdout);
        eprint!("{}", output.stderr);
        if !output.rate_limit_events.is_empty() {
            quota::record_claude_stream_events(&state_dir, &pool, &output.rate_limit_events)?;
        }
        if !limit_hit(engine, &output, routed)? {
            return Ok(output.code);
        }
        let time = now();
        let events = &output.rate_limit_events;
        let future_reset = |e: &ClaudeRateLimitEvent| e.resets_at.filter(|t| *t > time);
        let reset = events
            .iter()
            .filter(|e| e.rejected())
            .filter_map(future_reset)
            .max()
            .or_else(|| events.iter().filter_map(future_reset).min());
        quota::record_limit_hit(&state_dir, &pool, reset, "limit hit during worker run")?;
        let mut next = None;
        if !engine.fallback_engine.is_empty() {
            let (target, e) = registry.resolve(&engine.fallback_engine)?;
            if seen.contains(target) {
                if !routed {
                    return Err(io::Error::other("worker fallback cycle"));
                }
            } else if engine.tier != e.tier {
                eprintln!(
                    "[ORCH-FALLBACK-SKIP] {canonical} -> {target} (tier mismatch: {} != {})",
                    engine.tier, e.tier
                );
            } else if !routed || tier_queue.iter().any(|c| c.engine == target) {
                next = Some(target);
            }
        }
        let Some(next) = next.or_else(|| {
            tier_queue
                .iter()
                .find(|c| !seen.contains(&c.engine))
                .map(|c| c.engine.as_str())
        }) else {
            return Ok(output.code);
        };
        println!("[ORCH-FALLBACK] {canonical} -> {next}");
        name = next;
    }
}

fn lock_repo(state: &Path, root: &Path, readonly: bool) -> io::Result<fs::File> {
    let locks = state.join("repo-locks");
    fs::create_dir_all(&locks)?;
    let hash = Sha256::digest(root.as_os_str().as_encoded_bytes());
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(locks.join(format!("{hash:x}.lock")))?;
    if readonly {
        file.lock_shared()?;
    } else {
        file.lock()?;
    }
    Ok(file)
}

pub fn run(args: RunArgs) -> io::Result<i32> {
    if let Some(parent_id) = env::var("CHAIN_HOME_RUN_ID")
        .ok()
        .filter(|id| !id.is_empty() && crate::ledger::is_active_run_alive(&state_dir_path(), id))
    {
        return Err(io::Error::other(format!(
            "nested chain-home run is refused inside active worker {parent_id}; edit files directly instead of spawning another worker"
        )));
    }
    if args.tier.is_some() && args.engine.as_deref().is_some_and(|e| e != "auto") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot combine --tier with an explicit --engine",
        ));
    }
    let mut pos = args.positional.into_iter();
    let required = |s: Option<String>, message| {
        s.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, message))
    };
    let name = if let Some(tier) = args.tier.as_deref() {
        quota::validate_tier(tier)?;
        "auto".into()
    } else {
        required(args.engine.or_else(|| pos.next()), "missing engine")?
    };
    let mode = required(args.mode.or_else(|| pos.next()), "missing mode")?;
    if !matches!(mode.as_str(), "readonly" | "write") {
        return Err(io::Error::other("invalid worker mode"));
    }
    let dir = resolve_path(
        &required(args.workdir.or_else(|| pos.next()), "missing workdir")?,
        None,
    );
    if !dir.is_dir() {
        return Err(io::Error::other("worker directory unavailable"));
    }
    let root = find_git_root(&dir);
    let _repo_lock = root
        .as_deref()
        .map(|root| lock_repo(&state_dir_path(), root, mode == "readonly"))
        .transpose()?;
    let cfg = load_config(root.as_deref())?;
    let protected_paths = combined_protected_paths(&cfg)?;
    let blocked = |path: &Path| {
        protected(path, None, &protected_paths)
            || protected(path, Some(&dir), &protected_paths)
            || root
                .as_deref()
                .is_some_and(|root| root != dir && protected(path, Some(root), &protected_paths))
    };
    if blocked(&dir) {
        return Err(io::Error::other("worker directory is protected"));
    }
    let prompt_file = args
        .prompt_file
        .or_else(|| pos.next())
        .map(|s| resolve_path(&s, None));
    if prompt_file.as_deref().is_some_and(blocked) {
        return Err(io::Error::other("prompt file is protected"));
    }
    let registry = Engines::new(&load_engine_config()?)?;
    let tier_queue = args
        .tier
        .as_deref()
        .map(|tier| registry.route(tier, &mode, &dir, args.apply_patch))
        .transpose()?
        .unwrap_or_default();
    let name = if let (Some(tier), Some(first)) = (&args.tier, tier_queue.first()) {
        let pace = if !first.pace_status.is_empty() && first.pace_status != "unknown" {
            format!(" pace={}({:+.1})", first.pace_status, first.pace_adjustment)
        } else {
            String::new()
        };
        eprintln!(
            "[ORCH-ROUTE] tier={tier} engine={} pool={} remaining={}{}",
            first.engine,
            first.pool,
            quota::percent(first.remaining_percent),
            pace
        );
        &first.engine
    } else if name == "auto" {
        registry.auto(&mode, &dir, false)?
    } else {
        &name
    };
    let (name, engine) = registry.resolve(name)?;
    if !engine.supports_mode(&mode, args.apply_patch) {
        return Err(io::Error::other(
            "--apply-patch is required for HTTP write mode",
        ));
    }
    let prompt = match (&prompt_file, args.prompt) {
        (Some(p), None) => fs::read_to_string(p)?,
        (None, Some(s)) => s,
        _ => return Err(io::Error::other("specify --prompt or --prompt-file")),
    };
    let before = root.as_deref().map(Tree::read).transpose()?;
    let id = format!(
        "ORCH-{}-{:04x}",
        Utc::now().format("%Y%m%d-%H%M%S"),
        rand::random::<u16>()
    );
    let conversation = args
        .conversation_id
        .filter(|s| !s.is_empty())
        .or_else(|| {
            [
                "ANTIGRAVITY_CONVERSATION_ID",
                "CLAUDE_SESSION_ID",
                "CHAIN_HOME_CONVERSATION_ID",
            ]
            .iter()
            .filter_map(|k| env::var(k).ok())
            .find(|s| !s.is_empty())
        })
        .unwrap_or_default();
    let model = args.model.as_deref().unwrap_or_default();
    let worker = WorkerRunSummary {
        run_id: id.clone(),
        conversation_id: conversation,
        mode: mode.clone(),
        workdir: dir.to_string_lossy().into(),
        engine: name.into(),
        timestamp: now(),
        branch: before
            .as_ref()
            .map(|tree| tree.branch.clone())
            .unwrap_or_default(),
        ..Default::default()
    };
    let tier = args.tier.as_deref().unwrap_or(&engine.tier);
    let run = Run::start(worker, tier, engine, model)?;
    println!(
        "[PRE-STATUS] {}\n[ORCH-RUN-ID] {id}",
        before.as_ref().map_or("NOT_GIT_REPO", |s| &s.hash)
    );
    let req = Invocation {
        engine: name,
        dir: &dir,
        prompt: &prompt,
        mode: &mode,
        prompt_file: prompt_file.as_deref(),
        model,
    };
    let mut result = attempts(
        &registry,
        &tier_queue,
        &req,
        args.apply_patch,
        &run,
        &protected_paths,
    );
    let after = root.as_deref().map(Tree::read).transpose()?;
    let mut verdict = match (&before, &after) {
        (Some(a), Some(b)) if a.hash == b.hash => "NO_CHANGES_DETECTED",
        (Some(_), Some(_)) if mode == "readonly" => "UNEXPECTED_CHANGES_IN_READONLY",
        (Some(_), Some(_)) => "CHANGES_DETECTED",
        _ => "NOT_GIT_REPO",
    };
    if let (Some(dir), Some(tree), Some(prior)) = (root.as_ref(), after, before.as_ref()) {
        let files = tree.changed_files(dir, prior)?;
        for rel in &files {
            let path = dir.join(rel);
            if blocked(&path) || blocked(&resolve_path(&path.to_string_lossy(), None)) {
                eprintln!("[PROTECTED-PATH-VIOLATION] {rel}");
                verdict = "PROTECTED_PATH_VIOLATION";
                result = Ok(2);
            }
        }
        println!("[WORKER-CHANGE-VERDICT] {verdict}\n[POST-DIFF-STAT]");
        let stat = Tree::stat(dir, &prior.base)?;
        if stat.is_empty() {
            for path in &files {
                println!("{path}");
            }
        } else {
            print!("{stat}");
        }
        if tree.hash != prior.hash {
            let options = DiffOptions {
                base_ref: before.as_ref().map(|s| s.base.clone()),
                cached: false,
            };
            let audit = evaluate_static_audit(dir, &options, &cfg.static_audit);
            match audit {
                Ok(audit) => {
                    println!(
                        "[STATIC-DIFF-AUDIT] {}",
                        if audit.passed { "PASS" } else { "FAIL" }
                    );
                    for finding in audit.findings {
                        println!("{} [{}] {}", finding.path, finding.rule, finding.message);
                    }
                }
                Err(e) => {
                    println!("[STATIC-DIFF-AUDIT] FAIL");
                    eprintln!("chain-home: {e}");
                }
            }
        }
        let mut state = run.lock();
        state.worker.changed_files = files;
        state.worker.branch = tree.branch;
    } else {
        println!("[WORKER-CHANGE-VERDICT] {verdict}\n[POST-DIFF-STAT]");
    }
    let code = result.as_ref().copied().unwrap_or(2);
    run.lock().finish(verdict, code)?;
    println!("[ORCH-RUN-ID] {id}");
    result
}
