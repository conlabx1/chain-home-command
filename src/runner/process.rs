#[path = "process_stream.rs"]
mod stream;

use super::Run;
use crate::{
    child_env::{clean_with_credentials, run_secret_cmd, sanitize_path_env, PROVIDER_KEYS},
    config::EngineConfig,
    ledger::{issue_leaf_token_for, revoke_leaf_token},
};
use regex::{Captures, Regex};
use std::{
    env, fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, LazyLock,
    },
    thread,
    time::{Duration, Instant},
};
use stream::extract_cli_telemetry;
pub use stream::ClaudeRateLimitEvent;
pub(crate) use stream::{claude_error_limits, detect_model_mismatch, models_match};
#[cfg(test)]
use stream::{extract_claude_stream_json, extract_stream_json_response, is_claude_subagent_frame};
pub(super) use stream::{real_model, Output};

#[cfg(any(windows, test))]
fn windows_candidates(path: PathBuf, extensions: &str) -> Vec<PathBuf> {
    if path.extension().is_some() {
        return vec![path];
    }
    extensions
        .split(';')
        .map(|ext| ext.trim().to_ascii_uppercase())
        .filter(|ext| matches!(ext.as_str(), ".EXE" | ".COM" | ".CMD" | ".BAT"))
        .map(|ext| path.with_extension(&ext[1..]))
        .collect()
}

fn executable_in_path(
    cmd: &str,
    dir: &Path,
    path_env: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    if cmd.is_empty() {
        return None;
    }
    let path = Path::new(cmd);
    let candidates = if path.components().count() > 1 || path.is_absolute() {
        vec![dir.join(path)]
    } else {
        env::split_paths(path_env?)
            .filter(|p| !p.as_os_str().is_empty() && p.is_absolute())
            .map(|p| p.join(path))
            .collect()
    };
    #[cfg(windows)]
    let extensions = env::var("PATHEXT").unwrap_or_else(|_| ".EXE;.COM;.CMD;.BAT".into());
    #[cfg(windows)]
    let candidates: Vec<_> = candidates
        .into_iter()
        .flat_map(|p| windows_candidates(p, &extensions))
        .collect();
    candidates.into_iter().find(|p| {
        let Ok(meta) = fs::metadata(p) else {
            return false;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o111 == 0 {
                return false;
            }
        }
        meta.is_file()
    })
}

pub(crate) fn executable(cmd: &str, dir: &Path) -> Option<PathBuf> {
    executable_in_path(cmd, dir, env::var_os("PATH").as_deref())
}

#[cfg(any(unix, test))]
pub(super) fn process_group_kill_args(signal: &str, pid: u32) -> Option<[String; 4]> {
    if pid <= 1 || i32::try_from(pid).is_err() {
        return None;
    }
    Some(["-s".into(), signal.into(), "--".into(), format!("-{pid}")])
}

pub(crate) fn kill_tree(pid: u32) {
    #[cfg(unix)]
    let result = {
        let Some(args) = process_group_kill_args("KILL", pid) else {
            eprintln!("chain-home: refusing to terminate invalid worker process group pid={pid}");
            return;
        };
        Command::new("/bin/kill")
            .args(&args)
            .stderr(Stdio::null())
            .status()
    };
    // Windows lacks Win32 Job Object assignment here (this crate forbids unsafe FFI),
    // so taskkill /T terminates the process tree best-effort; any detached descendant
    // that escapes the tree is bounded by wait_for_pipes_drained.
    #[cfg(windows)]
    let result = Command::new("taskkill")
        .args(["/F", "/T", "/PID", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    #[cfg(any(unix, windows))]
    match result {
        Ok(status) if !status.success() => {
            eprintln!("chain-home: worker group termination returned {status}")
        }
        Err(e) => eprintln!("chain-home: could not terminate worker group: {e}"),
        Ok(_) => (),
    }
}

fn allowed_keys<'a>(cmd: &Path, engine: &'a EngineConfig) -> Vec<&'a str> {
    let stem = cmd
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    let mut keys = match stem.as_str() {
        "codex" => vec!["OPENAI_API_KEY"],
        "claude" => vec!["ANTHROPIC_API_KEY"],
        "gemini" => vec!["GEMINI_API_KEY", "GOOGLE_API_KEY"],
        _ => vec![],
    };
    if !engine.secret_env.is_empty() {
        keys.push(&engine.secret_env);
    }
    keys.retain(|key| !engine.unset_env.iter().any(|s| s.eq_ignore_ascii_case(key)));
    keys
}

const AGY_STREAM_JSON_THRESHOLD: usize = 8192;

pub(super) fn cli(name: &str) -> EngineConfig {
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

pub(super) struct Invocation<'a> {
    pub idle_timeout: Option<Duration>,
    pub engine: &'a str,
    pub mode: &'a str,
    pub dir: &'a Path,
    pub prompt: &'a str,
    pub prompt_file: Option<&'a Path>,
    pub model: &'a str,
    pub session_modes: &'a crate::modes::SessionModes,
    pub sandbox: Option<(&'a crate::sandbox::SandboxSpec, crate::policy::SandboxMode)>,
}

struct PreparedCli {
    pub(self) argv: Vec<String>,
    stdin: Option<Vec<u8>>,
    pub(self) stream_json: bool,
    applied_modes: Vec<String>,
}

pub(super) fn cli_forwards_model(
    canonical: &str,
    engine: &EngineConfig,
    mode: &str,
    model: &str,
) -> bool {
    if super::CLIS.contains(&canonical) || model.is_empty() {
        return true;
    }
    let args: Vec<&str> = engine.args_for(mode).collect();
    if args.iter().any(|s| s.contains("{model}")) {
        return true;
    }
    let mut matched = false;
    let mut iter = args.iter().copied();
    while let Some(arg) = iter.next() {
        let val = if arg == "--model" {
            iter.next()
        } else {
            arg.strip_prefix("--model=")
        };
        if let Some(v) = val {
            if v != model {
                return false;
            }
            matched = true;
        } else if arg == "--model" {
            return false;
        }
    }
    matched
}

fn prepare_cli(
    invocation: &Invocation<'_>,
    engine: &EngineConfig,
    id: &str,
    prompt_file: Option<&Path>,
) -> io::Result<PreparedCli> {
    if !matches!(engine.prompt_via.as_str(), "" | "arg" | "stdin") {
        return Err(io::Error::other("invalid prompt_via"));
    }
    let mut args: Vec<_> = engine.args_for(invocation.mode).collect();
    // Long prompts do not fit on a command line, so agy reads them from stdin as NDJSON.
    let agy = invocation.engine.eq_ignore_ascii_case("agy")
        || Path::new(&engine.command)
            .file_stem()
            .is_some_and(|s| s.eq_ignore_ascii_case("agy"));
    let print = args
        .windows(2)
        .position(|w| w == ["--print", "{prompt}"] || w == ["-p", "{prompt}"])
        .filter(|_| agy && invocation.prompt.len() > AGY_STREAM_JSON_THRESHOLD);
    let stream_json = print.is_some();
    if let Some(i) = print {
        drop(args.splice(
            i..i + 2,
            [
                "--input-format",
                "stream-json",
                "--output-format",
                "stream-json",
            ],
        ));
    }
    let dir = invocation.dir.to_string_lossy();
    let file = prompt_file.unwrap_or(Path::new("")).to_string_lossy();
    static SLOT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\{(workdir|model|prompt|prompt_file|run_id|mode)\}")
            .unwrap_or_else(|e| panic!("invalid slot regex: {e}"))
    });
    let mut argv: Vec<String> = args
        .iter()
        .map(|arg| {
            SLOT.replace_all(arg, |c: &Captures<'_>| match &c[1] {
                "workdir" => dir.as_ref(),
                "model" => invocation.model,
                "prompt" if stream_json => "{prompt}",
                "prompt" => invocation.prompt,
                "prompt_file" => file.as_ref(),
                "run_id" => id,
                _ => invocation.mode,
            })
            .into_owned()
        })
        .collect();
    if stream_json {
        let mut input = serde_json::to_vec(
            &serde_json::json!({"event":"user","message":{"content":invocation.prompt}}),
        )?;
        input.push(b'\n');
        return Ok(PreparedCli {
            argv,
            stdin: Some(input),
            stream_json,
            applied_modes: Vec::new(),
        });
    }
    let applied_modes = crate::modes::apply_to_argv(
        &mut argv,
        engine,
        invocation.mode,
        invocation.model,
        invocation.session_modes,
    );
    let templated = args
        .iter()
        .any(|s| s.contains("{prompt}") || s.contains("{prompt_file}"));
    let stdin = !templated && engine.prompt_via != "arg";
    if !templated && !stdin {
        argv.push(invocation.prompt.into());
    }
    Ok(PreparedCli {
        argv,
        stdin: stdin.then(|| invocation.prompt.as_bytes().to_vec()),
        stream_json,
        applied_modes,
    })
}

pub(crate) fn process_group(command: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(not(unix))]
    let _ = command;
}

pub(super) use super::redact::{env_secrets, redactor};

fn record_session_modes(invocation: &Invocation<'_>, run: &Run, applied: &[String]) {
    run.set_session_modes(applied.to_vec());
    if !applied.is_empty() {
        eprintln!(
            "[ORCH-MODE] engine={} model={} mode={} applied={}",
            invocation.engine,
            invocation.model,
            invocation.mode,
            applied.join(",")
        );
    }
}

fn prepare_masked_dirs(spec: &crate::sandbox::SandboxSpec) {
    prepare_masked_dirs_in(spec, &crate::config::state_dir_path());
}

pub(crate) fn prepare_masked_dirs_in(spec: &crate::sandbox::SandboxSpec, raw_state_dir: &Path) {
    let state_dir = crate::paths::resolve_path(&raw_state_dir.to_string_lossy(), None);
    let canon_wd = crate::paths::resolve_path(&spec.workdir.to_string_lossy(), None);
    let staging = crate::paths::resolve_path(
        &crate::sandbox::effective_codex_staging_root(spec).to_string_lossy(),
        None,
    );
    let mut dirs = vec![
        staging,
        state_dir.join("run"),
        state_dir.join("leaf-tokens"),
    ];
    for entry in crate::sandbox::STATE_DENY_DIRS {
        let dir = state_dir.join(entry);
        if spec.deny_read_paths.contains(&dir) {
            dirs.push(dir);
        }
    }
    for dir in dirs {
        if !crate::paths::is_path_equal_or_inside(&dir, &state_dir)
            || crate::paths::is_path_equal_or_inside(&canon_wd, &dir)
            || crate::paths::is_path_equal_or_inside(&dir, &canon_wd)
        {
            continue;
        }
        if fs::symlink_metadata(&dir).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            if let Err(e) = builder.create(dir) {
                eprintln!("chain-home: warning: failed to prepare masked sandbox dir: {e}");
            }
        }
    }
}

fn leaf_token_path(state_dir: &Path, run_id: &str) -> PathBuf {
    state_dir.join("leaf-tokens").join(format!("{run_id}.json"))
}

struct LeafTokenGuard {
    dir: PathBuf,
    run_id: String,
    active: bool,
}

impl LeafTokenGuard {
    fn revoke_now(&mut self) -> io::Result<()> {
        if self.active {
            self.active = false;
            revoke_leaf_token(&self.dir, &self.run_id)?;
        }
        Ok(())
    }
}

impl Drop for LeafTokenGuard {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            if let Err(e) = revoke_leaf_token(&self.dir, &self.run_id) {
                eprintln!("chain-home: warning: failed to revoke leaf token: {e}");
            }
        }
    }
}

impl Invocation<'_> {
    fn build_worker_command(
        &self,
        cmd: &Path,
        argv: &[String],
        engine: &EngineConfig,
        wrapped: Option<&crate::sandbox::WrappedCommand>,
        keys: &[&str],
    ) -> io::Result<(Command, Vec<String>)> {
        let mut command = match wrapped {
            Some(w) => {
                let mut c = Command::new(&w.program);
                c.args(&w.args);
                c
            }
            None => {
                let mut c = Command::new(cmd);
                c.args(argv);
                c
            }
        };
        command.current_dir(self.dir);
        let mut secrets: Vec<_> = PROVIDER_KEYS
            .into_iter()
            .chain([engine.secret_env.as_str()])
            .filter_map(|name| env::var(name).ok())
            .collect();
        if !engine.secret_cmd.is_empty() {
            if engine.secret_env.is_empty() {
                return Err(io::Error::other("secret_env is required for secret_cmd"));
            }
            if keys.contains(&engine.secret_env.as_str()) {
                let secret = run_secret_cmd(&engine.secret_cmd, self.dir, &engine.unset_env)?;
                command.env(&engine.secret_env, &secret);
                secrets.push(secret);
            }
        }
        clean_with_credentials(&mut command, &engine.unset_env, keys);
        if let Some(w) = wrapped {
            for (k, v) in &w.env_overrides {
                command.env(k, v);
            }
        }
        sanitize_path_env(&mut command);
        Ok((command, secrets))
    }

    pub fn cli(&self, engine: &EngineConfig, run: &Run) -> io::Result<Output> {
        let cmd = executable(&engine.command, self.dir)
            .ok_or_else(|| io::Error::other("worker executable unavailable"))?;
        let mut prompt_file = self.prompt_file.map(Path::to_owned);
        if prompt_file.is_none()
            && engine
                .args_for(self.mode)
                .any(|s| s.contains("{prompt_file}"))
        {
            prompt_file = Some(run.prompt_file(self.prompt)?);
        }
        let id = run.id();
        let mut prepared = prepare_cli(self, engine, &id, prompt_file.as_deref())?;
        record_session_modes(self, run, &prepared.applied_modes);
        let leaf = self.mode == "write"
            && (engine.leaf_token.unwrap_or(false)
                || cmd
                    .file_stem()
                    .is_some_and(|s| s.eq_ignore_ascii_case("agy")));
        let state_dir = run.lock().dir.clone();
        let (leaf_token, leaf_token_file, mut leaf_guard) = if leaf {
            let token = issue_leaf_token_for(&state_dir, &id, self.mode, Some(self.dir))?;
            let guard = LeafTokenGuard {
                dir: state_dir.clone(),
                run_id: id.clone(),
                active: true,
            };
            (
                Some(token),
                Some(leaf_token_path(&state_dir, &id)),
                Some(guard),
            )
        } else {
            (None, None, None)
        };
        let wrapped = match self.sandbox {
            Some((spec, mode)) => {
                let mut attempt_spec;
                let effective_spec = if let Some(token_file) = &leaf_token_file {
                    attempt_spec = spec.clone();
                    if !attempt_spec.allow_read_files.contains(token_file) {
                        attempt_spec.allow_read_files.push(token_file.clone());
                    }
                    &attempt_spec
                } else {
                    spec
                };
                prepare_masked_dirs(effective_spec);
                let mut sandbox_argv = prepared.argv.clone();
                if crate::modes::is_claude_cli(engine)
                    && !crate::modes::apply_claude_disable_hooks(&mut sandbox_argv)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "refusing sandboxed claude launch without disableAllHooks",
                    ));
                }
                let w = crate::sandbox::wrap_command(&cmd, &sandbox_argv, mode, effective_spec)?;
                if w.active {
                    eprintln!("[ORCH-SANDBOX] active backend={}", w.backend);
                    Some(w)
                } else {
                    None
                }
            }
            None => None,
        };
        let keys = allowed_keys(&cmd, engine);
        let (mut command, mut secrets) =
            self.build_worker_command(&cmd, &prepared.argv, engine, wrapped.as_ref(), &keys)?;
        command.env("CHAIN_HOME_RUN_ID", &id);
        if let Some(token) = leaf_token {
            command.env("CHAIN_HOME_STATE_DIR", &state_dir);
            command.env("CHAIN_HOME_LEAF_TOKEN", &token);
            secrets.push(token);
        }
        process_group(&mut command);
        let mut state = run.lock();
        let mut child = command
            .stdin(if prepared.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        state.track_child(Some(child.id()));
        drop(state);
        let active = Arc::clone(&run.0);
        let collected_res = collect_output_with_idle(
            &mut child,
            prepared.stdin.take(),
            engine.timeout_sec.map(Duration::from_secs),
            self.idle_timeout,
            Some(Arc::new(move || {
                active
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .touch_activity()
            })),
        );
        run.lock().track_child(None);
        let collected = collected_res?;
        if let Some(guard) = leaf_guard.as_mut() {
            guard.revoke_now()?;
        }
        drop(wrapped);
        let redact = redactor(secrets);
        let mut stdout = String::from_utf8_lossy(&collected.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&collected.stderr).into_owned();
        let stream = extract_cli_telemetry(self.engine, engine, &cmd, &prepared, &stdout, &stderr);
        if let Some(text) = stream.response {
            stdout = text;
            if !stdout.is_empty() && !stdout.ends_with('\n') {
                stdout.push('\n');
            }
        }
        Ok(Output {
            rate_limit_events: stream.rate_limit_events,
            observed_models: stream.observed_models.into_iter().map(&redact).collect(),
            total_tokens: stream.total_tokens,
            code: collected.code,
            stalled: collected.stalled,
            idle_sec: collected.idle_sec,
            stdout: redact(stdout),
            stderr: redact(stderr),
        })
    }
}

pub(crate) fn collect_output(
    child: &mut std::process::Child,
    stdin: Option<Vec<u8>>,
    timeout: Option<Duration>,
) -> io::Result<(i32, Vec<u8>, Vec<u8>)> {
    let result = collect_output_with_idle(child, stdin, timeout, None, None)?;
    Ok((result.code, result.stdout, result.stderr))
}

#[derive(Default)]
pub(crate) struct CollectOutcome {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stalled: bool,
    pub timed_out: bool,
    pub idle_sec: u64,
}

fn interrupt_tree(pid: u32) {
    #[cfg(unix)]
    {
        let Some(args) = process_group_kill_args("INT", pid) else {
            eprintln!("chain-home: refusing to interrupt invalid worker process group pid={pid}");
            return;
        };
        match Command::new("/bin/kill")
            .args(&args)
            .stderr(Stdio::null())
            .status()
        {
            Ok(status) if !status.success() => {
                eprintln!("chain-home: worker group interrupt returned {status}")
            }
            Err(e) => eprintln!("chain-home: could not interrupt worker group: {e}"),
            Ok(_) => (),
        }
    }
    #[cfg(not(unix))]
    let _ = pid;
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_stat_is_zombie(stat: &str) -> bool {
    stat.rfind(')')
        .and_then(|idx| stat.get(idx + 1..))
        .is_some_and(|rest| rest.trim_start().as_bytes().first() == Some(&b'Z'))
}

#[cfg(unix)]
enum ZombieProbe {
    Zombie,
    Running,
    Unknown,
}

#[cfg(target_os = "linux")]
fn probe_zombie_unix(pid: u32) -> ZombieProbe {
    if pid <= 1 || i32::try_from(pid).is_err() {
        return ZombieProbe::Running;
    }
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) if parse_proc_stat_is_zombie(&stat) => ZombieProbe::Zombie,
        Ok(_) => ZombieProbe::Running,
        Err(_) => ZombieProbe::Unknown,
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn probe_zombie_unix(pid: u32) -> ZombieProbe {
    if pid <= 1 || i32::try_from(pid).is_err() {
        return ZombieProbe::Running;
    }
    match Command::new("/bin/ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    {
        Ok(out) if out.status.success() => {
            if String::from_utf8_lossy(&out.stdout).trim().starts_with('Z') {
                ZombieProbe::Zombie
            } else {
                ZombieProbe::Running
            }
        }
        _ => ZombieProbe::Unknown,
    }
}

fn wait_child_bounded(
    child: &mut std::process::Child,
    limit: Duration,
) -> io::Result<Option<std::process::ExitStatus>> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if start.elapsed() >= limit {
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn stop_worker(
    child: &mut std::process::Child,
    stalled: bool,
    finished: &impl Fn() -> bool,
) -> io::Result<Option<std::process::ExitStatus>> {
    if stalled {
        interrupt_tree(child.id());
        let start = Instant::now();
        while !finished() && start.elapsed() < Duration::from_millis(500) {
            thread::sleep(Duration::from_millis(20));
        }
    }
    kill_tree(child.id());
    if let Err(e) = child.kill() {
        let esrch = cfg!(unix) && e.raw_os_error() == Some(3);
        if !esrch && e.kind() != io::ErrorKind::NotFound {
            eprintln!("chain-home: could not terminate worker: {e}");
        }
    }
    wait_child_bounded(child, Duration::from_secs(2))
}

const MAX_PIPE_BYTES: usize = 16 * 1024 * 1024;
const PIPE_TRUNCATED_NOTICE: &[u8] = b"\n... [output truncated at 16 MiB]\n";

fn read_pipe_capped(
    mut pipe: impl Read,
    max_bytes: usize,
    started: Instant,
    last_activity_ms: &AtomicU64,
) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    let mut buf = [0; 8192];
    let mut truncated = false;
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => {
                if truncated {
                    data.extend_from_slice(PIPE_TRUNCATED_NOTICE);
                }
                return Ok(data);
            }
            Ok(n) => {
                last_activity_ms.fetch_max(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                let remaining = max_bytes.saturating_sub(data.len());
                if remaining > 0 {
                    let take = remaining.min(n);
                    data.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn spawn_pipe_reader(
    pipe: impl Read + Send + 'static,
    started: Instant,
    last_activity_ms: Arc<AtomicU64>,
) -> thread::JoinHandle<io::Result<Vec<u8>>> {
    thread::spawn(move || read_pipe_capped(pipe, MAX_PIPE_BYTES, started, &last_activity_ms))
}

fn join_pipe<T>(handle: thread::JoinHandle<io::Result<T>>) -> io::Result<T> {
    handle
        .join()
        .map_err(|_| io::Error::other("worker pipe thread panicked"))?
}

fn finish_input(handle: thread::JoinHandle<io::Result<()>>) -> io::Result<()> {
    match join_pipe(handle) {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        result => result,
    }
}

fn wait_for_pipes_drained(
    finished: &impl Fn() -> bool,
    expired: &impl Fn() -> bool,
    respect_timeout: bool,
) -> bool {
    let start = Instant::now();
    while !finished()
        && start.elapsed() < Duration::from_millis(300)
        && !(respect_timeout && expired())
    {
        thread::sleep(Duration::from_millis(5));
    }
    finished()
}

fn finalize_collected_output(
    exit: Option<std::process::ExitStatus>,
    timed_out: bool,
    outcome: CollectOutcome,
    pipes_drained: bool,
    output: thread::JoinHandle<io::Result<Vec<u8>>>,
    errors: thread::JoinHandle<io::Result<Vec<u8>>>,
    input: Option<thread::JoinHandle<io::Result<()>>>,
) -> io::Result<CollectOutcome> {
    // A detached descendant can keep a pipe open even after the process group exits.
    if !pipes_drained {
        return Ok(CollectOutcome {
            code: if timed_out { 124 } else { 2 },
            stdout: vec![],
            stderr: b"worker pipes remained open\n".to_vec(),
            ..outcome
        });
    }
    let code = if timed_out {
        124
    } else {
        exit.and_then(|s| s.code()).unwrap_or(130)
    };
    if let Some(input) = input {
        finish_input(input)?;
    }
    Ok(CollectOutcome {
        code,
        stdout: join_pipe(output)?,
        stderr: join_pipe(errors)?,
        ..outcome
    })
}

pub(crate) fn collect_output_with_idle(
    child: &mut std::process::Child,
    stdin: Option<Vec<u8>>,
    timeout: Option<Duration>,
    idle_timeout: Option<Duration>,
    on_activity: Option<Arc<dyn Fn() + Send + Sync>>,
) -> io::Result<CollectOutcome> {
    let started = Instant::now();
    let expired = || timeout.is_some_and(|limit| started.elapsed() >= limit);
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        return Err(io::Error::other("missing worker output pipe"));
    };
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let output = spawn_pipe_reader(stdout, started, last_activity_ms.clone());
    let errors = spawn_pipe_reader(stderr, started, last_activity_ms.clone());
    let mut last_callback = 0;
    let mut outcome = CollectOutcome::default();
    let input = child
        .stdin
        .take()
        .zip(stdin)
        .map(|(mut pipe, data)| thread::spawn(move || pipe.write_all(&data)));
    let finished = || {
        output.is_finished()
            && errors.is_finished()
            && input.as_ref().is_none_or(thread::JoinHandle::is_finished)
    };
    #[cfg(unix)]
    let mut last_zombie_check = Instant::now()
        .checked_sub(Duration::from_millis(100))
        .unwrap_or_else(Instant::now);
    let mut timed_out = false;
    let exit = loop {
        if finished() {
            if let Some(status) = child.try_wait()? {
                if expired() {
                    timed_out = true;
                }
                break Some(status);
            }
        }
        let activity = last_activity_ms.load(Ordering::Relaxed);
        let idle_elapsed = started
            .elapsed()
            .saturating_sub(Duration::from_millis(activity));
        if activity.saturating_sub(last_callback) >= 15_000 {
            if let Some(callback) = &on_activity {
                callback();
            }
            last_callback = started.elapsed().as_millis() as u64;
        }
        outcome.stalled = idle_timeout.is_some_and(|limit| idle_elapsed >= limit);
        if outcome.stalled || expired() {
            timed_out = true;
            outcome.idle_sec = idle_elapsed.as_secs();
            break stop_worker(child, outcome.stalled, &finished)?;
        }
        if !finished() {
            #[cfg(unix)]
            if last_zombie_check.elapsed() >= Duration::from_millis(100) {
                last_zombie_check = Instant::now();
                match probe_zombie_unix(child.id()) {
                    ZombieProbe::Zombie => {
                        if !wait_for_pipes_drained(&finished, &expired, true) {
                            kill_tree(child.id());
                        }
                        let status = wait_child_bounded(child, Duration::from_secs(2))?;
                        if expired() {
                            timed_out = true;
                        }
                        break status;
                    }
                    ZombieProbe::Unknown => {
                        // Fallback when /proc/<pid>/stat or ps is unreadable so we never spin forever.
                        if let Some(status) = child.try_wait()? {
                            if !wait_for_pipes_drained(&finished, &expired, true) {
                                kill_tree(child.id());
                            }
                            if expired() {
                                timed_out = true;
                            }
                            break Some(status);
                        }
                    }
                    ZombieProbe::Running => (),
                }
            }
            #[cfg(not(unix))]
            if let Some(status) = child.try_wait()? {
                let _ = wait_for_pipes_drained(&finished, &expired, true);
                if expired() {
                    timed_out = true;
                }
                break Some(status);
            }
        }
        thread::sleep(Duration::from_millis(20));
    };
    outcome.timed_out = timed_out && !outcome.stalled;
    let drained = wait_for_pipes_drained(&finished, &expired, false);
    finalize_collected_output(exit, timed_out, outcome, drained, output, errors, input)
}

#[cfg(test)]
#[path = "process_tests.rs"]
mod tests;
