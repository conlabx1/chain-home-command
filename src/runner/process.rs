use super::Run;
use crate::{
    child_env::{clean_with_credentials, PROVIDER_KEYS},
    config::EngineConfig,
    http_api::credential,
    ledger::{issue_leaf_token_for, revoke_leaf_token},
};
use regex::{Captures, Regex};
use serde_json::Value;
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

pub(crate) fn executable(cmd: &str, dir: &Path) -> Option<PathBuf> {
    if cmd.is_empty() {
        return None;
    }
    let path = Path::new(cmd);
    let candidates = if path.components().count() > 1 || path.is_absolute() {
        vec![dir.join(path)]
    } else {
        env::split_paths(&env::var_os("PATH")?)
            .map(|p| dir.join(p).join(path))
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

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ClaudeRateLimitEvent {
    pub rate_limit_type: String,
    pub status: String,
    pub utilization: Option<f64>,
    pub resets_at: Option<i64>,
}

impl ClaudeRateLimitEvent {
    pub(crate) fn rejected(&self) -> bool {
        self.status == "rejected"
    }

    fn parse(info: &Value) -> Option<Self> {
        info.as_object()?;
        Some(Self {
            rate_limit_type: info["rateLimitType"].as_str().unwrap_or_default().into(),
            status: info["status"].as_str().unwrap_or_default().into(),
            utilization: info["utilization"].as_f64(),
            resets_at: info["resetsAt"].as_i64(),
        })
    }
}

pub(crate) fn claude_error_limits(
    frame: &Value,
) -> impl Iterator<Item = ClaudeRateLimitEvent> + '_ {
    let params = &frame["apiErrorParams"];
    [
        &params["rate_limit_info"],
        &params["rate_limit_info"]["quotaLimits"],
        &params["quotaLimits"],
        &frame["quotaLimits"],
    ]
    .into_iter()
    .flat_map(|value| {
        value
            .as_array()
            .map_or(std::slice::from_ref(value), Vec::as_slice)
    })
    .filter_map(ClaudeRateLimitEvent::parse)
}

#[derive(Default)]
pub(super) struct Output {
    pub stalled: bool,
    pub idle_sec: u64,
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    pub rate_limit_events: Vec<ClaudeRateLimitEvent>,
    pub observed_models: Vec<String>,
    pub total_tokens: Option<u64>,
}

fn matches_output(pattern: &str, output: &Output) -> io::Result<bool> {
    if pattern.is_empty() {
        return Ok(false);
    }
    let regex = Regex::new(pattern).map_err(|_| io::Error::other("invalid fallback pattern"))?;
    Ok(regex.is_match(&output.stdout) || regex.is_match(&output.stderr))
}

const RATE_LIMIT_PATTERN: &str = r"(?i)(rate[ -]?limit|usage[ -]?limit|limit reached|hit your limit|quota|too many requests|status[: =]*429|HTTP[/0-9. ]*429|overloaded)";

impl Output {
    pub(super) fn print(&self) {
        print!("{}", self.stdout);
        eprint!("{}", self.stderr);
    }

    pub(super) fn limit_hit(&self, engine: &EngineConfig, routed: bool) -> io::Result<bool> {
        let pattern = if self.code == 0 {
            &engine.fallback_on_exit0_pattern
        } else if routed && engine.limit_pattern.is_empty() {
            RATE_LIMIT_PATTERN
        } else {
            &engine.limit_pattern
        };
        Ok(matches_output(pattern, self)?
            || self
                .rate_limit_events
                .iter()
                .any(ClaudeRateLimitEvent::rejected))
    }

    pub(super) fn reset_time(&self, time: i64) -> Option<i64> {
        let events = &self.rate_limit_events;
        let future_reset = |e: &ClaudeRateLimitEvent| e.resets_at.filter(|t| *t > time);
        events
            .iter()
            .filter(|e| e.rejected())
            .filter_map(future_reset)
            .max()
            .or_else(|| events.iter().filter_map(future_reset).min())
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
    argv: Vec<String>,
    stdin: Option<Vec<u8>>,
    stream_json: bool,
    applied_modes: Vec<String>,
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
        Regex::new(r"\{(workdir|model|prompt|prompt_file|run_id|mode)\}").unwrap()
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

fn extract_stream_json_response(stdout: &str) -> Option<String> {
    stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|v| v["event"] == "result")
        .filter_map(|v| {
            v.pointer("/result/response")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .next_back()
}

#[derive(Default)]
struct ClaudeStreamOutput {
    response: Option<String>,
    rate_limit_events: Vec<ClaudeRateLimitEvent>,
    observed_models: Vec<String>,
    total_tokens: Option<u64>,
}

pub(super) fn real_model(model: &str) -> Option<&str> {
    let model = model.trim();
    (!model.is_empty() && !model.starts_with('<')).then_some(model)
}

fn is_date_snapshot_suffix(rest: &str) -> bool {
    let bytes = rest.as_bytes();
    match bytes.len() {
        9 => matches!(bytes[0], b'-' | b'@') && bytes[1..].iter().all(u8::is_ascii_digit),
        11 => {
            bytes[0] == b'-'
                && bytes[5] == b'-'
                && bytes[8] == b'-'
                && bytes[1..5].iter().all(u8::is_ascii_digit)
                && bytes[6..8].iter().all(u8::is_ascii_digit)
                && bytes[9..].iter().all(u8::is_ascii_digit)
        }
        _ => false,
    }
}

pub(crate) fn models_match(requested: &str, actual: &str) -> bool {
    let requested = requested.trim().to_ascii_lowercase();
    let Some(actual) = real_model(actual) else {
        return true;
    };
    let actual = actual.to_ascii_lowercase();
    requested.is_empty()
        || actual == requested
        || actual
            .strip_prefix(&requested)
            .is_some_and(is_date_snapshot_suffix)
}

pub(crate) fn detect_model_mismatch(requested: &str, observed: &[String]) -> Option<String> {
    observed
        .iter()
        .find(|actual| !models_match(requested, actual))
        .cloned()
}

fn is_claude_subagent_frame(frame: &Value) -> bool {
    ["parent_tool_use_id", "parentToolUseId"]
        .iter()
        .any(|key| match frame.get(*key) {
            None | Some(Value::Null) => false,
            Some(Value::String(id)) => !id.trim().is_empty(),
            Some(_) => true,
        })
        || frame["isSidechain"].as_bool() == Some(true)
        || frame["is_sidechain"].as_bool() == Some(true)
}

fn extract_usage_tokens(frame: &Value) -> Option<u64> {
    let usage = frame.get("usage").unwrap_or(frame);
    let get = |k: &str| {
        usage
            .get(k)
            .or_else(|| frame.get(k))
            .and_then(Value::as_u64)
    };
    if let Some(total) = get("total_tokens") {
        return Some(total);
    }
    [
        get("input_tokens"),
        get("output_tokens"),
        get("cache_creation_input_tokens"),
        get("cache_read_input_tokens"),
    ]
    .into_iter()
    .flatten()
    .reduce(u64::saturating_add)
}

fn extract_claude_stream_json(stdout: &str) -> ClaudeStreamOutput {
    let mut result = None;
    let mut blocks = Vec::new();
    let mut events = Vec::new();
    let mut observed_models = Vec::new();
    let mut saw_subagent_frame = false;
    let mut usage_model = None;
    let mut total_tokens = None;
    for frame in stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
    {
        match frame["type"].as_str() {
            Some("rate_limit_event") => {
                events.extend(ClaudeRateLimitEvent::parse(&frame["rate_limit_info"]))
            }
            Some("assistant") => {
                events.extend(claude_error_limits(&frame));
                if is_claude_subagent_frame(&frame) {
                    saw_subagent_frame = true;
                } else if let Some(model) = frame["message"]["model"].as_str().and_then(real_model)
                {
                    if !observed_models.iter().any(|seen| seen == model) {
                        observed_models.push(model.to_owned());
                    }
                }
                if let Some(content) = frame["message"]["content"].as_array() {
                    blocks.extend(
                        content
                            .iter()
                            .filter(|b| b["type"] == "text")
                            .filter_map(|b| b["text"].as_str().map(str::to_owned)),
                    );
                }
            }
            Some("result") => {
                result = frame["result"].as_str().map(str::to_owned);
                if let Some(tokens) = extract_usage_tokens(&frame) {
                    total_tokens = Some(total_tokens.unwrap_or(0u64).saturating_add(tokens));
                }
                if observed_models.is_empty() && usage_model.is_none() {
                    usage_model = frame["modelUsage"].as_object().and_then(|usage| {
                        let mut models = usage.keys().filter_map(|key| real_model(key));
                        let only = models.next()?;
                        models.next().is_none().then(|| only.to_owned())
                    });
                }
            }
            _ => (),
        }
    }
    if observed_models.is_empty() && !saw_subagent_frame {
        observed_models.extend(usage_model);
    }
    ClaudeStreamOutput {
        response: result.or_else(|| (!blocks.is_empty()).then(|| blocks.join("\n"))),
        rate_limit_events: events,
        observed_models,
        total_tokens,
    }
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

fn extract_cli_telemetry(
    engine_name: &str,
    engine: &EngineConfig,
    cmd: &Path,
    prepared: &PreparedCli,
    stdout: &str,
    stderr: &str,
) -> ClaudeStreamOutput {
    let pool_lower = engine
        .effective_pool(engine_name)
        .trim()
        .to_ascii_lowercase();
    let claude_stream = (engine_name.eq_ignore_ascii_case("claude")
        || pool_lower.starts_with("anthropic")
        || cmd
            .file_stem()
            .is_some_and(|s| s.eq_ignore_ascii_case("claude")))
        && (prepared
            .argv
            .windows(2)
            .any(|w| w == ["--output-format", "stream-json"])
            || prepared
                .argv
                .iter()
                .any(|arg| arg == "--output-format=stream-json"));
    if claude_stream {
        extract_claude_stream_json(stdout)
    } else if prepared.stream_json {
        ClaudeStreamOutput {
            response: extract_stream_json_response(stdout),
            ..Default::default()
        }
    } else {
        let is_codex = engine_name.eq_ignore_ascii_case("codex")
            || pool_lower == "openai"
            || pool_lower.starts_with("openai-")
            || cmd
                .file_stem()
                .is_some_and(|s| s.eq_ignore_ascii_case("codex"));
        if is_codex {
            ClaudeStreamOutput {
                observed_models: super::codex::observed_models(stdout, stderr),
                ..Default::default()
            }
        } else {
            ClaudeStreamOutput::default()
        }
    }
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
            .chain([engine.api_key_env.as_str(), engine.secret_env.as_str()])
            .filter_map(|name| env::var(name).ok())
            .collect();
        if !engine.secret_cmd.is_empty() {
            if engine.secret_env.is_empty() {
                return Err(io::Error::other("secret_env is required for secret_cmd"));
            }
            if keys.contains(&engine.secret_env.as_str()) {
                let secret = credential("", &engine.secret_cmd, self.dir, &engine.unset_env)?;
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
        let wrapped = match self.sandbox {
            Some((spec, mode)) => {
                for dir in spec.deny_read_paths.iter().chain(&spec.deny_ipc_dirs) {
                    if !dir.exists() {
                        let mut builder = fs::DirBuilder::new();
                        builder.recursive(true);
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::DirBuilderExt;
                            builder.mode(0o700);
                        }
                        if let Err(e) = builder.create(dir) {
                            eprintln!(
                                "chain-home: warning: failed to prepare masked sandbox dir: {e}"
                            );
                        }
                    }
                }
                let w = crate::sandbox::wrap_command(&cmd, &prepared.argv, mode, spec)?;
                if w.active {
                    eprintln!("[ORCH-SANDBOX] active backend={}", w.backend);
                }
                Some(w)
            }
            None => None,
        };
        let keys = allowed_keys(&cmd, engine);
        let (mut command, mut secrets) =
            self.build_worker_command(&cmd, &prepared.argv, engine, wrapped.as_ref(), &keys)?;
        command.env("CHAIN_HOME_RUN_ID", &id);
        let leaf = self.mode == "write"
            && (engine.leaf_token.unwrap_or(false)
                || cmd
                    .file_stem()
                    .is_some_and(|s| s.eq_ignore_ascii_case("agy")));
        let mut state = run.lock();
        if leaf {
            command.env("CHAIN_HOME_STATE_DIR", &state.dir);
            let token = issue_leaf_token_for(&state.dir, &id, self.mode, Some(self.dir))?;
            command.env("CHAIN_HOME_LEAF_TOKEN", &token);
            secrets.push(token);
        }
        process_group(&mut command);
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
        let collected = collect_output_with_idle(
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
        )?;
        let mut state = run.lock();
        state.track_child(None);
        if leaf {
            revoke_leaf_token(&state.dir, &id)?;
        }
        drop(state);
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
pub(super) struct CollectOutcome {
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

fn stop_worker(
    child: &mut std::process::Child,
    stalled: bool,
) -> io::Result<std::process::ExitStatus> {
    if stalled {
        interrupt_tree(child.id());
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(500) {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
    kill_tree(child.id());
    if let Err(e) = child.kill() {
        eprintln!("chain-home: could not terminate worker: {e}");
    }
    child.wait()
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

pub(super) fn collect_output_with_idle(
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
    let drain = |respect_timeout: bool| {
        let start = Instant::now();
        while !finished()
            && start.elapsed() < Duration::from_millis(300)
            && !(respect_timeout && expired())
        {
            thread::sleep(Duration::from_millis(5));
        }
        finished()
    };
    let mut timed_out = false;
    let exit = loop {
        if let Some(status) = child.try_wait()? {
            if !drain(true) {
                timed_out = expired();
                kill_tree(child.id());
            }
            break status;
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
            let status = stop_worker(child, outcome.stalled)?;
            if outcome.stalled && !drain(false) {
                kill_tree(child.id());
            }
            break status;
        }
        thread::sleep(Duration::from_millis(20));
    };
    outcome.timed_out = timed_out && !outcome.stalled;
    // A detached descendant can keep a pipe open even after the process group exits.
    if !drain(false) {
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
        exit.code().unwrap_or(130)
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

#[cfg(test)]
#[path = "process_tests.rs"]
mod tests;
