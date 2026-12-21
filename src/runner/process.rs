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
    sync::LazyLock,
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

pub(super) fn kill_tree(pid: u32) {
    #[cfg(unix)]
    let result = Command::new("/bin/kill")
        .args(["-KILL", &format!("-{pid}")])
        .stderr(Stdio::null())
        .status();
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
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    pub rate_limit_events: Vec<ClaudeRateLimitEvent>,
    pub observed_models: Vec<String>,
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
    pub engine: &'a str,
    pub mode: &'a str,
    pub dir: &'a Path,
    pub prompt: &'a str,
    pub prompt_file: Option<&'a Path>,
    pub model: &'a str,
}

struct PreparedCli {
    argv: Vec<String>,
    stdin: Option<Vec<u8>>,
    stream_json: bool,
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
        });
    }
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

fn extract_claude_stream_json(stdout: &str) -> ClaudeStreamOutput {
    let mut result = None;
    let mut blocks = Vec::new();
    let mut events = Vec::new();
    let mut observed_models = Vec::new();
    let mut usage_model = None;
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
                if let Some(model) = frame["message"]["model"].as_str().and_then(real_model) {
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
    if observed_models.is_empty() {
        observed_models.extend(usage_model);
    }
    ClaudeStreamOutput {
        response: result.or_else(|| (!blocks.is_empty()).then(|| blocks.join("\n"))),
        rate_limit_events: events,
        observed_models,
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

impl Invocation<'_> {
    pub fn cli(&self, engine: &EngineConfig, run: &Run) -> io::Result<Output> {
        let cmd = executable(&engine.command, self.dir)
            .ok_or_else(|| io::Error::other("worker executable unavailable"))?;
        let mut command = Command::new(&cmd);
        command.current_dir(self.dir);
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
        command.args(&prepared.argv);
        let mut secrets: Vec<_> = PROVIDER_KEYS
            .into_iter()
            .chain([engine.api_key_env.as_str(), engine.secret_env.as_str()])
            .filter_map(|name| env::var(name).ok())
            .collect();
        let keys = allowed_keys(&cmd, engine);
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
        clean_with_credentials(&mut command, &engine.unset_env, &keys);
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
        let (status, out, err) = collect_output(
            &mut child,
            prepared.stdin.take(),
            engine.timeout_sec.map(Duration::from_secs),
        )?;
        let mut state = run.lock();
        state.track_child(None);
        if leaf {
            revoke_leaf_token(&state.dir, &id)?;
        }
        drop(state);
        secrets.sort_by_key(|key| std::cmp::Reverse(key.len()));
        let redact = |mut s: String| {
            for key in secrets.iter().filter(|k| !k.is_empty()) {
                s = s.replace(key, "[REDACTED]");
            }
            s
        };
        let mut stdout = String::from_utf8_lossy(&out).into_owned();
        let stderr = String::from_utf8_lossy(&err).into_owned();
        let stream = extract_cli_telemetry(self.engine, engine, &cmd, &prepared, &stdout, &stderr);
        if let Some(text) = stream.response {
            stdout = text;
            if !stdout.is_empty() && !stdout.ends_with('\n') {
                stdout.push('\n');
            }
        }
        Ok(Output {
            rate_limit_events: stream.rate_limit_events,
            observed_models: stream.observed_models.into_iter().map(redact).collect(),
            code: status,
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
    fn reader(mut pipe: impl Read + Send + 'static) -> thread::JoinHandle<io::Result<Vec<u8>>> {
        thread::spawn(move || {
            let mut data = Vec::new();
            pipe.read_to_end(&mut data).map(|_| data)
        })
    }
    let started = Instant::now();
    let expired = || timeout.is_some_and(|limit| started.elapsed() >= limit);
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        return Err(io::Error::other("missing worker output pipe"));
    };
    let output = reader(stdout);
    let errors = reader(stderr);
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
        if expired() {
            kill_tree(child.id());
            if let Err(e) = child.kill() {
                eprintln!("chain-home: could not terminate worker: {e}");
            }
            timed_out = true;
            break child.wait()?;
        }
        thread::sleep(Duration::from_millis(20));
    };
    // A detached descendant can keep a pipe open even after the process group exits.
    if !drain(false) {
        return Ok((
            if timed_out { 124 } else { 2 },
            vec![],
            b"worker pipes remained open\n".to_vec(),
        ));
    }
    let code = if timed_out {
        124
    } else {
        exit.code().unwrap_or(130)
    };
    fn join_pipe<T>(handle: thread::JoinHandle<io::Result<T>>) -> io::Result<T> {
        handle
            .join()
            .map_err(|_| io::Error::other("worker pipe thread panicked"))?
    }
    if let Some(input) = input {
        if let Err(e) = join_pipe(input) {
            if e.kind() != io::ErrorKind::BrokenPipe {
                return Err(e);
            }
        }
    }
    Ok((code, join_pipe(output)?, join_pipe(errors)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_selected_by_stem_and_explicit_secret() {
        let mut engine = EngineConfig::default();
        assert_eq!(
            allowed_keys(Path::new("bin/codex.exe"), &engine),
            ["OPENAI_API_KEY"]
        );
        assert_eq!(
            allowed_keys(Path::new("Claude.CMD"), &engine),
            ["ANTHROPIC_API_KEY"]
        );
        assert_eq!(
            allowed_keys(Path::new("gemini"), &engine),
            ["GEMINI_API_KEY", "GOOGLE_API_KEY"]
        );
        assert!(allowed_keys(Path::new("custom"), &engine).is_empty());
        engine.secret_env = "XAI_API_KEY".into();
        engine.unset_env = vec!["ANTHROPIC_API_KEY".into()];
        assert_eq!(allowed_keys(Path::new("claude"), &engine), ["XAI_API_KEY"]);
        engine.unset_env.push(engine.secret_env.clone());
        assert!(allowed_keys(Path::new("claude"), &engine).is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn executable_skips_an_extensionless_shim() {
        let tmp = crate::test_support::TempDir::new();
        let shim = tmp.0.join("cli");
        let batch = shim.with_extension("CMD");
        fs::write(&shim, "shim").unwrap();
        fs::write(&batch, "batch").unwrap();
        assert_eq!(
            executable(shim.to_str().unwrap(), &tmp.0),
            Some(batch.clone())
        );
        assert_eq!(executable(batch.to_str().unwrap(), &tmp.0), Some(batch));
    }

    #[test]
    fn windows_candidates_preserve_explicit_names_and_filter_path_extensions() {
        let extensions = ".cmd;;.exe;.js;.COM;.BAT;";
        assert_eq!(
            windows_candidates("cli".into(), extensions),
            ["cli.CMD", "cli.EXE", "cli.COM", "cli.BAT"].map(PathBuf::from)
        );
        assert_eq!(
            windows_candidates("cli.exe".into(), extensions),
            [PathBuf::from("cli.exe")]
        );
    }

    fn prepare(engine: &str, mode: &str, prompt: &str) -> PreparedCli {
        let invocation = Invocation {
            engine,
            mode,
            dir: Path::new("work"),
            prompt,
            prompt_file: None,
            model: "",
        };
        prepare_cli(&invocation, &cli(engine), "run", None).unwrap()
    }

    #[test]
    fn gemini_receives_the_prompt_over_stdin() {
        for (mode, approval) in [("readonly", "plan"), ("write", "auto_edit")] {
            let prepared = prepare("gemini", mode, "review this");
            assert_eq!(prepared.argv, ["--approval-mode", approval, "--prompt", ""]);
            assert_eq!(prepared.stdin.as_deref(), Some(b"review this".as_slice()));
            assert!(!prepared.stream_json);
        }
    }

    #[test]
    fn agy_switches_to_stream_json_only_above_the_threshold() {
        const RO_SETTINGS: &str =
            r#"{"permissions":{"allow":["read_file","list_dir","grep_search","find_by_name"]}}"#;
        let cases: &[(&str, &[&str])] = &[
            ("readonly", &["--mode", "plan", "--settings", RO_SETTINGS]),
            (
                "write",
                &["--mode", "accept-edits", "--dangerously-skip-permissions"],
            ),
        ];
        for &(mode, prefix) in cases {
            for len in [5, AGY_STREAM_JSON_THRESHOLD] {
                let prompt = "p".repeat(len);
                let prepared = prepare("agy", mode, &prompt);
                let mut expected: Vec<&str> = prefix.to_vec();
                expected.extend(["--print", prompt.as_str()]);
                assert_eq!(prepared.argv, expected);
                if mode == "readonly" {
                    assert!(!prepared
                        .argv
                        .iter()
                        .any(|arg| arg == "--dangerously-skip-permissions"));
                }
                assert!(prepared.stdin.is_none() && !prepared.stream_json);
            }
            let prompt = format!("\"line\"\n{}", "p".repeat(AGY_STREAM_JSON_THRESHOLD));
            let prompt = &prompt[..AGY_STREAM_JSON_THRESHOLD + 1];
            let prepared = prepare("agy", mode, prompt);
            let mut expected: Vec<&str> = prefix.to_vec();
            expected.extend([
                "--input-format",
                "stream-json",
                "--output-format",
                "stream-json",
            ]);
            assert_eq!(prepared.argv, expected);
            if mode == "readonly" {
                assert!(!prepared
                    .argv
                    .iter()
                    .any(|arg| arg == "--dangerously-skip-permissions"));
            }
            assert!(prepared.stream_json);
            let input = String::from_utf8(prepared.stdin.unwrap()).unwrap();
            assert!(input.ends_with('\n') && input.trim_end().lines().count() == 1);
            let event: Value = serde_json::from_str(&input).unwrap();
            assert_eq!(
                event,
                serde_json::json!({"event":"user","message":{"content":prompt}})
            );
        }
        let long = "p".repeat(AGY_STREAM_JSON_THRESHOLD + 1);
        assert!(!prepare("gemini", "readonly", &long).stream_json);
    }

    #[test]
    fn agy_alias_accepts_both_print_flags_for_long_prompts() {
        let prompt = "q".repeat(AGY_STREAM_JSON_THRESHOLD + 1);
        let invocation = Invocation {
            engine: "alias",
            mode: "readonly",
            dir: Path::new("."),
            prompt: &prompt,
            prompt_file: None,
            model: "",
        };
        for flag in ["--print", "-p"] {
            let cfg = EngineConfig {
                command: "bin/AGY.exe".into(),
                args: vec![flag.into(), "{prompt}".into()],
                ..Default::default()
            };
            let prepared = prepare_cli(&invocation, &cfg, "id", None).unwrap();
            assert_eq!(
                prepared.argv,
                [
                    "--input-format",
                    "stream-json",
                    "--output-format",
                    "stream-json"
                ]
            );
            let message: Value = serde_json::from_slice(&prepared.stdin.unwrap()).unwrap();
            assert_eq!(message["message"]["content"], prompt);
        }
    }

    #[test]
    fn claude_results_take_precedence_over_text_without_dropping_events() {
        let frames = r#"{"type":"rate_limit_event","rate_limit_info":{"status":"allowed","rateLimitType":"seven_day","utilization":0.5,"resetsAt":500}}
{"type":"assistant","message":{"content":[{"type":"text","text":"first"},{"type":"thinking","text":"internal"}]}}
{"type":"assistant","message":{"content":[{"type":"text","text":"second"}]},"apiErrorParams":{"rate_limit_info":{"status":"rejected","resetsAt":400}}}"#;
        let stream = extract_claude_stream_json(frames);
        assert_eq!(stream.response.as_deref(), Some("first\nsecond"));
        let events = stream.rate_limit_events;
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].rate_limit_type, "seven_day");
        assert_eq!(events[0].utilization, Some(0.5));
        assert_eq!(events[1].status, "rejected");
        assert_eq!(events[1].resets_at, Some(400));
        let result = r#"{"type":"result","result":"final"}"#;
        let stream = extract_claude_stream_json(&format!("{frames}\n{result}"));
        assert_eq!(stream.response.as_deref(), Some("final"));
        assert_eq!(stream.rate_limit_events, events);
        let plain = extract_claude_stream_json("plain text");
        assert!(plain.response.is_none() && plain.rate_limit_events.is_empty());
    }

    #[test]
    fn model_comparison_accepts_only_exact_names_and_date_snapshots() {
        let opus = "claude-opus-6-0";
        for actual in [
            opus,
            " CLAUDE-OPUS-6-0 ",
            "claude-opus-6-0-20260601",
            "claude-opus-6-0@20260601",
            " <synthetic>",
            " ",
        ] {
            assert!(models_match(opus, actual), "{actual}");
        }
        assert!(models_match(" ", opus));
        for actual in [
            "claude-opus-5-5",
            "claude-opus-6-0-mini",
            "claude-opus-6-0-2026060",
            "claude-opus-6-0-202606011",
            "claude-opus-6-0@2026060x",
        ] {
            assert!(!models_match(opus, actual), "{actual}");
        }
        assert!(!models_match("claude-sonnet-5-5", "claude-haiku-5-5"));
    }

    #[test]
    fn openai_snapshots_require_a_complete_iso_date_suffix() {
        let requested = "gpt-6.3-astra";
        assert!(models_match(requested, "gpt-6.3-astra-2026-12-21"));
        for actual in [
            "gpt-6.3-astra-2026-12-2",
            "gpt-6.3-astra-2026-12-211",
            "gpt-6.3-astra-2026-1a-21",
            "gpt-6.3-astra-mini",
            "gpt-6-luna",
        ] {
            assert!(!models_match(requested, actual), "{actual}");
        }
    }

    #[test]
    fn assistant_models_preserve_an_earlier_downgrade() {
        let stream = extract_claude_stream_json(
            r#"{"type":"assistant","message":{"model":" claude-opus-5-5 "}}
{"type":"assistant","message":{"model":"claude-opus-6-0"}}
{"type":"assistant","message":{"model":"claude-opus-5-5"}}
{"type":"result","modelUsage":{"claude-opus-6-0":{}}}"#,
        );
        assert_eq!(
            stream.observed_models,
            ["claude-opus-5-5", "claude-opus-6-0"]
        );
        assert_eq!(
            detect_model_mismatch("claude-opus-6-0", &stream.observed_models).as_deref(),
            Some("claude-opus-5-5")
        );
    }

    #[test]
    fn usage_requires_one_real_model_and_no_assistant_model() {
        let stream = extract_claude_stream_json(
            r#"{"type":"assistant","message":{"model":"<synthetic>"}}
{"type":"result","modelUsage":{"only":{}}}"#,
        );
        assert_eq!(stream.observed_models, ["only"]);
        let usage = r#"{"type":"result","modelUsage":{"requested":{},"helper":{}}}"#;
        assert!(extract_claude_stream_json(usage).observed_models.is_empty());
        let assistant = r#"{"type":"assistant","message":{"model":"requested"}}"#;
        let stream = extract_claude_stream_json(&format!("{assistant}\n{usage}"));
        assert_eq!(stream.observed_models, ["requested"]);
        assert_eq!(
            detect_model_mismatch("requested", &stream.observed_models),
            None
        );
    }

    #[test]
    fn stream_json_response_is_the_final_result_event() {
        let stdout = concat!(
            "{\"event\":\"init\"}\n",
            "{\"event\":\"result\",\"result\":{\"response\":\"first\"}}\n",
            "\n",
            "not json\n",
            "{\"event\":\"message\",\"result\":{\"response\":\"ignored\"}}\n",
            "{\"event\":\"result\",\"result\":{\"response\":\"final\\nanswer\"}}\n",
        );
        assert_eq!(
            extract_stream_json_response(stdout).as_deref(),
            Some("final\nanswer")
        );
        assert_eq!(extract_stream_json_response("plain text\n"), None);
        assert_eq!(extract_stream_json_response("{\"event\":\"init\"}\n"), None);
    }
}
