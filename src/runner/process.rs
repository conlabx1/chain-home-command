use super::Run;
use crate::{
    config::EngineConfig,
    http_api::credential,
    ledger::{issue_leaf_token, revoke_leaf_token},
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

pub(super) fn executable(cmd: &str, dir: &Path) -> Option<PathBuf> {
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
    let candidates: Vec<_> = candidates
        .into_iter()
        .flat_map(|p| {
            let mut paths = vec![p.clone()];
            if p.extension().is_none() {
                for ext in env::var("PATHEXT")
                    .unwrap_or_else(|_| ".EXE;.COM;.CMD;.BAT".into())
                    .split(';')
                {
                    paths.push(p.with_extension(ext.trim_start_matches('.')));
                }
            }
            paths
        })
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
    let _ = Command::new("/bin/kill")
        .args(["-KILL", &format!("-{pid}")])
        .stderr(Stdio::null())
        .status();
    #[cfg(windows)]
    let _ = Command::new("taskkill")
        .args(["/F", "/T", "/PID", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

pub(super) struct Output {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

const AGY_STREAM_JSON_THRESHOLD: usize = 8192;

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
    let mut args: Vec<&str> = engine
        .args
        .iter()
        .chain(if invocation.mode == "write" {
            &engine.args_write
        } else {
            &engine.args_readonly
        })
        .map(String::as_str)
        .collect();
    // Long prompts do not fit on a command line, so agy reads them from stdin as NDJSON.
    let stream_json = invocation.engine == "agy"
        && invocation.prompt.len() > AGY_STREAM_JSON_THRESHOLD
        && args.windows(2).any(|w| w == ["--print", "{prompt}"]);
    if stream_json {
        let i = args
            .windows(2)
            .position(|w| w == ["--print", "{prompt}"])
            .unwrap();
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

impl Invocation<'_> {
    pub fn cli(&self, engine: &EngineConfig, run: &Run) -> io::Result<Output> {
        let cmd = executable(&engine.command, self.dir)
            .ok_or_else(|| io::Error::other("worker executable unavailable"))?;
        let mut command = Command::new(&cmd);
        command.current_dir(self.dir);
        crate::child_env::clean(&mut command, &engine.unset_env);
        let mut prompt_file = self.prompt_file.map(Path::to_owned);
        if prompt_file.is_none()
            && engine
                .args
                .iter()
                .chain(if self.mode == "write" {
                    &engine.args_write
                } else {
                    &engine.args_readonly
                })
                .any(|s| s.contains("{prompt_file}"))
        {
            prompt_file = Some(run.prompt_file(self.prompt)?);
        }
        let id = run.id();
        let prepared = prepare_cli(self, engine, &id, prompt_file.as_deref())?;
        command.args(&prepared.argv);
        let mut secrets = Vec::new();
        if !engine.secret_cmd.is_empty() {
            if engine.secret_env.is_empty() {
                return Err(io::Error::other("secret_env is required for secret_cmd"));
            }
            let secret = credential("", &engine.secret_cmd, self.dir, &engine.unset_env)?;
            command.env(&engine.secret_env, &secret);
            secrets.push(secret);
        } else if let Ok(secret) = env::var(&engine.secret_env) {
            secrets.push(secret);
        }
        for name in [
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "GEMINI_API_KEY",
            &engine.api_key_env,
        ] {
            if let Ok(key) = env::var(name) {
                secrets.push(key);
            }
        }
        command.env("CHAIN_HOME_RUN_ID", &id);
        let leaf = self.mode == "write"
            && (engine.leaf_token
                || cmd
                    .file_stem()
                    .is_some_and(|s| s.eq_ignore_ascii_case("agy")));
        let mut state = run.lock();
        if leaf {
            command.env("CHAIN_HOME_STATE_DIR", &state.dir);
            let token = issue_leaf_token(&state.dir, &id, self.mode)?;
            command.env("CHAIN_HOME_LEAF_TOKEN", &token);
            secrets.push(token);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let mut child = command
            .stdin(if prepared.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        state.pid = Some(child.id());
        drop(state);
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let writer = child.stdin.take().zip(prepared.stdin.as_deref());
        let started = Instant::now();
        let (status, out, err) = thread::scope(|scope| -> io::Result<_> {
            let output = scope.spawn(move || {
                let mut data = Vec::new();
                stdout.read_to_end(&mut data).map(|_| data)
            });
            let errors = scope.spawn(move || {
                let mut data = Vec::new();
                stderr.read_to_end(&mut data).map(|_| data)
            });
            let input =
                scope.spawn(move || writer.map(|(mut w, input)| w.write_all(input)).transpose());
            let mut timed_out = false;
            let exit = loop {
                if let Some(status) = child.try_wait()? {
                    break status;
                }
                if engine
                    .timeout_sec
                    .is_some_and(|secs| started.elapsed() >= Duration::from_secs(secs))
                {
                    kill_tree(child.id());
                    let _ = child.kill();
                    timed_out = true;
                    break child.wait()?;
                }
                thread::sleep(Duration::from_millis(20));
            };
            let code = if timed_out {
                124
            } else {
                exit.code().unwrap_or(130)
            };
            if let Err(e) = input.join().unwrap() {
                if e.kind() != io::ErrorKind::BrokenPipe {
                    return Err(e);
                }
            }
            Ok((code, output.join().unwrap()?, errors.join().unwrap()?))
        })?;
        let mut state = run.lock();
        state.pid = None;
        if leaf {
            revoke_leaf_token(&state.dir, &id)?;
        }
        let redact = |mut s: String| {
            for key in secrets.iter().filter(|k| !k.is_empty()) {
                s = s.replace(key, "[REDACTED]");
            }
            s
        };
        let mut stdout = String::from_utf8_lossy(&out).into_owned();
        if prepared.stream_json {
            // Redaction runs after extraction so JSON-escaped secrets cannot slip through.
            if let Some(response) = extract_stream_json_response(&stdout) {
                stdout = response;
            }
            if !stdout.is_empty() && !stdout.ends_with('\n') {
                stdout.push('\n');
            }
        }
        Ok(Output {
            code: status,
            stdout: redact(stdout),
            stderr: redact(String::from_utf8_lossy(&err).into_owned()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prepare(engine: &str, mode: &str, prompt: &str) -> PreparedCli {
        let invocation = Invocation {
            engine,
            mode,
            dir: Path::new("work"),
            prompt,
            prompt_file: None,
            model: "",
        };
        prepare_cli(&invocation, &super::super::cli(engine), "run", None).unwrap()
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
        for (mode, flag) in [("readonly", "plan"), ("write", "accept-edits")] {
            for len in [5, AGY_STREAM_JSON_THRESHOLD] {
                let prompt = "p".repeat(len);
                let prepared = prepare("agy", mode, &prompt);
                assert_eq!(prepared.argv, ["--mode", flag, "--print", prompt.as_str()]);
                assert!(prepared.stdin.is_none() && !prepared.stream_json);
            }
            let prompt = format!("\"line\"\n{}", "p".repeat(AGY_STREAM_JSON_THRESHOLD));
            let prompt = &prompt[..AGY_STREAM_JSON_THRESHOLD + 1];
            let prepared = prepare("agy", mode, prompt);
            assert_eq!(
                prepared.argv,
                [
                    "--mode",
                    flag,
                    "--input-format",
                    "stream-json",
                    "--output-format",
                    "stream-json"
                ]
            );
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
