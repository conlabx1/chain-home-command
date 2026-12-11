use super::Run;
use crate::{
    config::EngineConfig,
    http_api::credential,
    ledger::{issue_leaf_token, revoke_leaf_token},
};
use regex::{Captures, Regex};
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

pub(super) struct Invocation<'a> {
    pub mode: &'a str,
    pub dir: &'a Path,
    pub prompt: &'a str,
    pub prompt_file: Option<&'a Path>,
    pub model: &'a str,
}
impl Invocation<'_> {
    pub fn cli(&self, engine: &EngineConfig, run: &Run) -> io::Result<Output> {
        let cmd = executable(&engine.command, self.dir)
            .ok_or_else(|| io::Error::other("worker executable unavailable"))?;
        let mut command = Command::new(&cmd);
        command.current_dir(self.dir);
        crate::child_env::clean(&mut command, &engine.unset_env);
        let args: Vec<_> = engine
            .args
            .iter()
            .chain(if self.mode == "write" {
                &engine.args_write
            } else {
                &engine.args_readonly
            })
            .collect();
        let mut prompt_file = self.prompt_file.map(Path::to_owned);
        if prompt_file.is_none() && args.iter().any(|s| s.contains("{prompt_file}")) {
            prompt_file = Some(run.prompt_file(self.prompt)?);
        }
        let id = run.id();
        let dir = self.dir.to_string_lossy();
        let file = prompt_file
            .as_deref()
            .unwrap_or(Path::new(""))
            .to_string_lossy();
        static SLOT: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"\{(workdir|model|prompt|prompt_file|run_id|mode)\}").unwrap()
        });
        for arg in &args {
            command.arg(
                SLOT.replace_all(arg, |c: &Captures<'_>| match &c[1] {
                    "workdir" => dir.as_ref(),
                    "model" => self.model,
                    "prompt" => self.prompt,
                    "prompt_file" => file.as_ref(),
                    "run_id" => &id,
                    _ => self.mode,
                })
                .as_ref(),
            );
        }
        let templated = args
            .iter()
            .any(|s| s.contains("{prompt}") || s.contains("{prompt_file}"));
        let stdin = !templated && engine.prompt_via != "arg";
        if !templated && !stdin {
            command.arg(self.prompt);
        }
        if !matches!(engine.prompt_via.as_str(), "" | "arg" | "stdin") {
            return Err(io::Error::other("invalid prompt_via"));
        }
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
            .stdin(if stdin { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        state.pid = Some(child.id());
        drop(state);
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let writer = child.stdin.take();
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
            let input = scope.spawn(move || {
                writer
                    .map(|mut w| w.write_all(self.prompt.as_bytes()))
                    .transpose()
            });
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
        let redact = |bytes: Vec<u8>| {
            let mut s = String::from_utf8_lossy(&bytes).into_owned();
            for key in secrets.iter().filter(|k| !k.is_empty()) {
                s = s.replace(key, "[REDACTED]");
            }
            s
        };
        Ok(Output {
            code: status,
            stdout: redact(out),
            stderr: redact(err),
        })
    }
}
