use crate::{config::EngineConfig, paths::home_dir};
use serde_json::{json, Value};
use std::{
    env,
    io::{self, Write},
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

pub const BUILTINS: [&str; 3] = ["openai-api", "anthropic-api", "gemini-api"];

pub fn builtin(name: &str) -> Option<EngineConfig> {
    let (provider, endpoint, key, model_var, model) = match name {
        "openai-api" => (
            "openai",
            "https://api.openai.com/v1/chat/completions",
            "OPENAI_API_KEY",
            "CHAIN_HOME_OPENAI_MODEL",
            "gpt-5",
        ),
        "anthropic-api" => (
            "anthropic",
            "https://api.anthropic.com/v1/messages",
            "ANTHROPIC_API_KEY",
            "CHAIN_HOME_ANTHROPIC_MODEL",
            "claude-sonnet-4-5",
        ),
        "gemini-api" => (
            "gemini",
            "https://generativelanguage.googleapis.com/v1beta",
            "GEMINI_API_KEY",
            "CHAIN_HOME_GEMINI_MODEL",
            "gemini-2.5-pro",
        ),
        _ => return None,
    };
    Some(EngineConfig {
        kind: "http".into(),
        provider: provider.into(),
        endpoint: endpoint.into(),
        api_key_env: key.into(),
        model: Some(
            env::var(model_var)
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| model.into()),
        ),
        ..Default::default()
    })
}

pub(crate) fn credential(
    env_name: &str,
    argv: &[String],
    dir: &Path,
    unset: &[String],
) -> io::Result<String> {
    if let Some(key) = env::var(env_name).ok().filter(|s| !s.trim().is_empty()) {
        return Ok(key.trim().into());
    }
    let expand = |s: &String| {
        s.replace(
            "$USER",
            &env::var("USER")
                .or_else(|_| env::var("USERNAME"))
                .unwrap_or_default(),
        )
        .replace("$HOME", &home_dir().to_string_lossy())
    };
    let (cmd, args) = argv
        .split_first()
        .ok_or_else(|| io::Error::other("credential unavailable"))?;
    let mut command = Command::new(expand(cmd));
    crate::child_env::clean(&mut command, unset);
    let output = command
        .args(args.iter().map(expand))
        .current_dir(dir)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| io::Error::other("credential command unavailable"))?;
    let secret = String::from_utf8(output.stdout)
        .ok()
        .filter(|s| output.status.success() && !s.trim().is_empty())
        .ok_or_else(|| io::Error::other("credential command failed"))?;
    Ok(secret.trim().into())
}

pub fn ready(engine: &EngineConfig, dir: &Path) -> bool {
    credential(
        &engine.api_key_env,
        &engine.api_key_cmd,
        dir,
        &engine.unset_env,
    )
    .is_ok()
}

fn extract_patch(text: &str) -> io::Result<String> {
    let mut patch = String::new();
    let mut inside = false;
    for line in text.lines() {
        if inside {
            if line.trim_end() == "```" {
                inside = false;
            } else {
                patch.push_str(line);
                patch.push('\n');
            }
        } else if line.trim() == "```diff" {
            inside = true;
        }
    }
    if inside || patch.is_empty() {
        return Err(io::Error::other("expected a complete fenced unified diff"));
    }
    Ok(patch)
}

fn apply(dir: &Path, patch: &str, check: bool) -> io::Result<()> {
    let mut cmd = Command::new("git");
    cmd.env("LC_ALL", "C").arg("-C").arg(dir).arg("apply");
    if check {
        cmd.args(["--check", "--verbose"]);
    }
    let mut child = cmd
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().unwrap();
    std::thread::scope(|scope| {
        let writer = scope.spawn(move || input.write_all(patch.as_bytes()));
        let result = child.wait_with_output()?;
        let sent = writer
            .join()
            .map_err(|_| io::Error::other("patch input interrupted"))?;
        let skipped = String::from_utf8_lossy(&result.stderr)
            .lines()
            .any(|s| s.starts_with("Skipped patch "));
        if !result.status.success() || skipped {
            return Err(io::Error::other(if check {
                "patch validation failed"
            } else {
                "patch application failed"
            }));
        }
        sent
    })
}

const REVIEW: &str =
    "Perform a read-only review or audit of the supplied material. Do not change files.";
const PATCH: &str = "Return the requested file changes as a unified git diff in a fenced ```diff block, with paths relative to the repository root.";

pub fn execute(
    engine: &EngineConfig,
    mode: &str,
    dir: &Path,
    prompt: &str,
    model: &str,
    apply_patch: bool,
) -> io::Result<String> {
    let write = mode == "write";
    if write && !apply_patch {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--apply-patch is required for HTTP write mode",
        ));
    }
    if model.is_empty() {
        return Err(io::Error::other("HTTP engine requires a model"));
    }
    let key = credential(
        &engine.api_key_env,
        &engine.api_key_cmd,
        dir,
        &engine.unset_env,
    )?;
    let (req, payload) = request(engine, write, prompt, model, &key)?;
    let response = req.send_json(payload).map_err(|err| match err {
        ureq::Error::Status(n, _) => io::Error::other(format!("HTTP provider returned status {n}")),
        _ => io::Error::other("HTTP request failed"),
    })?;
    if !(200..300).contains(&response.status()) {
        return Err(io::Error::other("unexpected HTTP response status"));
    }
    let data: Value = response
        .into_json()
        .map_err(|_| io::Error::other("invalid HTTP response JSON"))?;
    response_text(&data, &engine.provider, write, dir, &key)
}

fn request(
    engine: &EngineConfig,
    write: bool,
    prompt: &str,
    model: &str,
    key: &str,
) -> io::Result<(ureq::Request, Value)> {
    let instruction = if write { PATCH } else { REVIEW };
    let endpoint = engine.endpoint.trim_end_matches('/');
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(engine.timeout_sec.unwrap_or(120)))
        .build();
    let (req, mut payload) = match engine.provider.as_str() {
        "openai" | "openai-compatible" => {
            let url = if endpoint.ends_with("/v1") {
                format!("{endpoint}/chat/completions")
            } else {
                endpoint.into()
            };
            let req = agent
                .post(&url)
                .set("Authorization", &format!("Bearer {key}"));
            (
                req,
                json!({"model":model,"messages":[{"role":"system","content":instruction},{"role":"user","content":prompt}]}),
            )
        }
        "anthropic" => (
            agent
                .post(endpoint)
                .set("x-api-key", key)
                .set("anthropic-version", "2023-06-01"),
            json!({"model":model,"system":instruction,"max_tokens":engine.max_tokens.unwrap_or(4096),"messages":[{"role":"user","content":prompt}]}),
        ),
        "gemini" => {
            if !model
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
            {
                return Err(io::Error::other("invalid Gemini model"));
            }
            let url = format!("{endpoint}/models/{model}:generateContent");
            (
                agent.post(&url).set("x-goog-api-key", key),
                json!({"systemInstruction":{"parts":[{"text":instruction}]},"contents":[{"role":"user","parts":[{"text":prompt}]}]}),
            )
        }
        _ => return Err(io::Error::other("unknown HTTP provider")),
    };
    if let Some(n) = engine.max_tokens {
        match engine.provider.as_str() {
            "openai" => payload["max_completion_tokens"] = json!(n),
            "openai-compatible" => payload["max_tokens"] = json!(n),
            "gemini" => payload["generationConfig"] = json!({"maxOutputTokens":n}),
            _ => (),
        }
    }
    Ok((req, payload))
}

fn response_text(
    data: &Value,
    provider: &str,
    write: bool,
    dir: &Path,
    key: &str,
) -> io::Result<String> {
    let text = match provider {
        "anthropic" => parts(&data["content"]),
        "gemini" => parts(&data["candidates"][0]["content"]["parts"]),
        _ => data["choices"][0]["message"]["content"]
            .as_str()
            .unwrap_or_default()
            .into(),
    };
    if text.trim().is_empty() {
        return Err(io::Error::other("HTTP response has no text"));
    }
    if write {
        if text.contains(key) {
            return Err(io::Error::other("provider response contains credential"));
        }
        let patch = extract_patch(&text)?;
        apply(dir, &patch, true)?;
        apply(dir, &patch, false)?;
        Ok("Patch applied".into())
    } else {
        Ok(text.replace(key, "[REDACTED]"))
    }
}

fn parts(array: &Value) -> String {
    array
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|part| part["text"].as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests;
