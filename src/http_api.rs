use crate::{
    classifier::protected,
    config::{EngineConfig, ProtectedPathConfig},
    paths::{find_git_root, home_dir, is_path_equal_or_inside, resolve_path},
};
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
    crate::child_env::clean_with_credentials(&mut command, unset, &[]);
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
    matches!(
        engine.provider.as_str(),
        "openai" | "openai-compatible" | "anthropic" | "gemini"
    ) && !engine.endpoint.trim().is_empty()
        && engine
            .model
            .as_deref()
            .is_some_and(|model| !model.trim().is_empty())
        && credential(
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

fn invalid_path() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid patch path")
}

fn quoted_path(text: &str) -> io::Result<(String, &str)> {
    let mut bytes = text.strip_prefix('"').ok_or_else(invalid_path)?.bytes();
    let mut path = Vec::new();
    while let Some(b) = bytes.next() {
        match b {
            b'"' => {
                let rest = &text[text.len() - bytes.len()..];
                return Ok((String::from_utf8(path).map_err(|_| invalid_path())?, rest));
            }
            b'\\' => path.push(match bytes.next().ok_or_else(invalid_path)? {
                b'a' => 7,
                b'b' => 8,
                b't' => b'\t',
                b'n' => b'\n',
                b'v' => 11,
                b'f' => 12,
                b'r' => b'\r',
                c @ (b'"' | b'\\') => c,
                c @ b'0'..=b'3' => {
                    let mut value = c - b'0';
                    for _ in 0..2 {
                        let digit = bytes
                            .next()
                            .filter(|c| matches!(c, b'0'..=b'7'))
                            .ok_or_else(invalid_path)?;
                        value = value * 8 + (digit - b'0');
                    }
                    value
                }
                _ => return Err(invalid_path()),
            }),
            _ => path.push(b),
        }
    }
    Err(invalid_path())
}

fn patch_path(text: &str) -> io::Result<String> {
    if text.starts_with('"') {
        let (path, tail) = quoted_path(text)?;
        if !tail.is_empty() {
            return Err(invalid_path());
        }
        Ok(path)
    } else {
        Ok(text.into())
    }
}

fn git_pair(text: &str) -> io::Result<(String, String)> {
    let (left, right) = if text.starts_with('"') {
        quoted_path(text)?
    } else {
        // Git leaves spaces unquoted. Reject ambiguous boundaries.
        let mut splits = text.match_indices(' ').map(|(i, _)| i).filter(|i| {
            let suffix = &text[i + 1..];
            suffix.starts_with("b/") || suffix.starts_with('"')
        });
        let i = splits.next().ok_or_else(invalid_path)?;
        if splits.next().is_some() {
            return Err(invalid_path());
        }
        (text[..i].to_owned(), &text[i..])
    };
    Ok((
        left,
        patch_path(right.strip_prefix(' ').ok_or_else(invalid_path)?)?,
    ))
}

fn hunk_size(header: &str) -> io::Result<(usize, usize)> {
    let mut fields = header.split_whitespace();
    let mut count = |sign: char| {
        let range = fields
            .next()
            .and_then(|s| s.strip_prefix(sign))
            .ok_or_else(invalid_path)?;
        let (start, size) = range.split_once(',').unwrap_or((range, "1"));
        start.parse::<usize>().map_err(|_| invalid_path())?;
        size.parse::<usize>().map_err(|_| invalid_path())
    };
    let sizes = (count('-')?, count('+')?);
    if fields.next() != Some("@@") {
        return Err(invalid_path());
    }
    Ok(sizes)
}

fn check_patch_paths(dir: &Path, patch: &str, paths: &[ProtectedPathConfig]) -> io::Result<()> {
    let root = find_git_root(dir).unwrap_or_else(|| resolve_path(".", Some(dir)));
    let check = |raw: &str, prefix: &str| -> io::Result<()> {
        let path = raw.strip_prefix(prefix).ok_or_else(invalid_path)?;
        if path.is_empty()
            || path.contains(['\0', '\\', ':'])
            || path.starts_with('/')
            || path
                .split('/')
                .any(|s| s == ".." || s.trim_end_matches([' ', '.']).eq_ignore_ascii_case(".git"))
        {
            return Err(invalid_path());
        }
        let full = root.join(path);
        let resolved = resolve_path(&full.to_string_lossy(), None);
        let dangling_resolved = crate::paths::resolve_path_following_dangling_symlinks(
            &full.to_string_lossy(),
            None,
        )
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "protected patch path"))?;
        for candidate in [&resolved, &dangling_resolved] {
            if !is_path_equal_or_inside(candidate, &root)
                || candidate
                    .components()
                    .any(|c| c.as_os_str().eq_ignore_ascii_case(".git"))
                || protected(candidate, Some(dir), paths)
                || protected(candidate, Some(&root), paths)
                || protected(candidate, None, paths)
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "protected patch path",
                ));
            }
        }
        if protected(&full, Some(&root), paths) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "protected patch path",
            ));
        }
        Ok(())
    };
    let mut saw_path = false;
    let mut hunks_allowed = false;
    let (mut old, mut new) = (0usize, 0usize);
    for line in patch.lines() {
        if old > 0 || new > 0 {
            match line.as_bytes().first() {
                Some(b'\\') => continue,
                Some(b'+' | b'-' | b' ') | None => (),
                _ => return Err(invalid_path()),
            }
            if !line.starts_with('+') {
                old = old.checked_sub(1).ok_or_else(invalid_path)?;
            }
            if !line.starts_with('-') {
                new = new.checked_sub(1).ok_or_else(invalid_path)?;
            }
            continue;
        }
        if let Some(hunk) = line.strip_prefix("@@ ") {
            if !hunks_allowed {
                return Err(invalid_path());
            }
            (old, new) = hunk_size(hunk)?;
            continue;
        }
        if line.starts_with("\\ ") {
            continue;
        }
        if line == "GIT binary patch"
            || line.starts_with("GIT binary patch ")
            || line.starts_with("Binary files ")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "binary patches are rejected",
            ));
        }
        if let Some(mode) = [
            "new file mode ",
            "old mode ",
            "new mode ",
            "deleted file mode ",
        ]
        .iter()
        .find_map(|prefix| line.strip_prefix(prefix))
        {
            let mode = mode.trim();
            if mode == "120000" || mode == "160000" {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "symlink or gitlink mode rejected in patch",
                ));
            }
            if mode != "100644" {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "only 100644 file mode is allowed in patch",
                ));
            }
            continue;
        }
        if let Some(index_rest) = line.strip_prefix("index ") {
            if let Some(mode) = index_rest.split_whitespace().nth(1) {
                if mode == "120000" || mode == "160000" {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "symlink or gitlink mode rejected in patch",
                    ));
                }
                if mode != "100644" {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "only 100644 file mode is allowed in patch",
                    ));
                }
            }
        }
        hunks_allowed = line.starts_with("+++ ");
        if let Some(pair) = line.strip_prefix("diff --git ") {
            let (left, right) = git_pair(pair)?;
            check(&left, "a/")?;
            check(&right, "b/")?;
            saw_path = true;
        } else if let Some(field) = line
            .strip_prefix("--- ")
            .or_else(|| line.strip_prefix("+++ "))
        {
            let path = patch_path(field.split('\t').next().unwrap_or_default())?;
            if path != "/dev/null" {
                check(&path, if line.starts_with('-') { "a/" } else { "b/" })?;
                saw_path = true;
            }
        } else if let Some(field) = [
            "rename from ",
            "rename to ",
            "rename old ",
            "rename new ",
            "copy from ",
            "copy to ",
        ]
        .iter()
        .find_map(|prefix| line.strip_prefix(prefix))
        {
            check(&patch_path(field)?, "")?;
            saw_path = true;
        }
    }
    if !saw_path || old != 0 || new != 0 {
        return Err(invalid_path());
    }
    Ok(())
}

fn apply(dir: &Path, patch: &str, check: bool) -> io::Result<()> {
    let mut cmd = Command::new("git");
    crate::child_env::scrub_git_env(&mut cmd);
    cmd.env("LC_ALL", "C").arg("-C").arg(dir).args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.symlinks=false",
        "--no-replace-objects",
        "apply",
    ]);
    if check {
        cmd.args(["--check", "--verbose"]);
    }
    let mut child = cmd
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("patch stdin unavailable"))?;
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
    protected_paths: &[ProtectedPathConfig],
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
    response_text(&data, &engine.provider, write, dir, &key, protected_paths)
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
    protected_paths: &[ProtectedPathConfig],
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
        check_patch_paths(dir, &patch, protected_paths)?;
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
