use super::{audit_root, require_audit};
use crate::{
    classifier::{classify_path, contains_protected_path, protected},
    config::ChainHomeConfig,
    ledger::{is_verified_leaf_worker, now, OrcaWorkerRecord, SessionState},
    paths::{resolve_path, resolve_path_following_dangling_symlinks, same_path},
    shell_parser::{
        inspect_powershell_command, inspect_shell_command, CheckKind, ShellCommandInspection,
    },
};
use serde_json::Value;
use std::{
    fs::File,
    io::{self, BufRead, BufReader},
    path::{Path, PathBuf},
};

const MAX_JSON_INSPECT_DEPTH: usize = 8;

pub(super) fn field<'a>(object: &'a Value, names: &[&str]) -> Option<&'a str> {
    names
        .iter()
        .find_map(|k| object.get(k).and_then(Value::as_str))
}

pub(super) fn local_path(s: &str) -> String {
    let Some(uri) = s.strip_prefix("file://") else {
        return s.into();
    };
    let uri = uri
        .strip_prefix("localhost/")
        .map(|x| format!("/{x}"))
        .unwrap_or_else(|| uri.into());
    let mut bytes = vec![];
    let mut remaining = uri.as_bytes();
    while let Some((&b, rest)) = remaining.split_first() {
        if b == b'%' {
            if let [hi, lo, tail @ ..] = rest {
                let hex = [*hi, *lo];
                if let Some(n) = std::str::from_utf8(&hex)
                    .ok()
                    .and_then(|s| u8::from_str_radix(s, 16).ok())
                {
                    bytes.push(n);
                    remaining = tail;
                    continue;
                }
            }
        }
        bytes.push(b);
        remaining = rest;
    }
    let path = String::from_utf8_lossy(&bytes);
    #[cfg(windows)]
    if path.starts_with('/') && path.as_bytes().get(2) == Some(&b':') {
        if let Some(stripped) = path.strip_prefix('/') {
            return stripped.into();
        }
    }
    path.into_owned()
}

pub(super) fn session_id(payload: &Value) -> &str {
    field(
        payload,
        &["conversationId", "session_id", "conversation_id"],
    )
    .unwrap_or("")
}

pub(super) fn workspace(payload: &Value) -> PathBuf {
    let p = payload
        .pointer("/workspacePaths/0")
        .and_then(Value::as_str)
        .or_else(|| {
            payload
                .pointer("/workspace_roots/0")
                .and_then(Value::as_str)
        })
        .or_else(|| field(payload, &["cwd", "workdir"]))
        .unwrap_or(".");
    resolve_path(&local_path(p), None)
}

fn assistant_text(v: &Value) -> Option<String> {
    if let Some(s) = v.as_str() {
        return Some(s.into());
    }
    if let Some(array) = v.as_array() {
        let parts: Vec<_> = array
            .iter()
            .filter(|part| part["type"] == "text" || part.get("type").is_none())
            .filter_map(|v| field(v, &["text", "content"]))
            .collect();
        if !parts.is_empty() {
            return Some(parts.join("\n"));
        }
    }
    field(v, &["text", "content"]).map(str::to_owned)
}

pub(crate) fn response_text(payload: &Value) -> io::Result<String> {
    for k in [
        "last_assistant_message",
        "lastAssistantMessage",
        "lastResponse",
        "response",
        "finalResponse",
    ] {
        if let Some(s) = assistant_text(&payload[k]) {
            return Ok(s);
        }
    }
    let Some(path) = field(payload, &["transcriptPath", "transcript_path"]) else {
        return Ok(String::new());
    };
    let reader = File::open(resolve_path(&local_path(path), None))?;
    let mut result = String::new();
    for line in BufReader::new(reader).lines() {
        let line = line?;
        let Ok(v) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if v["role"] == "assistant"
            || v["type"] == "assistant"
            || (v["source"] == "MODEL"
                && (v["type"] == "PLANNER_RESPONSE" || v.get("type").is_none())
                && (v["status"] == "DONE" || v.get("status").is_none()))
            || v["type"] == "MODEL_MESSAGE"
        {
            if let Some(s) = assistant_text(&v["content"])
                .or_else(|| assistant_text(&v["message"]["content"]))
                .or_else(|| assistant_text(&v["text"]))
            {
                result = s;
            }
        } else if v["type"] == "user" || v["role"] == "user" || v["type"] == "USER_INPUT" {
            result.clear();
        }
    }
    Ok(result)
}

pub(super) fn failed(payload: &Value) -> bool {
    [payload, &payload["tool_response"], &payload["toolResult"]]
        .iter()
        .any(|v| {
            field(v, &["error"]).is_some_and(|s| !s.is_empty())
                || ["is_error", "isError", "interrupted"]
                    .iter()
                    .any(|k| v[k].as_bool() == Some(true))
                || ["exitCode", "exit_code", "code"].iter().any(|k| {
                    v[k].as_i64().is_some_and(|n| n != 0)
                        || v[k]
                            .as_str()
                            .and_then(|s| s.trim().parse::<i64>().ok())
                            .is_some_and(|n| n != 0)
                })
        })
}

fn strip_mcp_prefix(norm: &str) -> &str {
    if norm.starts_with("mcp__") {
        norm.rsplit("__").next().unwrap_or(norm)
    } else {
        norm
    }
}

fn is_shell_tool(norm: &str) -> bool {
    matches!(
        norm,
        "bash"
            | "run_command"
            | "exec_command"
            | "shell"
            | "terminal"
            | "run_shell_command"
            | "execute_command"
            | "sh"
            | "powershell"
            | "pwsh"
            | "ctx_execute"
    )
}

fn is_shell_like_tool(base_norm: &str) -> bool {
    is_shell_tool(base_norm)
        || split_tool_tokens(base_norm).iter().any(|t| {
            matches!(
                t.as_str(),
                "shell"
                    | "bash"
                    | "sh"
                    | "zsh"
                    | "pwsh"
                    | "powershell"
                    | "terminal"
                    | "exec"
                    | "cmd"
            )
        })
}

fn is_inspectable_language(lang: &str) -> bool {
    matches!(
        lang,
        "sh" | "bash"
            | "zsh"
            | "shell"
            | "pwsh"
            | "powershell"
            | "python"
            | "python3"
            | "node"
            | "js"
            | "javascript"
            | "ts"
            | "typescript"
            | "ruby"
            | "perl"
            | "php"
            | "lua"
            | "awk"
    )
}

fn wrap_for_shell_inspection(script: &str, language: Option<&str>) -> String {
    let quote = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
    match language {
        Some("python" | "python3") => format!("python3 -c {}", quote(script)),
        Some("node" | "js" | "javascript" | "ts" | "typescript") => {
            format!("node -e {}", quote(script))
        }
        Some("ruby") => format!("ruby -e {}", quote(script)),
        Some("perl") => format!("perl -e {}", quote(script)),
        Some("php") => format!("php -r {}", quote(script)),
        Some("lua") => format!("lua -e {}", quote(script)),
        Some("awk") => format!("awk {}", quote(script)),
        _ => script.to_owned(),
    }
}

fn is_explicit_write_tool(norm: &str) -> bool {
    matches!(
        norm,
        "write"
            | "edit"
            | "multiedit"
            | "notebookedit"
            | "write_to_file"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "write_file"
            | "edit_file"
            | "apply_patch"
            | "applypatch"
            | "patch_file"
            | "create_file"
            | "delete_file"
            | "remove_file"
            | "unlink_file"
            | "move_file"
            | "rename_file"
            | "append_file"
            | "str_replace_editor"
            | "insert_edit_into_file"
            | "create_new_file"
    )
}

fn is_read_only_tool(norm: &str) -> bool {
    matches!(
        norm,
        "read"
            | "read_file"
            | "view_file"
            | "view_file_outline"
            | "view_code_item"
            | "grep"
            | "grep_search"
            | "glob"
            | "find_by_name"
            | "list_dir"
            | "ls"
            | "cat"
            | "search_web"
            | "websearch"
            | "webfetch"
            | "read_url_content"
            | "todoread"
            | "taskoutput"
            | "list_resources"
            | "read_resource"
    )
}

fn split_tool_tokens(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = name.chars().collect();
    let mut cur = String::new();
    for (i, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur).to_ascii_lowercase());
            }
            continue;
        }
        let prev = i.checked_sub(1).and_then(|idx| chars.get(idx)).copied();
        let next = chars.get(i + 1).copied();
        let boundary = ch.is_ascii_uppercase()
            && !cur.is_empty()
            && (prev.is_some_and(|p| p.is_ascii_lowercase() || p.is_ascii_digit())
                || (prev.is_some_and(|p| p.is_ascii_uppercase())
                    && next.is_some_and(|n| n.is_ascii_lowercase())));
        if boundary {
            tokens.push(std::mem::take(&mut cur).to_ascii_lowercase());
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        tokens.push(cur.to_ascii_lowercase());
    }
    tokens
}

fn has_mutating_verb(raw_name: &str) -> bool {
    let trimmed = raw_name.trim();
    let target = if trimmed
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("mcp__"))
    {
        trimmed.rsplit("__").next().unwrap_or(trimmed)
    } else {
        trimmed
    };
    let tokens = split_tool_tokens(target);
    const SINGLE_VERBS: &[&str] = &[
        "write",
        "edit",
        "patch",
        "delete",
        "remove",
        "unlink",
        "move",
        "rename",
        "create",
        "save",
        "append",
        "truncate",
        "exec",
        "shell",
        "eval",
        "rm",
        "put",
        "run",
        "cmd",
        "modify",
        "upsert",
        "replace",
        "overwrite",
        "insert",
        "mutate",
        "touch",
        "mkdir",
        "rmdir",
        "chmod",
        "chown",
    ];
    if tokens.iter().any(|t| SINGLE_VERBS.contains(&t.as_str())) {
        return true;
    }
    tokens.windows(2).any(|pair| {
        matches!(
            (pair[0].as_str(), pair[1].as_str()),
            ("set", "content") | ("update", "file") | ("set", "file") | ("update", "content")
        )
    })
}

fn is_path_like_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "file_path"
            | "path"
            | "target"
            | "target_file"
            | "targetfile"
            | "target_path"
            | "targetpath"
            | "absolutepath"
            | "filepath"
            | "filename"
            | "file_name"
            | "output_path"
            | "outputpath"
            | "output"
            | "dest"
            | "dest_path"
            | "destpath"
            | "destination"
            | "destination_path"
            | "destinationpath"
            | "source"
            | "src"
            | "uri"
            | "file"
            | "dir"
            | "directory"
            | "paths"
            | "files"
            | "old_path"
            | "oldpath"
            | "new_path"
            | "newpath"
            | "notebook_path"
            | "notebookpath"
            | "to"
            | "from"
    )
}

fn push_unique_path(out: &mut Vec<PathBuf>, raw: &str, cwd: &Path) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/dev/null" {
        return;
    }
    let resolved = resolve_path(&local_path(trimmed), Some(cwd));
    if !out.contains(&resolved) {
        out.push(resolved);
    }
}

fn collect_path_like_values(
    val: &Value,
    cwd: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
    incomplete: &mut bool,
) {
    if depth > MAX_JSON_INSPECT_DEPTH {
        *incomplete = true;
        return;
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if is_path_like_key(k) {
                    match v {
                        Value::String(s) => push_unique_path(out, s, cwd),
                        Value::Array(items) => {
                            for item in items {
                                if let Some(s) = item.as_str() {
                                    push_unique_path(out, s, cwd);
                                } else {
                                    collect_path_like_values(item, cwd, depth + 1, out, incomplete);
                                }
                            }
                        }
                        _ => collect_path_like_values(v, cwd, depth + 1, out, incomplete),
                    }
                } else {
                    collect_path_like_values(v, cwd, depth + 1, out, incomplete);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_path_like_values(item, cwd, depth + 1, out, incomplete);
            }
        }
        _ => (),
    }
}

fn strip_diff_header_path(raw: &str, prefix: &str) -> Option<String> {
    let cleaned = raw.split('\t').next().unwrap_or(raw).trim();
    let unquoted = cleaned
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(cleaned);
    if unquoted.is_empty() || unquoted == "/dev/null" {
        return None;
    }
    let path = unquoted.strip_prefix(prefix).unwrap_or(unquoted).trim();
    (!path.is_empty() && path != "/dev/null").then(|| path.to_owned())
}

fn parse_patch_body_paths(body: &str, cwd: &Path, out: &mut Vec<PathBuf>) {
    for raw_line in body.lines() {
        let line = raw_line.trim_end_matches('\r');
        for prefix in [
            "*** Add File:",
            "*** Update File:",
            "*** Delete File:",
            "*** Move to:",
            "rename from ",
            "rename to ",
            "copy to ",
        ] {
            if let Some(rest) = line.strip_prefix(prefix) {
                let p = rest.trim();
                let p = p
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(p);
                push_unique_path(out, p, cwd);
            }
        }
        if let Some(rest) = line.strip_prefix("--- ") {
            if let Some(p) = strip_diff_header_path(rest, "a/") {
                push_unique_path(out, &p, cwd);
            }
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            if let Some(p) = strip_diff_header_path(rest, "b/") {
                push_unique_path(out, &p, cwd);
            }
        }
    }
}

fn collect_patch_paths(norm: &str, input: &Value, cwd: &Path, out: &mut Vec<PathBuf>) {
    let is_apply_patch = norm == "apply_patch" || norm == "applypatch";
    let tool_is_patch_like = norm.contains("patch") || norm.contains("diff");
    let inspect_text = |text: &str, key_is_patch_like: bool, out: &mut Vec<PathBuf>| {
        let trimmed = text.trim_start();
        let has_unified = text.lines().any(|l| {
            let l = l.trim_end_matches('\r');
            l.starts_with("--- ") || l.starts_with("+++ ")
        });
        if is_apply_patch
            || trimmed.starts_with("*** ")
            || trimmed.starts_with("diff --git")
            || ((tool_is_patch_like || key_is_patch_like) && has_unified)
        {
            parse_patch_body_paths(text, cwd, out);
        }
    };
    if let Some(raw) = input.as_str() {
        inspect_text(raw, false, out);
        return;
    }
    if let Some(map) = input.as_object() {
        for (key, val) in map {
            let lower_key = key.to_ascii_lowercase();
            let key_is_patch_like = lower_key.contains("patch") || lower_key.contains("diff");
            if key_is_patch_like
                || matches!(
                    key.as_str(),
                    "patch" | "diff" | "input" | "patchText" | "patch_text" | "content" | "command"
                )
            {
                if let Some(text) = val.as_str() {
                    inspect_text(text, key_is_patch_like, out);
                }
            }
        }
    }
}

pub(super) struct Call {
    pub(super) shell: ShellCommandInspection,
    pub(super) direct_writes: Vec<PathBuf>,
    pub(super) candidate_paths: Vec<PathBuf>,
    pub(super) analysis_incomplete: bool,
    pub(super) cwd: PathBuf,
    pub(super) tool_name: String,
    pub(super) tool_id: String,
}

fn inspect_scripts(
    payload: &Value,
    input: &Value,
    norm: &str,
    cursor_command: bool,
    cwd: &Path,
    cfg: &ChainHomeConfig,
) -> (ShellCommandInspection, bool) {
    let base_norm = strip_mcp_prefix(norm);
    let shell_like = is_shell_like_tool(base_norm);
    let is_patch_tool = matches!(base_norm, "apply_patch" | "applypatch");
    let mut analysis_incomplete = false;
    let mut posix_scripts = Vec::new();
    let mut powershell_scripts = Vec::new();
    let tool_is_powershell = matches!(base_norm, "powershell" | "pwsh");
    if cursor_command {
        match payload.get("command") {
            Some(Value::String(text)) => posix_scripts.push(text.clone()),
            Some(val) if !val.is_null() => analysis_incomplete = true,
            _ => {}
        }
    } else if !norm.is_empty() && !is_read_only_tool(norm) && !is_patch_tool {
        let language = field(input, &["language", "lang"]).map(|s| s.trim().to_ascii_lowercase());
        let lang_inspectable = language.as_deref().is_none_or(is_inspectable_language);
        let lang_is_powershell = language
            .as_deref()
            .is_some_and(|l| matches!(l, "powershell" | "pwsh"));
        if let Some(map) = input.as_object() {
            for key in [
                "CommandLine",
                "command",
                "cmd",
                "code",
                "script",
                "commands",
            ] {
                let Some(val) = map.get(key) else {
                    continue;
                };
                if let Some(text) = val.as_str() {
                    if shell_like || lang_inspectable {
                        let use_lang = matches!(key, "code" | "script")
                            .then_some(language.as_deref())
                            .flatten();
                        let wrapped = wrap_for_shell_inspection(text, use_lang);
                        if tool_is_powershell
                            || (matches!(key, "code" | "script") && lang_is_powershell)
                        {
                            powershell_scripts.push(wrapped);
                        } else {
                            posix_scripts.push(wrapped);
                        }
                    }
                } else if !val.is_null() && shell_like {
                    analysis_incomplete = true;
                }
            }
        }
    }
    let mut shell = ShellCommandInspection::default();
    if !posix_scripts.is_empty() {
        shell.merge(inspect_shell_command(&posix_scripts.join("\n"), cwd, cfg));
    }
    if !powershell_scripts.is_empty() {
        shell.merge(inspect_powershell_command(
            &powershell_scripts.join("\n"),
            cwd,
            cfg,
        ));
    }

    (shell, analysis_incomplete)
}

impl Call {
    pub(super) fn parse(payload: &Value, base: &Path, cfg: &ChainHomeConfig) -> Self {
        let tool = &payload["toolCall"];
        let explicit_tool = field(tool, &["name"]).or_else(|| field(payload, &["tool_name"]));
        let cursor_command = explicit_tool.is_none() && payload.get("command").is_some();
        let cursor_file_edit = explicit_tool.is_none()
            && !cursor_command
            && (payload.get("file_path").is_some()
                || field(payload, &["hook_event_name"]) == Some("afterFileEdit"));
        let raw_tool_name = if let Some(name) = explicit_tool {
            name
        } else if cursor_command {
            "shell"
        } else if cursor_file_edit {
            "write"
        } else {
            ""
        };
        let norm = raw_tool_name.trim().to_ascii_lowercase();
        let base_norm = strip_mcp_prefix(&norm);
        let input = tool
            .get("args")
            .or_else(|| payload.get("tool_input"))
            .unwrap_or(&Value::Null);
        let cwd_source = if cursor_command || cursor_file_edit {
            payload
        } else {
            input
        };
        let cwd = resolve_path(
            &local_path(
                field(cwd_source, &["Cwd", "cwd", "workdir", "WorkingDirectory"]).unwrap_or("."),
            ),
            Some(base),
        );
        let shell_tool = is_shell_tool(base_norm);
        let (shell, mut analysis_incomplete) =
            inspect_scripts(payload, input, &norm, cursor_command, &cwd, cfg);
        let mut direct_writes = Vec::new();
        let mut candidate_paths = Vec::new();

        collect_patch_paths(base_norm, input, &cwd, &mut direct_writes);

        if cursor_file_edit {
            if let Some(fp) = payload.get("file_path") {
                match fp {
                    Value::String(s) => push_unique_path(&mut direct_writes, s, &cwd),
                    Value::Array(items) => {
                        for item in items {
                            if let Some(s) = item.as_str() {
                                push_unique_path(&mut direct_writes, s, &cwd);
                            }
                        }
                    }
                    _ => {}
                }
            }
            if direct_writes.is_empty() {
                direct_writes.push(resolve_path(".", Some(&cwd)));
            }
        } else if !cursor_command && !norm.is_empty() && !is_read_only_tool(&norm) {
            let mut extracted = Vec::new();
            collect_path_like_values(input, &cwd, 0, &mut extracted, &mut analysis_incomplete);
            for path in &extracted {
                if !candidate_paths.contains(path) {
                    candidate_paths.push(path.clone());
                }
            }
            let explicit_write = is_explicit_write_tool(base_norm);
            let mutating = !shell_tool && (explicit_write || has_mutating_verb(raw_tool_name));
            if mutating {
                for path in extracted {
                    if !direct_writes.contains(&path) {
                        direct_writes.push(path);
                    }
                }
            }
            if explicit_write && direct_writes.is_empty() {
                direct_writes.push(resolve_path(".", Some(&cwd)));
            }
        }
        for path in &direct_writes {
            if !candidate_paths.contains(path) {
                candidate_paths.push(path.clone());
            }
        }

        Self {
            shell,
            direct_writes,
            candidate_paths,
            analysis_incomplete,
            cwd,
            tool_name: raw_tool_name.into(),
            tool_id: field(tool, &["id"])
                .or_else(|| field(payload, &["tool_use_id"]))
                .unwrap_or("")
                .into(),
        }
    }

    pub(super) fn write_targets(&self) -> impl Iterator<Item = &PathBuf> {
        self.direct_writes
            .iter()
            .chain(&self.shell.shell_write_targets)
    }

    fn hits_protected_ancestor(&self, path: &Path, base: &Path, cfg: &ChainHomeConfig) -> bool {
        let raw = path.to_string_lossy();
        let c = classify_path(&raw, None, cfg, false);
        let roots = [Some(base), Some(&self.cwd), c.repo_root.as_deref()];
        let mut hits = roots
            .into_iter()
            .flatten()
            .any(|root| contains_protected_path(path, Some(root), &cfg.protected_paths));
        if !hits {
            hits = match resolve_path_following_dangling_symlinks(&raw, Some(&self.cwd)) {
                Err(_) => true,
                Ok(resolved_link) => roots.into_iter().flatten().any(|root| {
                    contains_protected_path(&resolved_link, Some(root), &cfg.protected_paths)
                        || protected(&resolved_link, Some(root), &cfg.protected_paths)
                }),
            };
        }
        hits
    }

    pub(super) fn deny(
        &self,
        cfg: &ChainHomeConfig,
        dir: &Path,
        base: &Path,
    ) -> Option<&'static str> {
        if self.shell.raw_worker_blocked {
            return Some("Use chain-home run (or ./bin/chain-home run) to launch a worker.");
        }
        if self.shell.analysis_incomplete {
            return Some("Shell command analysis exceeded safety bounds or could not resolve dynamic targets; refusing fail-closed.");
        }
        if self.analysis_incomplete {
            return Some("Tool input exceeded inspection bounds or contained uninspectable command arguments; refusing fail-closed.");
        }
        let classify_target = |path: &Path| {
            let raw = path.to_string_lossy();
            let mut c = classify_path(&raw, None, cfg, false);
            let roots = [Some(base), Some(&self.cwd), c.repo_root.as_deref()];
            c.worker_blocked_protected_path |= roots
                .into_iter()
                .flatten()
                .any(|root| protected(path, Some(root), &cfg.protected_paths));
            let resolved_link = resolve_path_following_dangling_symlinks(&raw, Some(&self.cwd));
            match &resolved_link {
                Err(_) => {
                    c.worker_blocked_protected_path = true;
                    c.enforced = true;
                }
                Ok(target) => {
                    c.worker_blocked_protected_path |= roots
                        .into_iter()
                        .flatten()
                        .any(|root| protected(target, Some(root), &cfg.protected_paths));
                    let lc = classify_path(&target.to_string_lossy(), None, cfg, false);
                    c.worker_blocked_protected_path |= lc.worker_blocked_protected_path;
                    c.enforced |= lc.enforced;
                }
            }
            (c, resolved_link.ok())
        };
        for call in &self.shell.detected_worker_calls {
            if classify_target(&call.workdir)
                .0
                .worker_blocked_protected_path
            {
                return Some("The worker directory is protected.");
            }
        }
        for path in self.write_targets() {
            if classify_target(path).0.worker_blocked_protected_path {
                return Some("The write target is protected.");
            }
        }
        for path in &self.candidate_paths {
            if classify_target(path).0.worker_blocked_protected_path {
                return Some("The write target is protected.");
            }
        }
        let hits_protected_ancestor = |path: &Path| self.hits_protected_ancestor(path, base, cfg);
        for path in &self.shell.shell_link_sources {
            if classify_target(path).0.worker_blocked_protected_path
                || hits_protected_ancestor(path)
            {
                return Some("The link source is protected or contains a protected path.");
            }
        }
        for path in &self.shell.shell_recursive_write_targets {
            if hits_protected_ancestor(path) {
                return Some("The recursive write target contains a protected path.");
            }
        }
        for path in &self.shell.shell_recursive_delete_targets {
            if hits_protected_ancestor(path) {
                return Some("The recursive delete target contains a protected path.");
            }
        }
        for path in self.write_targets() {
            let (c, resolved_link) = classify_target(path);
            let leaf_allowed = is_verified_leaf_worker(dir, Some(path))
                && resolved_link
                    .as_deref()
                    .is_some_and(|target| is_verified_leaf_worker(dir, Some(target)));
            if cfg.direct_edit_guard && c.enforced && !leaf_allowed {
                return Some("Use chain-home run (or ./bin/chain-home run) with --mode write for changes in this project.");
            }
        }
        None
    }

    pub(super) fn record(&self, s: &mut SessionState, cfg: &ChainHomeConfig) {
        if self.tool_name.is_empty() {
            return;
        }
        for target in self.write_targets() {
            let c = classify_path(&target.to_string_lossy(), None, cfg, false);
            if c.enforced && !c.exempt {
                s.activity += 1;
                require_audit(
                    s,
                    c.repo_root.as_deref().unwrap_or(&c.resolved_path),
                    &c.resolved_path,
                );
            }
        }
        for call in &self.shell.detected_worker_calls {
            s.activity += 1;
            let record = OrcaWorkerRecord {
                mode: call.mode.clone(),
                workdir: call.workdir.to_string_lossy().into_owned(),
                conversation_id: s.conversation_id.clone(),
                timestamp: now(),
                ..Default::default()
            };
            if self.shell.has_orca_worker_start {
                s.orca_workers.push(record.clone());
            }
            if let Some(w) = s.workers.iter().find(|w| {
                w.timestamp >= s.turn_started
                    && w.mode == call.mode
                    && s.awaiting_worker_posts.contains(&w.run_id)
                    && resolve_path(&w.workdir, None) == call.workdir
            }) {
                s.awaiting_worker_posts.remove(&w.run_id);
            } else {
                s.pending_workers.push(record);
            }
        }
    }

    pub(super) fn record_checks(&self, s: &mut SessionState, success: bool) {
        for (kind, dir) in &self.shell.checks {
            if s.audit_workdirs.is_empty() {
                match kind {
                    CheckKind::Git => s.git_checked = success,
                    CheckKind::Test => s.tests_checked = success,
                    CheckKind::Static => s.static_checked = success,
                }
            } else {
                let root = audit_root(dir);
                for (k, entry) in s.audit_workdirs.iter_mut() {
                    if !same_path(k, &root) {
                        continue;
                    }
                    match kind {
                        CheckKind::Git => entry.git_checked = success,
                        CheckKind::Test => entry.tests_checked = success,
                        CheckKind::Static => entry.static_checked = success,
                    }
                }
            }
        }
    }
}
