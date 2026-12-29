use super::{audit_root, require_audit};
use crate::{
    classifier::{classify_path, contains_protected_path, protected},
    config::ChainHomeConfig,
    ledger::{is_verified_leaf_worker, now, OrcaWorkerRecord, SessionState},
    paths::{resolve_path, same_path},
    shell_parser::{inspect_shell_command, CheckKind, ShellCommandInspection},
};
use serde_json::Value;
use std::{
    fs::File,
    io::{self, BufRead, BufReader},
    path::{Path, PathBuf},
};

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

pub(super) fn workspace(payload: &Value) -> PathBuf {
    let p = payload
        .pointer("/workspacePaths/0")
        .and_then(Value::as_str)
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
                || ["exitCode", "exit_code", "code"]
                    .iter()
                    .any(|k| v[k].as_i64().is_some_and(|n| n != 0))
        })
}

pub(super) fn write_tool(name: &str) -> bool {
    matches!(
        name,
        "Write"
            | "Edit"
            | "MultiEdit"
            | "NotebookEdit"
            | "write_to_file"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "write_file"
            | "edit_file"
            | "apply_patch"
    )
}

pub(super) struct Call {
    pub(super) shell: ShellCommandInspection,
    pub(super) direct_write: Option<PathBuf>,
    pub(super) cwd: PathBuf,
    pub(super) tool_name: String,
    pub(super) tool_id: String,
}

impl Call {
    pub(super) fn parse(payload: &Value, base: &Path, cfg: &ChainHomeConfig) -> Self {
        let tool = &payload["toolCall"];
        let tool_name = field(tool, &["name"])
            .or_else(|| field(payload, &["tool_name"]))
            .unwrap_or("");
        let input = tool
            .get("args")
            .or_else(|| payload.get("tool_input"))
            .unwrap_or(&Value::Null);
        let cwd = resolve_path(
            &local_path(
                field(input, &["Cwd", "cwd", "workdir", "WorkingDirectory"]).unwrap_or("."),
            ),
            Some(base),
        );
        let shell = if matches!(
            tool_name,
            "Bash" | "run_command" | "exec_command" | "Shell" | "shell" | "terminal"
        ) {
            inspect_shell_command(
                field(input, &["CommandLine", "command", "cmd"]).unwrap_or(""),
                &cwd,
                cfg,
            )
        } else {
            Default::default()
        };
        let direct_write = write_tool(tool_name).then(|| {
            resolve_path(
                &local_path(
                    field(
                        input,
                        &[
                            "file_path",
                            "TargetFile",
                            "target_file",
                            "path",
                            "Path",
                            "filePath",
                            "AbsolutePath",
                            "notebook_path",
                        ],
                    )
                    .unwrap_or("."),
                ),
                Some(&cwd),
            )
        });
        Self {
            shell,
            direct_write,
            cwd,
            tool_name: tool_name.into(),
            tool_id: field(tool, &["id"])
                .or_else(|| field(payload, &["tool_use_id"]))
                .unwrap_or("")
                .into(),
        }
    }

    pub(super) fn write_targets(&self) -> impl Iterator<Item = &PathBuf> {
        self.direct_write
            .iter()
            .chain(&self.shell.shell_write_targets)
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
        let classify_target = |path: &Path| {
            let mut c = classify_path(&path.to_string_lossy(), None, cfg, false);
            c.worker_blocked_protected_path |=
                [Some(base), Some(&self.cwd), c.repo_root.as_deref()]
                    .into_iter()
                    .flatten()
                    .any(|root| protected(path, Some(root), &cfg.protected_paths));
            c
        };
        for call in &self.shell.detected_worker_calls {
            if classify_target(&call.workdir).worker_blocked_protected_path {
                return Some("The worker directory is protected.");
            }
        }
        for path in self.write_targets() {
            if classify_target(path).worker_blocked_protected_path {
                return Some("The write target is protected.");
            }
        }
        for path in &self.shell.shell_recursive_delete_targets {
            let c = classify_path(&path.to_string_lossy(), None, cfg, false);
            let hits_protected = [Some(base), Some(&self.cwd), c.repo_root.as_deref()]
                .into_iter()
                .flatten()
                .any(|root| contains_protected_path(path, Some(root), &cfg.protected_paths));
            if hits_protected {
                return Some("The recursive delete target contains a protected path.");
            }
        }
        for path in self.write_targets() {
            let c = classify_target(path);
            if cfg.direct_edit_guard && c.enforced && !is_verified_leaf_worker(dir, Some(path)) {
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
