use crate::{
    classifier::{classify_path, protected},
    config::{load_config, state_dir_path, ChainHomeConfig},
    ledger::{
        append_event, is_verified_leaf_worker, now, read_events, session_exists, update_session,
        AuditProgress, LedgerEvent, OrcaWorkerRecord, SessionState, WorkerRunSummary,
    },
    paths::{find_git_root, is_path_equal_or_inside, resolve_path},
    shell_parser::{inspect_shell_command, CheckKind, ShellCommandInspection},
};
use clap::ValueEnum;
use regex::Regex;
use serde_json::{json, Value};
use std::{
    fs::File,
    io::{self, BufRead, BufReader},
    path::{Path, PathBuf},
    sync::LazyLock,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Host {
    Auto,
    Antigravity,
    Claude,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "PascalCase")]
pub enum HookEvent {
    SessionStart,
    #[value(alias = "UserPromptSubmit")]
    PreInvocation,
    PreToolUse,
    PostToolUse,
    Stop,
}

fn field<'a>(object: &'a Value, names: &[&str]) -> Option<&'a str> {
    names
        .iter()
        .find_map(|k| object.get(k).and_then(Value::as_str))
}

impl Host {
    fn detect(self, payload: &Value) -> Self {
        match self {
            Self::Auto
                if payload.get("conversationId").is_some() || payload.get("toolCall").is_some() =>
            {
                Self::Antigravity
            }
            Self::Auto
                if ["hook_event_name", "tool_name", "session_id"]
                    .iter()
                    .any(|k| payload.get(k).is_some()) =>
            {
                Self::Claude
            }
            Self::Auto => Self::Antigravity,
            host => host,
        }
    }
    fn context(self, event: HookEvent, text: &str) -> Value {
        if self == Self::Claude {
            json!({"hookSpecificOutput":{"hookEventName": if event==HookEvent::SessionStart {"SessionStart"} else {"UserPromptSubmit"}, "additionalContext":text}})
        } else {
            json!({"injectSteps":[{"systemMessage":{"systemMessage":text}}]})
        }
    }
    fn decision(self, event: HookEvent, reason: Option<&str>) -> Value {
        match (self, event, reason) {
            (Self::Claude, HookEvent::PreToolUse, Some(r)) => {
                json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":r}})
            }
            (Self::Claude, HookEvent::Stop, Some(r)) => json!({"decision":"block","reason":r}),
            (Self::Antigravity, HookEvent::Stop, Some(r)) => {
                json!({"decision":"continue","reason":r})
            }
            (Self::Antigravity, HookEvent::Stop, None) => json!({"decision":""}),
            (Self::Antigravity, HookEvent::PreToolUse, Some(r)) => {
                json!({"decision":"deny","reason":r})
            }
            (Self::Antigravity, HookEvent::PreToolUse, None) => Value::Null,
            _ => json!({}),
        }
    }
}

fn local_path(s: &str) -> String {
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
        if b == b'%' && rest.len() >= 2 {
            if let Some(n) = std::str::from_utf8(&rest[..2])
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
            {
                bytes.push(n);
                remaining = &rest[2..];
                continue;
            }
        }
        bytes.push(b);
        remaining = rest;
    }
    let path = String::from_utf8_lossy(&bytes);
    #[cfg(windows)]
    if path.starts_with('/') && path.as_bytes().get(2) == Some(&b':') {
        return path[1..].into();
    }
    path.into_owned()
}

fn workspace(payload: &Value) -> PathBuf {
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

fn response_text(payload: &Value) -> io::Result<String> {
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

fn completion(e: &LedgerEvent) -> bool {
    !e.worker.run_id.is_empty()
        && e.event != "worker_start"
        && (matches!(
            e.event.as_str(),
            "worker_end"
                | "worker_finish"
                | "worker_finished"
                | "worker_complete"
                | "worker_completed"
                | "worker_recorded"
                | "worker_run"
        ) || (!e.worker.change_verdict.is_empty() && !e.event.starts_with("stop_")))
}

fn audit_root(dir: &Path) -> PathBuf {
    find_git_root(dir).unwrap_or_else(|| resolve_path(".", Some(dir)))
}

fn same_path(a: &Path, b: &Path) -> bool {
    is_path_equal_or_inside(a, b) && is_path_equal_or_inside(b, a)
}

fn require_audit(s: &mut SessionState, dir: &Path, trigger_path: &Path) {
    let root = audit_root(dir);
    s.audit_workdirs.retain(|k, _| !same_path(k, &root));
    s.audit_workdirs.insert(
        root,
        AuditProgress {
            classified_path: trigger_path.to_string_lossy().into_owned(),
            ..Default::default()
        },
    );
    s.needs_audit = true;
    s.git_checked = false;
    s.tests_checked = false;
    s.static_checked = false;
}

fn reconcile_audit_workdirs(s: &mut SessionState, cfg: &ChainHomeConfig) {
    for (path, progress) in std::mem::take(&mut s.audit_workdirs) {
        let root = audit_root(&path);
        if let Some((_, entry)) = s
            .audit_workdirs
            .iter_mut()
            .find(|(k, _)| same_path(k, &root))
        {
            entry.git_checked |= progress.git_checked;
            entry.tests_checked |= progress.tests_checked;
            entry.static_checked |= progress.static_checked;
            if entry.classified_path.is_empty() {
                entry.classified_path = progress.classified_path;
            }
        } else {
            s.audit_workdirs.insert(root, progress);
        }
    }
    let enforced = |path: &str| {
        let c = classify_path(path, None, cfg, false);
        c.enforced && !c.exempt
    };
    s.audit_workdirs.retain(|k, progress| {
        enforced(&k.to_string_lossy())
            || (!progress.classified_path.is_empty() && enforced(&progress.classified_path))
    });
    if !s.audit_workdirs.is_empty() {
        s.git_checked = s.audit_workdirs.values().all(|e| e.git_checked);
        s.tests_checked = s.audit_workdirs.values().all(|e| e.tests_checked);
        s.static_checked = s.audit_workdirs.values().all(|e| e.static_checked);
    } else if s.needs_audit && s.pending_workers.iter().all(|p| p.mode != "write") {
        s.needs_audit = false;
    }
}

fn sync_workers(s: &mut SessionState, events: &[LedgerEvent], time: i64, cfg: &ChainHomeConfig) {
    for e in events.iter().filter(|e| completion(e)) {
        let w = &e.worker;
        if s.workers.iter().any(|prev| prev.run_id == w.run_id) {
            continue;
        }
        let legacy = w.conversation_id.is_empty();
        let pending = s.pending_workers.iter().position(|p| {
            !w.workdir.is_empty()
                && (w.mode.is_empty() || p.mode == w.mode)
                && (!legacy || p.timestamp == 0 || w.timestamp.saturating_add(2) >= p.timestamp)
                && resolve_path(&w.workdir, None) == resolve_path(&p.workdir, None)
        });
        let matched = if legacy {
            pending.is_some()
                && w.timestamp >= s.turn_started.saturating_sub(2)
                && (0..=600).contains(&time.saturating_sub(w.timestamp))
        } else {
            w.conversation_id == s.conversation_id
        };
        if !matched {
            continue;
        }
        if let Some(i) = pending {
            s.pending_workers.remove(i);
        } else if w.timestamp >= s.turn_started && !w.workdir.is_empty() {
            s.awaiting_worker_posts.insert(w.run_id.clone());
        }
        s.activity += 1;
        s.last_worker_workdir = w.workdir.clone();
        let c = classify_path(&w.workdir, None, cfg, false);
        let requires_audit = match w.change_verdict.as_str() {
            "UNEXPECTED_CHANGES_IN_READONLY" | "CHANGES_DETECTED" | "PROTECTED_PATH_VIOLATION" => {
                true
            }
            "NO_CHANGES_DETECTED" | "NOT_GIT_REPO" => false,
            _ => w.mode == "write",
        };
        if c.enforced && !c.exempt && requires_audit {
            require_audit(
                s,
                c.repo_root.as_deref().unwrap_or(&c.resolved_path),
                &c.resolved_path,
            );
        }
        s.workers.push(w.clone());
    }
}

fn failed(payload: &Value) -> bool {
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

fn write_tool(name: &str) -> bool {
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

struct Call {
    shell: ShellCommandInspection,
    direct_write: Option<PathBuf>,
    cwd: PathBuf,
    tool_name: String,
    tool_id: String,
}

impl Call {
    fn parse(payload: &Value, base: &Path, cfg: &ChainHomeConfig) -> Self {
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

    fn write_targets(&self) -> impl Iterator<Item = &PathBuf> {
        self.direct_write
            .iter()
            .chain(&self.shell.shell_write_targets)
    }

    fn deny(&self, cfg: &ChainHomeConfig, dir: &Path, base: &Path) -> Option<&'static str> {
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
            let c = classify_target(path);
            if c.worker_blocked_protected_path {
                return Some("The write target is protected.");
            }
            if c.enforced && !is_verified_leaf_worker(dir, Some(path)) {
                return Some("Use chain-home run (or ./bin/chain-home run) with --mode write for changes in this project.");
            }
        }
        None
    }

    fn record(&self, s: &mut SessionState, cfg: &ChainHomeConfig) {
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

    fn record_checks(&self, s: &mut SessionState, success: bool) {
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

static RUN_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bORCH-[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)*\b").unwrap());
fn stop_gate(
    s: &SessionState,
    events: &[LedgerEvent],
    text: &str,
) -> Option<(&'static str, &'static str)> {
    if text.trim() == "NO_REPLY" {
        return None;
    }
    for token in RUN_ID.find_iter(text) {
        let id = token.as_str();
        if s.workers.iter().any(|w| w.run_id == id)
            || events
                .iter()
                .any(|e| !e.worker.run_id.is_empty() && e.worker.run_id == id)
        {
            continue;
        }
        return Some((
            "stop_blocked_report",
            "The report contains an unverified worker run ID.",
        ));
    }
    let pending_write = s.pending_workers.iter().any(|p| p.mode == "write");
    if s.activity == 0 && !s.needs_audit && !pending_write {
        return None;
    }
    if pending_write || s.needs_audit && !(s.git_checked && s.tests_checked) {
        return Some((
            "stop_blocked_audit",
            "Verify worker completion, inspect git diff or status, and run project tests.",
        ));
    }
    if s.needs_audit && !s.static_checked {
        return Some((
            "stop_blocked_static_audit",
            "Run chain-home static-audit and resolve its findings.",
        ));
    }
    if ![
        "[Chain Home 현황]",
        "[오케스트레이션 현황]",
        "[Chain Home Status]",
    ]
    .iter()
    .any(|heading| text.contains(heading))
    {
        return Some((
            "stop_blocked_report",
            "Include the Chain Home status report.",
        ));
    }
    None
}

fn end_turn(s: &mut SessionState) {
    s.activity = 0;
    s.needs_audit = false;
    s.git_checked = false;
    s.tests_checked = false;
    s.static_checked = false;
    s.stop_retries = 0;
    s.turn_started = now();
    s.pending_workers.clear();
    s.awaiting_worker_posts.clear();
    s.audit_workdirs.clear();
    s.completed_tool_calls.clear();
}

pub fn handle_hook(
    event: HookEvent,
    host: Host,
    payload: &Value,
    cfg: &ChainHomeConfig,
    dir: &Path,
) -> io::Result<Value> {
    handle_hook_with_global(event, host, payload, cfg, cfg, dir)
}

pub fn handle_hook_with_global(
    event: HookEvent,
    host: Host,
    payload: &Value,
    cfg: &ChainHomeConfig,
    global: &ChainHomeConfig,
    dir: &Path,
) -> io::Result<Value> {
    let host = host.detect(payload);
    let base = workspace(payload);
    if event == HookEvent::Stop && payload["fullyIdle"] == false {
        return Ok(host.decision(event, None));
    }
    // Apply the same global boundaries to shell inspection and every write target.
    let mut guarded = std::borrow::Cow::Borrowed(cfg);
    for entry in &global.protected_paths {
        if !guarded.protected_paths.contains(entry) {
            guarded.to_mut().protected_paths.push(entry.clone());
        }
    }
    let cfg = guarded.as_ref();
    let call = Call::parse(payload, &base, cfg);
    let enforced = classify_path(&base.to_string_lossy(), None, cfg, true).enforced
        || classify_path(&call.cwd.to_string_lossy(), None, cfg, true).enforced;
    let id = field(payload, &["conversationId", "session_id"]).unwrap_or("");
    if event == HookEvent::PreToolUse {
        let denial = call.deny(cfg, dir, &audit_root(&base));
        if let Some(reason) = denial {
            let raw = call.shell.raw_worker_blocked;
            let kind = if raw {
                "blocked_raw_worker"
            } else if call.direct_write.is_some() {
                "blocked_direct_edit"
            } else {
                "blocked_shell_edit"
            };
            if !id.is_empty() {
                let blocks_managed = raw
                    || enforced
                    || call.write_targets().any(|p| {
                        let c = classify_path(&p.to_string_lossy(), None, cfg, false);
                        c.enforced && !c.exempt
                    });
                update_session(dir, id, |s| {
                    if blocks_managed {
                        s.activity += 1;
                    }
                    if raw {
                        s.blocked_raw_worker += 1;
                    } else {
                        s.blocked_edits += 1;
                    }
                    Ok(())
                })?;
            }
            append_event(
                dir,
                &LedgerEvent {
                    event: kind.into(),
                    worker: WorkerRunSummary {
                        conversation_id: id.into(),
                        timestamp: now(),
                        ..Default::default()
                    },
                    detail: reason.into(),
                },
            )?;
        }
        return Ok(host.decision(event, denial));
    }
    let managed = enforced
        || call
            .shell
            .detected_worker_calls
            .iter()
            .any(|w| classify_path(&w.workdir.to_string_lossy(), None, cfg, false).enforced)
        || event == HookEvent::PostToolUse
            && call
                .write_targets()
                .any(|p| classify_path(&p.to_string_lossy(), None, cfg, false).enforced);
    if !managed
        && !(matches!(event, HookEvent::PostToolUse | HookEvent::Stop) && session_exists(dir, id))
    {
        return Ok(host.decision(event, None));
    }
    if matches!(event, HookEvent::SessionStart | HookEvent::PreInvocation) {
        if event == HookEvent::PreInvocation
            && payload["invocationNum"].as_u64().is_some_and(|n| n > 0)
        {
            return Ok(json!({}));
        }
        return Ok(host.context(event,"Use chain-home run (or ./bin/chain-home run) for project changes. Verify completed work and include a Chain Home status report."));
    }
    if id.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "hook session identifier is required",
        ));
    }
    update_session(dir, id, |s| {
        if !managed
            && s.activity == 0
            && !s.needs_audit
            && !s.pending_workers.iter().any(|p| p.mode == "write")
        {
            return Ok(host.decision(event, None));
        }
        s.conversation_id = id.into();
        let events = read_events(dir)?;
        if event == HookEvent::PostToolUse {
            if !call.tool_id.is_empty() {
                if s.completed_tool_calls.contains(&call.tool_id) {
                    return Ok(json!({}));
                }
                s.completed_tool_calls.push(call.tool_id.clone());
            }
            let success = !failed(payload);
            call.record(s, cfg);
            sync_workers(s, &events, now(), cfg);
            call.record_checks(s, success);
            reconcile_audit_workdirs(s, cfg);
            return Ok(json!({}));
        }
        sync_workers(s, &events, now(), cfg);
        reconcile_audit_workdirs(s, cfg);
        let text = response_text(payload)?;
        if let Some((kind, reason)) = stop_gate(s, &events, &text) {
            let exhausted = s.stop_retries >= cfg.stop_gate_max_retry;
            append_event(
                dir,
                &LedgerEvent {
                    event: if exhausted {
                        "stop_gate_max_retry"
                    } else {
                        kind
                    }
                    .into(),
                    worker: WorkerRunSummary {
                        conversation_id: id.into(),
                        timestamp: now(),
                        ..Default::default()
                    },
                    detail: reason.into(),
                },
            )?;
            if !exhausted {
                s.stop_retries += 1;
                return Ok(host.decision(event, Some(reason)));
            }
            s.stop_retries = 0;
            if !s.needs_audit && !s.pending_workers.iter().any(|p| p.mode == "write") {
                s.activity = 0;
            }
            return Ok(host.decision(event, None));
        }
        if text.trim() == "NO_REPLY"
            && (s.needs_audit || s.pending_workers.iter().any(|p| p.mode == "write"))
        {
            s.stop_retries = 0;
            return Ok(host.decision(event, None));
        }
        end_turn(s);
        Ok(host.decision(event, None))
    })
}

pub fn run_hook(event: HookEvent, host: Host, payload: &Value) -> io::Result<Value> {
    let global = load_config(None)?;
    let config = match find_git_root(&workspace(payload)) {
        Some(repo) => load_config(Some(&repo))?,
        None => global.clone(),
    };
    handle_hook_with_global(event, host, payload, &config, &global, &state_dir_path())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{ProtectedPathConfig, RegisteredProject},
        test_support::TempDir,
    };

    struct Fixture {
        tmp: TempDir,
        cfg: ChainHomeConfig,
    }
    impl Fixture {
        fn new() -> Self {
            let tmp = TempDir::new();
            let mut cfg = ChainHomeConfig {
                exempt_paths: vec![],
                ..Default::default()
            };
            cfg.registered_projects.insert(
                "sample".into(),
                RegisteredProject {
                    paths: vec![tmp.0.to_string_lossy().into_owned()],
                    ..Default::default()
                },
            );
            Self { tmp, cfg }
        }
        fn send(&self, event: HookEvent, mut input: Value) -> Value {
            input["cwd"] = json!(self.tmp.0);
            if input.get("session_id").is_none() && input.get("conversationId").is_none() {
                input["conversationId"] = json!("session");
            }
            handle_hook(event, Host::Auto, &input, &self.cfg, &self.tmp.0).unwrap()
        }
        fn post(&self, cmd: &str) -> Value {
            self.send(
                HookEvent::PostToolUse,
                json!({"toolCall":{"name":"run_command","args":{"CommandLine":cmd}}}),
            )
        }
        fn stop(&self, text: &str) -> Value {
            self.send(HookEvent::Stop, json!({"lastResponse":text}))
        }
        fn state(&self) -> SessionState {
            update_session(&self.tmp.0, "session", |s| Ok(s.clone())).unwrap()
        }
        fn worker(&self, id: &str, conv: &str, mode: &str, verdict: &str, age: i64) {
            append_event(
                &self.tmp.0,
                &LedgerEvent {
                    event: "worker_end".into(),
                    worker: WorkerRunSummary {
                        run_id: id.into(),
                        mode: mode.into(),
                        change_verdict: verdict.into(),
                        conversation_id: conv.into(),
                        workdir: self.tmp.0.to_string_lossy().into_owned(),
                        timestamp: now() - age,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .unwrap();
        }
    }

    #[test]
    fn host_shapes_include_injection_allow_deny_and_empty_post() {
        let f = Fixture::new();
        assert!(
            f.send(HookEvent::SessionStart, json!({}))["injectSteps"][0]["systemMessage"]
                ["systemMessage"]
                .is_string()
        );
        assert!(
            f.send(HookEvent::SessionStart, json!({"session_id":"other"}))["hookSpecificOutput"]
                ["additionalContext"]
                .is_string()
        );
        assert_eq!(
            f.send(HookEvent::PreInvocation, json!({"invocationNum":1})),
            json!({})
        );
        let tool =
            json!({"toolCall":{"name":"run_command","args":{"CommandLine":"codex exec task"}}});
        assert_eq!(f.send(HookEvent::PreToolUse, tool)["decision"], "deny");
        assert_eq!(
            f.send(
                HookEvent::PreToolUse,
                json!({"toolCall":{"name":"read_file"}})
            ),
            Value::Null
        );
        let edit =
            json!({"session_id":"other","tool_name":"Edit","tool_input":{"file_path":"code.rs"}});
        assert_eq!(
            f.send(HookEvent::PreToolUse, edit)["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );
        assert_eq!(f.post("git status"), json!({}));
    }

    #[test]
    fn pre_tool_use_protects_workspace_paths_and_preserves_exceptions() {
        let mut f = Fixture::new();
        f.tmp.git(&["init", "-q"]);
        f.cfg.registered_projects.clear();
        f.cfg
            .exempt_paths
            .push(f.tmp.0.join("private").to_string_lossy().into_owned());
        f.cfg
            .protected_paths
            .push(crate::config::ProtectedPathConfig {
                path: "private".into(),
                allow_exceptions: vec!["allowed".into()],
            });
        let edit = |target| {
            f.send(
                HookEvent::PreToolUse,
                json!({"toolCall":{"name":"write_file","args":{"path":target}}}),
            )
        };
        assert_eq!(
            edit("private/data")["reason"],
            "The write target is protected."
        );
        assert_eq!(edit("private/allowed/data"), Value::Null);
        let command = |cmd| {
            f.send(
                HookEvent::PreToolUse,
                json!({"toolCall":{"name":"run_command","args":{"CommandLine":cmd}}}),
            )
        };
        assert_eq!(
            command("tee public private/data")["reason"],
            "The write target is protected."
        );
        assert_eq!(
            command("chain-home run --workdir private --mode write")["reason"],
            "The worker directory is protected."
        );
        assert_eq!(f.state().activity, 0);
        assert_eq!(f.stop("answer"), json!({"decision":""}));
        assert_eq!(command("cd private && codex exec task")["decision"], "deny");
        assert_eq!(
            f.stop("answer")["reason"],
            "Include the Chain Home status report."
        );
    }

    #[test]
    fn read_only_tools_do_not_require_status_report() {
        let f = Fixture::new();
        f.tmp.git(&["init", "-q"]);
        for name in ["read_file", "update_steps"] {
            f.send(HookEvent::PostToolUse, json!({"toolCall":{"name":name}}));
        }
        for cmd in ["git diff", "git status", "gh issue view 1", "cargo test"] {
            f.post(cmd);
        }
        assert_eq!(f.state().activity, 0);
        assert_eq!(f.stop("answer"), json!({"decision":""}));

        let report_required = || {
            assert_eq!(
                f.stop("answer"),
                json!({"decision":"continue","reason":"Include the Chain Home status report."})
            );
            assert_eq!(f.stop("[Chain Home 현황]"), json!({"decision":""}));
        };
        let edit = json!({"toolCall":{"name":"edit_file","args":{"path":"src/lib.rs"}}});
        assert_eq!(f.send(HookEvent::PreToolUse, edit)["decision"], "deny");
        report_required();
        f.post("chain-home run --mode readonly");
        report_required();
    }

    #[test]
    fn evidence_is_fresh_and_readonly_changes_require_all_checks() {
        let f = Fixture::new();
        f.post("git status && cargo test && chain-home static-audit");
        f.worker(
            "ORCH-001",
            "session",
            "readonly",
            "UNEXPECTED_CHANGES_IN_READONLY",
            0,
        );
        assert_eq!(
            f.stop("[Chain Home Status] ORCH-001")["decision"],
            "continue"
        );
        f.post("git diff");
        f.send(HookEvent::PostToolUse,json!({"error":"exit 1","toolCall":{"name":"run_command","args":{"CommandLine":"cargo test"}}}));
        assert_eq!(f.stop("[Chain Home Status]")["decision"], "continue");
        f.post("cargo test");
        assert_eq!(f.stop("[Chain Home Status]")["decision"], "continue");
        f.post("chain-home static-audit");
        assert_eq!(
            f.stop("[오케스트레이션 현황] ORCH-001"),
            json!({"decision":""})
        );
        assert_eq!(f.stop("answer"), json!({"decision":""}));
        let events = read_events(&f.tmp.0).unwrap();
        assert_eq!(events.last().unwrap().event, "stop_blocked_static_audit");
    }

    #[test]
    fn protected_path_violation_requires_an_audit_even_for_readonly_workers() {
        let f = Fixture::new();
        f.worker(
            "ORCH-run",
            "session",
            "readonly",
            "PROTECTED_PATH_VIOLATION",
            0,
        );
        assert_eq!(
            f.stop("[Chain Home Status] ORCH-run")["decision"],
            "continue"
        );
        assert!(f.state().needs_audit);
    }

    #[test]
    fn only_writes_to_the_enforced_repo_require_checks() {
        let mut f = Fixture::new();
        f.tmp.git(&["init", "-q"]);
        let repo = audit_root(&f.tmp.0);
        let outside = TempDir::new();
        f.cfg
            .exempt_paths
            .push(repo.join("scratch").to_string_lossy().into_owned());
        f.cfg
            .bot_home_projects
            .insert(outside.0.to_string_lossy().into_owned(), "sample".into());

        f.send(
            HookEvent::PostToolUse,
            json!({"tool_name":"Edit","tool_input":{"cwd":outside.0,"file_path":repo.join("src/lib.rs")}}),
        );
        assert_eq!(f.stop("[Chain Home Status]")["decision"], "continue");
        f.post("git diff && cargo test && chain-home static-audit");
        f.post("tee scratch/output src/lib.rs");
        assert_eq!(f.stop("[Chain Home Status]")["decision"], "continue");
        f.post("git diff && cargo test && chain-home static-audit");
        f.post("echo ok > scratch/output");
        f.send(
            HookEvent::PostToolUse,
            json!({"tool_name":"Write","tool_input":{"file_path":outside.0.join("settings")}}),
        );
        let s = f.state();
        assert_eq!(s.activity, 2);
        assert_eq!(s.audit_workdirs.keys().collect::<Vec<_>>(), [&repo]);
        assert!(s.needs_audit && s.git_checked && s.tests_checked && s.static_checked);
        assert_eq!(f.stop("[Chain Home Status]"), json!({"decision":""}));
    }

    #[test]
    fn audit_workdirs_deduplicate_unicode_equivalent_paths() {
        let f = Fixture::new();
        let base = audit_root(&f.tmp.0);
        let nfc = base.join("café");
        let nfd = base.join("cafe\u{301}");
        let file = nfd.join("src/lib.rs");
        update_session(&f.tmp.0, "session", |s| {
            let mut previous = AuditProgress {
                git_checked: true,
                tests_checked: true,
                static_checked: true,
                ..Default::default()
            };
            s.audit_workdirs.insert(nfc.clone(), previous.clone());
            require_audit(s, &nfd, &file);
            assert_eq!(s.audit_workdirs.len(), 1);
            let fresh = s.audit_workdirs.get_mut(&nfd).unwrap();
            assert!(!fresh.git_checked && !fresh.tests_checked && !fresh.static_checked);
            assert_eq!(Path::new(&fresh.classified_path), file);

            // Older sessions may have saved different checks under each spelling.
            fresh.tests_checked = true;
            previous.tests_checked = false;
            previous.classified_path = std::mem::take(&mut fresh.classified_path);
            s.audit_workdirs.insert(nfc.clone(), previous);
            reconcile_audit_workdirs(s, &f.cfg);
            assert_eq!(s.audit_workdirs.len(), 1);
            assert!(s.needs_audit && s.git_checked && s.tests_checked && s.static_checked);
            let merged = s.audit_workdirs.values().next().unwrap();
            assert_eq!(Path::new(&merged.classified_path), file);

            require_audit(s, &nfc, &file);
            Ok(())
        })
        .unwrap();
        f.post("cd cafe\u{301} && git diff && cargo test && chain-home static-audit");
        let s = f.state();
        assert_eq!(s.audit_workdirs.len(), 1);
        assert!(s.needs_audit && s.git_checked && s.tests_checked && s.static_checked);
        assert_eq!(f.stop("[Chain Home 현황]"), json!({"decision":""}));
    }

    #[test]
    fn stop_prunes_stale_exempt_evidence_before_checking_the_repo() {
        let mut f = Fixture::new();
        let exempt = TempDir::new();
        f.cfg
            .exempt_paths
            .push(exempt.0.to_string_lossy().into_owned());
        f.worker("ORCH-run", "session", "write", "CHANGES_DETECTED", 0);
        f.post("git diff && cargo test && chain-home static-audit");
        update_session(&f.tmp.0, "session", |s| {
            assert!(s.needs_audit && s.git_checked && s.tests_checked && s.static_checked);
            require_audit(s, &exempt.0, &exempt.0);
            assert_eq!(s.audit_workdirs.len(), 2);
            Ok(())
        })
        .unwrap();
        assert_eq!(
            f.stop("[Chain Home Status] ORCH-run"),
            json!({"decision":""})
        );
    }

    #[test]
    fn post_clears_a_stale_audit_only_after_pending_writes_finish() {
        let f = Fixture::new();
        let unmanaged = TempDir::new();
        update_session(&f.tmp.0, "session", |s| {
            require_audit(s, &unmanaged.0, &unmanaged.0);
            Ok(())
        })
        .unwrap();

        f.post("chain-home run --mode write");
        let s = f.state();
        assert!(s.audit_workdirs.is_empty() && s.needs_audit);
        assert!(s.pending_workers[0].timestamp > 0);
        assert_eq!(f.stop("[Chain Home Status]")["decision"], "continue");
        f.worker("ORCH-run", "session", "write", "NO_CHANGES_DETECTED", 0);
        f.post("git status");
        let s = f.state();
        assert!(s.audit_workdirs.is_empty() && !s.needs_audit);
        assert_eq!(
            f.stop("[Chain Home Status] ORCH-run"),
            json!({"decision":""})
        );
    }

    #[test]
    fn failed_posts_track_writes_and_revoke_failed_check_evidence() {
        let f = Fixture::new();
        f.tmp.git(&["init", "-q"]);
        f.send(
            HookEvent::PostToolUse,
            json!({"tool_name":"Edit","tool_input":{"file_path":"src/a"},"tool_response":{"is_error":true}}),
        );
        assert!(f.state().needs_audit);
        f.post("git diff && cargo test && chain-home static-audit");
        let state = f.state();
        assert!(state.git_checked && state.tests_checked && state.static_checked);
        let fail = |cmd| {
            f.send(
                HookEvent::PostToolUse,
                json!({"toolCall":{"name":"run_command","args":{"CommandLine":cmd}},"toolResult":{"exitCode":1}}),
            )
        };
        fail("cargo test");
        let state = f.state();
        assert!(state.git_checked && !state.tests_checked && state.static_checked);
        fail("chain-home run --mode write . p");
        assert_eq!(f.state().pending_workers.len(), 1);
        f.worker("ORCH-run", "session", "write", "INTERRUPTED", 0);
        assert_eq!(f.stop("[Chain Home Status]")["decision"], "continue");
        let state = f.state();
        assert!(state.pending_workers.is_empty() && state.needs_audit);
        assert!(!state.git_checked && !state.tests_checked && !state.static_checked);
    }

    #[test]
    fn registered_subdirectory_keeps_audit_at_the_unmanaged_repo_root() {
        let mut f = Fixture::new();
        f.tmp.git(&["init", "-q"]);
        let root = audit_root(&f.tmp.0);
        let service = root.join("service");
        std::fs::create_dir(&service).unwrap();
        f.cfg.auto_detect.enabled = false;
        f.cfg.registered_projects.get_mut("sample").unwrap().paths =
            vec![service.to_string_lossy().into_owned()];
        f.send(
            HookEvent::PostToolUse,
            json!({"tool_name":"Write","tool_input":{"file_path":"service/src/a"}}),
        );
        let state = f.state();
        assert!(state.needs_audit);
        assert_eq!(
            Path::new(&state.audit_workdirs[&root].classified_path),
            service.join("src/a")
        );
        f.post("git diff && cargo test && chain-home static-audit");
        assert_eq!(f.stop("[Chain Home Status]"), json!({"decision":""}));
        f.post("chain-home run --mode write --workdir service");
        append_event(
            &f.tmp.0,
            &LedgerEvent {
                event: "worker_end".into(),
                worker: WorkerRunSummary {
                    conversation_id: "session".into(),
                    run_id: "ORCH-run".into(),
                    mode: "write".into(),
                    change_verdict: "CHANGES_DETECTED".into(),
                    workdir: service.to_string_lossy().into_owned(),
                    timestamp: now(),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(f.stop("[Chain Home Status]")["decision"], "continue");
        let state = f.state();
        assert!(state.needs_audit && state.pending_workers.is_empty());
        assert_eq!(
            Path::new(&state.audit_workdirs[&root].classified_path),
            service
        );
        f.post("git diff && cargo test && chain-home static-audit");
        assert_eq!(f.stop("[Chain Home Status]"), json!({"decision":""}));
        assert!(f.state().audit_workdirs.is_empty());
    }

    #[test]
    fn write_worker_audit_depends_on_workdir_verdict_and_changed_files() {
        let mut f = Fixture::new();
        let outside = TempDir::new();
        let repo = audit_root(&f.tmp.0);
        let exempt = repo.join("scratch");
        f.cfg
            .exempt_paths
            .push(exempt.to_string_lossy().into_owned());
        for (workdir, verdict, files, expect_audit) in [
            (&repo, "INTERRUPTED", vec![], true),
            (&repo, "NOT_GIT_REPO", vec![], false),
            (&repo, "INTERRUPTED", vec!["changed".into()], true),
            (&exempt, "CHANGES_DETECTED", vec!["changed".into()], false),
            (
                &outside.0,
                "CHANGES_DETECTED",
                vec!["changed".into()],
                false,
            ),
        ] {
            let event = LedgerEvent {
                event: "worker_run".into(),
                worker: WorkerRunSummary {
                    run_id: "ORCH-run".into(),
                    conversation_id: "session".into(),
                    mode: "write".into(),
                    workdir: workdir.to_string_lossy().into_owned(),
                    change_verdict: verdict.into(),
                    changed_files: files,
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut s = SessionState {
                conversation_id: "session".into(),
                ..Default::default()
            };
            sync_workers(&mut s, &[event], now(), &f.cfg);
            assert_eq!(s.workers.len(), 1);
            assert_eq!(s.needs_audit, expect_audit, "{verdict}");
            assert_eq!(s.audit_workdirs.len(), usize::from(expect_audit));
        }
    }

    #[test]
    fn matching_legacy_window_and_cross_session_ids() {
        let f = Fixture::new();
        f.post("chain-home run --mode write");
        update_session(&f.tmp.0, "session", |s| {
            s.turn_started = now() - 900;
            s.pending_workers[0].timestamp = s.turn_started;
            Ok(())
        })
        .unwrap();
        f.worker("ORCH-other", "separate", "write", "CHANGES_DETECTED", 0);
        f.worker("ORCH-old", "", "write", "CHANGES_DETECTED", 601);
        assert_eq!(
            f.stop("[Chain Home Status] ORCH-other")["decision"],
            "continue"
        );
        assert_eq!(
            f.stop("[Chain Home Status] ORCH-old")["decision"],
            "continue"
        );
        assert_eq!(f.state().pending_workers.len(), 1);
        assert_eq!(
            read_events(&f.tmp.0).unwrap().last().unwrap().event,
            "stop_blocked_audit"
        );

        f.worker("ORCH-valid", "", "write", "NO_CHANGES_DETECTED", 598);
        assert_eq!(
            f.stop("[Chain Home 현황] ORCH-valid"),
            json!({"decision":""})
        );
        assert_eq!(
            f.stop("[Chain Home Status] ORCH-other ORCH-old"),
            json!({"decision":""})
        );
        let s = f.state();
        assert_eq!(s.workers.len(), 1);
        assert_eq!(s.workers[0].run_id, "ORCH-valid");
        assert_eq!(stop_gate(&s, &[], "[Chain Home Status] ORCH-valid"), None);
        assert_eq!(f.stop("NO_REPLY"), json!({"decision":""}));
    }

    #[test]
    fn run_ids_recorded_in_ledger_are_accepted_across_sessions() {
        let f = Fixture::new();
        f.worker("ORCH-real-123", "subagent", "write", "CHANGES_DETECTED", 0);
        assert!(f.state().workers.is_empty());
        assert_eq!(
            f.stop("[Chain Home 현황] ORCH-real-123"),
            json!({"decision":""})
        );
        assert!(f.state().workers.is_empty());
        assert_eq!(
            f.stop("[Chain Home 현황] ORCH-real-123 ORCH-fake-999"),
            json!({"decision":"continue","reason":"The report contains an unverified worker run ID."})
        );
        assert_eq!(
            read_events(&f.tmp.0).unwrap().last().unwrap().event,
            "stop_blocked_report"
        );
    }

    #[test]
    fn legacy_completion_must_be_fresh_for_both_turn_and_pending_slot() {
        let f = Fixture::new();
        f.worker("ORCH-legacy", "", "write", "NO_CHANGES_DETECTED", 120);
        let events = read_events(&f.tmp.0).unwrap();
        let completed = events[0].worker.timestamp;
        for (turn, pending, age, matched) in [
            (completed + 3, 0, 120, false),
            (completed - 60, completed + 3, 120, false),
            (completed + 2, completed + 2, 120, true),
            (completed, 0, 600, true),
            (completed, 0, 601, false),
        ] {
            let mut state = SessionState {
                conversation_id: "session".into(),
                turn_started: turn,
                pending_workers: vec![OrcaWorkerRecord {
                    mode: "write".into(),
                    workdir: f.tmp.0.to_string_lossy().into_owned(),
                    timestamp: pending,
                    ..Default::default()
                }],
                ..Default::default()
            };
            sync_workers(&mut state, &events, completed + age, &f.cfg);
            assert_eq!(state.pending_workers.is_empty(), matched);
            assert_eq!(state.workers.len(), usize::from(matched));
        }
    }

    #[test]
    fn early_completion_matches_only_one_post_in_the_same_turn_mode_and_directory() {
        let f = Fixture::new();
        f.post("git status");
        f.worker("ORCH-first", "session", "write", "CHANGES_DETECTED", 0);
        f.post("git diff");
        f.post("chain-home run --mode readonly");
        f.post("chain-home run --mode write --workdir sub");
        f.post("chain-home run --mode write --workdir ./");
        let state = f.state();
        assert!(state.needs_audit && state.git_checked);
        assert_eq!(state.pending_workers.len(), 2);
        assert_eq!(state.pending_workers[0].mode, "readonly");
        assert!(Path::new(&state.pending_workers[1].workdir).ends_with("sub"));
        f.post("chain-home run --mode write");
        assert_eq!(f.state().pending_workers.len(), 3);
        f.worker("ORCH-second", "session", "write", "NO_CHANGES_DETECTED", 0);
        f.post("git status");
        assert_eq!(f.state().pending_workers.len(), 2);
        f.post("chain-home run --mode write");
        assert_eq!(f.state().pending_workers.len(), 3);
    }

    #[test]
    fn prior_turn_and_stale_completions_cannot_consume_new_posts() {
        let f = Fixture::new();
        f.post("git status");
        f.worker("ORCH-first", "session", "write", "NO_CHANGES_DETECTED", 0);
        assert_eq!(f.stop("[Chain Home Status]"), json!({"decision":""}));
        f.worker("ORCH-old", "session", "write", "NO_CHANGES_DETECTED", 60);
        f.post("git status");
        f.post("chain-home run --mode write");
        assert_eq!(f.state().pending_workers.len(), 1);
    }

    #[test]
    fn no_reply_and_retry_exhaustion_preserve_pending_verification() {
        for (audit, pending) in [(true, false), (false, true), (true, true)] {
            let mut f = Fixture::new();
            f.cfg.stop_gate_max_retry = 1;
            if audit {
                f.post("chain-home run --mode write");
                f.worker("ORCH-write", "session", "write", "CHANGES_DETECTED", 0);
                f.post("git diff");
            }
            if pending {
                f.post("chain-home run --mode write");
            }
            for allow in [" NO_REPLY ", "[Chain Home Status]"] {
                assert_eq!(f.stop("[Chain Home Status]")["decision"], "continue");
                assert_eq!(f.stop(allow), json!({"decision":""}));
                let state = f.state();
                assert_eq!(state.stop_retries, 0);
                assert_eq!(state.needs_audit, audit);
                assert_eq!(state.audit_workdirs.len(), usize::from(audit));
                assert_eq!(state.git_checked, audit);
                assert_eq!(state.pending_workers.len(), usize::from(pending));
            }
            assert_eq!(f.stop("[Chain Home Status]")["decision"], "continue");
            if pending {
                f.worker("ORCH-next", "session", "write", "INTERRUPTED", 0);
            }
            f.post("git diff && cargo test && chain-home static-audit");
            assert_eq!(f.stop("[Chain Home Status]"), json!({"decision":""}));
            let state = f.state();
            assert!(!state.needs_audit && state.pending_workers.is_empty());
        }
    }

    #[test]
    fn evidence_belongs_to_the_worker_directory_and_latest_attempt() {
        let f = Fixture::new();
        f.worker("ORCH-run", "session", "write", "CHANGES_DETECTED", 0);
        f.post("cd elsewhere && git status && cargo test && chain-home static-audit");
        assert_eq!(f.stop("[Chain Home Status]")["decision"], "continue");
        f.post("git diff && cargo test && chain-home static-audit");
        f.send(HookEvent::PostToolUse, json!({"error":"exit 1","toolCall":{"name":"run_command","args":{"CommandLine":"chain-home static-audit"}}}));
        assert_eq!(f.stop("[Chain Home Status]")["decision"], "continue");
        assert_eq!(
            read_events(&f.tmp.0).unwrap().last().unwrap().event,
            "stop_blocked_static_audit"
        );
        f.post("chain-home static-audit");
        assert_eq!(f.stop("[Chain Home Status]"), json!({"decision":""}));
    }

    #[test]
    fn transcript_reports_use_only_the_current_assistant_reply() {
        let f = Fixture::new();
        let path = f.tmp.0.join("transcript.jsonl");
        let lines = [
            json!({"type":"PLANNER_RESPONSE","source":"MODEL","status":"DONE","content":"[Chain Home Status]"}),
            json!({"type":"USER_INPUT","content":"new turn"}),
            json!({"type":"GENERIC","source":"MODEL","content":"[Chain Home Status]"}),
        ];
        let write = |lines: &[Value]| {
            std::fs::write(
                &path,
                lines
                    .iter()
                    .map(Value::to_string)
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
            .unwrap()
        };
        write(&lines);
        let payload = json!({"transcriptPath":path});
        assert_eq!(response_text(&payload).unwrap(), "");
        write(&[
            json!({"type":"assistant","message":{"content":[{"type":"text","text":"[Chain Home Status]"}]}}),
        ]);
        assert_eq!(response_text(&payload).unwrap(), "[Chain Home Status]");
    }

    #[test]
    fn retried_tool_event_does_not_create_a_second_pending_worker() {
        let f = Fixture::new();
        let call = json!({"toolCall":{"id":"call","name":"run_command","args":{"CommandLine":"chain-home run --mode write"}}});
        f.send(HookEvent::PostToolUse, call.clone());
        f.worker("ORCH-run", "session", "write", "NO_CHANGES_DETECTED", 0);
        f.send(HookEvent::PostToolUse, call);
        assert_eq!(
            f.stop("[Chain Home Status] ORCH-run"),
            json!({"decision":""})
        );
    }

    #[test]
    fn reports_retries_and_idle_exemptions() {
        let mut f = Fixture::new();
        f.cfg.stop_gate_max_retry = 1;
        f.post("chain-home run --mode readonly");
        assert_eq!(
            f.send(HookEvent::Stop, json!({"fullyIdle":false})),
            json!({"decision":""})
        );
        let stop = json!({"session_id":"session","last_assistant_message":"answer"});
        assert_eq!(f.send(HookEvent::Stop, stop.clone())["decision"], "block");
        assert_eq!(f.send(HookEvent::Stop, stop), json!({}));
        let events = read_events(&f.tmp.0).unwrap();
        assert_eq!(
            events.iter().map(|e| e.event.as_str()).collect::<Vec<_>>(),
            ["stop_blocked_report", "stop_gate_max_retry"]
        );
        let s = f.state();
        assert_eq!(s.stop_retries, 0);
        assert_eq!(s.activity, 0);
        assert_eq!(s.pending_workers[0].mode, "readonly");
        assert_eq!(f.stop("answer"), json!({"decision":""}));
        f.post("chain-home run --mode readonly");
        assert_eq!(f.stop("answer")["decision"], "continue");
        assert_eq!(f.stop("[Chain Home Status]"), json!({"decision":""}));
        assert_eq!(f.stop("answer"), json!({"decision":""}));
    }

    #[test]
    fn pascal_case_path_argument_is_a_write_target() {
        let mut f = Fixture::new();
        let outside = TempDir::new();
        let scratch = f.tmp.0.join("scratch");
        f.cfg
            .exempt_paths
            .push(scratch.to_string_lossy().into_owned());
        let decide = |name: &str, cwd: &Path, target: PathBuf| {
            let input = json!({"conversationId":"session","cwd":cwd,"toolCall":{"name":name,"args":{"Path":target}}});
            handle_hook(HookEvent::PreToolUse, Host::Auto, &input, &f.cfg, &f.tmp.0).unwrap()
        };
        for name in ["write_file", "edit_file"] {
            assert_eq!(
                decide(name, &outside.0, f.tmp.0.join("src/lib.rs"))["decision"],
                "deny",
                "{name}"
            );
            for allowed in [scratch.join("note"), outside.0.join("note")] {
                assert_eq!(decide(name, &f.tmp.0, allowed), Value::Null, "{name}");
            }
        }
        assert_eq!(f.state().activity, 2);
        assert_eq!(
            f.stop("answer")["reason"],
            "Include the Chain Home status report."
        );
    }

    #[test]
    fn repo_config_cannot_bypass_globally_protected_paths() {
        let f = Fixture::new();
        let area = f.tmp.0.join("area");
        std::fs::create_dir(&area).unwrap();
        let mut global = f.cfg.clone();
        global.protected_paths.push(ProtectedPathConfig {
            path: area.to_string_lossy().into_owned(),
            allow_exceptions: vec![],
        });
        let mut cfg = f.cfg.clone();
        cfg.exempt_paths.push(area.to_string_lossy().into_owned());
        assert!(cfg.protected_paths.is_empty());
        let decide = |global: &ChainHomeConfig, name: &str, args: &Value| {
            let input = json!({"conversationId":"session","cwd":f.tmp.0,"toolCall":{"name":name,"args":args}});
            handle_hook_with_global(
                HookEvent::PreToolUse,
                Host::Auto,
                &input,
                &cfg,
                global,
                &f.tmp.0,
            )
            .unwrap()
        };
        let shell = |cmd: &str| json!({"CommandLine":cmd,"Cwd":area});
        for (name, args) in [
            ("write_file", json!({"Path":area.join("file")})),
            ("edit_file", json!({"Path":area.join("file")})),
            ("run_command", shell("echo data > file")),
            ("run_command", shell("chain-home run --mode write")),
            ("run_command", shell("codex exec task")),
            ("run_command", shell("codex exec task; codex --version")),
        ] {
            assert_eq!(decide(&global, name, &args)["decision"], "deny", "{args}");
            assert_eq!(decide(&cfg, name, &args), Value::Null, "{args}");
        }
        assert_eq!(
            decide(&global, "run_command", &shell("codex --version")),
            Value::Null
        );
    }
}
