use crate::{
    classifier::{classify_path, contains_protected_path, protected},
    config::{config_dir_path, load_config, state_dir_path, ChainHomeConfig, DeletionWatchMode},
    deletion_watch::{self, WatchContext},
    ledger::{
        append_event, is_verified_leaf_worker, now, read_events, session_exists, update_session,
        AuditProgress, LedgerEvent, OrcaWorkerRecord, SessionState, WorkerRunSummary,
    },
    modes::{is_haiku_model, SessionModes},
    paths::{find_git_root, resolve_path, same_path},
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
    fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Antigravity => "antigravity",
            Self::Auto => "auto",
        }
    }
    fn pre_tool_decision(self, mode: DeletionWatchMode, reason: &str) -> Value {
        match (self, mode) {
            (Self::Claude, DeletionWatchMode::Ask) => {
                json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":reason}})
            }
            _ => self.decision(HookEvent::PreToolUse, Some(reason)),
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

fn audit_root(dir: &Path) -> PathBuf {
    find_git_root(dir).unwrap_or_else(|| resolve_path(".", Some(dir)))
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
    for e in events
        .iter()
        .filter(|e| !e.worker.run_id.is_empty() && e.is_completion())
    {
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
            "UNEXPECTED_CHANGES_IN_READONLY"
            | "CHANGES_DETECTED"
            | "PROTECTED_PATH_VIOLATION"
            | "EXCESSIVE_DELETION" => true,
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

const MANAGED_CONTEXT: &str = "Use chain-home run --tier <lite|fast|deep|security> for multi-file or review tasks, and run static-audit after edits.";
const ULTRACODE_CONTEXT: &str = "Chain Home UltraCode is ON (effortLevel=xhigh). Proactively use Claude Code's Workflow tool for substantive multi-step tasks; this owner toggle overrides generic solo-worker boilerplate unless the task explicitly forbids subagents or workflows.";

fn claude_ultracode_ineligible(payload: &Value) -> bool {
    field(payload, &["model"]).is_some_and(is_haiku_model)
        || field(payload, &["permission_mode", "permissionMode"])
            .is_some_and(|mode| mode.trim().eq_ignore_ascii_case("plan"))
}

struct HookContext<'a> {
    payload: &'a Value,
    call: &'a Call,
    cfg: &'a ChainHomeConfig,
    dir: &'a Path,
    id: &'a str,
}

fn handle_pre_tool_use(
    host: Host,
    ctx: &HookContext<'_>,
    base: &Path,
    enforced: bool,
) -> io::Result<Value> {
    let denial = ctx.call.deny(ctx.cfg, ctx.dir, &audit_root(base));
    if let Some(reason) = denial {
        let raw = ctx.call.shell.raw_worker_blocked;
        let kind = if raw {
            "blocked_raw_worker"
        } else if ctx.call.direct_write.is_some() {
            "blocked_direct_edit"
        } else {
            "blocked_shell_edit"
        };
        if !ctx.id.is_empty() {
            let blocks_managed = raw
                || enforced
                || ctx.call.write_targets().any(|p| {
                    let c = classify_path(&p.to_string_lossy(), None, ctx.cfg, false);
                    c.enforced && !c.exempt
                });
            update_session(ctx.dir, ctx.id, |s| {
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
            ctx.dir,
            &LedgerEvent {
                event: kind.into(),
                worker: WorkerRunSummary {
                    conversation_id: ctx.id.into(),
                    timestamp: now(),
                    ..Default::default()
                },
                detail: reason.into(),
            },
        )?;
    }
    Ok(host.decision(HookEvent::PreToolUse, denial))
}

fn handle_session_context(
    event: HookEvent,
    host: Host,
    payload: &Value,
    managed: bool,
    ultracode: bool,
    turn0: Option<&str>,
) -> Value {
    let with_turn0 = |base: String| match turn0 {
        Some(snap) if !snap.is_empty() => format!("{base}\n\n{snap}"),
        _ => base,
    };
    if ultracode && !claude_ultracode_ineligible(payload) {
        let context = if managed {
            with_turn0(format!("{ULTRACODE_CONTEXT} {MANAGED_CONTEXT}"))
        } else {
            ULTRACODE_CONTEXT.to_owned()
        };
        return host.context(event, &context);
    }
    if !managed {
        return host.decision(event, None);
    }
    if event == HookEvent::PreInvocation && payload["invocationNum"].as_u64().is_some_and(|n| n > 0)
    {
        return json!({});
    }
    host.context(event, &with_turn0(MANAGED_CONTEXT.to_owned()))
}

fn handle_post_or_stop(
    event: HookEvent,
    host: Host,
    ctx: &HookContext<'_>,
    managed: bool,
) -> io::Result<Value> {
    if ctx.id.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "hook session identifier is required",
        ));
    }
    update_session(ctx.dir, ctx.id, |s| {
        if !managed
            && s.activity == 0
            && !s.needs_audit
            && !s.pending_workers.iter().any(|p| p.mode == "write")
        {
            return Ok(host.decision(event, None));
        }
        s.conversation_id = ctx.id.into();
        let events = read_events(ctx.dir)?;
        if event == HookEvent::PostToolUse {
            if !ctx.call.tool_id.is_empty() {
                if s.completed_tool_calls.contains(&ctx.call.tool_id) {
                    return Ok(json!({}));
                }
                s.completed_tool_calls.push(ctx.call.tool_id.clone());
            }
            let success = !failed(ctx.payload);
            ctx.call.record(s, ctx.cfg);
            sync_workers(s, &events, now(), ctx.cfg);
            ctx.call.record_checks(s, success);
            reconcile_audit_workdirs(s, ctx.cfg);
            return Ok(json!({}));
        }
        sync_workers(s, &events, now(), ctx.cfg);
        reconcile_audit_workdirs(s, ctx.cfg);
        let text = response_text(ctx.payload)?;
        if let Some((kind, reason)) = stop_gate(s, &events, &text) {
            let max_retry = ctx.cfg.stop_gate_max_retry.min(1);
            let exhausted = s.stop_retries >= max_retry;
            append_event(
                ctx.dir,
                &LedgerEvent {
                    event: if exhausted {
                        "stop_gate_max_retry"
                    } else {
                        kind
                    }
                    .into(),
                    worker: WorkerRunSummary {
                        conversation_id: ctx.id.into(),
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
    handle_hook_with_modes(event, host, payload, cfg, global, dir, || {
        SessionModes::load(dir)
    })
}

fn handle_pre_tool_with_watch(
    host: Host,
    ctx: &HookContext<'_>,
    watch_ctx: &WatchContext<'_>,
    base: &Path,
    enforced: bool,
) -> io::Result<Value> {
    let decision = handle_pre_tool_use(host, ctx, base, enforced)?;
    if !decision.is_null() && decision != json!({}) {
        return Ok(decision);
    }
    let tool_input = ctx.payload["toolCall"]
        .get("args")
        .or_else(|| ctx.payload.get("tool_input"))
        .unwrap_or(&Value::Null);
    if let Some((mode, reason)) = deletion_watch::on_pre_tool_use(
        watch_ctx,
        &ctx.call.tool_name,
        tool_input,
        &ctx.call.shell,
        &ctx.call.cwd,
    )? {
        return Ok(host.pre_tool_decision(mode, &reason));
    }
    Ok(decision)
}

fn check_stop_watch(
    host: Host,
    payload: &Value,
    watch_ctx: &WatchContext<'_>,
) -> io::Result<Option<Value>> {
    if !deletion_watch::is_active_for_host(watch_ctx.cfg, host.as_str()) {
        return Ok(None);
    }
    let text = match response_text(payload) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("chain-home: deletion_watch failed to read stop response text: {e}");
            String::new()
        }
    };
    let stop_hook_active = payload["stop_hook_active"].as_bool().unwrap_or(false);
    Ok(deletion_watch::on_stop(watch_ctx, &text, stop_hook_active)?
        .map(|reason| host.decision(HookEvent::Stop, Some(&reason))))
}

fn handle_session_event(
    event: HookEvent,
    host: Host,
    ctx: &HookContext<'_>,
    base: &Path,
    managed: bool,
    load_modes: impl FnOnce() -> io::Result<SessionModes>,
) -> io::Result<Value> {
    if event == HookEvent::SessionStart
        && deletion_watch::is_active_for_host(ctx.cfg, host.as_str())
    {
        deletion_watch::on_session_start(ctx.dir, ctx.id, base, ctx.cfg)?;
    }
    let modes = if event == HookEvent::SessionStart && host == Host::Claude {
        load_modes()?
    } else {
        SessionModes::default()
    };
    let ultracode = modes.claude_ultracode && !is_verified_leaf_worker(ctx.dir, Some(base));
    let skip_pre_invocation_turn0 = event == HookEvent::PreInvocation
        && ctx.payload["invocationNum"].as_u64().is_some_and(|n| n > 0);
    let turn0 =
        (managed && ctx.cfg.workflow.turn0_snapshot && !skip_pre_invocation_turn0).then(|| {
            crate::runner::build_turn0_snapshot(
                base,
                find_git_root(base).as_deref(),
                &ctx.cfg.protected_paths,
                ctx.cfg.workflow.turn0_max_lines,
            )
        });
    Ok(handle_session_context(
        event,
        host,
        ctx.payload,
        managed,
        ultracode,
        turn0.as_deref(),
    ))
}

fn handle_hook_with_modes(
    event: HookEvent,
    host: Host,
    payload: &Value,
    cfg: &ChainHomeConfig,
    global: &ChainHomeConfig,
    dir: &Path,
    load_modes: impl FnOnce() -> io::Result<SessionModes>,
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
    let id = field(payload, &["conversationId", "session_id"]).unwrap_or("");
    let model = field(payload, &["model"]).unwrap_or("");
    let watch_ctx = WatchContext {
        state_dir: dir,
        session_id: id,
        host: host.as_str(),
        model,
        base: &base,
        cfg,
    };
    if event == HookEvent::Stop {
        if let Some(decision) = check_stop_watch(host, payload, &watch_ctx)? {
            return Ok(decision);
        }
        let is_leaf = is_verified_leaf_worker(dir, Some(&base));
        if !is_leaf {
            if let Some(reason) = crate::bug_check::hook::on_stop(&watch_ctx, payload)? {
                return Ok(host.decision(HookEvent::Stop, Some(&reason)));
            }
        }
        if cfg.stop_gate_mode == "off" || is_leaf {
            return Ok(host.decision(event, None));
        }
    }
    let call = Call::parse(payload, &base, cfg);
    let enforced = classify_path(&base.to_string_lossy(), None, cfg, true).enforced
        || classify_path(&call.cwd.to_string_lossy(), None, cfg, true).enforced;
    let ctx = HookContext {
        payload,
        call: &call,
        cfg,
        dir,
        id,
    };
    if event == HookEvent::PreToolUse {
        return handle_pre_tool_with_watch(host, &ctx, &watch_ctx, &base, enforced);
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
    if matches!(event, HookEvent::SessionStart | HookEvent::PreInvocation) {
        return handle_session_event(event, host, &ctx, &base, managed, load_modes);
    }
    if event == HookEvent::PostToolUse {
        deletion_watch::on_post_tool_use(&watch_ctx, &call.tool_name)?;
    }
    if !managed
        && !(matches!(event, HookEvent::PostToolUse | HookEvent::Stop) && session_exists(dir, id))
    {
        return Ok(host.decision(event, None));
    }
    handle_post_or_stop(event, host, &ctx, managed)
}

pub fn run_hook(event: HookEvent, host: Host, payload: &Value) -> io::Result<Value> {
    let global = load_config(None)?;
    let config = match find_git_root(&workspace(payload)) {
        Some(repo) => load_config(Some(&repo))?,
        None => global.clone(),
    };
    let state_dir = state_dir_path();
    handle_hook_with_modes(event, host, payload, &config, &global, &state_dir, || {
        SessionModes::load_persistent(&config_dir_path(), &state_dir)
    })
}

#[cfg(test)]
mod tests;
