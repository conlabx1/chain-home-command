mod parse;
pub(crate) mod prompt_guard;

use crate::{
    classifier::classify_path,
    config::{config_dir_path, load_config, state_dir_path, ChainHomeConfig, DeletionWatchMode},
    deletion_watch::{self, WatchContext},
    ledger::{
        append_event, is_verified_leaf_worker, now, read_events, session_exists, update_session,
        AuditProgress, LedgerEvent, SessionState, WorkerRunSummary,
    },
    modes::{is_haiku_model, SessionModes},
    paths::{find_git_root, resolve_path, same_path},
};
use clap::ValueEnum;
pub(crate) use parse::response_text;
use parse::{failed, field, session_id, workspace, Call};
use regex::Regex;
use serde_json::{json, Value};
use std::{
    io,
    path::{Path, PathBuf},
    sync::LazyLock,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Host {
    Auto,
    Antigravity,
    Claude,
    Cursor,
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

fn is_cursor_payload(payload: &Value) -> bool {
    if payload.get("workspace_roots").is_some() {
        return true;
    }
    if payload
        .get("hook_event_name")
        .and_then(Value::as_str)
        .is_some_and(|e| {
            matches!(
                e,
                "beforeSubmitPrompt" | "beforeShellExecution" | "afterFileEdit" | "stop"
            )
        })
    {
        return true;
    }
    payload.get("command").is_some()
        && payload.get("tool_name").is_none()
        && payload.get("toolCall").is_none()
}

impl Host {
    fn detect(self, payload: &Value) -> Self {
        match self {
            Self::Auto
                if payload.get("conversationId").is_some() || payload.get("toolCall").is_some() =>
            {
                Self::Antigravity
            }
            Self::Auto if is_cursor_payload(payload) => Self::Cursor,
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
        match self {
            Self::Claude => {
                json!({"hookSpecificOutput":{"hookEventName": if event==HookEvent::SessionStart {"SessionStart"} else {"UserPromptSubmit"}, "additionalContext":text}})
            }
            Self::Cursor => self.decision(event, None),
            _ => json!({"injectSteps":[{"systemMessage":{"systemMessage":text}}]}),
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Antigravity => "antigravity",
            Self::Cursor => "cursor",
            Self::Auto => "auto",
        }
    }
    fn pre_tool_decision(self, mode: DeletionWatchMode, reason: &str) -> Value {
        match (self, mode) {
            (Self::Claude, DeletionWatchMode::Ask) => {
                json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":reason}})
            }
            (Self::Cursor, DeletionWatchMode::Ask) => {
                json!({"permission":"ask","user_message":reason})
            }
            _ => self.decision(HookEvent::PreToolUse, Some(reason)),
        }
    }
    fn decision(self, event: HookEvent, reason: Option<&str>) -> Value {
        match (self, event, reason) {
            (Self::Claude, HookEvent::PreInvocation, Some(r)) => {
                json!({"decision":"block","reason":r})
            }
            (Self::Antigravity, HookEvent::PreInvocation, Some(r)) => {
                json!({"decision":"deny","reason":r})
            }
            (Self::Cursor, HookEvent::PreInvocation, Some(r)) => {
                json!({"continue":false,"user_message":r})
            }
            (Self::Cursor, HookEvent::PreInvocation, None) => json!({"continue":true}),
            (Self::Claude, HookEvent::PreToolUse, Some(r)) => {
                json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":r}})
            }
            (Self::Cursor, HookEvent::PreToolUse, Some(r)) => {
                json!({"permission":"deny","user_message":r,"agent_message":r})
            }
            (Self::Cursor, HookEvent::PreToolUse, None) => json!({"permission":"allow"}),
            (Self::Claude, HookEvent::Stop, Some(r)) => json!({"decision":"block","reason":r}),
            (Self::Cursor, HookEvent::Stop, Some(r)) => json!({"followup_message":r}),
            (Self::Cursor, HookEvent::Stop, None) => json!({}),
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

pub(super) fn audit_root(dir: &Path) -> PathBuf {
    find_git_root(dir).unwrap_or_else(|| resolve_path(".", Some(dir)))
}

pub(super) fn require_audit(s: &mut SessionState, dir: &Path, trigger_path: &Path) {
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

static RUN_ID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bORCH-[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)*\b")
        .unwrap_or_else(|e| panic!("invalid run id regex: {e}"))
});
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
        } else if !ctx.call.direct_writes.is_empty() {
            "blocked_direct_edit"
        } else if !ctx.call.shell.shell_write_targets.is_empty()
            || !ctx.call.shell.shell_recursive_delete_targets.is_empty()
            || !ctx.call.shell.shell_recursive_write_targets.is_empty()
            || !ctx.call.shell.shell_link_sources.is_empty()
            || !ctx.call.shell.detected_worker_calls.is_empty()
        {
            "blocked_shell_edit"
        } else {
            "blocked_direct_edit"
        };
        if !ctx.id.is_empty() {
            let blocks_managed = raw
                || enforced
                || ctx.call.write_targets().any(|p| {
                    let c = classify_path(&p.to_string_lossy(), None, ctx.cfg, false);
                    c.enforced && !c.exempt
                });
            if let Err(e) = update_session(ctx.dir, ctx.id, |s| {
                if blocks_managed {
                    s.activity += 1;
                }
                if raw {
                    s.blocked_raw_worker += 1;
                } else {
                    s.blocked_edits += 1;
                }
                Ok(())
            }) {
                eprintln!("chain-home: warning: hook audit/state write failed: {e}");
            }
        }
        if let Err(e) = append_event(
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
        ) {
            eprintln!("chain-home: warning: hook audit/state write failed: {e}");
        }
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
        return host.decision(event, None);
    }
    host.context(event, &with_turn0(MANAGED_CONTEXT.to_owned()))
}

fn session_record_path(dir: &Path, id: &str) -> Option<PathBuf> {
    if id.is_empty()
        || id.len() > 200
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        || id == "."
        || id == ".."
    {
        return None;
    }
    Some(dir.join(format!("{id}.json")))
}

fn evaluate_stop_readonly(ctx: &HookContext<'_>, managed: bool) -> Option<&'static str> {
    if ctx.payload["stop_hook_active"].as_bool() == Some(true) {
        return None;
    }
    let path = session_record_path(&ctx.dir.join("sessions"), ctx.id)?;
    let mut state = std::fs::File::open(path)
        .ok()
        .and_then(|f| serde_json::from_reader::<_, SessionState>(f).ok())
        .unwrap_or_else(|| SessionState {
            conversation_id: ctx.id.into(),
            turn_started: now(),
            ..Default::default()
        });
    if !managed
        && state.activity == 0
        && !state.needs_audit
        && !state.pending_workers.iter().any(|p| p.mode == "write")
    {
        return None;
    }
    state.conversation_id = ctx.id.into();
    let events = match read_events(ctx.dir) {
        Ok(events) => events,
        Err(e) => {
            eprintln!("chain-home: warning: failed to read ledger events in stop fallback: {e}");
            Vec::new()
        }
    };
    sync_workers(&mut state, &events, now(), ctx.cfg);
    reconcile_audit_workdirs(&mut state, ctx.cfg);
    let text = response_text(ctx.payload).ok()?;
    let (_, reason) = stop_gate(&state, &events, &text)?;
    let max_retry = ctx.cfg.stop_gate_max_retry.min(1);
    if state.stop_retries >= max_retry {
        None
    } else {
        Some(reason)
    }
}

fn record_post(ctx: &HookContext<'_>, s: &mut SessionState, events: &[LedgerEvent]) {
    if !ctx.call.tool_id.is_empty() {
        if s.completed_tool_calls.contains(&ctx.call.tool_id) {
            return;
        }
        s.completed_tool_calls.push(ctx.call.tool_id.clone());
    }
    let success = !failed(ctx.payload);
    ctx.call.record(s, ctx.cfg);
    sync_workers(s, events, now(), ctx.cfg);
    ctx.call.record_checks(s, success);
    reconcile_audit_workdirs(s, ctx.cfg);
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
    let mut pending_block: Option<&'static str> = None;
    let res = update_session(ctx.dir, ctx.id, |s| {
        if !managed
            && s.activity == 0
            && !s.needs_audit
            && !s.pending_workers.iter().any(|p| p.mode == "write")
        {
            return Ok(host.decision(event, None));
        }
        s.conversation_id = ctx.id.into();
        let events = read_events(ctx.dir).unwrap_or_default();
        if event == HookEvent::PostToolUse {
            record_post(ctx, s, &events);
            return Ok(json!({}));
        }
        sync_workers(s, &events, now(), ctx.cfg);
        reconcile_audit_workdirs(s, ctx.cfg);
        let text = response_text(ctx.payload)?;
        if let Some((kind, reason)) = stop_gate(s, &events, &text) {
            let max_retry = ctx.cfg.stop_gate_max_retry.min(1);
            let exhausted = s.stop_retries >= max_retry;
            if !exhausted {
                pending_block = Some(reason);
                s.stop_retries += 1;
            }
            if let Err(e) = append_event(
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
            ) {
                eprintln!("chain-home: warning: hook audit/state write failed: {e}");
            }
            if !exhausted {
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
    });
    match res {
        Ok(val) => Ok(val),
        Err(e) if event == HookEvent::Stop => {
            if ctx.payload["stop_hook_active"].as_bool() == Some(true) {
                eprintln!(
                    "chain-home: warning: hook audit/state write failed (stop_hook_active=true, allowing stop): {e}"
                );
                return Ok(host.decision(event, None));
            }
            if let Some(reason) = pending_block.or_else(|| evaluate_stop_readonly(ctx, managed)) {
                eprintln!("chain-home: warning: hook audit/state write failed: {e}");
                return Ok(host.decision(event, Some(reason)));
            }
            Err(e)
        }
        Err(e) => Err(e),
    }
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
    if decision != host.decision(HookEvent::PreToolUse, None) {
        return Ok(decision);
    }
    let tool_input = ctx.payload["toolCall"]
        .get("args")
        .or_else(|| ctx.payload.get("tool_input"))
        .or_else(|| {
            (ctx.payload.get("command").is_some() || ctx.payload.get("file_path").is_some())
                .then_some(ctx.payload)
        })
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

fn check_pre_invocation_guards(
    host: Host,
    payload: &Value,
    cfg: &ChainHomeConfig,
    dir: &Path,
    id: &str,
    model: &str,
    base: &Path,
) -> Option<Value> {
    if cfg.prompt_guard.enabled {
        let categories = prompt_guard::scan_prompt(payload, &cfg.prompt_guard);
        if !categories.is_empty() {
            let reason = format!(
                "Sensitive prompt blocked (categories: {}). Remove secret values before retrying.",
                categories.join(", ")
            );
            if let Err(e) = append_event(
                dir,
                &LedgerEvent {
                    event: "blocked_sensitive_prompt".into(),
                    worker: WorkerRunSummary {
                        conversation_id: id.into(),
                        timestamp: now(),
                        ..Default::default()
                    },
                    detail: json!({"categories": categories}),
                },
            ) {
                eprintln!("chain-home: warning: hook audit/state write failed: {e}");
            }
            return Some(host.decision(HookEvent::PreInvocation, Some(&reason)));
        }
    }
    if !cfg.policy.repo_model_rules.is_empty() {
        let engine = field(payload, &["engine", "agent"]).unwrap_or(match host {
            Host::Claude => "claude",
            Host::Antigravity => "agy",
            _ => "",
        });
        let pool =
            field(payload, &["pool", "provider_pool", "providerPool"]).unwrap_or(match host {
                Host::Claude => "anthropic",
                _ => "",
            });
        let mode = field(payload, &["mode"])
            .or_else(|| {
                field(payload, &["permission_mode", "permissionMode"])
                    .filter(|m| m.trim().eq_ignore_ascii_case("plan"))
                    .map(|_| "readonly")
            })
            .unwrap_or("");
        if let Some(reason) = crate::policy::repo_rule_denies_engine(
            base,
            &cfg.policy.repo_model_rules,
            engine,
            pool,
            (!model.is_empty()).then_some(model),
            mode,
        ) {
            if let Err(e) = append_event(
                dir,
                &LedgerEvent {
                    event: "blocked_repo_model_policy".into(),
                    worker: WorkerRunSummary {
                        conversation_id: id.into(),
                        workdir: base.to_string_lossy().into_owned(),
                        timestamp: now(),
                        ..Default::default()
                    },
                    detail: json!({
                        "model": model,
                        "pool": pool,
                        "engine": engine,
                        "mode": mode,
                        "reason": reason
                    }),
                },
            ) {
                eprintln!("chain-home: warning: hook audit/state write failed: {e}");
            }
            return Some(host.decision(HookEvent::PreInvocation, Some(&reason)));
        }
    }
    None
}

fn guarded_config<'a>(
    cfg: &'a ChainHomeConfig,
    global: &ChainHomeConfig,
    dir: &Path,
) -> std::borrow::Cow<'a, ChainHomeConfig> {
    // Apply the same global boundaries to shell inspection and every write target,
    // and always protect Chain Home's own config, state, and receipt key paths.
    let mut guarded = std::borrow::Cow::Borrowed(cfg);
    for entry in &global.protected_paths {
        if !guarded.protected_paths.contains(entry) {
            guarded.to_mut().protected_paths.push(entry.clone());
        }
    }
    if global.prompt_guard.enabled && !guarded.prompt_guard.enabled {
        guarded.to_mut().prompt_guard.enabled = true;
    }
    for pattern in &global.prompt_guard.extra_patterns {
        if !guarded.prompt_guard.extra_patterns.contains(pattern) {
            guarded
                .to_mut()
                .prompt_guard
                .extra_patterns
                .push(pattern.clone());
        }
    }
    for rule in &global.policy.repo_model_rules {
        if !guarded.policy.repo_model_rules.contains(rule) {
            guarded.to_mut().policy.repo_model_rules.push(rule.clone());
        }
    }
    for own_path in [
        dir.to_path_buf(),
        state_dir_path(),
        config_dir_path(),
        crate::receipt::default_key_path(),
    ] {
        let path_str = own_path.to_string_lossy().into_owned();
        if !path_str.is_empty() {
            let entry = crate::config::ProtectedPathConfig {
                path: path_str,
                allow_exceptions: vec![],
            };
            if !guarded.protected_paths.contains(&entry) {
                guarded.to_mut().protected_paths.push(entry);
            }
        }
    }
    guarded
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
    let guarded = guarded_config(cfg, global, dir);
    let cfg = guarded.as_ref();
    let id = session_id(payload);
    let model = field(payload, &["model"]).unwrap_or("");
    if event == HookEvent::PreInvocation {
        if let Some(decision) =
            check_pre_invocation_guards(host, payload, cfg, dir, id, model, &base)
        {
            return Ok(decision);
        }
    }
    let watch_ctx = WatchContext {
        state_dir: dir,
        session_id: id,
        host: host.as_str(),
        model,
        base: &base,
        cfg,
    };
    if event == HookEvent::Stop {
        match check_stop_watch(host, payload, &watch_ctx) {
            Ok(Some(decision)) => return Ok(decision),
            Ok(None) => (),
            Err(e) => {
                eprintln!("chain-home: warning: deletion_watch stop check failed: {e}");
            }
        }
        let is_leaf = is_verified_leaf_worker(dir, Some(&base));
        if !is_leaf {
            match crate::bug_check::hook::on_stop(&watch_ctx, payload) {
                Ok(Some(reason)) => return Ok(host.decision(HookEvent::Stop, Some(&reason))),
                Ok(None) => (),
                Err(e) => {
                    eprintln!("chain-home: warning: bug_fix_gate stop check failed: {e}");
                }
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

fn recover_hook_panic(event: HookEvent, host: Host, payload: &Value) -> Value {
    let detected = host.detect(payload);
    if event == HookEvent::Stop && payload["stop_hook_active"].as_bool() == Some(true) {
        eprintln!(
            "chain-home: warning: stop hook panicked while stop_hook_active=true; allowing stop"
        );
        return detected.decision(event, None);
    }
    eprintln!("chain-home: warning: hook panicked; failing closed");
    detected.decision(event, Some("Chain Home 내부 오류로 안전 측 차단했습니다."))
}

pub fn run_hook(event: HookEvent, host: Host, payload: &Value) -> io::Result<Value> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let global = load_config(None)?;
        let config = match find_git_root(&workspace(payload)) {
            Some(repo) => load_config(Some(&repo))?,
            None => global.clone(),
        };
        let state_dir = state_dir_path();
        handle_hook_with_modes(event, host, payload, &config, &global, &state_dir, || {
            SessionModes::load_persistent(&config_dir_path(), &state_dir)
        })
    })) {
        Ok(result) => result,
        Err(_) => Ok(recover_hook_panic(event, host, payload)),
    }
}

#[cfg(test)]
mod tests;
