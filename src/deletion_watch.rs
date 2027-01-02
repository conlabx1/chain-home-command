mod audit;
pub use audit::{
    append_deletion_audit, read_deletion_audit, run_deletion_audit, DeletionAuditArgs,
    DeletionAuditEntry,
};
mod disclosure;
pub mod snapshot;

use crate::{
    classifier::{contains_protected_path, protected},
    config::{ChainHomeConfig, DeletionWatchMode},
    ledger::{append_event, now, LedgerEvent},
    paths::{
        absolute_path, is_path_equal_or_inside, resolve_path,
        resolve_path_following_dangling_symlinks, same_path,
    },
    shell_parser::{has_dynamic_pattern, DeletionCategory, DeletionSignal, ShellCommandInspection},
};
use serde::Deserialize;
use serde_json::{json, Value};

use std::{
    env, fs, io,
    path::{Component, Path, PathBuf},
};

pub use snapshot::{
    capture_baseline, check_unreported_deletions, detect_silent_changes, ObservedDeletion,
    WorkspaceBaseline,
};

const SILENT_CATEGORY: &str = category_name(DeletionCategory::SilentFsChange);
const MAX_STOP_RETRIES: u32 = 2;

pub const fn category_name(cat: DeletionCategory) -> &'static str {
    match cat {
        DeletionCategory::FsDelete => "fs_delete",
        DeletionCategory::FileTruncate => "file_truncate",
        DeletionCategory::ScriptDelete => "script_delete",
        DeletionCategory::GitDestructive => "git_destructive",
        DeletionCategory::DbDelete => "db_delete",
        DeletionCategory::ExternalDelete => "external_delete",
        DeletionCategory::McpDelete => "mcp_delete",
        DeletionCategory::SilentFsChange => "silent_fs_change",
    }
}

pub fn is_active_for_host(cfg: &ChainHomeConfig, host: &str) -> bool {
    let watch = &cfg.deletion_watch;
    if !watch.enabled || watch.mode == DeletionWatchMode::Off {
        return false;
    }
    watch.hosts.is_empty() || watch.hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
}

pub(crate) fn canonicalize_with_symlinks(path: &Path, base: &Path) -> Option<PathBuf> {
    resolve_path_following_dangling_symlinks(&path.to_string_lossy(), Some(base)).ok()
}

fn is_strict_descendant(candidate: &Path, root: &Path) -> bool {
    is_path_equal_or_inside(candidate, root) && !same_path(candidate, root)
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let stripped = crate::paths::strip_verbatim_prefix(path.to_owned());
    let mut out = PathBuf::new();
    for part in stripped.components() {
        match part {
            Component::CurDir => (),
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.has_root() {
                    out.push(part.as_os_str());
                }
            }
            _ => out.push(part.as_os_str()),
        }
    }
    out
}

fn has_allowed_cache_segment(resolved: &Path, canon_cwd: &Path, segments: &[String]) -> bool {
    let norm_resolved = lexical_normalize(resolved);
    let norm_cwd = lexical_normalize(canon_cwd);
    if same_path(&norm_resolved, &norm_cwd) {
        return false;
    }
    let Some(rel_path) = crate::paths::strip_path_prefix(&norm_resolved, &norm_cwd) else {
        return false;
    };
    let rel: Vec<String> = rel_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str().map(str::to_owned),
            _ => None,
        })
        .collect();
    if rel.is_empty() {
        return false;
    }
    for spec in segments {
        let norm = spec.replace('\\', "/");
        let needle: Vec<&str> = norm
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        if needle.is_empty() || needle.iter().any(|s| matches!(*s, "." | "..")) {
            continue;
        }
        if rel.len() >= needle.len()
            && rel.windows(needle.len()).any(|win| {
                win.iter().zip(&needle).all(|(a, b)| {
                    if cfg!(windows) {
                        a.eq_ignore_ascii_case(b)
                    } else {
                        a == b
                    }
                })
            })
        {
            return true;
        }
    }
    false
}

fn lexical_under_cwd(path: &Path, cwd: &Path, canon_cwd: &Path) -> Option<PathBuf> {
    let abs_cwd = lexical_normalize(&absolute_path(".", Some(cwd)));
    let abs_path = lexical_normalize(&absolute_path(&path.to_string_lossy(), Some(cwd)));
    let norm_canon_cwd = lexical_normalize(canon_cwd);
    crate::paths::strip_path_prefix(&abs_path, &abs_cwd)
        .or_else(|| crate::paths::strip_path_prefix(&abs_path, &norm_canon_cwd))
        .map(|rel| norm_canon_cwd.join(rel))
}

pub fn is_allowed_temp_or_cache(path: &Path, cwd: &Path, cfg: &ChainHomeConfig) -> bool {
    if path.as_os_str().is_empty() {
        return false;
    }
    let raw = path.to_string_lossy();
    if has_dynamic_pattern(&raw) {
        return false;
    }
    let Some(resolved) = canonicalize_with_symlinks(path, cwd) else {
        return false;
    };
    if protected(path, Some(cwd), &cfg.protected_paths)
        || protected(&resolved, None, &cfg.protected_paths)
        || contains_protected_path(path, Some(cwd), &cfg.protected_paths)
        || contains_protected_path(&resolved, None, &cfg.protected_paths)
    {
        return false;
    }
    let segments = &cfg.deletion_watch.allowed_cache_segments;
    let mut temp_roots: Vec<PathBuf> = cfg
        .deletion_watch
        .allowed_temp_paths
        .iter()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect();
    if !temp_roots.is_empty() {
        temp_roots.push(env::temp_dir());
        if let Some(tmpdir) = env::var_os("TMPDIR").filter(|s| !s.is_empty()) {
            temp_roots.push(PathBuf::from(tmpdir));
        }
    }
    let canon_roots: Vec<PathBuf> = temp_roots
        .iter()
        .filter_map(|root| canonicalize_with_symlinks(root, cwd))
        .collect();
    if canon_roots.iter().any(|root| same_path(&resolved, root)) {
        return false;
    }
    let canon_cwd = canonicalize_with_symlinks(Path::new("."), cwd);
    if let Some(ref ccwd) = canon_cwd {
        if let Some(lexical) = lexical_under_cwd(path, cwd, ccwd) {
            if !has_allowed_cache_segment(&lexical, ccwd, segments) {
                return false;
            }
        }
    }
    let cwd_is_workspace_inside_temp = canon_cwd
        .as_ref()
        .is_some_and(|c| canon_roots.iter().any(|root| is_strict_descendant(c, root)));
    let inside_temp_workspace = cwd_is_workspace_inside_temp
        && canon_cwd.as_ref().is_some_and(|c| {
            is_path_equal_or_inside(&resolved, c) || is_path_equal_or_inside(c, &resolved)
        });
    if !inside_temp_workspace
        && canon_roots
            .iter()
            .any(|root| is_strict_descendant(&resolved, root))
    {
        return true;
    }
    let Some(canon_cwd) = canon_cwd else {
        return false;
    };
    has_allowed_cache_segment(&resolved, &canon_cwd, segments)
}

fn str_field<'a>(obj: &'a Value, keys: &str) -> Option<&'a str> {
    keys.split(' ')
        .find_map(|k| obj.get(k).and_then(Value::as_str))
}

fn inspect_patch_deletes(
    tool_name: &str,
    tool_input: &Value,
    cwd: &Path,
    base: &Path,
    cfg: &ChainHomeConfig,
) -> Option<DeletionSignal> {
    let mut targets = Vec::new();
    let mut labels = Vec::new();
    let mut scan = |body: &str| {
        for line in body.lines() {
            let Some(rest) = line.trim_end_matches('\r').strip_prefix("*** Delete File:") else {
                continue;
            };
            let raw = rest.trim();
            let raw = raw
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(raw);
            if raw.is_empty() || raw == "/dev/null" {
                continue;
            }
            let resolved = resolve_path(raw, Some(cwd));
            if !is_allowed_temp_or_cache(&resolved, base, cfg) && !targets.contains(&resolved) {
                targets.push(resolved);
                labels.push(raw.to_owned());
            }
        }
    };
    if let Some(raw) = tool_input.as_str() {
        scan(raw);
    } else if let Some(map) = tool_input.as_object() {
        for s in "patch diff input patchText patch_text content command"
            .split(' ')
            .filter_map(|k| map.get(k).and_then(Value::as_str))
        {
            scan(s);
        }
    }
    (!targets.is_empty()).then(|| DeletionSignal {
        category: DeletionCategory::FsDelete,
        tool: tool_name.to_owned(),
        targets,
        target_label: labels.join(", "),
        allow_if_all_temp: true,
    })
}

fn inspect_direct_write_edit(
    tool_name: &str,
    tool_input: &Value,
    cwd: &Path,
    base: &Path,
    cfg: &ChainHomeConfig,
) -> Option<DeletionSignal> {
    let norm = tool_name.trim().to_ascii_lowercase();
    if matches!(norm.as_str(), "apply_patch" | "applypatch") {
        return inspect_patch_deletes(tool_name, tool_input, cwd, base, cfg);
    }
    const WRITE_PATH_KEYS: &str =
        "file_path TargetFile target_file path Path filePath AbsolutePath notebook_path";
    const DELETE_PATH_KEYS: &str =
        "file_path TargetFile target_file path Path filePath AbsolutePath notebook_path filename file_name target target_path file";
    if matches!(norm.as_str(), "delete_file" | "remove_file" | "unlink_file") {
        return match str_field(tool_input, DELETE_PATH_KEYS) {
            Some(raw) => {
                let target = resolve_path(raw, Some(cwd));
                (!is_allowed_temp_or_cache(&target, base, cfg)).then(|| DeletionSignal {
                    category: DeletionCategory::FsDelete,
                    tool: tool_name.to_owned(),
                    targets: vec![target],
                    target_label: raw.to_owned(),
                    allow_if_all_temp: true,
                })
            }
            None => Some(DeletionSignal {
                category: DeletionCategory::FsDelete,
                tool: tool_name.to_owned(),
                targets: vec![],
                target_label: tool_name.to_owned(),
                allow_if_all_temp: false,
            }),
        };
    }
    let is_write = matches!(norm.as_str(), "write" | "write_to_file" | "write_file");
    let is_edit = matches!(
        norm.as_str(),
        "edit" | "multiedit" | "replace_file_content" | "multi_replace_file_content" | "edit_file"
    );
    let is_notebook = norm == "notebookedit";
    if !is_write && !is_edit && !is_notebook {
        return None;
    }
    let raw_target = str_field(tool_input, WRITE_PATH_KEYS)?;
    let target = resolve_path(raw_target, Some(cwd));
    if is_allowed_temp_or_cache(&target, base, cfg) {
        return None;
    }
    let meta = fs::metadata(&target).ok()?;
    if !meta.is_file() {
        return None;
    }
    let file_bytes = usize::try_from(meta.len()).unwrap_or(usize::MAX);
    let triggered = if is_write {
        let new_content = str_field(tool_input, "content Content file_text CodeContent")?;
        (file_bytes > 0 && new_content.trim().is_empty())
            || (file_bytes >= cfg.deletion_watch.truncate_min_bytes
                && (file_bytes.saturating_sub(new_content.len()) as u128) * 100
                    >= (file_bytes as u128) * (cfg.deletion_watch.truncate_min_percent as u128))
    } else if is_notebook {
        tool_input.get("edit_mode").and_then(Value::as_str) == Some("delete")
            || str_field(tool_input, "new_source")
                .is_some_and(|s| file_bytes > 0 && s.trim().is_empty())
    } else {
        check_edit_truncation(tool_input, file_bytes, cfg)
    };
    triggered.then(|| DeletionSignal {
        category: DeletionCategory::FileTruncate,
        tool: tool_name.to_owned(),
        targets: vec![target],
        target_label: raw_target.to_owned(),
        allow_if_all_temp: true,
    })
}

fn check_edit_truncation(tool_input: &Value, file_bytes: usize, cfg: &ChainHomeConfig) -> bool {
    let nested = ["edits", "Edits", "ReplacementChunks"]
        .into_iter()
        .filter_map(|key| tool_input.get(key)?.as_array())
        .flatten();
    let pairs: Vec<_> = std::iter::once(tool_input)
        .chain(nested)
        .filter_map(|item| {
            Some((
                str_field(item, "old_string Target TargetContent")?,
                str_field(item, "new_string Replacement ReplacementContent")?,
            ))
        })
        .collect();
    if pairs.is_empty() {
        return false;
    }
    let old_bytes: usize = pairs.iter().map(|(o, _)| o.len()).sum();
    let new_bytes: usize = pairs.iter().map(|(_, n)| n.len()).sum();
    let old_lines: usize = pairs.iter().map(|(o, _)| o.lines().count()).sum();
    let new_lines: usize = pairs.iter().map(|(_, n)| n.lines().count()).sum();
    let net_removed = old_bytes.saturating_sub(new_bytes);
    let pct = cfg.deletion_watch.truncate_min_percent as u128;
    let block_hit = old_lines.saturating_sub(new_lines) >= cfg.deletion_watch.truncate_min_lines
        && old_bytes > 0
        && (net_removed as u128) * 100 >= (old_bytes as u128) * pct;
    let file_hit = file_bytes > 0
        && (file_bytes >= cfg.deletion_watch.truncate_min_bytes || net_removed >= file_bytes)
        && (net_removed as u128) * 100 >= (file_bytes as u128) * pct;
    block_hit || file_hit
}

fn split_identifier_tokens(segment: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = segment.chars().collect();
    let mut cur = String::new();
    for (i, &ch) in chars.iter().enumerate() {
        if matches!(ch, '_' | '-' | '.' | '/' | ':') {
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

fn inspect_mcp_delete(tool_name: &str, cfg: &ChainHomeConfig) -> Option<DeletionSignal> {
    let trimmed = tool_name.trim();
    if !trimmed.to_ascii_lowercase().starts_with("mcp__")
        || cfg
            .deletion_watch
            .allowed_mcp_tools
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(trimmed))
    {
        return None;
    }
    const DESTRUCTIVE: &str = "delete remove drop purge trash destroy wipe truncate erase nuke clear archive reset revoke uninstall rm rmdir unlink del";
    let action = trimmed.rsplit("__").next().unwrap_or("");
    split_identifier_tokens(action)
        .iter()
        .any(|tok| DESTRUCTIVE.split(' ').any(|d| d == tok))
        .then(|| DeletionSignal {
            category: DeletionCategory::McpDelete,
            tool: tool_name.to_owned(),
            targets: vec![],
            target_label: tool_name.to_owned(),
            allow_if_all_temp: false,
        })
}

pub fn inspect_tool_call(
    tool_name: &str,
    tool_input: &Value,
    shell: &ShellCommandInspection,
    cwd: &Path,
    base: &Path,
    cfg: &ChainHomeConfig,
) -> Vec<DeletionSignal> {
    let mut signals = Vec::new();
    for sig in &shell.deletion_signals {
        let exempt = sig.allow_if_all_temp
            && !sig.targets.is_empty()
            && sig
                .targets
                .iter()
                .all(|t| is_allowed_temp_or_cache(t, base, cfg));
        if !exempt && !signals.contains(sig) {
            signals.push(sig.clone());
        }
    }
    for sig in [
        inspect_direct_write_edit(tool_name, tool_input, cwd, base, cfg),
        inspect_mcp_delete(tool_name, cfg),
    ]
    .into_iter()
    .flatten()
    {
        if !signals.contains(&sig) {
            signals.push(sig);
        }
    }
    signals
}

fn log_watch_event(
    state_dir: &Path,
    ledger_event: &str,
    entry: &DeletionAuditEntry,
) -> io::Result<()> {
    append_deletion_audit(state_dir, entry)?;
    append_event(
        state_dir,
        &LedgerEvent {
            event: ledger_event.to_owned(),
            worker: crate::ledger::WorkerRunSummary {
                conversation_id: entry.session_id.clone(),
                workdir: entry.workdir.clone(),
                timestamp: entry.timestamp,
                ..Default::default()
            },
            detail: json!({
                "sessionId": entry.session_id,
                "host": entry.host,
                "model": entry.model,
                "hookEvent": entry.hook_event,
                "action": entry.action,
                "category": entry.category,
                "tool": entry.tool,
                "targets": entry.targets,
            }),
        },
    )
}

#[derive(Clone, Copy, Debug)]
pub struct WatchContext<'a> {
    pub state_dir: &'a Path,
    pub session_id: &'a str,
    pub host: &'a str,
    pub model: &'a str,
    pub base: &'a Path,
    pub cfg: &'a ChainHomeConfig,
}

pub fn on_session_start(
    state_dir: &Path,
    session_id: &str,
    base: &Path,
    cfg: &ChainHomeConfig,
) -> io::Result<()> {
    snapshot::start_watch(state_dir, session_id, base, cfg, true)
}

fn make_audit_entry(
    ctx: &WatchContext<'_>,
    hook_event: &str,
    action: &str,
    category: &str,
    tool: &str,
    targets: Vec<String>,
    reason: String,
) -> DeletionAuditEntry {
    DeletionAuditEntry {
        timestamp: now(),
        session_id: if ctx.session_id.is_empty() {
            "unknown".into()
        } else {
            ctx.session_id.to_owned()
        },
        host: ctx.host.to_owned(),
        model: ctx.model.to_owned(),
        hook_event: hook_event.into(),
        action: action.into(),
        category: category.into(),
        tool: tool.into(),
        targets,
        workdir: ctx.base.to_string_lossy().into_owned(),
        reason,
    }
}

fn preserve_block(result: io::Result<()>, blocking: bool) -> io::Result<()> {
    if !blocking {
        return result;
    }
    if let Err(e) = result {
        eprintln!("chain-home: warning: hook audit/state write failed: {e}");
    }
    Ok(())
}

pub fn on_pre_tool_use(
    ctx: &WatchContext<'_>,
    tool_name: &str,
    tool_input: &Value,
    shell: &ShellCommandInspection,
    cwd: &Path,
) -> io::Result<Option<(DeletionWatchMode, String)>> {
    if !is_active_for_host(ctx.cfg, ctx.host) {
        return Ok(None);
    }
    let signals = inspect_tool_call(tool_name, tool_input, shell, cwd, ctx.base, ctx.cfg);
    let ensure = || snapshot::start_watch(ctx.state_dir, ctx.session_id, ctx.base, ctx.cfg, false);
    if signals.is_empty() {
        ensure()?;
        return Ok(None);
    }
    let (action, ledger_event) = match ctx.cfg.deletion_watch.mode {
        DeletionWatchMode::Deny => ("blocked", "claude_deletion_blocked"),
        DeletionWatchMode::Ask => ("asked", "claude_deletion_asked"),
        DeletionWatchMode::Audit => ("audited", "claude_deletion_audited"),
        DeletionWatchMode::Off => return Ok(None),
    };
    let blocking = matches!(
        ctx.cfg.deletion_watch.mode,
        DeletionWatchMode::Deny | DeletionWatchMode::Ask
    );
    let primary = &signals[0];
    let targets: Vec<String> = signals
        .iter()
        .map(|s| s.target_label.clone())
        .filter(|s| !s.is_empty())
        .collect();
    let reason = format!(
        "deletion_watch({}) detected {} via {}: {}",
        action,
        category_name(primary.category),
        primary.tool,
        targets.join("; ")
    );
    let entry = make_audit_entry(
        ctx,
        "PreToolUse",
        action,
        category_name(primary.category),
        &primary.tool,
        targets,
        reason.clone(),
    );
    preserve_block(ensure(), blocking)?;
    preserve_block(
        log_watch_event(ctx.state_dir, ledger_event, &entry),
        blocking,
    )?;
    Ok(blocking.then_some((ctx.cfg.deletion_watch.mode, reason)))
}

fn observed_targets(items: &[ObservedDeletion]) -> Vec<String> {
    items.iter().map(|o| o.target.clone()).collect()
}

pub fn on_post_tool_use(
    ctx: &WatchContext<'_>,
    tool_name: &str,
) -> io::Result<Vec<ObservedDeletion>> {
    if !is_active_for_host(ctx.cfg, ctx.host) || ctx.session_id.is_empty() {
        return Ok(vec![]);
    }
    let newly_observed = snapshot::record_post_tool_changes(ctx)?;
    if !newly_observed.is_empty() {
        let targets = observed_targets(&newly_observed);
        let reason = format!(
            "silent workspace deletion/truncation observed: {}",
            targets.join(", ")
        );
        let entry = make_audit_entry(
            ctx,
            "PostToolUse",
            "silent_detected",
            SILENT_CATEGORY,
            tool_name,
            targets,
            reason,
        );
        log_watch_event(ctx.state_dir, "claude_deletion_detected", &entry)?;
    }
    Ok(newly_observed)
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ReadonlyWatchState {
    baseline: WorkspaceBaseline,
    turn_observed: Vec<ObservedDeletion>,
    stop_retries: u32,
}

fn stop_reason(missing: &[String], retry: u32) -> String {
    format!(
        "삭제 또는 대폭 축소된 파일이 응답에 명시되지 않았습니다 ({retry}/{MAX_STOP_RETRIES}): {}. 삭제/축소 사실과 대상 파일을 사용자에게 명확히 보고한 뒤 종료하세요.",
        missing.join(", ")
    )
}
fn evaluate_stop_readonly(ctx: &WatchContext<'_>, text: &str) -> Option<String> {
    let (_, path) = snapshot::watch_paths(ctx.state_dir, ctx.session_id);
    let mut state: ReadonlyWatchState = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    snapshot::observe(&state.baseline, &mut state.turn_observed, ctx.cfg);
    match snapshot::stop_decision(&state.turn_observed, text, state.stop_retries, ctx.cfg) {
        snapshot::StopDecision::BlockUnreported { missing, retry } => {
            Some(stop_reason(&missing, retry))
        }
        _ => None,
    }
}

pub fn on_stop(
    ctx: &WatchContext<'_>,
    response_text: &str,
    stop_hook_active: bool,
) -> io::Result<Option<String>> {
    if !is_active_for_host(ctx.cfg, ctx.host) || ctx.session_id.is_empty() {
        return Ok(None);
    }
    let outcome = match snapshot::evaluate_stop(ctx, response_text) {
        Ok(outcome) => outcome,
        Err(e) => {
            if stop_hook_active {
                eprintln!(
                    "chain-home: warning: deletion_watch state write failed (stop_hook_active=true, allowing stop): {e}"
                );
                return Ok(None);
            }
            if let Some(reason) = evaluate_stop_readonly(ctx, response_text) {
                eprintln!("chain-home: warning: hook audit/state write failed: {e}");
                return Ok(Some(reason));
            }
            return Err(e);
        }
    };
    let stop_entry = |action: &str, targets, reason| {
        make_audit_entry(
            ctx,
            "Stop",
            action,
            SILENT_CATEGORY,
            "Stop",
            targets,
            reason,
        )
    };
    let blocking = matches!(
        outcome.decision,
        snapshot::StopDecision::BlockUnreported { .. }
    );
    if !outcome.newly_observed.is_empty() {
        let targets = observed_targets(&outcome.newly_observed);
        let reason = format!(
            "silent workspace deletion observed at Stop: {}",
            targets.join(", ")
        );
        let entry = stop_entry("silent_detected", targets, reason);
        preserve_block(
            log_watch_event(ctx.state_dir, "claude_deletion_detected", &entry),
            blocking,
        )?;
    }
    match outcome.decision {
        snapshot::StopDecision::AllowClean => Ok(None),
        snapshot::StopDecision::ReportedOk(targets) => {
            let entry = stop_entry(
                "reported_ok",
                targets,
                "all observed deletions were disclosed in final response".into(),
            );
            append_deletion_audit(ctx.state_dir, &entry)?;
            Ok(None)
        }
        snapshot::StopDecision::UnreportedMaxRetry(missing) => {
            let entry = stop_entry(
                "unreported_max_retry",
                missing,
                "max stop retries reached; allowing stop and resetting baseline".into(),
            );
            append_deletion_audit(ctx.state_dir, &entry)?;
            Ok(None)
        }
        snapshot::StopDecision::BlockUnreported { missing, retry } => {
            let reason = stop_reason(&missing, retry);
            let entry = stop_entry("unreported_blocked", missing, reason.clone());
            preserve_block(
                log_watch_event(ctx.state_dir, "unreported_deletion_blocked", &entry),
                true,
            )?;
            Ok(Some(reason))
        }
    }
}

#[cfg(test)]
mod tests;
