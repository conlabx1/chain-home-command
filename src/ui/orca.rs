use crate::{
    ledger::{epoch_seconds, parse_timestamp},
    runner,
    ui::workflows::{self, WorkflowChildSignal, WorkflowProgress},
};
use serde::Serialize;
use serde_json::Value;
use std::{
    cmp::Reverse,
    collections::BTreeMap,
    env, io,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(8);
const BOT_BUDGET: Duration = Duration::from_secs(8);

#[derive(Clone, Default, Serialize)]
pub(crate) struct OrcaSnapshot {
    pub(super) available: bool,
    #[serde(skip)]
    pub(super) items_at: Option<Instant>,
    worktrees: Vec<Worktree>,
    items: Vec<Item>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Worktree {
    #[serde(skip)]
    bot_home: bool,
    project: String,
    path: String,
    branch: String,
    bot: String,
    status: String,
    last_activity_at: i64,
    #[serde(rename = "linkedPR")]
    linked_pr: Option<PullRequest>,
    agents: Vec<Agent>,
}

#[derive(Clone, Serialize)]
struct PullRequest {
    number: u64,
    title: String,
    url: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Agent {
    pub(crate) address: String,
    pub(crate) interrupted: bool,
    pub(crate) idle_sec: u64,
    pub(crate) stalled: bool,
    pub(crate) wake_count: u32,
    pub(crate) wake_stage: String,
    pub(crate) escalated: bool,
    agent_type: String,
    state: String,
    title: String,
    tool_name: String,
    summary: String,
    started_at: i64,
    updated_at: i64,
    last_activity_at: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) working_mode: String,
    #[serde(skip)]
    workflow_child: Option<WorkflowChildSignal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) workflow: Option<WorkflowProgress>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    number: u64,
    title: String,
    status: String,
    bot_name: String,
    wait: String,
    question: String,
    dispatch_count: usize,
    updated_at: i64,
}

fn list(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

fn text(value: &Value, fields: &[&str]) -> String {
    fields
        .iter()
        .filter_map(|key| value[*key].as_str())
        .map(str::trim)
        .find(|s| !s.is_empty())
        .unwrap_or_default()
        .to_owned()
}

fn time(value: &Value) -> i64 {
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(parse_timestamp))
        .map(epoch_seconds)
        .unwrap_or_default()
}

fn first_time(value: &Value, fields: &[&str]) -> i64 {
    fields
        .iter()
        .map(|key| time(&value[*key]))
        .find(|&t| t != 0)
        .unwrap_or_default()
}

fn address(row: &Value) -> String {
    for key in [
        "address",
        "orchestrationAddress",
        "sessionAddress",
        "terminalHandle",
    ] {
        if let Some(value) = row[key].as_str().filter(|s| !s.is_empty()) {
            return value.to_owned();
        }
    }
    for (key, prefix) in [
        ("orcaSessionId", "orca_session_id:"),
        ("sessionId", "orca_session_id:"),
        ("dispatchId", "dispatch:"),
    ] {
        if let Some(value) = row[key].as_str().filter(|s| !s.is_empty()) {
            return format!("{prefix}{value}");
        }
    }
    String::new()
}

fn workflow_child(row: &Value) -> Option<WorkflowChildSignal> {
    list(&row["children"])
        .filter(|child| child["kind"] == "workflow")
        .map(|child| {
            let tool = text(&child["operation"], &["toolName"]);
            WorkflowChildSignal {
                description: text(child, &["description", "title", "name"]),
                state: text(child, &["state", "status"]),
                tool_name: if tool.is_empty() {
                    text(child, &["toolName"])
                } else {
                    tool
                },
                observed_at: first_time(child, &["observedAt", "updatedAt", "lastActivityAt"]),
            }
        })
        .max_by_key(|c| {
            (
                matches!(
                    c.state.to_ascii_lowercase().as_str(),
                    "" | "working" | "running"
                ),
                c.observed_at,
            )
        })
}

fn agent(row: &Value) -> Agent {
    let summary = text(row, &["lastAssistantMessage", "summary", "prompt"])
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    Agent {
        address: address(row),
        interrupted: row["interrupted"] == true || row["isInterrupted"] == true,
        idle_sec: 0,
        stalled: false,
        wake_count: 0,
        wake_stage: String::new(),
        escalated: false,
        agent_type: text(row, &["agentType"]),
        state: text(row, &["state"]),
        title: text(
            row,
            &["taskTitle", "title", "displayName", "conversationName"],
        ),
        tool_name: text(row, &["toolName"]),
        summary: summary.chars().take(240).collect(),
        started_at: first_time(row, &["stateStartedAt", "startedAt"]),
        updated_at: time(&row["updatedAt"]),
        last_activity_at: time(&row["lastActivityAt"]),
        working_mode: text(row, &["workingMode"]),
        workflow_child: workflow_child(row),
        workflow: None,
    }
}

fn pull_request(row: &Value) -> Option<PullRequest> {
    row.as_object()?;
    let url = row["url"]
        .as_str()
        .filter(|url| url.starts_with("https://") || url.starts_with("http://"))
        .map(str::to_owned);
    Some(PullRequest {
        number: row["number"].as_u64().unwrap_or_default(),
        title: text(row, &["title"]),
        url,
    })
}

fn worktree(row: &Value, all: bool) -> Option<Worktree> {
    if row["isArchived"] == true {
        return None;
    }
    let agents: Vec<_> = list(&row["agents"])
        .filter(|a| a.is_object())
        .map(agent)
        .collect();
    let working = agents.iter().any(|a| a.state == "working");
    if !all
        && row["workspaceKind"] != "git"
        && (!working
            || (row["botHome"] == true
                && !agents.iter().any(|a| is_valid_orca_address(&a.address))))
    {
        return None;
    }
    let branch = text(row, &["branch"]);
    let status = if working {
        "working".into()
    } else {
        text(row, &["status", "state"])
    };
    Some(Worktree {
        bot_home: row["botHome"] == true,
        project: text(row, &["project", "repo", "projectName", "repoName"]),
        path: text(row, &["path", "worktreePath", "workdir"]),
        branch: branch.strip_prefix("refs/heads/").unwrap_or(&branch).into(),
        bot: text(row, &["bot", "botName"]),
        status,
        last_activity_at: time(&row["lastActivityAt"]),
        linked_pr: pull_request(&row["linkedPR"]),
        agents,
    })
}

pub(crate) fn parse_worktrees(result: &Value) -> OrcaSnapshot {
    let mut worktrees: Vec<_> = list(&result["worktrees"])
        .filter_map(|row| worktree(row, false))
        .collect();
    worktrees.sort_by_key(|w| (w.status != "working", Reverse(w.last_activity_at)));
    OrcaSnapshot {
        available: result["worktrees"].is_array(),
        items_at: None,
        worktrees,
        items: Vec::new(),
    }
}

fn note(value: &Value, fields: &[&str]) -> String {
    value
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| text(value, fields))
}

fn rank(status: &str) -> u8 {
    match status {
        "needs_you" => 0,
        "in_progress" => 1,
        "waiting" => 2,
        "planned" => 3,
        _ => 4,
    }
}

impl OrcaSnapshot {
    pub(crate) fn working_worker_counts(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for tree in self.worktrees.iter().filter(|tree| !tree.bot_home) {
            for a in tree.agents.iter().filter(|a| a.state == "working") {
                if let Some(pool) =
                    crate::allocate::orca_pool(&a.agent_type, &a.title, &a.summary, &tree.branch)
                {
                    *counts.entry(pool.into()).or_default() += 1;
                }
            }
        }
        counts
    }

    pub(super) fn merge_items_from(&mut self, other: &OrcaSnapshot) {
        if self.items.is_empty() && !other.items.is_empty() {
            self.items = other.items.clone();
        }
    }

    pub(super) fn add_items(&mut self, results: impl Iterator<Item = Value>) {
        let mut items = BTreeMap::<u64, Item>::new();
        for result in results {
            let bot_name = text(&result, &["botName"]);
            for row in list(&result["items"]) {
                let Some(number) = row["number"].as_u64() else {
                    continue;
                };
                let updated_at = time(&row["updatedAt"]);
                if items
                    .get(&number)
                    .is_some_and(|old| old.updated_at >= updated_at)
                {
                    continue;
                }
                let item = Item {
                    number,
                    title: text(row, &["title"]),
                    status: text(row, &["status"]),
                    bot_name: bot_name.clone(),
                    wait: note(&row["wait"], &["note"]),
                    question: note(&row["question"], &["prompt", "ask"]),
                    dispatch_count: list(&row["links"])
                        .filter(|l| l["kind"] == "dispatch")
                        .count(),
                    updated_at,
                };
                items.insert(number, item);
            }
        }
        self.items = items.into_values().collect();
        self.items
            .sort_by_key(|i| (rank(&i.status), Reverse(i.number)));
    }
}

const ENVIRONMENT: &[&str] = &[
    "PATH",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "SYSTEMROOT",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "LANG",
    "XDG_CONFIG_HOME",
    "XDG_RUNTIME_DIR",
    "XDG_DATA_HOME",
];

pub(crate) fn query_cli(dir: &Path, args: &[&str], timeout: Duration) -> Option<Value> {
    let name = env::var_os("ORCA_CLI_COMMAND").unwrap_or_else(|| "orca".into());
    let binary = runner::executable(name.to_str()?, dir)?;
    let mut cmd = Command::new(binary);
    cmd.current_dir(dir)
        .args(args)
        .arg("--json")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd.env_clear().envs(env::vars_os().filter(|(key, _)| {
        let key = key.to_string_lossy().to_ascii_uppercase();
        key.starts_with("ORCA_") || ENVIRONMENT.contains(&key.as_str())
    }));
    runner::process_group(&mut cmd);
    let mut child = cmd.spawn().ok()?;
    let (code, bytes, _) = runner::collect_output(&mut child, None, Some(timeout)).ok()?;
    if code != 0 {
        return None;
    }
    let mut response: Value = serde_json::from_slice(&bytes).ok()?;
    if response["ok"] == false {
        return None;
    }
    if response["ok"] == true
        && response.get("result").is_none()
        && args.starts_with(&["orchestration", "send"])
    {
        return Some(response);
    }
    Some(response.get_mut("result")?.take())
}

fn bots(names: impl Iterator<Item = String>) -> Vec<String> {
    let mut distinct = Vec::new();
    for name in names {
        if !name.is_empty() && !distinct.contains(&name) {
            distinct.push(name);
            if distinct.len() == 6 {
                break;
            }
        }
    }
    distinct
}

pub(super) fn inspect_worktrees_only(workdir: &Path, disabled: bool) -> OrcaSnapshot {
    if disabled || self::disabled() {
        return OrcaSnapshot::default();
    }
    let args = ["worktree", "ps", "--since", "24h", "--limit", "40"];
    let Some(result) = query_cli(workdir, &args, TIMEOUT) else {
        return OrcaSnapshot::default();
    };
    parse_worktrees(&result)
}

pub(super) fn inspect(workdir: &Path, disabled: bool) -> OrcaSnapshot {
    let mut snapshot = inspect_worktrees_only(workdir, disabled);
    if !snapshot.available {
        return snapshot;
    }
    let start = Instant::now();
    let request = |args: &[&str]| {
        let left = BOT_BUDGET.checked_sub(start.elapsed())?;
        query_cli(workdir, args, left.min(TIMEOUT))
    };
    let mut names = bots(snapshot.worktrees.iter().map(|w| w.bot.clone()));
    if names.is_empty() {
        if let Some(result) = request(&["bot", "list"]) {
            let active = list(&result["bots"]).filter(|b| {
                b["paused"] != true && b["isPaused"] != true && b["status"] != "paused"
            });
            names = bots(active.map(|b| text(b, &["name", "botName"])));
        }
    }
    let results = names
        .iter()
        .filter_map(|name| request(&["bot", "item", "list", "--bot", name, "--limit", "15"]));
    snapshot.add_items(results);
    snapshot
}

#[derive(Debug, Default, Serialize)]
pub(crate) struct OrcaSession {
    pub address: String,
    pub agent_type: String,
    pub state: String,
    pub title: String,
    pub tool_name: String,
    pub project: String,
    #[serde(skip)]
    pub path: String,
    pub branch: String,
    pub bot: String,
    pub bot_home: bool,
    pub interrupted: bool,
    pub started_at: i64,
    pub updated_at: i64,
    pub last_activity_at: i64,
    pub summary: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub working_mode: String,
    #[serde(skip)]
    pub workflow_child: Option<WorkflowChildSignal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow: Option<WorkflowProgress>,
}

impl OrcaSession {
    pub(crate) fn progress(&self) -> i64 {
        let wf = self.workflow.as_ref().map_or(0, |w| w.last_activity_at);
        self.updated_at
            .max(self.last_activity_at)
            .max(self.started_at)
            .max(wf)
    }
}

pub(crate) fn parse_sessions(result: &Value) -> Vec<OrcaSession> {
    let mut sessions = Vec::new();
    for row in list(&result["worktrees"]) {
        let Some(tree) = worktree(row, true) else {
            continue;
        };
        for a in tree.agents {
            sessions.push(OrcaSession {
                address: a.address,
                agent_type: a.agent_type,
                state: a.state,
                title: a.title,
                tool_name: a.tool_name,
                project: tree.project.clone(),
                path: tree.path.clone(),
                branch: tree.branch.clone(),
                bot: tree.bot.clone(),
                bot_home: tree.bot_home,
                interrupted: a.interrupted,
                started_at: a.started_at,
                updated_at: a.updated_at,
                last_activity_at: a.last_activity_at,
                summary: a.summary,
                working_mode: a.working_mode,
                workflow_child: a.workflow_child,
                workflow: a.workflow,
            });
        }
    }
    sessions
}

pub(crate) fn disabled() -> bool {
    env::var("CHAIN_HOME_DISABLE_ORCA_PROBE").as_deref() == Ok("1")
}

pub(crate) fn inspect_sessions(workdir: &Path, disabled: bool) -> Option<Vec<OrcaSession>> {
    if disabled || self::disabled() {
        return None;
    }
    let result = query_cli(
        workdir,
        &["worktree", "ps", "--since", "24h", "--limit", "40"],
        TIMEOUT,
    )?;
    result["worktrees"].as_array()?;
    Some(parse_sessions(&result))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct WakeReceipt {
    pub interrupted: Option<bool>,
    pub delivery: String,
    pub note: String,
}

pub(crate) fn sanitize_receipt_text(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if matches!(c, '\r' | '\n' | '\t') {
                ' '
            } else {
                c
            }
        })
        .filter(|&c| {
            !c.is_control()
                && !matches!(c,
            '\u{034F}' | '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' |
            '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}')
        })
        .collect();
    cleaned
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max_chars)
        .collect()
}

pub(crate) fn parse_wake_receipt(value: &Value) -> WakeReceipt {
    let interrupted = value["interrupted"]
        .as_bool()
        .or_else(|| value["interruptDelivered"].as_bool());
    let delivery = sanitize_receipt_text(&text(value, &["delivery", "deliveryMode", "status"]), 64);
    let note = sanitize_receipt_text(&text(value, &["warning", "note", "message"]), 200);
    WakeReceipt {
        interrupted,
        delivery,
        note,
    }
}

pub(crate) fn is_valid_orca_address(address: &str) -> bool {
    address == address.trim()
        && (8..=128).contains(&address.len())
        && address
            .strip_prefix("orca_session_id:")
            .or_else(|| address.strip_prefix("dispatch:"))
            .or_else(|| address.strip_prefix("term_"))
            .is_some_and(|id| {
                !id.is_empty()
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            })
}

pub(crate) fn send_wake(
    workdir: &Path,
    to: &str,
    msg_type: &str,
    interrupt: bool,
    priority: &str,
    subject: &str,
    body: &str,
) -> io::Result<WakeReceipt> {
    let bot = to.strip_prefix("bot:").is_some_and(|name| {
        !name.trim().is_empty()
            && !name.trim_start().starts_with('-')
            && !name.bytes().any(|b| b.is_ascii_control())
    });
    if (!bot && !is_valid_orca_address(to))
        || !matches!(msg_type, "question" | "handoff" | "escalation")
        || !matches!(priority, "normal" | "high" | "urgent")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Orca wake parameters",
        ));
    }
    if disabled() {
        return Err(io::Error::other("Orca disabled"));
    }
    let mut args = vec![
        "orchestration",
        "send",
        "--to",
        to,
        "--type",
        msg_type,
        "--priority",
        priority,
        "--subject",
        subject,
        "--body",
        body,
    ];
    if interrupt {
        args.push("--interrupt");
    }
    let response = query_cli(workdir, &args, Duration::from_secs(10))
        .ok_or_else(|| io::Error::other("Orca CLI unavailable or wake delivery failed"))?;
    Ok(parse_wake_receipt(&response))
}

pub(crate) fn annotate_session_workflows(
    sessions: &mut [OrcaSession],
    claude_home: &Path,
    now_ts: i64,
) {
    let mut by_path: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, s) in sessions.iter().enumerate() {
        if s.agent_type.eq_ignore_ascii_case("claude") {
            by_path.entry(s.path.clone()).or_default().push(idx);
        }
    }
    for (path, indices) in by_path {
        let has_child = indices
            .iter()
            .any(|&i| sessions[i].workflow_child.is_some());
        let local = workflows::discover_workflow(claude_home, &path, now_ts, has_child);
        if has_child {
            for idx in indices {
                if let Some(child) = sessions[idx].workflow_child.as_ref() {
                    sessions[idx].workflow =
                        Some(workflows::merge_with_child(local.clone(), child, now_ts));
                }
            }
        } else if let Some(wf) = local {
            if let Some(&target) = indices
                .iter()
                .filter(|&&i| sessions[i].state == "working")
                .max_by_key(|&&i| {
                    let s = &sessions[i];
                    s.updated_at.max(s.last_activity_at).max(s.started_at)
                })
            {
                sessions[target].workflow = Some(wf);
            }
        }
    }
}

impl OrcaSnapshot {
    pub(crate) fn annotate_workflows(&mut self, claude_home: &Path, now_ts: i64) {
        for tree in &mut self.worktrees {
            let claude_indices: Vec<usize> = tree
                .agents
                .iter()
                .enumerate()
                .filter(|(_, a)| a.agent_type.eq_ignore_ascii_case("claude"))
                .map(|(i, _)| i)
                .collect();
            if claude_indices.is_empty() {
                continue;
            }
            let has_child = claude_indices
                .iter()
                .any(|&i| tree.agents[i].workflow_child.is_some());
            let local = workflows::discover_workflow(claude_home, &tree.path, now_ts, has_child);
            if has_child {
                for idx in claude_indices {
                    if let Some(child) = tree.agents[idx].workflow_child.as_ref() {
                        tree.agents[idx].workflow =
                            Some(workflows::merge_with_child(local.clone(), child, now_ts));
                    }
                }
            } else if let Some(wf) = local {
                if let Some(&target) = claude_indices
                    .iter()
                    .filter(|&&i| tree.agents[i].state == "working")
                    .max_by_key(|&&i| {
                        let a = &tree.agents[i];
                        a.updated_at.max(a.last_activity_at).max(a.started_at)
                    })
                {
                    tree.agents[target].workflow = Some(wf);
                }
            }
        }
    }

    pub(super) fn annotate_watchdog(
        &mut self,
        store: &crate::watchdog::WatchdogStore,
        stall_timeout_sec: u64,
        now_ts: i64,
    ) {
        for a in self
            .worktrees
            .iter_mut()
            .flat_map(|w| &mut w.agents)
            .filter(|a| a.state == "working")
        {
            let wf = a.workflow.as_ref().map_or(0, |w| w.last_activity_at);
            let progress = a
                .updated_at
                .max(a.last_activity_at)
                .max(a.started_at)
                .max(wf);
            a.idle_sec = crate::watchdog::elapsed(now_ts, progress);
            a.stalled = stall_timeout_sec > 0 && a.idle_sec >= stall_timeout_sec;
            if let Some(state) = store
                .sessions
                .get(&a.address)
                .filter(|s| progress <= s.last_observed_progress_at)
            {
                a.wake_count = state.wake_count;
                a.wake_stage = state.last_stage.clone();
                a.escalated = state.escalated;
            }
        }
    }
    pub(super) fn stalled_count(&self) -> usize {
        self.worktrees
            .iter()
            .flat_map(|w| &w.agents)
            .filter(|a| a.stalled)
            .count()
    }
}
