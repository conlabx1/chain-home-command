use crate::{
    ledger::{epoch_seconds, parse_timestamp},
    runner,
};
use serde::Serialize;
use serde_json::Value;
use std::{
    cmp::Reverse,
    collections::BTreeMap,
    env,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(4);
const BOT_BUDGET: Duration = Duration::from_secs(5);

#[derive(Clone, Default, Serialize)]
pub(super) struct OrcaSnapshot {
    available: bool,
    worktrees: Vec<Worktree>,
    items: Vec<Item>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Worktree {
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
    agent_type: String,
    state: String,
    title: String,
    tool_name: String,
    summary: String,
    started_at: i64,
    updated_at: i64,
    last_activity_at: i64,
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

fn agent(row: &Value) -> Agent {
    let summary = text(row, &["lastAssistantMessage", "prompt"])
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    Agent {
        agent_type: text(row, &["agentType"]),
        state: text(row, &["state"]),
        title: text(row, &["taskTitle", "displayName", "conversationName"]),
        tool_name: text(row, &["toolName"]),
        summary: summary.chars().take(240).collect(),
        started_at: first_time(row, &["stateStartedAt", "startedAt"]),
        updated_at: time(&row["updatedAt"]),
        last_activity_at: time(&row["lastActivityAt"]),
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

fn worktree(row: &Value) -> Option<Worktree> {
    if row["isArchived"] == true {
        return None;
    }
    let agents: Vec<_> = list(&row["agents"])
        .filter(|a| a.is_object())
        .map(agent)
        .collect();
    let working = agents.iter().any(|a| a.state == "working");
    if row["workspaceKind"] != "git" && (!working || row["botHome"] == true) {
        return None;
    }
    let branch = text(row, &["branch"]);
    let status = if working {
        "working".into()
    } else {
        text(row, &["status", "state"])
    };
    Some(Worktree {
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

pub(super) fn parse_worktrees(result: &Value) -> OrcaSnapshot {
    let mut worktrees: Vec<_> = list(&result["worktrees"]).filter_map(worktree).collect();
    worktrees.sort_by_key(|w| (w.status != "working", Reverse(w.last_activity_at)));
    OrcaSnapshot {
        available: result["worktrees"].is_array(),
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

fn query(binary: &Path, dir: &Path, args: &[&str], timeout: Duration) -> Option<Value> {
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

pub(super) fn inspect(workdir: &Path, disabled: bool) -> OrcaSnapshot {
    if disabled || env::var("CHAIN_HOME_DISABLE_ORCA_PROBE").ok().as_deref() == Some("1") {
        return OrcaSnapshot::default();
    }
    let name = env::var_os("ORCA_CLI_COMMAND").unwrap_or_else(|| "orca".into());
    let Some(binary) = name
        .to_str()
        .and_then(|name| runner::executable(name, workdir))
    else {
        return OrcaSnapshot::default();
    };
    let args = ["worktree", "ps", "--since", "24h", "--limit", "40"];
    let Some(result) = query(&binary, workdir, &args, TIMEOUT) else {
        return OrcaSnapshot::default();
    };
    let mut snapshot = parse_worktrees(&result);
    if !snapshot.available {
        return snapshot;
    }
    let start = Instant::now();
    let request = |args: &[&str]| {
        let left = BOT_BUDGET.checked_sub(start.elapsed())?;
        query(&binary, workdir, args, left.min(TIMEOUT))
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
