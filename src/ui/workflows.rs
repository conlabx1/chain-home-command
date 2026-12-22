use crate::ledger::{epoch_seconds, parse_timestamp};
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::{
    cmp::Reverse,
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::LazyLock,
    time::UNIX_EPOCH,
};

const MAX_SESSIONS: usize = 32;
const MAX_WORKFLOW_DIRS: usize = 16;
const MAX_AGENT_FILES: usize = 32;
const MAX_JOURNAL_BYTES: u64 = 1024 * 1024;
const MAX_META_BYTES: u64 = 16 * 1024;
const MAX_SCRIPT_BYTES: u64 = 64 * 1024;
const TAIL_BYTES: u64 = 64 * 1024;
const MAX_SERIALIZED_AGENTS: usize = 16;
pub(crate) const RECENCY_SEC: i64 = 6 * 3600;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WorkflowPhase {
    pub title: String,
    pub status: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WorkflowSubagent {
    pub agent_id: String,
    pub label: String,
    pub phase: String,
    pub model: String,
    pub status: String,
    pub last_tool: String,
    pub changed_files_count: usize,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WorkflowProgress {
    pub workflow_id: String,
    pub name: String,
    pub description: String,
    pub status: String,
    pub current_phase: String,
    pub phases: Vec<WorkflowPhase>,
    pub started_agents: usize,
    pub completed_agents: usize,
    pub running_agents: usize,
    pub last_activity_at: i64,
    pub agents: Vec<WorkflowSubagent>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct WorkflowChildSignal {
    pub description: String,
    pub state: String,
    pub tool_name: String,
    pub observed_at: i64,
}

pub(crate) fn claude_project_slug(path: &str) -> String {
    path.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

fn valid_agent_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn mtime_seconds(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or_default()
}

fn regular_dir_mtime(path: &Path) -> Option<i64> {
    let meta = fs::symlink_metadata(path).ok()?;
    (!meta.is_symlink() && meta.is_dir()).then(|| mtime_seconds(&meta))
}

fn regular_file_meta(path: &Path) -> Option<(u64, i64)> {
    let meta = fs::symlink_metadata(path).ok()?;
    (!meta.is_symlink() && meta.is_file()).then(|| (meta.len(), mtime_seconds(&meta)))
}

fn sorted_subdirs(dir: &Path, cap: usize) -> Vec<(PathBuf, i64)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut dirs: Vec<(PathBuf, i64)> = entries
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            regular_dir_mtime(&path).map(|mtime| (path, mtime))
        })
        .collect();
    dirs.sort_by(|a, b| Reverse(a.1).cmp(&Reverse(b.1)).then_with(|| a.0.cmp(&b.0)));
    dirs.truncate(cap);
    dirs
}

fn read_bounded(path: &Path, limit: u64) -> Option<(Vec<u8>, i64)> {
    let (_, mtime) = regular_file_meta(path)?;
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(limit).read_to_end(&mut buf).ok()?;
    Some((buf, mtime))
}

fn read_tail(path: &Path, tail_bytes: u64) -> Option<(String, i64)> {
    let (len, mtime) = regular_file_meta(path)?;
    let mut file = File::open(path).ok()?;
    let offset = len.min(tail_bytes);
    let truncated = len > tail_bytes;
    if truncated {
        file.seek(SeekFrom::End(-(offset as i64))).ok()?;
    }
    let mut buf = Vec::with_capacity(offset as usize);
    file.take(tail_bytes).read_to_end(&mut buf).ok()?;
    let slice = if truncated {
        buf.iter()
            .position(|&b| b == b'\n')
            .map_or(&[][..], |idx| &buf[idx + 1..])
    } else {
        &buf[..]
    };
    Some((String::from_utf8_lossy(slice).into_owned(), mtime))
}

fn value_str<'a>(value: &'a Value, keys: &[&str]) -> &'a str {
    keys.iter()
        .filter_map(|k| value.get(*k).and_then(Value::as_str))
        .map(str::trim)
        .find(|s| !s.is_empty())
        .unwrap_or_default()
}

fn value_ts(value: &Value) -> i64 {
    for key in ["timestamp", "ts", "at", "updatedAt", "observedAt"] {
        let Some(v) = value.get(key) else { continue };
        let parsed = v
            .as_i64()
            .or_else(|| v.as_str().and_then(parse_timestamp))
            .map(epoch_seconds)
            .unwrap_or_default();
        if parsed > 0 {
            return parsed;
        }
    }
    0
}

#[derive(Default)]
struct ScriptMeta {
    name: String,
    description: String,
    phases: Vec<String>,
}

fn extract_bracketed(text: &str, open_idx: usize, open: u8, close: u8) -> Option<&str> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut quote = 0u8;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate().skip(open_idx) {
        if quote != 0 {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == quote {
                quote = 0;
            }
            continue;
        }
        match b {
            b'\'' | b'"' | b'`' => quote = b,
            b if b == open => depth += 1,
            b if b == close => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return text.get(open_idx + 1..idx);
                }
            }
            _ => {}
        }
    }
    None
}

fn capture_js_field(text: &str, regex: &Option<Regex>) -> String {
    let Some(re) = regex else {
        return String::new();
    };
    re.captures(text)
        .and_then(|c| c.get(1).or_else(|| c.get(2)))
        .map(|m| m.as_str().trim().to_owned())
        .unwrap_or_default()
}

fn parse_script_meta(source: &str) -> ScriptMeta {
    static NAME_RE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r#"\bname\s*:\s*(?:'([^'\n]*)'|"([^"\n]*)")"#).ok());
    static DESC_RE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r#"\bdescription\s*:\s*(?:'([^'\n]*)'|"([^"\n]*)")"#).ok());
    static TITLE_RE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r#"\btitle\s*:\s*(?:'([^'\n]*)'|"([^"\n]*)")"#).ok());
    static PHASES_RE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"\bphases\s*:\s*\[").ok());
    static META_RE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"\bmeta\s*(?:=|:)\s*\{").ok());

    let header = META_RE
        .as_ref()
        .and_then(|re| re.find(source))
        .and_then(|m| extract_bracketed(source, m.end().saturating_sub(1), b'{', b'}'))
        .unwrap_or(source);
    let mut phases = Vec::new();
    let mut parse_phases = |source: &str| {
        let m = PHASES_RE.as_ref()?.find(source)?;
        let open = m.end().saturating_sub(1);
        let Some(body) = extract_bracketed(source, open, b'[', b']') else {
            return Some(m.start()..source.len());
        };
        if let Some(re) = TITLE_RE.as_ref() {
            for cap in re.captures_iter(body) {
                if let Some(title) = cap.get(1).or_else(|| cap.get(2)) {
                    let text = title.as_str().trim();
                    if !text.is_empty() {
                        phases.push(text.to_owned());
                    }
                }
            }
        }
        Some(m.start()..open + body.len() + 2)
    };

    let cleaned = if let Some(range) = parse_phases(header) {
        format!(
            "{}{}",
            header.get(..range.start).unwrap_or_default(),
            header.get(range.end..).unwrap_or_default()
        )
    } else {
        if header.len() != source.len() {
            parse_phases(source);
        }
        header.to_owned()
    };
    ScriptMeta {
        name: capture_js_field(&cleaned, &NAME_RE),
        description: capture_js_field(&cleaned, &DESC_RE),
        phases,
    }
}

fn load_script_meta(session_dir: &Path, workflow_id: &str) -> ScriptMeta {
    let scripts_dir = session_dir.join("workflows").join("scripts");
    if regular_dir_mtime(&scripts_dir).is_none() {
        return ScriptMeta::default();
    }
    let suffix = format!("-{workflow_id}.js");
    let exact = format!("{workflow_id}.js");
    let Ok(entries) = fs::read_dir(&scripts_dir) else {
        return ScriptMeta::default();
    };
    for entry in entries.flatten().take(64) {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.ends_with(&suffix) && name_str != exact {
            continue;
        }
        if let Some((bytes, _)) = read_bounded(&entry.path(), MAX_SCRIPT_BYTES) {
            return parse_script_meta(&String::from_utf8_lossy(&bytes));
        }
    }
    ScriptMeta::default()
}

fn record_started_agent(agents: &mut BTreeMap<String, WorkflowSubagent>, v: &Value, ts: i64) {
    let id = value_str(v, &["agentId"]);
    if !valid_agent_id(id) {
        return;
    }
    let entry = agents
        .entry(id.to_owned())
        .or_insert_with(|| WorkflowSubagent {
            agent_id: id.to_owned(),
            status: "running".into(),
            ..Default::default()
        });
    let label = value_str(v, &["label", "name", "description"]);
    if !label.is_empty() {
        entry.label = label.to_owned();
    }
    let phase = value_str(v, &["phase", "workflowPhase"]);
    if !phase.is_empty() {
        entry.phase = phase.to_owned();
    }
    let model = value_str(v, &["model"]);
    if !model.is_empty() {
        entry.model = model.to_owned();
    }
    if entry.status != "completed" {
        entry.status = "running".into();
    }
    entry.updated_at = entry.updated_at.max(ts);
}

fn record_result_agent(agents: &mut BTreeMap<String, WorkflowSubagent>, v: &Value, ts: i64) {
    let id = value_str(v, &["agentId"]);
    if !valid_agent_id(id) {
        return;
    }
    let entry = agents
        .entry(id.to_owned())
        .or_insert_with(|| WorkflowSubagent {
            agent_id: id.to_owned(),
            ..Default::default()
        });
    entry.status = "completed".into();
    let res = v.get("result").unwrap_or(v);
    if let Some(files) = res
        .get("changedFiles")
        .or_else(|| v.get("changedFiles"))
        .and_then(Value::as_array)
    {
        entry.changed_files_count = files.len();
    }
    if let Some(tool) = res
        .get("toolsUsed")
        .or_else(|| v.get("toolsUsed"))
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .rev()
                .filter_map(Value::as_str)
                .find(|s| !s.is_empty())
        })
    {
        if entry.last_tool.is_empty() {
            entry.last_tool = tool.to_owned();
        }
    }
    entry.updated_at = entry.updated_at.max(ts);
}

fn parse_journal(
    raw: &str,
    journal_mtime: i64,
) -> (
    bool,
    String,
    String,
    i64,
    BTreeMap<String, WorkflowSubagent>,
) {
    let mut launched = false;
    let mut fallback_name = String::new();
    let mut fallback_desc = String::new();
    let mut last_ts = journal_mtime;
    let mut agents = BTreeMap::<String, WorkflowSubagent>::new();
    for line in raw.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let ts = value_ts(&v);
        last_ts = last_ts.max(ts);
        match value_str(&v, &["type"]) {
            "launched" => {
                launched = true;
                let name = value_str(&v, &["name", "workflowName"]);
                if !name.is_empty() {
                    fallback_name = name.to_owned();
                }
                let desc = value_str(&v, &["description"]);
                if !desc.is_empty() {
                    fallback_desc = desc.to_owned();
                }
            }
            "started" => {
                launched = true;
                record_started_agent(&mut agents, &v, ts);
            }
            "result" => {
                launched = true;
                record_result_agent(&mut agents, &v, ts);
            }
            _ => {}
        }
    }
    (launched, fallback_name, fallback_desc, last_ts, agents)
}

fn find_agent_file(wf_dir: &Path, subagents_dir: &Path, filename: &str) -> Option<PathBuf> {
    let local = wf_dir.join(filename);
    if regular_file_meta(&local).is_some() {
        return Some(local);
    }
    let parent = subagents_dir.join(filename);
    regular_file_meta(&parent).map(|_| parent)
}

fn is_subagent_stop(v: &Value) -> bool {
    let stopped = |entry: &Value| {
        ["type", "subtype", "hookEvent"]
            .iter()
            .any(|key| entry.get(*key).and_then(Value::as_str) == Some("SubagentStop"))
    };
    stopped(v) || v.get("attachment").is_some_and(stopped)
}

fn enrich_agent(agent: &mut WorkflowSubagent, wf_dir: &Path, subagents_dir: &Path) {
    if !valid_agent_id(&agent.agent_id) {
        return;
    }
    let meta_name = format!("agent-{}.meta.json", agent.agent_id);
    if let Some(meta_path) = find_agent_file(wf_dir, subagents_dir, &meta_name) {
        if let Some((bytes, mtime)) = read_bounded(&meta_path, MAX_META_BYTES) {
            if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
                let model = value_str(&v, &["model"]);
                if !model.is_empty() {
                    agent.model = model.to_owned();
                }
                let desc = value_str(&v, &["description", "label"]);
                if agent.label.is_empty() && !desc.is_empty() {
                    agent.label = desc.to_owned();
                }
                let phase = value_str(&v, &["workflowPhase", "phase"]);
                if agent.phase.is_empty() && !phase.is_empty() {
                    agent.phase = phase.to_owned();
                }
            }
            agent.updated_at = agent.updated_at.max(mtime);
        }
    }
    let log_name = format!("agent-{}.jsonl", agent.agent_id);
    let Some(log_path) = find_agent_file(wf_dir, subagents_dir, &log_name) else {
        return;
    };
    let Some((tail, mtime)) = read_tail(&log_path, TAIL_BYTES) else {
        return;
    };
    let mut latest_ts = 0i64;
    let mut latest_tool = String::new();
    let mut stopped = false;
    for line in tail.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        latest_ts = latest_ts.max(value_ts(&v));
        let kind = value_str(&v, &["type"]);
        if kind == "assistant" {
            stopped = false;
            let content = v
                .pointer("/message/content")
                .or_else(|| v.get("content"))
                .and_then(Value::as_array);
            if let Some(blocks) = content {
                for block in blocks {
                    if value_str(block, &["type"]) == "tool_use" {
                        let name = value_str(block, &["name"]);
                        if !name.is_empty() {
                            latest_tool = name.to_owned();
                        }
                    }
                }
            }
        } else if matches!(kind, "api-request" | "api_request") {
            stopped = false;
        } else if is_subagent_stop(&v) {
            stopped = true;
        }
    }
    agent.updated_at = agent.updated_at.max(latest_ts).max(mtime);
    if !latest_tool.is_empty() {
        agent.last_tool = latest_tool;
    }
    if agent.status != "completed" && stopped {
        agent.status = "completed".into();
    }
}

fn compute_phases(
    script_phases: &[String],
    agents: &[WorkflowSubagent],
) -> (Vec<WorkflowPhase>, String) {
    let mut titles: Vec<String> = script_phases.to_vec();
    if titles.is_empty() {
        for a in agents {
            if !a.phase.is_empty() && !titles.iter().any(|t| t.eq_ignore_ascii_case(&a.phase)) {
                titles.push(a.phase.clone());
            }
        }
    }
    let phases: Vec<WorkflowPhase> = titles
        .into_iter()
        .map(|title| {
            let matched: Vec<_> = agents
                .iter()
                .filter(|a| a.phase.eq_ignore_ascii_case(&title))
                .collect();
            let status = if matched.iter().any(|a| a.status == "running") {
                "running"
            } else if !matched.is_empty() && matched.iter().all(|a| a.status == "completed") {
                "completed"
            } else {
                "pending"
            };
            WorkflowPhase {
                title,
                status: status.into(),
            }
        })
        .collect();
    let current_phase = phases
        .iter()
        .find(|p| p.status == "running")
        .map(|p| p.title.clone())
        .or_else(|| {
            agents
                .iter()
                .filter(|a| a.status == "running" && !a.phase.is_empty())
                .max_by_key(|a| a.updated_at)
                .map(|a| a.phase.clone())
        })
        .or_else(|| {
            phases
                .iter()
                .rev()
                .find(|p| p.status == "completed")
                .map(|p| p.title.clone())
        })
        .unwrap_or_default();
    (phases, current_phase)
}

fn read_workflow_dir(
    session_dir: &Path,
    subagents_dir: &Path,
    wf_dir: &Path,
) -> Option<WorkflowProgress> {
    let workflow_id = wf_dir.file_name()?.to_str()?.to_owned();
    let journal_path = wf_dir.join("journal.jsonl");
    let (bytes, journal_mtime) = read_bounded(&journal_path, MAX_JOURNAL_BYTES)?;
    let (launched, fallback_name, fallback_desc, mut last_ts, mut agent_map) =
        parse_journal(&String::from_utf8_lossy(&bytes), journal_mtime);
    if !launched && agent_map.is_empty() {
        return None;
    }
    let mut keys: Vec<String> = agent_map.keys().cloned().collect();
    keys.sort_by(|a, b| {
        let (ea, eb) = (&agent_map[a], &agent_map[b]);
        (ea.status != "running")
            .cmp(&(eb.status != "running"))
            .then_with(|| Reverse(ea.updated_at).cmp(&Reverse(eb.updated_at)))
            .then_with(|| a.cmp(b))
    });
    for id in keys.into_iter().take(MAX_AGENT_FILES) {
        if let Some(agent) = agent_map.get_mut(&id) {
            enrich_agent(agent, wf_dir, subagents_dir);
            last_ts = last_ts.max(agent.updated_at);
        }
    }
    let mut all_agents: Vec<WorkflowSubagent> = agent_map.into_values().collect();
    let started_agents = all_agents.len();
    let completed_agents = all_agents
        .iter()
        .filter(|a| a.status == "completed")
        .count();
    let running_agents = all_agents.iter().filter(|a| a.status == "running").count();
    let script = load_script_meta(session_dir, &workflow_id);
    let (phases, current_phase) = compute_phases(&script.phases, &all_agents);
    let status = if running_agents > 0 {
        "running"
    } else if started_agents > 0 && completed_agents == started_agents {
        "completed"
    } else {
        "launched"
    };
    all_agents.sort_by(|a, b| {
        (a.status != "running")
            .cmp(&(b.status != "running"))
            .then_with(|| Reverse(a.updated_at).cmp(&Reverse(b.updated_at)))
            .then_with(|| a.agent_id.cmp(&b.agent_id))
    });
    all_agents.truncate(MAX_SERIALIZED_AGENTS);
    Some(WorkflowProgress {
        workflow_id,
        name: if !script.name.is_empty() {
            script.name
        } else {
            fallback_name
        },
        description: if !script.description.is_empty() {
            script.description
        } else {
            fallback_desc
        },
        status: status.into(),
        current_phase,
        phases,
        started_agents,
        completed_agents,
        running_agents,
        last_activity_at: last_ts,
        agents: all_agents,
    })
}

fn is_recent(wf: &WorkflowProgress, now_ts: i64) -> bool {
    wf.last_activity_at > 0 && now_ts.saturating_sub(wf.last_activity_at) <= RECENCY_SEC
}

pub(crate) fn discover_workflow(
    claude_home: &Path,
    worktree_path: &str,
    now_ts: i64,
    include_any: bool,
) -> Option<WorkflowProgress> {
    if worktree_path.is_empty() {
        return None;
    }
    let project_dir = claude_home
        .join("projects")
        .join(claude_project_slug(worktree_path));
    regular_dir_mtime(&project_dir)?;
    let mut best: Option<WorkflowProgress> = None;
    for (session_dir, _) in sorted_subdirs(&project_dir, MAX_SESSIONS) {
        let subagents_dir = session_dir.join("subagents");
        let workflows_dir = subagents_dir.join("workflows");
        if regular_dir_mtime(&subagents_dir).is_none()
            || regular_dir_mtime(&workflows_dir).is_none()
        {
            continue;
        }
        for (wf_dir, _) in sorted_subdirs(&workflows_dir, MAX_WORKFLOW_DIRS) {
            let Some(wf) = read_workflow_dir(&session_dir, &subagents_dir, &wf_dir) else {
                continue;
            };
            let recent = is_recent(&wf, now_ts);
            if !include_any && wf.running_agents == 0 && !recent {
                continue;
            }
            let replace = best.as_ref().is_none_or(|prev| {
                (recent, wf.running_agents > 0, wf.last_activity_at)
                    > (
                        is_recent(prev, now_ts),
                        prev.running_agents > 0,
                        prev.last_activity_at,
                    )
            });
            if replace {
                best = Some(wf);
            }
        }
    }
    best
}

pub(crate) fn merge_with_child(
    local: Option<WorkflowProgress>,
    child: &WorkflowChildSignal,
    now_ts: i64,
) -> WorkflowProgress {
    let live_child = matches!(
        child.state.to_ascii_lowercase().as_str(),
        "" | "working" | "running"
    );
    if let Some(mut wf) = local {
        if wf.running_agents > 0
            || wf.last_activity_at >= child.observed_at
            || (!live_child && is_recent(&wf, now_ts))
        {
            if live_child {
                wf.status = "running".into();
            }
            wf.last_activity_at = wf.last_activity_at.max(child.observed_at);
            if wf.name.is_empty() && !child.description.is_empty() {
                wf.name = child.description.clone();
            }
            if wf.current_phase.is_empty() && !child.tool_name.is_empty() {
                wf.current_phase = child.tool_name.clone();
            }
            return wf;
        }
    }
    WorkflowProgress {
        workflow_id: "orca-workflow".into(),
        name: if child.description.is_empty() {
            "Workflow".into()
        } else {
            child.description.clone()
        },
        description: String::new(),
        status: if live_child {
            "running".into()
        } else {
            child.state.clone()
        },
        current_phase: child.tool_name.clone(),
        phases: Vec::new(),
        started_agents: 0,
        completed_agents: 0,
        running_agents: usize::from(live_child),
        last_activity_at: child.observed_at,
        agents: Vec::new(),
    }
}
