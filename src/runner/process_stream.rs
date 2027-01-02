use super::{CollectOutcome, PreparedCli};
use std::{
    io::Read,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};
const MAX_PIPE_BYTES: usize = 16 * 1024 * 1024;
pub(super) const PIPE_TRUNCATED_NOTICE: &[u8] = b"\n... [output truncated at 16 MiB]\n";

pub(super) fn read_pipe_capped(
    mut pipe: impl Read,
    max_bytes: usize,
    started: Instant,
    last_activity_ms: &AtomicU64,
) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    let mut buf = [0; 8192];
    let mut truncated = false;
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => {
                if truncated {
                    data.extend_from_slice(PIPE_TRUNCATED_NOTICE);
                }
                return Ok(data);
            }
            Ok(n) => {
                last_activity_ms.fetch_max(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                let remaining = max_bytes.saturating_sub(data.len());
                let take = remaining.min(n);
                data.extend_from_slice(&buf[..take]);
                truncated |= take < n;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

pub(super) fn spawn_pipe_reader(
    pipe: impl Read + Send + 'static,
    started: Instant,
    last_activity_ms: Arc<AtomicU64>,
) -> thread::JoinHandle<io::Result<Vec<u8>>> {
    thread::spawn(move || read_pipe_capped(pipe, MAX_PIPE_BYTES, started, &last_activity_ms))
}

fn join_pipe<T>(handle: thread::JoinHandle<io::Result<T>>) -> io::Result<T> {
    handle
        .join()
        .map_err(|_| io::Error::other("worker pipe thread panicked"))?
}

fn finish_input(handle: thread::JoinHandle<io::Result<()>>) -> io::Result<()> {
    match join_pipe(handle) {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        result => result,
    }
}

pub(super) fn wait_for_pipes_drained(
    finished: &impl Fn() -> bool,
    expired: &impl Fn() -> bool,
    respect_timeout: bool,
) -> bool {
    let start = Instant::now();
    while !finished()
        && start.elapsed() < Duration::from_millis(300)
        && !(respect_timeout && expired())
    {
        thread::sleep(Duration::from_millis(5));
    }
    finished()
}

pub(super) fn finalize_collected_output(
    exit: Option<std::process::ExitStatus>,
    timed_out: bool,
    outcome: CollectOutcome,
    pipes_drained: bool,
    output: thread::JoinHandle<io::Result<Vec<u8>>>,
    errors: thread::JoinHandle<io::Result<Vec<u8>>>,
    input: Option<thread::JoinHandle<io::Result<()>>>,
) -> io::Result<CollectOutcome> {
    // A detached descendant can keep a pipe open even after the process group exits.
    if !pipes_drained {
        return Ok(CollectOutcome {
            code: if timed_out { 124 } else { 2 },
            stdout: vec![],
            stderr: b"worker pipes remained open\n".to_vec(),
            ..outcome
        });
    }
    let code = if timed_out {
        124
    } else {
        exit.and_then(|s| s.code()).unwrap_or(130)
    };
    if let Some(input) = input {
        finish_input(input)?;
    }
    Ok(CollectOutcome {
        code,
        stdout: join_pipe(output)?,
        stderr: join_pipe(errors)?,
        ..outcome
    })
}

use crate::config::EngineConfig;
use regex::Regex;
use serde_json::Value;
use std::{io, path::Path};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ClaudeRateLimitEvent {
    pub rate_limit_type: String,
    pub status: String,
    pub utilization: Option<f64>,
    pub resets_at: Option<i64>,
}

impl ClaudeRateLimitEvent {
    pub(crate) fn rejected(&self) -> bool {
        self.status == "rejected"
    }

    fn parse(info: &Value) -> Option<Self> {
        info.as_object()?;
        Some(Self {
            rate_limit_type: info["rateLimitType"].as_str().unwrap_or_default().into(),
            status: info["status"].as_str().unwrap_or_default().into(),
            utilization: info["utilization"].as_f64(),
            resets_at: info["resetsAt"].as_i64(),
        })
    }
}

pub(crate) fn claude_error_limits(
    frame: &Value,
) -> impl Iterator<Item = ClaudeRateLimitEvent> + '_ {
    let params = &frame["apiErrorParams"];
    [
        &params["rate_limit_info"],
        &params["rate_limit_info"]["quotaLimits"],
        &params["quotaLimits"],
        &frame["quotaLimits"],
    ]
    .into_iter()
    .flat_map(|value| {
        value
            .as_array()
            .map_or(std::slice::from_ref(value), Vec::as_slice)
    })
    .filter_map(ClaudeRateLimitEvent::parse)
}

#[derive(Default)]
pub(in crate::runner) struct Output {
    pub stalled: bool,
    pub idle_sec: u64,
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    pub rate_limit_events: Vec<ClaudeRateLimitEvent>,
    pub observed_models: Vec<String>,
    pub total_tokens: Option<u64>,
}

fn matches_output(pattern: &str, output: &Output) -> io::Result<bool> {
    if pattern.is_empty() {
        return Ok(false);
    }
    // Keep the last pattern per worker thread, without retaining arbitrary config history.
    thread_local! {
        static LAST: std::cell::RefCell<Option<Regex>> = const { std::cell::RefCell::new(None) };
    }
    LAST.with_borrow_mut(|last| {
        let regex = match last {
            Some(re) if re.as_str() == pattern => re,
            _ => last.insert(
                Regex::new(pattern).map_err(|_| io::Error::other("invalid fallback pattern"))?,
            ),
        };
        Ok(regex.is_match(&output.stdout) || regex.is_match(&output.stderr))
    })
}

const RATE_LIMIT_PATTERN: &str = r"(?i)(rate[ -]?limit|usage[ -]?limit|limit reached|hit your limit|quota|too many requests|status[: =]*429|HTTP[/0-9. ]*429|overloaded)";

impl Output {
    pub(in crate::runner) fn print_for_trust(&self, untrusted: bool) {
        print!("{}", self.stdout);
        if !untrusted {
            eprint!("{}", self.stderr);
        } else if !self.stderr.is_empty() {
            eprintln!(
                "[ORCH-UNTRUSTED-STDERR] suppressed bytes={}",
                self.stderr.len()
            );
        }
    }

    pub(in crate::runner) fn limit_hit(
        &self,
        engine: &EngineConfig,
        routed: bool,
    ) -> io::Result<bool> {
        let pattern = if self.code == 0 {
            &engine.fallback_on_exit0_pattern
        } else if routed && engine.limit_pattern.is_empty() {
            RATE_LIMIT_PATTERN
        } else {
            &engine.limit_pattern
        };
        Ok(matches_output(pattern, self)?
            || self
                .rate_limit_events
                .iter()
                .any(ClaudeRateLimitEvent::rejected))
    }

    pub(in crate::runner) fn reset_time(&self, time: i64) -> Option<i64> {
        let events = &self.rate_limit_events;
        let future_reset = |e: &ClaudeRateLimitEvent| e.resets_at.filter(|t| *t > time);
        events
            .iter()
            .filter(|e| e.rejected())
            .filter_map(future_reset)
            .max()
            .or_else(|| events.iter().filter_map(future_reset).min())
    }
}

pub(super) fn extract_stream_json_response(stdout: &str) -> Option<String> {
    stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|v| v["event"] == "result")
        .filter_map(|v| {
            v.pointer("/result/response")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .next_back()
}

#[derive(Default)]
pub(super) struct ClaudeStreamOutput {
    pub(super) response: Option<String>,
    pub(super) rate_limit_events: Vec<ClaudeRateLimitEvent>,
    pub(super) observed_models: Vec<String>,
    pub(super) total_tokens: Option<u64>,
}

pub(in crate::runner) fn real_model(model: &str) -> Option<&str> {
    let model = model.trim();
    (!model.is_empty() && !model.starts_with('<')).then_some(model)
}

fn is_date_snapshot_suffix(rest: &str) -> bool {
    let bytes = rest.as_bytes();
    match bytes.len() {
        9 => matches!(bytes[0], b'-' | b'@') && bytes[1..].iter().all(u8::is_ascii_digit),
        11 => {
            bytes[0] == b'-'
                && bytes[5] == b'-'
                && bytes[8] == b'-'
                && bytes[1..5].iter().all(u8::is_ascii_digit)
                && bytes[6..8].iter().all(u8::is_ascii_digit)
                && bytes[9..].iter().all(u8::is_ascii_digit)
        }
        _ => false,
    }
}

pub(crate) fn models_match(requested: &str, actual: &str) -> bool {
    let requested = requested.trim().to_ascii_lowercase();
    let Some(actual) = real_model(actual) else {
        return true;
    };
    let actual = actual.to_ascii_lowercase();
    requested.is_empty()
        || actual == requested
        || actual
            .strip_prefix(&requested)
            .is_some_and(is_date_snapshot_suffix)
}

pub(crate) fn detect_model_mismatch(requested: &str, observed: &[String]) -> Option<String> {
    observed
        .iter()
        .find(|actual| !models_match(requested, actual))
        .cloned()
}

pub(super) fn is_claude_subagent_frame(frame: &Value) -> bool {
    ["parent_tool_use_id", "parentToolUseId"]
        .iter()
        .any(|key| match frame.get(*key) {
            None | Some(Value::Null) => false,
            Some(Value::String(id)) => !id.trim().is_empty(),
            Some(_) => true,
        })
        || frame["isSidechain"].as_bool() == Some(true)
        || frame["is_sidechain"].as_bool() == Some(true)
}

fn extract_usage_tokens(frame: &Value) -> Option<u64> {
    let usage = frame.get("usage").unwrap_or(frame);
    let get = |k: &str| {
        usage
            .get(k)
            .or_else(|| frame.get(k))
            .and_then(Value::as_u64)
    };
    if let Some(total) = get("total_tokens") {
        return Some(total);
    }
    [
        get("input_tokens"),
        get("output_tokens"),
        get("cache_creation_input_tokens"),
        get("cache_read_input_tokens"),
    ]
    .into_iter()
    .flatten()
    .reduce(u64::saturating_add)
}

pub(super) fn extract_claude_stream_json(stdout: &str) -> ClaudeStreamOutput {
    let mut result = None;
    let mut blocks = Vec::new();
    let mut events = Vec::new();
    let mut observed_models = Vec::new();
    let mut saw_subagent_frame = false;
    let mut usage_model = None;
    let mut total_tokens = None;
    for frame in stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
    {
        match frame["type"].as_str() {
            Some("rate_limit_event") => {
                events.extend(ClaudeRateLimitEvent::parse(&frame["rate_limit_info"]))
            }
            Some("assistant") => {
                events.extend(claude_error_limits(&frame));
                if is_claude_subagent_frame(&frame) {
                    saw_subagent_frame = true;
                } else if let Some(model) = frame["message"]["model"].as_str().and_then(real_model)
                {
                    if !observed_models.iter().any(|seen| seen == model) {
                        observed_models.push(model.to_owned());
                    }
                }
                if let Some(content) = frame["message"]["content"].as_array() {
                    blocks.extend(
                        content
                            .iter()
                            .filter(|b| b["type"] == "text")
                            .filter_map(|b| b["text"].as_str().map(str::to_owned)),
                    );
                }
            }
            Some("result") => {
                if let Some(text) = frame["result"].as_str().filter(|s| !s.trim().is_empty()) {
                    result = Some(text.to_owned());
                }
                if let Some(tokens) = extract_usage_tokens(&frame) {
                    total_tokens = Some(total_tokens.unwrap_or(0u64).saturating_add(tokens));
                }
                if observed_models.is_empty() && usage_model.is_none() {
                    usage_model = frame["modelUsage"].as_object().and_then(|usage| {
                        let mut models = usage.keys().filter_map(|key| real_model(key));
                        let only = models.next()?;
                        models.next().is_none().then(|| only.to_owned())
                    });
                }
            }
            _ => (),
        }
    }
    if observed_models.is_empty() && !saw_subagent_frame {
        observed_models.extend(usage_model);
    }
    ClaudeStreamOutput {
        response: result.or_else(|| (!blocks.is_empty()).then(|| blocks.join("\n"))),
        rate_limit_events: events,
        observed_models,
        total_tokens,
    }
}

pub(super) fn extract_cli_telemetry(
    engine_name: &str,
    engine: &EngineConfig,
    cmd: &Path,
    prepared: &PreparedCli,
    stdout: &str,
    stderr: &str,
) -> ClaudeStreamOutput {
    let pool_lower = engine
        .effective_pool(engine_name)
        .trim()
        .to_ascii_lowercase();
    let claude_stream = (engine_name.eq_ignore_ascii_case("claude")
        || pool_lower.starts_with("anthropic")
        || cmd
            .file_stem()
            .is_some_and(|s| s.eq_ignore_ascii_case("claude")))
        && (prepared
            .argv
            .windows(2)
            .any(|w| w == ["--output-format", "stream-json"])
            || prepared
                .argv
                .iter()
                .any(|arg| arg == "--output-format=stream-json"));
    if claude_stream {
        extract_claude_stream_json(stdout)
    } else if prepared.stream_json {
        ClaudeStreamOutput {
            response: extract_stream_json_response(stdout),
            ..Default::default()
        }
    } else {
        let is_codex = engine_name.eq_ignore_ascii_case("codex")
            || pool_lower == "openai"
            || pool_lower.starts_with("openai-")
            || cmd
                .file_stem()
                .is_some_and(|s| s.eq_ignore_ascii_case("codex"));
        if is_codex {
            ClaudeStreamOutput {
                observed_models: crate::runner::codex::observed_models(stdout, stderr),
                ..Default::default()
            }
        } else {
            ClaudeStreamOutput::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{extract_claude_stream_json, matches_output, Output};

    #[test]
    fn fallback_patterns_are_isolated_and_invalid_patterns_fail_closed() {
        let out = Output {
            stdout: "done".into(),
            stderr: "retry".into(),
            ..Default::default()
        };
        for (pattern, expected) in [
            ("retry", true),
            ("retry", true),
            ("fail", false),
            ("", false),
            ("^done$", true),
        ] {
            assert_eq!(matches_output(pattern, &out).unwrap(), expected);
        }
        assert!(matches_output("[", &out).is_err());
        assert!(matches_output("^done$", &out).unwrap());
    }

    #[test]
    fn empty_result_frame_falls_back_to_assistant_text_blocks() {
        let frames = concat!(
            r#"{"type":"assistant","message":{"model":"claude-opus-5-6","content":[{"type":"text","text":"first paragraph"}]}}"#,
            "\n",
            r#"{"type":"assistant","message":{"model":"claude-opus-5-6","content":[{"type":"text","text":"second paragraph"}]}}"#,
            "\n",
            r#"{"type":"result","result":"","usage":{"input_tokens":10,"output_tokens":5}}"#,
            "\n"
        );
        let stream = extract_claude_stream_json(frames);
        assert_eq!(
            stream.response.as_deref(),
            Some("first paragraph\nsecond paragraph")
        );
        assert_eq!(stream.total_tokens, Some(15));

        let whitespace_frames = concat!(
            r#"{"type":"assistant","message":{"content":[{"type":"text","text":"kept"}]}}"#,
            "\n",
            r#"{"type":"result","result":"   \n\t  "}"#,
            "\n"
        );
        assert_eq!(
            extract_claude_stream_json(whitespace_frames)
                .response
                .as_deref(),
            Some("kept")
        );
    }
}
