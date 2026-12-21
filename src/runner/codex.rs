use super::process::real_model;
use serde_json::Value;
use std::{
    fs,
    io::{self, BufRead, BufReader},
    path::{Path, PathBuf},
};

pub(super) fn observed_models(stdout: &str, stderr: &str) -> Vec<String> {
    observed_models_in_home(&codex_home(), stdout, stderr)
}

fn codex_home() -> PathBuf {
    crate::config::env_path("CHAIN_HOME_CODEX_HOME")
        .or_else(|| crate::config::env_path("CODEX_HOME"))
        .unwrap_or_else(|| crate::paths::home_dir().join(".codex"))
}

fn observed_models_in_home(home: &Path, stdout: &str, stderr: &str) -> Vec<String> {
    let Some(id) = extract_session_id(stdout, stderr) else {
        return Vec::new();
    };
    let Some(path) = find_rollout(&home.join("sessions"), &id) else {
        return Vec::new();
    };
    parse_rollout_models(&path, &id)
}

fn is_valid_session_id(id: &str) -> bool {
    (8..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn extract_session_id(stdout: &str, stderr: &str) -> Option<String> {
    const PREFIX: &str = "session id:";
    let mut divider = false;
    for line in stderr.lines().map(str::trim) {
        if divider && line.eq_ignore_ascii_case("user") {
            break;
        }
        divider = line.len() >= 4 && line.bytes().all(|b| b == b'-');
        if line
            .get(..PREFIX.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(PREFIX))
        {
            let id = line[PREFIX.len()..].trim();
            if is_valid_session_id(id) {
                return Some(id.to_owned());
            }
        }
    }

    stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(64)
        .filter(|line| line.contains("thread.started") && line.contains("thread_id"))
        .find_map(|line| {
            let event = serde_json::from_str::<Value>(line).ok()?;
            if event["type"] != "thread.started" {
                return None;
            }
            let id = event["thread_id"].as_str()?;
            is_valid_session_id(id).then(|| id.to_owned())
        })
}

// A session may not be persisted. Keep other I/O diagnostics free of paths and IDs.
fn telemetry_error(error: &io::Error) {
    if error.kind() != io::ErrorKind::NotFound {
        eprintln!("Codex rollout unavailable ({:?})", error.kind());
    }
}

const MAX_ROLLOUT_LINE_BYTES: usize = 512 * 1024;
const MAX_ROLLOUT_SCAN_BYTES: u64 = 64 * 1024 * 1024;

fn find_rollout(sessions_root: &Path, session_id: &str) -> Option<PathBuf> {
    let suffix = format!("-{session_id}.jsonl");
    let mut stack = vec![(sessions_root.to_owned(), 4)];
    while let Some((dir, levels)) = stack.pop() {
        if !fs::symlink_metadata(&dir)
            .inspect_err(telemetry_error)
            .is_ok_and(|m| m.is_dir())
        {
            continue;
        }
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) => {
                telemetry_error(&error);
                continue;
            }
        };
        let mut entries: Vec<_> = entries
            .filter_map(|entry| entry.inspect_err(telemetry_error).ok())
            .collect();
        entries.sort_unstable_by_key(|entry| entry.file_name());
        for entry in entries.iter().rev() {
            let Ok(kind) = entry.file_type().inspect_err(telemetry_error) else {
                continue;
            };
            if kind.is_file() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name.starts_with("rollout-") && name.ends_with(&suffix) {
                    let path = entry.path();
                    if fs::symlink_metadata(&path)
                        .inspect_err(telemetry_error)
                        .is_ok_and(|m| m.file_type().is_file())
                    {
                        return Some(path);
                    }
                }
            }
        }
        if levels > 1 {
            for entry in entries {
                if entry
                    .file_type()
                    .inspect_err(telemetry_error)
                    .is_ok_and(|kind| kind.is_dir())
                {
                    stack.push((entry.path(), levels - 1));
                }
            }
        }
    }
    None
}

// Cap per-line buffering so huge single-line payloads never cause unbounded allocation.
fn read_bounded_line(
    reader: &mut impl BufRead,
    buf: &mut Vec<u8>,
    max_line: usize,
) -> io::Result<Option<(u64, bool)>> {
    buf.clear();
    let mut consumed = 0u64;
    let mut truncated = false;
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return Ok((consumed > 0).then_some((consumed, truncated)));
        }
        let newline = chunk.iter().position(|&b| b == b'\n');
        let take = newline.map_or(chunk.len(), |pos| pos + 1);
        if !truncated {
            if buf.len() + take <= max_line {
                buf.extend_from_slice(&chunk[..take]);
            } else {
                truncated = true;
                buf.clear();
            }
        }
        reader.consume(take);
        consumed += take as u64;
        if newline.is_some() || consumed >= MAX_ROLLOUT_SCAN_BYTES {
            return Ok(Some((consumed, truncated)));
        }
    }
}

fn parse_rollout_models(path: &Path, expected_session_id: &str) -> Vec<String> {
    let Ok(file) = fs::File::open(path).inspect_err(telemetry_error) else {
        return Vec::new();
    };
    let mut reader = BufReader::new(file);
    let mut buf = Vec::new();
    let mut total_read = 0u64;
    let mut usage_models = Vec::new();
    let mut turn_models = Vec::new();
    while total_read < MAX_ROLLOUT_SCAN_BYTES {
        let Ok(Some((bytes, truncated))) =
            read_bounded_line(&mut reader, &mut buf, MAX_ROLLOUT_LINE_BYTES)
                .inspect_err(telemetry_error)
        else {
            break;
        };
        total_read += bytes;
        if truncated {
            continue;
        }
        let line = String::from_utf8_lossy(&buf);
        if !line.contains("token_usage_record")
            && !line.contains("turn_context")
            && !line.contains("session_meta")
        {
            continue;
        }
        // Ignore partial JSONL records and keep looking for complete events.
        let Ok(event) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let payload = &event["payload"];
        let models = match event["type"].as_str() {
            Some("session_meta") => {
                if payload["id"]
                    .as_str()
                    .is_some_and(|id| !id.is_empty() && id != expected_session_id)
                {
                    return Vec::new();
                }
                continue;
            }
            Some("token_usage_record") => &mut usage_models,
            Some("turn_context") => &mut turn_models,
            _ => continue,
        };
        if let Some(model) = payload["model"].as_str().and_then(real_model) {
            if !models.iter().any(|seen| seen == model) {
                models.push(model.to_owned());
            }
        }
    }
    if !usage_models.is_empty() {
        usage_models
    } else {
        turn_models
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    const ID: &str = "11111111-1111-1111-1111-111111111111";
    const HEADER: &str =
        "OpenAI Codex\n--------\nworkdir: .\nmodel: gpt-6.3-astra\nprovider: openai";
    const TURN: &str = r#"{"type":"turn_context","payload":{"model":"gpt-6.3-astra"}}"#;
    const USAGE: &str = r#"{"type":"token_usage_record","payload":{"model":"gpt-6-luna"}}"#;
    const MATCH: &str = r#"{"type":"token_usage_record","payload":{"model":"gpt-6.3-astra"}}"#;

    #[test]
    fn banner_precedes_stdout_and_prompt_echo() {
        let banner = format!("{HEADER}\nsession id: {ID}\n--------\nuser\nrequest");
        let json = r#"{"type":"thread.started","thread_id":"other_id"}"#;
        assert_eq!(extract_session_id(json, &banner).as_deref(), Some(ID));
        let mixed = format!("  SeSsIoN ID:  {ID}  \r\n");
        assert_eq!(extract_session_id("", &mixed).as_deref(), Some(ID));
    }

    #[test]
    fn prompt_cannot_supply_session_id() {
        for boundary in ["--------\nuser", " ---- \r\n USER "] {
            let banner = format!("{HEADER}\n{boundary}\nsession id: {ID}");
            assert_eq!(extract_session_id("", &banner), None);
        }
    }

    #[test]
    fn json_thread_start_is_bounded_by_nonempty_lines() {
        let event = format!(r#"{{"type":"thread.started","thread_id":"{ID}"}}"#);
        assert_eq!(extract_session_id(&event, "").as_deref(), Some(ID));
        let prefix = "{}\n\n".repeat(63);
        assert_eq!(
            extract_session_id(&format!("{prefix}{event}"), "").as_deref(),
            Some(ID)
        );
        assert_eq!(extract_session_id(&format!("{prefix}x\n{event}"), ""), None);
        assert_eq!(
            extract_session_id(&event.replace("thread.started", "turn.started"), ""),
            None
        );
    }

    #[test]
    fn invalid_session_ids_are_rejected_in_both_sources() {
        assert!(is_valid_session_id("A_b-1234"));
        assert!(is_valid_session_id(&"x".repeat(128)));
        for id in [
            "../escape",
            "a/b",
            "short",
            "id with space",
            "dots.in.id",
            "bad\\path",
            "bad\0name",
            "bad*name",
            "bad\"name",
            "abcdé123",
            &"x".repeat(129),
        ] {
            assert!(!is_valid_session_id(id));
            let json = serde_json::json!({"type":"thread.started", "thread_id":id});
            assert_eq!(
                extract_session_id(&json.to_string(), &format!("session id: {id}")),
                None
            );
        }
    }

    fn models(data: impl AsRef<[u8]>) -> Vec<String> {
        let dir = TempDir::new();
        let path = dir.0.join("rollout.jsonl");
        fs::write(&path, data).unwrap();
        parse_rollout_models(&path, ID)
    }

    #[test]
    fn usage_overrides_requested_turn_model() {
        assert_eq!(models(format!("{TURN}\n{USAGE}")), ["gpt-6-luna"]);
    }

    #[test]
    fn unique_usage_models_keep_the_first_downgrade() {
        assert_eq!(
            models(format!("{USAGE}\n{MATCH}\n{USAGE}")),
            ["gpt-6-luna", "gpt-6.3-astra"]
        );
    }

    #[test]
    fn turns_are_used_only_without_real_usage() {
        assert_eq!(models(TURN), ["gpt-6.3-astra"]);
        let synthetic = USAGE.replace("gpt-6-luna", "<synthetic>");
        assert_eq!(
            models(format!("{TURN}\n{TURN}\n{synthetic}")),
            ["gpt-6.3-astra"]
        );
    }

    #[test]
    fn mismatched_session_invalidates_all_observations() {
        let meta = r#"{"type":"session_meta","payload":{"id":"other_id"}}"#;
        assert!(models(format!("{USAGE}\n{meta}")).is_empty());
        assert_eq!(
            models(format!("{}\n{USAGE}", meta.replace("other_id", ID))),
            ["gpt-6-luna"]
        );
    }

    #[test]
    fn oversized_line_is_skipped_without_hiding_later_usage() {
        let mut data = vec![b'x'; MAX_ROLLOUT_LINE_BYTES + 128];
        data.push(b'\n');
        data.extend_from_slice(USAGE.as_bytes());
        assert_eq!(models(data), ["gpt-6-luna"]);
    }

    #[test]
    fn newest_same_day_rollout_wins() {
        let home = TempDir::new();
        let day = home.0.join("sessions/2026/12/21");
        fs::create_dir_all(&day).unwrap();
        fs::write(
            day.join(format!("rollout-2026-12-21T10-00-00-{ID}.jsonl")),
            MATCH,
        )
        .unwrap();
        fs::write(
            day.join(format!("rollout-2026-12-21T12-00-00-{ID}.jsonl")),
            USAGE,
        )
        .unwrap();
        assert_eq!(
            observed_models_in_home(&home.0, "", &format!("session id: {ID}")),
            ["gpt-6-luna"]
        );
    }

    #[test]
    fn invalid_utf8_does_not_hide_later_usage() {
        let mut data = b"tool output \xff\xfe\ntoken_usage_record {\n".to_vec();
        data.extend_from_slice(USAGE.as_bytes());
        assert_eq!(models(data), ["gpt-6-luna"]);
    }

    #[test]
    fn newest_directory_wins_with_strict_name_and_depth() {
        let home = TempDir::new();
        let root = home.0.join("sessions");
        let recent = root.join("2026/12/21");
        let older = root.join("2025/12/21");
        fs::create_dir_all(recent.join("extra")).unwrap();
        fs::create_dir_all(&older).unwrap();
        let name = format!("rollout-test-{ID}.jsonl");
        fs::write(recent.join("extra").join(&name), MATCH).unwrap();
        fs::write(recent.join(format!("other-{ID}.jsonl")), MATCH).unwrap();
        fs::write(recent.join(format!("rollout-test-x{ID}.jsonl")), MATCH).unwrap();
        assert_eq!(find_rollout(&root, ID), None);
        fs::write(older.join(&name), MATCH).unwrap();
        fs::write(recent.join(&name), USAGE).unwrap();
        assert_eq!(
            observed_models_in_home(&home.0, "", &format!("session id: {ID}")),
            ["gpt-6-luna"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_rollout_and_subdirectory_are_ignored() {
        use std::os::unix::fs::symlink;
        let home = TempDir::new();
        let root = home.0.join("sessions");
        let outside = home.0.join("outside");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&outside).unwrap();
        let name = format!("rollout-test-{ID}.jsonl");
        fs::write(outside.join(&name), USAGE).unwrap();
        symlink(outside.join(&name), root.join(&name)).unwrap();
        symlink(outside, root.join("2026")).unwrap();
        assert_eq!(find_rollout(&root, ID), None);
    }
}
