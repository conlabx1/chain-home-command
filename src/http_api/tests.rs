use super::*;
use crate::test_support::TempDir;
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Read},
    net::TcpListener,
    thread::{self, JoinHandle},
};

const KEY: &str = "fixture-credential";
struct Request {
    path: String,
    headers: BTreeMap<String, String>,
    body: Value,
}

fn server(code: u16, body: Value) -> (String, JoinHandle<Request>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(&stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.starts_with("POST "));
        let path = line.split_whitespace().nth(1).unwrap().to_string();
        let mut headers = BTreeMap::new();
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            let (key, value) = line.trim_end().split_once(':').unwrap();
            headers.insert(key.to_ascii_lowercase(), value.trim().to_owned());
        }
        let mut data = vec![0; headers["content-length"].parse().unwrap()];
        reader.read_exact(&mut data).unwrap();
        let body = body.to_string();
        write!(stream,"HTTP/1.1 {code} Result\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
        Request {
            path,
            headers,
            body: serde_json::from_slice(&data).unwrap(),
        }
    });
    (url, handle)
}

fn engine(name: &str, url: String) -> EngineConfig {
    let mut e = builtin(name).unwrap();
    e.endpoint = url;
    e.api_key_env.clear();
    e.api_key_cmd = [
        "git",
        "-c",
        "fixture.key=fixture-credential",
        "config",
        "--get",
        "fixture.key",
    ]
    .map(String::from)
    .to_vec();
    e.max_tokens = Some(53);
    e
}

#[test]
fn all_providers_use_expected_headers_messages_and_response_paths() {
    let tmp = TempDir::new();
    for (name, response) in [
        (
            "openai-api",
            json!({"choices":[{"message":{"content":"review"}}]}),
        ),
        (
            "anthropic-api",
            json!({"content":[{"type":"text","text":"review"}]}),
        ),
        (
            "gemini-api",
            json!({"candidates":[{"content":{"parts":[{"text":"review"}]}}]}),
        ),
    ] {
        let (url, request) = server(200, response);
        let e = engine(name, url + "/v1");
        assert_eq!(
            execute(&e, "readonly", &tmp.0, "inspect", "fixture-model", false).unwrap(),
            "review"
        );
        let req = request.join().unwrap();
        assert!(!req.path.contains(KEY) && !req.body.to_string().contains(KEY));
        match name {
            "openai-api" => {
                assert_eq!(req.headers["authorization"], format!("Bearer {KEY}"));
                assert_eq!(req.path, "/v1/chat/completions");
                assert_eq!(req.body["model"], "fixture-model");
                assert_eq!(req.body["messages"][0]["content"], REVIEW);
                assert_eq!(
                    req.body["messages"][1],
                    json!({"role":"user","content":"inspect"})
                );
                assert_eq!(req.body["max_completion_tokens"], 53);
            }
            "anthropic-api" => {
                assert_eq!(req.headers["x-api-key"], KEY);
                assert_eq!(req.headers["anthropic-version"], "2023-06-01");
                assert_eq!(req.body["system"], REVIEW);
                assert_eq!(req.body["model"], "fixture-model");
                assert_eq!(req.body["max_tokens"], 53);
                assert_eq!(req.body["messages"][0]["content"], "inspect");
            }
            _ => {
                assert_eq!(req.headers["x-goog-api-key"], KEY);
                assert_eq!(req.path, "/v1/models/fixture-model:generateContent");
                assert_eq!(req.body["systemInstruction"]["parts"][0]["text"], REVIEW);
                assert_eq!(req.body["contents"][0]["parts"][0]["text"], "inspect");
                assert_eq!(req.body["generationConfig"]["maxOutputTokens"], 53);
            }
        }
    }
}

#[test]
fn credential_is_redacted_from_errors_and_model_output() {
    let tmp = TempDir::new();
    let (url, req) = server(401, json!({"error":KEY}));
    let e = engine("openai-api", url);
    let error = execute(&e, "readonly", &tmp.0, "inspect", "model", false)
        .unwrap_err()
        .to_string();
    req.join().unwrap();
    assert!(error.contains("401") && !error.contains(KEY));
    let (url, req) = server(
        200,
        json!({"choices":[{"message":{"content":format!("reflected {KEY}")}}]}),
    );
    let mut e = engine("openai-api", url);
    e.provider = "openai-compatible".into();
    assert_eq!(
        execute(&e, "readonly", &tmp.0, "inspect", "model", false).unwrap(),
        "reflected [REDACTED]"
    );
    assert_eq!(req.join().unwrap().body["max_tokens"], 53);
    assert_eq!(
        execute(&e, "write", &tmp.0, "edit", "model", false)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn validates_the_entire_patch_before_writing_any_file() {
    const FIRST: &str = "```diff\n--- a/one\n+++ b/one\n@@ -1 +1 @@\n-old\n+new\n```";
    const SECOND: &str = "```diff\n--- a/two\n+++ b/two\n@@ -1 +1 @@\n-before\n+after\n```";
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    tmp.git(&["config", "core.autocrlf", "false"]);
    fs::write(tmp.0.join("one"), "old\n").unwrap();
    fs::write(tmp.0.join("two"), "before\n").unwrap();
    tmp.git(&["add", "."]);
    let run = |patch: &str| {
        let (url, request) = server(200, json!({"choices":[{"message":{"content":patch}}]}));
        let result = execute(
            &engine("openai-api", url),
            "write",
            &tmp.0,
            "edit",
            "model",
            true,
        );
        assert_eq!(
            request.join().unwrap().body["messages"][0]["content"],
            PATCH
        );
        result
    };
    let valid = format!("{FIRST}\n{SECOND}\n");
    assert!(run(&valid.replace("-before", "-missing")).is_err());
    tmp.git(&["diff", "--exit-code"]);
    assert!(run("plain text").is_err());
    assert!(run(&valid).is_ok());
    assert_eq!(fs::read_to_string(tmp.0.join("one")).unwrap(), "new\n");
    assert_eq!(fs::read_to_string(tmp.0.join("two")).unwrap(), "after\n");
}

#[test]
fn request_preparation_and_reply_processing_preserve_keys_and_patch_boundaries() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    tmp.git(&["config", "core.autocrlf", "false"]);
    fs::write(tmp.0.join("item"), "old\n").unwrap();
    let patch = "```diff\n--- a/item\n+++ b/item\n@@ -1 +1 @@\n-old\n+new\n```";
    let response = |patch: &str| json!({"choices":[{"message":{"content":patch}}]});
    let e = engine("openai-api", "http://127.0.0.1/v1".into());
    let (req, payload) = request(&e, true, "edit", "fixture-model", KEY).unwrap();
    assert_eq!(
        req.header("Authorization"),
        Some("Bearer fixture-credential")
    );
    assert_eq!(req.url(), "http://127.0.0.1/v1/chat/completions");
    assert_eq!(payload["messages"][0]["content"], PATCH);
    assert_eq!(payload["messages"][1]["content"], "edit");
    for invalid in [
        patch.replace("-old", "-wrong"),
        patch.replace("+new", KEY),
        format!("{patch}\n```diff\n"),
    ] {
        assert!(response_text(&response(&invalid), "openai", true, &tmp.0, KEY).is_err());
        assert_eq!(fs::read_to_string(tmp.0.join("item")).unwrap(), "old\n");
    }
    response_text(&response(patch), "openai", true, &tmp.0, KEY).unwrap();
    assert_eq!(fs::read_to_string(tmp.0.join("item")).unwrap(), "new\n");
    let anthropic = engine("anthropic-api", "http://127.0.0.1/v1/messages".into());
    let (req, body) = request(&anthropic, false, "inspect", "model", KEY).unwrap();
    assert_eq!(req.header("x-api-key"), Some(KEY));
    assert_eq!(body["max_tokens"], 53);
    assert_eq!(
        response_text(
            &json!({"content":[{"text":KEY}]}),
            "anthropic",
            false,
            &tmp.0,
            KEY
        )
        .unwrap(),
        "[REDACTED]"
    );
    let gemini = engine("gemini-api", "http://127.0.0.1/v1beta".into());
    let (req, body) = request(&gemini, false, "inspect", "model", KEY).unwrap();
    assert_eq!(req.header("x-goog-api-key"), Some(KEY));
    assert!(req.url().ends_with("/models/model:generateContent"));
    assert_eq!(body["systemInstruction"]["parts"][0]["text"], REVIEW);
    assert_eq!(
        response_text(
            &json!({"candidates":[{"content":{"parts":[{"text":"one"},{"text":"two"}]}}]}),
            "gemini",
            false,
            &tmp.0,
            KEY
        )
        .unwrap(),
        "one\ntwo"
    );
}

#[test]
fn key_lookup_prefers_an_existing_variable_and_expands_command_arguments() {
    let tmp = TempDir::new();
    let bad = vec![String::from("missing-credential-command")];
    let path = env::var("PATH").unwrap();
    assert!(credential("PATH", &bad, &tmp.0, &[]).is_ok_and(|s| s == path.trim()));
    let args = [
        "git",
        "-c",
        "fixture.key=$HOME",
        "config",
        "--get",
        "fixture.key",
    ]
    .map(String::from);
    assert!(
        credential("", &args, &tmp.0, &[]).is_ok_and(|value| value == home_dir().to_string_lossy())
    );
}
