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
            execute(
                &e,
                "readonly",
                &tmp.0,
                "inspect",
                "fixture-model",
                false,
                &[]
            )
            .unwrap(),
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
    let error = execute(&e, "readonly", &tmp.0, "inspect", "model", false, &[])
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
        execute(&e, "readonly", &tmp.0, "inspect", "model", false, &[]).unwrap(),
        "reflected [REDACTED]"
    );
    assert_eq!(req.join().unwrap().body["max_tokens"], 53);
    assert_eq!(
        execute(&e, "write", &tmp.0, "edit", "model", false, &[])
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
            &[],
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
        assert!(response_text(&response(&invalid), "openai", true, &tmp.0, KEY, &[]).is_err());
        assert_eq!(fs::read_to_string(tmp.0.join("item")).unwrap(), "old\n");
    }
    response_text(&response(patch), "openai", true, &tmp.0, KEY, &[]).unwrap();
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
            KEY,
            &[]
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
            KEY,
            &[]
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

#[test]
fn readiness_requires_a_supported_provider_endpoint_model_and_credential() {
    let tmp = TempDir::new();
    let mut e = engine("openai-api", "http://127.0.0.1/v1".into());
    e.model = Some("fixture-model".into());
    for provider in ["openai", "openai-compatible", "anthropic", "gemini"] {
        e.provider = provider.into();
        assert!(ready(&e, &tmp.0));
    }
    e.provider = "unknown".into();
    assert!(!ready(&e, &tmp.0));
    e.provider = "openai".into();
    for model in [None, Some(String::new()), Some(" ".into())] {
        e.model = model;
        assert!(!ready(&e, &tmp.0));
    }
    e.model = Some("fixture-model".into());
    for endpoint in ["", "   "] {
        e.endpoint = endpoint.into();
        assert!(!ready(&e, &tmp.0));
    }
    e.endpoint = "http://127.0.0.1/v1".into();
    e.api_key_cmd.clear();
    assert!(!ready(&e, &tmp.0));
}

#[test]
fn patch_headers_check_both_paths_and_decode_git_escaping() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    let protected = [ProtectedPathConfig {
        path: "vault".into(),
        allow_exceptions: vec!["public".into()],
    }];
    let check = |patch: &str| check_patch_paths(&tmp.0, patch, &protected);
    for header in [
        "diff --git a/vault/file b/safe",
        "diff --git a/safe b/vault/file",
        r#"diff --git "a/good" "b/\166ault/data""#,
        r#"diff --git "a/va\165lt/file" b/good"#,
        "rename from vault/old",
        "rename to vault/new",
        r#"rename to "va\165lt/new""#,
        "copy from vault/old",
        "copy to vault/new",
        "--- a/vault/item\t2026",
        "+++ b/vault/item",
        r#"+++ "b/vault/a\tb""#,
        "+++ /absolute",
        "+++ b//absolute",
        "+++ b/C:/absolute",
        "+++ b/a/../b",
        "+++ b/../other",
        r#"+++ "b/\056\056/other""#,
        "+++ b/.git/config",
        "+++ b/nested/.Git/file",
        r#"rename to "\056git/hooks/item""#,
        r#"rename to "..\\escape""#,
        r#"+++ "b/foo\400""#,
        r#"+++ "b/unterminated"#,
        "@@ -1 +1 @@\n--- a/vault/file\n+++ b/vault/file",
        "--- a/good\n+++ b/good\n@@ -1 +1 @@\nrename to vault/new",
    ] {
        assert!(check(header).is_err(), "{header}");
    }
    for patch in [
        "diff --git a/normal file b/normal file",
        r#"diff --git "a/\303\251" "b/\303\251""#,
        "--- /dev/null\n+++ b/vault/public/item\n@@ -0,0 +1 @@\n+new",
        "--- a/old\n+++ /dev/null\n@@ -1 +0,0 @@\n-old",
        "--- a/a\n+++ b/a\n@@ -1 +1 @@\n--- old\n+++ new",
        "rename from old name\nrename to vault/public/new name",
    ] {
        check(patch).unwrap();
    }
    assert_eq!(
        patch_path(r#""caf\303\251\t\"file\"""#).unwrap(),
        "café\t\"file\""
    );
}

#[cfg(unix)]
#[test]
fn patch_paths_cannot_follow_a_link_outside_the_root_or_into_protected_data() {
    let tmp = TempDir::new();
    let repo = tmp.0.join("repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir(repo.join("vault")).unwrap();
    std::os::unix::fs::symlink("vault", repo.join("link")).unwrap();
    std::os::unix::fs::symlink("..", repo.join("outside")).unwrap();
    let paths = [ProtectedPathConfig {
        path: "vault".into(),
        ..Default::default()
    }];
    for header in ["+++ b/link/file", "+++ b/outside/file"] {
        assert!(check_patch_paths(&repo, header, &paths).is_err());
    }
}

#[test]
fn rejected_http_write_keeps_every_file_unchanged() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    fs::write(tmp.0.join("one"), "old\n").unwrap();
    fs::write(tmp.0.join("two"), "old\n").unwrap();
    let paths = [ProtectedPathConfig {
        path: "two".into(),
        ..Default::default()
    }];
    for (target, kind) in [
        ("two", io::ErrorKind::PermissionDenied),
        ("../outside", io::ErrorKind::InvalidData),
    ] {
        let patch = format!("```diff\n--- a/one\n+++ b/one\n@@ -1 +1 @@\n-old\n+new\n--- a/{target}\n+++ b/{target}\n@@ -1 +1 @@\n-old\n+new\n```");
        let data = json!({"choices":[{"message":{"content":patch}}]});
        let error = response_text(&data, "openai", true, &tmp.0, KEY, &paths).unwrap_err();
        assert_eq!(error.kind(), kind);
        for file in ["one", "two"] {
            assert_eq!(fs::read_to_string(tmp.0.join(file)).unwrap(), "old\n");
        }
    }
}

#[test]
fn offline_response_checks_the_complete_diff_before_applying_quoted_renames() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    tmp.git(&["config", "core.autocrlf", "false"]);
    fs::write(tmp.0.join("first file"), "original\n").unwrap();
    fs::write(tmp.0.join("second"), "original\n").unwrap();
    tmp.git(&["add", "."]);
    let diff = r#"```diff
diff --git a/first file b/first file
--- a/first file
+++ b/first file
@@ -1 +1 @@
-original
+updated
diff --git a/second "b/\164hird"
similarity index 100%
rename from second
rename to "\164hird"
```"#;
    let run = |patch: &str, paths: &[ProtectedPathConfig]| {
        let data = json!({"content":[{"text":patch}]});
        response_text(&data, "anthropic", true, &tmp.0, KEY, paths)
    };
    let paths = [ProtectedPathConfig {
        path: "third".into(),
        ..Default::default()
    }];
    assert_eq!(
        run(diff, &paths).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(run(&diff.replace("original", "missing"), &[]).is_err());
    tmp.git(&["diff", "--exit-code"]);
    assert!(!tmp.0.join("third").exists());
    assert_eq!(run(diff, &[]).unwrap(), "Patch applied");
    assert_eq!(
        fs::read_to_string(tmp.0.join("first file")).unwrap(),
        "updated\n"
    );
    assert_eq!(
        fs::read_to_string(tmp.0.join("third")).unwrap(),
        "original\n"
    );
    assert!(!tmp.0.join("second").exists());
}

#[test]
fn patch_rejects_symlink_gitlink_exec_modes_binary_and_dangling_symlinks() {
    let tmp = TempDir::new();
    tmp.git(&["init", "-q"]);
    let protected = [ProtectedPathConfig {
        path: "vault".into(),
        ..Default::default()
    }];
    let check = |patch: &str| check_patch_paths(&tmp.0, patch, &protected);

    for bad in [
        "diff --git a/link b/link\nnew file mode 120000\n--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+/etc/passwd",
        "diff --git a/file b/file\nold mode 100644\nnew mode 120000\n--- a/file\n+++ b/file\n@@ -1 +1 @@\n-a\n+/etc/passwd",
        "diff --git a/sub b/sub\nnew file mode 160000\n--- /dev/null\n+++ b/sub\n@@ -0,0 +1 @@\n+Subproject commit 1234",
        "diff --git a/run.sh b/run.sh\nnew file mode 100755\n--- /dev/null\n+++ b/run.sh\n@@ -0,0 +1 @@\n+#!/bin/sh",
        "diff --git a/run.sh b/run.sh\nold mode 100644\nnew mode 100755\n--- a/run.sh\n+++ b/run.sh\n@@ -1 +1 @@\n-a\n+b",
        "diff --git a/run.sh b/run.sh\nold mode 100755\nnew mode 100644\n--- a/run.sh\n+++ b/run.sh\n@@ -1 +1 @@\n-a\n+b",
        "diff --git a/run.sh b/run.sh\ndeleted file mode 100755\n--- a/run.sh\n+++ /dev/null\n@@ -1 +0,0 @@\n-a",
        "diff --git a/run.sh b/run.sh\nindex abc1234..def5678 100755\n--- a/run.sh\n+++ b/run.sh\n@@ -1 +1 @@\n-a\n+b",
        "diff --git a/link b/link\nindex abc1234..def5678 120000\n--- a/link\n+++ b/link\n@@ -1 +1 @@\n-a\n+b",
        "diff --git a/sub b/sub\nindex abc1234..def5678 160000\n--- a/sub\n+++ b/sub\n@@ -1 +1 @@\n-a\n+b",
        "diff --git a/blob.bin b/blob.bin\nnew file mode 100644\nGIT binary patch\nliteral 0\nHcmV?d00001\n",
        "diff --git a/blob.bin b/blob.bin\nBinary files /dev/null and b/blob.bin differ\n",
    ] {
        assert!(check(bad).is_err(), "expected rejection for:\n{bad}");
    }

    // Regular 100644 new file and index patches stay accepted.
    check(
        "diff --git a/ok.txt b/ok.txt\nnew file mode 100644\n--- /dev/null\n+++ b/ok.txt\n@@ -0,0 +1 @@\n+hello\n",
    )
    .unwrap();
    check(
        "diff --git a/ok.txt b/ok.txt\nindex abc1234..def5678 100644\n--- a/ok.txt\n+++ b/ok.txt\n@@ -1 +1 @@\n-old\n+new\n",
    )
    .unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("../outside-missing.txt", tmp.0.join("dangling_out")).unwrap();
        std::os::unix::fs::symlink("vault/missing.txt", tmp.0.join("dangling_vault")).unwrap();
        std::os::unix::fs::symlink(".git/hooks/pre-commit", tmp.0.join("dangling_git")).unwrap();
        for name in ["dangling_out", "dangling_vault", "dangling_git"] {
            let patch = format!(
                "diff --git a/{name} b/{name}\n--- /dev/null\n+++ b/{name}\n@@ -0,0 +1 @@\n+evil\n"
            );
            assert!(
                check(&patch).is_err(),
                "expected dangling symlink rejection for {name}"
            );
        }
    }
}
