use super::*;
use crate::test_support::TempDir;
use serde_json::json;

fn check_models(check: impl Fn(&str) -> bool, yes: &[&str], no: &[&str]) {
    assert!(yes.iter().all(|m| check(m)), "{yes:?}");
    assert!(!no.iter().any(|m| check(m)), "{no:?}");
}

fn args(raw: &str) -> Vec<String> {
    raw.split('|')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

// A case may request a fresh directory and, for sync tests, both CLI homes.
macro_rules! mode_cases {
    ($($(#[$attr:meta])* $name:ident($($tmp:ident $(; $paths:pat, $claude:pat, $codex:pat)?)?) $body:block)*) => {$(
        $(#[$attr])* #[test]
        fn $name() -> io::Result<()> {
            $(let $tmp = TempDir::new();
              $(let ($paths, $claude, $codex) = setup(&$tmp)?;)?)?
            $body
            Ok(())
        }
    )*};
}
pub(super) use mode_cases;

mode_cases! {
persistence_and_validation(tmp) {
    let paths = ModePaths::isolated(&tmp.0);
    let set = |u, p, clear, ts| set_modes_and_sync(&paths, u, p, clear, ts);
    let load = || SessionModes::load(&tmp.0);
    let file = tmp.0.join("modes.json");
    assert_eq!(load()?, SessionModes::default());
    for (u, p, clear) in [(None, None, false), (Some(true), None, true), (None, Some(false), true), (Some(true), Some(true), true)] {
        assert_eq!(set(u, p, clear, 10).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
    assert!(!file.exists());
    for (u, p, clear, ts, claude, codex) in [
        (Some(true), None, false, 1_700_000_000, true, false), (None, Some(true), false, 1_700_000_123, true, true),
        (None, None, true, -5, false, false),
    ] {
        let expected = SessionModes { claude_ultracode:claude, gpt_astra_persistent:codex, updated_at:ts.max(0), ..Default::default() };
        for result in [set(u,p,clear,ts)?, load()?] { assert_eq!(result, expected); }
    }
    for bad in [
        "{not json", r#"{"claudePreviousUltracode":"on"}"#, r#"{"claudePreviousEffort":"hi gh"}"#,
        r#"{"claudePreviousEffort":"abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklm"}"#,
        r#"{"codexPreviousEffort":"hi gh"}"#,
        r#"{"codexPreviousEffort":"abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklm"}"#,
        r#"{"claudeUltracode":true,"extra":1}"#, r#"{"claudeUltracode":true,"updatedAt":-1}"#, r#"{"claudeUltracode":"yes"}"#,
    ] {
        fs::write(&file, bad)?;
        for result in [load(), set(Some(true), None, false, 10), set(None, None, true, 10)] {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData, "{bad}");
        }
        assert_eq!(fs::read_to_string(&file)?, bad);
    }
}
exact_model_and_engine_boundaries() {
    let cli = |cmd:&str| EngineConfig { kind:"cli".into(), command:cmd.into(), ..Default::default() };
    for (check, cmd, path, alias) in [
        (is_claude_cli as fn(&EngineConfig) -> bool, "claude", "/usr/local/bin/CLAUDE.exe", "claude-wrapper"),
        (is_codex_cli, "codex", "C:/tools/Codex.cmd", "codex-proxy"),
    ] {
        assert!(check(&cli(cmd)) && check(&cli(path)) && !check(&cli(alias)));
        assert!(!check(&EngineConfig { kind: "http".into(), ..cli(cmd) }));
    }
    check_models(is_haiku_model, &["claude-haiku-5-5", " HAIKU ", "anthropic/claude-haiku"], &["claude-opus-5-6", "claude-sonnet-5-5", ""]);
    check_models(is_gpt_6_3_astra, &["gpt-6.3-astra", " GPT-6.3-ASTRA ", "gpt-6.3-astra-2026-12-01", "gpt-6.3-astra@20261201"],
        &["gpt-6.2-astra", "gpt-6.2-sol", "gpt-6-luna", "gpt-6.3-astrax", ""]);
}
persistent_cache(tmp) {
    let path = tmp.0.join("models_cache.json");
    let supports = |s: &str| codex_model_supports_persistent_in(&tmp.0, s);
    let models = || detected_persistent_models(&tmp.0);
    for data in [None, Some("{corrupt json"), Some("")] {
        match data {
            None => (), Some("") => fs::File::create(&path)?.set_len(MAX_MODELS_CACHE_BYTES + 1)?, Some(raw) => fs::write(&path, raw)?,
        }
        check_models(supports, &["gpt-6.3-astra"], &["gpt-6.4-astra"]);
        assert_eq!(models(), ["gpt-6.3-astra"]);
    }
    let cache = |rows: &[(&str, &str)]| {
        let list: Vec<_> = rows.iter().map(|(slug, levels)| {
            let levels: Vec<_> = levels.split_whitespace().map(|e| json!({"effort":e})).collect();
            json!({"slug":slug,"supported_reasoning_levels":levels})
        }).collect();
        fs::write(&path, json!({"models":list}).to_string())
    };
    cache(&[("gpt-6.4-astra", "high PERSISTENT"), ("gpt-6.3-astra", "high"), ("gpt-6.4-sol", "medium"), ("gpt-6", "persistent")])?;
    check_models(supports, &["gpt-6.4-astra", " GPT-6.4-ASTRA ", "gpt-6.4-astra-2027-01-15", "gpt-6.4-astra@20270115", "gpt-6"],
        &["gpt-6.3-astra", "gpt-6.4-sol", "gpt-6-luna", "", "<synthetic>"]);
    cache(&[(" gpt-6.5-nova ", "persistent"), ("gpt-6.4-astra", "Persistent"), ("gpt-6.4-astra", "persistent"), ("   ", "persistent"),
        ("gpt-6.2-sol", "high")])?;
    assert_eq!(models(), ["gpt-6.4-astra", "gpt-6.5-nova"]);
    cache(&[("gpt-6.2-sol", "high")])?;
    assert_eq!(models(), ["gpt-6.3-astra"]);
}
claude_argv() {
    let mut missing = args("-p|--effort|--settings|{}");
    normalize_claude_effort(&mut missing);
    assert_eq!(missing, args("-p|--settings|{}|--effort|xhigh"));
    let claude = EngineConfig { kind:"cli".into(), command:"claude".into(), ..Default::default() };
    let on = SessionModes { claude_ultracode: true, updated_at: 1, ..Default::default() };
    let opus = "claude-opus-5-6";
    for (input, expected) in [
        ("-p|--|--settings|prompt", r#"-p|--settings|{"ultracode":true}|--effort|xhigh|--|--settings|prompt"#),
        (r#"-p|--effort|high|--effort=medium|--settings|{"verbose":true,"ultracode":false}|--|--effort|keep-positional"#,
            r#"-p|--settings|{"ultracode":true,"verbose":true}|--effort|xhigh|--|--effort|keep-positional"#),
        (r#"-p|--settings={"theme":"dark"}"#, r#"-p|--settings={"theme":"dark","ultracode":true}|--effort|xhigh"#),
    ] {
        let mut argv = args(input);
        assert_eq!(apply_to_argv(&mut argv, &claude, "write", opus, &on), ["ultracode"]);
        assert_eq!(argv, args(expected));
    }
    let enabled = SessionModes { claude_ultracode: true, ..Default::default() };
    let check = |mode, model, modes: &SessionModes, input: &str, expected: &str| {
        let mut argv = args(input);
        assert!(apply_to_argv(&mut argv, &claude, mode, model, modes).is_empty());
        assert_eq!(argv, args(expected));
    };
    for tail in [
        "|/etc/settings.json", "=/etc/settings.json", "|{broken", "|[]", "|true", "=[]", "=true", "",
        r#"|{"a":1}|--settings|/path/overrides.json"#,
    ] {
        let input = format!("-p|--settings{tail}");
        check("write", opus, &enabled, &input, &input);
    }
    check("readonly", opus, &enabled, "-p|--effort|high", r#"-p|--effort|high|--settings|{"ultracode":false}"#);
    check("write", "claude-haiku-5-5", &enabled, "-p|--effort=low", r#"-p|--effort=low|--settings|{"ultracode":false}"#);
    for (mode, model) in [("readonly", "opus"), ("write", "haiku")] {
        let raw = r#"--settings={"theme":"light","ultracode":true}"#;
        check(mode, model, &enabled, raw, &raw.replace("true", "false"));
        check(mode, model, &SessionModes::default(), "--effort|high", "--effort|high");
    }
}
codex_argv(tmp) {
    let enabled = SessionModes { gpt_astra_persistent: true, updated_at: 1, ..Default::default() };
    let codex = EngineConfig { kind:"cli".into(), command:"codex".into(), ..Default::default() };
    let apply = |v: &mut Vec<String>, mode, model| apply_to_argv_in(v, &codex, mode, model, &enabled, &tmp.0);
    let rest = "-ccustom=1|--config=sandbox_mode=workspace-write";
    let positional = "--|-c|model_reasoning_effort=keep-positional";
    let base = "exec|-c|approval_policy=never";
    let short = r#"-c=model_reasoning_effort=minimal|-cmodel_reasoning_effort="high""#;
    let long = r#"--config| model_reasoning_effort = high|--config=model_reasoning_effort="medium""#;
    let mut v = args(&format!(r#"{base}|-c|model_reasoning_effort="low"|{long}|{short}|{rest}|{positional}"#));
    assert_eq!(apply(&mut v, "write", "gpt-6.3-astra-2026-12-01"), ["persistent"]);
    assert_eq!(v, args(&format!(r#"{base}|{rest}|-c|model_reasoning_effort="persistent"|{positional}"#)));
    for (mode, model) in [("write", "gpt-6.2-sol"), ("readonly", "gpt-6.3-astra")] {
        let mut v = args("exec");
        assert!(apply(&mut v, mode, model).is_empty() && v == ["exec"]);
    }
}
sandbox_claude_hooks() {
    let setting = r#"--settings|{"disableAllHooks":true}"#;
    for (prefix, suffix) in [("", ""), ("--settings|/tmp/s.json", ""), ("--settings=/tmp/s.json", ""), ("-p", "--|--settings|{}")] {
        let mut v = args(&format!("{prefix}|{suffix}"));
        assert!(apply_claude_disable_hooks(&mut v));
        assert_eq!(v, args(&format!("{prefix}|{setting}|{suffix}")));
    }
    let mut missing = args("--settings|--");
    assert!(!apply_claude_disable_hooks(&mut missing) && missing == ["--settings", "--"]);
    for sep in ["|", "="] {
        let mut v = args(&format!(r#"--settings{sep}{{"autoMemoryEnabled":false}}"#));
        assert!(apply_claude_disable_hooks(&mut v));
        assert_eq!(v.len(), if sep == "=" {1} else {2});
        let merged = if sep == "=" { v[0].strip_prefix("--settings=").unwrap() } else { &v[1] };
        assert_eq!(serde_json::from_str::<Value>(merged)?, json!({"autoMemoryEnabled":false,"disableAllHooks":true}));
    }
}
}
