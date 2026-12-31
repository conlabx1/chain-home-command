use super::{
    install_binary, install_under, join_rel, read, reject_symlink_ancestors, sh_quote, CHECKLIST,
    SKILL,
};
use serde_json::{json, Value};
use std::{io, path::Path};

struct CursorHookSpec {
    cursor_event: &'static str,
    hook_event: &'static str,
    fail_closed: bool,
}

const CURSOR_HOOK_SPECS: [CursorHookSpec; 4] = [
    CursorHookSpec {
        cursor_event: "beforeSubmitPrompt",
        hook_event: "PreInvocation",
        fail_closed: true,
    },
    CursorHookSpec {
        cursor_event: "beforeShellExecution",
        hook_event: "PreToolUse",
        fail_closed: true,
    },
    CursorHookSpec {
        cursor_event: "afterFileEdit",
        hook_event: "PostToolUse",
        fail_closed: false,
    },
    CursorHookSpec {
        cursor_event: "stop",
        hook_event: "Stop",
        fail_closed: false,
    },
];

fn format_cursor_command_path(raw: &str, windows: bool) -> String {
    if windows {
        format!("\"{}\"", raw.replace('"', r#"\""#))
    } else {
        sh_quote(raw)
    }
}

fn cursor_command_path(path: &Path) -> String {
    format_cursor_command_path(&path.to_string_lossy(), cfg!(windows))
}

fn cursor_hooks(executable: &Path) -> Vec<(&'static str, &'static str, String, bool)> {
    let bin = cursor_command_path(executable);
    CURSOR_HOOK_SPECS
        .iter()
        .map(|spec| {
            (
                spec.cursor_event,
                spec.hook_event,
                format!("{bin} hook {} --host cursor", spec.hook_event),
                spec.fail_closed,
            )
        })
        .collect()
}

fn split_leading_command_token(cmd: &str) -> Option<(String, &str)> {
    let mut s = cmd.trim();
    if let Some(after_amp) = s.strip_prefix('&') {
        if after_amp.starts_with(char::is_whitespace) {
            s = after_amp.trim_start();
        }
    }
    if s.is_empty() {
        return None;
    }
    if let Some(mut rest) = s.strip_prefix('\'') {
        let mut token = String::new();
        while !rest.is_empty() {
            if let Some(after) = rest.strip_prefix(r"'\''") {
                token.push('\'');
                rest = after;
            } else if let Some(after) = rest.strip_prefix("''") {
                token.push('\'');
                rest = after;
            } else if let Some(after) = rest.strip_prefix('\'') {
                if after.is_empty() || after.starts_with(char::is_whitespace) {
                    return Some((token, after));
                }
                return None;
            } else if let Some(ch) = rest.chars().next() {
                token.push(ch);
                rest = &rest[ch.len_utf8()..];
            }
        }
        return None;
    }
    if let Some(mut rest) = s.strip_prefix('"') {
        let mut token = String::new();
        while !rest.is_empty() {
            if let Some(after) = rest.strip_prefix(r#"\""#) {
                token.push('"');
                rest = after;
            } else if let Some(after) = rest.strip_prefix('"') {
                if after.is_empty() || after.starts_with(char::is_whitespace) {
                    return Some((token, after));
                }
                return None;
            } else if let Some(ch) = rest.chars().next() {
                token.push(ch);
                rest = &rest[ch.len_utf8()..];
            }
        }
        return None;
    }
    match s.find(char::is_whitespace) {
        Some(idx) => Some((s[..idx].to_owned(), &s[idx..])),
        None => Some((s.to_owned(), "")),
    }
}

fn is_chain_home_cursor_entry(entry: &Value, hook_event: &str) -> bool {
    let Some(cmd) = entry.get("command").and_then(Value::as_str) else {
        return false;
    };
    let Some((bin, rest)) = split_leading_command_token(cmd) else {
        return false;
    };
    let basename = bin.rsplit(['/', '\\']).next().unwrap_or("");
    if !matches!(
        basename.to_ascii_lowercase().as_str(),
        "chain-home" | "chain-home.exe"
    ) {
        return false;
    }
    let args = rest.trim();
    args == format!("hook {hook_event} --host cursor")
        || args == format!("hook {hook_event} --host claude")
        || args == format!("hook {hook_event}")
}

pub(super) fn cursor_hooks_json(
    existing: Option<Vec<u8>>,
    executable: &Path,
    force: bool,
) -> io::Result<Vec<u8>> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid Cursor hook settings");
    let mut root: Value = match existing {
        Some(bytes) => serde_json::from_slice(&bytes)?,
        None => json!({"version": 1, "hooks": {}}),
    };
    let obj = root.as_object_mut().ok_or_else(invalid)?;
    if force || !obj.contains_key("version") {
        obj.insert("version".into(), json!(1));
    }
    let hooks = obj
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(invalid)?;

    for (cursor_event, hook_event, cmd, fail_closed) in cursor_hooks(executable) {
        let entries = hooks
            .entry(cursor_event)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(invalid)?;
        let desired = if fail_closed {
            json!({"command": cmd, "failClosed": true})
        } else {
            json!({"command": cmd})
        };
        if entries.contains(&desired) {
            continue;
        }
        if let Some(existing_entry) = entries
            .iter_mut()
            .find(|entry| is_chain_home_cursor_entry(entry, hook_event))
        {
            if force {
                *existing_entry = desired;
            } else if fail_closed && existing_entry.get("failClosed") != Some(&json!(true)) {
                if let Some(map) = existing_entry.as_object_mut() {
                    map.insert("failClosed".into(), json!(true));
                }
            }
        } else {
            entries.push(desired);
        }
    }

    let mut data = serde_json::to_vec_pretty(&root)?;
    data.push(b'\n');
    Ok(data)
}

pub(super) fn install_cursor(
    home: &Path,
    config: &Path,
    target: &Path,
    executable: &Path,
    full: bool,
    force: bool,
    dry: bool,
) -> io::Result<()> {
    let skills = join_rel(home, ".cursor/skills");
    for (name, body) in [("orchestrate", SKILL), ("launch-checklist", CHECKLIST)] {
        install_under(
            home,
            &skills.join(name).join("SKILL.md"),
            body.as_bytes(),
            force,
            dry,
            false,
        )?;
    }
    if !full {
        return Ok(());
    }

    let hooks_path = join_rel(target, ".cursor/hooks.json");
    reject_symlink_ancestors(target, &hooks_path)?;
    let stable_bin = config
        .join("bin")
        .join(format!("chain-home{}", std::env::consts::EXE_SUFFIX));
    let data = cursor_hooks_json(read(&hooks_path)?, &stable_bin, force)?;
    install_binary(config, &stable_bin, executable, dry)?;
    if install_under(target, &hooks_path, &data, true, dry, false)? && dry {
        println!("Cursor 훅 설정 병합 미리 보기");
        for (cursor_event, _, cmd, fail_closed) in cursor_hooks(&stable_bin) {
            if fail_closed {
                println!("  {cursor_event}: {cmd} (failClosed: true)");
            } else {
                println!("  {cursor_event}: {cmd}");
            }
        }
        println!("기존 .cursor/hooks.json 사용자 설정은 보존됩니다.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        init::{Layout, Mode, TargetHost},
        test_support::TempDir,
    };
    use std::fs;

    #[test]
    fn cursor_command_path_quotes_unix_and_windows_safely() {
        assert_eq!(
            format_cursor_command_path("/Users/example/bin's/chain-home", false),
            r"'/Users/example/bin'\''s/chain-home'"
        );
        assert_eq!(
            format_cursor_command_path(r"C:\Users\example\chain-home\bin\chain-home.exe", true),
            r#""C:\Users\example\chain-home\bin\chain-home.exe""#
        );
    }

    #[test]
    fn is_chain_home_cursor_entry_anchors_strictly_at_command_start() {
        assert!(is_chain_home_cursor_entry(
            &json!({"command": "'/opt/example/chain-home' hook PreInvocation --host cursor"}),
            "PreInvocation"
        ));
        assert!(is_chain_home_cursor_entry(
            &json!({"command": "'/opt/example/chain-home' hook PreInvocation --host claude"}),
            "PreInvocation"
        ));
        assert!(is_chain_home_cursor_entry(
            &json!({"command": r#""C:\Users\example\bin\chain-home.exe" hook PreToolUse --host cursor"#}),
            "PreToolUse"
        ));
        assert!(is_chain_home_cursor_entry(
            &json!({"command": r"& 'C:\Users\example\bin\chain-home.exe' hook PreToolUse --host cursor"}),
            "PreToolUse"
        ));
        assert!(!is_chain_home_cursor_entry(
            &json!({"command": "echo '/opt/example/chain-home' hook PreInvocation --host cursor"}),
            "PreInvocation"
        ));
        assert!(!is_chain_home_cursor_entry(
            &json!({"command": "custom-guard && '/opt/example/chain-home' hook PreToolUse --host cursor"}),
            "PreToolUse"
        ));
        assert!(!is_chain_home_cursor_entry(
            &json!({"command": "'/opt/example/other-tool' hook PreInvocation --host cursor"}),
            "PreInvocation"
        ));
        assert!(!is_chain_home_cursor_entry(
            &json!({"command": "'/opt/example/chain-home' hook PreInvocation --host cursor && evil"}),
            "PreInvocation"
        ));
    }

    #[test]
    fn cursor_hooks_json_preserves_custom_entries_upgrades_fail_closed_and_respects_force() {
        let exe = Path::new("/opt/example/bin/chain-home");
        let existing = br#"{
            "version": 1,
            "hooks": {
                "beforeShellExecution": [
                    {"command": "custom-guard"},
                    {"command": "echo '/old/chain-home' hook PreToolUse --host cursor"}
                ],
                "beforeSubmitPrompt": [{"command": "'/old/chain-home' hook PreInvocation --host claude"}]
            }
        }"#
        .to_vec();

        let kept = cursor_hooks_json(Some(existing.clone()), exe, false).unwrap();
        let kept_val: Value = serde_json::from_slice(&kept).unwrap();
        assert_eq!(kept_val["version"], 1);
        assert_eq!(
            kept_val["hooks"]["beforeShellExecution"][0]["command"],
            "custom-guard"
        );
        assert_eq!(
            kept_val["hooks"]["beforeShellExecution"][2]["failClosed"],
            true
        );
        assert!(kept_val["hooks"]["beforeShellExecution"][2]["command"]
            .as_str()
            .unwrap()
            .ends_with(" hook PreToolUse --host cursor"));
        assert!(kept_val["hooks"]["beforeSubmitPrompt"][0]["command"]
            .as_str()
            .unwrap()
            .contains("/old/chain-home"));
        assert_eq!(
            kept_val["hooks"]["beforeSubmitPrompt"][0]["failClosed"],
            true
        );

        let forced = cursor_hooks_json(Some(existing), exe, true).unwrap();
        let forced_val: Value = serde_json::from_slice(&forced).unwrap();
        assert_eq!(
            forced_val["hooks"]["beforeSubmitPrompt"][0]["failClosed"],
            true
        );
        assert!(forced_val["hooks"]["beforeSubmitPrompt"][0]["command"]
            .as_str()
            .unwrap()
            .ends_with(" hook PreInvocation --host cursor"));
        assert!(forced_val["hooks"]["beforeSubmitPrompt"][0]["command"]
            .as_str()
            .unwrap()
            .contains("/opt/example/bin/chain-home"));
        assert_eq!(
            forced_val["hooks"]["afterFileEdit"][0]["failClosed"],
            Value::Null
        );
        assert_eq!(forced_val["hooks"]["stop"][0]["failClosed"], Value::Null);
    }

    #[test]
    fn install_cursor_copies_stable_binary_respects_lite_mode_and_converges() {
        let tmp = TempDir::new();
        let home = tmp.0.join("home");
        let config = tmp.0.join("config");
        let target = tmp.0.join("repo");
        let exe = tmp.0.join("chain-home");
        fs::write(&exe, "bin").unwrap();

        let layout = Layout {
            home: home.clone(),
            config: config.clone(),
            executable: exe.clone(),
        };
        // Mode::Lite installs Cursor skills only and skips hooks and stable binary.
        layout
            .init(Mode::Lite, TargetHost::Cursor, &target, false, false)
            .unwrap();
        assert!(join_rel(&home, ".cursor/skills/orchestrate/SKILL.md").is_file());
        assert!(join_rel(&home, ".cursor/skills/launch-checklist/SKILL.md").is_file());
        assert!(!target.join(".cursor").exists());
        assert!(!config.join("bin").exists());

        // Dry run in Mode::Full writes no hooks or binary.
        layout
            .init(Mode::Full, TargetHost::Cursor, &target, false, true)
            .unwrap();
        assert!(!target.join(".cursor").exists());
        assert!(!config.join("bin").exists());

        // Real Mode::Full installs stable binary first and wires hooks to it with --host cursor.
        layout
            .init(Mode::Full, TargetHost::Cursor, &target, false, false)
            .unwrap();
        let stable_bin = config
            .join("bin")
            .join(format!("chain-home{}", std::env::consts::EXE_SUFFIX));
        assert_eq!(fs::read_to_string(&stable_bin).unwrap(), "bin");
        let hooks_file = join_rel(&target, ".cursor/hooks.json");
        let first = fs::read(&hooks_file).unwrap();
        let parsed: Value = serde_json::from_slice(&first).unwrap();
        assert_eq!(parsed["version"], 1);
        assert_eq!(parsed["hooks"]["beforeSubmitPrompt"][0]["failClosed"], true);
        let cmd = parsed["hooks"]["beforeSubmitPrompt"][0]["command"]
            .as_str()
            .unwrap();
        assert!(cmd.contains(&stable_bin.to_string_lossy().into_owned()));
        assert!(cmd.ends_with(" hook PreInvocation --host cursor"));
        assert_eq!(
            parsed["hooks"]["beforeShellExecution"][0]["failClosed"],
            true
        );

        layout
            .init(Mode::Full, TargetHost::Cursor, &target, false, false)
            .unwrap();
        assert_eq!(fs::read(&hooks_file).unwrap(), first);
    }

    #[cfg(unix)]
    #[test]
    fn install_cursor_and_scaffold_reject_symlink_ancestors() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new();
        let outside = tmp.0.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let home = tmp.0.join("home");
        let config = tmp.0.join("config");
        let target = tmp.0.join("repo");
        fs::create_dir_all(&target).unwrap();
        let exe = tmp.0.join("chain-home");
        fs::write(&exe, "bin").unwrap();

        // Symlinked .cursor directory escaping repo must fail closed.
        symlink(&outside, target.join(".cursor")).unwrap();
        let err = install_cursor(&home, &config, &target, &exe, true, false, false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(!outside.join("hooks.json").exists());

        // Symlinked target_dir itself must fail closed.
        let link_target = tmp.0.join("repo-link");
        symlink(&outside, &link_target).unwrap();
        let err =
            install_cursor(&home, &config, &link_target, &exe, true, false, false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // Symlinked docs directory under target_dir must fail closed in scaffold.
        let target2 = tmp.0.join("repo2");
        fs::create_dir_all(&target2).unwrap();
        symlink(&outside, target2.join("docs")).unwrap();
        let err = crate::init::scaffold(&target2, false, false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(!outside.join("verification").exists());
    }
}
