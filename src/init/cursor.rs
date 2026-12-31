use super::{command_path, install, join_rel, read, CHECKLIST, SKILL};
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

fn cursor_hooks(executable: &Path) -> Vec<(&'static str, &'static str, String, bool)> {
    let bin = command_path(executable);
    CURSOR_HOOK_SPECS
        .iter()
        .map(|spec| {
            (
                spec.cursor_event,
                spec.hook_event,
                format!("{bin} hook {} --host claude", spec.hook_event),
                spec.fail_closed,
            )
        })
        .collect()
}

fn is_chain_home_cursor_entry(entry: &Value, hook_event: &str) -> bool {
    let suffix = format!(" hook {hook_event} --host claude");
    entry
        .get("command")
        .and_then(Value::as_str)
        .is_some_and(|cmd| cmd.contains(&suffix))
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
    target: &Path,
    executable: &Path,
    force: bool,
    dry: bool,
) -> io::Result<()> {
    let skills = join_rel(home, ".cursor/skills");
    for (name, body) in [("orchestrate", SKILL), ("launch-checklist", CHECKLIST)] {
        install(
            &skills.join(name).join("SKILL.md"),
            body.as_bytes(),
            force,
            dry,
            false,
        )?;
    }

    let hooks_path = join_rel(target, ".cursor/hooks.json");
    let data = cursor_hooks_json(read(&hooks_path)?, executable, force)?;
    if install(&hooks_path, &data, true, dry, false)? && dry {
        println!("Cursor 훅 설정 병합 미리 보기");
        for (cursor_event, _, cmd, fail_closed) in cursor_hooks(executable) {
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
    use crate::test_support::TempDir;
    use std::fs;

    #[test]
    fn cursor_hooks_json_preserves_custom_entries_and_respects_force() {
        let exe = Path::new("/opt/chain-home/bin/chain-home");
        let existing = br#"{
            "version": 1,
            "hooks": {
                "beforeShellExecution": [{"command": "custom-guard"}],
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
            kept_val["hooks"]["beforeShellExecution"][1]["failClosed"],
            true
        );
        assert!(kept_val["hooks"]["beforeSubmitPrompt"][0]["command"]
            .as_str()
            .unwrap()
            .contains("/old/chain-home"));

        let forced = cursor_hooks_json(Some(existing), exe, true).unwrap();
        let forced_val: Value = serde_json::from_slice(&forced).unwrap();
        assert_eq!(
            forced_val["hooks"]["beforeSubmitPrompt"][0]["failClosed"],
            true
        );
        assert!(forced_val["hooks"]["beforeSubmitPrompt"][0]["command"]
            .as_str()
            .unwrap()
            .contains("/opt/chain-home/bin/chain-home"));
        assert_eq!(
            forced_val["hooks"]["beforeShellExecution"][0]["command"],
            "custom-guard"
        );
        assert_eq!(
            forced_val["hooks"]["afterFileEdit"][0]["failClosed"],
            Value::Null
        );
        assert_eq!(forced_val["hooks"]["stop"][0]["failClosed"], Value::Null);
    }

    #[test]
    fn install_cursor_supports_dry_run_and_converges() {
        let tmp = TempDir::new();
        let home = tmp.0.join("home");
        let target = tmp.0.join("repo");
        let exe = tmp.0.join("chain-home");
        fs::write(&exe, "bin").unwrap();

        install_cursor(&home, &target, &exe, false, true).unwrap();
        assert!(!home.exists());
        assert!(!target.exists());

        install_cursor(&home, &target, &exe, false, false).unwrap();
        assert!(join_rel(&home, ".cursor/skills/orchestrate/SKILL.md").is_file());
        assert!(join_rel(&home, ".cursor/skills/launch-checklist/SKILL.md").is_file());
        let hooks_file = join_rel(&target, ".cursor/hooks.json");
        let first = fs::read(&hooks_file).unwrap();
        let parsed: Value = serde_json::from_slice(&first).unwrap();
        assert_eq!(parsed["version"], 1);
        assert_eq!(parsed["hooks"]["beforeSubmitPrompt"][0]["failClosed"], true);
        assert_eq!(
            parsed["hooks"]["beforeShellExecution"][0]["failClosed"],
            true
        );

        install_cursor(&home, &target, &exe, false, false).unwrap();
        assert_eq!(fs::read(&hooks_file).unwrap(), first);
    }
}
