use super::{
    entry_exists, invalid_data, valid_effort, ClaudePreviousUltracode, ModePaths, SessionModes,
};
use crate::ledger;
use serde_json::Value;
use std::{
    fs,
    io::{self, Read, Write},
    ops::Range,
    path::{Path, PathBuf},
};

const MAX_CLI_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
const EFFORT: &str = "model_reasoning_effort";

struct Config {
    path: PathBuf,
    original: Option<String>,
    backup_name: &'static str,
}

pub(super) struct Edit {
    config: Config,
    updated: String,
}

fn read_bounded(path: &Path) -> io::Result<String> {
    let file = fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid_data("expected a regular CLI config file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_CLI_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CLI_CONFIG_BYTES {
        return Err(invalid_data("CLI config exceeds 4 MiB"));
    }
    String::from_utf8(bytes).map_err(invalid_data)
}

impl Config {
    fn load(home: &Path, filename: &str, backup_name: &'static str) -> io::Result<Option<Self>> {
        let mut path = home.join(filename);
        let original = match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.is_symlink() {
                    path = fs::canonicalize(&path)?;
                }
                Some(read_bounded(&path)?)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !home.try_exists()? {
                    return Ok(None);
                }
                None
            }
            Err(e) => return Err(e),
        };
        Ok(Some(Self {
            path,
            original,
            backup_name,
        }))
    }

    fn edit(self, updated: String) -> io::Result<Option<Edit>> {
        if updated.len() as u64 > MAX_CLI_CONFIG_BYTES {
            return Err(invalid_data("updated CLI config exceeds 4 MiB"));
        }
        Ok(Some(Edit {
            config: self,
            updated,
        }))
    }

    fn backup(&self, dir: &Path) -> io::Result<()> {
        let Some(original) = &self.original else {
            return Ok(());
        };
        let initial = dir.join(format!("{}.initial-before-sync", self.backup_name));
        let last = dir.join(format!("{}.last-before-sync", self.backup_name));
        if !entry_exists(&initial)? {
            atomic_write(&initial, original)?;
        }
        atomic_write(&last, original)
    }
}

fn atomic_write(path: &Path, contents: &str) -> io::Result<()> {
    #[cfg(unix)]
    let permissions = match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Some(meta.permissions()),
        Ok(_) => return Err(invalid_data("expected a regular sync target")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    ledger::atomic_write(path, |file| {
        file.write_all(contents.as_bytes())?;
        file.flush()?;
        #[cfg(unix)]
        if let Some(permissions) = permissions {
            file.set_permissions(permissions)?;
        }
        Ok(())
    })
}

pub(super) struct AppliedEdits(Vec<Config>);

impl AppliedEdits {
    pub(super) fn rollback(&self) {
        for config in self.0.iter().rev() {
            let result = match &config.original {
                Some(original) => atomic_write(&config.path, original),
                None => match fs::remove_file(&config.path) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                    result => result,
                },
            };
            if let Err(e) = result {
                eprintln!(
                    "chain-home: could not roll back {}: {e}",
                    config.path.display()
                );
            }
        }
    }
}

pub(super) fn apply(dir: &Path, edits: [Option<Edit>; 2]) -> io::Result<AppliedEdits> {
    for edit in edits.iter().flatten() {
        edit.config.backup(&dir.join("backups"))?;
    }
    let mut applied = AppliedEdits(Vec::new());
    for edit in edits.into_iter().flatten() {
        if let Err(e) = atomic_write(&edit.config.path, &edit.updated) {
            applied.rollback();
            return Err(e);
        }
        applied.0.push(edit.config);
    }
    Ok(applied)
}

const CLAUDE_EFFORT: &str = "effortLevel";

fn parse_claude_fields(
    map: &serde_json::Map<String, Value>,
) -> io::Result<(Option<bool>, Option<String>)> {
    let ultracode = map
        .get("ultracode")
        .map(|v| {
            v.as_bool()
                .ok_or_else(|| invalid_data("expected boolean ultracode"))
        })
        .transpose()?;
    let effort = map
        .get(CLAUDE_EFFORT)
        .map(|v| {
            v.as_str()
                .filter(|s| !s.is_empty() && valid_effort(s))
                .ok_or_else(|| invalid_data("invalid effortLevel in settings.json"))
                .map(str::to_owned)
        })
        .transpose()?;
    Ok((ultracode, effort))
}

fn verify_claude_settings(
    original: &serde_json::Map<String, Value>,
    root: &Value,
    updated: &str,
) -> io::Result<()> {
    let verified: Value = serde_json::from_str(updated).map_err(invalid_data)?;
    let verified_map = verified
        .as_object()
        .ok_or_else(|| invalid_data("settings.json verification failed"))?;
    let expected_map = root
        .as_object()
        .ok_or_else(|| invalid_data("settings.json verification failed"))?;
    if verified != *root
        || verified_map.get("ultracode") != expected_map.get("ultracode")
        || verified_map.get(CLAUDE_EFFORT) != expected_map.get(CLAUDE_EFFORT)
    {
        return Err(invalid_data("settings.json verification failed"));
    }
    let mut orig_other = original.clone();
    let mut ver_other = verified_map.clone();
    for key in ["ultracode", CLAUDE_EFFORT] {
        orig_other.remove(key);
        ver_other.remove(key);
    }
    if orig_other != ver_other {
        return Err(invalid_data("settings.json verification failed"));
    }
    Ok(())
}

pub(super) fn prepare_claude_sync(
    paths: &ModePaths,
    modes: &mut SessionModes,
    reconcile: bool,
) -> io::Result<Option<Edit>> {
    let on = modes.claude_ultracode;
    let Some(config) = Config::load(&paths.claude_home, "settings.json", "claude-settings.json")?
    else {
        return Ok(None);
    };
    let restore_ultracode = if on {
        None
    } else {
        modes.claude_previous_ultracode.take()
    };
    let restore_effort = if on {
        None
    } else {
        modes.claude_previous_effort.take()
    };
    let Some(raw) = &config.original else {
        if !on {
            return Ok(None);
        }
        modes.claude_previous_ultracode = Some(ClaudePreviousUltracode::Absent);
        modes.claude_previous_effort = Some(String::new());
        return config.edit("{\"ultracode\": true, \"effortLevel\": \"xhigh\"}\n".into());
    };
    let mut root: Value = serde_json::from_str(raw).map_err(invalid_data)?;
    let map = root
        .as_object_mut()
        .ok_or_else(|| invalid_data("expected settings.json object"))?;
    let original_map = map.clone();
    let (current_ultracode, current_effort) = parse_claude_fields(map)?;
    if on {
        if current_ultracode == Some(true) && current_effort.as_deref() == Some("xhigh") {
            return Ok(None);
        }
        if current_ultracode != Some(true) {
            modes
                .claude_previous_ultracode
                .get_or_insert(if current_ultracode.is_some() {
                    ClaudePreviousUltracode::False
                } else {
                    ClaudePreviousUltracode::Absent
                });
            map.insert("ultracode".into(), Value::Bool(true));
        }
        if current_effort.as_deref() != Some("xhigh") {
            modes
                .claude_previous_effort
                .get_or_insert_with(|| current_effort.clone().unwrap_or_default());
            map.insert(CLAUDE_EFFORT.into(), Value::String("xhigh".into()));
        }
    } else {
        let mut changed = false;
        let revert_ultra = current_ultracode == Some(true)
            && !(reconcile
                && matches!(
                    restore_ultracode,
                    None | Some(ClaudePreviousUltracode::True)
                ));
        if revert_ultra {
            if restore_ultracode == Some(ClaudePreviousUltracode::False) {
                map.insert("ultracode".into(), Value::Bool(false));
            } else {
                map.remove("ultracode");
            }
            changed = true;
        }
        let revert_effort = current_effort.as_deref() == Some("xhigh")
            && !(reconcile && restore_effort.is_none())
            && restore_effort.as_deref() != Some("xhigh");
        if revert_effort {
            match restore_effort.as_deref() {
                Some(prev) if !prev.is_empty() => {
                    map.insert(CLAUDE_EFFORT.into(), Value::String(prev.into()));
                }
                _ => {
                    map.remove(CLAUDE_EFFORT);
                }
            }
            changed = true;
        }
        if !changed {
            return Ok(None);
        }
    }
    let mut updated = serde_json::to_string_pretty(&root).map_err(invalid_data)?;
    updated.push('\n');
    verify_claude_settings(&original_map, &root, &updated)?;
    config.edit(updated)
}

pub(super) fn prepare_codex_sync(
    paths: &ModePaths,
    modes: &mut SessionModes,
    reconcile: bool,
) -> io::Result<Option<Edit>> {
    let on = modes.gpt_astra_persistent;
    let previous = &mut modes.codex_previous_effort;
    let Some(config) = Config::load(&paths.codex_home, "config.toml", "codex-config.toml")? else {
        return Ok(None);
    };
    let restore = if on { None } else { previous.take() };
    let raw = config.original.as_deref().unwrap_or_default();
    let mut original = toml::from_str::<toml::Table>(raw).map_err(invalid_data)?;
    let effort = original.remove(EFFORT);
    let current = effort
        .as_ref()
        .map(|v| {
            v.as_str()
                .ok_or_else(|| invalid_data("expected string model_reasoning_effort"))
        })
        .transpose()?;
    let doc = toml_edit::ImDocument::parse(raw).map_err(invalid_data)?;
    let slot = effort_slot(raw, doc.as_table())?;
    let persistent = current.is_some_and(|value| value.eq_ignore_ascii_case("persistent"));
    let expected = if on {
        if persistent {
            return Ok(None);
        }
        if config.original.is_some() && current == Some("") {
            return Err(invalid_data("empty model_reasoning_effort"));
        }
        let prior = current.unwrap_or_default();
        if !valid_effort(prior) {
            return Err(invalid_data("unsupported model_reasoning_effort"));
        }
        if config.original.is_none() {
            *previous = Some(String::new());
        } else {
            previous.get_or_insert_with(|| prior.to_owned());
        }
        Some("persistent")
    } else {
        if !persistent || (reconcile && restore.is_none()) {
            return Ok(None);
        }
        restore.as_deref().filter(|s| !s.is_empty())
    };
    let updated = edit_effort(raw, doc.as_table(), slot, expected)?;
    let mut verified = toml::from_str::<toml::Table>(&updated).map_err(invalid_data)?;
    if verified.remove(EFFORT) != expected.map(|s| toml::Value::String(s.into()))
        || original != verified
    {
        return Err(invalid_data("config.toml verification failed"));
    }
    if updated == raw {
        return Ok(None);
    }
    config.edit(updated)
}

// Parser spans exclude comments and distinguish real root assignments from text
// inside strings, arrays and nested tables, including escaped multiline strings.
fn effort_slot(raw: &str, root: &toml_edit::Table) -> io::Result<Option<Range<usize>>> {
    let Some(item) = root.get(EFFORT) else {
        return Ok(None);
    };
    let key = root
        .key(EFFORT)
        .and_then(|k| k.span())
        .ok_or_else(|| invalid_data("missing effort key span"))?;
    let value = item
        .span()
        .ok_or_else(|| invalid_data("missing effort value span"))?;
    if &raw[key.clone()] != EFFORT
        || raw[key.end..value.start].trim() != "="
        || multiline(&raw[value.clone()])
    {
        return Err(invalid_data(
            "expected bare, single-line model_reasoning_effort",
        ));
    }
    Ok(Some(value))
}

fn multiline(raw: &str) -> bool {
    raw.starts_with("\"\"\"") || raw.starts_with("'''") || raw.contains('\n')
}

fn after_line(raw: &str, offset: usize) -> usize {
    raw[offset..]
        .find('\n')
        .map_or(raw.len(), |i| offset + i + 1)
}

fn insertion_point(raw: &str, root: &toml_edit::Table) -> io::Result<usize> {
    if let Some(span) = root
        .get("model")
        .filter(|v| v.is_str())
        .and_then(|v| v.span())
    {
        if !multiline(&raw[span.clone()]) {
            return Ok(after_line(raw, span.end));
        }
    }
    let end = root
        .span()
        .ok_or_else(|| invalid_data("missing TOML root span"))?
        .end;
    let mut pos = if end == 0 || raw[..end].ends_with('\n') {
        end
    } else {
        after_line(raw, end)
    };
    let mut before_blanks = pos;
    for line in raw[pos..].split_inclusive('\n') {
        if line.trim_start().starts_with('[') {
            return Ok(before_blanks);
        }
        pos += line.len();
        if !line.trim().is_empty() {
            before_blanks = pos;
        }
    }
    Ok(raw.len())
}

fn edit_effort(
    raw: &str,
    root: &toml_edit::Table,
    slot: Option<Range<usize>>,
    expected: Option<&str>,
) -> io::Result<String> {
    let mut updated = raw.to_owned();
    match (slot, expected) {
        (Some(range), Some(value)) => updated.replace_range(range, &format!("\"{value}\"")),
        (Some(range), None) => {
            let start = raw[..range.start].rfind('\n').map_or(0, |i| i + 1);
            updated.replace_range(start..after_line(raw, range.end), "");
        }
        (None, Some(value)) => {
            let pos = insertion_point(raw, root)?;
            let newline = if raw
                .split_once('\n')
                .is_some_and(|(line, _)| line.ends_with('\r'))
            {
                "\r\n"
            } else {
                "\n"
            };
            let needs_separator = pos > 0 && !raw[..pos].ends_with('\n');
            let before = if needs_separator { newline } else { "" };
            let after = if needs_separator { "" } else { newline };
            updated.insert_str(pos, &format!("{before}{EFFORT} = \"{value}\"{after}"));
        }
        (None, None) => return Err(invalid_data("missing root effort assignment")),
    }
    Ok(updated)
}
