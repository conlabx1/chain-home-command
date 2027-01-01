use super::{ClaudeSyncOutcome, ControlError};
use crate::{ledger, modes::ModePaths, paths::open_regular_nofollow};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

pub(super) const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
pub(super) const MAX_SETTINGS_MODEL_CHARS: usize = 128;
pub(super) const MAX_RETAINED_BACKUPS: usize = 20;
pub(super) const LOCAL_BACKUP_PREFIX: &str = "local.toml.pre-ui-";
pub(super) const SETTINGS_BACKUP_PREFIX: &str = "claude-settings.json.pre-ui-";

pub(super) fn truncate_chars(s: &str, max_chars: usize) -> String {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => s[..idx].to_owned(),
        None => s.to_owned(),
    }
}

pub(super) fn reject_symlink_dir(path: &Path) -> Result<(), ControlError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ControlError::PermissionDenied(format!(
                    "refusing symlink directory: {}",
                    path.display()
                )));
            }
            if !meta.file_type().is_dir() {
                return Err(ControlError::PermissionDenied(format!(
                    "expected regular directory: {}",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ControlError::Io(e)),
    }
}

pub(super) fn reject_symlink_file(path: &Path) -> Result<Option<fs::Metadata>, ControlError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(ControlError::PermissionDenied(format!(
                    "refusing symlink or non-regular file: {}",
                    path.display()
                )));
            }
            Ok(Some(meta))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ControlError::Io(e)),
    }
}

pub(super) fn read_regular_file_nofollow(
    path: &Path,
    max_bytes: u64,
) -> Result<Option<(String, fs::Metadata)>, ControlError> {
    let Some(pre) = reject_symlink_file(path)? else {
        return Ok(None);
    };
    let file = match open_regular_nofollow(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return Err(ControlError::PermissionDenied(e.to_string()));
        }
        Err(e) => return Err(ControlError::Io(e)),
    };
    let post =
        ledger::verify_opened_regular(path, &file, Some(&pre)).map_err(|e| match e.kind() {
            io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidInput => {
                ControlError::PermissionDenied(e.to_string())
            }
            _ => ControlError::Io(e),
        })?;
    if post.len() > max_bytes {
        return Err(ControlError::InvalidData(format!(
            "file exceeds {max_bytes} byte limit: {}",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(ControlError::InvalidData(format!(
            "file exceeds {max_bytes} byte limit: {}",
            path.display()
        )));
    }
    let text = String::from_utf8(bytes).map_err(|e| {
        ControlError::InvalidData(format!("invalid UTF-8 in {}: {e}", path.display()))
    })?;
    Ok(Some((text, post)))
}

pub(super) struct ClaudeSettingsInfo {
    pub(super) model: Option<String>,
    pub(super) status: &'static str,
}

pub(super) fn read_claude_settings_info(claude_home: &Path) -> ClaudeSettingsInfo {
    let invalid = || ClaudeSettingsInfo {
        model: None,
        status: "invalid",
    };
    let absent = || ClaudeSettingsInfo {
        model: None,
        status: "absent",
    };
    match fs::symlink_metadata(claude_home) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_dir() => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return absent(),
        _ => return invalid(),
    }
    let raw = match read_regular_file_nofollow(&claude_home.join("settings.json"), MAX_CONFIG_BYTES)
    {
        Ok(Some((raw, _))) => raw,
        Ok(None) => return absent(),
        Err(_) => return invalid(),
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return invalid();
    };
    let Some(map) = value.as_object() else {
        return invalid();
    };
    match map.get("model") {
        None | Some(serde_json::Value::Null) => ClaudeSettingsInfo {
            model: None,
            status: "missing_model",
        },
        Some(serde_json::Value::String(model)) if model.is_empty() => ClaudeSettingsInfo {
            model: None,
            status: "missing_model",
        },
        Some(serde_json::Value::String(model)) => ClaudeSettingsInfo {
            model: Some(truncate_chars(model, MAX_SETTINGS_MODEL_CHARS)),
            status: "ok",
        },
        Some(_) => invalid(),
    }
}

fn create_dir_private(path: &Path, recursive: bool) -> Result<(), ControlError> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(recursive);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(ControlError::Io(e)),
    }
}

pub(super) fn ensure_private_dir(dir: &Path) -> Result<(), ControlError> {
    reject_symlink_dir(dir)?;
    match fs::symlink_metadata(dir) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            create_dir_private(dir, true)?;
            reject_symlink_dir(dir)
        }
        Err(e) => Err(ControlError::Io(e)),
    }
}

pub(super) fn ensure_backups_dir(config_dir: &Path) -> Result<PathBuf, ControlError> {
    ensure_private_dir(config_dir)?;
    let backups = config_dir.join("backups");
    reject_symlink_dir(&backups)?;
    match fs::symlink_metadata(&backups) {
        Ok(_) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let perms = fs::Permissions::from_mode(0o700);
                if let Err(e) = fs::set_permissions(&backups, perms) {
                    return Err(ControlError::Io(e));
                }
            }
            Ok(backups)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            create_dir_private(&backups, false)?;
            reject_symlink_dir(&backups)?;
            Ok(backups)
        }
        Err(e) => Err(ControlError::Io(e)),
    }
}

pub(super) fn atomic_write_bytes(
    path: &Path,
    bytes: &[u8],
    preserve_perms: Option<fs::Permissions>,
) -> Result<(), ControlError> {
    reject_symlink_file(path)?;
    ledger::atomic_write(path, |file| {
        file.write_all(bytes)?;
        file.flush()?;
        #[cfg(unix)]
        if let Some(perms) = preserve_perms {
            file.set_permissions(perms)?;
        }
        #[cfg(not(unix))]
        let _ = preserve_perms;
        Ok(())
    })?;
    Ok(())
}

pub(super) fn restore_local_toml(
    local_path: &Path,
    original: Option<&str>,
    original_perms: Option<fs::Permissions>,
) -> Result<(), ControlError> {
    match original {
        Some(bytes) => atomic_write_bytes(local_path, bytes.as_bytes(), original_perms),
        None => match fs::remove_file(local_path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            res => res.map_err(ControlError::Io),
        },
    }
}

pub(super) fn annotate_rollback_error(err: ControlError, note: &str) -> ControlError {
    match err {
        ControlError::InvalidInput(msg) => ControlError::InvalidInput(format!("{msg} ({note})")),
        #[cfg(any(target_os = "macos", test))]
        ControlError::ApprovalDenied(msg) => {
            ControlError::ApprovalDenied(format!("{msg} ({note})"))
        }
        ControlError::Unsupported(msg) => ControlError::Unsupported(format!("{msg} ({note})")),
        ControlError::PermissionDenied(msg) => {
            ControlError::PermissionDenied(format!("{msg} ({note})"))
        }
        ControlError::ConfigChanged => ControlError::ConfigChanged,
        ControlError::InFlight(msg) => ControlError::InFlight(msg),
        ControlError::InvalidData(msg) => ControlError::InvalidData(format!("{msg} ({note})")),
        ControlError::Io(io_err) => {
            ControlError::Io(io::Error::new(io_err.kind(), format!("{io_err} ({note})")))
        }
        ControlError::RollbackFailed(msg) => {
            ControlError::RollbackFailed(format!("{msg} ({note})"))
        }
    }
}

pub(super) fn check_target_symlinks(
    mode_paths: &ModePaths,
    check_claude: bool,
) -> Result<(), ControlError> {
    reject_symlink_dir(&mode_paths.config_dir)?;
    reject_symlink_file(&mode_paths.config_dir.join("local.toml"))?;
    reject_symlink_file(&mode_paths.config_dir.join("controls.lock"))?;
    reject_symlink_dir(&mode_paths.config_dir.join("backups"))?;
    reject_symlink_file(&mode_paths.config_dir.join("modes.lock"))?;
    if check_claude {
        reject_symlink_dir(&mode_paths.claude_home)?;
        reject_symlink_file(&mode_paths.claude_home.join("settings.json"))?;
    }
    Ok(())
}

fn parse_generated_backup_ts(rest: &str) -> Option<i64> {
    let (ts_str, nonce) = rest.split_once('-')?;
    if ts_str.is_empty()
        || !ts_str.bytes().all(|b| b.is_ascii_digit())
        || nonce.len() != 16
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    ts_str.parse::<i64>().ok()
}

pub(super) fn prune_backups(backups_dir: &Path, prefix: &str) {
    let Ok(entries) = fs::read_dir(backups_dir) else {
        return;
    };
    let mut matching = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(rest) = name.strip_prefix(prefix) else {
            continue;
        };
        let Some(ts) = parse_generated_backup_ts(rest) else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let mtime = meta.modified().ok();
        matching.push((ts, mtime, name, path));
    }
    if matching.len() <= MAX_RETAINED_BACKUPS {
        return;
    }
    matching.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)).then(b.2.cmp(&a.2)));
    for (_, _, _, path) in matching.into_iter().skip(MAX_RETAINED_BACKUPS) {
        if let Err(e) = fs::remove_file(&path) {
            if e.kind() != io::ErrorKind::NotFound {
                eprintln!("chain-home: failed to prune backup {}: {e}", path.display());
            }
        }
    }
}

pub(super) struct PreparedClaudeUpdate {
    pub(super) settings_path: PathBuf,
    pub(super) raw_before: String,
    pub(super) updated_bytes: String,
    pub(super) orig_perms: fs::Permissions,
    pub(super) new_model: String,
}

pub(super) enum PreparedClaudeSettings {
    Update(PreparedClaudeUpdate),
    Unchanged(String),
    SkippedMissing,
}

impl PreparedClaudeSettings {
    pub(super) fn needs_write(&self) -> bool {
        matches!(self, Self::Update(_))
    }

    pub(super) fn settings_info(&self) -> ClaudeSettingsInfo {
        match self {
            Self::Update(u) => ClaudeSettingsInfo {
                model: Some(truncate_chars(&u.new_model, MAX_SETTINGS_MODEL_CHARS)),
                status: "ok",
            },
            Self::Unchanged(model) => ClaudeSettingsInfo {
                model: Some(truncate_chars(model, MAX_SETTINGS_MODEL_CHARS)),
                status: "ok",
            },
            Self::SkippedMissing => ClaudeSettingsInfo {
                model: None,
                status: "absent",
            },
        }
    }

    pub(super) fn outcome(&self) -> ClaudeSyncOutcome {
        match self {
            Self::Update(_) => ClaudeSyncOutcome::Updated,
            Self::Unchanged(_) => ClaudeSyncOutcome::Unchanged,
            Self::SkippedMissing => ClaudeSyncOutcome::SkippedMissing,
        }
    }
}

pub(super) fn prepare_claude_settings(
    claude_home: &Path,
    model: &str,
    existing: super::ConfigFile,
) -> Result<PreparedClaudeSettings, ControlError> {
    let settings_path = claude_home.join("settings.json");
    let Some((raw, meta)) = existing else {
        return Ok(PreparedClaudeSettings::SkippedMissing);
    };
    let mut root: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| ControlError::InvalidData(format!("corrupt settings.json: {e}")))?;
    let map = root.as_object_mut().ok_or_else(|| {
        ControlError::InvalidData("settings.json root must be a JSON object".into())
    })?;
    let expected_model = format!("{model}[1m]");
    match map.get("model") {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::String(existing)) if existing == &expected_model => {
            return Ok(PreparedClaudeSettings::Unchanged(expected_model));
        }
        Some(serde_json::Value::String(_)) => {}
        Some(_) => {
            return Err(ControlError::InvalidData(
                "settings.json model must be a string".into(),
            ));
        }
    }

    let original_map = map.clone();
    map.insert(
        "model".into(),
        serde_json::Value::String(expected_model.clone()),
    );
    let mut updated = serde_json::to_string_pretty(&root).map_err(|e| {
        ControlError::InvalidData(format!("failed to serialize settings.json: {e}"))
    })?;
    updated.push('\n');
    if updated.len() as u64 > MAX_CONFIG_BYTES {
        return Err(ControlError::InvalidData(
            "updated settings.json exceeds 4 MiB".into(),
        ));
    }

    verify_claude_settings_change(&original_map, &updated, &expected_model)?;
    Ok(PreparedClaudeSettings::Update(PreparedClaudeUpdate {
        settings_path,
        raw_before: raw,
        updated_bytes: updated,
        orig_perms: meta.permissions(),
        new_model: expected_model,
    }))
}

fn verify_claude_settings_change(
    original_map: &serde_json::Map<String, serde_json::Value>,
    updated: &str,
    expected_model: &str,
) -> Result<(), ControlError> {
    let verified: serde_json::Value = serde_json::from_str(updated).map_err(|e| {
        ControlError::InvalidData(format!("settings.json verification failed: {e}"))
    })?;
    let verified_map = verified
        .as_object()
        .ok_or_else(|| ControlError::InvalidData("settings.json verification failed".into()))?;
    if verified_map
        .get("model")
        .and_then(serde_json::Value::as_str)
        != Some(expected_model)
    {
        return Err(ControlError::InvalidData(
            "settings.json model verification failed".into(),
        ));
    }
    let mut orig_other = original_map.clone();
    let mut ver_other = verified_map.clone();
    orig_other.remove("model");
    ver_other.remove("model");
    if orig_other != ver_other {
        return Err(ControlError::InvalidData(
            "settings.json structural verification failed".into(),
        ));
    }
    Ok(())
}

pub(super) fn commit_claude_settings(
    update: &PreparedClaudeUpdate,
    backups_dir: &Path,
    ts: i64,
    nonce: &str,
) -> Result<(), ControlError> {
    let backup_path = backups_dir.join(format!("{SETTINGS_BACKUP_PREFIX}{ts}-{nonce}"));
    atomic_write_bytes(&backup_path, update.raw_before.as_bytes(), None)?;
    atomic_write_bytes(
        &update.settings_path,
        update.updated_bytes.as_bytes(),
        Some(update.orig_perms.clone()),
    )
}
