use super::super::{
    auth::{regular_file, reject_symlink_dir},
    ensure_private_dir, write_checked,
};
use super::{toml_edit_ops, ControlError as Error, ControlRequest, Result};
use crate::{config::ChainHomeConfig, ledger, modes::ModePaths, paths::open_regular_nofollow};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read},
    path::Path,
};
use subtle::ConstantTimeEq;

const LIMIT: u64 = 4 * 1024 * 1024;
const LOCAL: &str = "local.toml.pre-ui-";
const SETTINGS: &str = "claude-settings.json.pre-ui-";
const MAX_RETAINED_BACKUPS: usize = 20;

fn check_paths(p: &ModePaths, sync: bool) -> Result<()> {
    reject_symlink_dir(&p.config_dir)?;
    reject_symlink_dir(&p.config_dir.join("backups"))?;
    for file in ["controls.lock", "modes.lock", "local.toml"] {
        regular_file(&p.config_dir.join(file))?;
    }
    if sync {
        reject_symlink_dir(&p.claude_home)?;
        regular_file(&p.claude_home.join("settings.json"))?;
    }
    Ok(())
}

fn checked_dir(path: &Path) -> Result<()> {
    reject_symlink_dir(path)?;
    ensure_private_dir(path)?;
    Ok(reject_symlink_dir(path)?)
}

fn locked<T>(path: &Path, action: impl FnOnce() -> Result<T>) -> Result<T> {
    regular_file(path)?;
    ledger::with_lock(path, || Ok(action())).map_err(lock_error)?
}
fn lock_error(e: io::Error) -> Error {
    match e.kind() {
        io::ErrorKind::InvalidInput | io::ErrorKind::PermissionDenied => {
            Error::PermissionDenied(e.to_string())
        }
        _ => Error::Io(e),
    }
}

#[derive(Default)]
pub(super) struct ConfigFile {
    pub(super) raw: String,
    mode: Option<u32>,
}
pub(super) fn read(path: &Path) -> Result<ConfigFile> {
    let Some(pre) = regular_file(path)? else {
        return Ok(ConfigFile::default());
    };
    let file = match open_regular_nofollow(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(ConfigFile::default()),
        Err(e) => return Err(lock_error(e)),
    };
    let meta = ledger::verify_opened_regular(path, &file, Some(&pre)).map_err(lock_error)?;
    if meta.len() > LIMIT {
        return Err(Error::InvalidData("file exceeds 4 MiB".into()));
    }
    let mut raw = String::new();
    file.take(LIMIT + 1).read_to_string(&mut raw)?;
    check_size(&raw)?;
    #[cfg(unix)]
    let mode = std::os::unix::fs::MetadataExt::mode(&meta) & 0o7777;
    #[cfg(not(unix))]
    let mode = {
        let _ = meta;
        0o600
    };
    Ok(ConfigFile {
        raw,
        mode: Some(mode),
    })
}
fn check_size(raw: &str) -> Result<()> {
    if raw.len() as u64 > LIMIT {
        return Err(Error::InvalidData("file exceeds 4 MiB".into()));
    }
    Ok(())
}

fn write(path: &Path, raw: &str, mode: u32) -> Result<()> {
    Ok(write_checked(path, raw, mode)?)
}

impl ConfigFile {
    fn fingerprint(&self) -> [u8; 33] {
        let mut digest = [0; 33];
        if self.mode.is_some() {
            digest[0] = 1;
            digest[1..].copy_from_slice(&Sha256::digest(self.raw.as_bytes()));
        }
        digest
    }
    fn commit(&self, path: &Path, updated: &str, backup: &Path) -> Result<()> {
        if self.raw == updated {
            return Ok(());
        }
        if self.mode.is_some() {
            write(backup, &self.raw, 0o600)?;
        }
        write(path, updated, self.mode.unwrap_or(0o600))
    }
    fn restore(&self, path: &Path) -> Result<()> {
        if let Some(mode) = self.mode {
            return write(path, &self.raw, mode);
        }
        match fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
}

pub(super) fn settings_info(home: &Path) -> (Option<String>, &'static str) {
    let invalid = (None, "invalid");
    let Ok(file) = reject_symlink_dir(home)
        .map_err(Error::from)
        .and_then(|_| read(&home.join("settings.json")))
    else {
        return invalid;
    };
    if file.mode.is_none() {
        return (None, "absent");
    }
    let Ok(Value::Object(map)) = serde_json::from_str(&file.raw) else {
        return invalid;
    };
    match map.get("model") {
        Some(Value::String(s)) if !s.is_empty() => (Some(s.chars().take(128).collect()), "ok"),
        None | Some(Value::Null | Value::String(_)) => (None, "missing_model"),
        _ => invalid,
    }
}

fn updated_settings(file: &ConfigFile, model: &str) -> Result<Option<String>> {
    if file.mode.is_none() {
        return Ok(None);
    }
    let invalid = || Error::InvalidData("invalid settings.json".into());
    let mut map: serde_json::Map<String, Value> =
        serde_json::from_str(&file.raw).map_err(|_| invalid())?;
    let target = Value::String(format!("{model}[1m]"));
    match map.get("model") {
        Some(v) if v == &target => return Ok(None),
        None | Some(Value::Null | Value::String(_)) => (),
        _ => return Err(invalid()),
    }
    map.insert("model".into(), target);
    let updated = serde_json::to_string_pretty(&map).map_err(|_| invalid())? + "\n";
    check_size(&updated)?;
    let verified: serde_json::Map<String, Value> =
        serde_json::from_str(&updated).map_err(|_| invalid())?;
    if verified != map {
        return Err(invalid());
    }
    Ok(Some(updated))
}

pub(super) struct Plan {
    local: ConfigFile,
    settings: ConfigFile,
    pub(super) updated: String,
    updated_settings: Option<String>,
    pub(super) cfg: ChainHomeConfig,
}

impl Plan {
    pub(super) fn prepare(p: &ModePaths, req: &ControlRequest) -> Result<Self> {
        let model = req.settings_model();
        check_paths(p, model.is_some())?;
        let local = read(&p.config_dir.join("local.toml"))?;
        let (updated, cfg) = toml_edit_ops::edit(&local.raw, req)?;
        check_size(&updated)?;
        let mut settings = ConfigFile::default();
        let updated_settings = if let Some(model) = model {
            settings = read(&p.claude_home.join("settings.json"))?;
            updated_settings(&settings, model)?
        } else {
            None
        };
        Ok(Self {
            local,
            settings,
            updated,
            updated_settings,
            cfg,
        })
    }
    pub(super) fn changed(&self) -> bool {
        self.updated != self.local.raw || self.updated_settings.is_some()
    }
    pub(super) fn settings_summary(&self, model: &str) -> String {
        if self.updated_settings.is_some() {
            format!("settings.json → {model}[1m]")
        } else if self.settings.mode.is_some() {
            format!("settings.json 유지({model}[1m])")
        } else {
            "settings.json 없음(건너뜀)".into()
        }
    }
    pub(super) fn commit(&self, p: &ModePaths, req: &ControlRequest) -> Result<()> {
        check_paths(p, req.settings_model().is_some())?;
        checked_dir(&p.config_dir)?;
        locked(&p.config_dir.join("controls.lock"), || {
            locked(&p.config_dir.join("modes.lock"), || {
                let current = Self::prepare(p, req).map_err(|e| match e {
                    Error::InvalidData(_) => Error::ConfigChanged,
                    other => other,
                })?;
                let same = self.local.fingerprint().ct_eq(&current.local.fingerprint())
                    & self
                        .settings
                        .fingerprint()
                        .ct_eq(&current.settings.fingerprint());
                if !bool::from(same) {
                    return Err(Error::ConfigChanged);
                }
                current.write_files(p)
            })
        })
    }
    pub(super) fn write_files(&self, p: &ModePaths) -> Result<()> {
        let dir = p.config_dir.join("backups");
        checked_dir(&dir)?;
        #[cfg(unix)]
        fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        let suffix = format!("{}-{:016x}", ledger::now(), rand::random::<u64>());
        let local = p.config_dir.join("local.toml");
        self.local
            .commit(&local, &self.updated, &dir.join(format!("{LOCAL}{suffix}")))?;
        if let Some(updated) = &self.updated_settings {
            let path = p.claude_home.join("settings.json");
            if let Err(e) =
                self.settings
                    .commit(&path, updated, &dir.join(format!("{SETTINGS}{suffix}")))
            {
                if self.local.raw != self.updated {
                    self.local.restore(&local).map_err(|rb| {
                        Error::RollbackFailed(format!(
                            "{e} (local.toml rollback ALSO failed: {rb})"
                        ))
                    })?;
                    return Err(match e {
                        Error::PermissionDenied(msg) => {
                            Error::PermissionDenied(format!("{msg} (local.toml rolled back)"))
                        }
                        Error::Io(err) => Error::Io(io::Error::new(
                            err.kind(),
                            format!("{err} (local.toml rolled back)"),
                        )),
                        other => other,
                    });
                }
                return Err(e);
            }
            prune_backups(&dir, SETTINGS);
        }
        if self.local.mode.is_some() && self.local.raw != self.updated {
            prune_backups(&dir, LOCAL);
        }
        Ok(())
    }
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
