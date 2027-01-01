mod toml_edit_ops;

use crate::{
    advise::open_regular_nofollow,
    config::{load_from, ChainHomeConfig},
    ledger,
    modes::ModePaths,
};
use serde::{Deserialize, Serialize};
use std::{
    fmt, fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};
use toml_edit_ops::{edit_local_toml, verify_structural_immutability};

const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
const ALLOWED_ENGINE: &str = "claude-opus";
const FALLBACK_API_ENGINE: &str = "claude-opus-api";
const ALLOWED_CLAUDE_OPUS_MODELS: [&str; 2] = ["claude-opus-5-6", "claude-opus-5-5"];
#[cfg(target_os = "macos")]
const DIALOG_SUMMARY_MAX_CHARS: usize = 600;
#[cfg(target_os = "macos")]
const DIALOG_TIMEOUT_SECS: u64 = 50;

static APPROVAL_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct QuotaProbeState {
    pub(crate) disable_claude_probe: bool,
    pub(crate) disable_codex_probe: bool,
    pub(crate) disable_orca_quota_probe: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ModelControlItem {
    pub(crate) engine: String,
    pub(crate) current_model: String,
    pub(crate) presets: Vec<&'static str>,
    pub(crate) has_api_fallback: bool,
    pub(crate) claude_settings_model: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UiControlsState {
    pub(crate) supported: bool,
    pub(crate) approval_method: &'static str,
    pub(crate) quota_probes: QuotaProbeState,
    pub(crate) model_controls: Vec<ModelControlItem>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ControlRequest {
    #[serde(rename_all = "camelCase")]
    SetEngineModel {
        engine: String,
        model: String,
        #[serde(default)]
        sync_api_fallback: bool,
        #[serde(default)]
        sync_claude_settings: bool,
    },
    #[serde(rename_all = "camelCase")]
    SetQuotaProbes {
        disable_claude_probe: Option<bool>,
        disable_codex_probe: Option<bool>,
        disable_orca_quota_probe: Option<bool>,
    },
}

#[derive(Debug)]
pub(crate) enum ControlError {
    InvalidInput(String),
    ApprovalDenied(String),
    Unsupported(String),
    PermissionDenied(String),
    InFlight,
    InvalidData(String),
    Io(io::Error),
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg)
            | Self::ApprovalDenied(msg)
            | Self::Unsupported(msg)
            | Self::PermissionDenied(msg)
            | Self::InvalidData(msg) => f.write_str(msg),
            Self::InFlight => f.write_str("another control approval is already in flight"),
            Self::Io(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for ControlError {}

impl From<io::Error> for ControlError {
    fn from(err: io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::PermissionDenied => Self::PermissionDenied(err.to_string()),
            io::ErrorKind::InvalidData => Self::InvalidData(err.to_string()),
            io::ErrorKind::InvalidInput => Self::InvalidInput(err.to_string()),
            _ => Self::Io(err),
        }
    }
}

impl ControlRequest {
    pub(crate) fn validate(&self) -> Result<(), ControlError> {
        match self {
            Self::SetEngineModel { engine, model, .. } => {
                if engine != ALLOWED_ENGINE {
                    return Err(ControlError::InvalidInput(format!(
                        "engine '{engine}' is not allowlisted for UI controls"
                    )));
                }
                if !ALLOWED_CLAUDE_OPUS_MODELS.contains(&model.as_str()) {
                    return Err(ControlError::InvalidInput(format!(
                        "model '{model}' is not in the allowlisted presets"
                    )));
                }
                Ok(())
            }
            Self::SetQuotaProbes {
                disable_claude_probe,
                disable_codex_probe,
                disable_orca_quota_probe,
            } => {
                if disable_claude_probe.is_none()
                    && disable_codex_probe.is_none()
                    && disable_orca_quota_probe.is_none()
                {
                    return Err(ControlError::InvalidInput(
                        "at least one quota probe toggle must be provided".into(),
                    ));
                }
                Ok(())
            }
        }
    }

    fn needs_claude_home(&self) -> bool {
        matches!(
            self,
            Self::SetEngineModel {
                sync_claude_settings: true,
                ..
            }
        )
    }

    fn dialog_summary(&self) -> String {
        match self {
            Self::SetEngineModel {
                engine,
                model,
                sync_api_fallback,
                sync_claude_settings,
            } => {
                let mut lines = vec![
                    format!("대상 엔진: {engine}"),
                    format!("변경 모델: {model}"),
                    format!(
                        "API 폴백 동기화({FALLBACK_API_ENGINE}): {}",
                        if *sync_api_fallback {
                            "예"
                        } else {
                            "아니오"
                        }
                    ),
                    format!(
                        "Claude settings.json 동기화: {}",
                        if *sync_claude_settings {
                            format!("예 ({model}[1m])")
                        } else {
                            "아니오".into()
                        }
                    ),
                ];
                lines.push("local.toml에 적용하려면 [승인]을 누르세요.".into());
                lines.join("\n")
            }
            Self::SetQuotaProbes {
                disable_claude_probe,
                disable_codex_probe,
                disable_orca_quota_probe,
            } => {
                let mut lines = vec!["쿼터 프로브 설정 변경:".to_owned()];
                if let Some(v) = disable_claude_probe {
                    lines.push(format!("- disable_claude_probe = {v}"));
                }
                if let Some(v) = disable_codex_probe {
                    lines.push(format!("- disable_codex_probe = {v}"));
                }
                if let Some(v) = disable_orca_quota_probe {
                    lines.push(format!("- disable_orca_quota_probe = {v}"));
                }
                lines.push("local.toml에 적용하려면 [승인]을 누르세요.".into());
                lines.join("\n")
            }
        }
    }
}

struct ApprovalInFlightGuard;

impl ApprovalInFlightGuard {
    fn acquire() -> Result<Self, ControlError> {
        if APPROVAL_IN_FLIGHT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(ControlError::InFlight);
        }
        Ok(Self)
    }
}

impl Drop for ApprovalInFlightGuard {
    fn drop(&mut self) {
        APPROVAL_IN_FLIGHT.store(false, Ordering::Release);
    }
}

pub(crate) fn collect_controls_state(
    cfg: &ChainHomeConfig,
    _config_dir: &Path,
    claude_home: &Path,
) -> UiControlsState {
    let mut model_controls = Vec::new();
    if let Some(eng) = cfg.engines.get(ALLOWED_ENGINE) {
        model_controls.push(ModelControlItem {
            engine: ALLOWED_ENGINE.to_owned(),
            current_model: eng.model.clone().unwrap_or_default(),
            presets: ALLOWED_CLAUDE_OPUS_MODELS.to_vec(),
            has_api_fallback: cfg.engines.contains_key(FALLBACK_API_ENGINE),
            claude_settings_model: read_claude_settings_model(claude_home),
        });
    }
    UiControlsState {
        supported: cfg!(target_os = "macos"),
        approval_method: if cfg!(target_os = "macos") {
            "macos-dialog"
        } else {
            "unsupported"
        },
        quota_probes: QuotaProbeState {
            disable_claude_probe: cfg.quota.disable_claude_probe,
            disable_codex_probe: cfg.quota.disable_codex_probe,
            disable_orca_quota_probe: cfg.quota.disable_orca_quota_probe,
        },
        model_controls,
    }
}

#[cfg(target_os = "macos")]
fn sanitize_dialog_summary(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c == '\n' || !c.is_control())
        .take(DIALOG_SUMMARY_MAX_CHARS)
        .collect()
}

#[cfg(target_os = "macos")]
fn request_os_approval(summary: &str) -> Result<(), ControlError> {
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    let sanitized = sanitize_dialog_summary(summary);
    let mut child = Command::new("/usr/bin/osascript")
        .args([
            "-e",
            "on run argv",
            "-e",
            r#"display dialog (item 1 of argv) with title "Chain Home Control 승인" buttons {"취소", "승인"} default button "취소" cancel button "취소" giving up after 45"#,
            "-e",
            "end run",
            "--",
            &sanitized,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                ControlError::Unsupported("macOS osascript binary not found".into())
            } else {
                ControlError::ApprovalDenied(format!("failed to invoke osascript: {e}"))
            }
        })?;

    let deadline = Instant::now() + Duration::from_secs(DIALOG_TIMEOUT_SECS);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(ControlError::ApprovalDenied(
                        "macOS approval dialog timed out".into(),
                    ));
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ControlError::ApprovalDenied(format!(
                    "failed waiting for osascript: {e}"
                )));
            }
        }
    };

    let mut stdout_bytes = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        let _ = stdout.take(4096).read_to_end(&mut stdout_bytes);
    }
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    if status.success()
        && stdout.contains("button returned:승인")
        && !stdout.contains("gave up:true")
    {
        Ok(())
    } else {
        Err(ControlError::ApprovalDenied(
            "control action was not approved in macOS dialog".into(),
        ))
    }
}

#[cfg(not(target_os = "macos"))]
fn request_os_approval(_summary: &str) -> Result<(), ControlError> {
    Err(ControlError::Unsupported(
        "UI control approval requires macOS native dialog".into(),
    ))
}

fn reject_symlink_dir(path: &Path) -> Result<(), ControlError> {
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

fn reject_symlink_file(path: &Path) -> Result<Option<fs::Metadata>, ControlError> {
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

fn read_regular_file_nofollow(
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

fn read_claude_settings_model(claude_home: &Path) -> Option<String> {
    reject_symlink_dir(claude_home).ok()?;
    let (raw, _) =
        read_regular_file_nofollow(&claude_home.join("settings.json"), MAX_CONFIG_BYTES).ok()??;
    let value: serde_json::Value = serde_json::from_str(&raw).ok()?;
    value.as_object()?.get("model")?.as_str().map(str::to_owned)
}

fn ensure_private_dir(dir: &Path) -> Result<(), ControlError> {
    reject_symlink_dir(dir)?;
    match fs::symlink_metadata(dir) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            }
            reject_symlink_dir(dir)
        }
        Err(e) => Err(ControlError::Io(e)),
    }
}

fn ensure_backups_dir(config_dir: &Path) -> Result<PathBuf, ControlError> {
    ensure_private_dir(config_dir)?;
    let backups = config_dir.join("backups");
    reject_symlink_dir(&backups)?;
    match fs::symlink_metadata(&backups) {
        Ok(_) => Ok(backups),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(&backups)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&backups, fs::Permissions::from_mode(0o700))?;
            }
            reject_symlink_dir(&backups)?;
            Ok(backups)
        }
        Err(e) => Err(ControlError::Io(e)),
    }
}

fn atomic_write_bytes(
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

fn restore_local_toml(
    local_path: &Path,
    original: Option<&str>,
    original_perms: Option<fs::Permissions>,
) {
    let result = match original {
        Some(bytes) => atomic_write_bytes(local_path, bytes.as_bytes(), original_perms),
        None => match fs::remove_file(local_path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            res => res.map_err(ControlError::Io),
        },
    };
    if let Err(e) = result {
        eprintln!(
            "chain-home: failed to roll back {}: {e}",
            local_path.display()
        );
    }
}

fn check_target_symlinks(mode_paths: &ModePaths, check_claude: bool) -> Result<(), ControlError> {
    reject_symlink_dir(&mode_paths.config_dir)?;
    reject_symlink_file(&mode_paths.config_dir.join("local.toml"))?;
    reject_symlink_file(&mode_paths.config_dir.join("controls.lock"))?;
    reject_symlink_dir(&mode_paths.config_dir.join("backups"))?;
    if check_claude {
        reject_symlink_dir(&mode_paths.claude_home)?;
        reject_symlink_file(&mode_paths.claude_home.join("settings.json"))?;
    }
    Ok(())
}

enum ClaudeSyncOutcome {
    Updated,
    SkippedMissing,
}

fn sync_claude_settings(
    claude_home: &Path,
    backups_dir: &Path,
    model: &str,
    ts: i64,
    nonce: &str,
) -> Result<ClaudeSyncOutcome, ControlError> {
    reject_symlink_dir(claude_home)?;
    let settings_path = claude_home.join("settings.json");
    let Some((raw, meta)) = read_regular_file_nofollow(&settings_path, MAX_CONFIG_BYTES)? else {
        return Ok(ClaudeSyncOutcome::SkippedMissing);
    };
    let mut root: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| ControlError::InvalidData(format!("corrupt settings.json: {e}")))?;
    let map = root.as_object_mut().ok_or_else(|| {
        ControlError::InvalidData("settings.json root must be a JSON object".into())
    })?;
    let original_map = map.clone();
    let expected_model = format!("{model}[1m]");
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

    // Verify only the root "model" field changed.
    let verified: serde_json::Value = serde_json::from_str(&updated).map_err(|e| {
        ControlError::InvalidData(format!("settings.json verification failed: {e}"))
    })?;
    let verified_map = verified
        .as_object()
        .ok_or_else(|| ControlError::InvalidData("settings.json verification failed".into()))?;
    if verified_map
        .get("model")
        .and_then(serde_json::Value::as_str)
        != Some(expected_model.as_str())
    {
        return Err(ControlError::InvalidData(
            "settings.json model verification failed".into(),
        ));
    }
    let mut orig_other = original_map;
    let mut ver_other = verified_map.clone();
    orig_other.remove("model");
    ver_other.remove("model");
    if orig_other != ver_other {
        return Err(ControlError::InvalidData(
            "settings.json structural verification failed".into(),
        ));
    }

    let backup_path = backups_dir.join(format!("claude-settings.json.pre-ui-{ts}-{nonce}"));
    atomic_write_bytes(&backup_path, raw.as_bytes(), None)?;
    atomic_write_bytes(&settings_path, updated.as_bytes(), Some(meta.permissions()))?;
    Ok(ClaudeSyncOutcome::Updated)
}

fn format_result_summary(
    req: &ControlRequest,
    synced_api_fallback: bool,
    claude_sync: Option<ClaudeSyncOutcome>,
) -> String {
    match req {
        ControlRequest::SetEngineModel { engine, model, .. } => {
            let mut parts = vec![format!("{engine} → {model}")];
            if synced_api_fallback {
                parts.push(format!("{FALLBACK_API_ENGINE} 동기화"));
            }
            match claude_sync {
                Some(ClaudeSyncOutcome::Updated) => {
                    parts.push(format!("settings.json → {model}[1m]"));
                }
                Some(ClaudeSyncOutcome::SkippedMissing) => {
                    parts.push("settings.json 없음(건너뜀)".into());
                }
                None => {}
            }
            parts.join(" · ")
        }
        ControlRequest::SetQuotaProbes {
            disable_claude_probe,
            disable_codex_probe,
            disable_orca_quota_probe,
        } => {
            let mut parts = Vec::new();
            if let Some(v) = disable_claude_probe {
                parts.push(format!("claude_probe={}", if *v { "off" } else { "on" }));
            }
            if let Some(v) = disable_codex_probe {
                parts.push(format!("codex_probe={}", if *v { "off" } else { "on" }));
            }
            if let Some(v) = disable_orca_quota_probe {
                parts.push(format!("orca_probe={}", if *v { "off" } else { "on" }));
            }
            format!("쿼터 프로브 갱신: {}", parts.join(", "))
        }
    }
}

fn apply_control_inner<F>(
    mode_paths: &ModePaths,
    req: &ControlRequest,
    approver: F,
) -> Result<(String, UiControlsState), ControlError>
where
    F: FnOnce(&str) -> Result<(), ControlError>,
{
    req.validate()?;
    let _guard = ApprovalInFlightGuard::acquire()?;
    check_target_symlinks(mode_paths, req.needs_claude_home())?;

    let dialog_text = req.dialog_summary();
    approver(&dialog_text)?;

    check_target_symlinks(mode_paths, req.needs_claude_home())?;
    let local_path = mode_paths.config_dir.join("local.toml");
    if matches!(req, ControlRequest::SetEngineModel { .. })
        && reject_symlink_file(&local_path)?.is_none()
    {
        return Err(ControlError::InvalidData(
            "local.toml does not exist for engine model update".into(),
        ));
    }

    ensure_private_dir(&mode_paths.config_dir)?;
    let lock_path = mode_paths.config_dir.join("controls.lock");
    reject_symlink_file(&lock_path)?;

    let mut locked_result: Option<Result<(String, UiControlsState), ControlError>> = None;
    ledger::with_lock(&lock_path, || {
        let res = (|| -> Result<(String, UiControlsState), ControlError> {
            check_target_symlinks(mode_paths, req.needs_claude_home())?;
            let existing = read_regular_file_nofollow(&local_path, MAX_CONFIG_BYTES)?;
            let (raw_before, orig_perms, had_local) = match &existing {
                Some((text, meta)) => (text.as_str(), Some(meta.permissions()), true),
                None => ("", None, false),
            };
            if matches!(req, ControlRequest::SetEngineModel { .. }) && !had_local {
                return Err(ControlError::InvalidData(
                    "local.toml does not exist for engine model update".into(),
                ));
            }

            let edit = edit_local_toml(raw_before, req)?;
            if edit.updated.len() as u64 > MAX_CONFIG_BYTES {
                return Err(ControlError::InvalidData(
                    "updated local.toml exceeds 4 MiB".into(),
                ));
            }
            verify_structural_immutability(
                raw_before,
                &edit.updated,
                req,
                edit.synced_api_fallback,
            )?;

            let backups_dir = ensure_backups_dir(&mode_paths.config_dir)?;
            let ts = ledger::now();
            let nonce = format!("{:016x}", rand::random::<u64>());
            if had_local {
                let backup_path = backups_dir.join(format!("local.toml.pre-ui-{ts}-{nonce}"));
                atomic_write_bytes(&backup_path, raw_before.as_bytes(), None)?;
            }
            atomic_write_bytes(&local_path, edit.updated.as_bytes(), orig_perms.clone())?;

            let claude_sync = if let ControlRequest::SetEngineModel {
                model,
                sync_claude_settings: true,
                ..
            } = req
            {
                match sync_claude_settings(&mode_paths.claude_home, &backups_dir, model, ts, &nonce)
                {
                    Ok(outcome) => Some(outcome),
                    Err(err) => {
                        restore_local_toml(
                            &local_path,
                            had_local.then_some(raw_before),
                            orig_perms,
                        );
                        return Err(err);
                    }
                }
            } else {
                None
            };

            let updated_cfg = load_from(&mode_paths.config_dir, &mode_paths.config_dir, None)?;
            let state = collect_controls_state(
                &updated_cfg,
                &mode_paths.config_dir,
                &mode_paths.claude_home,
            );
            let summary = format_result_summary(req, edit.synced_api_fallback, claude_sync);
            Ok((summary, state))
        })();
        locked_result = Some(res);
        Ok(())
    })
    .map_err(|e| match e.kind() {
        io::ErrorKind::InvalidInput | io::ErrorKind::PermissionDenied => {
            ControlError::PermissionDenied(e.to_string())
        }
        _ => ControlError::Io(e),
    })?;

    locked_result.unwrap_or_else(|| Err(ControlError::InvalidData("control lock aborted".into())))
}

pub(crate) fn apply_control(
    mode_paths: &ModePaths,
    req: &ControlRequest,
) -> Result<(String, UiControlsState), ControlError> {
    apply_control_inner(mode_paths, req, request_os_approval)
}

#[cfg(test)]
pub(super) fn apply_control_with_approver<F>(
    mode_paths: &ModePaths,
    req: &ControlRequest,
    approver: F,
) -> Result<(String, UiControlsState), ControlError>
where
    F: FnOnce(&str) -> Result<(), ControlError>,
{
    apply_control_inner(mode_paths, req, approver)
}

#[cfg(test)]
mod tests;
