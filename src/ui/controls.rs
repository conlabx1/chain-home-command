mod storage;
mod toml_edit_ops;

use crate::{config::ChainHomeConfig, ledger, modes::ModePaths, quota};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fmt, fs, io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};
use storage::{
    annotate_rollback_error, atomic_write_bytes, check_target_symlinks, commit_claude_settings,
    ensure_backups_dir, ensure_private_dir, prepare_claude_settings, prune_backups,
    read_claude_settings_info, read_regular_file_nofollow, reject_symlink_file, restore_local_toml,
    ClaudeSettingsInfo, PreparedClaudeSettings, LOCAL_BACKUP_PREFIX, MAX_CONFIG_BYTES,
    SETTINGS_BACKUP_PREFIX,
};
use subtle::ConstantTimeEq;
use toml_edit_ops::{edit_local_toml, engine_model_editable, verify_structural_immutability};

const ALLOWED_ENGINE: &str = "claude-opus";
const FALLBACK_API_ENGINE: &str = "claude-opus-api";
const ALLOWED_CLAUDE_OPUS_MODELS: [&str; 2] = ["claude-opus-5-6", "claude-opus-5-5"];
#[cfg(any(target_os = "macos", test))]
const DIALOG_SUMMARY_MAX_CHARS: usize = 600;
#[cfg(target_os = "macos")]
const DIALOG_TIMEOUT_SECS: u64 = 50;
#[cfg(target_os = "macos")]
const MAX_OSASCRIPT_STDOUT_BYTES: u64 = 4096;
const SUCCESS_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(10);
#[cfg(any(target_os = "macos", test))]
const REJECTION_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(30);
#[cfg(any(target_os = "macos", test))]
const UNLOCK_MAX_REJECTION_COOLDOWN_SECS: u64 = 300;

#[cfg(any(target_os = "macos", test))]
use std::sync::atomic::AtomicU32;

static APPROVAL_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static COOLDOWN_UNTIL: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
#[cfg(any(target_os = "macos", test))]
static UNLOCK_APPROVAL_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
#[cfg(any(target_os = "macos", test))]
static UNLOCK_COOLDOWN_UNTIL: std::sync::Mutex<Option<std::time::Instant>> =
    std::sync::Mutex::new(None);
#[cfg(any(target_os = "macos", test))]
static UNLOCK_REJECTION_STREAK: AtomicU32 = AtomicU32::new(0);
#[cfg(test)]
pub(crate) static CONTROL_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct QuotaProbeState {
    pub(crate) disable_claude_probe: bool,
    pub(crate) disable_codex_probe: bool,
    pub(crate) disable_orca_quota_probe: bool,
    pub(crate) effective_disable_claude_probe: bool,
    pub(crate) effective_disable_codex_probe: bool,
    pub(crate) effective_disable_orca_quota_probe: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ModelControlItem {
    pub(crate) engine: String,
    pub(crate) current_model: String,
    pub(crate) presets: Vec<&'static str>,
    pub(crate) has_api_fallback: bool,
    pub(crate) claude_settings_model: Option<String>,
    #[serde(default)]
    pub(crate) editable: bool,
    #[serde(default)]
    pub(crate) settings_status: &'static str,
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
    #[cfg(any(target_os = "macos", test))]
    ApprovalDenied(String),
    Unsupported(String),
    PermissionDenied(String),
    InFlight(&'static str),
    ConfigChanged,
    InvalidData(String),
    RollbackFailed(String),
    Io(io::Error),
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg)
            | Self::Unsupported(msg)
            | Self::PermissionDenied(msg)
            | Self::InvalidData(msg)
            | Self::RollbackFailed(msg) => f.write_str(msg),
            #[cfg(any(target_os = "macos", test))]
            Self::ApprovalDenied(msg) => f.write_str(msg),
            Self::ConfigChanged => f.write_str("configuration changed during approval"),
            Self::InFlight(msg) => f.write_str(msg),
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
                let lines = [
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
                    "local.toml에 적용하려면 [승인]을 누르세요.".into(),
                ];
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
            return Err(ControlError::InFlight(
                "another control approval is already in flight",
            ));
        }
        Ok(Self)
    }
}

impl Drop for ApprovalInFlightGuard {
    fn drop(&mut self) {
        APPROVAL_IN_FLIGHT.store(false, Ordering::Release);
    }
}

fn check_approval_cooldown() -> Result<(), ControlError> {
    let until = COOLDOWN_UNTIL.lock().unwrap_or_else(|e| e.into_inner());
    if until.is_some_and(|deadline| std::time::Instant::now() < deadline) {
        return Err(ControlError::InFlight("approval cooldown active"));
    }
    Ok(())
}

fn record_cooldown(duration: std::time::Duration) {
    let mut until = COOLDOWN_UNTIL.lock().unwrap_or_else(|e| e.into_inner());
    *until = Some(std::time::Instant::now() + duration);
}

#[cfg(test)]
pub(super) fn reset_approval_cooldown_for_test() {
    *COOLDOWN_UNTIL.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

#[cfg(any(target_os = "macos", test))]
struct UnlockApprovalInFlightGuard;

#[cfg(any(target_os = "macos", test))]
impl UnlockApprovalInFlightGuard {
    fn acquire() -> Result<Self, ControlError> {
        if UNLOCK_APPROVAL_IN_FLIGHT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(ControlError::InFlight(
                "another unlock approval is already in flight",
            ));
        }
        Ok(Self)
    }
}

#[cfg(any(target_os = "macos", test))]
impl Drop for UnlockApprovalInFlightGuard {
    fn drop(&mut self) {
        UNLOCK_APPROVAL_IN_FLIGHT.store(false, Ordering::Release);
    }
}

#[cfg(any(target_os = "macos", test))]
fn check_unlock_cooldown() -> Result<(), ControlError> {
    let until = UNLOCK_COOLDOWN_UNTIL
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if until.is_some_and(|deadline| std::time::Instant::now() < deadline) {
        return Err(ControlError::InFlight("approval cooldown active"));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn record_unlock_cooldown(duration: std::time::Duration) {
    let mut until = UNLOCK_COOLDOWN_UNTIL
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    *until = Some(std::time::Instant::now() + duration);
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn unlock_rejection_cooldown(streak: u32) -> std::time::Duration {
    let shift = streak.saturating_sub(1).min(4);
    let secs = REJECTION_COOLDOWN
        .as_secs()
        .saturating_mul(1u64 << shift)
        .min(UNLOCK_MAX_REJECTION_COOLDOWN_SECS);
    std::time::Duration::from_secs(secs)
}

#[cfg(any(target_os = "macos", test))]
fn bump_unlock_rejection_streak() -> u32 {
    let mut current = UNLOCK_REJECTION_STREAK.load(Ordering::Acquire);
    loop {
        let next = current.saturating_add(1);
        match UNLOCK_REJECTION_STREAK.compare_exchange_weak(
            current,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return next,
            Err(observed) => current = observed,
        }
    }
}

#[cfg(test)]
pub(super) fn reset_unlock_cooldown_for_test() {
    *UNLOCK_COOLDOWN_UNTIL
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = None;
    UNLOCK_REJECTION_STREAK.store(0, Ordering::Release);
}

#[cfg(test)]
pub(super) fn clear_unlock_cooldown_deadline_for_test() {
    *UNLOCK_COOLDOWN_UNTIL
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = None;
}

#[cfg(test)]
pub(super) fn unlock_rejection_streak_for_test() -> u32 {
    UNLOCK_REJECTION_STREAK.load(Ordering::Acquire)
}

#[cfg(test)]
pub(super) fn unlock_cooldown_remaining_for_test() -> Option<std::time::Duration> {
    let now = std::time::Instant::now();
    let until = UNLOCK_COOLDOWN_UNTIL
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    until.map(|deadline| deadline.saturating_duration_since(now))
}

fn build_quota_probe_state_with(
    quota_cfg: &crate::config::QuotaConfig,
    env_var: impl Fn(&str) -> Option<String>,
) -> QuotaProbeState {
    let (claude_disabled, orca_quota_disabled, codex_disabled) =
        quota::probe_flags_with(quota_cfg, env_var);
    QuotaProbeState {
        disable_claude_probe: quota_cfg.disable_claude_probe,
        disable_codex_probe: quota_cfg.disable_codex_probe,
        disable_orca_quota_probe: quota_cfg.disable_orca_quota_probe,
        effective_disable_claude_probe: claude_disabled,
        effective_disable_codex_probe: codex_disabled,
        effective_disable_orca_quota_probe: orca_quota_disabled,
    }
}

fn build_controls_state_with(
    cfg: &ChainHomeConfig,
    local_raw: Option<&str>,
    settings_info: ClaudeSettingsInfo,
    env_var: impl Fn(&str) -> Option<String>,
) -> UiControlsState {
    let editable = local_raw.is_some_and(|raw| engine_model_editable(raw, ALLOWED_ENGINE));
    let has_api_fallback =
        local_raw.is_some_and(|raw| engine_model_editable(raw, FALLBACK_API_ENGINE));
    let mut model_controls = Vec::new();
    if let Some(eng) = cfg.engines.get(ALLOWED_ENGINE) {
        model_controls.push(ModelControlItem {
            engine: ALLOWED_ENGINE.to_owned(),
            current_model: eng.model.clone().unwrap_or_default(),
            presets: ALLOWED_CLAUDE_OPUS_MODELS.to_vec(),
            has_api_fallback,
            claude_settings_model: settings_info.model,
            editable,
            settings_status: settings_info.status,
        });
    }
    UiControlsState {
        supported: cfg!(target_os = "macos"),
        approval_method: if cfg!(target_os = "macos") {
            "macos-dialog"
        } else {
            "unsupported"
        },
        quota_probes: build_quota_probe_state_with(&cfg.quota, env_var),
        model_controls,
    }
}

pub(crate) fn collect_controls_state(
    cfg: &ChainHomeConfig,
    config_dir: &Path,
    claude_home: &Path,
) -> UiControlsState {
    let local_raw = read_regular_file_nofollow(&config_dir.join("local.toml"), MAX_CONFIG_BYTES)
        .ok()
        .flatten()
        .map(|(text, _)| text);
    let settings_info = read_claude_settings_info(claude_home);
    build_controls_state_with(cfg, local_raw.as_deref(), settings_info, |k| {
        std::env::var(k).ok()
    })
}

#[cfg(any(target_os = "macos", test))]
fn is_forbidden_dialog_char(c: char) -> bool {
    if c == '\n' {
        return false;
    }
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061C}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08E2}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

#[cfg(any(target_os = "macos", test))]
fn sanitize_dialog_summary(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !is_forbidden_dialog_char(c))
        .take(DIALOG_SUMMARY_MAX_CHARS)
        .collect()
}

#[cfg(target_os = "macos")]
fn request_os_dialog(title: &str, summary: &str) -> Result<(), ControlError> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    let sanitized_summary = sanitize_dialog_summary(summary);
    let sanitized_title = sanitize_dialog_summary(title);
    let mut child = Command::new("/usr/bin/osascript")
        .args([
            "-e",
            "on run argv",
            "-e",
            "activate",
            "-e",
            r#"set r to display dialog (item 1 of argv) with title (item 2 of argv) buttons {"취소", "승인"} default button "취소" cancel button "취소" giving up after 45"#,
            "-e",
            r#"if gave up of r then return "TIMEOUT""#,
            "-e",
            r#"if button returned of r is "승인" then return "APPROVED""#,
            "-e",
            r#"return "CANCELLED""#,
            "-e",
            "end run",
            "--",
            &sanitized_summary,
            &sanitized_title,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                ControlError::Unsupported("macOS osascript binary not found".into())
            } else {
                ControlError::ApprovalDenied(format!("failed to invoke osascript: {e}"))
            }
        })?;

    let stdout_pipe = child.stdout.take();
    let reader = thread::spawn(move || -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(pipe) = stdout_pipe {
            let mut bounded = pipe.take(MAX_OSASCRIPT_STDOUT_BYTES);
            let _ = bounded.read_to_end(&mut out);
            let mut sink = io::sink();
            let _ = io::copy(&mut bounded.into_inner(), &mut sink);
        }
        out
    });

    let deadline = Instant::now() + Duration::from_secs(DIALOG_TIMEOUT_SECS);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader.join();
                    return Err(ControlError::ApprovalDenied(
                        "macOS approval dialog timed out".into(),
                    ));
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err(ControlError::ApprovalDenied(format!(
                    "failed waiting for osascript: {e}"
                )));
            }
        }
    };

    let stdout_bytes = reader.join().unwrap_or_default();
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    if status.success() && stdout.trim() == "APPROVED" {
        Ok(())
    } else {
        Err(ControlError::ApprovalDenied(
            "control action was not approved in macOS dialog".into(),
        ))
    }
}

#[cfg(not(target_os = "macos"))]
fn request_os_dialog(_title: &str, _summary: &str) -> Result<(), ControlError> {
    Err(ControlError::Unsupported(
        "UI control approval requires macOS native dialog".into(),
    ))
}

fn request_os_approval(summary: &str) -> Result<(), ControlError> {
    request_os_dialog("Chain Home Control 승인", summary)
}

#[cfg(any(target_os = "macos", test))]
fn run_serialized_unlock_approval_inner<F>(approver: F) -> Result<(), ControlError>
where
    F: FnOnce() -> Result<(), ControlError>,
{
    let _guard = UnlockApprovalInFlightGuard::acquire()?;
    check_unlock_cooldown()?;
    let decision = approver();
    match &decision {
        Ok(()) => {
            UNLOCK_REJECTION_STREAK.store(0, Ordering::Release);
            record_unlock_cooldown(SUCCESS_COOLDOWN);
        }
        Err(ControlError::ApprovalDenied(_)) => {
            let streak = bump_unlock_rejection_streak();
            record_unlock_cooldown(unlock_rejection_cooldown(streak));
        }
        _ => {}
    }
    decision
}

#[cfg(target_os = "macos")]
pub(super) fn request_serialized_os_approval(
    title: &str,
    summary: &str,
) -> Result<(), ControlError> {
    run_serialized_unlock_approval_inner(|| request_os_dialog(title, summary))
}

#[cfg(not(target_os = "macos"))]
pub(super) fn request_serialized_os_approval(
    _title: &str,
    _summary: &str,
) -> Result<(), ControlError> {
    Err(ControlError::Unsupported(
        "UI unlock approval requires macOS native dialog".into(),
    ))
}

#[cfg(test)]
pub(super) fn run_serialized_approval_with<F>(approver: F) -> Result<(), ControlError>
where
    F: FnOnce() -> Result<(), ControlError>,
{
    let _guard = ApprovalInFlightGuard::acquire()?;
    check_approval_cooldown()?;
    let decision = approver();
    match &decision {
        Ok(()) => record_cooldown(SUCCESS_COOLDOWN),
        Err(ControlError::ApprovalDenied(_)) => record_cooldown(REJECTION_COOLDOWN),
        _ => {}
    }
    decision
}

#[cfg(test)]
pub(super) fn run_serialized_unlock_approval_with<F>(approver: F) -> Result<(), ControlError>
where
    F: FnOnce() -> Result<(), ControlError>,
{
    run_serialized_unlock_approval_inner(approver)
}

pub(super) enum ClaudeSyncOutcome {
    Updated,
    Unchanged,
    SkippedMissing,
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
                Some(ClaudeSyncOutcome::Unchanged) => {
                    parts.push(format!("settings.json 유지({model}[1m])"));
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

fn format_unchanged_summary(req: &ControlRequest) -> String {
    match req {
        ControlRequest::SetEngineModel { engine, model, .. } => {
            format!("변경 없음: {engine} 이미 {model}")
        }
        ControlRequest::SetQuotaProbes { .. } => "변경 없음: 쿼터 프로브 이미 동일함".into(),
    }
}

type ConfigFile = Option<(String, fs::Metadata)>;

struct ControlInputs {
    local: ConfigFile,
    settings: ConfigFile,
}

impl ControlInputs {
    fn read(paths: &ModePaths, req: &ControlRequest) -> Result<Self, ControlError> {
        check_target_symlinks(paths, req.needs_claude_home())?;
        let local =
            read_regular_file_nofollow(&paths.config_dir.join("local.toml"), MAX_CONFIG_BYTES)?;
        let settings = if req.needs_claude_home() {
            read_regular_file_nofollow(&paths.claude_home.join("settings.json"), MAX_CONFIG_BYTES)?
        } else {
            None
        };
        Ok(Self { local, settings })
    }

    fn fingerprints(&self) -> [u8; 66] {
        // A presence byte distinguishes an absent file from an empty one.
        let mut result = [0; 66];
        for (file, slot) in [&self.local, &self.settings]
            .into_iter()
            .zip(result.as_chunks_mut::<33>().0)
        {
            if let Some((raw, _)) = file {
                slot[0] = 1;
                slot[1..].copy_from_slice(&Sha256::digest(raw.as_bytes()));
            }
        }
        result
    }

    fn prepare(
        self,
        paths: &ModePaths,
        req: &ControlRequest,
    ) -> Result<(PreparedLocalPlan, Option<PreparedClaudeSettings>), ControlError> {
        let plan = prepare_local_plan(paths, req, self.local)?;
        let claude = match req {
            ControlRequest::SetEngineModel {
                model,
                sync_claude_settings: true,
                ..
            } => Some(prepare_claude_settings(
                &paths.claude_home,
                model,
                self.settings,
            )?),
            _ => None,
        };
        Ok((plan, claude))
    }
}

struct PreparedLocalPlan {
    local_path: PathBuf,
    raw_before: String,
    orig_perms: Option<fs::Permissions>,
    had_local: bool,
    updated: String,
    synced_api_fallback: bool,
    local_changed: bool,
    after_cfg: ChainHomeConfig,
}

fn prepare_local_plan(
    mode_paths: &ModePaths,
    req: &ControlRequest,
    existing: ConfigFile,
) -> Result<PreparedLocalPlan, ControlError> {
    let local_path = mode_paths.config_dir.join("local.toml");
    let (raw_before, orig_perms, had_local) = match existing {
        Some((text, meta)) => (text, Some(meta.permissions()), true),
        None => (String::new(), None, false),
    };
    if matches!(req, ControlRequest::SetEngineModel { .. }) && !had_local {
        return Err(ControlError::InvalidData(
            "local.toml does not exist for engine model update".into(),
        ));
    }

    let edit = edit_local_toml(&raw_before, req)?;
    if edit.updated.len() as u64 > MAX_CONFIG_BYTES {
        return Err(ControlError::InvalidData(
            "updated local.toml exceeds 4 MiB".into(),
        ));
    }
    let after_cfg =
        verify_structural_immutability(&raw_before, &edit.updated, req, edit.synced_api_fallback)?;
    let local_changed = edit.updated != raw_before;

    Ok(PreparedLocalPlan {
        local_path,
        raw_before,
        orig_perms,
        had_local,
        updated: edit.updated,
        synced_api_fallback: edit.synced_api_fallback,
        local_changed,
        after_cfg,
    })
}

fn build_result_state(
    mode_paths: &ModePaths,
    plan: &PreparedLocalPlan,
    claude: Option<&PreparedClaudeSettings>,
) -> UiControlsState {
    let settings_info = claude
        .map(PreparedClaudeSettings::settings_info)
        .unwrap_or_else(|| read_claude_settings_info(&mode_paths.claude_home));
    build_controls_state_with(
        &plan.after_cfg,
        Some(plan.updated.as_str()),
        settings_info,
        |k| std::env::var(k).ok(),
    )
}

fn with_control_lock<T>(
    lock_path: &Path,
    action: impl FnOnce() -> Result<T, ControlError>,
) -> Result<T, ControlError> {
    reject_symlink_file(lock_path)?;
    let mut result: Option<Result<T, ControlError>> = None;
    ledger::with_lock(lock_path, || {
        result = Some(action());
        Ok(())
    })
    .map_err(|e| match e.kind() {
        io::ErrorKind::InvalidInput | io::ErrorKind::PermissionDenied => {
            ControlError::PermissionDenied(e.to_string())
        }
        _ => ControlError::Io(e),
    })?;
    result.unwrap_or_else(|| Err(ControlError::InvalidData("control lock aborted".into())))
}

fn commit_prepared(
    mode_paths: &ModePaths,
    req: &ControlRequest,
    plan: PreparedLocalPlan,
    claude: Option<PreparedClaudeSettings>,
) -> Result<(String, UiControlsState), ControlError> {
    let settings_changed = claude
        .as_ref()
        .is_some_and(PreparedClaudeSettings::needs_write);
    if !plan.local_changed && !settings_changed {
        let state = build_result_state(mode_paths, &plan, claude.as_ref());
        return Ok((format_unchanged_summary(req), state));
    }

    let backups_dir = ensure_backups_dir(&mode_paths.config_dir)?;
    let ts = ledger::now();
    let nonce = format!("{:016x}", rand::random::<u64>());
    if plan.local_changed {
        if plan.had_local {
            let backup_path = backups_dir.join(format!("{LOCAL_BACKUP_PREFIX}{ts}-{nonce}"));
            atomic_write_bytes(&backup_path, plan.raw_before.as_bytes(), None)?;
        }
        atomic_write_bytes(
            &plan.local_path,
            plan.updated.as_bytes(),
            plan.orig_perms.clone(),
        )?;
    }

    if let Some(PreparedClaudeSettings::Update(ref update)) = claude {
        if let Err(err) = commit_claude_settings(update, &backups_dir, ts, &nonce) {
            if plan.local_changed {
                return Err(
                    match restore_local_toml(
                        &plan.local_path,
                        plan.had_local.then_some(plan.raw_before.as_str()),
                        plan.orig_perms,
                    ) {
                        Ok(()) => annotate_rollback_error(err, "local.toml rolled back"),
                        Err(rb_err) => {
                            eprintln!(
                                "chain-home: failed to roll back {}: {rb_err}",
                                plan.local_path.display()
                            );
                            ControlError::RollbackFailed(format!(
                                "{err} (local.toml rollback ALSO failed: {rb_err})"
                            ))
                        }
                    },
                );
            }
            return Err(err);
        }
    }

    if plan.local_changed && plan.had_local {
        prune_backups(&backups_dir, LOCAL_BACKUP_PREFIX);
    }
    if settings_changed {
        prune_backups(&backups_dir, SETTINGS_BACKUP_PREFIX);
    }

    let state = build_result_state(mode_paths, &plan, claude.as_ref());
    let claude_outcome = claude.as_ref().map(PreparedClaudeSettings::outcome);
    let summary = format_result_summary(req, plan.synced_api_fallback, claude_outcome);
    Ok((summary, state))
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
    check_approval_cooldown()?;

    // Pre-validate local.toml + settings.json and short-circuit no-ops BEFORE prompting dialog.
    let inputs = ControlInputs::read(mode_paths, req)?;
    let approved = inputs.fingerprints();
    let (pre_plan, pre_claude) = inputs.prepare(mode_paths, req)?;
    let settings_changed = pre_claude
        .as_ref()
        .is_some_and(PreparedClaudeSettings::needs_write);
    if !pre_plan.local_changed && !settings_changed {
        let state = build_result_state(mode_paths, &pre_plan, pre_claude.as_ref());
        return Ok((format_unchanged_summary(req), state));
    }

    drop((pre_plan, pre_claude));
    let decision = approver(&req.dialog_summary());
    #[cfg(any(target_os = "macos", test))]
    if matches!(decision, Err(ControlError::ApprovalDenied(_))) {
        record_cooldown(REJECTION_COOLDOWN);
    }
    decision?;

    check_target_symlinks(mode_paths, req.needs_claude_home())?;
    ensure_private_dir(&mode_paths.config_dir)?;
    let controls_lock = mode_paths.config_dir.join("controls.lock");
    let modes_lock = mode_paths.config_dir.join("modes.lock");
    let result = with_control_lock(&controls_lock, || {
        with_control_lock(&modes_lock, || {
            let current = ControlInputs::read(mode_paths, req).map_err(|err| match err {
                ControlError::InvalidData(_) => ControlError::ConfigChanged,
                other => other,
            })?;
            if !bool::from(approved.ct_eq(&current.fingerprints())) {
                return Err(ControlError::ConfigChanged);
            }
            let (plan, claude) = current.prepare(mode_paths, req)?;
            commit_prepared(mode_paths, req, plan, claude)
        })
    })?;
    record_cooldown(SUCCESS_COOLDOWN);
    Ok(result)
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
