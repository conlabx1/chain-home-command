mod storage;
#[cfg(test)]
mod tests;
mod toml_edit_ops;

use crate::{
    boost,
    config::ChainHomeConfig,
    ledger,
    modes::{self, ModePaths},
    quota,
};
use serde::{Deserialize, Serialize};
use std::{
    fmt, io,
    path::Path,
    sync::{Mutex, MutexGuard, TryLockError},
    time::{Duration, Instant},
};
use storage::Plan;
type Result<T> = std::result::Result<T, ControlError>;

const ALLOWED_ENGINE: &str = "claude-opus";
const FALLBACK_API_ENGINE: &str = "claude-opus-api";
const ALLOWED_CLAUDE_OPUS_MODELS: [&str; 2] = ["claude-opus-5-6", "claude-opus-5-5"];
#[cfg(any(target_os = "macos", test))]
const DIALOG_SUMMARY_MAX_CHARS: usize = 600;
#[cfg(target_os = "macos")]
const DIALOG_TIMEOUT_SECS: u64 = 50;
#[cfg(target_os = "macos")]
const MAX_OSASCRIPT_STDOUT_BYTES: u64 = 4096;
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
    fn engines(&self) -> impl Iterator<Item = &str> {
        let fallback = matches!(
            self,
            Self::SetEngineModel {
                sync_api_fallback: true,
                ..
            }
        );
        std::iter::once(ALLOWED_ENGINE).chain(fallback.then_some(FALLBACK_API_ENGINE))
    }
    fn probes(&self) -> impl Iterator<Item = (&'static str, bool)> {
        let values = match self {
            Self::SetQuotaProbes {
                disable_claude_probe,
                disable_codex_probe,
                disable_orca_quota_probe,
            } => [
                *disable_claude_probe,
                *disable_codex_probe,
                *disable_orca_quota_probe,
            ],
            _ => [None; 3],
        };
        [
            "disable_claude_probe",
            "disable_codex_probe",
            "disable_orca_quota_probe",
        ]
        .into_iter()
        .zip(values)
        .filter_map(|(name, v)| v.map(|b| (name, b)))
    }
    fn validate(&self) -> Result<()> {
        match self {
            Self::SetEngineModel { engine, model, .. }
                if engine == ALLOWED_ENGINE
                    && ALLOWED_CLAUDE_OPUS_MODELS.contains(&model.as_str()) =>
            {
                Ok(())
            }
            Self::SetQuotaProbes { .. } if self.probes().next().is_some() => Ok(()),
            _ => Err(ControlError::InvalidInput(
                "invalid engine, model, or probe selection".into(),
            )),
        }
    }
    fn settings_model(&self) -> Option<&str> {
        match self {
            Self::SetEngineModel {
                sync_claude_settings: true,
                model,
                ..
            } => Some(model),
            _ => None,
        }
    }
    fn dialog_summary(&self) -> String {
        let change = match self {
            Self::SetEngineModel {
                engine,
                model,
                sync_api_fallback,
                ..
            } => {
                let api = if *sync_api_fallback {
                    "예"
                } else {
                    "아니오"
                };
                let settings = self
                    .settings_model()
                    .map_or_else(|| "아니오".into(), |m| format!("예 ({m}[1m])"));
                format!("대상 엔진: {engine}\n변경 모델: {model}\nAPI 폴백 동기화({FALLBACK_API_ENGINE}): {api}\nClaude settings.json 동기화: {settings}")
            }
            Self::SetQuotaProbes { .. } => {
                let lines = self
                    .probes()
                    .map(|(k, v)| format!("- {k} = {v}"))
                    .collect::<Vec<_>>();
                format!("쿼터 프로브 설정 변경:\n{}", lines.join("\n"))
            }
        };
        format!("{change}\nlocal.toml에 적용하려면 [승인]을 누르세요.")
    }
    fn result_summary(&self, plan: &Plan) -> String {
        match self {
            Self::SetEngineModel {
                engine,
                model,
                sync_api_fallback,
                ..
            } => {
                if !plan.changed() {
                    return format!("변경 없음: {engine} 이미 {model}");
                }
                let mut parts = vec![format!("{engine} → {model}")];
                if *sync_api_fallback {
                    parts.push(format!("{FALLBACK_API_ENGINE} 동기화"));
                }
                if self.settings_model().is_some() {
                    parts.push(plan.settings_summary(model));
                }
                parts.join(" · ")
            }
            Self::SetQuotaProbes { .. } => {
                if !plan.changed() {
                    return "변경 없음: 쿼터 프로브 이미 동일함".into();
                }
                let parts = self
                    .probes()
                    .map(|(k, v)| {
                        let key = k
                            .trim_start_matches("disable_")
                            .replace("orca_quota", "orca");
                        format!("{key}={}", if v { "off" } else { "on" })
                    })
                    .collect::<Vec<_>>();
                format!("쿼터 프로브 갱신: {}", parts.join(", "))
            }
        }
    }
}

// Separate locks keep unlock rejections from throttling settings edits.
// Hold the guard through validation, the native dialog, and commit.
#[derive(Default)]
struct Approval {
    until: Option<Instant>,
    streak: u32,
}

static CONTROLS: Mutex<Approval> = Mutex::new(Approval::new());
static UNLOCK: Mutex<Approval> = Mutex::new(Approval::new());

impl Approval {
    const fn new() -> Self {
        Self {
            until: None,
            streak: 0,
        }
    }
    fn acquire(lock: &Mutex<Self>) -> Result<MutexGuard<'_, Self>> {
        let guard = match lock.try_lock() {
            Ok(g) => g,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            Err(TryLockError::WouldBlock) => {
                return Err(ControlError::InFlight(
                    "another approval is already in flight",
                ))
            }
        };
        if guard.until.is_some_and(|t| Instant::now() < t) {
            return Err(ControlError::InFlight("approval cooldown active"));
        }
        Ok(guard)
    }
    fn decide(&mut self, decision: Result<()>, _backoff: bool) -> Result<()> {
        #[cfg(any(target_os = "macos", test))]
        if matches!(decision, Err(ControlError::ApprovalDenied(_))) {
            let shift = if _backoff { self.streak.min(4) } else { 0 };
            self.streak = self.streak.saturating_add(1);
            self.until = Some(Instant::now() + Duration::from_secs((30u64 << shift).min(300)));
        }
        decision
    }
    fn success(&mut self) {
        self.until = Some(Instant::now() + Duration::from_secs(10));
        self.streak = 0;
    }
}
pub(super) fn request_serialized_os_approval(title: &str, summary: &str) -> Result<()> {
    let mut gate = Approval::acquire(&UNLOCK)?;
    gate.decide(request_os_dialog(title, summary), true)?;
    gate.success();
    Ok(())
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
    (settings_model, settings_status): (Option<String>, &'static str),
    env_var: impl Fn(&str) -> Option<String>,
) -> UiControlsState {
    let [editable, has_api_fallback] = local_raw
        .map(|raw| toml_edit_ops::editable(raw, [ALLOWED_ENGINE, FALLBACK_API_ENGINE]))
        .unwrap_or_default();
    let mut model_controls = Vec::new();
    if let Some(eng) = cfg.engines.get(ALLOWED_ENGINE) {
        model_controls.push(ModelControlItem {
            engine: ALLOWED_ENGINE.to_owned(),
            current_model: eng.model.clone().unwrap_or_default(),
            presets: ALLOWED_CLAUDE_OPUS_MODELS.to_vec(),
            has_api_fallback,
            claude_settings_model: settings_model,
            editable,
            settings_status,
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
    let file = storage::read(&config_dir.join("local.toml")).ok();
    build_controls_state_with(
        cfg,
        file.as_ref().map(|file| file.raw.as_str()),
        storage::settings_info(claude_home),
        |k| std::env::var(k).ok(),
    )
}

#[cfg(any(target_os = "macos", test))]
fn sanitize_dialog_summary(raw: &str) -> String {
    raw.chars()
        .filter(|&c| {
            c == '\n'
                || (!c.is_control()
                    && !matches!(c, '\u{2028}' | '\u{2029}')
                    && !crate::hooks::prompt_guard::is_invisible_or_format_char(c))
        })
        .take(DIALOG_SUMMARY_MAX_CHARS)
        .collect()
}

#[cfg(target_os = "macos")]
fn request_os_dialog(title: &str, summary: &str) -> Result<()> {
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
fn request_os_dialog(_title: &str, _summary: &str) -> Result<()> {
    Err(ControlError::Unsupported(
        "UI control approval requires macOS native dialog".into(),
    ))
}

fn apply_control_inner(
    p: &ModePaths,
    req: &ControlRequest,
    approve: impl FnOnce(&str) -> Result<()>,
) -> Result<(String, UiControlsState)> {
    req.validate()?;
    let mut gate = Approval::acquire(&CONTROLS)?;
    let plan = Plan::prepare(p, req)?;
    if plan.changed() {
        gate.decide(approve(&req.dialog_summary()), false)?;
        plan.commit(p, req)?;
        gate.success();
    }
    let state = build_controls_state_with(
        &plan.cfg,
        Some(&plan.updated),
        storage::settings_info(&p.claude_home),
        |k| std::env::var(k).ok(),
    );
    Ok((req.result_summary(&plan), state))
}

pub(super) fn apply_control(
    p: &ModePaths,
    req: &ControlRequest,
) -> Result<(String, UiControlsState)> {
    apply_control_inner(p, req, |summary| {
        request_os_dialog("Chain Home Control 승인", summary)
    })
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
enum BoostAction {
    Set,
    Extend,
    ExtendAll,
    Clear,
    ClearAll,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct BoostRequest {
    action: BoostAction,
    scope: Option<boost::BoostScope>,
    target: Option<String>,
    score_bonus: Option<f64>,
    max_slots: Option<usize>,
    duration_sec: Option<i64>,
    until: Option<String>,
    note: Option<String>,
}

impl BoostRequest {
    pub(super) fn apply(self, dir: &Path) -> io::Result<Vec<boost::RuntimeBoost>> {
        let now = ledger::now();
        let target = || {
            self.target
                .as_deref()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing boost target"))
        };
        let has_settings =
            self.score_bonus.is_some() || self.max_slots.is_some() || self.note.is_some();
        match self.action {
            BoostAction::Set => boost::set_boost(
                dir,
                self.scope,
                target()?,
                self.score_bonus,
                self.max_slots,
                self.until.as_deref(),
                self.duration_sec,
                self.note.as_deref(),
                now,
            ),
            BoostAction::Extend | BoostAction::ExtendAll if has_settings => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "extensions do not accept scoreBonus, maxSlots, or note",
            )),
            BoostAction::Extend => boost::extend_boost(
                dir,
                self.scope,
                target()?,
                self.until.as_deref(),
                self.duration_sec,
                now,
            ),
            BoostAction::ExtendAll if self.target.is_some() => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "extendAll does not accept target",
            )),
            BoostAction::ExtendAll => boost::extend_all_boosts(
                dir,
                self.scope,
                self.until.as_deref(),
                self.duration_sec,
                now,
            ),
            BoostAction::Clear => boost::clear_boost(dir, self.scope, target()?, now),
            BoostAction::ClearAll => boost::clear_all_boosts(dir, now),
        }
    }
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ModesRequest {
    claude_ultracode: Option<bool>,
    gpt_astra_persistent: Option<bool>,
    #[serde(default)]
    clear_all: bool,
}

impl ModesRequest {
    pub(super) fn apply(self, paths: &ModePaths) -> io::Result<modes::SessionModes> {
        modes::set_modes_and_sync(
            paths,
            self.claude_ultracode,
            self.gpt_astra_persistent,
            self.clear_all,
            ledger::now(),
        )
    }
}
