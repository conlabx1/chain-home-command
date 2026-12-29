use crate::ledger::{atomic_json, with_lock};
use chrono::{SecondsFormat, Utc};
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

macro_rules! rx {
    ($pattern:expr) => {{
        static RX: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new($pattern)
                .unwrap_or_else(|e| panic!("embedded checklist expression: {e}"))
        });
        &*RX
    }};
}

mod checks;
mod paths;
mod profile;
mod repo;
mod report;
#[cfg(test)]
mod tests;

const STATE: &str = "docs/verification/launch-checklist-state.json";

#[derive(Clone, Copy, PartialEq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
enum ChecklistMode {
    Dev,
    Release,
}
#[derive(Clone, Copy, ValueEnum)]
enum ChecklistFormat {
    Text,
    Json,
    AiBrief,
}

#[derive(Args)]
pub struct ChecklistArgs {
    #[arg(
        long,
        default_value = ".",
        visible_alias = "repo",
        value_name = "PATH",
        help = "검사할 저장소 경로"
    )]
    workdir: PathBuf,
    #[arg(long, value_enum, default_value_t = ChecklistMode::Dev, help = "실행 모드: dev 또는 release")]
    mode: ChecklistMode,
    #[arg(
        long,
        value_name = "REF",
        help = "비교 기준 Git 참조 (예: HEAD~1, origin/main, WORKTREE)"
    )]
    diff: Option<String>,
    #[arg(long, value_name = "PATH", help = "상태 캐시 JSON 경로")]
    state: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = ChecklistFormat::Text, help = "출력 형식")]
    format: ChecklistFormat,
    #[arg(long, help = "릴리스 모드에서 미검증·만료 P0 항목까지 차단")]
    strict_p0: bool,
    #[arg(
        long,
        value_name = "IDS",
        conflicts_with = "attest",
        help = "HEAD SHA 통과 기록할 쉼표 구분 항목 ID 목록"
    )]
    record_pass: Option<String>,
    #[arg(
        long, value_name = "ID", value_parser = clap::value_parser!(u8).range(1..=50),
        help = "오너 확인을 등록할 항목 ID (1~50)")]
    attest: Option<u8>,
    #[arg(
        long,
        default_value = "owner",
        value_name = "NAME",
        help = "오너 확인자 이름"
    )]
    by: String,
    #[arg(
        long,
        default_value = "",
        value_name = "TEXT",
        help = "검증 또는 확인 근거 메모"
    )]
    evidence: String,
    #[arg(long, default_value_t = 90, help = "오너 확인 유효 일수")]
    ttl_days: u32,
}

#[derive(Deserialize)]
struct Catalog {
    items: Vec<Item>,
}
#[derive(Deserialize)]
struct Item {
    id: u8,
    name: String,
    name_ko: String,
    severity: String,
    layer: String,
    applies_if: Vec<Vec<String>>,
    check_id: Option<String>,
    dev_tier: String,
    release_tier: String,
    path_patterns: Vec<String>,
    ai_prompt: String,
    default_ttl_days: Option<u32>,
}

fn catalog() -> io::Result<Vec<Item>> {
    let catalog: Catalog = serde_json::from_str(include_str!("../assets/checklist-catalog.json"))?;
    if !catalog.items.iter().map(|i| i.id).eq(1..=50) {
        return Err(io::Error::other("invalid checklist catalog"));
    }
    Ok(catalog.items)
}

#[derive(Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    items: BTreeMap<String, Value>,
    #[serde(default)]
    attestations: BTreeMap<String, Value>,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

fn validate_path(path: &Path) -> io::Result<()> {
    if repo::forbidden(path) || path.components().any(|p| p.as_os_str() == ".git") {
        return Err(io::Error::other("허용되지 않는 상태 파일 경로입니다"));
    }
    for entry in path.ancestors() {
        match entry.symlink_metadata() {
            Ok(m) if m.is_symlink() || (entry == path && !m.is_file()) => {
                return Err(io::Error::other(
                    "상태 파일에 링크나 특수 파일을 사용할 수 없습니다",
                ))
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

fn load(path: &Path) -> io::Result<State> {
    validate_path(path)?;
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(State::default()),
        Err(e) => return Err(e),
    };
    let state: State = serde_json::from_slice(&bytes)?;
    if state.extra.get("schema_version").is_some_and(|v| v != 1)
        || (!state.extra.is_empty()
            && !state.extra.contains_key("schema_version")
            && state.items.is_empty()
            && state.attestations.is_empty())
    {
        return Err(io::Error::other("알 수 없는 상태 파일입니다"));
    }
    Ok(state)
}

#[derive(Serialize)]
pub(crate) struct ChecklistStateSummary {
    recorded: usize,
    attestations: usize,
}

pub(crate) fn read_state_summary(workdir: &Path) -> Option<ChecklistStateSummary> {
    let path = workdir.join(STATE);
    if !path
        .symlink_metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= 1024 * 1024)
    {
        return None;
    }
    let state = load(&path).ok()?;
    let valid = |id: &String| id.parse::<u8>().is_ok_and(|n| (1..=50).contains(&n));
    if !state
        .items
        .iter()
        .all(|(id, v)| valid(id) && v["verified_sha"].is_string())
        || !state
            .attestations
            .iter()
            .all(|(id, v)| valid(id) && v["attested_at"].is_string())
    {
        return None;
    }
    Some(ChecklistStateSummary {
        recorded: state.items.len(),
        attestations: state.attestations.len(),
    })
}

fn record(args: &ChecklistArgs, root: &Path, path: &Path) -> io::Result<()> {
    let items = catalog()?;
    let sha = repo::head(root);
    let mut ids = Vec::new();
    if let Some(raw) = &args.record_pass {
        if sha.is_none() {
            return Err(io::Error::other(
                "--record-pass requires a git repository with HEAD",
            ));
        }
        for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            ids.push(
                part.parse::<u8>()
                    .ok()
                    .filter(|id| (1..=50).contains(id))
                    .ok_or_else(|| io::Error::other("unknown item id"))?,
            );
        }
        if ids.is_empty() {
            return Err(io::Error::other("missing item ids"));
        }
    }
    validate_path(path)?;
    let mut lock = path.as_os_str().to_owned();
    lock.push(".lock");
    let lock = PathBuf::from(lock);
    validate_path(&lock)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let message = with_lock(&lock, || {
        let mut state = load(path)?;
        state.extra.insert("schema_version".into(), json!(1));
        let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let message = if let Some(id) = args.attest {
            let entry = json!({
                "by": args.by, "evidence": args.evidence, "attested_at": now,
                "ttl_days": args.ttl_days, "sha": sha,
            });
            state.attestations.insert(id.to_string(), entry);
            format!(
                "Recorded attestation for #{id} ({}, ttl={}d)",
                items[usize::from(id) - 1].name,
                args.ttl_days
            )
        } else {
            let sha = sha
                .as_deref()
                .ok_or_else(|| io::Error::other("missing verified commit sha"))?;
            for id in &ids {
                state.items.insert(
                    id.to_string(),
                    json!({"verified_sha":sha,"verified_at":now,"evidence":args.evidence}),
                );
            }
            format!("Recorded SHA {:.7} for items {ids:?}", sha)
        };
        atomic_json(path, &state)?;
        Ok(message)
    })?;
    println!("{message} -> {}", path.display());
    Ok(())
}

pub fn run(args: ChecklistArgs) -> io::Result<bool> {
    let root = args.workdir.canonicalize()?;
    if !root.is_dir() {
        return Err(io::Error::other("작업 디렉터리를 확인하세요"));
    }
    let path = match &args.state {
        Some(p) => {
            let absolute = std::path::absolute(p)?;
            // macOS exposes its system temporary directories through top-level links.
            #[cfg(target_os = "macos")]
            let absolute = match absolute.components().nth(1) {
                Some(std::path::Component::Normal(name)) if name == "tmp" || name == "var" => {
                    absolute
                        .strip_prefix("/")
                        .map(|rel| Path::new("/private").join(rel))
                        .unwrap_or(absolute)
                }
                _ => absolute,
            };
            absolute
        }
        None => root.join(STATE),
    };
    if args.record_pass.is_some() || args.attest.is_some() {
        record(&args, &root, &path)?;
        return Ok(false);
    }
    let report = report::evaluate(
        &root,
        args.mode,
        args.diff.as_deref(),
        &load(&path)?,
        args.strict_p0,
        Utc::now().timestamp(),
    )?;
    report.print(args.format)?;
    Ok(report.release_blocked)
}

pub(crate) fn self_check(root: &Path) -> io::Result<bool> {
    let root = root.canonicalize()?;
    let r = report::evaluate(
        &root,
        ChecklistMode::Release,
        None,
        &State::default(),
        false,
        0,
    )?;
    Ok(r.items.len() == 50
        && r.profile == "cli-tool+web-ui"
        && r.items[7].status == "NA"
        && r.items[10].status == "DET_FAIL"
        && r.items[45].status == "DET_PASS"
        && r.release_blocked)
}
