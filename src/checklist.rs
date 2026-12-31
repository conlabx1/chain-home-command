use crate::{
    config::state_dir_path,
    ledger::{atomic_write, with_lock},
    paths::resolve_path,
    receipt::{self, default_key_path, ensure_or_load_key, load_key_strict},
    runner::attestation::repo_hash,
};
use chrono::{SecondsFormat, Utc};
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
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

const CHECKLIST_STATE_DOMAIN: &str = "chain-home-checklist-state:v1";
const MAX_STATE_BYTES: u64 = 1024 * 1024;

fn is_valid_hex_sha(sha: &str) -> bool {
    (7..=64).contains(&sha.len()) && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_attestation_timestamp(raw: &str) -> Option<i64> {
    crate::ledger::parse_timestamp(raw.trim()).or_else(|| {
        chrono::NaiveDateTime::parse_from_str(raw.trim(), "%Y-%m-%dT%H:%M:%S%.f")
            .ok()
            .map(|v| v.and_utc().timestamp())
    })
}

pub(crate) fn default_state_path_in(state_dir: &Path, root: &Path) -> PathBuf {
    resolve_path(&state_dir.to_string_lossy(), None)
        .join("checklist")
        .join(format!("{}.json", repo_hash(root)))
}

pub(crate) fn default_state_path(root: &Path) -> PathBuf {
    default_state_path_in(&state_dir_path(), root)
}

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
    #[arg(
        long,
        default_value_t = 90,
        value_parser = clap::value_parser!(u32).range(1..=365),
        help = "오너 확인 유효 일수 (1~365)"
    )]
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
pub(super) struct State {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) repo_hash: Option<String>,
    #[serde(default)]
    pub(super) items: BTreeMap<String, Value>,
    #[serde(default)]
    pub(super) attestations: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) state_sig: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) state_key_id: Option<String>,
    #[serde(flatten)]
    pub(super) extra: BTreeMap<String, Value>,
}

fn state_signing_payload(state: &State, expected_repo_hash: &str) -> Value {
    json!({
        "repo_hash": expected_repo_hash,
        "items": &state.items,
        "attestations": &state.attestations,
    })
}

pub(super) fn sign_state(state: &mut State, root: &Path, key_path: &Path) -> io::Result<()> {
    let rh = repo_hash(root);
    state.repo_hash = Some(rh.clone());
    let payload = state_signing_payload(state, &rh);
    let key = ensure_or_load_key(key_path)?;
    let (sig, kid) = receipt::sign_canonical_json(CHECKLIST_STATE_DOMAIN, &payload, &key)?;
    state.state_sig = Some(sig);
    state.state_key_id = Some(kid);
    Ok(())
}

pub(super) fn verify_state_signature(state: &State, root: &Path, key_path: &Path) -> bool {
    if state.items.is_empty() && state.attestations.is_empty() {
        return true;
    }
    let (Some(sig), Some(kid), Some(rh)) = (
        state.state_sig.as_deref(),
        state.state_key_id.as_deref(),
        state.repo_hash.as_deref(),
    ) else {
        return false;
    };
    let expected_rh = repo_hash(root);
    if rh != expected_rh {
        return false;
    }
    let Ok(key) = load_key_strict(key_path) else {
        return false;
    };
    let payload = state_signing_payload(state, &expected_rh);
    receipt::verify_canonical_json(CHECKLIST_STATE_DOMAIN, &payload, sig, kid, &key)
        .unwrap_or(false)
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
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(State::default()),
        Err(e) => return Err(e),
    };
    if meta.len() > MAX_STATE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "체크리스트 상태 파일이 최대 크기(1 MiB)를 초과했습니다",
        ));
    }
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_STATE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STATE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "체크리스트 상태 파일이 최대 크기(1 MiB)를 초과했습니다",
        ));
    }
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

fn attestation_is_valid_now(entry: &Value, now: i64) -> bool {
    let Some(raw_ts) = entry["attested_at"].as_str() else {
        return false;
    };
    let Some(at) = parse_attestation_timestamp(raw_ts) else {
        return false;
    };
    let Some(ttl) = entry.get("ttl_days").and_then(Value::as_i64) else {
        return false;
    };
    if !(1..=365).contains(&ttl) {
        return false;
    }
    let Some(age) = now.checked_sub(at) else {
        return false;
    };
    if age < 0 || age >= ttl.saturating_mul(86400) {
        return false;
    }
    entry["sha"].as_str().is_some_and(is_valid_hex_sha)
}

fn attestation_matches_repo_head(
    id: u8,
    entry: &Value,
    workdir: &Path,
    head: Option<&str>,
    dirty: Option<&[String]>,
    items: &[Item],
    diff_cache: &mut BTreeMap<String, Option<Vec<String>>>,
) -> bool {
    let Some(head_sha) = head else {
        return crate::paths::find_git_root(workdir).is_none();
    };
    let Some(att_sha) = entry["sha"].as_str().filter(|s| !s.is_empty()) else {
        return false;
    };
    if att_sha.len() != head_sha.len() || !is_valid_hex_sha(att_sha) {
        return false;
    }
    let Some(dirty_files) = dirty else {
        return false;
    };
    let Some(item) = items.get(usize::from(id).saturating_sub(1)) else {
        return false;
    };
    let Ok(patterns) = item
        .path_patterns
        .iter()
        .map(|p| paths::Pattern::compile(p))
        .collect::<Result<Vec<_>, _>>()
    else {
        return false;
    };
    let committed: &[String] = if att_sha != head_sha {
        let Some(files) = diff_cache
            .entry(att_sha.to_owned())
            .or_insert_with(|| repo::diff(workdir, att_sha))
            .as_deref()
        else {
            return false;
        };
        files
    } else {
        &[]
    };
    paths::matches_item_paths(
        id,
        &patterns,
        committed.iter().chain(dirty_files).map(String::as_str),
    )
    .is_empty()
}

pub(crate) fn read_state_summary_with(
    workdir: &Path,
    state_dir: &Path,
    key_path: &Path,
) -> Option<ChecklistStateSummary> {
    let path = default_state_path_in(state_dir, workdir);
    if !path
        .symlink_metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= MAX_STATE_BYTES)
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
    if !verify_state_signature(&state, workdir, key_path) {
        return None;
    }
    let now = Utc::now().timestamp();
    let items = catalog().ok()?;
    let head = repo::head(workdir);
    let dirty = if head.is_some() {
        report::dirty_worktree_paths(workdir).ok().flatten()
    } else {
        None
    };
    let mut diff_cache = BTreeMap::new();
    let valid_attestations = state
        .attestations
        .iter()
        .filter(|(id_str, entry)| {
            id_str.parse::<u8>().is_ok_and(|id| {
                attestation_is_valid_now(entry, now)
                    && attestation_matches_repo_head(
                        id,
                        entry,
                        workdir,
                        head.as_deref(),
                        dirty.as_deref(),
                        &items,
                        &mut diff_cache,
                    )
            })
        })
        .count();
    Some(ChecklistStateSummary {
        recorded: state.items.len(),
        attestations: valid_attestations,
    })
}

pub(crate) fn read_state_summary(workdir: &Path) -> Option<ChecklistStateSummary> {
    read_state_summary_with(workdir, &state_dir_path(), &default_key_path())
}

#[cfg(test)]
pub(crate) fn write_signed_state_for_test(
    workdir: &Path,
    state_dir: &Path,
    key_path: &Path,
    items: BTreeMap<String, Value>,
    attestations: BTreeMap<String, Value>,
) -> io::Result<PathBuf> {
    let path = default_state_path_in(state_dir, workdir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut state = State {
        items,
        attestations,
        ..Default::default()
    };
    state.extra.insert("schema_version".into(), json!(1));
    sign_state(&mut state, workdir, key_path)?;
    crate::ledger::atomic_json(&path, &state)?;
    Ok(path)
}

fn record(args: &ChecklistArgs, root: &Path, path: &Path) -> io::Result<()> {
    record_with_paths(args, root, path, &state_dir_path(), &default_key_path())
}

fn record_with_paths(
    args: &ChecklistArgs,
    root: &Path,
    path: &Path,
    state_dir: &Path,
    key_path: &Path,
) -> io::Result<()> {
    if crate::pipeline::evidence::is_inside_worker(state_dir, Some(root)) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "체크리스트 상태 기록(--attest/--record-pass)은 워커 내부에서 실행할 수 없습니다",
        ));
    }
    if args.attest.is_some() && !(1..=365).contains(&args.ttl_days) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ttl_days는 1~365 범위여야 합니다",
        ));
    }
    let items = catalog()?;
    let sha = repo::head(root);
    let in_git_repo = crate::paths::find_git_root(root).is_some();
    if args.attest.is_some() && in_git_repo && !sha.as_deref().is_some_and(is_valid_hex_sha) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--attest in a git repository requires a valid HEAD commit SHA",
        ));
    }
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
        if (!state.items.is_empty() || !state.attestations.is_empty())
            && !verify_state_signature(&state, root, key_path)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "기존 상태 파일 서명 검증 실패: 변조된 상태 파일에 서명할 수 없습니다",
            ));
        }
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
        sign_state(&mut state, root, key_path)?;
        let encoded = serde_json::to_vec(&state)?;
        if encoded.len() as u64 > MAX_STATE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "체크리스트 상태 파일이 최대 크기(1 MiB)를 초과했습니다",
            ));
        }
        atomic_write(path, |file| file.write_all(&encoded))?;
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
        None => default_state_path(&root),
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
