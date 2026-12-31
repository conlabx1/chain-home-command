use super::{
    catalog, checks,
    paths::{matches_item_paths, Pattern},
    profile,
    repo::{self, Repo},
    ChecklistFormat, ChecklistMode, Item, State,
};
use serde::Serialize;
use std::{collections::BTreeMap, io, path::Path, process::Command};

#[derive(Serialize, Clone)]
pub(super) struct Row {
    id: u8,
    name: String,
    name_ko: String,
    severity: String,
    layer: String,
    pub status: &'static str,
    tier: String,
    reason: String,
    matched_files: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ai_prompt: Option<String>,
}

#[derive(Serialize)]
pub(super) struct Report<'a> {
    schema_version: u8,
    repo: &'a Path,
    head_sha: Option<String>,
    mode: ChecklistMode,
    diff_ref: Option<&'a str>,
    diff_file_count: usize,
    pub profile: &'static str,
    capabilities: profile::Capabilities,
    counts: BTreeMap<String, usize>,
    tier_counts: BTreeMap<String, usize>,
    token_efficiency: Efficiency,
    pub release_blocked: bool,
    p0_blockers: Vec<Row>,
    ai_brief: Vec<Row>,
    pub items: Vec<Row>,
}

#[derive(Serialize)]
struct Efficiency {
    zero_token_resolved: usize,
    ai_items_remaining: usize,
    item_reduction_pct: f64,
    naive_prompt_tokens_est: usize,
    optimized_prompt_tokens_est: usize,
    estimated_token_saving_pct: f64,
}

struct Review<'a> {
    root: &'a Path,
    repo: &'a Repo,
    mode: ChecklistMode,
    base: Option<&'a str>,
    now: i64,
    state_sig_invalid: bool,
    dirty: Option<Vec<String>>,
    changes: BTreeMap<String, Option<Vec<String>>>,
}

pub(super) fn parse_porcelain_paths(data: &[u8]) -> io::Result<Vec<String>> {
    let mut paths = Vec::new();
    let mut records = data.split(|&b| b == 0).filter(|b| !b.is_empty());
    while let Some(rec) = records.next() {
        let (Some(code), Some(path_bytes)) = (rec.get(..2), rec.get(3..)) else {
            continue;
        };
        if path_bytes.is_empty() {
            continue;
        }
        let rel = std::str::from_utf8(path_bytes).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 path in git output")
        })?;
        paths.push(rel.to_owned());
        if code.contains(&b'R') || code.contains(&b'C') {
            if let Some(old_rec) = records.next() {
                let old_rel = std::str::from_utf8(old_rec).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 path in git output")
                })?;
                paths.push(old_rel.to_owned());
            }
        }
    }
    Ok(paths)
}

pub(super) fn dirty_worktree_paths(root: &Path) -> io::Result<Option<Vec<String>>> {
    let mut cmd = Command::new("git");
    crate::child_env::scrub_git_env(&mut cmd);
    let Ok(out) = cmd
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "status",
            "--porcelain=v1",
            "-z",
            "-uall",
        ])
        .output()
    else {
        return Ok(None);
    };
    if !out.status.success() {
        return Ok(None);
    }
    parse_porcelain_paths(&out.stdout).map(Some)
}

impl Review<'_> {
    fn since(&mut self, sha: Option<&str>, id: u8, patterns: &[Pattern]) -> Option<Vec<String>> {
        let committed: &[String] = match sha {
            Some(sha) if Some(sha) != self.repo.sha.as_deref() => {
                let head = self.repo.sha.as_deref()?;
                if sha.len() != head.len() || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                self.changes
                    .entry(sha.to_owned())
                    .or_insert_with(|| repo::diff(self.root, sha))
                    .as_ref()?
            }
            _ => &[],
        };
        let requested = if self.mode == ChecklistMode::Release && self.base.is_some() {
            self.repo.changes.as_slice()
        } else {
            &[]
        };
        let dirty = if self.repo.sha.is_some() {
            self.dirty.as_deref()?
        } else {
            &[]
        };
        let mut files = matches_item_paths(
            id,
            patterns,
            committed
                .iter()
                .chain(requested)
                .chain(dirty)
                .map(String::as_str),
        );
        let non_empty_sources = usize::from(!committed.is_empty())
            + usize::from(!requested.is_empty())
            + usize::from(!dirty.is_empty());
        if non_empty_sources > 1 {
            files.sort_unstable();
            files.dedup();
        }
        Some(files)
    }

    fn attest(&mut self, row: &mut Row, patterns: &[Pattern], state: &State, default: u32) {
        row.status = "ATTESTATION_PENDING";
        if self.state_sig_invalid {
            row.reason = "상태 파일 서명 검증 실패".into();
            return;
        }
        row.reason = "오너 확인 이력 없음(--attest로 90일 주기 확인 등록 가능)".into();
        let Some(att) = state.attestations.get(&row.id.to_string()) else {
            return;
        };
        let Some(raw) = att["attested_at"].as_str() else {
            return;
        };
        let Some(at) = crate::ledger::parse_timestamp(raw.trim()).or_else(|| {
            chrono::NaiveDateTime::parse_from_str(raw.trim(), "%Y-%m-%dT%H:%M:%S%.f")
                .ok()
                .map(|v| v.and_utc().timestamp())
        }) else {
            return;
        };
        let ttl = match att.get("ttl_days") {
            Some(v) => match v.as_i64() {
                Some(days) if (1..=365).contains(&days) => days,
                _ => {
                    row.reason =
                        "오너 확인 유효 일수(ttl_days)가 허용 범위(1~365일)를 벗어났습니다".into();
                    return;
                }
            },
            None => i64::from(default.clamp(1, 365)),
        };
        let age = self.now.saturating_sub(at);
        if age < 0 || age >= ttl.saturating_mul(86400) {
            return;
        }
        let sha = att["sha"].as_str().filter(|s| !s.is_empty());
        if let Some(head) = self.repo.sha.as_deref() {
            let Some(att_sha) = sha else {
                row.reason = "오너 확인 커밋 SHA 누락".into();
                return;
            };
            if att_sha.len() != head.len() || !att_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                row.reason = "오너 확인 커밋 SHA 누락".into();
                return;
            }
        }
        let Some(files) = self.since(sha, row.id, patterns) else {
            row.reason = "오너 확인 이후 Git 이력 확인 불가".into();
            return;
        };
        if !files.is_empty() {
            row.reason = format!("최근 확인 이후 관련 파일 변경({})", first(&files, 3));
            row.matched_files = files;
            return;
        }
        row.status = "ATTESTED_PASS";
        row.reason = format!(
            "오너 확인 유효(잔여 {}일, 확인자 {})",
            ttl - age / 86400,
            att["by"].as_str().unwrap_or("owner")
        );
    }

    fn row(&mut self, item: Item, caps: &profile::Capabilities, state: &State) -> io::Result<Row> {
        let id = item.id;
        let mut row = Row {
            id,
            name: item.name,
            name_ko: item.name_ko,
            severity: item.severity,
            layer: item.layer,
            status: "NA",
            tier: "none".into(),
            reason: "프로젝트 프로필 및 기능 플래그상 비대상".into(),
            matched_files: vec![],
            ai_prompt: None,
        };
        if !item.applies_if.is_empty()
            && !item
                .applies_if
                .iter()
                .any(|group| group.iter().all(|flag| caps.contains_key(flag.as_str())))
        {
            return Ok(row);
        }
        let patterns = compile_patterns(&item.path_patterns)?;
        if row.layer == "attestation" {
            self.attest(
                &mut row,
                &patterns,
                state,
                item.default_ttl_days.unwrap_or(90),
            );
            return Ok(row);
        }
        let tier = if self.mode == ChecklistMode::Release {
            item.release_tier
        } else {
            item.dev_tier
        };
        let (status, reason) = item
            .check_id
            .as_deref()
            .map(|c| checks::run(c, self.repo))
            .unwrap_or(("UNCHANGED_SKIP", "미검증 AI 점검 항목".into()));
        row.status = status;
        row.reason = reason;
        if status == "DET_FAIL" {
            row.tier = tier;
            return Ok(row);
        }
        if row.layer == "deterministic" {
            return Ok(row);
        }
        if let (ChecklistMode::Dev, Some(base)) = (self.mode, self.base) {
            let mut files =
                matches_item_paths(id, &patterns, self.repo.changes.iter().map(String::as_str));
            if files.is_empty() || tier == "none" {
                if status == "UNCHANGED_SKIP" {
                    row.reason = if files.is_empty() {
                        format!("{base} 변경 파일 미해당")
                    } else {
                        "일상 개발 티어 면제(릴리스 시 점검)".into()
                    };
                }
                return Ok(row);
            }
            if status != "DET_WARN" {
                row.reason = format!("diff 변경 일치({}개 파일)", files.len());
            }
            files.truncate(8);
            row.matched_files = files;
        } else {
            if let Some(sha) = state
                .items
                .get(&id.to_string())
                .and_then(|v| v["verified_sha"].as_str())
            {
                if let Some(files) = self.since(Some(sha), id, &patterns) {
                    if files.is_empty() {
                        row.status = "CACHED_PASS";
                        row.reason = format!("SHA 캐시 유효({sha:.7} 이후 관련 변경 없음)");
                        return Ok(row);
                    }
                    row.reason = format!("캐시({sha:.7}) 이후 변경({})", first(&files, 3));
                }
            }
            if tier == "none" && status == "DET_PASS" {
                return Ok(row);
            }
            row.matched_files = matches_item_paths(
                id,
                &patterns,
                self.repo.files.iter().map(|f| f.path.as_str()),
            );
            row.matched_files.truncate(6);
        }
        row.status = "AI_NEEDED";
        row.tier = tier;
        row.ai_prompt = Some(item.ai_prompt);
        Ok(row)
    }
}

fn compile_patterns(patterns: &[String]) -> io::Result<Vec<Pattern>> {
    patterns
        .iter()
        .map(|p| Pattern::compile(p))
        .collect::<Result<_, _>>()
        .map_err(io::Error::other)
}

fn first(files: &[String], n: usize) -> String {
    files[..n.min(files.len())].join(", ")
}

pub(super) fn evaluate<'a>(
    root: &'a Path,
    mode: ChecklistMode,
    base: Option<&'a str>,
    state: &State,
    strict: bool,
    now: i64,
) -> io::Result<Report<'a>> {
    evaluate_with_key(
        root,
        mode,
        base,
        state,
        strict,
        now,
        &crate::receipt::default_key_path(),
    )
}

pub(super) fn evaluate_with_key<'a>(
    root: &'a Path,
    mode: ChecklistMode,
    base: Option<&'a str>,
    state: &State,
    strict: bool,
    now: i64,
    key_path: &Path,
) -> io::Result<Report<'a>> {
    let catalog = catalog()?;
    let repo = Repo::load(root, base)?;
    let (profile, capabilities) = profile::detect(&repo);
    let has_entries = !state.items.is_empty() || !state.attestations.is_empty();
    let state_sig_invalid = has_entries && !super::verify_state_signature(state, root, key_path);
    let empty_state = State::default();
    let trusted_state = if state_sig_invalid {
        &empty_state
    } else {
        state
    };
    let dirty = if repo.sha.is_some() {
        dirty_worktree_paths(root)?
    } else {
        None
    };
    let mut review = Review {
        root,
        repo: &repo,
        mode,
        base,
        now,
        state_sig_invalid,
        dirty,
        changes: BTreeMap::new(),
    };
    let mut counts: BTreeMap<String, usize> = [
        "na",
        "det_pass",
        "det_warn",
        "det_fail",
        "cached_pass",
        "attested_pass",
        "attestation_pending",
        "unchanged_skip",
        "ai_needed",
    ]
    .into_iter()
    .map(|k| (k.into(), 0))
    .collect();
    let mut tier_counts: BTreeMap<String, usize> = ["lite", "fast", "deep", "security"]
        .into_iter()
        .map(|k| (k.into(), 0))
        .collect();
    let mut items = Vec::new();
    let mut p0_blockers = Vec::new();
    let mut ai_brief = Vec::new();
    for item in catalog {
        let row = review.row(item, &capabilities, trusted_state)?;
        *counts.entry(row.status.to_ascii_lowercase()).or_default() += 1;
        if row.status == "AI_NEEDED" {
            if let Some(count) = tier_counts.get_mut(&row.tier) {
                *count += 1;
            }
            ai_brief.push(row.clone());
        }
        if mode == ChecklistMode::Release
            && row.severity == "P0"
            && (row.status == "DET_FAIL"
                || (strict && matches!(row.status, "ATTESTATION_PENDING" | "AI_NEEDED")))
        {
            p0_blockers.push(row.clone());
        }
        items.push(row);
    }
    counts.insert("total".into(), items.len());
    counts.insert("applicable".into(), items.len() - counts["na"]);
    let ai = ai_brief.len();
    let optimized = if ai > 0 { 150 + ai * 180 } else { 0 };
    let token_efficiency = Efficiency {
        zero_token_resolved: counts["na"]
            + counts["det_pass"]
            + counts["cached_pass"]
            + counts["attested_pass"]
            + counts["unchanged_skip"],
        ai_items_remaining: ai,
        item_reduction_pct: 100.0 - ai as f64 * 2.0,
        naive_prompt_tokens_est: 22500,
        optimized_prompt_tokens_est: optimized,
        estimated_token_saving_pct: ((1.0 - optimized as f64 / 22500.0) * 1000.0).round() / 10.0,
    };
    Ok(Report {
        schema_version: 1,
        repo: root,
        head_sha: repo.sha,
        mode,
        diff_ref: base,
        diff_file_count: repo.changes.len(),
        profile,
        capabilities,
        counts,
        tier_counts,
        token_efficiency,
        release_blocked: !p0_blockers.is_empty(),
        p0_blockers,
        ai_brief,
        items,
    })
}

impl Report<'_> {
    pub fn print(&self, format: ChecklistFormat) -> io::Result<()> {
        let name = self.repo.file_name().unwrap_or_default().to_string_lossy();
        let mode = match self.mode {
            ChecklistMode::Dev => "dev",
            ChecklistMode::Release => "release",
        };
        let t = &self.tier_counts;
        let tiers = format!(
            "티어 배분: lite={} fast={} deep={} security={}",
            t["lite"], t["fast"], t["deep"], t["security"]
        );
        match format {
            ChecklistFormat::Json => println!("{}", serde_json::to_string_pretty(self)?),
            ChecklistFormat::AiBrief => {
                if self.ai_brief.is_empty() {
                    println!(
                        "[AI-BRIEF] profile={} ai_items=0 (모든 적용 항목이 0토큰으로 처리됨)",
                        self.profile
                    );
                    return Ok(());
                }
                println!(
                    "[AI-BRIEF] repo={name} profile={} mode={mode} ai_items={}\n{tiers}",
                    self.profile,
                    self.ai_brief.len()
                );
                for r in &self.ai_brief {
                    let files = if r.matched_files.is_empty() {
                        "전체 대상".into()
                    } else {
                        first(&r.matched_files, 4)
                    };
                    println!(
                        "- #{:02} [{}][{}] {}: {} (대상: {files})",
                        r.id,
                        r.severity,
                        r.tier,
                        r.name,
                        r.ai_prompt.as_deref().unwrap_or_default()
                    );
                }
            }
            ChecklistFormat::Text => self.print_text(&name, mode, &tiers),
        }
        Ok(())
    }

    fn print_text(&self, name: &str, mode: &str, tiers: &str) {
        let c = &self.counts;
        let e = &self.token_efficiency;
        let caps = self
            .capabilities
            .keys()
            .copied()
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "[LAUNCH-CHECKLIST] repo={name} profile={} mode={mode} sha={:.7}",
            self.profile,
            self.head_sha.as_deref().unwrap_or("no-git")
        );
        println!(
            "활성 기능 플래그: {}",
            if caps.is_empty() { "none" } else { &caps }
        );
        println!("요약(총 50개): 적용 {} / 비대상(N/A) {} | 0토큰 해결 {} (정적통과 {}, 캐시통과 {}, 오너확인 {}, diff미해당 {})",c["applicable"],c["na"],e.zero_token_resolved,c["det_pass"],c["cached_pass"],c["attested_pass"],c["unchanged_skip"]);
        println!(
            "정적 경고 {} | 정적 실패 {} | 오너 확인 대기 {} | AI 점검 필요 {}\nAI {tiers}",
            c["det_warn"], c["det_fail"], c["attestation_pending"], c["ai_needed"]
        );
        println!(
            "토큰 절감 휴리스틱 추정(실측값 아님, 고정 기준선 22,500토큰 대비): 항목 {:.1}% 축소(50 -> {}), 추정 프롬프트 토큰 {} -> {} ({:.1}% 절감 추정)",
            e.item_reduction_pct,
            e.ai_items_remaining,
            e.naive_prompt_tokens_est,
            e.optimized_prompt_tokens_est,
            e.estimated_token_saving_pct
        );
        for (i, r) in self
            .items
            .iter()
            .filter(|r| {
                matches!(
                    r.status,
                    "DET_FAIL" | "DET_WARN" | "ATTESTATION_PENDING" | "AI_NEEDED"
                )
            })
            .enumerate()
        {
            if i == 0 {
                println!("\n조치 및 점검 대상:");
            }
            let files = if r.matched_files.is_empty() {
                String::new()
            } else {
                format!(" [{}]", first(&r.matched_files, 3))
            };
            let tier = if r.tier == "none" {
                String::new()
            } else {
                format!(" tier={}", r.tier)
            };
            println!(
                "- #{:02} {}({}) [{}] {}{tier}: {}{files}",
                r.id, r.name, r.name_ko, r.severity, r.status, r.reason
            );
        }
        if self.release_blocked {
            println!(
                "\n릴리스 차단(P0 {}건): 종료 코드 2",
                self.p0_blockers.len()
            );
        }
    }
}
