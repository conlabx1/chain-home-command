use chain_home_command::{
    advise, allocate, arena,
    automerge::evaluate_automerge,
    bench_gate, bisect, boost, bug_check, checklist,
    config::{load_config, load_config_with_repo_toml},
    dataset, deletion_watch, fault_inject, garden, history_audit,
    hooks::{run_hook, HookEvent, Host},
    init::{self, Layout, Mode, TargetHost},
    ledger::WorkerRunSummary,
    modes,
    paths::{find_git_root, resolve_path},
    pipeline, policy, quota, readiness, receipt, report,
    runner::{self, RunArgs},
    sandbox, selftest, skill_audit, skill_eval, slop,
    static_audit::{evaluate_static_audit, repo_toml_at, DiffOptions},
    status, test_audit, trail, ui, verify, watchdog,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::{
    io,
    path::{Path, PathBuf},
    process::ExitCode,
};

#[derive(Parser)]
#[command(
    name = "chain-home",
    version,
    about = "워커 등급별 잔여 한도 기반 실행과 Git 변경분 정적 검사",
    after_help = r#"시작하기
  chain-home init --pre-commit --dry-run
  chain-home init --provider-neutral --dry-run
  chain-home verify .
  chain-home report --format markdown
  chain-home ui --open
  chain-home quota
  chain-home allocate --tier deep --tasks 4 --json
  chain-home engines
  chain-home run --tier fast --mode readonly --workdir . --prompt "변경 검토"
  chain-home checklist --mode dev --diff HEAD~1
  chain-home static-audit ."#
)]
struct Cli {
    #[arg(
        long,
        exclusive = true,
        help = "임시 저장소에서 전체 기능 자체 점검 실행"
    )]
    self_test: bool,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    #[command(
        about = "Codex·Claude·Gemini·HTTP API 워커 실행 및 변경 판정·장부 기록",
        after_help = "예시:\n  chain-home run --tier fast --mode readonly --workdir . --prompt \"변경 검토\"\n  chain-home run --tier deep --mode write --workdir . --allowed-path src/ --gate \"cargo test\" --prompt \"버그 수정\""
    )]
    Run(RunArgs),
    #[command(about = "작업 디렉터리와 엔진 바이너리 상태를 사전 점검하고 Turn-0 스냅샷 출력")]
    Preflight(runner::PreflightArgs),
    #[command(about = "저장된 증거 중심 인계 번들(최근 또는 지정 실행 ID) 조회")]
    Handoff(runner::HandoffArgs),
    #[command(
        about = "잔여 한도와 가동 중인 워커를 반영해 작업 배분 및 예약",
        after_help = "예시:\n  chain-home allocate --tier deep --tasks 4 --json\n  chain-home allocate --tier fast --mode write --path src/ --reserve --json"
    )]
    Allocate(allocate::AllocateArgs),
    #[command(
        visible_alias = "dashboard",
        about = "로컬 웹 비주얼라이저 서버 실행 또는 HTML 스냅샷·JSON 내보내기"
    )]
    Ui(ui::UiArgs),
    #[command(about = "워커와 Orca 세션의 공회전 확인 및 단계별 기상")]
    Watch(watchdog::WatchArgs),
    #[command(about = "사용 가능한 CLI·HTTP 엔진 목록, 별칭, 폴백 확인")]
    Engines {
        #[arg(long, help = "엔진 목록을 JSON으로 출력")]
        json: bool,
    },
    #[command(about = "풀별 잔여 한도와 대기 시간 조회 및 수동 설정")]
    Quota(QuotaArgs),
    #[command(about = "신뢰 설정의 선언적 역량 정책과 유효 권한 확인")]
    Policy(policy::PolicyArgs),
    #[command(about = "서명된 검증 영수증 키 식별자 조회 및 무결성 검증")]
    Receipt(receipt::ReceiptArgs),
    #[command(about = "OS 커널 샌드박스 지원 여부와 생성 프로파일 확인")]
    Sandbox(sandbox::SandboxArgs),
    #[command(
        about = "멀티벤더 교차 감사 파이프라인 계획과 서명된 MergeReceipt 판정",
        after_help = "예시:\n  chain-home pipeline plan --tier deep --blinded --json\n  chain-home pipeline check --impl-pool openai --audit-pool agy-gemini --json"
    )]
    Pipeline(pipeline::PipelineArgs),
    #[command(
        about = "저장소 에이전트 준비도 평가(정적 fast / 격리 리플레이 full) 및 선택적 HMAC 봉인",
        after_help = "예시:\n  chain-home readiness . --mode fast --json\n  chain-home readiness . --mode full --cmd \"cargo test\" --seal --fail-below 2 --json"
    )]
    Readiness(readiness::ReadinessArgs),
    #[command(
        about = "호출자 벤더와 분리된 읽기 전용 교차 벤더 조언자 상담 계획·실행",
        after_help = "예시:\n  chain-home advise --question \"설계 경계 검토\" --caller-pool openai --dry-run --json\n  chain-home advise --question \"루프 원인 분석\" --checkpoint stuck --error-log err.log"
    )]
    Advise(advise::AdviseArgs),
    #[command(
        about = "이종 벤더 후보 병렬 아레나 계획 생성 및 익명 교차 심사·이식 체크리스트",
        after_help = "예시:\n  chain-home arena plan --task \"재시도 큐 설계 비교\" --candidates 3 --json\n  chain-home arena judge --dir .chain-home-arena --caller-pool openai --dry-run --json"
    )]
    Arena(arena::ArenaArgs),
    #[command(
        about = "의사결정 TSV 감사 추적 기록(수식 중립화) 및 커밋·파일·장부 참조 검증",
        after_help = "예시:\n  chain-home trail log --file decisions.tsv --phase verify --decision \"배포\" --why \"테스트 통과\" --evidence \"file:Cargo.toml\" --result \"ok\"\n  chain-home trail verify --file decisions.tsv --workdir . --json"
    )]
    Trail(trail::TrailArgs),
    #[command(about = "Chain Home 장부·삭제감시 실측 기반 병목 감사(Claude 이력 제외)")]
    AuditHistory(history_audit::HistoryAuditArgs),
    #[command(about = "0토큰 리포트 전용 코드 슬롭 감사 및 내장 Defender 참조 검증")]
    SlopAudit(slop::SlopAuditArgs),
    #[command(about = "30일 회귀 방지 보호 및 N회 플래키 검출 기반 리포트 전용 테스트 감사")]
    TestAudit(test_audit::TestAuditArgs),
    #[command(
        about = "다국어 실측 버그 패턴(42종) 및 언어별 읽기 전용 도구 검사(리포트 전용)",
        after_help = "예시:\n  chain-home bug-check . --fail-on p1\n  chain-home bug-check . --full --json"
    )]
    BugCheck(bug_check::BugCheckArgs),
    #[command(
        about = "변경 줄에 임시 결함을 주입해 테스트 방어력 측정",
        after_help = "예시:\n  chain-home fault-inject . --cmd \"cargo test\" --stratified --seed 42 --json\n  chain-home fault-inject . --file src/lib.rs --cmd \"cargo test\" --canary-cmd \"cargo check\" --json"
    )]
    FaultInject(fault_inject::FaultInjectArgs),
    #[command(about = "교차 반복 ABBA 방식으로 지연·최대 메모리 회귀 측정")]
    BenchGate(bench_gate::BenchGateArgs),
    #[command(
        about = "격리 클론에서 fail-closed O(log N) 이분 탐색으로 최초 회귀 커밋 탐지",
        after_help = "예시:\n  chain-home bisect . --good v3.5.0 --bad HEAD --cmd \"cargo test\" --json\n  chain-home bisect . --good HEAD~10 --bad HEAD --cmd \"cargo test\" --timeout-is-bad"
    )]
    Bisect(bisect::BisectArgs),
    #[command(about = "0토큰 리포트 전용 스킬·규칙 비대화·기계규칙·중복 지침 감사")]
    SkillAudit(skill_audit::SkillAuditArgs),
    #[command(about = "블라인드 이종 벤더 심사로 스킬 변경·규칙 제거(ablation) 효용성 측정")]
    SkillEval(skill_eval::SkillEvalArgs),
    #[command(
        about = "장부·슬롭·암묵적 상태 머신·테스트·버그 감사를 묶은 리포트 전용 정원 가꾸기"
    )]
    Garden(garden::GardenArgs),
    #[command(
        about = "세션별 자동 모드(Claude UltraCode, GPT Astra Persistent) 조회 및 ON/OFF 전환"
    )]
    Modes(modes::ModesArgs),
    #[command(about = "경로·코드·개인정보 없는 익명 강등·삭제·한도 감사 리포트 출력")]
    Report(report::ReportArgs),
    #[command(
        about = "저장소의 TLA+·Kani·Lean 4 형식 검증 명세와 신뢰 기반 점검 실행",
        after_help = "예시:\n  chain-home verify .\n  chain-home verify . --tool tla --strict --json"
    )]
    Verify(verify::VerifyArgs),
    #[command(about = "출시 전 50개 항목 검사와 변경 파일별 검토 목록 출력")]
    Checklist(checklist::ChecklistArgs),
    #[command(about = "저장소에 5종 검증 표준 템플릿(docs/verification/) 또는 판단 스킬 생성")]
    Scaffold {
        #[arg(default_value = ".", help = "템플릿을 설치할 저장소 경로")]
        dir: PathBuf,
        #[arg(long, help = "기존 템플릿 교체")]
        force: bool,
        #[arg(long, help = "파일을 쓰기 전에 변경 예정 경로 확인")]
        dry_run: bool,
        #[arg(
            long,
            help = "핵심 판단 스킬 3종(.agents/skills/{design-principles,project-goals,empirical-research}/SKILL.md) 생성"
        )]
        judgment_skills: bool,
    },
    #[command(about = "현재 저장소와 AI 도구(Claude, Antigravity, Codex)에 가드·스킬 설치")]
    Init {
        #[arg(
            long,
            value_enum,
            default_value = "lite",
            help = "설치 방식: lite(스킬·템플릿만) 또는 full(훅 포함)"
        )]
        mode: Mode,
        #[arg(
            long,
            value_enum,
            default_value = "all",
            help = "스킬과 연동을 설치할 AI 도구 선택"
        )]
        host: TargetHost,
        #[arg(long, default_value = ".", help = "설치 대상 저장소 경로")]
        target_dir: PathBuf,
        #[arg(long, help = "기존 스킬·템플릿과 선택한 호스트의 설치 파일 교체")]
        force: bool,
        #[arg(long, help = "설치 예정 경로와 설정 병합 내용 미리 보기")]
        dry_run: bool,
        #[arg(long, help = "docs/verification/ 검증 템플릿 생성 생략")]
        no_scaffold: bool,
        #[arg(long, help = "새 config.toml의 자동 감지를 끈 상태로 시작")]
        opt_in: bool,
        #[arg(long, help = "커밋 전 스테이징 검사(.git/hooks/pre-commit) 안전 설치")]
        pre_commit: bool,
        #[arg(long, help = "여러 공급자용 설정 예시와 AGENTS.md 공통 규칙 설치")]
        provider_neutral: bool,
    },
    #[command(hide = true, about = "호스트 훅 이벤트 처리(내부 연결용)")]
    Hook {
        #[arg(value_enum)]
        event: HookEvent,
        #[arg(long, value_enum, default_value = "auto")]
        host: Host,
    },
    #[command(
        about = "모델 호출 없이(0토큰) Git 변경분의 6종 금지 패턴 검사",
        after_help = "예시:\n  chain-home static-audit .\n  chain-home static-audit . --cached --json"
    )]
    StaticAudit(StaticAuditArgs),
    #[command(
        visible_alias = "automerge",
        about = "변경 규모·위험 경로·정적 감사를 묶어 자동 머지 가능 여부 판정"
    )]
    CheckAutomerge(AuditArgs),
    #[command(about = "워커 실행 통계, 무변경률, 차단 건수와 최근 장부 조회")]
    Status {
        #[arg(long, default_value_t = 20, help = "표시할 최근 장부 항목 수")]
        limit: usize,
        #[arg(long, help = "통계와 최근 장부를 JSON으로 출력")]
        json: bool,
    },
    #[command(about = "클로드·에이전트 삭제 감시 및 차단 감사 로그 조회")]
    DeletionAudit {
        #[arg(long, default_value_t = 50, help = "표시할 최근 감사 항목 수")]
        limit: usize,
        #[arg(long, help = "차단·승인요청·은밀감지·미보고차단 항목만 표시")]
        blocked_only: bool,
        #[arg(long, help = "JSON으로 출력")]
        json: bool,
    },
    #[command(about = "JSON·JSONL·CSV·TSV·SQLite·XLSX 데이터셋의 행·컬럼·필드 축소 비교")]
    DatasetDiff(dataset::DatasetDiffArgs),
    #[command(about = "지정한 경로의 가드 강제 여부와 판정 이유 확인")]
    Check {
        #[arg(long, help = "경로 판정을 JSON으로 출력")]
        json: bool,
        #[arg(default_value = ".", help = "가드 적용 여부를 확인할 경로")]
        path: String,
    },
    #[command(hide = true, about = "경로 정규화(내부 연결용)")]
    ResolvePath { path: String },
    #[command(hide = true, about = "외부 워커 실행 이력 수동 기록(내부 연결용)")]
    RecordWorker(RecordWorkerArgs),
    #[command(hide = true, about = "하위 워커 토큰 발급·회수(내부 연결용)")]
    LeafToken {
        #[arg(value_enum)]
        action: TokenAction,
        #[arg(long)]
        run_id: Option<String>,
        #[arg(long)]
        mode: Option<String>,
        #[arg(long, value_name = "DIR", help = "토큰을 사용할 작업 디렉터리")]
        workdir: Option<String>,
        #[arg(conflicts_with = "run_id")]
        positional_id: Option<String>,
        #[arg(conflicts_with = "mode")]
        positional_mode: Option<String>,
    },
}

#[derive(Args)]
struct RecordWorkerArgs {
    #[arg(long,default_value="worker_run", value_parser=["worker_start","worker_run"])]
    event: String,
    #[arg(long)]
    run_id: String,
    #[arg(long, default_value = "")]
    conversation_id: String,
    #[arg(long, default_value = "")]
    mode: String,
    #[arg(long, default_value = "")]
    engine: String,
    #[arg(long, default_value = ".")]
    workdir: String,
    #[arg(long, default_value = "", visible_alias = "verdict")]
    change_verdict: String,
    #[arg(long, default_value = "", allow_hyphen_values = true)]
    exit_code: String,
    #[arg(long, default_value = "")]
    duration: String,
    #[arg(long, default_value = "")]
    changed_files: String,
    #[arg(long, default_value = "")]
    branch: String,
}

impl RecordWorkerArgs {
    fn run(self) -> io::Result<()> {
        let Self {
            event,
            run_id,
            conversation_id,
            mode,
            engine,
            workdir,
            change_verdict,
            exit_code,
            duration,
            changed_files,
            branch,
        } = self;
        let duration_sec = optional(&duration, "duration")?.unwrap_or(0.0_f64);
        if !duration_sec.is_finite() || duration_sec < 0.0 {
            return Err(io::Error::other("invalid duration"));
        }
        status::run_record_worker(
            &event,
            WorkerRunSummary {
                run_id,
                conversation_id,
                mode,
                engine,
                workdir,
                change_verdict,
                branch,
                duration_sec,
                exit_code: optional(&exit_code, "exit code")?,
                changed_files: changed_files
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect(),
                ..Default::default()
            },
        )
    }
}

#[derive(Args)]
struct QuotaArgs {
    #[command(subcommand)]
    command: Option<QuotaCommand>,
    #[arg(long, global = true, help = "조회 결과를 JSON으로 출력")]
    json: bool,
    #[arg(long, global = true, help = "Orca CLI 연동 조회 끄기")]
    no_orca: bool,
    #[arg(long, global = true, help = "캐시를 건너뛰고 사용량 다시 조회")]
    refresh: bool,
}

#[derive(Subcommand)]
enum QuotaCommand {
    #[command(about = "풀 또는 엔진의 임시 부스트 조회, 설정 및 해제")]
    Boost(boost::BoostArgs),
    #[command(about = "풀별 사용량과 초기화 시각 조회")]
    Status,
    #[command(about = "풀의 잔여 비율 지정")]
    Set {
        pool: String,
        remaining_percent: f64,
        #[arg(long, value_name = "RFC3339_OR_EPOCH")]
        until: Option<String>,
        #[arg(long, value_name = "TEXT")]
        note: Option<String>,
    },
    #[command(about = "저장된 풀 정보 지우기")]
    Clear {
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        pool: Option<String>,
        #[arg(long)]
        all: bool,
    },
}

impl QuotaArgs {
    fn run(self) -> io::Result<()> {
        match self.command.unwrap_or(QuotaCommand::Status) {
            QuotaCommand::Boost(args) => boost::run_quota_boost(args, self.json),
            QuotaCommand::Status => {
                quota::run_quota_status_with_options(self.json, self.refresh, !self.no_orca)
            }
            QuotaCommand::Set {
                pool,
                remaining_percent,
                until,
                note,
            } => quota::run_quota_set(&pool, remaining_percent, until.as_deref(), note.as_deref()),
            QuotaCommand::Clear { pool, all } => quota::run_quota_clear(pool.as_deref(), all),
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum TokenAction {
    #[value(alias = "create")]
    Issue,
    #[value(alias = "remove")]
    Revoke,
}

#[derive(Args)]
struct StaticAuditArgs {
    #[command(flatten)]
    audit: AuditArgs,
    #[arg(
        long,
        help = "미검사(바이너리·초대형·서브모듈) 파일이 있어도 위반이 없으면 종료 코드 0으로 허용(수동 CLI 점검 전용)"
    )]
    allow_skipped: bool,
}

#[derive(Args)]
struct AuditArgs {
    #[arg(default_value = ".", help = "검사할 Git 저장소 또는 그 하위 경로")]
    path: String,
    #[arg(
        long,
        visible_alias = "base-ref",
        help = "비교 기준 커밋·브랜치(PR 분기점 merge-base 자동 계산, A...B 지원)"
    )]
    base: Option<String>,
    #[arg(
        long,
        help = "스테이징된 변경분만 검사(미추적 파일 제외, git pre-commit용)"
    )]
    cached: bool,
    #[arg(long, help = "검사 결과를 JSON으로 출력")]
    json: bool,
    #[arg(long, help = "새 Markdown 파일 허용")]
    allow_new_md: bool,
    #[arg(
        long,
        visible_alias = "allow-forbidden-style",
        help = "본문의 금지 서식 허용"
    )]
    allow_style: bool,
    #[arg(
        long,
        visible_alias = "allow-workaround-comment",
        help = "임시 조치 주석과 지연값 0인 타이머 허용"
    )]
    allow_workaround: bool,
    #[arg(long, help = "테스트 건너뛰기와 항상 참인 단언문 허용")]
    allow_test_weakening: bool,
    #[arg(
        long,
        visible_alias = "allow-branding-injection",
        help = "AI 저작 표시와 상투적인 면책 문구 허용"
    )]
    allow_branding: bool,
}
fn print_automerge(
    r: &chain_home_command::automerge::AutoMergeResult,
    json: bool,
) -> io::Result<()> {
    if json {
        return status::print_json(r);
    }
    let mut text = if r.eligible {
        format!(
            "[AUTOMERGE-CHECK] ELIGIBLE (no escalation triggers matched; not a safety proof) ({} files, {} lines)\n",
            r.files, r.lines
        )
    } else {
        format!(
            "[AUTOMERGE-CHECK] MANUAL_REVIEW_REQUIRED ({} files, {} lines)\n",
            r.files, r.lines
        )
    };
    for reason in &r.reasons {
        text.push_str(&format!("{reason}\n"));
    }
    status::write_stdout(&text)
}

fn print_static_audit(
    r: &chain_home_command::static_audit::AuditResult,
    json: bool,
) -> io::Result<()> {
    if json {
        return status::print_json(r);
    }
    let mut text = if r.passed {
        "[STATIC-DIFF-AUDIT] PASS\n".to_owned()
    } else {
        format!("[STATIC-DIFF-AUDIT] FAIL ({}건)\n", r.findings.len())
    };
    if !r.passed {
        for f in &r.findings {
            let line = f.line.map(|n| format!(":{n}")).unwrap_or_default();
            text.push_str(&format!("{}{} [{}] {}\n", f.path, line, f.rule, f.message));
        }
    }
    if !r.coverage_complete {
        let breakdown = r
            .skip_reasons
            .iter()
            .map(|(reason, count)| format!("{}={count}", reason.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        text.push_str(&format!(
            "검사 범위: 스캔 {}건, 제외 {}건 ({breakdown})\n",
            r.scanned_files,
            r.skipped_files.len()
        ));
        for skipped in r.skipped_files.iter().take(10) {
            text.push_str(&format!(
                "- {} ({})\n",
                skipped.path,
                skipped.reason.as_str()
            ));
        }
        if r.skipped_files.len() > 10 {
            text.push_str(&format!("... (+{} more)\n", r.skipped_files.len() - 10));
        }
    }
    status::write_stdout(&text)
}

impl AuditArgs {
    fn run(&self, automatic: bool, allow_skipped: bool) -> io::Result<bool> {
        let dir = resolve_path(&self.path, None);
        let repo = find_git_root(&dir);
        let mut options = DiffOptions {
            base_ref: self.base.clone(),
            cached: self.cached,
        };
        if automatic && !options.cached && options.base_ref.is_none() {
            if let Some(root) = repo.as_deref() {
                if let pipeline::EffectiveBase::Ref(base_ref) =
                    pipeline::resolve_effective_base(root, None)?
                {
                    options.base_ref = Some(base_ref);
                }
            }
        }
        let mut cfg = match repo.as_deref() {
            Some(root) if self.cached || automatic => {
                let toml = repo_toml_at(root, &options)?.unwrap_or_default();
                load_config_with_repo_toml(Some(root), Some(&toml))?
            }
            root => load_config(root)?,
        };
        cfg.static_audit.new_md &= !self.allow_new_md;
        cfg.static_audit.forbidden_style &= !self.allow_style;
        cfg.static_audit.workaround_comment &= !self.allow_workaround;
        cfg.static_audit.test_weakening &= !self.allow_test_weakening;
        cfg.static_audit.branding_injection &= !self.allow_branding;
        let root: PathBuf = repo.unwrap_or(dir);
        if automatic {
            let r = evaluate_automerge(&root, &options, &cfg)?;
            print_automerge(&r, self.json)?;
            Ok(r.eligible)
        } else {
            let r = evaluate_static_audit(&root, &options, &cfg.static_audit)?;
            print_static_audit(&r, self.json)?;
            Ok(r.findings.is_empty() && (r.coverage_complete || allow_skipped))
        }
    }
}

fn optional<T: std::str::FromStr>(s: &str, name: &str) -> io::Result<Option<T>> {
    if s.is_empty() {
        Ok(None)
    } else {
        s.parse()
            .map(Some)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid {name}")))
    }
}

fn dispatch_audits(command: Commands) -> io::Result<i32> {
    match command {
        Commands::Checklist(args) => return Ok(if checklist::run(args)? { 2 } else { 0 }),
        Commands::Readiness(args) => return readiness::run(args),
        Commands::Advise(args) => return advise::run(args),
        Commands::Arena(args) => return arena::run(args),
        Commands::Trail(args) => return trail::run(args),
        Commands::AuditHistory(args) => history_audit::run(args)?,
        Commands::SlopAudit(args) => slop::run(args)?,
        Commands::TestAudit(args) => test_audit::run(args)?,
        Commands::BugCheck(args) => return bug_check::run(args),
        Commands::FaultInject(args) => return fault_inject::run(args),
        Commands::BenchGate(args) => return bench_gate::run(args),
        Commands::Bisect(args) => return bisect::run(args),
        Commands::SkillAudit(args) => skill_audit::run(args)?,
        Commands::SkillEval(args) => return skill_eval::run(args),
        Commands::Garden(args) => garden::run_report(args)?,
        Commands::Verify(args) => return Ok(i32::from(!verify::run(args)?)),
        Commands::Report(args) => report::run(args)?,
        Commands::StaticAudit(args) => {
            return Ok(i32::from(!args.audit.run(false, args.allow_skipped)?))
        }
        Commands::CheckAutomerge(args) => return Ok(i32::from(!args.run(true, false)?)),
        Commands::DeletionAudit {
            limit,
            blocked_only,
            json,
        } => deletion_watch::run_deletion_audit(limit, blocked_only, json)?,
        Commands::DatasetDiff(args) => return dataset::run_dataset_diff_cli(args),
        other => return dispatch_setup(other),
    }
    Ok(0)
}

fn dispatch_setup(command: Commands) -> io::Result<i32> {
    match command {
        Commands::Init {
            mode,
            host,
            target_dir,
            force,
            dry_run,
            no_scaffold,
            opt_in,
            pre_commit,
            provider_neutral,
        } => Layout::current()?.init_with_options(
            mode,
            host,
            &target_dir,
            init::InitOptions {
                force,
                dry: dry_run,
                no_scaffold,
                opt_in,
                pre_commit,
                provider_neutral,
            },
        )?,
        Commands::Scaffold {
            dir,
            force,
            dry_run,
            judgment_skills,
        } => {
            if judgment_skills {
                init::scaffold_judgment_skills(&dir, force, dry_run)?;
            } else {
                init::scaffold(&dir, force, dry_run)?;
            }
        }
        Commands::Hook { event, host } => {
            let payload = serde_json::from_reader(io::stdin().lock())?;
            let result = run_hook(event, host, &payload)?;
            if !result.is_null() {
                status::print_json(&result)?;
            }
        }
        Commands::Status { limit, json } => status::run_status(limit, json)?,
        Commands::Check { path, json } => status::run_check(&path, json)?,
        Commands::ResolvePath { path } => status::run_resolve_path(&path),
        Commands::RecordWorker(args) => args.run()?,
        Commands::LeafToken {
            action,
            run_id,
            mode,
            workdir,
            positional_id,
            positional_mode,
        } => {
            let id = run_id
                .or(positional_id)
                .ok_or_else(|| io::Error::other("run ID required"))?;
            status::run_leaf_token(
                matches!(action, TokenAction::Issue),
                &id,
                mode.or(positional_mode).as_deref().unwrap_or("write"),
                workdir.as_deref().map(Path::new),
            )?;
        }
        _ => return Err(io::Error::other("unhandled subcommand")),
    }
    Ok(0)
}

fn dispatch(command: Commands) -> io::Result<i32> {
    match command {
        Commands::Run(args) => return runner::run(args),
        Commands::Preflight(args) => return runner::run_preflight(args),
        Commands::Handoff(args) => runner::run_handoff(args)?,
        Commands::Watch(args) => watchdog::run(args)?,
        Commands::Ui(args) => ui::run_ui(args)?,
        Commands::Engines { json } => runner::engines(json)?,
        Commands::Allocate(args) => allocate::run(args)?,
        Commands::Policy(args) => policy::run(args)?,
        Commands::Receipt(args) => return receipt::run(args),
        Commands::Sandbox(args) => sandbox::run(args)?,
        Commands::Pipeline(args) => return pipeline::run(args),
        Commands::Quota(args) => args.run()?,
        Commands::Modes(args) => modes::run_modes(args)?,
        other => return dispatch_audits(other),
    }
    Ok(0)
}

fn run() -> io::Result<i32> {
    let cli = Cli::parse();
    if cli.self_test {
        selftest::run()?;
        return Ok(0);
    }
    let command = cli
        .command
        .ok_or_else(|| io::Error::other("choose a subcommand or --self-test"))?;
    dispatch(command)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("chain-home: {e}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Cli;
    use clap::{Command, CommandFactory, Parser};

    fn split_example_tokens(line: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut cur = String::new();
        let mut in_quotes = false;
        for ch in line.chars() {
            match ch {
                '"' => in_quotes = !in_quotes,
                c if c.is_whitespace() && !in_quotes => {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                }
                c => cur.push(c),
            }
        }
        if !cur.is_empty() {
            out.push(cur);
        }
        out
    }

    fn collect_examples(cmd: &Command, examples: &mut Vec<String>) {
        if let Some(after) = cmd.get_after_help() {
            for line in after.to_string().lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("chain-home ") {
                    examples.push(trimmed.to_owned());
                }
            }
        }
        for sub in cmd.get_subcommands() {
            collect_examples(sub, examples);
        }
    }

    #[test]
    fn all_help_examples_parse_via_clap() {
        let cmd = Cli::command();
        let mut examples = Vec::new();
        collect_examples(&cmd, &mut examples);
        assert!(
            examples.len() >= 20,
            "expected >=20 examples, got {}",
            examples.len()
        );
        for line in &examples {
            let tokens = split_example_tokens(line);
            assert!(
                Cli::try_parse_from(&tokens).is_ok(),
                "help example failed clap parsing: `{line}` -> {:?}",
                Cli::try_parse_from(&tokens).err()
            );
        }
    }
}
