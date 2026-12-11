# 결정론적 모듈 경계·린트 체크리스트 및 규칙 승격 절차

## 1. 언어별 모듈 경계 표준

### Rust 워크스페이스
- `core/` (순수 계산·판단)와 `io/` (외부 네트워크·프로세스 I/O), `app/` (조립 전용) 간 `Cargo.toml` 의존성과 `use` 방향을 강제한다.
- `./check` 에 `cargo clippy --all-targets -- -D warnings`, 금지 `unsafe`/모듈 검사를 포함해 컴파일과 린트에서 안티패턴을 원천 차단한다.

### Swift 패키지
- `Package.swift` 에서 순수 도메인/가드 타깃(예: `DomainCore`, `SafetyGuard`)과 App/UI/Channel 타깃을 분리해 UI나 셸 코드가 핵심 판정 모듈로 역참조하지 못하게 컴파일 타임에 막는다.
- 금지 패턴(테스트 무력화, 우회 셸 실행 등)은 `chain-home static-audit` 과 프로젝트 체크 스크립트에서 즉시 실패시킨다.

### TypeScript / Python 서비스
- 도메인 모델·상태 전이 계층이 컨트롤러·UI·HTTP 클라이언트 계층을 임포트하지 않도록 ESLint `no-restricted-imports` 또는 `import-linter` 계약을 `./check` 에 고정한다.

### 공통 상태 어휘 드리프트 검사
- `docs/verification/specs/<ModuleName>.tla`, `docs/verification/statecharts/<ModuleName>.md`, `docs/verification/feature-map.md` 사이의 대표 상태 이름 1:1 일치 여부를 `./check` 의 결정론적 드리프트 검사로 승격해 불일치를 즉시 실패 처리한다.

## 2. 반복 교정 하이브리드 규칙 승격 절차

1. 작업 중 같은 실수나 안티패턴을 2회 이상 교정했으면 `CLAUDE.md` 나 `AGENTS.md` 에 문장을 덧붙이는 대신 아래 순서로 승격한다.
   - 가장 위: API/타입/모듈 경계를 고쳐 컴파일 자체가 안 되게 만든다.
   - 그 다음: 프로젝트 `./check` 또는 린트 규칙 1줄을 추가하고 에러 메시지에 올바른 수정 방향을 적는다.
   - 공통 diff 패턴: `~/.config/chain-home/config.toml` 의 `[[static_audit.custom_rules]]` 로 등록해 모든 저장소에서 즉시 차단한다.
