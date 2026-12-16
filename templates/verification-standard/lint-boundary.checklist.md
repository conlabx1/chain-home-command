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

## 3. 언어·프로젝트 공통 9대 코드 품질 기준 및 custom_rules 예시

1. 사용자 입력, 파일, 네트워크, 환경 변수 처리 중 강제 종료나 강제 변환이 발생하는 지점을 세고 오류를 반환하도록 바꾼다. 내부 불변 조건에는 실패 이유를 명시하고 린트로 재발을 막는다.
2. 빈 `catch`, 무시한 `Result`, 실패를 숨기는 기본값과 로그 누락을 점검한다. 안전 검사와 감사에 실패하면 진행을 차단한다.
3. 운영 파일이 1,000줄을 넘거나 함수가 100줄을 넘으면 분리를 검토한다. 이름에 `and`가 들어간 함수와 대형 화면·컨트롤러는 책임별로 나눈다.
4. 파싱, 네트워크, 파일 입출력, 날짜·시간, 금액 계산은 정상값, 빈 값, 잘못된 형식, 상한 초과와 경계값을 시험한다. 기대값은 명세에서 정한다.
5. 상태와 종류는 enum으로, 불리언 인자가 3개를 넘으면 옵션 구조체로 표현한다. 금액, 기간, 식별자에는 서로 다른 타입을 쓴다.
6. 같은 로직이 3곳 이상이면 통합한다. 2곳은 분리한 편이 단순하면 유지한다. 미사용 코드, 주석 처리한 코드와 경고 억제를 제거하고 남은 작업은 이슈로 옮기거나 정리한다.
7. 단순한 처리에 새 라이브러리를 추가하지 않는다. 미사용 설정을 정리하고 비밀값이 코드에 남지 않았는지 확인한다.
8. 메인·UI 스레드 블로킹, 누수, 닫지 않은 핸들과 연결, 무제한 캐시를 점검한다. 대량 복제는 비용을 측정한 뒤 최적화한다.
9. 포맷 준수, 린트 경고 0건, 테스트 통과, 릴리스 버전·변경 기록·체크섬 일치를 스크립트나 CI에서 검증한다.

기존 저장소가 단계적으로 도입할 수 있도록 아래 규칙은 기본으로 켜지지 않는다. 필요한 블록만 저장소의 `.chain-home.toml`에 넣고 `chain-home static-audit . --base HEAD`로 확인한다. 추가된 줄을 한 줄씩 검사하므로 여러 줄에 걸친 빈 `catch`는 체크리스트 20번에서 확인한다. 주석과 테스트도 경로가 일치하면 검사하므로 프로젝트에 맞게 `path_pattern`을 조정한다.

```toml
[[static_audit.custom_rules]]
id = "rust-unwrap"
path_pattern = '\.rs$'
pattern = '\.unwrap\s*\(\s*\)'
message = "호출자에게 오류를 반환하세요."

[[static_audit.custom_rules]]
id = "swift-force-cast"
path_pattern = '\.swift$'
pattern = '\bas!'
message = "조건부 변환 후 실패를 처리하세요."

[[static_audit.custom_rules]]
id = "empty-catch"
path_pattern = '\.(swift|[cm]?[jt]sx?|java|kt)$'
pattern = '\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}'
message = "오류를 전파하거나 실패를 기록하세요."
```
