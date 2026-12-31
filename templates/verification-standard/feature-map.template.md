# Feature Map (표준 템플릿)

이 파일은 프로젝트 저장소 안 `docs/verification/feature-map.md` 에 둔다. 에이전트와 리뷰어가 사용자 시점에서 하위 기능, 진입 경로, 실행 절차, 주의 사항과 검증 증거를 같은 어휘로 가리키기 위한 기능 지도다.

## Sub-features

| ID | 하위 기능 | 관련 상태 이름 (TLA+·상태차트 동일) | 목표 지표 (`START -> END`) | 아티팩트 경로 |
| --- | --- | --- | --- | --- |
| F-01 | 예: 설정 저장 | `Idle -> Validating -> Executing -> Verified` | 전체 테스트 120건 이상, 실패 0건 | `artifacts/f01-smoke.log` |
| F-02 | 예: 안전 가드 차단 | `Validating -> Blocked` | 빌드·점검 소요 20.0s 이내 | `artifacts/f02-state.png` |
| F-03 | 예: 실패 시 원복 | `Executing -> RolledBack` | 핵심 흐름 지연 30ms 이하 | `artifacts/f03-rollback.log` |

- `관련 상태 이름`은 `docs/verification/specs/<ModuleName>.tla` 및 `docs/verification/statecharts/<ModuleName>.md`의 상태 이름과 1:1로 일치시키고, 재시도 횟수 같은 TLA+ 전용 보조 변수는 `.tla` 내부에 분리한다.

## How to get to it

| ID | 진입 경로 (UI / CLI / API) | 사전 조건 (계정, 플래그, 시드 데이터) |
| --- | --- | --- |
| F-01 | 메뉴 -> 설정 -> 저장 또는 고정 검증 CLI `--case F-01` | 초기 상태 또는 임시 프로필(`/Users/example/tmp-profile`) |
| F-02 | 발송 실행 트리거 또는 고정 검증 CLI `--case F-02` | 승인 플래그 OFF |
| F-03 | 실행 중 오류 주입 트리거 또는 고정 검증 CLI `--case F-03` | 실행 상태 진입 및 로컬 테스트 픽스처 준비 |

## Driving it

1. 고정 검증 CLI(`./check` 또는 프로젝트 검증 진입점)로 대상 사용자 여정(`F-01`, `F-02`, `F-03`)을 순서대로 실행한다.
2. 각 여정의 종료 코드, 기대 상태 전이, `[VERIFY-METRICS]` 수치, 아티팩트(스크린샷·로그·상태차트)를 대조한다.
3. 실패하는 사용자 여정을 녹색으로 만들기 위해 단언, 시나리오, 사전 조건을 약화하지 않는다.

## Gotchas

- 누락된 사전 조건(시드 데이터, 로컬 mock 서버, 필수 환경 변수) 때문에 여정이 실패해도 시나리오를 약화해 강제로 통과시키지 않는다. 누락된 사전 조건을 이 `Gotchas` 절에 구체적으로 기록하고 실패를 그대로 보고한다.
- OS 경로 차이, 타임존, 포트 충돌처럼 재현에 영향을 주는 환경 조건은 고정 입력 값과 함께 기록한다.
