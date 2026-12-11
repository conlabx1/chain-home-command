# Feature Map (표준 템플릿)

이 파일은 프로젝트 저장소 안 `docs/verification/feature-map.md` 에 둔다. 에이전트와 리뷰어가 화면·기능 이름, 진입 경로, 검증 증거를 같은 어휘로 가리키기 위한 기능 지도다.

## 요약 수치 목표 (`START -> END`)

| 지표명 | 기준치(START) | 목표치(END) | 측정 명령 |
|---|---|---|---|
| 전체 테스트 통과 수 | 예: 120건 | 120건 이상, 실패 0건 | `./check` 또는 `cargo test` |
| 빌드 및 점검 소요 시간 | 예: 18.4s | 20.0s 이내 | 검증 CLI `[VERIFY-METRICS]` |
| 핵심 흐름 지연 시간 | 예: 100ms | 30ms 이하 | 스모크/벤치 CLI |

## 기능 지도

| ID | 기능 이름 | 사용자 진입 경로 | 사전 조건 | 관련 상태 이름 (TLA+·상태차트 동일) | 동작 증명 방법 (CLI/시험/화면) | 아티팩트 경로 |
|---|---|---|---|---|---|---|
| F-01 | 예: 설정 저장 | 메뉴 -> 설정 -> 저장 | 초기 상태 또는 임시 프로필 | `Idle -> Validating -> Executing -> Verified` | 고정 검증 CLI `--case F-01` 및 단위 시험 `save_settings_works` | `artifacts/f01-smoke.log` |
| F-02 | 예: 안전 가드 차단 | 발송 실행 트리거 | 승인 플래그 OFF | `Validating -> Blocked` | 시나리오 시험 `guard_blocks_unapproved` + TLA+ 불변식 `NoUnapprovedSend` | `artifacts/f02-state.png` |
| F-03 | 예: 실패 시 원복 | 실행 중 오류 발생 | 실행 상태 진입 | `Executing -> RolledBack` | 롤백 시험 `rollback_restores_state` + TLA+ 불변식 `NoLostRollback` | `artifacts/f03-rollback.log` |

- `관련 상태 이름` 열에 적는 대표 상태 이름은 `docs/verification/specs/<ModuleName>.tla` 와 `docs/verification/statecharts/<ModuleName>.md` 의 상태 이름과 1:1로 동일해야 하며, 재시도 횟수 같은 TLA+ 전용 보조 변수는 `.tla` 내부 변수로 분리해 둔다.
