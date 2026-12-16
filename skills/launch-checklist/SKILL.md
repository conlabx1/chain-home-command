---
name: launch-checklist
description: 출시 전 50개 항목을 로컬에서 판정하고 변경 파일과 검증 이력으로 추가 검토 범위를 좁힌다.
---

# 출시 전 점검

1. 개발 중에는 `chain-home checklist --mode dev --diff HEAD~1`로 마지막 커밋을 확인한다. 아직 커밋하지 않은 변경은 `--diff WORKTREE`로 확인한다.
2. 출시 전에는 `chain-home checklist --mode release`로 차단 사유와 경고를 먼저 읽는다. P0 정적 실패는 종료 코드 2로 차단한다. `--strict-p0`를 추가하면 검토나 오너 확인이 남은 P0도 차단한다.
3. `chain-home checklist --mode release --format ai-brief`로 AI_NEEDED 항목의 질문과 파일만 추린다. 전체 판정과 토큰 절감 추정치는 `--format json`으로 확인한다.

#20은 빈 `catch`, `except: pass`와 종료 위험 지점을, #27은 1,000줄 초과 파일과 경고 억제 지시문을 검사한다. 두 정적 검사 모두 0토큰으로 실행한다. 경고 건수와 예시 파일을 확인한 뒤 외부 입력 경로와 분리할 책임을 검토한다.

## 검토 등급

검토가 필요하면 출력에 명시된 등급을 유지한다. 워커 CLI를 직접 실행하지 않는다.

| Chain Home 옵션 | 검토 범위 |
| --- | --- |
| `--tier lite` | 화면 문구, 접근성, 단순 변경 |
| `--tier fast` | 일상 개발 변경, 테스트 검토 |
| `--tier deep` | 여러 모듈에 걸친 동작 검토 |
| `--tier security` | 릴리스 보안 항목 검토 |

예시는 `chain-home run --tier fast --mode readonly --workdir . --prompt "지정한 변경 파일과 테스트를 검토"`이다. .env, 개인 키, 자격 증명 파일은 열지 않는다. 검토 요청과 근거에 비밀값을 넣지 않는다.

## 확인 기록

1. 현재 HEAD에서 검토가 끝난 항목만 `chain-home checklist --record-pass 20,27 --evidence "테스트 결과 확인"`으로 저장한다. 관련 파일이 바뀌면 다시 검토한다.
2. 담당자가 확인한 운영 항목만 `chain-home checklist --attest 39 --by owner --ttl-days 90 --evidence "복원 시험 기록 확인"`으로 저장한다. 기한이 지나거나 관련 파일이 바뀌면 다시 확인한다.

기본 상태 파일은 `docs/verification/launch-checklist-state.json`이다. 별도 경로를 쓰면 조회와 기록에 같은 `--state`를 지정한다. 조회 명령은 파일을 쓰거나 모델을 호출하지 않는다.
