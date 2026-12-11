# Chain Home Command 4종 표준 검증 템플릿

`Chain Home Command` 를 적용하는 저장소가 공통으로 갖추는 결정론적 품질·검증 기반 규격이다. `chain-home scaffold` 또는 `chain-home init` 으로 프로젝트 `docs/verification/` 에 바로 생성할 수 있다.

## 4종 필수 구성

1. `Feature Map` ([feature-map.template.md](feature-map.template.md)): 사용자 시점 기능 목록, 진입 경로, 관련 상태 이름, 동작 증명 조건, 아티팩트 경로, `START -> END` 수치 기준을 한 표로 관리한다.
2. 고정 검증 CLI ([verify-cli.contract.md](verify-cli.contract.md)): 에이전트가 매번 일회성 검증 스크립트를 새로 짜지 않고 고정된 `./check` 또는 검증 CLI를 돌려 `[VERIFY-METRICS]` 와 아티팩트를 출력한다.
3. 결정론적 모듈 경계·린트 규칙 ([lint-boundary.checklist.md](lint-boundary.checklist.md)): 반복 교정되는 안티패턴을 산문 규칙에 쌓지 않고 컴파일러·린트·임포트 경계 검사로 승격한다.
4. 핵심 상태 머신 TLA+ 정형 검증 및 사용자 시점 상태 차트 ([statechart-and-tla.template.md](statechart-and-tla.template.md)): 핵심 상태 머신 1개와 작은 `.cfg` 상수(프로세스·요청 2~3개)·불변식 2~3개로 TLC 검증을 먼저 돌리고, 대표 상태 이름을 `.tla`·상태 차트·`Feature Map` 3곳에서 1:1로 동일하게 유지한다.

## `one-shot` 준비 기준과 자동 머지 게이트

- 에이전트가 짧은 프롬프트 한 번으로 수정·자체 검증·아티팩트 생성까지 끝낼 수 있을 때 `one-shot` 준비 완료로 본다.
- 자동 머지 게이트 실행 명령:
  ```bash
  chain-home check-automerge "<workdir>" [--base main]
  ```
- 자동 머지 허용 조건(모두 충족 시 `ELIGIBLE`):
  1. 프로젝트 4종 관문과 테스트 전부 통과
  2. `chain-home static-audit` 5종(무단 `.md`, 금지 문체, 임시방편 주석, 테스트 약화, 무단 AI 브랜딩·설교) 0건 통과
  3. 소규모 변경(기본 변경 파일 5개 이하, 변경 줄 200줄 이하)
  4. 고위험 영역(외부 발송·결제/주문·인증/보안·삭제/롤백·의존성/설정) 미포함
- 위 조건 중 하나라도 벗어나면 `MANUAL_REVIEW_REQUIRED` 로 분류하고 사람 승인 대기 PR로 멈춘다.

검증 체계를 처음 도입하는 bootstrap PR은 `MANUAL_REVIEW_REQUIRED` 로 분류한다. 리뷰어가 새 관문과 기준치를 확인한 후 후속 변경부터 자동 머지 조건을 적용한다.
