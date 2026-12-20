# Chain Home Command 5종 표준 검증 템플릿

`Chain Home Command` 를 적용하는 저장소가 공통으로 갖추는 결정론적 품질·검증 기반 규격이다. `chain-home scaffold` 또는 `chain-home init` 으로 프로젝트 `docs/verification/` 에 바로 생성할 수 있다.

## 4종 필수 구성

1. `Feature Map` ([feature-map.template.md](feature-map.template.md)): 사용자 시점 기능 목록, 진입 경로, 관련 상태 이름, 동작 증명 조건, 아티팩트 경로, `START -> END` 수치 기준을 한 표로 관리한다.
2. 고정 검증 CLI ([verify-cli.contract.md](verify-cli.contract.md)): 에이전트가 매번 일회성 검증 스크립트를 새로 짜지 않고 고정된 `./check` 또는 검증 CLI를 돌려 `[VERIFY-METRICS]` 와 아티팩트를 출력한다.
3. 결정론적 모듈 경계·린트 규칙 ([lint-boundary.checklist.md](lint-boundary.checklist.md)): 반복 교정되는 안티패턴을 산문 규칙에 쌓지 않고 컴파일러·린트·임포트 경계 검사로 승격한다.
4. 핵심 상태 머신 TLA+ 정형 검증 및 사용자 시점 상태 차트 ([statechart-and-tla.template.md](statechart-and-tla.template.md)): 핵심 상태 머신 1개와 작은 `.cfg` 상수(프로세스·요청 2~3개)·불변식 2~3개로 TLC 검증을 먼저 돌리고, 대표 상태 이름을 `.tla`·상태 차트·`Feature Map` 3곳에서 1:1로 동일하게 유지한다.

## Rust 선택 구성

[Rust 계약과 Kani](rust-kani-contracts.template.md)로 정책 함수의 경계값과 사후 조건을 검증한다. `chain-home verify .`로 검증 결과와 생략 건수를 확인한다.

## `one-shot` 준비 기준과 자동 머지 게이트

에이전트가 짧은 프롬프트 한 번으로 수정·자체 검증·아티팩트 생성까지 끝낼 수 있을 때 `one-shot` 준비 완료로 본다.

```bash
chain-home check-automerge "<workdir>" [--base main]
```

`chain-home check-automerge`는 변경분의 정적 감사 결과, 파일 수와 줄 수 제한, 위험 패턴만 확인한다. 기본 한도는 변경 파일 5개, 추가·삭제 합계 200줄이다. 정적 감사에 위반이 있거나 한도를 넘거나 고위험 경로·심볼이 발견되면 `MANUAL_REVIEW_REQUIRED`로 판정한다.

`ELIGIBLE`은 변경분 검사를 통과했다는 뜻이다. 머지 전에는 같은 변경분에 대해 `./check` 또는 CI에서 프로젝트의 4종 검증과 테스트를 모두 통과했는지도 확인한다. 결과가 없거나 실패한 경우 자동 머지를 보류한다.

검증 체계를 처음 도입하는 bootstrap PR은 `MANUAL_REVIEW_REQUIRED` 로 분류한다. 리뷰어가 새 관문과 기준치를 확인한 후 후속 변경부터 자동 머지 조건을 적용한다.
