# 고정 검증 CLI 계약 (`verify-cli.contract`)

에이전트가 검증할 때마다 일회성 bash/python 스크립트를 새로 짜면 토큰 낭비와 편법 위험이 커진다. 각 프로젝트는 고정된 단일 검증 진입점(`./check`, `scripts/verify.sh`, 또는 컴파일된 검증 바이너리)을 두고 아래 규격을 따른다.

## 필수 출력 블록

1. 종료 코드: 모든 게이트 통과 시 `0`, 하나라도 실패 시 `0` 이외의 코드.
2. 표준 수치 블록 (`START -> END` 비교용):
```text
[VERIFY-METRICS]
build_sec=<소요 초>
test_passed=<통과 수>
test_failed=<실패 수>
lint_violations=<위반 수>
custom_metric=<예: p90_ms=12.4>
artifacts=<생성된 스크린샷·로그·상태차트 경로 목록>
```
3. 아티팩트 규칙:
   - UI나 사용자 흐름을 고쳤을 때는 사람이 코드를 읽지 않고도 동작을 확인할 수 있게 스크린샷, 로그, 또는 상태 차트 경로를 `artifacts=` 에 남긴다.
   - 네트워크 외부 의존성은 로컬 mock, 임시 폴더, 또는 `localhost` 만 사용한다.

## Chain Home Command 연동

- `write` 워커 종료 후 메인은 고정 검증 CLI를 직접 실행해 `[VERIFY-METRICS]` 와 종료 코드 `0` 을 확인한다.
- 이어서 `chain-home static-audit "<workdir>"` 로 6종 정적 감사를 확인한다. 형식 명세가 있으면 `chain-home verify .`의 `specs_passed`, `specs_failed`, `specs_skipped`도 확인한다.

기존 훅이나 시험이 마지막 줄의 판정을 읽는 경우, 관문 출력과 마지막 판정 줄 사이에 `[VERIFY-METRICS]` 블록을 둔다. 선택적 로컬 도구가 없는 CI나 기여자 환경에서는 검사 이름과 `SKIP`, 사유를 기록하고 나머지 검사를 실행한다. 엄격 모드에서 필수 도구가 누락되면 실패로 기록한다.
