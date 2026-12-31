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

## 종료 정리 불변식 (Cleanup Invariant)

- 프로세스 종료: 검증 CLI가 직접 시작한 보조 프로세스(로컬 mock 서버, 백그라운드 데몬 등)의 PID만 기록해 종료한다. 프로세스 이름 기반 일괄 종료(`pkill`, `killall` 등)는 금지한다.
- 임시 폴더 정리: 실행 중 만든 스크래치 임시 디렉터리만 삭제하며, `artifacts=`에 기록된 증명 아티팩트(스크린샷, 로그, 상태차트, 벤치 리포트)는 삭제하지 않는다.

## 3종 판정 출력 (3-Way Verdict)

기능 검증이나 성능·회귀 비교 결과는 아래 3종 판정 중 하나로 출력한다.

```text
[VERIFY-VERDICT]
verdict=VERIFIED | NOT VERIFIED | INCONCLUSIVE
baseline=<기준선 측정값 및 단위>
treatment=<후보 측정값 및 단위>
delta=<변화량 및 변화율>
threshold=<합격 임계값>
confound_check=PASS | FAIL (<교란 요인 점검 결과>)
```

- `VERIFIED`: 기준 임계값을 충족하고 `confound_check=PASS`인 경우.
- `NOT VERIFIED`: 기능 실패, 단언 실패, 또는 임계값을 넘는 회귀가 확인된 경우.
- `INCONCLUSIVE`: 분산 과다, `confound_check=FAIL`, 환경 제약, 또는 사전 조건 누락으로 결론을 확정할 수 없는 경우.

## Chain Home Command 연동

- `write` 워커 종료 후 메인은 고정 검증 CLI를 직접 실행해 `[VERIFY-METRICS]`, `[VERIFY-VERDICT]`, 종료 코드 `0`을 확인한다.
- 이어서 `chain-home static-audit "<workdir>"` 로 6종 정적 감사를 확인한다. 형식 명세가 있으면 `chain-home verify .`의 `specs_passed`, `specs_failed`, `specs_skipped`도 확인한다.

기존 훅이나 시험이 마지막 줄의 판정을 읽는 경우, 관문 출력과 마지막 판정 줄 사이에 `[VERIFY-METRICS]` 및 `[VERIFY-VERDICT]` 블록을 둔다. 선택적 로컬 도구가 없는 CI나 기여자 환경에서는 검사 이름과 `SKIP`, 사유를 기록하고 나머지 검사를 실행한다. 엄격 모드에서 필수 도구가 누락되면 실패로 기록한다.
