---
trigger: always_on
---

# Chain Home Command 작업 규칙

1. 파일 3개 이하에 한정된 수정은 직접 진행한다. 수정 후 `chain-home static-audit .`과 프로젝트 테스트를 실행하고 종료 코드를 확인한다.
2. 파일 4개 이상을 변경하거나 교차 검토할 때는 워커를 사용한다. `chain-home quota`로 풀별 잔여량을, `chain-home engines`로 실행 가능한 엔진을 확인한다.

```text
chain-home run --tier <lite|fast|deep|security> --mode <readonly|write> --workdir . --prompt-file <file>
```

구현은 `write`, 검토는 `readonly`로 실행한다. 작업 규모에 따라 `lite`, `fast`, `deep` 중 하나를 고른다. 라우터는 등급 안에서 잔여량과 최근 실행 횟수를 비교하고 대기 중인 풀은 제외한다. `claude-mythos`와 `--tier security`는 보안 감사와 해결이 어려운 취약점 수정에만 사용한다.

관리 대상에서 워커 CLI를 직접 실행하지 않는다. 사용량 조회는 `agy usage --json`으로 할 수 있다. `protected_paths` 안에서는 허용된 예외를 제외하고 파일 쓰기와 워커 실행을 금지한다.

워커가 끝나면 변경 판정과 `git status --short`, `git diff`를 대조한다. 변경이 있으면 정적 검사와 프로젝트 테스트를 다시 실행한다. 워커를 실행했을 때만 장부에 기록된 `ORCH-...` 실행 ID를 결과 문장에 넣는다.
