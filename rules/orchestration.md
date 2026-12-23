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

공급자를 바꿀 때는 같은 `--tier`에 OpenAI, Gemini, Anthropic CLI와 로컬 OpenAI 호환 HTTP 엔진을 등록한다. HTTP 쓰기에는 `--apply-patch`가 필요하다. 한 번만 제외할 풀은 `--exclude-pool`, 계속 제외할 풀은 `excluded_pools`로 지정한다.

`[ORCH-MODEL-DOWNGRADE]`, `[ORCH-DELETION-GUARD]` 또는 `EXCESSIVE_DELETION`이 나오면 전환 여부와 남은 변경을 확인한다. 중단됐다면 조정자에게 결과를 전달하고 복구를 확인한 뒤 다른 풀에서 이어간다. 삭제 목적, 대상, 영향과 복구 방법을 쉬운 말로 설명하고 오너가 승인한 실행에만 `--allow-deletions`를 쓴다.

공유할 때는 `chain-home report --format markdown`으로 강등, 삭제 차단, 읽기 전용 변경 및 한도 현황을 익명으로 정리한다.

신뢰하는 저장소에서 `chain-home verify .`로 TLA+, Kani, Lean 4를 검사한다. 도구 누락도 실패로 처리하려면 `--strict`를 쓴다. 정적 감사의 `proof_weakening`이 지적한 증명 생략과 불변식 비활성화를 확인한다.

한도는 `updatedAt`으로 조회 시각을 확인한다. `stale`인 조회값은 대기 중인 풀을 제외하고 라우팅에서 미상으로 처리한다. 외부 공유 전 엔진별 건수를 검토하고 `chain-home report --coarse-time`으로 사건과 초기화 시각을 UTC 날짜로 줄인다.

워커 실행 전 환경과 바이너리를 확인하려면 `chain-home preflight`를 사용한다. 쓰기 워커 뒤 결정적 검증이 필요하면 `--gate <CMD>`(또는 신뢰 설정의 `verify_cmd`)로 게이트를 걸고, 실패 시 저장된 증거 인계 번들은 `chain-home handoff`로 확인한다. 게이트 실패 시 상위 등급(`lite`에서 `fast`, `fast`에서 `deep`, `security` 제외)으로 1회 승격하려면 `--escalate`를 함께 지정한다.
