---
name: orchestrate
description: Select a worker within a tier by quota and burn rate, verify changes, and inspect the local run ledger with Chain Home Command.
---

# Chain Home Command 4.0.0

3파일 이하 국소 변경은 직접 처리하고 정적 감사와 프로젝트 테스트를 실행한다. 4파일 이상이거나 고위험 쓰기 작업은 목표·경계·완료 기준을 3줄로 재진술하고 계약을 고정한 뒤 진행한다.

## 설치·호스트·공급자 전환

```sh
chain-home init --provider-neutral --dry-run
chain-home init --mode full --host all
chain-home init --mode full --host cursor
chain-home report --format markdown --coarse-time
```

- 같은 `--tier`의 OpenAI, Gemini, Anthropic CLI 엔진 사이에서 선택한다.
- `report`는 경로·코드·ID 없이 최근 30일(전체는 `--since-days 0`) 강등, 삭제 차단, 읽기 전용 변경, 캐시 한도를 익명 요약한다.

Claude는 승인된 범위에서만 쓰고, 호출마다 새 단발 세션으로 실행한다. 세션 유지와 자동 메모리를 끄고 출시 전에는 `claude-mythos`로 읽기 전용 보안 검토를 한다.

## 워커 선택·배정·부스트·전역 모드

```sh
chain-home quota
chain-home engines
chain-home ui --open --watch
chain-home allocate --tier deep --tasks 4 --reserve --path src/api --json
chain-home run --tier fast --mode readonly --workdir . --prompt "변경분 검토"
chain-home run --tier deep --mode write --workdir . --prompt-file task.txt
```

1. `quota`는 기본 4개 풀(`openai`, `agy-gemini`, `agy-3p`, `anthropic`)과 보안 전용 풀(`anthropic-mythos`, 화면 Fable/Mythos)의 잔여율·소진 페이스를 반영한다. 요청 등급을 유지하며 `--exclude-pool`로 풀을 제외한다.
2. `[ORCH-ROUTE]`, `[ORCH-FALLBACK]`, `[ORCH-FALLBACK-SKIP]`을 확인하고, 워커 CLI 직접 실행이나 보호 경로 쓰기를 금지한다.
3. 강등(`Claude stream-json` 메인 세션, `Codex` rollout) 시 `[ORCH-MODEL-DOWNGRADE]`와 `[ORCH-DOWNGRADE-REROUTE]`를 확인한다.
4. `[deletion_guard]` 발동 시 `[ORCH-DELETION-GUARD]`와 `EXCESSIVE_DELETION`을 확인한다. 대량 삭제용 `--allow-deletions`는 목적·대상·영향·복구 방법을 설명하고 오너 승인을 받은 뒤에만 사용한다.
5. `quota boost <target> --scope pool|engine --until 2h`와 `--extend`, `--clear-all`로 임시 가점과 슬롯을 조정한다(대기 중·잔여 5% 이하 제외).
6. `modes`로 `Claude UltraCode`와 `GPT Persistent`를 영구 전환·동기화(`--sync`)하며, 병렬 작업 예약은 `allocate --release <id>`로 해제한다.

## 감시·격리·정책·파이프라인

```sh
chain-home policy show --tier fast --mode write
chain-home sandbox check --tier fast --mode write
chain-home receipt verify receipt.json --json
chain-home watch --wake --dry-run
chain-home preflight --tier fast --workdir . --json
chain-home handoff --json
chain-home pipeline plan --tier deep --blinded --json
chain-home pipeline check --workdir . --tier deep --base origin/main --impl-run-id <ID1> --audit-run-id <ID2> --require-attestation --require-verify --require-live-repro
chain-home pipeline approve --gate auth
```

1. 신뢰 설정 전용 `[policy]`(`sandbox_mode`, `tx_mode`, `max_empty_rounds`, `capabilities`)와 `[bug_fix_gate]`, `[deletion_watch]`, `[quota]`는 저장소 `.chain-home.toml`로 약화할 수 없다.
2. `run --sandbox auto|enforce --tx auto|enforce --allowed-path <dir> --clean-verify`로 OS 샌드박스, CoW 트랜잭션, 디렉터리 소유권, 격리 검증을 적용한다. `--untrusted` 쓰기·게이트 실행에는 `--isolated`가 필수다.
3. 검증 증명(`OFFICIAL` vs `ADVISORY`), 트랜잭션·병합 영수증, 체크리스트 외부 상태는 `receipt.key` HMAC-SHA256으로 서명한다.
4. `pipeline check`는 장부 기반 이종 벤더 실행, 클린 트리 `--base` fail-closed, 서명 휴먼 승인(`pipeline approve`), `max_empty_rounds = 2` 정지를 판정한다.
5. `watch --wake --daemon`은 `nudge -> interrupt -> escalate`로 공회전을 복구하고, `quota --no-orca`, `ui --no-orca`로 Orca 프로브를 제어한다.

## 정적·실증·리포트 전용 감사

```sh
chain-home static-audit .
chain-home bug-check . --tools --fail-on p1
chain-home check-automerge . --base main
chain-home checklist --mode dev --diff WORKTREE
chain-home verify . --json
chain-home deletion-audit --blocked-only --json
chain-home dataset-diff --git data/items.csv --base HEAD --json
chain-home garden . --days 7 --json
chain-home skill-audit .
chain-home scaffold --judgment-skills
```

1. `[WORKER-CHANGE-VERDICT]`를 `git status --short`·`git diff`와 대조하고, `[ORCH-NO-CHANGE-HINT]`가 있으면 무변경 원인을 확인한다. 실제 실행한 워커의 `ORCH-...` ID만 보고한다.
2. 정적 감사는 건너뛴 파일·바이너리가 있으면 기본 fail-closed(`--allow-skipped` 명시 허용)이며, `bug-check --tools`는 로컬 빌드·린터를 호출하므로 신뢰 저장소에서만 쓴다.
3. 인식된 테스트 러너가 0건 통과하면 `[ORCH-GATE-ZERO-WORK]`로 실패 처리한다(의도적 허용은 `--allow-zero-work`).
4. `audit-history`(Claude 이력 제외), `slop-audit`(`implicit_state_machine` 포함), `test-audit`, `bug-check`, `skill-audit`, `garden`은 모두 리포트 전용이다.
