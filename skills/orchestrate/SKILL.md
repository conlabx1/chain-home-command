---
name: orchestrate
description: Select a worker within a tier by quota and burn rate, verify changes, and inspect the local run ledger with Chain Home Command.
---

# Chain Home Command 3.5.0

파일 3개 이하의 국소 변경은 직접 처리하고 정적 검사와 프로젝트 테스트를 실행한다. 파일 4개 이상을 수정하거나 교차 검토할 때는 다음 순서로 진행한다.

## 공급자 전환과 보고

1. `chain-home init --provider-neutral --dry-run`으로 확인하고 `chain-home init --provider-neutral`로 설치한다. `lite`에서도 공통 규칙을 `AGENTS.md`에 병합한다. 사용자 설정의 `config.multi-provider.toml`과 저장소의 `.chain-home.example.toml`에서 필요한 항목을 골라 실제 설정에 반영한다.
2. 같은 `--tier`의 OpenAI, Gemini, Anthropic CLI와 로컬 OpenAI 호환 HTTP 엔진 사이에서 전환한다. HTTP 쓰기에는 `--apply-patch`가 필요하다.
3. `chain-home report --format markdown`으로 최근 30일의 강등, 삭제 차단, 읽기 전용 변경과 저장된 한도를 익명으로 공유한다. 외부 조회 없이 `text`, `json`도 지원한다. 전체 이력은 `--since-days 0`, 파일 저장은 `--output`을 사용한다.

## 워커 선택

```sh
chain-home quota
chain-home engines
chain-home ui
chain-home ui --snapshot out.html
chain-home run --tier fast --mode readonly --workdir . --prompt "변경분 검토"
chain-home run --tier deep --mode write --workdir . --prompt-file task.txt
```

1. `quota`는 기본 풀 4개를 조회한다. Codex 세션은 `openai`, Antigravity 사용량은 `agy-gemini`와 `agy-3p`, Claude 거부 기록과 스트림은 `anthropic`에 반영한다. 잔여량을 알 수 없을 때는 최근 실행 횟수를 참고한다.
2. 요청한 등급을 유지한다. `lite`, `fast`, `deep` 중 요청한 등급에 등록된 엔진이 없으면 `auto`는 등급 미지정 엔진만 찾는다. 보안 감사와 고난도 취약점 수정에만 `--tier security`와 `claude-mythos`를 사용한다. 보안 등급에는 전용 엔진을 등록해야 한다.
3. `quota`와 대시보드에서 소진 배율과 남은 시간 대비 한도 여유를 읽는다. 같은 등급에서 최대 15점을 가감한다. 주간 잔여율이 20% 이하이거나 주간 소진이 빠르면 가점이 없다. `security`, `anthropic-mythos`, 페이스 미확인 풀은 보정값이 0이다. 경량 작업 권장 문구가 떠도 등급을 자동 변경하지 않는다.
4. 표준 오류의 `[ORCH-ROUTE]`에서 엔진과 보정값을 확인한다. 한도 도달 시 같은 등급 내 `[ORCH-FALLBACK]`과 다음 엔진의 종료 코드를 확인한다. `chain-home quota status --refresh`로 사용량을 다시 조회한다. 관리 대상에서 워커 CLI를 직접 실행하거나 보호 경로에 쓰지 않는다.
5. 한 번의 실행에서 여러 풀을 제외하려면 `--exclude-pool anthropic --exclude-pool agy-3p`처럼 반복 지정한다. 전역 설정, 등록 프로젝트, 저장소의 `excluded_pools`와 합쳐 자동 선택, 직접 지정, 폴백에 적용한다. 저장소 설정은 제외할 풀을 추가만 할 수 있다.
6. Claude `stream-json`에서 요청 모델과 메인 세션의 응답 모델이 다르면 `[ORCH-MODEL-DOWNGRADE]`가 표시된다. 서브에이전트와 사이드체인의 `assistant` 프레임은 강등 판정에서 제외하되 한도 거부 기록은 반영한다. 풀 이름이 `anthropic`으로 시작하는 사용자 지정 래퍼에도 적용된다. 등급을 지정한 실행에서 읽기 전용이거나 Git 변경이 감지되지 않으면 다른 풀로 전환할 수 있다. `[ORCH-DOWNGRADE-REROUTE]`로 전환 여부를 확인하고 `status --json`의 `modelDowngrades`로 누적 건수를 확인한다.
7. 기본 `[deletion_guard]`는 `anthropic`, `anthropic-mythos`, `agy-3p` 풀에서 Git 추적 파일을 3개 이상 삭제하거나 삭제량이 300줄과 추가량의 3배를 모두 초과하면 `[ORCH-DELETION-GUARD]`를 표시한다. `write` 모드에서만 실행 전 변경이 없던 추적 파일 중 보호 경로 밖의 삭제 대상을 자동 복구한다. 같은 경로에 다시 만든 미추적 파일은 보존한다. 등급 지정 실행에서 원상 복구 후 다른 계열의 풀로 전환하면 `[ORCH-DELETION-REROUTE]`가 표시된다. `EXCESSIVE_DELETION`으로 중단되면 `unrestored`와 Git 변경 내역을 확인한다. 복구 실패 시 `restore_error`에서 원인을 확인한다. `--allow-deletions`는 임의로 쓰지 않는다. 대량 삭제가 실제로 필요하면 삭제 목적, 지울 파일과 기능, 삭제 뒤 영향과 되돌리는 방법을 쉬운 말로 먼저 설명하고 오너 승인을 받은 뒤에만 해당 실행에 지정한다.

## 임시 부스트

1. `chain-home quota boost`로 목록을 조회한다. `chain-home quota boost openai --scope pool --until 2h`로 풀을 지정하거나 `chain-home quota boost claude --scope engine`으로 엔진을 지정한다. 기본값은 4시간, 가점 80점, 목표 8슬롯이다. `--score`와 `--max-slots` 중 하나만 지정할 수도 있다.
2. `boosts.json`에만 저장하며 `quota.json`의 실제 잔여율과 소진 페이스를 바꾸지 않는다. 대기 중이거나 최신 잔여율이 5% 이하이면 부스트를 적용하지 않는다. `excluded_pools`와 요청 등급을 유지한다. 엔진이 해당 등급의 후보일 때만 엔진 부스트로 슬롯을 늘린다. `[ORCH-ROUTE]`의 `boost=+80`과 `allocate` 결과를 확인한다.
3. 실시간 대시보드에서 2시간, 4시간, 8시간 중 하나를 고르고 풀의 집중 투입이나 엔진 이름을 한 번 누른다. 게이지 아래에서 만료 시간을 확인한다. 개별 해제와 전체 해제는 화면 또는 `chain-home quota boost --clear openai`, `chain-home quota boost --clear-all`로 처리한다.
4. `chain-home quota boost <target> --extend --until 2h`로 풀이나 엔진의 기존 만료 시각에 2시간을 더한다(미활성·직전 만료 대상은 기본 설정으로 새로 생성). `chain-home quota boost --extend`로 활성 부스트 전체를 4시간씩 연장한다. 대시보드에서는 `+2시간`, `+4시간`, `+8시간`으로 개별 부스트를, `전체 +N시간`으로 전체를 한 번에 연장한다.
5. 루프백 `POST /api/boost`에 `X-Chain-Home-Action: boost` 헤더 하나와 JSON 본문을 보낸다. `action`은 `set`, `extend`, `extendAll`, `clear`, `clearAll` 중 하나다. Orca를 꺼도 사용할 수 있다.

## 전역 CLI 설정과 워커 모드

1. `chain-home modes`로 현재 상태와 자동 감지된 Persistent 지원 모델 목록을 조회하고 `--claude-ultracode on|off`, `--gpt-astra-persistent on|off`(별칭 `--gpt-persistent`), `--clear-all`, `--json`으로 전환한다. 상태는 `~/.config/chain-home/modes.json`에 영구 저장한다. 전환 시 전역 CLI 설정 파일인 `~/.claude/settings.json`과 `~/.codex/config.toml`을 백업하고 자동 동기화한다. `chain-home modes --sync`는 기존 `state/modes.json`을 이관하고 저장된 모드를 다시 적용한다. 손상된 파일은 덮어쓰지 않는다.
2. Claude UltraCode를 켜면 `~/.claude/settings.json`에 `"ultracode":true`와 `"effortLevel":"xhigh"`를 함께 동기화하고 끄면 이전 값을 복원한다. `readonly` 또는 `haiku`인 Claude 워커에는 `"ultracode":false`를 지정하고 `--effort`는 유지한다. 나머지 `write` Claude 워커에는 `--settings '{"ultracode":true}'`를 삽입하거나 병합하고 `--effort xhigh`를 적용한다. `allocate --json`도 `sessionModes`, `ultracode`, `recommendedEffort` 힌트를 출력하며, `SessionStart` 훅이 해당 Claude 세션에 UltraCode 안내 문맥을 주입한다. 사용자 지정 엔진의 마지막 `--settings` 값이 인라인 JSON 대신 파일 경로이면 `readonly` 및 `haiku` 워커는 `[ORCH-MODE-SKIP]` 로그에 `mode=ultracode-off`를 표시하고 `"ultracode":false`를 추가하지 않는다.
3. GPT Persistent를 켜면 `~/.codex/models_cache.json`(`CHAIN_HOME_CODEX_HOME`)에서 `"persistent"` 지원 모델을 감지한다. 캐시나 해당 항목이 없으면 `gpt-6.3-astra` 규칙을 따른다. 지원 모델의 `write` 워커에서만 기존 effort 인자를 `-c model_reasoning_effort="persistent"`로 교체하거나 추가한다. `readonly` 워커나 미지원 모델은 Chain Home 엔진에 지정된 `-c model_reasoning_effort=...` 값을 유지한다. 별도 지정 없이 실행하는 Codex는 `~/.codex/config.toml`에 동기화된 전역 값 `model_reasoning_effort = "persistent"`를 상속한다.
4. 실시간 대시보드에서 Claude UltraCode와 GPT Persistent를 한 번 눌러 전환한다. 루프백 `POST /api/modes`에는 `X-Chain-Home-Action: modes` 헤더 하나와 JSON 본문을 보낸다. Orca를 꺼도 사용할 수 있다. 적용 결과는 `[ORCH-MODE]`와 실행 중인 워커 배지에서 확인한다.

## 병렬 배정

병렬 실행 전에 `chain-home allocate --tier <tier> --tasks <N> --reserve --json`을 조회한다. 읽기 전용이면 `--mode readonly`를 붙인다. `assignments`의 엔진과 `orcaAgent`를 확인하고 배정된 수만 실행한다. `unallocatedCount`만큼은 보류한다. 워커 가동을 확인하거나 배정을 취소하면 `chain-home allocate --release <reservationId>`로 예약을 해제한다.

## Codex 모델 강등 확인

1. Codex와 `openai`, `openai-*` 풀의 CLI 래퍼는 세션 rollout의 `token_usage_record.payload.model`을 확인한다. 유효한 사용 모델이 없으면 `turn_context.payload.model`을 사용한다. OpenAI의 `-YYYY-MM-DD` 접미사만 다른 스냅샷은 같은 모델로 본다.
2. `[ORCH-MODEL-DOWNGRADE]`에서 요청 모델과 관측 모델을 확인한다. `--engine` 직접 지정은 경고만 표시한다. `--tier` 실행이 읽기 전용이거나 쓰기 전후 Git 변경이 없으면 제외한 풀과 OpenAI 계열을 건너뛰고 다른 공급자로 재시도할 수 있다. `[ORCH-DOWNGRADE-REROUTE]`에서 전환 대상을 확인한다.
3. 세션 기록이 없으면 강등으로 판정하지 않는다. 서버가 다른 모델로 처리해도 메타데이터에 요청 모델명만 남기면 클라이언트에서 감지할 수 없다.

## 공회전 확인과 복구

1. `chain-home watch --json`으로 조회하고 `chain-home watch --wake --dry-run`으로 전송 계획을 확인한다. `--no-orca`는 CLI 워커만 조회한다.
2. `chain-home watch --wake --daemon`은 사용자 `[watchdog]`의 `stall_timeout_sec`과 `wake_cooldown_sec`에 따라 `nudge -> interrupt -> escalate` 순서로 처리한다. 진행이 확인되면 기상 횟수를 초기화한다. 즉시 요청할 때는 `chain-home watch --target dispatch:example --force-wake`의 주소를 교체한다.
3. CLI 워커 무출력 제한은 엔진별 `idle_timeout_sec`으로 지정하고 0으로 끈다. 읽기 전용 또는 Git 변경이 없는 쓰기 작업은 `worker_max_stall_retries` 안에서 다른 풀로 전환하거나 같은 엔진을 재시도한다. `[ORCH-STALL-HALT]`가 나오면 변경 내용과 종료 코드를 확인한다.
4. `chain-home ui --watch` 또는 `auto_wake_in_ui = true`로 자동 기상을 켠다. 실시간 대시보드와 `watch --json`은 활성 Claude `subagents/workflows/` 상태(단계 진행률, 서브에이전트 상태, 최근 도구, 변경 파일 수)를 읽어 공회전 오탐을 방지한다. 실시간 대시보드에서 공회전과 기상 배지를 확인하고 `강제기상`으로 수동 요청한다. `POST /api/wake`는 루프백 전용이며 `X-Chain-Home-Action: wake`가 필요하다.

## 사용량 조회

Orca CLI가 있으면 `orca account list --json`에서 Claude 사용량만 반영한다. 조회 제한은 8초이며 유효한 캐시는 5분간 사용한다. 화면의 Fable/Mythos는 JSON, 설정, 수동 변경과 라우팅에서 `anthropic-mythos`로 지정한다.

`quota --no-orca`는 Orca 사용량 조회를 건너뛴다. `ui --no-orca`는 Orca 작업과 메시지 조회도 끈다. 전체 명령에서 연동을 끄려면 `CHAIN_HOME_DISABLE_ORCA_PROBE=1`을 설정한다. `openai` 풀은 `codex-app-server` RPC 프로브(8초 제한, 5분 캐시)와 로컬 세션 기록을 함께 조회한다. 사용자 `config.toml`의 `[quota]`에서 `disable_claude_probe = true`(Claude 세션·Orca 한도 조회 모두 중단), `disable_orca_quota_probe = true`(Orca 한도 조회만 중단), `disable_codex_probe = true`(`CHAIN_HOME_DISABLE_CODEX_QUOTA_PROBE=1`, Codex `app-server` 프로브 중단)로 설정할 수 있다. 자동 갱신 중에 새로고침을 누르면 현재 조회 직후 한 번 더 조회한다.

## 출시 전 점검

1. 개발 중에는 `chain-home checklist --mode dev --diff HEAD~1`으로 변경에 해당하는 항목을 확인한다. 출시 전에는 `chain-home checklist --mode release`로 차단 사유를 읽고 `--format ai-brief`로 추가 검토 목록을 얻는다.
2. `launch-checklist`의 등급별 검토와 기록 절차를 따른다. 확인이 끝난 항목만 `--record-pass` 또는 `--attest`로 기록한다.
3. `[ORCH-FALLBACK-SKIP]`은 등급이 다르거나 풀이 제외되어 지정된 폴백을 건너뛰었다는 뜻이다. Orca 또는 agy 사용량을 반영하지 못하면 45초 동안 자동 재조회를 보류한다. `chain-home quota --refresh`는 즉시 재시도한다.

`chain-home checklist`와 `diff-auditor`로 공통 코드 품질 기준 9가지를 적용한다. #20은 종료 위험과 오류 삼킴을, #27은 1,000줄 초과 파일과 경고 억제를 찾는다. 변경 검토에서는 함수 크기와 책임 분리, 경계 테스트, 상태 타입, 중복 코드, 의존성과 설정, 자원 사용, 자동 검증 절차를 확인한다.

## 결과 검증

1. `[WORKER-CHANGE-VERDICT]`를 `git status --short` 및 `git diff`와 대조한다. 읽기 전용 워커가 변경한 파일도 확인한다.
2. 변경 후 `chain-home static-audit .`, `chain-home bug-check .`(심층 점검 시 `--tools`), 프로젝트의 검증 명령을 실행한다. `chain-home init --pre-commit`으로 스테이징 검사도 연결할 수 있다. 기존 사용자 훅은 보존한다.
3. `chain-home status`에서 이력을 확인하고 실제 실행한 워커의 `ORCH-...` ID만 결과 문장에 넣는다. 병합 적격성은 `chain-home check-automerge . --base main`으로 확인한다.

기본 설치는 직접 수정과 종료를 허용한다. 전체 설치는 Claude 호스트에 `PreToolUse`와 `SessionStart`를, Antigravity에는 `PreToolUse`와 `Stop`을 등록한다. 엄격한 검사를 원하면 사용자 설정 최상위에 `direct_edit_guard = true`와 `stop_gate_mode = "once"`를 지정하고 호스트에 필요한 `PostToolUse`(및 Claude의 `Stop`)를 별도로 연결한다. 사용자 `config.toml`에 `[deletion_watch]`(`enabled = true`, `mode = "deny" | "ask" | "audit" | "off"`)를 켜면 `PreToolUse`(사전 차단·승인요청·감사), `PostToolUse`(스냅샷 은밀 삭제 및 `[deletion_watch.dataset]` 데이터셋 행·컬럼·필드 축소 감지), `Stop`(미보고 삭제·누락 종료 차단) 3계층 감시가 동작하며 `chain-home deletion-audit [--blocked-only] [--json]`으로 감사 기록을 조회한다. JSON·JSONL·CSV·TSV·SQLite·XLSX 데이터셋 무결성 비교는 `chain-home dataset-diff <BEFORE> <AFTER>` 또는 `chain-home dataset-diff --git <PATH> [--base HEAD] [--json]`(통과 0, 손실 1, 오류·건너뜀 2)을 사용한다. 저장소 `.chain-home.toml`은 `[deletion_watch]`와 `[quota]` 설정을 약화시킬 수 없다.

## 검증과 공유

1. 신뢰하는 저장소에서 `chain-home verify .`로 TLA+, Kani, Lean 4 결과와 생략 건수를 확인한다. `--strict`는 도구 누락도 실패로 처리한다. 정적 감사의 `proof_weakening`은 증명 생략과 불변식 비활성화를 탐지한다.
2. 한도 조회 시각은 `updatedAt`을 본다. `stale`인 잔여량은 라우팅 점수에서 제외하며 대기 제한은 유지한다.
3. 외부 공유 전 사건 시각과 엔진별 건수를 검토한다. `chain-home report --coarse-time`은 사건과 초기화 시각을 UTC 날짜로 표시한다.

## 신뢰 검증·경로 소유권·비신뢰 격리 (v2.11.0)

1. 신뢰 검증 증명: 신뢰 설정의 `verify_cmd` 실행만 공식 증명(`OFFICIAL`)으로 기록하고, CLI `--gate` 임의 명령은 참고 기록(`ADVISORY`)으로 구분한다. `[ORCH-ATTESTATION]`에서 트리 해시와 `test_files_changed`를 확인한다. `--clean-verify`를 붙이면 임시 격리 체크아웃에서 검증한다. 실행 중 또는 이후 추적·미추적 파일, 제외 규칙(`.gitignore`, `.git/info/exclude`), `verify_cmd`가 바뀌면 증명은 무효화된다.
2. 디렉터리 소유권 가드: `chain-home allocate --reserve --path <dir>`로 예약별 소유 경로를 지정해 정규화된 구성요소의 상하위 중복 배정을 차단한다. `chain-home run --allowed-path <dir>`는 Git 저장소에서만 허용하며, 보호 경로·허용 경로 위반은 게이트와 증명 저장 전에 차단하고 패치를 `scope-patches/`에 보존한 채 `SCOPE_VIOLATION`으로 거부한다(작업트리 자동 복구 없음).
3. 보수적 승격과 비신뢰 인계 차단: `chain-home check-automerge`는 보호 경로와 대량 삭제를 수동 검토로 단방향 승격하며, 미감지를 안전 증명으로 표기하지 않는다. `chain-home run --untrusted`는 쓰기·게이트 실행 시 `--isolated` 또는 `CHAIN_HOME_ISOLATED=1`이 없으면 즉시 거부하고, Turn-0 스냅샷과 원문 출력을 억제하며 `handoff`에는 정제된 불투명 해시 라벨(`file-<12hex>`)과 검증된 메타데이터만 남긴다.

## 3.0 정책·서명·격리·파이프라인·감사

1. 선언적 역량 정책과 서명 영수증: 신뢰 설정 `[policy]`(`sandbox_mode`, `tx_mode`, `require_signed_receipts`, `max_empty_rounds`, `capabilities`)는 비신뢰 `.chain-home.toml`로 확장할 수 없으며 `chain-home policy show`로 확인한다. 검증 증명과 트랜잭션 영수증(`<state_dir>/receipts/tx-<run_id>.json`)·병합 영수증은 `receipt.key`(`0o600`, 보호 경로 포함) HMAC-SHA256으로 서명하고 `chain-home receipt verify <FILE>`로 검증한다.
2. OS 샌드박스와 CoW 트랜잭션: `chain-home sandbox check`로 macOS Seatbelt / Linux `bwrap` 지원을 확인하고 `chain-home run --sandbox auto|enforce --tx auto|enforce`로 격리 클론 안에서 실행한다(실패·`.git` 변조·동시 수정 시 `TX_ROLLED_BACK`, 기존 라이브 attestation 보존).
3. 멀티벤더 파이프라인: `chain-home pipeline plan --tier deep`으로 이종 벤더 구현·감사 페어를 확인하고 `chain-home pipeline check --impl-pool <P1> --audit-pool <P2> [--base <REF>] [--require-attestation] [--require-verify] --emit-receipt <FILE>`로 휴먼 게이트(`delete`, `billing`, `auth`, `migrations`, `close`, CLI 선언 시 `humanApprovalMode: "cli_attested"`)와 `max_empty_rounds = 2` 정지 조건을 판정한다.
4. 리포트 전용 감사 엔진: `chain-home audit-history`(장부·삭제감시 전용, Claude 이력 제외), `chain-home slop-audit`(내장 Defender 참조 검사·`implicit_state_machine` 탐지), `chain-home test-audit`(N일 회귀 방지 보호 및 `--cmd`/`--runs` 플래키 검출)은 대상 파일을 수정하거나 삭제하지 않고 근거만 출력한다.

## 3.1 사전 재진술·암묵적 불변식·정원 가꾸기

1. 수정 전 3줄 재진술: 4파일 이상이거나 고위험 쓰기 작업 착수 전에 워커는 요구사항, 건드리지 않을 경계, 완료 판정 기준을 자기 말로 3줄 요약한 뒤 편집을 시작한다.
2. 암묵적 불변식·숨은 상태 머신 점검: TLA+ 명세 작성이나 리팩터링 전 `docs/verification/` 상태 차트 템플릿의 0절 표로 암묵적 불변식을 고정하고, `chain-home slop-audit`의 `implicit_state_machine`(boolean 필드 4개 이상) 탐지를 `enum` 전환 근거로 쓴다.
3. 통합 정원 가꾸기(`garden`): `chain-home garden [PATH] --days 7 --json`으로 `audit-history`, `slop-audit`, `test-audit`, `bug-check` 결과를 한 번에 요약한다(리포트 전용, 자동 수정·삭제 없음, Claude 이력 제외).

## 3.3 다국어 리포트 전용 버그 검사기(bug-check)

1. `chain-home bug-check .`은 기본적으로 Git diff 변경 줄과 미추적 파일만 0토큰 리포트 전용(`report_only: true`)으로 검사한다. 저장소 전체를 훑을 때는 `--full`, 설치된 언어별 읽기 전용 컴파일러·린터(`cargo clippy`, `swift build`, `tsc --noEmit`, `python3 -m py_compile`/`pyright`/`ruff`, `go vet`, `bash -n`/`shellcheck`)까지 함께 돌릴 때는 `--tools`를 붙인다.
2. 10개 카테고리 42개 실측 버그 패턴(오류 삼킴, 강제 unwrap/크래시, UTF-8/로케일, 비동기 블로킹, 타임아웃/읽기 상한, SQL/명령 주입/XSS/TLS, 파일시스템 무결성, FFI/누수, NaN/무의미 조건, 디버거 잔존·테스트 누락)을 비개발자도 이해할 수 있는 한국어 `이유:`·`조치:` 안내로 출력한다.
3. 기본값 `--fail-on none`은 리포트만 출력하고 종료 코드 0을 반환하며, 게이트로 쓰려면 `--fail-on p0|p1|p2`를 지정한다.
4. 3계층 버그 수정 완료 게이트(`[bug_fix_gate]`): 신뢰 설정 전용 `[bug_fix_gate]`(`enabled = true`, `fail_on = "p1"`, `max_retries = 2`, `.chain-home.toml` 격리)를 켜면 1계층 `Stop` 훅(미수정 diff 버그 및 일부 수정·보류 문구 차단, `max_retries` 1~3 상한), 2계층 쓰기 워커(`chain-home run --bug-gate p1` 및 자동 재시도, `HandoffReason::BugGateFailed`), 3계층 `check-automerge`(미수정 버그 수동 검토 승격)가 연동된다.

## 3.4 실증 게이트·Zero-Work 가드·블라인드 리뷰·스킬 위생

1. Zero-Work 가드: `chain-home run --gate`와 `fault-inject`, `bisect`에서 인식된 테스트 러너(`cargo test`, `pytest`, `swift test`, `go test`, `jest`, `vitest`, `npm test`, `pnpm test`, `unittest`, `gradlew test`)가 0건 테스트로 통과하면 `[ORCH-GATE-ZERO-WORK]`로 실패 처리하고 증명을 무효화한다(`unit=500 + doc-tests=0` 혼합 통과는 오탐하지 않음). 의도적 0건 허용은 `--allow-zero-work`로 명시한다.
2. 실증 회귀 도구: `chain-home fault-inject --cmd <CMD>`(CI 차단은 `--fail-on-survived`)로 격리 사본에서 변경 줄 변이 방어력을 측정하고, `chain-home bench-gate`로 교차 반복 ABBA 지연·최대 메모리 회귀를 점검하며, `chain-home bisect --good <REF> --bad <REF> --cmd <CMD>`로 라이브 작업트리를 건드리지 않고 프로브별 격리 worktree와 선형 first-parent 검증으로 fail-closed O(log N) 이분 탐색을 수행한다(exit 125 스킵, 행 회귀 시 `--timeout-is-bad`, `1..=1800s`).
3. 블라인드 교차 리뷰: `chain-home pipeline plan --blinded`는 구현자 식별자(`implementEngine`, `implementModel`)를 제외한 `blindedReviewerContext`와 함께 최대 2개 구현 슬롯 및 이종 벤더 블라인드 리뷰어 슬롯을 계획한다(자가 리뷰 금지, 최대 2라운드). `chain-home pipeline check --require-live-repro --unverified-findings <N>`은 실행 재현 없는 지적 사항이 남으면 `Halted`로 차단한다.
4. 판단 스킬과 스킬 위생: `chain-home scaffold --judgment-skills`로 `.agents/skills/{design-principles,project-goals,empirical-research}/SKILL.md`를 생성한다. `chain-home skill-audit .`(0토큰 리포트 전용, `garden` 통합)으로 스킬 비대화·산문 속 기계 규칙·중복 지침을 점검하고, `chain-home skill-eval --baseline <A> (--candidate <B> | --ablate-line <N>) --cases <JSON> [--dry-run]`으로 이종 벤더 블라인드 심사를 실행한다.

## 3.5 증거·서명·격리 강화

1. 장부 검증 파이프라인과 서명 승인: `chain-home pipeline check`는 `--impl-run-id`, `--audit-run-id`와 로컬 장부로 실제 이종 벤더 실행을 검증하며 클린 트리에서 `--base`가 없으면 fail-closed로 차단한다. 휴먼 게이트 승인은 워커 외부에서 `chain-home pipeline approve --gate <NAME>`으로 HMAC 서명 영수증을 발급한다.
2. 엄격 커버리지와 외부 서명 체크리스트: `chain-home static-audit`은 건너뛴 파일이나 바이너리가 있으면 기본 실패(명시 허용은 `--allow-skipped`)하며, `checklist` 상태 파일은 저장소 외부에 HMAC 서명되어 저장된다.
3. 도구 실행 및 훅 경계: `chain-home bug-check --tools`는 로컬 컴파일러·린터(`cargo clippy`, `swift build` 등)를 실행하므로 신뢰 저장소에서만 사용한다. `PreToolUse` 훅은 자가 승인(`pipeline approve`, `checklist --attest`), `apply_patch` 본문, MCP 경로, 끊어진 심볼릭 링크, 인라인 인터프리터와 동적·글롭 명령을 fail-closed로 차단한다.
