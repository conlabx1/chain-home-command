# Chain Home Command 4.2.1

Chain Home Command는 단일 Rust 실행 파일로 동작하는 멀티 모델 오케스트레이션 제어 및 검증 계층입니다. 신뢰 설정 전용 선언적 정책(`[policy]`), OS 커널 샌드박스(macOS Seatbelt, Linux `bwrap`), APFS CoW 워크스페이스 트랜잭션, HMAC-SHA256 서명 영수증, Unix 도메인 소켓(`ch.sock`) 제어 채널, 3계층 삭제 및 데이터셋 무결성 감시, 쿼터 및 페이스 기반 워커 배정, 멀티벤더 교차 감사 파이프라인, 0토큰 정적 감사와 리포트 전용 감사 엔진을 하나로 묶었습니다. 한 번 연결한 뒤 로컬 Web UI(`chain-home ui --open --watch`)를 켜두면 대부분 백그라운드에서 동작하며, 워커를 실행하기 전에 `chain-home policy show`로 실제 유효 권한부터 확인하는 것이 기본 사용 흐름입니다.

[English documentation](README.en.md)

![Chain Home Control 대시보드](assets/dashboard-preview.png)

## 한눈에 보기: 백그라운드 자동 vs Web UI 및 IPC 제어

### 켜두면 백그라운드에서 자동으로 돌아가는 것

- 보호 경로 및 셸 가드: `PreToolUse` 훅이 도구 이름 대소문자 및 `mcp__...__` 접두어 정규화(`powershell`/`pwsh`/`ctx_execute` 포함, 셸 계열 도구의 비문자열 명령 인자 fail-closed), `apply_patch`/`ApplyPatch` 본문 경로 추출, MCP 및 미등록 도구의 명령·경로 인자 검사(깊이 8 초과 fail-closed), Chain Home 자체 `config_dir`/`state_dir`/`receipt.key` 무조건 보호, 끊어진 심볼릭 링크 원본·대상 이중 추적을 수행해 보호 경로 쓰기, 직접 워커 CLI 실행, 자가 승인(`pipeline approve`, `record-worker`, `checklist --attest`, `checklist --record-pass`), 파괴적 셸 명령(`rm`, `truncate`, `rsync`, `curl -o/-O`, `wget`, `install`, `ln` 링크 원본 및 `-t`, `chmod`/`chown`/`chgrp` `-R`, `tar -x`, `unzip`, `find -delete`/`-exec`, `node`/`deno`/`bun`/`ruby`/`php`/`lua`/`awk` 인라인 쓰기·동적 대상 `analysis_incomplete`, 동적 명령명, `${VAR:-default}`/`${VAR:=default}`, 중괄호·범위 및 글롭 상위 디렉터리 삭제, `env -S` 및 묶음 단축 옵션 `env -iu`/`-iS`/`-iC`/`-P`/`-a`, `timeout -vk`, `sudo`/`doas`/`su -- ... -c`/`su --session-command`, `time -o`, `arch`/`script`/`builtin` 래퍼, 외부 `sh`/`bash`/`source`/`.` 스크립트, `xargs` 및 출력·실행 플래그가 붙은 `xargs git diff|log|show`, 8단계 초과 중첩 셸 및 분석 불완전 fail-closed)을 차단합니다. `PreToolUse`·`Stop`과 `bug_fix_gate`·`deletion_watch`의 내부 상태 및 감사 로그 쓰기 오류는 `deny`/`ask`/`block` 판정을 삼키지 않고 경고만 남기며, 읽기 전용 상태 디렉터리에서 `stop_hook_active`를 존중해 무한 재시도 루프를 방지합니다. macOS와 Windows에서 유니코드 NFC 및 대소문자 폴딩을 통일하고 Bash/Zsh ANSI-C 인용(`$'...'`, `$"..."`)을 디코딩합니다.
- 3계층 삭제 및 데이터셋 무결성 감시(`[deletion_watch]`, `[deletion_watch.dataset]`): `PreToolUse`(셸, 스크립트, Git, DB, HTTP, MCP, 대량 덮어쓰기 사전 제어), `PostToolUse`(작업트리와 커밋 간 은밀 삭제, 심볼릭 링크 및 타입 교체, JSON, JSONL, CSV, TSV, SQLite `-wal`/`-shm`/`-journal`, XLSX의 행, 시트, 컬럼, 필드 축소 감지; Unix `inode`+`ctime` 기반 O(1) 스킵 키로 `mtime` 복원 우회 차단), `Stop`(미보고 삭제 및 데이터셋 누락 차단)을 수행합니다.
- 3계층 버그 수정 완료 게이트(`[bug_fix_gate]`): 신뢰 설정 전용 `[bug_fix_gate]`(비신뢰 `.chain-home.toml` 격리)를 켜면 `Stop` 훅(미수정 diff 버그 패턴 및 일부 수정/보류 응답 차단, `max_retries` 1~3 상한; `permission_mode`/`permissionMode`가 `plan`인 읽기 전용 감사 워커는 최종 보고서 덮어쓰기를 막기 위해 자동 제외), 쓰기 워커(`chain-home run --bug-gate none|p0|p1|p2` 자동 재시도 및 에스컬레이션), `check-automerge`(미수정 버그 수동 검토 승격) 3계층이 동작합니다.
- `[policy]` 설정은 신뢰할 수 있는 사용자 설정에서만 읽습니다. 기본값 `sandbox_mode = "auto"`는 macOS Seatbelt 또는 Linux `bwrap`으로 격리를 시도하며, `$HOME` 읽기 허용 목록(작업 디렉터리·도구 체인·해당 프로바이더 자격증명만 허용)과 IPC 소켓(`ch.sock`, `docker.sock`, `SSH_AUTH_SOCK`) 차단을 기본 적용합니다(`allow_loopback = false`). 샌드박스는 `state_dir`의 `leaf-tokens`, `run`, `ui.token`과 활성 프로바이더의 세션 이력 읽기도 차단합니다. macOS Seatbelt는 `network = true`일 때도 커널 수준에서 `localhost:*` 루프백을 차단하고 `com.apple.authd`와 `com.apple.security.agent` 조회를 막아 Keychain 팝업을 억제합니다. Linux `bwrap`은 `network = false`(`untrusted` 및 검증 게이트 기본값)일 때 `--unshare-net`으로 전체 네트워크를 격리하고, `network = true`일 때는 UI 세션 쿠키 인증과 IPC 소켓 오버레이에 의존합니다. 기본 모드에서 `readonly`와 `security`는 외부 네트워크 접근을 허용하고 `untrusted`는 `network = false`를 유지한 채 OS 샌드박스를 사용할 수 없으면 차단합니다. 검증 게이트도 전용 `0o700` `TMPDIR`과 샌드박스 안에서 실행되며(`workflow.gate_network = false`, `workflow.gate_allow_loopback = false` 기본), 단독 `chain-home preflight` 프로브도 `sandbox_mode`를 따르고 과거 쓰기 무변경률이 높으면 `[ORCH-NO-CHANGE-HINT]`를 출력합니다. Windows에서는 경고 후 격리 없이 실행하므로 격리가 필수라면 `--sandbox enforce`로 실행을 차단하세요. 작업 트랜잭션은 기본적으로 꺼져 있습니다(`tx_mode = "off"`).
- 엄격한 TOML 설정 파싱과 기본 TTL: 주요 설정 구조체에 `deny_unknown_fields`를 적용해 오타나 미지원 키가 있으면 fail-closed로 거부합니다. `leaf-token`은 기본 4시간 TTL을, `quota set` 수동 한도는 `--until` 생략 시 기본 24시간 TTL을 적용합니다.
- HMAC-SHA256 서명 영수증과 신뢰 검증 증명: 외부 암호 크레이트 추가 없이 `sha2`와 `subtle`로 영수증(`receipt.key` `0o600`, `combined_protected_paths` 무조건 차단, `CHAIN_HOME_RECEIPT_KEY` 환경 제거)을 서명합니다. 신뢰 설정의 `verify_cmd` 실행만 공식 증명(`OFFICIAL`)으로 기록하고 임의 `--gate`는 참고(`ADVISORY`)로 구분하며, 하위 `.gitignore`/`.gitattributes` 규칙과 `160000` 서브모듈 상태 검증, `--clean-verify` 격리 체크아웃 검증을 지원합니다.
- 경로 소유권과 비신뢰 인계 격리: `allocate --reserve --path <dir>`로 상하위 디렉터리 중복 예약을 사전 거부하고, `run --allowed-path <dir>` 위반은 게이트 실행 전에 막고 패치를 `scope-patches/`에 보존한 채 `SCOPE_VIOLATION`으로 중단합니다. `run --untrusted`는 `--isolated` 또는 `CHAIN_HOME_ISOLATED=1` 없이 쓰기와 게이트 실행을 차단하며 인계 번들에서 비신뢰 원문과 경로명을 불투명 해시 라벨로 대체합니다.
- 한도 및 페이스 기반 라우팅과 워크플로 하네스: 4개 풀(`openai`, `agy-gemini`, `agy-3p`, `anthropic`)과 별도 풀(`anthropic-mythos`, 화면 표기 Fable/Mythos)의 잔여량, 소진 페이스, 가동 워커와 예약을 반영해 엔진을 고릅니다. `preflight`, Turn-0 스냅샷, `--gate`/`--gate-retries`/`--escalate`, 증거 중심 `handoff`, Claude 메인 세션과 Codex rollout 강등 감지, 공회전 감시(`watch` 및 Claude `subagents/workflows/` 추적)가 함께 동작합니다.
- 멀티벤더 파이프라인과 0토큰 감사: `pipeline plan|check|approve`가 HMAC 서명된 `ledger.jsonl` 완료 이벤트(`record-worker` 미서명 이벤트 거부)와 `tree_hash`/`mode`/`model-family` 바인딩 기반 이종 벤더 교차 감사(`--impl-run-id`, `--audit-run-id`), 서명된 휴먼 게이트 승인(`pipeline approve`), 자동 merge-base 추적 및 클린 트리 `--base` 누락 fail-closed, 연속 무진전 라운드 정지(`max_empty_rounds = 2`), 기본 서명 공식 증명 요구(명시 해제는 `--allow-unattested`), 서명된 `MergeReceipt` 발급을 처리합니다. `static-audit`은 건너뛴 파일이나 바이너리가 있으면 기본으로 실패(fail-closed, 명시 해제는 `--allow-skipped`)하고 `--cached` 실행 시 부분 스테이징 커밋을 위해 `GIT_INDEX_FILE`을 보존하며, `checklist` 상태 파일은 저장소 외부에 HMAC 서명되어 저장됩니다. `--pre-commit` 훅은 커밋마다 `static-audit --cached .`를 모델 호출 없이 실행합니다. `cargo test`에는 시드 재현 결정론적 속성 및 변이 퍼징 테스트(`CHAIN_HOME_PROP_SEED`, `CHAIN_HOME_PROP_CASES`)가 포함됩니다.
- `POST /api/controls`는 macOS 승인 창에서 확인한 모델 프리셋과 쿼터 조회 설정만 저장합니다. 보안 정책과 보호 경로는 수정할 수 없습니다. 심볼릭 링크를 거부하고 변경 전 백업과 실패 시 롤백을 지원합니다. 다른 OS에서는 승인 요청에 `501`을 반환합니다.
- `prompt_guard`는 원문과 NFKC 정규화 후 ASCII 제어 문자(`\0`, `\x1b` 등)·보이지 않는 문자·확장 Unicode `Cf` 서식 문자를 제거한 텍스트를 모두 대상으로 JSON 키와 값을 검사하고 탐지 결과를 합칩니다. 검사 대상 합계가 1 MiB(`1,048,576`바이트)를 넘으면 fail-closed로 차단합니다. `policy.repo_model_rules`는 `deny_unknown_fields`를 적용하고 `git remote get-url --all`(`insteadOf`/`pushInsteadOf` 확장 포함)로 얻은 원격 주소의 `owner/repo`를 함께 대조하며, 유효하지 않은 규칙이나 실제 원격 조회 오류가 있으면 설정/실행을 거부합니다. Cursor 초기화는 lite와 full 모두 잠금을 사용합니다.

### Web UI 버튼과 Unix 소켓 제어 채널

- 세션 모드 토글: `Claude UltraCode`와 `GPT Persistent`를 원클릭으로 ON/OFF합니다. 설정은 `~/.config/chain-home/modes.json`에 영구 저장되고 `~/.claude/settings.json`과 `~/.codex/config.toml`에 동기화되며 끄면 이전 값을 복원합니다.
- 임시 부스트와 원클릭 연장: 2시간, 4시간, 8시간 단위로 풀의 `집중 투입`이나 엔진 이름을 눌러 라우팅 가점과 슬롯 목표를 올립니다. 활성 부스트는 해제하고 다시 넣지 않아도 `+2시간`, `+4시간`, `+8시간` 개별 버튼과 `전체 +N시간` 버튼으로 바로 연장할 수 있습니다.
- 강제 기상과 새로고침: 공회전 배지가 붙은 세션의 `강제기상` 버튼은 즉시 중단 신호(`interrupt = true`)로 기상을 요청하고 전달 결과를 안내하며, 3초 자동 갱신 중에도 수동 새로고침을 예약할 수 있습니다. 경보(대기 중, 오래된 조회, 잔여 20% 이하, 공회전, 에스컬레이션)가 뜨면 정상 풀의 시각 비중을 낮춰 경보 대상을 강조하고, 모드, 부스트, 강제기상 처리 직후 3초 확인 알림을 표시합니다.
- 운영 설정 제어(`POST /api/controls`): macOS 네이티브 확인 창 승인 후 `claude-opus` 프리셋 전환(`claude-opus-5-6`/`claude-opus-5-5`, 선택적 `claude-opus-api` 및 `settings.json` 동기화)과 `[quota]` 프로브 토글만 허용합니다. 승인 성공 후 10초, 거부 또는 시간 초과 후 30초 쿨다운(`429`), 승인 전과 잠금 획득 후 SHA-256 대조(`409 Conflict`), 심볼릭 링크 거부 및 구조적 불변성 검증, 비-macOS `501`을 적용합니다.
- 엔진·티어 현황 화면: 미설정·미가용 구형 내장 엔진을 제외하고 티어 없는 설정 폴백 엔진을 `폴백`으로 표기하며, 반응형 2열 `.tier-row` 그리드로 가로 넘침을 방지합니다.
- UI 세션 쿠키 인증과 잠금 해제: TCP 제어 POST에는 `HttpOnly; SameSite=Strict` 세션 쿠키(`chain_home_session`)와 실행별 `X-Chain-Home-Token`이 모두 필요합니다. `chain-home ui --open`은 URL 프래그먼트 `/#bootstrap=<nonce>`에 60초간 유효한 일회용 nonce를 담습니다. `GET /`의 `<meta name="chain-home-token">` 값은 비어 있습니다. 대시보드는 `POST /api/unlock`으로 nonce를 교환해 세션 쿠키를 설정하고, 응답의 토큰을 해당 출처의 `sessionStorage`에 저장합니다. 직접 브라우저로 연 경우에는 상단의 `제어 잠금 해제` 버튼(`POST /api/unlock`, macOS 승인 창 또는 부트스트랩 토큰 파일)으로 잠금을 해제할 수 있으며, 원클릭 `macos_approval` 잠금 해제는 6~12자 확인 코드 대조와 `/api/controls`와 분리된 지수 거부 쿨다운(30초~300초)을 적용합니다. Unix에서는 권한 `0700`인 디렉터리에 `0600` 소켓 `ch.sock`을 열며 다중 사용자 호스트에서는 `chain-home ui --no-tcp`로 소켓만 사용할 수 있습니다.

## 3단계 빠른 시작

### 1. 설치

Git을 준비한 뒤 아래 방법 중 하나로 `chain-home` 단일 실행 파일을 설치하세요.

| 환경 | 설치 방법 |
| --- | --- |
| macOS, GNU/Linux | `bash install.sh`를 실행하고 `$HOME/.local/bin`을 `PATH`에 추가합니다. `gh`가 있으면 `gh attestation verify`로 출처 증명을 자동 검증합니다(`--require-attestation`으로 필수 강제). 버전 지정: `bash install.sh --version 4.2.1 --prefix "$HOME/bin"` |
| Windows x64 | PowerShell에서 `.\install.ps1`을 실행합니다. `gh`가 있으면 `gh attestation verify`를 자동 검증합니다(`-RequireAttestation`으로 필수 강제). 버전 지정: `.\install.ps1 -Version 4.2.1` |
| Rust 1.89+ | `cargo install --locked --git https://github.com/conlabx1/chain-home-command` |
| 직접 설치 | [GitHub Releases](https://github.com/conlabx1/chain-home-command/releases)에서 OS와 CPU에 맞는 압축 파일을 받아 `SHA256SUMS.txt`로 SHA-256을 확인한 뒤 `PATH`에 둡니다. |

### 2. 저장소와 호스트 연결 (최초 1회)

```sh
chain-home init --mode full --host all
chain-home init --pre-commit
```

0토큰 정적 감사와 스킬, 검증 템플릿만 쓰려면 `chain-home init`(`lite` 모드)을 실행합니다. 기본 자동 감지는 Git 추적 파일 30개부터 켜지므로 더 작은 저장소에서는 루트에 `touch .chain-home`을 두세요.

### 3. Web UI 실행 및 실제 정책 확인

```sh
chain-home ui --open --watch
chain-home policy show --tier fast --mode write
chain-home sandbox check
chain-home static-audit .
```

기본 포트 7420이 사용 중이면 `--port 0`을 붙이고, 다중 사용자 Unix 호스트에서 TCP 루프백을 끄려면 `chain-home ui --no-tcp`를 사용하세요. Windows는 OS 샌드박스를 지원하지 않으며, `fs_write`와 `network` 제한은 샌드박스, 트랜잭션, 파이프라인을 켰을 때만 강제됩니다. 격리 강제를 기대하기 전에 `chain-home policy show`로 실제 유효 권한과 `sandboxMode`/`txMode` 값을 먼저 확인하세요.

### 셸 함수와 반복문으로 전달한 경로

`PreToolUse`는 함수를 정의할 때 본문을 저장하고 호출 시 `$1`, `$2`, `"$@"` 등을 인자에 연결합니다. `local`, `declare`, `typeset`, `readonly`, `export`와 단순 `dirname`, `mktemp` 결과를 추적합니다. 함수는 최대 4단계와 전체 32회, `for … in …`은 최대 4단계와 반복문당 32개 항목까지 검사합니다. 이 범위를 넘는 동작이나 동적으로 생성한 명령에는 탐지 한계가 있습니다.

macOS `open -a`로 지정한 앱과 위치 인자, `launchctl bootout` 등 변경 명령의 경로가 `protected_paths`에 해당하면 쓰기로 판정합니다. 보호 범위 밖의 `open README.md`와 조회 명령인 `launchctl print`, `launchctl list`는 쓰기로 기록하지 않습니다.

## SLSA Attestation으로 기존 플러그인 자동 업데이트

macOS와 GNU/Linux의 arm64 및 x86_64에서 [업데이터](scripts/chain-home-updater.sh)를 실행하면 최신 정식 릴리스를 한 번 확인합니다. 기존 `~/.gemini/config/plugins/chain-home/bin/chain-home-guard`, Git, Python 3, [출처 증명 검증을 지원하는 GitHub CLI](https://cli.github.com/manual/gh_attestation_verify)가 필요합니다. 스크립트는 예약 작업을 등록하지 않습니다.

1. 먼저 저장소 루트에서 `scripts/chain-home-updater.sh --dry-run`을 실행합니다. 더 높은 `vX.Y.Z` 버전이 있으면 설치 직전까지 검증합니다. 같거나 낮으면 `Up to date`로 종료합니다.
2. 검증 후 `scripts/chain-home-updater.sh`를 실행합니다. 플러그인과 호스트 스킬을 백업한 뒤 파일별로 원자적으로 교체하고 설치된 실행 파일의 버전과 `--self-test`를 다시 확인합니다.
3. 문제가 생기면 `~/.config/chain-home/logs/updater.log`에서 실패 단계와 `ROLLED BACK` 또는 `ROLLBACK INCOMPLETE`를 확인합니다. 백업은 `~/.config/chain-home/backups/plugin-pre-<버전>-<시각>`에 남습니다. 복구가 끝나지 않았으면 백업과 `host-skills.tsv`에서 기존 파일의 존재 여부부터 확인합니다.

업데이터는 `SHA256SUMS.txt`, 플랫폼 압축 파일, `chain-home-plugin-assets.tar.gz`, 압축을 푼 `chain-home` 모두에 대해 `gh attestation verify`를 실행합니다. 저장소, 서명 워크플로, 태그가 일치해야 하며 자체 호스팅 러너의 증명은 거부합니다. 두 압축 파일의 SHA256, 허용 파일 목록, 매니페스트와 실행 파일의 버전, 자체 시험 중 하나라도 실패하면 설치를 중단합니다.

교체 대상은 `bin/chain-home-guard`와 플러그인 묶음 안의 `plugin.json`, `skills/orchestrate/SKILL.md`, `skills/launch-checklist/SKILL.md`, `agents/diff-auditor.md`입니다. 기존 훅, 규칙, 프로젝트 설정, 스크립트, 보안 감사 에이전트는 유지합니다. 이미 있는 `.claude/skills`, `.codex/skills`, `.agents/skills`, `.hermes/skills/software-development` 아래에는 두 스킬을 동기화합니다.

설치 후 `agy`가 있으면 플러그인을 검증합니다. macOS에서는 `com.chainhome.ui`를 재시작하고 기본 주소 `http://127.0.0.1:47821`의 `/health`와 `/api/snapshot` 버전을 확인합니다. 다른 포트는 `--ui-url`로 지정합니다. 관리되는 UI가 없는 설치는 `--skip-ui-restart`를 사용합니다. `--skip-agy-validate`는 플러그인 검증만 생략합니다. 나머지 경로와 저장소 옵션은 `--help`에서 확인할 수 있습니다.

## CLI 명령 지도

`chain-home --help`에 표시되는 공개 최상위 명령은 24개입니다. 도움말과 별칭, 내부 훅은 집계에서 제외했습니다. v4.2.0에서는 선택형 리포트 전용·삭제·데이터셋 감사 명령 7개를 기능 손실 없이 `chain-home audit <all|history|slop|tests|skills|deletions|dataset>` 아래로 통합하고 기존 명령명(`garden`, `audit-history`, `slop-audit`, `test-audit`, `skill-audit`, `deletion-audit`, `dataset-diff`)은 숨김 호환 별칭으로 유지했습니다. v4.0.0에서는 미사용 독립 모듈 9개(공개 명령 8개와 `http_api`/`ureq`, `run --apply-patch`)를 제거해 직접 Rust 의존성 13개, 번들 규칙·스킬 `audit skills .` 지적 0건(`findings=0`)으로 경량화했습니다. 워커는 CLI 엔진으로 실행합니다.

### 실행, 배정, 관제

| 명령 | 용도 |
| --- | --- |
| `chain-home run` | `--tier` 또는 `--engine`, `--mode`, `--workdir`, `--prompt`/`--prompt-file`로 워커를 실행합니다. `--sandbox`, `--tx`, `--allowed-path`, `--gate`, `--allow-zero-work`, `--bug-gate`, `--clean-verify`, `--untrusted`, `--isolated`를 지원합니다. |
| `chain-home preflight` | `sandbox_mode`를 적용해 작업 디렉터리와 엔진 바이너리 상태를 사전 점검하고 Turn-0 스냅샷 및 해당 시 `[ORCH-NO-CHANGE-HINT]`를 출력합니다. |
| `chain-home handoff [RUN_ID]` | 저장된 증거 중심 인계 번들을 조회합니다(생략 시 최신 실행). |
| `chain-home allocate` | 잔여 한도, 페이스, 가동 워커, 예약을 반영해 병렬 작업을 배정하고 `--reserve --path <dir>`로 예약합니다. |
| `chain-home ui` (별칭 `dashboard`) | 로컬 Web UI와 Unix 소켓(`ch.sock`) 제어 채널을 열거나 `--json`/`--snapshot <FILE>`로 내보냅니다. |
| `chain-home watch` | CLI 워커와 Orca 세션의 공회전을 감지하고 `--wake`로 단계별 기상을 요청합니다. |
| `chain-home engines` | 등록된 CLI 엔진의 모델, 등급, 풀, 잔여율, 대기 여부, 별칭, 폴백을 확인합니다. |
| `chain-home quota` | 풀별 잔여 한도, 리셋 시각, 소진 페이스 조회와 `set`, `clear`, `boost`(`--extend`)를 수행합니다. |
| `chain-home modes` | `Claude UltraCode`와 `GPT Persistent` 모드를 조회, 전환, 전역 동기화(`--sync`)합니다. |
| `chain-home status` | 로컬 장부의 실행 통계, 무변경률, 강등, 삭제 가드, 공회전 및 최근 이벤트를 조회합니다. |
| `chain-home report` | 경로, 코드, ID를 제외한 최근 30일 익명 리포트를 `markdown`/`text`/`json`으로 출력합니다. |

### 정책, 격리, 서명, 파이프라인

| 명령 | 용도 |
| --- | --- |
| `chain-home policy show` | 신뢰 설정 `[policy]`의 등급, 모드, 비신뢰 유효 권한과 `sandboxMode`/`txMode`, `policy.repo_model_rules` 및 `prompt_guard` 적용 상태를 확인합니다. |
| `chain-home sandbox check` | macOS Seatbelt / Linux `bwrap` 지원 여부와 생성 프로파일(`--print-profile`)을 점검합니다. |
| `chain-home receipt key-id` | 서명 키 식별자(`keyId`)만 출력합니다(키 원문 미노출). |
| `chain-home receipt verify <FILE>` | HMAC-SHA256 서명 영수증과 `VerificationAttestation` 무결성을 검증합니다. |
| `chain-home pipeline plan` | 이종 벤더 구현/감사 페어(`--blinded`로 최대 2 구현 슬롯 + 2 블라인드 리뷰어 슬롯), 제외 풀, 휴먼 게이트, `max_empty_rounds` 계획을 계산합니다. |
| `chain-home pipeline check` | 장부 기반 이종 벤더 실행 검증(`--impl-run-id`, `--audit-run-id`), 자동 merge-base 및 클린 트리 fail-closed, 서명 증명, 형식 검증, 실행 재현(`--require-live-repro`), 서명된 휴먼 게이트를 판정하고 `MergeReceipt`를 발급합니다. |
| `chain-home pipeline approve` | 워커 외부에서 휴먼 게이트(`delete`, `billing`, `auth`, `migrations`, `close`)에 대한 HMAC 서명 승인 영수증을 발급합니다. |

### 정적 감사, 데이터셋 감시, 리포트 전용 감사

| 명령 | 용도 |
| --- | --- |
| `chain-home static-audit [PATH]` | 모델 호출 없이(0토큰) Git 변경분의 6종 기본 규칙과 사용자 정의 정규식을 검사합니다. 건너뛴 파일이나 바이너리가 있으면 기본 fail-closed(`--allow-skipped`로 명시 허용). |
| `chain-home check-automerge [PATH]` (별칭 `automerge`) | 정적 감사, 자동 merge-base 및 클린 트리 fail-closed, 변경 규모, 위험 경로, 보호 경로, 대량 삭제를 묶어 수동 검토 여부를 판정합니다. |
| `chain-home checklist` | 50개 출시 체크리스트 항목 중 해당 항목과 28개 정적 검사를 실행하며 저장소 외부에 HMAC 서명된 상태를 보관합니다. |
| `chain-home verify [PATH]` | 저장소의 TLA+, Kani, Lean 4 명세를 탐색해 설치된 형식 검증 도구를 실행합니다. |
| `chain-home bug-check [PATH]` | 10개 카테고리 42개 실측 버그 패턴과 언어별 네이티브 도구(`--tools`, 빌드 스크립트나 린터가 실행되므로 신뢰 저장소에서만 사용)를 실행해 비개발자 친화 한국어 이유와 조치를 출력합니다(리포트 전용). |
| `chain-home audit <all\|history\|slop\|tests\|skills\|deletions\|dataset>` | 선택형 리포트 전용·삭제·데이터셋 감사 7종을 기능 손실 없이 통합 실행합니다(`all` 별칭 `garden`, `history`, `slop`, `tests`, `skills`, `deletions`, `dataset`). `all`/`history`/`slop`/`tests`/`skills`는 리포트 전용이며 `dataset`은 종료 코드 0/1/2를 그대로 반환합니다. 기존 단독 명령명은 숨김 호환 별칭으로 유지됩니다. |

### 설치 및 진단

| 명령 | 용도 |
| --- | --- |
| `chain-home init` | 저장소와 호스트(Claude, Antigravity, Codex, Cursor `--host cursor`)에 스킬, 훅, 검증 템플릿, `--pre-commit`, `--provider-neutral`을 설치합니다(`init --host cursor`는 Cursor 훅과 스킬을 명시적으로 설치하며 `Mode::Lite`/`--mode lite`는 훅을 건너뜁니다). 주요 명령의 `--help`에는 바로 실행할 수 있는 사용 예시가 포함됩니다. |
| `chain-home scaffold [DIR]` | `docs/verification/` 검증 표준 템플릿 5종 또는 `--judgment-skills` 핵심 판단 스킬 3종을 생성합니다. |
| `chain-home check [PATH]` | 지정한 경로에 가드가 적용되는지와 판정 이유를 확인합니다. |
| `chain-home --self-test` | 임시 저장소에서 기본/엄격 모드, 감사, 라우팅, 정책/서명/IPC/샌드박스/파이프라인/감사를 자체 점검합니다. |

## 알아둘 한계

- Chain Home의 보안 경계는 의도적으로 단일 OS 사용자로 제한됩니다. `$HOME` 밖의 읽기, 인증 없는 로컬 `GET /api/snapshot`, `network = true`일 때 Linux `bwrap`의 루프백, 샌드박스 밖의 동일 사용자 프로세스까지 격리하려면 별도 OS 사용자나 컨테이너를 사용하세요.
- Windows 샌드박스 미지원 및 프로세스 트리 종료 한계: OS 커널 샌드박스는 macOS Seatbelt와 Linux `bwrap`만 지원합니다. Windows는 미지원(`unavailable`)으로 판정되므로 `--sandbox enforce`는 즉시 실패(fail-closed)하고 `--sandbox auto`는 경고 후 비격리 상태로 실행됩니다. 또한 이 크레이트는 `unsafe` Win32 FFI를 사용하지 않아 Windows에서 Win32 Job Object 할당 없이 `taskkill /T`로 프로세스 트리를 최선 노력 종료하며, 트리에서 분리된 잔류 하위 프로세스는 파이프 드레인 대기 상한으로 제한합니다.
- `[policy]` 강제 범위: 기본 설정은 `sandbox_mode = "auto"`, `tx_mode = "off"`입니다. `fs_write`, `network`, `max_deletions`, `require_human_gate` 제한은 샌드박스, 트랜잭션, `pipeline check`를 켰을 때만 강제됩니다. `shell`과 `dataset_mutate`는 선언적 메타데이터이며 데이터셋 변경은 `[deletion_watch.dataset]`이 감시합니다. 실행 전 `chain-home policy show`로 실제 유효 권한부터 확인하세요.
- `WorkspaceTx` 연동 워크트리 거부: 트랜잭션 모드는 단독 `.git` 디렉터리만 허용합니다. `git worktree`로 연결된 작업트리는 `.git`이 포인터 파일이라 클론 안의 `git` 명령이 원본 공유 `.git`을 건드릴 수 있으므로 거부합니다(`--tx enforce`는 즉시 실패, `--tx auto`는 `[ORCH-TX] fallback=in_place` 경고 후 제자리 실행). 여러 워크트리로 병렬 실행하는 구성이면 켜기 전에 확인하세요.
- HMAC-SHA256 영수증과 단일 OS 사용자 승인 경계: 영수증 서명은 대칭키 기반이며 `pipeline approve`, `checklist --attest`, `checklist --record-pass`는 활성/리프 워커와 셸 자가 승인을 차단하지만, 워커 환경·샌드박스 밖에서 동일 OS 사용자로 실행되는 프로세스는 여전히 `receipt.key` 접근 권한을 공유합니다. 외부 제3자용 부인방지 증명이 아닌, 샌드박스로 키 접근을 막은 상태에서 로컬 변조와 워커 자가 승인을 방지하는 용도로 사용하세요.
- `bug_fix_gate`의 `plan` 모드 읽기 전용 감사 예외: `Stop` 페이로드의 `permission_mode`/`permissionMode`가 `plan`(대소문자 무시)이면 `claude --permission-mode plan`이나 `claude-mythos --mode readonly` 같은 읽기 전용 감사 워커의 최종 감사 보고서가 덮어쓰이지 않도록 `bug_fix_gate` 검사를 건너뜁니다.
- 정적 셸 가드의 경계: `PreToolUse` 보호 경로 셸 가드는 `node`/`ruby`/`php`/`lua`/`awk` 인라인 스크립트, 동적 명령명, 중괄호 및 글롭 상위 경로, 8단계 초과 중첩 셸까지 정적으로 fail-closed 검사하지만 OS 샌드박스를 대체하지는 않습니다. 강한 격리가 필요하면 macOS/Linux에서 `--sandbox enforce`(강화된 Seatbelt/`bwrap`, 정화된 환경 및 PATH)와 OS 권한 분리를 함께 사용하세요.
- `bug-check --tools` 실행 범위: `--tools` 옵션은 저장소 언어에 따라 `cargo clippy`, `swift build`, `tsc`, `eslint` 등 로컬 컴파일러와 린터를 호출하므로, 빌드 스크립트나 플러그인 코드를 실행할 수 있는 비신뢰 저장소에서는 `--tools` 없이 0토큰 정적 패턴만 실행하세요.
- 0토큰 및 리포트 전용 감사 범위: `static-audit`은 전체 AST 파싱이 아닌 정규식 및 문자열 기반 1차 검사이며 바이너리, 512 KiB 초과 파일, 서브모듈, 병합 충돌, 읽기 불가 파일은 건너뛰고 `scanned_files`, `skipped_files`, `skip_reasons`, `coverage_complete`로 노출하며, 건너뛴 파일이 있으면 기본으로 fail-closed 처리합니다(`--allow-skipped`로 명시 허용). `audit history`, `audit slop`, `audit tests`는 대상 파일을 수정하거나 삭제하지 않는 리포트 전용이며, `audit history`는 `ledger.jsonl`과 `deletion-audit.jsonl`만 조회해 Claude 세션 이력과 프로젝트 메모리를 제외합니다(기존 `audit-history`, `slop-audit`, `test-audit` 명령명은 숨김 호환 별칭으로 유지).
- 형식 검증 범위: TLA+ 모델(`RunnerGuard`, `TxPipelineGuard`)은 프로토콜 상태 머신을, Kani는 `src/contracts.rs`의 순수 결정 함수를 검증합니다. 임의의 운영체제 런타임이나 하위 프로세스 동작 전체를 자동 증명하지는 않습니다.
- 휴리스틱 추정치와 비안전 증명: `checklist`의 토큰 절감 수치는 고정 기준선 `22,500`토큰 대비 휴리스틱 추정치이며 실측 절감값이 아닙니다. `check-automerge`의 `ELIGIBLE`도 정적 규모 및 위험 규칙 통과만 뜻하며 테스트 통과나 안전 증명이 아닙니다.
- 의도적으로 채택하지 않은 패턴: Cursor 생태계 패턴 중 `continual-learning`은 Chain Home의 Claude 세션 이력 및 프로젝트 메모리 비활성 규칙(`autoMemoryEnabled: false`, `--no-session-persistence`)과 충돌해 제외했고, 무한 반복형 `ralph-loop` 대신 상한이 고정된 유계 재시도(`--gate-retries`, `max_retries`, `max_empty_rounds = 2`)를 유지합니다.

## 상세 레퍼런스

<details>
<summary>1. 설치 세부 옵션, 호스트별 연결(Claude, Antigravity, Codex, Cursor), GitHub Actions</summary>

두 설치 스크립트는 기본으로 최신 릴리스를 받아 SHA-256을 확인합니다. macOS와 GNU/Linux에서는 `CHAIN_HOME_INSTALL_DIR`로 설치 경로를 바꿀 수 있고, Windows 설치기는 `$env:LOCALAPPDATA\ChainHome\bin`을 현재 세션과 사용자 `PATH`에 추가합니다.

빌드 출처 증명(provenance)이 포함된 릴리스에서는 선택적으로 `gh attestation verify`로 압축 파일과 설치된 실행 파일을 검증할 수 있습니다.

```sh
gh attestation verify chain-home-<target>.tar.gz --repo conlabx1/chain-home-command
gh attestation verify "$(command -v chain-home)" --repo conlabx1/chain-home-command
```

업그레이드 뒤 `chain-home init --mode full`을 다시 실행하면 선택한 호스트의 훅 실행 파일이 자동 갱신되며 내용이 같은 파일은 유지합니다.

호스트별 연결 예시:

```sh
# A. 0토큰 검사, 스킬, 템플릿만 설치 (lite)
chain-home init
chain-home static-audit .

# B. Claude Code (기존 설정 보존, PreToolUse 및 SessionStart 병합)
chain-home init --mode full --host claude --dry-run
chain-home init --mode full --host claude
chain-home check .

# C. Antigravity 플러그인 (PreToolUse 설치, agy usage 조회 허용)
chain-home init --mode full --host antigravity
chain-home check .

# D. Codex (AGENTS.md 규칙 병합, .chain-home.toml, 커밋 전 정적 감사)
chain-home init --mode full --host codex
chain-home init --pre-commit --dry-run
chain-home init --pre-commit

# E. Cursor (Cursor 훅·스킬 명시 설치; --mode lite는 훅 생략)
chain-home init --mode full --host cursor
chain-home preflight --tier fast --workdir . --json
```

주요 하위 명령은 `chain-home <명령> --help`에서 실행 예시를 확인할 수 있습니다.

`init --mode full`이 Claude에 병합하는 기본 훅은 `PreToolUse`와 `SessionStart`이며 Antigravity에는 `PreToolUse`와 `Stop`을 설치합니다. 3계층 삭제 감시나 Claude 종료 검증을 쓰려면 호스트 설정에서 필요한 `PostToolUse`와 `Stop` 이벤트에 각각 `chain-home hook PostToolUse`, `chain-home hook Stop`을 연결하세요(Antigravity에서 `PostToolUse` 삭제 감시가 필요한 경우에도 별도 연결). `--pre-commit`은 기존 사용자 훅을 보존하므로 기존 훅에 직접 연결할 때는 `chain-home static-audit --cached . || exit $?`를 추가합니다.

`main` 대상 PR을 검사하는 GitHub Actions 예시입니다.

```yaml
on:
  pull_request:
    branches: [main]
jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v7
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          fetch-depth: 0
          persist-credentials: false
      - run: cargo install --locked --git https://github.com/conlabx1/chain-home-command
      - run: chain-home static-audit --base origin/main
```

</details>

<details>
<summary>2. 선언적 정책([policy]), OS 샌드박스, CoW 트랜잭션, 서명 영수증</summary>

`[policy]`는 사용자 `config.toml` 또는 `local.toml`에서만 읽는 신뢰 전용 설정입니다. 비신뢰 저장소의 `.chain-home.toml`로는 완화하거나 확장할 수 없습니다. `readonly`와 `untrusted` 상한은 항상 fail-closed 교집합으로 계산하며, 저장소별 모델 허용·제한 규칙(`policy.repo_model_rules`)과 프롬프트 비밀·카드 유출 가드(`prompt_guard`: 비밀값 정규식, IIN/BIN 검증 Luhn 카드 번호, `extra_patterns` 검사; 일반 프롬프트 인젝션 방어 아님)도 신뢰 설정 경계 안에서 적용됩니다.

```toml
[policy]
sandbox_mode = "auto" # off | auto | enforce
tx_mode = "off"       # off | auto | enforce
require_signed_receipts = false
max_empty_rounds = 2

[policy.capabilities.fast]
fs_write = true
network = true
shell = true
dataset_mutate = false
max_deletions = 3
require_human_gate = ["delete", "billing", "auth", "migrations", "close"]
```

역량 필드별 실제 강제 지점:

| 필드 | 실제 강제 수단 | 비활성 시 동작 |
| --- | --- | --- |
| `fs_write` | `--sandbox` / `sandbox_mode` (macOS Seatbelt, Linux `bwrap`) | OS 쓰기 제한 미적용 |
| `network` | `--sandbox` / `sandbox_mode` (Seatbelt outbound deny, `bwrap --unshare-net`) | OS 네트워크 제한 미적용 |
| `max_deletions` | `--tx` / `tx_mode` (`WorkspaceTx` 커밋 전 검증) | 기존 `[deletion_guard]` 기준만 적용 |
| `require_human_gate` | `chain-home pipeline check` | 휴먼 게이트 미검사 |
| `shell`, `dataset_mutate` | 선언적 정책 메타데이터 | 데이터셋 변경은 `[deletion_watch.dataset]`이 감시 |

OS별 샌드박스 지원 현황:

| OS | 백엔드 | 동작 |
| --- | --- | --- |
| macOS | `/usr/bin/sandbox-exec` (Seatbelt) | 전용 `0o700` `TMPDIR` 격리, `$HOME` 읽기 허용 목록, `network = true`에서도 커널 수준 `localhost:*` 루프백 차단 및 IPC 소켓(`ch.sock`, `docker.sock`, `SSH_AUTH_SOCK`) 차단, `/dev/tty` 쓰기 제거 및 `(deny lsopen)`/LaunchServices(`launchservicesd`, `lsd.mapdb`)/Keychain 팝업(`authd`, `security.agent`) 차단, 조상 `deny_write_paths` 선행, `.git`, `protected_paths`, `~/.gemini`, `receipt.key` 및 키 부모 디렉터리, `leaf-tokens` 후행 차단 |
| GNU/Linux | `bwrap` (bubblewrap) | `--unshare-pid/ipc/uts`, 읽기 전용 루트 및 `~/.gemini` 보호, 작업 디렉터리 바인드, `--tmpfs /run`으로 시스템 소켓을 가리고 DNS용 `/run/systemd/resolve`가 있으면 읽기 전용으로 다시 바인드, `deny_read_paths`/IPC 소켓 오버레이 격리, `network = false`(`untrusted` 및 게이트 기본값)일 때 `--unshare-net` 전체 네트워크 격리(`network = true`일 때는 UI 세션 쿠키 인증과 IPC 소켓 오버레이에 의존) |
| Windows | 미지원 (`unavailable`) | `--sandbox enforce` 실패, `--sandbox auto` 경고 후 비격리 실행 |

macOS Seatbelt는 `job-creation`, `appleevent-send`, `user-preference-write`, `signal (target others)`와 클립보드(pasteboard) 서비스 조회를 차단합니다. OAuth 인증에 필요한 `login.keychain-db`와 `com.apple.security.plist` 읽기는 신뢰된 Claude 워커에만 허용하며 비신뢰 실행, 검증 게이트, 다른 공급자의 워커에는 허용하지 않습니다.

모든 샌드박스 Codex 워커는 격리된 `CODEX_HOME`을 사용합니다. 비신뢰 실행에서 `network = false`이면 `auth.json`과 `config.toml`을 모두 복사하지 않고 빈 `CODEX_HOME`으로 시작합니다.

실행 전에 실제 유효 권한과 격리 지원 상태를 확인하세요.

```sh
chain-home policy show --tier fast --mode write
chain-home policy show --tier fast --mode write --untrusted --json
chain-home sandbox check --tier fast --mode write --print-profile
chain-home run --tier fast --mode write --workdir . --prompt "작은 버그 수정" --sandbox enforce --tx enforce
```

`WorkspaceTx`(`--tx auto|enforce`)는 macOS에서 APFS `cp -c -R` CoW 클론(미지원 환경은 안전한 재귀 복사)을 만들고 단독 `.git` 디렉터리만 허용합니다. `git worktree`로 연결된 작업트리는 `--tx enforce`에서 즉시 거부하고 `--tx auto`에서는 `[ORCH-TX] fallback=in_place` 경고 후 제자리 실행으로 전환합니다. 커밋 전에 `static-audit`, 보호 경로(클론과 라이브 양쪽), `.git` 내부 파일(`config`, `config.worktree`, `info/exclude`, `info/attributes`, 재귀 `hooks/`), 탈출 및 재진입 상대 심볼릭 링크, 삭제 가드(3배 비율), `deletion_watch`, 동시 수정 여부(`TxConflict`), 서명 키 유효성을 검증합니다. 실패 시 역순 롤백 저널로 원상 복구하고 `TX_ROLLED_BACK`으로 중단하며, 커밋 성공 뒤에만 지연 `attestation`을 저장해 실패 시 기존 라이브 증명을 보존합니다. 트랜잭션 영수증은 `<state_dir>/receipts/tx-<run_id>.json`에 저장됩니다.

서명 영수증과 신뢰 검증 증명:

```sh
chain-home receipt key-id --json
chain-home receipt verify path/to/receipt.json --json
```

서명 키 `receipt.key`는 `0o700` 디렉터리 안 `0o600` 파일로 관리하며 심볼릭 링크나 과다 권한은 거부합니다. 첫 서명 시 지연 생성되며 `combined_protected_paths`로 무조건 보호되고 자식 프로세스 환경에서 `CHAIN_HOME_RECEIPT_KEY`는 제거됩니다. HMAC-SHA256은 대칭키 서명이므로 `receipt.key`를 읽을 수 있는 쪽이면 누구나 서명을 생성할 수 있습니다. 외부 제3자용 증명보다는 `--sandbox enforce`와 함께 로컬 변조를 막는 용도로 사용하세요. 신뢰 설정 `verify_cmd` 실행만 공식 증명(`OFFICIAL`)으로 기록되고 임의 `--gate`는 참고(`ADVISORY`)로 남습니다. 증명은 임시 인덱스 기반 Git 트리 해시, 루트 및 하위 `.gitignore`/`.gitattributes`/`.gitmodules` 제외 규칙 해시, 초기화된 클린 서브모듈 확인(`--ignore-submodules=none`), `test_files_changed`를 묶으며 `--clean-verify`로 임시 격리 체크아웃 검증을 수행합니다. 서명 검증 실패 시 `AttestationFreshness::InvalidSignature`로 거부합니다.

</details>

<details>
<summary>3. 멀티벤더 파이프라인(pipeline)과 리포트 전용 감사 엔진 5종</summary>

`pipeline plan`은 제외 풀(`--exclude-pool`, 전역/프로젝트/저장소 `excluded_pools`)을 반영해 서로 다른 프로바이더 계열(별칭 및 접두어 정규화 포함)의 구현/감사 페어를 계산합니다. `pipeline check`는 `static-audit`, HMAC 서명된 `ledger.jsonl` 완료 이벤트(`record-worker` 미서명 이벤트 거부)와 `tree_hash`/`mode`/`model-family` 바인딩 기반 이종 벤더 다양성, 연속 무진전 라운드 정지(`max_empty_rounds = 2`), 서명된 최신 공식 증명(`--require-attestation`), 엄격 형식 검증(`--require-verify`, `verify --strict`, JSON stdout 무오염), porcelain `-z` 이름 변경 및 `--base` 커밋 diff 기반 휴먼 게이트를 판정하고 통과 시 서명된 `MergeReceipt`를 발급합니다.

`pipeline check`는 경로 구분자, 기호, camelCase와 PascalCase의 단어 경계에서 식별자를 나눕니다. 숫자 접미사를 뺀 단어도 검사합니다. `login.rs`, `userAuth.ts`, `oauth2.rs`는 `auth` 승인을 요구하며 `author.rs`와 `tokenize.rs`는 통과합니다. `accountClose.ts`에는 `close`가 적용되고 `disclose.rs`에는 적용되지 않습니다. 슬래시가 포함된 사용자 지정 규칙은 연속된 경로 구성 요소와 일치해야 합니다. 경로명 기반 휴먼 게이트만으로는 악의적인 파일 이름 변경을 막을 수 없습니다.

```sh
chain-home pipeline plan --tier deep --workdir . --json
chain-home pipeline approve --workdir . --gate auth --reason "인증 변경 검토 완료"
chain-home pipeline check --workdir . --tier deep --base origin/main \
  --impl-pool openai --audit-pool agy-gemini \
  --impl-run-id ORCH-... --audit-run-id ORCH-... \
  --empty-rounds 0 --require-attestation --require-verify \
  --emit-receipt /tmp/merge-receipt.json --json
```

`--emit-receipt` 경로는 인증 대상 저장소 밖을 지정해야 합니다. `pipeline approve`로 발급한 서명 승인 영수증을 통과하면 `humanApprovalMode: "signed_approval"`로 기록되고, 게이트가 없으면 `"none"`으로 기록됩니다. 레거시 `--approve-gate` 플래그 단독으로는 서명된 승인 영수증 없이 휴먼 게이트를 통과할 수 없습니다.

리포트 전용 감사 엔진 5종은 대상 저장소 파일을 수정하거나 삭제하지 않습니다(기존 단독 명령명 `audit-history`, `slop-audit`, `test-audit`, `skill-audit`, `garden`은 숨김 호환 별칭으로 유지).

```sh
chain-home audit history --days 30 --limit 15 --json
chain-home audit slop . --max-files 500 --min-dup-lines 8 --json
chain-home audit tests . --days 30 --cmd "cargo test --lib" --runs 3 --timeout-sec 120 --json
chain-home bug-check . --full --tools --fail-on p0
chain-home audit skills .
chain-home audit all . --days 7 --json
```

- `audit history`: Chain Home의 `ledger.jsonl`과 `deletion-audit.jsonl`(비심볼릭, 16 MiB 상한, 손상 줄 수 보고)만 분석해 엔진 및 작업트리 병목, `write_runs` 기준 무변경률, p95 지연을 순위화합니다. Claude 세션 이력과 프로젝트 메모리는 조회하지 않습니다.
- `audit slop`: 항진 테스트(중첩 괄호 및 3인자 `assert_eq!` 포함), 무동작 래퍼, 비중첩 3중 중복 블록(`truncated` 플래그 노출), 코드 재진술 주석, 경고 억제 및 마커, boolean 필드 4개 이상 `implicit_state_machine` 타입을 0토큰으로 찾고 내장 Defender로 단어 경계 기반 진입점 및 교차 참조를 확인합니다.
- `audit tests`: 최근 N일 회귀 방지 커밋에 등장한 테스트를 `Keep`으로 보호하고 `--cmd`/`--runs`(1~10회, 격리 환경변수 및 프로세스 그룹 타임아웃 종료) 실측으로 플래키 테스트와 중앙값을 측정해 인간 승인 필수 권고안을 출력합니다.
- `bug-check`: Rust, Swift, Kotlin, JS/TS, HTML, Python, Go, Shell에서 10개 카테고리(`error_handling`, `crash_unwrap`, `encoding_locale`, `concurrency`, `bounds_timeout`, `security_web`, `filesystem_integrity`, `memory_ffi_leak`, `logic_numeric`, `debug_hygiene`) 42개 버그 패턴을 기본 `diff` 모드(또는 `--full`)로 0토큰 검사하고, 비개발자도 이해할 수 있는 한국어 `이유:`와 `조치:`를 출력합니다. `--tools`를 붙이면 설치된 언어별 읽기 전용 컴파일러 및 린터를 타임아웃 보호(`--timeout-sec`) 안에서 함께 실행하며, 기본 `--fail-on none`은 항상 종료 코드 0으로 리포트만 출력하고 `--fail-on p0|p1|p2` 지정 시 해당 심각도 이상이나 도구 실패가 있을 때 0이 아닌 코드로 종료합니다.
- `audit skills`는 스킬·규칙의 분량, 산문에 섞인 기계적 검사, 중복 지침을 확인합니다. 4.2.1 기본 규칙과 스킬에서 `chain-home audit skills .` 결과는 지적 0건(`findings=0`)입니다.
- `audit all`(하위 별칭 `audit garden`)은 다섯 감사 결과를 함께 요약하며 `bug-check`의 외부 도구 실행은 끕니다.

</details>

<details>
<summary>4. 3계층 삭제 및 데이터셋 무결성 감시, 정적 감사, 자동 머지 판정</summary>

사용자 `config.toml` 또는 `local.toml`에 신뢰 전용 엄격 설정과 삭제/데이터셋 감시를 둘 수 있습니다. 저장소 `.chain-home.toml`로는 `[deletion_watch]`, `[deletion_watch.dataset]`, `[quota]`를 완화할 수 없습니다.

```toml
direct_edit_guard = true
stop_gate_mode = "once"
stop_gate_max_retry = 1

[deletion_watch]
enabled = true
mode = "deny" # deny | ask | audit | off
hosts = ["claude"]
stop_on_unreported = true

[deletion_watch.dataset]
enabled = true
min_row_drop = 1
min_row_drop_percent = 0
field_shrink_min_chars = 64
field_shrink_min_percent = 20
non_empty_drop_min = 1
```

- 1계층 `PreToolUse`: 셸, PowerShell, 인라인 Python/Node/Bun/Deno/Perl/Ruby/osascript, Redis/Mongo, `git -c alias.*`, `xargs`, 파이프, `Write` 대량 축소, MCP 삭제 도구를 차단(`deny`), 승인 요청(`ask`), 기록(`audit`)합니다.
- 2계층 `PostToolUse`: 작업트리 및 커밋 간 은밀 삭제/축소, 일반 파일과 Git 추적 파일의 심볼릭 링크/타입 교체(`dataset_type_changed`, `file_type_changed`, `deleted_file`), 데이터셋 구조 손실(JSON, JSONL, CSV, TSV, 읽기 전용 SQLite `-wal`/`-shm`/`-journal` 사이드카 포함, 다중 시트 XLSX)을 감지합니다. Unix에서는 O(1) 스킵 키에 `inode`와 `ctime`을 포함해 동일 크기 `mtime` 복원 우회를 막고, 비Unix 및 구버전 기준선은 안전 측 재지문(fail-closed)으로 동작합니다.
- 3계층 `Stop`: 미보고 삭제나 데이터셋 누락(`누락`, `줄였`, `빠졌`, `omitted` 등 공개 키워드 확인)이 있으면 종료를 차단하고 `deletion-audit` JSONL(`0o600`, 세션 ID SHA-256 해시, 비밀 마스킹)에 남깁니다.

```sh
chain-home audit deletions --limit 50 --blocked-only --json
chain-home audit dataset before.xlsx after.xlsx --json
chain-home audit dataset --git data/items.csv --base HEAD --json
```

`audit dataset`은 통과 0, 손실/축소 1, 오류/건너뜀 2를 반환합니다(기존 `deletion-audit`, `dataset-diff` 명령명은 숨김 호환 별칭으로 유지).

정적 감사(`static-audit`)는 기본으로 HEAD와 작업트리(미추적 포함)를 비교하며, `--cached`는 `GIT_INDEX_FILE`을 보존한 채 스테이징 내용과 Git 인덱스의 `.chain-home.toml`만 읽습니다. `--base origin/main` 또는 `--base A...B`는 공통 조상(merge-base) 이후 변경분을 검사합니다.

| 기본 규칙 | 검사 대상 | 이번 실행에서 허용 |
| --- | --- | --- |
| `new_md` | 허용 접두사(`docs/verification/`) 밖에 추가된 Markdown 파일 | `--allow-new-md` |
| `forbidden_style` | 문서와 소스 주석에 추가된 굵은 서식과 긴 대시 | `--allow-style` |
| `workaround_comment` | 임시 조치 주석, 지연값 0 타이머 호출 | `--allow-workaround` |
| `test_weakening` | 테스트 건너뛰기와 항상 참인 단언문 | `--allow-test-weakening` |
| `proof_weakening` | 증명 생략, 모순 가정, TLC 불변식 주석 처리 | 사용자 설정 전용 |
| `branding_injection` | AI 저작 표시와 상투적 면책 문구 | `--allow-branding` |

```toml
[static_audit]
forbidden_style = true
allowed_new_md_prefixes = ["docs/verification/"]

[[static_audit.custom_rules]]
id = "debug-output"
path_pattern = '\.rs$'
pattern = '\bdbg!\s*\('
message = "검토 전 디버그 출력을 제거하세요"
```

`chain-home check-automerge . --base main`의 기본 조건은 정적 감사 통과, 변경 파일 5개 이하, 추가/삭제 합계 200줄 이하입니다. 위험 경로, 보호 경로, 대량 삭제, 바이너리, 512 KiB 초과 파일, 검증 템플릿 4개 이상 일괄 추가는 `MANUAL_REVIEW_REQUIRED`로 단방향 승격합니다. 신뢰 설정 `[bug_fix_gate]`(`enabled = true`, `block_automerge = true`)가 켜져 있으면 `fail_on` 심각도 이상의 미수정 `bug-check` 결함도 수동 검토로 승격합니다. 통과 0, 위반/수동 검토 1, 오류 2를 반환합니다.

```toml
[bug_fix_gate]
enabled = true
hosts = ["claude", "antigravity"]
fail_on = "p1" # none | p0 | p1 | p2
block_deferred_response = true
max_retries = 2 # 1..=3
enforce_on_write_workers = true
block_automerge = true
exclude_rules = []
```

`[bug_fix_gate]`는 사용자 `config.toml`/`local.toml`에서만 읽으며 비신뢰 `.chain-home.toml`로 끌 수 없습니다. `local.toml`의 `exclude_rules`는 기존 목록을 교체합니다. `Stop` 훅은 변경된 작업트리의 미수정 버그와 한국어/영어 일부 수정·보류 문구(부정문, 코드 블록, 인용, 면제 경로 제외)를 차단하며 `max_retries` 상한으로 무한 루프를 막습니다. 쓰기 워커는 `chain-home run --bug-gate p1` 또는 `[bug_fix_gate]` 설정으로 완료 후 자동 검사해 실패 시 `HandoffReason::BugGateFailed` 번들로 재시도합니다.

</details>

<details>
<summary>5. 등급, 사용량 풀, 병렬 배정(allocate), 임시 부스트, 전역 모드</summary>

```sh
chain-home quota
chain-home quota status --json --refresh
chain-home engines --json
chain-home run --tier fast --mode readonly --workdir . --prompt "현재 변경분을 검토하세요."
```

기본 풀은 4개(`openai`, `agy-gemini`, `agy-3p`, `anthropic`)이며 `security` 전용 별도 풀은 화면에서 Fable/Mythos, JSON/TOML에서는 `anthropic-mythos`로 표기합니다. `openai`는 공식 `codex app-server` JSON-RPC(`codex-app-server`, 0토큰, 8초 타임아웃, 5분 캐시)와 Codex 세션 기록을 쓰고, `agy-gemini`/`agy-3p`는 `agy usage --json`(12초 타임아웃, 5분 캐시), `anthropic`은 Claude 세션 거부 기록과 스트림 및 선택적 `orca account list --json`(8초 타임아웃, 5분 캐시, PII 비저장)을 사용합니다.

사용자 `config.toml`의 `[quota]`에서 프로브를 영구 제어할 수 있습니다.

- `disable_claude_probe` (`CHAIN_HOME_DISABLE_CLAUDE_QUOTA_PROBE=1`): Claude 세션과 Orca 한도 조회 중단
- `disable_orca_quota_probe = true` (`CHAIN_HOME_DISABLE_ORCA_QUOTA_PROBE=1`): Orca 한도 조회만 중단
- `disable_codex_probe = true` (`CHAIN_HOME_DISABLE_CODEX_QUOTA_PROBE=1`): Codex `app-server` 한도 조회 중단
- `CHAIN_HOME_DISABLE_AGY_PROBE=1`, `CHAIN_HOME_DISABLE_ORCA_PROBE=1`: 각각 agy, Orca 호출 중단

자동 조회값이 30분을 넘거나 재시도 대기 중 5분을 넘으면 `stale`로 표시되고 라우팅에서는 미상으로 처리합니다. 실패한 Orca/agy 프로브는 45초 백오프를 둡니다.

병렬 작업 배정 및 경로 소유권 가드:

```sh
chain-home allocate --tier deep --tasks 4 --reserve --json
chain-home allocate --tier deep --tasks 2 --reserve --path src/api --json
chain-home allocate --release <RESERVATION_ID>
chain-home allocate --clear-reservations
```

`--reserve`는 기본 120초 TTL, 최대 128건까지 슬롯을 확보하며 `--path`로 정규화된(Unicode NFC, 대소문자 폴딩, 심볼릭 링크 확장) 상하위 중복 예약을 사전 거부합니다. `run --allowed-path <dir>`는 Git 저장소 외부에서 실패하고 위반 시 패치를 `scope-patches/`(최대 50개 보관, 비밀 마스킹, 4 MiB 상한)에 보존한 채 `SCOPE_VIOLATION`으로 거부합니다. `[allocation]`에서 `max_concurrent_per_pool`, `max_total_concurrent`, `min_remaining_percent`, `reservation_ttl_sec`, `active_load_penalty`, `pool_max_concurrent`를 조정할 수 있습니다.

소진 페이스는 사용률 대비 경과 시간 비율로 동일 등급 내에서 최대 15점을 가감합니다. 주간 잔여 20% 이하이거나 주간 소진이 빠르면 가점을 주지 않으며 `security`와 `anthropic-mythos` 보정값은 0입니다.

수동 한도 설정과 임시 부스트:

```sh
chain-home quota set openai 35 --until 2030-01-01T00:00:00Z --note "예약 작업"
chain-home quota clear openai
chain-home quota boost
chain-home quota boost openai --scope pool --until 2h
chain-home quota boost claude --scope engine --score 50 --max-slots 6 --until 1d
chain-home quota boost openai --scope pool --extend --until 2h
chain-home quota boost --extend
chain-home quota boost --clear-all
```

부스트는 `boosts.json`에만 저장되며 실제 `quota.json` 잔여율은 바꾸지 않습니다. 대기 중이거나 5% 이하인 풀에는 적용되지 않고 5% 초과 15% 이하에서는 슬롯 목표가 2로 제한됩니다. 허용 기간은 60초~30일, 가점 합계 최대 200, 슬롯 목표 최대 16입니다. 루프백 `POST /api/boost`(`X-Chain-Home-Action: boost`)는 `set`, `extend`, `extendAll`, `clear`, `clearAll` 액션을 지원합니다.

전역 세션 모드(`modes`):

```sh
chain-home modes
chain-home modes --claude-ultracode on
chain-home modes --gpt-persistent on
chain-home modes --sync
chain-home modes --clear-all
```

설정과 백업은 `~/.config/chain-home/modes.json` 및 `backups/`에 관리하며 손상된 JSON이나 알 수 없는 필드가 있으면 덮어쓰지 않습니다. `Claude UltraCode` ON 시 `claude` CLI의 `write` 워커(모델명에 `haiku` 포함 및 `readonly` 제외)에 `"ultracode":true`와 `--effort xhigh`를 반영하고 `SessionStart` 훅이 동적 문맥을 주입합니다. `GPT Persistent`(별칭 `--gpt-astra-persistent`)는 `~/.codex/models_cache.json`에서 `"persistent"` 지원 모델을 자동 감지해(캐시 부재 시 `gpt-6.3-astra` 폴백) `write` 워커의 `model_reasoning_effort`를 주입합니다. 루프백 `POST /api/modes`에는 `X-Chain-Home-Action: modes` 헤더가 필요합니다.

</details>

<details>
<summary>6. 워크플로 하네스, 공회전 감시(watch), 강등 감지, Web UI 및 UDS IPC</summary>

워크플로 하네스:

```sh
chain-home preflight --tier fast --workdir . --json
chain-home run --tier fast --mode write --workdir . --prompt "검증 포함 수정" \
  --gate "./check" --gate-retries 2 --escalate
chain-home run --tier fast --mode readonly --workdir . --untrusted --prompt "외부 저장소 분석"
chain-home run --tier fast --mode write --workdir . --untrusted --isolated --gate "./check" --prompt "격리 수정"
chain-home handoff --json
```

`--untrusted`는 `--isolated` 또는 `CHAIN_HOME_ISOLATED=1` 없이 쓰기 및 게이트 실행을 거부하고 Turn-0 스냅샷과 원문 출력을 억제하며 인계 번들에 불투명 해시 라벨(`file-<12hex>`, `untrusted`)과 검증된 `sha256` 해시만 남깁니다.

공회전 감시(`watch`)와 강등 감지:

```toml
[watchdog]
enabled = true
stall_timeout_sec = 600
check_interval_sec = 60
wake_cooldown_sec = 300
max_wakes_per_session = 2
worker_max_stall_retries = 1
auto_wake_in_ui = false
```

`chain-home watch --wake --dry-run`으로 다음 조치를 미리 보고 `--daemon`으로 반복 실행합니다. 기본 설정은 10분 정지 시 `nudge`, 추가 5분 뒤 `interrupt`, 다시 5분 뒤 `escalate` 순서이며 수동 기상은 `chain-home watch --target dispatch:example --force-wake`(기본 즉시 중단 신호 전송, 일반 점검은 `--nudge`)입니다. `run`은 stdout/stderr가 모두 멈춘 시간을 엔진별 `idle_timeout_sec`(0은 비활성) 또는 전역 값으로 측정해 읽기 전용/무변경 쓰기이면 다른 풀로 전환하고, 변경된 쓰기나 재시도 초과 시 `[ORCH-STALL-HALT]`(종료 코드 124)로 멈춥니다.

Claude `stream-json`에서는 메인 세션 `assistant` 프레임만 요청 모델과 비교하고 서브에이전트/사이드체인 프레임은 강등 판정에서 제외하되 한도 거부 기록은 대기 시간에 반영합니다. Codex 및 `openai`/`openai-*` CLI 래퍼는 로컬 rollout의 `token_usage_record.payload.model`(부재 시 `turn_context.payload.model`, `-YYYY-MM-DD` 접미사 동일 취급)을 검사합니다. 강등 감지 시 `[ORCH-MODEL-DOWNGRADE]`를 출력하고 `--tier` 읽기 전용 또는 무변경 쓰기이면 같은 등급의 다른 계열 풀로 전환합니다(`[ORCH-DOWNGRADE-REROUTE]`).

로컬 Web UI 및 Unix 도메인 소켓 IPC:

- 기본 주소 `http://127.0.0.1:7420`(또는 `--port 0`), 3초 자동 갱신, `--snapshot out.html` 오프라인 내보내기, `--json`, `--no-orca`를 지원합니다.
- Unix에서는 `0o700` 디렉터리 안의 `0o600` 소켓(`ch.sock`, 경로 최대 100바이트)을 함께 엽니다. `--socket <FILE>`, `--no-socket`, `--no-tcp`(Unix 전용, TCP 루프백 비활성화)를 지원합니다.
- `chain-home ui --open`은 URL 프래그먼트 `/#bootstrap=<nonce>`에 60초간 유효한 일회용 nonce를 담습니다. `GET /`의 `<meta name="chain-home-token">` 값은 비어 있습니다. 대시보드는 `POST /api/unlock`으로 nonce를 교환해 세션 쿠키를 설정하고, 응답의 토큰을 해당 출처의 `sessionStorage`에 저장합니다. 직접 접속하면 상단의 `제어 잠금 해제` 버튼으로 인증할 수 있습니다. TCP 제어 요청에는 `HttpOnly; SameSite=Strict` 세션 쿠키(`chain_home_session`)와 실행별 256비트 토큰이 필요합니다. 대시보드는 `/api/controls`, `/api/modes`, `/api/boost`, `/api/wake`에 POST할 때 세션 쿠키, `X-Chain-Home-Action`, `X-Chain-Home-Token`을 함께 전송합니다. 쿠키나 토큰이 없거나 다르거나 중복되면 JSON으로 `403 Forbidden`을 반환합니다. 서버 재시작 후에는 페이지를 다시 열거나 잠금을 해제하세요. `--snapshot`의 토큰 값은 비어 있습니다.
- `ch.sock`은 소켓 권한으로 접근을 제어하므로 토큰 없이 액션 헤더만 사용합니다. 두 전송 방식 모두 브라우저 출처를 검사하며 TCP는 포트도 대조합니다.
- `/api/controls`는 승인 후 10초, 거부 또는 시간 초과 후 30초 동안 `429 Too Many Requests`를 반환합니다. 승인 중 `local.toml`이나 동기화 대상 `settings.json`이 바뀌면 두 파일 모두 저장하지 않고 `409 Conflict`를 반환합니다. 새로고침한 뒤 변경 내용을 다시 확인하세요.
- 선택 사항인 `.chain-home-milestones.json`을 저장소 루트나 작업 디렉터리에 두면 대시보드에 마일스톤 진행도가 표시됩니다.

</details>

<details>
<summary>7. 출시 체크리스트, 형식 검증, 공급자 전환, 익명 리포트, TOML 설정 및 내부 훅</summary>

출시 체크리스트(`checklist`)와 형식 검증(`verify`):

```sh
chain-home checklist --mode dev --diff HEAD~1
chain-home checklist --mode release --strict-p0 --format json
chain-home checklist --record-pass 20,27 --evidence "검증 완료"
chain-home checklist --attest 39 --by owner --ttl-days 90
chain-home verify . --json
```

`checklist`는 50개 항목 중 적용 대상을 선별하고 28개 정적 검사(#20 빈 `catch`/`except: pass`/종료 위험, #27 1,000줄 초과/경고 억제 등)와 검증 이력을 반영합니다. 기준 및 9대 품질 원칙은 [변경 검토 기준](agents/diff-auditor.md)과 [검증 템플릿](templates/verification-standard/lint-boundary.checklist.md)에 정리되어 있습니다.

`verify`는 TLA+(`TLA2TOOLS_JAR`와 Java 사용), Rust Kani, Lean 4를 탐색합니다. 정상 모델과 불변식 위반을 의도한 버그 뮤턴트를 함께 검사해 오류 모델에서 위반이 관측되어야 통과합니다: [RunnerGuard 상태도](docs/verification/statecharts/RunnerGuard.md), [TxPipelineGuard 상태도](docs/verification/statecharts/TxPipelineGuard.md). `scaffold`는 검증 템플릿 5종을 설치합니다([템플릿 안내서](templates/verification-standard/README.md)).

공급자 전환과 익명 리포트:

```sh
chain-home init --provider-neutral --dry-run
chain-home init --provider-neutral
chain-home report --format markdown --coarse-time
```

`report`는 최근 30일(또는 `--since-days 0`)의 강등, 삭제 가드, 읽기 전용 변경, 캐시 한도를 경로, 코드, 프롬프트, ID 없이 출력합니다. `--coarse-time`은 사건과 리셋 시각을 UTC 날짜로 축소합니다.

CLI 워커와 설정 우선순위

```sh
chain-home run --tier fast --mode readonly --workdir . --prompt "변경 검토"
chain-home run --tier deep --mode readonly --workdir . --prompt-file task.txt
```

설정은 기본값, 플러그인 `projects.json`, `~/.config/chain-home/config.toml`, `local.toml`, 저장소 `.chain-home.toml` 순서로 읽으며 저장소 설정은 규칙 강화만 허용합니다. 사용자 설정 디렉터리는 `CHAIN_HOME_CONFIG_DIR` 또는 `XDG_CONFIG_HOME`으로 변경할 수 있습니다.

```toml
[auto_detect]
min_git_tracked_files = 30

[engines.review-cli]
kind = "cli"
command = "claude"
args = ["-p"]
args_readonly = ["--permission-mode", "plan", "--tools", "Read,Grep,Glob"]
args_write = ["--permission-mode", "acceptEdits"]
leaf_token = true
limit_pattern = "(?i)rate limit|quota"
```

내부 호스트 연동 명령:

| 호출 | 용도 |
| --- | --- |
| `chain-home hook EVENT [--host HOST]` | 표준 입력 JSON으로 `auto`, `claude`, `antigravity`, `cursor` 훅 이벤트(`SessionStart`, `PreInvocation`, `PreToolUse`, `PostToolUse`, `Stop`)를 처리합니다. |
| `chain-home record-worker --event worker_start --run-id ID` | 외부 워커 시작과 종료(`worker_run --change-verdict`)를 장부에 기록합니다. |
| `chain-home leaf-token issue --run-id ID --mode write --workdir .` | 현재 디렉터리와 하위로 제한된 쓰기 토큰을 발급하고 `revoke --run-id ID`로 회수합니다. |
| `chain-home resolve-path PATH` | 홈 디렉터리, 상대 경로, 기존 심볼릭 링크를 해석합니다. |
| `chain-home --self-test` | 격리 임시 저장소에서 기본, 엄격, v4.2.0 포함 전체 기능을 자체 점검합니다. |

</details>

## 버전과 라이선스

버전은 SemVer `x.x.x`를 따릅니다. [변경 기록](CHANGELOG.md), [릴리스 절차](RELEASING.md)

라이선스는 `MIT OR Apache-2.0`입니다. [MIT](LICENSE-MIT), [Apache-2.0](LICENSE-APACHE)
