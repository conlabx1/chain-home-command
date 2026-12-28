# Chain Home Command 3.0.0

한 번 설치하고 연결한 뒤 로컬 Web UI(`chain-home ui --open --watch`)를 켜두면 보호, 라우팅, 공회전 감시, 커밋 전 검사는 대부분 백그라운드에서 자동으로 돌아갑니다. 일상적으로 사용자가 직접 손대는 부분은 Web UI 버튼 몇 개뿐이며, 복잡한 CLI 옵션을 외울 필요는 없습니다.

[English documentation](README.en.md)

![Chain Home Control 대시보드](assets/dashboard-preview.png)

## 한눈에 보기: 백그라운드 자동 vs Web UI 조작

### 켜두면 백그라운드에서 자동으로 돌아가는 것

- 보호 경로와 위험 명령 가드: `PreToolUse` 훅이 보호 경로 쓰기와 워커 실행, 관리 대상 저장소에서의 직접 워커 CLI 호출, 주요 파괴적 셸 명령(`rm`, `truncate`, `rsync`, `curl -o/-O`, `find -delete`, 상위 디렉터리 재귀 삭제 등)을 차단합니다.
- 3계층 삭제 감시(`[deletion_watch]`): `PreToolUse`(셸·스크립트·Git·DB·HTTP·MCP·대규모 덮어쓰기 사전 차단/승인요청/감사), `PostToolUse`(스냅샷 비교 기반 은밀 삭제 및 `[deletion_watch.dataset]` 데이터셋 행·컬럼·필드 축소 감지), `Stop`(미보고 삭제·누락 시 종료 차단)으로 감시하고 `chain-home deletion-audit`과 `chain-home dataset-diff`로 확인합니다. `mode`는 `deny`, `ask`, `audit`, `off`를 지원합니다.
- 한도와 페이스 기반 워커 배정: `run --tier`와 `allocate`가 4개 풀(`openai`, `agy-gemini`, `agy-3p`, `anthropic`)의 잔여량, 소진 페이스, 실행 중인 워커와 예약을 반영해 모델을 고르고, 한도 도달 시 같은 등급의 대체 엔진으로 전환합니다.
- 강등과 과도한 삭제 감지: Claude 메인 세션 `stream-json`과 Codex 로컬 rollout 기록에서 모델 강등 및 과도한 삭제를 감지하고, 변경이 없으면 안전한 대체 풀로 다시 배정합니다.
- 공회전 감시와 실시간 워크플로 추적: 멈춘 CLI 워커와 Orca 세션을 감지해 `nudge`, `interrupt`, `escalate` 순서로 기상을 요청하고, 활성 Claude `subagents/workflows/` 진행 상태(단계, 서브에이전트, 최근 도구, 변경 파일 수)를 Web UI와 `watch --json`에 반영해 백그라운드 서브에이전트 활동 중 공회전 오탐을 막습니다.
- 커밋 전 0토큰 정적 감사: `--pre-commit`을 연결하면 `git commit`마다 `chain-home static-audit --cached .`가 모델 호출 없이 스테이징 변경분을 검사합니다.
- 신뢰 검증 증명(`v2.11.0`): 신뢰 설정의 `verify_cmd` 실행만 공식 증명(`OFFICIAL`)으로 기록하고 임의 `--gate`는 참고(`ADVISORY`)로 구분합니다. 임시 인덱스 기반 Git 트리·제외 규칙 해시와 `test_files_changed`를 묶으며, `--clean-verify` 격리 체크아웃 검증을 지원합니다.
- 경로 소유권 가드(`v2.11.0`): `allocate --reserve --path <dir>`로 상하위 중복 배정을 사전 차단하고, `run --allowed-path <dir>` 위반은 게이트 실행 전에 막고 패치를 보존한 채 `SCOPE_VIOLATION`으로 거부합니다.
- 보수적 승격과 비신뢰 인계 격리(`v2.11.0`): `check-automerge`가 보호 경로와 대량 삭제를 수동 검토로 단방향 승격하고(미감지는 안전 증명이 아님), `run --untrusted`는 격리 확인(`--isolated` 또는 `CHAIN_HOME_ISOLATED=1`) 없는 쓰기·게이트를 차단하며 인계 번들에서 비신뢰 원문과 경로명을 불투명 해시 라벨로 대체합니다.

### 사용자가 Web UI에서 직접 누르는 버튼

- 세션 모드 토글: `Claude UltraCode`와 `GPT Persistent`를 원클릭으로 ON/OFF합니다. 설정은 `~/.config/chain-home/modes.json`에 저장되고 전역 CLI 설정(`~/.claude/settings.json`의 `ultracode` 및 `effortLevel: "xhigh"`, `~/.codex/config.toml`)에 동기화되며, 끄면 이전 값을 복원합니다. UltraCode가 켜져 있으면 `run`에 `--effort xhigh`, `allocate --json`에 `ultracode` 및 `recommendedEffort` 힌트를 반영하고, Claude `SessionStart` 훅이 동적 안내 문맥을 주입합니다.
- 임시 부스트: 2시간, 4시간, 8시간 중 하나를 고른 뒤 풀의 `집중 투입` 버튼이나 엔진 이름을 눌러 라우팅 가점과 슬롯 목표를 임시로 올리거나 해제합니다. 실제 한도(`quota.json`)는 바뀌지 않습니다.
- 강제 기상: 공회전 배지가 붙은 세션의 `강제기상` 버튼을 눌러 즉시 기상을 요청합니다. 첫 요청 이후에는 중단 신호를 함께 보냅니다.
- 새로고침: 3초마다 자동 갱신되는 대시보드에서 현재 조회가 끝난 뒤 한 번 더 수동으로 다시 조회합니다.

## 3단계 빠른 시작

### 1. 설치

Git을 준비하고 아래 방법 중 하나로 `chain-home` 실행 파일 하나를 설치하세요.

| 환경 | 설치 방법 |
| --- | --- |
| macOS, GNU/Linux | `bash install.sh`를 실행하고 `$HOME/.local/bin`을 `PATH`에 추가합니다. 버전 지정 예시는 `bash install.sh --version 2.11.0 --prefix "$HOME/bin"`입니다. |
| Windows x64 | PowerShell에서 `.\install.ps1`을 실행합니다. 버전 지정 예시는 `.\install.ps1 -Version 2.11.0`입니다. |
| Rust 1.89+ | `cargo install --locked --git https://github.com/conlabx1/chain-home-command` |
| 직접 설치 | [GitHub Releases](https://github.com/conlabx1/chain-home-command/releases)에서 OS와 CPU에 맞는 압축 파일을 받아 `SHA256SUMS.txt`로 SHA-256을 확인한 뒤 `PATH`에 둡니다. |

### 2. 저장소와 호스트 연결 (최초 1회)

```sh
chain-home init --mode full --host all
chain-home init --pre-commit
```

0토큰 정적 검사만 쓰려면 `chain-home init`으로 `lite` 모드를 설치하면 됩니다. 기본 자동 감지는 Git 추적 파일 30개부터 시작하므로, 더 작은 저장소에서는 루트에 `touch .chain-home`을 실행하세요.

### 3. 로컬 Web UI 실행

```sh
chain-home ui --open --watch
```

로컬 루프백 서버가 열리고 백그라운드 감시와 자동 기상이 함께 시작됩니다. 기본 포트 7420을 사용 중이면 `--port 0`을 추가하세요. 다중 사용자 Unix 호스트에서 TCP 루프백을 끄고 Unix 소켓(`ch.sock`)만 열려면 `chain-home ui --no-tcp`를 사용하세요.

## 필요할 때만 직접 쓰는 CLI 명령

| 명령 | 언제 사용하나요? |
| --- | --- |
| `chain-home static-audit .` | 커밋 전 변경분을 모델과 API 키 없이 정규식과 문자열 기반으로 빠르게 1차 검사합니다. |
| `chain-home checklist --mode release` | 50개 출시 체크리스트 항목 중 프로젝트에 해당하는 항목과 정적 경고를 확인합니다. |
| `chain-home verify .` | TLA+, Kani, Lean 4 명세가 있는 저장소에서 설치된 형식 검증 도구를 실행합니다. |
| `chain-home report` | 최근 30일의 강등, 삭제 차단, 읽기 전용 변경과 저장된 풀 한도를 익명 리포트로 봅니다. |
| `chain-home status` | 로컬 장부 전체의 실행 통계, 무변경률, 차단 건수와 최근 이벤트를 조회합니다. |
| `chain-home deletion-audit` | 삭제 감시(`PreToolUse`, `PostToolUse`, `Stop`) 감사 로그를 조회합니다(`--limit`, `--blocked-only`, `--json`). |
| `chain-home dataset-diff` | JSON·JSONL·CSV·TSV·SQLite·XLSX 데이터셋의 행 손실, 시트·컬럼 삭제, 필드 비움·축소를 비교합니다(`<BEFORE> <AFTER>` 또는 `--git <PATH> [--base <REF>]`). |
| `chain-home policy show` | 신뢰 설정 `[policy]`의 등급·모드·비신뢰 유효 권한을 확인합니다(`fs_write`, `network`, `max_deletions`, `require_human_gate`는 샌드박스·트랜잭션·파이프라인 활성 시 강제; `shell`, `dataset_mutate`는 선언적 메타데이터이며 데이터셋 변경은 `[deletion_watch.dataset]`이 감시). |
| `chain-home receipt verify` | HMAC-SHA256 서명 영수증 및 `VerificationAttestation` 무결성을 검증합니다(`key-id` 조회 포함). |
| `chain-home sandbox check` | macOS Seatbelt / Linux `bwrap` 지원 여부와 생성 프로파일을 점검합니다(`run --sandbox off|auto|enforce`). |
| `chain-home pipeline plan|check` | 이종 벤더 교차 감사 페어를 계획하고 휴먼 게이트·증명·무진전 정지 판정 및 서명된 `MergeReceipt`를 발급합니다. |
| `chain-home audit-history` | `ledger.jsonl`과 `deletion-audit.jsonl`만 조회해 병목을 순위화합니다(Claude 이력·메모리 제외). |
| `chain-home slop-audit` | 0토큰 리포트 전용 코드 슬롭 감사와 내장 Defender 참조 검증을 수행합니다. |
| `chain-home test-audit` | 30일 회귀 방지 테스트 보호와 `--cmd`/`--runs` 플래키 검출 기반 리포트 전용 테스트 감사를 수행합니다. |

`run`, `allocate`, `watch`, `modes`, `quota`, `engines`, `check`, `check-automerge`, `scaffold`, `hook`은 보통 훅, 에이전트, Web UI가 내부에서 호출하거나 고급 제어가 필요할 때만 직접 실행합니다.

## 알아둘 한계

- 보호 경로 셸 가드는 일상적인 실수를 줄이는 안전장치로 동작하며 운영체제 샌드박스나 완전한 셸 인터프리터 역할을 대신하지 않습니다. `node -e`, 동적 `eval`, 임의 스크립트나 간접 실행 우회에는 구조적 한계가 있으므로 강한 격리가 필요하면 OS 샌드박스나 권한 분리를 함께 사용하세요.
- `static-audit`은 전체 AST 파싱 대신 정규식과 문자열 기반 1차 검사입니다. 바이너리, 512 KiB 초과 파일, 서브모듈, 병합 충돌, 읽기 불가 파일은 내용 스캔에서 제외되며 `scanned_files`, `skipped_files`, `skip_reasons`, `coverage_complete`로 노출됩니다.
- `verify`의 TLA+ 모델은 프로토콜 상태 머신을, Kani는 `src/contracts.rs`의 순수 정책 결정 함수를 검증합니다. `/bin/kill` 플래그 파싱이나 하위 프로세스 제어 같은 임의의 운영체제 런타임 동작까지 자동으로 증명하지는 않습니다.
- `checklist`의 토큰 절감 수치는 고정 기준선 `22,500`토큰 대비 휴리스틱 추정치이며 런타임 실측 절감값이 아닙니다.

## 상세 레퍼런스

<details>
<summary>설치 세부 옵션, 호스트별 설정(Claude, Antigravity, Codex), GitHub Actions</summary>

두 설치 스크립트는 기본으로 최신 릴리스를 받아 SHA-256을 확인합니다. macOS와 GNU/Linux에서는 `CHAIN_HOME_INSTALL_DIR`로 기본 설치 경로를 바꿀 수 있습니다. Windows 설치기는 `$env:LOCALAPPDATA\ChainHome\bin`을 현재 세션과 사용자 `PATH`에 추가합니다.

`SHA256SUMS.txt`는 다운로드 무결성을 확인합니다. 빌드 출처 증명(provenance) 워크플로가 적용된 릴리스에서는 선택적으로 `gh attestation verify`로 GitHub Actions 빌드 출처를 검증할 수 있습니다. 아래 예시는 다운로드한 압축 파일(`.tar.gz` 또는 `.zip`)과 설치된 실행 파일을 각각 검증합니다.

```sh
gh attestation verify chain-home-<target>.tar.gz --repo conlabx1/chain-home-command
gh attestation verify "$(command -v chain-home)" --repo conlabx1/chain-home-command
```

업그레이드 후 `chain-home init --mode full`을 다시 실행하면 선택한 호스트의 훅 실행 파일이 자동으로 갱신됩니다. `--force`는 필요 없으며 내용이 같은 파일은 그대로 둡니다.

작업할 Git 저장소의 루트에서 호스트별로 따로 연결할 수도 있습니다.

A. 0토큰 검사만 사용 (`lite` 모드: 설정, 호스트별 스킬, 검증 템플릿 설치):

```sh
chain-home init
chain-home static-audit .
```

B. Claude Code에 가드 훅 연결 (기존 사용자 설정을 보존하며 `PreToolUse`와 `SessionStart` 병합):

```sh
chain-home init --mode full --host claude --dry-run
chain-home init --mode full --host claude
chain-home check .
```

C. Antigravity 플러그인 연결 (`PreToolUse` 설치, `agy usage --json` 같은 사용량 조회 허용):

```sh
chain-home init --mode full --host antigravity
chain-home check .
```

기존 설치에 다른 훅을 등록해 두었다면 업그레이드 후에도 남을 수 있습니다.

D. Codex 규칙과 커밋 전 검사 (`AGENTS.md` 규칙 병합 및 `.chain-home.toml` 설치):

```sh
chain-home init --mode full --host codex
chain-home init --pre-commit --dry-run
chain-home init --pre-commit
```

`--pre-commit`은 기본 `lite` 모드에서도 쓸 수 있습니다. Git이 알려 준 훅 경로에 `chain-home static-audit --cached .`을 설치해 스테이징된 내용만 검사합니다. 사용자 훅은 그대로 두며, 교체를 원할 때만 `--force`를 사용합니다. 기존 훅에 직접 연결할 때는 검사 실패 시 종료하도록 `chain-home static-audit --cached . || exit $?`를 추가하세요.

기본 설정은 직접 수정을 허용하고 종료 검사를 끕니다. `full`로 새로 설치하는 호스트 훅은 `PreToolUse` 하나입니다. 보호 경로 셸 가드는 리다이렉션, Git 및 Python 파일 쓰기, PowerShell cmdlet과 함께 `rm`, `truncate`, `rsync`, `curl -o/-O`, `find -delete` 및 보호 경로를 포함하는 상위 디렉터리 재귀 삭제(`rm -rf .`, `find . -delete`, `rsync --delete` 등)를 검사합니다.

`main` 대상 PR을 검사하는 GitHub Actions 예시입니다. PR의 HEAD와 대상 브랜치 이력을 모두 받아 공통 조상 이후의 변경분을 검사합니다.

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

일상 및 보조 명령 요약:

| 명령 | 용도 |
| --- | --- |
| `init` | 저장소를 준비합니다. `--target-dir`로 경로를, `--host`로 도구를 선택합니다. 기본 호스트는 `all`입니다. `--dry-run`으로 변경을 미리 봅니다. `--no-scaffold`는 `docs/verification/` 템플릿 생성을 건너뛰고, `--opt-in`은 새 `config.toml`을 자동 감지가 꺼진 상태로 만듭니다. |
| `static-audit [PATH]` | 커밋 전 변경분을 정규식과 문자열 기반으로 빠르게 1차 검사합니다. `--json`은 위반 항목과 함께 `scanned_files`, `skipped_files`, `skip_reasons`, `coverage_complete`를 출력합니다. |
| `check-automerge [PATH]` | 자동 머지 대상인지, 수동 검토가 필요하면 그 이유가 무엇인지 확인합니다. 별칭은 `automerge`입니다. |
| `run` | `--tier` 또는 `--engine`, `--mode`, `--workdir`와 `--prompt` 또는 `--prompt-file`을 지정해 워커를 실행합니다. |
| `watch` | CLI 워커와 Orca 세션의 공회전을 확인하고 기상을 요청합니다. |
| `ui` | 로컬 대시보드에서 풀별 한도, 워커, 마일스톤과 최근 실행 장부를 확인합니다. |
| `status [--limit N] [--json]` | 장부 전체의 실행 통계, 무변경률, 차단 건수와 최근 이벤트를 확인합니다. |
| `check [PATH] [--json]` | 해당 경로에 가드를 적용하는지 확인하고 판정 이유를 읽습니다. |
| `engines [--json]` | 엔진별 모델, 등급, 사용량 풀, 잔여율, 대기 여부와 폴백을 확인합니다. |
| `quota status [--json] [--refresh] [--no-orca]` | 풀별 잔여량, 초기화 시각과 5시간 및 7일간 실행 횟수를 조회합니다. |
| `modes [--claude-ultracode on\|off] [--gpt-astra-persistent\|--gpt-persistent on\|off] [--clear-all] [--sync] [--json]` | 모드를 조회하거나 전환합니다. 전환하면 전역 CLI 설정과 워커 실행 인자에 반영됩니다. |
| `scaffold [DIR]` | `docs/verification/`에 검증 템플릿 5종과 안내서를 생성합니다. `--force`는 기존 템플릿 교체, `--dry-run`은 미리보기입니다. [템플릿 안내서](templates/verification-standard/README.md) |

</details>

<details>
<summary>등급, 사용량 풀, 병렬 배정(allocate), 소진 페이스, 수동 한도 설정</summary>

```sh
chain-home quota
chain-home quota status --json --refresh
chain-home engines
chain-home run --tier fast --mode readonly --workdir . --prompt "현재 변경분을 검토하세요."
```

기본 풀은 4개입니다. `openai`는 Codex `app-server` RPC(`codex-app-server`, 8초 타임아웃·5분 캐시)와 Codex 로컬 세션의 5시간 및 주간 사용량, `agy-gemini`와 `agy-3p`는 `agy usage --json`, `anthropic`은 Claude의 한도 거부 기록과 실행 중 받은 스트림을 사용합니다. `quota`와 `engines`의 텍스트 출력 및 대시보드에서는 별도 풀을 Fable/Mythos로 표시합니다. JSON, TOML, `quota set`, `quota clear`와 라우팅에는 `anthropic-mythos`를 사용합니다. 사용량을 확인할 수 없으면 `unknown`으로 표시합니다. 사용량 조회에는 모델 토큰이 들지 않습니다.

Orca CLI가 있으면 `orca account list --json`으로 Claude의 세션 및 주간 한도를 조회합니다. 두 풀의 잔여율과 초기화 시각을 반영하고 계정 정보는 저장하지 않습니다. 최대 8초 기다리며 유효한 결과를 5분간 재사용합니다. `--refresh`로 다시 조회해도 유효한 수동 설정, 한도 도달에 따른 대기, Orca의 갱신 시각과 같거나 더 최근인 스트림 기록은 유지합니다.

`chain-home quota --no-orca`는 이번 조회에서 Orca 호출을 건너뜁니다. 기존 캐시는 유지합니다. 모든 명령에서 끄려면 `CHAIN_HOME_DISABLE_ORCA_PROBE=1`을 설정하세요. 실행 파일은 `ORCA_CLI_COMMAND`로 지정할 수 있습니다. 사용자 `config.toml`의 `[quota]`에서 `disable_claude_probe = true`(환경 변수 `CHAIN_HOME_DISABLE_CLAUDE_QUOTA_PROBE=1`, Claude 세션·Orca 한도 조회 모두 중단), `disable_orca_quota_probe = true`(환경 변수 `CHAIN_HOME_DISABLE_ORCA_QUOTA_PROBE=1`, Orca 한도 조회만 중단), `disable_codex_probe = true`(환경 변수 `CHAIN_HOME_DISABLE_CODEX_QUOTA_PROBE=1`, Codex `app-server` 한도 조회 중단)로 영구 설정할 수 있으며, 저장소 `.chain-home.toml`에서는 이 설정을 완화할 수 없습니다.

Antigravity 조회는 최대 12초 기다리며 두 풀의 유효한 결과를 5분간 재사용합니다. `--refresh`는 캐시를 건너뜁니다. `CHAIN_HOME_DISABLE_AGY_PROBE=1`은 이 조회를 끕니다. `CHAIN_HOME_CODEX_HOME`과 `CHAIN_HOME_CLAUDE_HOME`은 각각 기본 경로 `~/.codex`, `~/.claude`를 변경합니다.

한도 화면에는 `updatedAt`을 기준으로 최근 조회 시각이 표시됩니다. 자동 조회값이 30분을 넘거나 재시도 대기 중 5분을 넘으면 `stale`로 표시됩니다. 라우팅은 이 값을 미상으로 처리하며 풀 대기 제한은 유지합니다.

Orca와 agy 사용량을 반영하지 못하면 자동 재조회를 45초 보류합니다. 대시보드의 Orca 작업 조회는 성공 시 15초, 실패 시 45초 동안 결과를 재사용합니다. `--refresh`와 화면의 새로고침은 즉시 재시도합니다. 폴백 등급이 다르면 표준 오류의 `[ORCH-FALLBACK-SKIP]`에서 두 등급을 확인할 수 있습니다.

사용자 `~/.config/chain-home/config.toml`의 설정 예시입니다.

```toml
[engines.codex]
tier = "fast"
quota_threshold = 80
priority = 0

[engines.claude]
tier = "fast"
args = ["-p", "--verbose", "--output-format", "stream-json"]

[engines.agy]
tier = "deep"
provider_pool = "agy-gemini"
```

1. 요청한 등급 안에서만 엔진을 선택합니다. `lite`, `fast`, `deep` 중 요청한 등급에 등록된 엔진이 없으면 `auto`는 등급 미지정 엔진만 찾습니다. `security`는 전용 엔진이 필요합니다. `claude-mythos`는 보안 감사와 고난도 취약점 수정에만 사용하세요.
2. 잔여율, 최근 5시간 실행 횟수, 소진 페이스와 `priority`를 반영합니다. `priority`가 낮을수록 유리합니다. 사용률이 `quota_threshold` 이상이면 후순위로 두며 기본값은 80입니다. 잔여량이 0이거나 대기 중인 풀은 제외합니다.
3. 표준 오류의 `[ORCH-ROUTE]`에서 선택한 엔진과 페이스 보정값을 확인합니다. 한도 도달 시 초기화 시각까지, 시각을 모르면 30분간 대기합니다. 같은 등급에서 사용 가능한 `fallback_engine`을 먼저 시도하고, 나머지 후보로 전환할 때도 `[ORCH-FALLBACK]`을 출력합니다.

병렬 작업 배정과 예약 (`allocate`):

`allocate`는 현재 실행 가능한 엔진에 작업을 배정해 보여 줍니다. 워커는 직접 시작하지 않습니다. 기본값은 `deep` 등급과 `write` 모드입니다. 읽기 전용은 `--mode readonly`, HTTP 엔진으로 쓰려면 `--apply-patch`를 지정합니다.

```sh
chain-home allocate --tier deep --tasks 4
chain-home allocate --tier deep --tasks 4 --reserve --json
chain-home allocate --release <RESERVATION_ID>
```

1. 작업마다 잔여량, 소진 속도, 최근 실행 횟수, 우선순위와 현재 부하를 다시 비교합니다. `--tasks`를 생략하면 전체 상한 안에서 기본 풀의 여유분을 배정합니다. `priority`가 100 이상인 비상 엔진은 요청한 작업 수를 기본 풀로 채울 수 없을 때 사용합니다. `--include-emergency`를 지정하면 처음부터 함께 비교합니다.
2. `--workdir` 기준으로 전역, 등록 프로젝트, 저장소의 제외 목록과 반복 지정한 `--exclude-pool`을 합칩니다. `--refresh`는 한도를 다시 조회하고 `--no-orca`는 Orca 조회를 생략합니다.
3. `--reserve`로 자리를 확보하면 JSON의 `assignments`에 엔진과 `orcaAgent`가 표시됩니다. `unallocatedCount`로 남은 작업 수를 확인하세요. 워커 가동이 확인되거나 배정을 취소하면 `reservationId`로 예약을 해제합니다. 예약은 기본 120초 뒤 만료되며 최대 128건입니다. `--clear-reservations`는 모든 예약을 해제합니다.
4. `run --tier`는 가동 중인 CLI 워커, 작업 중인 Orca 세션과 예약을 반영해 여유가 있는 풀을 우선합니다. 봇 홈 대화는 제외합니다. 대시보드의 가동, 추가, 예약 수는 풀별 수치입니다. 배정할 때는 전체 상한도 적용합니다.

사용자 `config.toml` 또는 `local.toml`에 아래 기본값을 설정할 수 있습니다. 마지막 항목은 OpenAI 풀에만 상한 3을 적용하는 예시입니다. 저장소의 `.chain-home.toml`에서는 이 설정을 변경할 수 없습니다.

```toml
[allocation]
max_concurrent_per_pool = 4
max_total_concurrent = 8
min_remaining_percent = 15
reservation_ttl_sec = 120
active_load_penalty = 12

[allocation.pool_max_concurrent]
openai = 3
```

대기 중인 풀은 배정하지 않습니다. 슬롯 부스트가 없을 때는 최신 잔여율이 기본 보호선인 15% 이하면 배정하지 않고, 조회가 오래됐거나 잔여량을 모르면 최대 한 자리만 허용합니다. 주간 한도 보호가 적용될 때도 최대 한 자리입니다.

소진 페이스(Burn Rate) 읽기:

소진 배율은 사용한 한도의 비율을 경과 시간의 비율로 나눈 값입니다. 5시간 한도가 60% 남고 시간이 15% 남았다면 배율은 0.47x, 여유는 +45%p입니다. 여유가 +12%p 이상이면 잉여, 8%p 이상 부족하면 소진 빠름, 그 사이는 적정입니다.

페이스는 같은 등급에서 최대 15점을 가감합니다. 주간 한도가 20% 이하로 남거나 주간 소진이 빠르면 가점을 주지 않습니다. `security` 등급과 `anthropic-mythos` 풀의 보정값은 0입니다. 초기화 시각이 없거나 관측 시간이 부족한 구간은 계산에서 제외합니다.

대시보드의 막대는 풀 잔여율, 세로선은 표시된 구간의 남은 시간 비율입니다. 초기화 시각이 서로 다르면 타이머에 마우스를 올려 두 시각을 확인하세요. 페이스가 확인된 기본 풀 중 대기 중인 풀을 제외하고 모두 소진이 빠르면 경량 작업에 `lite` 또는 `fast`를 권장합니다. 등급은 사용자가 선택합니다.

`quota status --json`과 `ui --json`은 풀별로 `fiveHourResetsAt`, `weeklyResetsAt`, `pace`를 제공합니다. 페이스를 계산할 수 없으면 `pace.status`는 `unknown`이고 보정값은 0입니다.

잔여율 수동 설정:

```sh
chain-home quota set openai 35 --until 2030-01-01T00:00:00Z --note "예약 작업"
chain-home quota clear openai
chain-home quota clear --all
```

`set`에는 잔여율 0부터 100까지, `--until`에는 Unix 초 또는 RFC3339 시각을 지정합니다. `clear`는 저장한 값을 지우며 다음 조회에서 세션 정보가 다시 표시될 수 있습니다.

</details>

<details>
<summary>임시 부스트와 전역 세션 모드(modes) 상세 및 루프백 API</summary>

임시 부스트:

`chain-home quota boost`로 활성 목록을 확인합니다. 풀이나 엔진을 지정하면 기본 4시간 동안 라우팅 점수를 80점 높이고 풀의 목표 슬롯 수를 8개로 설정합니다. 부스트 변경은 상태 폴더의 `boosts.json`에만 저장합니다. `quota.json`의 실제 잔여율과 소진 페이스는 그대로 유지됩니다.

```sh
chain-home quota boost
chain-home quota boost openai --scope pool --until 2h
chain-home quota boost claude --scope engine --score 50 --max-slots 6 --until 1d
chain-home quota boost --json
chain-home quota boost --clear claude --scope engine
chain-home quota boost --clear-all
```

1. `--score`만 주면 점수만, `--max-slots`만 주면 슬롯만 지정합니다. `--until`은 분, 시간, 일 단위 또는 Unix 초, RFC3339 시각을 받습니다. 모든 형식에서 허용 기간은 60초~30일입니다. 같은 대상과 범위를 다시 지정하면 기존 설정이 교체됩니다.
2. 풀과 엔진의 가점은 합계 200점까지, 슬롯은 둘 중 큰 값을 적용합니다. 슬롯 목표는 최대 16개입니다. 전체 상한은 배정 가능한 풀에서 늘어난 슬롯 수만큼 최대 16개까지 높아집니다. 기존 상한이 더 높으면 유지합니다.
3. 대기 중이거나 최신 잔여율이 5% 이하인 풀에는 부스트가 적용되지 않습니다. 5% 초과 15% 이하에서는 슬롯 목표를 2개로 제한합니다. `excluded_pools`와 요청한 등급을 지키며 엔진 부스트는 해당 엔진이 배정 후보일 때만 풀의 슬롯을 늘립니다. 작업 수를 생략하면 양수 가점이 적용되는 비상 엔진만 자동으로 후보에 포함됩니다. 슬롯만 늘리면 기존 우선순위를 유지합니다.
4. 실시간 대시보드에서 2시간, 4시간, 8시간 중 하나를 선택하고 풀의 집중 투입 또는 엔진 이름을 한 번 누릅니다. 게이지 아래에서 만료 시간을 확인하고 개별 또는 전체 해제할 수 있습니다. 오프라인 스냅샷은 읽기 전용입니다.
5. `chain-home quota boost <target> --extend --until 2h`는 해당 풀이나 엔진의 기존 만료 시각에 2시간을 더합니다(미활성·직전 만료 대상은 기본 설정으로 새로 생성). `chain-home quota boost --extend`는 활성 부스트 전체를 4시간씩 연장합니다. 대시보드에서는 `+2시간`, `+4시간`, `+8시간`으로 개별 부스트를, `전체 +N시간`으로 전체를 한 번에 연장합니다.
6. 루프백 전용 `POST /api/boost`에는 `X-Chain-Home-Action: boost` 헤더 하나와 JSON 본문이 필요합니다. 예시는 `{"action":"set","scope":"pool","target":"openai","durationSec":7200}`입니다. 연장에는 `extend` 또는 `extendAll`, 해제에는 `clear` 또는 `clearAll`을 사용합니다. Orca가 꺼져 있어도 동작합니다.

전역 CLI 설정과 워커 모드:

`chain-home modes`로 전역 CLI 설정과 워커 실행 인자에 적용할 모드를 조회하거나 전환합니다. 설정은 `~/.config/chain-home/modes.json`에 영구 저장합니다. 모드 변경 또는 `chain-home modes --sync` 실행 시 기존 `state/modes.json`을 이관하고 `~/.claude/settings.json`과 `~/.codex/config.toml`을 동기화합니다. 기존 파일은 설정 폴더의 `backups`에 백업하며 모드를 끄면 기록한 이전 값을 복원합니다. 파일이 손상되었거나 알 수 없는 필드가 있으면 덮어쓰지 않고 오류로 종료합니다.

```sh
chain-home modes
chain-home modes --claude-ultracode on
chain-home modes --gpt-persistent on
chain-home modes --gpt-astra-persistent on
chain-home modes --json
chain-home modes --sync
chain-home modes --clear-all
```

1. Claude UltraCode를 켜면 `claude` CLI의 `readonly` 워커와 모델 이름에 `haiku`가 포함된 워커에는 `"ultracode":false`를 지정합니다. 나머지 `write` 워커에는 `"ultracode":true`를 지정합니다. `--` 앞의 마지막 `--settings`가 인라인 JSON 객체이면 해당 값을 병합하고, 인자가 없으면 새로 추가합니다.
2. 사용자 지정 엔진의 마지막 `--settings` 값이 파일 경로이거나 유효한 JSON 객체가 아니면 설정을 그대로 두고 `[ORCH-MODE-SKIP]`을 출력합니다. 이때 UltraCode가 켜져 있어도 `readonly` 또는 `haiku` 워커는 로그에 `mode=ultracode-off`를 표시하고 `"ultracode":false`를 추가하지 않습니다.
3. GPT Persistent(`--gpt-astra-persistent`, 별칭 `--gpt-persistent`)는 `codex` CLI에서 `~/.codex/models_cache.json`(`CHAIN_HOME_CODEX_HOME`)의 `supported_reasoning_levels`에 `"persistent"`가 포함된 GPT 모델(날짜 스냅샷 접미사 포함)을 자동 감지해 적용합니다. 캐시가 없거나 손상되었거나 해당 모델 항목이 없으면 `gpt-6.3-astra` 규칙으로 폴백합니다. 지원 모델의 `write` 워커에서만 기존 `model_reasoning_effort` 재정의(`-c`, `--config`, `-c=...`, `--config=...`, `-cmodel_reasoning_effort=...`)만 제거하고 다른 설정 인자는 유지한 채 `-c model_reasoning_effort="persistent"`를 주입합니다.
4. GPT Persistent를 켜면 `readonly` 워커나 미지원 모델은 Chain Home 엔진에 지정된 `-c model_reasoning_effort=...` 값을 유지합니다. 별도 지정 없이 실행하는 Codex는 `~/.codex/config.toml`에 동기화된 전역 값 `model_reasoning_effort = "persistent"`를 상속합니다.
5. 적용된 모드는 표준 오류의 `[ORCH-MODE]`와 실행 중인 워커 카드의 배지로 표시합니다. `chain-home modes` 텍스트 출력에는 자동 감지된 Persistent 지원 모델 목록도 함께 표시합니다.
6. 실시간 대시보드의 세션 자동 적용 바에서 Claude UltraCode와 GPT Persistent를 한 번 눌러 전환할 수 있으며, 툴팁에 스냅샷의 `persistentModels` 목록을 표시합니다. 오프라인 스냅샷에서는 비활성화됩니다. 루프백 전용 `POST /api/modes`에는 `X-Chain-Home-Action: modes` 헤더 하나와 JSON 본문(`{"claudeUltracode":true}`, `{"gptAstraPersistent":false}`, `{"clearAll":true}` 등)이 필요합니다. Orca가 꺼져 있어도 동작합니다.

</details>

<details>
<summary>공회전 감시(watch), 모델 강등 감지(Claude, Codex), 로컬 대시보드 옵션</summary>

공회전 감시와 기상:

`chain-home watch`는 실행 중인 CLI 워커와 Orca 세션을 조회합니다. `--json`으로 결과를 확인하고 `--no-orca`로 CLI 워커만 조회할 수 있습니다. `--workdir`의 기본값은 현재 폴더입니다.

1. `chain-home watch --wake --dry-run`으로 다음 동작을 확인합니다. Orca 작업 목록만 조회하며 메시지를 보내거나 `watchdog.json`을 변경하지 않습니다.
2. `chain-home watch --wake`는 한 번 실행합니다. `--daemon`을 추가하면 Ctrl+C까지 반복합니다. `--interval-sec`의 최솟값은 10초, `--timeout-sec`의 최솟값은 1초입니다.
3. 기본 설정에서 작업 중인 세션이 10분간 멈추면 `nudge`로 진행 상황을 묻습니다. 5분 뒤에도 변화가 없으면 `interrupt`로 작업 재개를 요청합니다. 다시 5분이 지나면 `escalate`로 자동 기상을 멈추고 담당 봇이 있으면 한 번 알립니다. 봇 홈에는 다시 알리지 않습니다. 진행 시각이 갱신되거나 작업 상태를 벗어나면 횟수를 초기화합니다. 호출자 자신과 활동 시각이 없는 세션은 자동 기상에서 제외합니다.
4. `chain-home watch --target dispatch:example --force-wake`에서 예시 주소를 실제 주소로 바꾸면 즉시 요청합니다. 중단 신호를 함께 보내려면 `--interrupt`를 추가합니다.

사용자 `config.toml`의 기본값은 다음과 같습니다. 저장소 `.chain-home.toml`로 감시 설정을 변경할 수 없습니다.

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

`chain-home run`은 CLI 표준 출력과 표준 오류가 모두 멈춘 시간을 측정합니다. 엔진 설정의 `idle_timeout_sec`은 전역 제한을 초 단위로 재정의합니다. 0은 해당 엔진의 감시를 끕니다. 생략하면 전역 `enabled`가 켜져 있고 `stall_timeout_sec`이 양수일 때만 적용합니다. 읽기 전용이거나 Git 변경이 없는 쓰기 작업이면 같은 등급의 다른 풀을 우선 선택합니다. 대체 풀이 없거나 엔진을 직접 지정하면 같은 엔진을 재시도합니다. 변경된 쓰기 작업이나 재시도 한도 도달 시 `[ORCH-STALL-HALT]`와 종료 코드 124를 확인하세요. `status --json`에서 `workerStalls`와 `sessionWakes`를 확인할 수 있습니다.

`chain-home ui --watch` 또는 `auto_wake_in_ui = true`로 실시간 감시와 자동 기상을 켭니다. 공회전 시간과 기상 횟수, 에스컬레이션 상태는 배지로 표시됩니다. 실시간 화면의 `강제기상`은 첫 요청 이후 중단 신호를 포함합니다. `POST /api/wake`는 루프백 Host와 `X-Chain-Home-Action: wake`를 요구합니다. Origin이 있으면 HTTP 루프백만 허용합니다. JSON 본문은 `{"address":"dispatch:example","interrupt":false}` 형식으로 최대 4096바이트입니다.

Claude 모델 강등 감지:

Claude `stream-json`의 `assistant` 프레임 중 메인 세션의 모델만 요청 모델과 비교합니다. 서브에이전트와 사이드체인 프레임은 강등 판정에서 제외하지만, 해당 프레임의 한도 거부 기록은 재시도 대기 시간에 반영합니다. 이들 프레임이 있으면 `result.modelUsage`로 메인 모델을 추정하지 않습니다.

Codex 모델 강등 감지:

Codex와 `openai`, `openai-*` 풀의 CLI 래퍼는 실행 배너의 세션 ID 또는 JSON 출력의 `thread.started` 이벤트로 로컬 rollout 파일을 찾습니다. `token_usage_record.payload.model`에 기록된 모델을 모두 비교하고, 유효한 사용 기록이 없을 때만 `turn_context.payload.model`을 사용합니다. 요청 모델명에 OpenAI 날짜 접미사 `-YYYY-MM-DD`만 붙은 경우 같은 모델로 봅니다.

모델이 다르면 `[ORCH-MODEL-DOWNGRADE]`를 표시합니다. `--engine`으로 직접 지정하면 경고만 표시합니다. `--tier` 실행이 읽기 전용이거나 쓰기 전후 Git 작업 트리가 같으면 제외 목록과 OpenAI 계열 풀을 건너뛰고 같은 등급의 다른 공급자로 재시도할 수 있습니다. 전환 시 `[ORCH-DOWNGRADE-REROUTE]`가 표시되고 최초 강등은 `status --json`과 `report`에 남습니다.

세션 기록이 없으면 강등으로 판정하지 않습니다. 서버가 다른 모델로 처리하면서 메타데이터에 요청 모델명만 남기면 클라이언트에서 감지할 수 없습니다.

로컬 대시보드 옵션:

`chain-home ui --open`은 루프백 서버를 시작하고 브라우저를 엽니다. 화면은 3초마다 갱신됩니다. 자동 갱신 중에 ‘새로고침’을 누르면 현재 조회가 끝난 뒤 한 번 더 조회합니다. 기본 포트 7420을 사용 중이면 `--port 0`으로 빈 포트를 선택하세요. Ctrl+C로 종료합니다.

`chain-home ui --snapshot out.html`은 새 파일에 오프라인 화면을 저장하고, `chain-home ui --json`은 같은 시점의 데이터를 출력합니다. `ui --no-orca`는 Orca를 통한 작업, 메시지, Claude 사용량 조회를 모두 끕니다. 내보낸 파일에는 작업 경로와 실행 기록이 포함됩니다.

저장소 루트, 작업 디렉터리 또는 등록한 프로젝트에 선택 사항인 `.chain-home-milestones.json`을 두세요. `progress`를 생략하면 완료한 단계의 비율로 계산합니다.

```json
{"project":"Demo","milestones":[{"title":"Release","steps":[{"label":"Build","done":true},{"label":"Review","done":false}]}]}
```

</details>

<details>
<summary>출시 전 체크리스트(checklist), 형식 검증(verify), 공급자 전환과 익명 리포트</summary>

출시 전 체크리스트:

`chain-home checklist`는 50개 항목에서 프로젝트에 해당하는 항목을 고르고, 28개 정적 검사와 검증 이력으로 검토 범위를 좁힙니다. 기본 실행은 읽기 전용이며 모델을 호출하지 않습니다. 출력되는 토큰 절감 수치는 고정 기준선 `22,500`토큰 대비 휴리스틱 추정치이며 런타임 실측 절감값이 아닙니다.

20번은 빈 `catch`, `except: pass`와 종료 위험 지점을, 27번은 1,000줄 초과 파일과 경고 억제 지시문을 0토큰으로 찾습니다. 두 검사는 테스트 파일을 제외하고 Rust 파일은 줄 시작의 첫 `#[cfg(test)]` 앞까지만 읽습니다. 경고에는 전체 건수와 예시 파일을 최대 4개 표시합니다.

[변경 검토 기준](agents/diff-auditor.md)과 [검증 템플릿](templates/verification-standard/lint-boundary.checklist.md)은 경계값 테스트, 상태 타입, 자원 관리 등 9가지 기준을 공유합니다. 템플릿의 선택 규칙을 적용하면 새로 추가한 강제 변환이나 빈 예외 처리 등을 `static-audit`에서 차단할 수 있습니다.

```sh
chain-home checklist --mode dev --diff HEAD~1
chain-home checklist --mode release --format ai-brief
chain-home checklist --mode release --strict-p0 --format json
```

1. `--workdir` 또는 `--repo`로 저장소를 선택합니다. `HEAD~1`은 마지막 커밋을 비교합니다. `WORKTREE`는 스테이징 전후 변경과 추적되지 않은 파일을 검토 범위에 반영합니다. Git 저장소에서 정적 검사는 추적 파일을 대상으로 합니다.
2. `--format ai-brief`는 추가 검토 항목만 출력합니다. 차단 원인은 기본 텍스트나 JSON에서 확인하세요. 릴리스 모드에서 P0 정적 실패는 종료 코드 2를 반환합니다. `--strict-p0`를 켜면 미검증 또는 확인 기한이 지난 P0도 차단합니다.
3. 검토를 마치면 `chain-home checklist --record-pass 20,27 --evidence "검증 완료"`로 HEAD를 기록합니다. 운영 항목은 `chain-home checklist --attest 39 --by owner --ttl-days 90`으로 확인합니다. 관련 파일이 바뀌면 다시 검토합니다.
4. `--state`로 저장 위치를 바꿀 수 있습니다. 대시보드는 기본 파일 `docs/verification/launch-checklist-state.json`의 기록 건수만 표시합니다. 실행 예시는 `init`이 설치하는 `launch-checklist` 스킬에 있습니다.

형식 검증:

신뢰하는 저장소에서 `chain-home verify .`를 실행하면 TLA+ 설정과 Rust Kani 하네스, Lean 4 프로젝트를 찾고 설치된 도구로 검사합니다. Kani와 Lake는 프로젝트 코드를 실행할 수 있습니다. `--tool tla`, `--tool kani`, `--tool lean`으로 범위를 고르고 `--json`으로 결과를 저장할 수 있습니다. 도구가 없으면 SKIP으로 집계하며 `--strict`에서는 실패로 처리합니다. 명세가 없는 경우 검사 건수는 0입니다.

TLC는 Java와 `TLA2TOOLS_JAR`로 지정한 파일을 사용합니다. [RunnerGuard 상태도](docs/verification/statecharts/RunnerGuard.md)의 정상 구성과 오류 구성을 함께 검사합니다. 오류 구성은 불변식 위반이 확인되어야 통과합니다.

`chain-home scaffold`는 기능과 근거를 연결하는 `feature-map.template.md`, 검증 명령의 입출력을 정하는 `verify-cli.contract.md`, 린트 범위를 기록하는 `lint-boundary.checklist.md`, 상태 전이와 TLA+ 모델을 작성하는 `statechart-and-tla.template.md`, Rust 정책 함수를 검증하는 `rust-kani-contracts.template.md`를 설치합니다.

공급자 전환과 익명 리포트:

```sh
chain-home init --provider-neutral --dry-run
chain-home init --provider-neutral
chain-home report --format markdown
chain-home report --since-days 7 --pool anthropic --engine claude --format json --output report.json
```

`lite`에서도 모든 호스트에 공통으로 `AGENTS.md` 규칙을 병합하며 Claude 훅을 설치하지 않습니다. 사용자 설정 폴더의 `config.multi-provider.toml`과 저장소의 `.chain-home.example.toml`은 예시입니다. 모델 이름과 환경 변수를 확인하고 필요한 항목만 각각 `config.toml`과 `.chain-home.toml`에 병합하세요. OpenAI, Gemini, Anthropic CLI와 로컬 OpenAI 호환 HTTP 엔진을 같은 `--tier`에서 선택할 수 있습니다. 로컬 예시는 `LOCAL_LLM_API_KEY`를 사용합니다.

`chain-home report`는 최근 30일의 모델 강등, 삭제 차단, 읽기 전용 변경과 현재 저장된 풀 한도를 외부 조회 없이 보여줍니다. 기본 형식은 `markdown`이며 `text`와 `json`도 지원합니다. `--since-days 0`은 전체 기간, `--pool`은 풀과 해당 엔진, `--engine`은 실행 이력만 필터링합니다. 사건별 상세는 종류별 최신 50건까지 표시합니다. 경로, 코드, 프롬프트, 브랜치, 메모, 실행 ID는 제외하고 사용자 지정 이름은 익명으로 표시합니다. `--output`은 보호 경로에 저장할 수 없습니다.

외부 공유 전 사건 시각과 엔진별 건수를 검토하세요. `chain-home report --coarse-time`은 사건과 한도 초기화 시각을 UTC 날짜로 줄입니다. 보고서 생성 시각은 유지합니다.

</details>

<details>
<summary>정적 감사 규칙, 자동 머지 판정, 엄격 모드, 워커 TOML 설정과 호스트 훅 명령</summary>

정적 감사 규칙, 스테이징 검사, 브랜치 비교:

`static-audit`은 전체 AST 파싱 대신 정규식과 문자열 기반으로 변경분을 빠르게 1차 점검합니다. 바이너리, 512 KiB 초과 파일, 서브모듈, 병합 충돌(unmerged), 읽기 불가 파일은 내용 스캔에서 제외되며 결과에 `scanned_files`, `skipped_files`, `skip_reasons`, `coverage_complete`로 노출됩니다. 제외 파일이 있으면 텍스트 출력에도 스캔 건수, 사유별 제외 건수와 최대 10개 경로를 함께 표시합니다.

기본 검사는 HEAD와 현재 작업 트리를 비교하고 미추적 파일도 확인합니다. `--cached`는 인덱스에 스테이징된 내용만 읽습니다. 새 파일은 `git add` 이후 포함되며, 그 뒤에 수정한 내용은 다시 스테이징할 때 포함됩니다.

`--cached`를 쓰면 두 명령 모두 Git 인덱스의 `.chain-home.toml`을 적용합니다. 이 옵션이 없으면 `static-audit`은 작업 트리의 설정을, `check-automerge`는 비교 기준의 설정을 사용합니다. 인덱스나 비교 기준에 설정이 없으면 전역 설정만 적용합니다.

`--base origin/main`은 HEAD와 대상 브랜치의 공통 조상(merge-base)을 자동으로 찾습니다. `--base A...B`는 A와 B의 공통 조상을 기준으로 현재 작업 트리(`--cached` 사용 시 인덱스)를 검사합니다. 빈 쪽은 HEAD입니다. 트리 ID를 직접 주거나 단일 기준 브랜치와 공통 조상이 없으면 지정한 트리를 기준으로 삼습니다.

| 기본 규칙 | 검사 대상 | 이번 실행에서 허용 |
| --- | --- | --- |
| `new_md` | 허용한 경로 접두사 밖에 추가된 Markdown 파일 | `--allow-new-md` |
| `forbidden_style` | 문서와 소스 주석에 추가된 굵은 서식과 긴 대시 | `--allow-style` |
| `workaround_comment` | 임시 조치 주석, 지연값 0인 타이머 호출 | `--allow-workaround` |
| `test_weakening` | 테스트 건너뛰기와 항상 참인 단언문 | `--allow-test-weakening` |
| `proof_weakening` | 증명 생략, 모순 가정, TLC 불변식 주석 처리 | 사용자 설정에서 지정 |
| `branding_injection` | AI 저작 표시와 상투적인 면책 문구 | `--allow-branding` |

여섯 규칙은 기본으로 켜져 있습니다. 기본 규칙을 끄려면 사용자 설정 파일의 `[static_audit]`에서 해당 값을 `false`로 지정하세요. 새 Markdown은 기본으로 `docs/verification/` 아래에서 허용합니다. 사용자 정의 정규식은 추가된 줄에서 검사하며 `path_pattern`으로 파일 범위를 정할 수 있습니다.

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

자동 머지 판정 기준과 종료 코드:

`chain-home check-automerge . --base main`의 기본 통과 조건은 정적 감사 통과, 변경 파일 5개 이하, 추가·삭제 합계 200줄 이하입니다. 고위험 경로나 새 고위험 심볼이 있으면 수동 검토가 필요합니다. 위험 경로에는 가드 설정과 마커, 인증, 결제, 패키지 매니페스트, GitHub 워크플로가 포함됩니다. 파일 이름이 바뀌면 이전 경로와 새 경로를 모두 확인합니다.

바이너리와 512 KiB 초과 파일은 정적 감사에서 내용을 건너뜁니다. 이런 파일이 있거나 검증 템플릿을 한 번에 4개 이상 추가하면 `MANUAL_REVIEW_REQUIRED`로 판정합니다.

`ELIGIBLE`은 변경분 검사 통과를 뜻합니다. 이 명령은 테스트를 실행하거나 머지하지 않습니다. 머지 전에는 같은 변경분에 대해 `./check` 또는 CI의 프로젝트 테스트도 통과했는지 확인하세요.

`[automerge]`에서 `max_files`, `max_lines`와 위험 패턴을 조정할 수 있습니다. 두 검사 모두 통과 시 종료 코드 0, 위반 또는 수동 검토 시 1, 실행 오류 시 2를 반환합니다.

엄격 모드 선택:

사용자 `config.toml` 또는 `local.toml`의 첫 번째 표 위에 아래 설정을 넣습니다. 저장소의 `.chain-home.toml`로 훅 정책과 워커 엔진을 바꿀 수 없습니다.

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

직접 수정 차단은 관리 대상에 적용합니다. 종료 검증을 사용하려면 호스트의 `PostToolUse`와 `Stop` 이벤트에 각각 `chain-home hook PostToolUse`와 `chain-home hook Stop`을 별도로 연결하세요. `[deletion_watch]`를 켜면 `stop_gate_mode = "off"`여도 `PreToolUse`, `PostToolUse`, `Stop` 3계층 삭제 감시가 동작하며, `[deletion_watch.dataset]`이 JSON·JSONL·CSV·TSV·SQLite(WAL 포함)·XLSX 파일의 행 손실, 시트·컬럼 삭제, 필드 비움·축소를 `PostToolUse`/`Stop`에서 자동 감지합니다(`package.json` 등 설정 JSON 제외). 수동 검증이나 게이트에는 `chain-home dataset-diff <BEFORE> <AFTER>` 또는 `chain-home dataset-diff --git <PATH> [--base HEAD] [--json]`(통과 0, 손실 1, 오류·건너뜀 2)을 사용합니다. 저장소의 `.chain-home.toml`로는 `[deletion_watch]`와 `[quota]` 설정을 약화시킬 수 없습니다. 미확인 실행 ID, 완료 대기 중인 쓰기, 검사가 끝나지 않은 변경에 대해 한 번만 재시도를 요청합니다. 검증된 하위 워커는 제외합니다. 별도 제목 없이 실행한 워커의 `ORCH-...` ID를 문장에 넣으면 됩니다.

CLI·HTTP 워커 실행과 TOML 설정 순서:

```sh
chain-home run --engine auto --mode readonly --workdir . --prompt "현재 변경분을 검토하세요."
chain-home run --engine openai-api --mode readonly --workdir . --prompt-file CHANGELOG.md
chain-home status --limit 5
```

`auto`는 설치된 CLI(`codex`, `claude`, `agy`, `gemini`)를 먼저 찾고, `readonly` 모드에서는 HTTP 엔진도 찾습니다. HTTP 워커에는 프롬프트 내용이 전송됩니다. 파일 검토를 맡기려면 해당 코드나 diff를 프롬프트 파일에 넣으세요. `--model`로 모델을 지정하고 `--conversation-id`로 장부 기록을 대화에 연결할 수 있습니다. 위치 인자 형식은 `chain-home run ENGINE MODE WORKDIR PROMPT_FILE`입니다.

| HTTP 엔진 | 키를 읽는 환경 변수 |
| --- | --- |
| `openai-api` | `OPENAI_API_KEY` |
| `anthropic-api` | `ANTHROPIC_API_KEY` |
| `gemini-api` | `GEMINI_API_KEY` |

HTTP 엔진에 쓰기를 맡길 때는 `--mode write --apply-patch`를 사용합니다. 워커가 반환한 unified diff는 `git apply --check`를 통과한 뒤 적용됩니다.

가드 설정은 기본값, 플러그인의 선택적 `projects.json`, `~/.config/chain-home/config.toml`, 같은 디렉터리의 `local.toml`, 저장소 루트의 `.chain-home.toml` 순서로 읽습니다. 사용자 설정인 `local.toml`은 프로젝트 목록과 규칙을 확장할 수 있습니다. 저장소의 `.chain-home.toml`은 검사 추가나 변경 규모 상한 축소처럼 규칙을 강화하는 설정만 적용합니다. 전역 규칙이나 사용자 규칙을 끄거나 완화할 수 없습니다.

사용자 설정 디렉터리는 `CHAIN_HOME_CONFIG_DIR`로, 그 상위 디렉터리는 `XDG_CONFIG_HOME`으로 지정합니다. 엔진 정의와 자격 증명 명령은 사용자 `config.toml`과 `local.toml`에서만 읽습니다.

다음은 사용자 설정 예시입니다. `secret_cmd`가 `pass`에서 읽은 키 한 줄을 CLI 자식 프로세스의 `secret_env`에 전달합니다.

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
secret_env = "ANTHROPIC_API_KEY"
secret_cmd = ["pass", "show", "services/anthropic"]
fallback_engine = "gemini-api"
limit_pattern = "(?i)rate limit|quota"
```

출력이나 오류가 정규식과 일치하면 `fallback_engine`을 실행합니다. 실패 종료는 `limit_pattern`, 정상 종료는 `fallback_on_exit0_pattern`을 사용합니다. 사용자 정의 HTTP 엔진에는 `kind = "http"`, `provider`, `endpoint`, `model`과 `api_key_env` 또는 `api_key_cmd`를 설정합니다.

호스트 연결용 명령과 자체 점검:

| 호출 | 용도 |
| --- | --- |
| `chain-home hook EVENT [--host HOST]` | 표준 입력으로 호스트 이벤트 JSON을 받습니다. 호스트는 `auto`, `claude`, `antigravity`입니다. |
| `chain-home record-worker --event worker_start --run-id ID` | 외부 워커 시작을 기록합니다. 종료 시 `--event worker_run --change-verdict VERDICT`로 결과를 기록합니다. |
| `chain-home leaf-token issue --run-id ID --mode write --workdir .` | 현재 디렉터리와 하위 경로로 제한한 쓰기 토큰을 발급합니다. `leaf-token revoke --run-id ID`로 회수합니다. |
| `chain-home resolve-path PATH` | 홈 디렉터리, 상대 경로와 기존 심볼릭 링크를 해석합니다. |
| `chain-home --self-test` | 임시 저장소에서 기본 및 엄격 모드, 정적 검사, 자동 머지 판정, 등급 선택, 커밋 전 훅과 장부를 검사합니다. |

</details>

## 버전과 라이선스

버전은 SemVer `x.x.x`를 따릅니다. [변경 기록](CHANGELOG.md), [릴리스 절차](RELEASING.md)

라이선스는 `MIT OR Apache-2.0`입니다. [MIT](LICENSE-MIT), [Apache-2.0](LICENSE-APACHE)
