# Chain Home Command

기본 `lite` 모드는 모델이나 API 키 없이 `static-audit`으로 Git 변경분을 0토큰으로 검사하고, `check-automerge`로 조건부 자동 머지 가능 여부를 판정합니다.

머지 전에는 같은 변경분으로 `./check` 또는 CI에서 프로젝트 테스트를 실행하세요.

`full` 모드의 가드 훅은 관리 대상 저장소에서 AI의 직접 수정을 막고 쓰기 작업을 워커에게 맡깁니다.

`run`은 워커를 실행하고 실제 파일 변경 여부와 실행 ID를 장부에 기록합니다.

```text
요청 -> 문지기(PreToolUse) -> 워커(run) -> 0토큰 검사(static-audit) -> 보고
```

[English documentation](README.en.md)

## 설치

Git을 준비하고 아래 방법 중 하나로 `chain-home` 실행 파일 하나를 설치하세요.

| 환경 | 설치 방법 |
| --- | --- |
| macOS, GNU/Linux | 이 저장소에서 `bash install.sh`를 실행하고 `$HOME/.local/bin`을 `PATH`에 추가합니다. 버전과 경로 지정 예시는 `bash install.sh --version 1.2.3 --prefix "$HOME/bin"`입니다. 기본 설치 경로는 `CHAIN_HOME_INSTALL_DIR`로 설정할 수 있습니다. |
| Windows x64 | 저장소 루트에서 PowerShell로 `.\install.ps1`을 실행합니다. 버전을 지정하려면 `.\install.ps1 -Version 1.2.3`를 사용하세요. 설치기가 `$env:LOCALAPPDATA\ChainHome\bin`을 현재 세션과 사용자 `PATH`에 추가합니다. |
| Rust 1.89+ | `cargo install --locked --git https://github.com/conlabx1/chain-home-command` |
| 직접 설치 | macOS와 GNU/Linux는 CPU에 맞는 x86_64 또는 arm64 tar.gz, Windows x64는 ZIP을 받습니다. 압축 파일의 SHA-256과 `SHA256SUMS.txt`의 해당 값을 비교한 뒤 실행 파일을 `PATH`에 둡니다. [GitHub Releases](https://github.com/conlabx1/chain-home-command/releases) |

두 설치 스크립트는 기본으로 최신 릴리스를 받아 SHA-256을 확인합니다.

`SHA256SUMS.txt`는 다운로드 무결성을 확인합니다. 빌드 출처 증명(provenance) 워크플로가 적용된 릴리스에서는 선택적으로 `gh attestation verify`로 GitHub Actions 빌드 출처를 검증할 수 있습니다. 아래 예시는 다운로드한 압축 파일(`.tar.gz` 또는 `.zip`)과 설치된 실행 파일을 각각 검증합니다.

```sh
gh attestation verify chain-home-<target>.tar.gz --repo conlabx1/chain-home-command
gh attestation verify "$(command -v chain-home)" --repo conlabx1/chain-home-command
```

업그레이드 후 `chain-home init --mode full`을 다시 실행하면 선택한 호스트의 훅 실행 파일이 자동으로 갱신됩니다. `--force`는 필요 없으며 내용이 같은 파일은 그대로 둡니다.

## 상황별 30초 시작

작업할 Git 저장소의 루트에서 시작하세요.

### A. 0토큰 검사만 사용

```sh
chain-home init
chain-home static-audit .
```

기본 모드 `lite`는 설정, 호스트별 스킬, 검증 템플릿을 설치합니다. 모델이나 API 키 없이 검사할 수 있습니다.

### B. Claude Code에 가드 훅 연결

```sh
chain-home init --mode full --host claude --dry-run
chain-home init --mode full --host claude
chain-home check .
```

첫 명령은 설치 예정 경로와 병합할 훅 명령을 보여줍니다. 두 번째 명령은 기존 사용자 설정을 보존하며 훅을 연결합니다. 기본 자동 감지 기준은 Git 추적 파일 30개입니다. 작은 저장소도 관리하려면 루트에서 `touch .chain-home`을 실행하세요. `check .`에서 적용 여부와 이유를 확인할 수 있습니다.

### C. Antigravity 플러그인 연결

```sh
chain-home init --mode full --host antigravity
chain-home check .
```

플러그인과 훅이 설치됩니다. Claude와 Antigravity는 관리 대상에서 쓰기 작업과 워커 호출을 확인하고, 종료 전에 감사 근거를 확인합니다.

파일 조회, `git diff`, 테스트 실행만 한 경우에는 `Stop` 훅이 현황 보고를 요구하지 않습니다. 관리 대상 파일을 수정했거나 수정 시도가 차단된 경우, 또는 읽기 전용을 포함해 워커를 호출한 경우에는 답변에 `[Chain Home 현황]`을 포함하세요.

### D. Codex 규칙, 커밋 전 검사, PR 검사 연결

```sh
chain-home init --mode full --host codex
```

Codex는 `AGENTS.md`에 규칙 블록을 병합하고 `.chain-home.toml`을 설치합니다. 커밋할 변경분을 검사하려면 `.git/hooks/pre-commit`에 다음 내용을 저장하고 `chmod +x .git/hooks/pre-commit`을 실행하세요. 기존 훅이 있다면 그 안에 `chain-home static-audit --cached || exit $?`를 추가하세요.

```sh
#!/bin/sh
exec chain-home static-audit --cached
```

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

## 일상 명령

| 명령 | 언제 사용하나요? |
| --- | --- |
| `init` | 저장소를 준비합니다. `--target-dir`로 경로를, `--host`로 도구를 선택합니다. 기본 호스트는 `all`입니다. `--dry-run`으로 변경을 미리 봅니다. `--no-scaffold`는 `docs/verification/` 템플릿 생성을 건너뛰고, `--opt-in`은 새 `config.toml`을 자동 감지가 꺼진 상태로 만듭니다. |
| `static-audit [PATH]` | 커밋 전 변경분을 검사합니다. `--json`은 파일, 줄 번호와 위반 규칙을 출력합니다. |
| `check-automerge [PATH]` | 자동 머지 대상인지, 수동 검토가 필요하면 그 이유가 무엇인지 확인합니다. 별칭은 `automerge`입니다. |
| `run` | `--engine`, `--mode`, `--workdir`와 `--prompt` 또는 `--prompt-file`을 지정해 워커를 실행합니다. |
| `status [--limit N] [--json]` | 장부 전체의 실행 통계, 무변경률, 차단 건수와 최근 이벤트를 확인합니다. |
| `check [PATH] [--json]` | 해당 경로에 가드를 적용하는지 확인하고 판정 이유를 읽습니다. |
| `engines [--json]` | 사용할 수 있는 CLI·HTTP 엔진과 별칭, 폴백을 확인합니다. |
| `scaffold [DIR]` | `docs/verification/`에 검증 템플릿 4종과 안내서를 생성합니다. `--force`는 기존 템플릿 교체, `--dry-run`은 미리보기입니다. [템플릿 안내서](templates/verification-standard/README.md) |

## 상세 사용법

<details>
<summary>정적 감사 규칙, 스테이징 검사, 브랜치 비교</summary>

기본 검사는 HEAD와 현재 작업 트리를 비교하고 미추적 파일도 확인합니다. `--cached`는 인덱스에 스테이징된 내용만 읽습니다. 새 파일은 `git add` 이후 포함되며, 그 뒤에 수정한 내용은 다시 스테이징할 때 포함됩니다.

`--cached`를 쓰면 두 명령 모두 Git 인덱스의 `.chain-home.toml`을 적용합니다. 이 옵션이 없으면 `static-audit`은 작업 트리의 설정을, `check-automerge`는 비교 기준의 설정을 사용합니다. 인덱스나 비교 기준에 설정이 없으면 전역 설정만 적용합니다.

`--base origin/main`은 HEAD와 대상 브랜치의 공통 조상(merge-base)을 자동으로 찾습니다. `--base A...B`는 A와 B의 공통 조상을 기준으로 현재 작업 트리(`--cached` 사용 시 인덱스)를 검사합니다. 빈 쪽은 HEAD입니다. 트리 ID를 직접 주거나 단일 기준 브랜치와 공통 조상이 없으면 지정한 트리를 기준으로 삼습니다.

| 기본 규칙 | 검사 대상 | 이번 실행에서 허용 |
| --- | --- | --- |
| `new_md` | 허용한 경로 접두사 밖에 추가된 Markdown 파일 | `--allow-new-md` |
| `forbidden_style` | 문서와 소스 주석에 추가된 굵은 서식과 긴 대시 | `--allow-style` |
| `workaround_comment` | 임시 조치 주석, 지연값 0인 타이머 호출 | `--allow-workaround` |
| `test_weakening` | 테스트 건너뛰기와 항상 참인 단언문 | `--allow-test-weakening` |
| `branding_injection` | AI 저작 표시와 상투적인 면책 문구 | `--allow-branding` |

다섯 규칙은 기본으로 켜져 있습니다. 기본 규칙을 끄려면 사용자 설정 파일의 `[static_audit]`에서 해당 값을 `false`로 지정하세요. 새 Markdown은 기본으로 `docs/verification/` 아래에서 허용합니다. 사용자 정의 정규식은 추가된 줄에서 검사하며 `path_pattern`으로 파일 범위를 정할 수 있습니다.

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

</details>

<details>
<summary>자동 머지 판정 기준과 종료 코드</summary>

`chain-home check-automerge . --base main`의 기본 통과 조건은 정적 감사 통과, 변경 파일 5개 이하, 추가·삭제 합계 200줄 이하입니다. 고위험 경로나 새 고위험 심볼이 있으면 수동 검토가 필요합니다. 위험 경로에는 가드 설정과 마커, 인증, 결제, 패키지 매니페스트, GitHub 워크플로가 포함됩니다. 파일 이름이 바뀌면 이전 경로와 새 경로를 모두 확인합니다.

바이너리와 512 KiB 초과 파일은 정적 감사에서 내용을 건너뜁니다. 이런 파일이 있거나 검증 템플릿을 한 번에 4개 이상 추가하면 `MANUAL_REVIEW_REQUIRED`로 판정합니다.

`ELIGIBLE`은 변경분 검사 통과를 뜻합니다. 이 명령은 테스트를 실행하거나 머지하지 않습니다. 머지 전에는 같은 변경분에 대해 `./check` 또는 CI의 프로젝트 테스트도 통과했는지 확인하세요.

`[automerge]`에서 `max_files`, `max_lines`와 위험 패턴을 조정할 수 있습니다. 두 검사 모두 통과 시 종료 코드 0, 위반 또는 수동 검토 시 1, 실행 오류 시 2를 반환합니다.

</details>

<details>
<summary>CLI·HTTP 워커 실행과 TOML 설정 순서</summary>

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

HTTP 쓰기 작업은 엔진을 직접 선택하고 `--mode write --apply-patch`를 사용합니다. 워커가 반환한 unified diff는 `git apply --check`를 통과한 뒤 적용됩니다.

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

</details>

<details>
<summary>호스트 연결용 명령과 자체 점검</summary>

| 호출 | 용도 |
| --- | --- |
| `chain-home hook EVENT [--host HOST]` | 표준 입력으로 호스트 이벤트 JSON을 받습니다. 호스트는 `auto`, `claude`, `antigravity`입니다. |
| `chain-home record-worker --event worker_start --run-id ID` | 외부 워커 시작을 기록합니다. 종료 시 `--event worker_run --change-verdict VERDICT`로 결과를 기록합니다. |
| `chain-home leaf-token issue --run-id ID --mode write --workdir .` | 현재 디렉터리와 하위 경로로 제한한 쓰기 토큰을 발급합니다. `leaf-token revoke --run-id ID`로 회수합니다. |
| `chain-home resolve-path PATH` | 홈 디렉터리, 상대 경로와 기존 심볼릭 링크를 해석합니다. |
| `chain-home --self-test` | 임시 저장소에서 분류, 훅, 감사, 자동 머지 판정, 초기화와 장부를 검사합니다. |

</details>

<details>
<summary>검증 템플릿 4종</summary>

`chain-home scaffold`는 기능과 근거를 연결하는 `feature-map.template.md`, 검증 명령의 입출력을 정하는 `verify-cli.contract.md`, 린트 범위를 기록하는 `lint-boundary.checklist.md`, 상태 전이와 TLA+ 모델을 작성하는 `statechart-and-tla.template.md`를 설치합니다.

</details>

## 버전과 라이선스

버전은 SemVer `x.x.x`를 따릅니다. [변경 기록](CHANGELOG.md), [릴리스 절차](RELEASING.md)

라이선스는 `MIT OR Apache-2.0`입니다. [MIT](LICENSE-MIT), [Apache-2.0](LICENSE-APACHE)
