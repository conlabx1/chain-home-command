# Chain Home Command

`chain-home`은 단일 Rust 바이너리로 동작하는 멀티 모델 오케스트레이션 가드입니다. `run`으로 CLI 또는 HTTP API 워커에게 일을 맡기고, `static-audit`으로 모델 호출 없이 Git 변경분을 검사합니다. `check-automerge`는 변경을 자동 머지해도 되는지 판정합니다. `scaffold`는 프로젝트에서 검증 근거를 기록할 표준 템플릿 4종을 만듭니다.

[English documentation](README.en.md)

## 빠른 시작

Git을 준비하고 다음 방법 중 하나로 설치합니다.

1. macOS 또는 GNU/Linux에서는 이 저장소를 내려받아 `bash install.sh`를 실행합니다. 최신 릴리스의 SHA-256을 확인한 후 `$HOME/.local/bin`에 설치합니다. 이 디렉터리를 셸의 `PATH`에 추가합니다. 버전과 설치 디렉터리를 지정하려면 `bash install.sh --version 1.0.0 --prefix "$HOME/bin"`을 사용합니다. 기본 디렉터리는 `CHAIN_HOME_INSTALL_DIR`로 바꿀 수 있습니다.
2. Windows x64에서는 저장소 루트의 PowerShell에서 `.\install.ps1`을 실행합니다. 버전을 지정하려면 `.\install.ps1 -Version 1.0.0`을 사용합니다. 설치기는 ZIP의 SHA-256을 확인한 후 실행 파일을 `$env:LOCALAPPDATA\ChainHome\bin`에 설치하고 현재 세션 및 사용자 `PATH`에 추가합니다.
3. Rust를 사용한다면 `cargo install --git https://github.com/conlabx1/chain-home-command`로 소스에서 빌드합니다.
4. 직접 설치하려면 운영체제와 CPU에 맞는 압축 파일과 `SHA256SUMS.txt`를 함께 받습니다. 해당 파일의 SHA-256이 목록과 일치하는지 확인한 후 실행 파일을 풀어 `PATH`에 있는 디렉터리에 둡니다. macOS와 GNU/Linux는 x86_64 및 arm64용 tar.gz, Windows는 x64용 ZIP을 사용합니다. [GitHub Releases](https://github.com/conlabx1/chain-home-command/releases)

작업할 Git 저장소에서 가드 적용 방식을 선택합니다.

1. 독립 CLI로 시작하려면 `lite`를 사용합니다. 기본 설정, 호스트용 오케스트레이션 스킬, 검증 템플릿을 설치합니다. 훅은 설치하지 않습니다.

   ```sh
   chain-home --self-test
   chain-home init --mode lite
   chain-home static-audit .
   ```

2. 호스트에 가드를 연결하려면 `chain-home init --mode full --host <claude|antigravity|codex|all>`에서 사용할 호스트 하나를 선택합니다. `--host` 기본값은 `all`입니다. 다음은 Claude 설정 변경을 미리 확인하고 적용하는 예입니다.

   ```sh
   chain-home init --mode full --host claude --dry-run
   chain-home init --mode full --host claude
   chain-home check .
   ```

Claude는 사용자 훅 설정을 병합하고 Antigravity는 훅이 포함된 플러그인을 설치합니다. 두 호스트는 강제 대상에서 워커 실행, 쓰기, 종료 전 감사 근거를 검사합니다. Codex는 저장소의 `AGENTS.md`와 `.chain-home.toml`에 규칙을 설치합니다. `check .`에서 분류 이유를 확인할 수 있습니다. 자동 감지 기본값은 Git 추적 파일 30개이고, `.chain-home` 마커로 더 작은 저장소도 선택할 수 있습니다.

## 명령 참조

| 명령 | 용도 |
| --- | --- |
| `init --mode lite` 또는 `init --mode full` | 설정, 스킬, 템플릿과 선택한 호스트 연동을 설치합니다. 대상 저장소는 `--target-dir`로 지정합니다. |
| `scaffold [DIR]` | `DIR/docs/verification/`에 템플릿과 안내서를 생성합니다. `--dry-run`은 미리보기, `--force`는 기존 템플릿 교체입니다. |
| `run --engine ENGINE --mode MODE --workdir DIR` | `--prompt TEXT` 또는 `--prompt-file FILE`로 워커를 실행하고 변경 판정과 실행 ID를 출력합니다. |
| `hook EVENT [--host HOST]` | 표준 입력으로 호스트 이벤트 JSON을 받습니다. 호스트 값은 `auto`, `claude`, `antigravity`입니다. |
| `static-audit [PATH]` | Git 변경분에서 활성 규칙 위반을 찾습니다. `--json`은 파일, 행, 규칙을 반환합니다. |
| `check-automerge [PATH]` | 같은 변경분의 자동 머지 적격 여부와 수동 검토 사유를 출력합니다. |
| `status [--limit N] [--json]` | 장부 전체의 워커 및 훅 통계와 최근 이벤트를 조회합니다. |
| `check [PATH] [--json]` | 해당 경로의 강제 적용 여부, 프로젝트 분류와 근거를 확인합니다. |
| `engines [--json]` | 엔진별 종류, 가용 여부, 별칭, 폴백을 확인합니다. |
| `record-worker --run-id ID --event worker_start` | 외부 실행의 시작을 기록합니다. 종료 시 `--event worker_run --change-verdict VERDICT`로 결과를 기록합니다. |
| `leaf-token issue --run-id ID --mode write` | 하위 워커 토큰을 발급합니다. 실행이 끝나면 `leaf-token revoke --run-id ID`로 회수합니다. |
| `resolve-path PATH` | 홈 디렉터리, 상대 경로와 기존 심볼릭 링크를 해석합니다. |
| `--self-test` | 임시 저장소에서 분류, 훅, 정적 감사, 머지 게이트, 초기화와 장부를 검사합니다. |

`scaffold`의 4종은 기능과 근거를 연결하는 `feature-map.template.md`, 검증 명령의 입출력을 정하는 `verify-cli.contract.md`, 린트 적용 범위를 기록하는 `lint-boundary.checklist.md`, 상태 전이와 TLA+ 모델을 작성하는 `statechart-and-tla.template.md`입니다. [템플릿 안내서](templates/verification-standard/README.md)

## 워커 실행과 HTTP API

CLI 엔진은 설치된 `codex`, `claude`, `gemini`, `agy`를 호출합니다. `auto`는 사용 가능한 CLI를 먼저 선택하고, 읽기 전용 모드에서 HTTP 엔진도 탐색합니다. HTTP 쓰기 작업은 엔진을 직접 지정하고 `--apply-patch`를 추가합니다.

```sh
chain-home engines
chain-home run --engine auto --mode readonly --workdir . --prompt "현재 변경분을 검토하세요."
chain-home run --engine openai-api --mode readonly --workdir . --prompt-file CHANGELOG.md
chain-home status --limit 5
```

HTTP 엔진은 프롬프트 내용을 공급자에게 직접 보냅니다. 코드 검토를 맡길 때는 검토할 코드나 diff를 프롬프트 파일에 넣습니다. `openai-api`는 `OPENAI_API_KEY`, `anthropic-api`는 `ANTHROPIC_API_KEY`, `gemini-api`는 `GEMINI_API_KEY`를 사용합니다. 모델은 `--model`로 지정할 수 있습니다. HTTP 쓰기 모드는 응답의 unified diff를 `git apply --check`로 검증한 뒤 적용합니다.

## 설정

가드 설정은 기본값, 선택적 플러그인 `projects.json`, `~/.config/chain-home/config.toml`, 같은 디렉터리의 `local.toml`, 저장소 루트의 `.chain-home.toml` 순서로 읽습니다. 뒤쪽 파일이 앞쪽 값을 재정의합니다. `local.toml`은 프로젝트 목록과 규칙을 확장할 수 있습니다. 엔진 정의와 자격 증명 명령은 사용자 설정인 `config.toml`과 `local.toml`에서만 읽습니다. 설정 디렉터리는 `CHAIN_HOME_CONFIG_DIR` 또는 `XDG_CONFIG_HOME`으로 바꿀 수 있습니다.

다음은 사용자 `config.toml` 예시입니다. 사용자 정의 CLI는 `pass`에 키 한 줄을 저장한 환경을 가정합니다.

```toml
[auto_detect]
min_git_tracked_files = 30

[automerge]
max_files = 5
max_lines = 200

[static_audit]
forbidden_style = true
allowed_new_md_prefixes = ["docs/verification/"]

[[static_audit.custom_rules]]
id = "debug-output"
path_pattern = '\.rs$'
pattern = '\bdbg!\s*\('
message = "Remove debug output before review"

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

`secret_cmd`의 표준 출력은 CLI 자식 프로세스의 `secret_env`에 전달됩니다. 사용자 정의 HTTP 엔진에는 `kind = "http"`, `provider`, `endpoint`, `model`과 `api_key_env` 또는 `api_key_cmd`를 설정합니다. `fallback_engine`은 오류 출력 또는 표준 출력이 지정한 정규식에 맞을 때 실행됩니다. 실패 종료에는 `limit_pattern`, 정상 종료에는 `fallback_on_exit0_pattern`을 사용합니다.

## 정적 감사와 자동 머지

`static-audit`는 기본적으로 HEAD와 작업 트리를 비교하고 미추적 파일도 확인합니다. `--base REF`로 비교 대상을 지정합니다. `--cached`는 추적 파일의 스테이징 내용을 검사하며 미추적 파일도 검사 대상에 남습니다. 다섯 규칙은 모두 기본으로 켜져 있습니다.

| `[static_audit]` 키 | 검사 대상 | 이번 실행에서 허용 |
| --- | --- | --- |
| `new_md` | 허용된 경로 접두사 밖의 새 Markdown 파일 | `--allow-new-md` |
| `forbidden_style` | 산문에 추가된 굵은 표시와 긴 대시 | `--allow-style` |
| `workaround_comment` | 임시 조치 주석과 지연값이 0인 타이머 호출 | `--allow-workaround` |
| `test_weakening` | 테스트 건너뛰기와 항상 참인 단언문 | `--allow-test-weakening` |
| `branding_injection` | 무단 AI 저작 표시와 정형화된 면책 문구 | `--allow-branding` |

여러 실행에 적용할 예외는 해당 키를 `false`로 설정합니다. `[[static_audit.custom_rules]]`는 추가된 줄에 적용할 정규식 규칙이며 `path_pattern`으로 범위를 제한할 수 있습니다.

`chain-home check-automerge . --base main`은 정적 감사 통과, 변경 파일 5개 이하, 추가 및 삭제 합계 200줄 이하, 고위험 경로와 새 고위험 심볼 부재를 모두 확인합니다. 경로 검사는 이름 변경 전후에 적용됩니다. 기본 고위험 경로에는 인증, 결제, 패키지 매니페스트, GitHub 워크플로가 포함됩니다. `[automerge]`에서 한도와 위험 패턴을 조정할 수 있습니다. 이 명령은 판정만 출력합니다. 두 검사 모두 통과 시 종료 코드 0, 위반 또는 수동 검토 시 1, 실행 오류 시 2를 반환합니다.

## 버전과 라이선스

릴리스는 SemVer `x.x.x`를 사용합니다. [변경 기록](CHANGELOG.md)과 [릴리스 절차](RELEASING.md)를 참고하세요.

라이선스는 `MIT OR Apache-2.0`입니다. [MIT](LICENSE-MIT), [Apache-2.0](LICENSE-APACHE)
