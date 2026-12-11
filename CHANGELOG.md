# Changelog

## [1.2.0] - 2026-12-12

### Added

1. `chain-home init`에 스캐폴드 복사를 건너뛰는 `--no-scaffold` 옵션과 현재 저장소에 `.chain-home` 마커를 생성해 전체 모드를 활성화하는 `--opt-in` 옵션을 추가했습니다.
2. `shell_parser`가 PowerShell(`pwsh`, `powershell`) 명령, 선행 `&` 호출 연산자, PowerShell 파일 쓰기 cmdlet, 그리고 `dotnet` 및 `.ps1` 테스트/검증 스크립트 실행을 인식합니다.
3. `release.yml`에 `actions/attest-build-provenance@v4`를 적용해 플랫폼별 압축 파일, 바이너리, `SHA256SUMS.txt`의 빌드 출처 증명을 생성하고, 한국어/영어 README와 `RELEASING.md`에 `gh attestation verify` 검증 방법을 문서화했습니다.

### Changed

1. 한국어와 영어 README 도입부를 기본 `lite` 모드(`static-audit`, `check-automerge`) 중심으로 재구성했습니다.
2. `agy` 워커는 8192바이트를 초과하는 긴 프롬프트를 `stream-json` 표준 입력 모드로 전달하고, `gemini` 워커는 프롬프트를 표준 입력으로 파이핑합니다.
3. 리프 토큰 발급 시 해시 전용 `leaf-tokens` 저장소만 기록하고 레거시 `active_workers`에 평문 토큰을 새로 쓰지 않습니다. 기존 레거시 조회와 폐기 호환성은 유지합니다.

### Fixed

1. Windows용 Antigravity `hooks.json`에 `.\bin\chain-home.exe` 실행 경로를 생성하고, 훅 쓰기 대상 판별에서 Antigravity의 PascalCase `Path` 인자를 인식하도록 수정했습니다.
2. `static-audit`의 `forbidden_style` 검사를 문서 파일(`.md`, `.markdown`, `.mdx`, `.txt`, `.rst`, `.adoc`)로 한정하고, Windows에서 `allowed_new_md_prefixes` 경로 접두사를 대소문자 구분 없이 비교합니다.
3. `install.ps1`에서 `PSModulePath`의 `Get-FileHash` 충돌을 피하도록 순수 .NET SHA-256 검증을 사용합니다.
4. 저장소 `.chain-home.toml`이 전역 `protected_paths` 보호 경계를 제거하거나 약화하지 못하도록 설정 로딩과 `PreToolUse` 훅에서 전역 경계를 보존합니다.

### English

1. Added `--no-scaffold` and `--opt-in` flags to `chain-home init`, and extended `shell_parser` to inspect PowerShell (`pwsh`, `powershell`, leading `&`, file-writing cmdlets) and recognize `dotnet` and `.ps1` test commands.
2. Added `actions/attest-build-provenance@v4` to `release.yml` for release archives, binaries, and `SHA256SUMS.txt`, documented `gh attestation verify`, and reordered both READMEs to lead with default `lite` mode.
3. Switched `agy` long prompts (over 8192 bytes) to `stream-json` stdin mode, piped `gemini` prompts over stdin, and changed leaf-token issuance to write hashed-only `leaf-tokens` without adding new plaintext `active_workers` records.
4. Fixed Windows Antigravity `hooks.json` (`.\bin\chain-home.exe`) and PascalCase `Path` write detection, scoped `static-audit` `forbidden_style` to prose files with Windows case-insensitive `allowed_new_md_prefixes`, switched `install.ps1` to pure-.NET SHA-256 verification to avoid `PSModulePath` `Get-FileHash` shadowing, and preserved global `protected_paths` boundaries against repository `.chain-home.toml` overrides in hooks.

## [1.1.1] - 2026-12-11

### Fixed

Windows에서 `init`이 규칙을 `AGENTS.md`에 병합할 때 CRLF 줄바꿈 때문에 YAML 머리말까지 복사하던 문제를 수정했습니다. 규칙 본문은 LF로 삽입됩니다.

### Changed

CI와 Release 워크플로에서 Node 24 기반 액션(`actions/checkout@v7`, `actions/upload-artifact@v7`, `actions/download-artifact@v8`, `softprops/action-gh-release@v3`)을 사용합니다. 한국어와 영어 README의 CI 예시도 `actions/checkout@v7`로 갱신했습니다.

### English

1. Fixed a Windows issue where `init` copied YAML frontmatter into `AGENTS.md` when the rule used CRLF line endings. The merged rule body now uses LF.
2. Updated the CI and Release workflows to Node 24 actions (`actions/checkout@v7`, `actions/upload-artifact@v7`, `actions/download-artifact@v8`, `softprops/action-gh-release@v3`). Both README examples now use `actions/checkout@v7`.

## [1.1.0] - 2026-12-11

### Added

1. 전체 설치를 미리 보면 Claude 훅 5개의 실행 명령과 Codex가 AGENTS.md에 추가하거나 갱신할 규칙 블록이 표시됩니다.
2. 자동 감지 기준에 못 미치는 저장소에서 전체 설치를 실행하면 가드를 켜는 마커 파일을 안내합니다.

### Changed

1. `chain-home init`의 기본 모드는 `lite`입니다. 루트 도움말에는 일상 명령의 한국어 설명과 시작 예시를 표시합니다. 내부 훅과 장부 명령은 직접 호출할 수 있습니다.
2. 한국어와 영어 README에 호스트별 설치, 커밋 전 검사, PR 검사 예시를 추가했습니다.

### Fixed

1. `static-audit --cached`가 스테이징된 변경분만 검사합니다. 새 파일은 스테이징한 뒤 검사 대상에 포함됩니다.
2. `--base`가 대상 브랜치와 HEAD의 공통 조상을 찾아 PR 분기 뒤 대상 브랜치에서만 생긴 변경을 제외합니다. `A...B`로 두 기준점을 지정할 수 있습니다.

### English

1. Full installation previews show the five Claude hook commands and the Codex rules block to add or update. Small unmanaged repositories get a marker hint.
2. `init` defaults to `lite`. Top-level help shows everyday commands and quick-start examples. Both READMEs include host setup, pre-commit and PR checks.
3. Cached audits read only staged changes. Branch comparisons use the merge base, with support for explicit `A...B` input.

## [1.0.2] - 2026-12-11

### Fixed

1. 예외 경로와 비관리 경로 파일 쓰기가 감사 대상 디렉터리에 추가되어 `Stop` 훅이 종료를 차단하던 문제를 수정했습니다.
2. `worker_run` 중 `NOT_GIT_REPO` 또는 변경 없는 `INTERRUPTED` 상태가 불필요한 감사 대기를 만들지 않도록 정리했습니다.

### English

1. Stopped `Call::record` and `sync_workers` from adding exempt or unmanaged write paths into `audit_workdirs`, and pruned stale non-enforced entries before evaluating the `Stop` gate.
2. Avoided setting `needs_audit` for `NOT_GIT_REPO` runs or `INTERRUPTED` write runs with no changed files.

## [1.0.1] - 2026-12-11

### Fixed

1. GitHub Actions macOS 러너를 `macos-latest`로 전환해 macOS CI 및 릴리스 빌드를 정상화했습니다.
2. Windows 환경의 `core.autocrlf` 설정에 영향받지 않도록 HTTP 패치 테스트의 저장소 줄바꿈 설정을 명시했습니다.

### English

1. Switched GitHub Actions macOS runners to `macos-latest` to restore macOS CI and release builds.
2. Configured `core.autocrlf=false` in temporary HTTP patch test repositories to avoid CRLF mismatches on Windows.

## [1.0.0] - 2026-12-11

### Added

1. 단일 Rust 바이너리 `chain-home`을 도입했습니다. `init`은 독립 CLI와 호스트 연동 모드를 설치하고, `scaffold`는 기능 맵, 검증 CLI 계약, 린트 범위, 상태 전이 모델 템플릿을 생성합니다.
2. `run`은 CLI 워커와 HTTP API 워커를 실행하고 변경 판정을 기록합니다. Claude 및 Antigravity용 훅과 Codex용 저장소 규칙을 제공합니다.
3. `static-audit`는 모델 호출 없이 기본 규칙 5개와 사용자 정의 규칙을 검사합니다. `check-automerge`는 정적 감사, 변경 규모, 위험 경로와 심볼로 머지 적격 여부를 판정합니다. `status`는 장부 통계와 최근 이벤트를 표시합니다.

### English

1. Introduced the single Rust binary with standalone and host-integrated `init` modes. `scaffold` installs four templates covering the feature map, verification CLI contract, lint boundaries, and state model.
2. Added CLI and direct HTTP workers in `run`, change verdicts, hook adapters for Claude and Antigravity, and repository instructions for Codex.
3. Added the zero-token `static-audit` with five default rules and custom regex rules, the conditional `check-automerge` gate, and ledger statistics in `status`.
