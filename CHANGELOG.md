# Changelog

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
