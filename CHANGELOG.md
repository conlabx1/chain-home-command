# Changelog

## [5.0.1] - 2027-01-02

### 변경 사항

- CLI를 `src/main.rs`에서 `src/cli.rs`로 옮기고 `src/lib.rs`의 공개 프로덕션 모듈을 28개에서 0개로 줄여 크레이트 전체에서 rustc의 `dead_code` 검사가 작동하도록 했습니다. 사용하지 않는 항목 5개(필드 2개, 래퍼 함수 2개, 정규식 1개)를 삭제하고 5개는 테스트에서만, 3개는 플랫폼에 따라 컴파일하도록 했습니다.
- Windows CI(`check (windows-latest)`, `-D warnings`)에서 발생한 `#[cfg(unix)]` 전용 미사용 import 경고 3건을 정리했습니다(`src/deletion_watch/audit.rs`, `src/config/policy_tests.rs`, `src/quota/tests.rs`).

### English

- Moved the CLI from `src/main.rs` to `src/cli.rs` and reduced public production modules in `src/lib.rs` from 28 to 0, enabling crate-wide `dead_code` checks by rustc. Removed 5 unused items (2 fields, 2 wrappers, 1 regex), gated 5 for tests only, and added platform gates to 3.
- Gated or qualified three Unix-only imports to resolve `-D warnings` failures in `check (windows-latest)` CI (`src/deletion_watch/audit.rs`, `src/config/policy_tests.rs`, `src/quota/tests.rs`).

## [5.0.0] - 2027-01-02

### 변경 사항

- 통합 감사 명령 `chain-home audit <all|history|slop|tests|skills>`와 `all`의 별칭 `garden`을 제거했습니다. 기존 숨김 최상위 감사 별칭 7개 중 `garden`, `audit-history`, `slop-audit`, `test-audit`, `skill-audit`는 폐지했고 `deletion-audit`와 `dataset-diff`는 공개 최상위 명령으로 승격했습니다. Web UI의 워크플로 및 마일스톤 수집기(`src/ui/workflows.rs`, `src/ui/milestones.rs`)를 제거했습니다.
- `deletion-audit`의 종료 코드 0/2와 `dataset-diff`의 종료 코드 0/1/2를 유지했습니다. `chain-home --help`의 공개 최상위 명령은 도움말, 별칭, 내부 훅을 제외하고 25개입니다. `deletion_watch`의 3계층 감시, `dataset`, `bug_check` 42개 규칙, `checklist` 50개 항목, `local.toml` 호환성을 유지했습니다. 핵심 Web UI는 `/health`, `/api/snapshot`, `/api/policy`, `/api/unlock`, `/api/modes`, `/api/boost`, `/api/wake`, `/api/controls`, Unix 도메인 소켓 `ch.sock`, `orca.rs` 연동을 유지했습니다.
- `shell_parser`를 테이블 기반 가드로 통합하고 `runner`, `quota`, `bug_check`, `checklist`, `deletion_watch`, `dataset`을 정리했습니다. 공통 파일시스템 처리를 `src/fs_util.rs`로 모으고 `LazyLock`으로 정적 정규식을 캐시합니다. `src/ipc.rs`의 테스트에서 고유한 임시 소켓 디렉터리를 사용해 간헐 실패를 수정했으며, `src/fs_util.rs`는 임시 파일 정리에 실패하면 경고를 출력합니다.
- `assets/dashboard.js`(1,175줄)를 `assets/dashboard-core.js`(496줄)와 `assets/dashboard-controls.js`(486줄)로 나눠 총 982줄로 줄였습니다(-193줄). JS `bug-check` P2 지적 3종을 수정해 컨트롤에 직접 이벤트 핸들러를 할당하고, 프로젝트 목록을 `localeCompare`로 정렬하며, 타임스탬프를 로캘에 의존하지 않는 `YYYY-MM-DD HH:MM:SS` 형식으로 표시합니다.
- Wave 6 보안 및 동시성 개선으로 `shell_parser`는 `for` 루프 항목이 32개를 넘으면 `analysis_incomplete`로 안전하게 차단하고, `cd -`에서 `OLDPWD`를 안전하게 조회해 값이 없으면 차단합니다. `set`과 `shift`에 따른 위치 인자를 추적하며, 암시적 `for` 루프에서 `$@`가 바인딩되지 않으면 안전하게 차단합니다. `hooks.rs`는 `run_hook`을 `catch_unwind`로 감싸 예기치 않은 패닉 시 차단하되, `Stop` 훅에서 `stop_hook_active`가 참이면 중지를 허용합니다. `fs_util.rs`, `tx.rs`, `init.rs`에서는 `atomic_write_repo_bytes`로 저장소 디렉터리에 프로세스 umask를 적용하고 비공개 설정 및 상태 디렉터리는 `0o700`을 유지하며, 복사한 Unix 모드를 `0o777`로 마스킹하고 `install_pre_commit`에서 `install_under`로 상위 경로의 심볼릭 링크를 검사합니다. `install_templates`는 `!dry`일 때 설정 디렉터리의 권한을 `0o700`으로 설정합니다. `ui/auth.rs`는 토큰 비교 전에 잠금 해제 실패 후 대기 시간을 확인합니다. `dashboard-core.js`와 `dashboard-controls.js`는 부스트 응답을 이전 `data` 참조에 기록하지 않으며, 스냅샷이 최소 세대에 도달한 뒤 `controlsRefreshLocked`를 해제합니다.
  Wave 6D에서는 `shift` 범위 초과나 추가 인자가 있으면 기존 위치 인자를 유지한 채 fail-closed로 차단하고, `bash/sh -c`와 파이프로 실행하는 서브셸의 위치 인자를 격리합니다. Wave 6E에서는 `set`의 짧은 플래그와 `-o`/`+o`의 이름 지정 옵션을 엄격히 검사하고, 단독 `+`는 fail-closed로 차단합니다. 옵션 이름 없이 `-o`나 `+o`를 쓰면 `$@`를 변경하지 않고 옵션을 나열합니다. `recover_hook_panic`은 `stop_hook_active`가 참일 때 중지를 허용한다는 경고를 기록하며, 단위 테스트로 복구 분기를 검증합니다. `rules/orchestration.md`, `skills/orchestrate/SKILL.md`, `agents/diff-auditor.md`에 근본 원인 수정과 실측 이득에 근거한 핫패스 최적화 원칙을 추가했습니다.
- v4.2.1(`ac27dc9`) 대비 `987c46a`에서 `src/`는 88,285줄(153개 파일)에서 66,455줄(138개 파일)로 21,830줄(-24.7%) 줄었습니다. `src/`를 파일 단위로 분류하면 비테스트 파일은 51,262줄, 테스트 전용 파일(`*/tests/*`, `*_tests.rs`, `tests.rs`, `test_support.rs`, `property_tests.rs`)은 15,193줄입니다. `tests/`는 11,916줄(20개 파일)에서 7,487줄(19개 파일)로 4,429줄(-37.2%) 줄었으며, `src/`와 `tests/` 전체 Rust 코드는 100,201줄에서 73,942줄로 26,259줄(-26.2%) 줄었습니다.
- `src/shell_parser`는 8,211줄(14개 파일)에서 4,069줄(6개 파일, -50.4%)로 줄었습니다. `src/ui`는 8,897줄에서 4,427줄(-50.2%), `src/quota`는 5,598줄에서 3,202줄(-42.8%), `src/runner`는 12,942줄에서 11,715줄, `src/selftest.rs`는 981줄에서 545줄로 줄었습니다.
- 1,000줄 이상인 프로덕션 Rust 파일은 0개입니다. 100줄을 넘는 프로덕션 함수는 30개에서 1개로 줄었으며, `src/policy/repo_rules.rs`의 `repo_rule_denies_engine`이 102줄입니다. `src/`의 `#[allow(clippy::too_many_arguments)]`는 3개에서 0개로 줄었습니다.
- 검증 결과 테스트 751/751개(라이브러리 567개, 바이너리 1개, CLI 183개), proptest 6/6개(1,024 케이스), 자체 점검 38/38개가 통과했습니다.

### English

- Removed the optional report-only umbrella `chain-home audit <all|history|slop|tests|skills>` and its `garden` alias for `all`. Of the seven hidden legacy top-level audit aliases, `garden`, `audit-history`, `slop-audit`, `test-audit`, and `skill-audit` were retired, while `deletion-audit` and `dataset-diff` became public commands. Removed the Web UI workflow and milestone scrapers (`src/ui/workflows.rs` and `src/ui/milestones.rs`).
- `deletion-audit` still returns 0/2 and `dataset-diff` still returns 0/1/2. `chain-home --help` lists 25 public top-level commands, excluding help, aliases, and hidden hooks. The release preserves 3-layer `deletion_watch`, `dataset`, all 42 `bug_check` rules, all 50 `checklist` items, and `local.toml` compatibility. The core Web UI retains `/health`, `/api/snapshot`, `/api/policy`, `/api/unlock`, `/api/modes`, `/api/boost`, `/api/wake`, `/api/controls`, the `ch.sock` Unix domain socket, and the `orca.rs` integration.
- Consolidated `shell_parser` into a table-driven guard and simplified `runner`, `quota`, `bug_check`, `checklist`, `deletion_watch`, and `dataset`. Moved shared filesystem operations into `src/fs_util.rs` and cached static regexes with `LazyLock`. Tests in `src/ipc.rs` now use unique temporary socket directories to fix an intermittent failure. `src/fs_util.rs` warns when temporary file cleanup fails.
- Split `assets/dashboard.js` (1,175 lines) into `assets/dashboard-core.js` (496 lines) and `assets/dashboard-controls.js` (486 lines), for a total of 982 lines (-193 lines). Fixed three JS `bug-check` P2 findings by assigning event handlers directly, sorting project names with `localeCompare`, and formatting timestamps as `YYYY-MM-DD HH:MM:SS` independently of locale.
- Wave 6 hardened security and concurrency. `shell_parser` fails closed with `analysis_incomplete` when a `for` loop exceeds 32 items and uses a fail-closed `OLDPWD` lookup for `cd -`. It tracks positional arguments through `set` and `shift` and fails closed for implicit `for` loops when `$@` is unbound. `hooks.rs` wraps `run_hook` in `catch_unwind` to fail closed on unexpected panics. The `Stop` panic fallback allows stopping when `stop_hook_active` is true. Changes in `fs_util.rs`, `tx.rs`, and `init.rs` add `atomic_write_repo_bytes` so repository directories follow the process umask, retain `0o700` for private config and state directories, mask copied Unix modes with `0o777`, and use `install_under` to check symlink ancestors in `install_pre_commit`. `install_templates` ensures the config directory has mode `0o700` when `!dry`. `ui/auth.rs` checks the unlock failure cooldown before comparing tokens. `dashboard-core.js` and `dashboard-controls.js` avoid writing boost responses to a stale `data` reference and release `controlsRefreshLocked` only once the snapshot reaches the minimum generation.
  Wave 6D makes `shift` fail closed on overflow or extra arguments while preserving existing positional arguments and isolates positional arguments in `bash/sh -c` and piped subshells. Wave 6E strictly validates `set` short flags and `-o`/`+o` named options and fails closed on a standalone `+`. Bare `-o` or `+o` lists options without modifying `$@`. `recover_hook_panic` logs when it allows a `Stop` with `stop_hook_active` set, and unit tests cover the recovery decisions. `rules/orchestration.md`, `skills/orchestrate/SKILL.md`, and `agents/diff-auditor.md` now require root-cause fixes and measured gains for hot-path optimizations.
- From v4.2.1 (`ac27dc9`) to `987c46a`, `src/` fell from 88,285 lines in 153 files to 66,455 lines in 138 files, down 21,830 lines (-24.7%). The file-level split in `src/` is 51,262 lines in non-test files and 15,193 lines in dedicated test files (`*/tests/*`, `*_tests.rs`, `tests.rs`, `test_support.rs`, `property_tests.rs`). `tests/` fell from 11,916 lines in 20 files to 7,487 lines in 19 files, down 4,429 lines (-37.2%). All Rust under `src/` and `tests/` fell from 100,201 to 73,942 lines, down 26,259 lines (-26.2%).
- `src/shell_parser` fell from 8,211 lines in 14 files to 4,069 lines in 6 files (-50.4%). `src/ui` fell from 8,897 to 4,427 lines (-50.2%), `src/quota` from 5,598 to 3,202 lines (-42.8%), `src/runner` from 12,942 to 11,715 lines, and `src/selftest.rs` from 981 to 545 lines.
- There are zero production Rust files of 1,000 lines or more. Production functions over 100 lines fell from 30 to one, the 102-line `repo_rule_denies_engine` in `src/policy/repo_rules.rs`. Uses of `#[allow(clippy::too_many_arguments)]` in `src/` fell from 3 to 0.
- Verification passed 751/751 tests (567 library, 1 binary, and 183 CLI), 6/6 proptests (1,024 cases), and 38/38 self-tests.

## [4.2.1] - 2027-01-02

### 변경 사항

- 샌드박스에서 상태 디렉터리의 토큰과 IPC 파일 및 활성 프로바이더의 세션 이력을 읽지 못하도록 차단합니다. Linux `bwrap`은 이미 차단된 디렉터리의 하위 경로에 중복 마스크를 적용하지 않습니다.
- 직접 편집 가드가 더 많은 변경 도구 이름을 감지합니다. Git 실행 환경을 정화하고 pre-commit 설치 시 저장소의 `core.hooksPath` 설정을 따릅니다.
- 단일 OS 사용자 보안 경계와 더 강한 호스트 격리 요건을 문서화했습니다.

### English

- Sandbox read restrictions cover state tokens and IPC files plus active-provider session history. Linux `bwrap` skips redundant masks under masked directories.
- The direct-edit guard recognizes more mutating tool names. Git calls use a sanitized environment, and pre-commit installation honors the repository's `core.hooksPath`.
- Documented the single-OS-user security boundary and the requirements for stronger host isolation.

## [4.2.0] - 2027-01-02

### 변경 사항

1. 선택형 감사 CLI 통합(`src/audit.rs`, `src/main.rs`): 공개 최상위 명령을 30개에서 24개로 정리해 선택형 리포트 전용·삭제·데이터셋 감사 7종을 `chain-home audit <all|history|slop|tests|skills|deletions|dataset>` 아래로 통합했습니다(`audit garden` 하위 별칭 포함). 기존 최상위 명령명 7개(`garden`, `audit-history`, `slop-audit`, `test-audit`, `skill-audit`, `deletion-audit`, `dataset-diff`)는 기능 손실 없이 숨김 호환 별칭으로 유지하며, `audit dataset`은 종료 코드 0/1/2를 그대로 전달합니다.
2. `src/audit.rs`의 공통 도우미 `is_safe_rel_path`, `git_ls_files`, `read_safe_rel_text`를 `src/slop.rs`와 `src/test_audit.rs`에서 재사용하고, `TempDir::commit_all` 중복을 정리해 `duplicated_block`을 제거했습니다. `src/audit.rs`와 `src/test_audit.rs`의 Git 호출에 `git_command()`의 PATH 정화를 적용했습니다. `assets/dashboard.js`의 영구 리스너 8개를 모두 `listenOpts`에 연결하고, `pagehide`에서 `event.persisted`를 확인해 bfcache에 보관될 때 리스너와 타이머를 유지합니다. 페이지가 종료될 때는 `AbortController`로 리스너를 해제하고 타이머를 정리해 P2 `leak_timer_or_listener_no_cleanup` 지적을 해소했습니다.
3. 자체 점검, CLI 통합 테스트 및 문서 갱신(`src/selftest.rs`, `tests/cli.rs`, `tests/cli/v42_audit.rs`, `tests/cli/commands.rs`, `skills/orchestrate/SKILL.md`, `templates/verification-standard/statechart-and-tla.template.md`, `README.md`, `README.en.md`, `plugin.json`, `.claude-plugin/plugin.json`, `.github/workflows/ci.yml`): `--self-test`의 `v42` 점검과 `tests/cli/v42_audit.rs` 통합 테스트(공개 명령 24개 확인, 숨김 호환 별칭 JSON 동등성, `audit dataset` 종료 코드 0/1/2 및 하이픈 시작 파일명 처리)를 추가하고 스킬, 템플릿, 문서, 매니페스트, CI 모의 태그를 `4.2.0`으로 갱신했습니다.
4. 레거시 projects.json 호환성 복구(src/config.rs, src/config/legacy.rs, src/config/policy_tests.rs): v4.1.0의 deny_unknown_fields 적용 시 기존 projects.json의 autoDetect·protectedPaths 레거시 부가 필드로 자동 업데이터가 v4.0.0으로 롤백되던 문제를 수정했습니다. config.toml과 local.toml의 엄격 검증은 그대로 유지하고 레거시 JSON 정규화(legacy.rs)에서만 알려진 키를 필터링하며 src/config.rs를 920줄 수준으로 경량화했습니다.

### English

1. Optional audit CLI consolidation (`src/audit.rs`, `src/main.rs`): reduced public top-level commands from 30 to 24 by consolidating the 7 optional report-only, deletion, and dataset audits under `chain-home audit <all|history|slop|tests|skills|deletions|dataset>` (including the `audit garden` subcommand alias). All 7 legacy top-level names (`garden`, `audit-history`, `slop-audit`, `test-audit`, `skill-audit`, `deletion-audit`, `dataset-diff`) remain as hidden backward-compatible aliases with zero feature loss, and `audit dataset` preserves exact 0/1/2 exit code propagation.
2. Shared `is_safe_rel_path`, `git_ls_files`, and `read_safe_rel_text` from `src/audit.rs` with `src/slop.rs` and `src/test_audit.rs`, and deduplicated `TempDir::commit_all` to remove `duplicated_block`. Git calls in `src/audit.rs` and `src/test_audit.rs` now use `git_command()` for PATH sanitization. In `assets/dashboard.js`, all 8 persistent listeners use `listenOpts`, and the `pagehide` handler checks `event.persisted` to keep listeners and timers active for bfcache restores. On page exit, the handler aborts the listeners and clears the timers to resolve P2 `leak_timer_or_listener_no_cleanup`.
3. Self-test, CLI integration tests, and documentation updates (`src/selftest.rs`, `tests/cli.rs`, `tests/cli/v42_audit.rs`, `tests/cli/commands.rs`, `skills/orchestrate/SKILL.md`, `templates/verification-standard/statechart-and-tla.template.md`, `README.md`, `README.en.md`, `plugin.json`, `.claude-plugin/plugin.json`, `.github/workflows/ci.yml`): added the `v42` self-test and `tests/cli/v42_audit.rs` integration tests (24 public commands, hidden alias JSON parity, and `audit dataset` 0/1/2 exit codes plus hyphen-prefixed paths), and updated the skill, template, READMEs, manifests, and CI mock tag to `4.2.0`.
4. Legacy projects.json compatibility fix (src/config.rs, src/config/legacy.rs, src/config/policy_tests.rs): fixed a v4.1.0 upgrade rollback where extra legacy fields inside projects.json autoDetect or protectedPaths were rejected by deny_unknown_fields. Strict validation on config.toml and local.toml remains unchanged; only legacy JSON normalization in src/config/legacy.rs filters to known keys while trimming src/config.rs below 930 lines.

## [4.1.0] - 2027-01-02

### 변경 사항

1. 샌드박스 격리 강화 및 macOS Keychain 팝업 억제(`src/sandbox.rs`, `src/sandbox/bwrap.rs`, `src/sandbox_tests.rs`, `src/policy.rs`, `src/runner/tx_flow.rs`, `src/runner/gate.rs`): macOS Seatbelt와 Linux `bwrap`에 `$HOME` 읽기 허용 목록(`default_home_read_allows`, 작업 디렉터리·도구 체인·활성 프로바이더 자격증명만 허용)과 IPC 소켓(`ch.sock`, `docker.sock`, `SSH_AUTH_SOCK`, `default_deny_ipc_paths`) 차단을 추가했습니다. macOS Seatbelt는 `network = true`일 때도 커널 수준에서 `localhost:*` 루프백을 차단하며(`CapabilitySet.allow_loopback = false` 기본), Linux `bwrap`은 `network = false`(비신뢰 실행 및 게이트 기본값)일 때 `--unshare-net`으로 전체 네트워크를 격리하고 `network = true`일 때는 웹 UI 세션 쿠키 인증과 IPC 소켓 오버레이에 의존합니다(`untrusted` + `--sandbox enforce`에서 `network = true`와 `deny_loopback = true` 조합은 fail-closed 거부). 검증 게이트도 공급자 자격증명 없는 샌드박스(`workflow.gate_network = false`, `workflow.gate_allow_loopback = false` 기본) 안에서 실행하며, `--untrusted` 실행 시 `sandbox_mode = "off"`를 `auto`로 승격합니다(비신뢰 쓰기를 의도적으로 허용하려면 신뢰 설정에 `[policy.capabilities.untrusted]` `fs_write = true`를 명시해야 합니다). macOS Seatbelt의 `(deny mach-lookup ...)`에 `com.apple.authd`와 `com.apple.security.agent`를 추가해 샌드박스 자식이 Keychain GUI 팝업을 띄우지 않도록 억제했습니다(`com.apple.trustd.agent`는 TLS 검증용으로 유지).
2. 웹 UI 세션 쿠키 인증 및 잠금 해제(`src/ui/auth.rs`, `src/ui/server.rs`, `assets/dashboard.{html,css,js}`): TCP 제어 POST에 `HttpOnly; SameSite=Strict` 세션 쿠키(`chain_home_session`)와 실행별 `X-Chain-Home-Token` 이중 검증을 적용했습니다. `chain-home ui --open`은 URL 프래그먼트 `/#bootstrap=<nonce>`에 60초간 유효한 일회용 nonce를 담습니다. `GET /`의 `<meta name="chain-home-token">` 값은 비어 있습니다. 대시보드는 `POST /api/unlock`으로 nonce를 교환해 세션 쿠키를 설정하고, 응답의 토큰을 해당 출처의 `sessionStorage`에 저장합니다. 직접 브라우저로 연 경우 상단의 `제어 잠금 해제` 버튼(`POST /api/unlock`, macOS 승인 창 또는 부트스트랩 토큰 파일)으로 잠금을 해제할 수 있습니다.
3. `강제기상` 즉시 중단 및 전달 응답 개선(`src/watchdog.rs`, `src/ui/server.rs`, `src/ui/orca.rs`, `assets/dashboard.js`): 수동 `watch --target <ADDR> --force-wake`와 웹 UI `POST /api/wake`가 기본으로 즉시 중단 신호(`interrupt = true`)를 전송하도록 변경하고 일반 점검용 `--nudge` 옵션을 추가했습니다. `term_*` 핸들과 `WakeReceipt`(`interrupted`, `delivery`, `note`) 전달 결과를 CLI·UI에 노출합니다.
4. `pipeline check` 기본 증명 요구, 엄격 TOML 파싱, TTL·프롬프트 가드·설치기 보강(`src/pipeline.rs`, `src/config.rs`, `src/ledger.rs`, `src/quota.rs`, `src/hooks/prompt_guard.rs`, `install.sh`, `install.ps1`): `pipeline check`가 기본으로 최신 서명 공식 증명을 요구하고 명시 해제 플래그 `--allow-unattested`를 추가했습니다. 주요 설정 구조체에 `deny_unknown_fields`를 적용하고, `leaf-token` 4시간 기본 TTL과 `quota set` 24시간 기본 TTL을 도입했으며, `prompt_guard`가 ASCII 제어 문자(`\0`, `\x1b`)와 확장 Unicode `Cf` 문자로 쪼개진 비밀값도 탐지하도록 보강했습니다. `install.sh`와 `install.ps1`은 `gh`가 있으면 `gh attestation verify`를 자동 실행하며 `--require-attestation`/`-RequireAttestation` 강제 옵션을 지원합니다.
5. `src/lib.rs` 가시성 축소, 미사용 코드 정리 및 `v41` 자체 점검(`src/lib.rs`, `src/ipc.rs`, `src/selftest.rs`, `src/property_tests.rs`, `src/runner/attempts_tests.rs`): 외부에서 참조하지 않는 내부 모듈(`classifier`, `contracts`, Unix 전용 `ipc`)을 `pub(crate) mod`로 축소하고 테스트 전용 `ipc::request_unix`를 `#[cfg(test)]`로 분리했습니다. `--self-test`에 `check_v41`을 추가해 샌드박스 `$HOME`/루프백/IPC/Keychain 규칙, `prompt_guard` 제어·`Cf` 문자 탐지, `WakeRequest` 기본 `interrupt = true`를 검증합니다.
6. 3차 보강으로 샌드박스 Claude 워커에 `disableAllHooks`를 적용하고 사용자 지정 `--socket`을 `state_dir/run` 아래로 제한했습니다. 게이트와 다른 공급자의 워커가 별도 경로에 저장된 자격증명을 읽지 못하도록 차단하고, 쓰기용 `allowed_paths`의 실제 경로가 작업 공간 안에 있는지 검사합니다. 워치독은 잠금 안에서 기상 요청을 먼저 예약하며, 설치기는 `latest`를 구체적인 태그로 확정해 다운로드와 증명 검증에 사용합니다.
7. 4차 보강으로 터미널·IPC·Codex 세션 격리를 강화하고 비신뢰 워커 오류와 설정값 노출을 차단했습니다. 웹 UI의 일회용 인증 링크와 새로고침 처리를 개선하고, 워치독이 세션별로 기상을 예약하도록 변경했으며, 설치기의 릴리스 태그 검증과 요청 시간 제한을 강화했습니다.
8. macOS Seatbelt는 `job-creation`, `appleevent-send`, `user-preference-write`, `signal (target others)`와 클립보드(pasteboard) 서비스 조회를 차단합니다. OAuth 인증에 필요한 `login.keychain-db`와 `com.apple.security.plist` 읽기는 신뢰된 Claude 워커에만 허용하며 비신뢰 실행, 검증 게이트, 다른 공급자의 워커에는 허용하지 않습니다. 모든 샌드박스 Codex 워커는 격리된 `CODEX_HOME`을 사용합니다.
9. 6차 보강으로 Seatbelt에서 다른 프로세스의 `process-info*` 조회와 `kern.procargs2` 읽기를 차단했습니다. Linux `bwrap`은 네트워크가 허용될 때만 `/run/systemd/resolve`를 바인드하고 `/run` 작업 공간의 IPC 차단을 유지하며 LXD·Incus가 없어도 `/var/lib`를 가리지 않습니다. 엔진 계열별로 자격증명을 격리하고 비신뢰 오프라인 Codex는 빈 `CODEX_HOME`으로 시작합니다. 저장소 `.chain-home.toml`은 심볼릭 링크를 거부하고 1 MiB로 제한합니다. 사전 점검 오류에서 OSC·C1 CSI 시퀀스를 제거한 뒤 경로를 가립니다.
10. 7차 보강으로 Seatbelt에서 숫자 식별자를 통한 프로세스 인수 조회를 차단하고 `kern.version`을 허용했으며, `kern.boot`로 시작하는 항목 중 `kern.boottime`만 허용합니다. Seatbelt 규칙에 검증된 쓰기 경로를 인용할 때는 실제 경로를 다시 확인하지 않습니다. `bwrap`은 가린 디렉터리가 다시 노출되지 않도록 하고 보호 경로와 그 하위의 쓰기 가능 루트를 거부합니다. 공급자 접근 권한이 없으면 `~/.claude`, `~/.claude.json`, `~/.codex`, `~/.gemini`의 실제 경로와 설정 등 추가 항목의 심볼릭 링크가 가리키는 외부 대상을 차단합니다. 실행 디렉터리가 `~/.gemini` 등 공급자 디렉터리와 같거나 그 안에 있으면 실행 경로를 유지하면서 민감한 항목을 차단합니다. 격리된 Codex 실행에서 `exec_dir`이 원래 `CODEX_HOME`의 하위 디렉터리이면 읽기 허용 목록에서 `CODEX_HOME` 자체를 제거하고 민감한 항목과 `CODEX_HOME` 바로 아래에서 실행 경로에 속하지 않는 파일과 디렉터리를 차단합니다. 사전 점검 오류에서는 VT100이 무시하는 C0/DEL 바이트가 터미널 이스케이프 시퀀스에 섞여 있으면 가림 처리 전에 제거합니다. 이어서 ECMA-48 nF 시퀀스를 제거하고 경로 경계를 보존하면서 터미널 시퀀스로 나뉜 환경 변수의 비밀값도 가립니다. 저장소 보호 규칙의 상대 경로를 검증하고 설정 파일로 지정된 FIFO를 즉시 거부합니다. 워커는 실행을 시도할 때마다 읽기 권한을 다시 설정하고 Git 도우미는 훅과 파일 시스템 모니터를 비활성화합니다. 같은 세션에서 기상이 진행 중이면 웹 UI는 HTTP 409를 반환합니다. 새 로컬 브라우저에서 원클릭 `macos_approval` 잠금 해제에는 6~12자 확인 코드가 필요하며, 거부 시 대기 시간은 `/api/controls`와 별도로 30초에서 최대 300초까지 지수적으로 늘어납니다.

### English

1. Sandbox hardening and macOS Keychain popup suppression (`src/sandbox.rs`, `src/sandbox/bwrap.rs`, `src/sandbox_tests.rs`, `src/policy.rs`, `src/runner/tx_flow.rs`, `src/runner/gate.rs`): added a `$HOME` read allowlist (`default_home_read_allows`, allowing only workdir, toolchains, and active provider credentials) and IPC socket denial (`ch.sock`, `docker.sock`, `SSH_AUTH_SOCK`, `default_deny_ipc_paths`) for macOS Seatbelt and Linux `bwrap`. macOS Seatbelt enforces kernel `localhost:*` loopback deny even when `network = true` (`CapabilitySet.allow_loopback = false` by default), whereas Linux `bwrap` enforces full network isolation (`--unshare-net`) when `network = false` (default for `untrusted` and gates) and relies on UI session cookie auth plus IPC socket overlays when `network = true` (failing closed for `untrusted` under `--sandbox enforce` when `network = true` and `deny_loopback = true`). Verification gates now run inside the sandbox without provider credentials (`workflow.gate_network = false` and `workflow.gate_allow_loopback = false` by default), and `--untrusted` promotes `sandbox_mode = "off"` to `auto` (intentional untrusted writes require explicit `[policy.capabilities.untrusted]` `fs_write = true` in trusted config). Added `com.apple.authd` and `com.apple.security.agent` to Seatbelt's `(deny mach-lookup ...)` rule to suppress macOS SecurityAgent Keychain popups while keeping `com.apple.trustd.agent` available for TLS validation.
2. Web UI session cookie auth and unlock flow (`src/ui/auth.rs`, `src/ui/server.rs`, `assets/dashboard.{html,css,js}`): required both an `HttpOnly; SameSite=Strict` session cookie (`chain_home_session`) and per-process `X-Chain-Home-Token` for TCP mutation POSTs. `chain-home ui --open` places a single-use nonce in the URL fragment `/#bootstrap=<nonce>`. It expires after 60 seconds. `GET /` leaves `<meta name="chain-home-token">` empty. The dashboard exchanges the nonce via `POST /api/unlock`, which sets the session cookie, and stores the returned token in origin-scoped `sessionStorage`. Direct browser visits can unlock controls via the `제어 잠금 해제` button (`POST /api/unlock`, backed by native macOS approval or the bootstrap token file).
3. Immediate force-wake responsiveness (`src/watchdog.rs`, `src/ui/server.rs`, `src/ui/orca.rs`, `assets/dashboard.js`): changed manual `watch --target <ADDR> --force-wake` and Web UI `POST /api/wake` to default to immediate interrupt (`interrupt = true`), added `--nudge` for non-interrupting checks, and surfaced `term_*` handle support and `WakeReceipt` (`interrupted`, `delivery`, `note`) fields in CLI and UI responses.
4. Default attestation in `pipeline check`, strict TOML parsing, default TTLs, prompt guard, and installer provenance (`src/pipeline.rs`, `src/config.rs`, `src/ledger.rs`, `src/quota.rs`, `src/hooks/prompt_guard.rs`, `install.sh`, `install.ps1`): made `pipeline check` require a fresh official signed attestation by default with explicit opt-out `--allow-unattested`, applied `deny_unknown_fields` across core config structs, added 4h default TTL for `leaf-token` and 24h default TTL for manual `quota set`, extended `prompt_guard` to catch secrets split by ASCII control chars (`\0`, `\x1b`) and extended Unicode `Cf` chars, and added automatic `gh attestation verify` with `--require-attestation`/`-RequireAttestation` to `install.sh` and `install.ps1`.
5. `src/lib.rs` visibility tightening, dead code cleanup, and `v41` self-test (`src/lib.rs`, `src/ipc.rs`, `src/selftest.rs`, `src/property_tests.rs`, `src/runner/attempts_tests.rs`): tightened internally used modules (`classifier`, `contracts`, Unix-only `ipc`) to `pub(crate) mod` and gated test-only `ipc::request_unix` under `#[cfg(test)]`. Added `check_v41` to `--self-test` covering Seatbelt `$HOME`/loopback/IPC/Keychain rules, `prompt_guard` control/`Cf` splitting, and `WakeRequest` default `interrupt = true`.
6. Round 3 enables `disableAllHooks` for sandboxed Claude workers and restricts custom `--socket` paths to `state_dir/run`. Gates and other providers’ workers cannot read relocated credentials. Both sandboxes check canonical writable `allowed_paths` against the workspace root. The watchdog reserves wake claims atomically, and installers pin `latest` to one tag for downloads and attestation verification.
7. Round 4 hardens terminal, socket and Codex session isolation, suppresses untrusted worker errors and redacts configuration values. The UI protects bootstrap links and coalesces concurrent refreshes. The watchdog claims one session at a time, and installers tighten release tag checks and request timeouts.
8. macOS Seatbelt denies `job-creation`, `appleevent-send`, `user-preference-write`, `signal (target others)`, and pasteboard service lookups. Only trusted Claude workers may read `login.keychain-db` and `com.apple.security.plist` for OAuth. Untrusted runs, gates, and other providers receive no such access. Each sandboxed Codex worker gets an isolated `CODEX_HOME`.
9. Round 6 blocks Seatbelt `process-info*` queries about other processes and reads of `kern.procargs2`. Linux `bwrap` binds `/run/systemd/resolve` only with network access, enforces IPC restrictions in `/run` workspaces and leaves `/var/lib` visible when LXD or Incus is absent. Provider credentials follow the engine family. Offline untrusted Codex starts with an empty `CODEX_HOME`. Repo `.chain-home.toml` reads reject symlinks and enforce a 1 MiB limit. Preflight strips OSC and C1 CSI sequences before redacting paths.
10. Round 7 blocks numeric process argument queries in Seatbelt, allows `kern.version`, and narrows `kern.boot` to `kern.boottime`. Seatbelt quotes validated writable paths without resolving them again. `bwrap` prevents masked directories from being exposed again and rejects writable roots at or below protected paths. The sandbox blocks unauthorized reads of the canonical targets of `~/.claude`, `~/.claude.json`, `~/.codex`, and `~/.gemini`, including external symlink targets of secondary entries. When execution starts in a provider directory such as `~/.gemini` or a subdirectory, the sandbox keeps the execution path accessible while denying sensitive entries. For isolated Codex runs with `exec_dir` strictly inside the original `CODEX_HOME`, it removes `CODEX_HOME` itself from the read allowlist and denies sensitive entries and all top-level siblings of the directory leading to `exec_dir`. Before redaction, preflight strips VT100-ignored C0/DEL bytes embedded in terminal escape sequences. It removes ECMA-48 nF escapes and masks environment secrets split by terminal sequences while preserving path boundaries. Repo protection rules require safe relative paths, and config reads reject FIFOs without waiting. Workers refresh read permissions on each attempt. Git helpers disable hooks and filesystem monitors. The UI returns HTTP 409 for overlapping wakes on the same session. One-click `macos_approval` unlock in a fresh local browser requires a 6-12 character confirmation code. After rejections, the cooldown grows exponentially from 30 to 300 seconds, independently of `/api/controls`.

## [4.0.0] - 2027-01-01

### Breaking Changes

1. 독립 모듈 9개를 제거했습니다. 공개 최상위 명령 8개(`readiness`, `advise`, `arena`, `trail`, `fault-inject`, `bench-gate`, `bisect`, `skill-eval`)와 HTTP API 엔진 모듈(`http_api`)입니다. `ureq` 의존성과 `run --apply-patch`도 제거했습니다. 기존 HTTP 옵션(`provider`, `endpoint`, `api_key_env`, `api_key_cmd`, `max_tokens`)이 있으면 CLI 엔진으로 이전하라는 오류와 함께 설정을 거부합니다.
2. `PolicyConfig::default().sandbox_mode`의 기본값을 `SandboxMode::Auto`로 변경했습니다. 기본 모드에서 `readonly`와 `security`는 네트워크 접근을 허용합니다. `untrusted`는 `network = false`를 유지하며 OS 샌드박스를 사용할 수 없으면 실행을 차단합니다. Windows에서 신뢰 작업은 경고 후 격리 없이 실행하며 `enforce`는 실행을 차단합니다.
3. `RepoModelRule`에 `deny_unknown_fields`를 적용했습니다. 알 수 없는 필드와 유효하지 않은 규칙이 있으면 설정을 거부합니다.
4. 웹 UI의 TCP 변경 POST에는 `X-Chain-Home-Token`이 필요합니다. 누락·불일치·중복은 `403 Forbidden`으로 거부합니다. `ch.sock`은 기존 `0600` 권한을 유지합니다.

### Security Hardening

1. `prompt_guard`는 원문과 NFKC 정규화 후 보이지 않는 문자와 서식 문자를 제거한 텍스트를 각각 검사하고 탐지 결과를 합칩니다. JSON 키와 값의 검사 대상 합계가 1,048,576바이트를 넘으면 `Scan limit exceeded`로 차단합니다. 저장소 모델 규칙은 원격 주소의 `owner/repo`를 함께 대조합니다.
2. Cursor 초기화는 lite와 full 모드 모두 잠금을 사용합니다. 검증 게이트는 전용 비공개 `TMPDIR`에서 실행합니다.
3. UI 서버가 시작할 때 256비트 난수 토큰을 생성합니다. 오프라인 HTML에는 빈 값만 남깁니다. 운영 설정 변경 성공 후 10초, 거부·시간 초과 후 30초 동안 재요청은 `429 Too Many Requests`로 차단합니다.
4. `controls`는 승인 전과 `controls.lock`·`modes.lock` 획득 후에 `local.toml`과 동기화 대상 `settings.json`의 SHA-256을 상수 시간에 대조합니다. 파일 생성·삭제 또는 내용 변경을 감지하면 두 파일 모두 쓰지 않고 `409 Conflict`를 반환합니다. 이때는 대기 시간 없이 새로고침 후 바로 재시도할 수 있습니다.
5. 셸 파서가 `env -iu`, `env -iS`, `env -iC`, `timeout -vk` 등 묶음 단축 옵션의 인수를 구분하고 `su -- ... -c` 뒤의 명령도 검사합니다.

### Refactoring & Lightweighting

1. `unwrap_command`를 100줄 미만으로 분리하고 무변경 실행에 `[ORCH-NO-CHANGE-HINT]`를 추가했습니다.
2. 기본 규칙과 스킬을 줄여 `chain-home skill-audit .` 지적 0건(`findings=0`)을 확인했습니다. 직접 의존성은 13개입니다.
3. `open_regular_nofollow`가 심볼릭 링크 추적을 막는 `ledger::apply_no_follow`를 재사용합니다.

## [3.7.0] - 2027-01-01

### 변경 사항

1. 웹 UI 구형 미연결 내장 엔진 완전 제외(`src/runner/listing.rs`, `src/runner.rs`, `src/ui.rs`): `chain-home engines` CLI 출력은 그대로 유지하면서, 웹 UI 스냅샷에서는 미설정·미가용 내장 엔진(`openai-api`, `anthropic-api`, `gemini-api`, 미설치 `gemini`)과 티어 엔진에 의해 가려지는 미설정 bare CLI(`agy` 등)를 완전히 제외했습니다. 명시적으로 설정된 폴백 전용 엔진(`tier == ""`)의 화면 라벨은 `폴백`으로 정리했습니다.
2. 대시보드 자산 분리 및 엔진·티어 현황 레이아웃 오버플로 수정(`assets/dashboard.{html,css,js}`, `src/ui.rs`, `src/ui/server.rs`): `dashboard.html`을 `dashboard.html`(91줄)·`dashboard.css`(202줄)·`dashboard.js`(853줄)로 분리하고 `LazyLock`으로 조립하며, `.strip` `overflow: hidden`, flex `<summary>`, 2열 그리드(`.tier-row`/`tier-chips`), 모바일 1열 전환으로 375·640·1024·1440px 가로 넘침을 제거했습니다.
3. macOS 직접 승인 게이트 기반 웹 UI 원클릭 운영 제어(`src/ui/controls.rs`, `src/ui/controls/toml_edit_ops.rs`, `src/ui/server.rs`, `assets/dashboard.js`): `POST /api/controls`를 추가해 `claude-opus` 프리셋 전환(`claude-opus-5-6`, `claude-opus-5-5`, `claude-opus-api` 및 Claude `settings.json` 동기화)과 `[quota]` 프로브 토글만 허용합니다. `/usr/bin/osascript` 네이티브 확인 창(기본/취소 버튼 `취소`, 전역 직렬화 락·거부/시간 초과 후 30초 쿨다운 `429`, 비-macOS `501`, 환경변수 우회 없음, `modes.lock` 공유 잠금), 심볼릭 링크/TOCTOU 차단, `local.toml` 국소 수정 전 구조적 불변성 검증(보안·정책·보호 경로 변경 시 즉시 중단), 권한 보존 백업·원자적 쓰기 및 `settings.json` 실패 시 롤백을 적용했습니다.

### English

1. Complete removal of unusable legacy built-in engines from the Web UI (`src/runner/listing.rs`, `src/runner.rs`, `src/ui.rs`): kept `chain-home engines` CLI output intact while excluding unconfigured unavailable built-ins (`openai-api`, `anthropic-api`, `gemini-api`, uninstalled `gemini`) and bare unconfigured CLIs shadowed by tiered entries from Web UI snapshots. Renamed empty-tier configured fallback rows to `폴백`.
2. Dashboard asset split and engine/tier overflow fix (`assets/dashboard.{html,css,js}`, `src/ui.rs`, `src/ui/server.rs`): split `dashboard.html` into `dashboard.html` (91 lines), `dashboard.css` (202 lines), and `dashboard.js` (853 lines) assembled via `LazyLock`; switched `.strip` to `overflow: hidden`, flex `<summary>`, and a 2-column `.tier-row`/`.tier-chips` grid collapsing to 1 column on narrow screens (no horizontal overflow at 375/640/1024/1440px).
3. macOS-gated Web UI one-click operational controls (`src/ui/controls.rs`, `src/ui/controls/toml_edit_ops.rs`, `src/ui/server.rs`, `assets/dashboard.js`): added `POST /api/controls` allowing only `claude-opus` preset switching (`claude-opus-5-6`, `claude-opus-5-5`, optional `claude-opus-api` and Claude `settings.json` sync) and `[quota]` probe toggles behind a serialized `/usr/bin/osascript` confirmation dialog (default/cancel button Cancel, `429` in-flight guard and 30s post-rejection cooldown, `501` on non-macOS, zero env-var bypass, shared `modes.lock`), symlink/TOCTOU refusal, structural TOML immutability check before disk write, permission-preserving backups, atomic writes, and rollback on `settings.json` errors.

## [3.6.0] - 2027-01-01

### 변경 사항

1. 프롬프트 가드, 저장소별 모델 규칙, Cursor 호스트 연동 및 CLI `--help` 예시: 신뢰 설정 전용 `prompt_guard`로 프롬프트의 비밀값 정규식, IIN/BIN 검증 Luhn 카드 번호, 사용자 `extra_patterns`를 검사해 차단하고(일반 프롬프트 인젝션 방어 아님), `policy.repo_model_rules`로 저장소별 모델 허용·제한 규칙을 강제하며, `chain-home init --host cursor`로 Cursor 훅과 스킬을 명시적으로 설치하도록 추가했습니다(`Mode::Lite`/`--mode lite`는 훅을 건너뜁니다). 주요 하위 명령의 `--help` 출력에 바로 실행할 수 있는 사용 예시를 보강했습니다.
2. 워크플로 준비도·교차 벤더 diff 상담·후보 비교·의사결정 추적 명령(`chain-home readiness`, `chain-home advise`, `chain-home arena`, `chain-home trail`): 저장소 및 검증 도구 준비 상태 점검(`readiness`), 읽기 전용 교차 벤더 diff 상담(`advise`, `--checkpoint`, `--caller-pool`, `--error-log`, `--dry-run`), 격리 환경 다중 후보 비교(`arena`), 추가 전용 TSV 의사결정 로그 및 무결성·참조 검증(`trail`, `log`, `verify`)을 추가했습니다.
3. 보정된 결함 주입(`fault-inject`)과 `bench-gate` 3종 판정: `chain-home fault-inject`에 `compile_error` 제외, `--stratified`, `--seed`, `--fresh-salt-pct`, `--canary-cmd` 보정 옵션을 추가하고, `chain-home bench-gate`에 `VERIFIED`, `NOT VERIFIED`, `INCONCLUSIVE` 3종 판정을 도입했습니다.
4. 에이전트·검증 템플릿·판단 스킬·스킬 경량화 및 문서 갱신(`agents/diff-auditor.md`, `agents/security-auditor.md`, `templates/verification-standard/feature-map.template.md`, `templates/verification-standard/verify-cli.contract.md`, `templates/judgment-skills/empirical-research.md`, `skills/orchestrate/SKILL.md`, `README.md`, `README.en.md`, `CHANGELOG.md`): `diff-auditor`와 `security-auditor`에 신선한 시각 검토, diff 범위 집중, DevEx 파괴 점검, 기능 게이트 누출 점검, `file:line` 기반 과잉 보고 방지 규율을 추가했습니다. `feature-map.template.md`를 사용자 시점 4절(`Sub-features`, `How to get to it`, `Driving it`, `Gotchas`)과 실패 여정 약화 금지 원칙으로 개편하고, `verify-cli.contract.md`에 시작 PID만 종료·증명 아티팩트 보존 불변식과 3종 판정 출력 규격을 추가했으며, `empirical-research.md`에 7개 벤치마크 체크리스트를 통합했습니다. `skills/orchestrate/SKILL.md`를 경량화하고 v3.6.0 명령 참조를 추가했으며, `README.md`와 `README.en.md`에 v3.6.0 기능 및 의도적 미채택 패턴(`continual-learning`, `ralph-loop`)을 반영했습니다.

### English

1. Prompt guard, per-repository model rules, Cursor host integration, and CLI `--help` examples: added trusted-only `prompt_guard` scanning prompts for secret regexes, IIN/BIN-gated Luhn cards, and `extra_patterns` (secret/card leak guard rather than general prompt-injection defense), `policy.repo_model_rules` to enforce per-repository model allow/deny policies, `chain-home init --host cursor` to explicitly install Cursor hooks and skills (`Mode::Lite` skips hooks), and runnable usage examples in major CLI `--help` screens.
2. Workflow readiness, cross-vendor diff consultation, candidate comparison, and decision-trail commands (`chain-home readiness`, `chain-home advise`, `chain-home arena`, `chain-home trail`): added pre-work readiness checks (`readiness`), cross-vendor read-only diff consultation (`advise` with `--checkpoint`, `--caller-pool`, `--error-log`, `--dry-run`), isolated multi-candidate comparison (`arena`), and an append-only TSV decision log with integrity/reference verification (`trail` `log`, `verify`).
3. Calibrated fault injection (`fault-inject`) and 3-way `bench-gate` verdicts: extended `chain-home fault-inject` with `compile_error` exclusion, `--stratified`, `--seed`, `--fresh-salt-pct`, and `--canary-cmd`, and added 3-way verdicts (`VERIFIED`, `NOT VERIFIED`, `INCONCLUSIVE`) to `chain-home bench-gate`.
4. Agents, verification templates, judgment skills, skill compaction, and documentation (`agents/diff-auditor.md`, `agents/security-auditor.md`, `templates/verification-standard/feature-map.template.md`, `templates/verification-standard/verify-cli.contract.md`, `templates/judgment-skills/empirical-research.md`, `skills/orchestrate/SKILL.md`, `README.md`, `README.en.md`, `CHANGELOG.md`): added fresh-eyes review, diff-scoped focus, breaking DevEx checks, feature-gate leak checks, and end-to-end `file:line` anti-overreporting rules to both auditors; upgraded `feature-map.template.md` to the 4 user-POV sections (`Sub-features`, `How to get to it`, `Driving it`, `Gotchas`) with an explicit ban on weakening failing journeys; added started-PID-only cleanup and proof-artifact preservation invariants plus the 3-way verdict format to `verify-cli.contract.md`; folded the 7 benchmark checks into `empirical-research.md`; compacted `skills/orchestrate/SKILL.md` with v3.6.0 references; and updated `README.md` and `README.en.md` to `3.6.0` including intentionally omitted patterns (`continual-learning`, `ralph-loop`).

## [3.5.0] - 2026-12-31

### 변경 사항

1. 경로·분류·서명·격리 기반 강화(`src/paths.rs`, `src/classifier.rs`, `src/child_env.rs`, `src/sandbox.rs`, `src/receipt.rs`, `src/http_api.rs`, `src/runner/process.rs`, `src/runner/tx_flow.rs`): `find_git_root`가 가짜 `.git` 디렉터리·파일을 건너뛰고 실제 상위 저장소를 찾도록 보강하고, 끊어진 심볼릭 링크를 추적하되 순환 링크를 거부하는 `resolve_path_following_dangling_symlinks`를 추가했습니다. `child_env`와 `sandbox`(Seatbelt/`bwrap`)의 환경·PATH 정화, `receipt` 키 검증, `http_api` 패치·경계 검사, `WorkspaceTx` 트랜잭션 격리를 강화했습니다.
2. 장부 검증 파이프라인, 서명 휴먼 승인, 엄격 정적 감사, 외부 서명 체크리스트(`src/pipeline.rs`, `src/pipeline/evidence.rs`, `src/automerge.rs`, `src/static_audit.rs`, `src/checklist.rs`, `src/fault_inject/runner.rs`, `src/bug_check/tools.rs`, `src/main.rs`): `pipeline check`가 로컬 장부(`--impl-run-id`, `--audit-run-id`)로 실제 이종 벤더 실행을 검증하고, 워커 외부에서 발급하는 HMAC 서명 승인 명령 `chain-home pipeline approve`를 추가했습니다. `pipeline check`와 `check-automerge`에 자동 merge-base 추적과 클린 트리 `--base` 누락 fail-closed를 적용하고, `static-audit`이 건너뛴 파일·바이너리가 있으면 기본 실패(`--allow-skipped`로 명시 허용)하도록 변경했습니다. `checklist` 상태를 저장소 외부 HMAC 서명 파일로 옮겼고, `fault-inject`에 변이별 독립 격리 디렉터리를 적용했으며, `bug-check --tools`의 Git·Cargo 환경 정화와 신뢰 저장소 경고를 보강했습니다.
3. 훅 도구 정규화, `apply_patch`·MCP·심볼릭 링크·IO fail-closed(`src/hooks/parse.rs`, `src/hooks.rs`, `src/deletion_watch.rs`, `src/hooks/tests.rs`): `tool_name` 대소문자 정규화, `apply_patch` 및 diff 본문(`*** Add/Update/Delete/Move`, `--- a/`, `+++ b/`, `rename/copy`) 다중 경로 추출, 비읽기전용(MCP·미등록 포함) 도구의 JSON 경로 키 재귀 보호 경로 검사, 끊어진 심볼릭 링크 대상 보호 경로 판정을 추가했습니다. `PreToolUse`·`Stop`과 `deletion_watch`의 `deny`/`ask`/`block` 분기에서 내부 상태·감사 로그 쓰기 IO 오류가 차단 결정을 삼키지 않고 경고만 남긴 채 결정을 반환하도록 수정했으며, 문자열화된 비영 종료 코드(`"exitCode": "1"`)도 실패로 감지합니다.
4. 셸 파서 쓰기·인터프리터·동적 확장·자가 승인 차단(`src/shell_parser.rs`, `src/shell_parser/{commands,writers,interpreters,dynamic,lexer}.rs`, `src/shell_parser/tests/v35.rs`): `install`, `ln`, `wget`, `chmod`/`chown`/`chgrp`, `tar`, `unzip` 쓰기 대상과 `git switch`/`pull`/`merge`/`rebase`/`cherry-pick`/`am`/`revert`/`stash`/`worktree` 변경 감지를 추가하고, `node`/`deno`/`bun`/`ruby`/`php`/`lua`/`awk` 인라인 스크립트 쓰기·실행 감지와 `chain-home pipeline approve`·`checklist --attest` 자가 승인 차단을 구현했습니다. `busybox`/`stdbuf`/`setsid`/`chrt`/`ionice`/`taskset`/`doas`/`su`/`flock`/`strace`/`ltrace`/`unbuffer`/`rlwrap`/`watch`/`sshpass` 래퍼, `env -S`, `find -exec` 재귀 디스패치, 중첩 한도 8단계(`MAX_SHELL_DEPTH = 8`) 및 `xargs` fail-closed, `${VAR:-default}` 매개변수 확장, 상한 16개 중괄호 확장(`~/.{gemini,ssh}`), 동적 명령명(`$(echo rm)`, `$CMD`, `/bin/r?`) 및 글롭 상위 경로(`~/.gem*`) 보호 경로 차단을 추가했습니다.
5. 자체 점검 및 버전·문서 갱신(`src/selftest.rs`, `Cargo.toml`, `Cargo.lock`, `plugin.json`, `.claude-plugin/plugin.json`, `README.md`, `README.en.md`, `skills/orchestrate/SKILL.md`): `--self-test`에 `v35 hardening` 검증을 추가하고 버전과 한국어·영문 문서를 `3.5.0`으로 갱신했습니다.
6. Wave 4B 감사 보완 및 라이브 `Stop` 훅 수정(`src/bug_check/hook.rs`, `src/hooks.rs`, `src/hooks/parse.rs`, `src/deletion_watch.rs`, `src/shell_parser.rs`, `src/shell_parser/{writers,commands,dynamic,interpreters,lexer,functions}.rs`): `permission_mode`/`permissionMode`가 `plan`인 읽기 전용 감사 세션이 `bug_fix_gate`에 의해 덮어쓰이지 않도록 제외하고, `evaluate_stop_readonly`의 `session_id` 경로 탐색(`../evil`) 차단 및 `read_events` 오류 경고, 읽기 전용 상태 디렉터리에서 `check_stop_watch`/`deletion_watch::on_stop`의 비삼킴 폴백, `delete_file`/`remove_file`/`unlink_file`/`apply_patch` 삭제 본문 감지를 보강했습니다. `hooks/parse.rs`에 경로 키(`filename`, `output_path`, `target_path`, `dest_path`, `destination_path`, `output`), `ApplyPatch` `"command"` 및 raw unified diff 지원, 단어 토큰 기반 `has_mutating_verb`(MCP 읽기 도구 오탐 제거), JSON 깊이 8 초과·셸 분석 불완전(`analysis_incomplete`) fail-closed, 끊어진 심볼릭 링크 원본·대상 이중 `protected_paths`/`enforced`/리프 워커 범위 검증을 적용했습니다. `shell_parser`에 `unzip -qd`/`-x ... -d`, 단일 인자 `ln`, `wget -o/-a`, `tar -cf`, `git stash`, `flock -c<script>`, `su -lc`, `xargs -J/-R/-S`·읽기 전용 `git` 제외·빈 명령 `nested_scripts` fail-closed, 다중 인자 `watch`, 중괄호 범위(`{a..z}`, `{d..d}`), 호출 지점별 혼합 정적+동적 인터프리터 검사, `rm`/`cpSync`/`symlink`/`link`/`Bun.spawn`/`Bun.$`/`io.output`/`| getline`/PHP 역따옴표·`pcntl_exec`, Ruby 단축 플래그·읽기 전용 open 모드 구분, 매개변수 확장 재귀 한도(`MAX_EXPANSION_DEPTH = 8`) 및 `${VAR:=default}` 추적, `[`/`test` 내장 명령 오탐 제거, `checklist --record-pass` 차단을 추가하고 단일 OS 사용자 승인 경계 한계와 `plan` 모드 예외를 문서화했습니다.
7. Wave 5A/5B 재감사 보안 보완(`src/ledger.rs`, `src/pipeline.rs`, `src/pipeline/evidence.rs`, `src/static_audit.rs`, `src/sandbox.rs`, `src/runner/process.rs`, `src/hooks.rs`, `src/hooks/parse.rs`, `src/bug_check/hook.rs`, `src/deletion_watch.rs`, `src/shell_parser.rs`, `src/shell_parser/{commands,dynamic,interpreters,writers}.rs`): `ledger.jsonl` 완료 이벤트에 HMAC-SHA256 서명과 `tree_hash`/`mode`/`model-family` 바인딩을 도입해 `pipeline check`가 미서명 `record-worker` 이벤트를 거부하도록 강화했고, `static-audit --cached`가 부분 스테이징 커밋을 위해 `GIT_INDEX_FILE`을 보존하도록 수정했습니다. macOS Seatbelt에서 `/dev/tty` 쓰기를 제거하고 `(deny lsopen)` 및 LaunchServices(`launchservicesd`, `lsd.mapdb`)를 차단했으며, Linux `bwrap`에 `--tmpfs /run/user` 격리를 추가하고 Windows 비-Job-Object 프로세스 트리 종료 한계를 명시했습니다. `PreToolUse` 훅에서 `mcp__...__` 접두어 정규화(`powershell`/`pwsh`/`ctx_execute` 및 셸 계열 도구의 비문자열 명령 인자 fail-closed)와 Chain Home 자체 `config_dir`/`state_dir`/`receipt.key` 무조건 보호를 적용했고, `bug_fix_gate`·`stop_gate`·`deletion_watch`의 `Stop` 차단 판정을 상태·감사 IO 오류와 분리하며 `stop_hook_active`로 읽기 전용 상태 디렉터리의 무한 루프를 방지했습니다. `shell_parser`에 `chain-home record-worker` 차단, `arch`/`script`/`builtin` 래퍼 및 외부 `sh`/`bash`/`source`/`.` 스크립트 fail-closed, `ln` 링크 원본(`shell_link_sources`)과 `unzip`/`install -t`/`ln -t`/`chmod|chown|chgrp -R`/`tar -x` 재귀 쓰기 대상(`shell_recursive_write_targets`)의 보호 경로 포함 검사, 동적 인터프리터 `analysis_incomplete` 및 Node `(` 모드 오판 제거, 출력·실행 플래그(`--output`/`-o`/`--ext-diff`/`--textconv`)가 붙은 `xargs git diff|log|show` 차단을 추가했습니다.

### English

1. Hardened path resolution, classification, signing, and isolation (`src/paths.rs`, `src/classifier.rs`, `src/child_env.rs`, `src/sandbox.rs`, `src/receipt.rs`, `src/http_api.rs`, `src/runner/process.rs`, `src/runner/tx_flow.rs`): updated `find_git_root` to skip fake `.git` directories and files, added `resolve_path_following_dangling_symlinks` with symlink-loop rejection, and hardened `child_env`, Seatbelt/`bwrap` sandboxes, receipt verification, HTTP API patch boundaries, and `WorkspaceTx` isolation.
2. Ledger-backed pipeline, signed human approvals, strict static-audit coverage, and signed out-of-repo checklist (`src/pipeline.rs`, `src/pipeline/evidence.rs`, `src/automerge.rs`, `src/static_audit.rs`, `src/checklist.rs`, `src/fault_inject/runner.rs`, `src/bug_check/tools.rs`, `src/main.rs`): verified cross-vendor runs against the local ledger (`--impl-run-id`, `--audit-run-id`), added HMAC-signed `chain-home pipeline approve` outside workers, enforced automatic merge-base discovery and fail-closed clean-tree checks in `pipeline check` and `check-automerge`, made `static-audit` fail closed on skipped or binary files (`--allow-skipped` opt-out), moved `checklist` state to an HMAC-signed out-of-repo path, isolated `fault-inject` per mutant, and scrubbed Git/Cargo env in `bug-check --tools`.
3. Hook tool normalization, `apply_patch`/MCP/symlink inspection, and non-swallowing IO errors (`src/hooks/parse.rs`, `src/hooks.rs`, `src/deletion_watch.rs`, `src/hooks/tests.rs`): normalized `tool_name` case-insensitively, extracted all target paths from `apply_patch` and unified diff bodies, recursively inspected path-like JSON arguments on all non-read-only tools (including MCP and unknown tools), checked dangling symlink targets against `protected_paths`, ensured hook state/audit IO failures warn without swallowing `deny`/`ask`/`block` decisions, and detected stringified non-zero exit codes (`"exitCode": "1"`).
4. Expanded shell parser writers, inline interpreters, dynamic expansion, and self-approval blocking (`src/shell_parser.rs`, `src/shell_parser/{commands,writers,interpreters,dynamic,lexer}.rs`, `src/shell_parser/tests/v35.rs`): added file-write detection for `install`, `ln`, `wget`, `chmod`/`chown`/`chgrp`, `tar`, `unzip`, expanded `git` mutating subcommands (`switch`, `pull`, `merge`, `rebase`, `cherry-pick`, `am`, `revert`, `stash`, `worktree`), added inline `node`/`deno`/`bun`/`ruby`/`php`/`lua`/`awk` inspection, and blocked `chain-home pipeline approve` and `checklist --attest`. Added wrapper unwrapping (`busybox`, `stdbuf`, `setsid`, `chrt`, `ionice`, `taskset`, `doas`, `su`, `flock`, `strace`, `ltrace`, `unbuffer`, `rlwrap`, `watch`, `sshpass`), `env -S`, recursive `find -exec` dispatch, fail-closed depth limit (`MAX_SHELL_DEPTH = 8`) and `xargs`, `${VAR:-default}` expansion, bounded brace expansion (`~/.{gemini,ssh}`), dynamic command-name handling (`$(echo rm)`, `$CMD`, `/bin/r?`), and glob static-parent protection (`~/.gem*`).
5. Self-test, version bump, and documentation (`src/selftest.rs`, `Cargo.toml`, `Cargo.lock`, `plugin.json`, `.claude-plugin/plugin.json`, `README.md`, `README.en.md`, `skills/orchestrate/SKILL.md`): added `v35 hardening` to `--self-test` and updated manifests and documentation to `3.5.0`.
6. Wave 4B audit remediation and live `Stop`-hook fix (`src/bug_check/hook.rs`, `src/hooks.rs`, `src/hooks/parse.rs`, `src/deletion_watch.rs`, `src/shell_parser.rs`, `src/shell_parser/{writers,commands,dynamic,interpreters,lexer,functions}.rs`): exempted `permission_mode`/`permissionMode = "plan"` sessions from `bug_fix_gate` on `Stop` so read-only audit reports are never overwritten, blocked `session_id` path traversal (`../evil`) and logged `read_events` errors in `evaluate_stop_readonly`, kept read-only state-dir `Stop` checks failing safely across `deletion_watch` and `stop_gate`, and added `delete_file`/`remove_file`/`unlink_file`/`apply_patch` `*** Delete File:` detection. Hardened `hooks/parse.rs` with expanded path keys (`filename`, `output_path`, `target_path`, `dest_path`, `destination_path`, `output`), `ApplyPatch` `"command"` and raw unified diff parsing, whole-token `has_mutating_verb` (eliminating false positives on read-like MCP tools), fail-closed JSON depth-overflow and shell `analysis_incomplete` denials, and dual original+target dangling-symlink checks across `protected_paths`, `enforced`, and leaf-worker workdir scope. Hardened `shell_parser` for `unzip -qd`/`-x ... -d`, single-arg `ln`, `wget -o/-a`, `tar -cf`, bare `git stash`, `flock -c<script>`, `su -lc`, `xargs -J/-R/-S`, read-only `xargs git`, empty-word `xargs` `nested_scripts` fail-closed, multi-arg `watch`, brace ranges (`{a..z}`, `{d..d}`), per-call-site mixed static+dynamic interpreter tracking, Node `rm`/`cpSync`/`symlink`/`link`/`Bun.spawn`/`Bun.$`, Lua `io.output`, Awk `| getline`, PHP backticks/`pcntl_exec`, Ruby flag parsing and read-only open-mode distinction, bounded parameter expansion (`MAX_EXPANSION_DEPTH = 8`) with `${VAR:=default}` tracking, `[`/`test` builtin exclusion, `checklist --record-pass` blocking, and explicit documentation of the single-OS-user approval boundary and `plan`-mode exemption.
7. Wave 5A/5B re-audit security remediation (`src/ledger.rs`, `src/pipeline.rs`, `src/pipeline/evidence.rs`, `src/static_audit.rs`, `src/sandbox.rs`, `src/runner/process.rs`, `src/hooks.rs`, `src/hooks/parse.rs`, `src/bug_check/hook.rs`, `src/deletion_watch.rs`, `src/shell_parser.rs`, `src/shell_parser/{commands,dynamic,interpreters,writers}.rs`): signed `ledger.jsonl` completion events with HMAC-SHA256 and `tree_hash`/`mode`/`model-family` binding so `pipeline check` rejects unsigned `record-worker` entries, and preserved `GIT_INDEX_FILE` under `static-audit --cached` for partial-commit hooks. Removed `/dev/tty` write access and added `(deny lsopen)` plus LaunchServices (`launchservicesd`, `lsd.mapdb`) denies in macOS Seatbelt, added `--tmpfs /run/user` in Linux `bwrap`, and documented the Windows non-Job-Object process-tree cleanup limit. Hardened `PreToolUse` hooks with `mcp__...__` prefix stripping (`powershell`/`pwsh`/`ctx_execute` and fail-closed non-string command arguments on shell-like tools) and unconditional protection of Chain Home's own `config_dir`, `state_dir`, and `receipt.key`; separated `bug_fix_gate`, `stop_gate`, and `deletion_watch` `Stop` block decisions from state/audit IO errors while honoring `stop_hook_active` to prevent read-only retry loops. Hardened `shell_parser` to block `chain-home record-worker`, unwrap `arch`/`script`/`builtin`, fail closed on external `sh`/`bash`/`source`/`.` scripts, check `ln` link sources (`shell_link_sources`) and recursive write targets (`unzip`, `install -t`, `ln -t`, `chmod|chown|chgrp -R`, `tar -x`) against protected paths, set `analysis_incomplete` on dynamic interpreter targets, drop the Node `(`-prefixed read-only mode exemption, and reject `xargs git diff|log|show` with `--output`/`-o`/`--ext-diff`/`--textconv`.

## [3.4.2] - 2026-12-30

### 변경 사항

1. `chain-home bisect` 프로브 격리 및 환경 정화 보강(`src/bisect.rs`, `src/bisect/git.rs`, `src/fault_inject/runner.rs`, `src/bisect/tests.rs`): 기존 공유 체크아웃/`git worktree` 대신 격리 베어 클론(`--bare`, 필요 시 대상 SHA 명시 fetch)에서 프로브마다 독립 로컬 클론(`ProbeRepo`, `--local --no-checkout` + `--force --detach`, `core.fsmonitor=false`, `core.hooksPath=/dev/null`, `core.attributesFile=/dev/null`, `--no-replace-objects`)을 생성해 `.git/config`, 인덱스, 참조, `.gitignore` 파일의 교차 오염을 차단했습니다. 모든 `git` 및 프로브 셸 실행에서 상속된 Git 환경 변수 15종(`GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_CONFIG*` 등)과 `CARGO_TARGET_DIR`을 제거하고 프로브 전용 `TMPDIR`/`TEMP`/`TMP`를 분리하며, 명시적 `ProbeRepo::cleanup()`과 읽기 전용 파일/디렉터리 권한 복구 삭제를 추가했습니다.
2. 계보·참조·실행 판정 fail-closed 보강(`src/bisect/git.rs`, `src/bisect.rs`, `src/runner/process.rs`, `src/runner/gate.rs`): 선형 first-parent 계보 검증(`commits[0]^1 == good_sha` 및 `commits.last() == bad_sha`)에 더해 `refs/replace/` 존재 저장소 거부, 다중 일치하거나 모호한 짧은 Git 참조명 거부(`show-ref` 및 `rev-parse` stderr 검증), 출력 파이프 잔류 오류(`pipe_open_error`)와 일반 테스트 실패 분리, 기한 경과 후 종료 프로세스의 엄격한 `timed_out` 분류, `BrokenPipe` 발생 시 모호 구간 종료 코드 `1` 보존을 적용했습니다. 또한 Zero-Work 테스트 가드에서 Gradle의 `\b0\s+tests?\s+completed\b` 단어 경계 매칭(`10 tests completed` 등 오탐 제거)과 Windows `.exe`/`.cmd`/`.bat` 확장자 정규화를 수정했습니다.
3. 버전 및 문서 갱신(`Cargo.toml`, `Cargo.lock`, `plugin.json`, `.claude-plugin/plugin.json`, `README.md`, `README.en.md`, `skills/orchestrate/SKILL.md`): 매니페스트와 한국어·영문 문서를 `3.4.2`로 갱신하고 `bisect` 전제와 한계(단조 통과->실패 이력 가정, `alreadyClean` 양 끝단만 검사, 스트림당 16 MiB 출력 상한)를 명시했습니다.

### English

1. Hardened `chain-home bisect` probe and environment isolation (`src/bisect.rs`, `src/bisect/git.rs`, `src/fault_inject/runner.rs`, `src/bisect/tests.rs`): replaced shared checkouts and `git worktree` with an isolated bare clone (`--bare`, with fail-closed explicit fetch when endpoints are missing) plus a standalone local clone per probe (`ProbeRepo`, `--local --no-checkout` and `--force --detach`, `core.fsmonitor=false`, `core.hooksPath=/dev/null`, `core.attributesFile=/dev/null`, `--no-replace-objects`), preventing cross-probe leakage of `.git/config`, refs, index, and `.gitignore` files. Scrubbed 15 inherited Git environment variables (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_CONFIG*`, etc.) and `CARGO_TARGET_DIR`, isolated per-probe `TMPDIR`/`TEMP`/`TMP`, and added explicit `ProbeRepo::cleanup()` with read-only permission recovery.
2. Hardened fail-closed ref, process, and Zero-Work checks (`src/bisect/git.rs`, `src/bisect.rs`, `src/runner/process.rs`, `src/runner/gate.rs`): alongside linear first-parent ancestry checks (`commits[0]^1 == good_sha` and `commits.last() == bad_sha`), rejected repositories with `refs/replace/`, rejected ambiguous short ref names (`show-ref` and `rev-parse` stderr guards), separated lingering pipe-open errors (`pipe_open_error`) from commit failures, enforced strict deadline timeout classification on late-exiting children, and preserved exit code `1` on `BrokenPipe` when ambiguous. Fixed Zero-Work Gradle matching (`\b0\s+tests?\s+completed\b` so `"10 tests completed"` never false-triggers) and stripped Windows `.exe`/`.cmd`/`.bat` runner suffixes.
3. Version and documentation updates (`Cargo.toml`, `Cargo.lock`, `plugin.json`, `.claude-plugin/plugin.json`, `README.md`, `README.en.md`, `skills/orchestrate/SKILL.md`): bumped manifests and Korean/English docs to `3.4.2`, documenting explicit `bisect` assumptions and limits (monotonic pass-to-fail history, `alreadyClean` endpoint-only check, and 16 MiB per-stream output cap).

## [3.4.1] - 2026-12-29

### 변경 사항

1. `chain-home bisect` 이분 탐색 보강(`src/bisect.rs`, `src/selftest.rs`, `tests/cli/v34_guards.rs`): 표준 `git bisect` 관례에 따라 검증 명령의 `exit 125`를 스킵(`BisectOutcome::Skip`)으로 처리하고, 기본 모드에서 시간 초과(`BisectOutcome::Timeout`)를 보류로 다루며 행 회귀 탐색 시 `--timeout-is-bad`로 실패 간주를 선택할 수 있도록 확장했습니다. `--good`/`--bad` 양 끝단의 스킵 및 기본 모드 시간 초과는 fail-closed 오류로 거부하고, 중간 스킵·시간 초과로 단일 커밋 확정이 불가능하면 모호한 회귀 구간(`ambiguous: true`, `suspectCommits`, 종료 코드 `1`)을 보고합니다. `--timeout-sec` 상한을 `300s`에서 `1800s`(`1..=1800`)로 높이고 기존 JSON 필드의 하위 호환을 유지했습니다.
2. 문서 보완(`README.md`, `skills/orchestrate/SKILL.md`): `bisect`의 `exit 125` 스킵, `--timeout-is-bad`, `1..=1800s` 상한과 `fault-inject`의 기존 종료 코드 호환 및 CI 차단용 `--fail-on-survived` 플래그를 명시했습니다.

### English

1. Hardened `chain-home bisect` (`src/bisect.rs`, `src/selftest.rs`, `tests/cli/v34_guards.rs`): added standard exit-125 skip handling (`BisectOutcome::Skip`), indeterminate timeout handling (`BisectOutcome::Timeout`) with opt-in `--timeout-is-bad` for hang regressions, fail-closed validation on skipped or timed-out endpoints, and ambiguous suspect-range reporting (`ambiguous: true`, `suspectCommits`, exit code `1`) when skipped or timed-out commits block single-commit isolation. Raised `--timeout-sec` ceiling from `300s` to `1800s` (`1..=1800`) while keeping existing JSON fields backwards-compatible.
2. Documentation updates (`README.md`, `skills/orchestrate/SKILL.md`): documented `bisect` exit-125 skip, `--timeout-is-bad`, `1..=1800s` ceiling, and `fault-inject --fail-on-survived` for CI gating while preserving backwards-compatible default exit-code behavior.

## [3.4.0] - 2026-12-29

### 변경 사항

1. 격리 결함 주입 및 ABBA 성능 회귀 게이트(`chain-home fault-inject`, `chain-home bench-gate`, `src/fault_inject.rs`, `src/bench_gate.rs`): 임시 격리 사본에서 변경 줄에 5종 변이 연산자를 주입해 테스트 방어율과 생존 변이를 측정하고(`--cached` 스테이징 블롭 지원, 기준선 실패·0건 변이 fail-closed), 교차 반복 ABBA 방식으로 기준선 대비 후보의 지연 및 최대 메모리(RSS) 회귀를 측정합니다.
2. Zero-Work 테스트 가드(`src/runner/gate.rs`, `src/runner.rs`, `src/runner/attempts.rs`, `src/fault_inject/runner.rs`): `cargo test`, `pytest`, `swift test`, `go test`, `jest`, `vitest`, `npm test`, `pnpm test`, `unittest`, `gradlew test` 등 인식된 테스트 러너가 0건 테스트를 실행하고 0으로 종료하면 `[ORCH-GATE-ZERO-WORK]`로 게이트를 실패 처리하고 증명을 무효화합니다(`unit=500 + doc-tests=0` 혼합 통과는 오탐하지 않으며 `--allow-zero-work`로 명시 해제 가능).
3. 블라인드 교차 리뷰 파이프라인 및 fail-closed O(log N) 이분 탐색(`src/pipeline.rs`, `src/pipeline/blinded.rs`, `src/bisect.rs`): `chain-home pipeline plan --blinded`는 구현자 식별자(`implementEngine`, `implementModel`)를 제거한 `blindedReviewerContext`와 함께 이종 벤더 최대 2 구현 슬롯 + 2 블라인드 리뷰어 슬롯을 계획합니다(자가 리뷰 금지, 최대 2라운드). `chain-home pipeline check --require-live-repro --unverified-findings <N>`은 실행 재현 없는 지적 사항이 남으면 `Halted`로 차단합니다. `chain-home bisect`는 라이브 작업트리를 건드리지 않고 격리 클론에서 `--good` 통과·`--bad` 실패를 확인한 뒤 정확한 O(log N) 이분 탐색으로 최초 회귀 커밋을 찾습니다.
4. 핵심 판단 스킬 3종, `skill-audit`, `skill-eval`(`templates/judgment-skills/`, `src/init.rs`, `src/skill_audit.rs`, `src/skill_eval.rs`, `src/garden.rs`): `chain-home scaffold --judgment-skills`로 `.agents/skills/{design-principles,project-goals,empirical-research}/SKILL.md`를 설치합니다. 0토큰 리포트 전용 `chain-home skill-audit`(및 `garden` 통합)은 스킬 비대화(`skill_bloat`), 산문 속 기계 규칙(`mechanical_rule_in_prose`), 파일 간 중복 지침(`duplicate_directive`)을 탐지하며, `chain-home skill-eval`은 시드 기반 블라인드 슬롯 배정과 이종 벤더 심사로 후보 스킬 또는 단일 줄 제거(`--ablate-line`)의 효용성을 평가합니다(`--dry-run` 지원).
5. 시드 결정론적 동시성 시뮬레이션 테스트 및 자체 점검 확장(`src/bug_check/hook_tests.rs`, `src/selftest.rs`, `tests/cli/v34_guards.rs`): `StdRng`(`CHAIN_HOME_PROP_SEED`)로 `[bug_fix_gate]` 다중 세션 인터리빙 재시도 상한·데드락 방지·정상 수정 초기화를 검증하고, `--self-test`와 CLI 통합 테스트에 v3.4.0 전체 가드를 추가했습니다.

### English

1. Isolated fault injection and ABBA benchmark regression gate (`chain-home fault-inject`, `chain-home bench-gate`, `src/fault_inject.rs`, `src/bench_gate.rs`): mutates changed lines inside an isolated workspace copy with five operators to measure test kill rate and surviving mutants (supporting `--cached` staged blobs and fail-closed baseline/zero-mutant checks), and measures latency and peak RSS regressions via interleaved ABBA trials.
2. Zero-Work test guard (`src/runner/gate.rs`, `src/runner.rs`, `src/runner/attempts.rs`, `src/fault_inject/runner.rs`): fails closed with `[ORCH-GATE-ZERO-WORK]` and invalidates attestations when recognized test runners (`cargo test`, `pytest`, `swift test`, `go test`, `jest`, `vitest`, `npm test`, `pnpm test`, `unittest`, `gradlew test`) exit 0 after running zero tests (never false-flagging mixed suites like `unit=500 + doc-tests=0`; explicit opt-out via `--allow-zero-work`).
3. Blinded cross-vendor review pipeline and fail-closed O(log N) bisect (`src/pipeline.rs`, `src/pipeline/blinded.rs`, `src/bisect.rs`): `chain-home pipeline plan --blinded` assigns up to 2 builder slots and 2 blinded reviewer slots across distinct vendor families with `blindedReviewerContext` omitting builder identifiers (`implementEngine`, `implementModel`, self-review forbidden, max 2 rounds); `chain-home pipeline check --require-live-repro --unverified-findings <N>` halts on unverified findings; `chain-home bisect` locates the exact first bad commit in an isolated temporary clone without touching the live workspace.
4. Three elemental judgment skills, `skill-audit`, and `skill-eval` (`templates/judgment-skills/`, `src/init.rs`, `src/skill_audit.rs`, `src/skill_eval.rs`, `src/garden.rs`): `chain-home scaffold --judgment-skills` installs `.agents/skills/{design-principles,project-goals,empirical-research}/SKILL.md`; zero-token report-only `chain-home skill-audit` (integrated into `garden`) flags `skill_bloat`, `mechanical_rule_in_prose`, and `duplicate_directive`; `chain-home skill-eval` runs deterministic blinded cross-vendor judging for candidate skills or single-line ablation (`--ablate-line`, with `--dry-run`).
5. Seeded deterministic concurrency simulation test and expanded self-test (`src/bug_check/hook_tests.rs`, `src/selftest.rs`, `tests/cli/v34_guards.rs`): verifies `[bug_fix_gate]` multi-session retry caps, deadlock freedom, and clean-fix resets using `StdRng` (`CHAIN_HOME_PROP_SEED`), and adds v3.4.0 guard coverage to `--self-test` and CLI integration tests.

## [3.3.0] - 2026-12-29

### 변경 사항

1. 리포트 전용 다국어 버그 검사기(`chain-home bug-check`, `src/bug_check.rs`, `src/bug_check/{rules,scan,detectors,tools,tests}.rs`): 신규 Cargo 의존성 없이 13개 저장소의 버그 수정 커밋에서 추출한 10개 카테고리 42개 패턴(`error_handling`, `crash_unwrap`, `encoding_locale`, `concurrency`, `bounds_timeout`, `security_web`, `filesystem_integrity`, `memory_ffi_leak`, `logic_numeric`, `debug_hygiene`)을 Rust, Swift, Kotlin, JS/TS, HTML, Python, Go, Shell에서 0토큰으로 탐지합니다. 기본 `diff` 모드(변경 줄 및 미추적 파일, `--base`, `--cached`)와 `--full` 전체 스캔, 주석·문자열 마스킹·Rust `#[cfg(test)]`·테스트 파일 제외, 비개발자 친화 한국어 `이유:`·`조치:` 안내, `--category`, `--min-severity`, `--fail-on none|p0|p1|p2`, `--require-tests`, `--json`을 지원하며 대상 저장소 파일을 수정하거나 삭제하지 않습니다(`report_only: true`).
2. 언어별 읽기 전용 네이티브 도구 연동(`--tools`): 저장소 언어를 자동 감지해 설치된 `cargo clippy`, `swift build`, `tsc --noEmit`/`oxlint`/`biome`/`eslint`, `python3 -m py_compile`(격리 임시 `PYTHONPYCACHEPREFIX` 사용으로 `__pycache__` 무생성)/`pyright`/`ruff`/`mypy`/`bandit`, `go vet`, `bash -n`/`shellcheck` 및 선택적 `ast-grep`/`semgrep`을 자격증명 격리 환경과 프로세스 그룹 타임아웃(`--timeout-sec`) 안에서 실행하고 출력을 1,500자 이내로 요약합니다.
3. `garden`, `--self-test`, 감사 워크플로 통합(`src/garden.rs`, `src/selftest.rs`, `tests/cli/v3_guards.rs`, `agents/diff-auditor.md`, `skills/orchestrate/SKILL.md`): `chain-home garden` 요약과 JSON에 `bugCheck` 및 `bugFindings`/`bugP0`/`bugP1`/`bugP2`를 통합하고(0토큰 `tools: false`), `--self-test`에 `[SELF-TEST] PASS v3 bug-check`를 추가했으며, `diff-auditor`와 `orchestrate` 스킬에 `chain-home bug-check` 절차를 반영했습니다.
4. 3계층 버그 수정 완료 강제 게이트(`[bug_fix_gate]`, `src/bug_check/hook.rs`, `src/config/watch.rs`, `src/hooks.rs`, `hooks.json`, `src/runner.rs`, `src/runner/attempts.rs`, `src/runner/handoff.rs`, `src/automerge.rs`): 신뢰 설정 전용 `[bug_fix_gate]`(`enabled`, `hosts`, `fail_on`, `block_deferred_response`, `max_retries` 1~3, `enforce_on_write_workers`, `block_automerge`, `exclude_rules`; 비신뢰 `.chain-home.toml` 격리)를 추가했습니다. 1계층 `Stop` 훅(Claude `block`, Antigravity `continue`, `hooks.json` 기본 등록)이 변경된 작업트리의 미수정 버그 패턴과 한국어/영어 일부 수정·보류 응답 문구를 감지해 차단하고(부정문·코드 블록·인용·면제 경로 제외, `max_retries` 상한으로 무한 루프 방지 및 `bug_fix_gate_blocked`/`bug_fix_gate_max_retry` 장부 기록), 2계층 `chain-home run --bug-gate none|p0|p1|p2`(및 `[bug_fix_gate]` 자동 적용)가 쓰기 워커 완료 후 남은 버그나 보류 문구 발견 시 `[ORCH-BUG-GATE]`와 `HandoffReason::BugGateFailed` 번들을 저장해 자동 재시도·에스컬레이션하며, 3계층 `check-automerge`가 미수정 버그가 남았을 때 수동 검토로 승격합니다.

### English

1. Report-only multi-language bug checker (`chain-home bug-check`, `src/bug_check.rs`, `src/bug_check/{rules,scan,detectors,tools,tests}.rs`): adds 42 high-signal patterns across 10 categories (`error_handling`, `crash_unwrap`, `encoding_locale`, `concurrency`, `bounds_timeout`, `security_web`, `filesystem_integrity`, `memory_ffi_leak`, `logic_numeric`, `debug_hygiene`) mined from real bug-fix commits across Rust, Swift, Kotlin, JS/TS, HTML, Python, Go, and Shell with zero new Cargo dependencies. Supports `diff` mode (hunk-scoped changed lines plus untracked files, `--base`, `--cached`) and `--full` repository scans, language-aware comment stripping and Rust `#[cfg(test)]` exclusion, non-developer-friendly Korean `이유:`/`조치:` explanations, `--category`, `--min-severity`, `--fail-on none|p0|p1|p2`, `--require-tests`, and `--json`, strictly report-only (`report_only: true`).
2. Read-only native tool checks (`--tools`): auto-detects repository languages and runs installed compilers and linters (`cargo clippy`, `swift build`, `tsc --noEmit`/`oxlint`/`biome`/`eslint`, `python3 -m py_compile` with an isolated temporary `PYTHONPYCACHEPREFIX`, `pyright`/`ruff`/`mypy`/`bandit`, `go vet`, `bash -n`/`shellcheck`, plus optional `ast-grep`/`semgrep`) with scrubbed environments, process-group timeout kills (`--timeout-sec`), and 1,500-char bounded excerpts.
3. `garden`, `--self-test`, and audit workflow integration (`src/garden.rs`, `src/selftest.rs`, `tests/cli/v3_guards.rs`, `agents/diff-auditor.md`, `skills/orchestrate/SKILL.md`): integrates zero-token `bugCheck` counts (`bugFindings`, `bugP0`, `bugP1`, `bugP2`) into `chain-home garden`, adds `[SELF-TEST] PASS v3 bug-check`, and updates `diff-auditor` and `orchestrate` skill guidance.
4. Three-layer bug-fix completion gate (`[bug_fix_gate]`, `src/bug_check/hook.rs`, `src/config/watch.rs`, `src/hooks.rs`, `hooks.json`, `src/runner.rs`, `src/runner/attempts.rs`, `src/runner/handoff.rs`, `src/automerge.rs`): adds trusted-only `[bug_fix_gate]` (`enabled`, `hosts`, `fail_on`, `block_deferred_response`, `max_retries` 1..=3, `enforce_on_write_workers`, `block_automerge`, `exclude_rules`; strictly isolated from untrusted `.chain-home.toml`). Layer 1 `Stop` hook (Claude `block`, Antigravity `continue`, wired in `hooks.json`) blocks exits on unresolved diff bug patterns and Korean/English partial-fix or deferred-bug response claims (excluding negations, code fences, inline code, blockquotes, and exempt paths, capped by `max_retries` with `bug_fix_gate_blocked`/`bug_fix_gate_max_retry` ledger events); Layer 2 `chain-home run --bug-gate none|p0|p1|p2` (and automatic write-worker enforcement) emits `[ORCH-BUG-GATE]` and `HandoffReason::BugGateFailed` to drive retry and escalation loops; Layer 3 `check-automerge` escalates unresolved diff findings to manual review.

## [3.2.0] - 2026-12-29

### 변경 사항

1. `PreToolUse`가 셸 함수 호출과 `for` 반복문의 인자, 지역 변수, `dirname`과 `mktemp` 결과를 따라 쓰기와 재귀 삭제 경로를 확인합니다. `open`과 변경용 `launchctl` 명령은 보호 경로에 한해 쓰기로 기록합니다.
2. `pipeline check`의 휴먼 게이트가 식별자 경계와 숫자 접미사를 구분합니다. `login.rs`는 인증 승인을 요구하고 `author.rs`는 제외합니다. 경로명만으로 악의적인 파일 이름 변경을 방어할 수 없습니다.
3. `scripts/chain-home-updater.sh`가 SLSA Attestation과 SHA256을 확인한 후 실행 파일과 `chain-home-plugin-assets.tar.gz`의 허용 파일 4개를 교체합니다. 기존 호스트 스킬을 동기화하며 설치 후 검증 실패 시 복구합니다. Unix 압축 파일에는 실행 파일만 담고 라이선스 원문은 별도 첨부합니다.

### English

1. `PreToolUse` follows shell function calls, `for` loops, declarations and simple `dirname` and `mktemp` substitutions to identify write and recursive deletion targets. It records protected paths passed to `open` and mutating `launchctl` commands.
2. `pipeline check` matches identifier boundaries and numeric suffixes. `login.rs` triggers `auth` while `author.rs` does not. Path-name human gates alone cannot defend against adversarial file renaming.
3. The SLSA Attestation auto-updater in `scripts/chain-home-updater.sh` verifies provenance and SHA256 before replacing the binary and four files from `chain-home-plugin-assets.tar.gz`. It syncs existing host skill roots and rolls back failed installations. Unix archives contain only the executable. License texts ship separately.

## [3.1.0] - 2026-12-28

### 변경 사항

1. 결정론적 속성 기반 및 변이 퍼징 테스트(`src/property_tests.rs`, `src/dataset.rs`, `src/ui.rs`, `src/ui/server.rs`): 신규 크레이트 추가 없이 `rand::rngs::StdRng` 시드(`CHAIN_HOME_PROP_SEED`, `CHAIN_HOME_PROP_CASES`)로 6개 핵심 경계(`shell_parser` 패닉 방지 및 인용 `rm -rf` 탐지, `paths` 정규화 및 접두어 동치, `policy` 격자 및 `readonly`/`untrusted` 상한, `contracts` 슬롯/부스트 하한/기상 단계/자동 머지 단조성, `dataset` CSV/TSV/JSON/JSONL/ZIP/XLSX/XML 변이 파싱, HTTP/UDS 헤더 퍼징 및 HMAC-SHA256 정준 직렬화/1비트 변조 거부)를 검증합니다.
2. 숨은 상태 머신(`implicit_state_machine`) 탐지(`src/slop.rs`): Rust, TypeScript/JavaScript, Go, Python의 boolean 필드 4개 이상 타입을 0토큰으로 검출해 명시적 `enum` 또는 상태 머신 전환 대상으로 보고합니다(주석과 Rust `#[cfg(test)]` 제외).
3. 통합 리포트 전용 `chain-home garden` CLI(`src/garden.rs`, `src/main.rs`, `src/selftest.rs`, `tests/cli/v3_guards.rs`): `audit-history`(장부 및 삭제 감시 전용, Claude 이력 제외), `slop-audit`(`implicit_state_machine` 포함), `test-audit` 결과를 한 번에 요약합니다. 대상 파일을 수정하거나 삭제하지 않습니다.
4. 사전 재진술과 암묵적 불변식 지침(`templates/verification-standard/statechart-and-tla.template.md`, `agents/diff-auditor.md`, `skills/orchestrate/SKILL.md`, `rules/orchestration.md`): 4파일 이상이거나 고위험 쓰기 착수 전 목표, 경계, 완료 기준 3줄 재진술과 TLA+ 작성 전 암묵적 불변식 및 boolean 4개 이상 상태 머신 추출 절차를 추가했습니다.
5. Web UI 경보 가독성과 조작 피드백 개선(`assets/dashboard.html`): 쿨다운, 오래된 조회, 잔여 20% 이하 풀 또는 공회전/에스컬레이션 워커가 있을 때 정상 풀의 시각 비중을 낮추고 경보 카드를 강조했으며, `setTimeout` 없이 `tick()` 기반으로 세션 모드, 부스트, 강제기상 요청 완료를 `#notice`에 3초간 확인 표시합니다(1,000줄 이하 유지).

### English

1. Deterministic property-based and mutation fuzzing suite (`src/property_tests.rs`, `src/dataset.rs`, `src/ui.rs`, `src/ui/server.rs`): adds zero-new-dependency `StdRng` property/fuzz tests configurable via `CHAIN_HOME_PROP_SEED` and `CHAIN_HOME_PROP_CASES` covering `shell_parser` panic safety and quoted `rm -rf` detection, `paths` normalization and prefix equivalence, `policy` lattice and fail-closed ceilings, `contracts` slot/boost/wake/automerge invariants, mutated `dataset` CSV/TSV/JSON/JSONL/ZIP/XLSX/XML inputs, and HTTP/UDS header fuzzing plus canonical JSON and 1-bit HMAC tamper rejection.
2. `implicit_state_machine` detector (`src/slop.rs`): flags Rust, TypeScript/JavaScript, Go, and Python types with 4+ boolean fields as explicit-enum candidates while skipping comments and Rust `#[cfg(test)]` blocks.
3. Unified report-only `chain-home garden` CLI (`src/garden.rs`, `src/main.rs`, `src/selftest.rs`, `tests/cli/v3_guards.rs`): aggregates `audit-history` (ledger and deletion-audit only, excluding Claude history), `slop-audit` (including `implicit_state_machine`), and `test-audit` into one read-only summary with zero file modifications.
4. Pre-edit restate and implicit-invariant guidance (`templates/verification-standard/statechart-and-tla.template.md`, `agents/diff-auditor.md`, `skills/orchestrate/SKILL.md`, `rules/orchestration.md`): adds a 3-line pre-edit restate for 4+ file or high-risk write tasks, plus implicit-invariant and 4+ boolean-field state-machine extraction before TLA+ modeling or review.
5. Web UI alert focus and action confirmation (`assets/dashboard.html`): dims healthy pool cards when cooldown, stale, or <=20% pools appear, highlights stalled/escalated worker cards, and shows 3-second ok confirmation notices for session modes, boosts, and force-wake actions via `tick()` without `setTimeout` (kept under 1,000 lines).

## [3.0.0] - 2026-12-28

### 변경 사항

1. 선언적 역량 정책 엔진과 규칙 다이어트(`src/policy.rs`, `src/config.rs`, `rules/orchestration.md`): 신뢰 설정 전용 `[policy]`(`sandbox_mode`, `tx_mode`, `require_signed_receipts`, `max_empty_rounds`, 등급·모드·비신뢰별 `capabilities`)를 추가하고 비신뢰 `.chain-home.toml` `RepoLayer`에서 완전히 격리했습니다. `readonly`와 `untrusted` 상한은 항상 fail-closed 교집합으로 계산되며 `chain-home policy show`로 유효 권한을 확인합니다. `fs_write`, `network`, `max_deletions`, `require_human_gate`는 샌드박스·트랜잭션·파이프라인 활성 시 강제되며, `shell`과 `dataset_mutate`는 선언적 정책 메타데이터입니다(데이터셋 변경은 `[deletion_watch.dataset]`이 감시). 전역 규칙 문서는 핵심 경계·증거·격리 원칙 중심으로 축약했습니다.
2. 순수 Rust HMAC-SHA256 서명 영수증과 Unix 도메인 소켓 제어 채널(`src/receipt.rs`, `src/ipc.rs`, `src/runner/attestation.rs`, `src/runner/attempts.rs`, `src/classifier.rs`, `src/child_env.rs`, `src/ui.rs`, `src/ui/server.rs`): 외부 의존성 추가 없이 `sha2`와 `subtle::ConstantTimeEq`로 RFC 2104 HMAC-SHA256 서명(`receipt.key` `0o600`, 심볼릭 링크·권한 과다 거부, `combined_protected_paths` 무조건 차단, `CHAIN_HOME_RECEIPT_KEY` 환경 제거)과 정규화 JSON 영수증 검증(`chain-home receipt key-id|verify`)을 구현했습니다. `VerificationAttestation`은 서명 필드와 `AttestationFreshness::InvalidSignature` 검증을 지원하고, `chain-home ui`는 `0o700` 디렉터리 안 `0o600` Unix 소켓(`ch.sock`, `--socket`/`--no-socket`), 다중 사용자 Unix 호스트에서 TCP 루프백을 끄는 `--no-tcp`, 교차 사이트 헤더 차단, `GET /api/policy`를 제공합니다.
3. OS 커널 샌드박스와 APFS CoW 워크스페이스 트랜잭션(`src/sandbox.rs`, `src/tx.rs`, `src/runner.rs`, `src/runner/process.rs`, `src/runner/guard.rs`): macOS Seatbelt(`/usr/bin/sandbox-exec --`, 전용 `TMPDIR` 격리, `state_dir`·`.git`·`leaf-tokens`·보호 경로·`~/.gemini`·`receipt.key` 및 키 부모 디렉터리 후행 거부), Linux `bwrap` 래핑(`--unshare-pid/ipc/uts` 및 `~/.gemini` 읽기 전용 마운트 포함), Windows 미지원 명시 상태를 지원합니다. `WorkspaceTx`는 단독 `.git` 디렉터리만 허용하고(연동 워크트리 거부), `.git` 내부 변조·`exclude_hash` 변경·상대 심볼릭 링크 탈출·삭제 가드(3배 비율 유지)·`deletion_watch`를 검증하며, 서명 키 선검증·동시 수정 확인(`TxConflict`)·역순 롤백 저널과 서명된 영수증(`<state_dir>/receipts/tx-<run_id>.json`) 저장, 커밋 성공 뒤 지연 `attestation` 기록으로 실패 시 기존 라이브 증명을 보존합니다.
4. 타입화된 멀티벤더 검증 파이프라인(`src/pipeline.rs`): `chain-home pipeline plan|check`를 추가해 이종 벤더 교차 감사(별칭·접두어 포함 동일 계열 및 제외 풀 거부), 연속 무진전 라운드 정지(`max_empty_rounds = 2`), 공식 서명 증명(`--require-attestation` 서명 필수) 및 엄격 형식 검증(`--require-verify` `strict: true`, `Option<bool>` 기록), porcelain `-z` 이름변경·`--base` 커밋 diff 기반 휴먼 게이트(`delete`, `billing`, `auth`, `migrations`, `close`, CLI 선언 `humanApprovalMode: "cli_attested"`), 서명된 `MergeReceipt` 발급을 강제합니다.
5. 선별된 실측·리포트 전용 감사 엔진 3종(`src/history_audit.rs`, `src/slop.rs`, `src/test_audit.rs`): `chain-home audit-history`는 `ledger.jsonl`과 `deletion-audit.jsonl`(비심볼릭·16 MiB 상한·손상 줄 수 보고)만 조회해(Claude 이력·프로젝트 메모리 완전 제외) 엔진·작업트리 병목과 `write_runs` 기준 무변경률을 정렬합니다. `chain-home slop-audit`은 0토큰 리포트 전용으로 항진 테스트(3인자 `assert_eq!` 포함)·무동작 래퍼·비중첩 3중 중복(`truncated` 노출)·재진술 주석·억제/마커를 찾고 내장 Defender로 단어 경계 기반 진입점·교차 참조를 확인합니다. `chain-home test-audit`은 리포트 전용으로 지정 일수 회귀 방지 커밋 테스트를 `Keep`으로 보호하고 `clean_with_credentials`+프로세스 그룹 종료 기반 `--cmd`/`--runs` 플래키 검출 및 인간 승인 필수 권고안을 출력합니다.
6. 형식 검증·자체 점검·회귀 테스트(`docs/verification/specs/TxPipelineGuard.tla`, `src/selftest.rs`): 트랜잭션 무충돌 커밋, 롤백 보존, 서명 영수증 신선도, 이종 벤더 다양성, 휴먼 게이트, 무진전 정지 상한을 TLA+ 명세와 버그 뮤턴트로 추가해 `chain-home verify .` 4/4 통과를 고정했습니다. (Pillar 3 자가학습 라우팅·내장 redteam 하네스와 Claude 세션 이력 보존은 의도적으로 제외.)

### English

1. Capability-based declarative policy engine and rule diet (`src/policy.rs`, `src/config.rs`, `rules/orchestration.md`): adds trusted-only `[policy]` (`sandbox_mode`, `tx_mode`, `require_signed_receipts`, `max_empty_rounds`, per-tier/mode/untrusted `capabilities`) strictly excluded from untrusted `.chain-home.toml` `RepoLayer`. Enforces fail-closed `readonly` and `untrusted` intersections with `chain-home policy show`. `fs_write`, `network`, `max_deletions`, and `require_human_gate` are enforced when sandbox, tx, or pipeline are active; `shell` and `dataset_mutate` are declarative policy metadata (dataset mutations are guarded by `[deletion_watch.dataset]`). Slims `rules/orchestration.md` to core boundaries, evidence, and isolation rules.
2. Pure-Rust HMAC-SHA256 signed verification receipts and Unix domain socket control channel (`src/receipt.rs`, `src/ipc.rs`, `src/runner/attestation.rs`, `src/runner/attempts.rs`, `src/classifier.rs`, `src/child_env.rs`, `src/ui.rs`, `src/ui/server.rs`): adds zero-new-dependency RFC 2104 HMAC-SHA256 receipts with `subtle::ConstantTimeEq`, canonical JSON signing, `0o600` key storage (`receipt.key`, rejecting symlinks and group/other perms, unconditionally protected in `combined_protected_paths`, `CHAIN_HOME_RECEIPT_KEY` scrubbed from child env), `chain-home receipt key-id|verify`, and attestation signature enforcement (`AttestationFreshness::InvalidSignature`). Adds optional `0o600` Unix socket IPC (`ch.sock` inside a `0o700` dir, `--socket`/`--no-socket`), `--no-tcp` to disable TCP loopback on multi-user Unix hosts, cross-site header checks on UDS, and `GET /api/policy` to `chain-home ui`.
3. OS kernel sandbox and APFS CoW workspace transactions (`src/sandbox.rs`, `src/tx.rs`, `src/runner.rs`, `src/runner/process.rs`, `src/runner/guard.rs`): wraps workers via macOS Seatbelt (`/usr/bin/sandbox-exec` with private per-run `TMPDIR` and last-match denies for protected paths, `~/.gemini`, and `receipt.key`), Linux `bwrap` (including read-only `~/.gemini` bind), and explicit Windows status (`chain-home sandbox check`, `run --sandbox off|auto|enforce`). Adds `WorkspaceTx` using macOS APFS `cp -c -R` (with safe recursive copy fallback), verifying `static-audit`, protected paths (against both clone and live repo), escaping symlinks, deletion guards, and `deletion_watch` before optimistic-concurrency atomic commit, rolling back cleanly with `TX_ROLLED_BACK` on any failure or drift.
4. Typed multi-vendor verification pipeline (`src/pipeline.rs`): adds `chain-home pipeline plan|check` enforcing distinct provider families for cross-vendor audit, excluded-pool filtering, `max_empty_rounds = 2` halting, fresh signed attestation and formal verification gates, explicit human gates (`delete`, `billing`, `auth`, `migrations`, `close`), and signed `MergeReceipt` emission.
5. Three report-only audit engines (`src/history_audit.rs`, `src/slop.rs`, `src/test_audit.rs`): `audit-history` reads only `ledger.jsonl` and `deletion-audit.jsonl` (explicitly excluding Claude history/memory) to rank engine/workdir bottlenecks and p95 latency; `slop-audit` runs zero-token detectors (tautological tests, no-op wrappers, 3x duplicates, comment-restating-code, suppressions/markers) paired with a built-in Defender reference check; `test-audit` protects 30-day regression-catcher tests, adds N-run empirical flake detection (`--cmd`/`--runs`), and requires human approval for every `Trim`/`DeleteCandidate`.
6. Formal verification and regression coverage (`docs/verification/specs/TxPipelineGuard.tla`, `src/selftest.rs`): adds TLA+ spec and bug mutant verifying transaction atomicity, rollback preservation, receipt freshness, cross-vendor diversity, human gates, and empty-round bounds (`chain-home verify .` 4/4 passing). (Intentionally excludes Pillar 3 self-learning routing/redteam harness and Claude history retention.)

## [2.13.3] - 2026-12-28

### 변경 사항

1. macOS APFS 대소문자 보호 경로 통일(`src/paths.rs`): `is_path_equal_or_inside`와 `strip_path_prefix`의 경로 컴포넌트 비교 로직을 `component_matches`로 공용화하고 Windows와 macOS에서 NFC + ASCII 대소문자 폴딩을 적용해 아직 생성되지 않은 대소문자 변형 경로로 보호 경로 판정을 우회할 수 없도록 보강했습니다.
2. Bash/Zsh ANSI-C·로케일 인용 디코딩(`src/shell_parser/lexer.rs`): `Lexer::word`에서 `$'...'`(`\xHH`, `\uHHHH`, `\UHHHHHHHH`, 8진수, 기본 이스케이프)와 `$"..."` 인용을 디코딩해 `$'rm'`, `$'\x72\x6d'`, `$'\162\155'`, `$"rm"` 형태의 삭제 명령을 감지합니다.
3. 증명 트리 무결성 강화(`src/runner/attestation.rs`): `compute_exclude_hash`가 루트 `.gitignore`·`.gitattributes`·`.gitmodules`·`.git/info/exclude`와 함께 `git ls-files`(`--cached --others` 및 `--others --ignored`)로 찾은 하위 디렉터리 `.gitignore`/`.gitattributes`(무시된 디렉터리 내부 포함)를 모두 해시하며, 비UTF-8 경로·심볼릭 링크·디렉터리·256 KiB 초과 규칙 파일을 fail-closed로 차단합니다. 또한 `build_temp_index`에서 `160000` 서브모듈 엔트리가 정상 상대 경로·비심볼릭 디렉터리·초기화된 `.git` 보유·`--ignore-submodules=none` 기준 클린 작업트리인지 검증합니다.
4. Web UI 루프백 CSRF 및 강제 갱신 방어 강화(`src/ui/server.rs`): `Origin`·`Referer`의 포트 번호를 `Host` 헤더와 일치하도록 강제하고 포트 `0`을 거부하며, `Sec-Fetch-Site` 검사를 추가해 외부 웹페이지나 같은 호스트의 다른 포트에서 `POST` 변경 요청 및 `GET /api/snapshot?refresh=1` 강제 갱신(및 `cross-site`/`same-site` 스냅샷 요청)을 차단했습니다.
5. SQLite `-journal` 롤백 저널 사이드카 차단(`src/dataset.rs`, `src/dataset/sqlite.rs`): `has_non_regular_sqlite_sidecar()`와 `is_wal_without_sidecars()` 대상에 `-journal`을 추가해 심볼릭 링크나 비일반 `-journal` 파일이 O(1) 스킵이나 `sqlite3` 실행을 우회하지 못하도록 했습니다.
6. 회귀 테스트 추가(`src/paths.rs`, `src/classifier.rs`, `src/deletion_watch/tests/review_regressions.rs`, `src/runner/attestation/tests.rs`, `src/ui/tests.rs`, `src/ui/tests/security.rs`, `src/dataset/tests.rs`): 5개 보강 항목의 경계 테스트와 교차 포트·Fetch Metadata·하위 규칙·서브모듈·`-journal` 회귀 테스트를 추가했습니다.

### English

1. Unified macOS APFS case-folding for protected paths (`src/paths.rs`): factored `component_matches` for both `is_path_equal_or_inside` and `strip_path_prefix`, applying NFC and ASCII case-folding on Windows and macOS so uncreated mixed-case paths cannot bypass `protected()`.
2. ANSI-C and locale shell quote decoding (`src/shell_parser/lexer.rs`): decoded `$'...'` (hex, unicode, octal, and standard escapes) and `$"..."` inside `Lexer::word`, catching obfuscated commands such as `$'rm'`, `$'\x72\x6d'`, `$'\162\155'`, and `$"rm"`.
3. Hardened attestation tree rules and submodules (`src/runner/attestation.rs`): `compute_exclude_hash` now hashes root `.gitignore`, `.gitattributes`, `.gitmodules`, `.git/info/exclude`, and all nested `.gitignore`/`.gitattributes` files discovered via `git ls-files` (`--cached --others` and `--others --ignored`, including rules inside ignored directories), failing closed on non-UTF-8 paths, symlinks, directories, or files over 256 KiB. `build_temp_index` also rejects symlinked, non-directory, uninitialized, escaping, or dirty (`--ignore-submodules=none`) `160000` submodules.
4. Stricter Web UI loopback CSRF and refresh checks (`src/ui/server.rs`): enforced port-exact `Origin` and `Referer` matching against `Host`, rejected port `0`, and validated `Sec-Fetch-Site` on mutations (`POST`) and `/api/snapshot` (blocking `cross-site`, `same-site`, and `none` on `?refresh=1`).
5. SQLite `-journal` sidecar hardening (`src/dataset.rs`, `src/dataset/sqlite.rs`): included `-journal` alongside `-wal` and `-shm` in `has_non_regular_sqlite_sidecar()` and `is_wal_without_sidecars()`.
6. Regression tests (`src/paths.rs`, `src/classifier.rs`, `src/deletion_watch/tests/review_regressions.rs`, `src/runner/attestation/tests.rs`, `src/ui/tests.rs`, `src/ui/tests/security.rs`, `src/dataset/tests.rs`): added targeted coverage across all five hardening areas.

## [2.13.2] - 2026-12-28

### 변경 사항

1. 데이터셋·일반 파일·Git 추적 파일 심볼릭 링크 및 타입 변경 감시 보강(`src/deletion_watch/snapshot.rs`, `src/deletion_watch/disclosure.rs`, `src/deletion_watch.rs`): 기준선에 일반 파일로 잡힌 데이터셋이 심볼릭 링크나 디렉터리 등 비일반 파일로 교체되거나 사라지면 `stat_signature()`의 `None` 분기에서 건너뛰지 않고 `dataset_type_changed`, `deleted_file`, `dataset_unreadable`로 보고하도록 변경했습니다. `is_unreadable_dataset_reason`에서도 `symlink_skipped`와 `not_a_file` 제외를 제거했습니다. 비Git 및 미추적 파일(`baseline.files`)의 비일반 파일 교체와 Git 추적 파일의 타입 변경(`git status T` 및 `git diff --diff-filter=T`, 추적 바이너리 데이터셋 포함; 기존 추적 심볼릭 링크의 일반 파일 전환은 제외)도 `file_type_changed`로 감지하며, `is_allowed_temp_or_cache`에서도 작업공간 내부의 원래 경로(lexical path)를 함께 검사해 작업공간 파일을 `/tmp`나 `.pytest_cache` 같은 캐시 경로를 가리키는 심볼릭 링크로 교체해도 `PreToolUse`·`PostToolUse`·`Stop` 감시를 우회하지 못하도록 막았습니다. `snapshot.rs` 파일 크기를 1,000줄 이하로 유지하기 위해 공개 응답 검사 로직을 `disclosure.rs`로 분리했습니다.
2. SQLite `-wal`/`-shm` 사이드카 심볼릭 링크 차단(`src/dataset.rs`, `src/dataset/sqlite.rs`): `has_non_regular_sqlite_sidecar()`와 `StatSignature::wal_untrusted`를 추가해 `-wal`/`-shm`이 심볼릭 링크나 비일반 파일(끊어진 링크 포함)이면 O(1) 스킵을 불허하고 `sidecar_not_a_file`로 실패 처리해 `sqlite3`가 링크를 따라가지 못하도록 차단했습니다. `is_wal_without_sidecars()`도 `.exists()` 대신 `symlink_metadata` 기반으로 교체했고, 미사용 `FileMetaSignature` serde derive를 제거했습니다.
3. 회귀 테스트 추가(`src/dataset/tests.rs`, `src/deletion_watch/tests.rs`, `src/deletion_watch/tests/review_regressions.rs`, `tests/cli/dataset_diff.rs`): SQLite `-wal`/`-shm` 심볼릭 링크 스킵 무효화 및 `sidecar_not_a_file` 차단, 디렉터리·`/dev/null` 심볼릭 링크 교체, 추적 심볼릭 링크의 일반 파일 전환 비오탐, `.pytest_cache/../` 경로 우회 및 대소문자 불일치 접두사 차단, 임시 디렉터리 내부 형제 경로 허용, 비Git·미추적 CSV 및 추적 `.xlsx`/`.sqlite`의 `PostToolUse`·`Stop` 차단 회귀 테스트를 추가했습니다. (후속 강화 대상: SQLite `-journal` 롤백 저널 사이드카.)

### English

1. Hardened symlink and non-regular file-type replacement detection (`src/deletion_watch/snapshot.rs`, `src/deletion_watch/disclosure.rs`, `src/deletion_watch.rs`): when a baseline regular-file dataset disappears or is replaced with a symlink, directory, or other non-regular file, `detect_dataset_changes` now reports `deleted_file`, `dataset_type_changed`, or `dataset_unreadable` instead of skipping `stat_signature() == None`, and `symlink_skipped`/`not_a_file` are no longer ignored as unreadable reasons. Non-git/untracked files (`baseline.files`) and Git tracked files (`git status` `T` and `git diff --diff-filter=T`, covering tracked binary datasets while ignoring tracked-symlink-to-regular transitions) now report `file_type_changed`. `is_allowed_temp_or_cache` also checks the lexical workspace path so replacing a workspace file with a symlink pointing into `/tmp` or a cache directory (such as `.pytest_cache`) cannot bypass `PreToolUse`, `PostToolUse`, or `Stop` surveillance. Extracted disclosure checks into `disclosure.rs` to keep `snapshot.rs` well under 1,000 lines.
2. Blocked SQLite `-wal`/`-shm` symlink sidecars (`src/dataset.rs`, `src/dataset/sqlite.rs`): added `has_non_regular_sqlite_sidecar()` and `StatSignature::wal_untrusted` so non-regular or dangling symlink `-wal`/`-shm` sidecars disable O(1) skipping and return `sidecar_not_a_file` before invoking `sqlite3`. Replaced `.exists()` with `symlink_metadata` in `is_wal_without_sidecars()`, and removed unused serde derives from `FileMetaSignature`.
3. Regression tests (`src/dataset/tests.rs`, `src/deletion_watch/tests.rs`, `src/deletion_watch/tests/review_regressions.rs`, `tests/cli/dataset_diff.rs`): added coverage for symlinked `-wal`/`-shm` sidecars, directory and `/dev/null` symlink replacements, non-false-positive tracked symlink-to-regular conversion, `.pytest_cache/../` traversal and case-mismatched workspace prefix rejection, sibling temp-root paths, and end-to-end `PostToolUse`/`Stop` blocking on non-git/untracked CSVs and tracked `.xlsx`/`.sqlite` datasets. (Follow-up hardening note: SQLite `-journal` rollback journal sidecars.)

## [2.13.1] - 2026-12-27

### 변경 사항

1. 데이터셋 O(1) 스킵 키 `inode`·`ctime` 보강(`src/dataset.rs`, `src/deletion_watch/snapshot.rs`): 기존 `(size, mtime, wal_size, wal_mtime)` 키는 파일을 같은 크기로 수정·교체한 뒤 `touch -r`이나 `utimens`로 `mtime`을 복원하면 `PostToolUse`·`Stop` 감시를 우회할 수 있었습니다. Unix에서는 `FileMetaSignature`와 `StatSignature`에 `inode`, `ctime_sec`, `ctime_nanos`(WAL 사이드카 포함)를 추가해 조작 불가능한 메타데이터 변화까지 O(1)로 감지하고, 비Unix(Windows NTFS 등) 환경과 `inode`/`ctime` 필드가 비어 있는 기존 v2.13.0 기준선은 `can_trust_skip()`을 `false`로 판정해 안전 측 재지문(fail-closed)으로 동작합니다.
2. 회귀 테스트 및 테스트 격리 보강(`src/dataset/tests.rs`, `tests/cli/dataset_diff.rs`, `src/test_support.rs`, `tests/cli.rs`): 구버전 v2.13.0 기준선 역직렬화 호환성, 동일 바이트 크기 덮어쓰기 후 `touch -r`로 `mtime`을 복원한 경우, 동일 크기·`mtime` 임시 파일의 원자적 rename 교체, 그리고 `PostToolUse`·`Stop` 훅에서 동일 크기·`mtime` 복원 행 누락을 차단하는 회귀 테스트를 추가했습니다. 또한 테스트 하네스가 호스트 `~/.config/git/ignore`를 상속하지 않도록 `HOME`·`XDG_CONFIG_HOME` 격리를 보강했습니다.

### English

1. Hardened dataset O(1) skip signature with `inode` and `ctime` (`src/dataset.rs`, `src/deletion_watch/snapshot.rs`): the previous `(size, mtime, wal_size, wal_mtime)` key could be bypassed in `PostToolUse`/`Stop` by replacing a dataset at the same byte size and restoring `mtime` via `touch -r` or `utimens`. On Unix, `FileMetaSignature` and `StatSignature` now include `inode`, `ctime_sec`, and `ctime_nanos` for both the main file and SQLite `-wal` sidecar. Non-Unix platforms (such as Windows NTFS) and legacy v2.13.0 baselines lacking `inode`/`ctime` return `can_trust_skip() == false` and fail closed by re-fingerprinting.
2. Regression tests and test isolation (`src/dataset/tests.rs`, `tests/cli/dataset_diff.rs`, `src/test_support.rs`, `tests/cli.rs`): added coverage for legacy v2.13.0 JSON deserialization, same-size in-place overwrite with `touch -r` `mtime` restoration, atomic rename replacement with matching size and `mtime`, and end-to-end `PostToolUse`/`Stop` blocking of a same-size `mtime`-restored row drop. Also isolated test git invocations from host `~/.config/git/ignore` via `HOME`/`XDG_CONFIG_HOME`.

## [2.13.0] - 2026-12-26

### 변경 사항

1. 실시간 Codex 쿼터 프로브(`src/quota/codex_probe.rs`, `src/quota.rs`, `src/config/watch.rs`): `disable_claude_probe = true` 환경에서 `orca` 조회가 꺼져 `openai` 풀이 낡은 `orca-codex` 값(`stale: true`)에 고정되던 문제를 해결했습니다. Claude OAuth나 `orca`를 건드리지 않고 공식 `codex app-server` JSON-RPC(`account/rateLimits/read`)로 사용량을 0토큰으로 조회하며, `CODEX_HOME` 격리, 프로세스 그룹 트리 종료, 8초 전체 기한, 512 KiB/256줄 상한, 개인정보·결제 필드 제거, 미래 시각(`updated_at > now_ts`) 거부, `[quota] disable_codex_probe` 및 `CHAIN_HOME_DISABLE_CODEX_QUOTA_PROBE=1` 비활성화 토글, 낡은 `orca-codex`의 `codex-session` 자동 폴백 해제를 지원합니다.
2. 데이터셋 구조 무결성 감시(`src/dataset.rs`, `src/dataset/{text,xlsx,xml,zip,sqlite}.rs`, `src/deletion_watch/snapshot.rs`, `src/config/watch.rs`): 신뢰 설정 `[deletion_watch.dataset]`(비신뢰 `.chain-home.toml` 약화 불가)를 추가하고, JSON, JSONL/NDJSON, CSV, TSV, SQLite(WAL 사이드카 감시 포함, `-readonly`, `PRAGMA query_only = ON`), 다중 시트 XLSX(순수 Rust ZIP+`miniz_oxide` 메모리 해제, 64 MiB 누적 상한, ZIP 헤더 일관성 및 범위 초과 열 차단)의 전후 행 수, 테이블·시트 소실, 컬럼 소실, 비공백 건수 및 문자 길이 급감, 변경 후 파싱 불가(`dataset_unreadable`)를 `PostToolUse`와 `Stop` 훅에서 감지합니다. 변경 없는 파일은 `(size, mtime, wal_size, wal_mtime)`으로 O(1) 건너뛰며, `Stop` 공개 키워드에 `누락`, `줄였`, `빠졌`, `omitted`를 추가했습니다.
3. 결정론적 `chain-home dataset-diff` CLI(`src/dataset/cli.rs`, `src/main.rs`): `dataset-diff <BEFORE> <AFTER>`와 `dataset-diff --git <PATH> [--base <REF>]`(`git cat-file blob` 스트리밍 상한 적용)를 추가했습니다. 통과 시 종료 코드 0, 행·필드·시트 누락 시 1, 잘못된 인자·상한 초과·파싱 실패 시 2(fail-closed)를 반환합니다.
4. `diff-auditor` 감사 보완 및 회귀 테스트(`src/dataset/tests.rs`, `src/quota/tests/codex_probe.rs`, `tests/cli/dataset_diff.rs`): XLSX 범위 초과 열(`AMK1`..`XFD1`) 오배정 방지, 중복 시트 이름 구분, 고립 `</si>` 방어, 빈 1행 머리글 건너뛰기, SQLite 쓰기 스레드 분리(파이프 교착 방지) 및 `--`·`./` 경로 보호, 65개 테이블 `truncated_scan` 처리, CSV 끝 구분자 빈 필드 보존, 설정 JSON 무시 목록 확장(22개), `env!("CARGO_PKG_VERSION")` 동기화를 반영했습니다.

### English

1. Live Codex quota probe (`src/quota/codex_probe.rs`, `src/quota.rs`, `src/config/watch.rs`): fixes stale `openai` quota readings stuck on `orca-codex` when `disable_claude_probe = true` by querying the official `codex app-server` JSON-RPC (`account/rateLimits/read`) with zero tokens and zero Claude OAuth or `orca` calls. Enforces `CODEX_HOME` isolation, process-group tree termination, an 8s deadline, 512 KiB / 256-line bounds, strict billing/PII stripping, future-timestamp rejection, `[quota] disable_codex_probe` / `CHAIN_HOME_DISABLE_CODEX_QUOTA_PROBE=1` opt-out, and stale `orca-codex` fallback unsticking via `codex-session`.
2. Dataset structural integrity watch (`src/dataset.rs`, `src/dataset/{text,xlsx,xml,zip,sqlite}.rs`, `src/deletion_watch/snapshot.rs`, `src/config/watch.rs`): adds trusted `[deletion_watch.dataset]` (isolated from untrusted `.chain-home.toml`) to detect row drops, dropped tables/sheets, dropped columns, emptied or shrunk fields, and unreadable corrupted updates (`dataset_unreadable`) across JSON, JSONL/NDJSON, CSV, TSV, SQLite (read-only with WAL sidecar tracking), and multi-sheet XLSX (pure-Rust ZIP + `miniz_oxide` in-memory inflate with 64 MiB workbook cap and strict header checks) inside `PostToolUse`/`Stop`, skipping unchanged files in O(1).
3. Deterministic `chain-home dataset-diff` CLI (`src/dataset/cli.rs`, `src/main.rs`): supports positional `<BEFORE> <AFTER>` and `--git <PATH> [--base <REF>]` via bounded `git cat-file blob` streaming, exiting `0` on pass, `1` on loss/shrinkage, and `2` on invalid/unreadable/skipped inputs.
4. Audit hardening and regression tests (`src/dataset/tests.rs`, `src/quota/tests/codex_probe.rs`, `tests/cli/dataset_diff.rs`): fixes XLSX out-of-range column aliasing, duplicate sheet names, stray `</si>`, blank row-1 headers, SQLite stdin-thread deadlock protection and `-`-prefixed filename handling, 65-table truncation handling, CSV trailing delimiters, expanded ignored config JSON list (22 names), and `env!("CARGO_PKG_VERSION")` handshake version sync.

## [2.12.0] - 2026-12-25

### 변경 사항

1. 3계층 은밀 데이터 삭제 감시·차단(`src/shell_parser/deletions.rs`, `src/shell_parser/git_delete.rs`, `src/shell_parser/pipe.rs`, `src/deletion_watch.rs`, `src/deletion_watch/snapshot.rs`, `src/hooks.rs`, `src/config.rs`): 신뢰 설정 `[deletion_watch]`(비신뢰 `.chain-home.toml` 약화 불가)를 추가하고 1계층 `PreToolUse` 전면 차단(셸·PowerShell·인라인 Python/Node/Bun/Deno/Perl/Ruby/osascript·Redis·Mongo·`git -c alias.*`·`xargs`·파이프·`Write` 축소·MCP 삭제 도구), 2계층 `PostToolUse` 사후 실측(작업트리 및 커밋 간 삭제·대량 축소), 3계층 `Stop` 미보고 적발(`deletion-audit` JSONL, `0o600`, 세션 ID SHA-256 해시, 제어문자 제거 및 비밀 마스킹)을 구현했습니다.
2. Claude 사용량 프로브 선택적 비활성화(`src/quota.rs`, `src/config.rs`, `src/status.rs`, `src/report.rs`, `assets/dashboard.html`): `[quota]`의 `disable_claude_probe` 및 `disable_orca_quota_probe` 신뢰 설정(비신뢰 저장소 설정에서 변경 불가)과 환경변수 오버라이드를 추가해 Claude OAuth/Orca 사용량 조회를 선택적으로 끌 수 있게 했으며, `claude` 캐시 슬롯을 채울 때 기존 Codex 캐시 타임스탬프를 보존하도록 수정했습니다.
3. 파서·감시 경계 보강 및 회귀 테스트(`src/shell_parser/git_delete.rs`, `src/shell_parser.rs`, `src/shell_parser/deletions.rs`, `src/deletion_watch/snapshot.rs`, `src/deletion_watch/tests.rs`, `src/deletion_watch/tests/review_regressions.rs`, `src/quota/tests/probe_toggle.rs`, `tests/cli/deletion_watch.rs`): UTF-8 안전 `alias.` 접두어 검사, GNU `xargs` `--eof`/`--replace`의 `=` 결합형 처리와 `--process-slot-var` 반영, `node -p`/`-pe` 인라인 추출, Python `subprocess`의 `git` 하위 명령 제한, 커밋 간 파일 축소 단일 보고, 경계 토큰 기반 상위 디렉터리 매칭, 세션 캐시 타임스탬프 보존을 회귀 테스트로 고정했습니다.

### English

1. Three-layer silent data deletion watch and block (`src/shell_parser/deletions.rs`, `src/shell_parser/git_delete.rs`, `src/shell_parser/pipe.rs`, `src/deletion_watch.rs`, `src/deletion_watch/snapshot.rs`, `src/hooks.rs`, `src/config.rs`): added trusted `[deletion_watch]` settings (cannot be weakened by untrusted `.chain-home.toml`) with layer-1 `PreToolUse` blocking (shell, PowerShell, inline Python/Node/Bun/Deno/Perl/Ruby/osascript, Redis, Mongo, `git -c alias.*`, `xargs`, pipes, `Write` gutting, MCP delete tools), layer-2 `PostToolUse` baseline diffing (working-tree and commit-range deletions/truncations), and layer-3 `Stop` unreported-deletion blocking with `deletion-audit` JSONL logging (`0o600`, SHA-256 hashed session IDs, control-char stripping, secret redaction).
2. Opt-out Claude usage probe toggle (`src/quota.rs`, `src/config.rs`, `src/status.rs`, `src/report.rs`, `assets/dashboard.html`): added trusted `[quota]` flags (`disable_claude_probe`, `disable_orca_quota_probe`) and matching env overrides to skip Claude OAuth/Orca usage polling, while preserving the original Codex cache `Instant` when populating an empty `claude` slot.
3. Parser/watch edge hardening and regression tests (`src/shell_parser/git_delete.rs`, `src/shell_parser.rs`, `src/shell_parser/deletions.rs`, `src/deletion_watch/snapshot.rs`, `src/deletion_watch/tests.rs`, `src/deletion_watch/tests/review_regressions.rs`, `src/quota/tests/probe_toggle.rs`, `tests/cli/deletion_watch.rs`): fixed UTF-8-safe `alias.` prefix checking, GNU `xargs` `--eof`/`--replace` optional-arg parsing plus `--process-slot-var`, attached `node -p` and `-pe` inline script extraction, scoped Python `subprocess` `git` subcommand matching, single-emission committed truncation detection, bounded-token parent directory matching, and session cache timestamp preservation.

## [2.11.1] - 2026-12-24

### 변경 사항

1. 부스트 원클릭 연장 기능(`src/boost.rs`, `src/ui/server.rs`, `assets/dashboard.html`): 활성 풀·엔진 부스트를 해제하고 재투입할 필요 없이 기존 가점·슬롯·메모를 유지한 채 현재 만료 시각에 선택 유지 시간(`+2시간`, `+4시간`, `+8시간`)을 더하는 개별 연장과 `전체 +N시간` 일괄 연장(`POST /api/boost`의 `extend`, `extendAll`)을 추가했습니다.
2. CLI 확장(`src/boost.rs`): `chain-home quota boost <target> --extend --until <기간|시각>`과 `chain-home quota boost --extend [--scope pool|engine] [--until <기간|시각>]`를 추가했습니다. 직전 만료·미활성 대상에 `--extend`를 호출하면 기본 설정으로 새로 시작하고, 남은 기간 30일 초과·단축 시각·손상된 `boosts.json`·충돌 옵션은 원자적으로 거부합니다.
3. 대시보드, 문서, 테스트 정비(`README.md`, `README.en.md`, `skills/orchestrate/SKILL.md`, `src/boost/tests.rs`, `src/ui/tests.rs`, `tests/cli/boost.rs`, `tests/cli/ui.rs`): 동시성 잠금(`extendAll`/`clearAll` 공통 `'all'`), 모바일 좁은 폭 줄바꿈, 단위·HTTP·CLI·모의 DOM 회귀 테스트를 반영했습니다.

### English

1. One-click boost extension (`src/boost.rs`, `src/ui/server.rs`, `assets/dashboard.html`): added per-pool/per-engine extend (`+2시간`, `+4시간`, `+8시간`) and bulk `전체 +N시간` (`POST /api/boost` actions `extend` and `extendAll`) so active boosts can be extended directly from their current expiry while preserving score bonus, slot target, and note.
2. CLI support (`src/boost.rs`): added `chain-home quota boost <target> --extend --until <duration|time>` and `chain-home quota boost --extend [--scope pool|engine] [--until <duration|time>]`. Extending an absent or just-expired valid target starts a default boost; >30d remaining expiry, shortening timestamps, conflicting flags, and corrupt `boosts.json` fail atomically.
3. Docs and tests (`README.md`, `README.en.md`, `skills/orchestrate/SKILL.md`, `src/boost/tests.rs`, `src/ui/tests.rs`, `tests/cli/boost.rs`, `tests/cli/ui.rs`): covered shared `'all'` concurrency locking, narrow-viewport wrapping, and unit/HTTP/CLI/DOM regression tests.

## [2.11.0] - 2026-12-24

### 변경 사항

1. 신뢰 검증 증명(`src/runner/attestation.rs`): 신뢰 설정 `verify_cmd` 실행만 공식 증명(`OFFICIAL`)으로 기록하고 임의 `--gate` 명령은 참고 기록(`ADVISORY`)으로 구분했습니다. 임시 인덱스 기반 Git 트리 해시, 제외 규칙(`.gitignore`, `.git/info/exclude`, `-c core.excludesFile=`) 해시, `test_files_changed` 플래그(`static_audit::is_test_file` 공유)를 함께 묶으며 실행 중 변경(`dirty_during_verify`), 제외 파일 심볼릭링크·256 KiB 초과, `verify_cmd` 변경 시 증명을 무효화합니다. `--clean-verify`로 임시 격리 체크아웃 검증도 지원합니다.
2. 디렉터리 구성요소 기반 경로 소유권 가드(`src/runner/scope.rs`, `src/runner/history.rs`): `allocate --reserve --path <dir>`에서 정규화된 경로(Unicode NFC 소문자, `..`, 단계별 심볼릭링크 확장 및 리터럴 `~` 보존)의 상하위 중복과 정규화 불가 기존 예약을 사전 거부합니다. `run --allowed-path <dir>`는 Git 저장소 외부에서 즉시 실패하며, 보호 경로와 범위 위반(신규 파일 및 이름 변경의 양쪽 경로 포함)을 게이트·증명 실행 전에 차단하고 작업트리를 유지한 채 `--no-ext-diff --no-textconv`·비밀 마스킹·4 MiB 스트림 제한 패치를 `scope-patches/`(최대 50개 보관)에 저장한 뒤 `SCOPE_VIOLATION`으로 거부합니다.
3. 보수적 고위험 승격과 비신뢰 인계 차단(`src/automerge.rs`, `src/runner/handoff.rs`, `src/runner.rs`): `check-automerge`에 보호 경로(`&config.protected_paths` 격리 평가)와 대량 삭제 단방향 수동 검토 승격, `escalated_to_manual_review`·`deleted_files`·`deleted_lines`·`safety_note` 필드를 추가했습니다. `run --untrusted`는 `--isolated` 또는 `CHAIN_HOME_ISOLATED=1` 없이 쓰기·게이트 실행을 거부하고, Turn-0 스냅샷과 원문 출력을 억제하며, 인계 번들의 제어문자(ANSI CSI/OSC/DCS/APC/PM/SOS, bidi, 영너비, Unicode Tag)를 제거하고 파일·브랜치명을 불투명 해시 라벨(`file-<12hex>`, `untrusted`)과 검증된 64자 `sha256` 해시만 남기도록 강화했습니다.
4. 3라운드 교차 검토를 거친 6원칙 전역 강령(`rules/orchestration.md`, 개인정보·실명 제거)과 `skills/orchestrate/SKILL.md`, 한국어·영문 문서를 `2.11.0`으로 정비했습니다.

### English

1. Trusted verification attestation (`src/runner/attestation.rs`): marks only trusted `verify_cmd` runs as `OFFICIAL` attestations and records ad-hoc `--gate` commands as `ADVISORY`. Binds a temporary-index Git tree hash, exclude-rules hash (`.gitignore`, `.git/info/exclude`, with `-c core.excludesFile=`), and `test_files_changed` (sharing `static_audit::is_test_file`), failing closed on mid-verify mutations, symlinked or >256 KiB exclude files, and `verify_cmd` changes. Adds `--clean-verify` for isolated temporary-checkout verification.
2. Directory-component path ownership guard (`src/runner/scope.rs`, `src/runner/history.rs`): adds `allocate --reserve --path <dir>` rejecting overlapping reservations (with Unicode NFC lowercase folding, bounded iterative symlink walking including dangling/intermediate links, literal `~` handling, and fail-closed checks on unnormalizable active reservations). Adds `run --allowed-path <dir>` failing closed outside Git repositories, enforcing protected-path and scope checks (including new files and both sides of renames) before gates or attestation persistence, and saving redacted `--no-ext-diff --no-textconv` patches capped at 4 MiB under `scope-patches/` (retaining 50) with `SCOPE_VIOLATION` and zero auto-revert.
3. Conservative escalation and untrusted handoff hardening (`src/automerge.rs`, `src/runner/handoff.rs`, `src/runner.rs`): extends `check-automerge` with hermetic protected-path and mass-deletion one-way escalation plus additive `escalated_to_manual_review`, `deleted_files`, `deleted_lines`, and `safety_note` fields. Adds `run --untrusted` failing closed on write/gate execution unless `--isolated` or `CHAIN_HOME_ISOLATED=1` is set, suppressing Turn-0 and raw run outputs, stripping ANSI/control/bidi/zero-width/Unicode Tag sequences, replacing untrusted paths and branches with opaque hashed labels (`file-<12hex>`, `untrusted`), strictly validating 64-hex `sha256` entries, and blocking symlink ancestors and drive/root-relative paths during file hashing.
4. Consolidated the 6-principle global rules (`rules/orchestration.md`, PII-free) and updated `skills/orchestrate/SKILL.md` and bilingual READMEs for `2.11.0`.

## [2.10.1] - 2026-12-24

### 변경 사항

1. 대시보드(`assets/dashboard.html`) 상단 섹션 제목을 `4대 풀 잔여 한도`(`Quota Headroom`)에서 `남은 사용량`(`Remaining Usage`)으로 간소화하고, 표시 기준 접근성 라벨과 게이지 막대 툴팁 문구도 `남은 사용량` 기준으로 맞췄습니다.

### English

1. Simplified the dashboard (`assets/dashboard.html`) top section heading from `4대 풀 잔여 한도` (`Quota Headroom`) to `남은 사용량` (`Remaining Usage`), and aligned the quota window selector `aria-label` and gauge marker tooltip wording accordingly.

## [2.10.0] - 2026-12-23

### 변경 사항

1. `src/runner.rs`, `src/ledger.rs`, `src/quota.rs` 대형 모듈을 책임 단위로 분할(`src/runner/registry.rs`, `src/runner/active.rs`, `src/runner/preflight.rs`, `src/runner/gate.rs`, `src/runner/handoff.rs`, `src/ledger/sessions.rs`, `src/quota/cli.rs`)해 모든 소스 파일을 1,000줄 이하로 정리했습니다.
2. 신뢰 설정(`config.toml`, `local.toml`)에 `workflow` 섹션과 등록 프로젝트별 `verify_cmd`를 추가했습니다. 비신뢰 저장소 설정(`.chain-home.toml`)은 `workflow`와 `verify_cmd`를 역직렬화하거나 병합할 수 없도록 차단했습니다.
3. `chain-home preflight` 명령과 바이너리 사전 점검(`--preflight`), 실행 실패 격리(`engine-health.json` 쿨다운), Turn-0 저장소 스냅샷(`--turn0`, `--no-turn0`, `SessionStart` 훅 주입)을 추가했습니다.
4. 쓰기 워커 완료 뒤 결정적 검증을 수행하는 `--gate`, UTF-8 안전 1/3 앞부분 + 2/3 뒷부분 로그 축약, 증거 중심 인계 번들(`chain-home handoff`), 실패 시 1회 상위 등급 승격(`--escalate`, `lite -> fast`, `fast -> deep`, `security` 제외)을 구현했습니다.
5. `WorkerRunSummary`와 익명 감사 리포트(`chain-home report`)에 게이트 통과·재시도·승격·실측 토큰 효율 지표를 추가하고, `diff-auditor`에 반박 중심 검증 지침과 실행 증거 요구 기준을 보강했습니다.

## [2.9.5] - 2026-12-23

### 변경 사항

1. Orca 사용량 동기화를 `claude`뿐 아니라 `codex`(`openai`, `orca-codex`)와 폴백용 `antigravity`(`agy-gemini`, `agy-3p`, `orca-antigravity`)까지 확장했습니다. 신선한 `agy-usage` 캐시는 덮어쓰지 않으며 계정 이메일, 조직명, 크레딧 메타데이터 등 개인정보 필드는 저장하지 않습니다.
2. `record_limit_hit`이 초기화 시각(`resets_at`)에 해당하는 5시간 또는 주간 창 잔여율을 `0.0`으로 정렬하도록 보강했습니다. `limit-fallback` 대기 상태라도 공급자의 더 최신 측정값이 도착하면 즉시 반영해 주간 잔여율 불일치와 조기 리셋 크레딧 복구를 반영합니다.
3. 정상 응답이지만 반영할 변경이 없는 경우를 실패와 분리(`ProbeOutcome::Unchanged`)해 실패 백오프 대신 `probeCheckedAt`에 기록하고 `ORCA_RECHECK_SEC`(60초) 동안 재조회를 조절합니다. `quota clear`는 해당 풀의 `probeCheckedAt`도 함께 정리합니다.
4. `probe_codex_sessions`가 최근 `rollout-*.jsonl` 최대 5개 파일에서 `updated_at`이 가장 최신인 `rate_limits` 스냅샷을 선택하도록 수정해 만료된 최근 수정 파일 때문에 유효한 세션을 조기 포기하던 문제를 해결했습니다.

### English

1. Extended Orca quota sync beyond `claude` to cover `codex` (`openai`, `orca-codex`) and fallback `antigravity` (`agy-gemini`, `agy-3p`, `orca-antigravity`) without overwriting fresh `agy-usage` readings or persisting PII fields.
2. Updated `record_limit_hit` to align the matching 5h or weekly window remaining percentage to `0.0` when `resets_at` is provided, and allowed strictly newer provider measurements to refresh active `limit-fallback` cooldowns so weekly mismatches and early reset credits reflect immediately.
3. Separated valid unchanged probe responses (`ProbeOutcome::Unchanged`) from failures, recording `probeCheckedAt` for `ORCA_RECHECK_SEC` (60s) throttling instead of setting `probeBackoffUntil`, and cleared `probeCheckedAt` alongside backoff in `quota clear`.
4. Updated `probe_codex_sessions` to select the newest `rate_limits` snapshot by `updated_at` across up to 5 recent `rollout-*.jsonl` files instead of returning `None` early when the newest-mtime file is expired.

## [2.9.4] - 2026-12-22

### 변경 사항

1. Claude UltraCode 동기화를 확장해 ON 시 `~/.claude/settings.json`에 `"ultracode": true`와 `"effortLevel": "xhigh"`를 함께 기록하고, 이전 `effortLevel`을 `modes.json`의 `claudePreviousEffort`에 저장해 OFF 시 복원합니다. 기존 v2.9.3 상태에서 `chain-home modes --sync`를 실행하면 기존 `effortLevel`을 백업 및 저장한 뒤 `"xhigh"`로 갱신합니다. 잘못된 `effortLevel` 값은 파일을 수정하지 않고 오류로 중단합니다.
2. `chain-home run`이 UltraCode 적용 대상 Claude 쓰기 워커(`haiku` 제외)에 `--settings`와 함께 `--effort xhigh`를 정규화해 주입합니다. `readonly`, `haiku`, UltraCode OFF에서는 `--effort`를 변경하지 않습니다.
3. `chain-home allocate --json`에 `sessionModes`와 슬롯별 `ultracode`, `recommendedEffort` (`"xhigh"`) 힌트를 추가하고, 텍스트 출력에 `[ultracode/xhigh]` 표시를 추가했습니다.
4. `chain-home init --mode full --host claude`가 기존 사용자 훅을 보존하면서 `SessionStart` 훅을 함께 등록합니다. `hook SessionStart --host claude`는 UltraCode가 켜진 일반 Claude 세션(`haiku`와 `plan` 모드 제외)에 동적 UltraCode 문맥을 주입합니다.
5. `src/ui/workflows.rs`를 추가해 활성 Claude `subagents/workflows/` 저널, 메타데이터, 64 KiB 테일 로그, 스크립트 단계 정의와 Orca `children` (`kind == "workflow"`) 신호를 읽기 전용으로 안전하게 수집합니다. Web UI 에이전트 카드에 워크플로 배지, 단계 진행 상태, 서브에이전트 목록을 표시하고, `ui --json`과 `watch --json`의 진행 시각에 워크플로 최근 활동 시각을 반영해 공회전 오탐을 방지합니다.

### English

1. Extended Claude UltraCode sync to write both `"ultracode": true` and `"effortLevel": "xhigh"` to `~/.claude/settings.json`, recording the prior effort in `claudePreviousEffort` inside `modes.json` and restoring it when turned OFF. Running `chain-home modes --sync` on v2.9.3 state saves the existing `effortLevel`, backs up `settings.json`, and upgrades it to `"xhigh"`. Invalid `effortLevel` values fail closed without modifying files.
2. Normalized `--effort xhigh` before `--` in `chain-home run` for eligible Claude `write` non-haiku workers when UltraCode is ON, leaving `--effort` untouched for `readonly`, `haiku`, or UltraCode OFF.
3. Added `sessionModes`, per-slot `ultracode`, and `recommendedEffort` (`"xhigh"`) hints to `chain-home allocate --json`, plus `[ultracode/xhigh]` in text output.
4. Extended `chain-home init --mode full --host claude` to register `SessionStart` alongside `PreToolUse` while preserving existing user hooks. `hook SessionStart --host claude` dynamically injects UltraCode workflow guidance when UltraCode is ON and the session is eligible (excluding `haiku` models and `plan` permission mode).
5. Added read-only bounded Claude workflow tracking in `src/ui/workflows.rs` covering `subagents/workflows/` journals, agent metadata, 64 KiB transcript tails, static script phase parsing, and Orca `children` (`kind == "workflow"`) fallback. Rendered workflow badges, phase pills, and subagent rows in `assets/dashboard.html` using safe DOM APIs, and factored workflow activity into watchdog progress in Web UI and `watch --json` to prevent false stall alerts.

## [2.9.3] - 2026-12-22

### 변경 사항

1. Unix 프로세스 그룹 종료(`kill_tree`)와 중단(`interrupt_tree`)에서 `pid <= 1` 또는 `i32` 범위를 넘는 잘못된 PID를 거부하고 `/bin/kill -s <SIG> -- -<pid>` 형식으로 옵션 종결자(`--`)를 명시해 신호 전달 안전성을 높였습니다. 비리눅스 Unix의 `process_alive`도 `pid == 0`과 `i32` 초과 값을 차단하고 `/bin/kill -s 0 -- <pid>`를 사용합니다.
2. `static-audit`의 `AuditResult`에 `scanned_files`, `skipped_files`, `skip_reasons`(`too_large`, `binary`, `submodule`, `unmerged`, `unreadable`), `coverage_complete` 필드를 추가했습니다. 제외 파일이 있으면 텍스트 출력에도 스캔 건수, 사유별 집계, 최대 10개 경로와 초과 건수를 표시합니다.
3. 보호 경로 셸 가드를 `src/shell_parser/commands.rs`로 분리하고 `truncate`, `rsync`(`--dry-run`/`-n` 및 원격 목적지 제외, `--delete` 재귀 삭제 포함), `curl` (`-o`, `--output`, `-O`, `--output-dir`), `find -delete`, `rm -r/-R/--recursive`를 검사하도록 보강했습니다. 보호 경로를 포함하는 상위 디렉터리의 재귀 삭제(`rm -rf .`, `find . -delete`, `rsync --delete` 등)를 `PreToolUse`에서 차단합니다.
4. `src/contracts.rs`에서 직전 불리언 식을 그대로 반복하던 중복 `debug_assert!`를 정리하고 기존 교차 불변식과 모든 `#[cfg(kani)]` 증명은 유지했습니다.
5. `chain-home checklist` 텍스트 출력에 토큰 절감 수치가 고정 기준선 `22,500`토큰 대비 휴리스틱 추정치임을 명시하고, 한국어 및 영어 README에 셸 가드, 정적 감사, 형식 검증, 체크리스트 추정치의 실제 적용 범위를 반영했습니다.

### English

1. Hardened Unix process-group signaling in `kill_tree` and `interrupt_tree` to reject `pid <= 1` or PIDs outside `i32` and invoke `/bin/kill -s <SIG> -- -<pid>` with end-of-options (`--`). Updated `process_alive` on non-Linux Unix to reject `pid == 0` or out-of-range PIDs and call `/bin/kill -s 0 -- <pid>`.
2. Extended `AuditResult` in `static-audit` with `scanned_files`, `skipped_files`, `skip_reasons` (`too_large`, `binary`, `submodule`, `unmerged`, `unreadable`), and `coverage_complete`. When files are excluded, text output now appends a partial-coverage summary and lists up to 10 skipped files.
3. Split shell command target extraction into `src/shell_parser/commands.rs` and hardened protected-path inspection for `truncate`, `rsync` (ignoring `--dry-run`/`-n` and remote destinations, handling `--delete`), `curl` (`-o`, `--output`, `-O`, `--output-dir`), `find -delete`, and recursive `rm`. `PreToolUse` now blocks recursive deletion of ancestor directories containing protected paths (`rm -rf .`, `find . -delete`, `rsync --delete`).
4. Removed tautological `debug_assert!` statements from `src/contracts.rs` while keeping cross-invariants and all `#[cfg(kani)]` harnesses intact.
5. Clarified in `chain-home checklist` text output that token-saving figures are heuristic estimates against a fixed `22,500`-token baseline, and updated both READMEs to state exact coverage and limits for the shell guard, static audit, formal verification, and checklist estimates.

## [2.9.2] - 2026-12-22

### 변경 사항

Claude 서브에이전트나 사이드체인이 Haiku를 사용해도 메인 세션의 모델 강등으로 잘못 판정하지 않도록 수정했습니다. 이들의 한도 거부 기록은 계속 반영합니다.

### English

Fixed false model downgrade warnings and reroutes when Claude subagents or sidechains use Haiku. Their rate-limit rejections still trigger cooldowns.

## [2.9.1] - 2026-12-22

### 변경 사항

1. 세션 모드를 설정 폴더의 `~/.config/chain-home/modes.json`에 영구 저장합니다. 모드를 변경하거나 `chain-home modes --sync`를 실행하면 기존 `state/modes.json`을 이관합니다.
2. CLI와 대시보드에서 모드를 변경하면 `~/.claude/settings.json`과 `~/.codex/config.toml`을 자동 동기화합니다. 기존 파일의 최초 및 직전 상태를 백업하고 모드를 끄면 기록한 이전 값을 복원합니다.
3. UltraCode를 켜도 Claude의 `haiku` 모델과 `readonly` 워커에는 `"ultracode":false`를 적용합니다. `chain-home modes --sync`로 저장된 모드를 다시 적용할 수 있습니다.

### English

1. Session modes persist in `~/.config/chain-home/modes.json`. Changing modes or running `chain-home modes --sync` migrates legacy `state/modes.json`.
2. CLI and dashboard toggles automatically sync `~/.claude/settings.json` and `~/.codex/config.toml`, keep initial and latest backups of existing files, and restore recorded values when disabled.
3. Claude workers suppress UltraCode for `haiku` models and `readonly` sessions. Run `chain-home modes --sync` to reapply saved modes.

## [2.9.0] - 2026-12-22

### 변경 사항

1. `chain-home modes`로 세션별 자동 적용 모드(Claude UltraCode, GPT Persistent)를 조회하고 ON/OFF 전환할 수 있습니다. `--gpt-astra-persistent`와 별칭 `--gpt-persistent`를 지원하며 텍스트 출력에 자동 감지된 Persistent 지원 모델 목록을 함께 표시합니다. 상태는 `modes.json`에 잠금과 원자적 쓰기로 저장하며 손상된 파일은 덮어쓰지 않고 오류로 중단합니다.
2. `write` 워커 실행 시 조건을 만족하면 인자를 자동 주입합니다. Claude UltraCode는 `haiku`를 제외한 `claude` CLI에 `--settings '{"ultracode":true}'`를 추가하거나 기존 인라인 JSON 설정에 병합하며, 비인라인 설정 경로가 있으면 덮어쓰지 않고 `[ORCH-MODE-SKIP]`으로 건너뜁니다. GPT Persistent는 `~/.codex/models_cache.json`(`CHAIN_HOME_CODEX_HOME`)에서 `"persistent"`를 지원하는 GPT 모델을 자동 감지하고(캐시가 없거나 항목이 없으면 `gpt-6.3-astra`로 폴백), 기존 `model_reasoning_effort` 재정의만 정리한 뒤 `-c model_reasoning_effort="persistent"`를 주입합니다. 적용 내역은 `[ORCH-MODE]`와 실행 중인 워커 배지로 표시합니다.
3. 실시간 대시보드에 Claude UltraCode와 GPT Persistent 1클릭 전환 바와 `POST /api/modes`(`X-Chain-Home-Action: modes`) 엔드포인트를 추가했습니다. 대시보드 스냅샷에 `persistentModels`를 포함해 감지된 모델 목록을 툴팁으로 표시하며 Orca가 꺼져 있어도 동작합니다.

### English

1. Added `chain-home modes` to view and toggle per-session automatic modes (Claude UltraCode and GPT Persistent, via `--gpt-astra-persistent` or its `--gpt-persistent` alias), printing detected persistent-capable models in text output. State persists atomically under a lock in `modes.json` and fails closed without overwriting corrupt files.
2. Automatic argument injection runs only for `write` workers that match the model and CLI rules. Claude UltraCode injects or merges `--settings '{"ultracode":true}'` for non-haiku `claude` CLI runs and skips non-inline settings paths with `[ORCH-MODE-SKIP]`. GPT Persistent auto-detects GPT models supporting `"persistent"` from `~/.codex/models_cache.json` (`CHAIN_HOME_CODEX_HOME`, falling back to `gpt-6.3-astra`), deduplicates prior `model_reasoning_effort` overrides, and injects `-c model_reasoning_effort="persistent"`. Applied modes appear in `[ORCH-MODE]` logs and active worker badges.
3. Added one-click Claude UltraCode and GPT Persistent toggles to Chain Home Control along with `persistentModels` in the dashboard snapshot and loopback `POST /api/modes` (`X-Chain-Home-Action: modes`), which works without Orca.

## [2.8.1] - 2026-12-22

### 변경 사항

1. 사용률(`utilization`)이 없거나 유한하지 않은 `claude-stream` 부분 이벤트가 기존 `orca-claude` 또는 `claude-stream` 잔여량과 수동 설정을 지우지 않도록 수정했습니다. 기존 초기화 시각이 비어 있을 때만 보충하고, 5시간 창만 들어온 경우 기존 `orca-claude` 주간 창과 기간을 함께 유지합니다.
2. `anthropic` 캐시가 최신 상태여도 `anthropic-mythos`(Fable/Mythos)에 잔여량이 비어 있는 최신 `claude-stream` 기록이 남아 있으면 `--refresh` 없이 Orca 사용량을 다시 조회해 복구합니다. Orca 응답에 Fable 항목이 없을 때는 `anthropic` 조회 시각이 갱신된 뒤 TTL 동안 반복 조회하지 않습니다.

### English

1. Prevented partial or non-finite `claude-stream` events without utilization from clearing existing `orca-claude`, `claude-stream`, or active manual overrides. Missing `resetsAt` values are still backfilled, and single-window stream updates now preserve the other window and duration from `orca-claude`.
2. Allowed `orca-claude` probes to recover partial `anthropic-mythos` (Fable/Mythos) entries with null remaining percent even while `anthropic` is still fresh, without looping when Orca responds without Fable fields within the cache TTL.

## [2.8.0] - 2026-12-22

### 변경 사항

1. `chain-home quota boost`로 풀과 엔진의 라우팅 점수와 슬롯을 일시적으로 높일 수 있습니다. 실제 잔여율과 페이스를 유지하며 대기 시간, 최신 잔여율 5% 보호선, 제외 풀과 등급을 지킵니다.
2. 실시간 대시보드에서 풀 또는 엔진을 한 번 눌러 부스트를 설정하고 개별 또는 전체 해제할 수 있습니다. `POST /api/boost`는 Orca 없이도 동작합니다.

### English

1. `chain-home quota boost` temporarily raises routing scores and slot targets while preserving measured quota and pace. Cooldowns, the 5% floor for fresh readings, excluded pools and tier boundaries still apply.
2. The live dashboard offers one-click pool and engine boosts, expiry timers and individual or bulk clearing. `POST /api/boost` works without Orca.

## [2.7.0] - 2026-12-21

### 변경 사항

1. `chain-home allocate`에서 잔여 한도와 소진 속도에 따라 병렬 작업을 배분하고 만료 시간이 있는 예약을 생성하거나 해제할 수 있습니다.
2. `run --tier`가 가동 중인 CLI 워커, Orca 작업 세션과 예약을 반영합니다. 대시보드에 풀별 가동, 추가 가능, 예약 수를 표시합니다.

### English

1. `chain-home allocate` distributes parallel tasks using remaining quota and burn rate. It can create and release expiring slot reservations.
2. `run --tier` accounts for active CLI workers, working Orca sessions and reservations. The dashboard shows active, available and reserved slots per pool.

## [2.6.0] - 2026-12-21

### 변경 사항

1. `[watchdog]`과 엔진별 `idle_timeout_sec`으로 CLI 무출력을 감지합니다. 안전한 경우 다른 풀로 전환하거나 같은 엔진을 재시도합니다.
2. `chain-home watch`에서 Orca 세션과 봇을 조회합니다. `--wake`는 `nudge -> interrupt -> escalate` 순서로 처리하며 진행이 확인되면 초기화합니다.
3. `chain-home ui --watch`와 공회전 및 기상 배지, `강제기상` 버튼을 추가했습니다. 루프백 전용 `POST /api/wake`는 `X-Chain-Home-Action: wake`를 요구합니다.

### English

1. `[watchdog]` and per-engine `idle_timeout_sec` detect silent CLI workers. Safe retries prefer a different pool and otherwise reuse the engine.
2. `chain-home watch` checks Orca sessions and bots. `--wake` follows `nudge -> interrupt -> escalate` and resets on progress.
3. Added `chain-home ui --watch`, stall and wake badges, and the `강제기상` button. Loopback-only `POST /api/wake` requires `X-Chain-Home-Action: wake`.

## [2.5.2] - 2026-12-21

### 변경 사항

1. Codex(`openai`) 세션 rollout의 `token_usage_record.payload.model`로 모델 강등을 감지합니다. 유효한 사용 모델이 없으면 `turn_context.payload.model`을 확인합니다. OpenAI의 `-YYYY-MM-DD` 스냅샷은 같은 모델로 처리합니다.
2. 모델이 다르면 `[ORCH-MODEL-DOWNGRADE]`를 표시합니다. 등급 지정 실행에서 읽기 전용이거나 Git 변경이 없으면 OpenAI 계열 밖으로 재시도하고 `[ORCH-DOWNGRADE-REROUTE]`를 표시합니다.
3. 서버가 다른 모델로 처리하면서 메타데이터에 요청 모델명만 남기면 클라이언트에서 감지할 수 없습니다.

### English

1. Codex (`openai`) downgrade detection reads `token_usage_record.payload.model` from session rollouts and falls back to `turn_context.payload.model`. OpenAI `-YYYY-MM-DD` snapshots match the base model.
2. Mismatches trigger `[ORCH-MODEL-DOWNGRADE]`. Read-only or unchanged tiered runs can retry outside the OpenAI family and emit `[ORCH-DOWNGRADE-REROUTE]`.
3. The client cannot detect silent server-side routing when metadata echoes only the requested model.

## [2.5.1] - 2026-12-21

### 변경 사항

1. 사용량 조회 제한 시간을 agy 12초, Orca 8초로 늘렸습니다.
2. 세션 조회 결과를 최대 8개 경로 조합별로 30초간 저장합니다. JSONL 끝의 512KB를 먼저 읽고 Codex 한도 기록이 없을 때만 전체 파일을 읽습니다.
3. Orca 스냅샷을 15초간 재사용합니다. 조회 중에 들어온 자동 갱신 요청에는 대기 없이 기존 결과를 반환합니다.
4. 대시보드 요청은 25초 후 중단하며 수동 새로고침 중에는 ‘갱신 중...’을 표시합니다.
5. 풀 카드 배지 영역과 하단 영역을 정렬해 게이지 세로 위치를 맞췄고, 자동 모드 기준선 마커도 표시 중인 막대와 같은 기간(5시간 또는 주간) 기준으로 계산합니다. 미사용 미설정 풀 카드는 대시보드에서 숨기고 엔진 별칭 실행 이력은 기본 풀로 합산합니다.

### English

1. Raised usage probe timeouts to 12s for agy and 8s for Orca.
2. Cached session readings for 30s across up to eight home directory pairs. Probes read the last 512KB of JSONL and scan the full file only when the Codex tail lacks a valid reading.
3. Cached Orca snapshots for 15s. Automatic requests reuse the last snapshot without waiting for an active refresh.
4. Dashboard requests time out after 25s. The refresh button shows a loading label during manual updates.
5. Aligned pool card badge slots and footers so gauges line up across cards, and matched the auto-mode remaining-time marker to the displayed bar window (5h or weekly). Hid unused unconfigured pool cards in the dashboard and mapped engine aliases to canonical pools in quota run counts.

## [2.5.0] - 2026-12-20

### 변경 사항

1. `chain-home verify`로 TLA+, Kani, Lean 4를 검사합니다. RunnerGuard 모델, Rust 계약과 Kani 템플릿을 추가하고 정적 감사의 `proof_weakening`으로 증명 약화를 탐지합니다.
2. 한도에 `updatedAt`과 `stale`을 표시합니다. 오래된 잔여량은 라우팅에서 미상으로 처리하며 대기 제한은 유지합니다.
3. `chain-home report --coarse-time`으로 사건과 초기화 시각을 UTC 날짜로 줄일 수 있습니다. 외부 공유 전 검토 안내를 추가했습니다.

### English

1. `chain-home verify` checks TLA+, Kani and Lean 4. Added the RunnerGuard model, Rust contracts, a Kani template and the `proof_weakening` static audit rule.
2. Quota status exposes `updatedAt` and `stale`. Routing treats stale readings as unknown and preserves cooldowns.
3. `chain-home report --coarse-time` formats incidents and resets as UTC dates. Text and Markdown reports include a reminder to review before sharing.

## [2.4.0] - 2026-12-20

### 추가

1. `chain-home report`가 모델 강등, 과도한 삭제 차단, 읽기 전용 변경과 저장된 풀 한도를 오프라인에서 익명으로 집계합니다. 기간, 풀, 엔진을 선택하고 Markdown, 텍스트, JSON으로 내보낼 수 있습니다.
2. `chain-home init --provider-neutral`이 OpenAI, Gemini, Anthropic과 로컬 OpenAI 호환 HTTP 엔진의 설정 예시를 설치합니다. 기본 `lite`에서도 Claude 훅 없이 `AGENTS.md`에 공통 규칙을 병합합니다.

### English

1. `chain-home report` exports anonymous offline summaries of model downgrades, deletion guards, unexpected readonly changes and cached pool quotas. Filter by time, pool or engine and choose Markdown, text or JSON.
2. `chain-home init --provider-neutral` installs examples for OpenAI, Gemini, Anthropic and local OpenAI-compatible HTTP engines. The default `lite` mode merges shared rules into `AGENTS.md` without Claude hooks.

## [2.3.6] - 2026-12-20

### Fixed

1. 파일 복구 도중 Git 오류가 발생하면 완료한 묶음은 `restored`에, 실패한 묶음과 남은 파일은 `unrestored`에 집계합니다. `[ORCH-DELETION-GUARD]`에 `restore_error`를 표시하고 장부에 차단을 기록한 뒤 `EXCESSIVE_DELETION`으로 종료합니다(종료 코드 2).
2. `git rm` 또는 삭제 커밋 이후 같은 경로에 다시 만든 미추적 파일은 보존합니다. 삭제 건수에는 포함하고 나머지 복구 가능한 파일만 복구합니다.
3. `readonly` 모드에서 과도한 삭제를 감지하면 공유 잠금 상태에서 파일을 복구하지 않고 실행을 중단합니다.
4. 실행 준비, 개별 시도, 종료 처리를 별도 함수로 분리했습니다. 최종 판정과 장부 기록이 끝날 때까지 저장소 잠금을 유지합니다.
5. 풀 이름이 `anthropic`으로 시작하면 사용자 지정 래퍼에서도 Claude `stream-json` 응답을 읽어 모델 강등을 경고하고 집계합니다.

### English

1. If Git checkout fails, the deletion guard counts completed batches as `restored` and the failed batch and remaining files as `unrestored`. It reports `restore_error`, records the block in the ledger and exits with `EXCESSIVE_DELETION` (code 2).
2. The guard counts deletions even when a worker recreates an untracked file after `git rm` or a deletion commit. It preserves the replacement and restores other eligible files.
3. In `readonly` mode, excessive deletions stop the run without restoring files under the shared lock.
4. Separate functions now handle run preparation, individual attempts and finalization. The repository lock stays held through the final verdict and ledger update.
5. Custom wrappers in pools whose names start with `anthropic` now report and count model downgrades from Claude `stream-json` output.

## [2.3.5] - 2026-12-20

### Added

1. 반복 지정 가능한 `--exclude-pool`과 전역, 등록 프로젝트, 저장소 설정의 `excluded_pools`를 합쳐 자동 선택, 직접 지정, 폴백에서 해당 풀을 제외합니다. 저장소 설정으로 기존 제외 항목을 해제할 수 없습니다.
2. Claude `stream-json`에서 요청 모델과 다른 응답 모델을 감지하면 `[ORCH-MODEL-DOWNGRADE]`를 표시합니다. 등급을 지정한 실행에서는 읽기 전용이거나 Git 변경이 감지되지 않을 때 다른 풀로 재시도합니다. 재시도 전의 강등도 장부와 상태 요약에 집계합니다.
3. `[deletion_guard]`가 과도한 삭제를 감지하면 실행 전 변경이 없던 Git 추적 파일 중 보호 경로 밖의 파일을 자동 복구합니다. 등급 지정 실행에서 원상 복구가 확인되고 대체 후보가 있으면 Anthropic 계열 외의 풀로 자동 전환합니다(`[ORCH-DELETION-REROUTE]`). 그 외에는 `EXCESSIVE_DELETION`으로 중단합니다. `--allow-deletions`는 삭제 목적, 대상, 영향과 복구 방법을 쉽게 설명하고 오너 승인을 받은 해당 실행에만 지정합니다.

### English

1. Repeat `--exclude-pool` to exclude pools from routing, explicit selection and fallback. Exclusions from global, registered project and repository settings are cumulative.
2. Claude `stream-json` model mismatches trigger `[ORCH-MODEL-DOWNGRADE]`. Tiered runs can retry on another pool in read-only mode or when no Git changes are detected. The ledger and status summary retain the downgrade after a successful retry.
3. When `[deletion_guard]` detects excessive deletions, it automatically restores tracked files that were clean before the run and outside protected paths. After a verified rollback, tiered runs automatically retry on an available non-Anthropic pool (`[ORCH-DELETION-REROUTE]`). Otherwise, the run stops with `EXCESSIVE_DELETION`. Use `--allow-deletions` only for a single run after explaining the purpose, target files and rollback plan plainly and getting owner approval.

## [2.3.4] - 2026-12-18

### Fixed

1. `is_active_run_alive` 가 `process_alive(record.pid)` 외에 `record.run_id == run_id` 와 `record.pid != caller_pid` 도 함께 확인하도록 고쳐, 남아 있는 오래된 `CHAIN_HOME_RUN_ID` 때문에 정상 워커 실행이 중첩 실행으로 거부되는 문제를 막았습니다. 활성 기록이 없거나 PID 가 죽은 경우를 단위 시험과 CLI 통합 회귀 시험으로 확인합니다.

### English

- `is_active_run_alive` now checks `record.run_id == run_id` and `record.pid != caller_pid` in addition to `process_alive(record.pid)`, so a stale `CHAIN_HOME_RUN_ID` no longer causes a normal worker run to be refused as nested. Unit and CLI integration regression tests cover missing and dead-PID records.

## [2.3.3] - 2026-12-17

### Added

1. `4대 풀 잔여 한도` 상단에 `자동 / 5시간 / 주간` 전환 스위치를 추가해 각 풀의 주간·5시간 잔여율, 게이지, 남은 시간 마커, 초기화 카운트다운을 즉시 전환하고 선택을 `localStorage`에 유지합니다.

### Fixed

1. `CHAIN_HOME_RUN_ID`가 활성 실행 중인 최말단 워커 내부에서 `chain-home run`을 중첩 실행하려 할 때 저장소 락 획득 전 즉시 거부해 재귀 워커 데드락을 방지합니다.
2. 대시보드 `localStorage` 예외 처리의 빈 `catch` 블록을 정리했습니다.

### English

1. Added an `Auto / 5h / Weekly` quota window toggle (`#quotaWindow`) to the Quota Headroom header to switch displayed remaining percentages, gauges, reset countdowns, and time-remaining markers across pools with `localStorage` persistence.
2. Refused nested `chain-home run` invocations inside an active worker (`CHAIN_HOME_RUN_ID`) before repository lock acquisition to prevent recursive worker deadlocks, and cleaned up empty `catch` blocks in `assets/dashboard.html`.

## [2.3.2] - 2026-12-17

### Fixed

1. `installed_root`가 `fs::canonicalize`로 심볼릭 링크 실행 경로를 해석합니다. `~/.local/bin/chain-home`으로 실행한 `ui`, `status`, `quota`도 플러그인 `bin/chain-home` 및 훅 실행과 같은 플러그인 `state/` 장부·쿼터 디렉터리를 공유합니다.
2. 내장 `agy` 엔진의 헤드리스 인자를 보완했습니다. readonly(`--mode plan`)는 읽기 전용 도구만 허용하는 `--settings` 규칙을 전달해 파일 쓰기를 차단한 채 `read_file` 자동 거부를 막고, write(`--mode accept-edits`)는 `--dangerously-skip-permissions`를 전달해 헤드리스 수정을 정상 실행합니다.

### English

1. `installed_root` now resolves symlinked executables with `fs::canonicalize` so `~/.local/bin/chain-home` (`ui`, `status`, `quota`) shares the plugin `state/` directory with plugin `bin/chain-home` and hook invocations.
2. Updated built-in `agy` headless arguments: `readonly` (`--mode plan`) passes a read-only `--settings` allow-list so `read_file` succeeds while writes remain auto-denied, and `write` (`--mode accept-edits`) passes `--dangerously-skip-permissions`.

## [2.3.1] - 2026-12-16

### Changed

1. 출시 체크리스트 20번에서 빈 예외 처리와 종료 위험 지점을, 27번에서 1,000줄 초과 파일과 경고 억제 지시문을 로컬로 집계합니다. 두 검사에서 Rust 인라인 테스트를 제외합니다.
2. 변경 검토 지침, 검증 템플릿과 기본 제공 스킬에 공통 코드 품질 기준 9가지를 반영했습니다. 입력값, 오류 처리, 코드 효율화, 단위 테스트의 검토 질문을 수정하고 저장소별 정적 감사 규칙 예시를 추가했습니다.

### English

1. Checklist #20 counts empty error handlers and potential crash points locally. #27 now counts files over 1,000 lines and warning suppressions. Both checks exclude inline Rust tests.
2. The diff auditor, verification template and bundled skills share nine code quality rules. Updated the prompts for input validation, error handling, optimization and unit testing, and added optional repository audit rules.

## [2.3.0] - 2026-12-16

### Changed

1. `chain-home checklist`가 50개 출시 항목을 Rust에서 검사합니다. 프로젝트 유형, 변경 경로, 검증 커밋, 오너 확인 기한에 따라 추가 검토 대상을 추립니다. `init`으로 `launch-checklist` 스킬을 설치할 수 있습니다.
2. 대시보드에 저장된 통과 기록과 오너 확인 건수를 표시합니다. 화면 갱신 중에 체크리스트를 다시 실행하지 않습니다.
3. Orca와 agy 사용량 조회에 실패하면 45초간 자동 재시도를 보류합니다. 대시보드의 Orca 작업 조회도 실패 시 같은 시간을 적용합니다. 수동 새로고침은 즉시 재시도합니다.
4. 등급이 달라 폴백을 건너뛰면 표준 오류에 `[ORCH-FALLBACK-SKIP]`과 두 등급을 표시합니다.

### English

1. Run the 50-item launch checklist in Rust. Project capabilities, changed paths, verified commits and expiring owner attestations narrow the review list. `init` bundles the `launch-checklist` skill.
2. Display saved verification and attestation counts on the dashboard without running a scan during polling.
3. Wait 45 seconds after unsuccessful Orca or agy usage probes and unavailable Orca dashboard queries. Manual refresh retries immediately.
4. Log `[ORCH-FALLBACK-SKIP]` and both tiers to stderr when a configured fallback crosses tiers.

## [2.2.1] - 2026-12-16

### Changed

1. Orca CLI가 있으면 Claude 사용량을 조회해 일반 풀과 Fable/Mythos 풀에 각각 반영합니다. 계정 정보는 저장하지 않습니다. `quota`와 `ui`에서 `--no-orca`로 조회를 끌 수 있습니다.
2. 화면과 CLI 텍스트에는 Fable/Mythos를 표시합니다. JSON, 설정, 라우팅에서는 `anthropic-mythos`를 유지합니다.
3. 자동 갱신 중에도 새로고침 버튼을 활성 상태로 유지합니다. 이때 버튼을 누르면 진행 중인 조회가 끝난 뒤 한 번 더 조회합니다.

### English

1. When available, the Orca CLI supplies separate Claude and Fable/Mythos usage readings. Account details stay out of the cache. Use `--no-orca` with `quota` or `ui` to skip Orca queries.
2. Show Fable/Mythos in the dashboard and CLI text. JSON, configuration and routing retain `anthropic-mythos`.
3. Keep the refresh button enabled during background polling. A click during a poll queues one manual refresh.

## [2.2.0] - 2026-12-15

### Changed

1. 5시간과 주간 한도의 초기화 시각을 따로 추적합니다. 같은 등급 안에서 소진 속도에 따라 최대 15점을 가감하며, 주간 잔여율이 20% 이하이거나 주간 소진이 빠르면 가점을 주지 않습니다. 보안 등급의 점수는 그대로 유지합니다.
2. `quota`와 대시보드에 소진 배율과 여유를 표시합니다. 대시보드의 경량 작업 권장은 안내만 제공하며, 자동 선택과 한도 도달 후 전환 모두 다른 등급의 엔진을 선택하지 않습니다.
3. `[ORCH-ROUTE]`를 표준 오류로 출력하고 페이스를 계산할 수 있으면 상태와 적용 점수를 덧붙입니다.

### English

1. Track five-hour and weekly resets separately. Burn rate adjusts scores by up to 15 points within a tier. Weekly quota at or below 20% or a fast weekly pace blocks bonuses. Security scores stay unchanged.
2. Show burn rate and slack in `quota` and the dashboard. Lightweight task suggestions are advisory. Automatic selection and fallback never switch tiers.
3. Write `[ORCH-ROUTE]` to stderr and append the pace and applied adjustment when known.

## [2.1.0] - 2026-12-15

### Added

1. `chain-home ui`에서 풀별 잔여 한도, 엔진 등급, 실행 중인 워커와 최근 장부를 확인할 수 있습니다. JSON 출력과 오프라인 HTML 저장을 지원합니다.
2. `.chain-home-milestones.json`의 진행률과 Orca 워크트리 및 진행 항목을 표시합니다. `--no-orca`로 연동을 끌 수 있습니다.

### English

1. Added `chain-home ui` with live quota, engine, worker and ledger views, JSON output and standalone HTML export.
2. Added optional project milestones and Orca worktrees and items. Use `--no-orca` to disable the integration.

## [2.0.0] - 2026-12-14

### Changed

1. 기본 설정에서 직접 수정을 허용하고 종료 검사를 끕니다. 전체 설치는 PreToolUse만 등록하며 보호 경로와 관리 대상의 워커 직접 호출을 계속 검사합니다.
2. 종료 검사를 선택하면 확인되지 않은 실행 ID와 완료되지 않은 쓰기 검증에 한해 한 번만 재시도를 요청합니다. 별도 보고 제목은 필요하지 않습니다. 저장소 설정으로 훅 정책이나 엔진을 바꿀 수 없습니다.

### Added

1. `chain-home quota`에서 기본 풀 4개의 잔여량, 초기화 시각과 최근 실행 횟수를 조회하고 수동으로 설정하거나 지울 수 있습니다. Codex 세션, Antigravity 사용량, Claude 거부 기록과 스트림을 반영합니다.
2. `run --tier`가 등급과 잔여량에 따라 엔진을 선택하고 한도에 도달하면 대기 시간을 기록한 뒤 다음 후보를 실행합니다. 보안 등급은 전용 엔진을 사용합니다.
3. `init --pre-commit`이 Git의 훅 경로에 스테이징 검사를 연결합니다. 기존 사용자 훅은 기본적으로 유지합니다.

### English

1. Direct edits are enabled and the stop gate is off by default. Full installations register only PreToolUse. Protected paths and raw worker checks remain active. The optional stop gate allows one retry and needs no report heading.
2. Added four core quota pools, local session and stream detection, cached Antigravity usage, manual overrides, and per-pool run counts. The tier router ranks available engines and records cooldowns before retrying. Security requires a dedicated engine.
3. Added `init --pre-commit` for staged changes. It respects the Git hooks directory and preserves custom hooks unless forced.

## [1.2.3] - 2026-12-12

### Fixed

1. macOS에서 같은 경로가 NFC와 NFD로 따로 저장돼 검사를 마친 뒤에도 `Stop` 훅이 답변을 차단하던 문제를 수정했습니다. 기존 검사 결과는 합치고 새로 수정한 경로의 검사는 초기화합니다.
2. 조회와 테스트만 실행한 경우에는 현황 보고를 요구하지 않습니다. 보고 재시도 한도에 도달한 뒤에도 미완료 감사와 쓰기 워커는 계속 추적하며, 남아 있는 읽기 전용 워커 기록만으로 다음 답변을 차단하지 않습니다.
3. 다른 세션이나 하위 에이전트가 `ledger.jsonl`에 기록한 워커 실행 ID를 보고에 사용할 수 있습니다. 현재 세션과 장부 어디에도 없는 ID는 계속 차단합니다.

### English

1. Fixed a `Stop` block on macOS when the same path appeared in both NFC and NFD forms. The hook merges existing check results and resets them on the next write to that path.
2. Turns limited to queries and tests no longer require a status report. After the report retry limit, the hook still tracks outstanding audits and write workers. A pending read-only worker alone no longer blocks the next reply.
3. Reports can cite worker run IDs recorded in `ledger.jsonl` by other sessions or subagents. The hook still blocks IDs missing from both the current session and the ledger.

## [1.2.2] - 2026-12-12

### Fixed

Windows에서 `init` 미리보기와 설치 결과에 슬래시와 역슬래시가 섞이던 문제를 수정했습니다. 검증 문서, 설정, 스킬, 플러그인과 훅 실행 파일의 경로를 역슬래시로 표시합니다.

### English

Fixed mixed path separators in `init` previews and installation output on Windows. Paths for verification documents, settings, skills, plugins and hook binaries now use backslashes throughout.

## [1.2.1] - 2026-12-12

### Fixed

1. 훅이 셸 그룹, 서브셸, 조건문과 반복문 안의 파일 변경 및 워커 호출을 감지합니다.
2. 디렉터리를 옮긴 뒤에도 `$OLDPWD`와 `cd -`가 가리키는 위치를 추적합니다.
3. `python -c`의 읽기와 문자열 출력을 파일 쓰기와 구분하고, 파일 명령과 Git 명령이 실제로 바꾸는 경로를 확인합니다.
4. 같은 명령에서 마지막 쓰기 이후에 실행한 검사만 인정합니다. 도움말, 자체 진단, 목록 조회, 테스트 실행 생략, 일부 규칙을 끈 감사와 스테이징 전용 감사는 전체 검증에서 제외합니다.
5. 쓰기 도구가 실패하거나 쓰기 워커가 중단되면 감사 대기를 유지합니다. 재검사에 실패하면 해당 검사의 이전 통과 기록을 취소합니다.
6. 워커 완료 기록이 도구 응답보다 먼저 도착해도 한 번만 연결합니다. 이전 작업이나 다른 세션의 기록이 새 작업을 완료 처리하지 않도록 수정했습니다.
7. `NO_REPLY`와 재시도 한도 도달 후에도 미완료 검증을 보존합니다. 등록된 하위 디렉터리의 감사는 유지하고 관리 대상에서 빠진 경로의 기록은 정리합니다.
8. 장부를 읽을 때 손상된 줄을 건너뛰고, 마지막 줄에 줄바꿈이 없으면 새 기록을 추가하기 전에 줄을 구분합니다.
9. 워커 종료 후 하위 프로세스가 입출력 파이프를 계속 잡고 있을 때 대기 시간을 제한하고 프로세스 트리를 종료합니다.
10. Windows에서 `PATHEXT`의 실행 가능 확장자를 선별합니다. 파일을 열 때는 디스크의 이름을 보존하고 경계를 비교할 때는 유니코드 정규화를 적용합니다.
11. `forbidden_style`은 문서와 소스 주석을 검사합니다. 코드 표현식과 기존 Markdown 코드 블록 안의 변경은 제외합니다.
12. 정적 감사가 추가 인자와 여러 줄에 걸친 지연 시간 0의 `setTimeout` 호출을 감지하고, `#[cfg(test)]` 블록 경계를 따라 테스트 약화를 확인합니다.

### Changed

1. 소스 빌드에 Rust 1.89 이상이 필요합니다.
2. `init --mode full`이 `--force` 없이도 내용이 달라진 훅 실행 파일을 갱신합니다. 작은 저장소와 자동 감지를 끈 저장소에는 훅 활성화 방법을 안내합니다.
3. 동시에 초기화할 때 Claude 설정과 `AGENTS.md`를 파일 잠금 안에서 읽고 병합합니다.
4. `check-automerge`는 바이너리, 512 KiB 초과 파일, 검증 템플릿 일괄 도입을 수동 검토로 분류합니다. 두 언어의 README와 검증 템플릿에 `./check` 또는 CI로 프로젝트 테스트를 별도 확인하는 절차를 명시했습니다.
5. CI와 릴리스에서 `Cargo.lock`을 적용합니다. 릴리스 빌드는 버전 확인, 포맷, Clippy, 테스트, 셸 구문 검사, 개인정보 검사를 모두 통과한 뒤 시작합니다.

### Security

1. 저장소 `.chain-home.toml`은 사용자 정책과 보호 경로를 강화하는 설정만 적용합니다. 가드 설정과 마커 변경은 수동 검토 대상입니다.
2. `--cached`는 Git 인덱스에서, 일반 `check-automerge`는 비교 기준에서 정책을 읽습니다. 브랜치가 갈라진 경우 공통 조상을 기준으로 변경분을 계산합니다.
3. 현재 디렉터리나 `state` 폴더만으로 플러그인 설치 위치를 판단하지 않습니다.
4. 관리 대상과 보호 경로에서 `codex`, `claude`, `agy`, `gemini`의 직접 작업 실행을 차단합니다. 훅은 셸 명령과 개별 파일 인자에 같은 전역 보호 규칙을 적용합니다.
5. 워커별로 필요한 제공자 인증 정보만 전달하고 출력에서 키와 토큰을 가립니다. 엔진 설정에서 `leaf_token` 생략과 명시적인 비활성화를 구분합니다.
6. 워커 쓰기 토큰은 작업 디렉터리 안의 대상에만 유효합니다. `leaf-tokens`에 해시만 저장하고 상수 시간으로 비교합니다. 기존 `active_workers` 기록은 조회와 폐기만 지원합니다.
7. 저장소별로 읽기 워커는 잠금을 공유하고 쓰기 워커는 단독으로 실행합니다.
8. `--prompt-file`을 읽기 전에 보호 경로와 심볼릭 링크 대상을 확인합니다.
9. HTTP 엔진의 준비 상태를 확인하고, 패치 적용 전에 인용된 경로와 이름 변경 전후의 경로를 포함해 전체 패치를 검사합니다.
10. 워커가 보호 파일을 변경하면 실행을 실패로 처리하고 `PROTECTED_PATH_VIOLATION`을 장부와 통계에 반영합니다. 읽기 전용 워커도 감사를 거쳐야 합니다.
11. 개인정보 검사는 Git 인덱스에 저장된 파일 내용과 심볼릭 링크 문자열을 읽습니다. 스테이징 후 작업 트리를 수정해도 검사 결과가 바뀌지 않습니다.

### English

1. Hooks track compound shell commands, directory changes, Python file operations and direct calls to all four worker CLIs. Only successful full checks after the last write count as evidence.
2. Failed writes, interruptions, early or stale worker reports, `NO_REPLY` and exhausted retries preserve outstanding checks for the correct project. The ledger skips malformed lines and separates new entries from an unterminated last line.
3. Worker shutdown bounds the wait for open pipes. Windows executable lookup filters `PATHEXT`, and path checks compare Unicode equivalents while retaining on-disk names.
4. Static audits check prose and source comments, respect existing Markdown fences, and recognize zero-delay timers and Rust test blocks. Binary and oversized files require manual review. Run project tests separately with `./check` or CI.
5. Source builds require Rust 1.89 or later. Full initialization refreshes stale hook binaries without `--force`, explains how to enable hooks, and locks concurrent settings and rules merges.
6. Repository policy can only tighten global settings. Staged checks use the index, and merge checks use the comparison baseline. Guard markers require review, and plugin discovery requires an installation marker.
7. Workers use scoped credentials, redacted output, hashed tokens bound to their working directory, and shared read or exclusive write locks. The runner checks prompt files and HTTP patch paths and records protected changes as `PROTECTED_PATH_VIOLATION`.
8. CI and release jobs use the lockfile. Release builds wait for version checks, formatting, Clippy, tests, shell syntax and privacy checks. The privacy scan reads staged blobs, including symlink text.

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
2. Configured `core.autocrlf=false` in isolated HTTP patch test repositories to avoid CRLF mismatches on Windows.

## [1.0.0] - 2026-12-11

### Added

1. 단일 Rust 바이너리 `chain-home`을 도입했습니다. `init`은 독립 CLI와 호스트 연동 모드를 설치하고, `scaffold`는 기능 맵, 검증 CLI 계약, 린트 범위, 상태 전이 모델 템플릿을 생성합니다.
2. `run`은 CLI 워커와 HTTP API 워커를 실행하고 변경 판정을 기록합니다. Claude 및 Antigravity용 훅과 Codex용 저장소 규칙을 제공합니다.
3. `static-audit`는 모델 호출 없이 기본 규칙 5개와 사용자 정의 규칙을 검사합니다. `check-automerge`는 정적 감사, 변경 규모, 위험 경로와 심볼로 머지 적격 여부를 판정합니다. `status`는 장부 통계와 최근 이벤트를 표시합니다.

### English

1. Introduced the single Rust binary with standalone and host-integrated `init` modes. `scaffold` installs four templates covering the feature map, verification CLI contract, lint boundaries, and state model.
2. Added CLI and direct HTTP workers in `run`, change verdicts, hook adapters for Claude and Antigravity, and repository instructions for Codex.
3. Added the zero-token `static-audit` with five default rules and custom regex rules, the conditional `check-automerge` gate, and ledger statistics in `status`.
