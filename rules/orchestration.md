---
trigger: always_on
---

# Chain Home Command 오케스트레이션 규칙

- 메인 코딩 에이전트가 지휘자로 계획을 세우고, 구현(`write`) 및 교차 검증(`readonly`) 워커는 `chain-home run` 단일 바이너리를 통해 실행한다.
- 워커는 설치된 CLI(`codex`, `claude`, `gemini`, `agy`)와 `config.toml`에 선언된 커스텀 엔진·HTTP API 백엔드 중 환경에 맞는 도구를 자동으로 선택하거나 지정해 사용한다.
- `write` 워커가 파일을 수정한 뒤에는 반드시 다음 3단계 감사 관문을 통과한다:
  1. 토큰 0 정적 diff 검사(`chain-home static-audit <workdir>`)
  2. 전체 `git diff` 및 `git status` 감사(또는 `diff-auditor`)
  3. 프로젝트 테스트·검증 명령 직접 실행 및 종료 코드 확인
- 정적 diff 감사(`chain-home static-audit`)는 5가지 항목(무단 신규 `.md`, 금지 문체, 임시방편 변명 주석, 테스트 약화, 무단 AI 브랜딩·설교)을 기본으로 즉시 차단한다. 정당한 예외일 때만 `--allow-new-md`, `--allow-style`, `--allow-workaround`, `--allow-test-weakening`, `--allow-branding` 플래그나 설정 토글로 명시한다.
- 워커의 「수정했다·시험 통과했다」는 텍스트 주장은 증거로 간주하지 않는다. 반드시 `[WORKER-CHANGE-VERDICT]`, 실제 `git diff`, 그리고 직접 새로 실행한 시험 결과로 교차 검증한다.
- 같은 실수를 두 번 이상 교정하면 산문 규칙에 문장을 쌓기보다 프로젝트 `./check` 스크립트나 `config.toml` 의 `[[static_audit.custom_rules]]` 로 승격한다.
- 4종 표준 검증 템플릿과 저위험 조건부 자동 머지 게이트(`chain-home check-automerge`) 규격은 `chain-home scaffold` 로 생성되는 `docs/verification/` 또는 `templates/verification-standard/` 를 따른다.

## 대형 프로젝트 자동 강제 (`full` 모드)

- 아래 중 하나에 해당하는 저장소에서는 훅 가드(`chain-home hook`)가 자동으로 강제 모드를 켠다:
  - `~/.config/chain-home/config.toml`(또는 `local.toml`)에 등록된 프로젝트
  - 저장소 루트에 `.chain-home` 마커 파일이 있는 저장소
  - git 이 추적하는 파일이 기본 30개 이상인 저장소
- `.no-chain-home` 마커 파일이 있는 저장소와 설정의 `exempt_paths` 아래 경로는 강제하지 않는다.
- 강제 대상 프로젝트에서 일한 응답 끝에는 `[Chain Home 현황]` 또는 `[Chain Home Status]` 블록을 붙인다.
