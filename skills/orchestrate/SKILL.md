---
name: orchestrate
description: Single-binary multi-model orchestration coordinating Codex, Claude, Gemini, Antigravity, and direct HTTP API reviewers with hook enforcement, zero-token static diff audit, run ledger, and conditional auto-merge gate.
---

# Chain Home Command 멀티 모델 오케스트레이션

`chain-home` 단일 바이너리로 여러 AI 코딩 CLI와 HTTP API 모델을 조율하고, 결정론적 훅·정적 감사·장부 검증으로 작업 품질을 보장한다.

## 워커 실행

프롬프트 파일을 임시 위치에 작성하거나 `--prompt` 를 넘겨 `chain-home run` 으로 실행한다:

```bash
chain-home run --engine <auto|codex|claude|gemini|agy|openai-api|anthropic-api|gemini-api> --mode <readonly|write> --workdir "<workdir>" --prompt-file "<prompt_file>"
```

특징과 보장 사항:
- 실행 전후 git 작업 트리 SHA-256 해시를 비교해 `[WORKER-CHANGE-VERDICT]`(`CHANGES_DETECTED`, `NO_CHANGES_DETECTED`, `UNEXPECTED_CHANGES_IN_READONLY`)를 자동 판정한다.
- 실행마다 `[ORCH-RUN-ID]` 를 발급해 시작·종료·중단(`INTERRUPTED`) 이력을 `state/ledger.jsonl` 장부에 기록한다.
- 파일 변경이 감지되면 `chain-home static-audit` 을 자동 실행해 5종 위반을 즉시 표시한다.
- 부모 하네스 환경변수를 정리해 하위 CLI와의 세션 충돌을 막으며, 설정된 `protected_paths` 접근은 실행 전 차단한다.
- `readonly` 교차 검증은 변경 단위당 최대 2회 이내로 제한하고, 결함이 없으면 즉시 구현과 검증 단계로 넘어간다.

## 필수 최종 감사 관문 (`write` 모드 완료 후)

1. `chain-home static-audit "<workdir>"` 로 5종 규칙(무단 `.md`, 금지 문체, 임시방편 주석, 테스트 약화, 무단 AI 브랜딩·설교) 위반 0건을 확인한다.
2. `git status --short` 와 전체 `git diff` 를 직접 읽고 요청 범위 밖 변경이나 테스트 약화가 없는지 검증한다.
3. 해당 프로젝트의 고정 검증 CLI(`./check` 또는 테스트 명령)를 직접 새로 실행해 종료 코드 `0` 을 확인한다.
4. 소규모 저위험 PR은 `chain-home check-automerge "<workdir>" --base main` 으로 조건부 자동 머지 적격 여부를 판정한다.

## 주요 상태 점검 명령

- `chain-home status`: 전체 장부 기준 운영 효율 요약(실제 변경 시간 비중, 무변경률, 훅 차단 횟수)과 최근 기록 출력
- `chain-home check <경로>`: 강제 대상 여부 및 적용 프로젝트 확인
- `chain-home engines`: 설치된 코딩 CLI, HTTP API 키, 사용자 정의 엔진 및 폴백 체인 목록 확인
- `chain-home scaffold <저장소>`: 4종 표준 검증 템플릿(`docs/verification/`) 생성
