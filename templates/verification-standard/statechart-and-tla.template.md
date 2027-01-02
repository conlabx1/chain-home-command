# 핵심 상태 머신 TLA+ 정형 검증 및 상태 차트 템플릿

복잡한 상태 전이(발송 가드, 스케줄러, 자가복구 롤백, 동시성 락)가 들어 있는 모듈은 코드 구현과 함께 TLA+ 명세와 사용자 시점 상태 차트를 유지한다.

## 0. 암묵적 불변식과 숨은 상태 머신 먼저 추출하기

TLA+ 명세 작성이나 대규모 리팩터링 전에 아래 두 가지를 먼저 코드에서 추출해 표로 고정한다.

1. 암묵적 불변식: 주석이나 타입에 드러나지 않지만 호출 순서, 재시도, 부분 실패 시 반드시 성립해야 하는 조건(예: "롤백 시 기존 라이브 증명은 덮어쓰지 않는다", "쿨다운 풀의 가용 슬롯은 항상 0이다").
2. 숨은 상태 머신: boolean 필드 4개 이상이 조합되어 유효/무효 상태가 암묵적으로 섞인 구조체(`chain-home audit slop`의 `implicit_state_machine` 탐지 대상). 가능한 조합 중 실제 허용되는 상태만 `enum`으로 좁히고 불가능한 전이를 타입으로 차단한다.

| 대상 모듈/타입 | 현재 플래그·가정 | 암묵적 불변식 | 명시 상태/검증 수단 |
| --- | --- | --- | --- |
| `<Module::Type>` | `<bool 4개 이상 또는 순서 가정>` | `<절대 깨지면 안 되는 조건>` | `<enum / TLA+ 불변식 / 속성 테스트>` |

## 1. TLA+ 명세 위치 및 불변식

- 파일 위치: `docs/verification/specs/<ModuleName>.tla` 및 `.cfg`
- 소규모 시작 원칙 (상태 폭발 방지):
  - 처음부터 앱 전체를 모델링하지 않고, 가장 위험한 핵심 상태 머신 1개만 먼저 선정해 명세한다.
  - `.cfg` 상수는 작은 경계(예: 프로세스·워커·요청 2~3개, 재시도 상한 2~3회)로 두고 `TypeOK` 와 핵심 안전 불변식 2~3개만 먼저 TLC 로 검증한다.
  - 외부에서 관찰되는 대표 상태 이름(예: `Idle`, `Validating`, `Blocked`, `Executing`, `Verified`, `RolledBack`)은 `.tla`, Mermaid `stateDiagram-v2`, `feature-map.md` 세 곳에서 1:1로 동일하게 맞춘다.
  - 재시도 카운터나 내부 락 대기 같은 TLA+ 전용 보조 상태는 별도 내부 변수로 분리해 상태 차트와 `Feature Map` 이 과하게 복잡해지지 않게 유지한다.
- 필수 포함 요소:
  - 상태 변수(`vars`, 대표 상태 변수와 TLA+ 전용 보조 변수 구분)와 초기 상태(`Init`)
  - 허용된 전이 액션(`Next`)과 실패·중단·재시도 경로
  - 핵심 불변식(`TypeOK`, `SafetyInvariant`, 예: `NoUnapprovedSend`, `NoLostRollback`)
- 최소 `.cfg` 예시:
```tla
CONSTANTS
  Workers = {w1, w2}
  MaxRetries = 2

SPECIFICATION Spec

INVARIANTS
  TypeOK
  NoUnapprovedSend
  NoLostRollback
```
- 실행 및 반례 처리: TLC 모델 체커로 작은 상수 범위에서 핵심 불변식을 먼저 검증하고, 반례가 나오면 즉시 실패 단위 시험으로 먼저 옮긴 뒤 코드를 고친다.

## 2. 사용자 시점 상태 차트 (`/statechart` 양식)

리뷰 시 코드를 읽지 않고도 상태 전이와 검증 범위를 한눈에 볼 수 있게 `docs/verification/statecharts/<ModuleName>.md` 또는 검증 리포트에 아래 Mermaid `stateDiagram-v2` 를 첨부한다. 다이어그램의 모든 노드 상태 이름은 `.tla` 의 대표 상태 값 및 `feature-map.md` 의 `관련 상태 이름` 열과 1:1로 일치해야 한다.

```mermaid
stateDiagram-v2
  [*] --> Idle
  Idle --> Validating : 사용자 실행 요청
  Validating --> Blocked : 가드 불충족 (사유 기록)
  Validating --> Executing : 모든 관문 통과
  Executing --> Verified : 시작/끝 수치 및 시험 통과
  Executing --> RolledBack : 실패 감지 시 원복
  Blocked --> Idle : 조건 수정
  RolledBack --> Idle : 원인 리포트 생성
  Verified --> [*]
```

- 각 전이 화살표 옆에 실제로 이를 증명하는 테스트 이름 또는 TLA+ 액션 이름을 짝지어 적고, 상태 차트 노드·`.tla` 대표 상태·`feature-map.md` 상태 이름이 모두 같은 어휘인지 점검한다.

TLC 실행 예시는 다음과 같다. 메타데이터는 실행별 임시 디렉터리에 저장한다.

```text
java -cp <tla2tools.jar> tlc2.TLC -noGenerateSpecTE -metadir <temporary-directory> -config <ModuleName>.cfg <ModuleName>.tla
```

Java 또는 TLC가 없는 로컬 환경에서는 일반 모드에서 `SKIP`과 누락 도구를 기록하고 다른 검사를 계속한다. 엄격 모드에서는 누락을 실패로 처리한다. TLC를 갖춘 환경에서 실제 결과를 확인한다.
