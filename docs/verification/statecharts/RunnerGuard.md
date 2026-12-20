# RunnerGuard

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Selected : Select
    Selected --> Running : Start
    Running --> Completed : Finish
    Running --> Guarded : Delete
    Guarded --> Guarded : Restore
    Guarded --> Rerouted : Reroute
    Guarded --> Halted : Halt
    Rerouted --> [*]
    Halted --> [*]
    Completed --> [*]
```

한 번의 실행 시도를 모델링한다. 전환 결정을 내리면 이번 시도는 끝난다. 종료 상태에서 TLC는 같은 상태를 유지한다.

1. Select와 Start는 `src/runner/guard.rs`의 `resolve_excluded_pools`로 정한 제외 풀을 피한다. 삭제 차단 없이 끝나면 Finish로 이동한다.
2. Delete는 쓰기 모드에서 `inspect_deletion`이 한도 초과를 감지한 경우다. `src/contracts.rs`의 `tighten_deletion_guard_limits`가 한도를 정한다. 모델에서는 삭제 집합이 비어 있지 않으면 한도 초과로 본다.
3. Restore는 `should_restore_path`를 적용한다. f1은 기존 변경, f2는 보호 경로, f3은 미추적 파일을 대표한다. 각 표시가 켜지면 해당 파일을 보존한다. 복구 결과는 일부 성공과 전체 성공을 포함한다.
4. Reroute는 `can_reroute_after_deletion`과 `alternate_pool_target`의 `is_safe_reroute_pool`에 대응한다. 이 모델은 원상 복구 후 다른 비 Anthropic 풀로 전환하는 경우를 다룬다. 복구 실패나 대상 부재 시 Halt로 끝난다.

`chain-home verify . --tool tla --strict`로 두 구성을 함께 검사한다. RunnerGuardBug.cfg는 민감한 파일까지 복구하도록 설정하므로 SensitiveFilesNeverOverwritten 위반이 발생해야 한다.
