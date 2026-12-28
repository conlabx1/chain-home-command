# TxPipelineGuard Statechart

Models the coupled guarantees of Chain Home Command v3.0.0 workspace transactions (`src/tx.rs`) and multi-vendor verification pipelines (`src/pipeline.rs`).

## Transaction States (`tx_state`)

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Cloned: BeginTx (snapshot base_tree)
    Cloned --> Cloned: EditTx / ExternalLiveEdit
    Cloned --> Verified: VerifyTx
    Verified --> Committed: CommitTx (requires live_tree == base_tree)
    Cloned --> RolledBack: RollbackTx
    Verified --> RolledBack: RollbackTx
```

## Pipeline States (`pipe_state`)

```mermaid
stateDiagram-v2
    [*] --> Planned
    Planned --> Impl: PlanPipe (exclude Excluded pools)
    Impl --> Gate: GatePipe
    Impl --> Halted: EmptyRound (count == 2)
    Gate --> Halted: EmptyRound (count == 2)
    Gate --> Audit: AssignAudit (distinct provider family)
    Audit --> HumanWait: EnterHumanWait (needs_human && !approved)
    HumanWait --> Audit: ClearHumanWait (human_approved = true)
    Audit --> Ready: MarkReady (Committed + fresh receipt + human gate)
```

## Verified Invariants

- `TxCommitRequiresNoDriftAndVerified`: committing refuses concurrent live-tree drift and matches `tx_tree == live_tree`.
- `TxRollbackPreservesLiveTree`: rolling back without external drift leaves `live_tree == base_tree`.
- `SignedReceiptFreshForReady`: `Ready` requires a valid signed receipt bound to `live_tree`.
- `CrossVendorDiversity`: `Audit`, `HumanWait`, and `Ready` enforce distinct non-excluded provider families.
- `HumanGateRequired`: `Ready` requires explicit approval whenever `needs_human` is true.
- `EmptyRoundBound`: non-halted states strictly stay below `max_empty_rounds = 2`.
