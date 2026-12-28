------------------------- MODULE TxPipelineGuard -------------------------
EXTENDS Naturals
CONSTANTS Families, Trees, Excluded, AllowBug
VARIABLES
    tx_state,
    live_tree,
    base_tree,
    tx_tree,
    external_drift,
    committed_with_drift,
    pipe_state,
    impl_fam,
    audit_fam,
    receipt_valid,
    receipt_tree,
    needs_human,
    human_approved,
    empty_rounds

vars == <<tx_state, live_tree, base_tree, tx_tree, external_drift,
          committed_with_drift, pipe_state, impl_fam, audit_fam,
          receipt_valid, receipt_tree, needs_human, human_approved, empty_rounds>>

TxStates == {"Idle", "Cloned", "Verified", "Committed", "RolledBack"}
PipeStates == {"Planned", "Impl", "Gate", "Audit", "HumanWait", "Ready", "Halted"}

Init ==
    /\ tx_state = "Idle"
    /\ live_tree = "t0"
    /\ base_tree = "t0"
    /\ tx_tree = "t0"
    /\ external_drift = FALSE
    /\ committed_with_drift = FALSE
    /\ pipe_state = "Planned"
    /\ impl_fam = "none"
    /\ audit_fam = "none"
    /\ receipt_valid = FALSE
    /\ receipt_tree = "t0"
    /\ needs_human \in BOOLEAN
    /\ human_approved = FALSE
    /\ empty_rounds = 0

BeginTx ==
    /\ tx_state = "Idle"
    /\ tx_state' = "Cloned"
    /\ base_tree' = live_tree
    /\ tx_tree' = live_tree
    /\ UNCHANGED <<live_tree, external_drift, committed_with_drift, pipe_state,
                   impl_fam, audit_fam, receipt_valid, receipt_tree,
                   needs_human, human_approved, empty_rounds>>

EditTx ==
    /\ tx_state = "Cloned"
    /\ tx_tree' \in Trees \ {tx_tree}
    /\ UNCHANGED <<tx_state, live_tree, base_tree, external_drift,
                   committed_with_drift, pipe_state, impl_fam, audit_fam,
                   receipt_valid, receipt_tree, needs_human, human_approved, empty_rounds>>

ExternalLiveEdit ==
    /\ tx_state \in {"Cloned", "Verified"}
    /\ live_tree' \in Trees \ {live_tree}
    /\ external_drift' = TRUE
    /\ receipt_valid' = FALSE
    /\ UNCHANGED <<tx_state, base_tree, tx_tree, committed_with_drift, pipe_state,
                   impl_fam, audit_fam, receipt_tree, needs_human, human_approved, empty_rounds>>

VerifyTx ==
    /\ tx_state = "Cloned"
    /\ tx_state' = "Verified"
    /\ UNCHANGED <<live_tree, base_tree, tx_tree, external_drift,
                   committed_with_drift, pipe_state, impl_fam, audit_fam,
                   receipt_valid, receipt_tree, needs_human, human_approved, empty_rounds>>

CommitTx ==
    /\ tx_state = "Verified"
    /\ (AllowBug \/ live_tree = base_tree)
    /\ tx_state' = "Committed"
    /\ committed_with_drift' = (live_tree # base_tree)
    /\ live_tree' = tx_tree
    /\ receipt_valid' = TRUE
    /\ receipt_tree' = tx_tree
    /\ UNCHANGED <<base_tree, tx_tree, external_drift, pipe_state,
                   impl_fam, audit_fam, needs_human, human_approved, empty_rounds>>

RollbackTx ==
    /\ tx_state \in {"Cloned", "Verified"}
    /\ tx_state' = "RolledBack"
    /\ tx_tree' = base_tree
    /\ UNCHANGED <<live_tree, base_tree, external_drift, committed_with_drift,
                   pipe_state, impl_fam, audit_fam, receipt_valid, receipt_tree,
                   needs_human, human_approved, empty_rounds>>

PlanPipe ==
    /\ pipe_state = "Planned"
    /\ impl_fam' \in Families \ Excluded
    /\ pipe_state' = "Impl"
    /\ UNCHANGED <<tx_state, live_tree, base_tree, tx_tree, external_drift,
                   committed_with_drift, audit_fam, receipt_valid, receipt_tree,
                   needs_human, human_approved, empty_rounds>>

GatePipe ==
    /\ pipe_state = "Impl"
    /\ pipe_state' = "Gate"
    /\ UNCHANGED <<tx_state, live_tree, base_tree, tx_tree, external_drift,
                   committed_with_drift, impl_fam, audit_fam, receipt_valid,
                   receipt_tree, needs_human, human_approved, empty_rounds>>

EmptyRound ==
    /\ pipe_state \in {"Impl", "Gate"}
    /\ empty_rounds < 2
    /\ empty_rounds' = empty_rounds + 1
    /\ pipe_state' = IF empty_rounds' = 2 THEN "Halted" ELSE pipe_state
    /\ UNCHANGED <<tx_state, live_tree, base_tree, tx_tree, external_drift,
                   committed_with_drift, impl_fam, audit_fam, receipt_valid,
                   receipt_tree, needs_human, human_approved>>

AssignAudit ==
    /\ pipe_state = "Gate"
    /\ audit_fam' \in IF AllowBug THEN Families ELSE Families \ (Excluded \cup {impl_fam})
    /\ pipe_state' = "Audit"
    /\ UNCHANGED <<tx_state, live_tree, base_tree, tx_tree, external_drift,
                   committed_with_drift, impl_fam, receipt_valid, receipt_tree,
                   needs_human, human_approved, empty_rounds>>

EnterHumanWait ==
    /\ pipe_state = "Audit"
    /\ needs_human
    /\ ~human_approved
    /\ pipe_state' = "HumanWait"
    /\ UNCHANGED <<tx_state, live_tree, base_tree, tx_tree, external_drift,
                   committed_with_drift, impl_fam, audit_fam, receipt_valid,
                   receipt_tree, needs_human, human_approved, empty_rounds>>

ClearHumanWait ==
    /\ pipe_state = "HumanWait"
    /\ human_approved' = TRUE
    /\ pipe_state' = "Audit"
    /\ UNCHANGED <<tx_state, live_tree, base_tree, tx_tree, external_drift,
                   committed_with_drift, impl_fam, audit_fam, receipt_valid,
                   receipt_tree, needs_human, empty_rounds>>

MarkReady ==
    /\ pipe_state = "Audit"
    /\ tx_state = "Committed"
    /\ (AllowBug \/ (receipt_valid /\ receipt_tree = live_tree))
    /\ (AllowBug \/ ~needs_human \/ human_approved)
    /\ pipe_state' = "Ready"
    /\ UNCHANGED <<tx_state, live_tree, base_tree, tx_tree, external_drift,
                   committed_with_drift, impl_fam, audit_fam, receipt_valid,
                   receipt_tree, needs_human, human_approved, empty_rounds>>

Terminal ==
    /\ (pipe_state \in {"Ready", "Halted"} \/ tx_state = "RolledBack")
    /\ UNCHANGED vars

Next ==
    BeginTx \/ EditTx \/ ExternalLiveEdit \/ VerifyTx \/ CommitTx \/ RollbackTx
    \/ PlanPipe \/ GatePipe \/ EmptyRound \/ AssignAudit \/ EnterHumanWait
    \/ ClearHumanWait \/ MarkReady \/ Terminal

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ tx_state \in TxStates
    /\ pipe_state \in PipeStates
    /\ live_tree \in Trees
    /\ base_tree \in Trees
    /\ tx_tree \in Trees
    /\ external_drift \in BOOLEAN
    /\ committed_with_drift \in BOOLEAN
    /\ impl_fam \in Families \cup {"none"}
    /\ audit_fam \in Families \cup {"none"}
    /\ receipt_valid \in BOOLEAN
    /\ receipt_tree \in Trees
    /\ needs_human \in BOOLEAN
    /\ human_approved \in BOOLEAN
    /\ empty_rounds \in 0..2
    /\ AllowBug \in BOOLEAN

TxCommitRequiresNoDriftAndVerified ==
    /\ ~committed_with_drift
    /\ (tx_state = "Committed" => tx_tree = live_tree)

TxRollbackPreservesLiveTree ==
    (tx_state = "RolledBack" /\ ~external_drift) => live_tree = base_tree

SignedReceiptFreshForReady ==
    pipe_state = "Ready" => (receipt_valid /\ receipt_tree = live_tree)

CrossVendorDiversity ==
    pipe_state \in {"Audit", "HumanWait", "Ready"} =>
        (impl_fam # audit_fam /\ impl_fam \notin Excluded /\ audit_fam \notin Excluded)

HumanGateRequired ==
    (pipe_state = "Ready" /\ needs_human) => human_approved

EmptyRoundBound ==
    pipe_state # "Halted" => empty_rounds <= 1
=============================================================================
