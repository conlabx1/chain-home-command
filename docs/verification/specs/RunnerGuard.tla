--------------------------- MODULE RunnerGuard ---------------------------
CONSTANTS Pools, Files, AllowBug
VARIABLES state, excluded, mode, pool, origin, flags, deleted, restored

vars == <<state, excluded, mode, pool, origin, flags, deleted, restored>>
Related == {"anthropic", "agy_3p"}
Modes == {"readonly", "write"}
States == {"Idle", "Selected", "Running", "Guarded", "Rerouted", "Halted", "Completed"}

\* Each file represents a different reason to preserve its contents.
Dirty == flags \cap {"f1"}
Protected == flags \cap {"f2"}
Untracked == flags \cap {"f3"}
Sensitive == Dirty \cup Protected \cup Untracked
CleanRollback == deleted = restored /\ deleted \cap Protected = {}

Init ==
    /\ state = "Idle"
    /\ excluded \in SUBSET Related
    /\ mode \in Modes
    /\ pool = "openai"
    /\ origin = pool
    /\ flags \in SUBSET Files
    /\ deleted = {}
    /\ restored = {}

Select ==
    /\ state = "Idle"
    /\ state' = "Selected"
    /\ pool' \in Pools \ excluded
    /\ origin' = pool'
    /\ UNCHANGED <<excluded, mode, flags, deleted, restored>>

Start ==
    /\ state = "Selected"
    /\ state' = "Running"
    /\ UNCHANGED <<excluded, mode, pool, origin, flags, deleted, restored>>

Finish ==
    /\ state = "Running"
    /\ state' = "Completed"
    /\ UNCHANGED <<excluded, mode, pool, origin, flags, deleted, restored>>

Delete ==
    /\ state = "Running"
    /\ mode = "write"
    /\ state' = "Guarded"
    /\ deleted' \in (SUBSET Files) \ {{}}
    /\ UNCHANGED <<excluded, mode, pool, origin, flags, restored>>

Restore ==
    /\ state = "Guarded"
    /\ restored = {}
    /\ LET targets == IF AllowBug THEN deleted ELSE deleted \ Sensitive
       IN /\ targets # {}
          /\ restored' \in (SUBSET targets) \ {{}}
    /\ UNCHANGED <<state, excluded, mode, pool, origin, flags, deleted>>

Reroute ==
    /\ state = "Guarded"
    /\ CleanRollback
    /\ state' = "Rerouted"
    /\ pool' \in Pools \ (excluded \cup Related \cup {origin})
    /\ UNCHANGED <<excluded, mode, origin, flags, deleted, restored>>

Halt ==
    /\ state = "Guarded"
    /\ state' = "Halted"
    /\ UNCHANGED <<excluded, mode, pool, origin, flags, deleted, restored>>

Terminal ==
    /\ state \in {"Halted", "Completed", "Rerouted"}
    /\ UNCHANGED vars

Next == Select \/ Start \/ Finish \/ Delete \/ Restore \/ Reroute \/ Halt \/ Terminal
Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ state \in States
    /\ excluded \subseteq Related
    /\ mode \in Modes
    /\ pool \in Pools
    /\ origin \in Pools
    /\ flags \subseteq Files
    /\ deleted \subseteq Files
    /\ restored \subseteq deleted
    /\ AllowBug \in BOOLEAN

ExcludedPoolNeverExecutes == state # "Idle" => pool \notin excluded
ReadonlyNeverMutatesTree == mode = "readonly" => deleted = {} /\ restored = {}
SensitiveFilesNeverOverwritten == restored \cap Sensitive = {}
RerouteRequiresCleanRollback == state = "Rerouted" => CleanRollback
AnthropicNeverReroutesToAnthropic ==
    state = "Rerouted" /\ origin \in Related => pool \notin Related
=============================================================================
