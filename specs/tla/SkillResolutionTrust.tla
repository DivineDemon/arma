---- MODULE SkillResolutionTrust ----
EXTENDS Naturals, FiniteSets

(*
 * Multi-step TLA+ model of `crates/intelligence/src/skill_{index,resolve,compose}.rs` (S0.7).
 *
 * Models:
 *   - `SkillMetadataIndex::reconcile` enforcing `SkillTrustReport` (evicts untrusted/duplicate).
 *   - Case-insensitive `forbid_roles` & fail-closed missing-dependency closure pruning.
 *   - `disable-model-invocation` blocking automatic selection.
 *   - `FilesystemBodyLoader` TOCTOU re-hash before returning body text.
 *)

VARIABLES
    hasDuplicate,
    trustStatus,        \* "Trusted" | "Quarantined" | "Denied"
    roleForbidden,
    missingDep,
    modelDisabled,
    includeDisabled,
    diskClean,
    phase,              \* "Indexed" | "Reconciled" | "Loaded" | "Rejected"
    inIndex,
    bodyLoaded,
    sentToModel

vars == <<hasDuplicate, trustStatus, roleForbidden, missingDep, modelDisabled,
          includeDisabled, diskClean, phase, inIndex, bodyLoaded, sentToModel>>

TypeOK ==
    /\ hasDuplicate \in BOOLEAN
    /\ trustStatus \in {"Trusted", "Quarantined", "Denied"}
    /\ roleForbidden \in BOOLEAN
    /\ missingDep \in BOOLEAN
    /\ modelDisabled \in BOOLEAN
    /\ includeDisabled \in BOOLEAN
    /\ diskClean \in BOOLEAN
    /\ phase \in {"Indexed", "Reconciled", "Loaded", "Rejected"}
    /\ inIndex \in BOOLEAN
    /\ bodyLoaded \in BOOLEAN
    /\ sentToModel \in BOOLEAN

Init ==
    /\ hasDuplicate \in BOOLEAN
    /\ trustStatus \in {"Trusted", "Quarantined", "Denied"}
    /\ roleForbidden \in BOOLEAN
    /\ missingDep \in BOOLEAN
    /\ modelDisabled \in BOOLEAN
    /\ includeDisabled \in BOOLEAN
    /\ diskClean = TRUE
    /\ phase = "Indexed"
    /\ inIndex = TRUE
    /\ bodyLoaded = FALSE
    /\ sentToModel = FALSE

Reconcile ==
    /\ phase = "Indexed"
    /\ inIndex' = (~hasDuplicate /\ trustStatus = "Trusted")
    /\ phase' = IF (~hasDuplicate /\ trustStatus = "Trusted") THEN "Reconciled" ELSE "Rejected"
    /\ UNCHANGED <<hasDuplicate, trustStatus, roleForbidden, missingDep, modelDisabled,
                   includeDisabled, diskClean, bodyLoaded, sentToModel>>

TamperDisk ==
    /\ phase = "Reconciled"
    /\ diskClean
    /\ diskClean' = FALSE
    /\ UNCHANGED <<hasDuplicate, trustStatus, roleForbidden, missingDep, modelDisabled,
                   includeDisabled, phase, inIndex, bodyLoaded, sentToModel>>

ComposeAndLoad ==
    /\ phase = "Reconciled"
    /\ IF /\ inIndex
          /\ ~roleForbidden
          /\ ~missingDep
          /\ (~modelDisabled \/ includeDisabled)
          /\ diskClean
       THEN /\ bodyLoaded' = TRUE
            /\ sentToModel' = ~modelDisabled
            /\ phase' = "Loaded"
       ELSE /\ bodyLoaded' = FALSE
            /\ sentToModel' = FALSE
            /\ phase' = "Rejected"
    /\ UNCHANGED <<hasDuplicate, trustStatus, roleForbidden, missingDep, modelDisabled,
                   includeDisabled, diskClean, inIndex>>

Stutter ==
    /\ phase \in {"Loaded", "Rejected"}
    /\ UNCHANGED vars

Next ==
    \/ Reconcile
    \/ TamperDisk
    \/ ComposeAndLoad
    \/ Stutter

Fairness ==
    /\ WF_vars(Reconcile)
    /\ WF_vars(ComposeAndLoad)

Spec == Init /\ [][Next]_vars /\ Fairness

NoUntrustedInIndexAfterReconcile ==
    (phase \in {"Reconciled", "Loaded"} /\ inIndex) => (~hasDuplicate /\ trustStatus = "Trusted")
NoUnsafeBodyLoad ==
    bodyLoaded => (~hasDuplicate /\ trustStatus = "Trusted" /\ ~roleForbidden /\ ~missingDep /\ diskClean)
ModelDisabledNeverSent == sentToModel => ~modelDisabled

EventuallyResolved == [](phase = "Indexed" => <>(phase \in {"Loaded", "Rejected"}))
====
