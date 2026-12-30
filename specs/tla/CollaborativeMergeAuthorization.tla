---- MODULE CollaborativeMergeAuthorization ----
EXTENDS Naturals, FiniteSets

\* Exhaustive safety model for Todo 1.14 collaborative_merge submit/finalize.
\*
\* Models CollaborativeMerge::submit:
\*  - Only a worker with AgentCapability::Act (write capability), owning the
\*    unit slot, and presenting the coordinator's active session may submit.
\*  - Read-only capability is rejected.
\*  - Wrong owner and stale/closed session are rejected.
\*  - Stale base, duplicate path, and unfinished/already-completed units reject
\*    the whole batch without mutating staged files or completing the unit.
\*  - Empty batches complete a unit without changing staged files.
\*  - finalize requires a completed unit (no unfinished merge).
\*
\* Negative/attack paths are capability="Read", ownsSlot=FALSE,
\* sessionMatch=FALSE, patchBatch in {"StaleBase","DuplicatePath"}, and
\* initUnitState="Completed".  Against the old buggy submit (which required
\* AgentCapability::Read at line 113) OnlyActOwnerActiveSessionCompletes and
\* ReadCapabilityNeverCompletes would fail: a Read lease could complete a unit.

Capabilities == {"Read", "Act"}
PatchBatches == {"Empty", "Valid", "StaleBase", "DuplicatePath"}
UnitStates == {"Ready", "Completed"}

VARIABLES
    capability,
    ownsSlot,
    sessionMatch,
    initUnitState,
    unitState,
    patchBatch,
    initStaged,
    staged,
    phase,              \* "Init" | "Submitted" | "Rejected" | "Finalized"
    outcome,
    finalized

vars == <<
    capability, ownsSlot, sessionMatch, initUnitState, unitState,
    patchBatch, initStaged, staged, phase, outcome, finalized
>>

Init ==
    /\ capability \in Capabilities
    /\ ownsSlot \in BOOLEAN
    /\ sessionMatch \in BOOLEAN
    /\ initUnitState \in UnitStates
    /\ unitState = initUnitState
    /\ patchBatch \in PatchBatches
    /\ initStaged = {}
    /\ staged = {}
    /\ phase = "Init"
    /\ outcome = "Pending"
    /\ finalized = FALSE

Submit ==
    /\ phase = "Init"
    /\ UNCHANGED <<capability, ownsSlot, sessionMatch, initUnitState,
                    patchBatch, initStaged>>
    /\ LET eligible ==
            (sessionMatch /\ capability = "Act" /\ ownsSlot /\ unitState = "Ready")
           validBatch == patchBatch \in {"Empty", "Valid"}
       IN /\ IF ~eligible
             THEN /\ phase' = "Rejected"
                  /\ outcome' =
                       CASE ~sessionMatch -> "ScopeMismatch"
                       [] capability # "Act" -> "CapabilityDenied"
                       [] ~ownsSlot -> "WrongWorker"
                       [] OTHER -> "UnitNotReady"
                  /\ unitState' = unitState
                  /\ staged' = staged
             ELSE IF ~validBatch
             THEN /\ phase' = "Rejected"
                  /\ outcome' =
                       IF patchBatch = "DuplicatePath"
                       THEN "DuplicatePath"
                       ELSE "StaleBase"
                  /\ unitState' = unitState
                  /\ staged' = staged
             ELSE /\ phase' = "Submitted"
                  /\ outcome' = "Submitted"
                  /\ unitState' = "Completed"
                  /\ staged' = IF patchBatch = "Valid" THEN {"a"} ELSE {}
          /\ finalized' = FALSE

\* Early finalize before any submit: must reject an unfinished unit.
FinalizeEarly ==
    /\ phase = "Init"
    /\ finalized' = FALSE
    /\ outcome' = "Unfinished"
    /\ phase' = "Rejected"
    /\ UNCHANGED <<capability, ownsSlot, sessionMatch, initUnitState, unitState,
                    patchBatch, initStaged, staged>>

Finalize ==
    /\ phase = "Submitted"
    /\ IF unitState = "Completed"
       THEN /\ phase' = "Finalized"
            /\ finalized' = TRUE
            /\ UNCHANGED <<outcome>>
       ELSE /\ phase' = "Rejected"
            /\ finalized' = FALSE
            /\ outcome' = "Unfinished"
    /\ UNCHANGED <<capability, ownsSlot, sessionMatch, initUnitState, unitState,
                    patchBatch, initStaged, staged>>

Done ==
    /\ phase \in {"Rejected", "Finalized"}
    /\ UNCHANGED vars

Next ==
    \/ Submit
    \/ FinalizeEarly
    \/ Finalize
    \/ Done

Spec == Init /\ [][Next]_vars

\* ======================= SAFETY INVARIANTS =======================

\* 1. Only Act + slot owner + active session can complete/submit a unit.
OnlyActOwnerActiveSessionCompletes ==
    (phase = "Submitted") =>
        /\ capability = "Act"
        /\ ownsSlot
        /\ sessionMatch
        /\ unitState = "Completed"
        /\ patchBatch \in {"Empty", "Valid"}
        /\ ~finalized

\* 2. Read-only capability never submits/completes or mutates staged files.
ReadCapabilityNeverCompletes ==
    (capability = "Read") =>
        (/\ phase # "Submitted"
         /\ phase # "Finalized"
         /\ ~finalized
         /\ staged = initStaged
         /\ outcome # "Submitted")

\* 3. Wrong slot owner never submits/completes or mutates staged files.
WrongOwnerNeverCompletes ==
    (capability = "Act" /\ ~ownsSlot) =>
        (phase # "Submitted" /\ phase # "Finalized" /\ ~finalized /\ staged = initStaged)

\* 4. Stale session is rejected and cannot complete/mutate anything.
StaleSessionRejected ==
    (~sessionMatch) =>
        (phase # "Submitted" /\ phase # "Finalized" /\ ~finalized /\ staged = initStaged)

\* 5. Stale base and duplicate path reject the entire batch atomically.
StaleBasePreservesState ==
    (patchBatch = "StaleBase") =>
        (/\ phase # "Submitted"
         /\ phase # "Finalized"
         /\ ~finalized
         /\ staged = initStaged
         /\ unitState = initUnitState)

DuplicatePathPreservesState ==
    (patchBatch = "DuplicatePath") =>
        (/\ phase # "Submitted"
         /\ phase # "Finalized"
         /\ ~finalized
         /\ staged = initStaged
         /\ unitState = initUnitState)

\* 6. Any rejected submit leaves both staged files and unit state unchanged.
RejectedNoMutation ==
    (phase = "Rejected") =>
        (staged = initStaged /\ unitState = initUnitState /\ ~finalized)

\* 7. Accepted valid/empty batches complete the unit; valid patches apply.
AcceptedValidAppliesPatch ==
    (phase = "Submitted" /\ patchBatch = "Valid") => (unitState = "Completed" /\ staged = {"a"})

AcceptedEmptyCompletesWithoutMutation ==
    (phase = "Submitted" /\ patchBatch = "Empty") =>
        (unitState = "Completed" /\ staged = initStaged)

\* 8. finalize never succeeds with an unfinished unit.
FinalizeRequiresCompletedUnit ==
    finalized => (phase = "Finalized" /\ unitState = "Completed")

====
