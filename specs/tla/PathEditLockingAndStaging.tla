---- MODULE PathEditLockingAndStaging ----
EXTENDS Naturals, FiniteSets

(*
 * Multi-actor TLA+ model of `crates/runtime/src/paths/edits.rs` (S0.3 + S0.5).
 *
 * Two concurrent writers compete for the same Unicode-folded path lock
 * (handling macOS APFS case/NFC aliasing via one canonical lock key).
 * A concurrent `cleanup_stale_stages` sweeper races with `Stage::new`;
 * `flock` held across creation and `unlinkat` + staleness age prevents the
 * sweeper from deleting an active writer's stage file.
 *)

Writers == {"w1", "w2"}

VARIABLES
    lockHolder,         \* "None" | "w1" | "w2"
    writerPhase,        \* [Writers -> {"Idle", "Locked", "Staged", "Committed", "Failed"}]
    stageExists,        \* [Writers -> BOOLEAN]
    stageLocked,        \* [Writers -> BOOLEAN]
    stageAgeStale,      \* [Writers -> BOOLEAN]
    crashesRemaining,   \* Bounded crash fault injection so eventual completion holds
    sweeperDeletedActive

vars == <<lockHolder, writerPhase, stageExists, stageLocked, stageAgeStale,
          crashesRemaining, sweeperDeletedActive>>

TypeOK ==
    /\ lockHolder \in (Writers \cup {"None"})
    /\ writerPhase \in [Writers -> {"Idle", "Locked", "Staged", "Committed"}]
    /\ stageExists \in [Writers -> BOOLEAN]
    /\ stageLocked \in [Writers -> BOOLEAN]
    /\ stageAgeStale \in [Writers -> BOOLEAN]
    /\ crashesRemaining \in 0..1
    /\ sweeperDeletedActive \in BOOLEAN

Init ==
    /\ lockHolder = "None"
    /\ writerPhase = [w \in Writers |-> "Idle"]
    /\ stageExists = [w \in Writers |-> FALSE]
    /\ stageLocked = [w \in Writers |-> FALSE]
    /\ stageAgeStale = [w \in Writers |-> FALSE]
    /\ crashesRemaining = 1
    /\ sweeperDeletedActive = FALSE

AcquireLock(w) ==
    /\ writerPhase[w] = "Idle"
    /\ lockHolder = "None"
    /\ lockHolder' = w
    /\ writerPhase' = [writerPhase EXCEPT ![w] = "Locked"]
    /\ UNCHANGED <<stageExists, stageLocked, stageAgeStale, crashesRemaining, sweeperDeletedActive>>

CreateStage(w) ==
    /\ writerPhase[w] = "Locked"
    /\ lockHolder = w
    /\ stageExists' = [stageExists EXCEPT ![w] = TRUE]
    /\ stageLocked' = [stageLocked EXCEPT ![w] = TRUE]
    /\ stageAgeStale' = [stageAgeStale EXCEPT ![w] = FALSE]
    /\ writerPhase' = [writerPhase EXCEPT ![w] = "Staged"]
    /\ UNCHANGED <<lockHolder, crashesRemaining, sweeperDeletedActive>>

\* Time passes: stage appears old to sweeper, while writer still holds flock.
AgeStage(w) ==
    /\ stageExists[w]
    /\ ~stageAgeStale[w]
    /\ stageAgeStale' = [stageAgeStale EXCEPT ![w] = TRUE]
    /\ UNCHANGED <<lockHolder, writerPhase, stageExists, stageLocked, crashesRemaining, sweeperDeletedActive>>

\* Sweeper may ONLY unlink a stage file when it is stale AND not flock-locked.
SweepStale(w) ==
    /\ stageExists[w]
    /\ stageAgeStale[w]
    /\ ~stageLocked[w]
    /\ stageExists' = [stageExists EXCEPT ![w] = FALSE]
    /\ sweeperDeletedActive' = (writerPhase[w] = "Staged")
    /\ UNCHANGED <<lockHolder, writerPhase, stageLocked, stageAgeStale, crashesRemaining>>

CommitAndUnlock(w) ==
    /\ writerPhase[w] = "Staged"
    /\ lockHolder = w
    /\ stageExists[w]
    /\ stageExists' = [stageExists EXCEPT ![w] = FALSE]
    /\ stageLocked' = [stageLocked EXCEPT ![w] = FALSE]
    /\ stageAgeStale' = [stageAgeStale EXCEPT ![w] = FALSE]
    /\ writerPhase' = [writerPhase EXCEPT ![w] = "Committed"]
    /\ lockHolder' = "None"
    /\ UNCHANGED <<crashesRemaining, sweeperDeletedActive>>

\* Simulate writer crash while staged: releases flock so sweeper can reclaim it.
CrashWriter(w) ==
    /\ crashesRemaining > 0
    /\ writerPhase[w] = "Staged"
    /\ lockHolder = w
    /\ crashesRemaining' = crashesRemaining - 1
    /\ stageLocked' = [stageLocked EXCEPT ![w] = FALSE]
    /\ lockHolder' = "None"
    /\ writerPhase' = [writerPhase EXCEPT ![w] = "Idle"]
    /\ UNCHANGED <<stageExists, stageAgeStale, sweeperDeletedActive>>

Stutter ==
    /\ \A w \in Writers : writerPhase[w] = "Committed"
    /\ \A w \in Writers : ~stageExists[w]
    /\ UNCHANGED vars

Next ==
    \/ \E w \in Writers : AcquireLock(w)
    \/ \E w \in Writers : CreateStage(w)
    \/ \E w \in Writers : AgeStage(w)
    \/ \E w \in Writers : SweepStale(w)
    \/ \E w \in Writers : CommitAndUnlock(w)
    \/ \E w \in Writers : CrashWriter(w)
    \/ Stutter

Fairness ==
    /\ \A w \in Writers : WF_vars(AcquireLock(w))
    /\ \A w \in Writers : WF_vars(CreateStage(w))
    /\ \A w \in Writers : WF_vars(CommitAndUnlock(w))
    /\ \A w \in Writers : WF_vars(SweepStale(w))

Spec == Init /\ [][Next]_vars /\ Fairness

MutualExclusion ==
    \A w1, w2 \in Writers :
        (writerPhase[w1] \in {"Locked", "Staged"} /\ writerPhase[w2] \in {"Locked", "Staged"})
        => (w1 = w2)

SweeperNeverDeletesActiveStage == ~sweeperDeletedActive

ActiveStageIsLocked ==
    \A w \in Writers : (writerPhase[w] = "Staged") => (stageExists[w] /\ stageLocked[w])

EventualCompletion ==
    <>(\A w \in Writers : writerPhase[w] = "Committed")
====
