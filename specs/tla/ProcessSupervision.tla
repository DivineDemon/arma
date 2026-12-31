---- MODULE ProcessSupervision ----
EXTENDS Naturals, FiniteSets

(*
 * Formal state-machine model of `crates/runtime/src/subprocess.rs` (S0.4).
 *
 * Key S0.4 invariants modeled 1:1:
 *   - `treeKillEnabled` is an Init variable (both TRUE and FALSE checked!).
 *   - `waitid(WaitId::Pid(pid), NOHANG | EXITED | NOWAIT)` pins the leader PID/PGID
 *     until AFTER Phase 3 SIGKILL (`groupKillSent` is required before `Reap`).
 *   - `groupAlive` is cleared by `SendKillGroup` / `KillCall*`, NOT by `EscalateToKilling`.
 *   - Bounded reaper pool in `ProcessGroup::drop` keeps `guardAlive = TRUE` until
 *     `Reap` + stderr drain join complete.
 *   - `Fairness` is conjoined into `Spec`; liveness is non-vacuous
 *     `[] ((ownership # "Owned") => <> (phase \in {"Done", "DoneWithKillError"}))`.
 *)

CONSTANTS GraceMax

VARIABLES
    treeKillEnabled,
    phase,
    ownership,
    leaderAlive,
    leaderExited,
    leaderPidPinned,
    reaped,
    groupAlive,
    escapedAlive,
    groupTermSent,
    groupKillSent,
    treeTermSent,
    treeKillSent,
    killOutcome,
    graceRemaining,
    drainState,
    exitRecorded,
    guardAlive,
    dropReturned

GroupMembers == {2, 3}
Phases == {"Supervised", "DropQueued", "Terminating", "Killing", "Reaping", "Done", "DoneWithKillError"}
Ownerships == {"Owned", "TakenByTerminate", "TakenByDropReaper", "Reaped"}
KillOutcomes == {"Ok", "ESRCH", "PERM", "OtherError"}
DrainStates == {"Running", "Finished"}

KillFailed == killOutcome \in {"PERM", "OtherError"}

vars == <<treeKillEnabled, phase, ownership, leaderAlive, leaderExited, leaderPidPinned,
          reaped, groupAlive, escapedAlive, groupTermSent, groupKillSent, treeTermSent,
          treeKillSent, killOutcome, graceRemaining, drainState, exitRecorded,
          guardAlive, dropReturned>>

TypeOK ==
    /\ treeKillEnabled \in BOOLEAN
    /\ phase \in Phases
    /\ ownership \in Ownerships
    /\ leaderAlive \in BOOLEAN
    /\ leaderExited \in BOOLEAN
    /\ leaderPidPinned \in BOOLEAN
    /\ reaped \in BOOLEAN
    /\ groupAlive \subseteq GroupMembers
    /\ escapedAlive \in BOOLEAN
    /\ groupTermSent \in BOOLEAN
    /\ groupKillSent \in BOOLEAN
    /\ treeTermSent \in BOOLEAN
    /\ treeKillSent \in BOOLEAN
    /\ killOutcome \in KillOutcomes
    /\ graceRemaining \in 0..GraceMax
    /\ drainState \in DrainStates
    /\ exitRecorded \in BOOLEAN
    /\ guardAlive \in BOOLEAN
    /\ dropReturned \in BOOLEAN

Init ==
    /\ treeKillEnabled \in BOOLEAN
    /\ phase = "Supervised"
    /\ ownership = "Owned"
    /\ leaderAlive = TRUE
    /\ leaderExited = FALSE
    /\ leaderPidPinned = TRUE
    /\ reaped = FALSE
    /\ groupAlive = GroupMembers
    /\ escapedAlive = FALSE
    /\ groupTermSent = FALSE
    /\ groupKillSent = FALSE
    /\ treeTermSent = FALSE
    /\ treeKillSent = FALSE
    /\ killOutcome = "Ok"
    /\ graceRemaining = GraceMax
    /\ drainState = "Running"
    /\ exitRecorded = FALSE
    /\ guardAlive = TRUE
    /\ dropReturned = FALSE

EscapedSpawned ==
    /\ phase = "Supervised"
    /\ ~escapedAlive
    /\ escapedAlive' = TRUE
    /\ UNCHANGED <<treeKillEnabled, phase, ownership, leaderAlive, leaderExited, leaderPidPinned,
                   reaped, groupAlive, groupTermSent, groupKillSent, treeTermSent,
                   treeKillSent, killOutcome, graceRemaining, drainState, exitRecorded,
                   guardAlive, dropReturned>>

LeaderNaturalExit ==
    /\ phase \in {"Supervised", "Terminating"}
    /\ leaderAlive
    /\ leaderAlive' = FALSE
    /\ leaderExited' = TRUE
    \* waitid(NOWAIT) keeps leader zombie unreaped so PID/PGID remains pinned!
    /\ UNCHANGED <<treeKillEnabled, phase, ownership, leaderPidPinned, reaped, groupAlive,
                   escapedAlive, groupTermSent, groupKillSent, treeTermSent, treeKillSent,
                   killOutcome, graceRemaining, drainState, exitRecorded, guardAlive, dropReturned>>

TerminateExplicit ==
    /\ phase = "Supervised"
    /\ ownership = "Owned"
    /\ phase' = "Terminating"
    /\ ownership' = "TakenByTerminate"
    /\ UNCHANGED <<treeKillEnabled, leaderAlive, leaderExited, leaderPidPinned, reaped,
                   groupAlive, escapedAlive, groupTermSent, groupKillSent, treeTermSent,
                   treeKillSent, killOutcome, graceRemaining, drainState, exitRecorded,
                   guardAlive, dropReturned>>

DropDetached ==
    /\ phase = "Supervised"
    /\ ownership = "Owned"
    /\ phase' = "DropQueued"
    /\ ownership' = "TakenByDropReaper"
    /\ dropReturned' = TRUE
    \* Guard moves into bounded reaper job; stays TRUE!
    /\ UNCHANGED <<treeKillEnabled, leaderAlive, leaderExited, leaderPidPinned, reaped,
                   groupAlive, escapedAlive, groupTermSent, groupKillSent, treeTermSent,
                   treeKillSent, killOutcome, graceRemaining, drainState, exitRecorded,
                   guardAlive>>

ReaperStart ==
    /\ phase = "DropQueued"
    /\ phase' = "Terminating"
    /\ UNCHANGED <<treeKillEnabled, ownership, leaderAlive, leaderExited, leaderPidPinned,
                   reaped, groupAlive, escapedAlive, groupTermSent, groupKillSent, treeTermSent,
                   treeKillSent, killOutcome, graceRemaining, drainState, exitRecorded,
                   guardAlive, dropReturned>>

SendTermGroup(outcome) ==
    /\ phase = "Terminating"
    /\ ~groupTermSent
    /\ outcome \in KillOutcomes
    /\ groupTermSent' = TRUE
    /\ treeTermSent' = treeKillEnabled
    /\ killOutcome' = outcome
    /\ UNCHANGED <<treeKillEnabled, phase, ownership, leaderAlive, leaderExited, leaderPidPinned,
                   reaped, groupAlive, escapedAlive, groupKillSent, treeKillSent,
                   graceRemaining, drainState, exitRecorded, guardAlive, dropReturned>>

GraceTick ==
    /\ phase = "Terminating"
    /\ groupTermSent
    /\ graceRemaining > 0
    /\ ~leaderExited
    /\ graceRemaining' = graceRemaining - 1
    /\ UNCHANGED <<treeKillEnabled, phase, ownership, leaderAlive, leaderExited, leaderPidPinned,
                   reaped, groupAlive, escapedAlive, groupTermSent, groupKillSent, treeTermSent,
                   treeKillSent, killOutcome, drainState, exitRecorded, guardAlive, dropReturned>>

EscalateToKilling ==
    /\ phase = "Terminating"
    /\ groupTermSent
    /\ (graceRemaining = 0 \/ leaderExited)
    /\ phase' = "Killing"
    /\ UNCHANGED <<treeKillEnabled, ownership, leaderAlive, leaderExited, leaderPidPinned,
                   reaped, groupAlive, escapedAlive, groupTermSent, groupKillSent, treeTermSent,
                   treeKillSent, killOutcome, graceRemaining, drainState, exitRecorded,
                   guardAlive, dropReturned>>

SendKillGroup(outcome) ==
    /\ phase = "Killing"
    /\ ~groupKillSent
    /\ outcome \in KillOutcomes
    /\ groupKillSent' = TRUE
    /\ groupAlive' = {}
    /\ leaderAlive' = FALSE
    /\ leaderExited' = TRUE
    /\ treeKillSent' = treeKillEnabled
    /\ escapedAlive' = IF treeKillEnabled THEN FALSE ELSE escapedAlive
    /\ killOutcome' = IF KillFailed THEN killOutcome ELSE outcome
    /\ UNCHANGED <<treeKillEnabled, phase, ownership, leaderPidPinned, reaped,
                   groupTermSent, treeTermSent, graceRemaining, drainState, exitRecorded,
                   guardAlive, dropReturned>>

Reap ==
    /\ phase = "Killing"
    /\ groupKillSent
    /\ ~reaped
    /\ phase' = "Reaping"
    /\ reaped' = TRUE
    /\ leaderPidPinned' = FALSE
    /\ exitRecorded' = TRUE
    /\ ownership' = "Reaped"
    /\ drainState' = "Finished"
    /\ UNCHANGED <<treeKillEnabled, leaderAlive, leaderExited, groupAlive, escapedAlive,
                   groupTermSent, groupKillSent, treeTermSent, treeKillSent, killOutcome,
                   graceRemaining, guardAlive, dropReturned>>

FinishAndDropGuard ==
    /\ phase = "Reaping"
    /\ reaped
    /\ drainState = "Finished"
    /\ guardAlive' = FALSE
    /\ phase' = IF KillFailed THEN "DoneWithKillError" ELSE "Done"
    /\ UNCHANGED <<treeKillEnabled, ownership, leaderAlive, leaderExited, leaderPidPinned,
                   reaped, groupAlive, escapedAlive, groupTermSent, groupKillSent, treeTermSent,
                   treeKillSent, killOutcome, graceRemaining, drainState, exitRecorded,
                   dropReturned>>

TerminalStutter ==
    /\ phase \in {"Done", "DoneWithKillError"}
    /\ UNCHANGED vars

Next ==
    \/ EscapedSpawned
    \/ LeaderNaturalExit
    \/ TerminateExplicit
    \/ DropDetached
    \/ ReaperStart
    \/ \E o \in KillOutcomes : SendTermGroup(o)
    \/ GraceTick
    \/ EscalateToKilling
    \/ \E o \in KillOutcomes : SendKillGroup(o)
    \/ Reap
    \/ FinishAndDropGuard
    \/ TerminalStutter

Fairness ==
    /\ WF_vars(ReaperStart)
    /\ WF_vars(\E o \in KillOutcomes : SendTermGroup(o))
    /\ WF_vars(GraceTick)
    /\ WF_vars(EscalateToKilling)
    /\ WF_vars(\E o \in KillOutcomes : SendKillGroup(o))
    /\ WF_vars(Reap)
    /\ WF_vars(FinishAndDropGuard)

Spec == Init /\ [][Next]_vars /\ Fairness

ReapedExactlyOnce == reaped => exitRecorded
NoZombieAtTerminal == (phase \in {"Done", "DoneWithKillError"}) => reaped
NoOrphanedGroupAtTerminal == (phase \in {"Done", "DoneWithKillError"}) => (groupAlive = {})
LeaderPinnedUntilKill == (~reaped /\ ~groupKillSent) => leaderPidPinned
ReapRequiresGroupKill == reaped => groupKillSent
KillEscalationOrder == (groupKillSent => groupTermSent) /\ (phase = "Killing" => groupTermSent)
GuardOutlivesProcess == (~reaped) => guardAlive
DropIsNonBlocking == (phase = "DropQueued") => (dropReturned /\ ~reaped /\ guardAlive)
TreeKillPreventsEscapedOrphan ==
    (treeKillEnabled /\ phase \in {"Done", "DoneWithKillError"}) => ~escapedAlive
DrainBoundedAndFinishes ==
    (phase \in {"Reaping", "Done", "DoneWithKillError"}) => (drainState = "Finished")

TerminationEventuallyCompletes ==
    []((ownership # "Owned") => <>(phase \in {"Done", "DoneWithKillError"}))
====
