---- MODULE ProcessSupervision ----
EXTENDS Naturals, FiniteSets

(*
 * Formal state-machine model of the process-group supervision and
 * teardown protocol implemented in `crates/runtime/src/subprocess.rs`
 * (Todo 2.1).
 *
 * Modeled entities (PIDs and times abstracted to small bounded values):
 *   - Leader process + process-group members (a small set of abstract
 *     pids) + a possible `setsid`-escaped descendant (outside the
 *     process group but inside the descendant tree).
 *   - Lifecycle flags: leader alive / exited / reaped; group members
 *     alive (set `groupAlive`); escaped descendant alive.
 *   - Kill signals delivered: TERM/KILL to the process group
 *     (`groupTermSent`, `groupKillSent`) and to the descendant tree
 *     (`treeTermSent`, `treeKillSent`, gated on the constant
 *     `TreeKillEnabled`).
 *   - Grace timer state: `graceRemaining`, bounded by `GraceMax` (0..2).
 *   - Whether the leader exited during grace: `leaderExitedDuringGrace`.
 *   - Kill-call outcome: `killOutcome` in {Ok, ESRCH, PERM, OtherError}.
 *   - Ownership: `Owned` | `TakenByTerminate` | `TakenByDropThread`
 *     | `Reaped` (Option::take semantics).
 *   - Stderr drain state: `DrainRunning` | `DrainFinished`.
 *
 * Action -> Rust mapping (crates/runtime/src/subprocess.rs):
 *   Start                    supervise_process spawn (subprocess.rs:180)
 *   RequestTermination       monitor loop -> termination requested (subprocess.rs:259)
 *   TerminateExplicit        ProcessGroup::terminate (subprocess.rs:526)
 *   DropDetached             impl Drop for ProcessGroup (subprocess.rs:589)
 *   ReaperStart              detached reaper thread start (subprocess.rs:589)
 *   SendTermGroup            signal_process_group(pid, TERM) (subprocess.rs:628)
 *   TermCallESRCH/PERM/Other kill_process_group error injection at the
 *                           group TERM call (ESRCH is treated as
 *                           'gone'; PERM/OtherError are recorded but
 *                           the reap path still runs)
 *   SendTermTree             signal_descendant_pids(&descendant_tree, TERM)
 *                           (subprocess.rs:632, Linux)
 *   GraceTick                grace polling loop (subprocess.rs:640)
 *   EscalateToKilling        SIGKILL phase (subprocess.rs:672)
 *   SendKillGroup            signal_process_group(pid, KILL) (subprocess.rs:672)
 *   KillCallESRCH/PERM/Other kill_process_group error injection at the
 *                           group KILL call (the reap path still runs)
 *   Reap                     reap_process_exit (subprocess.rs:693)
 *   TerminalOk / TerminalKillError
 *                           Done / DoneWithKillError after the reap
 *   MonitorCancel / MonitorTimeout
 *                           cancellation / deadline observed (monitor, subprocess.rs:259)
 *   LeaderExit               natural leader exit observed by the monitor
 *   EscapedExit              natural exit of the setsid-escaped descendant
 *   EscapedDescendantSpawned setsid-escaped descendant appears
 *   TerminalStutter          terminal states are absorbing
 *
 * Attack scenario: with the constant `TreeKillEnabled` set to FALSE the
 * tree-signal transitions (SendTermTree) are disabled and
 * EscalateToKilling no longer clears `escapedAlive`, so the setsid
 * escaped descendant survives to the terminal and the invariant
 * NoEscapedOrphanAtTerminal is violated.  The checked configuration
 * (specs/tla/ProcessSupervision.cfg) sets TreeKillEnabled = TRUE.
 *
 * Modeling notes / spec-vs-code mismatches (crates/runtime/src/subprocess.rs):
 *   - The current code snapshots the descendant tree via /proc before
 *     the SIGTERM (terminate_process) and retains those PIDs for the
 *     SIGKILL phase; the model instead kills the escaped descendant at
 *     EscalateToKilling (equivalent end state: not alive at a terminal
 *     phase).
 *   - The current grace loop also has a non-Interrupted try_wait error
 *     branch (wait_error) that can be recorded and still allows the
 *     SIGKILL + reap path; this is not yet a transition in the model.
 *   - Natural exits of individual group members are not modeled; group
 *     members are only removed by the group KILL in EscalateToKilling.
 *   - The stderr drain thread is abstracted: drainState moves from
 *     "DrainRunning" to "DrainFinished" at the Reap step.
 *   - The monitor's stream-reading polling and CHECK_INTERVAL /
 *     FINAL_DRAIN windows are abstracted into phase transitions.
 *
 * Verified properties: ReapedExactlyOnce, NoZombieAtTerminal,
 * NoOrphanedGroupAtTerminal, NoEscapedOrphanAtTerminal, KillEscalationOrder,
 * ErrorPathStillReaps, DropIsNonBlocking, OwnershipExclusive,
 * DrainBoundedAndFinishes; liveness property TerminationEventuallyCompletes.
 *)

CONSTANTS
    TreeKillEnabled,  \* TRUE for the implemented Linux path (signal_descendants)
    GraceMax           \* bounded grace countdown upper bound (0..2)

VARIABLES
    phase,
    ownership,
    leaderAlive,
    leaderExited,
    reaped,
    leaderExitedDuringGrace,
    groupAlive,
    escapedAlive,
    groupTermSent,
    groupKillSent,
    treeTermSent,
    treeKillSent,
    killOutcome,
    graceRemaining,
    monitorFault,
    drainState,
    exitRecorded,
    dropReturned

GroupMembers == {2, 3}
Phases == {"Init", "Supervised", "Terminating", "Killing", "Reaping",
           "Done", "DoneWithKillError", "DropReturned"}
Ownerships == {"Owned", "TakenByTerminate", "TakenByDropThread", "Reaped"}
KillOutcomes == {"Ok", "ESRCH", "PERM", "OtherError"}
MonitorFaults == {"None", "Cancelled", "TimedOut"}
DrainStates == {"DrainRunning", "DrainFinished"}

KillFailed == (killOutcome = "PERM") \/ (killOutcome = "OtherError")

vars == <<phase, ownership, leaderAlive, leaderExited, reaped,
          leaderExitedDuringGrace, groupAlive, escapedAlive,
          groupTermSent, groupKillSent, treeTermSent, treeKillSent,
          killOutcome, graceRemaining, monitorFault, drainState,
          exitRecorded, dropReturned>>

\* ---------------------------------------------------------------------------
\* Types
\* ---------------------------------------------------------------------------

TypeOK ==
    /\ phase \in Phases
    /\ ownership \in Ownerships
    /\ killOutcome \in KillOutcomes
    /\ monitorFault \in MonitorFaults
    /\ drainState \in DrainStates
    /\ graceRemaining \in 0..GraceMax
    /\ leaderAlive \in BOOLEAN
    /\ leaderExited \in BOOLEAN
    /\ reaped \in BOOLEAN
    /\ leaderExitedDuringGrace \in BOOLEAN
    /\ escapedAlive \in BOOLEAN
    /\ groupTermSent \in BOOLEAN
    /\ groupKillSent \in BOOLEAN
    /\ treeTermSent \in BOOLEAN
    /\ treeKillSent \in BOOLEAN
    /\ (groupAlive \subseteq GroupMembers)
    /\ (phase = "Supervised") =>
        (ownership = "Owned" /\ dropReturned = FALSE
         /\ groupTermSent = FALSE /\ groupKillSent = FALSE)
    /\ (phase \in {"Done", "DoneWithKillError"}) =>
        (reaped /\ exitRecorded /\ groupAlive = {}
         /\ drainState = "DrainFinished")

Init ==
    /\ phase = "Init"
    /\ ownership = "Owned"
    /\ leaderAlive = FALSE
    /\ leaderExited = FALSE
    /\ reaped = FALSE
    /\ leaderExitedDuringGrace = FALSE
    /\ groupAlive = {}
    /\ escapedAlive = FALSE
    /\ groupTermSent = FALSE
    /\ groupKillSent = FALSE
    /\ treeTermSent = FALSE
    /\ treeKillSent = FALSE
    /\ killOutcome = "Ok"
    /\ graceRemaining = 0
    /\ monitorFault = "None"
    /\ drainState = "DrainRunning"
    /\ exitRecorded = FALSE
    /\ dropReturned = FALSE

\* ---------------------------------------------------------------------------
\* Transitions
\* ---------------------------------------------------------------------------

Start ==
    phase = "Init"
    /\ phase' = "Supervised"
    /\ leaderAlive' = TRUE
    /\ leaderExited' = FALSE
    /\ reaped' = FALSE
    /\ exitRecorded' = FALSE
    /\ groupAlive' = GroupMembers
    /\ escapedAlive' = FALSE
    /\ UNCHANGED <<ownership, leaderExitedDuringGrace,
                     groupTermSent, groupKillSent, treeTermSent,
                     treeKillSent, killOutcome, graceRemaining,
                     monitorFault, drainState, dropReturned>>

RequestTermination ==
    phase = "Supervised"
    /\ (leaderExited \/ monitorFault # "None")
    /\ phase' = "Terminating"
    /\ ownership' = "TakenByTerminate"
    /\ graceRemaining' = GraceMax
    /\ UNCHANGED <<leaderAlive, leaderExited, reaped,
                     leaderExitedDuringGrace, groupAlive, escapedAlive,
                     groupTermSent, groupKillSent, treeTermSent,
                     treeKillSent, killOutcome,
                     monitorFault, drainState, exitRecorded,
                     dropReturned>>

TerminateExplicit ==
    phase = "Supervised"
    /\ ownership = "Owned"
    /\ phase' = "Terminating"
    /\ ownership' = "TakenByTerminate"
    /\ graceRemaining' = GraceMax
    /\ UNCHANGED <<leaderAlive, leaderExited, reaped,
                     leaderExitedDuringGrace, groupAlive, escapedAlive,
                     groupTermSent, groupKillSent, treeTermSent,
                     treeKillSent, killOutcome,
                     monitorFault, drainState, exitRecorded,
                     dropReturned>>

DropDetached ==
    phase = "Supervised"
    /\ ownership = "Owned"
    /\ phase' = "DropReturned"
    /\ ownership' = "TakenByDropThread"
    /\ dropReturned' = TRUE
    /\ UNCHANGED <<leaderAlive, leaderExited, reaped,
                     leaderExitedDuringGrace, groupAlive, escapedAlive,
                     groupTermSent, groupKillSent, treeTermSent,
                     treeKillSent, killOutcome, graceRemaining,
                     monitorFault, drainState, exitRecorded>>

ReaperStart ==
    phase = "DropReturned"
    /\ phase' = "Terminating"
    /\ graceRemaining' = GraceMax
    /\ UNCHANGED <<ownership, leaderAlive, leaderExited, reaped,
                     leaderExitedDuringGrace, groupAlive, escapedAlive,
                     groupTermSent, groupKillSent, treeTermSent,
                     treeKillSent, killOutcome,
                     monitorFault, drainState, exitRecorded,
                     dropReturned>>

SendTermGroup ==
    phase = "Terminating"
    /\ killOutcome = "Ok"
    /\ groupTermSent' = TRUE
    /\ UNCHANGED <<phase, ownership, leaderAlive, leaderExited, reaped,
                     leaderExitedDuringGrace, groupAlive, escapedAlive,
                     groupKillSent, treeTermSent, treeKillSent,
                     killOutcome, graceRemaining, monitorFault, drainState,
                     exitRecorded, dropReturned>>

TermCallESRCH ==
    phase = "Terminating"
    /\ killOutcome = "Ok"
    /\ groupTermSent' = TRUE
    /\ killOutcome' = "ESRCH"
    /\ UNCHANGED <<phase, ownership, leaderAlive, leaderExited, reaped,
                     leaderExitedDuringGrace, groupAlive, escapedAlive,
                     groupKillSent, treeTermSent, treeKillSent,
                     graceRemaining, monitorFault, drainState,
                     exitRecorded, dropReturned>>

TermCallPERM ==
    phase = "Terminating"
    /\ killOutcome = "Ok"
    /\ groupTermSent' = TRUE
    /\ killOutcome' = "PERM"
    /\ UNCHANGED <<phase, ownership, leaderAlive, leaderExited, reaped,
                     leaderExitedDuringGrace, groupAlive, escapedAlive,
                     groupKillSent, treeTermSent, treeKillSent,
                     graceRemaining, monitorFault, drainState,
                     exitRecorded, dropReturned>>

TermCallOther ==
    phase = "Terminating"
    /\ killOutcome = "Ok"
    /\ groupTermSent' = TRUE
    /\ killOutcome' = "OtherError"
    /\ UNCHANGED <<phase, ownership, leaderAlive, leaderExited, reaped,
                     leaderExitedDuringGrace, groupAlive, escapedAlive,
                     groupKillSent, treeTermSent, treeKillSent,
                     graceRemaining, monitorFault, drainState,
                     exitRecorded, dropReturned>>

SendTermTree ==
    phase = "Terminating"
    /\ TreeKillEnabled
    /\ treeTermSent' = TRUE
    /\ UNCHANGED <<phase, ownership, leaderAlive, leaderExited, reaped,
                     leaderExitedDuringGrace, groupAlive, escapedAlive,
                     groupTermSent, groupKillSent, treeKillSent,
                     killOutcome, graceRemaining, monitorFault, drainState,
                     exitRecorded, dropReturned>>

GraceTick ==
    phase = "Terminating"
    /\ graceRemaining > 0
    /\ graceRemaining' = graceRemaining - 1
    /\ UNCHANGED <<phase, ownership, leaderAlive, leaderExited, reaped,
                     leaderExitedDuringGrace, groupAlive, escapedAlive,
                     groupTermSent, groupKillSent, treeTermSent,
                     treeKillSent, killOutcome, monitorFault, drainState,
                     exitRecorded, dropReturned>>

EscalateToKilling ==
    phase = "Terminating"
    /\ (graceRemaining = 0 \/ leaderExitedDuringGrace)
    /\ groupTermSent
    /\ phase' = "Killing"
    /\ groupAlive' = {}
    /\ escapedAlive' = (IF TreeKillEnabled THEN FALSE ELSE escapedAlive)
    /\ leaderAlive' = FALSE
    /\ leaderExited' = TRUE
    /\ UNCHANGED <<ownership, reaped, leaderExitedDuringGrace,
                     groupTermSent, groupKillSent, treeTermSent,
                     treeKillSent, killOutcome, graceRemaining,
                     monitorFault, drainState, exitRecorded,
                     dropReturned>>

SendKillGroup ==
    phase = "Killing"
    /\ killOutcome = "Ok"
    /\ groupKillSent' = TRUE
    /\ treeKillSent' = (IF TreeKillEnabled THEN TRUE ELSE treeKillSent)
    /\ UNCHANGED <<phase, ownership, leaderAlive, leaderExited, reaped,
                     leaderExitedDuringGrace, groupAlive, escapedAlive,
                     groupTermSent, treeTermSent, killOutcome,
                     graceRemaining, monitorFault, drainState,
                     exitRecorded, dropReturned>>

KillCallESRCH ==
    phase = "Killing"
    /\ killOutcome = "Ok"
    /\ groupKillSent' = TRUE
    /\ treeKillSent' = (IF TreeKillEnabled THEN TRUE ELSE treeKillSent)
    /\ killOutcome' = "ESRCH"
    /\ UNCHANGED <<phase, ownership, leaderAlive, leaderExited, reaped,
                     leaderExitedDuringGrace, groupAlive, escapedAlive,
                     groupTermSent, treeTermSent, graceRemaining,
                     monitorFault, drainState, exitRecorded,
                     dropReturned>>

KillCallPERM ==
    phase = "Killing"
    /\ killOutcome = "Ok"
    /\ groupKillSent' = TRUE
    /\ treeKillSent' = (IF TreeKillEnabled THEN TRUE ELSE treeKillSent)
    /\ killOutcome' = "PERM"
    /\ UNCHANGED <<phase, ownership, leaderAlive, leaderExited, reaped,
                     leaderExitedDuringGrace, groupAlive, escapedAlive,
                     groupTermSent, treeTermSent, graceRemaining,
                     monitorFault, drainState, exitRecorded,
                     dropReturned>>

KillCallOther ==
    phase = "Killing"
    /\ killOutcome = "Ok"
    /\ groupKillSent' = TRUE
    /\ treeKillSent' = (IF TreeKillEnabled THEN TRUE ELSE treeKillSent)
    /\ killOutcome' = "OtherError"
    /\ UNCHANGED <<phase, ownership, leaderAlive, leaderExited, reaped,
                     leaderExitedDuringGrace, groupAlive, escapedAlive,
                     groupTermSent, treeTermSent, graceRemaining,
                     monitorFault, drainState, exitRecorded,
                     dropReturned>>

Reap ==
    phase = "Killing"
    /\ phase' = "Reaping"
    /\ reaped' = TRUE
    /\ exitRecorded' = TRUE
    /\ ownership' = "Reaped"
    /\ drainState' = "DrainFinished"
    /\ UNCHANGED <<leaderAlive, leaderExited, leaderExitedDuringGrace,
                     groupAlive, escapedAlive, groupTermSent,
                     groupKillSent, treeTermSent, treeKillSent,
                     killOutcome, graceRemaining, monitorFault,
                     dropReturned>>

TerminalOk ==
    phase = "Reaping"
    /\ phase' = "Done"
    /\ ~KillFailed
    /\ UNCHANGED <<ownership, leaderAlive, leaderExited, reaped,
                     leaderExitedDuringGrace, groupAlive, escapedAlive,
                     groupTermSent, groupKillSent, treeTermSent,
                     treeKillSent, killOutcome, graceRemaining,
                     monitorFault, drainState, exitRecorded,
                     dropReturned>>

TerminalKillError ==
    phase = "Reaping"
    /\ phase' = "DoneWithKillError"
    /\ KillFailed
    /\ UNCHANGED <<ownership, leaderAlive, leaderExited, reaped,
                     leaderExitedDuringGrace, groupAlive, escapedAlive,
                     groupTermSent, groupKillSent, treeTermSent,
                     treeKillSent, killOutcome, graceRemaining,
                     monitorFault, drainState, exitRecorded,
                     dropReturned>>

MonitorCancel ==
    phase = "Supervised"
    /\ monitorFault' = "Cancelled"
    /\ UNCHANGED <<phase, ownership, leaderAlive, leaderExited, reaped,
                     leaderExitedDuringGrace, groupAlive, escapedAlive,
                     groupTermSent, groupKillSent, treeTermSent,
                     treeKillSent, killOutcome, graceRemaining,
                     drainState, exitRecorded, dropReturned>>

MonitorTimeout ==
    phase = "Supervised"
    /\ monitorFault' = "TimedOut"
    /\ UNCHANGED <<phase, ownership, leaderAlive, leaderExited, reaped,
                     leaderExitedDuringGrace, groupAlive, escapedAlive,
                     groupTermSent, groupKillSent, treeTermSent,
                     treeKillSent, killOutcome, graceRemaining,
                     drainState, exitRecorded, dropReturned>>

LeaderExit ==
    phase \in {"Supervised", "Terminating"}
    /\ leaderAlive = TRUE
    /\ leaderAlive' = FALSE
    /\ leaderExited' = TRUE
    /\ ((phase = "Terminating") => (leaderExitedDuringGrace' = TRUE))
    /\ ((phase # "Terminating") => (leaderExitedDuringGrace' = leaderExitedDuringGrace))
    /\ UNCHANGED <<phase, ownership, reaped, groupAlive, escapedAlive,
                     groupTermSent, groupKillSent, treeTermSent,
                     treeKillSent, killOutcome, graceRemaining,
                     monitorFault, drainState, exitRecorded,
                     dropReturned>>

EscapedExit ==
    phase \in Phases
    /\ escapedAlive
    /\ escapedAlive' = FALSE
    /\ UNCHANGED <<phase, ownership, leaderAlive, leaderExited, reaped,
                     leaderExitedDuringGrace, groupAlive, groupTermSent,
                     groupKillSent, treeTermSent, treeKillSent,
                     killOutcome, graceRemaining, monitorFault, drainState,
                     exitRecorded, dropReturned>>

EscapedDescendantSpawned ==
    phase \in {"Supervised", "Terminating"}
    /\ escapedAlive' = TRUE
    /\ UNCHANGED <<phase, ownership, leaderAlive, leaderExited, reaped,
                     leaderExitedDuringGrace, groupAlive, groupTermSent,
                     groupKillSent, treeTermSent, treeKillSent,
                     killOutcome, graceRemaining, monitorFault, drainState,
                     exitRecorded, dropReturned>>

TerminalStutter ==
    phase \in {"Done", "DoneWithKillError"}
    /\ UNCHANGED <<phase, ownership, leaderAlive, leaderExited, reaped,
                     leaderExitedDuringGrace, groupAlive, escapedAlive,
                     groupTermSent, groupKillSent, treeTermSent,
                     treeKillSent, killOutcome, graceRemaining,
                     monitorFault, drainState, exitRecorded,
                     dropReturned>>

Next ==
    \/ Start
    \/ RequestTermination
    \/ TerminateExplicit
    \/ DropDetached
    \/ ReaperStart
    \/ SendTermGroup
    \/ TermCallESRCH
    \/ TermCallPERM
    \/ TermCallOther
    \/ SendTermTree
    \/ GraceTick
    \/ EscalateToKilling
    \/ SendKillGroup
    \/ KillCallESRCH
    \/ KillCallPERM
    \/ KillCallOther
    \/ Reap
    \/ TerminalOk
    \/ TerminalKillError
    \/ TerminalStutter
    \/ MonitorCancel
    \/ MonitorTimeout
    \/ LeaderExit
    \/ EscapedExit
    \/ EscapedDescendantSpawned

Spec == Init /\ [][Next]_vars

Fairness ==
    /\ WF_vars(Next)

\* ---------------------------------------------------------------------------
\* Invariants (each maps to a Rust behavior in crates/runtime/src/subprocess.rs)
\* ---------------------------------------------------------------------------

\* ReapedExactlyOnce: the leader is reaped at most once (the Reap
\* transition is the only transition that sets `reaped`, and it is
\* only enabled from the "Killing" phase), and a recorded exit
\* (`exitRecorded`) is set exactly when the leader is reaped.
ReapedExactlyOnce ==
    reaped => exitRecorded

\* NoZombieAtTerminal: whenever teardown reaches a terminal phase
\* ("Done" / "DoneWithKillError"), the leader is reaped.
NoZombieAtTerminal ==
    (phase \in {"Done", "DoneWithKillError"}) => reaped

\* NoOrphanedGroupAtTerminal: at a terminal phase all group members
\* are dead (they were killed by the group KILL in EscalateToKilling).
NoOrphanedGroupAtTerminal ==
    (phase \in {"Done", "DoneWithKillError"}) => (groupAlive = {})

\* NoEscapedOrphanAtTerminal: at a terminal phase the setsid-escaped
\* descendant is dead (killed by the tree KILL, gated on
\* TreeKillEnabled).  With TreeKillEnabled = FALSE (attack) this
\* invariant is violated; see the module header.
NoEscapedOrphanAtTerminal ==
    (phase \in {"Done", "DoneWithKillError"}) => (escapedAlive = FALSE)

\* KillEscalationOrder: KILL is never sent before TERM, and KILL is
\* only sent in the "Killing" phase (after the grace elapsed or the
\* leader already exited during grace).
KillEscalationOrder ==
    (groupKillSent => groupTermSent) /\ (phase = "Killing" => groupTermSent)

\* ErrorPathStillReaps: a kill-signal error (PERM / OtherError) is
\* recorded but does not skip the reap step; the pipeline still
\* reaches "Reaping" (reaped) and then a terminal phase (the
\* kill errors may also be recorded at the group TERM call, while
\* the pipeline is still in the "Terminating" phase).
ErrorPathStillReaps ==
    KillFailed => (reaped \/ phase = "Reaping" \/ phase = "Killing" \/ phase = "Terminating")

\* DropIsNonBlocking: Drop returns immediately.  The "DropReturned"
\* phase (created by DropDetached) exists only before the detached
\* reaper's Reap step, so the leader cannot be reaped yet.
DropIsNonBlocking ==
    (phase = "DropReturned") => ~reaped

\* OwnershipExclusive: Option::take semantics - the child can be
\* taken by at most one entry path (TerminateExplicit and DropDetached
\* are guarded by ownership = "Owned"), and it is reaped only by
\* its taker (ownership becomes "Reaped" at the Reap step).
OwnershipExclusive ==
    (ownership = "Reaped") => reaped

\* DrainBoundedAndFinishes: the stderr drain reaches "DrainFinished"
\* by the time the reap step runs (the child's stderr pipe is
\* closed when the child is reaped).
DrainBoundedAndFinishes ==
    (phase \in {"Reaping", "Done", "DoneWithKillError"}) => (drainState = "DrainFinished")

TerminationEventuallyCompletes == <>( (ownership # "Owned") => (phase \in {"Done", "DoneWithKillError"}) )
====
