---- MODULE LinuxSandboxContainment ----
EXTENDS Naturals, FiniteSets

(*
 * Formal state-machine model of `crates/runtime/src/sandbox/linux.rs` (S0.6).
 *
 * All 7 kernel/environment flags are Init variables (covering all 128 combos),
 * NOT degenerate TRUE constants in `.cfg`.
 * `BuiltIn` enforces `MS_NOEXEC` remounts, Landlock (when ABI >= 1), seccomp,
 * `PR_SET_DUMPABLE = 0`, and capability drop.
 * `Bubblewrap` enforces `--cap-drop ALL` (verified zero caps across all 5 sets),
 * `PR_SET_DUMPABLE = 0`, required kernel Landlock `noexec`, and direct seccomp-BPF.
 *)

VARIABLES
    kernelUserNsOk,
    kernelLandlockAvail,
    kernelLandlockOk,
    kernelSeccompOk,
    kernelRlimitOk,
    kernelPivotOk,
    bwrapAvailable,
    phase,
    driver,
    nsIsolated,
    rootPivotedRo,
    capsDropped,
    dumpableCleared,
    landlockEnforced,
    rlimitsApplied,
    seccompApplied,
    stage1Alive,
    stage2Pid1Alive,
    descendants,
    unauthorizedEffect

vars == <<kernelUserNsOk, kernelLandlockAvail, kernelLandlockOk, kernelSeccompOk,
          kernelRlimitOk, kernelPivotOk, bwrapAvailable, phase, driver, nsIsolated,
          rootPivotedRo, capsDropped, dumpableCleared, landlockEnforced, rlimitsApplied,
          seccompApplied, stage1Alive, stage2Pid1Alive, descendants, unauthorizedEffect>>

Phases == {"Init", "Probed", "Stage1", "Mounted", "Hardened", "Landlocked",
           "Rlimited", "Seccomped", "ChildRunning", "Teardown", "Done", "Aborted"}
Drivers == {"None", "BuiltIn", "Bubblewrap"}

TypeOK ==
    /\ kernelUserNsOk \in BOOLEAN
    /\ kernelLandlockAvail \in BOOLEAN
    /\ kernelLandlockOk \in BOOLEAN
    /\ kernelSeccompOk \in BOOLEAN
    /\ kernelRlimitOk \in BOOLEAN
    /\ kernelPivotOk \in BOOLEAN
    /\ bwrapAvailable \in BOOLEAN
    /\ phase \in Phases
    /\ driver \in Drivers
    /\ nsIsolated \in BOOLEAN
    /\ rootPivotedRo \in BOOLEAN
    /\ capsDropped \in BOOLEAN
    /\ dumpableCleared \in BOOLEAN
    /\ landlockEnforced \in BOOLEAN
    /\ rlimitsApplied \in BOOLEAN
    /\ seccompApplied \in BOOLEAN
    /\ stage1Alive \in BOOLEAN
    /\ stage2Pid1Alive \in BOOLEAN
    /\ descendants \in 0..2
    /\ unauthorizedEffect \in BOOLEAN

Init ==
    /\ kernelUserNsOk \in BOOLEAN
    /\ kernelLandlockAvail \in BOOLEAN
    /\ kernelLandlockOk \in BOOLEAN
    /\ kernelSeccompOk \in BOOLEAN
    /\ kernelRlimitOk \in BOOLEAN
    /\ kernelPivotOk \in BOOLEAN
    /\ bwrapAvailable \in BOOLEAN
    /\ phase = "Init"
    /\ driver = "None"
    /\ nsIsolated = FALSE
    /\ rootPivotedRo = FALSE
    /\ capsDropped = FALSE
    /\ dumpableCleared = FALSE
    /\ landlockEnforced = FALSE
    /\ rlimitsApplied = FALSE
    /\ seccompApplied = FALSE
    /\ stage1Alive = FALSE
    /\ stage2Pid1Alive = FALSE
    /\ descendants = 0
    /\ unauthorizedEffect = FALSE

BuiltInSupported ==
    kernelUserNsOk /\ kernelPivotOk /\ kernelSeccompOk /\ kernelRlimitOk
    /\ (~kernelLandlockAvail \/ kernelLandlockOk)

BwrapSupported ==
    bwrapAvailable /\ kernelSeccompOk /\ kernelRlimitOk
    /\ (~kernelLandlockAvail \/ kernelLandlockOk)

FullyConfined ==
    /\ driver \in {"BuiltIn", "Bubblewrap"}
    /\ nsIsolated
    /\ rootPivotedRo
    /\ capsDropped
    /\ dumpableCleared
    /\ rlimitsApplied
    /\ seccompApplied
    /\ (~kernelLandlockAvail \/ landlockEnforced)

ProbeBuiltIn ==
    /\ phase = "Init"
    /\ BuiltInSupported
    /\ driver' = "BuiltIn"
    /\ phase' = "Probed"
    /\ stage1Alive' = TRUE
    /\ UNCHANGED <<kernelUserNsOk, kernelLandlockAvail, kernelLandlockOk, kernelSeccompOk,
                   kernelRlimitOk, kernelPivotOk, bwrapAvailable, nsIsolated, rootPivotedRo,
                   capsDropped, dumpableCleared, landlockEnforced, rlimitsApplied,
                   seccompApplied, stage2Pid1Alive, descendants, unauthorizedEffect>>

ProbeBubblewrap ==
    /\ phase = "Init"
    /\ ~BuiltInSupported
    /\ BwrapSupported
    /\ driver' = "Bubblewrap"
    /\ phase' = "Probed"
    /\ stage1Alive' = TRUE
    /\ UNCHANGED <<kernelUserNsOk, kernelLandlockAvail, kernelLandlockOk, kernelSeccompOk,
                   kernelRlimitOk, kernelPivotOk, bwrapAvailable, nsIsolated, rootPivotedRo,
                   capsDropped, dumpableCleared, landlockEnforced, rlimitsApplied,
                   seccompApplied, stage2Pid1Alive, descendants, unauthorizedEffect>>

ProbeFailClosed ==
    /\ phase = "Init"
    /\ ~BuiltInSupported
    /\ ~BwrapSupported
    /\ phase' = "Aborted"
    /\ UNCHANGED <<kernelUserNsOk, kernelLandlockAvail, kernelLandlockOk, kernelSeccompOk,
                   kernelRlimitOk, kernelPivotOk, bwrapAvailable, driver, nsIsolated,
                   rootPivotedRo, capsDropped, dumpableCleared, landlockEnforced, rlimitsApplied,
                   seccompApplied, stage1Alive, stage2Pid1Alive, descendants, unauthorizedEffect>>

Stage1Unshare ==
    /\ phase = "Probed"
    /\ nsIsolated' = TRUE
    /\ stage2Pid1Alive' = TRUE
    /\ phase' = "Stage1"
    /\ UNCHANGED <<kernelUserNsOk, kernelLandlockAvail, kernelLandlockOk, kernelSeccompOk,
                   kernelRlimitOk, kernelPivotOk, bwrapAvailable, driver, rootPivotedRo,
                   capsDropped, dumpableCleared, landlockEnforced, rlimitsApplied,
                   seccompApplied, stage1Alive, descendants, unauthorizedEffect>>

Stage2Mount ==
    /\ phase = "Stage1"
    /\ rootPivotedRo' = TRUE
    /\ phase' = "Mounted"
    /\ UNCHANGED <<kernelUserNsOk, kernelLandlockAvail, kernelLandlockOk, kernelSeccompOk,
                   kernelRlimitOk, kernelPivotOk, bwrapAvailable, driver, nsIsolated,
                   capsDropped, dumpableCleared, landlockEnforced, rlimitsApplied,
                   seccompApplied, stage1Alive, stage2Pid1Alive, descendants, unauthorizedEffect>>

Stage2Harden ==
    /\ phase = "Mounted"
    /\ capsDropped' = TRUE
    /\ dumpableCleared' = TRUE
    /\ phase' = "Hardened"
    /\ UNCHANGED <<kernelUserNsOk, kernelLandlockAvail, kernelLandlockOk, kernelSeccompOk,
                   kernelRlimitOk, kernelPivotOk, bwrapAvailable, driver, nsIsolated,
                   rootPivotedRo, landlockEnforced, rlimitsApplied, seccompApplied,
                   stage1Alive, stage2Pid1Alive, descendants, unauthorizedEffect>>

Stage2Landlock ==
    /\ phase = "Hardened"
    /\ landlockEnforced' = kernelLandlockAvail
    /\ phase' = "Landlocked"
    /\ UNCHANGED <<kernelUserNsOk, kernelLandlockAvail, kernelLandlockOk, kernelSeccompOk,
                   kernelRlimitOk, kernelPivotOk, bwrapAvailable, driver, nsIsolated,
                   rootPivotedRo, capsDropped, dumpableCleared, rlimitsApplied, seccompApplied,
                   stage1Alive, stage2Pid1Alive, descendants, unauthorizedEffect>>

Stage2Rlimits ==
    /\ phase = "Landlocked"
    /\ rlimitsApplied' = TRUE
    /\ phase' = "Rlimited"
    /\ UNCHANGED <<kernelUserNsOk, kernelLandlockAvail, kernelLandlockOk, kernelSeccompOk,
                   kernelRlimitOk, kernelPivotOk, bwrapAvailable, driver, nsIsolated,
                   rootPivotedRo, capsDropped, dumpableCleared, landlockEnforced, seccompApplied,
                   stage1Alive, stage2Pid1Alive, descendants, unauthorizedEffect>>

Stage2Seccomp ==
    /\ phase = "Rlimited"
    /\ seccompApplied' = TRUE
    /\ phase' = "Seccomped"
    /\ UNCHANGED <<kernelUserNsOk, kernelLandlockAvail, kernelLandlockOk, kernelSeccompOk,
                   kernelRlimitOk, kernelPivotOk, bwrapAvailable, driver, nsIsolated,
                   rootPivotedRo, capsDropped, dumpableCleared, landlockEnforced, rlimitsApplied,
                   stage1Alive, stage2Pid1Alive, descendants, unauthorizedEffect>>

SpawnChild ==
    /\ phase = "Seccomped"
    /\ descendants' = 1
    /\ phase' = "ChildRunning"
    /\ UNCHANGED <<kernelUserNsOk, kernelLandlockAvail, kernelLandlockOk, kernelSeccompOk,
                   kernelRlimitOk, kernelPivotOk, bwrapAvailable, driver, nsIsolated,
                   rootPivotedRo, capsDropped, dumpableCleared, landlockEnforced, rlimitsApplied,
                   seccompApplied, stage1Alive, stage2Pid1Alive, unauthorizedEffect>>

AttemptEscape ==
    /\ phase = "ChildRunning"
    /\ unauthorizedEffect' = ~FullyConfined
    /\ UNCHANGED <<kernelUserNsOk, kernelLandlockAvail, kernelLandlockOk, kernelSeccompOk,
                   kernelRlimitOk, kernelPivotOk, bwrapAvailable, phase, driver, nsIsolated,
                   rootPivotedRo, capsDropped, dumpableCleared, landlockEnforced, rlimitsApplied,
                   seccompApplied, stage1Alive, stage2Pid1Alive, descendants>>

Teardown ==
    /\ phase \in {"Probed", "Stage1", "Mounted", "Hardened", "Landlocked",
                  "Rlimited", "Seccomped", "ChildRunning"}
    /\ stage1Alive' = FALSE
    /\ stage2Pid1Alive' = FALSE
    /\ descendants' = 0
    /\ phase' = "Teardown"
    /\ UNCHANGED <<kernelUserNsOk, kernelLandlockAvail, kernelLandlockOk, kernelSeccompOk,
                   kernelRlimitOk, kernelPivotOk, bwrapAvailable, driver, nsIsolated,
                   rootPivotedRo, capsDropped, dumpableCleared, landlockEnforced, rlimitsApplied,
                   seccompApplied, unauthorizedEffect>>

Finish ==
    /\ phase = "Teardown"
    /\ phase' = IF seccompApplied THEN "Done" ELSE "Aborted"
    /\ UNCHANGED <<kernelUserNsOk, kernelLandlockAvail, kernelLandlockOk, kernelSeccompOk,
                   kernelRlimitOk, kernelPivotOk, bwrapAvailable, driver, nsIsolated,
                   rootPivotedRo, capsDropped, dumpableCleared, landlockEnforced, rlimitsApplied,
                   seccompApplied, stage1Alive, stage2Pid1Alive, descendants, unauthorizedEffect>>

Stutter ==
    /\ phase \in {"Done", "Aborted"}
    /\ UNCHANGED vars

Next ==
    \/ ProbeBuiltIn
    \/ ProbeBubblewrap
    \/ ProbeFailClosed
    \/ Stage1Unshare
    \/ Stage2Mount
    \/ Stage2Harden
    \/ Stage2Landlock
    \/ Stage2Rlimits
    \/ Stage2Seccomp
    \/ SpawnChild
    \/ AttemptEscape
    \/ Teardown
    \/ Finish
    \/ Stutter

Fairness ==
    /\ WF_vars(ProbeBuiltIn \/ ProbeBubblewrap \/ ProbeFailClosed)
    /\ WF_vars(Stage1Unshare)
    /\ WF_vars(Stage2Mount)
    /\ WF_vars(Stage2Harden)
    /\ WF_vars(Stage2Landlock)
    /\ WF_vars(Stage2Rlimits)
    /\ WF_vars(Stage2Seccomp)
    /\ WF_vars(SpawnChild)
    /\ WF_vars(Teardown)
    /\ WF_vars(Finish)

Spec == Init /\ [][Next]_vars /\ Fairness

NoUnconfinedExecution == (phase = "ChildRunning" \/ descendants > 0) => FullyConfined
NoUnauthorizedEffect == ~unauthorizedEffect
NoOrphansAfterTeardown == (~stage2Pid1Alive \/ phase \in {"Teardown", "Done", "Aborted"}) => descendants = 0
FailClosedOnPartialKernel == (~BuiltInSupported /\ ~BwrapSupported) => (phase \notin {"ChildRunning", "Done"})
BubblewrapEnforcesParity ==
    (driver = "Bubblewrap" /\ phase = "ChildRunning") =>
        (dumpableCleared /\ (~kernelLandlockAvail \/ landlockEnforced))

EventualTermination == <>(phase \in {"Done", "Aborted"})
====
