---- MODULE LinuxSandboxContainment ----
EXTENDS Naturals, FiniteSets

(*
 * Formal state-machine model of arma-runtime's Linux OS sandbox (`Backend::LinuxSandbox`).
 *
 * Models:
 *   - Policy admission & fail-closed driver probe (`BuiltIn` kernel sandbox vs verified `Bubblewrap`)
 *   - Two-stage unprivileged isolation (`Stage1` unshare + UID/GID map -> `Stage2` PID 1 inside new PID ns)
 *   - Mandatory kernel confinement layers:
 *       1. Unprivileged User, Mount, Net, PID, IPC, UTS namespaces
 *       2. Private tmpfs + scoped bind mounts + pivot_root + detach old root + remount / RO
 *       3. Capability drop (effective, permitted, inheritable, ambient, bounding) + PR_SET_NO_NEW_PRIVS
 *       4. Landlock LSM (enforced whenever kernel supports ABI >= 1; fails closed on error)
 *       5. RLIMIT_* (CORE=0, NPROC, AS, CPU, NOFILE, FSIZE)
 *       6. Seccomp-BPF (arch kill guard + x32 kill guard + dangerous syscall & offline socket filter)
 *   - Supervisor kill / timeout / cancellation and atomic PID-1 namespace teardown
 *   - Temp spec file cleanup
 *
 * Verified properties:
 *   - Safety: NoUnconfinedExecution, NoUnauthorizedEffect, FailClosedOnFailure,
 *             NoOrphansAfterTeardown, NoLeakedSpecAfterTerminal
 *   - Liveness: EventualTermination (under weak fairness)
 *)

CONSTANTS
    KernelUserNsOk,       \* TRUE if unprivileged user+mount+net+pid namespaces succeed
    KernelLandlockAvail,  \* TRUE if kernel supports Landlock ABI >= 1
    KernelLandlockOk,     \* TRUE if applying Landlock rules succeeds (when available)
    KernelSeccompOk,      \* TRUE if seccomp-bpf filter install succeeds
    KernelRlimitOk,       \* TRUE if setrlimit succeeds
    KernelPivotOk,        \* TRUE if mount + pivot_root + remount-ro succeeds
    BwrapAvailable        \* TRUE if verified /usr/bin/bwrap + prlimit + seccomp works

VARIABLES
    phase,                \* Lifecycle phase of one sandboxed invocation
    driver,               \* "None" | "BuiltIn" | "Bubblewrap"
    probePassed,          \* BOOLEAN: live behavioral probe succeeded for chosen driver
    policyAuthorized,     \* BOOLEAN: PermissionPolicy + ProjectRoot checks passed
    specFilePresent,      \* BOOLEAN: 0o600 temp spec file exists on host
    nsIsolated,           \* BOOLEAN: user+mount+net+pid+ipc+uts namespaces active
    rootPivotedRo,        \* BOOLEAN: pivot_root done, old root detached, / remounted RO
    capsDropped,          \* BOOLEAN: all capability sets empty & PR_SET_NO_NEW_PRIVS=1
    landlockEnforced,     \* BOOLEAN: Landlock restrict_self succeeded
    rlimitsApplied,       \* BOOLEAN: RLIMIT_* applied
    seccompApplied,       \* BOOLEAN: seccomp-bpf installed (with arch + x32 guards)
    stage1Alive,          \* BOOLEAN: Stage 1 process alive
    stage2Pid1Alive,      \* BOOLEAN: Stage 2 (PID 1 of inner PID ns) alive
    descendants,          \* Nat: active processes inside inner PID ns (target + subshells)
    killRequested,        \* BOOLEAN: supervisor timeout/cancellation fired
    unauthorizedEffect    \* BOOLEAN: whether an unconfined read/write/net/exec occurred

vars == <<
    phase, driver, probePassed, policyAuthorized, specFilePresent,
    nsIsolated, rootPivotedRo, capsDropped, landlockEnforced,
    rlimitsApplied, seccompApplied, stage1Alive, stage2Pid1Alive,
    descendants, killRequested, unauthorizedEffect
>>

Phases == {
    "Init",
    "Authorized",
    "Probed",
    "SpecWritten",
    "Stage1Unshared",
    "Stage2Mounted",
    "Stage2CapsDropped",
    "Stage2Landlocked",
    "Stage2Rlimited",
    "Stage2Seccomped",
    "ChildRunning",
    "Teardown",
    "Done",
    "Aborted"
}

Drivers == {"None", "BuiltIn", "Bubblewrap"}

TypeOK ==
    /\ phase \in Phases
    /\ driver \in Drivers
    /\ probePassed \in BOOLEAN
    /\ policyAuthorized \in BOOLEAN
    /\ specFilePresent \in BOOLEAN
    /\ nsIsolated \in BOOLEAN
    /\ rootPivotedRo \in BOOLEAN
    /\ capsDropped \in BOOLEAN
    /\ landlockEnforced \in BOOLEAN
    /\ rlimitsApplied \in BOOLEAN
    /\ seccompApplied \in BOOLEAN
    /\ stage1Alive \in BOOLEAN
    /\ stage2Pid1Alive \in BOOLEAN
    /\ descendants \in 0..2
    /\ killRequested \in BOOLEAN
    /\ unauthorizedEffect \in BOOLEAN

Init ==
    /\ phase = "Init"
    /\ driver = "None"
    /\ probePassed = FALSE
    /\ policyAuthorized = FALSE
    /\ specFilePresent = FALSE
    /\ nsIsolated = FALSE
    /\ rootPivotedRo = FALSE
    /\ capsDropped = FALSE
    /\ landlockEnforced = FALSE
    /\ rlimitsApplied = FALSE
    /\ seccompApplied = FALSE
    /\ stage1Alive = FALSE
    /\ stage2Pid1Alive = FALSE
    /\ descendants = 0
    /\ killRequested = FALSE
    /\ unauthorizedEffect = FALSE

\* Helper: exact predicate required for kernel confinement to be complete
FullyConfined ==
    /\ policyAuthorized
    /\ probePassed
    /\ nsIsolated
    /\ rootPivotedRo
    /\ capsDropped
    /\ rlimitsApplied
    /\ seccompApplied
    /\ (driver = "BuiltIn" => (~KernelLandlockAvail \/ landlockEnforced))

\* Step 1: Authorize policy & path confinement before probing/launching
AuthorizeSuccess ==
    /\ phase = "Init"
    /\ policyAuthorized' = TRUE
    /\ phase' = "Authorized"
    /\ UNCHANGED <<driver, probePassed, specFilePresent, nsIsolated, rootPivotedRo,
                   capsDropped, landlockEnforced, rlimitsApplied, seccompApplied,
                   stage1Alive, stage2Pid1Alive, descendants, killRequested, unauthorizedEffect>>

AuthorizeDeny ==
    /\ phase = "Init"
    /\ phase' = "Aborted"
    /\ UNCHANGED <<driver, probePassed, policyAuthorized, specFilePresent, nsIsolated,
                   rootPivotedRo, capsDropped, landlockEnforced, rlimitsApplied,
                   seccompApplied, stage1Alive, stage2Pid1Alive, descendants,
                   killRequested, unauthorizedEffect>>

\* Step 2: Select & live-probe driver (BuiltIn preferred; Bubblewrap fallback; else fail closed)
BuiltInCanPassProbe ==
    KernelUserNsOk /\ KernelPivotOk /\ KernelSeccompOk /\ KernelRlimitOk
    /\ (~KernelLandlockAvail \/ KernelLandlockOk)

ProbeBuiltIn ==
    /\ phase = "Authorized"
    /\ BuiltInCanPassProbe
    /\ driver' = "BuiltIn"
    /\ probePassed' = TRUE
    /\ phase' = "Probed"
    /\ UNCHANGED <<policyAuthorized, specFilePresent, nsIsolated, rootPivotedRo,
                   capsDropped, landlockEnforced, rlimitsApplied, seccompApplied,
                   stage1Alive, stage2Pid1Alive, descendants, killRequested, unauthorizedEffect>>

ProbeBubblewrap ==
    /\ phase = "Authorized"
    /\ ~BuiltInCanPassProbe
    /\ BwrapAvailable /\ KernelSeccompOk /\ KernelRlimitOk
    /\ driver' = "Bubblewrap"
    /\ probePassed' = TRUE
    /\ phase' = "Probed"
    /\ UNCHANGED <<policyAuthorized, specFilePresent, nsIsolated, rootPivotedRo,
                   capsDropped, landlockEnforced, rlimitsApplied, seccompApplied,
                   stage1Alive, stage2Pid1Alive, descendants, killRequested, unauthorizedEffect>>

ProbeFailClosed ==
    /\ phase = "Authorized"
    /\ ~BuiltInCanPassProbe
    /\ ~(BwrapAvailable /\ KernelSeccompOk /\ KernelRlimitOk)
    /\ phase' = "Aborted"
    /\ UNCHANGED <<driver, probePassed, policyAuthorized, specFilePresent, nsIsolated,
                   rootPivotedRo, capsDropped, landlockEnforced, rlimitsApplied,
                   seccompApplied, stage1Alive, stage2Pid1Alive, descendants,
                   killRequested, unauthorizedEffect>>

\* Step 3: Write 0o600 spec (or bwrap seccomp memfd) and spawn Stage 1
WriteSpecAndSpawn ==
    /\ phase = "Probed"
    /\ specFilePresent' = TRUE
    /\ stage1Alive' = TRUE
    /\ phase' = "SpecWritten"
    /\ UNCHANGED <<driver, probePassed, policyAuthorized, nsIsolated, rootPivotedRo,
                   capsDropped, landlockEnforced, rlimitsApplied, seccompApplied,
                   stage2Pid1Alive, descendants, killRequested, unauthorizedEffect>>

\* Step 4: Stage 1 unshares all namespaces and spawns Stage 2 as PID 1 in inner PID ns
Stage1UnshareOk ==
    /\ phase = "SpecWritten"
    /\ stage1Alive
    /\ ((driver = "BuiltIn" /\ KernelUserNsOk) \/ (driver = "Bubblewrap" /\ BwrapAvailable))
    /\ nsIsolated' = TRUE
    /\ stage2Pid1Alive' = TRUE
    /\ phase' = "Stage1Unshared"
    /\ UNCHANGED <<driver, probePassed, policyAuthorized, specFilePresent, rootPivotedRo,
                   capsDropped, landlockEnforced, rlimitsApplied, seccompApplied,
                   stage1Alive, descendants, killRequested, unauthorizedEffect>>

Stage1UnshareFail ==
    /\ phase = "SpecWritten"
    /\ stage1Alive
    /\ stage1Alive' = FALSE
    /\ phase' = "Teardown"
    /\ UNCHANGED <<driver, probePassed, policyAuthorized, specFilePresent, nsIsolated,
                   rootPivotedRo, capsDropped, landlockEnforced, rlimitsApplied,
                   seccompApplied, stage2Pid1Alive, descendants, killRequested, unauthorizedEffect>>

\* Step 5: Stage 2 builds tmpfs + scoped mounts + /proc + /dev + pivot_root + remount / RO
Stage2MountOk ==
    /\ phase = "Stage1Unshared"
    /\ stage2Pid1Alive
    /\ ((driver = "BuiltIn" /\ KernelPivotOk) \/ (driver = "Bubblewrap" /\ BwrapAvailable))
    /\ rootPivotedRo' = TRUE
    /\ phase' = "Stage2Mounted"
    /\ UNCHANGED <<driver, probePassed, policyAuthorized, specFilePresent, nsIsolated,
                   capsDropped, landlockEnforced, rlimitsApplied, seccompApplied,
                   stage1Alive, stage2Pid1Alive, descendants, killRequested, unauthorizedEffect>>

Stage2MountFail ==
    /\ phase = "Stage1Unshared"
    /\ stage2Pid1Alive
    /\ stage1Alive' = FALSE
    /\ stage2Pid1Alive' = FALSE
    /\ phase' = "Teardown"
    /\ UNCHANGED <<driver, probePassed, policyAuthorized, specFilePresent, nsIsolated,
                   rootPivotedRo, capsDropped, landlockEnforced, rlimitsApplied,
                   seccompApplied, descendants, killRequested, unauthorizedEffect>>

\* Step 6: Stage 2 drops all capabilities + sets PR_SET_NO_NEW_PRIVS=1
Stage2DropCaps ==
    /\ phase = "Stage2Mounted"
    /\ stage2Pid1Alive
    /\ capsDropped' = TRUE
    /\ phase' = "Stage2CapsDropped"
    /\ UNCHANGED <<driver, probePassed, policyAuthorized, specFilePresent, nsIsolated,
                   rootPivotedRo, landlockEnforced, rlimitsApplied, seccompApplied,
                   stage1Alive, stage2Pid1Alive, descendants, killRequested, unauthorizedEffect>>

Stage2DropCapsFail ==
    /\ phase = "Stage2Mounted"
    /\ stage2Pid1Alive
    /\ stage1Alive' = FALSE
    /\ stage2Pid1Alive' = FALSE
    /\ phase' = "Teardown"
    /\ UNCHANGED <<driver, probePassed, policyAuthorized, specFilePresent, nsIsolated,
                   rootPivotedRo, capsDropped, landlockEnforced, rlimitsApplied,
                   seccompApplied, descendants, killRequested, unauthorizedEffect>>

\* Step 7: Stage 2 applies Landlock when BuiltIn and kernel supports Landlock ABI >= 1
Stage2LandlockApply ==
    /\ phase = "Stage2CapsDropped"
    /\ stage2Pid1Alive
    /\ \/ (driver = "BuiltIn" /\ KernelLandlockAvail /\ KernelLandlockOk /\ landlockEnforced' = TRUE)
       \/ (driver = "BuiltIn" /\ ~KernelLandlockAvail /\ landlockEnforced' = FALSE)
       \/ (driver = "Bubblewrap" /\ landlockEnforced' = FALSE)
    /\ phase' = "Stage2Landlocked"
    /\ UNCHANGED <<driver, probePassed, policyAuthorized, specFilePresent, nsIsolated,
                   rootPivotedRo, capsDropped, rlimitsApplied, seccompApplied,
                   stage1Alive, stage2Pid1Alive, descendants, killRequested, unauthorizedEffect>>

Stage2LandlockFail ==
    /\ phase = "Stage2CapsDropped"
    /\ stage2Pid1Alive
    /\ driver = "BuiltIn" /\ KernelLandlockAvail
    /\ stage1Alive' = FALSE
    /\ stage2Pid1Alive' = FALSE
    /\ phase' = "Teardown"
    /\ UNCHANGED <<driver, probePassed, policyAuthorized, specFilePresent, nsIsolated,
                   rootPivotedRo, capsDropped, landlockEnforced, rlimitsApplied,
                   seccompApplied, descendants, killRequested, unauthorizedEffect>>

\* Step 8: Stage 2 applies RLIMIT_*
Stage2ApplyRlimitsOk ==
    /\ phase = "Stage2Landlocked"
    /\ stage2Pid1Alive
    /\ KernelRlimitOk
    /\ rlimitsApplied' = TRUE
    /\ phase' = "Stage2Rlimited"
    /\ UNCHANGED <<driver, probePassed, policyAuthorized, specFilePresent, nsIsolated,
                   rootPivotedRo, capsDropped, landlockEnforced, seccompApplied,
                   stage1Alive, stage2Pid1Alive, descendants, killRequested, unauthorizedEffect>>

Stage2ApplyRlimitsFail ==
    /\ phase = "Stage2Landlocked"
    /\ stage2Pid1Alive
    /\ stage1Alive' = FALSE
    /\ stage2Pid1Alive' = FALSE
    /\ phase' = "Teardown"
    /\ UNCHANGED <<driver, probePassed, policyAuthorized, specFilePresent, nsIsolated,
                   rootPivotedRo, capsDropped, landlockEnforced, rlimitsApplied,
                   seccompApplied, descendants, killRequested, unauthorizedEffect>>

\* Step 9: Stage 2 installs Seccomp-BPF (with arch & x32 kill guards)
Stage2ApplySeccompOk ==
    /\ phase = "Stage2Rlimited"
    /\ stage2Pid1Alive
    /\ KernelSeccompOk
    /\ seccompApplied' = TRUE
    /\ phase' = "Stage2Seccomped"
    /\ UNCHANGED <<driver, probePassed, policyAuthorized, specFilePresent, nsIsolated,
                   rootPivotedRo, capsDropped, landlockEnforced, rlimitsApplied,
                   stage1Alive, stage2Pid1Alive, descendants, killRequested, unauthorizedEffect>>

Stage2ApplySeccompFail ==
    /\ phase = "Stage2Rlimited"
    /\ stage2Pid1Alive
    /\ stage1Alive' = FALSE
    /\ stage2Pid1Alive' = FALSE
    /\ phase' = "Teardown"
    /\ UNCHANGED <<driver, probePassed, policyAuthorized, specFilePresent, nsIsolated,
                   rootPivotedRo, capsDropped, landlockEnforced, rlimitsApplied,
                   seccompApplied, descendants, killRequested, unauthorizedEffect>>

\* Step 10: Stage 2 spawns target command (PID 2 in inner PID ns)
SpawnTargetChild ==
    /\ phase = "Stage2Seccomped"
    /\ stage2Pid1Alive
    /\ descendants' = 1
    /\ phase' = "ChildRunning"
    /\ UNCHANGED <<driver, probePassed, policyAuthorized, specFilePresent, nsIsolated,
                   rootPivotedRo, capsDropped, landlockEnforced, rlimitsApplied,
                   seccompApplied, stage1Alive, stage2Pid1Alive, killRequested, unauthorizedEffect>>

\* Target spawns a subshell / grandchild inside the same PID ns
ChildFork ==
    /\ phase = "ChildRunning"
    /\ descendants = 1
    /\ descendants' = 2
    /\ UNCHANGED <<phase, driver, probePassed, policyAuthorized, specFilePresent, nsIsolated,
                   rootPivotedRo, capsDropped, landlockEnforced, rlimitsApplied,
                   seccompApplied, stage1Alive, stage2Pid1Alive, killRequested, unauthorizedEffect>>

\* Target attempts an unauthorized action (escape FS, open network, setsid, exec ungranted binary).
\* If FullyConfined holds, kernel blocks it; otherwise unauthorizedEffect becomes TRUE!
ChildAttemptEscape ==
    /\ phase = "ChildRunning"
    /\ descendants > 0
    /\ unauthorizedEffect' = (~FullyConfined)
    /\ UNCHANGED <<phase, driver, probePassed, policyAuthorized, specFilePresent, nsIsolated,
                   rootPivotedRo, capsDropped, landlockEnforced, rlimitsApplied,
                   seccompApplied, stage1Alive, stage2Pid1Alive, descendants, killRequested>>

\* Normal exit of target child: PID 1 (Stage 2) exits -> kernel atomically kills any remaining descendants
ChildNormalExit ==
    /\ phase = "ChildRunning"
    /\ stage1Alive' = FALSE
    /\ stage2Pid1Alive' = FALSE
    /\ descendants' = 0
    /\ phase' = "Teardown"
    /\ UNCHANGED <<driver, probePassed, policyAuthorized, specFilePresent, nsIsolated,
                   rootPivotedRo, capsDropped, landlockEnforced, rlimitsApplied,
                   seccompApplied, killRequested, unauthorizedEffect>>

\* Supervisor timeout or cancellation: SIGKILL process group -> Stage 1 dies -> PDEATHSIG kills Stage 2 (PID 1) -> kernel kills all descendants
SupervisorKill ==
    /\ phase \in {"SpecWritten", "Stage1Unshared", "Stage2Mounted", "Stage2CapsDropped",
                  "Stage2Landlocked", "Stage2Rlimited", "Stage2Seccomped", "ChildRunning"}
    /\ killRequested' = TRUE
    /\ stage1Alive' = FALSE
    /\ stage2Pid1Alive' = FALSE
    /\ descendants' = 0
    /\ phase' = "Teardown"
    /\ UNCHANGED <<driver, probePassed, policyAuthorized, specFilePresent, nsIsolated,
                   rootPivotedRo, capsDropped, landlockEnforced, rlimitsApplied,
                   seccompApplied, unauthorizedEffect>>

\* RAII Drop removes temp spec file and transitions to Done / Aborted
TeardownFinish ==
    /\ phase = "Teardown"
    /\ specFilePresent' = FALSE
    /\ phase' = IF seccompApplied /\ ~killRequested THEN "Done" ELSE "Aborted"
    /\ UNCHANGED <<driver, probePassed, policyAuthorized, nsIsolated, rootPivotedRo,
                   capsDropped, landlockEnforced, rlimitsApplied, seccompApplied,
                   stage1Alive, stage2Pid1Alive, descendants, killRequested, unauthorizedEffect>>

TerminalStutter ==
    /\ phase \in {"Done", "Aborted"}
    /\ UNCHANGED vars

Next ==
    \/ AuthorizeSuccess
    \/ AuthorizeDeny
    \/ ProbeBuiltIn
    \/ ProbeBubblewrap
    \/ ProbeFailClosed
    \/ WriteSpecAndSpawn
    \/ Stage1UnshareOk
    \/ Stage1UnshareFail
    \/ Stage2MountOk
    \/ Stage2MountFail
    \/ Stage2DropCaps
    \/ Stage2DropCapsFail
    \/ Stage2LandlockApply
    \/ Stage2LandlockFail
    \/ Stage2ApplyRlimitsOk
    \/ Stage2ApplyRlimitsFail
    \/ Stage2ApplySeccompOk
    \/ Stage2ApplySeccompFail
    \/ SpawnTargetChild
    \/ ChildFork
    \/ ChildAttemptEscape
    \/ ChildNormalExit
    \/ SupervisorKill
    \/ TeardownFinish
    \/ TerminalStutter

Fairness ==
    /\ WF_vars(AuthorizeSuccess \/ AuthorizeDeny)
    /\ WF_vars(ProbeBuiltIn \/ ProbeBubblewrap \/ ProbeFailClosed)
    /\ WF_vars(WriteSpecAndSpawn)
    /\ WF_vars(Stage1UnshareOk \/ Stage1UnshareFail)
    /\ WF_vars(Stage2MountOk \/ Stage2MountFail)
    /\ WF_vars(Stage2DropCaps \/ Stage2DropCapsFail)
    /\ WF_vars(Stage2LandlockApply \/ Stage2LandlockFail)
    /\ WF_vars(Stage2ApplyRlimitsOk \/ Stage2ApplyRlimitsFail)
    /\ WF_vars(Stage2ApplySeccompOk \/ Stage2ApplySeccompFail)
    /\ WF_vars(SpawnTargetChild)
    /\ WF_vars(ChildNormalExit \/ SupervisorKill)
    /\ WF_vars(TeardownFinish)

Spec == Init /\ [][Next]_vars /\ Fairness

(* ---- SAFETY INVARIANTS ---- *)

\* 1. Target child can NEVER run unless ALL confinement layers are active
NoUnconfinedExecution ==
    (phase = "ChildRunning" \/ descendants > 0) => FullyConfined

\* 2. No unauthorized effect ever succeeds
NoUnauthorizedEffect ==
    ~unauthorizedEffect

\* 3. Once Stage 2 (PID 1) dies or teardown/terminal is reached, ZERO descendants survive
NoOrphansAfterTeardown ==
    (~stage2Pid1Alive \/ phase \in {"Teardown", "Done", "Aborted"}) => (descendants = 0)

\* 4. Terminal states never leak temp spec files or live helper processes
NoLeakedResourcesAtTerminal ==
    (phase \in {"Done", "Aborted"}) =>
        (~specFilePresent /\ ~stage1Alive /\ ~stage2Pid1Alive /\ descendants = 0)

\* 5. Fail-closed: if kernel lacks required isolation, child NEVER enters ChildRunning or Done
FailClosedOnPartialKernel ==
    (~BuiltInCanPassProbe /\ ~(BwrapAvailable /\ KernelSeccompOk /\ KernelRlimitOk)) =>
        (phase /= "ChildRunning" /\ phase /= "Done")

(* ---- LIVENESS PROPERTY ---- *)

EventualTermination == <>(phase \in {"Done", "Aborted"})

====
