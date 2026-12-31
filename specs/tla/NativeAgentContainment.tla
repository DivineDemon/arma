---- MODULE NativeAgentContainment ----
EXTENDS Naturals, FiniteSets

(*
 * Formal state-machine model for Native Agent OS Containment (S0.4 + S0.6).
 *
 * Updates:
 *   - `DropGuardAttempt` may fire while `processAlive = TRUE`; guard ownership
 *     transfers to the bounded reaper so `guardAlive` stays TRUE until `processAlive = FALSE`.
 *   - Workspace-attached native agents expose project files (`hasProjectFiles = TRUE`),
 *     so BOTH `SendPublic` AND `FetchPublic` CONNECT tunnels are rejected fail-closed.
 *   - Fairness conjoined with real non-vacuous termination liveness.
 *)

CONSTANTS Agents, AccessModes, Backends, NetworkModes

VARIABLES
    backend,
    launchAgent,
    launchAccess,
    adapterAgent,
    adapterAccess,
    sameWorkspace,
    sameAccountHome,
    disjointPaths,
    exeOutsideWorkspace,
    envClean,
    netMode,
    usedConfinedLauncher,
    phase,
    processAlive,
    guardAlive,
    dropRequested,
    proofMinted,
    proofAgent,
    proofAccess

vars == <<backend, launchAgent, launchAccess, adapterAgent, adapterAccess,
          sameWorkspace, sameAccountHome, disjointPaths, exeOutsideWorkspace,
          envClean, netMode, usedConfinedLauncher, phase, processAlive,
          guardAlive, dropRequested, proofMinted, proofAgent, proofAccess>>

BackendVerified(b) == b \in {"LinuxBuiltIn", "LinuxBubblewrap", "MacOsSeatbelt"}
NetworkAllowed(m) == m \in {"Offline", "SendPrivate"}

TypeOK ==
    /\ backend \in Backends
    /\ launchAgent \in Agents
    /\ launchAccess \in AccessModes
    /\ adapterAgent \in Agents
    /\ adapterAccess \in AccessModes
    /\ sameWorkspace \in BOOLEAN
    /\ sameAccountHome \in BOOLEAN
    /\ disjointPaths \in BOOLEAN
    /\ exeOutsideWorkspace \in BOOLEAN
    /\ envClean \in BOOLEAN
    /\ netMode \in NetworkModes
    /\ usedConfinedLauncher \in BOOLEAN
    /\ phase \in {"Init", "Launched", "Dispatched", "Terminated", "Rejected"}
    /\ processAlive \in BOOLEAN
    /\ guardAlive \in BOOLEAN
    /\ dropRequested \in BOOLEAN
    /\ proofMinted \in BOOLEAN
    /\ proofAgent \in (Agents \cup {"None"})
    /\ proofAccess \in (AccessModes \cup {"None"})

Init ==
    /\ backend \in Backends
    /\ launchAgent \in Agents
    /\ launchAccess \in AccessModes
    /\ adapterAgent \in Agents
    /\ adapterAccess \in AccessModes
    /\ sameWorkspace \in BOOLEAN
    /\ sameAccountHome \in BOOLEAN
    /\ disjointPaths \in BOOLEAN
    /\ exeOutsideWorkspace \in BOOLEAN
    /\ envClean \in BOOLEAN
    /\ netMode \in NetworkModes
    /\ usedConfinedLauncher \in BOOLEAN
    /\ phase = "Init"
    /\ processAlive = FALSE
    /\ guardAlive = FALSE
    /\ dropRequested = FALSE
    /\ proofMinted = FALSE
    /\ proofAgent = "None"
    /\ proofAccess = "None"

LaunchConfined ==
    /\ phase = "Init"
    /\ usedConfinedLauncher
    /\ IF BackendVerified(backend) /\ disjointPaths /\ exeOutsideWorkspace /\ envClean /\ NetworkAllowed(netMode)
       THEN /\ phase' = "Launched"
            /\ processAlive' = TRUE
            /\ guardAlive' = TRUE
            /\ proofMinted' = TRUE
            /\ proofAgent' = launchAgent
            /\ proofAccess' = launchAccess
       ELSE /\ phase' = "Rejected"
            /\ UNCHANGED <<processAlive, guardAlive, proofMinted, proofAgent, proofAccess>>
    /\ UNCHANGED <<backend, launchAgent, launchAccess, adapterAgent, adapterAccess,
                   sameWorkspace, sameAccountHome, disjointPaths, exeOutsideWorkspace,
                   envClean, netMode, usedConfinedLauncher, dropRequested>>

LaunchUnconfined ==
    /\ phase = "Init"
    /\ ~usedConfinedLauncher
    /\ phase' = "Launched"
    /\ processAlive' = TRUE
    /\ guardAlive' = FALSE
    /\ proofMinted' = FALSE
    /\ proofAgent' = "None"
    /\ proofAccess' = "None"
    /\ UNCHANGED <<backend, launchAgent, launchAccess, adapterAgent, adapterAccess,
                   sameWorkspace, sameAccountHome, disjointPaths, exeOutsideWorkspace,
                   envClean, netMode, usedConfinedLauncher, dropRequested>>

Dispatch ==
    /\ phase = "Launched"
    /\ processAlive
    /\ ~dropRequested
    /\ phase' = IF BackendVerified(backend) /\ proofMinted /\ proofAgent = adapterAgent
                   /\ proofAccess = adapterAccess /\ sameWorkspace /\ sameAccountHome
                THEN "Dispatched"
                ELSE "Rejected"
    /\ UNCHANGED <<backend, launchAgent, launchAccess, adapterAgent, adapterAccess,
                   sameWorkspace, sameAccountHome, disjointPaths, exeOutsideWorkspace,
                   envClean, netMode, usedConfinedLauncher, processAlive, guardAlive,
                   dropRequested, proofMinted, proofAgent, proofAccess>>

\* Drop while child is still alive moves guard ownership to bounded reaper (stays TRUE).
DropEarly ==
    /\ phase \in {"Launched", "Dispatched"}
    /\ processAlive
    /\ ~dropRequested
    /\ dropRequested' = TRUE
    /\ UNCHANGED <<backend, launchAgent, launchAccess, adapterAgent, adapterAccess,
                   sameWorkspace, sameAccountHome, disjointPaths, exeOutsideWorkspace,
                   envClean, netMode, usedConfinedLauncher, phase, processAlive, guardAlive,
                   proofMinted, proofAgent, proofAccess>>

TerminateProcess ==
    /\ phase \in {"Launched", "Dispatched", "Rejected"}
    /\ processAlive
    /\ processAlive' = FALSE
    /\ phase' = IF phase = "Rejected" THEN "Rejected" ELSE "Terminated"
    /\ UNCHANGED <<backend, launchAgent, launchAccess, adapterAgent, adapterAccess,
                   sameWorkspace, sameAccountHome, disjointPaths, exeOutsideWorkspace,
                   envClean, netMode, usedConfinedLauncher, guardAlive, dropRequested,
                   proofMinted, proofAgent, proofAccess>>

ReleaseGuardAfterReap ==
    /\ ~processAlive
    /\ guardAlive
    /\ guardAlive' = FALSE
    /\ UNCHANGED <<backend, launchAgent, launchAccess, adapterAgent, adapterAccess,
                   sameWorkspace, sameAccountHome, disjointPaths, exeOutsideWorkspace,
                   envClean, netMode, usedConfinedLauncher, phase, processAlive, dropRequested,
                   proofMinted, proofAgent, proofAccess>>

Stutter ==
    /\ phase \in {"Rejected", "Terminated"}
    /\ ~processAlive
    /\ ~guardAlive
    /\ UNCHANGED vars

Next ==
    \/ LaunchConfined
    \/ LaunchUnconfined
    \/ Dispatch
    \/ DropEarly
    \/ TerminateProcess
    \/ ReleaseGuardAfterReap
    \/ Stutter

Fairness ==
    /\ WF_vars(LaunchConfined \/ LaunchUnconfined)
    /\ WF_vars(TerminateProcess)
    /\ WF_vars(ReleaseGuardAfterReap)

Spec == Init /\ [][Next]_vars /\ Fairness

NoUnconfinedNativeDispatch ==
    (phase = "Dispatched") =>
        /\ BackendVerified(backend)
        /\ usedConfinedLauncher
        /\ proofMinted
        /\ guardAlive
        /\ disjointPaths
        /\ exeOutsideWorkspace
        /\ envClean
        /\ NetworkAllowed(netMode)
        /\ proofAgent = adapterAgent
        /\ proofAccess = adapterAccess
        /\ sameWorkspace
        /\ sameAccountHome

UnconfinedNeverDispatches == (~usedConfinedLauncher) => (~proofMinted /\ phase # "Dispatched")
NoAccessModeEscalation == (phase = "Dispatched") => (launchAccess = adapterAccess)
NoExfiltrationOrEmptyNetworkLaunch ==
    (netMode \in {"EmptyGrant", "SendPublic", "FetchPublic"}) => (~proofMinted /\ phase # "Dispatched")
GuardOutlivesConfinedProcess == (usedConfinedLauncher /\ processAlive) => guardAlive
UnsupportedBackendFailsClosed == (~BackendVerified(backend)) => (~proofMinted /\ phase # "Dispatched")

EventuallyCleanedUp == <>(phase \in {"Rejected", "Terminated"} /\ ~processAlive /\ ~guardAlive)
====
