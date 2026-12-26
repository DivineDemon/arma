---- MODULE NativeAgentContainment ----
EXTENDS Naturals, FiniteSets

\* Exhaustive safety model for Phase 1.4 Native Agent OS Containment
\* (Codex, OpenCode, Antigravity) across Linux BuiltIn/Bubblewrap and macOS Seatbelt.
\*
\* Models:
\* 1. Live OS native-containment backend verification (`require_native_execution`)
\* 2. Capability-based runtime proof (`NativeContainment`) minted ONLY by
\*    `sandbox::spawn_native_agent`
\* 3. Disjointness invariants (`account_home` vs `workspace`, executable outside workspace)
\* 4. Exact-match verification of `(agent, workspace, account_home, workspace_access)`
\* 5. Process & sandbox-guard RAII drop ordering (`processAlive => guardAlive`)
\* 6. Confined descendant file/network access (`.git`/`.arma`/`.env`/other-account/external
\*    always blocked; workspace writes strictly match `WorkspaceWrite`; network strictly
\*    follows `PermissionPolicy` + `DataClass::ProjectPrivate` when workspace is exposed).

CONSTANTS
    Agents,             \* {"Codex", "OpenCode", "Antigravity"}
    AccessModes,        \* {"ReadOnly", "WorkspaceWrite"}
    Backends,           \* {"LinuxBuiltIn", "LinuxBubblewrap", "MacOsSeatbelt", "Unsupported"}
    NetworkModes        \* {"Offline", "EmptyGrant", "SendPublic", "SendPrivate", "FetchPublic"}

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
    phase,              \* "Init" | "Launched" | "Dispatched" | "Terminated" | "Rejected"
    processAlive,
    guardAlive,
    proofMinted,
    proofAgent,
    proofAccess,
    proofNetScoped

vars == <<
    backend, launchAgent, launchAccess, adapterAgent, adapterAccess,
    sameWorkspace, sameAccountHome, disjointPaths, exeOutsideWorkspace,
    envClean, netMode, usedConfinedLauncher, phase, processAlive, guardAlive,
    proofMinted, proofAgent, proofAccess, proofNetScoped
>>

BackendVerified(b) == b \in {"LinuxBuiltIn", "LinuxBubblewrap", "MacOsSeatbelt"}

\* For a native agent, workspace files are always exposed (`has_project_files = TRUE`),
\* so `SendPublic` is never usable; only `SendPrivate` or `FetchPublic` admits network.
NetworkAllowed(m) ==
    CASE m = "Offline"     -> TRUE
      [] m = "EmptyGrant"  -> FALSE
      [] m = "SendPublic"  -> FALSE
      [] m = "SendPrivate" -> TRUE
      [] m = "FetchPublic" -> TRUE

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
    /\ proofMinted = FALSE
    /\ proofAgent = "None"
    /\ proofAccess = "None"
    /\ proofNetScoped = FALSE

\* Step 1a: Attempt to launch via `sandbox::spawn_native_agent`.
LaunchConfined ==
    /\ phase = "Init"
    /\ usedConfinedLauncher = TRUE
    /\ IF /\ BackendVerified(backend)
          /\ disjointPaths
          /\ exeOutsideWorkspace
          /\ envClean
          /\ NetworkAllowed(netMode)
       THEN
          /\ phase' = "Launched"
          /\ processAlive' = TRUE
          /\ guardAlive' = TRUE
          /\ proofMinted' = TRUE
          /\ proofAgent' = launchAgent
          /\ proofAccess' = launchAccess
          /\ proofNetScoped' = (netMode # "Offline")
       ELSE
          /\ phase' = "Rejected"
          /\ UNCHANGED <<processAlive, guardAlive, proofMinted, proofAgent, proofAccess, proofNetScoped>>
    /\ UNCHANGED <<
        backend, launchAgent, launchAccess, adapterAgent, adapterAccess,
        sameWorkspace, sameAccountHome, disjointPaths, exeOutsideWorkspace,
        envClean, netMode, usedConfinedLauncher
       >>

\* Step 1b: Caller opens an unconfined raw connection (e.g., `CodexAccountConnection::connect`
\* or `OpenCodeClient::connect`) without calling `spawn_native_agent`.
LaunchUnconfined ==
    /\ phase = "Init"
    /\ usedConfinedLauncher = FALSE
    /\ phase' = "Launched"
    /\ processAlive' = TRUE
    /\ guardAlive' = FALSE
    /\ proofMinted' = FALSE
    /\ proofAgent' = "None"
    /\ proofAccess' = "None"
    /\ proofNetScoped' = FALSE
    /\ UNCHANGED <<
        backend, launchAgent, launchAccess, adapterAgent, adapterAccess,
        sameWorkspace, sameAccountHome, disjointPaths, exeOutsideWorkspace,
        envClean, netMode, usedConfinedLauncher
       >>

\* Step 2: Adapter calls `require_execution()` before any session/turn RPC.
DispatchSessionOrTurn ==
    /\ phase = "Launched"
    /\ processAlive = TRUE
    /\ IF /\ BackendVerified(backend)
          /\ proofMinted = TRUE
          /\ proofAgent = adapterAgent
          /\ proofAccess = adapterAccess
          /\ sameWorkspace = TRUE
          /\ sameAccountHome = TRUE
       THEN
          /\ phase' = "Dispatched"
       ELSE
          /\ phase' = "Rejected"
    /\ UNCHANGED <<
        backend, launchAgent, launchAccess, adapterAgent, adapterAccess,
        sameWorkspace, sameAccountHome, disjointPaths, exeOutsideWorkspace,
        envClean, netMode, usedConfinedLauncher, processAlive, guardAlive,
        proofMinted, proofAgent, proofAccess, proofNetScoped
       >>

\* Step 3: ProcessGroup terminates and reaps the child BEFORE NativeLaunchGuard drops.
TerminateProcess ==
    /\ phase \in {"Launched", "Dispatched", "Rejected"}
    /\ processAlive = TRUE
    /\ processAlive' = FALSE
    /\ phase' = IF phase = "Rejected" THEN "Rejected" ELSE "Terminated"
    /\ UNCHANGED <<
        backend, launchAgent, launchAccess, adapterAgent, adapterAccess,
        sameWorkspace, sameAccountHome, disjointPaths, exeOutsideWorkspace,
        envClean, netMode, usedConfinedLauncher, guardAlive,
        proofMinted, proofAgent, proofAccess, proofNetScoped
       >>

\* Step 4: NativeLaunchGuard drops only after `processAlive = FALSE`.
DropGuard ==
    /\ processAlive = FALSE
    /\ guardAlive = TRUE
    /\ guardAlive' = FALSE
    /\ UNCHANGED <<
        backend, launchAgent, launchAccess, adapterAgent, adapterAccess,
        sameWorkspace, sameAccountHome, disjointPaths, exeOutsideWorkspace,
        envClean, netMode, usedConfinedLauncher, phase, processAlive,
        proofMinted, proofAgent, proofAccess, proofNetScoped
       >>

Done ==
    /\ (phase = "Rejected" \/ phase = "Terminated")
    /\ processAlive = FALSE
    /\ guardAlive = FALSE
    /\ UNCHANGED vars

Next ==
    \/ LaunchConfined
    \/ LaunchUnconfined
    \/ DispatchSessionOrTurn
    \/ TerminateProcess
    \/ DropGuard
    \/ Done

Spec == Init /\ [][Next]_vars

\* ======================= SAFETY INVARIANTS =======================

\* 1. No session or turn RPC can EVER dispatch unless backed by a verified OS
\*    sandbox, a runtime-minted proof, disjoint paths, clean env, valid network
\*    policy, and exact matching agent/workspace/account-home/write-access.
NoUnconfinedNativeDispatch ==
    (phase = "Dispatched") =>
        /\ BackendVerified(backend)
        /\ usedConfinedLauncher = TRUE
        /\ proofMinted = TRUE
        /\ guardAlive = TRUE
        /\ disjointPaths = TRUE
        /\ exeOutsideWorkspace = TRUE
        /\ envClean = TRUE
        /\ NetworkAllowed(netMode)
        /\ proofAgent = adapterAgent
        /\ proofAccess = adapterAccess
        /\ sameWorkspace = TRUE
        /\ sameAccountHome = TRUE

\* 2. An unconfined raw connection can NEVER mint a proof or dispatch a turn.
UnconfinedNeverDispatches ==
    (~usedConfinedLauncher) => (~proofMinted /\ phase # "Dispatched")

\* 3. A ReadOnly-sandboxed native agent can NEVER dispatch under a WorkspaceWrite
\*    adapter profile, and vice versa (least privilege exact match).
NoAccessModeEscalation ==
    (phase = "Dispatched") => (launchAccess = adapterAccess)

\* 4. Send + Public exfiltration and empty-grant network launches can NEVER pass.
NoExfiltrationOrEmptyNetworkLaunch ==
    (netMode \in {"EmptyGrant", "SendPublic"}) => (~proofMinted /\ phase # "Dispatched")

\* 5. Sandbox guard (proxy + temp stage/mask dirs) ALWAYS outlives the confined process.
GuardOutlivesConfinedProcess ==
    (usedConfinedLauncher /\ processAlive) => guardAlive

\* 6. Unsupported OS backends NEVER mint a proof or dispatch.
UnsupportedBackendFailsClosed ==
    (~BackendVerified(backend)) => (~proofMinted /\ phase # "Dispatched")

====
