---- MODULE AntigravityTurnEvidence ----
EXTENDS Naturals, FiniteSets

\* Exhaustive formal safety specification for Phase 1.5:
\* Sealed `NativeExecutionEvidence` constructor + `require_native_execution()`
\* and session-bound `NativeContainment` enforcement inside
\* `AntigravityTurnSession::run_turn()`.
\*
\* Threat vectors modeled:
\* 1. Unsupported OS sandbox backend (`~BackendVerified(backend)`)
\* 2. Cross-agent `NativeContainment` laundering (`Codex` or `OpenCode` proof
\*    passed into `NativeExecutionEvidence::new`)
\* 3. Evidence laundering onto an unconfined `AntigravityTurnSession` opened via
\*    `AntigravityConnection::connect` / `resume` (`sessionConfined = FALSE`)
\* 4. Foreign-containment evidence substitution (mismatched workspace,
\*    account_home, workspace_access, or network_scoped posture)
\* 5. Billing / no-overage violation (mismatched `account_id` or expired
\*    `valid_until`)

CONSTANTS
    Backends,           \* {"LinuxBuiltIn", "LinuxBubblewrap", "MacOsSeatbelt", "Unsupported"}
    Agents,             \* {"Antigravity", "Codex", "OpenCode"}
    AccessModes         \* {"ReadOnly", "WorkspaceWrite"}

VARIABLES
    backend,
    sessionConfined,
    sessionAccess,
    sessionNetScoped,
    proofSourceAgent,
    proofSameWorkspace,
    proofSameAccountHome,
    proofAccess,
    proofNetScoped,
    evidenceSameAccount,
    evidenceExpired,
    phase,              \* "Init" | "Minted" | "Terminal"
    evidenceMinted,
    outcome             \* "Pending" | "MintPolicyDenied" | "PolicyDenied" | "SpendingUnverified" | "Dispatched"

vars == <<
    backend, sessionConfined, sessionAccess, sessionNetScoped,
    proofSourceAgent, proofSameWorkspace, proofSameAccountHome,
    proofAccess, proofNetScoped, evidenceSameAccount, evidenceExpired,
    phase, evidenceMinted, outcome
>>

BackendVerified(b) == b \in {"LinuxBuiltIn", "LinuxBubblewrap", "MacOsSeatbelt"}

ContainmentMatches ==
    /\ proofSourceAgent = "Antigravity"
    /\ proofSameWorkspace = TRUE
    /\ proofSameAccountHome = TRUE
    /\ proofAccess = sessionAccess
    /\ proofNetScoped = sessionNetScoped

Init ==
    /\ backend \in Backends
    /\ sessionConfined \in BOOLEAN
    /\ sessionAccess \in AccessModes
    /\ sessionNetScoped \in BOOLEAN
    /\ proofSourceAgent \in Agents
    /\ proofSameWorkspace \in BOOLEAN
    /\ proofSameAccountHome \in BOOLEAN
    /\ proofAccess \in AccessModes
    /\ proofNetScoped \in BOOLEAN
    /\ evidenceSameAccount \in BOOLEAN
    /\ evidenceExpired \in BOOLEAN
    /\ phase = "Init"
    /\ evidenceMinted = FALSE
    /\ outcome = "Pending"

\* Step 1: Sealed `NativeExecutionEvidence::new(account_id, containment, valid_until)`
MintEvidence ==
    /\ phase = "Init"
    /\ IF BackendVerified(backend) /\ proofSourceAgent = "Antigravity"
       THEN
          /\ phase' = "Minted"
          /\ evidenceMinted' = TRUE
          /\ outcome' = "Pending"
       ELSE
          /\ phase' = "Terminal"
          /\ evidenceMinted' = FALSE
          /\ outcome' = "MintPolicyDenied"
    /\ UNCHANGED <<
        backend, sessionConfined, sessionAccess, sessionNetScoped,
        proofSourceAgent, proofSameWorkspace, proofSameAccountHome,
        proofAccess, proofNetScoped, evidenceSameAccount, evidenceExpired
       >>

\* Step 2: `AntigravityTurnSession::run_turn(..., &evidence, ...)`
RunTurn ==
    /\ phase = "Minted"
    /\ evidenceMinted = TRUE
    /\ phase' = "Terminal"
    /\ outcome' =
        IF ~BackendVerified(backend) THEN "PolicyDenied"
        ELSE IF ~sessionConfined THEN "PolicyDenied"
        ELSE IF ~ContainmentMatches THEN "PolicyDenied"
        ELSE IF (~evidenceSameAccount \/ evidenceExpired) THEN "SpendingUnverified"
        ELSE "Dispatched"
    /\ UNCHANGED <<
        backend, sessionConfined, sessionAccess, sessionNetScoped,
        proofSourceAgent, proofSameWorkspace, proofSameAccountHome,
        proofAccess, proofNetScoped, evidenceSameAccount, evidenceExpired,
        evidenceMinted
       >>

Done ==
    /\ phase = "Terminal"
    /\ UNCHANGED vars

Next ==
    \/ MintEvidence
    \/ RunTurn
    \/ Done

Spec == Init /\ [][Next]_vars

\* ======================= SAFETY INVARIANTS =======================

\* 1. Non-Antigravity `NativeContainment` proofs (Codex/OpenCode) can NEVER
\*    mint an `Antigravity` `NativeExecutionEvidence` or dispatch a turn.
NoCrossAgentEvidenceMint ==
    (proofSourceAgent # "Antigravity") =>
        (~evidenceMinted /\ outcome # "Dispatched")

\* 2. Unsupported OS sandbox backends NEVER mint evidence or dispatch turns.
NoUnsupportedBackendMintOrDispatch ==
    (~BackendVerified(backend)) =>
        (~evidenceMinted /\ outcome # "Dispatched")

\* 3. An unconfined `AntigravityTurnSession` (`connect` / `resume`) ALWAYS fails
\*    closed with `PolicyDenied`, even if the caller holds valid minted evidence.
UnconfinedSessionAlwaysPolicyDenied ==
    (~sessionConfined /\ phase = "Terminal" /\ evidenceMinted) =>
        (outcome = "PolicyDenied")

\* 4. Containment mismatches (workspace, account_home, access mode, network
\*    posture) ALWAYS fail closed with `PolicyDenied` and are NEVER masked as
\*    `SpendingUnverified`.
ContainmentDominatesSpending ==
    (phase = "Terminal" /\ evidenceMinted /\ (~sessionConfined \/ ~ContainmentMatches)) =>
        (outcome = "PolicyDenied")

\* 5. When containment is verified and matched, expired or wrong-account
\*    evidence ALWAYS fails closed with `SpendingUnverified`.
ExpiredOrWrongAccountSpendingUnverified ==
    (phase = "Terminal" /\ evidenceMinted /\ BackendVerified(backend)
     /\ sessionConfined /\ ContainmentMatches
     /\ (~evidenceSameAccount \/ evidenceExpired)) =>
        (outcome = "SpendingUnverified")

\* 6. A turn is dispatched ONLY when OS backend, confined session, Antigravity
\*    proof, workspace/home/access/network posture, account ID, and expiry ALL hold.
DispatchedImpliesFullContainmentAndSpending ==
    (outcome = "Dispatched") =>
        /\ BackendVerified(backend)
        /\ evidenceMinted = TRUE
        /\ sessionConfined = TRUE
        /\ ContainmentMatches
        /\ evidenceSameAccount = TRUE
        /\ evidenceExpired = FALSE

====
