---- MODULE SkillLifecycleSafety ----
EXTENDS Naturals, FiniteSets

(*
 * Multi-step TLA+ model of `crates/intelligence/src/skill_lifecycle.rs` (S0.7).
 *
 * Models:
 *   - Sealed `SkillRegressionReport` bound to `(stagedDigest, revisionId, verifiedInProcess)`.
 *   - Replay attacks (v1 report presented against v2 staged dir) and JSON-deserialized
 *     forged reports (`verifiedInProcess = FALSE`) are rejected fail-closed!
 *   - Post-regression TOCTOU tamper inside `atomic_replace_dir`.
 *   - Non-shell scripts under `scripts/` fail closed in sandboxed verification.
 *   - Double rollback `v1 -> v2 -> v1 -> v2` preserving archive integrity.
 *)

VARIABLES
    stagedVersion,      \* 1 or 2
    pinMatches,
    hasNonShellScript,
    localOverride,
    stagedTampered,
    reportBoundVer,     \* 0 (none) | 1 | 2
    reportVerified,     \* BOOLEAN: sealed verified_in_process witness
    reportPassed,
    phase,              \* "Staged" | "Regressed" | "Promoted" | "Rejected"
    activeVer,          \* 0 (none) | 1 | 2
    prevVer,            \* 0 (none) | 1 | 2
    prevArchiveValid,
    rollbackCount,
    scriptsRan

vars == <<stagedVersion, pinMatches, hasNonShellScript, localOverride, stagedTampered,
          reportBoundVer, reportVerified, reportPassed, phase, activeVer, prevVer,
          prevArchiveValid, rollbackCount, scriptsRan>>

TypeOK ==
    /\ stagedVersion \in {1, 2}
    /\ pinMatches \in BOOLEAN
    /\ hasNonShellScript \in BOOLEAN
    /\ localOverride \in BOOLEAN
    /\ stagedTampered \in BOOLEAN
    /\ reportBoundVer \in {0, 1, 2}
    /\ reportVerified \in BOOLEAN
    /\ reportPassed \in BOOLEAN
    /\ phase \in {"Staged", "Regressed", "Promoted", "Rejected"}
    /\ activeVer \in {0, 1, 2}
    /\ prevVer \in {0, 1, 2}
    /\ prevArchiveValid \in BOOLEAN
    /\ rollbackCount \in 0..2
    /\ scriptsRan \in BOOLEAN

Init ==
    /\ stagedVersion \in {1, 2}
    /\ pinMatches \in BOOLEAN
    /\ hasNonShellScript \in BOOLEAN
    /\ localOverride \in BOOLEAN
    /\ stagedTampered = FALSE
    /\ reportBoundVer = 0
    /\ reportVerified = FALSE
    /\ reportPassed = FALSE
    /\ phase = "Staged"
    /\ activeVer = 1
    /\ prevVer = 0
    /\ prevArchiveValid \in BOOLEAN
    /\ rollbackCount = 0
    /\ scriptsRan = FALSE

Regress ==
    /\ phase = "Staged"
    /\ reportBoundVer' = stagedVersion
    /\ reportVerified' = TRUE
    /\ reportPassed' = (pinMatches /\ ~hasNonShellScript)
    /\ scriptsRan' = (pinMatches /\ ~hasNonShellScript)
    /\ phase' = "Regressed"
    /\ UNCHANGED <<stagedVersion, pinMatches, hasNonShellScript, localOverride, stagedTampered,
                   activeVer, prevVer, prevArchiveValid, rollbackCount>>

\* Attacker replays a report from another version or a deserialized forged report.
ForgeOrReplayReport ==
    /\ phase = "Regressed"
    /\ reportVerified
    /\ \/ reportVerified' = FALSE /\ UNCHANGED reportBoundVer
       \/ reportBoundVer' = (IF stagedVersion = 1 THEN 2 ELSE 1) /\ UNCHANGED reportVerified
    /\ UNCHANGED <<stagedVersion, pinMatches, hasNonShellScript, localOverride, stagedTampered,
                   reportPassed, phase, activeVer, prevVer, prevArchiveValid, rollbackCount, scriptsRan>>

TamperStaged ==
    /\ phase = "Regressed"
    /\ ~stagedTampered
    /\ stagedTampered' = TRUE
    /\ UNCHANGED <<stagedVersion, pinMatches, hasNonShellScript, localOverride,
                   reportBoundVer, reportVerified, reportPassed, phase, activeVer,
                   prevVer, prevArchiveValid, rollbackCount, scriptsRan>>

Promote ==
    /\ phase = "Regressed"
    /\ IF /\ ~localOverride
          /\ reportVerified
          /\ reportBoundVer = stagedVersion
          /\ reportPassed
          /\ ~stagedTampered
       THEN /\ prevVer' = activeVer
            /\ activeVer' = stagedVersion
            /\ phase' = "Promoted"
       ELSE /\ phase' = "Rejected"
            /\ UNCHANGED <<activeVer, prevVer>>
    /\ UNCHANGED <<stagedVersion, pinMatches, hasNonShellScript, localOverride, stagedTampered,
                   reportBoundVer, reportVerified, reportPassed, prevArchiveValid, rollbackCount, scriptsRan>>

Rollback ==
    /\ phase = "Promoted"
    /\ rollbackCount < 2
    /\ ~localOverride
    /\ prevVer # 0
    /\ prevArchiveValid
    /\ activeVer' = prevVer
    /\ prevVer' = activeVer
    /\ rollbackCount' = rollbackCount + 1
    /\ UNCHANGED <<stagedVersion, pinMatches, hasNonShellScript, localOverride, stagedTampered,
                   reportBoundVer, reportVerified, reportPassed, phase, prevArchiveValid, scriptsRan>>

Stutter ==
    /\ phase \in {"Promoted", "Rejected"}
    /\ UNCHANGED vars

Next ==
    \/ Regress
    \/ ForgeOrReplayReport
    \/ TamperStaged
    \/ Promote
    \/ Rollback
    \/ Stutter

Fairness ==
    /\ WF_vars(Regress)
    /\ WF_vars(Promote)

Spec == Init /\ [][Next]_vars /\ Fairness

PromotionRequiresSealedBinding ==
    (phase = "Promoted") =>
        (reportVerified /\ reportBoundVer = stagedVersion /\ reportPassed
         /\ pinMatches /\ ~hasNonShellScript /\ ~stagedTampered /\ ~localOverride)

UntrustedNeverRunsScripts == scriptsRan => (pinMatches /\ ~hasNonShellScript)
OverrideNeverReplaced == localOverride => (phase # "Promoted" /\ activeVer = 1)
RollbackPreservesArchive == (rollbackCount > 0) => (prevArchiveValid /\ activeVer \in {1, 2})

EventuallyDecided == [](phase = "Staged" => <>(phase \in {"Promoted", "Rejected"}))
====
