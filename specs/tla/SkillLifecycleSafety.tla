---- MODULE SkillLifecycleSafety ----
EXTENDS Naturals, FiniteSets

\* Formal verification model for Phase 1.9:
\* 1. Elimination of self-pinning bypass in regress_staged_skill (operator pin required).
\* 2. Preservation of local package provenance (license + signature/SHA256SUMS checks) during staging.
\* 3. Replacement of ran.flag theater with full-tree immutability + OS-sandboxed verification
\*    for trusted executable skills (untrusted skills NEVER execute).
\* 4. Unified symlink-rejecting tree copy across staging, promotion, and rollback.
\* 5. Rollback validation of revision path segment AND recorded previous_digest.
\* 6. Zero leaked .discover-* temp directories and strict local override preservation.

VARIABLES
    source_has_symlink,
    source_is_package,
    package_policy_ok,
    candidate_has_scripts,
    operator_pin_matches,
    sandbox_available,
    script_syntax_ok,
    local_override,
    prev_rev_path_valid,
    prev_rev_tampered,
    staged_toctou_tampered,
    phase,                  \* "Init" | "Staged" | "Regressed" | "Promoted" | "Rejected" | "RolledBack" | "RollbackFailed"
    trust_passed,
    sandbox_verif_ran,
    sandbox_verif_passed,
    discover_tmp_leaked,
    live_slot               \* "ActiveV1" | "ActiveV2" | "Override"

vars == <<
    source_has_symlink, source_is_package, package_policy_ok, candidate_has_scripts,
    operator_pin_matches, sandbox_available, script_syntax_ok, local_override,
    prev_rev_path_valid, prev_rev_tampered, staged_toctou_tampered,
    phase, trust_passed, sandbox_verif_ran, sandbox_verif_passed,
    discover_tmp_leaked, live_slot
>>

Init ==
    /\ source_has_symlink \in BOOLEAN
    /\ source_is_package \in BOOLEAN
    /\ package_policy_ok \in BOOLEAN
    /\ candidate_has_scripts \in BOOLEAN
    /\ operator_pin_matches \in BOOLEAN
    /\ sandbox_available \in BOOLEAN
    /\ script_syntax_ok \in BOOLEAN
    /\ local_override \in BOOLEAN
    /\ prev_rev_path_valid \in BOOLEAN
    /\ prev_rev_tampered \in BOOLEAN
    /\ staged_toctou_tampered = FALSE
    /\ phase = "Init"
    /\ trust_passed = FALSE
    /\ sandbox_verif_ran = FALSE
    /\ sandbox_verif_passed = FALSE
    /\ discover_tmp_leaked = FALSE
    /\ live_slot = IF local_override THEN "Override" ELSE "ActiveV1"

Stage ==
    /\ phase = "Init"
    \* Unified copy_tree_no_symlinks rejects any symlink in source or enclosing package.
    /\ IF source_has_symlink
       THEN phase' = "Rejected"
       ELSE phase' = "Staged"
    /\ UNCHANGED <<source_has_symlink, source_is_package, package_policy_ok, candidate_has_scripts,
                   operator_pin_matches, sandbox_available, script_syntax_ok, local_override,
                   prev_rev_path_valid, prev_rev_tampered, staged_toctou_tampered,
                   trust_passed, sandbox_verif_ran, sandbox_verif_passed,
                   discover_tmp_leaked, live_slot>>

Regress ==
    /\ phase = "Staged"
    /\ LET trust_ok ==
            /\ operator_pin_matches
            /\ (~source_is_package \/ package_policy_ok)
           need_sandbox == trust_ok /\ candidate_has_scripts
           sbox_ok == IF need_sandbox THEN (sandbox_available /\ script_syntax_ok) ELSE TRUE
       IN /\ trust_passed' = trust_ok
          /\ sandbox_verif_ran' = need_sandbox
          /\ sandbox_verif_passed' = (trust_ok /\ sbox_ok)
          \* RAII TempDirGuard cleans up temporary discovery wrapper unconditionally.
          /\ discover_tmp_leaked' = FALSE
          /\ phase' = "Regressed"
    /\ UNCHANGED <<source_has_symlink, source_is_package, package_policy_ok, candidate_has_scripts,
                   operator_pin_matches, sandbox_available, script_syntax_ok, local_override,
                   prev_rev_path_valid, prev_rev_tampered, staged_toctou_tampered, live_slot>>

\* Attacker mutates staged_dir after regress_staged_skill and before promote_staged_skill.
TamperStagedBeforePromote ==
    /\ phase = "Regressed"
    /\ ~staged_toctou_tampered
    /\ staged_toctou_tampered' = TRUE
    /\ UNCHANGED <<source_has_symlink, source_is_package, package_policy_ok, candidate_has_scripts,
                   operator_pin_matches, sandbox_available, script_syntax_ok, local_override,
                   prev_rev_path_valid, prev_rev_tampered, phase, trust_passed,
                   sandbox_verif_ran, sandbox_verif_passed, discover_tmp_leaked, live_slot>>

Promote ==
    /\ phase = "Regressed"
    /\ IF local_override
       THEN /\ phase' = "Rejected"
            /\ live_slot' = live_slot
       ELSE IF (trust_passed /\ sandbox_verif_passed /\ ~staged_toctou_tampered)
            THEN /\ phase' = "Promoted"
                 /\ live_slot' = "ActiveV2"
            ELSE /\ phase' = "Rejected"
                 /\ live_slot' = live_slot
    /\ UNCHANGED <<source_has_symlink, source_is_package, package_policy_ok, candidate_has_scripts,
                   operator_pin_matches, sandbox_available, script_syntax_ok, local_override,
                   prev_rev_path_valid, prev_rev_tampered, staged_toctou_tampered,
                   trust_passed, sandbox_verif_ran, sandbox_verif_passed, discover_tmp_leaked>>

Rollback ==
    /\ phase = "Promoted"
    /\ IF (~local_override /\ prev_rev_path_valid /\ ~prev_rev_tampered)
       THEN /\ phase' = "RolledBack"
            /\ live_slot' = "ActiveV1"
       ELSE /\ phase' = "RollbackFailed"
            /\ live_slot' = live_slot
    /\ UNCHANGED <<source_has_symlink, source_is_package, package_policy_ok, candidate_has_scripts,
                   operator_pin_matches, sandbox_available, script_syntax_ok, local_override,
                   prev_rev_path_valid, prev_rev_tampered, staged_toctou_tampered,
                   trust_passed, sandbox_verif_ran, sandbox_verif_passed, discover_tmp_leaked>>

Stutter ==
    /\ phase \in {"Rejected", "RolledBack", "RollbackFailed"}
    /\ UNCHANGED vars

Next ==
    \/ Stage
    \/ Regress
    \/ TamperStagedBeforePromote
    \/ Promote
    \/ Rollback
    \/ Stutter

Spec == Init /\ [][Next]_vars

\* Invariant 1: No self-pinning bypass; promotion strictly requires operator pin match,
\* preserved package policy, zero symlinks, and zero TOCTOU tamper.
PromotionRequiresFullTrustAndPin ==
    (phase = "Promoted") =>
        /\ operator_pin_matches
        /\ ~source_has_symlink
        /\ (~source_is_package \/ package_policy_ok)
        /\ (~candidate_has_scripts \/ (sandbox_available /\ script_syntax_ok))
        /\ ~staged_toctou_tampered
        /\ ~local_override

\* Invariant 2: Untrusted skills NEVER invoke sandbox verification / scripts.
UntrustedNeverExecutesScripts ==
    sandbox_verif_ran => (trust_passed /\ candidate_has_scripts)

\* Invariant 3: Rollback succeeds ONLY when previous revision path is valid and digest matches.
RollbackRequiresValidPathAndDigest ==
    (phase = "RolledBack") => (prev_rev_path_valid /\ ~prev_rev_tampered /\ ~local_override)

\* Invariant 4: Local overrides are NEVER overwritten across promote or rollback.
LocalOverridesAlwaysPreserved ==
    local_override => (live_slot = "Override")

\* Invariant 5: Temporary discovery directories never leak.
NoLeakedDiscoverDirs ==
    ~discover_tmp_leaked

====
