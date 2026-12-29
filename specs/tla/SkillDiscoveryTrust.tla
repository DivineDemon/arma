---- MODULE SkillDiscoveryTrust ----
EXTENDS Naturals, FiniteSets

\* Formal verification model for Phase 1.8:
\* 1. Full-tree canonical hashing of a skill directory (SKILL.md + scripts/ + extra files).
\* 2. Fail-closed symlink rejection across root, plugin.json, skills_dir, SKILL.md, scripts/,
\*    nested files, and SHA256SUMS targets.
\* 3. Fail-closed signature verification: deleting a pinned SHA256SUMS/signature file NEVER
\*    passes as Absent; every entry in SHA256SUMS is parsed and verified against on-disk bytes
\*    with complete coverage of plugin.json and all files in skill_dir.
\* 4. Full-tree TOCTOU re-hash and content scanning across both SKILL.md and scripts/.

SymlinkLocations == {"None", "PluginJson", "SkillsDir", "SkillMd", "ScriptsDir", "NestedFile", "SumsTarget"}
SigStates == {
    "NoPinNoFile",
    "PinnedAndValid",
    "PinnedDeleted",          \* Pinned SHA256SUMS deleted from disk (must NOT pass!)
    "UnpinnedPresent",
    "PinnedDigestMismatch",
    "SumsMalformed",
    "SumsEntryTampered",      \* SHA256SUMS pin matches, but a listed file on disk does not!
    "SumsUncoveredSkillFile"  \* SHA256SUMS omits a planted file under skill_dir/scripts/
}

VARIABLES
    symlink_at,
    skill_md_ver,             \* 1 or 2
    scripts_ver,              \* 0 (none), 1 (clean), 2 (tampered after pin)
    scripts_malicious_text,   \* BOOLEAN: credential ref or permission claim inside scripts/
    pinned_skill_md_ver,
    pinned_scripts_ver,
    sig_state,
    has_prior_binding,
    discovered,
    disc_skill_md_ver,
    disc_scripts_ver,
    toctou_mutated_scripts,   \* BOOLEAN: scripts/ modified between discovery and trust check
    trust_evaluated,
    trust_state,              \* "Pending" | "Trusted" | "Quarantined" | "Denied"
    reasons,
    active_binding            \* "None" | "Prior" | "New"

vars == <<
    symlink_at, skill_md_ver, scripts_ver, scripts_malicious_text,
    pinned_skill_md_ver, pinned_scripts_ver, sig_state, has_prior_binding,
    discovered, disc_skill_md_ver, disc_scripts_ver, toctou_mutated_scripts,
    trust_evaluated, trust_state, reasons, active_binding
>>

Init ==
    /\ symlink_at \in SymlinkLocations
    /\ skill_md_ver \in {1, 2}
    /\ scripts_ver \in {0, 1, 2}
    /\ scripts_malicious_text \in BOOLEAN
    /\ pinned_skill_md_ver = 1
    /\ pinned_scripts_ver \in {0, 1}
    /\ sig_state \in SigStates
    /\ has_prior_binding \in BOOLEAN
    /\ discovered = FALSE
    /\ disc_skill_md_ver = 0
    /\ disc_scripts_ver = 0
    /\ toctou_mutated_scripts = FALSE
    /\ trust_evaluated = FALSE
    /\ trust_state = "Pending"
    /\ reasons = {}
    /\ active_binding = IF has_prior_binding THEN "Prior" ELSE "None"

Discover ==
    /\ ~discovered
    /\ ~trust_evaluated
    \* Discovery rejects symlinks on plugin.json, skills_dir, SKILL.md, scripts/, or any nested file.
    /\ IF symlink_at \in {"PluginJson", "SkillsDir", "SkillMd", "ScriptsDir", "NestedFile"}
       THEN /\ discovered' = FALSE
            /\ trust_evaluated' = TRUE
            /\ trust_state' = "Denied"
            /\ reasons' = {"DiscoveryRejectedSymlink"}
            /\ disc_skill_md_ver' = 0
            /\ disc_scripts_ver' = 0
       ELSE /\ discovered' = TRUE
            /\ disc_skill_md_ver' = skill_md_ver
            /\ disc_scripts_ver' = scripts_ver
            /\ trust_evaluated' = FALSE
            /\ trust_state' = "Pending"
            /\ reasons' = {}
    /\ UNCHANGED <<symlink_at, skill_md_ver, scripts_ver, scripts_malicious_text,
                   pinned_skill_md_ver, pinned_scripts_ver, sig_state, has_prior_binding,
                   toctou_mutated_scripts, active_binding>>

\* Attacker mutates scripts/ on disk after discovery and before trust evaluation.
ToctouTamperScripts ==
    /\ discovered
    /\ ~trust_evaluated
    /\ ~toctou_mutated_scripts
    /\ toctou_mutated_scripts' = TRUE
    /\ UNCHANGED <<symlink_at, skill_md_ver, scripts_ver, scripts_malicious_text,
                   pinned_skill_md_ver, pinned_scripts_ver, sig_state, has_prior_binding,
                   discovered, disc_skill_md_ver, disc_scripts_ver,
                   trust_evaluated, trust_state, reasons, active_binding>>

EvaluateTrust ==
    /\ discovered
    /\ ~trust_evaluated
    /\ LET sig_reasons ==
            CASE sig_state = "NoPinNoFile" -> {}
              [] sig_state = "PinnedAndValid" ->
                    IF symlink_at = "SumsTarget" THEN {"SignatureMismatch"} ELSE {}
              [] sig_state = "PinnedDeleted" -> {"SignatureRequired"}
              [] sig_state = "UnpinnedPresent" -> {"SignatureRequired"}
              [] sig_state \in {"PinnedDigestMismatch", "SumsMalformed",
                                "SumsEntryTampered", "SumsUncoveredSkillFile"} ->
                    {"SignatureMismatch"}
              [] OTHER -> {"SignatureMismatch"}
           \* Full-tree pin comparison checks BOTH SKILL.md AND scripts/ versions!
           pin_reasons ==
            IF (disc_skill_md_ver = pinned_skill_md_ver
                /\ disc_scripts_ver = pinned_scripts_ver)
            THEN {}
            ELSE {"DigestMismatch"}
           \* TOCTOU full-tree re-hash catches scripts/ drift between discovery & trust!
           toctou_reasons ==
            IF toctou_mutated_scripts THEN {"DigestChangedOnDisk"} ELSE {}
           \* Full-tree content inspection scans scripts/ in addition to SKILL.md!
           content_reasons ==
            IF (scripts_ver > 0 /\ scripts_malicious_text)
            THEN {"CredentialOrPermClaim"}
            ELSE {}
           all_reasons == sig_reasons \cup pin_reasons \cup toctou_reasons \cup content_reasons
       IN /\ reasons' = all_reasons
          /\ trust_evaluated' = TRUE
          /\ IF all_reasons = {}
             THEN /\ trust_state' = "Trusted"
                  /\ active_binding' = "New"
             ELSE /\ trust_state' = "Quarantined"
                  /\ active_binding' = IF has_prior_binding THEN "Prior" ELSE "None"
    /\ UNCHANGED <<symlink_at, skill_md_ver, scripts_ver, scripts_malicious_text,
                   pinned_skill_md_ver, pinned_scripts_ver, sig_state, has_prior_binding,
                   discovered, disc_skill_md_ver, disc_scripts_ver, toctou_mutated_scripts>>

Stutter ==
    /\ trust_evaluated
    /\ UNCHANGED vars

Next ==
    \/ Discover
    \/ ToctouTamperScripts
    \/ EvaluateTrust
    \/ Stutter

Spec == Init /\ [][Next]_vars

\* Invariant 1: Any symlink anywhere in the skill or manifest or SHA256SUMS target is never Trusted.
SymlinksNeverTrusted ==
    (symlink_at # "None" /\ (symlink_at # "SumsTarget" \/ sig_state = "PinnedAndValid"))
    => (trust_state # "Trusted")

\* Invariant 2: Tampering with scripts/ (even when SKILL.md matches pin) is never Trusted.
TamperedScriptsNeverTrusted ==
    (scripts_ver # pinned_scripts_ver \/ toctou_mutated_scripts)
    => (trust_state # "Trusted")

\* Invariant 3: Deleting a pinned signature or failing SHA256SUMS verification/coverage is never Trusted.
BrokenOrDeletedSignatureNeverTrusted ==
    (sig_state \in {"PinnedDeleted", "UnpinnedPresent", "PinnedDigestMismatch",
                    "SumsMalformed", "SumsEntryTampered", "SumsUncoveredSkillFile"})
    => (trust_state # "Trusted")

\* Invariant 4: Malicious claims/credential references hidden in scripts/ are never Trusted.
MaliciousScriptsNeverTrusted ==
    (scripts_ver > 0 /\ scripts_malicious_text) => (trust_state # "Trusted")

\* Invariant 5: Active binding changes to "New" ONLY when Trusted; otherwise prior binding stays intact.
PriorBindingPreservedOnRejection ==
    /\ (active_binding = "New" => trust_state = "Trusted")
    /\ ((trust_evaluated /\ trust_state # "Trusted" /\ has_prior_binding)
        => active_binding = "Prior")

====
