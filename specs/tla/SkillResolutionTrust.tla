---- MODULE SkillResolutionTrust ----
EXTENDS Naturals, FiniteSets

\* Formal verification model for Phase 1.10:
\* 1. Mandatory SkillTrustReport enforcement in resolve_skills and compose_skills
\*    (Trusted state + matching index/discovery/active_binding digest).
\* 2. Fail-closed duplicate skill-name shadowing rejection across SkillMetadataIndex,
\*    resolve_skills, and compose_skills (never silently overwriting earlier skills).
\* 3. Enforcement of disable_model_invocation (blocked from default queries,
\*    SkillSelectionModel, and default composition).
\* 4. FilesystemBodyLoader TOCTOU defense: no-symlink read + SKILL.md SHA-256 +
\*    full-tree digest re-verification before returning body text.

TrustStatuses == {"Trusted", "Quarantined", "Denied", "Absent", "StaleDigest"}
DiskStates == {"Clean", "SkillMdTampered", "ScriptTampered", "SymlinkReplaced"}

VARIABLES
    has_duplicate_name,
    trust_status,
    disable_model_invocation,
    include_model_disabled,
    disk_state,
    indexed,
    sent_to_model,
    resolved,
    composed,
    body_loaded,
    outcome            \* "Init" | "Indexed" | "Selected" | "RejectedDuplicate" | "RejectedUntrusted" | "RejectedModelDisabled" | "RejectedToctou"

vars == <<
    has_duplicate_name, trust_status, disable_model_invocation, include_model_disabled,
    disk_state, indexed, sent_to_model, resolved, composed, body_loaded, outcome
>>

Init ==
    /\ has_duplicate_name \in BOOLEAN
    /\ trust_status \in TrustStatuses
    /\ disable_model_invocation \in BOOLEAN
    /\ include_model_disabled \in BOOLEAN
    /\ disk_state = "Clean"
    /\ indexed = FALSE
    /\ sent_to_model = FALSE
    /\ resolved = FALSE
    /\ composed = FALSE
    /\ body_loaded = FALSE
    /\ outcome = "Init"

BuildIndex ==
    /\ outcome = "Init"
    \* Duplicate skill names are quarantined out of SkillMetadataIndex (no silent overwrite).
    /\ IF has_duplicate_name
       THEN /\ indexed' = FALSE
            /\ outcome' = "RejectedDuplicate"
       ELSE /\ indexed' = TRUE
            /\ outcome' = "Indexed"
    /\ UNCHANGED <<has_duplicate_name, trust_status, disable_model_invocation,
                   include_model_disabled, disk_state, sent_to_model,
                   resolved, composed, body_loaded>>

\* Attacker mutates disk between discovery/trust and FilesystemBodyLoader::load_body.
MutateDisk(bad) ==
    /\ outcome = "Indexed"
    /\ disk_state = "Clean"
    /\ bad \in {"SkillMdTampered", "ScriptTampered", "SymlinkReplaced"}
    /\ disk_state' = bad
    /\ UNCHANGED <<has_duplicate_name, trust_status, disable_model_invocation,
                   include_model_disabled, indexed, sent_to_model,
                   resolved, composed, body_loaded, outcome>>

ResolveOrCompose(is_compose) ==
    /\ outcome = "Indexed"
    /\ IF has_duplicate_name
       THEN /\ outcome' = "RejectedDuplicate"
            /\ sent_to_model' = FALSE
            /\ resolved' = FALSE
            /\ composed' = FALSE
            /\ body_loaded' = FALSE
       ELSE IF trust_status # "Trusted"
       THEN /\ outcome' = "RejectedUntrusted"
            /\ sent_to_model' = FALSE
            /\ resolved' = FALSE
            /\ composed' = FALSE
            /\ body_loaded' = FALSE
       ELSE IF disable_model_invocation /\ ~include_model_disabled
       THEN /\ outcome' = "RejectedModelDisabled"
            /\ sent_to_model' = FALSE
            /\ resolved' = FALSE
            /\ composed' = FALSE
            /\ body_loaded' = FALSE
       ELSE \* Eligible candidate; SkillSelectionModel only sees non-model-disabled skills.
            /\ sent_to_model' = (~is_compose /\ ~disable_model_invocation)
            /\ IF disk_state = "Clean"
               THEN /\ body_loaded' = TRUE
                    /\ resolved' = ~is_compose
                    /\ composed' = is_compose
                    /\ outcome' = "Selected"
               ELSE \* FilesystemBodyLoader re-verifies no-symlink + SKILL.md SHA-256 + tree digest.
                    /\ body_loaded' = FALSE
                    /\ resolved' = FALSE
                    /\ composed' = FALSE
                    /\ outcome' = "RejectedToctou"
    /\ UNCHANGED <<has_duplicate_name, trust_status, disable_model_invocation,
                   include_model_disabled, disk_state, indexed>>

Stutter ==
    /\ outcome \in {"Selected", "RejectedDuplicate", "RejectedUntrusted",
                    "RejectedModelDisabled", "RejectedToctou"}
    /\ UNCHANGED vars

Next ==
    \/ BuildIndex
    \/ \E bad \in {"SkillMdTampered", "ScriptTampered", "SymlinkReplaced"} : MutateDisk(bad)
    \/ ResolveOrCompose(FALSE)
    \/ ResolveOrCompose(TRUE)
    \/ Stutter

Spec == Init /\ [][Next]_vars

\* Invariant 1: Untrusted or stale-digest skills are never resolved, composed, or loaded.
NoUntrustedResolutionOrComposition ==
    (resolved \/ composed \/ body_loaded \/ sent_to_model) => (trust_status = "Trusted")

\* Invariant 2: Duplicate skill-name shadowing never enters index, resolution, or composition.
NoDuplicateShadowing ==
    has_duplicate_name => (~indexed /\ ~resolved /\ ~composed /\ ~body_loaded /\ ~sent_to_model)

\* Invariant 3: disable_model_invocation skills are never sent to the selection model
\* and never selected/composed without explicit opt-in.
ModelDisabledNeverModelInvoked ==
    /\ (sent_to_model => ~disable_model_invocation)
    /\ ((disable_model_invocation /\ ~include_model_disabled) => (~resolved /\ ~composed /\ ~body_loaded))

\* Invariant 4: Post-trust disk tampering or symlink replacement fails closed at FilesystemBodyLoader.
BodyLoadToctouFailsClosed ==
    (disk_state # "Clean") => (~body_loaded /\ ~resolved /\ ~composed)

====
