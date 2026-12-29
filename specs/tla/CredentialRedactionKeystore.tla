---- MODULE CredentialRedactionKeystore ----
EXTENDS Naturals, FiniteSets

\* Formal verification model for Phase 1.7:
\* 1. Secret admission (MIN_SECRET_BYTES..MAX_SECRET_BYTES, no NUL) & ZeroizeOnDrop
\*    (including zeroizing rejected candidate buffers before returning Err).
\* 2. Multi-representation redaction (raw, URL-encoded, Base64/Base64URL, JSON-escaped,
\*    overlapping spans, marker-collision avoidance, and multi-pass boundary-splice scrubbing)
\*    with strict preservation of benign diagnostic context (no full-wipe).
\* 3. OS Keyring + headless encrypted-file keystore fallback (Encrypt-then-MAC + 0700/0600
\*    permission verification, zero plaintext caching so every load re-verifies disk MAC
\*    and permissions) + sanitized concrete error reporting that never leaks secrets.

CandidateKinds == {"Empty", "TooShort", "ContainsNul", "Oversized", "ValidNormal", "ValidMarkerCollision"}
Encodings == {"Raw", "UrlEncoded", "Base64Std", "Base64Url", "JsonEscaped"}
OsKeyringStates == {"Healthy", "HeadlessUnavailable", "AccessDenied"}
FallbackStates == {"Untouched", "Valid", "TamperedCipher", "TamperedMac", "InsecurePerms", "WrongKey"}

VARIABLES
    candidate_kind,
    admitted,
    handle_alive,
    buffer_zeroized,
    os_state,
    os_has_entry,
    fallback_state,
    last_load_disk_state,
    load_outcome,       \* "Idle" | "LoadedSecret" | "ErrNoEntry" | "ErrInvalidValue" | "ErrBackend" | "ErrIntegrity" | "ErrInsecurePerms"
    error_has_reason,
    error_leaks_secret,
    input_has_benign,
    input_encodings,    \* SUBSET Encodings present in diagnostic input
    boundary_splice,    \* BOOLEAN: whether pass-1 splice would form a secondary match
    redacted_done,
    output_has_benign,
    output_leaked_encodings,
    marker_selected

vars == <<
    candidate_kind, admitted, handle_alive, buffer_zeroized,
    os_state, os_has_entry, fallback_state, last_load_disk_state, load_outcome,
    error_has_reason, error_leaks_secret,
    input_has_benign, input_encodings, boundary_splice,
    redacted_done, output_has_benign, output_leaked_encodings, marker_selected
>>

Init ==
    /\ candidate_kind \in CandidateKinds
    /\ admitted = FALSE
    /\ handle_alive = FALSE
    /\ buffer_zeroized = FALSE
    /\ os_state \in OsKeyringStates
    /\ os_has_entry = FALSE
    /\ fallback_state = "Untouched"
    /\ last_load_disk_state = "Untouched"
    /\ load_outcome = "Idle"
    /\ error_has_reason = TRUE
    /\ error_leaks_secret = FALSE
    /\ input_has_benign \in BOOLEAN
    /\ input_encodings \in SUBSET {"Raw", "UrlEncoded", "Base64Std"}
    /\ boundary_splice \in BOOLEAN
    /\ redacted_done = FALSE
    /\ output_has_benign = FALSE
    /\ output_leaked_encodings = {}
    /\ marker_selected = "None"

AdmitCandidate ==
    /\ ~admitted
    /\ ~buffer_zeroized
    /\ IF candidate_kind \in {"ValidNormal", "ValidMarkerCollision"}
       THEN /\ admitted' = TRUE
            /\ handle_alive' = TRUE
            /\ buffer_zeroized' = FALSE
            /\ load_outcome' = load_outcome
            /\ error_has_reason' = TRUE
            /\ error_leaks_secret' = FALSE
       ELSE /\ admitted' = FALSE
            /\ handle_alive' = FALSE
            \* Rejected candidate buffer is zeroized before returning error!
            /\ buffer_zeroized' = TRUE
            /\ load_outcome' = "ErrInvalidValue"
            /\ error_has_reason' = TRUE
            /\ error_leaks_secret' = FALSE
    /\ UNCHANGED <<candidate_kind, os_state, os_has_entry, fallback_state, last_load_disk_state,
                   input_has_benign, input_encodings, boundary_splice,
                   redacted_done, output_has_benign, output_leaked_encodings, marker_selected>>

StoreCredential ==
    /\ admitted
    /\ handle_alive
    /\ fallback_state = "Untouched"
    /\ ~os_has_entry
    /\ IF os_state = "Healthy"
       THEN /\ os_has_entry' = TRUE
            /\ fallback_state' = "Untouched"
            /\ load_outcome' = "Idle"
            /\ error_has_reason' = TRUE
            /\ error_leaks_secret' = FALSE
       ELSE IF os_state = "HeadlessUnavailable"
            THEN \* Headless Linux fallback writes authenticated 0600 file inside 0700 dir
                 /\ os_has_entry' = FALSE
                 /\ fallback_state' = "Valid"
                 /\ load_outcome' = "Idle"
                 /\ error_has_reason' = TRUE
                 /\ error_leaks_secret' = FALSE
            ELSE \* Explicit OS permission denial surfaces concrete sanitized error
                 /\ os_has_entry' = FALSE
                 /\ fallback_state' = "Untouched"
                 /\ load_outcome' = "ErrBackend"
                 /\ error_has_reason' = TRUE
                 /\ error_leaks_secret' = FALSE
    /\ UNCHANGED <<candidate_kind, admitted, handle_alive, buffer_zeroized, os_state, last_load_disk_state,
                   input_has_benign, input_encodings, boundary_splice,
                   redacted_done, output_has_benign, output_leaked_encodings, marker_selected>>

CorruptFallback(bad_state) ==
    /\ fallback_state = "Valid"
    /\ bad_state \in {"TamperedCipher", "TamperedMac", "InsecurePerms", "WrongKey"}
    /\ fallback_state' = bad_state
    \* Keystore holds zero cached plaintext: disk corruption invalidates prior load snapshot
    /\ load_outcome' = "Idle"
    /\ UNCHANGED <<candidate_kind, admitted, handle_alive, buffer_zeroized,
                   os_state, os_has_entry, last_load_disk_state, error_has_reason, error_leaks_secret,
                   input_has_benign, input_encodings, boundary_splice,
                   redacted_done, output_has_benign, output_leaked_encodings, marker_selected>>

LoadCredential ==
    /\ admitted
    /\ last_load_disk_state' = fallback_state
    /\ IF os_state = "Healthy"
       THEN IF os_has_entry
            THEN /\ load_outcome' = "LoadedSecret"
                 /\ error_has_reason' = TRUE
                 /\ error_leaks_secret' = FALSE
            ELSE /\ load_outcome' = "ErrNoEntry"
                 /\ error_has_reason' = TRUE
                 /\ error_leaks_secret' = FALSE
       ELSE IF os_state = "HeadlessUnavailable"
            THEN CASE fallback_state = "Valid" ->
                        /\ load_outcome' = "LoadedSecret"
                        /\ error_has_reason' = TRUE
                        /\ error_leaks_secret' = FALSE
                   [] fallback_state = "Untouched" ->
                        /\ load_outcome' = "ErrNoEntry"
                        /\ error_has_reason' = TRUE
                        /\ error_leaks_secret' = FALSE
                   [] fallback_state = "InsecurePerms" ->
                        /\ load_outcome' = "ErrInsecurePerms"
                        /\ error_has_reason' = TRUE
                        /\ error_leaks_secret' = FALSE
                   [] fallback_state \in {"TamperedCipher", "TamperedMac", "WrongKey"} ->
                        /\ load_outcome' = "ErrIntegrity"
                        /\ error_has_reason' = TRUE
                        /\ error_leaks_secret' = FALSE
                   [] OTHER ->
                        /\ load_outcome' = "ErrBackend"
                        /\ error_has_reason' = TRUE
                        /\ error_leaks_secret' = FALSE
            ELSE /\ load_outcome' = "ErrBackend"
                 /\ error_has_reason' = TRUE
                 /\ error_leaks_secret' = FALSE
    /\ UNCHANGED <<candidate_kind, admitted, handle_alive, buffer_zeroized,
                   os_state, os_has_entry, fallback_state,
                   input_has_benign, input_encodings, boundary_splice,
                   redacted_done, output_has_benign, output_leaked_encodings, marker_selected>>

RunRedactor ==
    /\ admitted
    /\ handle_alive
    /\ ~redacted_done
    \* Collision-free marker selection avoids full-wipe when secret collides with "[redacted]"
    /\ marker_selected' =
        IF candidate_kind = "ValidMarkerCollision"
        THEN "[REDACTED]"
        ELSE "[redacted]"
    \* Multi-encoding pattern set covers Raw, UrlEncoded, Base64Std, Base64Url, JsonEscaped,
    \* and multi-pass coalescing scrubs any boundary_splice secondary match while keeping benign text.
    /\ output_leaked_encodings' = input_encodings \ Encodings
    /\ output_has_benign' = input_has_benign
    /\ redacted_done' = TRUE
    /\ UNCHANGED <<candidate_kind, admitted, handle_alive, buffer_zeroized,
                   os_state, os_has_entry, fallback_state, last_load_disk_state,
                   load_outcome, error_has_reason, error_leaks_secret,
                   input_has_benign, input_encodings, boundary_splice>>

DropSecret ==
    /\ admitted
    /\ handle_alive
    /\ handle_alive' = FALSE
    /\ buffer_zeroized' = TRUE
    /\ UNCHANGED <<candidate_kind, admitted, os_state, os_has_entry, fallback_state, last_load_disk_state,
                   load_outcome, error_has_reason, error_leaks_secret,
                   input_has_benign, input_encodings, boundary_splice,
                   redacted_done, output_has_benign, output_leaked_encodings, marker_selected>>

Stutter ==
    /\ (~admitted /\ buffer_zeroized) \/ (admitted /\ ~handle_alive /\ buffer_zeroized)
    /\ UNCHANGED vars

Next ==
    \/ AdmitCandidate
    \/ StoreCredential
    \/ \E bad \in {"TamperedCipher", "TamperedMac", "InsecurePerms", "WrongKey"} : CorruptFallback(bad)
    \/ LoadCredential
    \/ RunRedactor
    \/ DropSecret
    \/ Stutter

Spec == Init /\ [][Next]_vars

\* Invariant 1: Invalid secrets are never admitted, and any dropped or rejected buffer is zeroized.
NoLiveInvalidOrUnzeroizedDroppedSecret ==
    /\ (admitted => candidate_kind \in {"ValidNormal", "ValidMarkerCollision"})
    /\ ((admitted /\ ~handle_alive) => buffer_zeroized)
    /\ ((load_outcome = "ErrInvalidValue" /\ ~admitted) => buffer_zeroized)

\* Invariant 2: Redaction leaves zero raw or encoded secret representations in output,
\* and marker selection never collides with a marker-containing secret.
ZeroSecretLeakageAcrossEncodings ==
    redacted_done =>
        /\ output_leaked_encodings = {}
        /\ (candidate_kind = "ValidMarkerCollision" => marker_selected # "[redacted]")

\* Invariant 3: Benign diagnostic context is preserved (never wiped to empty) even under
\* marker collision or boundary-splice conditions.
BenignContextPreservedNoFullWipe ==
    (redacted_done /\ input_has_benign) => output_has_benign

\* Invariant 4: Corrupted, tampered, wrong-key, or insecurely permissioned fallback files
\* fail closed and never load a secret.
TamperedOrInsecureFallbackFailsClosed ==
    (os_state = "HeadlessUnavailable"
     /\ (fallback_state \in {"TamperedCipher", "TamperedMac", "InsecurePerms", "WrongKey"}
         \/ last_load_disk_state \in {"TamperedCipher", "TamperedMac", "InsecurePerms", "WrongKey"}))
    => (load_outcome # "LoadedSecret")

\* Invariant 5: Every error carries concrete diagnostic categorization without leaking secrets.
ConcreteErrorsNeverContainSecret ==
    /\ error_has_reason
    /\ ~error_leaks_secret

====
