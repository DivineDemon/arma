---- MODULE SkillDiscoveryTrust ----
EXTENDS Naturals, FiniteSets

(*
 * Multi-step TLA+ model of `crates/intelligence/src/{skills,skill_trust}.rs` (S0.7).
 *
 * Models:
 *   - Symlink rejection across manifest, skills dir, SKILL.md, scripts/, and sums targets.
 *   - `DuplicateName` quarantine even when copies match valid pins.
 *   - `plugin.json` AND `scripts/` TOCTOU mutations between discovery and trust evaluation.
 *   - Non-`SHA256SUMS` `.sig`/`.asc` detached artifacts fail closed (`SignatureMismatch`).
 *   - Exact `(name, Some(pkg))` vs wildcard `(name, None)` pin precedence and conflicts.
 *   - Fairness + non-vacuous liveness `[] (discovered => <> trustEvaluated)`.
 *)

VARIABLES
    symlinkPresent,
    duplicateName,
    manifestToctou,
    scriptsToctou,
    sigKind,            \* "None" | "ValidSha256Sums" | "DetachedSig" | "TamperedSums" | "MissingPinnedSums"
    pinMatch,           \* "ExactMatch" | "WildcardMatch" | "Conflict" | "Mismatch" | "Missing"
    phase,              \* "Init" | "Discovered" | "Evaluated" | "Denied"
    trustState,         \* "Pending" | "Trusted" | "Quarantined" | "Denied"
    hasPriorBinding,
    activeBinding,      \* "None" | "Prior" | "New"
    reasons

vars == <<symlinkPresent, duplicateName, manifestToctou, scriptsToctou, sigKind, pinMatch,
          phase, trustState, hasPriorBinding, activeBinding, reasons>>

SigKinds == {"None", "ValidSha256Sums", "DetachedSig", "TamperedSums", "MissingPinnedSums"}
PinMatches == {"ExactMatch", "WildcardMatch", "Conflict", "Mismatch", "Missing"}

TypeOK ==
    /\ symlinkPresent \in BOOLEAN
    /\ duplicateName \in BOOLEAN
    /\ manifestToctou \in BOOLEAN
    /\ scriptsToctou \in BOOLEAN
    /\ sigKind \in SigKinds
    /\ pinMatch \in PinMatches
    /\ phase \in {"Init", "Discovered", "Evaluated", "Denied"}
    /\ trustState \in {"Pending", "Trusted", "Quarantined", "Denied"}
    /\ hasPriorBinding \in BOOLEAN
    /\ activeBinding \in {"None", "Prior", "New"}
    /\ reasons \subseteq {"Symlink", "DuplicateName", "ManifestToctou", "ScriptsToctou",
                          "SignatureFail", "PinFail"}

Init ==
    /\ symlinkPresent \in BOOLEAN
    /\ duplicateName \in BOOLEAN
    /\ manifestToctou = FALSE
    /\ scriptsToctou = FALSE
    /\ sigKind \in SigKinds
    /\ pinMatch \in PinMatches
    /\ phase = "Init"
    /\ trustState = "Pending"
    /\ hasPriorBinding \in BOOLEAN
    /\ activeBinding = IF hasPriorBinding THEN "Prior" ELSE "None"
    /\ reasons = {}

Discover ==
    /\ phase = "Init"
    /\ IF symlinkPresent
       THEN /\ phase' = "Denied"
            /\ trustState' = "Denied"
            /\ reasons' = {"Symlink"}
       ELSE /\ phase' = "Discovered"
            /\ UNCHANGED <<trustState, reasons>>
    /\ UNCHANGED <<symlinkPresent, duplicateName, manifestToctou, scriptsToctou,
                   sigKind, pinMatch, hasPriorBinding, activeBinding>>

TamperManifest ==
    /\ phase = "Discovered"
    /\ ~manifestToctou
    /\ manifestToctou' = TRUE
    /\ UNCHANGED <<symlinkPresent, duplicateName, scriptsToctou, sigKind, pinMatch,
                   phase, trustState, hasPriorBinding, activeBinding, reasons>>

TamperScripts ==
    /\ phase = "Discovered"
    /\ ~scriptsToctou
    /\ scriptsToctou' = TRUE
    /\ UNCHANGED <<symlinkPresent, duplicateName, manifestToctou, sigKind, pinMatch,
                   phase, trustState, hasPriorBinding, activeBinding, reasons>>

EvaluateTrust ==
    /\ phase = "Discovered"
    /\ LET r == (IF duplicateName THEN {"DuplicateName"} ELSE {})
                \cup (IF manifestToctou THEN {"ManifestToctou"} ELSE {})
                \cup (IF scriptsToctou THEN {"ScriptsToctou"} ELSE {})
                \cup (IF sigKind \in {"DetachedSig", "TamperedSums", "MissingPinnedSums"}
                      THEN {"SignatureFail"} ELSE {})
                \cup (IF pinMatch \in {"Conflict", "Mismatch", "Missing"}
                      THEN {"PinFail"} ELSE {})
       IN /\ reasons' = r
          /\ phase' = "Evaluated"
          /\ IF r = {}
             THEN /\ trustState' = "Trusted"
                  /\ activeBinding' = "New"
             ELSE /\ trustState' = "Quarantined"
                  /\ activeBinding' = IF hasPriorBinding THEN "Prior" ELSE "None"
    /\ UNCHANGED <<symlinkPresent, duplicateName, manifestToctou, scriptsToctou,
                   sigKind, pinMatch, hasPriorBinding>>

Stutter ==
    /\ phase \in {"Evaluated", "Denied"}
    /\ UNCHANGED vars

Next ==
    \/ Discover
    \/ TamperManifest
    \/ TamperScripts
    \/ EvaluateTrust
    \/ Stutter

Fairness ==
    /\ WF_vars(Discover)
    /\ WF_vars(EvaluateTrust)

Spec == Init /\ [][Next]_vars /\ Fairness

SymlinksNeverTrusted == symlinkPresent => trustState # "Trusted"
DuplicatesNeverTrusted == duplicateName => trustState # "Trusted"
ToctouNeverTrusted == (manifestToctou \/ scriptsToctou) => trustState # "Trusted"
DetachedOrBadSigNeverTrusted ==
    sigKind \in {"DetachedSig", "TamperedSums", "MissingPinnedSums"} => trustState # "Trusted"
ConflictPinNeverTrusted ==
    pinMatch \in {"Conflict", "Mismatch", "Missing"} => trustState # "Trusted"
PriorPreservedOnReject ==
    (phase = "Evaluated" /\ trustState # "Trusted" /\ hasPriorBinding) => activeBinding = "Prior"

EventuallyEvaluated ==
    [](phase = "Discovered" => <>(phase = "Evaluated"))
====
