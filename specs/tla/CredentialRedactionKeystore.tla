---- MODULE CredentialRedactionKeystore ----
EXTENDS Naturals, FiniteSets

(*
 * Multi-step TLA+ model of `crates/runtime/src/credentials/{redact,keystore}.rs` (S0.6).
 *
 * Replaces the old algebraic tautology (`input_encodings \ Encodings`) with
 * explicit per-encoding scanner passes (Raw, UrlEncoded, Base64Std, JsonEscaped,
 * BoundarySplice) AND atomic `.master.key` persistence (`WriteTmp -> FsyncTmp ->
 * Hardlink -> FsyncDir`) with crash recovery!
 *)

Encodings == {"Raw", "UrlEncoded", "Base64Std", "JsonEscaped"}

VARIABLES
    validSecret,
    bufferZeroized,
    secretActive,
    pendingEncodings,
    boundarySplice,
    scannedSplice,
    redactorPhase,
    masterKeyPhase,     \* "Absent" | "TmpWritten" | "TmpSynced" | "Linked" | "Durable"
    masterKeyCorrupt,
    crashed,
    loadOutcome

vars == <<validSecret, bufferZeroized, secretActive, pendingEncodings, boundarySplice,
          scannedSplice, redactorPhase, masterKeyPhase, masterKeyCorrupt, crashed, loadOutcome>>

TypeOK ==
    /\ validSecret \in BOOLEAN
    /\ bufferZeroized \in BOOLEAN
    /\ secretActive \in BOOLEAN
    /\ pendingEncodings \subseteq Encodings
    /\ boundarySplice \in BOOLEAN
    /\ scannedSplice \in BOOLEAN
    /\ redactorPhase \in {"Idle", "Scanning", "SplicePass", "Done"}
    /\ masterKeyPhase \in {"Absent", "TmpWritten", "TmpSynced", "Linked", "Durable"}
    /\ masterKeyCorrupt \in BOOLEAN
    /\ crashed \in BOOLEAN
    /\ loadOutcome \in {"None", "Loaded", "ErrInvalid", "ErrIntegrity"}

Init ==
    /\ validSecret \in BOOLEAN
    /\ bufferZeroized = FALSE
    /\ secretActive = FALSE
    /\ pendingEncodings \in SUBSET Encodings
    /\ boundarySplice \in BOOLEAN
    /\ scannedSplice = FALSE
    /\ redactorPhase = "Idle"
    /\ masterKeyPhase = "Absent"
    /\ masterKeyCorrupt = FALSE
    /\ crashed = FALSE
    /\ loadOutcome = "None"

AdmitSecret ==
    /\ redactorPhase = "Idle"
    /\ ~secretActive /\ ~bufferZeroized
    /\ IF validSecret
       THEN /\ secretActive' = TRUE
            /\ redactorPhase' = "Scanning"
            /\ UNCHANGED <<bufferZeroized, loadOutcome>>
       ELSE /\ bufferZeroized' = TRUE
            /\ loadOutcome' = "ErrInvalid"
            /\ redactorPhase' = "Done"
            /\ UNCHANGED secretActive
    /\ UNCHANGED <<validSecret, pendingEncodings, boundarySplice, scannedSplice,
                   masterKeyPhase, masterKeyCorrupt, crashed>>

ScanOneEncoding(enc) ==
    /\ redactorPhase = "Scanning"
    /\ enc \in pendingEncodings
    /\ pendingEncodings' = pendingEncodings \ {enc}
    /\ UNCHANGED <<validSecret, bufferZeroized, secretActive, boundarySplice, scannedSplice,
                   redactorPhase, masterKeyPhase, masterKeyCorrupt, crashed, loadOutcome>>

FinishEncodingPass ==
    /\ redactorPhase = "Scanning"
    /\ pendingEncodings = {}
    /\ redactorPhase' = IF boundarySplice THEN "SplicePass" ELSE "Done"
    /\ UNCHANGED <<validSecret, bufferZeroized, secretActive, pendingEncodings, boundarySplice,
                   scannedSplice, masterKeyPhase, masterKeyCorrupt, crashed, loadOutcome>>

RunSplicePass ==
    /\ redactorPhase = "SplicePass"
    /\ scannedSplice' = TRUE
    /\ redactorPhase' = "Done"
    /\ UNCHANGED <<validSecret, bufferZeroized, secretActive, pendingEncodings, boundarySplice,
                   masterKeyPhase, masterKeyCorrupt, crashed, loadOutcome>>

WriteTmpKey ==
    /\ secretActive /\ ~crashed /\ masterKeyPhase = "Absent"
    /\ masterKeyPhase' = "TmpWritten"
    /\ UNCHANGED <<validSecret, bufferZeroized, secretActive, pendingEncodings, boundarySplice,
                   scannedSplice, redactorPhase, masterKeyCorrupt, crashed, loadOutcome>>

FsyncTmpKey ==
    /\ secretActive /\ ~crashed /\ masterKeyPhase = "TmpWritten"
    /\ masterKeyPhase' = "TmpSynced"
    /\ UNCHANGED <<validSecret, bufferZeroized, secretActive, pendingEncodings, boundarySplice,
                   scannedSplice, redactorPhase, masterKeyCorrupt, crashed, loadOutcome>>

HardlinkKey ==
    /\ secretActive /\ ~crashed /\ masterKeyPhase = "TmpSynced"
    /\ masterKeyPhase' = "Linked"
    /\ UNCHANGED <<validSecret, bufferZeroized, secretActive, pendingEncodings, boundarySplice,
                   scannedSplice, redactorPhase, masterKeyCorrupt, crashed, loadOutcome>>

FsyncDirKey ==
    /\ secretActive /\ ~crashed /\ masterKeyPhase = "Linked"
    /\ masterKeyPhase' = "Durable"
    /\ UNCHANGED <<validSecret, bufferZeroized, secretActive, pendingEncodings, boundarySplice,
                   scannedSplice, redactorPhase, masterKeyCorrupt, crashed, loadOutcome>>

CrashBeforeDurable ==
    /\ ~crashed
    /\ masterKeyPhase \in {"TmpWritten", "TmpSynced", "Linked"}
    /\ crashed' = TRUE
    /\ masterKeyPhase' = IF masterKeyPhase = "Linked" THEN "Durable" ELSE "Absent"
    /\ UNCHANGED <<validSecret, bufferZeroized, secretActive, pendingEncodings, boundarySplice,
                   scannedSplice, redactorPhase, masterKeyCorrupt, loadOutcome>>

CorruptStoredKey ==
    /\ masterKeyPhase = "Durable"
    /\ ~masterKeyCorrupt
    /\ masterKeyCorrupt' = TRUE
    /\ loadOutcome' = "None"
    /\ UNCHANGED <<validSecret, bufferZeroized, secretActive, pendingEncodings, boundarySplice,
                   scannedSplice, redactorPhase, masterKeyPhase, crashed>>

LoadKey ==
    /\ masterKeyPhase = "Durable"
    /\ loadOutcome' = IF masterKeyCorrupt THEN "ErrIntegrity" ELSE "Loaded"
    /\ UNCHANGED <<validSecret, bufferZeroized, secretActive, pendingEncodings, boundarySplice,
                   scannedSplice, redactorPhase, masterKeyPhase, masterKeyCorrupt, crashed>>

DropSecret ==
    /\ secretActive
    /\ redactorPhase = "Done"
    /\ secretActive' = FALSE
    /\ bufferZeroized' = TRUE
    /\ UNCHANGED <<validSecret, pendingEncodings, boundarySplice, scannedSplice,
                   redactorPhase, masterKeyPhase, masterKeyCorrupt, crashed, loadOutcome>>

Stutter ==
    /\ redactorPhase = "Done" /\ ~secretActive /\ bufferZeroized
    /\ UNCHANGED vars

Next ==
    \/ AdmitSecret
    \/ \E e \in Encodings : ScanOneEncoding(e)
    \/ FinishEncodingPass
    \/ RunSplicePass
    \/ WriteTmpKey
    \/ FsyncTmpKey
    \/ HardlinkKey
    \/ FsyncDirKey
    \/ CrashBeforeDurable
    \/ CorruptStoredKey
    \/ LoadKey
    \/ DropSecret
    \/ Stutter

Fairness ==
    /\ WF_vars(AdmitSecret)
    /\ WF_vars(\E e \in Encodings : ScanOneEncoding(e))
    /\ WF_vars(FinishEncodingPass)
    /\ WF_vars(RunSplicePass)
    /\ WF_vars(DropSecret)

Spec == Init /\ [][Next]_vars /\ Fairness

NoLiveInvalidSecret == secretActive => validSecret
NoLeakAfterRedaction == (redactorPhase = "Done" /\ validSecret) => (pendingEncodings = {} /\ (~boundarySplice \/ scannedSplice))
NoPartialKeyExposed == (loadOutcome = "Loaded") => (masterKeyPhase = "Durable" /\ ~masterKeyCorrupt)
ZeroizedOnRejectOrDrop == (loadOutcome = "ErrInvalid" \/ (redactorPhase = "Done" /\ ~secretActive)) => bufferZeroized

EventuallyRedactedAndZeroized == <>(redactorPhase = "Done" /\ ~secretActive /\ bufferZeroized)
====
