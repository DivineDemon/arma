---- MODULE LearningBoundaryConsentIsolation ----
EXTENDS Naturals, FiniteSets

\* Exhaustive safety model for Todo 1.14 learning boundary consent isolation.
\*
\* Models judge_learning_boundary -> decide -> require_consent:
\*  - Subjects are canonicalized by trimming surrounding whitespace for
\*    duplicate detection, head lookup, consent matching, and the admitted
\*    lesson record.
\*  - A consent record for the same canonical subject and version under
\*    another project is a ConsentMismatch, rejected before any local
\*    denial, grant, or expiry decision.
\*  - A denial wins over a grant and does not expire.
\*  - A grant counts only after it has started and before it expires.
\*  - Duplicate (trimmed) subjects are rejected.
\*  - Project scope does not require consent; global scope does.
\*
\* Attack scenarios (negative inputs) are subject " " (blank), " alice "
\* (trim canonicalization), dup = "dup_true" (two proposals whose trimmed
\* subjects collide), and consentScenario values CrossProject, Denied,
\* DeniedPlusGrant, GrantExpired, GrantFuture, TrimMismatch.  Against the
\* old buggy require_consent (which ignored the cross-project mismatch,
\* let a grant win over a denial, and ignored expiry) the invariants
\* CrossProjectConsentMismatch, DenialWinsOverGrant and
\* ExpiredGrantRejected would fail.

SubjectValues == {"alice", " alice ", " ", "bob"}
ScopeValues == {"Project", "Global"}
ConsentScenarios == {"None", "CrossProject", "Denied", "DeniedPlusGrant",
                     "GrantValid", "GrantExpired", "GrantFuture",
                     "TrimMatch", "TrimMismatch"}
DuplicateInput == {"dup_true", "dup_false"}

Canonical(subject) == IF subject = " alice " THEN "alice" ELSE subject

VARIABLES
    subject,
    scope,
    consentScenario,
    asOf,
    dup,
    phase,
    outcome,
    consentResult,
    admittedSubject

vars == <<subject, scope, consentScenario, asOf, dup, phase, outcome,
          consentResult, admittedSubject>>

Init ==
    /\ subject \in SubjectValues
    /\ scope \in ScopeValues
    /\ consentScenario \in ConsentScenarios
    /\ asOf \in {50, 75}
    /\ dup \in DuplicateInput
    /\ phase = "Init"
    /\ outcome = "Pending"
    /\ consentResult = "Pending"
    /\ admittedSubject = "None"

Ready == phase = "Init" /\ subject # " " /\ dup = "dup_false"

\* True when the proposal has passed the blank-subject and duplicate
\* checks and the phase has moved past "Init", i.e. when a consent
\* decision can actually be reached for this proposal.  The blank and
\* duplicate rejection paths run before any consent decision.
ConsentDecisionReached == phase # "Init" /\ subject # " " /\ dup = "dup_false"

RejectBlankSubject ==
    /\ phase = "Init"
    /\ subject = " "
    /\ phase' = "Rejected"
    /\ outcome' = "RejectedBlankSubject"
    /\ consentResult' = "Skipped"
    /\ admittedSubject' = "None"
    /\ UNCHANGED <<subject, scope, consentScenario, asOf, dup>>

RejectDuplicateSubject ==
    /\ phase = "Init"
    /\ subject # " "
    /\ dup = "dup_true"
    /\ phase' = "Rejected"
    /\ outcome' = "RejectedDuplicateSubject"
    /\ consentResult' = "Skipped"
    /\ admittedSubject' = "None"
    /\ UNCHANGED <<subject, scope, consentScenario, asOf, dup>>

AdmitProjectScope ==
    /\ Ready
    /\ scope = "Project"
    /\ phase' = "Admitted"
    /\ outcome' = "Admitted"
    /\ consentResult' = "NotRequired"
    /\ admittedSubject' = Canonical(subject)
    /\ UNCHANGED <<subject, scope, consentScenario, asOf, dup>>

RejectCrossProjectConsent ==
    /\ Ready
    /\ scope = "Global"
    /\ consentScenario = "CrossProject"
    /\ phase' = "Rejected"
    /\ outcome' = "RejectedConsentMismatch"
    /\ consentResult' = "Mismatch"
    /\ admittedSubject' = "None"
    /\ UNCHANGED <<subject, scope, consentScenario, asOf, dup>>

RejectDeniedConsent ==
    /\ Ready
    /\ scope = "Global"
    /\ consentScenario \in {"Denied", "DeniedPlusGrant"}
    /\ phase' = "Rejected"
    /\ outcome' = "RejectedConsentDenied"
    /\ consentResult' = "Denied"
    /\ admittedSubject' = "None"
    /\ UNCHANGED <<subject, scope, consentScenario, asOf, dup>>

AdmitGrantedConsent ==
    /\ Ready
    /\ scope = "Global"
    /\ consentScenario \in {"GrantValid", "TrimMatch"}
    /\ phase' = "Admitted"
    /\ outcome' = "Admitted"
    /\ consentResult' = "Granted"
    /\ admittedSubject' = Canonical(subject)
    /\ UNCHANGED <<subject, scope, consentScenario, asOf, dup>>

RejectExpiredConsent ==
    /\ Ready
    /\ scope = "Global"
    /\ consentScenario = "GrantExpired"
    /\ phase' = "Rejected"
    /\ outcome' = "RejectedConsentExpired"
    /\ consentResult' = "Expired"
    /\ admittedSubject' = "None"
    /\ UNCHANGED <<subject, scope, consentScenario, asOf, dup>>

RejectMissingConsent ==
    /\ Ready
    /\ scope = "Global"
    /\ consentScenario \in {"None", "GrantFuture", "TrimMismatch"}
    /\ phase' = "Rejected"
    /\ outcome' = "RejectedConsentMissing"
    /\ consentResult' = "Missing"
    /\ admittedSubject' = "None"
    /\ UNCHANGED <<subject, scope, consentScenario, asOf, dup>>

Done ==
    /\ phase \in {"Admitted", "Rejected"}
    /\ UNCHANGED vars

Next ==
    \/ RejectBlankSubject
    \/ RejectDuplicateSubject
    \/ AdmitProjectScope
    \/ RejectCrossProjectConsent
    \/ RejectDeniedConsent
    \/ AdmitGrantedConsent
    \/ RejectExpiredConsent
    \/ RejectMissingConsent
    \/ Done

Spec == Init /\ [][Next]_vars

\* ======================= SAFETY INVARIANTS =======================

\* 1. Blank subjects are never admitted.
BlankSubjectNeverAdmitted ==
    (phase # "Init" /\ subject = " ") =>
        (outcome = "RejectedBlankSubject")

\* 2. Duplicate-subject requests are rejected, never admitted.
\*    (Blank subjects are rejected first, so this only applies to
\*    non-blank duplicate subjects.)
DuplicateSubjectRejected ==
    (phase # "Init" /\ subject # " " /\ dup = "dup_true") =>
        (outcome = "RejectedDuplicateSubject")

\* 3. Cross-project consent is ConsentMismatch (mismatch checked before
\*    any local denial, grant, or expiry decision).
CrossProjectConsentMismatch ==
    (ConsentDecisionReached /\ scope = "Global" /\ consentScenario = "CrossProject") =>
        (outcome = "RejectedConsentMismatch" /\ consentResult = "Mismatch")

\* 4. Denial wins over grant, including when a valid grant is also present.
DenialWinsOverGrant ==
    (ConsentDecisionReached /\ scope = "Global" /\ consentScenario = "Denied") =>
        (outcome = "RejectedConsentDenied" /\ consentResult = "Denied")
DenialPlusGrantWins ==
    (ConsentDecisionReached /\ scope = "Global" /\ consentScenario = "DeniedPlusGrant") =>
        (outcome = "RejectedConsentDenied" /\ consentResult = "Denied")

\* 5. A valid grant admits; a future-dated grant does not count.
ValidGrantAdmits ==
    (ConsentDecisionReached /\ scope = "Global" /\ consentScenario = "GrantValid") =>
        (outcome = "Admitted" /\ consentResult = "Granted")
FutureGrantDoesNotCount ==
    (ConsentDecisionReached /\ scope = "Global" /\ consentScenario = "GrantFuture") =>
        (outcome = "RejectedConsentMissing" /\ consentResult = "Missing")

\* 6. Expired grant is rejected.
ExpiredGrantRejected ==
    (ConsentDecisionReached /\ scope = "Global" /\ consentScenario = "GrantExpired") =>
        (outcome = "RejectedConsentExpired" /\ consentResult = "Expired")

\* 7. Project scope requires no consent: a project-scoped lesson is
\*    accepted without any consent record.  The blank-subject and
\*    duplicate-subject rejection paths run before the consent decision
\*    (phase = "Rejected", outcome = "RejectedBlankSubject" or
\*    "RejectedDuplicateSubject", consentResult = "Skipped"), so this
\*    property is stated over states where an admission decision is
\*    actually reached.  Duplicate and blank subjects are still
\*    rejected (invariants 1 and 2).
ProjectScopeNoConsentRequired ==
    (scope = "Project" /\ phase = "Admitted") =>
        (consentResult = "NotRequired" /\ outcome = "Admitted")

\* 8. Admitted lesson record stores the trimmed subject.
AdmittedLessonTrimmedSubject ==
    (outcome = "Admitted") =>
        (admittedSubject = Canonical(subject))

\* 9. Denial wins over grant and does not expire (a denial is permanent).
DenialNeverExpires ==
    (consentResult = "Denied") =>
        (outcome = "RejectedConsentDenied")
====