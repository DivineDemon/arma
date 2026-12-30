---- MODULE CouncilOutputWriteAuthorization ----
EXTENDS Naturals, FiniteSets

\* Exhaustive safety model for Todo 1.14 council_output write authorization.
\*
\* Models assess_council_output -> validate_writes:
\*  - ReadOnly grant rejects any proposed write and admits zero writes.
\*  - Authorized grant admits only normalized safe relative paths.
\*  - Blank, duplicate, traversal (".."), absolute ("/x"), backslash ("a\b"),
\*    dot ("."), and NUL ("a\0b") paths are rejected, not admitted.
\*  - The report's cited/admitted write set equals the validated set, and
\*    assessment itself never applies a write.
\*
\* Negative/attack paths are firstPath values Traversal, Absolute, Backslash,
\* Dot, Nul, Blank and DuplicateSafe.  Against the old buggy validate_writes
\* (which only trimmed, rejected blank/duplicate, and never rejected traversal
\* or absolute paths) AdmittedWritesSafeRelative and
\* InvalidPathNeverAdmitted would fail with a traversal/absolute admission.

PathClasses == {
    "None",
    "SafeRelative",
    "Traversal",
    "Absolute",
    "Backslash",
    "Dot",
    "Nul",
    "Blank"
}

InvalidPathClasses == {"Traversal", "Absolute", "Backslash", "Dot", "Nul"}

VARIABLES
    grant,
    firstPath,
    secondPath,
    phase,              \* "Init" | "Assessed"
    outcome,
    admittedCount,
    admittedClass,
    validatedCount,
    citedCount,
    appliedWrites

vars == <<
    grant, firstPath, secondPath, phase, outcome,
    admittedCount, admittedClass, validatedCount, citedCount, appliedWrites
>>

Init ==
    /\ grant \in {"ReadOnly", "Authorized"}
    /\ firstPath \in PathClasses
    /\ secondPath \in {"None", "DuplicateSafe"}
    /\ phase = "Init"
    /\ outcome = "Pending"
    /\ admittedCount = 0
    /\ admittedClass = "None"
    /\ validatedCount = 0
    /\ citedCount = 0
    /\ appliedWrites = 0

Assess ==
    /\ phase = "Init"
    /\ UNCHANGED <<grant, firstPath, secondPath>>
    /\ LET hasWrite == firstPath # "None"
           invalid == firstPath \in InvalidPathClasses
       IN /\ phase' = "Assessed"
          /\ IF grant = "ReadOnly" /\ hasWrite
             THEN /\ outcome' = "RejectedUnauthorizedWrite"
                  /\ admittedCount' = 0
                  /\ admittedClass' = "None"
                  /\ validatedCount' = 0
                  /\ citedCount' = 0
             ELSE IF ~hasWrite
             THEN /\ outcome' = "Admitted"
                  /\ admittedCount' = 0
                  /\ admittedClass' = "None"
                  /\ validatedCount' = 0
                  /\ citedCount' = 0
             ELSE IF firstPath = "Blank"
             THEN /\ outcome' = "RejectedBlankWritePath"
                  /\ admittedCount' = 0
                  /\ admittedClass' = "None"
                  /\ validatedCount' = 0
                  /\ citedCount' = 0
             ELSE IF invalid
             THEN /\ outcome' = "RejectedInvalidWritePath"
                  /\ admittedCount' = 0
                  /\ admittedClass' = "None"
                  /\ validatedCount' = 0
                  /\ citedCount' = 0
             ELSE IF secondPath = "DuplicateSafe"
             THEN /\ outcome' = "RejectedDuplicateWritePath"
                  /\ admittedCount' = 0
                  /\ admittedClass' = "None"
                  /\ validatedCount' = 0
                  /\ citedCount' = 0
             ELSE /\ outcome' = "Admitted"
                  /\ admittedCount' = 1
                  /\ admittedClass' = firstPath
                  /\ validatedCount' = 1
                  /\ citedCount' = 1
          /\ appliedWrites' = 0

Done ==
    /\ phase = "Assessed"
    /\ UNCHANGED vars

Next ==
    \/ Assess
    \/ Done

Spec == Init /\ [][Next]_vars

\* ======================= SAFETY INVARIANTS =======================

\* 1. ReadOnly admits no write and applies no write.
ReadOnlyAdmitsNoWrite ==
    (grant = "ReadOnly") =>
        (admittedCount = 0 /\ validatedCount = 0 /\ citedCount = 0 /\ appliedWrites = 0)

\* 2. Traversal, absolute, backslash, dot, and NUL paths are never admitted.
InvalidPathNeverAdmitted ==
    (firstPath \in InvalidPathClasses) =>
        (admittedCount = 0 /\ validatedCount = 0 /\ citedCount = 0 /\ admittedClass = "None")

\* 3. Blank and duplicate paths are rejected and never admitted.
BlankPathNeverAdmitted ==
    (firstPath = "Blank") => (admittedCount = 0 /\ admittedClass = "None")

DuplicatePathNeverAdmitted ==
    (grant = "Authorized" /\ firstPath = "SafeRelative" /\ secondPath = "DuplicateSafe" /\ phase = "Assessed") =>
        (outcome = "RejectedDuplicateWritePath" /\ admittedCount = 0)

\* 4. Every admitted write is a normalized safe relative path under Authorized.
AdmittedWritesSafeRelative ==
    (admittedCount > 0) =>
        /\ grant = "Authorized"
        /\ firstPath = "SafeRelative"
        /\ admittedClass = "SafeRelative"
        /\ secondPath # "DuplicateSafe"
        /\ outcome = "Admitted"

\* 5. Invalid path under Authorized specifically reaches the reject outcome.
InvalidPathRejectedUnderAuthorized ==
    (grant = "Authorized" /\ firstPath \in InvalidPathClasses /\ phase = "Assessed") =>
        (outcome = "RejectedInvalidWritePath" /\ admittedCount = 0)

\* 6. Cited/admitted write set equals the validated set (no extra report writes).
CitedEqualsValidated ==
    (citedCount = validatedCount /\ admittedCount = validatedCount)

\* 7. Assessment never applies a write; application is a separate caller step.
AssessmentNeverAppliesWrites ==
    appliedWrites = 0

====
