---- MODULE PathConfinementPolicy ----
EXTENDS Naturals, FiniteSets

\* Exhaustive formal safety specification for Phase 1.6 ProjectRoot Path
\* Confinement & Secret Blocklist Hardening:
\* 1. Kernel flag behavioral probe (`verify_support`: `NOFOLLOW_ANY` intermediate
\*    symlink rejection + `RESOLVE_BENEATH` parent escape rejection)
\* 2. Case-insensitive + NFC-normalized `excluded` prefix matching across APFS
\*    and case-sensitive filesystems
\* 3. Expanded `protected_name()` secret blocklist
\* 4. Post-create `check_location` + `verify_root` + `same_file`-guarded rollback
\*    in `create_empty_file` when concurrent root/parent displacement occurs.

CONSTANTS
    KernelModes,        \* {"FullSupport", "IgnoresNofollowAny", "IgnoresResolveBeneath"}
    TargetClasses,      \* {"NormalFile", "ProtectedSecret", "ExcludedExact", "ExcludedCaseOrNfdAlias", "IntermediateSymlink"}
    RootSwapStages      \* {"Stable", "MovedBeforeCreate", "MovedDuringCreate"}

VARIABLES
    kernelMode,
    targetClass,
    rootSwap,
    phase,              \* "Init" | "Discovered" | "Terminal"
    rootAdmitted,
    filePersisted,
    outcome             \* "Pending" | "Unsupported" | "Excluded" | "Unconfined" | "RootChanged" | "Created"

vars == <<
    kernelMode, targetClass, rootSwap, phase,
    rootAdmitted, filePersisted, outcome
>>

Init ==
    /\ kernelMode \in KernelModes
    /\ targetClass \in TargetClasses
    /\ rootSwap \in RootSwapStages
    /\ phase = "Init"
    /\ rootAdmitted = FALSE
    /\ filePersisted = FALSE
    /\ outcome = "Pending"

\* Step 1: `ProjectRoot::discover` -> `platform::verify_support` probes BOTH
\* `RESOLVE_BENEATH` (`..`) AND `NOFOLLOW_ANY` (`intermediate_link/leaf`).
DiscoverRoot ==
    /\ phase = "Init"
    /\ IF kernelMode = "FullSupport"
       THEN
          /\ phase' = "Discovered"
          /\ rootAdmitted' = TRUE
          /\ outcome' = "Pending"
       ELSE
          /\ phase' = "Terminal"
          /\ rootAdmitted' = FALSE
          /\ outcome' = "Unsupported"
    /\ UNCHANGED <<kernelMode, targetClass, rootSwap, filePersisted>>

\* Step 2: `ProjectRoot::create_empty_file`
CreateEmptyFile ==
    /\ phase = "Discovered"
    /\ rootAdmitted = TRUE
    /\ phase' = "Terminal"
    /\ IF targetClass \in {"ProtectedSecret", "ExcludedExact", "ExcludedCaseOrNfdAlias"}
       THEN
          \* `authorize` -> `check_exclusions` (NFC + case-folded) blocks before I/O
          /\ filePersisted' = FALSE
          /\ outcome' = "Excluded"
       ELSE IF rootSwap = "MovedBeforeCreate"
       THEN
          /\ filePersisted' = FALSE
          /\ outcome' = "RootChanged"
       ELSE IF targetClass = "IntermediateSymlink"
       THEN
          \* Kernel `NOFOLLOW_ANY` / `RESOLVE_NO_SYMLINKS` rejects intermediate symlink
          /\ filePersisted' = FALSE
          /\ outcome' = "Unconfined"
       ELSE IF rootSwap = "MovedDuringCreate"
       THEN
          \* File created in displaced root fd is caught by post-create
          \* `check_location(&file, &path)` + `verify_root()` and unlinked!
          /\ filePersisted' = FALSE
          /\ outcome' = "Unconfined"
       ELSE
          /\ filePersisted' = TRUE
          /\ outcome' = "Created"
    /\ UNCHANGED <<kernelMode, targetClass, rootSwap, rootAdmitted>>

Done ==
    /\ phase = "Terminal"
    /\ UNCHANGED vars

Next ==
    \/ DiscoverRoot
    \/ CreateEmptyFile
    \/ Done

Spec == Init /\ [][Next]_vars

\* ======================= SAFETY INVARIANTS =======================

\* 1. Hosts whose kernel silently ignores `NOFOLLOW_ANY` or `RESOLVE_BENEATH`
\*    NEVER admit a `ProjectRoot` and NEVER persist files.
BrokenKernelFailsClosed ==
    (kernelMode # "FullSupport") =>
        (~rootAdmitted /\ ~filePersisted /\ outcome # "Created")

\* 2. Protected secrets and excluded prefixes (including case-folded and
\*    NFD/NFC Unicode aliases) NEVER persist or succeed.
ProtectedAndExcludedAliasesNeverPersist ==
    (targetClass \in {"ProtectedSecret", "ExcludedExact", "ExcludedCaseOrNfdAlias"}
     /\ phase = "Terminal" /\ rootAdmitted) =>
        (~filePersisted /\ outcome = "Excluded")

\* 3. Concurrent root displacement during `open_confined` is caught by
\*    post-create `check_location` and leaves zero persisted orphan file.
DisplacedCreateRollsBackCleanly ==
    (rootSwap # "Stable") => (~filePersisted /\ outcome # "Created")

\* 4. Intermediate symlinks never persist a file.
IntermediateSymlinkNeverPersists ==
    (targetClass = "IntermediateSymlink") => (~filePersisted /\ outcome # "Created")

\* 5. A file persists ONLY on a verified kernel, stable root, and normal confined path.
PersistedImpliesFullConfinement ==
    filePersisted =>
        /\ kernelMode = "FullSupport"
        /\ rootAdmitted = TRUE
        /\ targetClass = "NormalFile"
        /\ rootSwap = "Stable"
        /\ outcome = "Created"

====
