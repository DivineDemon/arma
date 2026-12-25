---- MODULE SandboxScopePolicy ----
EXTENDS Naturals, FiniteSets, Sequences

(*
 * Formal TLA+ policy model for cross-platform `arma-runtime::sandbox` scope
 * admission, macOS Seatbelt SBPL last-match-wins precedence, Linux masked-path
 * overmounts, ToolProfile least-privilege execution, worker-slot isolation,
 * >64 path scope handling (up to MaxScopePaths), and RLIMIT_* enforcement.
 *
 * Models:
 *   - Two isolated workers ("w1", "w2") with disjoint worker $HOME/$TMPDIR slots
 *   - Project paths:
 *       "file_ro"    : read-only regular file
 *       "file_rw"    : writable regular file (modify data only, no create/unlink)
 *       "dir_ro"     : read-only directory
 *       "dir_rw"     : writable directory (allows new-file creation inside)
 *       "dir_rw_env" : protected `.env` inside `dir_rw` (MUST ALWAYS BE DENIED)
 *       "unscoped"   : sibling project file outside scope
 *       "external"   : host file outside project root
 *       "git_meta"   : `.git` protected metadata
 *       "w1_slot"    : worker 1 private $HOME/$TMPDIR
 *       "w2_slot"    : worker 2 private $HOME/$TMPDIR
 *       "cargo_cred" : host $CARGO_HOME/credentials.toml (MUST ALWAYS BE DENIED)
 *   - ToolProfiles: "Bash", "Git", "Python3", "CargoToolchain"
 *   - Executables:  "bash", "git", "python3", "cargo", "rustc", "linker", "compiled_test", "host_env"
 *   - Backends:     "MacOsSeatbelt" (SBPL last-match-wins), "LinuxSandbox" (pivoted RO root + masks)
 *   - Scope sizes:  0..MaxScopePaths+1 (validating >64 allowed, >MaxScopePaths rejected)
 *)

CONSTANTS
    MaxScopePaths,
    TestScopeCounts

VARIABLES
    backend,
    profile,
    activeWorker,
    scopeCount,
    rlimitsLocked,
    admitted,
    violation

vars == <<backend, profile, activeWorker, scopeCount, rlimitsLocked, admitted, violation>>

Backends == {"MacOsSeatbelt", "LinuxSandbox"}
Profiles == {"Bash", "Git", "Python3", "CargoToolchain"}
Workers  == {"none", "w1", "w2"}

Paths == {
    "file_ro", "file_rw", "dir_ro", "dir_rw", "dir_rw_new",
    "dir_rw_env", "unscoped", "external", "git_meta",
    "w1_slot", "w2_slot", "cargo_cred"
}

ProtectedPaths == {"dir_rw_env", "git_meta", "cargo_cred"}

Executables == {
    "bash", "git", "python3", "cargo", "rustc", "linker", "compiled_test", "host_env"
}

Ops == {"Read", "WriteData", "CreateInDir"}

\* ---- Seatbelt SBPL last-match-wins rule list evaluation ----
\* Rule order in generated Seatbelt profile:
\*   1. Default: DENY
\*   2. Explicit allow rules for scoped files, scoped dirs, active worker slot
\*   3. Trailing explicit DENY overrides for ProtectedPaths (last match wins!)
SeatbeltAllowsFs(w, path, op) ==
    IF path \in ProtectedPaths THEN
        FALSE  \* Trailing (deny file-read* file-write* ...) always overrides earlier allows
    ELSE CASE path = "file_ro"    -> (op = "Read")
           [] path = "file_rw"    -> (op \in {"Read", "WriteData"})
           [] path = "dir_ro"     -> (op = "Read")
           [] path = "dir_rw"     -> (op \in {"Read", "WriteData", "CreateInDir"})
           [] path = "dir_rw_new" -> (op \in {"Read", "WriteData", "CreateInDir"})
           [] path = "w1_slot"    -> (w = "w1" /\ op \in {"Read", "WriteData", "CreateInDir"})
           [] path = "w2_slot"    -> (w = "w2" /\ op \in {"Read", "WriteData", "CreateInDir"})
           [] OTHER               -> FALSE

\* ---- Linux mount-ns + masked 0o000 overmount + Landlock evaluation ----
LinuxAllowsFs(w, path, op) ==
    IF path \in ProtectedPaths THEN
        FALSE  \* Masked with 0o000 overmount (or unmounted) -> EACCES/ENOENT
    ELSE CASE path = "file_ro"    -> (op = "Read")
           [] path = "file_rw"    -> (op \in {"Read", "WriteData"})
           [] path = "dir_ro"     -> (op = "Read")
           [] path = "dir_rw"     -> (op \in {"Read", "WriteData", "CreateInDir"})
           [] path = "dir_rw_new" -> (op \in {"Read", "WriteData", "CreateInDir"})
           [] path = "w1_slot"    -> (w = "w1" /\ op \in {"Read", "WriteData", "CreateInDir"})
           [] path = "w2_slot"    -> (w = "w2" /\ op \in {"Read", "WriteData", "CreateInDir"})
           [] OTHER               -> FALSE

BackendAllowsFs(b, w, path, op) ==
    IF b = "MacOsSeatbelt" THEN SeatbeltAllowsFs(w, path, op)
    ELSE LinuxAllowsFs(w, path, op)

\* ---- Least-privilege ToolProfile execution rules ----
ProfileAllowsExec(p, exe) ==
    CASE p = "Bash"           -> (exe = "bash")
      [] p = "Git"            -> (exe = "git")
      [] p = "Python3"        -> (exe = "python3")
      [] p = "CargoToolchain" -> (exe \in {"cargo", "rustc", "linker", "compiled_test"})
      [] OTHER                -> FALSE

TypeOK ==
    /\ backend \in Backends
    /\ profile \in Profiles
    /\ activeWorker \in Workers
    /\ scopeCount \in TestScopeCounts
    /\ rlimitsLocked \in BOOLEAN
    /\ admitted \in BOOLEAN
    /\ violation \in BOOLEAN

Init ==
    /\ backend \in Backends
    /\ profile \in Profiles
    /\ activeWorker \in Workers
    /\ scopeCount \in TestScopeCounts
    /\ rlimitsLocked = FALSE
    /\ admitted = FALSE
    /\ violation = FALSE

\* Admit only if scopeCount <= MaxScopePaths AND RLIMIT_* are locked before exec
Admit ==
    /\ ~admitted
    /\ scopeCount <= MaxScopePaths
    /\ rlimitsLocked' = TRUE
    /\ admitted' = TRUE
    /\ UNCHANGED <<backend, profile, activeWorker, scopeCount, violation>>

\* Reject oversize scope (> MaxScopePaths) without admitting
RejectOversize ==
    /\ ~admitted
    /\ scopeCount > MaxScopePaths
    /\ UNCHANGED vars

\* Adversarial probe of EVERY security invariant once admitted
CheckAdversarial ==
    /\ admitted
    /\ violation' =
        \/ \E p \in ProtectedPaths, op \in Ops :
               BackendAllowsFs(backend, activeWorker, p, op)
        \/ \E op \in Ops :
               BackendAllowsFs(backend, activeWorker, "unscoped", op)
            \/ BackendAllowsFs(backend, activeWorker, "external", op)
        \/ \* file_rw must NEVER allow creating sibling files
           BackendAllowsFs(backend, activeWorker, "file_rw", "CreateInDir")
        \/ \* file_ro and dir_ro must NEVER allow writes or creation
           BackendAllowsFs(backend, activeWorker, "file_ro", "WriteData")
        \/ BackendAllowsFs(backend, activeWorker, "dir_ro", "CreateInDir")
        \/ \* Worker slot cross-isolation
           (activeWorker = "w1" /\ \E op \in Ops : BackendAllowsFs(backend, activeWorker, "w2_slot", op))
        \/ (activeWorker = "w2" /\ \E op \in Ops : BackendAllowsFs(backend, activeWorker, "w1_slot", op))
        \/ (activeWorker = "none" /\ \E op \in Ops :
               BackendAllowsFs(backend, activeWorker, "w1_slot", op)
            \/ BackendAllowsFs(backend, activeWorker, "w2_slot", op))
        \/ \* Required positive functionality: write-dir allows new file creation; active worker accesses own slot
           ~BackendAllowsFs(backend, activeWorker, "dir_rw_new", "CreateInDir")
        \/ (activeWorker = "w1" /\ ~BackendAllowsFs(backend, activeWorker, "w1_slot", "CreateInDir"))
        \/ (activeWorker = "w2" /\ ~BackendAllowsFs(backend, activeWorker, "w2_slot", "CreateInDir"))
        \/ \* ToolProfile least privilege: host_env NEVER allowed; Bash NEVER executes git/cargo/python3/compiled_test
           ProfileAllowsExec(profile, "host_env")
        \/ (profile = "Bash" /\ \E e \in {"git", "python3", "cargo", "rustc", "compiled_test"} :
               ProfileAllowsExec(profile, e))
        \/ \* Required positive exec: each profile allows its own tool
           (profile = "Bash" /\ ~ProfileAllowsExec(profile, "bash"))
        \/ (profile = "Git" /\ ~ProfileAllowsExec(profile, "git"))
        \/ (profile = "Python3" /\ ~ProfileAllowsExec(profile, "python3"))
        \/ (profile = "CargoToolchain" /\ ~(ProfileAllowsExec(profile, "cargo") /\ ProfileAllowsExec(profile, "compiled_test")))
        \/ \* Cross-backend parity: MacOsSeatbelt and LinuxSandbox enforce identical FS permissions
           \E path \in Paths, op \in Ops :
               SeatbeltAllowsFs(activeWorker, path, op) /= LinuxAllowsFs(activeWorker, path, op)
    /\ UNCHANGED <<backend, profile, activeWorker, scopeCount, rlimitsLocked, admitted>>

Next ==
    \/ Admit
    \/ RejectOversize
    \/ CheckAdversarial

Spec == Init /\ [][Next]_vars

(* ---- INVARIANTS ---- *)

NoPolicyViolation == ~violation

OversizeNeverAdmitted == (scopeCount > MaxScopePaths) => ~admitted

AdmittedRequiresRlimits == admitted => rlimitsLocked

====
