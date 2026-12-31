# AGENTS.md — Canonical Agent Directive for `arma`

Single authoritative instruction file for any AI agent or swarm working on `arma`. Do not scatter competing `.cursor/`, `.claude/`, `.opencode/`, or ad-hoc rule files across the repository.

---

## 1. Project Identity & Hard Architecture Rules

`arma` is a standalone, local-first, CLI-first Rust engineering harness (`crates/`: `domain`, `store`, `runtime`, `providers`, `intelligence`, `engine`, `cli`).

- **Toolchain & Lint Floor (non-negotiable):**
  - Rust MSRV **`1.89.0`** (`rust-toolchain.toml`), **Edition 2024**, `Cargo.lock` locked.
  - Workspace lints: `unsafe_code = "forbid"`, `unused_must_use = "deny"`, `clippy::dbg_macro = "deny"`, `clippy::todo = "deny"`, `clippy::unimplemented = "deny"`, `clippy -D warnings`.
  - Every crate inherits `[lints] workspace = true`.
- **Crate Dependency Boundaries:**
  - `arma-domain` is pure domain logic: **zero** workspace path deps and **forbids** `reqwest`, `rusqlite`, `sqlx`, `tokio`, `rustix`, `ignore`, `keyring`, `jsonschema`.
  - No `openssl-sys`; use `rustls` + pure-Rust / audited crates conforming to `GPL-3.0-only` and `deny.toml`.
  - Preserve the synchronous pre-Tokio, pre-`clap` intercept of `INTERNAL_LINUX_HELPER_ARG` at the top of `crates/cli/src/main.rs` (`unshare(CLONE_NEWUSER)` fails with `EINVAL` once threads exist).
- **Protected Reference Docs (validated by `just proofs`):**
  - Do **not** delete or break anchors/tables in `IMPLEMENTATION_PLAN.md`, `roadmap/P00.json`–`P22.json`, `docs/threat-model.md`, `docs/provider-capabilities.md`, `docs/benchmark-budgets.md`, `docs/semantic-retrieval.md`, `docs/pstack-capabilities.md`, `docs/adr/0001–0002`, or `tests/fixtures/**` without updating the matching tests in `tests/test_*.py`.
  - Keep `docs/remediation-implementation-plan.md` progress banner and todo checkboxes updated in the same commit as each completed todo.

---

## 2. Non-Negotiable Product & Security Invariants

1. **Zero unapproved spend:** Default `SpendLimit::FreeOnly`. Never infer free pricing from model names, `None` provenance, or unverified booleans. Reject duplicate `PriceUnit`s, stale prices, and zero-cost `BilledUsage`. Fail closed on missing/unknown pricing, entitlement, or budget. Enforce per-task/day/month caps against actual request token envelopes.
2. **Fail-closed OS & path confinement:** Never silently fall back to unsandboxed host execution (`Command::new` fallback is forbidden). Enforce `openat2`/`RESOLVE_BENEATH`/`RESOLVE_NO_SYMLINKS` (Linux `STATX_MNT_ID`, macOS `O_NOFOLLOW_ANY`), `st_nlink == 1` (no hardlink escapes), full Unicode case-folding + NFC on exclusions, multi-component `excluded` ancestor checks on `rename`/`delete`/`mkdir`, and `Effect::Read` + `Effect::Write` authorization before any filesystem probe.
3. **Egress & credential hygiene:** Block SSRF to loopback, link-local, RFC 1918, CGNAT (`100.64.0.0/10`), IPv6 ULA/NAT64. Treat opaque HTTPS `CONNECT` tunnels from workspace sandboxes as bidirectional `Send` (`DataClass::ProjectPrivate`). Never leak secrets in `Debug`, logs, or `ToolError::InvalidArguments`. Zeroize secret buffers on drop; use atomic `0o600`/`0o700` file/dir creation + parent `fsync`.
4. **Canonical durability & crash safety:** Harness owns task state, event journal, and content-addressed evidence (never a native thread or summary). Never block Tokio worker threads with synchronous `fsync`, `canonicalize`, or `Process::terminate`. Never reap a child leader before `SIGKILL` to its process group (prevents PID/PGID reuse). Keep sandbox guards alive until child termination finishes.
5. **Independent verification & zero shortcuts:** Never mark work done on model claims, stubs, mocks, silently-skipping tests, or tests on a different revision. Never let agents self-grant permissions, tools, or spend.

---

## 3. Engineering Discipline (Compressed PStack Principles)

- **Fix root causes, not symptoms:** Diagnose the failing invariant first; never patch around a broken abstraction or silence errors with `let _ =` / `.unwrap_or_default()`.
- **Model the domain & enforce types:** Use private fields + fallible constructors/witness tokens for security-critical types (`UserAmendment`, `NativeExecutionEvidence`, `SkillRegressionReport`, `ToolCatalogEntry::approved`). Eliminate raw booleans/strings at trust boundaries.
- **Subtract before adding:** Delete dead code, stubs, and duplicated helpers; keep changes minimal, atomic, and readable.
- **Idempotency & crash safety:** Design file writes, lock acquisition, DB migrations, and quota settlements to survive crashes and duplicate replays without corruption or leaks.
- **Prove it works — test behavior, not tautologies:** Every bug fix starts with a failing adversarial reproducer. Never write tests that echo constants, return early on missing binaries, or mock away the security boundary under test.
- **Guard context & autonomy:** Proceed on safe reversible assumptions; escalate only on missing authorization, ambiguous destructive intent, or hard blocks.

---

## 4. Mandatory Verification Protocol (Every Todo)

### A. Hill Climb Loop (Converge to Zero Defects)
1. Reproduce the defect or specify the invariant before editing.
2. Implement the smallest sound fix.
3. Audit every boundary: UTF-8 char boundaries (`is_char_boundary`), integer overflow (`u128`/`u64`/`usize` underflow in debug AND release), symlink/hardlink/TOCTOU races, lock ordering/aliasing (APFS case/NFC), `#[cfg(target_os = "linux")]` parity, and error propagation.
4. Iterate until zero warnings, zero dead code, and all negative/property tests pass.

### B. Gauntlet Loop (Adversarial & Static Gates)
Run before committing:
```bash
just fmt        # cargo +1.89.0 fmt --all -- --check
just lint       # cargo +1.89.0 clippy --workspace --all-targets --all-features --locked -- -D warnings
just features   # --no-default-features + per-provider feature matrix
just test       # cargo +1.89.0 test --workspace --all-features --locked
just proofs     # python3 -B -m unittest discover -s tests -v + foundation bench
just licenses   # cargo +1.89.0 deny check licenses bans sources
just spike      # isolated dependency spike on MSRV 1.89.0
```
- **Linux parity rule:** When working on macOS, any change touching `#[cfg(target_os = "linux")]` (`sandbox/linux.rs`, `paths.rs`, `subprocess.rs`, `credentials/keystore.rs`, `daemon.rs`) MUST be verified on Linux (container or CI) before marking the todo done.
- **No silent test skips:** Security gauntlets must never `return;` silently as PASS when a helper binary is missing.

### C. Formal Verification (TLA+ & Lean 4 — No Theater!)
- **TLA+ (`specs/tla/*.tla`):** Use for concurrent, crash-recovery, multi-lock, and multi-actor security protocols. Every spec MUST:
  1. Model real interleavings, failures, and attacker/race steps (never a 1-step decision table whose `Next` hardcodes the invariant as a guard).
  2. Vary environment/kernel flags as `Init` variables rather than degenerate `TRUE` constants in `.cfg`.
  3. Include `TypeOK`, real non-vacuous liveness (`[] (P => <> Q)` with explicit `WF`/`SF` conjoined into `Spec`), and match actual Rust syscalls/drops/error paths 1:1.
  4. Be mechanically checked by `tlc2.TLC` (and wired into `just proofs` / CI).
- **Lean 4 (`specs/lean/*.lean`):** Use for pure arithmetic, fixed-point scaling, spend bounds, quota conservation, statistical CI bounds, range/UTF-8 slicing, and grant-resolution order-independence.

### D. Incremental `re-run` Audit Trigger
- When the user prompts **`re-run`**, execute the **Incremental Audit Watermark (`re-run` Protocol)** at the top of `docs/remediation-implementation-plan.md`: diff `<last_audited_commit>..HEAD`, ruthlessly audit all newly added/modified code, tests, and TLA+/Lean specs, check off any resolved Sprint S0/backlog items, fold new defects in place, and advance the watermark—without creating a separate plan file.

---

## 5. Authoritative Repo Map

| Need | Canonical Source |
|---|---|
| Product contract, `F01–F20`, release gates | [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) |
| Active remediation backlog (`149` atomic todos) | [docs/remediation-implementation-plan.md](docs/remediation-implementation-plan.md) |
| Phase contracts & evidence (`just task Pxx.yy`) | [roadmap/](roadmap/) (`P00.json`–`P22.json`) |
| Threat boundaries & mandatory attack cases | [docs/threat-model.md](docs/threat-model.md) |
| Provider matrix, PStack map, budgets, efficiency | [docs/provider-capabilities.md](docs/provider-capabilities.md), [docs/pstack-capabilities.md](docs/pstack-capabilities.md), [docs/benchmark-budgets.md](docs/benchmark-budgets.md), [docs/token-efficiency.md](docs/token-efficiency.md), [docs/optimization-practices.md](docs/optimization-practices.md) |
| Formal models | [specs/tla/](specs/tla/) (and `specs/lean/` once initialized) |
