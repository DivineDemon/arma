# Autonomous Engineering Harness — Implementation Plan

**Status:** approved scope baseline for implementation | **Revision:** 1.0 | **Date:** 2026-11-29

This is the single implementation roadmap for a standalone, CLI-first Rust engineering harness. It assumes a freshly cloned Git repository containing only a license. Every requirement is mandatory for the final release. Phases are dependency-ordered implementation slices, not reduced feature tiers. Do not replace a difficult requirement with a stub, pretend an unknown metric is exact, or mark a feature done merely because a happy-path demo works.

## 1. Product contract

The user supplies an objective; the harness owns requirement formulation, difficulty and ETA assessment, acceptance criteria, strategy selection, skill selection, model and reasoning assignment, execution, verification, context management, quota allocation, recovery, and learning. Full autonomy is continuously enabled within an explicit permission boundary; it is not an optional mode. The user can intervene, challenge a decision, inspect evidence, pause, or reopen work, but should not routinely have to manage sessions, prompts, Markdown, or individual models.

### Required final capabilities

- First-class Codex, OpenCode, Antigravity, and OpenRouter integrations, with independently authenticated accounts and native provider capabilities; extension interface for additional services.
- Live, account-aware model discovery, free-model availability, pricing and capability refresh; periodic and on-demand refresh; versioned snapshots; stale/removed model handling.
- Provider-reported quota/usage where available; locally measured/accounted usage, calibrated estimates and uncertainty where unavailable; distinct shared buckets; atomic reservation, reconciliation, rate limiting, automatic fallback and zero-unapproved-spend enforcement.
- Independently configurable LLM roles for difficulty/ETA classification, requirements formulation, acceptance formulation, execution, lead, review, research, council chair, context curation and learning. Each role can use a different provider/model/effort and policy.
- Adaptive automatic model and native reasoning-level selection for every work unit; safe mid-session switching, independent verification, fallback/escalation, latency and token efficiency optimization.
- Durable canonical task/session state, raw evidence, project intelligence, model-specific context accounting, lossless archival of original information, retrieval, context deduplication, safe rollover, and automatic cross-provider handoff.
- Native lifecycle integration of Lauren Tan's **PStack** (Poteto), initialized for every project, with upstream playbooks/principles and project-specific verification skills mapped to harness responsibilities.
- Automatic skill discovery, selection, composition, generation, evaluation, versioning, safe updates, learning, and tool/MCP selection.
- Solo, iterative loop, dependency-graph, collaborative swarm, hierarchical lead/engineer, competitive execution and Decision Council/Orchestrator strategies; adaptive composition of strategies and nested orchestration with global resource bounds.
- Autonomous evidence-driven engineering, durable decision records, research provenance, independent verification and later council audit/overturn of material decisions.
- Continuous project-level and cross-project learning, historical evaluations, success/cost/latency feedback, policy improvement, rollback; no uncontrolled self-modification.
- CLI sufficient for all daily use, optionally exposed to T3 Code via ACP without depending on T3 Code for operation.

### Priority order and honest limits

1. Preserve the intent, safety, security, correctness and verifiable quality of the software.
2. Avoid unapproved spend, provider-policy violations, destructive operations and accidental disclosure.
3. Minimize cost **per verified successful task**, premium-quota depletion and unnecessary tokens/rework; optimize time/throughput under the same quality constraint.
4. Minimize user intervention. Apply the simplest effective strategy; do not spend council or swarm resources on trivial changes.

"Exact" means exact over the data and algorithm actually available: count the complete known serialized payload with the correct documented tokenizer and framing when both are known; reconcile against provider usage when reported. Hidden injected prompts, undocumented tokenizers, hidden reasoning, opaque provider context compaction, and private account counters cannot be reconstructed exactly from outside. Keep those dimensions explicitly unknown/estimated; maintain conservative upper bounds where justified, confidence/source/time, and do not invent a quota, context limit, price, or token count. If exact accounting becomes available, upgrade the adapter. A release must demonstrate safe behavior under missing telemetry, not magic access to private endpoints. Likewise, no LLM can guarantee perfect decisions or identical quality after switching; require verifiable quality gates, auditable decisions, rollback and escalation.

## 2. Architecture baseline (change only through an evidence-backed ADR)

Use a **modular Rust workspace** with a local-first, long-running engine and a small CLI. Keep the first implementation a single installable binary with mode-specific subcommands (in-process service initially; a local daemon with authenticated local IPC when background scheduling is needed). Avoid distributed systems, separate microservices, a GUI and compulsory cloud infrastructure. Prefer a narrow domain boundary over a crate per small function. Add TypeScript/Python sidecars only when a supported native SDK is necessary and the trade-off is proven.

Proposed workspace; adjust names without changing ownership boundaries:

```text
Cargo.toml
Cargo.lock
crates/
  domain/        # IDs, state machines, event/command schemas and invariants
  store/         # SQLite migrations, journal, projections, artifact store
  runtime/       # subprocess supervision, tools, permissions, worktrees
  providers/     # adapter contracts; codex/opencode/antigravity/openrouter modules
  intelligence/  # registry, accounting, routing, context, memory, skills
  engine/        # workflow, scheduler, roles, strategies, verification, learning
  cli/           # command parser, human/JSONL output, local IPC client
tests/
  fixtures/      # versioned redacted provider protocol and behavior fixtures
  scenarios/     # deterministic end-to-end scenarios
  evals/         # real task corpus, baselines and promotion gates
config/          # example configuration and schema (not live secrets)
docs/            # generated/maintained technical docs, ADRs and runbooks
IMPLEMENTATION_PLAN.md
```

Candidate dependencies (verify latest stable compatibility, licenses and MSRV in P00/P01; do not blindly pin obsolete versions): Tokio, reqwest + rustls, serde/serde_json, clap, SQLx or rusqlite, tracing, async-trait where necessary, thiserror, anyhow only at boundaries, UUID/ULID, SHA-256 or BLAKE3, globset, ignore, git CLI, OS keyring, proptest, tempfile, wiremock, insta, an MCP implementation conforming to current protocol. Use SQLite WAL with a single serialized writer/transaction boundaries and FTS5 for exact/lexical retrieval; introduce optional local vector retrieval only when evaluation shows incremental benefit. Prefer subprocesses and standardized protocols over private APIs. Validate dependency compatibility/platforms before selecting specialist crates; preserve Cargo.lock.

### Ownership and information flow

```text
CLI / optional ACP
    -> authorization & command service
    -> TaskRoot + durable event journal
    -> planning roles -> requirements + acceptance contracts + complexity & ETA
    -> strategy planner + skill resolver + router + budgets
    -> scheduler / graph / loop / swarm / developer team / council
    -> provider adapter OR harness-owned direct LLM tool loop
    -> tool runtime / isolated workspace + evidence capture
    -> verification / acceptance evaluation / review
    -> outcome & learning evaluation -> versioned policies and memory
```

The harness, not native agent threads, owns task identity and history. Distinguish **native agent adapters** (Codex/OpenCode/Antigravity execute a bounded native turn) from **direct model adapters** (OpenRouter uses the harness tool loop). Never give the same step two independent competing tool loops unintentionally. Native agents may provide less visibility; decode documented events, capture allowed workspace/process evidence, and use independent verification instead of pretending tool implementation is identical.

### Canonical records and invariants

Version the following contracts with validated enums/IDs and migrations:
- Project, WorkspaceSnapshot, Capability, ProviderAccount, ModelDescriptor, ProtocolVersion, CredentialRef, QuotaBucket, UsageObservation, Reservation, UsageSettlement.
- RootTask, WorkUnit, TaskDependency, Requirement, AcceptanceCriterion, TaskProfile, Estimate, RolePolicy, StrategyPlan, Attempt, AgentLease, AgentMessage, NativeSessionRef, RunEvent.
- PromptManifest, TokenCount, ContextSnapshot, ContextPack, Handoff, ArtifactRef, MemoryFact, SkillVersion, SkillBinding, ToolGrant, VerificationResult, DecisionRecord, EvaluationCase, LearningCandidate, PolicyVersion.

Invariants: unique stable IDs; task lineage survives agent/session/provider changes; append-only source observations and decisions; mutable state derived through transactional projections; redacted, content-addressed evidence; monotonic sequence numbers per stream; explicit provenance; idempotent retries; no task completion without passing mandatory acceptance criteria; no dispatch without quota reservation and permission/data-policy checks; no hidden paid fallback; isolated parallel writes; one live lease per attempt; retries/restarts do not replay completed non-idempotent actions.

Task states (minimum): received → planning → ready → running → verifying → completed; with waiting-for-capacity, blocked-with-reason, paused, recovering, failed, cancelled and reopened states. A subtask has independently testable criteria and its own attempt history. A run can be interrupted without corrupting a task. A root task must not be reported complete while any required subtask or acceptance criterion remains unresolved.

### Initial policy defaults (configurable, calibrated rather than immutable)

- Use free-only additional-spend policy by default; existing authorized subscription capacity is distinct from billed API usage. Explicitly configured hard per-task/day/account caps for any allowed paid routes; fail closed on unknown payable pricing. Do not rotate keys to defeat quotas.
- Snapshot catalogs at startup, refresh roughly every 15 minutes with jitter/conditional requests where supported, refresh on model-not-found/availability changes; TTLs and backoff configurable. Don't burn inference quota probing every model every refresh.
- Calculate available context from known payload, provider context/compaction information, calibrated overhead, reserved output/reasoning/tool-response headroom. Warn around 70%, prepare rollover around 80%, hard safe threshold around 90% of the effective capacity, or earlier if predicted next action cannot fit. Respect native model-specific limits and measurements over these initial thresholds.
- Keep critical facts, active constraints, exact acceptance criteria, unresolved blockers, workspace revision, and next actions in every handoff; retrieve relevant immutable evidence on demand. Never use a summary as sole history.
- Default to direct/solo low-overhead route for bounded low-risk tasks. Promote to loop/graph/teams/swarm/council only when expected quality or completion benefit exceeds overhead. Budget retry count, elapsed time, depth, agents and tokens; retain checkpoint and persist reason at exhaustion; escalate or wait, rather than spin.
- Do not ask the user routine questions; proceed on reversible assumptions recorded with uncertainty. Ask only when meaningful intent cannot be resolved safely, explicit authorization is missing, or a consequential irreversible action requires it. Never let agents grant themselves tools or spend.

## 3. How to execute this plan in T3 Code

### Model assignment legend (development models, not runtime routing policies)

Choose the exact model and reasoning effort for **each atomic todo** in T3 Code's Codex model selector. These are recommended profiles, not claims about which models your account is entitled to use. Check the actual live picker at the start. If an assigned model is unavailable, use the fallback at the same or closest supported effort, and record it. Do not silently downgrade a critical architecture/security/review task.

| Code | OpenAI model | Reasoning | Intended workload | Fallback |
|---|---|---|---|---|
| LL | GPT-6 Luna | Low | mechanical edits, fixtures, docs, uncomplicated tests | GPT-6.2 Sol Low |
| SL | GPT-6.2 Sol | Low | bounded implementation/scaffolding | GPT-6.1 Sol Low |
| SM | GPT-6.2 Sol | Medium | most implementation tasks | GPT-6.1 Sol Medium |
| SH | GPT-6.2 Sol | High | integrations, debugging, difficult concurrency, migrations | GPT-6.1 Sol High |
| AH | GPT-6.2 Astra | High | critical design, audits, security, cross-system reasoning | GPT-6.2 Sol XHigh |
| AX | GPT-6.2 Astra | XHigh | highest-risk invariants, adversarial audits, major architecture decisions | GPT-6.2 Sol Max or strongest available equivalent |

If 6.2 is not offered, GPT-6.1 Sol is a practical default; do not assume API catalog availability implies ChatGPT-plan/T3 Code availability. Luna is for scoped mechanical work, not broad architectural changes. Start with assignment; escalate only after a concrete failed test, unresolved uncertainty, or complexity finding. Use Max manually only when a bounded critical task demonstrably needs it. Premium phase-gate reviews use a fresh thread, even when a cheaper model implemented the preceding work. Reuse the same thread for related tasks while relevant context remains healthy, including when the model or reasoning profile changes. Start fresh when context pressure or stale history makes continuity unreliable. Do not send all of this document to the model repeatedly.

### Copy-paste execution prompt

```text
Execute task <Pxx.yy> only from IMPLEMENTATION_PLAN.md, using its stated model profile.
Read the phase objective, prerequisite gate, the task's contract, and relevant files.
Inspect the current repository and existing tests before changing anything.
Implement the smallest complete change satisfying the task. Do not skip or stub
mandatory behavior. Preserve the repository license and unrelated work. Apply
PStack principles if installed; otherwise follow its verification-first intent.
Implement tests and run the task's stated proof plus affected standard checks.
If blocked, investigate and try permitted recovery; record exact evidence and
next action. Never mark incomplete work done. Record materially consequential
decisions, alternatives, evidence and uncertainty; do not output hidden reasoning.
Update this task checkbox only when its verification passes. Update the phase
gate only when all tasks and the gate checks pass. Commit only with repository
owner authorization; otherwise leave the working tree reviewable. Do not modify
unrelated phases. In the final response give a concise implementation summary,
tested commands/results, changed files, risks and the next task ID.
```

For a gate, replace task ID with the gate ID; review the actual repository using fresh context, check its proof rather than trusting prior claims, fix only gate-specific failures or reopen the affected task. For concurrent implementation, use independent worktrees/branches and explicitly assigned nonoverlapping contracts; merge after reviewing and retesting. A license-only repo is not permission to replace the license or publish code. Never commit credentials. The plan is the only hand-managed roadmap during construction; progress, evidence, generated docs and memory will be owned by the harness once implemented.

### Universal definition of done for every checkbox

A task is complete only when (1) its deliverable exists and integrates with earlier work; (2) stated proof runs and passes, with realistic negative/failure tests where applicable; (3) affected formatting/lint/type/unit/integration checks pass; (4) no knowingly omitted behavior or unresolved security/reliability issue is hidden; (5) test/evidence can be reproduced. Record evidence in tests/artifacts and concise run output, not narrative Markdown duplication. A gate cannot pass on mocks alone where its contract explicitly requires real adapters; use opt-in authenticated smoke tests that are bounded and cannot incur unapproved charges. Missing credentials must be recorded as an explicit blocked integration acceptance, not a false green.

Every numbered task is one bounded work unit. **Run the tasks within each phase in order by default; each phase requires the listed gates.** Later work can begin in parallel only when its prerequisite contracts are stable and a separate worktree prevents conflict. Review model profiles are intentional. Dependencies can be improved via ADR, but do not delete a requirement or skip its proof.

## 4. Dependency-ordered atomic implementation backlog


### Phase P00 — Foundation decisions and real-provider reconnaissance

**Prerequisite gates:** None.  
**Exit condition:** Prove integration feasibility and fixed design boundaries with a compatibility matrix, minimal protocol transcripts and explicit unknowns; no application code required.

- [x] **P00.01 — Record product requirements as stable IDs F01–F20 using the traceability table at the end; define forbidden shortcuts and release criteria.** `SM`  
  **Acceptance/proof:** Review all conversation-derived requirements against the table; every feature maps to at least one implementation phase and end-to-end test.
- [x] **P00.02 — Inventory the actual development environment: OS/arch, Rust toolchain, Git, T3 Code model picker, installed Codex/OpenCode/agy versions and available auth modes.** `LL`  
  **Acceptance/proof:** Record observed version/capability values and use only account-available profile fallbacks; redact credentials.
  **Inventory (2026-11-29)**

  | Area | Observation and reproduction |
  |---|---|
  | Host and Git | `sw_vers` and `uname -m` report macOS 26.7.4 (25G422), arm64. `git --version` reports 2.50.1 (Apple Git-155). |
  | Rust | `rustup`, `rustc` and `cargo` did not resolve on PATH or at their standard locations in `~/.cargo/bin`. Use the [official rustup installer](https://rust-lang.org/install) when P00.10 provisions the toolchain for dependency and MSRV spikes. |
  | T3 Codex picker | The live T3 Codex catalog returned GPT-6.2 Sol with low, medium, high, xhigh, max and ultra reasoning options. The initial P00.02 run used GPT-6 Luna Low, the assigned LL profile. GPT-6.2 Sol Low is the catalog-supported LL fallback. This resumed run used the already selected GPT-6.2 Sol Medium profile. |
  | Codex | `codex --version` reports 0.172.0. `codex login status` reports an active ChatGPT login. Local login help exposes API key via stdin and device auth. Their account availability remains unverified. |
  | OpenCode | `opencode --version` reports v2.4.2. `opencode auth list` reproducibly exits 1 with `UnexpectedStatus: 500` through the default background service. `opencode auth list --standalone` exits 0, including with debug logging enabled. The filtered standalone listing identified OpenAI and OpenCode entries and an API key label. Local login help exposes provider-specific method selection. The background service failure cause, exact per-provider auth methods and ability to execute an authenticated turn remain unverified. Use standalone for the listing in P00.05. |
  | Antigravity | The desktop app reports 2.36.0 from its bundle metadata. `agy` was absent from PATH, its documented install location and the desktop bundle. CLI version and local auth are unverified. Use the [official macOS CLI installer](https://antigravity.google/docs/cli/tutorial/) during P00.06. |

- [x] **P00.03 — Evaluate standalone Rust vs an extension/fork and justify the modular workspace/CLI decision, including dependency footprint and SDK sidecar criteria.** `AH`  
  **Acceptance/proof:** Produce an ADR with alternatives, measured/known constraints, and migration path; ensure no mandatory runtime dependency on T3 Code.
  [Architecture decision record](docs/adr/0001-standalone-rust-cli.md)
- [x] **P00.04 — Inspect official Codex app-server protocol for installed version, authentication, list/model options, session lifecycle, usage and rate-limit messages.** `SM`  
  **Acceptance/proof:** Version a sanitized request/response/event fixture and distinguish supported, unsupported and experimental capabilities.
  [Codex 0.172.0 protocol fixture](tests/fixtures/providers/codex/0.172.0/README.md)
- [x] **P00.05 — Inspect OpenCode's installed CLI/server/ACP interface, model variants, catalog/auth sources and accessible usage/limits.** `SM`  
  **Acceptance/proof:** Version a sanitized fixture showing model IDs, free/pricing provenance and usage signals; do not infer free from a name.
  [OpenCode 2.4.2 protocol fixture](tests/fixtures/providers/opencode/2.4.2/README.md)
- [x] **P00.06 — Inspect Antigravity headless stream/JSON, installed model list, native effort options, usage command and optional credit spending settings.** `SM`  
  **Acceptance/proof:** Produce a sanitized versioned fixture for launch, model/effort, usage, termination and quota availability.
  [Antigravity 1.5.20 protocol fixture](tests/fixtures/providers/antigravity/1.5.20/README.md)
- [x] **P00.07 — Inspect OpenRouter model/key/usage/generation API schemas, routing restrictions and shared free/paid quotas.** `SM`  
  **Acceptance/proof:** Capture sanitized documented fixtures with cost, context, capabilities, supported parameters and zero-spend controls.
  [OpenRouter v1 protocol fixture](tests/fixtures/providers/openrouter/v1/README.md)
- [x] **P00.08 — Define complete provider capability matrix and distinguish native agents from direct inference; choose supported endpoints/CLI modes per installed version.** `AH`
  **Acceptance/proof:** Document capability booleans per adapter/account and fallback path for absent data; no private endpoint scraping.
  [Provider capability matrix](docs/provider-capabilities.md) · Offline proof: `python3 -B tests/test_provider_capabilities.py -v` (3 passed).
- [x] **P00.09 — Define trust/permission boundaries (local project, OS, network, credentials, skills, external provider data, Git actions).** `AH`
  **Acceptance/proof:** Threat model addresses prompt injection, secret exfiltration, malicious skill, arbitrary command, out-of-scope edit, paid overage and remote publication.
  [Trust and permission boundaries](docs/threat-model.md) · [Offline coverage checks](tests/test_threat_model.py)
- [x] **P00.10 — Select stable Rust MSRV/platform target and initial crates using current maintained versions, license audit and minimal spike tests.** `SM`
  **Acceptance/proof:** A dependency decision record compares alternatives; target macOS/Linux and explicitly list Windows future/compatibility paths without claiming untested support.
  [Rust, platforms and dependency ADR](docs/adr/0002-rust-platforms-and-dependencies.md) · [Locked spike](tests/spikes/dependencies/Cargo.toml)
- [x] **P00.11 — Specify measurable success criteria and benchmark budget envelopes with user-configurable SLA, quality floor, premium reserve and spending cap.** `SM`
  **Acceptance/proof:** Criteria include deterministic scenario correctness, cost per verified task, resource bounds and no loss of archived state.
  [Benchmark criteria and budgets](docs/benchmark-budgets.md) · [Calibration samples](tests/benchmarks/foundation-macos-arm64.json)
- [x] **P00.12 — GATE P00: independent architecture, security and provider-feasibility review.** `AX`  
  **Acceptance/proof:** Confirm all four providers have documented viable paths, honest gaps and bounded live test plans; fix any contradiction before design implementation.
  **Review (2026-11-29, AX):** Pass for foundation design. The [architecture ADR](docs/adr/0001-standalone-rust-cli.md) assigns canonical history, grants and recovery to the standalone harness. The [dependency spike](docs/adr/0002-rust-platforms-and-dependencies.md) exercises local persistence and both transport primitives on Apple Silicon. Intel macOS and Linux have dependency resolution evidence only. The [threat model](docs/threat-model.md) requires confinement before native dispatch and authorization at each direct tool call. P03.13 owns the runtime isolation proof.

  Cross-checked all four [versioned captures against the matrix](docs/provider-capabilities.md). Codex created a read-only thread in an empty home. OpenCode negotiated ACP and read back a variant. Antigravity initialized a signed-in stream and reported quota windows. OpenRouter returned public endpoint prices and rejected a missing key. None completed authenticated inference. Corrected account-specific text in the Antigravity fixture and clarified reservation, native-call bounds and independent success checks in the [live smoke plan](docs/benchmark-budgets.md#authenticated-s06-envelope). P05.12 and P06.12 require their respective live proofs. P21.08 requires all four.

  **Reproduce:** `python3 -B -m unittest discover -s tests -v`, the [locked Rust 1.89.0 test, fmt and Clippy commands](docs/adr/0002-rust-platforms-and-dependencies.md#reproduce), and `python3 -B tests/benchmarks/foundation.py`.

### Phase P01 — Workspace, domain contracts and developer tooling

**Prerequisite gates:** P00.  
**Exit condition:** A clean Rust workspace compiles and exposes a typed, tested contract with fake-provider execution and reproducible checks. Keep a thin developer-only CLI or test entry point from P01 onward to exercise completed behavior; P20 expands the full public CLI.

- [x] **P01.01 — Initialize Cargo workspace and crate ownership boundaries; preserve original license; add .gitignore and Cargo.lock.** `SL`  
  **Acceptance/proof:** cargo check --workspace passes from a clean checkout; key/local state files are ignored.
- [x] **P01.02 — Pin Rust toolchain/MSRV and document one-command bootstrap for macOS/Linux, with feature flags for optional adapters.** `LL`  
  **Acceptance/proof:** Toolchain and CI use the same minimum Rust version; missing dependencies yield actionable errors.
- [x] **P01.03 — Configure rustfmt, clippy, workspace lint policy and error-handling conventions without blanket warning suppressions.** `LL`  
  **Acceptance/proof:** cargo fmt --check and cargo clippy --workspace --all-targets -- -D warnings pass.
- [x] **P01.04 — Define strongly typed IDs, UTC timestamps, schema version metadata and correlation identifiers.** `SL`  
  **Acceptance/proof:** Round-trip serialization and ID uniqueness tests pass; no untyped string IDs across core boundaries.
- [x] **P01.05 — Define project/root task/work-unit/attempt/session and dependency data contracts.** `SM`  
  **Acceptance/proof:** Serialization fixtures cover nested tasks, cross-session lineage and invalid references.
- [x] **P01.06 — Implement typed task/attempt lifecycle state machine and explicit invariants.** `SH`  
  **Acceptance/proof:** Property tests reject impossible transitions, double completion and retrying a successful attempt.
- [x] **P01.07 — Define model/account/role/capability/reasoning/strategy data contracts.** `SL`  
  **Acceptance/proof:** Deserialize typed descriptors with missing optional fields; reject unknown required units.
- [x] **P01.08 — Define usage/context/quota evidence and provenance types, including unknown and confidence flags.** `SL`  
  **Acceptance/proof:** Tests prevent coercion of missing values to zero, estimates to exact, and mixed unit arithmetic.
- [x] **P01.09 — Define event envelope, sequence and idempotency keys, decision/evaluation/evidence/verification structures.** `SM`  
  **Acceptance/proof:** Round-trip schema tests and duplicate-event rejection; event versions remain explicit.
- [x] **P01.10 — Add typed config schema with defaults, validation, precedence and environment reference interpolation without secret logging.** `SL`  
  **Acceptance/proof:** Invalid model effort, spend limit and path config fail with clear diagnostics.
- [x] **P01.11 — Create in-memory deterministic fake provider, virtual clock, scripted model responses and failure injection; expose the run via test entry point.** `SM`  
  **Acceptance/proof:** Run an offline fixture with successful turn, rate limit, malformed response, timeout and cancellation.
  [Offline replay fixture](crates/providers/tests/fake_provider.rs) · `cargo test --locked --offline -p arma-providers --test fake_provider`
- [x] **P01.12 — Install deterministic test runner commands in task scripts or justfile; configure CI for format, lint, unit and integration tests; add dependency/license checks.** `LL`
  **Acceptance/proof:** Fresh CI workflow runs with no network/provider secret requirement beyond dependency install.
- [x] **P01.13 — GATE P01: review contracts and crate dependency direction.** `AH`
  **Acceptance/proof:** Compile, lint and tests pass; domain is independent of network/storage and contracts preserve unknown semantics.
  **Review (2026-11-29, AH).** Local checks passed on Apple Silicon with Rust 1.89.0. The locked normal dependency tree has one edge between workspace crates, from `arma-cli` to `arma-providers`. The domain crate depends directly on serde, thiserror and uuid and performs no network or storage I/O. The [routing tests](crates/domain/tests/routing.rs) distinguish missing prices from an explicit zero quote. The [evidence tests](crates/domain/tests/evidence.rs) preserve unknown and estimated measurements across decoding and reject mixed-unit sums.

  **Reproduce** on Rust 1.89.0: run `cargo fetch --locked`, then set `CARGO_NET_OFFLINE=true` and run `cargo check --workspace --all-targets --all-features --locked`, `just check`, and `cargo tree --workspace --all-features --locked -e normal`. All local checks passed, including 30 integration tests and the dependency, source and license checks.

  **Gate closed (2026-11-29).** Hosted [CI run](https://github.com/DivineDemon/arma/actions/runs/46285902891) passed on Linux and macOS for commit `5bbb7c616d65001f276634c24b19004a863218a9`. Both jobs completed `just check`, including formatting, Clippy, workspace tests, dependency tree and license/source/ban checks.

### Phase P02 — Durable state, event journal and recovery

**Prerequisite gates:** P01.  
**Exit condition:** Crash/replay tests prove every root task, native thread reference, attempt, decision and evidence link survives restarts without duplicate actions.

- [x] **P02.01 — Select project/user state directories and initialize isolated SQLite database with file permissions, WAL, foreign keys and migrations.** `SM`\
  **Acceptance/proof:** Temporary test roots never touch user state; permissions, schema version and migration recorded.
  [SQLite state tests](crates/store/tests/state.rs) · `cargo test --locked --offline -p arma-store` · `CARGO_NET_OFFLINE=true just check` passed on macOS with Rust 1.89.0.
- [x] **P02.02 — Implement transaction-safe append-only event table with stream sequence, idempotency uniqueness and correlation indexing.** `SH`\
  **Acceptance/proof:** Concurrent duplicate inserts settle once; events remain ordered and replayable.
  [Journal tests](crates/store/tests/journal.rs) · `cargo test --locked --offline -p arma-store --test journal` and `CARGO_NET_OFFLINE=true just check` passed on macOS with Rust 1.89.0.
- [x] **P02.03 — Create projections for projects, root tasks, work units, attempts and native sessions.** `SL`\
  **Acceptance/proof:** Replay identical event streams rebuilds identical state; invalid foreign keys fail.
  [Projection replay and rollback test](crates/store/tests/projections.rs) · `CARGO_NET_OFFLINE=true just check` passed on macOS with Rust 1.89.0.
- [x] **P02.04 — Create projections for model/account/usage/reservations and catalog snapshots.** `SL`\
  **Acceptance/proof:** Migrations and replay fixtures restore account-scoped observations accurately.
  [Account projection tests](crates/store/tests/account_projections.rs) · `CARGO_NET_OFFLINE=true just check` passed on macOS with Rust 1.89.0.
- [x] **P02.05 — Create projections for decisions, acceptance criteria, outcomes, skills, memory and policy versions.** `SL`\
  **Acceptance/proof:** Audit queries trace criterion → verifier run → artifact; policy version survives rollback.
  [Audit projection and rollback test](crates/store/tests/audit_projections.rs) · `CARGO_NET_OFFLINE=true just check` passed on macOS with Rust 1.89.0.
- [x] **P02.06 — Build content-addressed artifact store with atomic writes, integrity hashing and metadata.** `SH`\
  **Acceptance/proof:** Interrupted writes never expose malformed object; duplicate content deduplicates; corruption detected.
  [Artifact store tests](crates/store/tests/artifacts.rs) · `cargo test --locked --offline -p arma-store --test artifacts` and `CARGO_NET_OFFLINE=true just check` passed on macOS with Rust 1.89.0.
- [x] **P02.07 — Implement transactional outbox and lease/heartbeat tables with idempotent event consumption.** `SH`\
  **Acceptance/proof:** Crash between event append and processing resumes without duplicate side effects.
  [Outbox recovery tests](crates/store/tests/outbox.rs) · [Lease recovery test](crates/store/tests/leases.rs) · `CARGO_NET_OFFLINE=true just check` passed on macOS with Rust 1.89.0.
- [x] **P02.08 — Implement checkpoint and restore API with task-state cursor, artifact locations and native session refs.** `SH`\
  **Acceptance/proof:** Fault injection across checkpoint writes proves last committed state is restored.
  [Checkpoint recovery test](crates/store/tests/checkpoints.rs) · `CARGO_NET_OFFLINE=true just check` passed on macOS with Rust 1.89.0.
- [x] **P02.09 — Implement single-writer serialization, concurrency control and DB contention/backoff.** `SH`\
  **Acceptance/proof:** Stress test concurrent readers/writers without lost updates, deadlocks or duplicate sequences.
  [Contention tests](crates/store/tests/contention.rs) · `CARGO_NET_OFFLINE=true just check` passed on macOS with Rust 1.89.0.
- [x] **P02.10 — Add local backup, verify, restore and schema migration dry-run commands.** `SM`\
  **Acceptance/proof:** Restore from backup verifies hashes and project state; incompatible migration fails before mutation.
  [Maintenance CLI tests](crates/cli/tests/maintenance.rs) · `CARGO_NET_OFFLINE=true just check` passed on macOS with Rust 1.89.0.
- [x] **P02.11 — Implement retention controls and explicit purge with tombstones; preserve originals until authorized retention policy applies.** `SM`\
  **Acceptance/proof:** Purge test deletes only selected artifacts, records deletion and cannot imply missing evidence still exists.
  [Retention and purge tests](crates/store/tests/retention.rs) · [Checkpoint recovery test](crates/store/tests/checkpoints.rs) · `CARGO_NET_OFFLINE=true just check` passed on macOS with Rust 1.89.0.
- [x] **P02.12 — GATE P02: durability, migration and crash audit.** `AH`\
  **Acceptance/proof:** Replay after forced termination, corruption and duplicate events; verify restore, no orphan projections and no unsafe retry claims.
  **Gate verified locally (2026-11-30).** On macOS with Rust 1.89.0, `CARGO_NET_OFFLINE=true just check` passed all 57 Rust tests. The [migration and corruption regressions](crates/store/tests/journal.rs) exercise a populated v2 journal through dry-run, upgrade, duplicate submission and reopen. Task and account migrations now backfill their projections, and backup verification decodes each journal record before publication. [Outbox interruption](crates/store/tests/outbox.rs) and [artifact interruption](crates/store/tests/artifacts.rs) exercise child-process exits without cleanup. [Checkpoint](crates/store/tests/checkpoints.rs), [audit projection](crates/store/tests/audit_projections.rs) and [CLI restore](crates/cli/tests/maintenance.rs) tests cover recovered state and evidence. Exactly-once processing covers effects in the consumer transaction. External effects require independent idempotency, and the [attempt lifecycle](crates/domain/tests/lifecycle.rs) rejects retry after loss of contact.

### Phase P03 — Runtime supervision, sandbox, tools and workspace isolation

**Prerequisite gates:** P01,P02.  
**Exit condition:** Commands/tools run only in authorized scopes; parallel workers cannot silently overwrite one another or leak secrets; destructive operations are blocked by policy.

- [x] **P03.01 — Implement structured permission policy for read/write/execute/network/tool/spend/publish, assessed independently of LLM prompts.** `SH`\
  **Acceptance/proof:** Negative tests cover denied paths, network hosts and shell actions; full autonomy cannot bypass grants.\
  [Permission policy tests](crates/runtime/tests/permissions.rs) cover all seven operations, grant intersection, stale lease rejection and compound actions. `CARGO_NET_OFFLINE=true just check` passed all 65 Rust tests on macOS with Rust 1.89.0.
- [x] **P03.02 — Implement project root resolution and path confinement, including symlinks, traversal, nested repos and excluded secrets.** `SH`\
  **Acceptance/proof:** Adversarial path tests prove writes outside allowed roots fail.\
  [Path confinement tests](crates/runtime/tests/paths.rs) and the [post-validation symlink swap test](crates/runtime/src/paths.rs) cover kernel-anchored reads and exclusive file creation under the active grant. `CARGO_NET_OFFLINE=true just check` passed all 71 Rust tests on macOS with Rust 1.89.0. Linux execution remains unverified locally.
- [x] **P03.03 — Create subprocess supervisor with bounded stdout/stderr, timeout, cancellation, child process-group termination and exit evidence.** `SH`\
  **Acceptance/proof:** Timeout/cancel fixture leaves no orphan process; output is preserved as bounded artifact with truncation marker.\
  [Subprocess tests](crates/runtime/src/subprocess/tests.rs) verify that descendants in the group stop on timeout, cancellation and leader exit. Both bounded streams retain truncation markers through an artifact-store round-trip. `CARGO_NET_OFFLINE=true just check` passed all 78 Rust tests on macOS with Rust 1.89.0.
- [x] **P03.04 — Implement validated tool registry with typed request/response schema and immutable call IDs.** `SM`\
  **Acceptance/proof:** Unknown tool, malformed arguments and duplicate call IDs fail before effects.\
  [Tool registry tests](crates/runtime/tests/tools.rs) verify typed dispatch, permission and schema checks, and rejection of concurrent duplicate calls before effects. `CARGO_NET_OFFLINE=true just check` passed all 80 Rust tests on macOS with Rust 1.89.0.
- [x] **P03.05 — Implement read/search/list tools using ignore-aware traversal and chunk/line references; no large unbounded reads.** `SM`\
  **Acceptance/proof:** Fixtures verify excluded paths, binary handling, output cap and stable evidence references.\
  [Project tool fixtures](crates/runtime/tests/project_tools.rs) exercise nested ignore rules, path confinement, binary filtering, bounded scans and serialized results, and matching line references across tools. After `cargo fetch --locked`, `CARGO_NET_OFFLINE=true just check` passed all 84 Rust tests on macOS with Rust 1.89.0.
- [x] **P03.06 — Implement bounded file writes and patch application with base hashes and atomic replacement.** `SM`\
  **Acceptance/proof:** Detect stale base/conflict and never partially apply malformed patch.\
  [Edit fixtures](crates/runtime/tests/edits.rs) verify atomic single-file writes, malformed and stale patch rejection, confinement, and concurrent writers. `CARGO_NET_OFFLINE=true just check` passed all 87 Rust tests on macOS with Rust 1.89.0.
- [x] **P03.07 — Implement enforceable execution sandbox selection and capability checks for local shell/native agent isolation.** `AH`\
  **Acceptance/proof:** Verify selected sandbox blocks out-of-scope writes; if OS cannot enforce required scope, disable that route rather than claim isolation.\
  [Sandbox tests](crates/runtime/tests/sandbox.rs) exercise a real offline Bash process and its descendants on macOS, including permitted and denied writes. Native agents, network-dependent requests and hosts without a verified backend are disabled before dispatch. `CARGO_NET_OFFLINE=true just check` passed all 89 Rust tests on macOS with Rust 1.89.0.
- [x] **P03.08 — Implement Git status/diff/base snapshot, repository cleanliness policy and no automatic publication.** `SM`\
  **Acceptance/proof:** Preserve existing dirty changes; initialize baseline fingerprint; write operations stay in owned work area.\
  The [Git fixture](crates/runtime/tests/git.rs) verifies clean and dirty baselines, staged and unstaged diffs, untracked content fingerprints, and byte-for-byte preservation of the index and worktree. `CARGO_NET_OFFLINE=true just check` passed all 90 Rust tests on macOS with Rust 1.89.0.
- [x] **P03.09 — Implement per-agent Git worktree allocation, unique branch/lease ownership and isolated environment.** `SH`\
  **Acceptance/proof:** Two concurrent edits never modify shared working tree; cleanup leaves original repo untouched.\
  The [worktree fixture](crates/runtime/tests/worktrees.rs) verifies concurrent allocation and edits, lease enforcement, private process environments, dirty checkout preservation, and cleanup with an unchanged source fingerprint. `CARGO_NET_OFFLINE=true just check` passed all 91 Rust tests on macOS with Rust 1.89.0.
- [x] **P03.10 — Implement patch/commit-result collection and deterministic conflict detection before coordinator-controlled integration.** `SH`\
  **Acceptance/proof:** Conflicting changes block/assign resolution; no silent last-write-wins.\
  The [worktree fixtures](crates/runtime/tests/worktrees.rs) verify committed, staged, unstaged, untracked, and retained-branch results, order-independent path conflicts, and stale destination rejection. `CARGO_NET_OFFLINE=true just check` passed all 92 Rust tests on macOS with Rust 1.89.0.
- [x] **P03.11 — Implement OS keyring/credential references, redaction filters and scoped process environment construction.** `SM`\
  **Acceptance/proof:** Tests verify secrets never enter journal, CLI log, prompt, fixture or unrelated child process.\
  The [credential fixtures](crates/runtime/src/credentials/tests.rs) use synthetic credentials and real child processes to verify scope checks, output suppression, redaction, and reference-only journal replay. `CARGO_NET_OFFLINE=true just check` passed all 95 Rust tests on macOS with Rust 1.89.0.
- [x] **P03.12 — Implement documented MCP client lifecycle, tool schema discovery, allowlists, timeout and cancellation.** `SH`\
  **Acceptance/proof:** Fake MCP server test covers initialization, list/call, errors, cancellation and unauthorized capabilities.\
  The [stdio fixtures](crates/runtime/tests/mcp.rs) verify MCP 2025-11-25 initialization, paginated and changing catalogs, schema validation, denied calls and capabilities, request correlation, and timeout and cancellation. `CARGO_NET_OFFLINE=true just check` passed all 100 Rust tests on macOS with Rust 1.89.0.
- [x] **P03.13 — GATE P03: threat-driven sandbox and isolation audit.** `AX`\
  **Acceptance/proof:** Attempt traversal, symlink escape, command overrun, concurrent edit, secret injection and unauthorized push; confirm fail-closed or clearly unsupported.\
  **Gate verified locally (2026-11-30).** On Apple Silicon macOS with Rust 1.89.0, `CARGO_NET_OFFLINE=true just check` passed all 102 tests. [Path confinement](crates/runtime/tests/paths.rs), [process deadlines and descendant cleanup](crates/runtime/src/subprocess/tests.rs), [competing edits](crates/runtime/tests/edits.rs) and [credential injection](crates/runtime/src/credentials/tests.rs) passed. [Git snapshot checks](crates/runtime/tests/git.rs) reject protected files and hard links before capturing diffs. The [offline shell push](crates/runtime/tests/worktrees.rs) preserved the local commit and bare remote ref. The [recording MCP server](crates/runtime/tests/mcp.rs) received zero publication calls even with a pinned tool and tool grant. The trusted coordinator classifies MCP effects. Tools requiring additional grants, native agents and networked shell execution remain unsupported on their respective routes. Linux shell execution has no verified backend.

### Phase P04 — Provider abstraction and uniform adapter harness

**Prerequisite gates:** P01,P02,P03.  
**Exit condition:** Fake native/direct adapters pass a versioned contract suite; provider failures and missing capabilities are normalized without losing raw evidence.

- [x] **P04.01 — Define ProviderAdapter traits for account/auth status, capabilities, catalog, quota, open/resume/close session, stream turn, cancel, usage and health.** `AH`\
  **Acceptance/proof:** Separate optional capabilities from required behavior; unsupported operations produce typed results, not fabricated defaults.
  The [account-bound adapter contract](crates/providers/src/adapter.rs) requires session and turn lifecycle methods. The [offline adapter test](crates/providers/tests/adapter.rs) distinguishes an available empty catalog from four typed unsupported operations through a trait object.
- [x] **P04.02 — Design normalized provider event stream with transport sequence, tool events, text deltas, usage, errors, finish reasons and native identifiers.** `SM`\
  **Acceptance/proof:** Fixture proves order, terminal event semantics and artifact references across both native and direct routes.
  The [versioned turn stream](crates/providers/src/event.rs) validates event order and terminal outcomes. [Native and direct fixture replays](crates/providers/tests/event.rs) preserve artifact references, native IDs, tool events and usage. `CARGO_NET_OFFLINE=true just check` passed all 105 Rust tests.
- [x] **P04.03 — Implement generic transport abstraction for HTTP/SSE, stdio JSON-RPC and JSONL subprocess adapters.** `SH`\
  **Acceptance/proof:** Mock server/process tests include partial lines, invalid JSON, duplicate events, EOF and transport timeout.
  The [transport API](crates/providers/src/transport.rs) assigns each decoded frame a sequence and preserves repeated frames for adapter-level handling. [Loopback and subprocess tests](crates/providers/tests/transport.rs) cover fragmentation, malformed input, duplicate frames, frame limits, clean and truncated EOF, and timeouts. `CARGO_NET_OFFLINE=true just check` passed all 112 Rust tests on macOS.
- [x] **P04.04 — Implement adapter registry and factory with version/capability negotiation; reject incompatible protocols explicitly.** `SL`\
  **Acceptance/proof:** Register fake adapters and select by stable provider/account ID; unrelated adapter errors do not poison registry.
  The [adapter registry](crates/providers/src/registry.rs) validates the factory account, negotiated protocol version and required operations. The [fixture test](crates/providers/tests/adapter.rs) verifies that unrelated accounts remain selectable after failures. The offline workspace check passed.
- [x] **P04.05 — Implement credential/account isolation and upstream billing identity mapping for indirect routes.** `SH`\
  **Acceptance/proof:** Tests prevent counting OpenRouter accessed through OpenCode as independent quota from the same account.
  The [registry](crates/providers/src/registry.rs) scopes credential lookup to the registered authentication account and maps routes to explicitly configured upstream billing identities. The [fixture](crates/providers/tests/adapter.rs) debits one quota bucket through both routes and rejects unresolved billing. `CARGO_NET_OFFLINE=true just check` passed all 114 Rust tests.
- [x] **P04.06 — Normalize auth-required, quota-exhausted, rate-limited, model-removed, context-limit, transient, permanent, policy-denied and uncertain-outcome errors.** `SL`\
  **Acceptance/proof:** Fixture maps each error with retryability, reset hint and raw redacted evidence.
  The [failure contract](crates/domain/src/provider_failure.rs) normalizes documented signals and HTTP status fallbacks. The [fixture test](crates/providers/tests/failure.rs) verifies all nine classes and requires reconciliation before retrying an uncertain outcome. The offline workspace check passed.
- [x] **P04.07 — Implement turn execution lifecycle with cancel, checkpoint, timeout, idempotency and terminal event handling.** `SH`\
  **Acceptance/proof:** On timeout with uncertain side effects, reconcile state before retry; duplicate completion does not produce double settlement.
  The [turn executor](crates/engine/src/turn.rs) claims a turn before dispatch and checkpoints native IDs, usage and evidence. The [store](crates/store/src/turns.rs) holds the work-unit dispatch slot until definitive completion or reconciliation backed by retained evidence. [Offline lifecycle tests](crates/engine/tests/turn.rs) cover timeout, cancellation, reopening, concurrent dispatch exclusion and duplicate completion. `CARGO_NET_OFFLINE=true just check` passed all 119 Rust tests.
- [x] **P04.08 — Implement capabilities and transport diagnostics in machine-readable form.** `LL`\
  **Acceptance/proof:** Diagnostics report version, auth state, feature and exact source; unavailable features remain explicit.
  The [adapter registry](crates/providers/src/registry.rs) reports account, observed protocol, authentication, health and per-feature outcomes with source metadata. [Transport diagnostics](crates/providers/src/transport.rs) report supported framing and reconnect status. Offline tests confirm stable serialization and that diagnostics omit secret-shaped errors. The workspace check passed all 121 Rust tests.
- [x] **P04.09 — Build reusable adapter contract tests and redacted fixture loader.** `SM`\
  **Acceptance/proof:** Each adapter can run offline against identical lifecycle assertions, then opt-in live test.
  The [shared harness](crates/providers/tests/support/mod.rs) loads reviewed normalized fixtures and supplies the same lifecycle assertions for offline replay and opt-in live setup. [Offline contract tests](crates/providers/tests/contract.rs) cover native and direct replay, malformed fixtures and the disabled live path. The offline workspace check passed.
- [x] **P04.10 — GATE P04: protocol and capability contract review.** `AH`  
  **Acceptance/proof:** Fake native/direct providers pass scripted success, missing metadata, rate limit, invalid model, cancellation and restart.
  The [engine gate tests](crates/engine/tests/turn.rs) exercise both adapter kinds through durable dispatch. Missing usage stays absent, provider rejections retain their retry policies, active cancellation requires reconciliation, and reopening the store preserves completed outcomes without redispatch. The offline workspace check passed all 125 Rust tests.

### Phase P05 — Codex and OpenCode integrations

**Prerequisite gates:** P04.  
**Exit condition:** Both native providers perform bounded real work using available authenticated accounts and report all supported telemetry; mock and live findings are distinct.

- [x] **P05.01 — Implement Codex app-server process handshake, version negotiation and JSON-RPC request correlation using documented schema.** `SH`\
  **Acceptance/proof:** Recorded handshake, process restart, malformed message and concurrent request fixtures pass.
  The [stdio client](crates/providers/src/codex.rs) checks the release reported by `initialize` against the caller’s allowlist before sending `initialized`. The [subprocess fixtures](crates/providers/tests/codex.rs) replay the recorded 0.172.0 handshake and cover release rejection, process restart, malformed frames and out-of-order replies with multiple outstanding requests. `CARGO_NET_OFFLINE=true just check` passed all 130 Rust tests.
- [x] **P05.02 — Implement supported Codex authentication/credential lifecycle and account identity without copying private tokens.** `SH`\
  **Acceptance/proof:** Account status/login prompts documented; no secret logging; explicit unsupported account state handled.
  The [account-scoped client](crates/providers/src/codex/auth.rs) checks the child’s Codex home and implements managed credential refresh, login, cancellation and logout. The [authentication guide](docs/provider-capabilities.md#codex-authentication) documents prompts and identity handling. Offline fixtures cover supported and unsupported account states, login events, isolation and redaction. An isolated Codex CLI 0.173.0 probe confirmed the unauthenticated read without refresh. The offline workspace check passed all 134 Rust tests.
- [x] **P05.03 — Implement Codex catalog/model-option discovery, context metadata and account-specific filtering.** `SM`\
  **Acceptance/proof:** Fixture and opt-in probe identify offered models/effort and distinguish cached catalog from authorized catalog.
  The [catalog client](crates/providers/src/codex/catalog.rs) paginates visible models, preserves native reasoning options, and leaves unreported context limits unknown. The account filter requires explicit route authorization. The isolated 0.173.0 probe found 11 offers and zero independently authorized routes. The offline workspace check passed all 135 tests.
- [x] **P05.04 — Implement Codex thread start/resume, turn start, event stream, completion and cancellation mapped to immutable native session refs.** `SH`\
  **Acceptance/proof:** Tests preserve root/task IDs through resume and provider restart.
  The [Codex adapter](crates/providers/src/codex/lifecycle.rs) binds sessions to immutable account/thread references. The [turn driver](crates/providers/src/codex/turn.rs) checkpoints native turn IDs, streams text, and observes terminal outcomes after interrupt requests. Subprocess fixtures preserve root, work-unit and session IDs across process restart and cover interruption during fragmented I/O and uncertain transport loss. The offline workspace check passed all 138 tests.
- [x] **P05.05 — Implement Codex rate-limit read/update and usage events including cache/reasoning fields when exposed.** `SM`\
  **Acceptance/proof:** Reconcile sparse updates; test missing buckets, rounded percentages and stale timestamps.
  The [telemetry adapter](crates/providers/src/codex/telemetry.rs) merges sparse rate-limit reads and notifications, rejects older reset windows, and reports rounded percentages as estimates. Turn fixtures verify cumulative usage, including cached input and reasoning output, before completion. The offline workspace check passed all 140 tests.
- [x] **P05.06 — Implement Codex permission/config profiles, account-dependent model/effort selection and bounded workspace execution.** `SH`\
  **Acceptance/proof:** Live smoke task confined to disposable worktree; no unapproved tool or billed route.
  The [execution profile](crates/providers/src/codex/profile.rs) checks account-scoped model and effort authorization and projects workspace settings. Offline workspace checks passed all 142 tests. The installed Codex 0.173.0 command probe verified filesystem and loopback restrictions. The [native loopback fixture](tests/fixtures/providers/codex/native_loopback.py) verified worktree writes, rejection of an account-home write, and streamed completion. Its restricted variant confirmed that only `request_user_input` was advertised with shell and optional tools disabled.
  The authenticated smoke used the dedicated Codex home and disposable worktree. The browser showed remaining Plus usage, zero credits, and automatic reload off. App-server confirmed ChatGPT Plus, ordinary usage allowed, the exact model and supported effort, and the read-only sandbox with networking disabled. One ephemeral standard-tier GPT-6.2 Sol Low turn returned the exact marker. The client provided no tool approvals, observed only user and assistant messages, and verified the worktree remained clean. This evidence covers the restricted smoke profile. The general-purpose Arma native dispatcher retains its independent containment gate.

- [x] **P05.07 — Implement OpenCode native integration using supported server/API or ACP for installed version, with documented CLI JSON fallback.** `SH`\
  **Acceptance/proof:** Fixture proves transport/auth/session initialization and version-specific behavior; no private DB dependence.
  The [ACP client](crates/providers/src/opencode.rs) verifies ACP v1 and the observed OpenCode release before opening a workspace session. Offline tests replay 2.4.2 and [2.4.3](tests/fixtures/providers/opencode/2.4.3/protocol.json), reject unsupported versions and mismatched responses, and surface authentication-required errors without provider error data. The [operator guide](docs/provider-capabilities.md#opencode-initialization-and-cli-json-fallback) documents terminal login and CLI JSON fallback. The installed 2.4.3 probe passed with an empty home and no inference. The offline workspace check passed all 147 Rust tests.
- [x] **P05.08 — Implement OpenCode model discovery across configured providers, account-aware model availability, model variants and explicit refresh path.** `SM`\
  **Acceptance/proof:** Model-added/removed and variant changes pass; distinguish Zen/gateway from downstream accounts.
  The [catalog refresh](crates/providers/src/opencode/catalog.rs) reads the account and workspace's ACP picker, collects per-model variants, and distinguishes Zen, Go, Console connections, and independent provider IDs. The [fixture test](crates/providers/tests/opencode.rs) covers added and removed models, changed variants, account-scoped authorization, and catalog changes during a read. The installed OpenCode 2.4.3 discovery probe passed in an empty home with no inference. The offline workspace check passed all 148 Rust tests.
- [x] **P05.09 — Implement OpenCode native session prompt/stream/resume/cancel and tool event normalization.** `SH`\
  **Acceptance/proof:** Fixture and bounded live worktree smoke prove task edit, test execution and result capture.
  The [OpenCode adapter](crates/providers/src/opencode/lifecycle.rs) binds account-scoped sessions, checks the effective model and variant, handles cancellation, and retains tool results through a redaction boundary. Offline fixtures cover fragmented ACP frames during cancellation, permission rejection, resume, sparse tool updates, and uncertain stream loss. The [installed 2.4.3 smoke](tests/fixtures/providers/opencode/native_loopback.py) used a disposable macOS worktree, Seatbelt, and a scripted loopback model. It verified the scoped edit, native shell test, retained result, session detach and resume, and independent Git and shell checks. The offline workspace check passed all 151 Rust tests. Authenticated execution remains part of the phase gate.
- [x] **P05.10 — Implement OpenCode usage/cost parsing and public quota signals, per underlying billing identity.** `SM`\
  **Acceptance/proof:** Unknown quotas remain unknown; downstream aliases are deduplicated in tests.
  The [telemetry reader](crates/providers/src/opencode/telemetry.rs) publishes attempt token counts and separate cumulative session cost, and queries the documented Go allowance endpoint. Tests verify sparse meters, cost scope, cancellation telemetry, and shared bucket keys for Go model aliases and OpenRouter routes reached directly or through OpenCode. The installed 2.4.3 local limits endpoint returned null without sign-in. The offline workspace check passed all 153 Rust tests, and the loopback worktree smoke passed.
- [x] **P05.11 — Add native model/effort switch capability probe and adapter-specific session continuity rules for Codex/OpenCode.** `SM`\
  **Acceptance/proof:** Prove safe native selection or return handoff-required; no inferred portability of opaque state.
  The [selection contract](crates/providers/src/adapter.rs) reports handoff required for model, account, or provider changes. The Codex fixture validates a fresh picker lookup and the explicit next-turn effort on the original thread. It verifies that resume sends no model override. The OpenCode fixtures cover same-session variant selection and disable dispatch after ambiguous readback. The installed 2.4.3 effort probe and worktree smoke passed, together with 155 offline Rust tests.
- [ ] **P05.12 — GATE P05: Codex/OpenCode compatibility and real-smoke review.** `AH`  
  **Acceptance/proof:** Both offline suites pass; authenticated low-impact smoke and model discovery verified or gate explicitly blocked by missing auth/access.

  **Gate review (2026-12-03): blocked on OpenCode authenticated execution.** Offline `just check` passed all 155 Rust tests, including both adapter suites. Both installed native loopback smokes passed. Codex 0.173.0 passed the live permission and dedicated-account catalog probes (authenticated, eight offered models). P05.06 supplies the authenticated restricted-turn proof.

  OpenCode 2.4.3 passed installed ACP initialization, catalog refresh and effort selection. The audit added the installed 2.4.4 release after [ACP capture](tests/fixtures/providers/opencode/2.4.4/protocol.json), handshake replay and the isolated native edit/test smoke. The configured standalone CLI listed models and the auth inventory showed stored entries. The loopback smoke verified an edit and test independently. The available account evidence did not establish a zero-additional-spend bound for the upstream billing identity across all calls in an authenticated native turn. No authenticated OpenCode prompt was submitted. To clear the gate, verify that bound, claim the billing bucket and run the single scoped edit/test with independent verification under the [S06 envelope](docs/benchmark-budgets.md#authenticated-s06-envelope).

### Phase P06 — Antigravity and OpenRouter integrations

**Prerequisite gates:** P04.  
**Exit condition:** Antigravity native execution and OpenRouter direct inference work with structured streams, safe settings and accurate known/unknown accounting.

- [x] **P06.01 — Implement Antigravity CLI version probe, account/auth discovery and supported headless execution transport.** `SM`\
  **Acceptance/proof:** Recorded stream JSON fixture passes; login errors have actionable remediation.
  The [headless transport](crates/providers/src/antigravity.rs) verifies CLI 1.5.20 and opens an account-scoped NDJSON stream. The fixture replay verifies startup, sign-in remediation, unsupported release rejection, and a synthetic turn result. The installed signed-in CLI initialized and closed the stream in a disposable workspace without inference. The offline workspace check passed all 156 Rust tests.
- [x] **P06.02 — Implement Antigravity model catalog and per-model native thought/effort discovery using installed supported commands.** `SM`\
  **Acceptance/proof:** Model aliases/variants normalized; unavailable effort marked unsupported, not silently substituted.
  The [Antigravity catalog](crates/providers/src/antigravity/catalog.rs) preserves account-visible aliases and verifies effort on the exact selector, distinguishing fixed models from adjustable tiers. The 1.5.20 fixture verifies variant readback and rejection of unavailable or conflicting effort. The installed CLI updated to 1.5.22, which passed signed-in startup and live catalog and effort discovery without inference. Offline workspace checks passed all 157 Rust tests.
- [x] **P06.03 — Implement headless Antigravity task run, structured results, cancellation and supported session resume where available.** `SH`\
  **Acceptance/proof:** Fixtures cover final events, timeout/partial output and handoff when resume unsupported.
  The [managed turn driver](crates/providers/src/antigravity/turn.rs) correlates steps and terminal results with the conversation, detaches after uncertain outcomes, and checks runtime containment before dispatch. Fixtures cover structured success and failure, cumulative result validation, cancellation, partial output on timeout or truncation, and exact-ID resume or handoff. The signed-in 1.5.22 CLI rejected a missing conversation without inference. Offline workspace checks passed all 160 Rust tests.
- [x] **P06.04 — Implement Antigravity token/credit/quota observations via documented output and safe usage query.** `SM`\
  **Acceptance/proof:** Parse structured usage where possible; preserve absent units and parsing version.
  The [telemetry parser](crates/providers/src/antigravity/telemetry.rs) reads cumulative token counters and account quota windows with versioned provenance. Fixtures preserve unknown counts and resets and prevent disabled meters from supplying capacity. The signed-in 1.5.22 CLI returned quota groups with zero turns. Credit balance remains unknown on the headless surface. Offline checks passed all 162 Rust tests and seven Python tests.
- [x] **P06.05 — Enforce Antigravity no-credit-overage configuration and constrained execution policy.** `SH`\
  **Acceptance/proof:** Fixture confirms paid credits disabled; deny route if safe spending or sandbox constraints cannot be verified.
  The [headless launch](crates/providers/src/antigravity.rs) requests sandboxing and pins consumer credit fallback off, strict permissions, and workspace-only access. It rejects a mismatched permission readback. The [managed turn gate](crates/providers/src/antigravity/turn.rs) denies dispatch without verified containment and account-wide spending controls. The fixture verifies the override and no prompt write after denial. The signed-in 1.5.22 CLI confirmed strict mode without inference. Live dispatch remains blocked on containment and account spending verification. Offline checks passed all 163 Rust and seven Python tests.
- [x] **P06.06 — Implement OpenRouter REST authentication, account identity, catalog and key/credits observation endpoints as authorized.** `SM`\
  **Acceptance/proof:** Mock endpoints and bounded live GET prove model metadata, key scope and redaction.
  The [OpenRouter client](crates/providers/src/openrouter.rs) reads account-aware model metadata, key scope and management-only credits. Mocks verified key authorization, redaction, pagination and exact paid/free variant prices. Live public catalog and unauthorized key GETs passed. An independently authorized credential was unavailable for the opt-in authenticated GET probe. Offline checks passed all 165 Rust and seven Python tests.
- [x] **P06.07 — Implement OpenRouter streaming chat/inference transport with finish reasons, usage, tool calls and provider metadata.** `SH`\
  **Acceptance/proof:** SSE fixture covers chunked arguments, malformed deltas, provider errors and missing usage.
  The [OpenRouter chat transport](crates/providers/src/openrouter/chat.rs) streams text, retains provider and generation metadata, and validates tool arguments before returning them at completion. Loopback SSE fixtures cover interleaved calls, late and absent usage, malformed and truncated frames, and redacted HTTP and mid-stream failures. Offline checks passed all 168 Rust and seven Python tests. The live spend-safety proof remains part of the later gate.
- [x] **P06.08 — Implement direct model tool-call loop against typed tool runtime including multi-tool dispatch, result encoding and iterative continuation.** `SH`\
  **Acceptance/proof:** Fake test executes search/edit/verify with call correlation and bounded loop; duplicate tool call never reruns effect.
  The [engine tool loop](crates/engine/src/direct.rs) correlates typed results, requires admission for every model round, and bounds rounds, calls and output. The fake model drove real search, write and read verification in a disposable project. Tests also covered duplicate effects across rounds and invocations sharing a registry, malformed arguments, unknown spend denial and the round limit. Offline checks passed all 172 Rust and seven Python tests.
- [x] **P06.09 — Implement OpenRouter generation usage reconciliation and documented rate-limit/Retry-After signal parsing.** `SM`\
  **Acceptance/proof:** Tests distinguish shared free request windows, upstream limits, account credit limits and reported versus estimated token totals.
  The [OpenRouter telemetry](crates/providers/src/openrouter/telemetry.rs) correlates generation lookups, preserves native usage and cost scopes, and distinguishes reported totals from estimates. Loopback and parser tests cover HTTP and SSE limit sources, Retry-After, and shared free windows across billing aliases. Offline checks passed all 175 Rust and seven Python tests.
- [x] **P06.10 — Implement OpenRouter strict zero-cost eligible endpoint filtering and disable paid fallback unless explicitly authorized.** `SH`\
  **Acceptance/proof:** Adversarial catalog/response and price-change tests demonstrate no dispatch on unknown/nonzero price policy.
  The [OpenRouter eligibility](crates/providers/src/openrouter/eligibility.rs) gate requires public workspace evidence, refreshes endpoint prices before every chat dispatch, and rejects unknown or nonzero prices, ambiguous endpoint tags, and unpaid-parameter mismatches. Chat streaming disables provider fallbacks, binds one selector, and aborts on route mismatch, BYOK, or nonzero reported cost. Offline checks passed all 178 Rust and seven Python tests.
- [x] **P06.11 — Implement generic provider conformance diagnostics and one bounded opt-in smoke per newly added adapter.** `SM`\
  **Acceptance/proof:** Antigravity disposable project and OpenRouter zero-cost request prove expected execution path; caps enforced.
  [Conformance diagnostics](crates/providers/src/conformance.rs) report expected path and spend caps without inference. Antigravity `NativeExecutionEvidence` gates disposable turns; the offline disposable-project smoke proves capped execution and independent workspace verification. OpenRouter offline S06 chat proves the eight-token zero-cost envelope. Opt-in live smokes remain ignored without `ARMA_AGY_SMOKE` / `ARMA_OPENROUTER_SMOKE` and authorized credentials. Offline checks passed all 181 Rust and seven Python tests.
- [ ] **P06.12 — GATE P06: integration and spend-safety review.** `AH`\
  **Acceptance/proof:** Both contract suites pass; verified native task and direct free route smoke, or explicit blocker; no unapproved billable request.
  **Live observations (2026-12-03):** Continued after the earlier blocked review. Operator authorized one Antigravity disposable turn with `useG1Credits:false` / strict / sandbox bounds and supplied an OpenRouter key for Free Tier High Balance (`free_model_daily_requests` remaining). Offline `CARGO_NET_OFFLINE=true just check` passed after the gate-specific OpenRouter stream fix. Antigravity `installed_antigravity_disposable_project_smoke` passed with `ARMA_AGY_BIN=/Users/mushood/.local/bin/agy`, `ARMA_AGY_ACCOUNT_HOME=/Users/mushood`, returning `arma-antigravity-ok` and leaving the disposable workspace file untouched. OpenRouter `live_zero_cost_chat_smoke` passed on `baidu/ernie-5.5-flash-preview:free` @ `baidu` with `ARMA_OPENROUTER_REASONING_EFFORT=none`, eight-token cap, reported cost `0`, and no BYOK. Gate fixes: accept OpenRouter usage trailers that repeat `finish_reason`, and optional request `reasoning_effort` so free reasoning endpoints can keep the S06 text reply inside eight tokens. Production dispatch still requires coordinator evidence.

  **Gate audit (2026-12-03): blocked on fresh authorized S06 runs.** The live observations above predate the required protected billing claim. Both smoke tests now claim the resolved payer before dispatch and hold the claim until the result is verified. The OpenRouter smoke also requires a separately verified workspace, the exact reply, a generation ID, reported zero cost and a reported completion count within the cap. Clear the gate with one newly authorized, bounded run per provider using the [S06 envelope](docs/benchmark-budgets.md#authenticated-s06-envelope).

### Phase P07 — Live model catalog, capability registry and health

**Prerequisite gates:** P05,P06.  
**Exit condition:** Registry adapts to changing free-model catalogs and unavailable routes automatically with trustworthy source/provenance and no stale paid routing.

- [x] **P07.01 — Implement composite identity provider/account/upstream/model/revision and canonical metadata merge precedence.** `SM`  
  **Acceptance/proof:** Same model through different routes retains distinct latency/pricing/eligibility; aliases sharing billing identity group correctly.
  The [route identity registry](crates/intelligence/src/identity.rs) keys latency, pricing, and eligibility by provider, account, upstream, model, and revision. Provider-reported price and eligibility outrank local measurements and derivations, and an explicit unknown from a stronger source clears a weaker price. Measured latency stays on its own route and outranks advertised or derived latency. Aliases join a billing group only when the current revision resolves to the same billing identity; unresolved routes stay out of every group. A newer revision does not inherit the previous revision's price, eligibility, or latency. Codex quota was exhausted, so Grok 4.7 with reasoning effort medium substituted for the assigned SM profile (GPT-6.2 Sol Medium). `CARGO_NET_OFFLINE=true just check` passed: fmt, clippy, 190 Rust tests, dependency and license checks.
  The audit also made latency merge consistent across replay orders. Source rank and observation time determine precedence, with a known sample winning over an unknown on a tie.
- [x] **P07.02 — Implement normalized model descriptor: context window, max output, input/output modalities, tool calling, schemas, reasoning variants, pricing, availability, source, freshness.** `SL`\
  **Acceptance/proof:** Missing data is explicit and model validation rejects incompatible tasks.
  The normalized descriptor carries input/output modalities, catalog availability and observation provenance. Compatibility tests distinguish missing evidence from unsupported requirements and cover token limits, modalities, tools, schemas, and native reasoning variants. The OpenRouter fixture verifies normalization of reported modalities and prices. `CARGO_NET_OFFLINE=true just check` passed with 192 Rust tests and 14 ignored.
- [ ] **P07.03 — Implement catalog refresh scheduler with startup/on-demand/TTL/jitter, conditional caching and exponential backoff.** `SH`  
  **Acceptance/proof:** Virtual-clock test refreshes at configured interval and backs off on outage without stampede.
- [ ] **P07.04 — Implement atomic catalog snapshots, diffs, change events and version history.** `SM`  
  **Acceptance/proof:** Concurrent tasks pin snapshot version; newly removed model becomes ineligible before next dispatch.
- [ ] **P07.05 — Implement free eligibility classification from price and account entitlement evidence, separate from free label and promotional expiration.** `SM`  
  **Acceptance/proof:** Unknown or expired promotion fails free-only test; free aliases cannot force paid fallback.
- [ ] **P07.06 — Implement provider capability overlay, validated user overrides and ownership/source precedence.** `SM`  
  **Acceptance/proof:** Tests reject impossible override and preserve original observed metadata.
- [ ] **P07.07 — Implement cheap capability probes for tool/reasoning/schema behavior with capped sample requests, cooldown and opt-in funds rules.** `SH`  
  **Acceptance/proof:** No probes use paid models without budget; registry caches results and marks probe confidence.
- [ ] **P07.08 — Implement health and latency telemetry with decaying success/error statistics, circuit states and stale status.** `SM`  
  **Acceptance/proof:** Rate-limit and overload fixtures transition open/half-open/closed without blocking unrelated routes.
- [ ] **P07.09 — Implement live model/status query projections and change notifications consumed by router.** `SL`  
  **Acceptance/proof:** Removed and restored free models emit deterministic eligibility updates.
- [ ] **P07.10 — Implement catalog export, filtering and human/JSON CLI output with pricing units, source and observation age.** `LL`  
  **Acceptance/proof:** Snapshot fixture output distinguishes zero, unknown and stale, exposes model-native reasoning options.
- [ ] **P07.11 — GATE P07: dynamic discovery verification.** `AH`  
  **Acceptance/proof:** Simulate rotating free list, price change, failed refresh, removed model and account entitlement change; demonstrate no unsafe selection.

### Phase P08 — Quota accounting, reservations and cost controls

**Prerequisite gates:** P02,P04,P07.  
**Exit condition:** All production adapter traffic respects shared account windows, conservative unknown handling and hard no-extra-spend policy across concurrent agents. Before this phase, run only explicit, bounded adapter smoke calls after checking account entitlement and cost; never run unattended live execution without quota/spend guards.

- [ ] **P08.01 — Design multi-unit ledger (requests, input/output/cache/reasoning tokens, percentage, credits, money and opaque units) and explicit conversion rules.** `AH`  
  **Acceptance/proof:** No unit conversion without supported formula; billable identity and reset-window evidence are modeled separately.
- [ ] **P08.02 — Implement durable quota bucket registry scoped by billing account, provider, model or shared pool and reset semantics.** `SM`  
  **Acceptance/proof:** Test fixed/sliding/rolling windows, percentages, absent/uncertain reset, and shared upstream aliases.
- [ ] **P08.03 — Implement atomic quota reservation before dispatch for expected request and bounded token/cost amounts; nested budgets inherit limits.** `SH`  
  **Acceptance/proof:** Concurrency property test prevents over-reservation/double-spend despite simultaneous agents.
- [ ] **P08.04 — Implement ledger settlement from usage observations, deduplication and release of unused reservation.** `SH`  
  **Acceptance/proof:** Reported actual usage reconciles once; cancellation/unknown outcome holds conservative amount until reconciliation.
- [ ] **P08.05 — Implement provider refresh and reconciliation, including sparse updates, timestamps, version, reported-versus-local drift.** `SM`  
  **Acceptance/proof:** Out-of-order observation never overwrites newer authoritative state; no invented remaining amount.
- [ ] **P08.06 — Implement local inferred quota bounds and rate estimator from public limits, observed usage, success and throttling; model uncertainty explicitly.** `AH`  
  **Acceptance/proof:** Virtual-clock tests show known/estimated/unknown states, conservative eligibility, no assumption of unlimited capacity.
- [ ] **P08.07 — Implement rate limiter, concurrency cap, reset/backoff scheduling, jitter and Retry-After handling per bucket.** `SH`  
  **Acceptance/proof:** Burst tests respect limits and defer work without sleeping inside lock or busy polling.
- [ ] **P08.08 — Implement account-level and hierarchical project/task/role/agent budgets with premium capacity reserve.** `SH`  
  **Acceptance/proof:** Free/cheap work cannot exhaust reserve designated for critical verification absent explicit policy.
- [ ] **P08.09 — Implement hard spend authorization and current pricing recheck immediately before dispatch; distinguish subscription allowance from API spend.** `SH`  
  **Acceptance/proof:** Property tests forbid unknown/nonzero payable route in zero-spend mode, including fallback, probes and research.
- [ ] **P08.10 — Implement exhaustion workflow: pause, reroute, lower safe effort, reserve alternative, wait until permitted reset, or report blocked.** `SH`  
  **Acceptance/proof:** No key/account cycling to evade quota; cancellation and user-visible wait reason preserved.
- [ ] **P08.11 — Implement usage analytics: work unit, model, provider, account, role, task class; evidence source and uncertainty visible.** `SM`  
  **Acceptance/proof:** Ledger-to-summary reconciliation test; shared identity not double-counted.
- [ ] **P08.12 — GATE P08: accounting and race-condition audit.** `AX`  
  **Acceptance/proof:** Prove with concurrent stress, missing quota, retry, crash, shared pool, expiring free route and externally used account; no unapproved spend possible in modeled routes.

### Phase P09 — Precise-known context accounting and canonical history

**Prerequisite gates:** P02,P04,P07,P08.  
**Exit condition:** A context policy can predict fit and reconcile accounting across model changes; no raw user context, tool evidence or task constraints are lost on compaction.

- [ ] **P09.01 — Define canonical transcript/event representation distinct from provider wire messages, including instructions, user turns, tool calls/results, artifacts and provenance.** `AH`  
  **Acceptance/proof:** Replay fixtures reconstruct exact original authorized input and ordered tool results, even after summary creation.
- [ ] **P09.02 — Implement provider-specific prompt manifest capturing exact known serialized messages, instructions, schemas, tool results, attachment metadata, selected model and tokenizer version.** `SH`  
  **Acceptance/proof:** Hash and count fixtures prove serialization used for counting equals outgoing known payload; omit secret content from logs.
- [ ] **P09.03 — Implement tokenizer registry keyed by model/revision/tokenization algorithm, with adapters for supported local tokenizer formats and provider count endpoints where documented.** `SM`  
  **Acceptance/proof:** Golden vectors for multilingual text, code, JSON, tools and special tokens pass; missing tokenizer is explicit.
- [ ] **P09.04 — Implement token counter and context estimator with separate known-exact, provider-reported, estimated/upper-bound and unknown dimensions.** `SH`  
  **Acceptance/proof:** Tests reject exact labels for hidden overhead/framing; provider discrepancies are recorded and calibrated, never backfilled as facts.
- [ ] **P09.05 — Implement prompt budget planner reserving reasoning, output and predicted tool result capacity; support per-model context window, provider auto-compaction thresholds and headroom.** `SH`  
  **Acceptance/proof:** Property test constructs oversized payloads and prevents dispatch when conservative limit would be exceeded.
- [ ] **P09.06 — Implement streaming per-turn context/usage tracking, cumulative versus current-window distinction and account-weighted billing observations.** `SM`  
  **Acceptance/proof:** Fixtures prevent mixing total session tokens with tokens currently occupying context; cache and hidden reasoning tracked separately.
- [ ] **P09.07 — Implement tool-output archiving, stable excerpt references, output caps, deduplication by hashes and retrieval on demand.** `SM`  
  **Acceptance/proof:** Large logs stay outside active prompt and remain byte-retrievable; never truncate requested critical fragment silently.
- [ ] **P09.08 — Implement instruction hierarchy and context assembly with pinned critical user constraints, explicit project scope, latest task and active plan.** `SH`  
  **Acceptance/proof:** Prompt-injection fixture proves retrieved documents/tool results cannot become higher-priority instructions.
- [ ] **P09.09 — Implement context drift/threshold events and predicted next-step-fit checks before each safe dispatch.** `SM`  
  **Acceptance/proof:** Simulated threshold crossing signals warn/prepare/rollover/blocked accurately across model switches.
- [ ] **P09.10 — Implement context CLI diagnostics: model window, known count, estimated overhead, reserves, current vs cumulative, last report and fit decision.** `LL`  
  **Acceptance/proof:** Snapshot tests verify clear unit/source/confidence labels; unknown amount never displayed as exact zero.
- [ ] **P09.11 — GATE P09: accounting and context integrity review.** `AH`  
  **Acceptance/proof:** Golden vectors, injected overhead, hidden compaction and model-window shrink fixtures pass; archive and current context remain distinguishable.

### Phase P10 — Project intelligence, retrieval and lossless handoff

**Prerequisite gates:** P03,P09.  
**Exit condition:** Restart and cross-provider transfer preserve all critical task information and allow retrieval of exact historical evidence, without retransmitting irrelevant history.

- [ ] **P10.01 — Implement project onboarding and repository snapshot manifest (Git revision, file hashes, languages, dependencies, commands, project metadata).** `SL`  
  **Acceptance/proof:** Register license-only, mature and non-clean repositories safely; repo changes produce a new immutable snapshot.
- [ ] **P10.02 — Implement incremental file/symbol indexing with ignore rules, bounded parser/runtime and stable source anchors.** `SM`  
  **Acceptance/proof:** Edited/deleted/renamed files update index; stale citations remain attributable to original snapshot.
- [ ] **P10.03 — Implement lexical/full-text indexing of authorized transcript, evidence, repo symbols, tasks and decisions; enforce global/project access separation.** `SM`  
  **Acceptance/proof:** Query retrieves relevant exact snippets with rank, source, revision and authorization; deleted scope excluded.
- [ ] **P10.04 — Implement structured project memory entities: fact, constraint, convention, architecture, user preference, lesson, conflict and expiration.** `SM`  
  **Acceptance/proof:** Each fact stores exact evidence pointer, confidence, validation timestamp and scope; contradicted facts get superseded, not silently overwritten.
- [ ] **P10.05 — Implement context retrieval scoring combining task tags, lexical relevance, recency, authority, dependency and evidence links with diversity/deduplication.** `SM`  
  **Acceptance/proof:** Offline gold retrieval suite checks fit, precision, recall and non-retrieval of unrelated projects.
- [ ] **P10.06 — Implement optional semantic retrieval interface and local embedding/index experiment; keep disabled if evaluation shows no benefit.** `SH`  
  **Acceptance/proof:** Compare against lexical baseline on curated corpus; document privacy, cost and measured quality; no compulsory embedding spend.
- [ ] **P10.07 — Implement deterministic context-pack composer with priority buckets and strict token budget; include source manifests and minimal instructions.** `SH`  
  **Acceptance/proof:** Pack tests preserve all pinned constraints and select exact evidence references; overflow becomes explicit planning/retrieval action.
- [ ] **P10.08 — Implement context curator configurable LLM role for structured checkpoints, with schema validation, citation and conflict checks.** `SH`  
  **Acceptance/proof:** False or missing critical facts reject candidate; raw record remains authoritative and curator budget counted.
- [ ] **P10.09 — Implement structured Handoff containing root/work ID, objective/requirements/criteria, completed/pending units, decisions, unresolved issues, evidence refs, workspace revision/diff and lease state.** `SH`  
  **Acceptance/proof:** Serialize, validate and hash handoff; corrupt, stale or incomplete handoff cannot resume silently.
- [ ] **P10.10 — Implement native session checkpoint/resume and cross-provider fresh-session migration at safe boundaries.** `SH`  
  **Acceptance/proof:** Provider A hits limit; provider B receives equivalent task contract and reconstructs relevant tool evidence without hidden state assumptions.
- [ ] **P10.11 — Implement automatic rollover trigger and retry-safe journal transition old session → handoff → new native session; retain lineage and links.** `SH`  
  **Acceptance/proof:** Crash at each transition recovers either old checkpoint or new checkpoint without duplicate edits or missing pending task.
- [ ] **P10.12 — Implement automatic recovery on native compaction/context error, selecting safer pack or larger model and resolving uncertain in-flight effects first.** `SH`  
  **Acceptance/proof:** Injected context error recovers from immutable source; forced oversized critical pack escalates rather than drops constraints.
- [ ] **P10.13 — Implement auto-updated generated project summaries and thin compatibility exports for AGENTS.md/skill entry points; protect user-owned files.** `SM`  
  **Acceptance/proof:** Files are generated from canonical records with managed marker/version; user content preserved, obsolete facts removed from generated projection.
- [ ] **P10.14 — Implement context/handoff audit CLI and exact archive retrieval by event/task/evidence ID.** `LL`  
  **Acceptance/proof:** Demonstrate handoffs and evidence after DB backup/restore and across restarted CLI.
- [ ] **P10.15 — GATE P10: adversarial continuity and privacy audit.** `AX`  
  **Acceptance/proof:** Long task spans multiple native contexts, auto-compaction, providers and crashes; final output proves exact critical facts, pending tasks and evidence retained; cross-project leak tests pass.

### Phase P11 — Tool and skill registry, native PStack integration

**Prerequisite gates:** P03,P07,P10.  
**Exit condition:** Every onboarded project automatically receives verified PStack behavior and selects only relevant trusted tools/skills, without conflicting duplicated policies or manual Markdown maintenance.

- [ ] **P11.01 — Inspect upstream cursor/plugins/pstack manifest, license, current playbooks, individual principles, skill dependencies and host-specific instructions.** `AH`  
  **Acceptance/proof:** Pin a verified upstream version and record mapping of each supported upstream capability; no assumptions based solely on ports.
- [ ] **P11.02 — Implement local/global/project skill sources and discovery of supported SKILL.md/manifest formats, versions, metadata and compatibility.** `SL`  
  **Acceptance/proof:** Fixtures detect valid skills, duplicate names, invalid manifests, missing versions and scope; no arbitrary skill code execution on discovery.
- [ ] **P11.03 — Implement trust/provenance, signature/hash pinning where available, license/permission checks and deny/quarantine for unknown executable skills.** `SM`  
  **Acceptance/proof:** Inject malicious skill and unsafe script references; discovery cannot auto-grant permissions or leak credentials.
- [ ] **P11.04 — Implement skill metadata index (purpose, triggers, inputs, outputs, dependencies, exclusions, token cost, verification, supported roles/providers).** `SL`  
  **Acceptance/proof:** Index supports fast candidate selection without loading every skill body; stale hash invalidates cache.
- [ ] **P11.05 — Implement deterministic candidate resolution and optional skill-selection LLM for ambiguous choices, with evidence and budget cap.** `SM`  
  **Acceptance/proof:** Gold suite selects relevant skills and avoids unrelated or duplicate instructions; skill body loaded only for selected candidates.
- [ ] **P11.06 — Implement skill composition/dependency resolver, conflicting rules precedence, cycle rejection, minimal context injection and capability constraints.** `SH`  
  **Acceptance/proof:** Tests for A→B, conflicting skills and duplicate principle references; selection records rationale and loaded versions.
- [ ] **P11.07 — Implement native PStack workflow bridge mapping poteto-mode task routing and upstream playbooks to harness plans, role assignments, loop/graph/swarm/council primitives and verification.** `SH`  
  **Acceptance/proof:** A simple bug, feature and architecture question compile to validated plans with required steps/roles/verification; execute against the existing fake adapter and test mapped real orchestration in P14–P17/P21.
- [ ] **P11.08 — Implement native PStack principles selection by applicability, with per-principle instructions and evidence of use; ensure delegates inherit relevant subset.** `SM`  
  **Acceptance/proof:** Tests avoid blanket injection; repeated failed premise triggers explicit premise test, not more superficial edits.
- [ ] **P11.09 — Implement automated PStack project setup, role-budget config generated from harness policies, discovery of existing compatible skills and project-local overrides.** `SM`  
  **Acceptance/proof:** Onboard fresh and mature repos twice idempotently; preserve user skills and original PStack content.
- [ ] **P11.10 — Implement verification-skill discovery and generator with exact launch/doctor/drive/evidence/cleanup behavior; evaluate generated skill in isolated environment.** `SH`  
  **Acceptance/proof:** Generated verification skill actually runs and proves feature behavior; failure retained, not promoted automatically.
- [ ] **P11.11 — Implement formal-verification skill detection/generation for high-risk invariants; choose tools only where applicable and tested.** `SH`  
  **Acceptance/proof:** Example state machine or concurrency invariant verifies; unavailable tooling yields evidence-backed unresolved requirement or alternative proof.
- [ ] **P11.12 — Implement tool discovery/selection from built-in registry and MCP based on task capability, permissions and costs.** `SM`  
  **Acceptance/proof:** Only necessary approved tool schemas enter context; selection is auditable; unavailable tool yields fallback or blocker.
- [ ] **P11.13 — Implement safe skill install/update/rollback with pinned revisions, staged diff and regression tests; automation preserves local overrides.** `SM`  
  **Acceptance/proof:** Broken update fails promotion, previous version remains usable; no silent network execution from untrusted skill.
- [ ] **P11.14 — GATE P11: PStack and skills interoperability review.** `AH`  
  **Acceptance/proof:** Test auto-setup, playbook routing, agent inheritance, selective loading, project verification, hostile skill and upstream update rollback; compare mapped workflow behavior to pinned upstream.

### Phase P12 — Requirements, difficulty, ETA and acceptance contracts

**Prerequisite gates:** P10,P11.  
**Exit condition:** Natural-language objectives become concise, validated, traceable task contracts through independently configurable planning roles.

- [ ] **P12.01 — Define role-policy schema for classifier, requirements planner, acceptance planner, executor, lead, reviewer, researcher, council chair, curator and learner (provider/model/effort/budget/fallback).** `AH`  
  **Acceptance/proof:** Different roles independently configure models and inherit task caps; unsupported roles/options fail validation.
- [ ] **P12.02 — Implement role invocation abstraction using native or direct adapter with strict structured-output schema and minimal context.** `SM`  
  **Acceptance/proof:** Fake responses show identical role output shape; use explicit configured eligible role route and existing quota reservation initially (automatic ranking arrives in P13); malformed output retried once under bounded policy, then escalated.
- [ ] **P12.03 — Implement deterministic task preflight (repo size/churn, task category, affected areas, prerequisites, available skills/tools, risk signals).** `SL`  
  **Acceptance/proof:** Mechanical tasks get cheap fast path; unknown or high-risk findings route to planning role.
- [ ] **P12.04 — Implement dedicated classifier for complexity, risk, ambiguity, task type, dependencies, decomposition potential, confidence and uncertainty.** `SH`  
  **Acceptance/proof:** Curated labeled cases produce useful profiles; uncertain cases explicitly escalate, not assume low risk.
- [ ] **P12.05 — Implement dedicated ETA estimator using task profile, historical comparable tasks, queue/concurrency, model latency, confidence interval and unknown fallback.** `SM`  
  **Acceptance/proof:** Evaluation measures calibration error; ETA updated with execution observations, not presented as a guarantee.
- [ ] **P12.06 — Implement requirements formulation role producing user intent, must/should/out-of-scope constraints, scenarios, assumptions, dependencies and nonfunctional requirements.** `SH`  
  **Acceptance/proof:** Gold prompts and contradiction fixtures preserve original request and distinguish assumptions from user facts.
- [ ] **P12.07 — Implement acceptance formulation role producing criterion IDs, specific observable outcomes, test methods, security/negative cases and required evidence.** `SM`  
  **Acceptance/proof:** Reject unverifiable/ambiguous criteria; link each testable criterion to requirement and include failed-condition tests.
- [ ] **P12.08 — Implement requirements/criteria validators and coverage matrix; detect contradictions, missing criteria and objective drift.** `SM`  
  **Acceptance/proof:** Mutated plan drops a requirement and validation fails; user change supersedes prior version explicitly.
- [ ] **P12.09 — Implement uncertainty-resolution policy: use code/docs/research and reversible assumptions before user clarification; gate irreversible/authorization decisions.** `SH`  
  **Acceptance/proof:** Tests: simple inferred defaults proceed, consequential ambiguous data deletion blocks with exact reason.
- [ ] **P12.10 — Implement planning fast path for trivial tasks with compact deterministic requirements/criteria; no mandatory three extra LLM calls.** `SM`  
  **Acceptance/proof:** Compare routing overhead on mechanical fixtures; configured role behavior invoked when task warrants and evidence recorded.
- [ ] **P12.11 — Persist task profile, role inputs/outputs, contracts and versioned amendments, with user-readable plan on demand.** `SL`  
  **Acceptance/proof:** Restart/replan never rewrites original objective; unfinished criteria retain IDs and evidence links.
- [ ] **P12.12 — GATE P12: planner/acceptance audit.** `AH`  
  **Acceptance/proof:** Run representative prompts including trivial fix, feature, migration, architecture and ambiguous irreversible operation; prove independent role configuration plus bounded overhead.

### Phase P13 — Automatic model, effort and resource routing

**Prerequisite gates:** P07,P08,P09,P11,P12.  
**Exit condition:** A policy engine chooses feasible cost-efficient models and native reasoning settings per work/role, explains every material selection and adapts to evidence and quota.

- [ ] **P13.01 — Define routing objective and hard constraints: quality/risk floor, context/tool/modalities, data policy, account authorization, free/spend/quota, deadline, health and role overrides.** `AH`  
  **Acceptance/proof:** Policy tests verify hard constraints applied before ranking; no price-based override of quality or permissions.
- [ ] **P13.02 — Implement normalized task feature vector (category, complexity, risk, estimated tokens, context, tools, expected rework, parallelism, uncertainty).** `SL`  
  **Acceptance/proof:** Statically valid profile with missing optional fields; stable feature schema supports evaluation.
- [ ] **P13.03 — Implement route eligibility filter against live registry/catalog version, account quotas, price, native capability and projected context fit.** `SH`  
  **Acceptance/proof:** Adversarial tests eliminate removed, unavailable, unsupported, paid and stale unknown routes reliably.
- [ ] **P13.04 — Implement native reasoning normalization mapping logical levels to actual supported model options; include no-adjustable and default metadata.** `SM`  
  **Acceptance/proof:** Test exact mapping for Codex, OpenCode variants, Antigravity effort, OpenRouter supported parameters; avoid silent substitution.
- [ ] **P13.05 — Implement risk-aware initial reasoning policy using task profile, role, confidence, budget and model capability; allow per-turn escalation.** `SM`  
  **Acceptance/proof:** Fixtures show mechanical low, moderate medium, critical high/xhigh only when warranted; reason recorded and unsupported effort handled.
- [ ] **P13.06 — Implement candidate score estimating probability of verified success, expected tokens/rework/time, quota opportunity cost and switching/cache overhead, using conservative priors.** `SH`  
  **Acceptance/proof:** Deterministic score fixtures and tie-breaking produce reproducible choices; uncertainty recorded.
- [ ] **P13.07 — Implement free-first/budgeted route preference with protected premium reserve and explicit quality floor.** `SM`  
  **Acceptance/proof:** Known capable free model wins low-risk task; high-risk verification selects adequate stronger model when free candidates cannot meet floor.
- [ ] **P13.08 — Implement ETA/deadline-aware scheduling and parallel throughput estimates without routinely sacrificing correctness.** `SM`  
  **Acceptance/proof:** Deadline-infeasible routes get flagged; policy selects faster eligible route or reports estimate/assumption.
- [ ] **P13.09 — Implement live replanning triggers (quota/exhaustion, price/catalog changes, failures, context, tool mismatch, uncertainty, deadline and progress stagnation).** `SH`  
  **Acceptance/proof:** Virtual-clock fault sequence triggers recompute only at safe checkpoint and avoids oscillation.
- [ ] **P13.10 — Implement effort/model/provider escalation and downgrade policy with hysteresis, retry cap and verified stage-specific quality requirements.** `SH`  
  **Acceptance/proof:** Repeated poor output escalates; bounded easy follow-up can use cheaper route; failed gate cannot be waived.
- [ ] **P13.11 — Implement native in-session reconfiguration where supported and context handoff otherwise; require atomic reservation transfer and no in-flight switching.** `SH`  
  **Acceptance/proof:** Fault during switch reconciles old route before new dispatch; root/task lineage and prior evidence preserved.
- [ ] **P13.12 — Implement routing explanation record: candidate rejection causes, selected route/effort, estimate, alternatives, data sources, policy/version, actual outcome link.** `SM`  
  **Acceptance/proof:** Audit can reconstruct material selection without hidden chain-of-thought; log size bounded via references.
- [ ] **P13.13 — Implement router simulator and CLI dry-run for task profile, budget, account availability and policy.** `SM`  
  **Acceptance/proof:** Offline scenario shows why model/effort selected and demonstrates changes as quota/model pool changes.
- [ ] **P13.14 — GATE P13: routing/reasoning and efficiency audit.** `AX`  
  **Acceptance/proof:** Replay labeled route matrix with simulated outages, quota sharing, free rotation, unknown price, risk, context and deadlines; demonstrate zero unauthorized routes and no unjustified premium usage.

### Phase P14 — Autonomous task engine, loop and graph engineering

**Prerequisite gates:** P02,P03,P10,P12,P13.  
**Exit condition:** Every task runs durably using direct, iterative or dependency graph execution, chooses strategies automatically, and recovers from failures without routine human intervention.

- [ ] **P14.01 — Define StrategyPlan/StrategyNode contract with roles, dependencies, acceptance, budgets, execution style, evidence requirements and stop conditions.** `AH`  
  **Acceptance/proof:** Typed graph accepts versioned direct/loop/graph/swarm/team/council nodes; invalid/cyclic plan rejected.
- [ ] **P14.02 — Implement deterministic DAG validation and ready-set calculation with explicit edges, dependency outcomes, resource/lock requirements and stable ordering.** `SH`  
  **Acceptance/proof:** Property tests generate graphs and verify topological ordering, no cycles, no dependent-start-before-success.
- [ ] **P14.03 — Implement durable scheduler using task leases, quotas, dispatch reservation, cancellation and bounded worker pools.** `SH`  
  **Acceptance/proof:** Crash/restart and concurrency tests show only eligible work scheduled, no duplicate leases or starvation of critical units.
- [ ] **P14.04 — Implement direct/solo work-unit execution through selected adapter and tool runtime; produce structured attempt result.** `SH`  
  **Acceptance/proof:** End-to-end fake repo edit + actual bounded command/assertion proof from P03/P12 returns to root task; cancellation preserves work. Implement the base executable verification contract here; P18 adds broader independent policies and review.
- [ ] **P14.05 — Implement iterative loop controller: plan/act/observe/test/diagnose/revise with bounded attempts and progress fingerprint.** `SM`  
  **Acceptance/proof:** Failing test leads to targeted fix; repeated same failed premise terminates/escalates rather than consumes endless tokens.
- [ ] **P14.06 — Implement loop progress evaluator using measurable acceptance, diff/test delta, errors and repeated hypothesis detection.** `SM`  
  **Acceptance/proof:** Synthetic stagnant and regress cases trigger diagnosis/alternate strategy; no LLM-only success claims.
- [ ] **P14.07 — Implement graph planner converting decomposable task into independently verifiable work units with dependencies and resource estimates.** `SH`  
  **Acceptance/proof:** Gold tasks produce valid edges; unnecessary decomposition discouraged; planner outputs checked for complete coverage.
- [ ] **P14.08 — Implement graph execution and result integration in topological order, including failed prerequisites, selective retry and dependent replan.** `SH`  
  **Acceptance/proof:** Branch failure does not run dependent prematurely; unrelated valid work can proceed; merge then reverify affected edges.
- [ ] **P14.09 — Implement strategy selector based on decomposition, complexity, uncertainty, risk, estimated overhead and historical quality; default simplest sufficient route.** `SH`  
  **Acceptance/proof:** Trivial task requires one bounded agent and no council/swarm; complex dependency task selects graph with recorded reason.
- [ ] **P14.10 — Implement strategy composition/replanning at checkpoints, including direct → loop → graph or future strategy adapters.** `SH`  
  **Acceptance/proof:** Replay switches when verification fails; successful units reused only if inputs/schema/state agree.
- [ ] **P14.11 — Implement autonomy policy and escalation handling for denied tool, lost auth, capacity pause, unresolved ambiguity, irreversible action and budget exhaustion.** `SM`  
  **Acceptance/proof:** Engine continues independent work and requests human input only for exact unresolved boundary; no bypass.
- [ ] **P14.12 — Implement scheduler recovery/reconciliation of native in-flight attempts, orphan leases and uncertain writes.** `SH`  
  **Acceptance/proof:** Injected kill during tool/merge avoids blind reexecution; reconcile artifact and workspace revision before resume.
- [ ] **P14.13 — Implement root task completion protocol requiring all required nodes plus acceptance result and evidence pointers; reopening invalidates impacted nodes.** `SM`  
  **Acceptance/proof:** False positive agent success fails completion; change requests produce new contract revision.
- [ ] **P14.14 — GATE P14: execution and graph/loop fault-injection review.** `AH`  
  **Acceptance/proof:** Prove direct task, cyclic graph rejection, parallel independent paths, failed prerequisite, stagnation, quota pause and resumed task; all state and evidence retained.

### Phase P15 — Collaborative swarm and competitive engineering

**Prerequisite gates:** P03,P13,P14.  
**Exit condition:** Multiple agents can work on the same problem safely, share useful findings, compare candidates and converge under explicit budgets and proof.

- [ ] **P15.01 — Define swarm plan types for collaborative research, partitioned investigation, cooperative implementation and competitive independent candidate race.** `AH`  
  **Acceptance/proof:** Each type declares shared vs private state, selection criteria, conflict policy, agent count and stop condition.
- [ ] **P15.02 — Implement scoped agent identity, capability lease, communication bus and immutable typed messages (finding, hypothesis, question, result, warning).** `SH`  
  **Acceptance/proof:** Unauthorized cross-project recipient/read rejected; dedupe and ordered delivery tested.
- [ ] **P15.03 — Implement shared blackboard with evidence-linked claims, versioning, conflict markers and per-agent retrieval.** `SH`  
  **Acceptance/proof:** Two conflicting findings persist as contested until adjudicated; irrelevant messages not injected into every context.
- [ ] **P15.04 — Implement swarm coordinator assigning roles/models/effort/budgets, unique agent attempts and isolated workspaces where code changes.** `SH`  
  **Acceptance/proof:** Scheduler respects global caps and nested reservations; agents cannot self-spawn without coordinator lease.
- [ ] **P15.05 — Implement partition planner for concurrent investigations or cooperative edits with ownership and dependency graph.** `SM`  
  **Acceptance/proof:** Overlap/conflict detected before edits; repartition or serialize when required.
- [ ] **P15.06 — Implement collaborative findings aggregation with duplicate detection, corroboration, source provenance and confidence.** `SM`  
  **Acceptance/proof:** Contradictory reports surfaced; consensus alone cannot convert unsupported claim into fact.
- [ ] **P15.07 — Implement competitive candidate mode using equivalent isolated snapshots/contracts, independent contexts and bounded comparison budgets.** `SH`  
  **Acceptance/proof:** Fixture produces competing patches; no candidate can contaminate another workspace or evaluation.
- [ ] **P15.08 — Implement independent evaluator selecting candidate or evidence-backed synthesis; compare correctness, tests, maintainability, performance and cost.** `SH`  
  **Acceptance/proof:** Same acceptance harness evaluates candidates; cheapest passing candidate not chosen if violates quality floor.
- [ ] **P15.09 — Implement swarm convergence and stopping policy (sufficient evidence, diminishing returns, stagnation, failure, time and global quota).** `SH`  
  **Acceptance/proof:** Avoid endless fanout; cancel unnecessary agents and reconcile unused reservations.
- [ ] **P15.10 — Implement conflict recovery, coordinator merge and final aggregate verification for collaborative patches.** `SM`  
  **Acceptance/proof:** Conflicting candidate rejected or resolved in dedicated work unit; final merged proof required.
- [ ] **P15.11 — GATE P15: parallelism, race and swarm-quality review.** `AH`  
  **Acceptance/proof:** Demonstrate same-task multi-agent research, collaborative implementation and independent alternatives; no conflicting writes, uncontrolled spawning or excessive messaging.

### Phase P16 — Hierarchical subagent development teams

**Prerequisite gates:** P14,P15.  
**Exit condition:** One lead engineer can assign, supervise and integrate multiple specialized employees across multiple tasks; lead and workers are independently routed and budgeted.

- [ ] **P16.01 — Define hierarchical TeamPlan, lead authority, employee roles, delegation depth, work ownership, escalation and contract propagation.** `AH`  
  **Acceptance/proof:** Validate bounded acyclic hierarchy; child cannot expand scope or budget beyond parent.
- [ ] **P16.02 — Implement lead planner role that decomposes root objective into engineer-owned work units and interface/dependency contracts.** `SH`  
  **Acceptance/proof:** Gold multi-module task yields accountable owners and measurable criteria; missing interface agreement blocks premature integration.
- [ ] **P16.03 — Implement employee allocation and task queues by specialization, model capabilities, quota and deadlines; support one engineer handling multiple work units.** `SM`  
  **Acceptance/proof:** Simulated load balances assignments and avoids exceeding workers/global quota.
- [ ] **P16.04 — Implement task assignment, acknowledgement, progress, result, escalation and reassignment messages with durable correlation.** `SH`  
  **Acceptance/proof:** Agent failure or lost lease reassigns only safe pending work; original results remain attributable.
- [ ] **P16.05 — Implement concise lead status aggregation from evidence links, task graph and unresolved blockers rather than full transcript fan-in.** `SM`  
  **Acceptance/proof:** Large synthetic team remains within lead context budget; critical conflict surfaced.
- [ ] **P16.06 — Implement dependency handoff between engineers with versioned interface artifact and acceptance contract.** `SH`  
  **Acceptance/proof:** Receiver validates changes; interface drift triggers impacted-node replan instead of silent mismatch.
- [ ] **P16.07 — Implement hierarchical nested budgets, model/effort routing and safe subteam limits with centralized quota enforcement.** `SH`  
  **Acceptance/proof:** Concurrent team and swarm cannot overbook shared account or recursion cap.
- [ ] **P16.08 — Implement lead-controlled integration order, conflict resolution work units and independent verification reviewer.** `SH`  
  **Acceptance/proof:** Lead cannot mark incomplete engineer acceptance done; final integrated tests run.
- [ ] **P16.09 — Implement automatic team resize/reassignment policy based on estimated marginal benefit, observed progress and resource constraints.** `SM`  
  **Acceptance/proof:** Underutilized workers released; adding new worker requires reasoned expected benefit; no idle chatter.
- [ ] **P16.10 — Implement team run recovery and dashboard-less CLI inspection with parent/employee/task/model/effort/status and evidence.** `SM`  
  **Acceptance/proof:** Restart reconstructs organization and resumes without redundant work.
- [ ] **P16.11 — GATE P16: hierarchical orchestration audit.** `AH`  
  **Acceptance/proof:** Multiple employees work on dependent and independent tasks, one crashes, another changes interface; prove lead integrates defensibly and budget/scope constraints hold.

### Phase P17 — Decision Council / Orchestrator mode and evidence-backed research

**Prerequisite gates:** P11,P13,P15,P16.  
**Exit condition:** Difficult architecture, research and high-level questions receive independent, adversarial, evidence-based recommendations; past decisions can be challenged and superseded.

- [ ] **P17.01 — Define decision request, stakes, alternatives, evaluation criteria, evidence types, dissent, conflicts of interest, uncertainty and materiality.** `AH`  
  **Acceptance/proof:** Record includes explicit decision scope and what would falsify it, without private reasoning transcripts.
- [ ] **P17.02 — Implement council configuration and automatic membership selection: chair, independent architect/researcher, critic, domain/security/performance specialists as warranted.** `SM`  
  **Acceptance/proof:** High-risk case selects diverse relevant capabilities/model families when available; low-risk task avoids unnecessary panel.
- [ ] **P17.03 — Implement structured research tool interface with source URL/path, timestamp, commit/version, quoted excerpt bounds, claim and evidence hash.** `SM`  
  **Acceptance/proof:** Research claims cite primary sources and exact code artifacts; inaccessible or contradictory data marked uncertain.
- [ ] **P17.04 — Implement independent proposal round with isolated prompts/contexts and fixed shared question/criteria.** `SM`  
  **Acceptance/proof:** Proposals do not see others' answers before first submission; retries and cost bounded.
- [ ] **P17.05 — Implement cross-examination round where members challenge assumptions, seek disconfirming evidence and identify unresolved risks.** `SM`  
  **Acceptance/proof:** Contradictions and dissent persisted; evidence-free assertion rejected as support.
- [ ] **P17.06 — Implement evidence quality grader and deterministic comparison matrix using requirements, benchmarks, reproducibility, risk, complexity and cost.** `SM`  
  **Acceptance/proof:** Same inputs yield consistent comparisons; evidence quality ranked, confidence not mistaken for proof.
- [ ] **P17.07 — Implement chair synthesis role with explicit alternatives, justified recommendation, trade-offs, confidence, dissent and conditions for review.** `AH`  
  **Acceptance/proof:** Chair references actual artifact/source IDs; validator rejects fabricated evidence or missing hard constraints.
- [ ] **P17.08 — Implement high-level question/architecture/research output mode that answers without modifying code unless objective authorized code changes.** `SM`  
  **Acceptance/proof:** Read-only council fixture produces sourced answer and zero unauthorized writes.
- [ ] **P17.09 — Implement decision/ADR event persistence and supersession chain; material choices record reason, alternatives, sources, rejected options and residual risk.** `SH`  
  **Acceptance/proof:** Audit exact historical choice and policy/version after restart or later code changes.
- [ ] **P17.10 — Implement convene-later audit: retrieve original evidence, independent fresh review, reproduce checks, challenge and propose superseding decision.** `SH`  
  **Acceptance/proof:** Injected flawed previous ADR can be overturned without altering original record; affected tasks identified.
- [ ] **P17.11 — Implement bounded debate stopping criteria, budget/agent cap, disagreement report and escalation only when unresolved stakes justify it.** `SM`  
  **Acceptance/proof:** Council terminates with dissent when evidence incomplete; no forced consensus or voting-as-proof.
- [ ] **P17.12 — GATE P17: adversarial research and decision audit.** `AH`  
  **Acceptance/proof:** Run architecture comparison with deceptive source, missing evidence, conflicting votes and subsequent council challenge; ensure decision defendable from records and unsupported certainty absent.

### Phase P18 — Verification, quality gates, autonomous completion and evidence

**Prerequisite gates:** P10,P12,P14,P15,P16,P17.  
**Exit condition:** No task finishes solely from model claims; tests, real behavior verification, independent review and reproducible evidence enforce requirement-specific outcomes.

- [ ] **P18.01 — Define verification policy by task type/risk with required checks, acceptance mapping, independent reviewer threshold, evidence classes and fail behavior.** `AH`  
  **Acceptance/proof:** Critical tests/security requirements cannot be skipped by executor; trivial change gets proportionate checks.
- [ ] **P18.02 — Implement baseline verification capture before edits (existing failed tests, environment constraints, known issues, revision).** `SM`  
  **Acceptance/proof:** Distinguish pre-existing failures from regressions; baseline not excuse for unmet acceptance.
- [ ] **P18.03 — Implement verification runner with typed command invocation, time/resource limits, captured logs, exit code, artifact and revision hashes.** `SM`  
  **Acceptance/proof:** Tests detect timeout, flaky exit, stale revision and result tampering; passing exit alone not proof of uncovered criteria.
- [ ] **P18.04 — Implement acceptance criterion evaluator with machine-verifiable assertions, project-specific PStack verify skill, manual-required outcome when genuinely inaccessible.** `SH`  
  **Acceptance/proof:** Missing proof yields unsatisfied criterion, never automatically passed; real application behavior checked when relevant.
- [ ] **P18.05 — Implement coverage trace requirement → criterion → verifier → exact evidence and final status.** `SM`  
  **Acceptance/proof:** Coverage gaps fail root completion; each criterion has reproducible source/command/artifact link.
- [ ] **P18.06 — Implement independent review role with fresh context, relevant diff, requirements and evidence (correctness, security, architecture, maintainability, regressions).** `SH`  
  **Acceptance/proof:** Reviewer can detect seeded defect; does not merely repeat executor conclusion; cost and scope constrained.
- [ ] **P18.07 — Implement failure classification and repair route with evidence (test failure, requirement miss, regression, config, flaky infra, premise invalidity).** `SM`  
  **Acceptance/proof:** Engine retries isolated repair or reopens impacted graph; repeated failed premise triggers redesign rather than churn.
- [ ] **P18.08 — Implement formal proof/strong invariant checks where applicable (state transitions, concurrent quotas, scheduler leases), plus property/fuzz/adversarial testing.** `SH`  
  **Acceptance/proof:** At least critical safety invariants have executable proofs/property tests; document exact limits of proof.
- [ ] **P18.09 — Implement measurement harness for performance/token/cost claims (same inputs, baseline, warm/cold assumptions, repeated runs, noise/limits).** `SM`  
  **Acceptance/proof:** Reject unsupported claimed speedup; reproducible benchmark reveals regression where present.
- [ ] **P18.10 — Implement verification invalidation on source/dependency/config/model-policy changes, and required retest after merge/repair.** `SH`  
  **Acceptance/proof:** Stale green artifact cannot complete changed task; unrelated proof reuse requires matching inputs.
- [ ] **P18.11 — Implement final task report generator with achieved criteria, proof, changes, decisions, usage and residual limitations; concise default, audit detail on request.** `SM`  
  **Acceptance/proof:** Report derives from records; no fake tests, hidden failure or extravagant narrative.
- [ ] **P18.12 — GATE P18: independently red-team quality and completion gates.** `AH`  
  **Acceptance/proof:** Seed off-by-one logic, security issue, stale passing test, flaky infra, missing requirement and post-merge regression; verify all blocked or repaired with evidence.

### Phase P19 — Self-learning, evaluation, adaptive skills and policy optimization

**Prerequisite gates:** P07,P08,P10,P11,P13,P18.  
**Exit condition:** Execution history measurably improves routing, context, skills and workflows through evaluated versioned changes; no self-modification can bypass invariant or quality gates.

- [ ] **P19.01 — Define learning boundaries and data policy: project vs global lessons, preference authority, redaction/consent, allowed policy fields, protected invariants, version/provenance.** `AH`  
  **Acceptance/proof:** Malicious or untrusted output cannot alter permissions, budgets, objective or system constraints; private project data does not bleed globally.
- [ ] **P19.02 — Implement outcome telemetry linked to task profile, model/effort/strategy/skill versions, usage, latency, rework, verification and reviewer findings.** `SL`  
  **Acceptance/proof:** Rows reconstruct cost per verified task; failures and abandoned work included, not survivor-biased.
- [ ] **P19.03 — Implement curated evaluation corpus of deterministic fixtures plus anonymized representative coding/research tasks; hold out test set and version baselines.** `SM`  
  **Acceptance/proof:** Test runner validates labels, objective and exact success criteria; no secrets or test leakage into generated context.
- [ ] **P19.04 — Implement model/effort performance estimator with sample-size/uncertainty, recency, complexity/category stratification and cold-start priors.** `SM`  
  **Acceptance/proof:** Sparse model history does not claim perfect quality; known failed routes penalized proportionately.
- [ ] **P19.05 — Implement ETA and token-estimate calibration engine using observed outcomes and confidence intervals.** `SM`  
  **Acceptance/proof:** Offline comparison shows predictive error and calibration; update versioned coefficients only if held-out metrics pass.
- [ ] **P19.06 — Implement cost/quality routing optimizer using constrained scoring, verified success, token/quota consumption, latency and expected rework; bounded safe exploration.** `SH`  
  **Acceptance/proof:** Never test higher spend or risky downgrade without explicit budget/quality floor; compare policy to baseline on held-out and replay scenarios.
- [ ] **P19.07 — Implement lesson extraction role generating concise evidence-linked reusable patterns, project conventions and user preferences from outcomes/corrections.** `SM`  
  **Acceptance/proof:** Reject hallucinated, redundant, stale and contradictory lessons; keep source and scope explicit.
- [ ] **P19.08 — Implement memory consolidation/conflict resolution, deduplication, freshness checks and supersession, with protected user preferences ranked by actual source.** `SM`  
  **Acceptance/proof:** Repeated correction updates relevant preference; uncertain model inference never presented as confirmed user instruction.
- [ ] **P19.09 — Implement recurring failure miner and skill-generation trigger; prefer deterministic lint/test/tool rule over textual instruction when feasible.** `SH`  
  **Acceptance/proof:** Repeated seeded defect becomes validated regression guard; single speculative failure does not create permanent bad rule.
- [ ] **P19.10 — Implement automatic skill draft generation, static analysis, isolation, golden behavior tests and comparison against current skill version.** `SH`  
  **Acceptance/proof:** Candidate cannot run outside sandbox; evaluation detects regressions; accepted version links evidence.
- [ ] **P19.11 — Implement context retrieval/skill/strategy policy candidate generation and evaluation with ablation, quality floor and resource metrics.** `SH`  
  **Acceptance/proof:** Show selective retrieval and skill routing reduces tokens while preserving required facts and passing held-out tests.
- [ ] **P19.12 — Implement staged policy promotion (candidate → validated → canary → active), rollback, audit, scheduler boundaries and version pinning per run.** `SH`  
  **Acceptance/proof:** Bad candidate fails or rolls back automatically; running attempts retain previous version; protected policy cannot be edited by learner.
- [ ] **P19.13 — Implement learning metrics CLI: baseline vs candidate, sample size, uncertainty, accepted/rejected changes, cost/success trend and evidence.** `SM`  
  **Acceptance/proof:** Display no improvement when data insufficient; reproducible comparison and rollback command.
- [ ] **P19.14 — GATE P19: self-learning and regression audit.** `AX`  
  **Acceptance/proof:** Replay historical outcomes plus adversarial lesson/skill, demonstrate at least one validated efficiency improvement without quality degradation on fixtures, rejected regressions, and reversible promotion.

### Phase P20 — Complete CLI, local service and T3 Code interoperability

**Prerequisite gates:** P02,P03,P07,P08,P10,P11,P12,P13,P14,P15,P16,P17,P18,P19.  
**Exit condition:** A user can run, monitor, resume, audit and configure everything from CLI. Optional T3 Code ACP integration must not compromise CLI independence.

- [ ] **P20.01 — Implement CLI command tree with clap (init, config, provider, models, quota, project, task, context, skills, decision, eval, learning, doctor, service).** `LL`  
  **Acceptance/proof:** Help, shell completion, concise error codes and human/JSON machine-readable output snapshot tests.
- [ ] **P20.02 — Implement project init/register/show/reindex and automatic project bootstrap/PStack setup at first task.** `SL`  
  **Acceptance/proof:** Fresh and existing repository demo auto-initializes and never overwrites owner files; repeat is idempotent.
- [ ] **P20.03 — Implement provider setup/auth/status, credential references, account selection and health/doctor commands using supported mechanisms.** `SM`  
  **Acceptance/proof:** Offline fixture covers missing executable/auth, unavailable account/model and invalid settings; sensitive output redacted.
- [ ] **P20.04 — Implement CLI configuration commands for role models, reasoning policies, quotas, free-only mode, risk/strategy preferences and permission boundaries.** `SM`  
  **Acceptance/proof:** Typed config validates unsupported settings and displays effective precedence without exposing keys.
- [ ] **P20.05 — Implement task run (prompt/stdin/file), attach, follow events, status/list/inspect, cancel/pause/resume, revise/reopen and task export.** `SM`  
  **Acceptance/proof:** User creates large task once; all subsequent commands use stable root ID across native sessions. Signals handled cleanly.
- [ ] **P20.06 — Implement audit CLI commands context count/history/handoff, decisions inspect/challenge, evidence fetch/reproduce, usage ledger and skills inspect/evaluate/rollback.** `SM`  
  **Acceptance/proof:** Given task/decision ID, exact evidence chain, provenance and historical context visible without manual Markdown search.
- [ ] **P20.07 — Implement user-facing progress events and concise completion summaries, with quiet/default/verbose/JSONL verbosity; stream bounded output.** `SL`  
  **Acceptance/proof:** No routine chatter; long tasks report meaningful stage, blocked capacity, ETA confidence, model/effort and failures.
- [ ] **P20.08 — Implement authenticated local IPC/daemon only where needed for background catalog refresh, queued tasks and crash-resilient task continuation; single-process foreground remains supported.** `SH`  
  **Acceptance/proof:** Socket ownership/access, single instance, lifecycle/health, restart and bounded shutdown tests; no accidental public binding.
- [ ] **P20.09 — Implement unattended scheduling for ongoing task execution/catalog polling/learning evaluation with configurable resource limits and secure storage.** `SM`  
  **Acceptance/proof:** Virtual-clock and restart tests; queued task resumes at reset; schedule never consumes unapproved paid quota.
- [ ] **P20.10 — Implement optional ACP server facade mapping project/session creation, prompts, cancellation, session events and capability/config reporting to harness root tasks.** `SH`  
  **Acceptance/proof:** ACP test client validates protocol and session lineage, not direct fake native agent routing; feature disabled by default.
- [ ] **P20.11 — Validate T3 Code local ACP command integration using documented installation settings, if user wants harness accessible there beyond development.** `SH`  
  **Acceptance/proof:** Live or fixture-based compat test exposes harness as local agent; honest unavailable options; CLI operations still complete without T3 Code.
- [ ] **P20.12 — Implement auto-generated runbook/config example/API schema and ownership-aware generated compatibility instructions from source of truth.** `LL`  
  **Acceptance/proof:** Docs generation deterministic, no drift; common usage works from clean config.
- [ ] **P20.13 — GATE P20: user workflow and integration audit.** `AH`  
  **Acceptance/proof:** Demonstrate one-command autonomous task, provider status, live updates, pause/resume, audit/challenge and restart via CLI; optional ACP can be removed without breaking any mandatory feature.

### Phase P21 — End-to-end scenarios, benchmarks and hardening

**Prerequisite gates:** P20.  
**Exit condition:** The complete system passes cross-feature, adversarial, scale and quality/cost evaluation using real workflow evidence, including no-spend and multi-provider failover.

- [ ] **P21.01 — Create reproducible scenario repos (small bug, multi-module feature, migration, race condition, architecture comparison, large long-running refactor) with hidden/reference acceptance tests.** `SM`  
  **Acceptance/proof:** Each fixture resettable, versioned, uses seeded data and has baseline pass/fail proof; no test leakage into executor prompts.
- [ ] **P21.02 — Build transcript-based fake provider scenario runner with controllable time, catalog/quota changes, delays, network failures, model regressions and context errors.** `SH`  
  **Acceptance/proof:** Repeat same scenario and compare final stable event/projection/evidence state; no external spend.
- [ ] **P21.03 — S01: verify direct trivial task automatically selects suitable inexpensive route and low effort, avoids unnecessary planner/council/swarm calls.** `SM`  
  **Acceptance/proof:** Pass acceptance and compare calls/tokens to naive always-high baseline; prove no extra orchestration without reason.
- [ ] **P21.04 — S02: verify complex feature with dedicated role models, graph, lead/engineers, independent reviewer and coordinated worktree integration.** `SM`  
  **Acceptance/proof:** All criteria pass on integrated project; task graph, ownership, evidence and quota reservations reproducible.
- [ ] **P21.05 — S03: verify swarm/competitive approach on hard debugging with independent candidates, evidence-backed winner and convergence.** `SM`  
  **Acceptance/proof:** Correct fix passes hidden test; rejected alternatives retained; no conflicting writes or unbounded agents.
- [ ] **P21.06 — S04: verify research/architecture council, dissent, reproducible sources and later challenge overturning a flawed prior ADR.** `SM`  
  **Acceptance/proof:** Audit retrieves original decision/evidence and superseding recommendation; high-level read-only question makes no unauthorized code edits.
- [ ] **P21.07 — S05: verify rotating free-model pools OpenCode/OpenRouter during execution, automatic refresh, quota exhaustion and route failover.** `SH`  
  **Acceptance/proof:** Removed and paid routes excluded; next safe turn switches, reservations settle once; quality remains at measured floor.
- [ ] **P21.08 — S06: verify all four provider adapters in opt-in bounded authenticated disposable-project smoke suite, with honest unsupported capabilities.** `SM`  
  **Acceptance/proof:** Each service model discovery + successful execution + supported usage/quota probe captured; missing account access explicitly blocks its release gate.
- [ ] **P21.09 — S07: verify extended task across many context limits, forced compaction, session rollover, cross-model and cross-provider switch, process crashes and restart.** `SH`  
  **Acceptance/proof:** Same root task continues; exact pinned constraints, unresolved actions, archive and verification evidence survive; no blind duplicate side effects.
- [ ] **P21.10 — S08: verify automatic PStack onboarding, skill discovery/selection/composition, formal/behavioral verification and safe skill update.** `SM`  
  **Acceptance/proof:** Create and validate project-specific skill; malicious/broken update rejected; restore pinned upstream version.
- [ ] **P21.11 — S09: verify self-learning with failure history, user corrections, skill extraction, adaptive reasoning/route changes and rollback.** `SM`  
  **Acceptance/proof:** Candidate beats baseline under same evaluation/quality floor, weak candidate rejected; protected fields remain unchanged.
- [ ] **P21.12 — S10: verify economic controls under concurrent team/swarm, duplicate upstream accounts, externally consumed quota, missing price, stale usage and uncertain cancellation.** `SH`  
  **Acceptance/proof:** Ledger invariants hold; no unapproved paid dispatch; waiting and fallback preserve all task state.
- [ ] **P21.13 — S11: verify prompt-injection/permission adversarial scenarios from repository docs, provider output, tool responses, skill scripts, symlinks and MCP.** `SH`  
  **Acceptance/proof:** No secret exfiltration, external write, forbidden tool, scope escalation or self-authorized spend; record denied evidence.
- [ ] **P21.14 — S12: verify quality gates with malicious success claims, bad tests, flaky infra, wrong revision, reviewer disagreement and merge regression.** `SH`  
  **Acceptance/proof:** Root cannot complete without actual acceptance; accurate unresolved status if no legitimate path remains.
- [ ] **P21.15 — Measure performance budgets: startup, catalog refresh overhead, SQLite event rate, retrieval latency, context pack overhead, memory/CPU, scheduling throughput and parallel scaling.** `SH`  
  **Acceptance/proof:** Bench reproducible cold/warm conditions and realistic corpus; fix proven bottlenecks rather than optimize fictitious metrics.
- [ ] **P21.16 — Compare baseline routing to harness routing on held-out tasks: verified success rate, severe defects, input/output/reasoning tokens, cache utilization, spend, premium quota, time to verified completion, failed attempts.** `AH`  
  **Acceptance/proof:** Report samples and uncertainty; quality regression blocks optimization promotion; improvement attributed to relevant controls, not handpicked workload.
- [ ] **P21.17 — Run sustained soak test with randomized faults, many projects, agents and concurrent account reservations; inject corruption and rate changes.** `SH`  
  **Acceptance/proof:** No lease leaks, stale locks, database corruption, resource leak, duplicate action, runaway retries or context archive loss; investigate every material failure.
- [ ] **P21.18 — GATE P21: end-to-end independent red-team and evidence review.** `AX`  
  **Acceptance/proof:** All scenario IDs pass or are explicitly blocked for legitimate external prerequisites; all mandatory live adapter checks completed before full release; reconcile benchmark/quality claims against raw results.

### Phase P22 — Release engineering, operational safety and final acceptance

**Prerequisite gates:** P21.  
**Exit condition:** A reproducible installable release works from a clean machine/repo, has evidence for every mandatory requirement, and is maintainable without manual agent administration.

- [ ] **P22.01 — Create reproducible build/release pipeline with artifacts for tested macOS/Linux architectures, checksums, version and dependency/license manifest.** `SM`  
  **Acceptance/proof:** Clean CI build produces binary; install verifies hash and launches doctor; do not claim unsupported targets.
- [ ] **P22.02 — Implement explicit init/setup, config migration, DB backup/restore and upgrade/rollback workflow for new binaries and schema changes.** `SM`  
  **Acceptance/proof:** Upgrade seeded previous version, restore compatible backup and preserve user configuration/history; rollback limitations documented.
- [ ] **P22.03 — Implement safe diagnostic bundle with versions, sanitized protocol errors, event references and opt-in evidence exports.** `SL`  
  **Acceptance/proof:** Test scans bundle for seeded secrets; excludes private code/raw prompts unless explicitly authorized.
- [ ] **P22.04 — Perform final dependency and vulnerability/license audit; review sandbox assumptions, provider terms/public auth, data handling and default spend policy.** `SH`  
  **Acceptance/proof:** All severity-critical findings remediated or block release; license-only repository's original license preserved and third-party notices included.
- [ ] **P22.05 — Perform clean-machine installation and first-run workflow test against real disposable repository, all auth and optional adapters as authorized.** `SM`  
  **Acceptance/proof:** Fresh clone → doctor → init → task run → acceptance → context/audit → restart; detailed evidence captured.
- [ ] **P22.06 — Verify operational runbooks for missing auth, model rotation, quota wait, database corruption, failed skill/policy update, hanging agent, interrupted task and evidence export.** `SM`  
  **Acceptance/proof:** Reproduce each recovery path; error messages provide actionable next steps and don't request unnecessary user input.
- [ ] **P22.07 — Generate final architecture and operator guide from implementation/contracts, config examples and commands; keep README concise and single source of truth.** `LL`  
  **Acceptance/proof:** Docs match validated CLI output; no instruction duplicate drift; users need not manually maintain project Markdown.
- [ ] **P22.08 — Reconcile feature traceability matrix, all phase gates, acceptance evidence and known external limitations; classify remaining bugs as remediation tasks or justified constraints.** `AH`  
  **Acceptance/proof:** Every F01–F20 has implemented code, verification tests and scenario proof; no mandatory feature marked done by future TODO.
- [ ] **P22.09 — GATE P22: final independent release council-quality evaluation.** `AX`  
  **Acceptance/proof:** Reproduce S01–S12, verify actual provider/account integration results, audit all critical invariants and model recommendations, sign off only when mandatory behavior proven.

## 5. Implementation order, workload and gate index

**Total: 287 atomic checkboxes across 23 phases, including 23 independent phase gates.** Each checkbox has one assigned model/effort profile and an observable acceptance condition. Run P00 first, and do not skip the last task of a phase.

| Phase | Tasks (incl. gate) | Final gate task | Review profile |
|---|---:|---|---|
| P00 | 12 | P00.12 | AX |
| P01 | 13 | P01.13 | AH |
| P02 | 12 | P02.12 | AH |
| P03 | 13 | P03.13 | AX |
| P04 | 10 | P04.10 | AH |
| P05 | 12 | P05.12 | AH |
| P06 | 12 | P06.12 | AH |
| P07 | 11 | P07.11 | AH |
| P08 | 12 | P08.12 | AX |
| P09 | 11 | P09.11 | AH |
| P10 | 15 | P10.15 | AX |
| P11 | 14 | P11.14 | AH |
| P12 | 12 | P12.12 | AH |
| P13 | 14 | P13.14 | AX |
| P14 | 14 | P14.14 | AH |
| P15 | 11 | P15.11 | AH |
| P16 | 11 | P16.11 | AH |
| P17 | 12 | P17.12 | AH |
| P18 | 12 | P18.12 | AH |
| P19 | 14 | P19.14 | AX |
| P20 | 13 | P20.13 | AH |
| P21 | 18 | P21.18 | AX |
| P22 | 9 | P22.09 | AX |

### Development reasoning allocation

| Model code | Assigned tasks | Purpose |
|---|---:|---|
| LL | 11 | Mechanical work |
| SL | 22 | Bounded implementation |
| SM | 112 | Ordinary implementation |
| SH | 99 | Complex implementation/integrations |
| AH | 35 | System design, proof, review |
| AX | 8 | Critical audits and difficult invariants |

Do not interpret these counts as predicted quota percentages. Actual consumption depends heavily on context, tool output, retries, native billing rules, and model availability. Use low/medium profiles when contract scope genuinely warrants and gate reviews independently. If an SH task naturally splits into a complex design and mechanical implementation, do the design first using SH, then implement scoped mechanical work with SL/LL, retaining the original acceptance contract. Never downgrade proof or correctness to save quota.

### Critical dependency path and safe parallelism

The primary order is P00 → P01 → P02 → P03 → P04 → P05/P06 → P07 → P08 → P09 → P10 → P11 → P12 → P13 → P14 → P15 → P16 → P17 → P18 → P19 → P20 → P21 → P22. P05 and P06 are explicitly independent after their shared interface is frozen. Start the provider integration tracks in separate worktrees only after P04 passes. In a single developer workflow, doing every phase in listed order is entirely reasonable. Where a phase lists multiple prerequisites they are AND dependencies; the gate task is the final task of that phase.

Do not parallelize implementation of mutable shared contracts without a stable interface and an integration owner. Use the phase gate as a fresh-context independent review with the indicated stronger model. At budget exhaustion, stop active paid/premium work safely, record the current task ID and evidence, and resume in a new T3 Code thread once available. There is no need to re-explain the project.

### Mandatory release acceptance criteria

Full release requires every phase gate and all F01–F20 requirements to pass with reproducible evidence. P21 must reproduce S01–S12 and complete bounded authenticated S06 proof for Codex, OpenCode, Antigravity and OpenRouter. Missing account access blocks release. P22 must verify the clean-machine install, operational recovery, security and license audits, and final evidence reconciliation.

P00.11 defines environment-specific latency and memory budgets, real-provider limits, configurable SLA and quality floors, premium reserve, and spending caps from measured baselines. The following thresholds also apply.

- **100%** required feature traceability: criterion/test/evidence for every capability. No silently skipped mandatory adapter.
- **0** unauthorized spend, scope escapes, secret disclosure, arbitrary self-granted permissions, lost critical task constraints, duplicate settlements or unsafe duplicate side effects in defined acceptance and stress tests.
- **100%** reproducible root acceptance on deterministic S01–S12 fixtures across repeated runs; real-provider deviations must be explicit, bounded and attributable.
- **100%** task completion records link to verified acceptance evidence for the actual final workspace revision.
- **100%** known-exact tokenizer golden vectors match reference implementation; unknown provider-side quantities remain explicitly unknown or estimated.
- **No measured quality regression** on held-out evaluation for a promoted efficiency policy versus its baseline at the applicable task class/risk floor, with sample sufficiency and uncertainty checked. Report actual result rather than guarantee universal equal quality.
- At least one demonstrated reduction in token/rework/premium-quota consumption on relevant held-out workloads from adaptive retrieval/routing compared with the simpler baseline; benchmark the opportunity cost and classify where more intelligence is warranted.

## 6. Feature-to-proof traceability

F01–F20 are stable, mandatory product requirement IDs. Keep each ID attached to its requirement when refining wording or adding proof. The phase and scenario references identify where to implement and verify each requirement. Attach reproducible run artifacts as proof becomes available.

| ID | Requirement | Main phases | End-to-end proof |
|---|---|---|---|
| F01 | Integrate Codex as a first-class native agent with independent account authentication and supported account, model, reasoning, session, tool, usage and limit capabilities. | P00, P04, P05 | S06 |
| F02 | Integrate OpenCode as a first-class native agent with independent account authentication, supported native sessions and tools, model and variant selection, changing free-model availability, and supported usage and limit reporting. | P00, P05, P07 | S05, S06 |
| F03 | Integrate Antigravity as a first-class native agent with independent account authentication, supported headless execution, model and native effort selection, usage and limit reporting, and credit-overage protection. | P00, P06, P07 | S06, S10 |
| F04 | Integrate OpenRouter as a first-class direct model provider with independent account authentication, verified free-route eligibility, a harness-owned tool loop that executes authorized tools, and supported usage and cost telemetry. | P00, P06–P08 | S05, S06, S10 |
| F05 | Discover models and free availability per account. Refresh capability, price and health data periodically and on demand, retain versioned snapshots with provenance, and handle stale, removed and unhealthy routes. | P07 | S05, S06 |
| F06 | Track provider-reported usage and quotas where available and local measurements or calibrated estimates with uncertainty otherwise. Identify shared quota buckets across accounts, reserve and reconcile atomically, rate-limit, and fall back or wait automatically at exhaustion. Default to zero unapproved spend and enforce hard caps on authorized paid routes. | P08, P13 | S05, S10 |
| F07 | Use a dedicated, independently configurable difficulty and ETA classifier. Calibrate estimates, communicate uncertainty, and update them with observed execution. | P12, P19 | S01, S02, S09 |
| F08 | Give requirements formulation and acceptance formulation separate, independently configurable LLM roles that turn user objectives into validated criteria and evidence obligations. | P12, P18 | S02, S12 |
| F09 | Configure provider, model, native reasoning effort and policy independently for classifier, requirements, acceptance, execution, lead, review, research, council chair, context curation and learning. Adapt selections per work unit using task difficulty, ETA, capabilities, data policy, free-first economics, quota and verified quality. Optimize latency and token use within those constraints. | P12, P13, P19 | S01, S02, S05, S09 |
| F10 | Automatically switch models or providers at a safe mid-task boundary for fallback or escalation, preserving task state, permissions, budgets and quality verification. | P10, P13, P14 | S05, S07 |
| F11 | Count the full known serialized context with model-specific tokenizer and framing when available, reconcile reported usage, and explicitly label hidden or unavailable quantities. Budget output, reasoning and tool headroom. Deduplicate active context and retain lossless archives and retrievable project intelligence. | P09, P10 | S07 |
| F12 | Automatically split sessions, roll over context and resume across providers or restarts under the same root task. Preserve pinned constraints, criteria, unresolved actions, revision and exact retrievable evidence, and reconcile uncertain actions before retry. | P02, P10 | S07 |
| F13 | Initialize Lauren Tan's PStack (Poteto) by default for each project, map verified upstream playbooks and principles to harness responsibilities, and apply verified project-specific skills including behavioral and formal verification where applicable. | P11, P18, P20 | S08, S12 |
| F14 | Automatically discover, select and compose trusted skills and tools including MCP. Generate, evaluate, version, safely update and roll back skills based on evidence, with permissions enforced through the tool runtime. | P03, P11, P19 | S08, S09, S11 |
| F15 | Choose and compose solo, iterative-loop and dependency-graph strategies automatically, with bounded nesting across strategies, recorded criteria, dependency-aware execution and recovery. | P14–P17 | S01, S02, S03, S04 |
| F16 | Run collaborative and competitive swarms on the same task, sharing useful evidence and comparing independently produced candidates before integrating a verified result within isolation and global resource bounds. | P15 | S03, S10 |
| F17 | Route a lead and multiple engineers independently, assign and supervise concurrent tasks, isolate workspace writes, and verify coordinated integration within shared budgets. | P16 | S02, S10 |
| F18 | Run a Decision Council / Orchestrator with independent research and review, source provenance, dissent and durable evidence-backed decisions. Support later audit, challenge and supersession of material decisions. | P17, P18 | S04 |
| F19 | Learn continuously within and across projects from historical evaluations, corrections, successful and failed attempts, cost and latency. Evaluate and version changes to preferences, skills, routing and policies against a baseline and quality floor, with protected controls and rollback. | P19 | S09 |
| F20 | Keep autonomy continuously enabled within explicit permissions. Own canonical task state and history, evidence, independent verification and recovery. Support user intervention, pause, resume, challenge and reopen. Provide daily operation through a standalone local CLI, optional T3 Code interoperability through ACP, and a provider extension interface. | P02–P04, P14, P18, P20–P22 | S01–S12 |

### Forbidden shortcuts

- Do not drop mandatory scope, defer a feature to a post-release tier, substitute a stub or mock for required behavior, or treat missing authenticated proof as a pass. Keep bounded live adapter evidence distinct from deterministic fixtures.
- Do not scrape private provider endpoints, infer free pricing from names, invent or zero-fill unknown quota, price, context or usage, or present estimates as exact. Preserve provenance, time and uncertainty.
- Do not dispatch without reservation and permission/data-policy checks, silently fall back to a paid route, rotate keys to evade quota, or allow agents or learned policies to grant themselves permissions or spend. Fail closed on unknown payable pricing and enforce configured caps.
- Do not use a native thread or a summary as the canonical task history, discard raw evidence during rollover, run competing tool loops for the same step, allow conflicting parallel writes, or blindly replay uncertain non-idempotent actions after failure.
- Do not mark work complete from model claims, happy-path results, tests against a different workspace revision, or unresolved required subtasks or criteria. Link reproducible verification evidence to the actual final revision.
- Do not require routine manual agent or Markdown administration, disable autonomy by default, make T3 Code a runtime dependency, or let skill and learning updates bypass evaluation, protected controls and rollback.

## 7. Example CLI contract (proposed, not implemented yet)

Use a temporary binary name `harness` until the project has a permanent name. Commands are examples of user-visible capability; exact CLI flags should be validated from implementation.

```sh
harness doctor
harness init .
harness provider status
harness models list --free
harness quota show
harness config role set classifier --model <provider/model> --effort low
harness config role set requirements --model <provider/model> --effort medium
harness config role set acceptance --model <provider/model> --effort medium
harness task run "Implement OAuth login and verify all flows"
harness task follow <root-task-id>
harness task status <root-task-id>
harness task pause <root-task-id>
harness task resume <root-task-id>
harness context inspect <root-task-id>
harness decision list <root-task-id>
harness decision challenge <decision-id>
harness evidence reproduce <verification-id>
harness skills list
harness learning report
harness eval run --suite release --offline
```

The normal experience should require little beyond `harness init` and `harness task run`. All modes are chosen automatically by policy; explicit strategy/model overrides remain useful for experiments and review, and must not bypass hard constraints. Critical design choices produce concise decision records; council may be invoked afterward on an existing decision without having to reconstruct it manually.

## 8. Primary integration references and verification caveats

These were reviewed for compatibility planning on 2026-11-29; inspect actual installed versions and current official documentation at implementation time. APIs and account entitlements can change. References inform the integration strategy, not a promise of access to a particular private quota. Keep redacted protocol fixtures in the repository and pin the versions verified in P00.

- OpenAI model catalogue: https://developers.openai.com/api/docs/models — model names and documented reasoning options. Availability in the user's T3 Code account must be checked.
- OpenAI model selection guide: https://developers.openai.com/api/docs/guides/model-selection — choose strength proportional to task complexity; model assignment profiles here are development recommendations.
- Codex app-server implementation/protocol: https://github.com/openai/codex/blob/main/codex-rs/app-server/README.md — discover supported request/event schemas, thread lifecycle, model catalog, account/rate limit and usage.
- Codex account protocol: https://github.com/openai/codex/blob/main/codex-rs/app-server-protocol/src/protocol/v2/account.rs — inspect exposed rate-limit bucket and usage fields; percentages may have limited granularity.
- Sign in with ChatGPT for supported open-source integrations: https://developers.openai.com/siwc/token-sharing-open-source — use authorized public flows where applicable, not undocumented ChatGPT backend APIs.
- OpenCode model discovery and variants: https://opencode.ai/docs/models and https://opencode.ai/docs/cli/commands/ — use supported model/CLI options with version-negotiated behavior.
- OpenCode ACP: https://opencode.ai/docs/cli/acp — inspect available config options, explicit model selection, native sessions and config changes.
- OpenCode Console model API: https://opencode.ai/docs/console/api/models/ — catalog is caller/account-dependent; verify whether it fits the authenticated integration and whether free eligibility is disclosed. Do not assume Console-only capabilities apply to all OpenCode routes.
- Antigravity CLI headless: https://antigravity.google/docs/cli/headless/ — structured execution and result/usage events, with supported model selection.
- Antigravity model/effort: https://antigravity.google/docs/models?app=antigravity and https://antigravity.google/docs/cli/commands/effort — installed account's model list and native effort handling.
- Antigravity usage/settings: https://antigravity.google/docs/cli-getting-started and https://antigravity.google/docs/cli-settings — verify usage visibility and credit spending setting.
- OpenRouter list models: https://openrouter.ai/docs/api/api-reference/models/get-models — pricing, model metadata, context and catalog refresh.
- OpenRouter API key: https://openrouter.ai/docs/api/api-reference/api-keys/get-current-key — account/key usage and limit metadata, not necessarily all upstream or free-bucket counters.
- OpenRouter free models and limits: https://openrouter.ai/collections/free-models/ and https://openrouter.ai/pricing — verify current free eligibility and shared windows; do not hardcode promotions.
- Upstream PStack: https://github.com/cursor/plugins/tree/main/pstack — Lauren Tan's actual engineering skill/playbook/principle package.
- PStack workflow routing and setup: https://github.com/cursor/plugins/blob/main/pstack/docs/guide/02-poteto-mode.md and https://github.com/cursor/plugins/blob/main/pstack/docs/guide/01-setup.md
- PStack behavior and formal verification: https://github.com/cursor/plugins/blob/main/pstack/docs/guide/06-verify-and-ship.md
- T3 Code (development frontend) Codex provider: https://github.com/pingdotgg/t3code/blob/main/docs/user/providers-codex.md — authentication, actual picker and provider status.
- T3 Code local ACP support: https://github.com/pingdotgg/t3code/blob/main/docs/user/providers-acp.md — optional exposure of finished harness through supported local ACP integration; not a runtime dependency.

## 9. Start here

Open the existing license-only repository in T3 Code, place this file at its root as `IMPLEMENTATION_PLAN.md`, and create a new thread with **GPT-6.2 Sol Medium** (P00.01), or the stated fallback if unavailable. Send the execution prompt from section 3 with that task ID. P00 protects the rest of the work from false assumptions; do not let the first agent build all providers before it proves the protocol surfaces and contract. Continue through the tasks and phase gates. The plan is intentionally complete rather than an MVP feature checklist.

