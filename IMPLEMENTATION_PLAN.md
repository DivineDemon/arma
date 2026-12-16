# arma — Implementation Plan

**Status:** approved scope baseline (1.0, 2026-11-29) with token-efficiency planning updates | **Revision:** 1.2 | **Date:** 2026-12-14

This is the single implementation roadmap for a standalone, CLI-first Rust engineering harness. Every requirement is mandatory for the final release. Phases are dependency-ordered implementation slices, not reduced feature tiers. Do not replace a difficult requirement with a stub, pretend an unknown metric is exact, or mark a feature done merely because a happy-path demo works.

## 1. Product contract

The user supplies an objective; the harness owns requirement formulation, difficulty and ETA assessment, acceptance criteria, strategy selection, skill selection, model and reasoning assignment, execution, verification, context management, quota allocation, recovery, and learning. Full autonomy is continuously enabled within an explicit permission boundary; it is not an optional mode. The user can intervene, challenge a decision, inspect evidence, pause, or reopen work, but should not routinely have to manage sessions, prompts, Markdown, or individual models.

### Required final capabilities

- First-class Codex, OpenCode, Antigravity, and OpenRouter integrations, with independently authenticated accounts and native provider capabilities; extension interface for additional services.
- Live, account-aware model discovery, free-model availability, pricing and capability refresh; periodic and on-demand refresh; versioned snapshots; stale/removed model handling.
- Provider-reported quota/usage where available; locally measured/accounted usage, calibrated estimates and uncertainty where unavailable; distinct shared buckets; atomic reservation, reconciliation, rate limiting, automatic fallback and zero-unapproved-spend enforcement.
- Independently configurable LLM roles for difficulty/ETA classification, requirements formulation, acceptance formulation, execution, lead, review, research, council chair, context curation and learning. Each role can use a different provider/model/effort and policy.
- Adaptive automatic model and native reasoning-level selection for every work unit; safe mid-session switching, independent verification, fallback/escalation, latency and token efficiency optimization.
- Durable canonical task/session state, raw evidence, project intelligence, model-specific context accounting, lossless archival of original information, retrieval, context deduplication, safe rollover, and automatic cross-provider handoff.
- Measure and minimize total tokens per verified root across all roles and attempts. Select reversible context, tool, communication and output policies by workload, with evidence for quality, cost, quota, latency and rollback.
- Native lifecycle integration of Lauren Tan's **PStack** (Poteto), initialized for every project, with upstream playbooks/principles and project-specific verification skills mapped to harness responsibilities.
- Automatic skill discovery, selection, composition, generation, evaluation, versioning, safe updates, learning, and tool/MCP selection.
- Solo, iterative loop, dependency-graph, collaborative swarm, hierarchical lead/engineer, competitive execution and Decision Council/Orchestrator strategies; adaptive composition of strategies and nested orchestration with global resource bounds.
- Autonomous evidence-driven engineering, durable decision records, research provenance, independent verification and later council audit/overturn of material decisions.
- Continuous self-learning and self-improvement through scoped lessons, measured policy and skill experiments, historical evaluations, success/cost/latency feedback, staged promotion and rollback. Protect permissions, budgets, evaluation integrity and project boundaries.
- Provider-aware prompt caching and verified semantic caching for eligible read-only subproblems. Account for exact reuse, semantic reuse and provider cache reads and writes separately. Never accept a similarity score as proof.
- CLI sufficient for all daily use, optionally exposed to T3 Code via ACP without depending on T3 Code for operation.

### Priority order and honest limits

1. Preserve the intent, safety, security, correctness and verifiable quality of the software.
2. Avoid unapproved spend, provider-policy violations, destructive operations and accidental disclosure.
3. Minimize cost **per verified successful task**, premium-quota depletion and unnecessary tokens/rework; optimize time/throughput under the same quality constraint.
4. Minimize user intervention. Apply the simplest effective strategy; do not spend council or swarm resources on trivial changes.

"Exact" means exact over the data and algorithm actually available: count the complete known serialized payload with the correct documented tokenizer and framing when both are known; reconcile against provider usage when reported. Hidden injected prompts, undocumented tokenizers, hidden reasoning, opaque provider context compaction, and private account counters cannot be reconstructed exactly from outside. Keep those dimensions explicitly unknown/estimated; maintain conservative upper bounds where justified, confidence/source/time, and do not invent a quota, context limit, price, or token count. If exact accounting becomes available, upgrade the adapter. A release must demonstrate safe behavior under missing telemetry, not magic access to private endpoints. Likewise, no LLM can guarantee perfect decisions or identical quality after switching; require verifiable quality gates, auditable decisions, rollback and escalation.

## 2. Architecture baseline (change only through an evidence-backed ADR)

Use a **modular Rust workspace** with a local-first, long-running engine and a small CLI. Keep the first implementation a single installable binary with mode-specific subcommands (in-process service initially; a local daemon with authenticated local IPC when background scheduling is needed). Avoid distributed systems, separate microservices, a GUI and compulsory cloud infrastructure. Prefer a narrow domain boundary over a crate per small function. Add TypeScript/Python sidecars only when a supported native SDK is necessary and the trade-off is proven.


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

### Token efficiency across the task lifecycle

Use the [research and design notes](docs/token-efficiency.md) and [paired evaluation protocol](docs/benchmark-budgets.md#token-efficiency-experiments) with the phase contracts. Implement and test the candidates below. Enable each only for the provider, role, risk and workload conditions in which it passes. The current eligible policy is always a control. A smaller message alone earns no promotion.

| When | Work and decision |
|---|---|
| P16.05–P16.11 | Derive bounded lead updates from the journal and dependency graph. Send changes against a known snapshot, keep conflicts visible and fetch exact evidence on demand. Charge every worker, handoff and reassignment to the root. |
| P17.04–P18.09 | Adapt Google's Elephant Goldfish Model (EGM) to independent review. Give a fresh reviewer a versioned brief and scoped sources. Measure missed assumptions and avoided rework against review overhead. Keep mandatory final verification independent. |
| P19.02–P19.13 | Establish full-task accounting, frozen controls, held-out comparisons, staged promotion and rollback before optimizing individual representations. |
| P19.14–P19.19 | Start with unnecessary calls and repeated inputs. Test stable prefixes, identical read reuse, command-specific filters, lazy MCP schemas and local execution of bounded read-only workflows. |
| P19.20–P19.23 | Narrow source reads and edits, extract cited document and UI evidence, and select compact formats for repeated data. Test exact recovery and downstream interpretation separately. |
| P19.24–P19.27 | Compare history masking, branch folding, indexed checkpoints, selective memory, Caveman-style internal brevity and smaller task-specific skills. Preserve authoritative text, evidence and readable user communication. |
| P19.28–P19.30 | Compare effort cascades and verified early stopping, challenge deterministic retrieval with learned selection, and build the evaluation for combined policies. |
| P19.31–P19.37 | Validate semantic reuse and provider prompt caching separately, eliminate idle model calls, turn practitioner findings into experiments, extend PStack routing, run bounded improvement cycles and audit the combined result. |
| P20.06, P21.09 and P21.16–P21.18 | Expose attribution in the CLI and reproduce gains on unseen tasks. Keep unsupported or inconclusive combinations disabled. |

### Continuous improvement and practitioner research

Use the [practitioner findings and cache rules](docs/optimization-practices.md) to guide P16–P21. P11 pins the PStack inventory and routes three of its 22 playbooks. P19.35 extends that bridge and P21.10 checks required coverage. P18 verifies behavior. P19 learns from successes, corrections, rejected candidates and failures. P20 schedules authorized evaluations and P21 tests the full cycle. Prefer a deterministic check for recurring mistakes. Treat tips from X, Reddit, maintainers and papers as hypotheses until reproduced on Arma. Revisit rejected ideas when the underlying model, tools or workload change.

Revision 1.2 adds six tasks after P19.30 and moves the unstarted P19 audit from P19.31 to P19.37. Earlier implementation tasks and completed gates retain their IDs.

## 3. Task profiles

| Code | OpenAI model | Reasoning | Intended workload | Fallback |
|---|---|---|---|---|
| LL | GPT-6 Luna | Low | mechanical edits, fixtures, docs, uncomplicated tests | GPT-6.2 Sol Low |
| SL | GPT-6.2 Sol | Low | bounded implementation/scaffolding | GPT-6.1 Sol Low |
| SM | GPT-6.2 Sol | Medium | most implementation tasks | GPT-6.1 Sol Medium |
| SH | GPT-6.2 Sol | High | integrations, debugging, difficult concurrency, migrations | GPT-6.1 Sol High |
| AH | GPT-6.2 Astra | High | critical design, audits, security, cross-system reasoning | GPT-6.2 Sol XHigh |
| AX | GPT-6.2 Astra | XHigh | highest-risk invariants, adversarial audits, major architecture decisions | GPT-6.2 Sol Max or strongest available equivalent |

## 4. Implementation backlog

Run `just task P09.08` to read a single contract. Each phase record contains its prerequisite gates, exit condition, task contracts, verification criteria and historical evidence. Evidence paths in records are relative to the repository root.

- [P00 — Foundation decisions and real-provider reconnaissance](roadmap/P00.json)
- [P01 — Workspace, domain contracts and developer tooling](roadmap/P01.json)
- [P02 — Durable state, event journal and recovery](roadmap/P02.json)
- [P03 — Runtime supervision, sandbox, tools and workspace isolation](roadmap/P03.json)
- [P04 — Provider abstraction and uniform adapter harness](roadmap/P04.json)
- [P05 — Codex and OpenCode integrations](roadmap/P05.json)
- [P06 — Antigravity and OpenRouter integrations](roadmap/P06.json)
- [P07 — Live model catalog, capability registry and health](roadmap/P07.json)
- [P08 — Quota accounting, reservations and cost controls](roadmap/P08.json)
- [P09 — Precise-known context accounting and canonical history](roadmap/P09.json)
- [P10 — Project intelligence, retrieval and lossless handoff](roadmap/P10.json)
- [P11 — Tool and skill registry, native PStack integration](roadmap/P11.json)
- [P12 — Requirements, difficulty, ETA and acceptance contracts](roadmap/P12.json)
- [P13 — Automatic model, effort and resource routing](roadmap/P13.json)
- [P14 — Autonomous task engine, loop and graph engineering](roadmap/P14.json)
- [P15 — Collaborative swarm and competitive engineering](roadmap/P15.json)
- [P16 — Hierarchical subagent development teams](roadmap/P16.json)
- [P17 — Decision Council / Orchestrator mode and evidence-backed research](roadmap/P17.json)
- [P18 — Verification, quality gates, autonomous completion and evidence](roadmap/P18.json)
- [P19 — Self-learning, evaluation, adaptive skills and policy optimization](roadmap/P19.json)
- [P20 — Complete CLI, local service and T3 Code interoperability](roadmap/P20.json)
- [P21 — End-to-end scenarios, benchmarks and hardening](roadmap/P21.json)
- [P22 — Release engineering, operational safety and final acceptance](roadmap/P22.json)

## 5. Release gates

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
- Demonstrate a net reduction in **total tokens per verified root** on at least one predeclared held-out workload against the current harness, including failed work, extra reads, reviews and recovery. Require the paired quality and resource checks above for every promoted configuration. Report negative results, unknowns and the scope of each claim.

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
| F11 | Count the full known serialized context with model-specific tokenizer and framing when available, reconcile reported usage, and explicitly label hidden or unavailable quantities. Budget output, reasoning and tool headroom. Deduplicate active context, test prompt caching, verified semantic caching and reversible reductions, and retain lossless archives and retrievable project intelligence. | P09–P11, P19–P21 | S07, S08, S09, S11 |
| F12 | Automatically split sessions, roll over context and resume across providers or restarts under the same root task. Preserve pinned constraints, criteria, unresolved actions, revision and exact retrievable evidence, and reconcile uncertain actions before retry. | P02, P10 | S07 |
| F13 | Initialize Lauren Tan's PStack (Poteto) by default for each project, map verified upstream playbooks and principles to harness responsibilities, and apply verified project-specific skills including behavioral and formal verification where applicable. | P11, P18–P21 | S08, S09, S12 |
| F14 | Automatically discover, select and compose trusted skills and tools including MCP. Generate, evaluate, version, safely update and roll back skills based on evidence, with permissions enforced through the tool runtime. | P03, P11, P19 | S08, S09, S11 |
| F15 | Choose and compose solo, iterative-loop and dependency-graph strategies automatically, with bounded nesting across strategies, recorded criteria, dependency-aware execution and recovery. | P14–P17 | S01, S02, S03, S04 |
| F16 | Run collaborative and competitive swarms on the same task, sharing useful evidence and comparing independently produced candidates before integrating a verified result within isolation and global resource bounds. | P15 | S03, S10 |
| F17 | Route a lead and multiple engineers independently, assign and supervise concurrent tasks through bounded evidence-linked updates, isolate workspace writes, and verify coordinated integration within shared budgets. | P16, P18 | S02, S10, S12 |
| F18 | Run a Decision Council / Orchestrator with independent research and review, source provenance, dissent and durable evidence-backed decisions. Support later audit, challenge and supersession of material decisions. | P17, P18 | S04 |
| F19 | Learn continuously within and across projects from historical evaluations, corrections, successful and failed attempts, cost and latency. Evaluate and version changes to preferences, skills, routing and policies against a baseline and quality floor, with protected controls and rollback. Attribute token savings per verified root, including interactions between policies. | P18–P21 | S01, S02, S07, S09 |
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
