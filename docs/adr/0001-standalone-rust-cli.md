# ADR 0001 — Run the harness as a standalone Rust CLI

Accepted for P00.03 on 2026-11-29.

## Decision and evidence

Ship one harness executable from a modular Cargo workspace. A user must be able to initialize a project, run a task, inspect evidence and resume after a restart from a shell on a machine without T3 Code. F12 requires task identity and evidence to survive provider changes. F20 requires a standalone CLI and permits T3 Code as a client. These requirements put task ownership, authorization and recovery in the harness. [Product contract and inventory](../../IMPLEMENTATION_PLAN.md)

At commit `24e4e6a`, `git ls-tree -r --name-only HEAD` lists only `LICENSE`. There is no existing application or persistent format to port. P00.02 found Git, Codex and OpenCode on the macOS arm64 host. OpenCode's background service returned HTTP 500 for an auth listing that succeeded in standalone mode. The same inventory operation therefore depends on the service mode. Keeping the journal in the harness allows inspection when a provider service fails. Rust and the Antigravity CLI were unavailable. Binary size, build time, memory use and adapter feasibility still require measurement.

## Alternatives

| Approach | Benefit | Consequence for this product |
|---|---|---|
| Standalone Rust workspace and CLI | One build can expose the same typed commands to the shell and an optional client. The core controls persistence and process lifetime. | We own packaging, subprocess supervision, provider compatibility and recovery tests on each supported platform. |
| Extend T3 Code or a native agent | Reuse its interaction and session facilities for users of that host. | An extension that runs inside the host requires it for daily use. Extracting a separately runnable core restores CLI independence and leaves the extension as a client, which is the selected boundary. |
| Fork a host or native agent | Reuse existing orchestration code and modify its internals directly. | We would have to separate host-specific sessions, credentials and tool execution from canonical task state, then reconcile upstream changes and audit inherited dependencies. The empty application baseline offers no migration savings to offset that work. |

## Ownership and dependency footprint

The CLI sends commands to an in-process engine in foreground mode. The engine orders work, invokes intelligence policies and verifies results. Domain contracts define stable IDs and events. The store owns the SQLite journal, transactional projections and evidence references. The runtime supervises tools and worktrees. Provider adapters execute bounded native turns for Codex, OpenCode and Antigravity. OpenRouter uses direct inference with the harness tool loop. All entry points share permission and quota checks before dispatch and use the same store.

These are compile-time boundaries within one distribution. SQLite supplies local persistence without a separate database server. Git supports worktree operations. Each native route needs its supported client and authorized account when used. The direct route needs HTTPS, TLS and authorized provider access. Rust and Cargo are build tools. The baseline requires no T3 Code process, GUI, Node.js or Python runtime, or hosted control plane.

Limit direct dependencies to the functions each component needs. The CLI needs argument parsing, protocol boundaries need serialization, adapters need async process and HTTP support, and the store needs a single SQLite binding. Keep test fixtures and test utilities in development dependencies. P00.10 selects versions after compatibility, MSRV and license checks. P01 records the resolved graph in the workspace lockfile. Release size and performance claims require measurements from an actual build.

## When an SDK sidecar is justified

First exercise the supported CLI, protocol or HTTP interface for the required operation. If that path cannot satisfy a mandatory criterion, record the operation, provider version and a reproducible failure. Admit a TypeScript or Python sidecar only when a bounded spike shows a supported SDK performs that operation and the added interpreter, packages, licenses, startup cost and platform packaging are acceptable. Compare the same operation through both paths, including cancellation and failure recovery.

Confine an approved sidecar to its adapter behind a versioned request/event boundary. The runtime bounds its lifetime and permissions. The engine retains task state, reservations and retry decisions. A missing or incompatible SDK disables that route with a diagnostic. Replacing the sidecar with a supported native transport should require passing the same adapter contract and replay fixtures.

## Migration and proof

1. Start with the foreground CLI and in-process engine in P01. Introduce versioned task records and durable events in P02 before attaching real providers through P04–P06. Store native session IDs as references under a root task so a transport change preserves lineage.
2. When work must outlive a client, add a service mode to the same executable in P20.08. Checkpoint active work and hand the single writer to the daemon before accepting new dispatches. The CLI submits the same commands over authenticated local IPC. On return to foreground operation, release the service writer and recover pending attempts from the journal before issuing side effects.
3. Expose those commands and events through the optional ACP facade in P20.10–P20.11. Disconnecting a T3 client leaves the root task and evidence available to the CLI. If future requirements favor a different host, implement another client against that boundary. Schema changes use the backup, migration and restore path in P22.02.
4. Verify independence in the P20 and P22 workflows on a clean machine without T3 Code configured or installed. Run doctor, init and a bounded task from the shell, inspect final-revision evidence, restart and recover the same task ID. Verify ACP separately against the same command semantics. These are implementation acceptance checks for the chosen design.
