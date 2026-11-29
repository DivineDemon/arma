# Provider capability matrix

P00.08 decision, 2026-11-29. The harness owns task identity, authorization, reservations and recovery on all four routes. Codex, OpenCode and Antigravity run their own tool loops inside a bounded native session. OpenRouter returns model output and tool-call requests. On that route the harness validates and executes permitted calls, correlates results and submits the next request. [Architecture decision](adr/0001-standalone-rust-cli.md)

## Selected interfaces

| Adapter | Discovery and execution | Limits of the evidence |
|---|---|---|
| Codex CLI 0.172.0 | Run an account-scoped child with `codex app-server --listen stdio://`. Use the default schema, correlate request IDs, complete `initialize` / `initialized`, read account state and paginate `model/list`. Use `thread/start` and `turn/start` with explicit model, effort and permissions. | The normal CLI reported a ChatGPT login. The isolated app-server returned a null account, created a thread and rejected resume of its empty rollout. Use separate account processes. Experimental account switching and history injection are excluded. [Codex evidence](../tests/fixtures/providers/codex/0.172.0/README.md) |
| OpenCode CLI 2.4.2 | Use `opencode acp` over child stdio, negotiate ACP v1, open a session, select an advertised model/variant and read back the effective option before prompting. Use standalone CLI for credential listing, model refresh and aggregate stats. | The background auth listing returned HTTP 500. The standalone listing succeeded. The experimental server model GET returned an empty startup snapshot. CLI JSON via `opencode run --model provider/model#variant --format json` is a bounded fallback only after equivalent account, controls and event handling are verified. [OpenCode evidence](../tests/fixtures/providers/opencode/2.4.2/README.md) |
| Antigravity CLI 1.5.20 | Resolve the verified CLI binary. Query `agy models`, then run local `/effort` and `/usage` separately with `-p` and `--output-format json`. For turns, pair `--input-format stream-json` with `--output-format stream-json`, an explicit timeout and `--settings '{"useG1Credits":false}'`. | A temporary macOS arm64 binary passed signature and checksum checks. Startup returned a conversation ID and effective permission mode. Missing sign-in and incompatible formats failed distinctly. Use explicit `--conversation ID` for a resume probe. [Antigravity evidence](../tests/fixtures/providers/antigravity/1.5.20/README.md) · [Headless conversation lifecycle](https://antigravity.google/docs/cli/headless/) |
| OpenRouter REST v1 | Under `https://openrouter.ai/api/v1`, read `/models` and `/models/{author}/{slug}/endpoints`. Use authorized `GET /key` for key-scoped data, pinned `POST /chat/completions` with SSE for execution, and `GET /generation?id=…` for settlement. | Only public discovery and the missing-key failure were exercised. Management-scoped `/credits` and `/activity` are optional. The zero-price request was schema-checked offline. [OpenRouter evidence](../tests/fixtures/providers/openrouter/v1/README.md) |

## Adapter flags

Each cell gives two booleans, **interface exposes the capability** and **a successful instance was observed**. **O** = true/true. **D** = true/false (documented, advertised or schema-defined). **U** = false/false (insufficient evidence to enable). **N** = false/false (absent on the selected surface or inapplicable to this route). Observation applies only to the operation in that row and the fixture scope above. Every flag must be reevaluated when the version, account, model, endpoint or negotiated options change.

| Capability | Codex | OpenCode | Antigravity | OpenRouter | Fallback when missing or unverified |
|---|---|---|---|---|---|
| Check transport availability without inference | O | O | O | O | Record child exit, handshake or HTTP status, then recheck before dispatch. |
| Detect missing auth or inspect configured auth through a supported interface | O | O | O | O | Surface auth-required for this account and keep public discovery separately scoped. |
| Native session creation and ID | O | O | O | N | For direct chat, send harness-owned history. If native startup fails, checkpoint and select another eligible route. |
| Native execution of local tools | D | D | D | N | Require verified confinement before native execution. On the direct route, use the harness tool runtime. |
| Native permission policy or permission request surface | O | D | O | N | Require effective workspace and tool restrictions. For direct chat enforce permissions at each harness tool call. |
| Direct chat with model-requested tool calls | N | N | N | D | Require tool and parameter support on the exact endpoint or choose an eligible route. |
| Catalog discovery | O | O | O | O | Refresh through the selected interface. Label cached results with scope and age. |
| Explicit model selection | D | O | O | D | Check the effective model or returned ID. Reject invalid selections. |
| Model-specific effort choices | O | O | O | U | Use advertised native values only. OpenRouter advertised a reasoning parameter but the fixture establishes no per-endpoint effort list. |
| Explicit effort selection | D | O | O | U | Read back the effective setting. OpenCode required a variant-qualified model ID. Antigravity rejected a conflicting effort. |
| Stream turn events and terminal result | D | D | D | D | Use a verified bounded mode or stop. Partial output alone leaves the outcome unknown. |
| Resume a persisted native session by ID | D | D | D | N | Rebuild from the harness checkpoint if no matching resumable session exists. |
| Native active-turn interrupt | D | D | U | N | Stop input, close transport or bound the child lifetime. Reconcile remote work and local effects before replay. |
| Release local transport | D | D | O | D | Close the child or HTTP stream after the terminal result. After a timeout, retain the checkpoint and uncertain outcome. |
| Verified continuity after a model switch on active work | U | U | U | N | Open a fresh session with canonical context and verify the handoff. On direct chat materialize history for each request. |
| Per-turn or session token usage on a model call | D | D | D | D | Keep measured local input and estimates separate from provider counts. Retain reservation uncertainty. |
| Context-window or occupancy signal | D | D | U | O | Scope the limit to its model/endpoint. Budget conservatively when framing or hidden context is unknown. |
| Exact count of the complete provider-internal prompt before dispatch | U | U | U | U | Count only known serialized input with verified framing/tokenizer. Label the remainder unknown. |
| Numeric model or endpoint prices | U | U | U | O | Require fresh prices for all applicable dimensions or a verified account spending control. |
| Session or generation monetary cost | U | D | U | D | Keep local reservations and reported cost separate. OpenCode stats observed zero in an empty store. |
| Provider-reported quota window or bucket | D | U | O | D | Track a conservative shared reservation and back off on exhaustion. Use reset or retry hints only when supplied. |
| Exact remaining requests for a named window | N | U | N | D | Preserve native units. Codex gives percentages, Antigravity fractions, and OpenRouter documents an optional daily free counter. |
| Generation-specific billed cost lookup | U | U | U | D | Use scoped usage if available. Keep unsettled amounts explicitly uncertain. |
| Endpoint allowlist with upstream fallback disabled | U | U | U | D | Reject a route that cannot meet the required endpoint or billing restriction. |
| Explicit per-invocation overage or price control | U | U | O | D | Deny zero-spend dispatch when coverage or effective enforcement is uncertain. |
| Verified no-overage execution through exhaustion | U | U | U | U | Keep the route ineligible where that guarantee is required. |

For Codex, preserve last and cumulative token counts, cache and reasoning counts, optional context window, and each rate-limit window's duration and reset. OpenCode ACP prompt usage covers the current session's calls in the turn. Its conditional occupancy/cost update includes child sessions in cumulative cost. Antigravity exposes cumulative session usage on each result and grouped quota windows with optional reset and disabled fields. OpenRouter can return normalized completion usage and generation-specific billed cost and native counts. Reconcile each attempt once using its scope and identifier. A missing field stays unknown.

## Account evidence

These booleans mean **positively verified for this scope**. False includes unavailable credentials, an unperformed probe or an operation inapplicable to that scope. A credential entry alone establishes configuration. A visible model alone establishes discovery. Neither establishes dispatch entitlement.

| Scope | Signed-in status confirmed | Catalog read in this scope | Account quota read | Model turn completed | Zero-spend dispatch proven |
|---|---|---|---|---|---|
| Codex normal ChatGPT profile | true | false | false | false | false |
| Codex isolated empty home | false | true | false | false | false |
| OpenCode configured OpenAI entry | false | false | false | false | false |
| OpenCode configured OpenCode entry | false | false | false | false | false |
| OpenCode isolated empty home | false | true | false | false | false |
| Antigravity signed-in CLI profile | true | true | true | false | false |
| Antigravity isolated empty home | false | false | false | false | false |
| OpenRouter public access, no key | false | true | false | false | false |

Use the underlying billing identity and quota bucket across aliases, including an OpenRouter account reached through OpenCode. An unresolved identity must not create additional capacity. The OpenCode free-filter differential establishes catalog classification only. Antigravity accepted the consumer credit override, but enforcement at exhaustion and business-account applicability remain unverified. For OpenRouter, pin a fresh explicit model and endpoint, disable fallback, require parameter support and cap each applicable cost dimension. Reject paid extras, unknown dimensions or an unresolved workspace billing policy. Key rotation does not reset shared capacity.

Use only documented CLI, protocol and REST surfaces for these flags. An auth failure disables the affected account operation. A process exit or HTTP disconnect with an active turn leaves cancellation and billing uncertain. Keep the original attempt ID and reconcile before retrying. The four fixture reproduction procedures cover discovery and negative cases. Authenticated execution, containment and spend enforcement require the later P05/P06 adapter proofs.
