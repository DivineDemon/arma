# Provider capability matrix

P00.08 decision, 2026-11-29. The harness owns task identity, authorization, reservations and recovery on all four routes. Codex, OpenCode and Antigravity run their own tool loops inside a bounded native session. OpenRouter returns model output and tool-call requests. On that route the harness validates and executes permitted calls, correlates results and submits the next request. [Architecture decision](adr/0001-standalone-rust-cli.md)

## Selected interfaces

| Adapter | Discovery and execution | Limits of the evidence |
|---|---|---|
| Codex CLI 0.172.0 | Run an account-scoped child with `codex app-server --listen stdio://`. Use the default schema, correlate request IDs, complete `initialize` / `initialized`, read account state and paginate `model/list`. Use `thread/start` and `turn/start` with explicit model, effort and permissions. | The normal CLI reported a ChatGPT login. The isolated app-server returned a null account, created a thread and rejected resume of its empty rollout. Use separate account processes. Experimental account switching and history injection are excluded. [Codex evidence](../tests/fixtures/providers/codex/0.172.0/README.md) |
| OpenCode CLI 2.4.2–2.4.4 | Use `opencode acp` over child stdio, negotiate ACP v1, open a session, select an advertised model/variant and read back the effective option before prompting. Use standalone CLI for credential listing, model refresh and aggregate stats. | The background auth listing returned HTTP 500 in the 2.4.2 probe. The standalone listing succeeded. The experimental server model GET returned an empty startup snapshot. See OpenCode initialization and CLI fallback below. [2.4.2 evidence](../tests/fixtures/providers/opencode/2.4.2/README.md) · [2.4.3 capture](../tests/fixtures/providers/opencode/2.4.3/protocol.json) · [2.4.4 capture](../tests/fixtures/providers/opencode/2.4.4/protocol.json) |
| Antigravity CLI 1.5.20 | Resolve the verified CLI binary. Query `agy models`, then run local `/effort` and `/usage` separately with `-p` and `--output-format json`. For turns, use paired NDJSON and the constrained settings below. | A temporary macOS arm64 binary passed signature and checksum checks. Startup returned a conversation ID and effective permission mode. Missing sign-in and incompatible formats failed distinctly. Use explicit `--conversation ID` for a resume probe. [Antigravity evidence](../tests/fixtures/providers/antigravity/1.5.20/README.md) · [Headless conversation lifecycle](https://antigravity.google/docs/cli/headless/) |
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

### OpenCode initialization and CLI JSON fallback

Arma starts `opencode acp` with an explicit account `HOME`, workspace, and caller-approved environment. The transport clears inherited environment variables. OpenCode starts a private server and exchanges newline-delimited JSON-RPC over stdio. The client checks the negotiated ACP version and agent release, then opens a session in the same workspace and retains the advertised configuration options. Project configuration still applies, including any configured plugins and MCP servers. [OpenCode ACP reference](https://opencode.ai/docs/cli/acp)

The supported releases advertise `opencode-login`. Use `opencode auth login` in a terminal with the same account environment, then reconnect. The public `opencode auth list --standalone --format json` command inventories configured entries. OpenCode v2.4.3 returned an empty list in a temporary home and still opened an ACP session. The login advertisement and successful session creation establish transport readiness. Provider access is established separately, and an ACP `auth_required` error is surfaced explicitly. [OpenCode CLI auth commands](https://opencode.ai/docs/cli/commands#auth)

For an operator-run fallback, use the same authorized account environment and workspace with an explicit model and variant where applicable.

```sh
opencode run --standalone --model 'provider/model#variant' --format json 'prompt'
```

Use `provider/model` when the model needs no variant. Verify the workspace controls, billing route, and JSON event handling before use. This command starts a separate run by default. If ACP lost contact after dispatch, reconcile that turn before submitting another prompt. Arma's setup client leaves fallback selection to the caller. [OpenCode CLI run commands](https://opencode.ai/docs/cli/commands#run)

To reproduce the installed-binary setup check with a temporary home and workspace, run the opt-in test. It sends only `initialize` and `session/new`.

```sh
ARMA_OPENCODE_BIN="$(command -v opencode)" cargo test --locked -p arma-providers \
  --features opencode --test opencode installed_opencode_initializes_in_an_empty_home -- --ignored
```

### OpenCode model discovery

`OpenCodeCatalog::refresh` opens a fresh ACP process and temporary session using the caller's account environment and workspace. It reads the project-visible picker across configured providers, selects each advertised model in the temporary session to read back its variants, then deletes that session. A failed probe leaves the caller's previous snapshot available. An interrupted transport can leave the temporary session in OpenCode. Refresh reopens the picker and remains subject to OpenCode's own catalog caching. [OpenCode model availability](https://opencode.ai/docs/models/) · [ACP config options](https://opencode.ai/docs/cli/acp#config-options)

The catalog preserves the full `provider/model` selector, including slash-containing downstream IDs. `opencode` identifies the Zen gateway, `opencode-go` identifies Go, and `console-*` identifies Console-managed connections. Other provider IDs retain their own namespace. Picker visibility is scoped to the account and workspace. Billing identity and route authorization require independent evidence. [OpenCode Console provider IDs](https://opencode.ai/docs/console/api/models#providers)

The opt-in command above also runs discovery if you replace the test name with `installed_opencode_refreshes_catalog_without_inference`.

### OpenCode native turns

The adapter binds a session to an authorized account and model, checks the effective model and variant on setup or resume, and uses `session/close` to detach while retaining the native session. It runs one prompt at a time per connection. Cancellation targets the active attempt and waits for the prompt response to establish the outcome. Transport loss or a missed deadline after dispatch requires reconciliation. [OpenCode ACP sessions and cancellation](https://opencode.ai/docs/cli/acp#sessions)

ACP tool updates produce paired Arma call and result events. The coordinator supplies a redaction and retention callback for result artifacts. The client rejects approval requests, and OpenCode runs its native tools inside the execution boundary. Normal native dispatch requires the runtime's verified containment backend. [ACP tool calls](https://agentclientprotocol.com/protocol/v1/tool-calls)

On macOS with OpenCode 2.4.3 or 2.4.4 installed, run the worktree smoke using the command below. The smoke uses a temporary account home, a loopback-only model endpoint, and a Seatbelt profile that restricts file writes. It runs a real OpenCode tool edit and shell test, verifies the retained result, checks the Git diff, and reruns the test independently.

```sh
CARGO_NET_OFFLINE=true python3 tests/fixtures/providers/opencode/native_loopback.py
```

The model responses are scripted. Authenticated upstream execution is covered by the later P05 gate.

### OpenCode usage and allowances

The turn stream emits provider-reported prompt token counts before completion. Prompt counts cover model calls in the current session during that prompt and exclude child sessions. The reported total overlaps input and output. Cache and reasoning counts are unknown when absent. The latest USD cost update is emitted separately as an estimated cumulative session observation, including child sessions. It can span models and payers, so it carries no route billing attribution and does not enter attempt settlement. [OpenCode ACP usage](https://opencode.ai/docs/cli/acp#usage)

`read_go_quota` uses the public Go usage endpoint with a key authorized for the resolved billing identity. Rolling, weekly, and monthly windows use canonical billing bucket keys. A documented rate-limited meter reports zero remaining. Whole percentages provide estimates, and missing meters and reset times stay unknown. Go meters do not describe downstream provider quotas, Console credit budgets, or whether extra spend is allowed. The installed v2.4.3 experimental local limits endpoint returned an empty result in the unsigned-in probe. [OpenCode Go usage](https://opencode.ai/docs/console/go/#usage) · [Server limits endpoint](https://opencode.ai/docs/api#usage)

### Native session selection

The `session_selection` diagnostic indicates that the adapter exposes a selection probe. Probe an idle session with the exact account, model, and desired effort. The coordinator supplies route authorization and handles usage admission separately. A different model, account, or provider requires a handoff carrying harness-owned context.

- Codex rechecks the account-scoped model picker and its advertised efforts, then sets the explicit effort on the next `turn/start` for the original thread. A resume submits the saved thread ID without model or provider overrides and checks the returned model and provider before binding it. [Codex app-server protocol](https://github.com/openai/codex/blob/main/codex-rs/app-server/README.md)
- OpenCode sends a model-qualified variant through ACP and verifies the returned model and effort on the same session. Ambiguous readback invalidates the attachment. Resume also verifies the effective selection. Use the account environment and workspace that own the native session. [OpenCode ACP session and config options](https://opencode.ai/docs/cli/acp#config-options)

Run the installed OpenCode effort probe with `ARMA_OPENCODE_BIN="$(command -v opencode)" cargo test --locked -p arma-providers --features opencode --lib installed_opencode_selects_effort_without_prompting -- --ignored`. The probe opens a temporary session and changes effort without sending a prompt.

### Codex authentication

Create a dedicated Codex home for each configured Arma account. Keep its directory and Codex credential-store configuration bound to that account. The auth client sets `CODEX_HOME` for the child and checks the home reported by the handshake before enabling account RPCs. Use `account/read` with refresh disabled for status checks. Request refresh explicitly when needed so Codex can refresh its managed credentials.

- Browser login returns an authorization URL and a login ID. Open the URL for the user and keep the app-server running for its callback. Device-code login returns a verification URL, one-time code, and login ID. Show the URL and code only to the user completing sign-in.
- Wait for `account/login/completed` with the corresponding login ID and use a bounded sign-in timeout. Pass the same ID to cancel a pending login. API-key login accepts an explicitly supplied secret and uses the app-server's managed login RPC. Its completion has no login ID.
- Re-read account status after login, logout, or `account/updated`. A ChatGPT user ID and workspace ID are separate observations and may be absent. API-key status carries no upstream account identifier. Use explicit billing bindings. Other reported account types return an unsupported-account error.

Codex owns storage and refresh of its managed credentials. Keep login URLs, device codes, API keys, raw RPC payloads, and credential files out of logs and evidence. The typed client reports an RPC error code and omits the raw message and data.

### Codex model discovery

The catalog client reads the default provider’s picker through the account-scoped app-server. It follows pagination, filters hidden entries, and preserves native reasoning effort names. Context and output limits remain unknown because `model/list` does not report them. A picker result may come from the server’s cache or bundled catalog. Even when signed in, intersect it with independently authorized routes for the same account before using it for routing.

To run the opt-in read-only probe, set `ARMA_CODEX_PROBE_BIN` to the absolute Codex executable, `ARMA_CODEX_PROBE_HOME` to a dedicated Codex home, and `ARMA_CODEX_PROBE_VERSION` to the CLI release. Run `cargo test -p arma-providers --features codex --test codex live_catalog_probe -- --ignored --nocapture`. The probe uses account and model-list RPCs and submits no inference.

### Codex rate limits and token usage

The adapter merges rate-limit reads and notifications per provider bucket and window. Remaining percentages are low-confidence estimates in millionths, and expired windows are excluded. Missing percentages and reset times do not establish request or token capacity.

Turn streams report Codex's cumulative thread token snapshots before terminal events, including cached input and reasoning output when reported. Cache and reasoning counts are subdivisions of input and output. The latest cumulative count is evidence of thread usage, and must not be summed across turns or treated as a per-attempt charge. Codex's `last` field describes its most recent model response and does not establish an attempt total.

### Codex permission-profile probe

With `ARMA_CODEX_PROBE_BIN` and `ARMA_CODEX_PROBE_VERSION` set as above, run `cargo test -p arma-providers --features codex --test codex live_permission_profile_probe -- --ignored`. The probe creates its own temporary account home and Git worktree. It submits local `command/exec` requests against synthetic files and verifies that the profile permits reads and writes in the worktree and denies both in the account home. It also verifies that a sandboxed command cannot reach a local TCP listener that accepts the same command outside the sandbox. The probe uses no login or inference. The native turn gate also requires verification of the other tool surfaces and the account's additional-spend bound.

The native loopback fixture runs with `python3 tests/fixtures/providers/codex/native_loopback.py`. It uses Codex CLI 0.173.0, a disposable Git worktree, an empty account home, and a scripted local Responses endpoint. The fixture checks the advertised tools, one approved command and its worktree edit, streamed text, and completion. It does not use a billed route or verify an authenticated provider turn.

### Antigravity headless startup

`AntigravityConnection::connect` checks the authorized executable's version, starts paired NDJSON input and output, and waits for the initial conversation ID and effective permission mode. Supply the absolute executable, account home, and workspace paths. The child receives an explicit account home and has CLI auto-update disabled. Arma associates startup with its local provider account ID. The init event carries a conversation ID and does not verify upstream billing identity. On a sign-in failure, open the same CLI interactively with the same account home, sign in, and reconnect. [Headless protocol](https://antigravity.google/docs/cli/headless/)

Run the opt-in startup check with an authorized signed-in account home. This checks the installed release and closes stdin without submitting a prompt.

```sh
ARMA_AGY_BIN="$(command -v agy)" ARMA_AGY_ACCOUNT_HOME=/absolute/account/home \
  cargo test --locked -p arma-providers --features antigravity --test antigravity -- --ignored
```

### Antigravity model discovery

`AntigravityCatalog::refresh` reads the account-visible selectors and labels from `agy models`. It preserves exact selectors, including named Orchestrator aliases. Call `effort` on a listed selector to run the read-only `/effort` command. The result distinguishes fixed reasoning from adjustable tiers, preserves the CLI's current tier, and identifies an effort-qualified selector's family when the suffix agrees with the readback. A conflicting readback fails. An absent tier is unsupported. The family stem is metadata and may be absent from the picker. A listed selector still needs independent dispatch authorization. [Antigravity effort command](https://antigravity.google/docs/cli/commands/effort)

The opt-in Antigravity test command above also verifies model and effort discovery on the signed-in release without submitting a model prompt.

### Antigravity turns and resume

Convert an initialized connection with `into_turn_session` to run one prompt at a time. Step updates and terminal results must match the attached conversation. A terminal response includes the provider's status, response, and optional structured output and usage. The deadline covers the prompt write and response stream. A callback receives complete step updates as they arrive, including output received before an interrupted stream. Redact provider content before retaining it. [Antigravity headless protocol](https://antigravity.google/docs/cli/headless/)

`run_turn` requires current `NativeExecutionEvidence` for the same account and absolute workspace. Init settings and `/usage` cannot attest containment or account-wide no-overage. Missing, expired, or mismatched evidence fails before any prompt write. Cancellation after dispatch, timeout, and incomplete results detach the stream and terminate the local process group. The caller must reconcile an uncertain provider outcome before retrying. Resume sends the explicit saved conversation ID under the original account and workspace and requires a matching initialization response. A rejected or mismatched resume requires handoff. Use `finish_probe` to close a startup-only connection.

Offline disposable-project smoke proves the capped path with fixture CLI evidence. For the opt-in installed smoke, set `ARMA_AGY_SMOKE=1`, `ARMA_AGY_BIN`, and `ARMA_AGY_ACCOUNT_HOME`, then run `cargo test --locked -p arma-providers --features antigravity --test antigravity installed_antigravity_disposable_project_smoke -- --ignored`. Admit a live prompt only after independently verifying containment, no-overage and the [authenticated S06 envelope](benchmark-budgets.md#authenticated-s06-envelope) for that account.

### Antigravity tokens and quota

`TurnResult::token_usage` reads cumulative counters by native conversation and turn count. Missing counters stay unknown. The provider's total overlaps its component counts. The parser records its version and the observation time.

`read_usage` runs the fixed, read-only `/usage` command with the selected account home and the no-credit override. It accepts only a successful zero-turn response. It retains native group names and bucket IDs, window labels, disabled flags, and available reset times. Valid remaining fractions are expressed as estimated millionths. Disabled windows and missing or invalid fractions have unknown remaining capacity. The headless response exposes no verified credit balance or credit unit, so the balance stays unknown. [Quota command](https://antigravity.google/docs/cli/commands/usage) · [Interactive credit panel](https://antigravity.google/docs/cli/commands/credits)

### Antigravity execution policy

Every headless stream launch, including resume, applies invocation-only settings that disable consumer credit fallback, request strict tool permissions, disable non-workspace access, and select the default agent mode. It also requests the terminal sandbox and rejects startup unless the CLI reports the strict preset. The fixture checks the exact launch arguments and denies dispatch before any prompt write when verification is unavailable. [CLI settings reference](https://antigravity.google/docs/cli/reference/) · [Terminal sandbox](https://antigravity.google/docs/sandbox/)

The init event reports the permission preset. It supplies no proof of full subprocess containment or the effective billing route. Consumer credit settings do not cover other account billing paths, including Cloud pay-as-you-go. Managed dispatch stays blocked until the runtime can verify containment and account-wide no-overage behavior for the entire turn. [CLI AI credits](https://antigravity.google/docs/cli/credits) · [Cloud pay-as-you-go](https://antigravity.google/docs/pay-as-you-go/)

### OpenRouter REST discovery

`OpenRouterClient` binds discovery to the selected Arma account and an independently authorized credential when supplied. It reads `/key` for the current key's workspace and organization identifiers, limits, usage, BYOK usage, and optional free daily counters. Workspace and creator observations carry no billing identity assignment. `/credits` requires a key reported as a management key. Credential labels and server error bodies are omitted from diagnostics. [Current key](https://openrouter.ai/docs/api/api-reference/api-keys/get-current-key) · [Credits](https://openrouter.ai/docs/api/api-reference/credits/get-credits)

The catalog uses public `/models` or authenticated `/models/user`, bounds pagination, and rebuilds every request against the OpenRouter origin. It preserves exact paid and free selectors even when they share a canonical slug. Representable token, request, and image quotes retain their native units in pico-USD. Unrepresentable prices are omitted. Catalog visibility alone carries no inference authorization. [Model catalog](https://openrouter.ai/docs/api/api-reference/models/get-models) · [User-filtered catalog](https://openrouter.ai/docs/client-sdks/typescript/api-reference/models/models)

Run the bounded public GET probe with `cargo test --locked -p arma-providers --features openrouter --lib live_public_catalog -- --ignored`. With an independently authorized `OPENROUTER_API_KEY`, substitute `live_authorized_key_and_catalog` to exercise authenticated key and catalog reads.

### OpenRouter chat streaming

`stream_chat` requires current public-only workspace evidence, then refreshes `/models/{author}/{slug}/endpoints` with `Cache-Control: no-cache` before every POST. It admits only one exact endpoint tag whose prompt and completion prices are present and zero, whose other reported prices are zero, and whose parameters cover the completion cap and any tools. The POST itself uses that selector with `allow_fallbacks` false, `require_parameters` true, and zero `max_price` caps for prompt, completion, request, and image. The stream rejects a mismatched model or provider and any BYOK or nonzero reported cost. Workspace policy, BYOK exclusion, and private endpoints remain coordinator-owned evidence; request parameters alone do not prove live spend enforcement. [Chat schema](https://openrouter.ai/docs/api/api-reference/chat/send-chat-completion-request) · [Provider selection](https://openrouter.ai/docs/guides/routing/provider-selection) · [List endpoints](https://openrouter.ai/docs/api/api-reference/endpoints/list-endpoints)

The driver yields text deltas as they arrive and retains the observed generation ID, model, and serving provider. It releases complete tool calls only after a compatible finish and `[DONE]`. It accepts trailing usage before that marker and preserves missing counters as unknown. HTTP rejections and SSE provider failures expose status codes without provider error prose. An interrupted or incomplete stream requires reconciliation. [Streaming protocol](https://openrouter.ai/docs/api_reference/streaming)

Offline S06-shaped chat coverage uses the pinned free request with an eight-token cap and no tools. For the opt-in live zero-cost smoke, set `ARMA_OPENROUTER_SMOKE=1`, `OPENROUTER_API_KEY`, and `ARMA_OPENROUTER_VERIFIED_WORKSPACE` to the independently verified public-only workspace ID. Optionally pin `ARMA_OPENROUTER_MODEL`, `ARMA_OPENROUTER_ENDPOINT`, and `ARMA_OPENROUTER_REASONING_EFFORT` (for example `none` when a free reasoning endpoint would otherwise burn the eight-token cap). Require the [authenticated S06 envelope](benchmark-budgets.md#authenticated-s06-envelope) before invoking `cargo test --locked -p arma-providers --features openrouter --lib live_zero_cost_chat_smoke -- --ignored`. The test requires the exact reply, an observed generation ID, reported zero cost and a reported completion count within the cap.

### Provider conformance diagnostics

`AdapterRegistry::conformance` returns a machine-readable report that reuses adapter diagnostics and transport feature inventory. It records the expected execution path for the adapter kind, path readiness from protocol/auth/health, and the spend caps that every admitted smoke must keep: zero additional spend, coordinator evidence, an output bound, and disabled provider fallback on direct routes. Conformance queries never submit inference and omit secret-shaped failures.

### Direct model tool loop

The engine's `openrouter` feature exposes `ToolLoop::run_openrouter`. The coordinator supplies the admitted attempt, OpenRouter route, typed registry, tool descriptions, and a capacity check for each round. The loop checks network and spend grants, matches requests to advertised tools, and passes original argument JSON through the registered typed decoder. Tools execute in stream index order. Successful output goes through the caller's disclosure policy before it becomes a correlated tool message.

The loop bounds model rounds, tool calls, output bytes and elapsed time. IDs repeated in the transcript fail before their batch executes, and attempt-scoped tool IDs let the same runtime registry reject replay across invocations. The coordinator owns durable claims and must reconcile possible side effects before retrying after an interruption.

### OpenRouter reconciliation and throttling

`reconcile_generation` looks up the observed generation ID using the authorized client's key and rejects a mismatched ID. Generation metadata preserves normalized counters, native counters, billed cost, and upstream inference cost in their respective fields. The reconciled total uses a compatible reported stream total when available. A total derived from input and output counts is marked estimated. Missing evidence remains unknown. [Generation details](https://openrouter.ai/docs/api/api-reference/generations/get-generation)

Chat HTTP failures, discovery limit failures, and mid-stream provider errors expose structured limit signals without error prose. Recognized sources include shared free minute and daily windows, upstream limits, account credits, and scoped budgets. The free windows resolve through the canonical billing identity across key and model aliases. Retry-After accepts seconds or a date, and reset timestamps retain the documented millisecond units. The transport reports these hints to the coordinator and performs no automatic retry. [Rate limits](https://openrouter.ai/docs/api_reference/limits) · [Limit source and retry examples](https://openrouter.ai/blog/tutorials/llm-api-rate-limits/)
