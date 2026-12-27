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

See the [capabilities evidence](../tests/fixtures/providers/capabilities.json).

## Account evidence

These booleans mean **positively verified for this scope**. False includes unavailable credentials, an unperformed probe or an operation inapplicable to that scope. A credential entry alone establishes configuration. A visible model alone establishes discovery. Neither establishes dispatch entitlement.

See the [accounts evidence](../tests/fixtures/providers/capabilities.json).

Use the underlying billing identity and quota bucket across aliases, including an OpenRouter account reached through OpenCode. An unresolved identity must not create additional capacity. The OpenCode free-filter differential establishes catalog classification only. Antigravity accepted the consumer credit override, but enforcement at exhaustion and business-account applicability remain unverified. For OpenRouter, pin a fresh explicit model and endpoint, disable fallback, require parameter support and cap each applicable cost dimension. Reject paid extras, unknown dimensions or an unresolved workspace billing policy. Key rotation does not reset shared capacity.

Use only documented CLI, protocol and REST surfaces for these flags. An auth failure disables the affected account operation. A process exit or HTTP disconnect with an active turn leaves cancellation and billing uncertain. Keep the original attempt ID and reconcile before retrying. The four fixture reproduction procedures cover discovery and negative cases. Authenticated execution, containment and spend enforcement require the later P05/P06 adapter proofs.

### OpenCode initialization and CLI JSON fallback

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

The opt-in command above also runs discovery if you replace the test name with `installed_opencode_refreshes_catalog_without_inference`.

### OpenCode native turns

On macOS with OpenCode 2.4.3 or 2.4.4 installed, run the worktree smoke using the command below. The smoke uses a temporary account home, a loopback-only model endpoint, and a Seatbelt profile that restricts file writes. It runs a real OpenCode tool edit and shell test, verifies the retained result, checks the Git diff, and reruns the test independently.

```sh
CARGO_NET_OFFLINE=true python3 tests/fixtures/providers/opencode/native_loopback.py
```

The model responses are scripted. Authenticated upstream execution is covered by the later P05 gate.

### Native session selection

Run the installed OpenCode effort probe with `ARMA_OPENCODE_BIN="$(command -v opencode)" cargo test --locked -p arma-providers --features opencode --lib installed_opencode_selects_effort_without_prompting -- --ignored`. The probe opens a temporary session and changes effort without sending a prompt.

### Codex authentication

Create a dedicated Codex home for each configured Arma account. Keep its directory and Codex credential-store configuration bound to that account. The auth client sets `CODEX_HOME` for the child and checks the home reported by the handshake before enabling account RPCs. Use `account/read` with refresh disabled for status checks. Request refresh explicitly when needed so Codex can refresh its managed credentials.

- Browser login returns an authorization URL and a login ID. Open the URL for the user and keep the app-server running for its callback. Device-code login returns a verification URL, one-time code, and login ID. Show the URL and code only to the user completing sign-in.
- Wait for `account/login/completed` with the corresponding login ID and use a bounded sign-in timeout. Pass the same ID to cancel a pending login. API-key login accepts an explicitly supplied secret and uses the app-server's managed login RPC. Its completion has no login ID.
- Re-read account status after login, logout, or `account/updated`. A ChatGPT user ID and workspace ID are separate observations and may be absent. API-key status carries no upstream account identifier. Use explicit billing bindings. Other reported account types return an unsupported-account error.

Codex owns storage and refresh of its managed credentials. Keep login URLs, device codes, API keys, raw RPC payloads, and credential files out of logs and evidence. The typed client reports an RPC error code and omits the raw message and data.

### Codex model discovery

To run the opt-in read-only probe, set `ARMA_CODEX_PROBE_BIN` to the absolute Codex executable, `ARMA_CODEX_PROBE_HOME` to a dedicated Codex home, and `ARMA_CODEX_PROBE_VERSION` to the CLI release. Run `cargo test -p arma-providers --features codex --test codex live_catalog_probe -- --ignored --nocapture`. The probe uses account and model-list RPCs and submits no inference.

### Codex permission-profile probe

With `ARMA_CODEX_PROBE_BIN` and `ARMA_CODEX_PROBE_VERSION` set as above, run `cargo test -p arma-providers --features codex --test codex live_permission_profile_probe -- --ignored`. The probe creates its own temporary account home and Git worktree. It submits local `command/exec` requests against synthetic files and verifies that the profile permits reads and writes in the worktree and denies both in the account home. It also verifies that a sandboxed command cannot reach a local TCP listener that accepts the same command outside the sandbox. The probe uses no login or inference. The native turn gate also requires verification of the other tool surfaces and the account's additional-spend bound.

The native loopback fixture runs with `python3 tests/fixtures/providers/codex/native_loopback.py`. It uses Codex CLI 0.173.0, a disposable Git worktree, an empty account home, and a scripted local Responses endpoint. The fixture checks the advertised tools, one approved command and its worktree edit, streamed text, and completion. It does not use a billed route or verify an authenticated provider turn.

### Antigravity headless startup

Run the opt-in startup check with an authorized signed-in account home. This checks the installed release and closes stdin without submitting a prompt.

```sh
ARMA_AGY_BIN="$(command -v agy)" ARMA_AGY_ACCOUNT_HOME=/absolute/account/home \
  cargo test --locked -p arma-providers --features antigravity --test antigravity -- --ignored
```

### Antigravity model discovery

The opt-in Antigravity test command above also verifies model and effort discovery on the signed-in release without submitting a model prompt.

### Antigravity turns and resume

`run_turn` requires a confined session (`connect_confined` / `resume_confined`), verified runtime native execution (`require_native_execution()`), and a sealed `NativeExecutionEvidence` minted from the session's runtime `NativeContainment` proof for the same account, account home, and absolute workspace. Init settings and `/usage` cannot attest containment or account-wide no-overage. Unconfined sessions or missing, expired, or mismatched evidence fail before any prompt write. Cancellation after dispatch, timeout, and incomplete results detach the stream and terminate the local process group. The caller must reconcile an uncertain provider outcome before retrying. Resume sends the explicit saved conversation ID under the original account and workspace and requires a matching initialization response. A rejected or mismatched resume requires handoff. Use `finish_probe` to close a startup-only connection.

Offline disposable-project smoke proves the capped path with fixture CLI evidence. For the opt-in installed smoke, set `ARMA_AGY_SMOKE=1`, `ARMA_AGY_BIN`, and `ARMA_AGY_ACCOUNT_HOME`, then run `cargo test --locked -p arma-providers --features antigravity --test antigravity installed_antigravity_disposable_project_smoke -- --ignored`. Admit a live prompt only after independently verifying containment, no-overage and the [authenticated S06 envelope](benchmark-budgets.md#authenticated-s06-envelope) for that account.

### Antigravity execution policy

The init event reports the permission preset. It supplies no proof of full subprocess containment or the effective billing route. Consumer credit settings do not cover other account billing paths, including Cloud pay-as-you-go. Managed dispatch stays blocked until the runtime can verify containment and account-wide no-overage behavior for the entire turn. [CLI AI credits](https://antigravity.google/docs/cli/credits) · [Cloud pay-as-you-go](https://antigravity.google/docs/pay-as-you-go/)

### OpenRouter REST discovery

Run the bounded public GET probe with `cargo test --locked -p arma-providers --features openrouter --lib live_public_catalog -- --ignored`. With an independently authorized `OPENROUTER_API_KEY`, substitute `live_authorized_key_and_catalog` to exercise authenticated key and catalog reads.

### OpenRouter chat streaming

Offline S06-shaped chat coverage uses the pinned free request with an eight-token cap and no tools. For the opt-in live zero-cost smoke, set `ARMA_OPENROUTER_SMOKE=1`, `OPENROUTER_API_KEY`, and `ARMA_OPENROUTER_VERIFIED_WORKSPACE` to the independently verified public-only workspace ID. Optionally pin `ARMA_OPENROUTER_MODEL`, `ARMA_OPENROUTER_ENDPOINT`, and `ARMA_OPENROUTER_REASONING_EFFORT` (for example `none` when a free reasoning endpoint would otherwise burn the eight-token cap). Require the [authenticated S06 envelope](benchmark-budgets.md#authenticated-s06-envelope) before invoking `cargo test --locked -p arma-providers --features openrouter --lib live_zero_cost_chat_smoke -- --ignored`. The test requires the exact reply, an observed generation ID, reported zero cost and a reported completion count within the cap.
