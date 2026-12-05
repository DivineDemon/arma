# OpenRouter REST v1 discovery fixture

[protocol.json](protocol.json) contains public GET responses captured on 2026-11-29, schema-derived examples for authenticated responses, and an unsent chat request. The probes used no credentials and submitted no inference. The current workspace supplied no `OPENROUTER_API_KEY` for authenticated reconnaissance.

Public catalog and endpoint responses were observed. Key and generation success bodies are documentation examples. The captured request was never submitted. [Model schema](https://openrouter.ai/docs/api/api-reference/models/get-models) · [Endpoint schema](https://openrouter.ai/docs/api/api-reference/endpoints/list-endpoints) · [Key schema](https://openrouter.ai/docs/api/api-reference/api-keys/get-current-api-key) · [Credits schema](https://openrouter.ai/docs/api/api-reference/credits/get-credits) · [Activity schema](https://openrouter.ai/docs/api/api-reference/analytics/get-user-activity) · [Completion schema](https://openrouter.ai/docs/api/api-reference/chat/send-chat-completion-request) · [Generation schema](https://openrouter.ai/docs/api/api-reference/generations/get-generation) · [Limits and error signals](https://openrouter.ai/docs/api_reference/limits) · [Free-model policy](https://openrouter.ai/collections/free-models/)

## Zero-spend controls

The unsent text-only request pins the full free model ID, uses an explicit endpoint allowlist, disables provider fallback, requires parameter support, and omits model fallbacks, presets and paid extras. It sets zero caps for prompt, completion, request and image under `provider.max_price`. The published chat OpenAPI schema types those caps as strings, although the routing guide illustrates numeric literals. The fixture uses strings and has no runtime acceptance evidence for this difference. Catalog token prices are per token. The routing caps for prompt and completion use USD per million tokens. [Chat schema](https://openrouter.ai/docs/api/api-reference/chat/send-chat-completion-request) · [Provider routing](https://openrouter.ai/docs/guides/routing/provider-selection#max-price)

For a later live probe, require fresh zero prices for every billable dimension relevant to the request, and verify the route's effective workspace policy, including BYOK and any private endpoints. Exclude paid tools, plugins and other ancillary services. Missing prompt or completion prices, positive prices and unauthorized endpoints all failed the local eligibility check. Missing prices for other relevant features require their own evidence. Reconcile observed usage and cost after dispatch. The public discovery snapshot and schema validation establish the request shape and pricing signals. Authenticated routing, enforcement and settlement remain for the bounded live proof. [Pricing and ancillary costs](https://openrouter.ai/pricing) · [Provider selection](https://openrouter.ai/docs/guides/routing/provider-selection)

## Reproduce

1. Fetch the three `observed` request paths under `https://openrouter.ai/api/v1` without credentials. Expect catalog and endpoint success and a 401 on the key request. Record any catalog rotation.
2. Parse the OpenAPI 3.1 YAML in each linked API reference's Markdown version. With a validator that resolves local component references, check the observed and synthetic response bodies against their status schemas and check `unsentChatRequest` against the chat request body schema. Keep the request offline.
3. Compare prices as decimals. Check the positive case against the selected model and endpoint snapshot, then substitute the paid model, omit a token price, set a nonzero price, and substitute an endpoint outside the allowlist. Each substitution should fail eligibility.

## Streaming replay

[stream.sse](stream.sse) is a synthetic Chat Completions stream with a keepalive, partial text, interleaved fragments for two function calls, a tool finish, and a trailing usage frame. The loopback test splits it across HTTP transfer chunks and checks that the tool calls are released in index order after the end marker.
