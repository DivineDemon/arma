# OpenCode 2.4.2 discovery fixture

[protocol.json](protocol.json) records sanitized observations from OpenCode v2.4.2 on 2026-11-29 and a separately labeled, documentation-derived usage example. The probes used a temporary project and empty home with no configured credentials. They submitted no inference. The ACP capture keeps correlated request and response frames and substitutes the working directory and session ID.

The free-filter differential establishes catalog classification. Numeric prices, upstream allowance and authenticated inference were unverified. The variant reported after selection depends on the selector form. [Model catalog and free filter](https://opencode.ai/docs/models/#free-models) · [Server API](https://opencode.ai/docs/api#model) · [Catalog sources](https://opencode.ai/docs/models/) · [Console catalog](https://opencode.ai/docs/console/api/models/) · [ACP authentication](https://opencode.ai/docs/cli/acp#authentication) · [ACP config options](https://opencode.ai/docs/cli/acp#config-options) · [ACP usage and retry status](https://opencode.ai/docs/cli/acp#usage)

## Reproduce

1. Confirm `opencode --version` reports `opencode v2.4.2`. Start from a fresh project and empty home with only `HOME` and `PATH` passed to the child commands. Run the standalone CLI probes listed above. Compare catalog sets with and without the free-model filter, keeping the flag scoped to the second command.
2. Start `opencode acp` in the same isolated environment. Send the fixture's client frames one JSON object per line, waiting for each matching response ID while accepting interleaved notifications. Substitute the real project path and returned session ID. If the catalog has rotated, select an advertised model with variants and record the difference. Close stdin after the probe.
3. Check ID correlation, the advertised catalog and variant, the invalid-model rejection, and the usage field names. Keep the usage example separate from live frames. Omit local paths, identifiers, credentials and user history when recording results.
