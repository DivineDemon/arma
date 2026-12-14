# P11.12 tool selection fixtures

Offline catalog used to prove built-in + MCP discovery and auditable selection.

## Proof shape

1. Built-in `read` / `search` / `list` schemas are discovered from the registry identity.
2. Reviewed MCP tools load from `mcp-catalog.json`; `shadow_exec` (`approved: false`) is dropped.
3. A read/search task admits only necessary approved schemas under permission and cost caps.
4. Unavailable `docs-mcp/remote_search` falls back to `builtin/search`.
5. Unavailable `docs-mcp/publish_note` with no fallback blocks the required capability and admits no publish schema.
