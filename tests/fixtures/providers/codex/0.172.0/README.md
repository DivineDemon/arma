# Codex app-server protocol fixture for CLI 0.172.0

[protocol.json](protocol.json) contains a sanitized stdio exchange from the installed binary and three separately labeled examples derived from its default JSON Schema. The probe used a disposable Git repository and empty Codex home, requested no token refresh, and submitted no inference. Sanitization replaces paths, thread IDs and timestamps, shortens the unknown-method error, and omits an unsolicited remote-control status event.

The empty home established the unsigned-in handshake and session behavior. Authenticated turn usage and rate limits come from schema examples. Experimental surfaces were excluded.

The installed binary's generated schema is the version-specific source for these classifications. [OpenAI app-server guide](https://learn.chatgpt.com/docs/app-server) · [Codex 0.172.0 source documentation](https://github.com/openai/codex/blob/rust-v0.172.0/codex-rs/app-server/README.md)

## Reproduce and verify

1. Confirm `codex --version` reports `codex-cli 0.172.0`. Generate schema bundles with `codex app-server generate-json-schema --out DIR` and repeat for a second directory with `--experimental`.
2. Launch `codex app-server --listen stdio://` in a fresh temporary Git repository with an empty temporary home. Set both `HOME` and `CODEX_HOME` for the child and pass only the inherited `PATH` alongside them. Replay the client frames one JSON object per line, substituting the temporary repository for the redacted cwd and using the returned thread ID for read and resume. Wait for the correlated response after each request, retaining notifications in arrival order. Stop the child and delete the temporary directories.
3. Validate requests and notifications against `ClientRequest.json`, `ClientNotification.json` and `ServerNotification.json` in the default bundle. Validate successful result bodies against `InitializeResponse`, `GetAccountResponse`, `ModelListResponse`, `ThreadStartResponse` and `ThreadReadResponse` in their generated version directories. Expect schema rejection for the unknown method, and correlate the three observed errors by request ID. Validate the three synthetic examples as server notifications without replaying them against the live server.
