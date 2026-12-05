# Antigravity CLI 1.5.20 discovery fixture

[protocol.json](protocol.json) records the macOS arm64 CLI inspected on 2026-11-29. The official installer identified the platform release manifest and archive. The archive matched the manifest's SHA-512 checksum, and `codesign --verify --strict` passed for the extracted Google LLC binary. The probe ran the binary from a temporary directory. It submitted no inference. [Official CLI setup](https://antigravity.google/docs/getting-started?tab=cli)

Consumer credit settings were accepted at startup. Business-account coverage and enforcement at exhaustion were unverified. [Headless protocol](https://antigravity.google/docs/cli/headless/) · [Model selection](https://antigravity.google/docs/models?app=antigravity) · [Effort query](https://antigravity.google/docs/cli/commands/effort) · [Quota command](https://antigravity.google/docs/cli/commands/usage) · [CLI settings](https://antigravity.google/docs/settings?tab=cli#ai-credits-and-feedback)

## Reproduce

1. Use the Google CLI release for the target platform and verify the archive against its release manifest. Confirm `agy --version` reports `1.5.20`. Run the fixture's argument lists in a disposable project with `AGY_CLI_DISABLE_AUTO_UPDATE=true`. The successful catalog and slash-command queries require an existing authorized sign-in.
2. For stream cases, pass empty stdin and parse each stdout line as a JSON object. For the unauthenticated case, supply a new empty home. Check that normal EOF, missing authentication and incompatible flags produce the recorded exit codes.
3. Verify the model and effort options, conflicting selection error, and quota field structure. Redact account-specific bucket descriptions, quota values, local paths and the conversation ID before saving a new capture. The synthetic success example illustrates the documented result shape.
