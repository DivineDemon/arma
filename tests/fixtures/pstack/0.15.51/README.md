# PStack upstream pin 0.15.51

Pinned from [`cursor/plugins`](https://github.com/cursor/plugins) path `pstack` at commit [`aa9d1dfec8a1e0a24e6cd71fb4f85d8ce66e75cb`](https://github.com/cursor/plugins/commit/aa9d1dfec8a1e0a24e6cd71fb4f85d8ce66e75cb) (2026-12-03). Both `pstack/.cursor-plugin/plugin.json` and `pstack/plugin.json` report version **0.15.51**. License is MIT, Copyright (c) 2026 Lauren Tan.

Inspection used a sparse git fetch of that commit. Inventories and digests come from the checked-out tree. No ports or second-hand summaries were treated as proof.

## Artifacts in this fixture

| File | Role |
|---|---|
| [manifests/plugin.json](manifests/plugin.json) | Agent-plugins schema manifest (`agent-plugins.org` 1.0.0) |
| [manifests/cursor-plugin.json](manifests/cursor-plugin.json) | Cursor plugin manifest (skills/agents paths, category, tags) |
| [manifests/claude-plugin.json](manifests/claude-plugin.json) | Generated Claude Code manifest from `harness/pstack/claude-code` |
| [manifests/LICENSE](manifests/LICENSE) | Upstream MIT license text |
| [docs/claude-code.md](docs/claude-code.md) | Host adapter: Cursor → Claude Code tool/model/path mapping |
| [capabilities.json](capabilities.json) | Capability map for harness integration planning |
| [inventory.json](inventory.json) | Full skill/playbook/principle digests and reference edges |
| [catalog.md](catalog.md) | Human-readable skill/playbook/principle index |

Harness-facing summary: [docs/pstack-capabilities.md](../../../../docs/pstack-capabilities.md).

## Reproduce and verify

1. `git init && git remote add origin https://github.com/cursor/plugins.git`
2. `git sparse-checkout init --cone && git sparse-checkout set pstack harness/pstack`
3. `git fetch --depth 1 origin aa9d1dfec8a1e0a24e6cd71fb4f85d8ce66e75cb && git checkout aa9d1dfec8a1e0a24e6cd71fb4f85d8ce66e75cb`
4. Confirm `pstack/.cursor-plugin/plugin.json` version is `0.15.51` and `sha256sum pstack/LICENSE` matches `bc957ca6bee02792566a1a028d105e02e247c6e77cf057061674273da77b200e`.
5. Confirm `harness/pstack/claude-code/.claude-plugin/plugin.json` version is also `0.15.51` and its LICENSE digest matches the source tree.

## Observed package shape

- **60** skills under `skills/*/SKILL.md` (36 workflow/tooling skills + 24 `principle-*` skills).
- **22** playbooks under `skills/poteto-mode/playbooks/`.
- **2** agents: `poteto-agent`, `comment-sicko`.
- **1** host adapter doc: `docs/harness/claude-code.md`.
- Guide docs `docs/guide/01`–`10` plus README.
- Optional Cursor-only package `automations/benny` (absent from the generated Claude Code tree).
- Executable tooling: `skills/poteto-mode/scripts` (`@cursor-skill/poteto-mode-tools`, bun) and `skills/statechart/scripts` (`@cursor-skill/statechart`).

Only `setup-pstack` omits `disable-model-invocation`. Every other skill is slash-invoked (or loaded by another skill/playbook).
