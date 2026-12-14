# PStack capability map

P11.01 inspection, 2026-12-06. Upstream package is Lauren Tan's **pstack** in [`cursor/plugins` path `pstack`](https://github.com/cursor/plugins/tree/main/pstack). This document maps verified upstream capabilities to harness concerns. It does not invent behavior from ports or marketing copy.

**Pin:** version `0.15.51`, commit `aa9d1dfec8a1e0a24e6cd71fb4f85d8ce66e75cb`. Fixture: [tests/fixtures/pstack/0.15.51/](../tests/fixtures/pstack/0.15.51/).

## Identity and license

| Field | Observed value |
|---|---|
| Name | `pstack` |
| Version | `0.15.51` (both `plugin.json` and `.cursor-plugin/plugin.json`) |
| Author | Lauren Tan |
| License | MIT (`LICENSE`, Copyright (c) 2026 Lauren Tan) |
| Schemas | Agent-plugins `plugin.schema.json` 1.0.0; Cursor plugin fields include `skills`, `agents`, `category`, `tags`, `logo` |
| Homepage / repo | `https://github.com/cursor/plugins/tree/main/pstack` · `https://github.com/cursor/plugins` |

## Capability classes

Each row is something the harness may later discover, select, or bridge. **Supported** means present and described in the pinned tree. **Host-bound** means it works only on a named host or needs that host's adapter. **External** means referenced but not vendored inside pstack.

| Capability | Status | Upstream surface | Harness implication |
|---|---|---|---|
| Plugin install (Cursor) | Supported | `/add-plugin pstack`; `.cursor-plugin/plugin.json` | Treat as one pinned skill/plugin source with content digests |
| Plugin install (Claude Code) | Host-bound | Marketplace `cursor/plugins` → `pstack@cursor-plugins`; generated tree `harness/pstack/claude-code` | Prefer generated tree for Claude Code; do not assume Cursor paths |
| Per-role model budget setup | Supported | `/setup-pstack` → `~/.cursor/rules/pstack-models.mdc` (Claude: `~/.claude/rules/pstack-models.md`) | Harness owns routing budgets; map role labels, do not execute host rule writes blindly |
| Workflow router | Supported | `/poteto-mode` + 22 playbooks; fallback `/figure-it-out` | Bridge playbook routing to harness plans (P11.07); keep playbook IDs stable |
| Principles (24) | Supported | `skills/principle-*` + index inside poteto-mode; guide `08-principles.md` | Select by applicability; require leaf read before citation (P11.08) |
| Project behavioral verify skill | Supported | `/create-verification-skill` → project-local `verify-*` | Generator + discovery (P11.10); trust/pin before activation (P11.03) |
| Formal verification skill | Supported | `/create-formal-verification-skill`, `/statechart`, maintain skills | Optional high-risk path (P11.11); ships Lean/statechart tooling scripts |
| Subagent types | Supported | `agents/poteto-agent.md`, `agents/comment-sicko.md` | Map to harness delegates; poteto-agent defaults to Opus 5.5 xhigh-fast in Cursor |
| Skill discovery metadata | Supported | Each `SKILL.md` YAML frontmatter (`name`, `description`, optional `disable-model-invocation`, `icon`, `color`) | Index purpose/triggers from frontmatter + body (P11.04) |
| Skill composition / fan-out | Supported | poteto-mode routes to architect/swarm/arena/interrogate/unslop/… | Resolver must honor playbook order; avoid hand-enumerated skill lists |
| Host tool-name adapter | Host-bound | `docs/harness/claude-code.md` | Only Cursor and Claude Code adapters are documented upstream |
| Cursor Automations (Benny) | Host-bound | `automations/benny/**` | Absent from Claude Code generated tree; skip on non-Cursor hosts |
| Cursor-team-kit helpers | External | `/deslop`, `control-ui`, `control-cli` referenced from poteto-mode | Not in pstack tree; harness must not require them for core onboarding |
| Always-applied `.mdc` rules | Host-bound | Cursor rules; Claude Code uses markdown rules / CLAUDE.md except model rule file | Project bootstrap must use host-correct rule format (P11.09) |
| Custom Mode sticky `/poteto-mode` | Host-bound | Cursor Agents Window / CLI Option/Alt+Enter | Not a harness runtime dependency |
| Cloud subagents | Host-bound | Cursor cloud; Claude adapter maps to worktree isolation only | Prefer harness worktrees / environment isolation |

## Playbooks (22)

Matched by `/poteto-mode` from the task statement. Titles are upstream headings.

| ID | Title |
|---|---|
| `investigation` | Investigation |
| `bug-fix` | Bug fix |
| `perf-issue` | Perf issue |
| `hillclimb` | Hillclimb |
| `runtime-forensics` | Runtime forensics |
| `trace-forensics` | Trace forensics |
| `feature` | Feature |
| `refactoring` | Refactoring |
| `prototype` | Prototype |
| `visual-parity` | Visual parity |
| `authoring-a-skill` | Authoring a skill |
| `eval` | Eval |
| `babysit` | Babysit |
| `shipping` | Shipping |
| `autonomous-run` | Autonomous run |
| `autopilot-full` | Autopilot-full |
| `autopilot-stack` | Autopilot-stack |
| `session-pickup` | Session pickup |
| `pause-safely` | Pause safely |
| `multi-phase-plan` | Multi-phase plan |
| `worktree-cleanup` | Worktree cleanup |
| `opening-a-pr` | Opening a PR |

Large/unmatched work routes to skill `figure-it-out`.

## Principles (24)

Leaf skills under `skills/principle-<kebab>/SKILL.md`. poteto-mode lists applicability triggers; citations require reading the leaf in-session.

| ID | Theme |
|---|---|
| `principle-laziness-protocol` | Core — smallest change / deletion bias |
| `principle-foundational-thinking` | Core — types and structure first |
| `principle-redesign-from-first-principles` | Core — integrate as if foundational |
| `principle-attack-the-premise` | Core — shared failed premise |
| `principle-subtract-before-you-add` | Core — remove before building |
| `principle-minimize-reader-load` | Core — collapse layers/hidden state |
| `principle-outcome-oriented-execution` | Core — converge rewrites |
| `principle-experience-first` | Core — user result over convenience |
| `principle-exhaust-the-design-space` | Core — competing prototypes |
| `principle-build-the-lever` | Core — script/tool as artifact |
| `principle-model-the-domain` | Architecture |
| `principle-boundary-discipline` | Architecture |
| `principle-type-system-discipline` | Architecture |
| `principle-make-operations-idempotent` | Architecture |
| `principle-migrate-callers-then-delete-legacy-apis` | Architecture |
| `principle-separate-before-serializing-shared-state` | Architecture |
| `principle-prove-it-works` | Verification |
| `principle-fix-root-causes` | Verification |
| `principle-sequence-verifiable-units` | Verification |
| `principle-test-behavior-not-implementation` | Verification |
| `principle-explain-the-number` | Verification |
| `principle-guard-the-context-window` | Delegation |
| `principle-never-block-on-the-human` | Delegation |
| `principle-encode-lessons-in-structure` | Meta |

## Workflow skills (non-principle)

`setup-pstack`, `poteto-mode`, `poteto-help`, `figure-it-out`, `architect`, `arena`, `swarm`, `interrogate`, `unslop`, `technical-writing`, `no-comments`, `no-prose`, `tdd`, `correct`, `reflect`, `recall`, `reframe`, `sharpen`, `show-me-your-work`, `how`, `why`, `bro`, `ketchup`, `ketchup-video`, `blast-radius`, `benchmark-checklist`, `automate-me`, `make-bot-ui`, `teach`, `typescript-best-practices`, `in-your-own-words`, `statechart`, `create-verification-skill`, `maintain-verification-skill`, `create-formal-verification-skill`, `maintain-formal-verification-skill`.

Only `setup-pstack` is model-invokable without slash (`disable-model-invocation` absent). Others are slash-gated or loaded by playbooks/skills.

## Skill dependencies (observed)

- Internal edges are textual references among skills/playbooks (see `inventory.json` `skill_reference_edges`). Highest fan-in: `poteto-mode`, `unslop`, `arena`, `architect`, verification generators.
- `/setup-pstack` optionally invokes `/create-verification-skill` and `/create-formal-verification-skill`.
- External (not vendored): `cursor-team-kit` (`/deslop`, `control-ui`, `control-cli`).
- Executable packages: `@cursor-skill/poteto-mode-tools` (commander; bun tests) and `@cursor-skill/statechart` (fast-check tests; Lean corpus under scripts).

## Host-specific instructions

### Cursor

- Install via `/add-plugin pstack`.
- Model rule: `~/.cursor/rules/pstack-models.mdc` with `alwaysApply: true`.
- Subagents use Cursor `Task` with `subagent_type: poteto-agent` (or skill-specific types), role models from the rule, `run_in_background: true` by default.
- Skills live under plugin `./skills/`; project skills under `.cursor/skills/`.

### Claude Code

Documented only in [claude-code.md](../tests/fixtures/pstack/0.15.51/docs/claude-code.md) (upstream `docs/harness/claude-code.md`):

- Commands/agents take a `pstack:` prefix.
- `Task` → `Agent`; model slugs map to Claude Code `model` + `effort`; non-Claude panel seats become `inherit-parent`.
- Model rule path: `~/.claude/rules/pstack-models.md` (no frontmatter).
- Cursor Automations, Bugbot waits, and cloud-agent-specific steps are skipped with an explicit one-line note.
- Install content comes from generated `harness/pstack/claude-code` (same version at this pin; omits `automations/` and `assets/`).

No other host adapters appear in the pinned tree.

## Explicit non-capabilities / unknowns

- No signed release artifacts or content-signature field beyond git commit + file digests observed in-tree.
- No harness-native JSON schema for playbook steps; playbooks are Markdown procedures.
- Availability of `cursor-team-kit` and Cursor Automations is account/host dependent and outside this pin.
- Model slug defaults target Cursor's Opus/Fable/Gemini picker; they are not proof that a given Arma account can run those models.

## Verification

Re-fetch the pinned commit and compare digests in [capabilities.json](../tests/fixtures/pstack/0.15.51/capabilities.json) `file_digests` and [README reproduce steps](../tests/fixtures/pstack/0.15.51/README.md).
