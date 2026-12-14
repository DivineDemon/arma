# P11.11 formal-verification fixtures

Offline fixtures for formal verification skill discovery, tool selection, generation, evaluation, and promotion gating.

## Layout

- `models/mutex.json` — discrete lease/mutex state machine with a `double-held` forbidden state.
- `project-seed/` — incomplete `formal-verify-incomplete` candidate for discovery filtering.

## Proof shape

1. Prefer TLA+ for state-machine safety; when TLA+/Lean are unavailable, select the tested harness model checker (or property-based alternative) and record that alternative.
2. Generate `formal-verify-mutex` under `.arma/pstack/formal-staging/` with Property/Tool/Coverage/Run/Bounds/Interpreting/Sync sections plus `model/model.json`.
3. Evaluate: exhaustive BFS must pass; a scratch `scratch-break` transition into `double-held` must be caught; then promote into `.cursor/skills/`.
4. Unbounded proof with Lean unavailable and no alternative → `Unresolved` with evidence under the isolation root and a retained draft; never auto-promoted.
