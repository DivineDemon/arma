# P11.10 verification-skill fixtures

Offline fixtures for behavioral verification skill discovery, generation, isolated evaluation, and promotion gating.

## Layout

- `app/bin/notes` — disposable CLI surface (create/show/list/doctor).
- `helpers/{launch,doctor,drive,cleanup}` — exact helper scripts the generator installs under `scripts/`.
- `project-seed/` — project skill tree with an incomplete `verify-incomplete` candidate and a non-verify skill for discovery filtering.

## Proof shape

1. Generate `verify-notes` into `.arma/pstack/verify-staging/` from a structured interview.
2. Evaluate `create-note` in an isolated temp root: Launch → Doctor → Drive → Evidence → Cleanup.
3. Confirm `evidence/create-note/proof.txt` survives cleanup, then promote into `.cursor/skills/`.
4. Evaluate `broken-note`: failure is retained under `.arma/pstack/verify-drafts/` and is **not** promoted.
