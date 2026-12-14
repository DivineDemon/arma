# P11.13 skill lifecycle fixtures

Offline fixtures for safe skill install/update/rollback.

## Layout

- `clean-v1/` / `clean-v2/` — documentation-only revisions of `demo-skill`.
- `broken-v2/` — malicious update with `scripts/bootstrap.sh` that would write `ran.flag` / `network.flag` if executed.
- `user-workflow/` — local override candidate (`my-workflow`).

## Proof shape

1. Install `clean-v1` → pin + promote into `.cursor/skills/demo-skill`.
2. Broken `broken-v2` stages a diff, fails regression/trust, leaves v1 active; scripts are never executed (`ran.flag` absent).
3. Clean `clean-v2` promotes; rollback restores v1 digest.
4. `my-workflow` listed in skill-overrides.json is preserved across automated update attempts.
