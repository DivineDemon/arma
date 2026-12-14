# arma

`arma` is a local-first Rust harness for coordinating engineering work across model providers. The current CLI exposes state maintenance commands for backup, verification, restore, and migration dry runs. Use `arma catalog <snapshot>` to inspect a saved catalog, or add `--json` for machine-readable output. The [implementation plan](IMPLEMENTATION_PLAN.md) tracks the remaining work and provider verification gates.

Use `arma audit <state-dir> <project-id> handoff <root-task-id>` to inspect retained handoffs, `event <event-id>` to inspect an exact journal event, or `evidence <sha256-hex>` to retrieve verified artifact bytes on stdout. Audit lookups are scoped to the selected project database. Handoff and event output includes archived evidence references and verified content. Evidence output can be redirected directly to a file without text conversion. For example, `arma audit "$XDG_STATE_HOME/arma" "$PROJECT_ID" evidence "$SHA256" > evidence.bin`.

## Project context exports

Run `arma project export <state-dir> <project-id> <workspace>` from a checkout to refresh `ARMA_PROJECT.md`, `AGENTS.md`, and `.agents/skills/arma-project/SKILL.md`. Pass the registered project's workspace root and add `--watch` to refresh once per second while the command is running. The summary uses active project memory and preserves files with user changes. The two compatibility files point to the summary.

## Development

Install rustup, Git and a C toolchain on macOS or Linux. Run `./bootstrap.sh` to check the workspace. After fetching dependencies, `just check` runs the CI suite with Python 3.11+ and cargo-deny. Provider features are listed in the [CLI manifest](crates/cli/Cargo.toml).

- [Phase contracts and verification criteria](roadmap/)
- [Provider interfaces and smoke tests](docs/provider-capabilities.md)
- [Trust boundaries](docs/threat-model.md)
