# arma

`arma` is a local-first Rust harness for coordinating engineering work across model providers. The current CLI exposes state maintenance commands for backup, verification, restore, and migration dry runs. Use `arma catalog <snapshot>` to inspect a saved catalog, or add `--json` for machine-readable output. The [implementation plan](IMPLEMENTATION_PLAN.md) tracks the remaining work and provider verification gates.

## Development

Install rustup, Git and a C toolchain on macOS or Linux. Run `./bootstrap.sh` to check the workspace. After fetching dependencies, `just check` runs the CI suite with Python 3.11+ and cargo-deny. Provider features are listed in the [CLI manifest](crates/cli/Cargo.toml).

- [Phase contracts and verification criteria](roadmap/)
- [Provider interfaces and smoke tests](docs/provider-capabilities.md)
- [Trust boundaries](docs/threat-model.md)
