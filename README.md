# Arma

Arma is a local-first Rust harness for coordinating engineering work across model providers. The current CLI exposes state maintenance commands for backup, verification, restore, and migration dry runs. The [implementation plan](IMPLEMENTATION_PLAN.md) tracks the remaining work and provider verification gates.

## Development

Run `./bootstrap.sh` to install the pinned Rust toolchain and check the workspace. Run `just check` for the full offline suite after fetching the locked dependencies. See the [bootstrap guide](docs/bootstrap.md) for developer prerequisites and provider feature flags.

- [Architecture and crate responsibilities](IMPLEMENTATION_PLAN.md#2-architecture-baseline-change-only-through-an-evidence-backed-adr)
- [Provider capabilities and smoke tests](docs/provider-capabilities.md)
- [Trust boundaries](docs/threat-model.md)
