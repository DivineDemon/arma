set shell := ["sh", "-cu"]

msrv := "1.89.0"
cargo := "cargo +" + msrv
cargo_env := if os() == "macos" {
    "CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_SPLIT_DEBUGINFO=off CARGO_PROFILE_TEST_SPLIT_DEBUGINFO=off"
} else {
    ""
}
spike_manifest := "tests/spikes/dependencies/Cargo.toml"

# Install the pinned MSRV toolchain and check the locked workspace.
bootstrap:
    ./bootstrap.sh

# Run all deterministic offline checks used in CI.
check: fmt lint features test proofs deps licenses spike

fmt:
    {{cargo}} fmt --all -- --check

lint:
    {{cargo_env}} {{cargo}} clippy --workspace --all-targets --all-features --locked -- -D warnings

# Verify default-off and per-provider feature combinations compile cleanly.
features:
    {{cargo_env}} {{cargo}} check --workspace --no-default-features --all-targets --locked
    for feat in codex opencode antigravity openrouter; do \
        {{cargo_env}} {{cargo}} check -p arma-providers --no-default-features --features "$feat" --all-targets --locked; \
        {{cargo_env}} {{cargo}} check -p arma-cli --no-default-features --features "$feat" --all-targets --locked; \
    done
    {{cargo_env}} {{cargo}} check -p arma-engine --no-default-features --features openrouter --all-targets --locked

test:
    {{cargo_env}} {{cargo}} test --workspace --all-features --locked --no-fail-fast

tla:
    python3 -B scripts/run_tla.py

lean:
    python3 -B scripts/run_lean.py

proofs: tla lean
    python3 -B -m unittest discover -s tests -v
    python3 -B tests/benchmarks/foundation.py --sample

deps:
    {{cargo}} tree --workspace --all-features --locked --duplicates

licenses:
    {{cargo}} deny check licenses bans sources
    {{cargo}} deny --manifest-path {{spike_manifest}} --config deny.toml check licenses bans sources

# Check RustSec advisories for the workspace and dependency spike (requires network/index).
advisories:
    {{cargo}} deny check advisories
    {{cargo}} deny --manifest-path {{spike_manifest}} --config deny.toml check advisories

# Reproduce the isolated dependency spike on the workspace MSRV.
spike:
    {{cargo_env}} {{cargo}} test --locked --manifest-path {{spike_manifest}}
    {{cargo}} fmt --manifest-path {{spike_manifest}} -- --check
    {{cargo_env}} {{cargo}} clippy --locked --manifest-path {{spike_manifest}} --all-targets -- -D warnings

# Print one task contract and its phase gates.
task $id:
    @python3 -B roadmap/task.py "$id"
