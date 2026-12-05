set shell := ["sh", "-cu"]

# Install the pinned MSRV toolchain and check the locked workspace.
bootstrap:
    ./bootstrap.sh

# Run all deterministic checks used in CI.
check: fmt lint test proofs deps licenses

fmt:
    cargo +1.89.0 fmt --all -- --check

lint:
    cargo +1.89.0 clippy --workspace --all-targets --all-features --locked -- -D warnings

test:
    cargo +1.89.0 test --workspace --all-features --locked

proofs:
    python3 -B -m unittest discover -s tests -v
    python3 -B tests/benchmarks/foundation.py --sample

deps:
    cargo +1.89.0 tree --workspace --all-features --locked --duplicates

licenses:
    cargo +1.89.0 deny check licenses bans sources

# Reproduce the isolated dependency spike on the workspace MSRV.
spike:
    cargo +1.89.0 test --locked --manifest-path tests/spikes/dependencies/Cargo.toml
    cargo +1.89.0 fmt --manifest-path tests/spikes/dependencies/Cargo.toml -- --check
    cargo +1.89.0 clippy --locked --manifest-path tests/spikes/dependencies/Cargo.toml --all-targets -- -D warnings

# Print one task contract and its phase gates.
task $id:
    @python3 roadmap/task.py "$id"
