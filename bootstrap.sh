#!/bin/sh
set -eu

if ! command -v rustup >/dev/null 2>&1; then
    printf '%s\n' 'rustup is required. Install it from https://rust-lang.org/tools/install/ and source "$HOME/.cargo/env".' >&2
    exit 1
fi

cd "$(dirname "$0")"
channel=$(sed -n 's/^channel = "\([^"]*\)"$/\1/p' rust-toolchain.toml)
if [ -z "$channel" ]; then
    printf '%s\n' 'Could not read toolchain channel from rust-toolchain.toml.' >&2
    exit 1
fi

if [ "$(uname -s)" = "Darwin" ]; then
    export CARGO_INCREMENTAL=0
    export CARGO_PROFILE_DEV_SPLIT_DEBUGINFO=off
    export CARGO_PROFILE_TEST_SPLIT_DEBUGINFO=off
fi

rustup toolchain install "$channel" --no-update --no-self-update --profile minimal --component rustfmt --component clippy --component rust-analyzer
rustup run "$channel" cargo check --workspace --all-targets --all-features --locked
