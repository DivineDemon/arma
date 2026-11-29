#!/bin/sh
set -eu

if ! command -v rustup >/dev/null 2>&1; then
    printf '%s\n' 'rustup is required. Install it from https://rust-lang.org/tools/install/ and source "$HOME/.cargo/env".' >&2
    exit 1
fi

cd "$(dirname "$0")"
rustup toolchain install 1.89.0 --no-update --no-self-update --profile minimal --component rustfmt --component clippy
rustup run 1.89.0 cargo check --workspace --locked
