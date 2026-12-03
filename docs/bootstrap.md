# Developer bootstrap

On macOS or Linux, install rustup if needed and make it available to your shell. [Official installation instructions](https://rust-lang.org/tools/install/)

From the repository root, run:

```sh
./bootstrap.sh
```

The script installs Rust 1.89.0 with Cargo, rustfmt and Clippy, then checks the default workspace build with the lockfile. CI runs `just check` on macOS and Linux. Install `just`, Python 3 and `cargo-deny` to run the same checks locally. For everyday development, rustup reads `rust-toolchain.toml` to select the pinned compiler. Cargo uses the workspace's `rust-version` to report when a compiler is below the minimum.

A missing rustup installation produces setup instructions. If compilation reports a missing linker, install the Xcode Command Line Tools on macOS or your distribution's C compiler and linker packages on Linux.

The CLI forwards the optional `codex`, `opencode`, `antigravity` and `openrouter` features to the provider crate. The default feature set is empty. For example, check the OpenRouter feature with `cargo check --locked -p arma-cli --features openrouter`.
