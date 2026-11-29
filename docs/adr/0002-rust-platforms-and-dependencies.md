# ADR 0002 — Rust baseline and initial dependencies

Accepted for P00.10 on 2026-11-29.

Use Rust **1.89.0** as the minimum supported Rust version (MSRV), edition 2024 and Cargo resolver 3. Both rusqlite 0.43.0 and UUID 1.29.3 declare Rust 1.89 as their floor. Supporting 1.88 would require older releases of both. Rust 1.100.1 was the current stable toolchain at the time of the spike and generated the lockfile against the declared 1.89 floor. The locked spike compiled and ran on 1.89.0 itself. Pin that minimum in P01 and verify dependency updates against it before changing the workspace lockfile. [Rust stable manifest](https://static.rust-lang.org/dist/channel-rust-stable.toml) · [Cargo resolver](https://doc.rust-lang.org/cargo/reference/resolver.html) · [rusqlite 0.43.0](https://crates.io/crates/rusqlite/0.43.0) · [UUID 1.29.3](https://crates.io/crates/uuid/1.29.3)

## Platforms

| Target | Role | P00.10 evidence |
|---|---|---|
| `aarch64-apple-darwin` | macOS Apple Silicon | Native build and four passing tests on macOS 26.7.4 with Apple Command Line Tools and Git 2.50.1. |
| `x86_64-apple-darwin` | macOS Intel | Locked dependency resolution only. Native build and runtime coverage pending. |
| `aarch64-unknown-linux-gnu`, `x86_64-unknown-linux-gnu` | Linux glibc | Locked dependency resolution for both. Native builds and runtime coverage pending. |
| `x86_64-pc-windows-msvc` | Future native Windows | Candidate only. Validate process-tree supervision via Job Objects, path and reparse-point confinement, worktree handling, Credential Manager and local IPC ACLs independently. |
| WSL2 | Future Windows-hosted Linux compatibility | Candidate only. Exercise the Linux build in WSL2 with repos and state on its Linux filesystem. Verify native provider availability and confinement there. |

Build prerequisites include Rust installed with official rustup, a target C toolchain for bundled SQLite and TLS code, and Git on PATH. The spike used CMake 4.4.4. Linux packages should include the system CA store for TLS verification. P01/P22 should exercise the target builds and establish actual OS and glibc floors. P03/P05/P06 own confinement and provider-specific proofs. [Official Rust installation](https://rust-lang.org/tools/install/) · [Rust target support](https://doc.rust-lang.org/rustc/platform-support.html)

## Crates and alternatives

The versions below are the current non-yanked stable candidates used in the isolated spike. Introduce them in the production workspace when their owning feature lands. [Standalone CLI and dependency policy](0001-standalone-rust-cli.md) · [Spike manifest](../../tests/spikes/dependencies/Cargo.toml)

| Function | Selected release and features | Comparison |
|---|---|---|
| Async runtime | Tokio 1.54.1, macros, runtime and process support | One Tokio runtime covers native subprocesses and reqwest. A blocking runtime would require separate supervision for concurrent streaming and child processes. |
| HTTP transport | Reqwest 0.13.5, defaults off, Rustls, JSON and streaming | Hyper would require additional client assembly. Reqwest's Rustls path provides platform trust verification and uses the AWS-LC build in this graph. Revisit TLS features if packaging or the C toolchain requires it. |
| State | rusqlite 0.43.0, bundled SQLite | Bundling makes FTS5 availability reproducible across system SQLite installations. The engine already plans a serialized writer, so run synchronous DB work away from the async executor. SQLx 0.9.1 offers async pooling, has a Rust 1.94 floor, and adds machinery the initial single-writer design does not use. |
| CLI and wire types | Clap 4.6.10 derive, Serde 1.0.229 derive, serde_json 1.0.154 | Derive-based parsing and typed serialization cover CLI args, subprocess frames and records. Hand parsing would duplicate validation across entry points. |
| IDs and content digests | UUID 1.29.3 v4 and Serde, SHA-2 0.11.2 | Use UUIDs for opaque stable IDs and separate journal sequence numbers for ordering. ULIDs put time ordering into IDs, which the journal already provides. SHA-256 supports independent verification with standard system tools. |
| Errors, diagnostics and traversal | thiserror 2.0.21, tracing 0.1.44, ignore 0.4.35 | Keep typed errors at core boundaries and structured events at diagnostic boundaries. The ignore walker handles repository ignore rules. Runtime path authorization remains independent of traversal filtering. |
| Test-only | proptest 1.12.0, tempfile 3.27.0, wiremock 0.6.5 | Exercise round trips, disposable state and loopback responses without provider credentials. |

Select specialist crates for keyrings, MCP, process containment and time handling in their owning tasks when the OS or protocol requirements are available. Use Cargo's lockfile and feature graph to review the footprint of each addition. [SQLx 0.9.1 manifest](https://docs.rs/crate/sqlx/0.9.1/source/Cargo.toml) · [Reqwest features](https://docs.rs/crate/reqwest/0.13.5/features)

## License review

Audited the 241 third-party packages in locked Cargo metadata, including target-specific and development entries. Every package declares a license expression. The spike uses the GPL-3.0-only baseline and the repository license is preserved. Choose permissive branches for packages with alternatives, including MIT for ignore, walkdir and r-efi. The last also offers LGPL-2.1-or-later as an alternative. Legacy slash-separated expressions in this graph identify dual-license alternatives. Preserve license texts, attributions and notices for distributed material. [Repository license](../../LICENSE) · [GNU license compatibility list](https://www.gnu.org/licenses/license-list.html)

- Most entries offer MIT or Apache-2.0. Some packages require Unicode-3.0 notices or have additional permissive alternatives such as BSD-3-Clause, ISC, Zlib, MIT-0, CC0 and Unlicense. Retain required notices for Unicode data and code.
- Bundled SQLite is public domain. Its Rust binding and build wrapper carry MIT. Review the selected amalgamation and preserve the binding notices. [SQLite copyright](https://sqlite.org/copyright.html)
- The TLS graph includes composite expressions for aws-lc-rs, aws-lc-sys and ring. Inspected the packaged license files, including AWS-LC's bundled third-party license and ring's BoringSSL and other notices. Include the applicable texts for linked components. The lockfile also includes the CDLA-Permissive-2.0 certificate data in webpki-root-certs. Account for it when packaging a target that includes it.

P01.12 should automate dependency and license checks on the production lockfile. P22 owns review of the release artifacts and bundled notices. Spike metadata gives the exact name, version and declaration for each package.

## Reproduce

From the repository root with Rust 1.89.0, rustfmt and Clippy installed, run:

```sh
manifest=tests/spikes/dependencies/Cargo.toml
cargo +1.89.0 test --locked --manifest-path "$manifest"
cargo +1.89.0 fmt --manifest-path "$manifest" -- --check
cargo +1.89.0 clippy --locked --manifest-path "$manifest" --all-targets -- -D warnings
cargo +1.89.0 metadata --locked --manifest-path "$manifest" --format-version 1 \
  | jq -r '.packages[] | select(.source != null) | [.name, .version, .license] | @tsv'
```

Four tests cover typed CLI/JSON, ID and hash generation, ignore rules, bundled SQLite WAL/FTS5 and rollback, subprocess launch, and a loopback streaming HTTP response. The HTTP case constructs the Rustls-enabled client and uses cleartext loopback. HTTPS handshake and provider behavior remain for adapter proofs. Repeat metadata with `--filter-platform <triple>` for the four target graphs. Examined build outputs only on native Apple Silicon.
