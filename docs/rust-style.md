# Rust style and errors

Run `cargo fmt --all -- --check` before review. The workspace rustfmt file uses the pinned Rust 1.89 formatter and edition 2024 style.

Every crate inherits the workspace lint policy. Unsafe Rust is forbidden. Ignored must-use values, debug macros, unfinished TODO macros, and unimplemented macros fail CI. Clippy's general lint group is enabled at warning level, and CI promotes warnings to errors with `-D warnings`. Add narrow lint allowances only beside code that explains why the exception is necessary.

Use the error types owned by each crate for failures callers can handle. Propagate errors with context at crate and process boundaries. Keep panic and expect for violated internal invariants or build-time prerequisites, not ordinary user input, provider responses, or I/O failures. CLI output should state the failed operation and a practical recovery step without exposing credentials.
