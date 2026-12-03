//! Provider adapter contracts and native and direct inference transports.

pub mod adapter;
#[cfg(feature = "antigravity")]
pub mod antigravity;
#[cfg(feature = "codex")]
pub mod codex;
pub mod conformance;
pub mod event;
pub mod failure;
pub mod fake;
#[cfg(feature = "opencode")]
pub mod opencode;
#[cfg(feature = "openrouter")]
pub mod openrouter;
pub mod registry;
pub mod transport;

#[cfg(any(
    feature = "antigravity",
    feature = "codex",
    feature = "opencode",
    feature = "openrouter"
))]
mod catalog;
