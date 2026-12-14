//! Task scheduling, execution strategies, verification, and learning.

pub mod acceptance;
pub mod autonomy;
pub mod completion;
pub mod context;
pub mod context_recovery;
#[cfg(feature = "openrouter")]
pub mod curator;
#[cfg(feature = "openrouter")]
pub mod direct;
pub mod exhaustion;
pub mod graph;
pub mod iterative;
pub mod native_session;
pub mod plan;
pub mod quota_refresh;
pub mod recovery;
pub mod requirements;
pub mod role_invoke;
pub mod rollover;
pub mod route_switch;
pub mod scheduler;
pub mod solo;
pub mod turn;
