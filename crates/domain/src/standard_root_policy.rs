//! Initial limits for one standard root.
//!
//! Durations are seconds. Memory is bytes, with a MiB equal to 1024 × 1024.
//! The premium reserve is millionths of the quota window. Additional spend is
//! pico-USD. The optional quality floor is basis points of a weighted score.

/// Initial standard-root policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StandardRootPolicy {
    pub active_execution_secs: u64,
    pub max_concurrent_workers: u32,
    pub max_delegation_depth: u32,
    pub max_retries_per_work_unit: u32,
    pub max_provider_turns: u32,
    pub max_tool_calls: u32,
    pub max_cpu_secs: u64,
    pub max_peak_rss_bytes: u64,
    pub max_new_retained_bytes: u64,
    pub premium_reserve_millionths: u32,
    pub additional_spend_pico_usd_per_task: u64,
    pub additional_spend_pico_usd_per_day: u64,
    pub additional_spend_pico_usd_per_account: u64,
    pub trivial_sla_secs: u64,
    pub standard_sla_secs: u64,
    pub optional_quality_floor_bps: u16,
}

impl StandardRootPolicy {
    /// Initial values for a standard root.
    pub const INITIAL: Self = Self {
        active_execution_secs: 30 * 60,
        max_concurrent_workers: 4,
        max_delegation_depth: 3,
        max_retries_per_work_unit: 2,
        max_provider_turns: 32,
        max_tool_calls: 256,
        max_cpu_secs: 15 * 60,
        max_peak_rss_bytes: 512 * 1024 * 1024,
        max_new_retained_bytes: 256 * 1024 * 1024,
        premium_reserve_millionths: 200_000,
        additional_spend_pico_usd_per_task: 0,
        additional_spend_pico_usd_per_day: 0,
        additional_spend_pico_usd_per_account: 0,
        trivial_sla_secs: 2 * 60,
        standard_sla_secs: 30 * 60,
        optional_quality_floor_bps: 9_500,
    };

    /// Return the initial standard-root policy.
    pub const fn initial() -> Self {
        Self::INITIAL
    }
}
