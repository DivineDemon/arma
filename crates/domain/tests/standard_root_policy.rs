use arma_domain::StandardRootPolicy;

#[test]
fn initial_standard_root_policy_is_fixed() {
    let policy = StandardRootPolicy::initial();
    assert_eq!(policy, StandardRootPolicy::INITIAL);
    assert_eq!(policy.active_execution_secs, 1_800);
    assert_eq!(policy.max_concurrent_workers, 4);
    assert_eq!(policy.max_delegation_depth, 3);
    assert_eq!(policy.max_retries_per_work_unit, 2);
    assert_eq!(policy.max_provider_turns, 32);
    assert_eq!(policy.max_tool_calls, 256);
    assert_eq!(policy.max_cpu_secs, 900);
    assert_eq!(policy.max_peak_rss_bytes, 536_870_912);
    assert_eq!(policy.max_new_retained_bytes, 268_435_456);
    assert_eq!(policy.premium_reserve_millionths, 200_000);
    assert_eq!(policy.additional_spend_pico_usd_per_task, 0);
    assert_eq!(policy.additional_spend_pico_usd_per_day, 0);
    assert_eq!(policy.additional_spend_pico_usd_per_account, 0);
    assert_eq!(policy.trivial_sla_secs, 120);
    assert_eq!(policy.standard_sla_secs, 1_800);
    assert_eq!(policy.optional_quality_floor_bps, 9_500);
}
