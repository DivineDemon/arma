//! P19.16: read coalescing, reauthorization, and memoization.

use std::collections::BTreeSet;
use std::num::NonZeroU32;

use arma_domain::read_coalescing::*;
use arma_domain::{MemoryScope, RootTaskId, SchemaVersion};
use proptest::prelude::*;

fn base_call(id: &str) -> ReadCall {
    ReadCall {
        id: id.to_string(),
        caller: CallerIdentity {
            id: format!("caller-{id}"),
            identity_uncertain: false,
        },
        scope: MemoryScope::Project,
        tool_id: "tool:read".into(),
        tool_version: "1".into(),
        args_digest: "args-1".into(),
        snapshot_digest: "snap-1".into(),
        environment_digest: "env-1".into(),
        grant_id: "g1".into(),
        authorized: true,
        evidence_policy_digest: "policy-1".into(),
        pure: true,
        read_only: true,
        requires_fresh_verification: false,
        volatile_input: false,
        cancelled: false,
        sequence: 1,
        result: ReadResult {
            payload: "payload-1".into(),
        },
    }
}

fn call(id: &str, sequence: u64) -> ReadCall {
    let mut call = base_call(id);
    call.sequence = sequence;
    call
}

fn set(id: &str, sequence: u64, mutate: impl FnOnce(&mut ReadCall)) -> ReadCall {
    let mut call = call(id, sequence);
    mutate(&mut call);
    call
}

fn grant(id: &str, authorized: bool) -> Grant {
    Grant {
        id: id.to_string(),
        scope: MemoryScope::Project,
        authorized,
        sequence: 1,
    }
}

fn memo(id: &str, key: ReadKey, sequence: u64, expires_at: u64) -> MemoEntry {
    MemoEntry {
        id: id.to_string(),
        key,
        result: ReadResult {
            payload: "payload-1".into(),
        },
        sequence,
        expires_at,
    }
}

fn task_scope() -> MemoryScope {
    let task = RootTaskId::generate();
    MemoryScope::Task { task }
}

fn request(
    calls: Vec<ReadCall>,
    memos: Vec<MemoEntry>,
    grants: Vec<Grant>,
) -> ReadCoalescingRequest {
    ReadCoalescingRequest {
        schema_version: SchemaVersion::V1,
        calls,
        memos,
        grants,
    }
}

fn delivery_of<'a>(report: &'a ReadCoalescingReport, call_id: &str) -> &'a ReadDelivery {
    report
        .deliveries
        .iter()
        .find(|delivery| delivery.call_id == call_id)
        .unwrap()
}

fn reuse_of<'a>(report: &'a ReadCoalescingReport, call_id: &str) -> &'a ReadReuse {
    report
        .reuse
        .iter()
        .find(|reuse| reuse.call_id == call_id)
        .unwrap()
}

#[test]
fn identical_authorized_pure_reads_coalesce_into_one_underlying_read() {
    let calls = vec![call("c1", 1), call("c2", 2), call("c3", 3)];
    let report = coalesce_reads(&request(calls, Vec::new(), vec![grant("g1", true)])).unwrap();
    assert_eq!(report.underlying_reads.len(), 1);
    let read = &report.underlying_reads[0];
    assert_eq!(
        read.call_ids,
        vec!["c1".to_string(), "c2".to_string(), "c3".to_string()]
    );
    assert_eq!(read.result.payload, "payload-1");
    assert_eq!(report.deliveries.len(), 3);
    for delivery in &report.deliveries {
        assert_eq!(delivery.status, DeliveryStatus::Delivered);
        match &delivery.source {
            Some(DeliverySource::UnderlyingRead { id }) => assert_eq!(id, "read-1"),
            other => panic!("expected an underlying read source, got {other:?}"),
        }
    }
    // The coalesced pure read is memoized within scope.
    assert_eq!(report.memo_entries.len(), 1);
    assert_eq!(report.memo_entries[0].sequence, 1);
    assert_eq!(report.memo_entries[0].expires_at, 3);
    // No memo existed when these calls were processed.
    for reuse in &report.reuse {
        assert_eq!(reuse.outcome, ReuseOutcome::Missed);
        assert_eq!(reuse.reason, Some(ReuseReason::KeyMismatch));
    }
}

fn splits_underlying_read(name: &str, mutate: impl FnOnce(&mut ReadCall)) {
    let c1 = call("c1", 1);
    let c2 = set("c2", 2, mutate);
    let report =
        coalesce_reads(&request(vec![c1, c2], Vec::new(), vec![grant("g1", true)])).unwrap();
    assert_eq!(
        report.underlying_reads.len(),
        2,
        "binding change {name} must split the underlying reads"
    );
}

#[test]
fn each_binding_difference_splits_underlying_reads() {
    splits_underlying_read("args", |c| c.args_digest = "args-2".into());
    splits_underlying_read("tool_version", |c| c.tool_version = "2".into());
    splits_underlying_read("snapshot", |c| c.snapshot_digest = "snap-2".into());
    splits_underlying_read("environment", |c| c.environment_digest = "env-2".into());
    splits_underlying_read("evidence_policy", |c| {
        c.evidence_policy_digest = "policy-2".into()
    });
}

#[test]
fn grant_scope_and_request_time_binding_changes_are_denied_without_execution() {
    // A changed grant id leaves the call without a grant.
    let c1 = call("c1", 1);
    let c2 = set("c2", 2, |c| c.grant_id = "g2".into());
    let report =
        coalesce_reads(&request(vec![c1, c2], Vec::new(), vec![grant("g1", true)])).unwrap();
    assert_eq!(report.underlying_reads.len(), 1);
    assert_eq!(report.underlying_reads[0].call_ids, vec!["c1".to_string()]);
    let d2 = delivery_of(&report, "c2");
    assert_eq!(d2.status, DeliveryStatus::Denied);
    assert_eq!(d2.reason, Some(DeliveryReason::Unauthorized));

    // A scope change leaves the call outside the grant scope.
    let c1 = call("c1", 1);
    let c2 = set("c2", 2, |c| c.scope = task_scope());
    let report =
        coalesce_reads(&request(vec![c1, c2], Vec::new(), vec![grant("g1", true)])).unwrap();
    assert_eq!(report.underlying_reads.len(), 1);
    let d2 = delivery_of(&report, "c2");
    assert_eq!(d2.status, DeliveryStatus::Denied);
    assert_eq!(d2.reason, Some(DeliveryReason::Unauthorized));

    // A false request-time decision is denied even with a valid grant.
    let c1 = call("c1", 1);
    let c2 = set("c2", 2, |c| c.authorized = false);
    let report =
        coalesce_reads(&request(vec![c1, c2], Vec::new(), vec![grant("g1", true)])).unwrap();
    assert_eq!(report.underlying_reads.len(), 1);
    let d2 = delivery_of(&report, "c2");
    assert_eq!(d2.status, DeliveryStatus::Denied);
    assert_eq!(d2.reason, Some(DeliveryReason::Unauthorized));
}

#[test]
fn calls_with_same_key_but_different_results_do_not_coalesce() {
    let c1 = call("c1", 1);
    let c2 = set("c2", 2, |c| {
        c.result = ReadResult {
            payload: "payload-2".into(),
        }
    });
    let report =
        coalesce_reads(&request(vec![c1, c2], Vec::new(), vec![grant("g1", true)])).unwrap();
    assert_eq!(report.underlying_reads.len(), 2);
    let mut ids: Vec<&str> = report
        .underlying_reads
        .iter()
        .map(|read| read.call_ids[0].as_str())
        .collect();
    ids.sort();
    assert_eq!(ids, ["c1", "c2"]);
}

#[test]
fn write_and_mutable_reads_execute_independently() {
    let write = set("c1", 1, |c| {
        c.read_only = false;
        c.pure = false;
    });
    let mutable = set("c2", 1, |c| c.pure = false);
    let report = coalesce_reads(&request(
        vec![write, mutable],
        Vec::new(),
        vec![grant("g1", true)],
    ))
    .unwrap();
    assert_eq!(report.underlying_reads.len(), 2);
    assert_eq!(reuse_of(&report, "c1").reason, Some(ReuseReason::NotPure));
    assert_eq!(reuse_of(&report, "c2").reason, Some(ReuseReason::NotPure));
    for delivery in &report.deliveries {
        assert_eq!(delivery.status, DeliveryStatus::Delivered);
    }
}

#[test]
fn pure_flag_on_a_write_is_rejected() {
    let c = set("c1", 1, |c| c.read_only = false);
    let error = coalesce_reads(&request(vec![c], Vec::new(), Vec::new())).unwrap_err();
    assert_eq!(
        error,
        ReadCoalescingError::PureRequiresReadOnly("c1".into())
    );
}

#[test]
fn fresh_verification_volatile_input_and_uncertain_identity_calls_execute_independently() {
    let volatile = set("c1", 1, |c| c.volatile_input = true);
    let uncertain = set("c2", 2, |c| c.caller.identity_uncertain = true);
    let fresh = set("c3", 3, |c| c.requires_fresh_verification = true);
    let report = coalesce_reads(&request(
        vec![volatile, uncertain, fresh],
        Vec::new(),
        vec![grant("g1", true)],
    ))
    .unwrap();
    assert_eq!(report.underlying_reads.len(), 3);
    let reasons = report
        .reuse
        .iter()
        .map(|reuse| reuse.reason)
        .collect::<Vec<_>>();
    assert_eq!(
        reasons,
        vec![
            Some(ReuseReason::VolatileInput),
            Some(ReuseReason::UncertainIdentity),
            Some(ReuseReason::RequiresFreshVerification),
        ]
    );
}

#[test]
fn cancelled_call_is_denied_and_not_coalesced() {
    let c1 = set("c1", 1, |c| c.cancelled = true);
    let c2 = call("c2", 2);
    let report =
        coalesce_reads(&request(vec![c1, c2], Vec::new(), vec![grant("g1", true)])).unwrap();
    assert_eq!(report.underlying_reads.len(), 1);
    assert_eq!(report.underlying_reads[0].call_ids, vec!["c2".to_string()]);
    let d1 = delivery_of(&report, "c1");
    assert_eq!(d1.status, DeliveryStatus::Denied);
    assert_eq!(d1.reason, Some(DeliveryReason::Cancelled));
    let r1 = reuse_of(&report, "c1");
    assert_eq!(r1.outcome, ReuseOutcome::Missed);
    assert_eq!(r1.reason, Some(ReuseReason::Cancelled));
}

#[test]
fn revoked_caller_delivery_is_denied_without_execution() {
    let c1 = call("c1", 1);
    let c2 = call("c2", 2);
    let grants = vec![
        grant("g1", true),
        Grant {
            id: "g1".into(),
            scope: MemoryScope::Project,
            authorized: false,
            sequence: 2,
        },
    ];
    let report = coalesce_reads(&request(vec![c1, c2], Vec::new(), grants)).unwrap();
    // The grant is revoked at delivery, so neither call executes.
    assert!(report.underlying_reads.is_empty());
    for delivery in &report.deliveries {
        assert_eq!(delivery.status, DeliveryStatus::Denied);
        assert_eq!(delivery.reason, Some(DeliveryReason::Revoked));
    }
    for reuse in &report.reuse {
        assert_eq!(reuse.outcome, ReuseOutcome::Missed);
        assert_eq!(reuse.reason, Some(ReuseReason::Revoked));
    }
}

#[test]
fn unaffected_caller_is_delivered_when_another_caller_is_revoked() {
    let c1 = call("c1", 1);
    let c2 = set("c2", 2, |c| c.grant_id = "g2".into());
    let grants = vec![
        Grant {
            id: "g1".into(),
            scope: MemoryScope::Project,
            authorized: false,
            sequence: 1,
        },
        grant("g2", true),
    ];
    let report = coalesce_reads(&request(vec![c1, c2], Vec::new(), grants)).unwrap();
    // Only the caller with a valid grant executes.
    assert_eq!(report.underlying_reads.len(), 1);
    assert_eq!(report.underlying_reads[0].call_ids, vec!["c2".to_string()]);
    let d1 = delivery_of(&report, "c1");
    assert_eq!(d1.status, DeliveryStatus::Denied);
    assert_eq!(d1.reason, Some(DeliveryReason::Revoked));
    let d2 = delivery_of(&report, "c2");
    assert_eq!(d2.status, DeliveryStatus::Delivered);
    assert!(matches!(
        d2.source,
        Some(DeliverySource::UnderlyingRead { .. })
    ));
}

#[test]
fn missing_grant_at_delivery_denies_delivery() {
    let c1 = call("c1", 1);
    let report = coalesce_reads(&request(vec![c1], Vec::new(), Vec::new())).unwrap();
    // Without a grant the call is denied and never executes.
    assert!(report.underlying_reads.is_empty());
    let d = delivery_of(&report, "c1");
    assert_eq!(d.status, DeliveryStatus::Denied);
    assert_eq!(d.reason, Some(DeliveryReason::Unauthorized));
}

#[test]
fn memo_hit_within_scope() {
    let c1 = call("c1", 5);
    let memos = vec![memo("m1", ReadKey::from_call(&c1), 1, 10)];
    let report = coalesce_reads(&request(vec![c1], memos, vec![grant("g1", true)])).unwrap();
    assert!(report.underlying_reads.is_empty());
    let d = delivery_of(&report, "c1");
    assert_eq!(d.status, DeliveryStatus::Delivered);
    assert_eq!(
        d.source,
        Some(DeliverySource::MemoEntry { id: "m1".into() })
    );
    let r = reuse_of(&report, "c1");
    assert_eq!(r.outcome, ReuseOutcome::Reused);
    assert_eq!(r.reason, None);
}

#[test]
fn memo_miss_on_expiry() {
    let c1 = call("c1", 11);
    let memos = vec![memo("m1", ReadKey::from_call(&c1), 1, 10)];
    let report = coalesce_reads(&request(vec![c1], memos, vec![grant("g1", true)])).unwrap();
    assert_eq!(report.underlying_reads.len(), 1);
    let r = reuse_of(&report, "c1");
    assert_eq!(r.outcome, ReuseOutcome::Missed);
    assert_eq!(r.reason, Some(ReuseReason::Expired));
}

#[test]
fn memo_miss_on_snapshot_change() {
    let c1 = call("c1", 1);
    let c2 = set("c2", 5, |c| c.snapshot_digest = "snap-2".into());
    let memos = vec![memo("m1", ReadKey::from_call(&c1), 1, 100)];
    let report = coalesce_reads(&request(vec![c1, c2], memos, vec![grant("g1", true)])).unwrap();
    assert_eq!(report.underlying_reads.len(), 2);
    let r = reuse_of(&report, "c2");
    assert_eq!(r.outcome, ReuseOutcome::Missed);
    assert_eq!(r.reason, Some(ReuseReason::KeyMismatch));
}

#[test]
fn memo_miss_on_scope_change() {
    let c1 = call("c1", 1);
    let mut key = ReadKey::from_call(&c1);
    key.scope = task_scope();
    let memos = vec![memo("m1", key, 1, 100)];
    let report = coalesce_reads(&request(vec![c1], memos, vec![grant("g1", true)])).unwrap();
    assert_eq!(report.underlying_reads.len(), 1);
    let r = reuse_of(&report, "c1");
    assert_eq!(r.outcome, ReuseOutcome::Missed);
    assert_eq!(r.reason, Some(ReuseReason::ScopeMismatch));
}

#[test]
fn memo_miss_on_revocation() {
    let c1 = call("c1", 5);
    let memos = vec![memo("m1", ReadKey::from_call(&c1), 1, 100)];
    let report = coalesce_reads(&request(vec![c1], memos, vec![grant("g1", false)])).unwrap();
    // The delivery-time grant is revoked, so the call never executes.
    assert!(report.underlying_reads.is_empty());
    let r = reuse_of(&report, "c1");
    assert_eq!(r.outcome, ReuseOutcome::Missed);
    assert_eq!(r.reason, Some(ReuseReason::Revoked));
    let d = delivery_of(&report, "c1");
    assert_eq!(d.status, DeliveryStatus::Denied);
    assert_eq!(d.reason, Some(DeliveryReason::Revoked));
}

#[test]
fn memo_not_reused_for_non_pure_read_candidates() {
    let memo_call = call("seed", 1);
    let memos = vec![memo("m1", ReadKey::from_call(&memo_call), 1, 100)];
    let volatile = set("c1", 2, |c| c.volatile_input = true);
    let uncertain = set("c2", 3, |c| c.caller.identity_uncertain = true);
    let fresh = set("c3", 4, |c| c.requires_fresh_verification = true);
    let report = coalesce_reads(&request(
        vec![volatile, uncertain, fresh],
        memos,
        vec![grant("g1", true)],
    ))
    .unwrap();
    assert_eq!(report.underlying_reads.len(), 3);
    let reasons = report
        .reuse
        .iter()
        .map(|reuse| reuse.reason)
        .collect::<Vec<_>>();
    assert_eq!(
        reasons,
        vec![
            Some(ReuseReason::VolatileInput),
            Some(ReuseReason::UncertainIdentity),
            Some(ReuseReason::RequiresFreshVerification),
        ]
    );
}

#[test]
fn unsupported_schema_is_rejected() {
    let mut request = request(Vec::new(), Vec::new(), Vec::new());
    request.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    let error = coalesce_reads(&request).unwrap_err();
    assert_eq!(
        error,
        ReadCoalescingError::UnsupportedSchema(SchemaVersion::new(NonZeroU32::new(2).unwrap()))
    );
}

#[test]
fn duplicate_call_id_is_rejected() {
    let c1 = call("c1", 1);
    let c2 = call("c1", 2);
    let error = coalesce_reads(&request(vec![c1, c2], Vec::new(), Vec::new())).unwrap_err();
    assert_eq!(error, ReadCoalescingError::DuplicateCallId("c1".into()));
}

#[test]
fn blank_call_id_is_rejected() {
    let c = set("c1", 1, |c| c.id = " ".into());
    let error = coalesce_reads(&request(vec![c], Vec::new(), Vec::new())).unwrap_err();
    assert_eq!(error, ReadCoalescingError::BlankCallId(" ".into()));
}

#[test]
fn blank_digest_is_rejected() {
    let c = set("c1", 1, |c| c.args_digest = " ".into());
    let error = coalesce_reads(&request(vec![c], Vec::new(), Vec::new())).unwrap_err();
    assert_eq!(error, ReadCoalescingError::BlankArgsDigest(" ".into()));
}

#[test]
fn duplicate_memo_id_is_rejected() {
    let c1 = call("c1", 1);
    let key = ReadKey::from_call(&c1);
    let memos = vec![memo("m1", key.clone(), 1, 10), memo("m1", key, 1, 10)];
    let error = coalesce_reads(&request(Vec::new(), memos, Vec::new())).unwrap_err();
    assert_eq!(error, ReadCoalescingError::DuplicateMemoId("m1".into()));
}

#[test]
fn duplicate_memo_key_is_rejected() {
    let c1 = call("c1", 1);
    let key = ReadKey::from_call(&c1);
    let memos = vec![memo("m1", key.clone(), 1, 10), memo("m2", key, 1, 10)];
    let error = coalesce_reads(&request(Vec::new(), memos, Vec::new())).unwrap_err();
    assert_eq!(error, ReadCoalescingError::DuplicateMemoKey);
}

#[test]
fn memo_expiry_before_sequence_is_rejected() {
    let c1 = call("c1", 1);
    let memos = vec![memo("m1", ReadKey::from_call(&c1), 5, 3)];
    let error = coalesce_reads(&request(Vec::new(), memos, Vec::new())).unwrap_err();
    assert_eq!(
        error,
        ReadCoalescingError::MemoExpiryBeforeSequence("m1".into())
    );
}

#[test]
fn serde_rejects_unknown_fields() {
    let value = serde_json::json!({
        "schema_version": 1,
        "calls": [],
        "memos": [],
        "grants": [],
        "unexpected": true,
    });
    let error = serde_json::from_value::<ReadCoalescingRequest>(value)
        .expect_err("unknown field is rejected");
    assert!(error.to_string().contains("unexpected"));
    let request = request(vec![call("c1", 1)], Vec::new(), vec![grant("g1", true)]);
    let wire = serde_json::to_value(&request).unwrap();
    let mut edited = wire.clone();
    edited["calls"][0]["hidden"] = serde_json::json!("nope");
    assert!(serde_json::from_value::<ReadCoalescingRequest>(edited).is_err());
}

#[test]
fn serde_round_trip() {
    let c1 = call("c1", 1);
    let c2 = call("c2", 2);
    let memos = vec![memo("m1", ReadKey::from_call(&c1), 1, 10)];
    let request = request(vec![c1, c2], memos, vec![grant("g1", true)]);
    let wire = serde_json::to_value(&request).unwrap();
    let back: ReadCoalescingRequest = serde_json::from_value(wire).unwrap();
    assert_eq!(back, request);
    let report = coalesce_reads(&request).unwrap();
    let wire = serde_json::to_value(&report).unwrap();
    let back: ReadCoalescingReport = serde_json::from_value(wire).unwrap();
    assert_eq!(back, report);
}

#[test]
fn deterministic_ordering_regardless_of_input_order() {
    let ordered = request(
        vec![call("c1", 1), call("c2", 2), call("c3", 3)],
        Vec::new(),
        vec![grant("g1", true)],
    );
    let shuffled = request(
        vec![call("c3", 3), call("c1", 1), call("c2", 2)],
        Vec::new(),
        vec![grant("g1", true)],
    );
    let first = coalesce_reads(&ordered).unwrap();
    let second = coalesce_reads(&shuffled).unwrap();
    assert_eq!(first, second);
    assert_eq!(first.underlying_reads[0].id, "read-1");
}

#[test]
fn unauthorized_request_does_not_reuse_matching_memo_nor_deliver() {
    // S0.8: Seeding a memo with grant_authorized == false is rejected fail-closed.
    let seed = set("seed", 1, |c| c.authorized = false);
    let bad_memos = vec![memo("m1", ReadKey::from_call(&seed), 1, 100)];
    let c1 = set("c1", 5, |c| c.authorized = false);
    assert!(matches!(
        coalesce_reads(&request(vec![c1.clone()], bad_memos, vec![grant("g1", true)])),
        Err(ReadCoalescingError::UnauthorizedMemo(id)) if id == "m1"
    ));

    // Even with an authorized memo, an unauthorized request never reuses or delivers.
    let auth_seed = set("seed-ok", 1, |c| c.authorized = true);
    let memos = vec![memo("m-ok", ReadKey::from_call(&auth_seed), 1, 100)];
    let report = coalesce_reads(&request(vec![c1], memos, vec![grant("g1", true)])).unwrap();
    let r = reuse_of(&report, "c1");
    assert_eq!(r.outcome, ReuseOutcome::Missed);
    assert_eq!(r.reason, Some(ReuseReason::Unauthorized));
    let d = delivery_of(&report, "c1");
    assert_eq!(d.status, DeliveryStatus::Denied);
    assert_eq!(d.reason, Some(DeliveryReason::Unauthorized));
}

#[test]
fn conflicting_concurrent_pure_reads_are_never_memoized() {
    let c1 = set("c1", 1, |c| {
        c.result = ReadResult {
            payload: "value-a".into(),
        };
    });
    let c2 = set("c2", 2, |c| {
        c.result = ReadResult {
            payload: "value-b".into(),
        };
    });
    let c3 = set("c3", 3, |c| {
        c.result = ReadResult {
            payload: "value-a".into(),
        };
    });
    let report = coalesce_reads(&request(
        vec![c1, c2, c3],
        Vec::new(),
        vec![grant("g1", true)],
    ))
    .unwrap();
    assert!(
        report.memo_entries.is_empty(),
        "conflicting reads for the same key must never be memoized: {:?}",
        report.memo_entries
    );
    assert_eq!(report.underlying_reads.len(), 3);
}

#[test]
fn memo_reuse_requires_matching_result() {
    let c1 = call("c1", 5);
    let memos = vec![memo("m1", ReadKey::from_call(&c1), 1, 100)];
    // Same key and sequence bounds, but a different result payload.
    let c2 = set("c2", 6, |c| {
        c.result = ReadResult {
            payload: "payload-2".into(),
        }
    });
    let report = coalesce_reads(&request(vec![c2], memos, vec![grant("g1", true)])).unwrap();
    // The call does not reuse the memo: it executes independently.
    assert_eq!(report.underlying_reads.len(), 1);
    assert_eq!(report.underlying_reads[0].call_ids, vec!["c2".to_string()]);
    let r = reuse_of(&report, "c2");
    assert_eq!(r.outcome, ReuseOutcome::Missed);
    assert_eq!(r.reason, Some(ReuseReason::ResultMismatch));
    let d = delivery_of(&report, "c2");
    assert_eq!(d.status, DeliveryStatus::Delivered);
    assert!(matches!(
        d.source,
        Some(DeliverySource::UnderlyingRead { .. })
    ));
}

#[test]
fn delivery_of_call_not_authorized_at_request_time_is_denied() {
    let c1 = set("c1", 1, |c| c.authorized = false);
    // The current grant is valid, so the delivery-time grant lookup would
    // authorize the call, but the request-time decision does not.
    let report = coalesce_reads(&request(vec![c1], Vec::new(), vec![grant("g1", true)])).unwrap();
    let d = delivery_of(&report, "c1");
    assert_eq!(d.status, DeliveryStatus::Denied);
    assert_eq!(d.reason, Some(DeliveryReason::Unauthorized));
    let r = reuse_of(&report, "c1");
    assert_eq!(r.outcome, ReuseOutcome::Missed);
    assert_eq!(r.reason, Some(ReuseReason::Unauthorized));
}

#[test]
fn memo_sequence_below_memo_sequence_uses_lower_bound_reason() {
    let c1 = call("c1", 5);
    let memos = vec![memo("m1", ReadKey::from_call(&c1), 5, 100)];
    let c2 = call("c2", 1);
    let report = coalesce_reads(&request(vec![c2], memos, vec![grant("g1", true)])).unwrap();
    let r = reuse_of(&report, "c2");
    assert_eq!(r.outcome, ReuseOutcome::Missed);
    assert_eq!(r.reason, Some(ReuseReason::BeforeMemoSequence));
}

#[test]
fn duplicate_grant_id_and_sequence_tie_breaks_deterministically() {
    let c1 = call("c1", 1);
    let grants_a = vec![
        Grant {
            id: "g1".into(),
            scope: MemoryScope::Project,
            authorized: false,
            sequence: 1,
        },
        Grant {
            id: "g1".into(),
            scope: MemoryScope::Project,
            authorized: true,
            sequence: 1,
        },
    ];
    let grants_b = vec![
        Grant {
            id: "g1".into(),
            scope: MemoryScope::Project,
            authorized: true,
            sequence: 1,
        },
        Grant {
            id: "g1".into(),
            scope: MemoryScope::Project,
            authorized: false,
            sequence: 1,
        },
    ];
    let first = coalesce_reads(&request(vec![c1.clone()], Vec::new(), grants_a)).unwrap();
    let second = coalesce_reads(&request(vec![c1.clone()], Vec::new(), grants_b)).unwrap();
    assert_eq!(first, second);
    // Conflicting records at the same sequence fail closed: the grant is
    // unauthorized regardless of input order.
    assert!(first.underlying_reads.is_empty());
    let d = delivery_of(&first, "c1");
    assert_eq!(d.status, DeliveryStatus::Denied);
    assert_eq!(d.reason, Some(DeliveryReason::Unauthorized));
    let r = reuse_of(&first, "c1");
    assert_eq!(r.outcome, ReuseOutcome::Missed);
    assert_eq!(r.reason, Some(ReuseReason::Unauthorized));
}

#[test]
fn highest_grant_sequence_wins_regardless_of_input_order() {
    let c1 = call("c1", 1);
    let low = Grant {
        id: "g1".into(),
        scope: MemoryScope::Project,
        authorized: true,
        sequence: 1,
    };
    let high_revoked = Grant {
        id: "g1".into(),
        scope: MemoryScope::Project,
        authorized: false,
        sequence: 2,
    };
    // The highest sequence (authorized: false) wins, in either input order.
    for grants in [
        vec![low.clone(), high_revoked.clone()],
        vec![high_revoked, low.clone()],
    ] {
        let report = coalesce_reads(&request(vec![c1.clone()], Vec::new(), grants)).unwrap();
        let d = delivery_of(&report, "c1");
        assert_eq!(d.status, DeliveryStatus::Denied);
        assert_eq!(d.reason, Some(DeliveryReason::Revoked));
    }
    // The highest sequence (authorized: true) wins, in either input order.
    let high_authorized = Grant {
        id: "g1".into(),
        scope: MemoryScope::Project,
        authorized: true,
        sequence: 2,
    };
    for grants in [
        vec![low.clone(), high_authorized.clone()],
        vec![high_authorized, low],
    ] {
        let report = coalesce_reads(&request(vec![c1.clone()], Vec::new(), grants)).unwrap();
        let d = delivery_of(&report, "c1");
        assert_eq!(d.status, DeliveryStatus::Delivered);
        assert!(matches!(
            d.source,
            Some(DeliverySource::UnderlyingRead { .. })
        ));
    }
}
#[test]
fn zero_length_memo_window_is_rejected() {
    let c1 = call("c1", 1);
    let memos = vec![memo("m1", ReadKey::from_call(&c1), 5, 5)];
    let error = coalesce_reads(&request(Vec::new(), memos, Vec::new())).unwrap_err();
    assert_eq!(
        error,
        ReadCoalescingError::MemoExpiryBeforeSequence("m1".into())
    );
}

#[test]
fn generated_memo_ids_do_not_collide_with_request_memo_ids() {
    let c1 = call("c1", 1);
    let c2 = call("c2", 2);
    let mut seed = call("seed", 1);
    seed.args_digest = "args-seed".into();
    let seeded = ReadKey::from_call(&seed);
    let memos = vec![memo("memo-1", seeded, 1, 100)];
    let report = coalesce_reads(&request(vec![c1, c2], memos, vec![grant("g1", true)])).unwrap();
    // The generated memo id avoids the seeded "memo-1".
    assert!(report.memo_entries.iter().any(|memo| memo.id == "memo-1"));
    assert!(report.memo_entries.iter().any(|memo| memo.id == "memo-2"));
    let ids: Vec<&str> = report
        .memo_entries
        .iter()
        .map(|memo| memo.id.as_str())
        .collect();
    let mut sorted = ids.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(ids, sorted, "memo ids must be unique");
}

#[test]
fn memo_sequence_equal_to_memo_sequence_cannot_reuse() {
    let c1 = call("c1", 5);
    let memos = vec![memo("m1", ReadKey::from_call(&c1), 5, 100)];
    let c2 = call("c2", 5);
    let report = coalesce_reads(&request(vec![c2], memos, vec![grant("g1", true)])).unwrap();
    let r = reuse_of(&report, "c2");
    assert_eq!(r.outcome, ReuseOutcome::Missed);
    assert_eq!(r.reason, Some(ReuseReason::BeforeMemoSequence));
}

#[test]
fn memo_reuse_at_the_expiry_sequence_is_allowed() {
    let c1 = call("c1", 1);
    let memos = vec![memo("m1", ReadKey::from_call(&c1), 1, 10)];
    let c2 = call("c2", 10);
    let report = coalesce_reads(&request(vec![c2], memos, vec![grant("g1", true)])).unwrap();
    assert!(report.underlying_reads.is_empty());
    let d = delivery_of(&report, "c2");
    assert_eq!(d.status, DeliveryStatus::Delivered);
    assert_eq!(
        d.source,
        Some(DeliverySource::MemoEntry { id: "m1".into() })
    );
    let r = reuse_of(&report, "c2");
    assert_eq!(r.outcome, ReuseOutcome::Reused);
    assert_eq!(r.reason, None);
}

#[test]
fn grant_scope_mismatch_denies_delivery() {
    let c1 = call("c1", 1);
    let scoped = Grant {
        id: "g1".into(),
        scope: task_scope(),
        authorized: true,
        sequence: 1,
    };
    let report = coalesce_reads(&request(vec![c1], Vec::new(), vec![scoped])).unwrap();
    assert!(report.underlying_reads.is_empty());
    let d = delivery_of(&report, "c1");
    assert_eq!(d.status, DeliveryStatus::Denied);
    assert_eq!(d.reason, Some(DeliveryReason::Unauthorized));
}

#[test]
fn unauthorized_write_never_executes() {
    let write = set("w1", 1, |c| {
        c.read_only = false;
        c.pure = false;
        c.authorized = false;
    });
    let report =
        coalesce_reads(&request(vec![write], Vec::new(), vec![grant("g1", true)])).unwrap();
    assert!(report.underlying_reads.is_empty());
    let d = delivery_of(&report, "w1");
    assert_eq!(d.status, DeliveryStatus::Denied);
    assert_eq!(d.reason, Some(DeliveryReason::Unauthorized));
}

#[test]
fn cancelled_write_never_executes() {
    let write = set("w1", 1, |c| {
        c.read_only = false;
        c.pure = false;
        c.cancelled = true;
    });
    let report =
        coalesce_reads(&request(vec![write], Vec::new(), vec![grant("g1", true)])).unwrap();
    assert!(report.underlying_reads.is_empty());
    let d = delivery_of(&report, "w1");
    assert_eq!(d.status, DeliveryStatus::Denied);
    assert_eq!(d.reason, Some(DeliveryReason::Cancelled));
}

#[test]
fn write_never_coalesces_with_a_pure_read_sharing_the_key() {
    let write = set("w1", 1, |c| {
        c.read_only = false;
        c.pure = false;
    });
    let pure = call("c2", 2);
    let report = coalesce_reads(&request(
        vec![write, pure],
        Vec::new(),
        vec![grant("g1", true)],
    ))
    .unwrap();
    // The write executes independently of the pure read sharing the key.
    let mut ids: Vec<Vec<String>> = report
        .underlying_reads
        .iter()
        .map(|read| read.call_ids.clone())
        .collect();
    ids.sort();
    assert_eq!(ids, vec![vec!["c2".to_string()], vec!["w1".to_string()]]);
    // Only the pure read is memoized.
    assert_eq!(report.memo_entries.len(), 1);
}

// ---------------------------------------------------------------------------
// Gauntlet 1.14: grant resolution, memo windows, and id collision properties.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum EffectiveGrant {
    Authorized,
    Revoked,
    Unauthorized,
}

/// Independent declarative reference for resolve_grants + scope check.
fn reference_effective(grants: &[Grant], call_scope: &MemoryScope) -> EffectiveGrant {
    let Some(max_seq) = grants.iter().map(|g| g.sequence).max() else {
        return EffectiveGrant::Unauthorized;
    };
    let top: Vec<&Grant> = grants.iter().filter(|g| g.sequence == max_seq).collect();
    let first = top[0];
    let conflict = top
        .iter()
        .any(|g| g.scope != first.scope || g.authorized != first.authorized);
    if conflict || first.scope != *call_scope {
        EffectiveGrant::Unauthorized
    } else if first.authorized {
        EffectiveGrant::Authorized
    } else {
        EffectiveGrant::Revoked
    }
}

fn grant_with(sequence: u64, authorized: bool, scope: MemoryScope) -> Grant {
    Grant {
        id: "g1".into(),
        scope,
        authorized,
        sequence,
    }
}

#[test]
fn grant_conflict_table_fails_closed_in_every_order() {
    let project = MemoryScope::Project;
    let task = task_scope();
    let cases: Vec<Vec<Grant>> = vec![
        // Same sequence, authorization disagreement.
        vec![grant_with(5, true, project), grant_with(5, false, project)],
        // Same sequence, scope disagreement.
        vec![grant_with(5, true, project), grant_with(5, true, task)],
        // Three records where one same-sequence pair conflicts (majority
        // cannot outvote the ambiguity).
        vec![
            grant_with(9, true, project),
            grant_with(9, true, project),
            grant_with(9, false, project),
        ],
        // A lower-sequence conflict is superseded by a clean higher record.
        vec![
            grant_with(5, true, project),
            grant_with(5, false, project),
            grant_with(10, true, project),
        ],
        // A conflict at the top sequence is NOT cured by a higher... (none).
        vec![
            grant_with(10, true, project),
            grant_with(10, false, project),
            grant_with(7, true, project),
        ],
    ];

    for grants in cases {
        let expected = reference_effective(&grants, &MemoryScope::Project);
        for order in permutations(grants.clone()) {
            let c1 = call("c1", 1);
            let report = coalesce_reads(&request(vec![c1], Vec::new(), order.clone())).unwrap();
            let delivery = delivery_of(&report, "c1");
            match expected {
                EffectiveGrant::Authorized => {
                    assert_eq!(delivery.status, DeliveryStatus::Delivered);
                    assert_eq!(report.underlying_reads.len(), 1);
                }
                EffectiveGrant::Revoked => {
                    assert_eq!(delivery.status, DeliveryStatus::Denied);
                    assert_eq!(delivery.reason, Some(DeliveryReason::Revoked));
                    assert!(report.underlying_reads.is_empty());
                }
                EffectiveGrant::Unauthorized => {
                    assert_eq!(delivery.status, DeliveryStatus::Denied);
                    assert_eq!(delivery.reason, Some(DeliveryReason::Unauthorized));
                    assert!(report.underlying_reads.is_empty());
                }
            }
            // Order independence: reversing must yield the same report.
            let mut reversed = order.clone();
            reversed.reverse();
            let report_rev =
                coalesce_reads(&request(vec![call("c1", 1)], Vec::new(), reversed)).unwrap();
            assert_eq!(report, report_rev);
        }
    }
}

fn permutations<T: Clone>(items: Vec<T>) -> Vec<Vec<T>> {
    fn recurse<T: Clone>(mut rest: Vec<T>, current: Vec<T>, out: &mut Vec<Vec<T>>) {
        if rest.is_empty() {
            out.push(current);
            return;
        }
        for i in 0..rest.len() {
            let item = rest.remove(i);
            let mut next = current.clone();
            next.push(item.clone());
            recurse(rest.clone(), next, out);
            rest.insert(i, item);
        }
    }
    let mut out = Vec::new();
    recurse(items, Vec::new(), &mut out);
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(120))]

    #[test]
    fn random_grant_lists_match_reference_and_are_order_independent(
        records in proptest::collection::vec(
            (0u64..6, any::<bool>(), 0u8..3),
            1..7
        ),
    ) {
        let task = task_scope();
        let scope_for = |kind: u8| match kind {
            0 => MemoryScope::Project,
            1 => task,
            _ => task_scope(),
        };
        let grants: Vec<Grant> = records
            .iter()
            .map(|(seq, auth, kind)| grant_with(*seq, *auth, scope_for(*kind)))
            .collect();
        let expected = reference_effective(&grants, &MemoryScope::Project);

        let run = |gs: &[Grant]| {
            coalesce_reads(&request(vec![call("c1", 1)], Vec::new(), gs.to_vec())).unwrap()
        };
        let report = run(&grants);
        let delivery = delivery_of(&report, "c1");
        match expected {
            EffectiveGrant::Authorized => {
                prop_assert_eq!(delivery.status, DeliveryStatus::Delivered);
                prop_assert_eq!(report.underlying_reads.len(), 1);
            }
            EffectiveGrant::Revoked => {
                prop_assert_eq!(delivery.status, DeliveryStatus::Denied);
                prop_assert_eq!(delivery.reason, Some(DeliveryReason::Revoked));
                prop_assert!(report.underlying_reads.is_empty());
            }
            EffectiveGrant::Unauthorized => {
                prop_assert_eq!(delivery.status, DeliveryStatus::Denied);
                prop_assert_eq!(delivery.reason, Some(DeliveryReason::Unauthorized));
                prop_assert!(report.underlying_reads.is_empty());
            }
        }

        // Every permutation yields the identical report.
        for order in permutations(grants.clone()) {
            prop_assert_eq!(&run(&order), &report);
        }
    }
}

#[test]
fn memo_reuse_follows_the_strict_sequence_window_and_result() {
    // Memo window: sequence=10 (exclusive lower), expires_at=20 (inclusive).
    let memo_call = call("template", 1);
    let key = ReadKey::from_call(&memo_call);
    let window_memo = MemoEntry {
        id: "m-window".into(),
        key: key.clone(),
        result: ReadResult {
            payload: "payload-1".into(),
        },
        sequence: 10,
        expires_at: 20,
    };

    // (call sequence, same result?, expected reuse)
    let table = [
        (0u64, true, false),
        (10, true, false), // equal to lower bound: not strictly greater
        (11, true, true),
        (15, true, true),
        (20, true, true),   // inclusive expiry
        (21, true, false),  // past expiry
        (15, false, false), // in window but result mismatch
    ];
    for (seq, same_result, should_reuse) in table {
        let mut c = call("c1", seq);
        if !same_result {
            c.result = ReadResult {
                payload: "different".into(),
            };
        }
        let report = coalesce_reads(&request(
            vec![c],
            vec![window_memo.clone()],
            vec![grant("g1", true)],
        ))
        .unwrap();
        let reuse = reuse_of(&report, "c1");
        let delivery = delivery_of(&report, "c1");
        if should_reuse {
            assert_eq!(reuse.outcome, ReuseOutcome::Reused, "seq {seq}");
            assert_eq!(reuse.reason, None);
            assert_eq!(delivery.status, DeliveryStatus::Delivered);
            assert_eq!(
                delivery.source,
                Some(DeliverySource::MemoEntry {
                    id: "m-window".into()
                })
            );
            assert!(report.underlying_reads.is_empty());
        } else {
            assert_eq!(reuse.outcome, ReuseOutcome::Missed, "seq {seq}");
            assert_eq!(delivery.status, DeliveryStatus::Delivered);
            assert!(
                matches!(delivery.source, Some(DeliverySource::UnderlyingRead { .. })),
                "a miss must execute an underlying read at seq {seq}"
            );
            assert_eq!(report.underlying_reads.len(), 1);
        }
    }

    // Explicit reason classification at the boundaries.
    let before = coalesce_reads(&request(
        vec![call("c1", 10)],
        vec![window_memo.clone()],
        vec![grant("g1", true)],
    ))
    .unwrap();
    assert_eq!(
        reuse_of(&before, "c1").reason,
        Some(ReuseReason::BeforeMemoSequence)
    );
    let expired = coalesce_reads(&request(
        vec![call("c1", 21)],
        vec![window_memo.clone()],
        vec![grant("g1", true)],
    ))
    .unwrap();
    assert_eq!(reuse_of(&expired, "c1").reason, Some(ReuseReason::Expired));
    let mismatch_call = set("c1", 15, |c| {
        c.result = ReadResult {
            payload: "other".into(),
        }
    });
    let mismatch = coalesce_reads(&request(
        vec![mismatch_call],
        vec![window_memo],
        vec![grant("g1", true)],
    ))
    .unwrap();
    assert_eq!(
        reuse_of(&mismatch, "c1").reason,
        Some(ReuseReason::ResultMismatch)
    );
}

#[test]
fn zero_and_reversed_memo_windows_are_rejected() {
    for (sequence, expires_at) in [(5u64, 5u64), (5, 4), (0, 0), (100, 0)] {
        let c = call("c1", 1);
        let memo = MemoEntry {
            id: "m-bad".into(),
            key: ReadKey::from_call(&c),
            result: c.result.clone(),
            sequence,
            expires_at,
        };
        let error = coalesce_reads(&request(Vec::new(), vec![memo], Vec::new())).unwrap_err();
        assert!(
            matches!(error, ReadCoalescingError::MemoExpiryBeforeSequence(_)),
            "sequence={sequence} expires={expires_at}: {error:?}"
        );
    }
}

#[test]
fn generated_memo_ids_skip_a_dense_seed_of_memo_1_through_5() {
    // Five pre-existing memos with distinct keys occupying memo-1..memo-5.
    let mut seed_memos = Vec::new();
    for n in 1..=5u32 {
        let mut seed_call = call(&format!("seed-{n}"), u64::from(n));
        seed_call.args_digest = format!("seed-args-{n}");
        let key = ReadKey::from_call(&seed_call);
        seed_memos.push(memo(
            &format!("memo-{n}"),
            key,
            u64::from(n),
            u64::from(n) + 100,
        ));
    }

    // Seven authorized calls on seven distinct keys -> seven new execs/memos.
    let calls: Vec<ReadCall> = (1..=7u32)
        .map(|n| {
            set(&format!("c{n}"), u64::from(n), |c| {
                c.args_digest = format!("distinct-args-{n}");
            })
        })
        .collect();

    let report = coalesce_reads(&request(calls, seed_memos, vec![grant("g1", true)]))
        .expect("request valid");

    let ids: BTreeSet<&str> = report.memo_entries.iter().map(|m| m.id.as_str()).collect();
    for n in 1..=5 {
        assert!(ids.contains(format!("memo-{n}").as_str()));
    }
    for n in 6..=12 {
        assert!(
            ids.contains(format!("memo-{n}").as_str()),
            "expected generated memo-{n}; have {ids:?}"
        );
    }
    assert_eq!(ids.len(), 12, "exactly 5 seeded + 7 generated, all unique");

    // No duplicate ids in the ordered report either.
    let mut ordered: Vec<&str> = report.memo_entries.iter().map(|m| m.id.as_str()).collect();
    let before = ordered.len();
    ordered.sort_unstable();
    ordered.dedup();
    assert_eq!(ordered.len(), before);
}

// ---------------------------------------------------------------------------
// Gauntlet F-1: generated memo windows must always be non-empty and the
// report's memo table must round-trip as the next request's input.
// ---------------------------------------------------------------------------

fn assert_memos_valid_and_ids_unique(report: &ReadCoalescingReport) {
    let mut ids = BTreeSet::new();
    for memo in &report.memo_entries {
        assert!(
            memo.expires_at > memo.sequence,
            "memo {} has a zero/negative window: {}..={}",
            memo.id,
            memo.sequence,
            memo.expires_at
        );
        assert!(ids.insert(memo.id.clone()), "duplicate memo id {}", memo.id);
    }
}

#[test]
fn singleton_generated_memo_gets_a_one_sequence_forward_window() {
    let report = coalesce_reads(&request(
        vec![call("s1", 7)],
        Vec::new(),
        vec![grant("g1", true)],
    ))
    .unwrap();
    assert_eq!(report.memo_entries.len(), 1);
    let memo = &report.memo_entries[0];
    assert_eq!(memo.sequence, 7);
    // min == max == 7, so the clamp grants the minimum forward window (7, 8].
    assert_eq!(memo.expires_at, 8);
    assert!(memo.expires_at > memo.sequence);
}

#[test]
fn generated_memo_window_clamp_boundaries() {
    // Every sequence for which a greater representable sequence exists gets a
    // positive window, including the zero and near-u64 ceiling boundaries.
    for sequence in [0u64, 1, 2, u64::MAX - 1] {
        let report = coalesce_reads(&request(
            vec![call("b1", sequence)],
            Vec::new(),
            vec![grant("g1", true)],
        ))
        .unwrap();
        let memo = &report.memo_entries[0];
        assert_eq!(memo.sequence, sequence);
        assert_eq!(memo.expires_at, sequence.max(sequence.saturating_add(1)));
        assert!(memo.expires_at > sequence, "sequence {sequence}");
    }
}

#[test]
fn singleton_at_sequence_ceiling_is_not_memoized_with_an_invalid_window() {
    // At u64::MAX no greater expiry is representable. The generator must omit
    // the memo instead of emitting a zero-length entry the validator rejects.
    let report = coalesce_reads(&request(
        vec![call("ceil", u64::MAX)],
        Vec::new(),
        vec![grant("g1", true)],
    ))
    .unwrap();
    assert!(
        report.memo_entries.is_empty(),
        "no invalid ceiling memo: {:?}",
        report.memo_entries
    );
    // The authorized read itself still executes and is delivered.
    assert_eq!(report.underlying_reads.len(), 1);
    let delivery = delivery_of(&report, "ceil");
    assert_eq!(delivery.status, DeliveryStatus::Delivered);
}

#[test]
fn generated_memos_round_trip_through_feedback_requests_twice() {
    // One singleton group (one call) and one multi-call group (three calls)
    // on distinct keys, so the producer emits both window shapes.
    let singleton = set("s1", 5, |c| c.args_digest = "args-single".into());
    let multi: Vec<ReadCall> = [1u64, 2, 3]
        .into_iter()
        .enumerate()
        .map(|(index, sequence)| {
            set(&format!("m{index}"), sequence, |c| {
                c.args_digest = "args-multi".into()
            })
        })
        .collect();
    let mut calls = vec![singleton];
    calls.extend(multi);
    let grants = vec![grant("g1", true)];

    let producer = coalesce_reads(&request(calls.clone(), Vec::new(), grants.clone())).unwrap();
    assert_eq!(producer.memo_entries.len(), 2);
    assert_memos_valid_and_ids_unique(&producer);

    let singleton_memo = producer
        .memo_entries
        .iter()
        .find(|memo| memo.key.args_digest == "args-single")
        .expect("singleton memo");
    assert_eq!((singleton_memo.sequence, singleton_memo.expires_at), (5, 6));
    let multi_memo = producer
        .memo_entries
        .iter()
        .find(|memo| memo.key.args_digest == "args-multi")
        .expect("multi-call memo");
    assert_eq!((multi_memo.sequence, multi_memo.expires_at), (1, 3));

    // Feedback #1: the producer's own memo table is the next request's input.
    let feedback_one = coalesce_reads(&request(
        calls.clone(),
        producer.memo_entries.clone(),
        grants.clone(),
    ))
    .expect("first feedback round-trip must validate (no zero-TTL memo)");
    assert_memos_valid_and_ids_unique(&feedback_one);
    assert_eq!(feedback_one.deliveries.len(), calls.len());
    assert!(
        feedback_one
            .deliveries
            .iter()
            .all(|delivery| delivery.status == DeliveryStatus::Delivered),
        "all calls remain delivered on feedback"
    );

    // Feedback #2: idempotent validity when the resulting table is fed again.
    let feedback_two = coalesce_reads(&request(calls, feedback_one.memo_entries.clone(), grants))
        .expect("second feedback round-trip must also validate");
    assert_memos_valid_and_ids_unique(&feedback_two);
    assert_eq!(feedback_two.memo_entries.len(), 2);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(120))]

    /// For arbitrary call-sequence groups sharing a key, the generated memo
    /// keeps the observed lower bound and the clamped upper bound: it never
    /// shrinks the observed max and always has a positive window. Sequences are
    /// drawn below u64::MAX because no u64 window can extend past the type's
    /// ceiling (the validator's own `expires_at > sequence` has that same limit).
    #[test]
    fn generated_window_clamp_property(
        sequences in proptest::collection::vec(0u64..u64::MAX, 1..5),
    ) {
        let calls: Vec<ReadCall> = sequences
            .iter()
            .enumerate()
            .map(|(index, sequence)| call(&format!("p{index}"), *sequence))
            .collect();
        let min_seq = *sequences.iter().min().unwrap();
        let max_seq = *sequences.iter().max().unwrap();

        let report = coalesce_reads(&request(calls, Vec::new(), vec![grant("g1", true)]))
            .expect("arbitrary sequence group validates");
        prop_assert_eq!(report.memo_entries.len(), 1);
        let memo = &report.memo_entries[0];
        let expected_expiry = max_seq.max(min_seq.saturating_add(1));
        prop_assert_eq!(memo.sequence, min_seq);
        prop_assert_eq!(memo.expires_at, expected_expiry);
        prop_assert!(memo.expires_at > memo.sequence);
        prop_assert!(memo.expires_at >= max_seq);
    }
}
