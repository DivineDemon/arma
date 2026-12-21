//! P19.16: read coalescing, reauthorization, and memoization.

use std::num::NonZeroU32;

use arma_domain::read_coalescing::*;
use arma_domain::{MemoryScope, RootTaskId, SchemaVersion};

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
    splits_underlying_read("grant", |c| c.grant_id = "g2".into());
    splits_underlying_read("authorization", |c| c.authorized = false);
    splits_underlying_read("scope", |c| c.scope = task_scope());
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
fn revoked_caller_delivery_is_denied_while_underlying_read_still_runs() {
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
    assert_eq!(report.underlying_reads.len(), 1);
    assert_eq!(
        report.underlying_reads[0].call_ids,
        vec!["c1".to_string(), "c2".to_string()]
    );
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
    // Each caller still has its own underlying read, even though the
    // revoked caller's delivery is denied.
    assert_eq!(report.underlying_reads.len(), 2);
    assert_eq!(report.underlying_reads[0].call_ids, vec!["c1".to_string()]);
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
    assert_eq!(report.underlying_reads.len(), 1);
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
    assert_eq!(report.underlying_reads.len(), 1);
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
    // The memo is seeded from a call whose request-time decision was
    // unauthorized, so the memo key matches the later call.
    let seed = set("seed", 1, |c| c.authorized = false);
    let memos = vec![memo("m1", ReadKey::from_call(&seed), 1, 100)];
    // The later call has the same key but a false request-time decision.
    let c1 = set("c1", 5, |c| c.authorized = false);
    // The current grant is valid, so only the request-time decision can
    // keep the call from reusing the memo.
    let report = coalesce_reads(&request(vec![c1], memos, vec![grant("g1", true)])).unwrap();
    let r = reuse_of(&report, "c1");
    assert_eq!(r.outcome, ReuseOutcome::Missed);
    assert_eq!(r.reason, Some(ReuseReason::Unauthorized));
    let d = delivery_of(&report, "c1");
    assert_eq!(d.status, DeliveryStatus::Denied);
    assert_eq!(d.reason, Some(DeliveryReason::Unauthorized));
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
    // The lexicographically greater serialized grant (authorized: true)
    // wins the tie, so the call is delivered.
    let d = delivery_of(&first, "c1");
    assert_eq!(d.status, DeliveryStatus::Delivered);
}
