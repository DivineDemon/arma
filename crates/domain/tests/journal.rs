use std::num::{NonZeroU32, NonZeroU64};

use arma_domain::{
    AcceptanceCriterionId, ArtifactRef, AttemptId, CorrelationId, DecisionId, DecisionRecord,
    EvaluationCase, EvaluationCaseId, EventAdmissionError, EventId, EventIndex, EventPayload,
    EventSequence, EventStreamId, EvidenceSource, IdempotencyKey, Provenance, RootTaskId, RunEvent,
    SchemaVersion, Sha256Digest, TaskState, UtcTimestamp, VerificationId, VerificationResult,
    VerificationVerdict,
};

fn event(root_task_id: RootTaskId, position: u64) -> RunEvent {
    RunEvent {
        schema_version: SchemaVersion::V1,
        id: EventId::generate(),
        stream_id: EventStreamId::RootTask(root_task_id),
        sequence: EventSequence::new(NonZeroU64::new(position).unwrap()),
        idempotency_key: IdempotencyKey::generate(),
        correlation_id: CorrelationId::generate(),
        occurred_at: UtcTimestamp::from_unix_millis(1_700_000_000_000),
        payload: EventPayload::RootTaskState {
            state: TaskState::Completed,
        },
    }
}

#[test]
fn versioned_events_round_trip_with_evidence_links() {
    let root_task_id = RootTaskId::generate();
    let prototype = event(root_task_id, 1);
    let artifact = ArtifactRef {
        digest: Sha256Digest([42; 32]),
        byte_length: 42,
        media_type: "text/plain".into(),
        provenance: Provenance {
            source: EvidenceSource::LocallyMeasured,
            method: "fixture runner".into(),
            observed_at: prototype.occurred_at,
        },
    };
    let payloads = [
        EventPayload::DecisionRecorded(DecisionRecord {
            id: DecisionId::generate(),
            root_task_id,
            conclusion: "Use the recorded fixture".into(),
            rationale: "It is reproducible".into(),
            alternatives: vec!["Use live input".into()],
            uncertainty: None,
            evidence: vec![artifact.clone()],
            supersedes: Some(DecisionId::generate()),
        }),
        EventPayload::EvaluationCaseRecorded(EvaluationCase {
            id: EvaluationCaseId::generate(),
            description: "Evaluate the fixture".into(),
            input: artifact.clone(),
            expected_verdict: VerificationVerdict::Passed,
        }),
        EventPayload::VerificationRecorded(VerificationResult {
            id: VerificationId::generate(),
            root_task_id,
            criterion_id: AcceptanceCriterionId::generate(),
            verifier_attempt_id: AttemptId::generate(),
            workspace_snapshot: Sha256Digest([7; 32]),
            verdict: VerificationVerdict::Inconclusive,
            evidence: vec![artifact],
        }),
    ];

    for (payload, kind) in payloads.into_iter().zip([
        "decision_recorded",
        "evaluation_case_recorded",
        "verification_recorded",
    ]) {
        let original = RunEvent {
            payload,
            ..prototype.clone()
        };
        let mut wire = serde_json::to_value(&original).unwrap();
        assert_eq!(wire["schema_version"], 1);
        assert_eq!(wire["sequence"], 1);
        assert_eq!(wire["payload"]["kind"], kind);
        assert_eq!(
            serde_json::from_value::<RunEvent>(wire.clone()).unwrap(),
            original
        );
        wire.as_object_mut().unwrap().remove("schema_version");
        assert!(serde_json::from_value::<RunEvent>(wire).is_err());
    }
    assert!(serde_json::from_str::<EventSequence>("0").is_err());
    assert!(serde_json::from_str::<Sha256Digest>("[1,2,3]").is_err());
}

#[test]
fn admissions_reject_duplicates_and_non_increasing_sequences() {
    use EventAdmissionError::*;

    let root = RootTaskId::generate();
    let first = event(root, 2);
    let mut index = EventIndex::default();
    index.admit(&first).unwrap();
    assert_eq!(index.admit(&first), Err(DuplicateEvent(first.id)));

    let mut next = event(root, 3);
    let new_key = next.idempotency_key;
    let new_sequence = next.sequence;
    next.idempotency_key = first.idempotency_key;
    assert_eq!(
        index.admit(&next),
        Err(DuplicateIdempotencyKey(first.idempotency_key))
    );

    next.idempotency_key = new_key;
    next.sequence = EventSequence::FIRST;
    assert_eq!(
        index.admit(&next),
        Err(NonIncreasingSequence {
            last: first.sequence,
            attempted: EventSequence::FIRST,
        })
    );
    next.sequence = new_sequence;
    index.admit(&next).unwrap();

    let mut separate_stream = event(RootTaskId::generate(), 1);
    separate_stream.idempotency_key = first.idempotency_key;
    index.admit(&separate_stream).unwrap();
}

#[test]
fn unsupported_versions_and_misrouted_payloads_are_rejected_before_admission() {
    let mut event = event(RootTaskId::generate(), 1);
    let mut index = EventIndex::default();
    let future_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    event.schema_version = future_version;
    assert_eq!(
        index.admit(&event),
        Err(EventAdmissionError::UnsupportedSchema(future_version))
    );

    event.schema_version = SchemaVersion::V1;
    let stream = event.stream_id;
    event.stream_id = EventStreamId::Project(arma_domain::ProjectId::generate());
    assert_eq!(
        index.admit(&event),
        Err(EventAdmissionError::StreamMismatch(event.stream_id))
    );
    event.stream_id = stream;
    index.admit(&event).unwrap();
}
