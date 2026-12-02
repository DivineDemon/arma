use arma_domain::{ArtifactRef, EvidenceSource, Provenance, Sha256Digest, UtcTimestamp};
use arma_providers::{
    adapter::AdapterError,
    event::{ProviderEvent, ProviderEventPayload},
    failure::{FailureKind, ProviderFailure, ResetHint, RetryPolicy},
};
use serde::Deserialize;

#[derive(Deserialize)]
struct Case {
    case: String,
    reported: Option<FailureKind>,
    status: Option<u16>,
    #[serde(default)]
    uncertain: bool,
    reset: Option<ResetHint>,
    kind: FailureKind,
    retry: RetryPolicy,
}

#[test]
fn normalizes_failure_fixtures_with_retry_reset_and_redacted_evidence() {
    let fixture = include_bytes!("../../../tests/fixtures/providers/normalized/v1/failures.json");
    let cases: Vec<Case> = serde_json::from_slice(fixture).unwrap();
    let artifact = ArtifactRef {
        digest: Sha256Digest([
            86, 107, 115, 188, 132, 39, 226, 0, 48, 150, 173, 144, 169, 195, 212, 11, 25, 182, 18,
            255, 67, 40, 134, 199, 197, 71, 128, 240, 207, 32, 2, 115,
        ]),
        byte_length: fixture.len() as u64,
        media_type: "application/json".into(),
        provenance: Provenance {
            source: EvidenceSource::LocallyDerived,
            method: "redacted_failure_fixture".into(),
            observed_at: UtcTimestamp::from_unix_millis(0),
        },
    };
    let terminal = include_str!("../../../tests/fixtures/providers/normalized/v1/direct.jsonl")
        .lines()
        .last()
        .unwrap();
    let mut event: ProviderEvent = serde_json::from_str(terminal).unwrap();
    event.evidence = vec![artifact];
    for case in cases {
        let failure = ProviderFailure::normalize(
            case.reported,
            case.status,
            case.uncertain,
            case.reset,
            event.evidence.clone(),
        );
        assert_eq!(failure.kind, case.kind, "{}", case.case);
        assert_eq!(failure.retry_policy(), case.retry, "{}", case.case);
        assert_eq!(failure.reset, case.reset);
        assert_eq!(failure.evidence, event.evidence);

        let error = AdapterError::from(Box::new(failure.clone()));
        assert!(matches!(error, AdapterError::Provider(value) if *value == failure));
        event.payload = ProviderEventPayload::Error {
            code: None,
            message: case.case,
            failure: Some(failure),
        };
        let encoded = serde_json::to_vec(&event).unwrap();
        assert_eq!(
            serde_json::from_slice::<ProviderEvent>(&encoded).unwrap(),
            event
        );
    }
}
