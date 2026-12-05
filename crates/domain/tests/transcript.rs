use std::{collections::HashMap, num::NonZeroU64};

use arma_domain::{
    AuthorizedItem, EventPayload, EventStreamId, InstructionLayer, RootTaskId, SchemaVersion,
    Sha256Digest, TranscriptCompaction, TranscriptEntry, TranscriptError, TranscriptRecord,
    TranscriptSequence, reconstruct_authorized, validate_transcript,
};
use serde::Deserialize;

const FIXTURE: &str = include_str!("fixtures/transcript-v1-compacted.json");

#[derive(Debug, Deserialize)]
struct FixtureDocument {
    schema_version: SchemaVersion,
    records: Vec<TranscriptRecord>,
}

fn artifacts() -> HashMap<Sha256Digest, Vec<u8>> {
    [
        b"Pinned: never delete the repository.".as_slice(),
        b"List the project README title.",
        br#"{"path":"README.md"}"#,
        b"# Arma\nHarness notes.",
        b"The README title is Arma.",
        b"User asked for README title; tool read README.md.",
    ]
    .into_iter()
    .map(|body| (arma_domain::digest_payload(body), body.to_vec()))
    .collect()
}

fn fixture() -> FixtureDocument {
    serde_json::from_str(FIXTURE).unwrap()
}

#[test]
fn compacted_fixture_reconstructs_exact_authorized_input_and_tool_order() {
    let document = fixture();
    assert_eq!(document.schema_version, SchemaVersion::V1);
    validate_transcript(&document.records).unwrap();

    let before = reconstruct_authorized(
        &document
            .records
            .iter()
            .filter(|record| matches!(record, TranscriptRecord::Entry(_)))
            .cloned()
            .collect::<Vec<_>>(),
        &artifacts(),
    )
    .unwrap();
    let after = reconstruct_authorized(&document.records, &artifacts()).unwrap();
    assert_eq!(before, after);
    assert_eq!(
        after.items,
        vec![
            AuthorizedItem::Instruction {
                layer: InstructionLayer::TaskConstraint,
                bytes: b"Pinned: never delete the repository.".to_vec(),
            },
            AuthorizedItem::User {
                bytes: b"List the project README title.".to_vec(),
            },
            AuthorizedItem::ToolCall {
                id: "00000000-0000-4000-8000-00000000000a".parse().unwrap(),
                name: "read_file".into(),
                arguments: br#"{"path":"README.md"}"#.to_vec(),
            },
            AuthorizedItem::ToolResult {
                id: "00000000-0000-4000-8000-00000000000a".parse().unwrap(),
                output: b"# Arma\nHarness notes.".to_vec(),
                failed: false,
            },
            AuthorizedItem::Agent {
                bytes: b"The README title is Arma.".to_vec(),
            },
        ]
    );
    // The summary artifact is present in the fixture but never becomes authorized input.
    assert!(artifacts().contains_key(&arma_domain::digest_payload(
        b"User asked for README title; tool read README.md."
    )));
    assert!(after.items.iter().all(|item| match item {
        AuthorizedItem::Instruction { bytes, .. }
        | AuthorizedItem::User { bytes }
        | AuthorizedItem::Agent { bytes }
        | AuthorizedItem::ToolCall {
            arguments: bytes, ..
        }
        | AuthorizedItem::ToolResult { output: bytes, .. } => {
            !bytes.starts_with(b"User asked for README")
        }
    }));
}

#[test]
fn summary_only_history_is_rejected_and_orphan_results_fail() {
    let document = fixture();
    let summary_only: Vec<_> = document
        .records
        .iter()
        .filter(|record| matches!(record, TranscriptRecord::Compacted(_)))
        .cloned()
        .collect();
    assert_eq!(
        validate_transcript(&summary_only),
        Err(TranscriptError::InvalidArchiveRange)
    );

    let mut orphan = document.records.clone();
    orphan.retain(|record| {
        !matches!(
            record,
            TranscriptRecord::Entry(TranscriptEntry {
                kind: arma_domain::TranscriptEntryKind::ToolCall { .. },
                ..
            })
        )
    });
    assert!(matches!(
        validate_transcript(&orphan),
        Err(TranscriptError::OrphanToolResult(_))
    ));
}

#[test]
fn journal_payloads_bind_transcript_records_to_the_root_task_stream() {
    let document = fixture();
    let root: RootTaskId = "00000000-0000-4000-8000-000000000001".parse().unwrap();
    for record in &document.records {
        let payload = match record {
            TranscriptRecord::Entry(entry) => EventPayload::TranscriptEntryRecorded(entry.clone()),
            TranscriptRecord::Compacted(compaction) => {
                EventPayload::TranscriptCompacted(compaction.clone())
            }
        };
        let event = arma_domain::RunEvent {
            schema_version: SchemaVersion::V1,
            id: arma_domain::EventId::generate(),
            stream_id: EventStreamId::RootTask(root),
            sequence: arma_domain::EventSequence::new(NonZeroU64::new(1).unwrap()),
            idempotency_key: arma_domain::IdempotencyKey::generate(),
            correlation_id: arma_domain::CorrelationId::generate(),
            occurred_at: arma_domain::UtcTimestamp::from_unix_millis(1),
            payload,
        };
        event.validate_for_journal().unwrap();
        let wire = serde_json::to_value(&event).unwrap();
        assert!(matches!(
            wire["payload"]["kind"].as_str(),
            Some("transcript_entry_recorded" | "transcript_compacted")
        ));
        assert_eq!(
            serde_json::from_value::<arma_domain::RunEvent>(wire).unwrap(),
            event
        );
    }

    let wrong = arma_domain::RunEvent {
        schema_version: SchemaVersion::V1,
        id: arma_domain::EventId::generate(),
        stream_id: EventStreamId::Project(arma_domain::ProjectId::generate()),
        sequence: arma_domain::EventSequence::FIRST,
        idempotency_key: arma_domain::IdempotencyKey::generate(),
        correlation_id: arma_domain::CorrelationId::generate(),
        occurred_at: arma_domain::UtcTimestamp::from_unix_millis(1),
        payload: EventPayload::TranscriptCompacted(TranscriptCompaction {
            id: arma_domain::TranscriptEntryId::generate(),
            session_id: arma_domain::SessionId::generate(),
            root_task_id: root,
            summary: match &document.records[5] {
                TranscriptRecord::Compacted(compaction) => compaction.summary.clone(),
                _ => unreachable!(),
            },
            archived_from: TranscriptSequence::FIRST,
            archived_to: TranscriptSequence::new(NonZeroU64::new(5).unwrap()),
            archive_manifest: Vec::new(),
            active_from: TranscriptSequence::new(NonZeroU64::new(6).unwrap()),
        }),
    };
    assert!(matches!(
        wrong.validate_for_journal(),
        Err(arma_domain::EventAdmissionError::StreamMismatch(_))
    ));
}

#[test]
fn replay_rejects_equal_length_corruption_after_compaction() {
    let mut blobs = artifacts();
    let digest = arma_domain::digest_payload(b"Pinned: never delete the repository.");
    blobs.get_mut(&digest).unwrap()[0] ^= 1;
    assert_eq!(
        reconstruct_authorized(&fixture().records, &blobs),
        Err(TranscriptError::ArtifactDigestMismatch(digest))
    );
}
