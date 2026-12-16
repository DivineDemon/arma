use std::num::{NonZeroU32, NonZeroU64};

use arma_domain::{
    AcceptanceCriterion, AcceptanceCriterionId, ArtifactRef, AttemptId, CorrelationId, DecisionId,
    DecisionRecord, EventId, EventPayload, EventSequence, EventStreamId, EvidenceSource,
    IdempotencyKey, ProjectId, Provenance, RootTaskId, RunEvent, SchemaVersion, Sha256Digest,
    TaskOutcomeRecord, UtcTimestamp, VerificationId, VerificationResult, VerificationVerdict,
};
use arma_store::{StateDirs, Store};

#[test]
fn traces_verification_evidence_and_preserves_policy_history_through_rollback() {
    let temp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
    let project = ProjectId::generate();
    let root = RootTaskId::generate();
    let root_stream = EventStreamId::RootTask(root);
    let project_stream = EventStreamId::Project(project);
    let criterion = AcceptanceCriterionId::generate();
    let attempt = AttemptId::generate();
    let verification = VerificationId::generate();
    let at = UtcTimestamp::from_unix_millis(1);
    let artifact = ArtifactRef {
        digest: Sha256Digest([42; 32]),
        byte_length: 7,
        media_type: "text/plain".into(),
        provenance: Provenance {
            source: EvidenceSource::LocallyMeasured,
            method: "fixture".into(),
            observed_at: at,
        },
    };
    let event = |stream_id, position, payload| RunEvent {
        schema_version: SchemaVersion::V1,
        id: EventId::generate(),
        stream_id,
        sequence: EventSequence::new(NonZeroU64::new(position).unwrap()),
        idempotency_key: IdempotencyKey::generate(),
        correlation_id: CorrelationId::generate(),
        occurred_at: at,
        payload,
    };
    let decision = event(
        root_stream,
        1,
        EventPayload::DecisionRecorded(DecisionRecord {
            id: DecisionId::generate(),
            root_task_id: root,
            conclusion: "fixture".into(),
            rationale: "repeatable".into(),
            alternatives: vec![],
            uncertainty: None,
            evidence: vec![artifact.clone()],
            supersedes: None,
        }),
    );
    let verified = event(
        root_stream,
        2,
        EventPayload::VerificationRecorded(VerificationResult {
            id: verification,
            root_task_id: root,
            criterion_id: criterion,
            verifier_attempt_id: attempt,
            workspace_snapshot: Sha256Digest([17; 32]),
            verdict: VerificationVerdict::Passed,
            evidence: vec![artifact.clone()],
        }),
    );

    // Emulate a v4 journal carrying decisions and verifications before audit tables existed.
    let mut store = dirs.open_project(project).unwrap();
    store.append_event(&decision).unwrap();
    store.append_event(&verified).unwrap();
    store
        .connection()
        .execute_batch(
            "DROP TABLE convene_later_audits; DROP TABLE architecture_decisions; DROP TABLE team_runs; DROP TABLE orchestration_envelopes; DROP TABLE team_attempts; DROP TABLE acceptance_invalidations; DROP TABLE acceptance_revisions;
             DROP TABLE IF EXISTS schedule_flights; DROP TABLE IF EXISTS dispatch_reservations; DROP TABLE IF EXISTS schedule_nodes; DROP TABLE IF EXISTS schedule_pools; DROP TABLE IF EXISTS task_plans; DROP TABLE search_retrieval_metadata; DROP TABLE memory_revisions; DROP TABLE search_documents; DROP TABLE search_collections; DROP TABLE quota_premium_reserves; DROP TABLE quota_rate_schedules; DROP TABLE quota_rate_policies; DROP TABLE quota_throttles; DROP TABLE quota_provider_revisions; DROP TABLE quota_settlements; DROP TABLE quota_holds; DROP TABLE quota_budget_limits; DROP TABLE quota_budgets; DROP TABLE quota_capacity; DROP TABLE quota_buckets; DROP INDEX reservation_journal_by_id; DROP TABLE provider_smoke_claims; DROP TABLE provider_turns; DROP TABLE artifact_retention; DROP TABLE artifact_tombstones; DROP TABLE task_checkpoints; DROP TRIGGER enqueue_journal_event;
         DROP TABLE outbox_consumers; DROP TABLE event_outbox; DROP TABLE attempt_leases;
         DROP TABLE artifact_metadata; DROP VIEW criterion_verification_artifacts;
         DROP TABLE active_policies; DROP TABLE policy_versions; DROP TABLE project_memory;
         DROP TABLE skills; DROP TABLE task_outcomes; DROP TABLE verification_results;
         DROP TABLE acceptance_criteria; DROP TABLE decisions;
         DELETE FROM schema_migrations WHERE version >= 5; PRAGMA user_version = 4;",
        )
        .unwrap();
    drop(store);

    let mut store = dirs.open_project(project).unwrap();
    let first = NonZeroU32::MIN;
    let second = NonZeroU32::new(2).unwrap();
    let second_artifact = ArtifactRef {
        digest: Sha256Digest([43; 32]),
        ..artifact.clone()
    };
    let events = [
        event(
            root_stream,
            3,
            EventPayload::CriterionRecorded(AcceptanceCriterion {
                id: criterion,
                root_task_id: root,
                description: "fixture passes".into(),
            }),
        ),
        event(
            root_stream,
            4,
            EventPayload::OutcomeRecorded(TaskOutcomeRecord {
                root_task_id: root,
                verdict: VerificationVerdict::Passed,
                summary: "verified".into(),
                evidence: vec![artifact.clone()],
            }),
        ),
        event(
            project_stream,
            1,
            EventPayload::SkillRecorded {
                name: "check".into(),
                artifact: artifact.clone(),
            },
        ),
        event(
            project_stream,
            2,
            EventPayload::MemoryRecorded {
                key: "fixture".into(),
                artifact: artifact.clone(),
            },
        ),
        event(
            project_stream,
            3,
            EventPayload::PolicyVersionRecorded {
                version: first,
                artifact: artifact.clone(),
            },
        ),
        event(
            project_stream,
            4,
            EventPayload::PolicyVersionRecorded {
                version: second,
                artifact: second_artifact.clone(),
            },
        ),
        event(
            project_stream,
            5,
            EventPayload::PolicyVersionActivated { version: second },
        ),
        event(
            project_stream,
            6,
            EventPayload::PolicyVersionActivated { version: first },
        ),
    ];
    for event in &events {
        store.append_event(event).unwrap();
    }
    let journal = store.replay_events().unwrap();
    let unknown = NonZeroU32::new(3).unwrap();
    assert!(
        store
            .append_event(&event(
                project_stream,
                7,
                EventPayload::PolicyVersionActivated { version: unknown }
            ))
            .is_err()
    );
    assert_eq!(store.replay_events().unwrap(), journal);

    let check = |store: &Store| {
        let conn = store.connection();
        let audit: (String, String, String) = conn
            .query_row(
                "SELECT verification_id, verifier_attempt_id, artifact_json
             FROM criterion_verification_artifacts WHERE root_task_id = ?1 AND criterion_id = ?2",
                [root.to_string(), criterion.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(audit.0, verification.to_string());
        assert_eq!(audit.1, attempt.to_string());
        assert_eq!(
            serde_json::from_str::<ArtifactRef>(&audit.2).unwrap(),
            artifact
        );
        let policy: (u32, String, String) = conn.query_row(
            "SELECT a.version, v.artifact_json, previous.artifact_json
             FROM active_policies a JOIN policy_versions v USING(project_id, version)
             JOIN policy_versions previous ON previous.project_id = a.project_id AND previous.version = 2
             WHERE a.project_id = ?1",
            [project.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).unwrap();
        assert_eq!(policy.0, first.get());
        assert_eq!(
            serde_json::from_str::<ArtifactRef>(&policy.1).unwrap(),
            artifact
        );
        assert_eq!(
            serde_json::from_str::<ArtifactRef>(&policy.2).unwrap(),
            second_artifact
        );
        for sql in [
            "SELECT count(*) FROM decisions",
            "SELECT count(*) FROM task_outcomes",
            "SELECT count(*) FROM skills",
            "SELECT count(*) FROM project_memory",
        ] {
            assert_eq!(
                conn.query_row(sql, [], |row| row.get::<_, i64>(0)).unwrap(),
                1
            );
        }
    };
    check(&store);
    store.rebuild_audit_projections().unwrap();
    check(&store);
}
