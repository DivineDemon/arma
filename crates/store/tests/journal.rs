use std::{
    fs,
    num::{NonZeroU32, NonZeroU64},
    os::unix::fs::PermissionsExt,
    slice::from_ref,
    sync::Barrier,
    thread,
};

use arma_domain::{
    ArtifactRef, CorrelationId, EvaluationCase, EvaluationCaseId, EventAdmissionError, EventId,
    EventIndex, EventPayload, EventSequence, EventStreamId, EvidenceSource, IdempotencyKey,
    ProjectId, Provenance, RootTaskId, RunEvent, SchemaVersion, Sha256Digest, TaskState,
    UtcTimestamp, VerificationVerdict,
};
use arma_store::{StateDirs, StoreError};
use rusqlite::{Connection, ErrorCode};

fn event(root: RootTaskId, position: u64) -> RunEvent {
    RunEvent {
        schema_version: SchemaVersion::V1,
        id: EventId::generate(),
        stream_id: EventStreamId::RootTask(root),
        sequence: sequence(position),
        idempotency_key: IdempotencyKey::generate(),
        correlation_id: CorrelationId::generate(),
        occurred_at: UtcTimestamp::from_unix_millis(-123),
        payload: EventPayload::RootTaskState {
            state: TaskState::Completed,
        },
    }
}

fn sequence(position: u64) -> EventSequence {
    EventSequence::new(NonZeroU64::new(position).unwrap())
}

#[test]
fn concurrent_duplicates_commit_once() {
    let temp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
    let root = RootTaskId::generate();
    let first = event(root, 1);
    let contender = RunEvent {
        id: EventId::generate(),
        sequence: sequence(2),
        ..first.clone()
    };
    let submissions = [&first, &contender, &first, &contender, &first, &contender];
    let stores: Vec<_> = submissions
        .iter()
        .map(|_| dirs.open_user().unwrap())
        .collect();
    let barrier = Barrier::new(submissions.len());

    let results = thread::scope(|scope| {
        let handles: Vec<_> = stores
            .into_iter()
            .zip(submissions)
            .map(|(mut store, event)| {
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    (event, store.append_event(event))
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>()
    });

    let winners: Vec<_> = results
        .iter()
        .filter(|(_, result)| result.is_ok())
        .collect();
    assert_eq!(winners.len(), 1);
    let winner = winners[0].0;
    for (attempt, result) in results.into_iter().filter(|(_, result)| result.is_err()) {
        let expected = if attempt.id == winner.id {
            EventAdmissionError::DuplicateEvent(winner.id)
        } else {
            EventAdmissionError::DuplicateIdempotencyKey(winner.idempotency_key)
        };
        assert!(matches!(result, Err(StoreError::EventAdmission(error)) if error == expected));
    }

    let store = dirs.open_user().unwrap();
    assert_eq!(store.replay_events().unwrap(), from_ref(winner));
    assert_eq!(
        store.events_by_correlation(winner.correlation_id).unwrap(),
        from_ref(winner)
    );
}

#[test]
fn replays_streams_and_correlations_in_order_after_reopen() {
    let temp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
    let root = RootTaskId::generate();
    let project: ProjectId = root.to_string().parse().unwrap();
    let first = event(root, 2);
    // Exercise the full sequence range and the stream-kind part of the key.
    let second = RunEvent {
        stream_id: EventStreamId::Project(project),
        idempotency_key: first.idempotency_key,
        correlation_id: first.correlation_id,
        payload: EventPayload::EvaluationCaseRecorded(EvaluationCase {
            id: EvaluationCaseId::generate(),
            description: "evaluate the retained fixture".into(),
            input: ArtifactRef {
                digest: Sha256Digest([42; 32]),
                byte_length: 42,
                media_type: "text/plain".into(),
                provenance: Provenance {
                    source: EvidenceSource::LocallyMeasured,
                    method: "fixture".into(),
                    observed_at: first.occurred_at,
                },
            },
            expected_verdict: VerificationVerdict::Passed,
        }),
        ..event(root, 2)
    };
    let third = event(root, u64::MAX - 1);
    let fourth = RunEvent {
        correlation_id: first.correlation_id,
        ..event(root, u64::MAX)
    };
    let mut store = dirs.open_project(project).unwrap();
    assert!(store.replay_events().unwrap().is_empty());
    for event in [&first, &second, &third, &fourth] {
        store.append_event(event).unwrap();
    }
    let stale = event(root, u64::MAX - 2);
    assert!(matches!(
        store.append_event(&stale),
        Err(StoreError::EventAdmission(EventAdmissionError::NonIncreasingSequence {
            last, attempted
        })) if last == fourth.sequence && attempted == stale.sequence
    ));
    let cross_stream_id = RunEvent {
        id: second.id,
        ..event(root, 3)
    };
    assert!(matches!(
        store.append_event(&cross_stream_id),
        Err(StoreError::EventAdmission(EventAdmissionError::DuplicateEvent(id))) if id == second.id
    ));
    drop(store);

    let store = dirs.open_project(project).unwrap();
    let replay = store.replay_events().unwrap();
    let mut index = EventIndex::default();
    for event in &replay {
        index.admit(event).unwrap();
    }
    assert_eq!(
        store.replay_stream(first.stream_id).unwrap(),
        [first.clone(), third.clone(), fourth.clone()]
    );
    assert_eq!(
        store.replay_stream(second.stream_id).unwrap(),
        from_ref(&second)
    );
    assert_eq!(
        store.events_by_correlation(first.correlation_id).unwrap(),
        [first.clone(), second.clone(), fourth.clone()]
    );
    assert_eq!(replay, [first, second, third, fourth]);
}

#[test]
fn rejects_invalid_events_and_blocks_mutation_of_committed_rows() {
    let temp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
    let mut store = dirs.open_user().unwrap();
    let original = event(RootTaskId::generate(), 1);
    let future_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    let unsupported = RunEvent {
        schema_version: future_version,
        ..original.clone()
    };
    assert!(matches!(
        store.append_event(&unsupported),
        Err(StoreError::EventAdmission(EventAdmissionError::UnsupportedSchema(version)))
            if version == future_version
    ));
    let misrouted = RunEvent {
        stream_id: EventStreamId::Project(ProjectId::generate()),
        ..original.clone()
    };
    assert!(matches!(
        store.append_event(&misrouted),
        Err(StoreError::EventAdmission(EventAdmissionError::StreamMismatch(stream)))
            if stream == misrouted.stream_id
    ));
    store.append_event(&original).unwrap();

    let connection = store.connection();
    connection
        .pragma_update(None, "recursive_triggers", false)
        .unwrap();
    for sql in [
        "UPDATE journal_events SET occurred_at_ms = 0",
        "DELETE FROM journal_events",
        "INSERT OR REPLACE INTO journal_events SELECT * FROM journal_events",
        "INSERT OR REPLACE INTO journal_events
         SELECT journal_position + 1, event_id, stream_kind, stream_id, X'0000000000000002',
                'another-key', correlation_id, schema_version, occurred_at_ms, payload_json
         FROM journal_events",
    ] {
        let error = connection.execute(sql, []).unwrap_err();
        assert_eq!(
            error.sqlite_error_code(),
            Some(ErrorCode::ConstraintViolation)
        );
    }
    assert_eq!(store.replay_events().unwrap(), [original]);
}

#[test]
fn upgrades_a_version_one_database() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("state");
    let user = root.join("user");
    for directory in [&root, &user] {
        fs::create_dir(directory).unwrap();
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = user.join("state.sqlite3");
    let connection = Connection::open(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    connection
        .execute_batch(include_str!("../src/migrations/0001.sql"))
        .unwrap();
    connection
        .execute_batch(
            "INSERT INTO schema_migrations VALUES (1, 'migration_history', 'v1 fixture');
             PRAGMA user_version = 1;",
        )
        .unwrap();
    drop(connection);

    let dirs = StateDirs::with_root(root).unwrap();
    let mut store = dirs.open_user().unwrap();
    let first = event(RootTaskId::generate(), 1);
    store.append_event(&first).unwrap();
    drop(store);

    let store = dirs.open_user().unwrap();
    let connection = store.connection();
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, 11);
    let history: (String, String) = connection
        .query_row(
            "SELECT (SELECT applied_at FROM schema_migrations WHERE version = 1),
                    (SELECT name FROM schema_migrations WHERE version = 2)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(history, ("v1 fixture".into(), "event_journal".into()));
    assert_eq!(store.replay_events().unwrap(), [first]);
}

#[test]
fn populated_v2_journal_migrates_and_replays_without_redelivery() {
    use arma_domain::{AdapterKind, Project, ProviderAccount, ProviderAccountId, ProviderId};
    use rusqlite::params;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("state");
    let user = root.join("user");
    for dir in [&root, &user] {
        fs::create_dir(dir).unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = user.join("state.sqlite3");
    let db = Connection::open(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    db.execute_batch(include_str!("../src/migrations/0001.sql"))
        .unwrap();
    db.execute_batch(include_str!("../src/migrations/0002.sql"))
        .unwrap();
    db.execute_batch(
        "INSERT INTO schema_migrations(version,name) VALUES
        (1,'migration_history'),(2,'event_journal'); PRAGMA user_version=2;",
    )
    .unwrap();
    let project = ProjectId::generate();
    let account = ProviderAccountId::generate();
    let payloads = [
        EventPayload::ProjectRecorded(Project {
            id: project,
            name: "legacy project".into(),
            created_at: UtcTimestamp::from_unix_millis(0),
        }),
        EventPayload::AccountRecorded(ProviderAccount {
            id: account,
            provider_id: ProviderId("legacy".into()),
            adapter_kind: AdapterKind::NativeAgent,
            credential_ref: None,
        }),
    ];
    for (index, payload) in payloads.iter().enumerate() {
        let position = index as i64 + 1;
        db.execute(
            "INSERT INTO journal_events VALUES
            (?1, ?2, 'project', ?3, ?4, ?5, ?6, 1, 0, ?7)",
            params![
                position,
                EventId::generate().to_string(),
                project.to_string(),
                position.to_be_bytes(),
                IdempotencyKey::generate().to_string(),
                CorrelationId::generate().to_string(),
                serde_json::to_string(payload).unwrap()
            ],
        )
        .unwrap();
    }
    drop(db);
    let before = fs::read(&path).unwrap();
    assert_eq!(arma_store::dry_run_migrations(&user).unwrap(), (2, 11));
    assert_eq!(fs::read(&path).unwrap(), before);
    let dirs = StateDirs::with_root(root).unwrap();
    let mut store = dirs.open_user().unwrap();
    let events = store.replay_events().unwrap();
    assert_eq!(events.len(), payloads.len());
    for (entry, payload) in events.iter().zip(payloads) {
        assert_eq!(entry.payload, payload);
        assert!(matches!(
            store.append_event(entry),
            Err(StoreError::EventAdmission(
                EventAdmissionError::DuplicateEvent(_)
            ))
        ));
        assert_eq!(
            store.consume_next_event("gate", |_, _| Ok(())).unwrap(),
            Some(entry.id)
        );
    }
    drop(store);
    let mut store = dirs.open_user().unwrap();
    assert_eq!(
        store
            .consume_next_event("gate", |_, _| unreachable!())
            .unwrap(),
        None
    );
    let ids: (String, String) = store.connection().query_row(
        "SELECT projects.id, provider_accounts.account_id FROM projects CROSS JOIN provider_accounts",
        [], |row| Ok((row.get(0)?, row.get(1)?))).unwrap();
    assert_eq!(ids, (project.to_string(), account.to_string()));
    assert!(
        !store
            .connection()
            .prepare("PRAGMA foreign_key_check")
            .unwrap()
            .exists([])
            .unwrap()
    );
}

#[test]
fn unreadable_journal_record_blocks_replay_delivery_and_backup() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("state");
    let mut store = StateDirs::with_root(&root).unwrap().open_user().unwrap();
    let entry = event(RootTaskId::generate(), 1);
    store.append_event(&entry).unwrap();
    // Simulate on-disk logical corruption that still passes SQLite's JSON check.
    store
        .connection()
        .execute_batch(
            "DROP TRIGGER journal_events_no_update; UPDATE journal_events SET payload_json = '{}';",
        )
        .unwrap();
    assert!(store.replay_events().is_err());
    assert!(
        store
            .consume_next_event("worker", |_, _| unreachable!())
            .is_err()
    );
    assert!(
        !store
            .connection()
            .prepare("SELECT 1 FROM outbox_consumers")
            .unwrap()
            .exists([])
            .unwrap()
    );
    let backup = temp.path().join("backup");
    assert!(arma_store::backup_state(&root.join("user"), &backup).is_err());
    assert!(!backup.exists());
}
