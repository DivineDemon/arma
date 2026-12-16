use std::{num::NonZeroU64, process, sync::Barrier, thread};

use arma_domain::{
    CorrelationId, EventId, EventPayload, EventSequence, EventStreamId, IdempotencyKey, Project,
    ProjectId, RunEvent, SchemaVersion, UtcTimestamp,
};
use arma_store::{StateDirs, Store, StoreError};

fn project_event(id: ProjectId, position: u64) -> RunEvent {
    let at = UtcTimestamp::from_unix_millis(1);
    RunEvent {
        schema_version: SchemaVersion::V1,
        id: EventId::generate(),
        stream_id: EventStreamId::Project(id),
        sequence: EventSequence::new(NonZeroU64::new(position).unwrap()),
        idempotency_key: IdempotencyKey::generate(),
        correlation_id: CorrelationId::generate(),
        occurred_at: at,
        payload: EventPayload::ProjectRecorded(Project {
            id,
            name: "outbox fixture".into(),
            created_at: at,
        }),
    }
}

fn effect_count(store: &Store) -> i64 {
    store
        .connection()
        .query_row("SELECT count(*) FROM processed", [], |row| row.get(0))
        .unwrap()
}

#[test]
fn migration_backfills_events_and_failed_appends_do_not_enqueue() {
    let temp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
    let mut store = dirs.open_user().unwrap();
    let project = ProjectId::generate();
    let first = project_event(project, 1);
    store.append_event(&first).unwrap();
    store
        .connection()
        .execute_batch(
            "DROP TABLE convene_later_audits; DROP TABLE architecture_decisions; DROP TABLE team_runs; DROP TABLE orchestration_envelopes; DROP TABLE team_attempts; DROP TABLE acceptance_invalidations; DROP TABLE acceptance_revisions;
             DROP TABLE IF EXISTS schedule_flights; DROP TABLE IF EXISTS dispatch_reservations; DROP TABLE IF EXISTS schedule_nodes; DROP TABLE IF EXISTS schedule_pools; DROP TABLE IF EXISTS task_plans; DROP TABLE search_retrieval_metadata; DROP TABLE memory_revisions; DROP TABLE search_documents; DROP TABLE search_collections; DROP TABLE quota_premium_reserves; DROP TABLE quota_rate_schedules; DROP TABLE quota_rate_policies; DROP TABLE quota_throttles; DROP TABLE quota_provider_revisions; DROP TABLE quota_settlements; DROP TABLE quota_holds; DROP TABLE quota_budget_limits; DROP TABLE quota_budgets; DROP TABLE quota_capacity; DROP TABLE quota_buckets; DROP INDEX reservation_journal_by_id; DROP TABLE provider_smoke_claims; DROP TABLE provider_turns; DROP TABLE artifact_retention; DROP TABLE artifact_tombstones; DROP TABLE task_checkpoints; DROP TRIGGER enqueue_journal_event;
             DROP TABLE outbox_consumers; DROP TABLE event_outbox; DROP TABLE attempt_leases;
             DELETE FROM schema_migrations WHERE version >= 7; PRAGMA user_version = 6;",
        )
        .unwrap();
    drop(store);

    let mut store = dirs.open_user().unwrap();
    // A later event for the same project violates the projection's primary key.
    // Its journal and outbox inserts must roll back together.
    assert!(matches!(
        store.append_event(&project_event(project, 2)),
        Err(StoreError::Sqlite(_))
    ));
    let second = project_event(ProjectId::generate(), 1);
    store.append_event(&second).unwrap();
    for consumer in ["first", "independent"] {
        for expected in [&first, &second] {
            let delivered = store
                .consume_next_event(consumer, |_, event| {
                    assert_eq!(event, expected);
                    Ok(())
                })
                .unwrap();
            assert_eq!(delivered, Some(expected.id));
        }
        assert_eq!(
            store
                .consume_next_event(consumer, |_, _| unreachable!())
                .unwrap(),
            None
        );
    }
}

#[test]
fn crash_recovery_and_concurrent_retries_commit_local_effect_once() {
    const CHILD_ROOT: &str = "ARMA_OUTBOX_TEST_CHILD_ROOT";
    const CHILD_STAGE: &str = "ARMA_OUTBOX_TEST_CHILD_STAGE";
    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        let dirs = StateDirs::with_root(root).unwrap();
        let mut store = dirs.open_user().unwrap();
        if std::env::var(CHILD_STAGE).unwrap() == "append" {
            store
                .append_event(&project_event(ProjectId::generate(), 1))
                .unwrap();
            process::exit(71);
        }
        store
            .consume_next_event("worker", |tx, event| {
                tx.execute("INSERT INTO processed VALUES (?1)", [event.id.to_string()])?;
                process::exit(72);
            })
            .unwrap();
        panic!("expected an event before interrupting the consumer");
    }

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("state");
    let dirs = StateDirs::with_root(&root).unwrap();
    let store = dirs.open_user().unwrap();
    store
        .connection()
        .execute_batch("CREATE TABLE processed (event_id TEXT NOT NULL)")
        .unwrap();
    drop(store);
    for (stage, code) in [("append", 71), ("consume", 72)] {
        let output = process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "crash_recovery_and_concurrent_retries_commit_local_effect_once",
            ])
            .env(CHILD_ROOT, &root)
            .env(CHILD_STAGE, stage)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{output:?}");
    }

    let mut store = dirs.open_user().unwrap();
    assert_eq!(effect_count(&store), 0);
    let events = store.replay_events().unwrap();
    assert_eq!(events.len(), 1);
    let expected = events[0].id;
    // A normal handler error must also leave the event eligible for retry.
    assert!(matches!(
        store.consume_next_event("worker", |tx, event| {
            tx.execute("INSERT INTO processed VALUES (?1)", [event.id.to_string()])?;
            Err(StoreError::InvalidEventField("injected handler error"))
        }),
        Err(StoreError::InvalidEventField("injected handler error"))
    ));
    assert_eq!(effect_count(&store), 0);

    let stores: Vec<_> = (0..4).map(|_| dirs.open_user().unwrap()).collect();
    let barrier = Barrier::new(stores.len());
    let results = thread::scope(|scope| {
        let handles: Vec<_> = stores
            .into_iter()
            .map(|mut store| {
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    store
                        .consume_next_event("worker", |tx, event| {
                            tx.execute(
                                "INSERT INTO processed VALUES (?1)",
                                [event.id.to_string()],
                            )?;
                            Ok(())
                        })
                        .unwrap()
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(results, [expected]);
    assert_eq!(effect_count(&store), 1);
    drop(store);

    let mut store = dirs.open_user().unwrap();
    assert_eq!(
        store
            .consume_next_event("worker", |_, _| unreachable!())
            .unwrap(),
        None
    );
    assert_eq!(effect_count(&store), 1);
}
