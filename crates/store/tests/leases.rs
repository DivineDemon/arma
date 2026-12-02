use std::{sync::Barrier, thread};

use arma_domain::{AttemptId, UtcTimestamp};
use arma_store::{StateDirs, StoreError};

#[test]
fn durable_heartbeat_and_concurrent_takeover_fence_stale_holders() {
    let temp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
    let store = dirs.open_user().unwrap();
    let attempt = AttemptId::generate();
    store
        .connection()
        .execute_batch(
            "INSERT INTO projects VALUES ('project', 'fixture', 0);
             INSERT INTO root_tasks VALUES ('root', 'project', 'fixture', 0, NULL);
             INSERT INTO work_units VALUES ('work', 'root', NULL, 'fixture', 0, NULL);",
        )
        .unwrap();
    store
        .connection()
        .execute(
            "INSERT INTO attempts VALUES (?1, 'work', 'root', NULL, 0, NULL)",
            [attempt.to_string()],
        )
        .unwrap();
    let at = UtcTimestamp::from_unix_millis;
    assert!(matches!(
        store.acquire_attempt_lease(AttemptId::generate(), "worker", at(1), at(2)),
        Err(StoreError::Sqlite(_))
    ));
    assert!(matches!(
        store.acquire_attempt_lease(attempt, "worker", at(2), at(2)),
        Err(StoreError::InvalidLeaseInterval)
    ));
    let first = store
        .acquire_attempt_lease(attempt, "first", at(10), at(20))
        .unwrap()
        .unwrap();
    assert!(
        store
            .heartbeat_attempt_lease(&first, at(15), at(25))
            .unwrap()
    );
    assert!(
        !store
            .heartbeat_attempt_lease(&first, at(14), at(30))
            .unwrap()
    );
    assert!(
        !store
            .heartbeat_attempt_lease(&first, at(16), at(24))
            .unwrap()
    );
    drop(store);

    let store = dirs.open_user().unwrap();
    let renewed = store.attempt_lease(attempt).unwrap().unwrap();
    assert_eq!(renewed.id, first.id);
    assert_eq!(renewed.acquired_at, at(10));
    assert_eq!(renewed.heartbeat_at, at(15));
    assert_eq!(renewed.expires_at, at(25));
    assert!(
        store
            .acquire_attempt_lease(attempt, "second", at(24), at(35))
            .unwrap()
            .is_none()
    );
    assert!(
        !store
            .heartbeat_attempt_lease(&first, at(25), at(35))
            .unwrap()
    );

    let contender = dirs.open_user().unwrap();
    let barrier = Barrier::new(2);
    let winners = thread::scope(|scope| {
        let handles = [(store, "second"), (contender, "third")].map(|(store, worker)| {
            let barrier = &barrier;
            scope.spawn(move || {
                barrier.wait();
                store
                    .acquire_attempt_lease(attempt, worker, at(25), at(35))
                    .unwrap()
            })
        });
        handles
            .into_iter()
            .filter_map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>()
    });
    let [winner] = winners.as_slice() else {
        panic!("expected one replacement lease, got {winners:?}");
    };
    let store = dirs.open_user().unwrap();
    assert_ne!(winner.id, first.id);
    assert!(
        !store
            .heartbeat_attempt_lease(&first, at(26), at(40))
            .unwrap()
    );
    assert!(!store.release_attempt_lease(&first, at(26)).unwrap());
    assert_eq!(store.attempt_lease(attempt).unwrap().as_ref(), Some(winner));
    assert!(store.release_attempt_lease(winner, at(26)).unwrap());
    assert!(!store.release_attempt_lease(winner, at(26)).unwrap());
    assert!(store.attempt_lease(attempt).unwrap().is_none());
}
