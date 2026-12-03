use std::{sync::Barrier, thread};

use arma_domain::{BillingAccountId, BillingIdentity, IdempotencyKey, ProviderId, UtcTimestamp};
use arma_store::StateDirs;

#[test]
fn smoke_claims_serialize_by_payer_and_survive_interruption() {
    let temp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
    let payer = BillingIdentity {
        provider_id: ProviderId("openrouter".into()),
        account_id: BillingAccountId::generate(),
    };
    let at = UtcTimestamp::from_unix_millis(10);
    let barrier = Barrier::new(2);
    let winners = thread::scope(|scope| {
        let workers = [0, 1].map(|_| {
            scope.spawn(|| {
                let mut store = dirs.open_user().unwrap();
                let key = IdempotencyKey::generate();
                barrier.wait();
                store
                    .claim_provider_smoke(key, &payer, at)
                    .unwrap()
                    .then_some(key)
            })
        });
        workers
            .into_iter()
            .filter_map(|worker| worker.join().unwrap())
            .collect::<Vec<_>>()
    });
    let [key] = winners.as_slice() else {
        panic!("exactly one alias may claim the payer");
    };

    let mut store = dirs.open_user().unwrap();
    let next = IdempotencyKey::generate();
    assert!(!store.claim_provider_smoke(next, &payer, at).unwrap());
    let other = BillingIdentity {
        account_id: BillingAccountId::generate(),
        ..payer.clone()
    };
    assert!(
        store
            .claim_provider_smoke(IdempotencyKey::generate(), &other, at)
            .unwrap()
    );
    assert!(
        !store
            .verify_provider_smoke(*key, UtcTimestamp::from_unix_millis(9))
            .unwrap()
    );
    assert!(store.verify_provider_smoke(*key, at).unwrap());
    assert!(!store.verify_provider_smoke(*key, at).unwrap());
    assert!(!store.claim_provider_smoke(*key, &payer, at).unwrap());
    assert!(store.claim_provider_smoke(next, &payer, at).unwrap());
}
