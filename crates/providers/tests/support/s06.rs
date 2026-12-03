use std::{
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use arma_domain::{BillingIdentity, IdempotencyKey, ProviderId, UtcTimestamp};
use arma_store::{StateDirs, Store};

pub struct SmokeClaim {
    store: Store,
    key: IdempotencyKey,
}

impl SmokeClaim {
    pub fn acquire(provider: &str) -> Self {
        let root = PathBuf::from(
            std::env::var_os("ARMA_S06_STATE_DIR").expect("protected shared state directory"),
        );
        let key = std::env::var("ARMA_S06_CLAIM_ID")
            .expect("single-use smoke claim ID")
            .parse()
            .expect("valid smoke claim ID");
        let payer = BillingIdentity {
            provider_id: ProviderId(provider.into()),
            account_id: std::env::var("ARMA_S06_BILLING_ACCOUNT")
                .expect("independently resolved billing account ID")
                .parse()
                .expect("valid billing account ID"),
        };
        let mut store = StateDirs::with_root(root).unwrap().open_user().unwrap();
        assert!(
            store.claim_provider_smoke(key, &payer, now()).unwrap(),
            "payer has an unresolved smoke or this claim ID was already used"
        );
        Self { store, key }
    }

    pub fn verify(mut self) {
        assert!(self.store.verify_provider_smoke(self.key, now()).unwrap());
    }
}

fn now() -> UtcTimestamp {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();
    UtcTimestamp::from_unix_millis(i64::try_from(millis).unwrap())
}
