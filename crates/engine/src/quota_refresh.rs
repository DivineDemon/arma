//! Read provider quota through supported interfaces and publish to the shared ledger.

use std::{
    collections::HashMap,
    future::Future,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use arma_domain::{
    ModelRoute, ProviderAccount, QuotaProviderUpdate, QuotaRevision, QuotaScope,
    ResetWindowEvidence, ResetWindowKind, ScopedQuotaBucketKey, UtcTimestamp,
};
use arma_providers::{
    adapter::{AdapterError, ProviderAdapter, QuotaProvider},
    registry::{AdapterRegistry, RegistryError},
};
use arma_store::{QuotaLedger, StoreError};
use thiserror::Error;

/// A configured provider-native meter and its canonical ledger scope.
pub struct QuotaMeterBinding {
    pub bucket: ScopedQuotaBucketKey,
    pub reset_kind: ResetWindowKind,
}

#[derive(Debug, Error)]
pub enum QuotaRefreshError<E> {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Registry(#[from] RegistryError),
    #[error("quota refresh does not match the configured adapter account or billing scope")]
    ScopeMismatch,
    #[error("provider quota read failed: {0}")]
    Provider(E),
}

pub async fn refresh_adapter_quota(
    ledger: &mut QuotaLedger,
    registry: &AdapterRegistry,
    route: &ModelRoute,
    adapter: &dyn ProviderAdapter,
    bindings: &HashMap<String, QuotaMeterBinding>,
    ttl: Duration,
) -> Result<Vec<(ScopedQuotaBucketKey, QuotaRevision)>, QuotaRefreshError<AdapterError>> {
    let source = adapter
        .quota_provider()
        .map_err(QuotaRefreshError::Provider)?;
    refresh_account_quota(
        ledger,
        registry,
        route,
        (adapter.account(), source),
        bindings,
        ttl,
    )
    .await
}

/// Refresh an account-scoped source such as a direct-model client.
pub async fn refresh_account_quota(
    ledger: &mut QuotaLedger,
    registry: &AdapterRegistry,
    route: &ModelRoute,
    (account, source): (&ProviderAccount, &dyn QuotaProvider),
    bindings: &HashMap<String, QuotaMeterBinding>,
    ttl: Duration,
) -> Result<Vec<(ScopedQuotaBucketKey, QuotaRevision)>, QuotaRefreshError<AdapterError>> {
    let billing = registry.billing_identity(route)?;
    if account.provider_id != route.provider_id || account.id != route.account_id {
        return Err(QuotaRefreshError::ScopeMismatch);
    }
    for binding in bindings.values() {
        let matches = match &binding.bucket.scope {
            QuotaScope::Provider { .. } => false,
            QuotaScope::BillingAccount { billing: payer }
            | QuotaScope::SharedPool { billing: payer } => payer == billing,
            QuotaScope::Model {
                billing: payer,
                model,
            } => payer == billing && model == &route.model_id,
        };
        if !matches {
            return Err(QuotaRefreshError::ScopeMismatch);
        }
    }

    refresh_quota(ledger, ttl, async {
        let observations = source.quota().await.map_err(QuotaRefreshError::Provider)?;
        let mut updates = Vec::new();
        for observation in observations {
            if observation.account_id != account.id {
                return Err(QuotaRefreshError::ScopeMismatch);
            }
            if let Some(binding) = bindings.get(&observation.bucket) {
                let reset = observation.resets_at.map(|at| ResetWindowEvidence {
                    kind: binding.reset_kind,
                    resets_at: Some(at),
                    provenance: observation.remaining.provenance.clone(),
                });
                updates.push(QuotaProviderUpdate {
                    bucket: binding.bucket.clone(),
                    remaining: Some(observation.remaining),
                    reset,
                });
            }
        }
        Ok(updates)
    })
    .await
}

/// Read a normalized sparse batch. Dedicated provider endpoints can resolve
/// their own meters into canonical updates before returning the batch.
pub async fn refresh_quota<E>(
    ledger: &mut QuotaLedger,
    ttl: Duration,
    fetch: impl Future<Output = Result<Vec<QuotaProviderUpdate>, QuotaRefreshError<E>>>,
) -> Result<Vec<(ScopedQuotaBucketKey, QuotaRevision)>, QuotaRefreshError<E>> {
    let read = ledger.begin_provider_read(now()?)?;
    let updates = fetch.await?;
    Ok(ledger.reconcile_provider_read(read, now()?, ttl, updates)?)
}

fn now() -> Result<UtcTimestamp, StoreError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| StoreError::QuotaClock)?;
    let millis = i64::try_from(elapsed.as_millis()).map_err(|_| StoreError::QuotaClock)?;
    Ok(UtcTimestamp::from_unix_millis(millis))
}
