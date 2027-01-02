use arma_domain::{
    BillingAccountId, BillingIdentity, EvidenceSource, EvidenceUnit, ModelId, Provenance,
    ProviderId, QuotaBucket, QuotaResetStatus, QuotaScope, ResetWindowEvidence, ResetWindowKind,
    ScopedQuotaBucketKey, UtcTimestamp,
};
use arma_store::StateDirs;

fn at(ms: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(ms)
}

#[test]
fn persists_independent_scopes_and_preserves_reset_uncertainty() {
    let temp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
    let provider = ProviderId("upstream".into());
    let billing = BillingIdentity {
        provider_id: provider.clone(),
        account_id: BillingAccountId::generate(),
    };
    let scopes = [
        QuotaScope::BillingAccount {
            billing: billing.clone(),
        },
        QuotaScope::Provider { provider },
        QuotaScope::Model {
            billing: billing.clone(),
            model: ModelId("model".into()),
        },
        QuotaScope::SharedPool { billing },
    ];
    let mut store = dirs.open_user().unwrap();
    let mut buckets = Vec::new();
    for (scope, kind) in scopes.into_iter().zip([
        ResetWindowKind::Fixed,
        ResetWindowKind::Sliding,
        ResetWindowKind::Rolling,
        ResetWindowKind::Unknown,
    ]) {
        let bucket = QuotaBucket {
            key: ScopedQuotaBucketKey {
                scope,
                bucket: "quota".into(),
            },
            unit: EvidenceUnit::FractionMillionths,
            reset: Some(ResetWindowEvidence {
                kind,
                resets_at: (kind != ResetWindowKind::Unknown).then(|| at(50)),
                provenance: Provenance {
                    source: EvidenceSource::ProviderReported,
                    method: "quota endpoint".into(),
                    observed_at: at(10),
                },
            }),
        };
        store.register_quota_bucket(&bucket).unwrap();
        buckets.push(bucket);
    }
    drop(store);
    let mut store = dirs.open_user().unwrap();
    for bucket in &buckets {
        assert_eq!(
            store.quota_bucket(&bucket.key).unwrap().as_ref(),
            Some(bucket)
        );
    }
    for bucket in &buckets[..3] {
        assert_eq!(bucket.reset_status(at(9)), QuotaResetStatus::Unknown);
        assert_eq!(
            bucket.reset_status(at(49)),
            QuotaResetStatus::Upcoming { at: at(50) }
        );
        assert_eq!(
            bucket.reset_status(at(50)),
            QuotaResetStatus::BoundaryReached { at: at(50) }
        );
    }
    assert_eq!(buckets[3].reset_status(at(50)), QuotaResetStatus::Unknown);

    let stored = store.quota_bucket(&buckets[0].key).unwrap().unwrap();
    let percentage = arma_domain::Quantity {
        amount: 250_000,
        unit: stored.unit,
    };
    let explicit_whole = arma_domain::Quantity {
        amount: 80,
        unit: EvidenceUnit::Requests,
    };
    let scaled = arma_domain::convert(
        Some(&arma_domain::Measurement::Exact { value: percentage }),
        &arma_domain::ConversionRule::FractionOf {
            whole: explicit_whole,
        },
    )
    .unwrap();
    assert_eq!(scaled.exact_value().unwrap().amount, 20);
    assert_eq!(scaled.exact_value().unwrap().unit, EvidenceUnit::Requests);

    let mut updated = buckets[0].clone();
    let reset = updated.reset.as_mut().unwrap();
    reset.provenance.source = EvidenceSource::LocallyDerived;
    reset.provenance.observed_at = at(51);
    reset.resets_at = Some(at(100));
    assert_eq!(
        updated.reset_status(at(99)),
        QuotaResetStatus::Estimated { at: at(100) }
    );
    assert_eq!(updated.reset_status(at(100)), QuotaResetStatus::Unknown);
    assert_eq!(updated.reset_status(at(101)), QuotaResetStatus::Unknown);
    store.register_quota_bucket(&updated).unwrap();
    store.register_quota_bucket(&updated).unwrap();
    assert!(store.register_quota_bucket(&buckets[0]).is_err());
    let reset = updated.reset.as_mut().unwrap();
    reset.provenance.observed_at = at(52);
    reset.resets_at = None;
    store.register_quota_bucket(&updated).unwrap();
    assert_eq!(
        store
            .quota_bucket(&updated.key)
            .unwrap()
            .unwrap()
            .reset_status(at(101)),
        QuotaResetStatus::Unknown
    );
}
