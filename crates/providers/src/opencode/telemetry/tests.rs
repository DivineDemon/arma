use arma_domain::{
    AdapterKind, BillingAccountId, BillingIdentity, ModelId, ProviderAccount, ProviderAccountId,
    ProviderId,
};
use serde_json::json;

use crate::{
    adapter::AdapterFuture,
    registry::{AdapterContext, AdapterFactory, BillingBinding, ConnectedAdapter, ProtocolVersion},
};

use super::*;

struct NoConnection;

impl AdapterFactory for NoConnection {
    fn connect<'a>(
        &'a self,
        _: AdapterContext<'a>,
        _: &'a [ProtocolVersion],
    ) -> AdapterFuture<'a, ConnectedAdapter> {
        panic!("quota grouping must not connect adapters")
    }
}

fn register(
    registry: &mut AdapterRegistry,
    provider: &str,
    model: &str,
    billing: &BillingIdentity,
) -> ModelRoute {
    let account = ProviderAccount {
        id: ProviderAccountId::generate(),
        provider_id: ProviderId(provider.into()),
        adapter_kind: if provider == "opencode" {
            AdapterKind::NativeAgent
        } else {
            AdapterKind::DirectModel
        },
        credential_ref: None,
    };
    let model_id = ModelId(model.into());
    let route = ModelRoute {
        provider_id: account.provider_id.clone(),
        account_id: account.id,
        model_id: model_id.clone(),
    };
    registry
        .register(
            account,
            BillingBinding::PerModel([(model_id, billing.clone())].into_iter().collect()),
            NoConnection,
        )
        .unwrap();
    route
}

#[test]
fn quota_meters_keep_sparse_fields_unknown_and_aliases_share_windows() {
    let mut registry = AdapterRegistry::default();
    let billing = BillingIdentity {
        provider_id: ProviderId("opencode-go".into()),
        account_id: BillingAccountId::generate(),
    };
    let route = register(&mut registry, "opencode", "opencode-go/one", &billing);
    let alias = register(&mut registry, "opencode", "opencode-go/renamed", &billing);
    let body = json!({
        "usage": {
            "rolling": {"status":"ok","percent":30,"resetsAt":"2026-11-21T15:00:00.000Z"},
            "weekly": {"status":"rate-limited","resetsAt":"bad date"}
        }
    });
    let mut windows = parse_go_windows(&registry, &route, &body).unwrap();
    let rolling = &windows[&registry.quota_bucket(&route, "go/rolling").unwrap()];
    assert!(
        matches!(rolling.remaining.measurement, Measurement::Estimated { ref value, .. } if value.amount == 700_000)
    );
    assert!(rolling.resets_at.is_some());
    let weekly = &windows[&registry.quota_bucket(&route, "go/weekly").unwrap()];
    assert_eq!(
        weekly.remaining.measurement.exact_value().unwrap().amount,
        0
    );
    assert_eq!(weekly.resets_at, None);
    let monthly = &windows[&registry.quota_bucket(&route, "go/monthly").unwrap()];
    assert_eq!(monthly.remaining.measurement, Measurement::Unknown);
    windows.extend(parse_go_windows(&registry, &alias, &body).unwrap());
    assert_eq!(windows.len(), 3);

    let upstream = BillingIdentity {
        provider_id: ProviderId("openrouter".into()),
        account_id: BillingAccountId::generate(),
    };
    let native = register(&mut registry, "opencode", "openrouter/org/model", &upstream);
    let direct = register(&mut registry, "openrouter", "org/model", &upstream);
    assert_eq!(
        registry.quota_bucket(&native, "requests").unwrap(),
        registry.quota_bucket(&direct, "requests").unwrap()
    );
    assert_ne!(
        registry.quota_bucket(&route, "requests").unwrap(),
        registry.quota_bucket(&direct, "requests").unwrap()
    );
}

#[test]
fn invalid_or_absent_cost_is_distinct_from_reported_zero() {
    assert!(session_cost(&Value::Null).is_none());
    assert!(session_cost(&json!({"amount": -1, "currency":"USD"})).is_none());
    assert!(session_cost(&json!({"amount": 0, "currency":"EUR"})).is_none());
    assert!(matches!(
        session_cost(&json!({"amount": 0, "currency":"USD"}))
            .unwrap()
            .measurement,
        Measurement::Estimated {
            value: Quantity {
                amount: 0,
                unit: EvidenceUnit::PicoUsd
            },
            ..
        }
    ));
}
