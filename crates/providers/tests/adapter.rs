use std::{collections::HashMap, sync::Mutex};

use arma_domain::{
    AdapterKind, BillingAccountId, BillingIdentity, CatalogSnapshot, CredentialRefId, EvidenceUnit,
    ModelId, ModelRoute, ProviderAccount, ProviderAccountId, ProviderId, QuotaBucket, Secret,
    SessionId,
};
use arma_providers::{
    adapter::*,
    registry::{
        AdapterContext, AdapterFactory, AdapterRegistry, BillingBinding, ConnectedAdapter,
        ProtocolVersion, RegistryError,
    },
};
use arma_runtime::credentials::{CredentialError, CredentialReference, CredentialStore};

struct CatalogOnly(ProviderAccount);

impl CatalogProvider for CatalogOnly {
    fn catalog(&self) -> AdapterFuture<'_, CatalogSnapshot> {
        Box::pin(async {
            Ok(CatalogSnapshot {
                provider_id: self.0.provider_id.clone(),
                account_id: self.0.id,
                models: vec![],
            })
        })
    }
}

impl ProviderAdapter for CatalogOnly {
    fn account(&self) -> &ProviderAccount {
        &self.0
    }

    fn auth_status(&self) -> AdapterFuture<'_, AuthStatus> {
        Box::pin(async { Ok(AuthStatus::Unknown) })
    }

    fn health(&self) -> AdapterFuture<'_, Health> {
        Box::pin(async { Ok(Health::Unavailable) })
    }

    fn open_session(&self, _: SessionRequest) -> AdapterFuture<'_, OpenedSession> {
        Box::pin(async { Err(AdapterError::Failure("offline".into())) })
    }

    fn stream_turn(&self, _: TurnRequest) -> AdapterFuture<'_, TurnStream> {
        Box::pin(async { Err(AdapterError::Failure("offline".into())) })
    }

    fn close_session(&self, _: SessionId) -> AdapterFuture<'_, ()> {
        Box::pin(async { Err(AdapterError::Failure("offline".into())) })
    }

    fn catalog_provider(&self) -> AdapterResult<&dyn CatalogProvider> {
        Ok(self)
    }
}

#[test]
fn discovers_optional_operations_through_a_dynamic_adapter() {
    use std::task::{Context, Poll, Waker};

    let adapter: &dyn ProviderAdapter = &CatalogOnly(ProviderAccount {
        id: ProviderAccountId::generate(),
        provider_id: ProviderId("fixture".into()),
        adapter_kind: AdapterKind::DirectModel,
        credential_ref: None,
    });
    let mut catalog = adapter.catalog_provider().unwrap().catalog();
    let Poll::Ready(Ok(snapshot)) = catalog
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("fixture catalog should be immediately available")
    };
    assert_eq!(snapshot.account_id, adapter.account().id);
    assert!(snapshot.models.is_empty());
    assert!(matches!(
        adapter.quota_provider(),
        Err(AdapterError::Unsupported(OptionalOperation::Quota))
    ));
    assert!(matches!(
        adapter.session_resumption(),
        Err(AdapterError::Unsupported(OptionalOperation::ResumeSession))
    ));
    assert!(matches!(
        adapter.turn_cancellation(),
        Err(AdapterError::Unsupported(OptionalOperation::CancelTurn))
    ));
    assert!(matches!(
        adapter.usage_provider(),
        Err(AdapterError::Unsupported(OptionalOperation::Usage))
    ));
}

#[derive(Clone, Copy)]
struct FixtureFactory(Option<&'static str>);

impl AdapterFactory for FixtureFactory {
    fn connect<'a>(
        &'a self,
        context: AdapterContext<'a>,
        _: &'a [ProtocolVersion],
    ) -> AdapterFuture<'a, ConnectedAdapter> {
        Box::pin(async move {
            let version = self
                .0
                .ok_or_else(|| AdapterError::Failure("offline".into()))?;
            Ok(ConnectedAdapter {
                adapter: Box::new(CatalogOnly(context.account().clone())),
                protocol: ProtocolVersion(version.into()),
            })
        })
    }
}

#[tokio::test]
async fn connects_by_account_and_rejects_incompatible_adapters_independently() {
    let mut registry = AdapterRegistry::default();
    let provider_id = ProviderId("fixture".into());
    let mut register = |version| {
        let id = ProviderAccountId::generate();
        registry
            .register(
                ProviderAccount {
                    id,
                    provider_id: provider_id.clone(),
                    adapter_kind: AdapterKind::DirectModel,
                    credential_ref: None,
                },
                BillingBinding::Unresolved,
                FixtureFactory(version),
            )
            .unwrap();
        id
    };
    let offline = register(None);
    let incompatible = register(Some("v2"));
    let ready = register(Some("v1"));
    let versions = [ProtocolVersion("v1".into())];

    assert!(matches!(
        registry
            .connect(&provider_id, offline, &versions, &[])
            .await,
        Err(RegistryError::Adapter(AdapterError::Failure(_)))
    ));
    assert!(matches!(
        registry
            .connect(&provider_id, incompatible, &versions, &[])
            .await,
        Err(RegistryError::IncompatibleProtocol { .. })
    ));
    assert!(matches!(
        registry
            .connect(&ProviderId("other".into()), ready, &versions, &[])
            .await,
        Err(RegistryError::UnknownAccount)
    ));
    assert!(matches!(
        registry
            .connect(&provider_id, ready, &versions, &[OptionalOperation::Usage])
            .await,
        Err(RegistryError::Adapter(AdapterError::Unsupported(
            OptionalOperation::Usage
        )))
    ));
    let connection = registry
        .connect(
            &provider_id,
            ready,
            &versions,
            &[OptionalOperation::Catalog],
        )
        .await
        .unwrap();
    assert_eq!(connection.adapter.account().id, ready);
    assert_eq!(connection.protocol, versions[0]);
}

struct FixtureCredentials {
    values: Vec<(CredentialReference, &'static str)>,
    reads: std::sync::Arc<Mutex<Vec<CredentialReference>>>,
}

impl CredentialStore for FixtureCredentials {
    fn load(&self, reference: CredentialReference) -> Result<Secret, CredentialError> {
        self.reads.lock().unwrap().push(reference);
        let (_, value) = self
            .values
            .iter()
            .find(|(candidate, _)| *candidate == reference)
            .ok_or(CredentialError::Unavailable)?;
        Ok(Secret::from_value((*value).to_owned()).unwrap())
    }
}

struct CredentialCheckingFactory(&'static str);

impl AdapterFactory for CredentialCheckingFactory {
    fn connect<'a>(
        &'a self,
        context: AdapterContext<'a>,
        protocols: &'a [ProtocolVersion],
    ) -> AdapterFuture<'a, ConnectedAdapter> {
        Box::pin(async move {
            let secret = context.credential()?;
            assert_eq!(secret.as_ref().map(Secret::expose), Some(self.0));
            FixtureFactory(Some("v1")).connect(context, protocols).await
        })
    }
}

fn account(
    provider: &str,
    adapter_kind: AdapterKind,
    credential: CredentialRefId,
) -> ProviderAccount {
    ProviderAccount {
        id: ProviderAccountId::generate(),
        provider_id: ProviderId(provider.into()),
        adapter_kind,
        credential_ref: Some(credential),
    }
}

fn route(account: &ProviderAccount, model: &str) -> ModelRoute {
    ModelRoute {
        provider_id: account.provider_id.clone(),
        account_id: account.id,
        model_id: ModelId(model.into()),
    }
}

#[tokio::test]
async fn upstream_alias_shares_quota_without_sharing_credentials() {
    let credential = CredentialRefId::generate();
    let direct = account("openrouter", AdapterKind::DirectModel, credential);
    let indirect = account("opencode", AdapterKind::NativeAgent, credential);
    let missing = account("opencode", AdapterKind::NativeAgent, credential);

    let reference = |account: &ProviderAccount| CredentialReference {
        account_id: account.id,
        id: credential,
    };
    let reads = std::sync::Arc::new(Mutex::new(Vec::new()));
    let mut registry = AdapterRegistry::new(FixtureCredentials {
        values: vec![
            (reference(&direct), "direct-fixture-key"),
            (reference(&indirect), "indirect-fixture-key"),
        ],
        reads: reads.clone(),
    });
    let billing = BillingIdentity {
        provider_id: direct.provider_id.clone(),
        account_id: BillingAccountId::generate(),
    };
    let direct_route = route(&direct, "fixture-model");
    let indirect_route = route(&indirect, "openrouter/fixture-model");
    registry
        .register(
            direct.clone(),
            BillingBinding::Fixed(billing.clone()),
            CredentialCheckingFactory("direct-fixture-key"),
        )
        .unwrap();
    registry
        .register(
            indirect.clone(),
            BillingBinding::PerModel(HashMap::from([(
                indirect_route.model_id.clone(),
                billing.clone(),
            )])),
            CredentialCheckingFactory("indirect-fixture-key"),
        )
        .unwrap();
    registry
        .register(
            missing.clone(),
            BillingBinding::Unresolved,
            CredentialCheckingFactory("unused"),
        )
        .unwrap();

    let mut collision = direct.clone();
    collision.provider_id = indirect.provider_id.clone();
    assert!(matches!(
        registry.register(
            collision,
            BillingBinding::Unresolved,
            FixtureFactory(Some("v1"))
        ),
        Err(RegistryError::Duplicate)
    ));

    let versions = [ProtocolVersion("v1".into())];
    for account in [&direct, &indirect] {
        let connected = registry
            .connect(&account.provider_id, account.id, &versions, &[])
            .await
            .unwrap();
        assert_eq!(connected.adapter.account(), account);
    }
    assert!(matches!(
        registry
            .connect(&missing.provider_id, missing.id, &versions, &[])
            .await,
        Err(RegistryError::Adapter(AdapterError::Credential(
            CredentialError::Unavailable
        )))
    ));
    assert_eq!(
        *reads.lock().unwrap(),
        [
            reference(&direct),
            reference(&indirect),
            reference(&missing)
        ]
    );

    let direct_key = registry
        .quota_bucket(&direct_route, "free-requests")
        .unwrap();
    let indirect_key = registry
        .quota_bucket(&indirect_route, "free-requests")
        .unwrap();
    assert_eq!(direct_key, indirect_key);
    assert_ne!(
        direct_key,
        registry
            .quota_bucket(&indirect_route, "key-credits")
            .unwrap()
    );
    let temp = tempfile::tempdir().unwrap();
    let dirs = arma_store::StateDirs::with_root(temp.path().join("state")).unwrap();
    let bucket = QuotaBucket {
        key: direct_key.into(),
        unit: EvidenceUnit::Requests,
        reset: None,
    };
    dirs.open_user()
        .unwrap()
        .register_quota_bucket(&bucket)
        .unwrap();
    assert_eq!(
        dirs.open_user()
            .unwrap()
            .quota_bucket(&indirect_key.into())
            .unwrap(),
        Some(bucket)
    );
    assert!(matches!(
        registry.quota_bucket(&route(&indirect, "unmapped-model"), "free-requests"),
        Err(RegistryError::UnresolvedBilling)
    ));
    assert!(matches!(
        registry.quota_bucket(&route(&missing, "fixture-model"), "free-requests"),
        Err(RegistryError::UnresolvedBilling)
    ));
}
