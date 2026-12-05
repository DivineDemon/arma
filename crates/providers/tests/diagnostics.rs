use std::future::ready;

use arma_domain::{
    AdapterKind, CredentialRefId, ProviderAccount, ProviderAccountId, ProviderId, Secret,
};
use arma_providers::{
    adapter::*,
    registry::{
        AdapterContext, AdapterFactory, AdapterRegistry, BillingBinding, ConnectedAdapter,
        DiagnosticValue, ProtocolVersion,
    },
    transport,
};
use arma_runtime::credentials::{CredentialError, CredentialReference, CredentialStore};

struct NoCredentials;
impl CredentialStore for NoCredentials {
    fn load(&self, _: CredentialReference) -> Result<Secret, CredentialError> {
        Err(CredentialError::Unavailable)
    }
}

struct Factory;
impl AdapterFactory for Factory {
    fn connect<'a>(
        &'a self,
        context: AdapterContext<'a>,
        _: &'a [ProtocolVersion],
    ) -> AdapterFuture<'a, ConnectedAdapter> {
        Box::pin(ready(Ok(ConnectedAdapter {
            adapter: Box::new(PartialAdapter(context.account().clone())),
            protocol: ProtocolVersion("fixture-v1".into()),
        })))
    }
}

struct PartialAdapter(ProviderAccount);
impl ProviderAdapter for PartialAdapter {
    fn account(&self) -> &ProviderAccount {
        &self.0
    }

    fn auth_status(&self) -> AdapterFuture<'_, AuthStatus> {
        Box::pin(ready(Err(AdapterError::Failure(
            "private-key-shaped-error".into(),
        ))))
    }

    fn health(&self) -> AdapterFuture<'_, Health> {
        Box::pin(ready(Ok(Health::Healthy)))
    }

    fn open_session(&self, _: SessionRequest) -> AdapterFuture<'_, OpenedSession> {
        Box::pin(ready(Err(AdapterError::Unsupported(
            OptionalOperation::ResumeSession,
        ))))
    }

    fn stream_turn(&self, _: TurnRequest) -> AdapterFuture<'_, TurnStream> {
        Box::pin(ready(Err(AdapterError::Unsupported(
            OptionalOperation::Usage,
        ))))
    }

    fn close_session(&self, _: arma_domain::SessionId) -> AdapterFuture<'_, ()> {
        Box::pin(ready(Ok(())))
    }

    fn catalog_provider(&self) -> AdapterResult<&dyn CatalogProvider> {
        Err(AdapterError::Unsupported(OptionalOperation::Catalog))
    }
}

#[tokio::test]
async fn diagnostics_report_observed_version_auth_feature_and_source_without_secrets() {
    let provider = ProviderId("fixture".into());
    let account = ProviderAccount {
        id: ProviderAccountId::generate(),
        provider_id: provider.clone(),
        adapter_kind: AdapterKind::NativeAgent,
        credential_ref: Some(CredentialRefId::generate()),
    };
    let id = account.id;
    let mut registry = AdapterRegistry::new(NoCredentials);
    registry
        .register(account, BillingBinding::Unresolved, Factory)
        .unwrap();
    let diagnostics = registry
        .diagnostics(&provider, id, &[ProtocolVersion("fixture-v1".into())])
        .await
        .unwrap();
    assert!(matches!(
        diagnostics.protocol,
        DiagnosticValue::Supported { .. }
    ));
    assert!(matches!(
        diagnostics.authentication,
        DiagnosticValue::Failed { .. }
    ));
    let json = serde_json::to_string(&diagnostics).unwrap();
    assert!(!json.contains("private-key"));
    assert!(!json.contains("credential"));
    let catalog = diagnostics
        .features
        .iter()
        .find(|feature| feature.name == "catalog")
        .unwrap();
    assert!(matches!(catalog.value, DiagnosticValue::Unsupported));
    assert_eq!(catalog.source.interface, "fixture");
    assert_eq!(catalog.source.version.as_deref(), Some("fixture-v1"));

    let failed = registry.diagnostics(&provider, id, &[]).await.unwrap();
    assert!(matches!(failed.protocol, DiagnosticValue::Failed { .. }));
    assert!(matches!(failed.health, DiagnosticValue::Failed { .. }));
    assert!(failed.features.is_empty());
    let encoded = serde_json::to_string(&failed).unwrap();
    assert!(serde_json::from_str::<serde_json::Value>(&encoded).is_ok());
}

#[test]
fn transport_diagnostics_are_machine_readable_and_keep_missing_features_explicit() {
    let diagnostics = transport::diagnostics();
    let json = serde_json::to_value(diagnostics).unwrap();
    assert_eq!(json["transport"], "arma-provider-transports");
    assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
    assert!(
        json["features"]
            .as_array()
            .unwrap()
            .iter()
            .any(|feature| feature["name"] == "http_event_reconnect"
                && feature["supported"] == false)
    );
    assert!(
        json["features"]
            .as_array()
            .unwrap()
            .iter()
            .any(|feature| feature["name"] == "stdio_json_rpc" && feature["supported"] == true)
    );
}

struct ReadyFactory;
impl AdapterFactory for ReadyFactory {
    fn connect<'a>(
        &'a self,
        context: AdapterContext<'a>,
        _: &'a [ProtocolVersion],
    ) -> AdapterFuture<'a, ConnectedAdapter> {
        Box::pin(ready(Ok(ConnectedAdapter {
            adapter: Box::new(ReadyAdapter(context.account().clone())),
            protocol: ProtocolVersion("fixture-v1".into()),
        })))
    }
}

struct ReadyAdapter(ProviderAccount);
impl ProviderAdapter for ReadyAdapter {
    fn account(&self) -> &ProviderAccount {
        &self.0
    }

    fn auth_status(&self) -> AdapterFuture<'_, AuthStatus> {
        Box::pin(ready(Ok(AuthStatus::Authenticated)))
    }

    fn health(&self) -> AdapterFuture<'_, Health> {
        Box::pin(ready(Ok(Health::Healthy)))
    }

    fn open_session(&self, _: SessionRequest) -> AdapterFuture<'_, OpenedSession> {
        Box::pin(ready(Err(AdapterError::Unsupported(
            OptionalOperation::ResumeSession,
        ))))
    }

    fn stream_turn(&self, _: TurnRequest) -> AdapterFuture<'_, TurnStream> {
        Box::pin(ready(Err(AdapterError::Unsupported(
            OptionalOperation::Usage,
        ))))
    }

    fn close_session(&self, _: arma_domain::SessionId) -> AdapterFuture<'_, ()> {
        Box::pin(ready(Ok(())))
    }
}

#[tokio::test]
async fn conformance_reports_path_and_spend_caps_without_secrets() {
    use arma_domain::AdapterKind;
    use arma_providers::conformance::{ExecutionPath, assess};

    for kind in [AdapterKind::NativeAgent, AdapterKind::DirectModel] {
        let provider = ProviderId(
            match kind {
                AdapterKind::NativeAgent => "fixture-native",
                AdapterKind::DirectModel => "fixture-direct",
            }
            .into(),
        );
        let account = ProviderAccount {
            id: ProviderAccountId::generate(),
            provider_id: provider.clone(),
            adapter_kind: kind,
            credential_ref: Some(CredentialRefId::generate()),
        };
        let id = account.id;
        let mut registry = AdapterRegistry::new(NoCredentials);
        registry
            .register(account, BillingBinding::Unresolved, ReadyFactory)
            .unwrap();
        let report = registry
            .conformance(&provider, id, &[ProtocolVersion("fixture-v1".into())])
            .await
            .unwrap();
        assert_eq!(
            report.expected_path,
            match kind {
                AdapterKind::NativeAgent => ExecutionPath::NativeAgentTurn,
                AdapterKind::DirectModel => ExecutionPath::DirectModelChat,
            }
        );
        let DiagnosticValue::Supported { value: path } = &report.path else {
            panic!("expected path checks");
        };
        assert!(path.protocol_compatible && path.authentication_ready && path.health_ready);
        let DiagnosticValue::Supported { value: spend } = &report.spend else {
            panic!("expected spend checks");
        };
        assert!(spend.zero_additional_spend_required);
        assert!(spend.coordinator_evidence_required);
        assert!(spend.output_bound_required);
        assert_eq!(
            spend.provider_fallback_disabled,
            kind == AdapterKind::DirectModel
        );
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("credential"));
        assert!(!json.contains("private-key"));
        // assess stays pure for offline snapshots
        let again = assess(report.adapter.clone(), report.transport.clone());
        assert_eq!(again.expected_path, report.expected_path);
    }
}
