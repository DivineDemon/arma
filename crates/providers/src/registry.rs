//! Account-specific adapter factories and protocol negotiation.

use std::collections::{HashMap, hash_map::Entry};

use arma_domain::{
    BillingIdentity, ModelId, ModelRoute, ProviderAccount, ProviderAccountId, ProviderId,
    QuotaBucketKey, Secret,
};
use arma_runtime::credentials::{CredentialStore, OsKeyring, load_account_credential};
use thiserror::Error;

use crate::adapter::{
    AdapterError, AdapterFuture, AdapterResult, OptionalOperation, ProviderAdapter,
};

/// Provider-specific wire version. Versions are opaque and compared exactly.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProtocolVersion(pub String);

pub struct ConnectedAdapter {
    pub adapter: Box<dyn ProviderAdapter>,
    pub protocol: ProtocolVersion,
}

/// Trusted factory input. A connection can resolve only its configured account
/// credential. Billing aliases never select another account's credentials.
pub struct AdapterContext<'a> {
    account: &'a ProviderAccount,
    credentials: &'a (dyn CredentialStore + Send + Sync),
}

impl AdapterContext<'_> {
    pub fn account(&self) -> &ProviderAccount {
        self.account
    }

    pub fn credential(&self) -> AdapterResult<Option<Secret>> {
        Ok(load_account_credential(self.credentials, self.account)?)
    }
}

/// Billing mappings supplied by the trusted coordinator. A route whose
/// upstream can change by model requires an explicit per-model binding.
pub enum BillingBinding {
    Unresolved,
    Fixed(BillingIdentity),
    PerModel(HashMap<ModelId, BillingIdentity>),
}

pub trait AdapterFactory: Send + Sync {
    /// Establish the connection and report the wire version observed during
    /// initialization. The registry checks it before handing out the adapter.
    fn connect<'a>(
        &'a self,
        context: AdapterContext<'a>,
        accepted_protocols: &'a [ProtocolVersion],
    ) -> AdapterFuture<'a, ConnectedAdapter>;
}

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("adapter account is already registered")]
    Duplicate,
    #[error("no adapter registered for this provider and account")]
    UnknownAccount,
    #[error("factory returned an adapter for a different account configuration")]
    AccountMismatch,
    #[error("billing identity is unresolved for this model route")]
    UnresolvedBilling,
    #[error("incompatible protocol {actual:?}; accepted versions: {accepted:?}")]
    IncompatibleProtocol {
        actual: ProtocolVersion,
        accepted: Vec<ProtocolVersion>,
    },
    #[error(transparent)]
    Adapter(#[from] AdapterError),
}

pub struct AdapterRegistry {
    entries: HashMap<ProviderAccountId, Registration>,
    credentials: Box<dyn CredentialStore + Send + Sync>,
}

impl Default for AdapterRegistry {
    fn default() -> Self {
        Self::new(OsKeyring)
    }
}

struct Registration {
    account: ProviderAccount,
    factory: Box<dyn AdapterFactory>,
    billing: BillingBinding,
}

impl AdapterRegistry {
    pub fn new(credentials: impl CredentialStore + Send + Sync + 'static) -> Self {
        Self {
            entries: HashMap::new(),
            credentials: Box::new(credentials),
        }
    }

    pub fn register(
        &mut self,
        account: ProviderAccount,
        billing: BillingBinding,
        factory: impl AdapterFactory + 'static,
    ) -> Result<(), RegistryError> {
        match self.entries.entry(account.id) {
            Entry::Occupied(_) => Err(RegistryError::Duplicate),
            Entry::Vacant(entry) => {
                entry.insert(Registration {
                    account,
                    factory: Box::new(factory),
                    billing,
                });
                Ok(())
            }
        }
    }

    fn registration(
        &self,
        provider: &ProviderId,
        account: ProviderAccountId,
    ) -> Result<&Registration, RegistryError> {
        self.entries
            .get(&account)
            .filter(|entry| &entry.account.provider_id == provider)
            .ok_or(RegistryError::UnknownAccount)
    }

    pub fn billing_identity(&self, route: &ModelRoute) -> Result<&BillingIdentity, RegistryError> {
        let entry = self.registration(&route.provider_id, route.account_id)?;
        let billing = match &entry.billing {
            BillingBinding::Unresolved => None,
            BillingBinding::Fixed(identity) => Some(identity),
            BillingBinding::PerModel(models) => models.get(&route.model_id),
        };
        billing.ok_or(RegistryError::UnresolvedBilling)
    }

    pub fn quota_bucket(
        &self,
        route: &ModelRoute,
        canonical_bucket: &str,
    ) -> Result<QuotaBucketKey, RegistryError> {
        Ok(QuotaBucketKey {
            billing: self.billing_identity(route)?.clone(),
            bucket: canonical_bucket.into(),
        })
    }

    pub async fn connect(
        &self,
        provider: &ProviderId,
        account: ProviderAccountId,
        accepted_protocols: &[ProtocolVersion],
        required_operations: &[OptionalOperation],
    ) -> Result<ConnectedAdapter, RegistryError> {
        let entry = self.registration(provider, account)?;
        let context = AdapterContext {
            account: &entry.account,
            credentials: self.credentials.as_ref(),
        };
        let connected = entry.factory.connect(context, accepted_protocols).await?;
        if connected.adapter.account() != &entry.account {
            return Err(RegistryError::AccountMismatch);
        }
        if !accepted_protocols.contains(&connected.protocol) {
            return Err(RegistryError::IncompatibleProtocol {
                actual: connected.protocol,
                accepted: accepted_protocols.to_vec(),
            });
        }
        for operation in required_operations {
            require_operation(connected.adapter.as_ref(), *operation)?;
        }
        Ok(connected)
    }
}

fn require_operation(
    adapter: &dyn ProviderAdapter,
    operation: OptionalOperation,
) -> AdapterResult<()> {
    match operation {
        OptionalOperation::Catalog => adapter.catalog_provider().map(|_| ()),
        OptionalOperation::Quota => adapter.quota_provider().map(|_| ()),
        OptionalOperation::ResumeSession => adapter.session_resumption().map(|_| ()),
        OptionalOperation::CancelTurn => adapter.turn_cancellation().map(|_| ()),
        OptionalOperation::Usage => adapter.usage_provider().map(|_| ()),
        OptionalOperation::SelectSessionModel => adapter.session_selection().map(|_| ()),
    }
}

/// Result of querying one adapter capability.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DiagnosticValue<T> {
    Supported { value: T },
    Unsupported,
    Failed { error: String },
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FeatureDiagnostic {
    pub name: String,
    pub value: DiagnosticValue<serde_json::Value>,
    pub source: DiagnosticSource,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DiagnosticSource {
    pub interface: String,
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AdapterDiagnostics {
    pub provider_id: ProviderId,
    pub account_id: ProviderAccountId,
    pub adapter_kind: arma_domain::AdapterKind,
    pub protocol: DiagnosticValue<ProtocolVersion>,
    pub authentication: DiagnosticValue<crate::adapter::AuthStatus>,
    pub health: DiagnosticValue<crate::adapter::Health>,
    pub features: Vec<FeatureDiagnostic>,
}

impl AdapterRegistry {
    /// Query diagnostics for one registered account. Each optional query is
    /// isolated so one failure cannot hide the remaining feature states.
    pub async fn diagnostics(
        &self,
        provider: &ProviderId,
        account: ProviderAccountId,
        accepted_protocols: &[ProtocolVersion],
    ) -> Result<AdapterDiagnostics, RegistryError> {
        let entry = self.registration(provider, account)?;
        let connected = entry
            .factory
            .connect(
                AdapterContext {
                    account: &entry.account,
                    credentials: self.credentials.as_ref(),
                },
                accepted_protocols,
            )
            .await;
        let (protocol, authentication, health, features) = match connected {
            Ok(connected) if connected.adapter.account() == &entry.account => {
                let source = DiagnosticSource {
                    interface: provider.0.clone(),
                    version: Some(connected.protocol.0.clone()),
                };
                let protocol = if accepted_protocols.contains(&connected.protocol) {
                    DiagnosticValue::Supported {
                        value: connected.protocol.clone(),
                    }
                } else {
                    DiagnosticValue::Failed {
                        error: "incompatible protocol".into(),
                    }
                };
                let authentication = diagnostic_query(connected.adapter.auth_status().await);
                let health = diagnostic_query(connected.adapter.health().await);
                let features = feature_diagnostics(connected.adapter.as_ref(), source).await;
                (protocol, authentication, health, features)
            }
            Ok(_) => (
                DiagnosticValue::Failed {
                    error: "factory account mismatch".into(),
                },
                DiagnosticValue::Unsupported,
                DiagnosticValue::Unsupported,
                Vec::new(),
            ),
            Err(error) => {
                let error = safe_diagnostic_error(&RegistryError::Adapter(error));
                (
                    DiagnosticValue::Failed {
                        error: error.clone(),
                    },
                    DiagnosticValue::Failed {
                        error: error.clone(),
                    },
                    DiagnosticValue::Failed { error },
                    Vec::new(),
                )
            }
        };
        Ok(AdapterDiagnostics {
            provider_id: entry.account.provider_id.clone(),
            account_id: entry.account.id,
            adapter_kind: entry.account.adapter_kind,
            protocol,
            authentication,
            health,
            features,
        })
    }
}

fn safe_diagnostic_error(error: &RegistryError) -> String {
    match error {
        RegistryError::Adapter(AdapterError::Unsupported(operation)) => {
            format!("unsupported operation: {operation:?}")
        }
        RegistryError::Adapter(AdapterError::EventContract(_)) => "event contract error".into(),
        RegistryError::Adapter(AdapterError::Provider(failure)) => {
            format!("provider failure: {:?}", failure.kind)
        }
        RegistryError::Adapter(AdapterError::Credential(error)) => {
            format!("credential error: {error}")
        }
        RegistryError::Adapter(AdapterError::Failure(_)) => "adapter connection failed".into(),
        RegistryError::Adapter(AdapterError::HandoffRequired(reason)) => reason.to_string(),
        RegistryError::Duplicate => "duplicate account registration".into(),
        RegistryError::UnknownAccount => "account not registered".into(),
        RegistryError::AccountMismatch => "factory account mismatch".into(),
        RegistryError::UnresolvedBilling => "billing identity unresolved".into(),
        RegistryError::IncompatibleProtocol { .. } => "incompatible protocol".into(),
    }
}

fn diagnostic_query<T>(result: AdapterResult<T>) -> DiagnosticValue<T> {
    match result {
        Ok(value) => DiagnosticValue::Supported { value },
        Err(AdapterError::Unsupported(_)) => DiagnosticValue::Unsupported,
        Err(error) => DiagnosticValue::Failed {
            error: safe_diagnostic_error(&RegistryError::Adapter(error)),
        },
    }
}

async fn feature_diagnostics(
    adapter: &dyn ProviderAdapter,
    source: DiagnosticSource,
) -> Vec<FeatureDiagnostic> {
    use crate::adapter::OptionalOperation as Operation;
    let operations = [
        ("catalog", Operation::Catalog),
        ("quota", Operation::Quota),
        ("session_resume", Operation::ResumeSession),
        ("turn_cancel", Operation::CancelTurn),
        ("usage", Operation::Usage),
        ("session_selection", Operation::SelectSessionModel),
    ];
    operations
        .into_iter()
        .map(|(name, operation)| {
            let result = require_operation(adapter, operation);
            FeatureDiagnostic {
                name: name.into(),
                value: match result {
                    Ok(()) => DiagnosticValue::Supported {
                        value: serde_json::Value::Bool(true),
                    },
                    Err(AdapterError::Unsupported(_)) => DiagnosticValue::Unsupported,
                    Err(error) => DiagnosticValue::Failed {
                        error: safe_diagnostic_error(&RegistryError::Adapter(error)),
                    },
                },
                source: source.clone(),
            }
        })
        .collect()
}
