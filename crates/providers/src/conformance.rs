//! Shared readiness report for native and direct provider routes.
//!
//! Diagnostics stay non-inferring. Spend and containment attestation remain
//! coordinator-owned evidence and appear only as required gates here.

use arma_domain::AdapterKind;
use serde::{Deserialize, Serialize};

use crate::{
    adapter::{AuthStatus, Health},
    registry::{
        AdapterDiagnostics, AdapterRegistry, DiagnosticValue, ProtocolVersion, RegistryError,
    },
    transport::{self, TransportDiagnostics},
};

/// Expected execution surface for the registered adapter kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionPath {
    NativeAgentTurn,
    DirectModelChat,
}

/// Cheap path checks derived from protocol, authentication and health.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathChecks {
    pub protocol_compatible: bool,
    pub authentication_ready: bool,
    pub health_ready: bool,
}

/// Spend and dispatch caps that must hold before an admitted smoke or turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendChecks {
    pub zero_additional_spend_required: bool,
    pub coordinator_evidence_required: bool,
    pub provider_fallback_disabled: bool,
    pub output_bound_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformanceReport {
    pub adapter: AdapterDiagnostics,
    pub transport: TransportDiagnostics,
    pub expected_path: ExecutionPath,
    pub path: DiagnosticValue<PathChecks>,
    pub spend: DiagnosticValue<SpendChecks>,
}

impl AdapterRegistry {
    /// Build a machine-readable conformance report without submitting inference.
    pub async fn conformance(
        &self,
        provider: &arma_domain::ProviderId,
        account: arma_domain::ProviderAccountId,
        accepted_protocols: &[ProtocolVersion],
    ) -> Result<ConformanceReport, RegistryError> {
        let adapter = self
            .diagnostics(provider, account, accepted_protocols)
            .await?;
        Ok(assess(adapter, transport::diagnostics()))
    }
}

/// Derive path and spend expectations for any adapter diagnostics snapshot.
pub fn assess(adapter: AdapterDiagnostics, transport: TransportDiagnostics) -> ConformanceReport {
    let expected_path = match adapter.adapter_kind {
        AdapterKind::NativeAgent => ExecutionPath::NativeAgentTurn,
        AdapterKind::DirectModel => ExecutionPath::DirectModelChat,
    };
    let path = path_checks(&adapter);
    let spend = DiagnosticValue::Supported {
        value: SpendChecks {
            zero_additional_spend_required: true,
            coordinator_evidence_required: true,
            provider_fallback_disabled: matches!(expected_path, ExecutionPath::DirectModelChat),
            output_bound_required: true,
        },
    };
    ConformanceReport {
        adapter,
        transport,
        expected_path,
        path,
        spend,
    }
}

fn path_checks(adapter: &AdapterDiagnostics) -> DiagnosticValue<PathChecks> {
    let protocol_compatible = matches!(adapter.protocol, DiagnosticValue::Supported { .. });
    let authentication_ready = matches!(
        &adapter.authentication,
        DiagnosticValue::Supported {
            value: AuthStatus::Authenticated | AuthStatus::NoAuthenticationNeeded
        }
    );
    let health_ready = matches!(
        &adapter.health,
        DiagnosticValue::Supported {
            value: Health::Healthy | Health::Degraded
        }
    );
    DiagnosticValue::Supported {
        value: PathChecks {
            protocol_compatible,
            authentication_ready,
            health_ready,
        },
    }
}
