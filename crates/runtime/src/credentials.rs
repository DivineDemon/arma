//! Credential handling for trusted coordinator adapters. Worker tool dispatch
//! uses the existing sandbox path, which admits no credentials.

use std::{ffi::OsStr, fs, process::Command};

use arma_domain::{CredentialRefId, ProviderAccount, ProviderAccountId, Secret};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    permissions::{self, Denial, Effect, PermissionPolicy, Subject},
    subprocess::{self, Cancellation, Limits, ProcessExitEvidence, SupervisorError},
};

const MAX_SECRET_BYTES: usize = 4096;
const REDACTION: &[u8] = b"[redacted]";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialReference {
    pub account_id: ProviderAccountId,
    pub id: CredentialRefId,
}

#[derive(Debug, Error)]
pub enum CredentialError {
    #[error("credential has no grant for this account, attempt, lease or invocation")]
    Scope,
    #[error("invalid credential environment variable")]
    InvalidVariable,
    #[error("credential is unavailable from the OS keyring")]
    Unavailable,
    #[error("credential value is invalid")]
    InvalidValue,
    #[error(transparent)]
    Permission(#[from] Denial),
    #[error(transparent)]
    Process(#[from] SupervisorError),
}

pub trait CredentialStore {
    fn load(&self, reference: CredentialReference) -> Result<Secret, CredentialError>;
}

/// Load only the configured credential for the coordinator-selected account.
pub fn load_account_credential(
    store: &(impl CredentialStore + ?Sized),
    account: &ProviderAccount,
) -> Result<Option<Secret>, CredentialError> {
    account
        .credential_ref
        .map(|id| {
            load(
                store,
                CredentialReference {
                    account_id: account.id,
                    id,
                },
            )
        })
        .transpose()
}

fn load(
    store: &(impl CredentialStore + ?Sized),
    reference: CredentialReference,
) -> Result<Secret, CredentialError> {
    let secret = store
        .load(reference)
        .map_err(|_| CredentialError::Unavailable)?;
    validate_secret(&secret)?;
    Ok(secret)
}

pub struct OsKeyring;

impl OsKeyring {
    /// Provision through trusted input. Errors are intentionally stripped of
    /// backend diagnostics, which can include passwords or undecodable bytes.
    pub fn store(reference: CredentialReference, secret: &Secret) -> Result<(), CredentialError> {
        validate_secret(secret)?;
        entry(reference)?
            .set_password(secret.expose())
            .map_err(|_| CredentialError::Unavailable)
    }

    pub fn forget(reference: CredentialReference) -> Result<(), CredentialError> {
        match entry(reference)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => Err(CredentialError::Unavailable),
        }
    }
}

impl CredentialStore for OsKeyring {
    fn load(&self, reference: CredentialReference) -> Result<Secret, CredentialError> {
        let value = entry(reference)?
            .get_password()
            .map_err(|_| CredentialError::Unavailable)?;
        let secret = Secret::from_value(value).map_err(|_| CredentialError::InvalidValue)?;
        validate_secret(&secret)?;
        Ok(secret)
    }
}

fn entry(reference: CredentialReference) -> Result<keyring::Entry, CredentialError> {
    let account = format!("{}/{}", reference.account_id, reference.id);
    keyring::Entry::new("dev.arma.credentials", &account).map_err(|_| CredentialError::Unavailable)
}

fn validate_secret(secret: &Secret) -> Result<(), CredentialError> {
    if secret.expose().len() > MAX_SECRET_BYTES {
        return Err(CredentialError::InvalidValue);
    }
    Ok(())
}

/// Construct from trusted coordinator state. In particular, the command is
/// the exact approved adapter invocation, with an owner-controlled directory.
pub struct CredentialGrant<'a> {
    pub reference: CredentialReference,
    pub subject: Subject,
    pub consumer: &'a permissions::Command,
    pub variable: &'a str,
}

impl CredentialGrant<'_> {
    /// Dispatch a trusted adapter helper with a cleared environment. Scope
    /// authorizes this operation separately from sandboxed worker actions.
    /// The helper and its children can read the credential in their environment.
    pub fn run(
        &self,
        store: &impl CredentialStore,
        account: &ProviderAccount,
        policy: &PermissionPolicy,
        active: Subject,
        limits: Limits,
        cancel: &Cancellation,
    ) -> Result<ProcessExitEvidence, CredentialError> {
        if self.subject != active
            || self.reference.account_id != account.id
            || Some(self.reference.id) != account.credential_ref
        {
            return Err(CredentialError::Scope);
        }
        let command = self.consumer;
        policy.authorize(active, &[Effect::Execute(command)])?;
        // Restrict injection to credential variables. Loader, shell startup
        // and ordinary configuration variables are outside this namespace.
        if !valid_variable(self.variable) {
            return Err(CredentialError::InvalidVariable);
        }
        for path in [&command.executable, &command.working_dir] {
            if fs::canonicalize(path).ok().as_ref() != Some(path) {
                return Err(CredentialError::Scope);
            }
        }
        let secret = load(store, self.reference)?;
        let mut launch = Command::new(&command.executable);
        launch.args(&command.args);
        Ok(subprocess::supervise_credential(
            launch,
            &command.working_dir,
            limits,
            cancel,
            &[(self.variable, OsStr::new(secret.expose()))],
        )?)
    }
}

fn valid_variable(name: &str) -> bool {
    const SUFFIXES: &[&str] = &["_API_KEY", "_TOKEN", "_PASSWORD", "_SECRET"];
    matches!(name.as_bytes(), [first, ..] if first.is_ascii_uppercase())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
        && !name.starts_with("LD_")
        && !name.starts_with("DYLD_")
        && SUFFIXES
            .iter()
            .any(|suffix| name.len() > suffix.len() && name.ends_with(suffix))
}

/// Exact-value redaction for trusted diagnostics and prompt assembly. Apply
/// to the complete bytes before truncating or adding them to an output sink.
/// Arbitrary output from credential-bearing children is discarded instead.
pub fn redact(input: &[u8], secrets: &[&Secret]) -> Vec<u8> {
    let mut ranges = Vec::new();
    for secret in secrets {
        let bytes = secret.expose().as_bytes();
        for (start, window) in input.windows(bytes.len()).enumerate() {
            if window == bytes {
                ranges.push((start, start + bytes.len()));
            }
        }
    }
    ranges.sort_unstable();
    let mut redacted = Vec::new();
    let mut cursor = 0;
    for (start, end) in ranges {
        if start >= cursor {
            redacted.extend_from_slice(&input[cursor..start]);
            redacted.extend_from_slice(REDACTION);
        }
        cursor = cursor.max(end);
    }
    redacted.extend_from_slice(&input[cursor..]);
    // A marker or its neighboring bytes can themselves spell a secret.
    if secrets.iter().any(|secret| {
        redacted
            .windows(secret.expose().len())
            .any(|window| window == secret.expose().as_bytes())
    }) {
        redacted.clear();
    }
    redacted
}

#[cfg(test)]
mod tests;
