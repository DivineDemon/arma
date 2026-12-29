//! Credential handling for trusted coordinator adapters. Worker tool dispatch
//! uses the existing sandbox path, which admits no credentials.

mod keystore;
mod redact;

use std::{ffi::OsStr, fs, process::Command};

use arma_domain::{CredentialRefId, ProviderAccount, ProviderAccountId, Secret};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

use crate::{
    permissions::{self, Denial, Effect, PermissionPolicy, Subject},
    subprocess::{self, Cancellation, Limits, ProcessExitEvidence, SupervisorError},
};

pub use self::{
    keystore::{EncryptedFileKeystore, FallbackCredentialStore, KeystoreFailure},
    redact::redact,
};

pub(crate) const MAX_SECRET_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialReference {
    pub account_id: ProviderAccountId,
    pub id: CredentialRefId,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum KeyringFailure {
    #[error("no matching entry in OS keyring")]
    NotFound,
    #[error("OS keyring entry contains non-UTF-8 bytes")]
    BadEncoding,
    #[error("OS keyring attribute '{attribute}' exceeds platform limit of {max_chars} chars")]
    AttributeTooLong {
        attribute: &'static str,
        max_chars: u32,
    },
    #[error("OS keyring attribute '{attribute}' was rejected as invalid")]
    InvalidAttribute { attribute: &'static str },
    #[error("OS keyring entry matched {matches} ambiguous credentials")]
    Ambiguous { matches: usize },
    #[error("OS keyring storage access denied or locked: {detail}")]
    NoStorageAccess { detail: String },
    #[error("OS keyring platform failure: {detail}")]
    PlatformFailure { detail: String },
}

#[derive(Debug, Error)]
pub enum CredentialError {
    #[error("credential has no grant for this account, attempt, lease or invocation")]
    Scope,
    #[error("invalid credential environment variable")]
    InvalidVariable,
    #[error("credential is unavailable from the OS keyring")]
    Unavailable,
    #[error(transparent)]
    Keyring(#[from] KeyringFailure),
    #[error(transparent)]
    Keystore(#[from] KeystoreFailure),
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
    let secret = store.load(reference)?;
    validate_secret(&secret)?;
    Ok(secret)
}

pub struct OsKeyring;

impl OsKeyring {
    /// Provision through trusted input. Concrete keyring and fallback diagnostics
    /// are preserved in sanitized form while secret bytes are never formatted.
    pub fn store(reference: CredentialReference, secret: &Secret) -> Result<(), CredentialError> {
        validate_secret(secret)?;
        let primary_result = entry(reference).and_then(|item| {
            item.set_password(secret.expose())
                .map_err(|err| CredentialError::Keyring(classify_keyring_error(err)))
        });
        match primary_result {
            Ok(()) => Ok(()),
            #[cfg(target_os = "linux")]
            Err(primary_err) if keystore::allows_headless_fallback(&primary_err) => {
                if keystore::SecretServiceCli::is_available()
                    && keystore::SecretServiceCli::store(reference, secret).is_ok()
                {
                    return Ok(());
                }
                EncryptedFileKeystore::open_default()?.store(reference, secret)
            }
            Err(err) => Err(err),
        }
    }

    pub fn forget(reference: CredentialReference) -> Result<(), CredentialError> {
        let primary_result = match entry(reference) {
            Ok(item) => match item.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(err) => Err(CredentialError::Keyring(classify_keyring_error(err))),
            },
            Err(err) => Err(err),
        };

        #[cfg(target_os = "linux")]
        {
            let _ = keystore::SecretServiceCli::forget(reference);
            if let Some(fallback) = EncryptedFileKeystore::open_default_existing()? {
                fallback.forget(reference)?;
            }
            if let Err(err) = primary_result
                && !keystore::allows_headless_fallback(&err)
            {
                return Err(err);
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            primary_result
        }
    }
}

impl CredentialStore for OsKeyring {
    fn load(&self, reference: CredentialReference) -> Result<Secret, CredentialError> {
        let primary_result = entry(reference).and_then(|item| match item.get_password() {
            Ok(value) => {
                let secret =
                    Secret::from_value(value).map_err(|_| CredentialError::InvalidValue)?;
                validate_secret(&secret)?;
                Ok(secret)
            }
            Err(err) => Err(CredentialError::Keyring(classify_keyring_error(err))),
        });

        match primary_result {
            Ok(secret) => Ok(secret),
            #[cfg(target_os = "linux")]
            Err(primary_err) if keystore::allows_headless_fallback(&primary_err) => {
                if keystore::SecretServiceCli::is_available() {
                    match keystore::SecretServiceCli::load(reference) {
                        Ok(secret) => return Ok(secret),
                        Err(CredentialError::Keyring(KeyringFailure::NotFound)) => {}
                        Err(CredentialError::Keyring(KeyringFailure::NoStorageAccess {
                            ..
                        }))
                        | Err(CredentialError::Keyring(KeyringFailure::PlatformFailure {
                            ..
                        })) => {}
                        Err(fatal) => return Err(fatal),
                    }
                }
                if let Some(fallback) = EncryptedFileKeystore::open_default_existing()? {
                    match fallback.load(reference) {
                        Ok(secret) => return Ok(secret),
                        Err(CredentialError::Keystore(KeystoreFailure::NotFound)) => {}
                        Err(fatal) => return Err(fatal),
                    }
                }
                Err(primary_err)
            }
            Err(err) => Err(err),
        }
    }
}

fn entry(reference: CredentialReference) -> Result<keyring::Entry, CredentialError> {
    let account = format!("{}/{}", reference.account_id, reference.id);
    keyring::Entry::new("dev.arma.credentials", &account)
        .map_err(|err| CredentialError::Keyring(classify_keyring_error(err)))
}

/// Convert a [`keyring::Error`] into a concrete, sanitized [`KeyringFailure`]
/// while zeroizing any undecodable password bytes attached to the error.
pub fn classify_keyring_error(err: keyring::Error) -> KeyringFailure {
    match err {
        keyring::Error::NoEntry => KeyringFailure::NotFound,
        keyring::Error::BadEncoding(mut raw_bytes) => {
            raw_bytes.zeroize();
            KeyringFailure::BadEncoding
        }
        keyring::Error::TooLong(attr, max_chars) => KeyringFailure::AttributeTooLong {
            attribute: sanitize_attribute_name(&attr),
            max_chars,
        },
        keyring::Error::Invalid(attr, _reason) => KeyringFailure::InvalidAttribute {
            attribute: sanitize_attribute_name(&attr),
        },
        keyring::Error::Ambiguous(items) => KeyringFailure::Ambiguous {
            matches: items.len(),
        },
        keyring::Error::NoStorageAccess(platform_err) => KeyringFailure::NoStorageAccess {
            detail: sanitize_platform_error(platform_err.as_ref()),
        },
        keyring::Error::PlatformFailure(platform_err) => KeyringFailure::PlatformFailure {
            detail: sanitize_platform_error(platform_err.as_ref()),
        },
        _ => KeyringFailure::PlatformFailure {
            detail: "unrecognized keyring error variant".into(),
        },
    }
}

fn sanitize_attribute_name(attr: &str) -> &'static str {
    match attr {
        "service" => "service",
        "user" | "username" | "account" => "account",
        "target" => "target",
        "password" | "secret" => "secret",
        _ => "attribute",
    }
}

fn sanitize_platform_error(err: &(dyn std::error::Error + 'static)) -> String {
    let mut cursor: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(current) = cursor {
        if let Some(io_err) = current.downcast_ref::<std::io::Error>() {
            return match io_err.raw_os_error() {
                Some(code) => format!("{:?} (os error {code})", io_err.kind()),
                None => format!("{:?}", io_err.kind()),
            };
        }
        cursor = current.source();
    }

    let rendered = err.to_string();
    const SAFE_KEYUTILS_VARIANTS: &[&str] = &[
        "AccessDenied",
        "QuotaExceeded",
        "BadAddress",
        "InvalidArguments",
        "KeyExpired",
        "KeyRevoked",
        "KeyRejected",
        "KeyringDoesNotExist",
        "KeyDoesNotExist",
        "OutOfMemory",
        "InvalidDescription",
        "InvalidIdentifier",
        "OperationNotSupported",
        "WriteError",
        "PermissionDenied",
        "MissingFileOrDirectory",
    ];
    let trimmed = rendered.trim();
    if SAFE_KEYUTILS_VARIANTS.contains(&trimmed) {
        return format!("keyutils::{trimmed}");
    }
    if let Some(code_str) = trimmed
        .strip_prefix("Unknown(")
        .and_then(|rest| rest.strip_suffix(')'))
        && let Ok(errno) = code_str.trim().parse::<i32>()
    {
        return format!("keyutils::Unknown({errno})");
    }
    if let Some(code) = extract_numeric_code(trimmed, "os error ") {
        return format!("os error {code}");
    }
    if let Some(code) = extract_numeric_code(trimmed, "OSStatus ") {
        return format!("OSStatus {code}");
    }
    if let Some(code) = extract_numeric_code(trimmed, "Code: ") {
        return format!("OSStatus {code}");
    }
    "platform secure storage error".into()
}

fn extract_numeric_code(haystack: &str, prefix: &str) -> Option<i64> {
    let idx = haystack.find(prefix)?;
    let tail = &haystack[idx + prefix.len()..];
    let len = tail
        .bytes()
        .enumerate()
        .take_while(|&(i, b)| b.is_ascii_digit() || (i == 0 && b == b'-'))
        .count();
    if len == 0 {
        return None;
    }
    tail[..len].parse::<i64>().ok()
}

pub(crate) fn validate_secret(secret: &Secret) -> Result<(), CredentialError> {
    let len = secret.expose().len();
    if !(Secret::MIN_BYTES..=MAX_SECRET_BYTES).contains(&len) {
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

#[cfg(test)]
mod tests;
