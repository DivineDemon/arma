//! Authorization over concrete effects. The trusted runtime supplies the
//! current lease and resolves actual targets at the point of use. Filesystem
//! confinement, process isolation, and cumulative spend reservations are
//! enforced at their respective execution boundaries.

use std::{
    net::IpAddr,
    num::{NonZeroU16, NonZeroU32},
    path::{Component, Path, PathBuf},
};

use arma_domain::{AttemptId, LeaseId, ProjectId, ProviderAccountId, RootTaskId, Sha256Digest};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Read,
    Write,
    Execute,
    Network,
    Tool,
    Spend,
    Publish,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Command {
    pub executable: PathBuf,
    pub working_dir: PathBuf,
    pub args: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkProtocol {
    Http,
    Https,
    Ssh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkOperation {
    Fetch,
    Send,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataClass {
    Public,
    ProjectPrivate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkAccess {
    pub protocol: NetworkProtocol,
    /// Canonical host from the parsed destination. DNS names use lowercase
    /// ASCII without a trailing dot. IP addresses use their canonical form.
    pub host: String,
    pub port: NonZeroU16,
    pub operation: NetworkOperation,
    pub data: DataClass,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    /// Trusted registry identity of the tool provider.
    pub source: String,
    pub name: String,
    pub digest: Sha256Digest,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendGrant {
    pub account_id: ProviderAccountId,
    /// Maximum additional USD per request, in units of 10^-12 USD.
    /// Zero authorizes only requests with a verified zero upper bound.
    pub max_pico_usd: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublishOperation {
    Push,
    OpenPullRequest,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Publication {
    pub operation: PublishOperation,
    /// Canonical remote repository identity.
    pub repository: String,
    pub destination: String,
    /// Digest of the immutable revision or reviewed publication payload.
    pub revision: Sha256Digest,
}

/// One allowlist. Omitted operations grant nothing. Only the authenticated
/// control plane may supply the user allowlist.
#[derive(Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Grants {
    pub read: Vec<PathBuf>,
    pub write: Vec<PathBuf>,
    pub execute: Vec<Command>,
    pub network: Vec<NetworkAccess>,
    pub tool: Vec<Tool>,
    pub spend: Vec<SpendGrant>,
    pub publish: Vec<Publication>,
}

/// Effects identified by the runtime from the proposed action. Path values
/// are absolute and must be resolved by the caller before authorization.
pub enum Effect<'a> {
    Read(&'a Path),
    Write(&'a Path),
    Execute(&'a Command),
    Network(&'a NetworkAccess),
    Tool(&'a Tool),
    Spend {
        account_id: ProviderAccountId,
        /// The verified upper bound from trusted billing evidence, or None
        /// when the charge is unknown.
        upper_bound_pico_usd: Option<u64>,
    },
    Publish(&'a Publication),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subject {
    pub project_id: ProjectId,
    pub task_id: RootTaskId,
    pub attempt_id: AttemptId,
    pub lease_id: LeaseId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PolicyError {
    #[error("invalid {0:?} grant")]
    InvalidGrant(Operation),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Denial {
    #[error("the grant is not assigned to the active project, task, attempt and lease")]
    SubjectMismatch,
    #[error("authorization requires at least one effect")]
    EmptyRequest,
    #[error("invalid {0:?} target")]
    InvalidTarget(Operation),
    #[error("the additional spend upper bound is unknown")]
    UnknownSpend,
    #[error("no effective grant for {0:?}")]
    OutsideGrant(Operation),
}

pub struct PermissionPolicy {
    version: NonZeroU32,
    subject: Subject,
    allowlists: Vec<Grants>,
}

impl PermissionPolicy {
    /// Construct from the current user grants in protected harness state.
    pub fn new(version: NonZeroU32, subject: Subject, user: Grants) -> Result<Self, PolicyError> {
        user.validate()?;
        Ok(Self {
            version,
            subject,
            allowlists: vec![user],
        })
    }

    /// Project, repository and inherited scopes can only narrow the policy.
    pub fn restrict(mut self, limits: Grants) -> Result<Self, PolicyError> {
        limits.validate()?;
        self.allowlists.push(limits);
        Ok(self)
    }

    pub fn version(&self) -> NonZeroU32 {
        self.version
    }

    /// Check all effects of one action before performing any of them. Callers
    /// must supply the full effect set and the current policy and active lease
    /// from protected state. Denials expose operation types only.
    pub fn authorize(&self, active: Subject, effects: &[Effect<'_>]) -> Result<(), Denial> {
        if active != self.subject {
            return Err(Denial::SubjectMismatch);
        }
        if effects.is_empty() {
            return Err(Denial::EmptyRequest);
        }
        for effect in effects {
            effect.validate()?;
            if !self.allowlists.iter().all(|scope| scope.allows(effect)) {
                return Err(Denial::OutsideGrant(effect.operation()));
            }
        }
        Ok(())
    }

    /// Return the exact intersection of valid [`NetworkAccess`] rules permitted
    /// across every restriction layer for `active`.
    pub fn effective_network_grants(&self, active: Subject) -> Result<Vec<NetworkAccess>, Denial> {
        if active != self.subject {
            return Err(Denial::SubjectMismatch);
        }
        let Some((base, rest)) = self.allowlists.split_first() else {
            return Ok(Vec::new());
        };
        let mut effective = Vec::new();
        for grant in &base.network {
            if grant.is_valid()
                && rest.iter().all(|scope| scope.network.contains(grant))
                && !effective.contains(grant)
            {
                effective.push(grant.clone());
            }
        }
        Ok(effective)
    }
}

impl Grants {
    fn validate(&self) -> Result<(), PolicyError> {
        let groups = [
            (
                Operation::Read,
                self.read.iter().all(|path| valid_path(path)),
            ),
            (
                Operation::Write,
                self.write.iter().all(|path| valid_path(path)),
            ),
            (
                Operation::Execute,
                self.execute.iter().all(Command::is_valid),
            ),
            (
                Operation::Network,
                self.network.iter().all(NetworkAccess::is_valid),
            ),
            (Operation::Tool, self.tool.iter().all(Tool::is_valid)),
            (
                Operation::Publish,
                self.publish.iter().all(Publication::is_valid),
            ),
        ];
        for (operation, valid) in groups {
            if !valid {
                return Err(PolicyError::InvalidGrant(operation));
            }
        }
        Ok(())
    }

    fn allows(&self, effect: &Effect<'_>) -> bool {
        match effect {
            Effect::Read(path) => self.read.iter().any(|root| path.starts_with(root)),
            Effect::Write(path) => self.write.iter().any(|root| path.starts_with(root)),
            Effect::Execute(command) => self.execute.contains(command),
            Effect::Network(access) => self.network.contains(access),
            Effect::Tool(tool) => self.tool.contains(tool),
            Effect::Spend {
                account_id,
                upper_bound_pico_usd,
            } => self.spend.iter().any(|grant| {
                grant.account_id == *account_id
                    && upper_bound_pico_usd.is_some_and(|amount| amount <= grant.max_pico_usd)
            }),
            Effect::Publish(publication) => self.publish.contains(publication),
        }
    }
}

impl Effect<'_> {
    fn operation(&self) -> Operation {
        match self {
            Self::Read(_) => Operation::Read,
            Self::Write(_) => Operation::Write,
            Self::Execute(_) => Operation::Execute,
            Self::Network(_) => Operation::Network,
            Self::Tool(_) => Operation::Tool,
            Self::Spend { .. } => Operation::Spend,
            Self::Publish(_) => Operation::Publish,
        }
    }

    fn validate(&self) -> Result<(), Denial> {
        let valid = match self {
            Self::Read(path) | Self::Write(path) => valid_path(path),
            Self::Execute(command) => command.is_valid(),
            Self::Network(access) => access.is_valid(),
            Self::Tool(tool) => tool.is_valid(),
            Self::Spend {
                upper_bound_pico_usd,
                ..
            } => {
                return upper_bound_pico_usd.map(|_| ()).ok_or(Denial::UnknownSpend);
            }
            Self::Publish(publication) => publication.is_valid(),
        };
        if !valid {
            return Err(Denial::InvalidTarget(self.operation()));
        }
        Ok(())
    }
}

impl Command {
    fn is_valid(&self) -> bool {
        valid_path(&self.executable)
            && valid_path(&self.working_dir)
            && self.args.iter().all(|arg| !arg.contains('\0'))
    }
}

impl NetworkAccess {
    pub(crate) fn is_valid(&self) -> bool {
        is_valid_network_host(&self.host)
    }
}

pub(crate) fn is_valid_network_host(host: &str) -> bool {
    if let Ok(address) = host.parse::<IpAddr>() {
        return address.to_string() == host;
    }
    host.len() <= 253
        && host
            .rsplit('.')
            .next()
            .is_some_and(|label| label.as_bytes().first().is_some_and(u8::is_ascii_lowercase))
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

impl Tool {
    pub(crate) fn is_valid(&self) -> bool {
        valid_identifier(&self.source) && valid_identifier(&self.name)
    }
}

impl Publication {
    fn is_valid(&self) -> bool {
        valid_identifier(&self.repository) && valid_identifier(&self.destination)
    }
}

fn valid_path(path: &Path) -> bool {
    path.is_absolute()
        && !path.components().any(|part| part == Component::ParentDir)
        && !path.as_os_str().as_encoded_bytes().contains(&0)
}

fn valid_identifier(value: &str) -> bool {
    !value.trim().is_empty() && !value.chars().any(char::is_control)
}
