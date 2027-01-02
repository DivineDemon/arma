use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    num::NonZeroU64,
    path::PathBuf,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{CredentialRefId, ModelDescriptor, ModelRoute, PicoUsd, Role, RoleBudget, RolePolicy};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum SpendLimit {
    #[default]
    FreeOnly,
    Capped {
        task_pico_usd: NonZeroU64,
        utc_day_pico_usd: NonZeroU64,
        utc_month_per_account_pico_usd: NonZeroU64,
    },
}

impl SpendLimit {
    pub const fn task_cap(self) -> PicoUsd {
        match self {
            Self::FreeOnly => PicoUsd::ZERO,
            Self::Capped { task_pico_usd, .. } => PicoUsd::new(task_pico_usd.get()),
        }
    }

    pub const fn day_cap(self) -> PicoUsd {
        match self {
            Self::FreeOnly => PicoUsd::ZERO,
            Self::Capped {
                utc_day_pico_usd, ..
            } => PicoUsd::new(utc_day_pico_usd.get()),
        }
    }

    pub const fn month_cap(self) -> PicoUsd {
        match self {
            Self::FreeOnly => PicoUsd::ZERO,
            Self::Capped {
                utc_month_per_account_pico_usd,
                ..
            } => PicoUsd::new(utc_month_per_account_pico_usd.get()),
        }
    }

    pub const fn allows_spend(self, amount: PicoUsd) -> bool {
        amount.get() <= self.task_cap().get()
    }

    pub fn validate(self) -> Result<(), ConfigError> {
        if let Self::Capped {
            task_pico_usd,
            utc_day_pico_usd,
            utc_month_per_account_pico_usd,
        } = self
        {
            let task = task_pico_usd.get();
            let day = utc_day_pico_usd.get();
            let month = utc_month_per_account_pico_usd.get();
            if task > day || day > month {
                return Err(ConfigError::InvalidSpendCapHierarchy {
                    task_pico_usd: task,
                    utc_day_pico_usd: day,
                    utc_month_per_account_pico_usd: month,
                });
            }
        }
        Ok(())
    }
}

/// One layer of settings from an authorized configuration source.
#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigLayer {
    pub state_dir: Option<PathBuf>,
    pub spend: Option<SpendLimit>,
    pub roles: Option<Vec<RolePolicy>>,
    pub credentials: Option<BTreeMap<CredentialRefId, EnvironmentRef>>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// None delegates directory selection to the runtime.
    pub state_dir: Option<PathBuf>,
    pub spend: SpendLimit,
    pub roles: Vec<RolePolicy>,
    pub credentials: BTreeMap<CredentialRefId, EnvironmentRef>,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum ConfigError {
    #[error(
        "state_dir must be an absolute directory below the filesystem root, with no parent components or NUL bytes"
    )]
    InvalidStateDir,
    #[error("role {0:?} is configured more than once")]
    DuplicateRole(Role),
    #[error("role {0:?} selects an unknown model route")]
    UnknownModelRoute(Role),
    #[error("role {0:?} must select a preferred model route before specifying reasoning effort")]
    EffortWithoutRoute(Role),
    #[error("role {0:?} selects an effort that the preferred model does not advertise")]
    UnsupportedEffort(Role),
    #[error("role {role:?} authorizes {requested} pico-USD, above the task ceiling of {ceiling}")]
    RoleBudgetOverCap {
        role: Role,
        requested: u64,
        ceiling: u64,
    },
    #[error(
        "spend caps must satisfy task ({task_pico_usd}) <= utc_day ({utc_day_pico_usd}) <= utc_month_per_account ({utc_month_per_account_pico_usd})"
    )]
    InvalidSpendCapHierarchy {
        task_pico_usd: u64,
        utc_day_pico_usd: u64,
        utc_month_per_account_pico_usd: u64,
    },
    #[error("credential must be an environment reference of the form ${{NAME}}")]
    InvalidEnvironmentRef,
    #[error("the credential environment variable is missing or empty")]
    UnavailableCredential,
    #[error(
        "credential secret must be at least {} bytes and contain no NUL bytes",
        Secret::MIN_BYTES
    )]
    InvalidSecret,
}

impl Config {
    /// Apply authorized layers from lowest to highest precedence, then validate
    /// the effective settings. A present field replaces the entire lower value.
    pub fn resolve(
        layers: impl IntoIterator<Item = ConfigLayer>,
        catalog: &[ModelDescriptor],
    ) -> Result<Self, ConfigError> {
        let mut config = Self::default();
        for layer in layers {
            if let Some(dir) = layer.state_dir {
                config.state_dir = Some(dir);
            }
            if let Some(spend) = layer.spend {
                config.spend = spend;
            }
            if let Some(roles) = layer.roles {
                config.roles = roles;
            }
            if let Some(credentials) = layer.credentials {
                config.credentials = credentials;
            }
        }

        config.spend.validate()?;
        if let Some(dir) = &config.state_dir
            && (dir.parent().is_none()
                || !dir.is_absolute()
                || dir
                    .components()
                    .any(|part| part == std::path::Component::ParentDir)
                || dir.as_os_str().as_encoded_bytes().contains(&0))
        {
            return Err(ConfigError::InvalidStateDir);
        }
        let find_route = |route: &ModelRoute| catalog.iter().find(|model| &model.route == route);
        let mut roles = BTreeSet::new();
        for policy in &config.roles {
            if !roles.insert(policy.role) {
                return Err(ConfigError::DuplicateRole(policy.role));
            }
            let model = policy
                .preferred_route
                .as_ref()
                .map(|route| find_route(route).ok_or(ConfigError::UnknownModelRoute(policy.role)))
                .transpose()?;
            if let Some(effort) = &policy.reasoning_effort {
                let model = model.ok_or(ConfigError::EffortWithoutRoute(policy.role))?;
                if !model
                    .reasoning
                    .as_ref()
                    .is_some_and(|options| options.offered.contains(effort))
                {
                    return Err(ConfigError::UnsupportedEffort(policy.role));
                }
            }
            for route in &policy.fallback_routes {
                if find_route(route).is_none() {
                    return Err(ConfigError::UnknownModelRoute(policy.role));
                }
            }
            policy.effective_pico_usd(config.spend)?;
        }
        Ok(config)
    }
}

impl RolePolicy {
    /// Pico-USD this role may authorize on the task.
    ///
    /// [`RoleBudget::Inherit`] adopts the task ceiling: `task_pico_usd` when
    /// spend is capped, and `0` when spend is free-only. An explicit cap at or
    /// below that ceiling is kept. A larger cap is rejected, so role policy
    /// cannot authorize spend the task spend limit forbids. Day and month
    /// account windows stay on [`SpendLimit`] and are not raised here.
    pub fn effective_pico_usd(&self, spend: SpendLimit) -> Result<u64, ConfigError> {
        let ceiling = match spend {
            SpendLimit::FreeOnly => 0,
            SpendLimit::Capped { task_pico_usd, .. } => task_pico_usd.get(),
        };
        match self.budget {
            RoleBudget::Inherit {} => Ok(ceiling),
            RoleBudget::Capped { pico_usd } => {
                let requested = pico_usd.get();
                if requested > ceiling {
                    Err(ConfigError::RoleBudgetOverCap {
                        role: self.role,
                        requested,
                        ceiling,
                    })
                } else {
                    Ok(requested)
                }
            }
        }
    }
}

/// A whole-value reference. Literal credential values are rejected at decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentRef(String);

impl<'de> Deserialize<'de> for EnvironmentRef {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let reference = String::deserialize(deserializer)?;
        let name = reference
            .strip_prefix("${")
            .and_then(|value| value.strip_suffix('}'))
            .filter(|name| {
                let mut bytes = name.bytes();
                bytes
                    .next()
                    .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                    && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
            .ok_or_else(|| serde::de::Error::custom(ConfigError::InvalidEnvironmentRef))?;
        Ok(Self(name.to_owned()))
    }
}

impl EnvironmentRef {
    /// Resolve through the caller's environment at the credential boundary.
    pub fn resolve(
        &self,
        lookup: impl FnOnce(&str) -> Option<String>,
    ) -> Result<Secret, ConfigError> {
        lookup(&self.0)
            .ok_or(ConfigError::UnavailableCredential)
            .and_then(Secret::from_value)
    }
}

pub struct Secret(String);

impl Secret {
    /// Minimum byte length required for credential secrets to prevent
    /// low-entropy tokens and high-collision substring matches during redaction.
    pub const MIN_BYTES: usize = 8;

    pub fn from_value(mut value: String) -> Result<Self, ConfigError> {
        if value.is_empty() {
            return Err(ConfigError::UnavailableCredential);
        }
        if value.len() < Self::MIN_BYTES || value.contains('\0') {
            value.zeroize();
            return Err(ConfigError::InvalidSecret);
        }
        Ok(Self(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Zeroize for Secret {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Secret {}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[redacted]")
    }
}
