use std::{
    env,
    fs::{self, DirBuilder, OpenOptions},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

use arma_domain::{Config, EventAdmissionError, ProjectId, UtcTimestamp};
use rusqlite::{Connection, OpenFlags};
use thiserror::Error;

use crate::{locking, migrations};

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("no absolute state directory is available")]
    NoStateDirectory,
    #[error("invalid state directory {0}")]
    InvalidStateDirectory(PathBuf),
    #[error("state path {0} has an unexpected type, permissions, or link count")]
    UnsafePath(PathBuf),
    #[error("state filesystem operation failed for {path}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("SQLite state operation failed")]
    Sqlite(#[from] rusqlite::Error),
    #[error("SQLite selected journal mode {0} instead of WAL")]
    JournalMode(String),
    #[error("unsupported state schema version {0}")]
    UnsupportedVersion(i64),
    #[error("state schema version {0} does not match its migration history")]
    MigrationHistory(i64),
    #[error(transparent)]
    EventAdmission(#[from] EventAdmissionError),
    #[error("journal event payload could not be encoded or decoded")]
    EventJson(#[from] serde_json::Error),
    #[error("invalid value for journal field {0}")]
    InvalidEventField(&'static str),
    #[error("artifact {0} does not match its expected SHA-256 digest or byte length")]
    ArtifactIntegrity(PathBuf),
    #[error("artifact provenance could not be encoded or decoded")]
    ArtifactProvenance(#[source] serde_json::Error),
    #[error("outbox consumer name must be nonempty")]
    EmptyConsumerName,
    #[error("attempt lease worker name must be nonempty")]
    EmptyLeaseWorker,
    #[error("attempt lease expiration must be later than the current time")]
    InvalidLeaseInterval,
    #[error("stored attempt lease has an invalid ID")]
    InvalidLeaseId,
    #[error("no root task {0} exists in this state scope")]
    CheckpointTaskMissing(arma_domain::RootTaskId),
    #[error("task checkpoint could not be encoded or decoded")]
    CheckpointJson(#[source] serde_json::Error),
    #[error(transparent)]
    Handoff(#[from] arma_domain::HandoffError),
    #[error("native checkpoint requires the latest settled turn at a safe work boundary")]
    UnsafeNativeBoundary,
    #[error("native rollover conflicts with the recorded checkpoint or successor")]
    RolloverConflict,
    #[error("native session was superseded by a successor")]
    SessionSuperseded,
    #[error("provider turn does not match its recorded attempt, session, or held reservation")]
    InvalidTurnScope,
    #[error(
        "turn idempotency key, attempt, or reservation has already been used for another dispatch"
    )]
    TurnConflict,
    #[error("quota capacity is missing, expired, or insufficient")]
    QuotaUnavailable,
    #[error("ordinary admission cannot draw the protected premium reserve")]
    QuotaReserveProtected,
    #[error("quota dispatch is deferred until a clock deadline or release event")]
    QuotaDeferred { until: Option<UtcTimestamp> },
    #[error("a quota budget is missing or insufficient")]
    QuotaBudgetExceeded,
    #[error("quota reservation, capacity, or budget conflicts with an existing record")]
    QuotaConflict,
    #[error("the system clock is outside the supported quota timestamp range")]
    QuotaClock,
    #[error("no provider turn exists for this key")]
    UnknownTurn,
    #[error("provider turn update conflicts with its checkpoint")]
    InvalidTurnUpdate,
    #[error("backup integrity check failed for {0}")]
    BackupIntegrity(PathBuf),
    #[error("SQLite could not acquire the database snapshot for backup")]
    BackupBusy,
    #[error("purge requires selected artifact digests and a reason")]
    InvalidPurgeRequest,
    #[error("artifact {0:?} is not registered in this scope")]
    ArtifactNotRegistered(arma_domain::Sha256Digest),
    #[error("artifact {0:?} is under a retention hold")]
    ArtifactOnHold(arma_domain::Sha256Digest),
    #[error("invalid memory scope, revision or evidence")]
    InvalidMemory,
    #[error("task plan payload or version id is invalid")]
    InvalidTaskPlan,
    #[error("search scope or document is invalid")]
    InvalidSearchDocument,
    #[error("search collection version is stale or already in use")]
    SearchVersionConflict,
    #[error("search query is empty or exceeds the supported limits")]
    InvalidSearchQuery,
    #[error("local embedding training is empty or exceeds the supported limits")]
    InvalidSemanticTraining,
    #[error("local embedding has invalid dimensions or magnitude")]
    InvalidSemanticEmbedding,
    #[error("semantic retrieval grant set exceeds the local index limit")]
    SemanticIndexTooLarge,
    #[error("artifact {0:?} was purged")]
    ArtifactPurged(arma_domain::Sha256Digest),
    #[error("worker pool must hold at least one slot and the critical reserve cannot exceed it")]
    InvalidWorkerPool,
    #[error("worker pool bounds conflict with the durable pool for this root task")]
    WorkerPoolConflict,
    #[error("schedule node, attempt, or dispatch reservation is inconsistent")]
    InvalidSchedule,
    #[error("acceptance revision is missing, duplicated, or inconsistent")]
    InvalidAcceptance,
    #[error("team assignment or message conflicts with the current work, actor, or lease")]
    TeamConflict,
    #[error("team work cannot be reassigned at its current execution boundary")]
    UnsafeTeamReassignment,
    #[error("team run {0} is not recorded for this root task")]
    TeamRunMissing(arma_domain::StrategyNodeId),
    #[error("architecture decision conflicts with its root task, policy, or supersession chain")]
    DecisionConflict,
    #[error(transparent)]
    ArchitectureDecision(#[from] arma_domain::ArchitectureDecisionError),
    #[error(transparent)]
    ConveneLater(#[from] arma_domain::ConveneLaterError),
    #[error(transparent)]
    NestedBudget(#[from] arma_domain::NestedBudgetError),
    #[error("orchestration envelope {0} does not exist")]
    UnknownOrchestration(arma_domain::ReservationId),
    #[error("orchestration envelope {0} still has nested holds")]
    OrchestrationInUse(arma_domain::ReservationId),
}

/// Stores user state at `user/state.sqlite3` and project state at
/// `projects/<project-id>/state.sqlite3` beneath the selected base.
#[derive(Debug)]
pub struct StateDirs {
    root: PathBuf,
}

impl StateDirs {
    /// Uses the configured base, then `$XDG_STATE_HOME/arma` for an absolute
    /// XDG path, then `~/Library/Application Support/arma` on macOS or
    /// `~/.local/state/arma` on Linux.
    pub fn from_config(config: &Config) -> Result<Self, StoreError> {
        if let Some(root) = &config.state_dir {
            return Self::with_root(root);
        }
        Self::platform_default(
            env::var_os("XDG_STATE_HOME").map(PathBuf::from).as_deref(),
            env::home_dir().as_deref(),
        )
    }

    /// Select an explicit base without consulting the home directory or environment.
    /// Existing ancestors of this directory must be trusted by the caller.
    pub fn with_root(root: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let root = root.into();
        if !valid_root(&root) || root.parent().is_none() {
            return Err(StoreError::InvalidStateDirectory(root));
        }
        Ok(Self {
            root: root.components().collect(),
        })
    }

    fn platform_default(xdg: Option<&Path>, home: Option<&Path>) -> Result<Self, StoreError> {
        if let Some(xdg) = xdg.filter(|path| valid_root(path)) {
            return Self::with_root(xdg.join("arma"));
        }
        let home = home
            .filter(|path| valid_root(path))
            .ok_or(StoreError::NoStateDirectory)?;
        let relative = if cfg!(target_os = "macos") {
            "Library/Application Support/arma"
        } else {
            ".local/state/arma"
        };
        Self::with_root(home.join(relative))
    }

    pub fn open_user(&self) -> Result<Store, StoreError> {
        create_private_dir(&self.root)?;
        Store::open(&self.root.join("user"))
    }

    pub fn open_project(&self, project: ProjectId) -> Result<Store, StoreError> {
        create_private_dir(&self.root)?;
        let projects = self.root.join("projects");
        create_private_dir(&projects)?;
        Store::open_scoped(&projects.join(project.to_string()), Some(project))
    }
}

/// The migrated database and artifact storage for one state scope.
pub struct Store {
    pub(crate) connection: Connection,
    pub(crate) directory: PathBuf,
    pub(crate) project: Option<ProjectId>,
}

impl Store {
    /// Return the project scope attached to this store, if it is a user store.
    pub fn project_id(&self) -> Option<ProjectId> {
        self.project
    }

    pub(crate) fn open(directory: &Path) -> Result<Self, StoreError> {
        Self::open_scoped(directory, None)
    }

    fn open_scoped(directory: &Path, project: Option<ProjectId>) -> Result<Self, StoreError> {
        create_private_dir(directory)?;
        let directory = directory
            .canonicalize()
            .map_err(|error| io_error(directory, error))?;
        let path = directory.join("state.sqlite3");
        for name in [
            "state.sqlite3-wal",
            "state.sqlite3-shm",
            "state.sqlite3-journal",
        ] {
            check_private_file(&directory.join(name), true)?;
        }
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(io_error(&path, error)),
        }
        check_private_file(&path, false)?;

        let mut connection = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        locking::configure_busy(&mut connection)?;
        connection.pragma_update(None, "trusted_schema", false)?;
        connection.pragma_update(None, "foreign_keys", true)?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        migrations::apply(&mut connection)?;
        locking::ensure_wal(&mut connection)?;
        Ok(Self {
            connection,
            directory,
            project,
        })
    }

    /// Low-level access for queries and maintenance. Use the Store APIs to
    /// preserve journal, projection, and write-transaction invariants.
    pub fn connection(&self) -> &Connection {
        &self.connection
    }
}

fn valid_root(path: &Path) -> bool {
    path.is_absolute()
        && !path.components().any(|part| part == Component::ParentDir)
        && !path.as_os_str().as_encoded_bytes().contains(&0)
}

pub(crate) fn create_private_dir(path: &Path) -> Result<(), StoreError> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|error| io_error(path, error))?;
    check_private_dir(path)
}

pub(crate) fn check_private_dir(path: &Path) -> Result<(), StoreError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| io_error(path, error))?;
    if !metadata.is_dir()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(StoreError::UnsafePath(path.to_owned()));
    }
    Ok(())
}

pub(crate) fn check_private_file(path: &Path, allow_missing: bool) -> Result<(), StoreError> {
    match fs::symlink_metadata(path) {
        Ok(metadata)
            if metadata.is_file()
                && metadata.uid() == rustix::process::geteuid().as_raw()
                && metadata.permissions().mode() & 0o077 == 0
                && metadata.nlink() == 1 =>
        {
            Ok(())
        }
        Ok(_) => Err(StoreError::UnsafePath(path.to_owned())),
        Err(error) if allow_missing && error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error(path, error)),
    }
}

pub(crate) fn io_error(path: &Path, source: io::Error) -> StoreError {
    StoreError::Io {
        path: path.to_owned(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_paths_use_absolute_xdg_then_home() {
        let home = Path::new("/test-home");
        assert_eq!(
            StateDirs::platform_default(Some(Path::new("/test-xdg")), None)
                .unwrap()
                .root,
            Path::new("/test-xdg/arma")
        );
        let fallback = if cfg!(target_os = "macos") {
            home.join("Library/Application Support/arma")
        } else {
            home.join(".local/state/arma")
        };
        assert_eq!(
            StateDirs::platform_default(Some(Path::new("relative")), Some(home))
                .unwrap()
                .root,
            fallback
        );
        assert!(matches!(
            StateDirs::platform_default(None, None),
            Err(StoreError::NoStateDirectory)
        ));
    }
}
