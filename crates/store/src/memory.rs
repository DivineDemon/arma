use arma_domain::{MemoryId, MemoryKind, MemoryRecord, MemoryScope, ProjectId, UtcTimestamp};
use rusqlite::{OptionalExtension, Transaction, params};

use crate::{Store, StoreError};

impl Store {
    /// Name of the recorded project in this project store.
    pub fn memory_project_name(&self, project: ProjectId) -> Result<String, StoreError> {
        self.check_memory_scope(project)?;
        self.connection
            .query_row(
                "SELECT name FROM projects WHERE id = ?1",
                [project.to_string()],
                |row| row.get(0),
            )
            .map_err(Into::into)
    }

    pub(crate) fn verify_memory_evidence(&self, record: &MemoryRecord) -> Result<(), StoreError> {
        self.check_memory_scope(record.project)?;
        let evidence = &record.evidence;
        if evidence.start >= evidence.end
            || evidence.end > evidence.artifact.byte_length
            || !self
                .artifact_metadata(evidence.artifact.digest)?
                .contains(&evidence.artifact)
        {
            return Err(StoreError::InvalidMemory);
        }
        crate::artifacts::read_scoped_artifact(
            &self.directory,
            &evidence.artifact,
            &mut std::io::sink(),
        )
        .map(|_| ())
    }

    /// The coordinator supplies an authorized project and exact memory scope.
    /// A task query can be combined with an explicitly authorized project query.
    pub fn current_memory(
        &self,
        project: ProjectId,
        scope: MemoryScope,
        at: UtcTimestamp,
    ) -> Result<Vec<MemoryRecord>, StoreError> {
        self.check_memory_scope(project)?;
        let mut query = self.connection.prepare(
            "SELECT record.payload FROM memory_revisions AS record
              WHERE record.project_id = ?1 AND record.scope = ?2
                AND record.validated_at <= ?3
                AND (record.expires_at IS NULL OR record.expires_at > ?3)
                AND NOT EXISTS (SELECT 1 FROM artifact_tombstones WHERE digest = record.evidence_digest)
                AND NOT EXISTS (SELECT 1 FROM memory_revisions AS newer
                                 WHERE newer.supersedes = record.id AND newer.validated_at <= ?3)
              ORDER BY record.memory_key",
        )?;
        let rows = query.query_map(
            params![project.to_string(), scope_key(scope), at.unix_millis()],
            |row| row.get::<_, String>(0),
        )?;
        rows.map(|row| Ok(serde_json::from_str(&row?)?)).collect()
    }

    pub fn memory_revision(
        &self,
        project: ProjectId,
        scope: MemoryScope,
        id: MemoryId,
    ) -> Result<Option<MemoryRecord>, StoreError> {
        self.check_memory_scope(project)?;
        let payload: Option<String> = self.connection.query_row(
            "SELECT payload FROM memory_revisions WHERE id = ?1 AND project_id = ?2 AND scope = ?3",
            params![id.to_string(), project.to_string(), scope_key(scope)],
            |row| row.get(0),
        ).optional()?;
        payload
            .map(|value| serde_json::from_str(&value).map_err(Into::into))
            .transpose()
    }

    fn check_memory_scope(&self, project: ProjectId) -> Result<(), StoreError> {
        if self.project != Some(project) {
            return Err(StoreError::InvalidMemory);
        }
        Ok(())
    }
}

pub(crate) fn apply(
    tx: &Transaction<'_>,
    record: &MemoryRecord,
    recorded_at: UtcTimestamp,
) -> Result<(), StoreError> {
    let project = record.project.to_string();
    let scope = scope_key(record.scope);
    let validated = record.validated_at.unix_millis();
    if record.key.trim().is_empty()
        || record.statement.trim().is_empty()
        || record.validated_at > recorded_at
        || record
            .expires_at
            .is_some_and(|expires| expires <= record.validated_at)
        || record.evidence.start >= record.evidence.end
        || record.evidence.end > record.evidence.artifact.byte_length
    {
        return Err(StoreError::InvalidMemory);
    }
    if let MemoryScope::Task { task } = record.scope {
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM root_tasks WHERE id = ?1 AND project_id = ?2)",
            params![task.to_string(), project],
            |row| row.get(0),
        )?;
        if !exists {
            return Err(StoreError::InvalidMemory);
        }
    }
    let head: Option<(String, i64)> = tx.query_row(
        "SELECT id, validated_at FROM memory_revisions
          WHERE project_id = ?1 AND scope = ?2 AND memory_key = ?3
            AND NOT EXISTS(SELECT 1 FROM memory_revisions AS newer WHERE newer.supersedes = memory_revisions.id)",
        params![project, scope, record.key],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional()?;
    let predecessor = record.supersedes.map(|id| id.to_string());
    if predecessor.as_deref() != head.as_ref().map(|(id, _)| id.as_str())
        || head.is_some_and(|(_, at)| at > validated)
    {
        return Err(StoreError::InvalidMemory);
    }
    if let MemoryKind::Conflict {
        records: [first, second],
    } = record.kind
    {
        let count: i64 = tx.query_row(
            "SELECT count(*) FROM memory_revisions WHERE id IN (?1, ?2) AND project_id = ?3 AND scope = ?4",
            params![first.to_string(), second.to_string(), project, scope],
            |row| row.get(0),
        )?;
        if count != 2 {
            return Err(StoreError::InvalidMemory);
        }
    }
    tx.execute(
        "INSERT INTO memory_revisions VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            record.id.to_string(),
            project,
            scope,
            record.key,
            validated,
            record.expires_at.map(UtcTimestamp::unix_millis),
            predecessor,
            record.evidence.artifact.digest.0,
            serde_json::to_string(record)?
        ],
    )?;
    Ok(())
}

fn scope_key(scope: MemoryScope) -> String {
    match scope {
        MemoryScope::Project => String::new(),
        MemoryScope::Task { task } => task.to_string(),
    }
}
