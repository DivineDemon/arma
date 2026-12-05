//! Rebuildable FTS projection of content cleared for retrieval by the coordinator.

use arma_domain::ProjectId;
use rusqlite::{OptionalExtension, params};

use crate::{Store, StoreError, locking::begin_write, retrieval::RetrievalMetadata};

pub(crate) const MARKER: char = '\u{1}';
const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_BATCH_BYTES: usize = 32 * 1024 * 1024;
const MAX_DOCUMENTS: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchScope {
    Global,
    Project(ProjectId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchKind {
    Transcript,
    Evidence,
    RepositorySymbol,
    Task,
    Decision,
}

impl SearchKind {
    fn label(self) -> &'static str {
        match self {
            Self::Transcript => "transcript",
            Self::Evidence => "evidence",
            Self::RepositorySymbol => "repository_symbol",
            Self::Task => "task",
            Self::Decision => "decision",
        }
    }
}

pub struct SearchDocument<'a> {
    pub kind: SearchKind,
    /// Canonical source identifier or repository source anchor.
    pub source: &'a str,
    pub revision: Option<&'a str>,
    pub text: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SearchHit {
    pub kind: String,
    pub source: String,
    pub revision: Option<String>,
    /// Authorization collection that permitted this result.
    pub collection: String,
    /// Contiguous text from the source, with no generated highlights.
    pub snippet: String,
    /// Number of matching terms in this document. Higher ranks first.
    pub score: u32,
}

impl Store {
    /// Replace one authorization collection atomically with sanitized,
    /// authorized content. A generation identifies one immutable update.
    pub fn replace_search_collection(
        &mut self,
        scope: SearchScope,
        collection: &str,
        generation: i64,
        documents: &[SearchDocument<'_>],
    ) -> Result<(), StoreError> {
        self.update_search_collection(scope, collection, generation, Some(documents), &[])
    }

    /// Publish authorized documents and their retrieval metadata in the same generation.
    /// Metadata entries correspond to documents by position.
    pub fn replace_retrieval_collection(
        &mut self,
        scope: SearchScope,
        collection: &str,
        generation: i64,
        documents: &[SearchDocument<'_>],
        metadata: &[RetrievalMetadata<'_>],
    ) -> Result<(), StoreError> {
        if documents.len() != metadata.len()
            || documents.len() > MAX_DOCUMENTS
            || metadata.iter().any(|item| !item.is_valid())
        {
            return Err(StoreError::InvalidSearchDocument);
        }
        self.update_search_collection(scope, collection, generation, Some(documents), metadata)
    }

    /// Withdraw the collection from retrieval and reject older refreshes.
    pub fn delete_search_collection(
        &mut self,
        scope: SearchScope,
        collection: &str,
        generation: i64,
    ) -> Result<(), StoreError> {
        self.update_search_collection(scope, collection, generation, None, &[])
    }

    fn update_search_collection(
        &mut self,
        scope: SearchScope,
        collection: &str,
        generation: i64,
        documents: Option<&[SearchDocument<'_>]>,
        metadata: &[RetrievalMetadata<'_>],
    ) -> Result<(), StoreError> {
        self.check_search_scope(scope)?;
        if !valid_label(collection) || generation <= 0 {
            return Err(StoreError::InvalidSearchDocument);
        }
        let mut budget = MAX_BATCH_BYTES;
        let batch = documents.unwrap_or_default();
        if batch.len() > MAX_DOCUMENTS {
            return Err(StoreError::InvalidSearchDocument);
        }
        let mut sources = std::collections::HashSet::new();
        for doc in batch {
            if !valid_label(doc.source)
                || doc.revision.is_some_and(|value| !valid_label(value))
                || doc.text.len() > MAX_BODY_BYTES
                || doc.text.contains(['\0', MARKER])
                || !sources.insert((doc.kind.label(), doc.source))
            {
                return Err(StoreError::InvalidSearchDocument);
            }
            budget = budget
                .checked_sub(doc.text.len())
                .ok_or(StoreError::InvalidSearchDocument)?;
        }

        let tx = begin_write(&mut self.connection)?;
        let current: Option<(i64, bool)> = tx
            .query_row(
                "SELECT generation, deleted FROM search_collections WHERE name = ?1",
                [collection],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((version, deleted)) = current {
            if version == generation && deleted && documents.is_none() {
                return Ok(());
            }
            if version >= generation || deleted {
                return Err(StoreError::SearchVersionConflict);
            }
        }
        tx.execute(
            "DELETE FROM search_retrieval_metadata WHERE collection = ?1",
            [collection],
        )?;
        tx.execute(
            "DELETE FROM search_documents WHERE collection = ?1",
            [collection],
        )?;
        tx.execute(
            "INSERT INTO search_collections VALUES (?1, ?2, ?3)
             ON CONFLICT(name) DO UPDATE SET generation = excluded.generation, deleted = excluded.deleted",
            params![collection, generation, documents.is_none()],
        )?;
        {
            let mut insert = tx.prepare(
                "INSERT INTO search_documents (collection, source, kind, revision, body)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            let mut insert_metadata = tx.prepare(
                "INSERT INTO search_retrieval_metadata VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for (index, doc) in batch.iter().enumerate() {
                insert.execute(params![
                    collection,
                    doc.source,
                    doc.kind.label(),
                    doc.revision,
                    doc.text
                ])?;
                if let Some(item) = metadata.get(index) {
                    let tags = serde_json::to_string(item.task_tags)?;
                    let dependencies = serde_json::to_string(item.dependencies)?;
                    let links = serde_json::to_string(item.evidence_links)?;
                    budget = budget
                        .checked_sub(tags.len() + dependencies.len() + links.len())
                        .ok_or(StoreError::InvalidSearchDocument)?;
                    insert_metadata.execute(params![
                        tx.last_insert_rowid(),
                        collection,
                        tags,
                        dependencies,
                        links,
                        item.authority as u8,
                        item.updated_at_unix_seconds,
                    ])?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// The coordinator supplies the authorization collections granted to the
    /// caller in this scope. An empty grant list returns no results.
    pub fn search(
        &self,
        scope: SearchScope,
        granted_collections: &[&str],
        query: &str,
        limit: u32,
    ) -> Result<Vec<SearchHit>, StoreError> {
        self.validate_search_request(scope, granted_collections, limit)?;
        let terms = literal_terms(query)?;
        let mut statement = self.connection.prepare(
            "SELECT kind, source, revision, collection, snippet(search_documents, 4, '', '', '', 32),
                    (length(highlight(search_documents, 4, ?2, ?2)) - length(body)) / 2 AS score
               FROM search_documents
              WHERE search_documents MATCH ?1
                AND collection IN (SELECT value FROM json_each(?3))
              ORDER BY score DESC, collection, kind, source
              LIMIT ?4",
        )?;
        let grants = serde_json::to_string(granted_collections)?;
        let hits = statement.query_map(
            params![terms.join(" AND "), MARKER.to_string(), grants, limit],
            |row| {
                Ok(SearchHit {
                    kind: row.get(0)?,
                    source: row.get(1)?,
                    revision: row.get(2)?,
                    collection: row.get(3)?,
                    snippet: row.get(4)?,
                    score: row.get(5)?,
                })
            },
        )?;
        hits.collect::<Result<_, _>>().map_err(Into::into)
    }

    pub(crate) fn validate_search_request(
        &self,
        scope: SearchScope,
        grants: &[&str],
        limit: u32,
    ) -> Result<(), StoreError> {
        self.check_search_scope(scope)?;
        if !(1..=100).contains(&limit)
            || grants.len() > 128
            || grants.iter().any(|name| !valid_label(name))
        {
            return Err(StoreError::InvalidSearchQuery);
        }
        Ok(())
    }

    fn check_search_scope(&self, scope: SearchScope) -> Result<(), StoreError> {
        if self
            .project
            .map_or(SearchScope::Global, SearchScope::Project)
            == scope
        {
            Ok(())
        } else {
            Err(StoreError::InvalidSearchDocument)
        }
    }
}

pub(crate) fn literal_terms(query: &str) -> Result<Vec<String>, StoreError> {
    if query.len() > 512 {
        return Err(StoreError::InvalidSearchQuery);
    }
    // Quote literal terms so FTS operators cannot alter the query.
    let terms: Vec<_> = query
        .split(|ch: char| !ch.is_alphanumeric() && ch != '_')
        .filter(|term| !term.is_empty())
        .map(|term| format!("\"{term}\""))
        .collect();
    if terms.is_empty() || terms.len() > 16 {
        return Err(StoreError::InvalidSearchQuery);
    }
    Ok(terms)
}

pub(crate) fn valid_label(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 2048 && !value.chars().any(char::is_control)
}
