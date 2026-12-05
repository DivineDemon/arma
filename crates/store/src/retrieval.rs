//! Offline context retrieval over the authorized search projection.

use std::collections::HashMap;

use rusqlite::params;

use crate::{
    LocalEmbedder, SearchHit, SearchScope, Store, StoreError,
    search::{MARKER, literal_terms, valid_label},
    semantic::semantic_scores,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum RetrievalAuthority {
    #[default]
    Unverified = 0,
    Reviewed = 1,
    Primary = 2,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RetrievalMetadata<'a> {
    pub task_tags: &'a [&'a str],
    pub dependencies: &'a [&'a str],
    pub evidence_links: &'a [&'a str],
    pub authority: RetrievalAuthority,
    pub updated_at_unix_seconds: Option<i64>,
}

impl RetrievalMetadata<'_> {
    pub(crate) fn is_valid(&self) -> bool {
        valid_signals([self.task_tags, self.dependencies, self.evidence_links])
            && self.updated_at_unix_seconds.is_none_or(|value| value >= 0)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RetrievalQuery<'a> {
    pub text: Option<&'a str>,
    pub task_tags: &'a [&'a str],
    pub dependencies: &'a [&'a str],
    pub evidence_links: &'a [&'a str],
    /// Explicit clock for reproducible ranking.
    pub now_unix_seconds: i64,
    pub limit: u32,
    /// Maximum total UTF-8 bytes of the returned source snippets.
    pub snippet_byte_budget: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RetrievalHit {
    pub hit: SearchHit,
    /// Combined score before the diversity adjustment.
    pub relevance: i64,
}

impl Store {
    /// Rank exact excerpts from granted collections in one scope, then select
    /// a mix of source kinds within the caller's excerpt budget. Diversity is
    /// applied to the top 500 unique candidates by relevance.
    pub fn retrieve_context(
        &self,
        scope: SearchScope,
        granted_collections: &[&str],
        query: &RetrievalQuery<'_>,
    ) -> Result<Vec<RetrievalHit>, StoreError> {
        self.retrieve_context_inner(scope, granted_collections, query, None)
    }

    /// Opt in to hybrid retrieval using an explicit local embedder. The
    /// lexical and metadata scores still apply. A metadata-only query or a
    /// query with no vector uses the lexical retrieval path.
    pub fn retrieve_context_with_semantics(
        &self,
        scope: SearchScope,
        granted_collections: &[&str],
        query: &RetrievalQuery<'_>,
        embedder: &dyn LocalEmbedder,
    ) -> Result<Vec<RetrievalHit>, StoreError> {
        self.retrieve_context_inner(scope, granted_collections, query, Some(embedder))
    }

    fn retrieve_context_inner(
        &self,
        scope: SearchScope,
        granted_collections: &[&str],
        query: &RetrievalQuery<'_>,
        embedder: Option<&dyn LocalEmbedder>,
    ) -> Result<Vec<RetrievalHit>, StoreError> {
        self.validate_search_request(scope, granted_collections, query.limit)?;
        let signals = [query.task_tags, query.dependencies, query.evidence_links];
        if query.now_unix_seconds < 0
            || !valid_signals(signals)
            || (query.text.is_none() && signals.iter().all(|signal| signal.is_empty()))
        {
            return Err(StoreError::InvalidSearchQuery);
        }
        let terms = query.text.map(literal_terms).transpose()?;
        if granted_collections.is_empty() || query.snippet_byte_budget == 0 {
            return Ok(Vec::new());
        }

        let grants = serde_json::to_string(granted_collections)?;
        let semantic_request = embedder.zip(query.text);
        let snapshot = semantic_request
            .map(|_| self.connection.unchecked_transaction())
            .transpose()?;
        let connection = snapshot.as_deref().unwrap_or(&self.connection);
        let scores = semantic_request
            .map(|(embedder, text)| semantic_scores(connection, &grants, text, embedder))
            .transpose()?
            .flatten();

        let mut statement = connection.prepare(include_str!("retrieval.sql"))?;
        let mut candidates = statement
            .query_map(
                params![
                    terms.map(|terms| terms.join(" OR ")),
                    MARKER.to_string(),
                    grants,
                    serde_json::to_string(query.task_tags)?,
                    serde_json::to_string(query.dependencies)?,
                    serde_json::to_string(query.evidence_links)?,
                    query.now_unix_seconds,
                    i64::try_from(query.snippet_byte_budget).unwrap_or(i64::MAX),
                    scores,
                ],
                |row| {
                    Ok(RetrievalHit {
                        hit: SearchHit {
                            kind: row.get(0)?,
                            source: row.get(1)?,
                            revision: row.get(2)?,
                            collection: row.get(3)?,
                            snippet: row.get(4)?,
                            score: row.get(5)?,
                        },
                        relevance: row.get(6)?,
                    })
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        if let Some(snapshot) = snapshot {
            snapshot.commit()?;
        }

        let mut remaining = query.snippet_byte_budget;
        let mut selected = Vec::new();
        let mut kind_counts = HashMap::new();
        while selected.len() < query.limit as usize {
            // Ties keep the stable relevance and source order from SQLite.
            let best = candidates
                .iter()
                .enumerate()
                .filter(|(_, candidate)| candidate.hit.snippet.len() <= remaining)
                .max_by_key(|(index, candidate)| {
                    let count = kind_counts.get(&candidate.hit.kind).copied().unwrap_or(0);
                    (candidate.relevance - 3 * count, std::cmp::Reverse(*index))
                });
            let Some((index, _)) = best else { break };
            let candidate = candidates.remove(index);
            remaining -= candidate.hit.snippet.len();
            *kind_counts.entry(candidate.hit.kind.clone()).or_insert(0) += 1;
            selected.push(candidate);
        }
        Ok(selected)
    }
}

fn valid_signals(signals: [&[&str]; 3]) -> bool {
    signals.into_iter().all(|values| {
        values.len() <= 32
            && values
                .iter()
                .all(|value| value.len() <= 256 && valid_label(value))
    })
}
