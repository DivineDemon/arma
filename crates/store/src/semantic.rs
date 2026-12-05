//! Opt-in local embeddings over a single authorized search snapshot.

use std::collections::HashMap;

use rusqlite::Connection;
use sha2::{Digest, Sha256};

use crate::StoreError;

const DIMENSIONS: usize = 256;
const MAX_DIMENSIONS: usize = 512;
const MAX_INDEX_DOCUMENTS: i64 = 4_096;
const MAX_TRAINING_EXAMPLES: usize = 512;
const MAX_EXAMPLE_BYTES: usize = 512;

/// A trusted, in-process embedder. It receives query text and excerpts from
/// granted collections. Return `None` when the input has no representation.
/// All vectors from one embedder must use the same dimensions, up to 512.
pub trait LocalEmbedder {
    fn embed(&self, text: &str) -> Option<Vec<f32>>;
}

/// A small distributional model trained on caller-supplied example sentences.
/// Words with similar neighbors receive similar vectors. Unknown words leave
/// the result unchanged so lexical retrieval can handle novel identifiers.
pub struct DistributionalEmbedder {
    vocabulary: HashMap<String, [f32; DIMENSIONS]>,
}

impl DistributionalEmbedder {
    pub fn train(examples: &[&str]) -> Result<Self, StoreError> {
        if examples.len() > MAX_TRAINING_EXAMPLES
            || examples.iter().any(|text| text.len() > MAX_EXAMPLE_BYTES)
        {
            return Err(StoreError::InvalidSemanticTraining);
        }
        let mut vocabulary = HashMap::new();
        for example in examples {
            let tokens: Vec<_> = terms(example).take(32).collect();
            let contexts: Vec<_> = tokens
                .iter()
                .map(|token| usize::from(Sha256::digest(token.as_bytes())[0]))
                .collect();
            for (index, token) in tokens.iter().enumerate() {
                let vector = vocabulary.entry(token.clone()).or_insert([0.0; DIMENSIONS]);
                let window = index.saturating_sub(3)..(index + 4).min(tokens.len());
                for neighbor in window {
                    if tokens[neighbor] != *token {
                        vector[contexts[neighbor]] += 1.0;
                    }
                }
            }
        }

        vocabulary.retain(|_, vector| normalize(vector));
        if vocabulary.is_empty() {
            return Err(StoreError::InvalidSemanticTraining);
        }
        Ok(Self { vocabulary })
    }
}

impl LocalEmbedder for DistributionalEmbedder {
    fn embed(&self, text: &str) -> Option<Vec<f32>> {
        let mut embedding = vec![0.0; DIMENSIONS];
        for vector in terms(text).filter_map(|term| self.vocabulary.get(&term)) {
            for (coordinate, weight) in embedding.iter_mut().zip(vector) {
                *coordinate += weight;
            }
        }
        embedding
            .iter()
            .any(|value| *value != 0.0)
            .then_some(embedding)
    }
}

pub(crate) fn semantic_scores(
    connection: &Connection,
    grants: &str,
    text: &str,
    embedder: &dyn LocalEmbedder,
) -> Result<Option<String>, StoreError> {
    let Some(mut query_vector) = embedder.embed(text) else {
        return Ok(None);
    };
    let dimensions = query_vector.len();
    if dimensions == 0 || dimensions > MAX_DIMENSIONS || !normalize(&mut query_vector) {
        return Err(StoreError::InvalidSemanticEmbedding);
    }

    // The flat index has the lifetime of this read transaction. Only granted
    // excerpts reach the embedder, and row IDs are resolved in the same snapshot.
    let mut statement = connection.prepare(
        "SELECT rowid, substr(body, 1, 320)
         FROM search_documents
         WHERE collection IN (SELECT value FROM json_each(?1)) AND body <> ''
         LIMIT ?2",
    )?;
    let mut rows = statement.query((grants, MAX_INDEX_DOCUMENTS + 1))?;
    let mut index = Vec::new();
    let mut scanned = 0;
    while let Some(row) = rows.next()? {
        scanned += 1;
        if scanned > MAX_INDEX_DOCUMENTS {
            return Err(StoreError::SemanticIndexTooLarge);
        }
        let excerpt: String = row.get(1)?;
        if let Some(mut vector) = embedder.embed(&excerpt) {
            if vector.len() != dimensions || !normalize(&mut vector) {
                return Err(StoreError::InvalidSemanticEmbedding);
            }
            index.push((row.get::<_, i64>(0)?, vector));
        }
    }

    let scores: Vec<_> = index
        .into_iter()
        .filter_map(|(rowid, vector)| {
            let cosine: f32 = vector.iter().zip(&query_vector).map(|(a, b)| a * b).sum();
            (cosine >= 0.45).then(|| (rowid, (8.0 * cosine.min(1.0)).round() as u8))
        })
        .collect();
    Ok(Some(serde_json::to_string(&scores)?))
}

fn normalize(vector: &mut [f32]) -> bool {
    let squared_norm: f64 = vector.iter().map(|&value| f64::from(value).powi(2)).sum();
    if squared_norm <= 0.0 || !squared_norm.is_finite() {
        return false;
    }
    let norm = squared_norm.sqrt();
    for value in vector {
        *value = (f64::from(*value) / norm) as f32;
    }
    true
}

fn terms(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|ch: char| !ch.is_alphanumeric() && ch != '_')
        .filter(|term| !term.is_empty())
        .map(str::to_lowercase)
        .filter(|term| {
            !matches!(
                term.as_str(),
                "a" | "an"
                    | "and"
                    | "are"
                    | "for"
                    | "in"
                    | "is"
                    | "of"
                    | "on"
                    | "the"
                    | "to"
                    | "with"
            )
        })
}
