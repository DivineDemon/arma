//! Tokenizer registry keyed by model, revision, and algorithm.
//!
//! Local fixture tokenizers provide exact counts for their documented rules.
//! Provider count endpoints apply only when a verified response is supplied.
//! A missing registration never invents a token count.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{ModelId, TokenizerRef};

/// Lookup key for a registered tokenizer.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TokenizerKey {
    pub model: ModelId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    pub algorithm: String,
}

impl TokenizerKey {
    pub fn to_ref(&self) -> TokenizerRef {
        TokenizerRef::Named {
            algorithm: self.algorithm.clone(),
            revision: self.revision.clone(),
        }
    }
}

/// Supported local tokenizer formats. Heavy ML tokenizers are out of scope here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalTokenizerFormat {
    /// Deterministic greedy longest-match vocab with UTF-8 byte fallback.
    ArmaFixtureV1,
}

/// How a registered tokenizer obtains counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TokenizerAdapterKind {
    Local {
        format: LocalTokenizerFormat,
    },
    /// Documented provider token-count endpoint. Requires a verified response.
    ProviderCountEndpoint {
        method: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenizerRegistration {
    pub key: TokenizerKey,
    pub adapter: TokenizerAdapterKind,
}

/// Exact count for a known algorithm. Never an estimate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenCount {
    pub tokens: u64,
    pub tokenizer: TokenizerRef,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum TokenizerError {
    #[error("no tokenizer is registered for this model/revision/algorithm")]
    Missing,
    #[error("tokenizer vocabulary is invalid")]
    InvalidVocabulary,
    #[error("provider token count response is missing or invalid")]
    ProviderCountUnavailable,
    #[error("token count overflowed")]
    Overflow,
}

/// Verified response from a documented provider count endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderTokenCountResponse {
    pub tokens: u64,
    pub method: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixtureVocabulary {
    pub revision: String,
    /// Longest-match tokens. Special tokens and literals are listed explicitly.
    pub tokens: Vec<String>,
}

#[derive(Debug, Default)]
pub struct TokenizerRegistry {
    registrations: HashMap<TokenizerKey, TokenizerAdapterKind>,
    vocabularies: HashMap<String, FixtureVocabulary>,
}

impl TokenizerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, registration: TokenizerRegistration) -> Result<(), TokenizerError> {
        if registration.key.algorithm.trim().is_empty() {
            return Err(TokenizerError::InvalidVocabulary);
        }
        if let TokenizerAdapterKind::ProviderCountEndpoint { method } = &registration.adapter
            && method.trim().is_empty()
        {
            return Err(TokenizerError::InvalidVocabulary);
        }
        self.registrations
            .insert(registration.key, registration.adapter);
        Ok(())
    }

    pub fn load_fixture_vocabulary(
        &mut self,
        vocabulary: FixtureVocabulary,
    ) -> Result<(), TokenizerError> {
        if vocabulary.revision.trim().is_empty() || vocabulary.tokens.is_empty() {
            return Err(TokenizerError::InvalidVocabulary);
        }
        if vocabulary.tokens.iter().any(|token| token.is_empty()) {
            return Err(TokenizerError::InvalidVocabulary);
        }
        self.vocabularies
            .insert(vocabulary.revision.clone(), vocabulary);
        Ok(())
    }

    pub fn resolve(&self, key: &TokenizerKey) -> Result<&TokenizerAdapterKind, TokenizerError> {
        self.registrations.get(key).ok_or(TokenizerError::Missing)
    }

    pub fn reference_for(&self, key: &TokenizerKey) -> Result<TokenizerRef, TokenizerError> {
        self.resolve(key)?;
        Ok(key.to_ref())
    }

    /// Count known text with a registered local fixture tokenizer.
    pub fn count_local(
        &self,
        key: &TokenizerKey,
        text: &str,
    ) -> Result<TokenCount, TokenizerError> {
        match self.resolve(key)? {
            TokenizerAdapterKind::Local {
                format: LocalTokenizerFormat::ArmaFixtureV1,
            } => {
                let revision = key
                    .revision
                    .as_deref()
                    .ok_or(TokenizerError::InvalidVocabulary)?;
                let vocabulary = self
                    .vocabularies
                    .get(revision)
                    .ok_or(TokenizerError::Missing)?;
                let tokens = count_arma_fixture_v1(vocabulary, text)?;
                Ok(TokenCount {
                    tokens,
                    tokenizer: key.to_ref(),
                })
            }
            TokenizerAdapterKind::ProviderCountEndpoint { .. } => {
                Err(TokenizerError::ProviderCountUnavailable)
            }
        }
    }

    /// Apply a verified provider count response for a registered endpoint adapter.
    pub fn apply_provider_count(
        &self,
        key: &TokenizerKey,
        response: &ProviderTokenCountResponse,
    ) -> Result<TokenCount, TokenizerError> {
        match self.resolve(key)? {
            TokenizerAdapterKind::ProviderCountEndpoint { method } => {
                if method != &response.method {
                    return Err(TokenizerError::ProviderCountUnavailable);
                }
                Ok(TokenCount {
                    tokens: response.tokens,
                    tokenizer: key.to_ref(),
                })
            }
            TokenizerAdapterKind::Local { .. } => Err(TokenizerError::ProviderCountUnavailable),
        }
    }
}

fn count_arma_fixture_v1(
    vocabulary: &FixtureVocabulary,
    text: &str,
) -> Result<u64, TokenizerError> {
    let mut tokens: Vec<&str> = vocabulary.tokens.iter().map(String::as_str).collect();
    tokens.sort_by_key(|token| std::cmp::Reverse(token.len()));
    let mut index = 0;
    let bytes = text.as_bytes();
    let mut count = 0_u64;
    while index < bytes.len() {
        let rest = &text[index..];
        if let Some(token) = tokens.iter().find(|token| rest.starts_with(*token)) {
            count = count.checked_add(1).ok_or(TokenizerError::Overflow)?;
            index += token.len();
            continue;
        }
        let ch = text[index..]
            .chars()
            .next()
            .ok_or(TokenizerError::InvalidVocabulary)?;
        // UTF-8 byte fallback: each byte of an unmatched scalar is one token.
        let width = ch.len_utf8();
        count = count
            .checked_add(width as u64)
            .ok_or(TokenizerError::Overflow)?;
        index += width;
    }
    Ok(count)
}
