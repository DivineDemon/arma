//! Tool-output archiving with capped prompt excerpts and on-demand retrieval.
//!
//! Full tool results are content-addressed and deduplicated by digest. The
//! active prompt receives at most the configured byte cap, with an explicit
//! truncation flag. Requested critical fragments are returned in full or
//! rejected — never silently shortened.

use std::{collections::BTreeMap, num::NonZeroU64};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    ArtifactRef, Provenance, Sha256Digest, ToolCallId, artifact_for_bytes, digest_payload,
};

/// Maximum bytes of one tool output allowed in the active prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolOutputCap {
    pub max_prompt_bytes: NonZeroU64,
}

impl ToolOutputCap {
    pub const DEFAULT_PROMPT_BYTES: u64 = 16 * 1024;

    pub fn default_prompt() -> Self {
        Self {
            max_prompt_bytes: NonZeroU64::new(Self::DEFAULT_PROMPT_BYTES).expect("non-zero"),
        }
    }
}

/// Stable byte-range reference into an archived tool output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolOutputExcerptRef {
    pub tool_call_id: ToolCallId,
    /// Digest of the full archived bytes.
    pub archive_digest: Sha256Digest,
    pub archive_byte_length: u64,
    /// Inclusive start offset into the archived bytes.
    pub start: u64,
    /// Exclusive end offset into the archived bytes.
    pub end: u64,
    /// Digest of the excerpt bytes `[start, end)`.
    pub excerpt_digest: Sha256Digest,
    /// True when the prompt view is a prefix of a larger archive.
    pub truncated_for_prompt: bool,
}

/// Result of archiving one tool output for prompt assembly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchivedToolOutput {
    pub tool_call_id: ToolCallId,
    pub full: ArtifactRef,
    pub prompt_excerpt: ToolOutputExcerptRef,
    /// Bytes eligible for the active prompt (never larger than the cap).
    pub prompt_bytes: Vec<u8>,
    /// True when an identical blob was already present.
    pub deduplicated: bool,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum ToolOutputError {
    #[error("tool output is empty")]
    EmptyOutput,
    #[error("excerpt range is invalid for the archived output")]
    InvalidExcerptRange,
    #[error("archived tool output is missing")]
    MissingArchive(Sha256Digest),
    #[error("no archived tool output for tool call {0}")]
    UnknownToolCall(ToolCallId),
    #[error("tool call {0} already identifies a different archived output")]
    ToolCallMismatch(ToolCallId),
    #[error("excerpt digest does not match archived bytes")]
    ExcerptDigestMismatch,
    #[error("requested critical fragment ({requested} bytes) exceeds the retrieval cap ({cap})")]
    CriticalFragmentExceedsCap { requested: u64, cap: u64 },
    #[error("byte range arithmetic overflowed")]
    Overflow,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ArchiveBlob {
    bytes: Vec<u8>,
    /// Tool calls that produced this identical content.
    tool_call_ids: Vec<ToolCallId>,
}

/// In-memory content-addressed tool-output archive.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ToolOutputArchive {
    blobs: BTreeMap<Sha256Digest, ArchiveBlob>,
    by_tool_call: BTreeMap<ToolCallId, Sha256Digest>,
}

impl ToolOutputArchive {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.blobs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blobs.is_empty()
    }

    /// Archive full tool output, return a capped prompt view, and dedupe by hash.
    pub fn archive(
        &mut self,
        tool_call_id: ToolCallId,
        bytes: &[u8],
        media_type: impl Into<String>,
        provenance: Provenance,
        cap: ToolOutputCap,
    ) -> Result<ArchivedToolOutput, ToolOutputError> {
        if bytes.is_empty() {
            return Err(ToolOutputError::EmptyOutput);
        }
        let full = artifact_for_bytes(bytes, media_type, provenance);
        if self
            .by_tool_call
            .get(&tool_call_id)
            .is_some_and(|digest| *digest != full.digest)
        {
            return Err(ToolOutputError::ToolCallMismatch(tool_call_id));
        }
        let deduplicated = self.blobs.contains_key(&full.digest);
        match self.blobs.get_mut(&full.digest) {
            Some(blob) => {
                if !blob.tool_call_ids.contains(&tool_call_id) {
                    blob.tool_call_ids.push(tool_call_id);
                }
            }
            None => {
                self.blobs.insert(
                    full.digest,
                    ArchiveBlob {
                        bytes: bytes.to_vec(),
                        tool_call_ids: vec![tool_call_id],
                    },
                );
            }
        }
        self.by_tool_call.insert(tool_call_id, full.digest);

        let cap_bytes = usize::try_from(cap.max_prompt_bytes.get()).unwrap_or(usize::MAX);
        let truncated_for_prompt = bytes.len() > cap_bytes;
        let end = if truncated_for_prompt {
            cap_bytes
        } else {
            bytes.len()
        };
        let prompt_bytes = bytes[..end].to_vec();
        let prompt_excerpt = ToolOutputExcerptRef {
            tool_call_id,
            archive_digest: full.digest,
            archive_byte_length: full.byte_length,
            start: 0,
            end: end as u64,
            excerpt_digest: digest_payload(&prompt_bytes),
            truncated_for_prompt,
        };
        Ok(ArchivedToolOutput {
            tool_call_id,
            full,
            prompt_excerpt,
            prompt_bytes,
            deduplicated,
        })
    }

    /// Retrieve the full archived bytes by digest.
    pub fn retrieve(&self, digest: Sha256Digest) -> Result<&[u8], ToolOutputError> {
        self.blobs
            .get(&digest)
            .map(|blob| blob.bytes.as_slice())
            .ok_or(ToolOutputError::MissingArchive(digest))
    }

    /// Retrieve full bytes for a tool call id.
    pub fn retrieve_for_tool_call(
        &self,
        tool_call_id: ToolCallId,
    ) -> Result<&[u8], ToolOutputError> {
        let digest = *self
            .by_tool_call
            .get(&tool_call_id)
            .ok_or(ToolOutputError::UnknownToolCall(tool_call_id))?;
        self.retrieve(digest)
    }

    /// Resolve a stable excerpt reference and verify its digest.
    pub fn retrieve_excerpt(
        &self,
        excerpt: &ToolOutputExcerptRef,
    ) -> Result<Vec<u8>, ToolOutputError> {
        let digest = self
            .by_tool_call
            .get(&excerpt.tool_call_id)
            .ok_or(ToolOutputError::UnknownToolCall(excerpt.tool_call_id))?;
        if *digest != excerpt.archive_digest {
            return Err(ToolOutputError::ToolCallMismatch(excerpt.tool_call_id));
        }
        let bytes = self.retrieve(*digest)?;
        if excerpt.archive_byte_length != bytes.len() as u64 {
            return Err(ToolOutputError::InvalidExcerptRange);
        }
        if excerpt.start > excerpt.end
            || excerpt.end > excerpt.archive_byte_length
            || excerpt.truncated_for_prompt
                != (excerpt.start != 0 || excerpt.end < excerpt.archive_byte_length)
        {
            return Err(ToolOutputError::InvalidExcerptRange);
        }
        let start = excerpt.start as usize;
        let end = excerpt.end as usize;
        let slice = bytes[start..end].to_vec();
        if digest_payload(&slice) != excerpt.excerpt_digest {
            return Err(ToolOutputError::ExcerptDigestMismatch);
        }
        Ok(slice)
    }

    /// Return a requested critical fragment in full, or fail closed.
    ///
    /// Unlike the prompt cap path, this never returns a shortened stand-in for
    /// the requested range.
    pub fn retrieve_critical_fragment(
        &self,
        digest: Sha256Digest,
        start: u64,
        end: u64,
        max_bytes: NonZeroU64,
    ) -> Result<Vec<u8>, ToolOutputError> {
        let bytes = self.retrieve(digest)?;
        if start > end || end > bytes.len() as u64 {
            return Err(ToolOutputError::InvalidExcerptRange);
        }
        let requested = end.checked_sub(start).ok_or(ToolOutputError::Overflow)?;
        if requested > max_bytes.get() {
            return Err(ToolOutputError::CriticalFragmentExceedsCap {
                requested,
                cap: max_bytes.get(),
            });
        }
        Ok(bytes[start as usize..end as usize].to_vec())
    }

    /// Digests currently retained (unique blobs after deduplication).
    pub fn digests(&self) -> impl Iterator<Item = Sha256Digest> + '_ {
        self.blobs.keys().copied()
    }
}
