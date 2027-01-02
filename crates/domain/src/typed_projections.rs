//! Reversible command-aware typed projections (P19.17).
//!
//! [`project`] turns one P09 evidence capture (exact raw bytes plus a
//! SHA-256 digest) into a bounded, deterministic, typed projection for
//! `test`, `build`, `lint`, `search`, `diff` or repeated `log` output.
//! Each kind keeps its useful structure:
//!
//! - `test`: pass/fail/ignored totals, summary lines and failing cases;
//! - `build`: error/warning totals, affected files and build summary;
//! - `lint`: violation totals, rule codes and affected files;
//! - `search`: hits grouped by path with line, column, text and counts;
//! - `diff`: changed files with additions/deletions, hunks and focused
//!   previews;
//! - `log`: per-level counts and the first error.
//!
//! Every projection also retains the exit code, a strict outcome (a
//! non-zero exit is always [`ExitOutcome::Failure`] even when the text
//! claims success), failure identities, parsed locations, distinct
//! diagnostics with occurrence counts, grouped duplicate lines with
//! counts, and explicit truncation flags. [`ProjectionReport::proof_of_success`]
//! is only true for a zero exit with no failure signal and no omitted
//! content; filtered or truncated output is never treated as proof of
//! success.
//!
//! ## Expansion
//!
//! The projection carries an [`ExpansionHandle`] (evidence id, kind,
//! digest, byte length and omitted byte totals). [`EvidenceStore`] keeps
//! the original bytes keyed by digest and evidence id; [`EvidenceStore::expand`]
//! verifies the stored digest, kind, id and length before returning the
//! original bytes unchanged, including failures in the middle of the
//! output. [`EvidenceStore::expand_range`] returns an exact byte slice.
//!
//! ## Budgets
//!
//! Raw bytes are sanitized (ANSI/control sequences stripped, invalid
//! UTF-8 replaced, CRLF normalized, oversized lines clipped) before they
//! can enter the report. The serialized JSON report is always at most
//! `max_output_bytes` bytes and at most `max_output_tokens` tokens. The
//! token estimator is a conservative deterministic upper bound of one
//! token per serialized byte (`output_tokens == output_bytes`); no
//! tokenizer can require more tokens than bytes. Content is trimmed in a
//! deterministic priority order (omitted ranges, repeated lines,
//! locations, diagnostics, failure identities, kind-specific detail)
//! until both caps hold. If even the minimal skeleton cannot fit, the
//! request fails closed with [`TypedProjectionError::BudgetTooSmall`].
//!
//! ## Fail-closed validation
//!
//! Unsupported schemas, blank ids, duplicate evidence ids, zero or
//! mismatched digests, missing/empty raw bytes, missing exit codes for
//! non-log kinds, zero caps and checked-arithmetic overflow are rejected.
//! Malformed text (invalid UTF-8, NUL/binary bytes, malformed ANSI, CRLF,
//! enormous single lines) is projected safely and never defeats the byte
//! or token budget. All structs and struct-like enums use
//! `deny_unknown_fields` and deterministic ordering.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{SchemaVersion, Sha256Digest, content_sha256};

/// Maximum raw prefix decoded for one line preview.
const PREVIEW_RAW_PREFIX: usize = 512;
/// Maximum UTF-8 bytes kept in one displayed text field.
const MAX_TEXT_BYTES: usize = 120;
const MAX_FAILURE_ITEMS: usize = 64;
const MAX_DIAGNOSTIC_ITEMS: usize = 64;
const MAX_LOCATION_ITEMS: usize = 64;
const MAX_GROUP_ITEMS: usize = 128;
const MAX_OMITTED_RANGES: usize = 16;
const MAX_KIND_ITEMS: usize = 64;
const MAX_PREVIEW_LINES: usize = 8;
const MAX_SUMMARY_LINES: usize = 8;
const MAX_FAILING_CASES: usize = 32;
const MAX_RULE_CODES: usize = 32;
const MAX_DIFF_HUNKS_PER_FILE: usize = 16;
const MAX_SEARCH_HITS_PER_PATH: usize = 32;

/// Kind of command evidence being projected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ProjectionKind {
    Test,
    Build,
    Lint,
    Search,
    Diff,
    Log,
}

impl ProjectionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Test => "test",
            Self::Build => "build",
            Self::Lint => "lint",
            Self::Search => "search",
            Self::Diff => "diff",
            Self::Log => "log",
        }
    }
}

/// Strict exit outcome derived only from the process exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ExitOutcome {
    Success,
    Failure,
    Unknown,
}

/// Severity of a distinct diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Severity {
    Error,
    Warning,
    Note,
}

/// Log level for level-count summaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum LogLevel {
    Fatal,
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

/// Why a raw byte range was omitted from the visible projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum OmissionReason {
    /// Lines belonging to line groups not included in the report.
    FilteredLineGroup,
    /// Lines whose preview was clipped or sanitized (ANSI, controls, invalid UTF-8).
    SanitizedOrClippedLine,
}

/// Half-open raw byte range `[start, start + length)` omitted from the view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OmittedRange {
    pub start: u64,
    pub length: u64,
    pub line_count: u64,
    pub reason: OmissionReason,
}

/// Budgets and existing P09 baseline metrics for comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectionCaps {
    /// Hard byte cap for the serialized report. Must be non-zero.
    pub max_output_bytes: u64,
    /// Hard token cap. The conservative bound is one token per byte.
    pub max_output_tokens: u64,
    /// Existing P09 prompt cap for the same evidence. Must be non-zero.
    pub p09_cap_bytes: u64,
    /// Total bytes charged by P09 rereads of the raw evidence.
    pub reread_cost_bytes: u64,
    /// Number of P09 rereads behind `reread_cost_bytes`.
    pub reread_count: u32,
}

/// One P09 evidence capture to project.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectionRequest {
    pub schema_version: SchemaVersion,
    pub evidence_id: String,
    pub digest: Sha256Digest,
    pub kind: ProjectionKind,
    /// Process exit code. Required for every kind except `log`; negative
    /// values represent signals.
    pub exit_code: Option<i32>,
    pub raw: Vec<u8>,
    pub caps: ProjectionCaps,
}

/// A parsed source location (`path:line[:column]`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceLocation {
    pub path: String,
    pub line: Option<u64>,
    pub column: Option<u64>,
}

/// A distinct location with occurrence count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Location {
    pub path: String,
    pub line: Option<u64>,
    pub column: Option<u64>,
    pub occurrences: u64,
}

/// A distinct failure identity with occurrence count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailureIdentity {
    pub identity: String,
    pub occurrences: u64,
    pub first_line: u64,
}

/// A distinct diagnostic with occurrence count and first location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostic {
    pub severity: Severity,
    pub message: String,
    pub count: u64,
    pub first_line: u64,
    pub location: Option<SourceLocation>,
}

/// A grouped repeated line with count and first/last line numbers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineGroup {
    pub text: String,
    pub count: u64,
    pub first_line: u64,
    pub last_line: u64,
    pub clipped: bool,
}

/// Handle carried by a projection for exact expansion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpansionHandle {
    pub evidence_id: String,
    pub kind: ProjectionKind,
    pub digest: Sha256Digest,
    pub byte_length: u64,
    pub omitted_range_count: u64,
    pub omitted_bytes: u64,
}

/// Test-specific projection view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestProjection {
    pub passed: u64,
    pub failed: u64,
    pub ignored: u64,
    pub failing_cases: Vec<String>,
    pub summary: Vec<String>,
    pub truncated: bool,
}

/// Build-specific projection view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildProjection {
    pub error_count: u64,
    pub warning_count: u64,
    pub affected_files: Vec<String>,
    pub summary: Vec<String>,
    pub truncated: bool,
}

/// Count of one lint rule code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleCount {
    pub code: String,
    pub count: u64,
}

/// Lint-specific projection view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LintProjection {
    pub error_count: u64,
    pub warning_count: u64,
    pub rule_codes: Vec<RuleCount>,
    pub affected_files: Vec<String>,
    pub truncated: bool,
}

/// One grouped search hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchHit {
    pub line: u64,
    pub column: Option<u64>,
    pub text: String,
    pub occurrences: u64,
}

/// Search hits grouped under one path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathHits {
    pub path: String,
    pub hits: Vec<SearchHit>,
}

/// Search-specific projection view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchProjection {
    pub total_hits: u64,
    pub total_files: u64,
    pub files: Vec<PathHits>,
    pub truncated: bool,
}

/// One diff hunk with counts and a bounded focused preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectionDiffHunk {
    pub old_start: u64,
    pub old_len: u64,
    pub new_start: u64,
    pub new_len: u64,
    pub additions: u64,
    pub deletions: u64,
    pub header: String,
    pub preview: Vec<String>,
}

/// One changed file with counts and hunks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangedFile {
    pub path: String,
    pub additions: u64,
    pub deletions: u64,
    pub hunks: Vec<ProjectionDiffHunk>,
}

/// Diff-specific projection view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffProjection {
    pub files_changed: u64,
    pub total_additions: u64,
    pub total_deletions: u64,
    pub files: Vec<ChangedFile>,
    pub truncated: bool,
}

/// Count of log lines at one level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogLevelCount {
    pub level: LogLevel,
    pub count: u64,
}

/// Log-specific projection view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogProjection {
    pub total_lines: u64,
    pub level_counts: Vec<LogLevelCount>,
    pub first_error: Option<String>,
    pub truncated: bool,
}

/// Typed per-kind view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "view",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum TypedProjection {
    Test(TestProjection),
    Build(BuildProjection),
    Lint(LintProjection),
    Search(SearchProjection),
    Diff(DiffProjection),
    Log(LogProjection),
}

/// Deterministic comparison against raw evidence and existing P09 caps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectionComparison {
    pub raw_bytes: u64,
    pub projection_bytes: u64,
    pub projection_tokens: u64,
    pub p09_cap_bytes: u64,
    pub p09_cap_excerpt_bytes: u64,
    pub raw_exceeds_p09_cap: bool,
    pub reread_cost_bytes: u64,
    pub reread_count: u32,
    pub saved_vs_raw_bytes: i64,
    pub saved_vs_p09_excerpt_bytes: i64,
    pub saved_vs_reread_bytes: i64,
}

/// Result of projecting one evidence capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectionReport {
    pub schema_version: SchemaVersion,
    pub evidence_id: String,
    pub kind: ProjectionKind,
    pub exit_code: Option<i32>,
    pub outcome: ExitOutcome,
    pub proof_of_success: bool,
    pub claims_success_in_text: bool,
    pub raw_bytes: u64,
    pub raw_lines: u64,
    pub distinct_lines: u64,
    pub failure_identities: Vec<FailureIdentity>,
    pub diagnostics: Vec<Diagnostic>,
    pub locations: Vec<Location>,
    pub groups: Vec<LineGroup>,
    pub projection: TypedProjection,
    pub omitted_ranges: Vec<OmittedRange>,
    pub omitted_range_count: u64,
    pub omitted_bytes: u64,
    pub omitted_ranges_truncated: bool,
    pub truncated: bool,
    pub text_truncated: bool,
    pub expansion: ExpansionHandle,
    pub comparison: ProjectionComparison,
    /// Exact serialized JSON byte length of this report (fixed point).
    pub output_bytes: u64,
    /// Conservative deterministic token bound, equal to `output_bytes`.
    pub output_tokens: u64,
}

/// Cap field that failed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CapField {
    MaxOutputBytes,
    MaxOutputTokens,
    P09CapBytes,
}

/// Why a projection request or expansion was rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TypedProjectionError {
    #[error("unsupported typed projection schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("evidence id is blank")]
    BlankEvidenceId,
    #[error("evidence id {0} is duplicated")]
    EvidenceIdConflict(String),
    #[error("evidence digest is invalid")]
    InvalidDigest,
    #[error("evidence digest does not match the raw bytes")]
    DigestMismatch {
        expected: Sha256Digest,
        actual: Sha256Digest,
    },
    #[error("raw evidence bytes are missing or empty")]
    EmptyRawBytes,
    #[error("kind {0:?} requires an exit code")]
    MissingExitCode(ProjectionKind),
    #[error("cap {0:?} must be non-zero")]
    InvalidCap(CapField),
    #[error("projection budget is too small for the minimal report")]
    BudgetTooSmall {
        max_bytes: u64,
        max_tokens: u64,
        required_bytes: u64,
    },
    #[error("checked arithmetic overflowed")]
    Overflow,
    #[error("no stored evidence for digest")]
    UnknownEvidence { digest: Sha256Digest },
    #[error("no stored evidence for evidence id {0}")]
    UnknownEvidenceId(String),
    #[error("expansion handle does not match stored evidence")]
    EvidenceHandleMismatch,
    #[error("stored evidence digest does not match its bytes")]
    StoredDigestMismatch {
        expected: Sha256Digest,
        actual: Sha256Digest,
    },
    #[error("evidence kind does not match stored evidence")]
    KindMismatch,
    #[error("expansion byte range is invalid")]
    InvalidExpansionRange,
}

/// In-memory content-addressed store of original evidence bytes.
#[derive(Debug, Default, Clone)]
pub struct EvidenceStore {
    blobs: BTreeMap<[u8; 32], StoredBlob>,
    by_id: BTreeMap<String, Sha256Digest>,
}

#[derive(Debug, Clone)]
struct StoredBlob {
    kind: ProjectionKind,
    bytes: Vec<u8>,
    evidence_ids: BTreeSet<String>,
}

impl EvidenceStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.blobs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blobs.is_empty()
    }

    /// Store the original bytes from a projection request, verifying its digest.
    pub fn store_request(
        &mut self,
        request: &ProjectionRequest,
    ) -> Result<Sha256Digest, TypedProjectionError> {
        if request.schema_version != SchemaVersion::V1 {
            return Err(TypedProjectionError::UnsupportedSchema(
                request.schema_version,
            ));
        }
        self.store_evidence(
            &request.evidence_id,
            request.kind,
            request.digest,
            &request.raw,
        )
    }

    /// Store original bytes keyed by digest and evidence id.
    pub fn store_evidence(
        &mut self,
        evidence_id: &str,
        kind: ProjectionKind,
        digest: Sha256Digest,
        raw: &[u8],
    ) -> Result<Sha256Digest, TypedProjectionError> {
        validate_evidence(evidence_id, digest, raw)?;
        if self.by_id.contains_key(evidence_id) {
            return Err(TypedProjectionError::EvidenceIdConflict(
                evidence_id.to_string(),
            ));
        }
        if let Some(blob) = self.blobs.get_mut(&digest.0) {
            if blob.kind != kind {
                return Err(TypedProjectionError::KindMismatch);
            }
            blob.evidence_ids.insert(evidence_id.to_string());
        } else {
            let mut evidence_ids = BTreeSet::new();
            evidence_ids.insert(evidence_id.to_string());
            self.blobs.insert(
                digest.0,
                StoredBlob {
                    kind,
                    bytes: raw.to_vec(),
                    evidence_ids,
                },
            );
        }
        self.by_id.insert(evidence_id.to_string(), digest);
        Ok(digest)
    }

    /// Return the exact original bytes for a handle, verifying digest,
    /// length, evidence id and kind.
    pub fn expand(&self, handle: &ExpansionHandle) -> Result<Vec<u8>, TypedProjectionError> {
        let blob =
            self.blobs
                .get(&handle.digest.0)
                .ok_or(TypedProjectionError::UnknownEvidence {
                    digest: handle.digest,
                })?;
        let actual = content_sha256(&blob.bytes);
        if actual != handle.digest {
            return Err(TypedProjectionError::StoredDigestMismatch {
                expected: handle.digest,
                actual,
            });
        }
        if blob.bytes.len() as u64 != handle.byte_length
            || !blob.evidence_ids.contains(&handle.evidence_id)
        {
            return Err(TypedProjectionError::EvidenceHandleMismatch);
        }
        if blob.kind != handle.kind {
            return Err(TypedProjectionError::KindMismatch);
        }
        Ok(blob.bytes.clone())
    }

    /// Return an exact byte range from the stored original after handle
    /// verification.
    pub fn expand_range(
        &self,
        handle: &ExpansionHandle,
        start: u64,
        end: u64,
    ) -> Result<Vec<u8>, TypedProjectionError> {
        let bytes = self.expand(handle)?;
        if start > end || end > bytes.len() as u64 {
            return Err(TypedProjectionError::InvalidExpansionRange);
        }
        Ok(bytes[start as usize..end as usize].to_vec())
    }

    /// Expand by evidence id without a projection report.
    pub fn expand_for_evidence_id(
        &self,
        evidence_id: &str,
    ) -> Result<Vec<u8>, TypedProjectionError> {
        let digest = self
            .by_id
            .get(evidence_id)
            .ok_or_else(|| TypedProjectionError::UnknownEvidenceId(evidence_id.to_string()))?;
        let blob = self
            .blobs
            .get(&digest.0)
            .ok_or(TypedProjectionError::UnknownEvidence { digest: *digest })?;
        let actual = content_sha256(&blob.bytes);
        if actual != *digest {
            return Err(TypedProjectionError::StoredDigestMismatch {
                expected: *digest,
                actual,
            });
        }
        Ok(blob.bytes.clone())
    }

    pub fn digests(&self) -> impl Iterator<Item = Sha256Digest> + '_ {
        self.blobs.keys().map(|bytes| Sha256Digest(*bytes))
    }
}

/// Convenience expansion of a report through a store.
pub fn expand_projection(
    store: &EvidenceStore,
    report: &ProjectionReport,
) -> Result<Vec<u8>, TypedProjectionError> {
    store.expand(&report.expansion)
}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}

fn validate_evidence(
    evidence_id: &str,
    digest: Sha256Digest,
    raw: &[u8],
) -> Result<(), TypedProjectionError> {
    if blank(evidence_id) {
        return Err(TypedProjectionError::BlankEvidenceId);
    }
    if digest == Sha256Digest([0; 32]) {
        return Err(TypedProjectionError::InvalidDigest);
    }
    if raw.is_empty() {
        return Err(TypedProjectionError::EmptyRawBytes);
    }
    let actual = content_sha256(raw);
    if actual != digest {
        return Err(TypedProjectionError::DigestMismatch {
            expected: digest,
            actual,
        });
    }
    Ok(())
}

fn validate_request(request: &ProjectionRequest) -> Result<(), TypedProjectionError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(TypedProjectionError::UnsupportedSchema(
            request.schema_version,
        ));
    }
    validate_evidence(&request.evidence_id, request.digest, &request.raw)?;
    if request.caps.max_output_bytes == 0 {
        return Err(TypedProjectionError::InvalidCap(CapField::MaxOutputBytes));
    }
    if request.caps.max_output_tokens == 0 {
        return Err(TypedProjectionError::InvalidCap(CapField::MaxOutputTokens));
    }
    if request.caps.p09_cap_bytes == 0 {
        return Err(TypedProjectionError::InvalidCap(CapField::P09CapBytes));
    }
    if request.exit_code.is_none() && request.kind != ProjectionKind::Log {
        return Err(TypedProjectionError::MissingExitCode(request.kind));
    }
    Ok(())
}

fn clip_text(input: &str, max_bytes: usize) -> (String, bool) {
    if input.len() <= max_bytes {
        return (input.to_string(), false);
    }
    let ellipsis = '…';
    let ellipsis_len = ellipsis.len_utf8();
    let limit = max_bytes.saturating_sub(ellipsis_len);
    let mut end = 0;
    for (idx, ch) in input.char_indices() {
        if idx + ch.len_utf8() > limit {
            break;
        }
        end = idx + ch.len_utf8();
    }
    let mut out = input[..end].to_string();
    out.push(ellipsis);
    (out, true)
}

fn strip_ansi(input: &str) -> (String, bool) {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut changed = false;
    while let Some(ch) = chars.next() {
        if ch != '\u{1b}' {
            out.push(ch);
            continue;
        }
        changed = true;
        match chars.peek().copied() {
            Some('[') => {
                chars.next();
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            Some(']') => {
                chars.next();
                let mut prev_esc = false;
                for next in chars.by_ref() {
                    if next == '\u{7}' {
                        break;
                    }
                    if prev_esc && next == '\\' {
                        break;
                    }
                    prev_esc = next == '\u{1b}';
                }
            }
            Some(_) => {
                chars.next();
            }
            None => {}
        }
    }
    (out, changed)
}

fn sanitize_text(input: &str) -> (String, bool) {
    let (stripped, ansi) = strip_ansi(input);
    let mut out = String::with_capacity(stripped.len());
    let mut changed = ansi;
    for ch in stripped.chars() {
        if ch == '\t' || !ch.is_control() {
            if ch == '\u{FFFD}' {
                changed = true;
            }
            out.push(ch);
        } else {
            out.push(' ');
            changed = true;
        }
    }
    (out, changed)
}

/// Sanitize a bounded prefix of one raw line into a display preview.
fn sanitize_preview(content: &[u8]) -> (String, bool, bool) {
    let take = content.len().min(PREVIEW_RAW_PREFIX);
    let prefix = &content[..take];
    let clipped_raw = take < content.len();
    let invalid = std::str::from_utf8(prefix).is_err();
    let lossy = String::from_utf8_lossy(prefix);
    let (sanitized_text, modified) = sanitize_text(&lossy);
    let (text, clipped_text) = clip_text(&sanitized_text, MAX_TEXT_BYTES);
    (text, clipped_raw || clipped_text, invalid || modified)
}

fn checked_add(left: u64, right: u64) -> Result<u64, TypedProjectionError> {
    left.checked_add(right)
        .ok_or(TypedProjectionError::Overflow)
}

fn signed_diff(left: u64, right: u64) -> Result<i64, TypedProjectionError> {
    let value = i128::from(left) - i128::from(right);
    i64::try_from(value).map_err(|_| TypedProjectionError::Overflow)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct GroupKey {
    text: String,
    raw_digest: Option<[u8; 32]>,
}

#[derive(Debug, Clone)]
struct LineMeta {
    raw_start: u64,
    raw_end: u64,
    group_key: GroupKey,
    exact: bool,
    clipped: bool,
}

#[derive(Debug, Clone)]
struct GroupAcc {
    text: String,
    count: u64,
    first_line: u64,
    last_line: u64,
    clipped: bool,
}

#[derive(Debug, Clone)]
struct DiagnosticAcc {
    severity: Severity,
    message: String,
    count: u64,
    first_line: u64,
    location: Option<SourceLocation>,
}

#[derive(Debug, Clone)]
struct FailureAcc {
    occurrences: u64,
    first_line: u64,
}

#[derive(Debug, Default)]
struct TestAcc {
    summary_passed: u64,
    summary_failed: u64,
    summary_ignored: u64,
    has_summary: bool,
    case_passed: u64,
    case_failed: u64,
    case_ignored: u64,
    summary: Vec<String>,
    in_failures_block: bool,
}

#[derive(Debug, Default)]
struct BuildAcc {
    summary: Vec<String>,
}

#[derive(Debug, Default)]
struct LintAcc {
    rules: BTreeMap<String, u64>,
}

type SearchHitKey = (u64, Option<u64>, String);
type SearchHitMap = BTreeMap<SearchHitKey, u64>;

#[derive(Debug, Default)]
struct SearchAcc {
    current_path: Option<String>,
    files: BTreeMap<String, SearchHitMap>,
    total_hits: u64,
}

#[derive(Debug, Default)]
struct ProjectionDiffHunkAcc {
    old_start: u64,
    old_len: u64,
    new_start: u64,
    new_len: u64,
    additions: u64,
    deletions: u64,
    header: String,
    preview: Vec<String>,
    preview_clipped: bool,
}

#[derive(Debug, Default)]
struct DiffFileAcc {
    additions: u64,
    deletions: u64,
    hunks: Vec<ProjectionDiffHunkAcc>,
}

#[derive(Debug, Default)]
struct DiffAcc {
    files: BTreeMap<String, DiffFileAcc>,
    current_path: Option<String>,
    pending_old_path: Option<String>,
    truncated: bool,
}

#[derive(Debug, Default)]
struct LogAcc {
    level_counts: BTreeMap<LogLevel, u64>,
    first_error: Option<String>,
}

enum KindData {
    Test(TestAcc),
    Build(BuildAcc),
    Lint(LintAcc),
    Search(SearchAcc),
    Diff(DiffAcc),
    Log(LogAcc),
}

struct Parsed {
    raw_lines: u64,
    line_metas: Vec<LineMeta>,
    groups: BTreeMap<GroupKey, GroupAcc>,
    diagnostics: BTreeMap<(Severity, String), DiagnosticAcc>,
    locations: BTreeMap<SourceLocation, u64>,
    failures: BTreeMap<String, FailureAcc>,
    kind: KindData,
    claims_success: bool,
    structured_truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TestCaseStatus {
    Passed,
    Failed,
    Ignored,
}

fn parse_location_with_rest(text: &str) -> Option<(SourceLocation, &str)> {
    let bytes = text.as_bytes();
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte != b':' || idx == 0 {
            continue;
        }
        if !bytes.get(idx + 1).is_some_and(u8::is_ascii_digit) {
            continue;
        }
        let before = &text[..idx];
        let path = before.split_whitespace().last()?;
        let path = path.trim_start_matches(['(', '[', '"', '\'', '<']);
        if path.is_empty()
            || path.starts_with(|ch: char| ch.is_ascii_digit())
            || path.starts_with("http")
            || !path
                .chars()
                .any(|ch| ch.is_alphabetic() || matches!(ch, '_' | '/' | '.' | '\\'))
        {
            continue;
        }
        let mut end = idx + 1;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
        }
        let line = text[idx + 1..end].parse::<u64>().ok()?;
        if line == 0 {
            continue;
        }
        let mut column = None;
        if end < bytes.len() && (bytes[end] == b':' || bytes[end] == b',') {
            let mut col_end = end + 1;
            while col_end < bytes.len() && bytes[col_end].is_ascii_digit() {
                col_end += 1;
            }
            if col_end > end + 1
                && let Ok(value) = text[end + 1..col_end].parse::<u64>()
                && value > 0
            {
                column = Some(value);
                end = col_end;
            }
        }
        return Some((
            SourceLocation {
                path: path.to_string(),
                line: Some(line),
                column,
            },
            &text[end..],
        ));
    }
    if let Some(paren) = text.find('(')
        && let Some(close_rel) = text[paren..].find(')')
    {
        let close = paren + close_rel;
        let before = &text[..paren];
        let path = before.split_whitespace().last()?;
        let path = path.trim_start_matches(['(', '[', '"', '\'', '<']);
        if !path.is_empty() && !path.starts_with(|ch: char| ch.is_ascii_digit()) {
            let inside = &text[paren + 1..close];
            let mut parts = inside.split(',');
            if let Some(line) = parts
                .next()
                .and_then(|part| part.trim().parse::<u64>().ok())
                && line > 0
            {
                let column = parts
                    .next()
                    .and_then(|part| part.trim().parse::<u64>().ok())
                    .filter(|value| *value > 0);
                return Some((
                    SourceLocation {
                        path: path.to_string(),
                        line: Some(line),
                        column,
                    },
                    &text[close + 1..],
                ));
            }
        }
    }
    None
}

fn parse_location(text: &str) -> Option<SourceLocation> {
    parse_location_with_rest(text).map(|(location, _)| location)
}

fn normalized_location(location: &SourceLocation) -> Option<SourceLocation> {
    let path = clip_text(location.path.trim(), MAX_TEXT_BYTES).0;
    if path.is_empty() {
        None
    } else {
        Some(SourceLocation {
            path,
            line: location.line,
            column: location.column,
        })
    }
}

fn record_location(
    locations: &mut BTreeMap<SourceLocation, u64>,
    location: &SourceLocation,
) -> Result<(), TypedProjectionError> {
    let Some(location) = normalized_location(location) else {
        return Ok(());
    };
    let entry = locations.entry(location).or_insert(0);
    *entry = checked_add(*entry, 1)?;
    Ok(())
}

fn record_diagnostic(
    diagnostics: &mut BTreeMap<(Severity, String), DiagnosticAcc>,
    severity: Severity,
    message: &str,
    line_no: u64,
    location: Option<SourceLocation>,
) -> Result<(), TypedProjectionError> {
    let message = clip_text(message.trim(), MAX_TEXT_BYTES).0;
    if message.is_empty() {
        return Ok(());
    }
    let key = (severity, message.clone());
    let location = location.as_ref().and_then(normalized_location);
    let entry = diagnostics.entry(key).or_insert_with(|| DiagnosticAcc {
        severity,
        message,
        count: 0,
        first_line: line_no,
        location,
    });
    entry.count = checked_add(entry.count, 1)?;
    Ok(())
}

fn record_failure(
    failures: &mut BTreeMap<String, FailureAcc>,
    identity: &str,
    line_no: u64,
) -> Result<(), TypedProjectionError> {
    let identity = clip_text(identity.trim(), MAX_TEXT_BYTES).0;
    if identity.is_empty() {
        return Ok(());
    }
    let entry = failures.entry(identity).or_insert(FailureAcc {
        occurrences: 0,
        first_line: line_no,
    });
    entry.occurrences = checked_add(entry.occurrences, 1)?;
    Ok(())
}

fn parse_test_case_line(line: &str) -> Option<(String, TestCaseStatus)> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix("test ")?;
    let (name, tail) = rest.split_once(" ... ")?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let tail = tail.trim();
    let status = if tail.starts_with("ok") {
        TestCaseStatus::Passed
    } else if tail.contains("FAILED") {
        TestCaseStatus::Failed
    } else if tail.starts_with("ignored") {
        TestCaseStatus::Ignored
    } else {
        return None;
    };
    Some((name.to_string(), status))
}

fn parse_test_summary(line: &str) -> Option<(u64, u64, u64)> {
    let lower = line.to_ascii_lowercase();
    if !lower.contains("passed") && !lower.contains("failed") {
        return None;
    }
    let words: Vec<&str> = lower
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect();
    let mut passed = None;
    let mut failed = None;
    let mut ignored = None;
    for pair in words.windows(2) {
        let Ok(number) = pair[0].parse::<u64>() else {
            continue;
        };
        if pair[1].starts_with("passed") {
            passed = Some(number);
        } else if pair[1].starts_with("failed") {
            failed = Some(number);
        } else if pair[1].starts_with("ignored") {
            ignored = Some(number);
        }
    }
    if passed.is_some() || failed.is_some() {
        Some((
            passed.unwrap_or(0),
            failed.unwrap_or(0),
            ignored.unwrap_or(0),
        ))
    } else {
        None
    }
}

fn classify_diagnostic(line: &str) -> Option<Severity> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("error")
        || lower.starts_with("fatal")
        || lower.starts_with("panic")
        || lower.contains(": error")
        || lower.contains(" error:")
        || lower.contains(": fatal")
        || lower.contains("panicked at")
        || lower.contains("undefined reference")
        || lower.contains("cmake error")
        || trimmed.contains("FAILED")
        || trimmed.starts_with("--- FAIL")
        || trimmed.starts_with("FAIL:")
        || trimmed == "failures:"
        || (lower.contains("assertion") && lower.contains("fail"))
    {
        return Some(Severity::Error);
    }
    if lower.starts_with("warning")
        || lower.starts_with("warn")
        || lower.contains(": warning")
        || lower.contains(" warning:")
    {
        return Some(Severity::Warning);
    }
    if lower.starts_with("note:") || lower.starts_with("help:") || lower.contains(": note") {
        return Some(Severity::Note);
    }
    None
}

fn extract_bracket_code(line: &str) -> Option<String> {
    let close = line.rfind(']')?;
    let open = line[..close].rfind('[')?;
    let code = line[open + 1..close].trim();
    if code.is_empty()
        || !code
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | ':' | '-' | '.'))
    {
        return None;
    }
    Some(code.to_string())
}

fn extract_test_failure_identity(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix("--- FAIL:") {
        let name = rest.split(" (").next().unwrap_or("").trim();
        if !name.is_empty() {
            return Some(name.to_string());
        }
    }
    if let Some(rest) = trimmed.strip_prefix("FAILED ") {
        let name = rest.split(" - ").next().unwrap_or("").trim();
        if !name.is_empty() {
            return Some(name.to_string());
        }
    }
    None
}

fn extract_generic_failure(kind: ProjectionKind, line: &str) -> Option<String> {
    let severity = classify_diagnostic(line)?;
    if severity != Severity::Error {
        return None;
    }
    let trimmed = line.trim();
    if matches!(kind, ProjectionKind::Build | ProjectionKind::Lint)
        && let Some(code) = extract_bracket_code(trimmed)
    {
        return Some(match kind {
            ProjectionKind::Build if trimmed.to_ascii_lowercase().starts_with("error") => {
                format!("error[{code}]")
            }
            _ => code,
        });
    }
    Some(clip_text(trimmed, MAX_TEXT_BYTES).0)
}

fn looks_like_path_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.contains(char::is_whitespace)
        || trimmed.starts_with("--")
        || parse_location_with_rest(trimmed).is_some()
    {
        return false;
    }
    (trimmed.contains('/') || trimmed.contains('.') || trimmed.contains('\\'))
        && !trimmed.ends_with(':')
}

enum SearchParsed {
    Hit {
        path: String,
        line: u64,
        column: Option<u64>,
        text: String,
    },
    Path(String),
    None,
}

fn parse_search_line(line: &str, current_path: &Option<String>) -> SearchParsed {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return SearchParsed::None;
    }
    if let Some((location, rest)) = parse_location_with_rest(trimmed)
        && let Some(line_no) = location.line
    {
        let hit_text = rest.trim_start_matches([':', '-', ' ', '\t']).trim();
        let (text, _) = clip_text(hit_text, MAX_TEXT_BYTES);
        return SearchParsed::Hit {
            path: clip_text(location.path.trim(), MAX_TEXT_BYTES).0,
            line: line_no,
            column: location.column,
            text,
        };
    }
    if let Some(path) = current_path {
        let bytes = trimmed.as_bytes();
        let mut end = 0;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
        }
        if end > 0
            && end < bytes.len()
            && matches!(bytes[end], b':' | b'-')
            && let Ok(line_no) = trimmed[..end].parse::<u64>()
            && line_no > 0
        {
            let mut rest = &trimmed[end + 1..];
            let mut column = None;
            let rest_bytes = rest.as_bytes();
            let mut col_end = 0;
            while col_end < rest_bytes.len() && rest_bytes[col_end].is_ascii_digit() {
                col_end += 1;
            }
            if col_end > 0
                && col_end < rest_bytes.len()
                && matches!(rest_bytes[col_end], b':' | b'-')
                && let Ok(value) = rest[..col_end].parse::<u64>()
                && value > 0
            {
                column = Some(value);
                rest = &rest[col_end + 1..];
            }
            let (text, _) = clip_text(rest.trim(), MAX_TEXT_BYTES);
            return SearchParsed::Hit {
                path: path.clone(),
                line: line_no,
                column,
                text,
            };
        }
    }
    if looks_like_path_line(trimmed) {
        let (path, _) = clip_text(trimmed, MAX_TEXT_BYTES);
        return SearchParsed::Path(path);
    }
    SearchParsed::None
}

fn parse_range_spec(spec: &str) -> Option<(u64, u64)> {
    let mut parts = spec.split(',');
    let start = parts.next()?.trim().parse::<u64>().ok()?;
    let len = match parts.next() {
        Some(value) => value.trim().parse::<u64>().ok()?,
        None => 1,
    };
    Some((start, len))
}

fn parse_hunk_header(line: &str) -> Option<(u64, u64, u64, u64, String)> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix("@@ -")?;
    let plus = rest.find(" +")?;
    let old_spec = &rest[..plus];
    let after_plus = &rest[plus + 2..];
    let end = after_plus.find(" @@").unwrap_or(after_plus.len());
    let new_spec = &after_plus[..end];
    let (old_start, old_len) = parse_range_spec(old_spec)?;
    let (new_start, new_len) = parse_range_spec(new_spec)?;
    let (header, _) = clip_text(trimmed, MAX_TEXT_BYTES);
    Some((old_start, old_len, new_start, new_len, header))
}

fn strip_diff_marker(rest: &str, marker: &str) -> Option<String> {
    let mut path = rest.trim();
    if let Some(stripped) = path.strip_prefix(marker) {
        path = stripped;
    }
    if path.starts_with('"') && path.ends_with('"') && path.len() >= 2 {
        path = &path[1..path.len() - 1];
    }
    if path == "/dev/null" || path.is_empty() {
        None
    } else {
        Some(clip_text(path, MAX_TEXT_BYTES).0)
    }
}

fn parse_diff_git_paths(rest: &str) -> (Option<String>, Option<String>) {
    let mut old = None;
    let mut new = None;
    for token in rest.split_whitespace() {
        if let Some(path) = token.strip_prefix("a/") {
            old = Some(clip_text(path, MAX_TEXT_BYTES).0);
        } else if let Some(path) = token.strip_prefix("b/") {
            new = Some(clip_text(path, MAX_TEXT_BYTES).0);
        }
    }
    (old, new)
}

fn parse_log_level(line: &str) -> Option<LogLevel> {
    let lower = line.to_ascii_lowercase();
    for word in lower.split(|ch: char| !ch.is_ascii_alphanumeric()) {
        let level = match word {
            "fatal" => LogLevel::Fatal,
            "error" | "err" => LogLevel::Error,
            "warn" | "warning" => LogLevel::Warn,
            "info" => LogLevel::Info,
            "debug" => LogLevel::Debug,
            "trace" => LogLevel::Trace,
            _ => continue,
        };
        return Some(level);
    }
    None
}

fn claims_success_text(lower: &str) -> bool {
    [
        "all tests passed",
        "test result: ok",
        "0 failed",
        "tests passed",
        "build succeeded",
        "build successful",
        "build success",
        "all checks passed",
        "no errors found",
    ]
    .iter()
    .any(|phrase| lower.contains(phrase))
}

fn handle_diff_line(
    acc: &mut DiffAcc,
    text: &str,
    _line_no: u64,
) -> Result<bool, TypedProjectionError> {
    let trimmed = text.trim();
    if let Some(rest) = trimmed.strip_prefix("diff --git ") {
        let (old, new) = parse_diff_git_paths(rest);
        if let Some(path) = new.or_else(|| old.clone()) {
            acc.pending_old_path = old;
            acc.current_path = Some(path.clone());
            acc.files.entry(path).or_default();
        }
        return Ok(true);
    }
    if let Some(rest) = trimmed.strip_prefix("--- ") {
        acc.pending_old_path = strip_diff_marker(rest, "a/");
        return Ok(true);
    }
    if let Some(rest) = trimmed.strip_prefix("+++ ") {
        let path = strip_diff_marker(rest, "b/").or_else(|| acc.pending_old_path.clone());
        if let Some(path) = path
            && acc.current_path.as_deref() != Some(path.as_str())
        {
            if let Some(previous) = acc.current_path.take() {
                let remove = acc.files.get(&previous).is_some_and(|entry| {
                    entry.additions == 0 && entry.deletions == 0 && entry.hunks.is_empty()
                });
                if remove {
                    acc.files.remove(&previous);
                }
            }
            acc.current_path = Some(path.clone());
            acc.files.entry(path).or_default();
        }
        return Ok(true);
    }
    if let Some((old_start, old_len, new_start, new_len, header)) = parse_hunk_header(text) {
        let path = acc
            .current_path
            .get_or_insert_with(|| "<unknown>".to_string())
            .clone();
        let entry = acc.files.entry(path).or_default();
        if entry.hunks.len() < MAX_DIFF_HUNKS_PER_FILE {
            entry.hunks.push(ProjectionDiffHunkAcc {
                old_start,
                old_len,
                new_start,
                new_len,
                header,
                ..ProjectionDiffHunkAcc::default()
            });
        } else {
            acc.truncated = true;
        }
        return Ok(true);
    }
    let is_plus = text.starts_with('+') && !text.starts_with("+++");
    let is_minus = text.starts_with('-') && !text.starts_with("---");
    let is_context = text.starts_with(' ') || text.starts_with('\\');
    if is_plus || is_minus || is_context {
        if let Some(path) = acc.current_path.clone()
            && let Some(entry) = acc.files.get_mut(&path)
            && let Some(hunk) = entry.hunks.last_mut()
        {
            if is_plus {
                hunk.additions = checked_add(hunk.additions, 1)?;
                entry.additions = checked_add(entry.additions, 1)?;
            } else if is_minus {
                hunk.deletions = checked_add(hunk.deletions, 1)?;
                entry.deletions = checked_add(entry.deletions, 1)?;
            }
            if is_plus || is_minus {
                let (preview_line, _) = clip_text(trimmed, MAX_TEXT_BYTES);
                if hunk.preview.len() < MAX_PREVIEW_LINES {
                    hunk.preview.push(preview_line);
                } else {
                    hunk.preview_clipped = true;
                    acc.truncated = true;
                }
            }
        }
        return Ok(true);
    }
    if trimmed.starts_with("index ")
        || trimmed.starts_with("new file mode")
        || trimmed.starts_with("deleted file mode")
        || trimmed.starts_with("old mode")
        || trimmed.starts_with("new mode")
        || trimmed.starts_with("similarity index")
        || trimmed.starts_with("rename from")
        || trimmed.starts_with("rename to")
        || trimmed.starts_with("Binary files")
    {
        return Ok(true);
    }
    Ok(false)
}

fn parse_evidence(request: &ProjectionRequest) -> Result<Parsed, TypedProjectionError> {
    let raw = &request.raw;
    let mut line_metas = Vec::new();
    let mut groups: BTreeMap<GroupKey, GroupAcc> = BTreeMap::new();
    let mut diagnostics: BTreeMap<(Severity, String), DiagnosticAcc> = BTreeMap::new();
    let mut locations: BTreeMap<SourceLocation, u64> = BTreeMap::new();
    let mut failures: BTreeMap<String, FailureAcc> = BTreeMap::new();
    let mut claims_success = false;
    let structured_truncated = false;
    let mut kind_data = match request.kind {
        ProjectionKind::Test => KindData::Test(TestAcc::default()),
        ProjectionKind::Build => KindData::Build(BuildAcc::default()),
        ProjectionKind::Lint => KindData::Lint(LintAcc::default()),
        ProjectionKind::Search => KindData::Search(SearchAcc::default()),
        ProjectionKind::Diff => KindData::Diff(DiffAcc::default()),
        ProjectionKind::Log => KindData::Log(LogAcc::default()),
    };

    let mut offset = 0usize;
    let mut line_no = 0u64;
    while offset < raw.len() {
        let newline = raw[offset..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map(|position| offset + position);
        let (content_end, raw_end) = match newline {
            Some(position) => (position, position + 1),
            None => (raw.len(), raw.len()),
        };
        let mut content = &raw[offset..content_end];
        if content.last() == Some(&b'\r') {
            content = &content[..content.len() - 1];
        }
        line_no = checked_add(line_no, 1)?;
        let (text, clipped, sanitized) = sanitize_preview(content);
        let group_key = GroupKey {
            text: text.clone(),
            raw_digest: clipped.then(|| content_sha256(content).0),
        };
        let group = groups.entry(group_key.clone()).or_insert_with(|| GroupAcc {
            text: text.clone(),
            count: 0,
            first_line: line_no,
            last_line: line_no,
            clipped,
        });
        group.count = checked_add(group.count, 1)?;
        group.last_line = line_no;
        group.clipped |= clipped;
        let raw_start = u64::try_from(offset).map_err(|_| TypedProjectionError::Overflow)?;
        let raw_end_u64 = u64::try_from(raw_end).map_err(|_| TypedProjectionError::Overflow)?;
        line_metas.push(LineMeta {
            raw_start,
            raw_end: raw_end_u64,
            group_key,
            exact: !clipped && !sanitized,
            clipped,
        });

        let lower = text.to_ascii_lowercase();
        if claims_success_text(&lower) {
            claims_success = true;
        }
        let trimmed = text.trim();
        let mut skip_diagnostic = false;

        match &mut kind_data {
            KindData::Test(acc) => {
                if let Some((name, status)) = parse_test_case_line(&text) {
                    match status {
                        TestCaseStatus::Passed => {
                            acc.case_passed = checked_add(acc.case_passed, 1)?;
                        }
                        TestCaseStatus::Failed => {
                            acc.case_failed = checked_add(acc.case_failed, 1)?;
                            record_failure(&mut failures, &name, line_no)?;
                        }
                        TestCaseStatus::Ignored => {
                            acc.case_ignored = checked_add(acc.case_ignored, 1)?;
                        }
                    }
                }
                if let Some((passed, failed, ignored)) = parse_test_summary(&text) {
                    acc.has_summary = true;
                    acc.summary_passed = checked_add(acc.summary_passed, passed)?;
                    acc.summary_failed = checked_add(acc.summary_failed, failed)?;
                    acc.summary_ignored = checked_add(acc.summary_ignored, ignored)?;
                    acc.summary.push(clip_text(trimmed, MAX_TEXT_BYTES).0);
                }
                if trimmed == "failures:" {
                    acc.in_failures_block = true;
                } else if acc.in_failures_block {
                    if trimmed.starts_with("test result:") {
                        acc.in_failures_block = false;
                    } else if trimmed.starts_with("----") || trimmed.is_empty() {
                        // Section delimiter inside the failures block.
                    } else if text.starts_with(char::is_whitespace)
                        && !trimmed.contains(char::is_whitespace)
                    {
                        record_failure(&mut failures, trimmed, line_no)?;
                    }
                }
                if let Some(identity) = extract_test_failure_identity(&text) {
                    record_failure(&mut failures, &identity, line_no)?;
                }
            }
            KindData::Build(acc) => {
                if trimmed.starts_with("Finished")
                    || trimmed.starts_with("Compiling")
                    || trimmed.starts_with("error: could not compile")
                    || trimmed.starts_with("warning: build failed")
                    || trimmed.starts_with("BUILD SUCCESSFUL")
                    || trimmed.starts_with("BUILD FAILED")
                    || trimmed.starts_with("Build succeeded")
                    || trimmed.starts_with("Build failed")
                {
                    acc.summary.push(clip_text(trimmed, MAX_TEXT_BYTES).0);
                }
                if let Some(identity) = extract_generic_failure(request.kind, &text) {
                    record_failure(&mut failures, &identity, line_no)?;
                }
            }
            KindData::Lint(acc) => {
                if let Some(identity) = extract_generic_failure(request.kind, &text) {
                    record_failure(&mut failures, &identity, line_no)?;
                }
                if classify_diagnostic(&text).is_some()
                    && let Some(code) = extract_bracket_code(&text)
                {
                    let count = acc.rules.entry(code).or_insert(0);
                    *count = checked_add(*count, 1)?;
                }
            }
            KindData::Search(acc) => match parse_search_line(&text, &acc.current_path) {
                SearchParsed::Hit {
                    path,
                    line,
                    column,
                    text: hit_text,
                } => {
                    skip_diagnostic = true;
                    acc.total_hits = checked_add(acc.total_hits, 1)?;
                    let location = SourceLocation {
                        path: path.clone(),
                        line: Some(line),
                        column,
                    };
                    record_location(&mut locations, &location)?;
                    let hits = acc.files.entry(path).or_default();
                    let count = hits.entry((line, column, hit_text)).or_insert(0);
                    *count = checked_add(*count, 1)?;
                }
                SearchParsed::Path(path) => {
                    skip_diagnostic = true;
                    acc.current_path = Some(path);
                }
                SearchParsed::None => {}
            },
            KindData::Diff(acc) => {
                skip_diagnostic = handle_diff_line(acc, &text, line_no)?;
            }
            KindData::Log(acc) => {
                if let Some(level) = parse_log_level(&text) {
                    let count = acc.level_counts.entry(level).or_insert(0);
                    *count = checked_add(*count, 1)?;
                    if matches!(level, LogLevel::Fatal | LogLevel::Error)
                        && acc.first_error.is_none()
                    {
                        acc.first_error = Some(clip_text(trimmed, MAX_TEXT_BYTES).0);
                    }
                }
                if let Some(identity) = extract_generic_failure(request.kind, &text) {
                    record_failure(&mut failures, &identity, line_no)?;
                }
            }
        }

        if !skip_diagnostic {
            let location = parse_location(&text);
            if let Some(location) = &location {
                record_location(&mut locations, location)?;
            }
            if let Some(severity) = classify_diagnostic(&text) {
                record_diagnostic(&mut diagnostics, severity, &text, line_no, location)?;
            }
        }

        offset = raw_end;
    }

    Ok(Parsed {
        raw_lines: line_no,
        line_metas,
        groups,
        diagnostics,
        locations,
        failures,
        kind: kind_data,
        claims_success,
        structured_truncated,
    })
}

impl TypedProjection {
    fn is_truncated(&self) -> bool {
        match self {
            Self::Test(view) => view.truncated,
            Self::Build(view) => view.truncated,
            Self::Lint(view) => view.truncated,
            Self::Search(view) => view.truncated,
            Self::Diff(view) => view.truncated,
            Self::Log(view) => view.truncated,
        }
    }
}

fn empty_typed_projection(kind: ProjectionKind) -> TypedProjection {
    match kind {
        ProjectionKind::Test => TypedProjection::Test(TestProjection {
            passed: 0,
            failed: 0,
            ignored: 0,
            failing_cases: Vec::new(),
            summary: Vec::new(),
            truncated: false,
        }),
        ProjectionKind::Build => TypedProjection::Build(BuildProjection {
            error_count: 0,
            warning_count: 0,
            affected_files: Vec::new(),
            summary: Vec::new(),
            truncated: false,
        }),
        ProjectionKind::Lint => TypedProjection::Lint(LintProjection {
            error_count: 0,
            warning_count: 0,
            rule_codes: Vec::new(),
            affected_files: Vec::new(),
            truncated: false,
        }),
        ProjectionKind::Search => TypedProjection::Search(SearchProjection {
            total_hits: 0,
            total_files: 0,
            files: Vec::new(),
            truncated: false,
        }),
        ProjectionKind::Diff => TypedProjection::Diff(DiffProjection {
            files_changed: 0,
            total_additions: 0,
            total_deletions: 0,
            files: Vec::new(),
            truncated: false,
        }),
        ProjectionKind::Log => TypedProjection::Log(LogProjection {
            total_lines: 0,
            level_counts: Vec::new(),
            first_error: None,
            truncated: false,
        }),
    }
}

fn diagnostic_totals(
    diagnostics: &BTreeMap<(Severity, String), DiagnosticAcc>,
) -> Result<(u64, u64), TypedProjectionError> {
    let mut errors = 0u64;
    let mut warnings = 0u64;
    for diagnostic in diagnostics.values() {
        match diagnostic.severity {
            Severity::Error => errors = checked_add(errors, diagnostic.count)?,
            Severity::Warning => warnings = checked_add(warnings, diagnostic.count)?,
            Severity::Note => {}
        }
    }
    Ok((errors, warnings))
}

fn affected_files(locations: &BTreeMap<SourceLocation, u64>) -> Vec<String> {
    let mut paths: BTreeSet<String> = BTreeSet::new();
    for location in locations.keys() {
        paths.insert(location.path.clone());
    }
    paths.into_iter().collect()
}

fn take_clipped_strings(source: &[String], limit: usize) -> (Vec<String>, bool) {
    let truncated = source.len() > limit;
    (source.iter().take(limit).cloned().collect(), truncated)
}

fn build_kind_view(parsed: &Parsed) -> Result<(TypedProjection, bool), TypedProjectionError> {
    match &parsed.kind {
        KindData::Test(acc) => {
            let (passed, failed, ignored) = if acc.has_summary {
                (acc.summary_passed, acc.summary_failed, acc.summary_ignored)
            } else {
                (acc.case_passed, acc.case_failed, acc.case_ignored)
            };
            let mut failing_cases: Vec<String> = parsed.failures.keys().cloned().collect();
            let cases_truncated = failing_cases.len() > MAX_FAILING_CASES;
            failing_cases.truncate(MAX_FAILING_CASES);
            let (summary, summary_truncated) =
                take_clipped_strings(&acc.summary, MAX_SUMMARY_LINES);
            let truncated = cases_truncated || summary_truncated;
            Ok((
                TypedProjection::Test(TestProjection {
                    passed,
                    failed,
                    ignored,
                    failing_cases,
                    summary,
                    truncated,
                }),
                truncated,
            ))
        }
        KindData::Build(acc) => {
            let (error_count, warning_count) = diagnostic_totals(&parsed.diagnostics)?;
            let mut files = affected_files(&parsed.locations);
            let files_truncated = files.len() > MAX_KIND_ITEMS;
            files.truncate(MAX_KIND_ITEMS);
            let (summary, summary_truncated) =
                take_clipped_strings(&acc.summary, MAX_SUMMARY_LINES);
            let truncated = files_truncated || summary_truncated;
            Ok((
                TypedProjection::Build(BuildProjection {
                    error_count,
                    warning_count,
                    affected_files: files,
                    summary,
                    truncated,
                }),
                truncated,
            ))
        }
        KindData::Lint(acc) => {
            let (error_count, warning_count) = diagnostic_totals(&parsed.diagnostics)?;
            let mut rules: Vec<RuleCount> = acc
                .rules
                .iter()
                .map(|(code, count)| RuleCount {
                    code: code.clone(),
                    count: *count,
                })
                .collect();
            rules.sort_by(|left, right| {
                right
                    .count
                    .cmp(&left.count)
                    .then_with(|| left.code.cmp(&right.code))
            });
            let rules_truncated = rules.len() > MAX_RULE_CODES;
            rules.truncate(MAX_RULE_CODES);
            let mut files = affected_files(&parsed.locations);
            let files_truncated = files.len() > MAX_KIND_ITEMS;
            files.truncate(MAX_KIND_ITEMS);
            let truncated = rules_truncated || files_truncated;
            Ok((
                TypedProjection::Lint(LintProjection {
                    error_count,
                    warning_count,
                    rule_codes: rules,
                    affected_files: files,
                    truncated,
                }),
                truncated,
            ))
        }
        KindData::Search(acc) => {
            let total_files =
                u64::try_from(acc.files.len()).map_err(|_| TypedProjectionError::Overflow)?;
            let mut files = Vec::new();
            let mut truncated = false;
            if acc.files.len() > MAX_KIND_ITEMS {
                truncated = true;
            }
            for (path, hits) in acc.files.iter().take(MAX_KIND_ITEMS) {
                let mut view_hits = Vec::new();
                if hits.len() > MAX_SEARCH_HITS_PER_PATH {
                    truncated = true;
                }
                for ((line, column, text), count) in hits.iter().take(MAX_SEARCH_HITS_PER_PATH) {
                    view_hits.push(SearchHit {
                        line: *line,
                        column: *column,
                        text: text.clone(),
                        occurrences: *count,
                    });
                }
                files.push(PathHits {
                    path: path.clone(),
                    hits: view_hits,
                });
            }
            Ok((
                TypedProjection::Search(SearchProjection {
                    total_hits: acc.total_hits,
                    total_files,
                    files,
                    truncated,
                }),
                truncated,
            ))
        }
        KindData::Diff(acc) => {
            let mut total_additions = 0u64;
            let mut total_deletions = 0u64;
            for file in acc.files.values() {
                total_additions = checked_add(total_additions, file.additions)?;
                total_deletions = checked_add(total_deletions, file.deletions)?;
            }
            let files_changed =
                u64::try_from(acc.files.len()).map_err(|_| TypedProjectionError::Overflow)?;
            let mut truncated = acc.truncated;
            if acc.files.len() > MAX_KIND_ITEMS {
                truncated = true;
            }
            let mut files = Vec::new();
            for (path, file) in acc.files.iter().take(MAX_KIND_ITEMS) {
                let mut hunks = Vec::new();
                if file.hunks.len() > MAX_DIFF_HUNKS_PER_FILE {
                    truncated = true;
                }
                for hunk in file.hunks.iter().take(MAX_DIFF_HUNKS_PER_FILE) {
                    hunks.push(ProjectionDiffHunk {
                        old_start: hunk.old_start,
                        old_len: hunk.old_len,
                        new_start: hunk.new_start,
                        new_len: hunk.new_len,
                        additions: hunk.additions,
                        deletions: hunk.deletions,
                        header: hunk.header.clone(),
                        preview: hunk.preview.clone(),
                    });
                }
                files.push(ChangedFile {
                    path: path.clone(),
                    additions: file.additions,
                    deletions: file.deletions,
                    hunks,
                });
            }
            Ok((
                TypedProjection::Diff(DiffProjection {
                    files_changed,
                    total_additions,
                    total_deletions,
                    files,
                    truncated,
                }),
                truncated,
            ))
        }
        KindData::Log(acc) => {
            let level_counts = acc
                .level_counts
                .iter()
                .map(|(level, count)| LogLevelCount {
                    level: *level,
                    count: *count,
                })
                .collect();
            Ok((
                TypedProjection::Log(LogProjection {
                    total_lines: parsed.raw_lines,
                    level_counts,
                    first_error: acc.first_error.clone(),
                    truncated: false,
                }),
                false,
            ))
        }
    }
}

fn measure_report(report: &mut ProjectionReport) -> Result<usize, TypedProjectionError> {
    let mut previous: Option<usize> = None;
    for _ in 0..32 {
        let serialized = serde_json::to_vec(&report).map_err(|_| TypedProjectionError::Overflow)?;
        let len = serialized.len();
        let len_u64 = u64::try_from(len).map_err(|_| TypedProjectionError::Overflow)?;
        let raw = report.comparison.raw_bytes;
        let p09_excerpt = report.comparison.p09_cap_excerpt_bytes;
        let reread = report.comparison.reread_cost_bytes;
        report.output_bytes = len_u64;
        report.output_tokens = len_u64;
        report.comparison.projection_bytes = len_u64;
        report.comparison.projection_tokens = len_u64;
        report.comparison.saved_vs_raw_bytes = signed_diff(raw, len_u64)?;
        report.comparison.saved_vs_p09_excerpt_bytes = signed_diff(p09_excerpt, len_u64)?;
        report.comparison.saved_vs_reread_bytes = signed_diff(reread, len_u64)?;
        if previous == Some(len) {
            return Ok(len);
        }
        previous = Some(len);
    }
    let len = serde_json::to_vec(&report)
        .map_err(|_| TypedProjectionError::Overflow)?
        .len();
    Ok(len)
}

fn refresh_flags(report: &mut ProjectionReport, structured_truncated: bool, failure_signal: bool) {
    report.text_truncated = structured_truncated
        || report.projection.is_truncated()
        || report.groups.iter().any(|group| group.clipped);
    report.truncated =
        report.text_truncated || report.omitted_range_count > 0 || report.omitted_ranges_truncated;
    report.proof_of_success =
        report.outcome == ExitOutcome::Success && !report.truncated && !failure_signal;
}

fn append_omitted_range(
    ranges: &mut Vec<OmittedRange>,
    omitted_bytes: &mut u64,
    start: u64,
    end: u64,
    line_count: u64,
    reason: OmissionReason,
) -> Result<(), TypedProjectionError> {
    let length = end
        .checked_sub(start)
        .ok_or(TypedProjectionError::Overflow)?;
    *omitted_bytes = checked_add(*omitted_bytes, length)?;
    ranges.push(OmittedRange {
        start,
        length,
        line_count,
        reason,
    });
    Ok(())
}

fn compute_omitted(
    parsed: &Parsed,
    included: &BTreeSet<GroupKey>,
) -> Result<(Vec<OmittedRange>, u64, u64), TypedProjectionError> {
    let mut ranges = Vec::new();
    let mut omitted_bytes = 0u64;
    let mut pending: Option<(u64, u64, u64)> = None;
    for meta in &parsed.line_metas {
        let represented = included.contains(&meta.group_key);
        if represented && meta.exact && !meta.clipped {
            if let Some((start, end, lines)) = pending.take() {
                append_omitted_range(
                    &mut ranges,
                    &mut omitted_bytes,
                    start,
                    end,
                    lines,
                    OmissionReason::FilteredLineGroup,
                )?;
            }
        } else if represented {
            if let Some((start, end, lines)) = pending.take() {
                append_omitted_range(
                    &mut ranges,
                    &mut omitted_bytes,
                    start,
                    end,
                    lines,
                    OmissionReason::FilteredLineGroup,
                )?;
            }
            append_omitted_range(
                &mut ranges,
                &mut omitted_bytes,
                meta.raw_start,
                meta.raw_end,
                1,
                OmissionReason::SanitizedOrClippedLine,
            )?;
        } else {
            match pending {
                Some((start, end, lines)) if end == meta.raw_start => {
                    pending = Some((start, meta.raw_end, checked_add(lines, 1)?));
                }
                Some((start, end, lines)) => {
                    append_omitted_range(
                        &mut ranges,
                        &mut omitted_bytes,
                        start,
                        end,
                        lines,
                        OmissionReason::FilteredLineGroup,
                    )?;
                    pending = Some((meta.raw_start, meta.raw_end, 1));
                }
                None => {
                    pending = Some((meta.raw_start, meta.raw_end, 1));
                }
            }
        }
    }
    if let Some((start, end, lines)) = pending {
        append_omitted_range(
            &mut ranges,
            &mut omitted_bytes,
            start,
            end,
            lines,
            OmissionReason::FilteredLineGroup,
        )?;
    }
    let count = u64::try_from(ranges.len()).map_err(|_| TypedProjectionError::Overflow)?;
    Ok((ranges, count, omitted_bytes))
}

fn trim_one_kind(report: &mut ProjectionReport) -> bool {
    match &mut report.projection {
        TypedProjection::Test(view) => {
            let trimmed = if view.failing_cases.pop().is_some() {
                true
            } else {
                view.summary.pop().is_some()
            };
            if trimmed {
                view.truncated = true;
            }
            trimmed
        }
        TypedProjection::Build(view) => {
            let trimmed = if view.affected_files.pop().is_some() {
                true
            } else {
                view.summary.pop().is_some()
            };
            if trimmed {
                view.truncated = true;
            }
            trimmed
        }
        TypedProjection::Lint(view) => {
            let trimmed = if view.affected_files.pop().is_some() {
                true
            } else {
                view.rule_codes.pop().is_some()
            };
            if trimmed {
                view.truncated = true;
            }
            trimmed
        }
        TypedProjection::Search(view) => {
            let mut trimmed = false;
            if let Some(last) = view.files.last_mut()
                && last.hits.pop().is_some()
            {
                trimmed = true;
            }
            if !trimmed && view.files.pop().is_some() {
                trimmed = true;
            }
            if trimmed {
                view.truncated = true;
            }
            trimmed
        }
        TypedProjection::Diff(view) => {
            let mut trimmed = false;
            if let Some(last) = view.files.last_mut() {
                if let Some(hunk) = last.hunks.last_mut()
                    && hunk.preview.pop().is_some()
                {
                    trimmed = true;
                }
                if !trimmed && last.hunks.pop().is_some() {
                    trimmed = true;
                }
            }
            if !trimmed && view.files.pop().is_some() {
                trimmed = true;
            }
            if trimmed {
                view.truncated = true;
            }
            trimmed
        }
        TypedProjection::Log(view) => {
            let trimmed = if view.first_error.take().is_some() {
                true
            } else {
                view.level_counts.pop().is_some()
            };
            if trimmed {
                view.truncated = true;
            }
            trimmed
        }
    }
}

fn trim_one_content(report: &mut ProjectionReport, included_groups: &mut Vec<GroupKey>) -> bool {
    if report.groups.pop().is_some() {
        included_groups.pop();
        return true;
    }
    if report.locations.pop().is_some() {
        return true;
    }
    if report.diagnostics.pop().is_some() {
        return true;
    }
    if report.failure_identities.pop().is_some() {
        return true;
    }
    trim_one_kind(report)
}

/// Project one P09 evidence capture into a bounded, reversible typed view.
pub fn project(request: &ProjectionRequest) -> Result<ProjectionReport, TypedProjectionError> {
    validate_request(request)?;
    let parsed = parse_evidence(request)?;
    let raw_bytes = u64::try_from(request.raw.len()).map_err(|_| TypedProjectionError::Overflow)?;
    let distinct_lines =
        u64::try_from(parsed.groups.len()).map_err(|_| TypedProjectionError::Overflow)?;
    let outcome = match request.exit_code {
        Some(0) => ExitOutcome::Success,
        Some(_) => ExitOutcome::Failure,
        None => ExitOutcome::Unknown,
    };
    let failure_signal = !parsed.failures.is_empty()
        || parsed
            .diagnostics
            .keys()
            .any(|(severity, _)| *severity == Severity::Error)
        || match &parsed.kind {
            KindData::Test(acc) => {
                (if acc.has_summary {
                    acc.summary_failed
                } else {
                    acc.case_failed
                }) > 0
            }
            _ => false,
        };

    let max_eff = request
        .caps
        .max_output_bytes
        .min(request.caps.max_output_tokens);
    let max_eff_usize = usize::try_from(max_eff).map_err(|_| TypedProjectionError::Overflow)?;

    let mut report = ProjectionReport {
        schema_version: request.schema_version,
        evidence_id: request.evidence_id.clone(),
        kind: request.kind,
        exit_code: request.exit_code,
        outcome,
        proof_of_success: false,
        claims_success_in_text: parsed.claims_success,
        raw_bytes,
        raw_lines: parsed.raw_lines,
        distinct_lines,
        failure_identities: Vec::new(),
        diagnostics: Vec::new(),
        locations: Vec::new(),
        groups: Vec::new(),
        projection: empty_typed_projection(request.kind),
        omitted_ranges: Vec::new(),
        omitted_range_count: 0,
        omitted_bytes: 0,
        omitted_ranges_truncated: false,
        truncated: false,
        text_truncated: false,
        expansion: ExpansionHandle {
            evidence_id: request.evidence_id.clone(),
            kind: request.kind,
            digest: request.digest,
            byte_length: raw_bytes,
            omitted_range_count: 0,
            omitted_bytes: 0,
        },
        comparison: ProjectionComparison {
            raw_bytes,
            projection_bytes: 0,
            projection_tokens: 0,
            p09_cap_bytes: request.caps.p09_cap_bytes,
            p09_cap_excerpt_bytes: raw_bytes.min(request.caps.p09_cap_bytes),
            raw_exceeds_p09_cap: raw_bytes > request.caps.p09_cap_bytes,
            reread_cost_bytes: request.caps.reread_cost_bytes,
            reread_count: request.caps.reread_count,
            saved_vs_raw_bytes: 0,
            saved_vs_p09_excerpt_bytes: 0,
            saved_vs_reread_bytes: 0,
        },
        output_bytes: 0,
        output_tokens: 0,
    };

    let base_len = measure_report(&mut report)?;
    if base_len > max_eff_usize {
        return Err(TypedProjectionError::BudgetTooSmall {
            max_bytes: request.caps.max_output_bytes,
            max_tokens: request.caps.max_output_tokens,
            required_bytes: base_len as u64,
        });
    }

    let (kind_view, kind_truncated) = build_kind_view(&parsed)?;
    report.projection = kind_view;
    let mut structured_truncated = parsed.structured_truncated || kind_truncated;
    let fill_limit = max_eff_usize.saturating_sub(48).max(base_len);

    let mut failure_items: Vec<FailureIdentity> = parsed
        .failures
        .iter()
        .map(|(identity, acc)| FailureIdentity {
            identity: identity.clone(),
            occurrences: acc.occurrences,
            first_line: acc.first_line,
        })
        .collect();
    failure_items.sort_by(|left, right| {
        right
            .occurrences
            .cmp(&left.occurrences)
            .then_with(|| left.first_line.cmp(&right.first_line))
            .then_with(|| left.identity.cmp(&right.identity))
    });
    if failure_items.len() > MAX_FAILURE_ITEMS {
        structured_truncated = true;
        failure_items.truncate(MAX_FAILURE_ITEMS);
    }
    for item in failure_items {
        report.failure_identities.push(item);
        if measure_report(&mut report)? > fill_limit {
            report.failure_identities.pop();
            structured_truncated = true;
            break;
        }
    }

    let mut diagnostic_items: Vec<Diagnostic> = parsed
        .diagnostics
        .values()
        .map(|acc| Diagnostic {
            severity: acc.severity,
            message: acc.message.clone(),
            count: acc.count,
            first_line: acc.first_line,
            location: acc.location.clone(),
        })
        .collect();
    diagnostic_items.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| left.first_line.cmp(&right.first_line))
            .then_with(|| left.message.cmp(&right.message))
            .then_with(|| left.severity.cmp(&right.severity))
    });
    if diagnostic_items.len() > MAX_DIAGNOSTIC_ITEMS {
        structured_truncated = true;
        diagnostic_items.truncate(MAX_DIAGNOSTIC_ITEMS);
    }
    for item in diagnostic_items {
        report.diagnostics.push(item);
        if measure_report(&mut report)? > fill_limit {
            report.diagnostics.pop();
            structured_truncated = true;
            break;
        }
    }

    let mut location_items: Vec<Location> = parsed
        .locations
        .iter()
        .map(|(location, count)| Location {
            path: location.path.clone(),
            line: location.line,
            column: location.column,
            occurrences: *count,
        })
        .collect();
    location_items.sort_by(|left, right| {
        right
            .occurrences
            .cmp(&left.occurrences)
            .then_with(|| left.path.cmp(&right.path))
            .then_with(|| left.line.cmp(&right.line))
            .then_with(|| left.column.cmp(&right.column))
    });
    if location_items.len() > MAX_LOCATION_ITEMS {
        structured_truncated = true;
        location_items.truncate(MAX_LOCATION_ITEMS);
    }
    for item in location_items {
        report.locations.push(item);
        if measure_report(&mut report)? > fill_limit {
            report.locations.pop();
            structured_truncated = true;
            break;
        }
    }

    let mut group_items: Vec<(GroupKey, LineGroup)> = parsed
        .groups
        .iter()
        .map(|(key, acc)| {
            (
                key.clone(),
                LineGroup {
                    text: acc.text.clone(),
                    count: acc.count,
                    first_line: acc.first_line,
                    last_line: acc.last_line,
                    clipped: acc.clipped,
                },
            )
        })
        .collect();
    group_items.sort_by(|(left_key, left), (right_key, right)| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| left.first_line.cmp(&right.first_line))
            .then_with(|| left.text.cmp(&right.text))
            .then_with(|| left_key.cmp(right_key))
    });
    if group_items.len() > MAX_GROUP_ITEMS {
        structured_truncated = true;
        group_items.truncate(MAX_GROUP_ITEMS);
    }
    let mut included_group_keys: Vec<GroupKey> = Vec::new();
    for (key, item) in group_items {
        report.groups.push(item);
        if measure_report(&mut report)? > fill_limit {
            report.groups.pop();
            structured_truncated = true;
            break;
        }
        included_group_keys.push(key);
    }

    loop {
        let included_set: BTreeSet<GroupKey> = included_group_keys.iter().cloned().collect();
        let (all_ranges, count, bytes) = compute_omitted(&parsed, &included_set)?;
        report.omitted_range_count = count;
        report.omitted_bytes = bytes;
        report.expansion.omitted_range_count = count;
        report.expansion.omitted_bytes = bytes;
        report.omitted_ranges = all_ranges.into_iter().take(MAX_OMITTED_RANGES).collect();
        report.omitted_ranges_truncated = count > report.omitted_ranges.len() as u64;
        refresh_flags(&mut report, structured_truncated, failure_signal);
        if measure_report(&mut report)? <= max_eff_usize {
            break;
        }
        let mut fits = false;
        while !report.omitted_ranges.is_empty() {
            report.omitted_ranges.pop();
            report.omitted_ranges_truncated = true;
            refresh_flags(&mut report, structured_truncated, failure_signal);
            if measure_report(&mut report)? <= max_eff_usize {
                fits = true;
                break;
            }
        }
        if fits {
            break;
        }
        if !trim_one_content(&mut report, &mut included_group_keys) {
            let required = measure_report(&mut report)? as u64;
            return Err(TypedProjectionError::BudgetTooSmall {
                max_bytes: request.caps.max_output_bytes,
                max_tokens: request.caps.max_output_tokens,
                required_bytes: required,
            });
        }
        structured_truncated = true;
    }

    Ok(report)
}
