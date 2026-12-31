//! Typed dispatch for tools registered by the trusted runtime.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fmt::Write as _,
    sync::Mutex,
};

use arma_domain::{SchemaVersion, ToolCallId};
use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;

use crate::permissions::{Denial, Effect, PermissionPolicy, Subject, Tool};

pub struct ToolRequest<'a> {
    pub id: ToolCallId,
    pub name: &'a str,
    pub schema_version: SchemaVersion,
    /// Raw JSON preserves duplicate keys for validation by the typed decoder.
    pub arguments: &'a [u8],
}

#[derive(Serialize)]
pub struct ToolResponse {
    id: ToolCallId,
    schema_version: SchemaVersion,
    result: serde_json::Value,
}

impl ToolResponse {
    pub fn id(&self) -> ToolCallId {
        self.id
    }

    pub fn result(&self) -> &serde_json::Value {
        &self.result
    }
}

#[derive(Clone, Copy)]
pub struct ToolContext<'a> {
    pub policy: &'a PermissionPolicy,
    pub subject: Subject,
}

pub type ToolFailure = Box<dyn std::error::Error + Send + Sync>;

/// Define concrete request and response types for each registered version.
/// Request types define their own field constraints and should reject unknown
/// fields. Handlers must authorize concrete effects through runtime boundaries
/// such as project paths or subprocess supervision.
pub trait ToolHandler: Send + Sync + 'static {
    type Request: DeserializeOwned;
    type Response: Serialize;

    /// Optional compile-time allowlist of schema field names safe to surface
    /// in [`ToolError::InvalidArguments`] diagnostics. When supplied, only
    /// object keys in this allowlist may appear in reconstructed field paths;
    /// untrusted JSON or map keys are never echoed.
    fn diagnostic_field_names(&self) -> Option<&'static [&'static str]> {
        None
    }

    fn invoke(
        &self,
        request: Self::Request,
        context: ToolContext<'_>,
    ) -> Result<Self::Response, ToolFailure>;
}

/// Maximum number of tool call IDs tracked for duplicate detection.
///
/// Duplicate detection covers the retained window only: once this cap is
/// reached the oldest IDs are evicted (insertion-ordered ring), so recent
/// IDs remain protected and an evicted ID may be reused. Legitimate run
/// call counts are far below this cap.
pub const MAX_TRACKED_CALL_IDS: usize = 4096;

/// Bounded duplicate-call tracker. IDs are retained in insertion order;
/// when the cap is reached the oldest ID is evicted before a new one is
/// admitted.
#[derive(Debug, Default)]
struct CallTracker {
    order: VecDeque<ToolCallId>,
    seen: HashSet<ToolCallId>,
}

impl CallTracker {
    /// Record `id`. Returns `false` when the ID is already tracked (a
    /// duplicate within the retained window).
    fn record(&mut self, id: ToolCallId) -> bool {
        if self.seen.contains(&id) {
            return false;
        }
        if self.seen.len() >= MAX_TRACKED_CALL_IDS
            && let Some(oldest) = self.order.pop_front()
        {
            self.seen.remove(&oldest);
        }
        self.seen.insert(id);
        self.order.push_back(id);
        true
    }
}

#[derive(Debug, Error)]
pub enum ToolError {
    #[error("invalid tool identity")]
    InvalidIdentity,
    #[error("a tool is already registered with that name")]
    DuplicateTool,
    #[error("unknown tool")]
    UnknownTool,
    #[error("unsupported tool schema version")]
    UnsupportedVersion,
    #[error(transparent)]
    Denied(#[from] Denial),
    #[error("tool call ID has already been used")]
    DuplicateCall,
    #[error("tool call tracking is unavailable")]
    Unavailable,
    #[error("invalid tool arguments: {0}")]
    InvalidArguments(String),
    #[error("tool execution failed")]
    Execution(#[source] ToolFailure),
    #[error("tool response could not be encoded")]
    InvalidResponse,
}

/// Maximum rendered length of an [`ToolError::InvalidArguments`] detail, in
/// bytes. The detail is built only from static labels, numbers, and a
/// structural field path, so this is a defense-in-depth bound.
const ARG_DIAGNOSTIC_MAX_BYTES: usize = 220;
/// Maximum length of the reconstructed field path embedded in a detail.
const ARG_PATH_MAX_BYTES: usize = 96;
/// Maximum length of a single field-name segment read back from the input.
const ARG_FIELD_SEGMENT_MAX_BYTES: usize = 64;

/// Build the bounded, value-free `InvalidArguments` diagnostic.
///
/// `serde_json`'s own `Display` echoes the offending input value (for example
/// `invalid type: string "<secret>", expected ...`) and attacker-controlled
/// field/variant names. Tool arguments routinely contain source code, paths,
/// and secrets, so the raw message must never be stored or rendered. The
/// detail retains only a static category label, the line/column location, and
/// a structural field path reconstructed from the input. Attacker-controlled
/// identifiers (unknown/duplicate fields and variants) are dropped rather
/// than echoed.
fn invalid_arguments(
    error: serde_json::Error,
    arguments: &[u8],
    allowed_fields: Option<&[&str]>,
) -> ToolError {
    ToolError::InvalidArguments(sanitize_argument_error_with_allowlist(
        &error,
        arguments,
        allowed_fields,
    ))
}

#[cfg(test)]
fn sanitize_argument_error(error: &serde_json::Error, arguments: &[u8]) -> String {
    sanitize_argument_error_with_allowlist(error, arguments, None)
}

fn sanitize_argument_error_with_allowlist(
    error: &serde_json::Error,
    arguments: &[u8],
    allowed_fields: Option<&[&str]>,
) -> String {
    let raw = error.to_string();
    let (label, path_mode) = classify_argument_error(&raw, error.classify());
    let mut detail = String::from(label);
    let _ = write!(
        detail,
        " at line {} column {}",
        error.line(),
        error.column()
    );

    let field = match path_mode {
        PathMode::Structural => json_field_frames(arguments, error.line(), error.column())
            .map(|frames| render_field_path(&frames, allowed_fields)),
        PathMode::DropFinalSegment => json_field_frames(arguments, error.line(), error.column())
            .map(|mut frames| {
                pop_final_path_frame(&mut frames);
                render_field_path(&frames, allowed_fields)
            }),
        PathMode::TrustedIdentifier => trusted_backtick_identifier(&raw)
            .filter(|ident| allowed_fields.is_none_or(|allowed| allowed.contains(&ident.as_str()))),
        PathMode::None => None,
    };
    if let Some(field) = field.filter(|field| !field.is_empty()) {
        let field = bound_bytes(&field, ARG_PATH_MAX_BYTES);
        let _ = write!(detail, " (field: {field})");
    }
    bound_bytes(&detail, ARG_DIAGNOSTIC_MAX_BYTES)
}

/// How the field/path portion of a diagnostic is derived.
#[derive(Clone, Copy)]
enum PathMode {
    /// Reconstruct the structural JSON path; for type/value errors every
    /// traversed key is a schema field matched by the deserializer.
    Structural,
    /// Reconstruct the path but drop its final key/index, which is the
    /// attacker-controlled unknown or duplicate name.
    DropFinalSegment,
    /// Use the backticked identifier serde names in a `missing field` error;
    /// that identifier is a compile-time struct field, not input.
    TrustedIdentifier,
    /// Do not attach a path (syntax/EOF/IO errors and unknown variants).
    None,
}

/// Map a serde error message to a static, value-free category label and the
/// safe way to derive its field/path. Labels intentionally preserve the
/// stable category words callers/tests match on.
fn classify_argument_error(
    raw: &str,
    category: serde_json::error::Category,
) -> (&'static str, PathMode) {
    if raw.starts_with("missing field") {
        ("missing field", PathMode::TrustedIdentifier)
    } else if raw.starts_with("unknown field") {
        ("unknown field", PathMode::DropFinalSegment)
    } else if raw.starts_with("duplicate field") {
        ("duplicate field", PathMode::DropFinalSegment)
    } else if raw.starts_with("unknown variant") {
        ("unknown variant", PathMode::None)
    } else if raw.starts_with("invalid type") {
        ("invalid type", PathMode::Structural)
    } else if raw.starts_with("invalid value") {
        ("invalid value", PathMode::Structural)
    } else if raw.starts_with("invalid length") {
        ("invalid length", PathMode::Structural)
    } else if raw.contains("trailing characters") {
        ("trailing characters", PathMode::None)
    } else {
        match category {
            serde_json::error::Category::Data => ("invalid arguments", PathMode::Structural),
            serde_json::error::Category::Syntax => ("syntax error", PathMode::None),
            serde_json::error::Category::Eof => ("unexpected end of input", PathMode::None),
            serde_json::error::Category::Io => ("argument read error", PathMode::None),
        }
    }
}

/// Extract a simple, trusted identifier from the first backticked span. Used
/// only for `missing field`, where serde reports a compile-time field name.
fn trusted_backtick_identifier(raw: &str) -> Option<String> {
    let start = raw.find('`')? + 1;
    let rest = raw.get(start..)?;
    let end = rest.find('`')?;
    let ident = rest.get(..end)?;
    let mut chars = ident.chars();
    let first = chars.next()?;
    let well_formed = (first.is_ascii_alphabetic() || first == '_')
        && ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && ident.len() <= ARG_FIELD_SEGMENT_MAX_BYTES;
    well_formed.then(|| ident.to_owned())
}

/// Truncate `input` to at most `max` bytes on a UTF-8 boundary. Never panics.
fn bound_bytes(input: &str, max: usize) -> String {
    if input.len() <= max {
        return input.to_owned();
    }
    let mut end = max.min(input.len());
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_owned()
}

/// Structurally drop the innermost object key or array frame so an attacker-
/// controlled unknown/duplicate field name (including dotted JWTs or keys
/// containing brackets) is removed cleanly without string splitting.
fn pop_final_path_frame(frames: &mut Vec<PathFrame>) {
    while let Some(last) = frames.last_mut() {
        match last {
            PathFrame::Object { key: Some(_) } => {
                *last = PathFrame::Object { key: None };
                return;
            }
            PathFrame::Object { key: None } => {
                frames.pop();
            }
            PathFrame::Array { .. } => {
                frames.pop();
                return;
            }
        }
    }
}

/// Convert serde's 1-based line/column (column is a byte offset on the line)
/// to a clamped byte offset in `input`.
fn position_to_offset(input: &[u8], line: usize, column: usize) -> usize {
    let target_line = line.max(1);
    let mut line_start = 0usize;
    let mut current_line = 1usize;
    while current_line < target_line {
        match input[line_start..].iter().position(|&byte| byte == b'\n') {
            Some(relative) => {
                line_start += relative + 1;
                current_line += 1;
            }
            None => return input.len(),
        }
    }
    let line_end = input[line_start..]
        .iter()
        .position(|&byte| byte == b'\n')
        .map(|relative| line_start + relative)
        .unwrap_or(input.len());
    let mut offset = (line_start + column.saturating_sub(1)).min(line_end);
    // Defensive UTF-8 boundary clamp (serde columns are byte-accurate);
    // guard `offset > 0` so leading continuation bytes (e.g. `b"\x80"`)
    // never underflow.
    while offset > 0 && offset < input.len() && (input[offset] & 0xC0) == 0x80 {
        offset -= 1;
    }
    offset
}

#[derive(Debug)]
enum PathFrame {
    Object { key: Option<String> },
    Array { index: usize },
}

/// Best-effort reconstruction of the structural JSON frames at the serde error
/// location. The scan tracks object keys and array indices and never returns
/// scalar values. Returns `None` when the input is too malformed to scan.
fn json_field_frames(input: &[u8], line: usize, column: usize) -> Option<Vec<PathFrame>> {
    let target = position_to_offset(input, line, column);
    let mut frames: Vec<PathFrame> = Vec::new();
    let mut index = 0usize;
    while index < input.len() && index <= target {
        match input[index] {
            b'{' => {
                frames.push(PathFrame::Object { key: None });
                index += 1;
            }
            b'}' => {
                frames.pop();
                index += 1;
            }
            b'[' => {
                frames.push(PathFrame::Array { index: 0 });
                index += 1;
            }
            b']' => {
                frames.pop();
                index += 1;
            }
            b'"' => {
                let (text, after) = scan_json_string(input, index)?;
                let mut next = after;
                while next < input.len() && input[next].is_ascii_whitespace() {
                    next += 1;
                }
                if input.get(next) == Some(&b':')
                    && let Some(PathFrame::Object { key }) = frames.last_mut()
                {
                    *key = Some(text);
                }
                index = after;
            }
            b',' => {
                if let Some(PathFrame::Array { index }) = frames.last_mut() {
                    *index += 1;
                }
                index += 1;
            }
            b':' | b' ' | b'\t' | b'\n' | b'\r' => index += 1,
            b't' | b'f' | b'n' | b'-' | b'0'..=b'9' => {
                while index < input.len()
                    && !matches!(
                        input[index],
                        b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r'
                    )
                {
                    index += 1;
                }
            }
            _ => break,
        }
    }
    Some(frames)
}

#[cfg(test)]
fn json_field_path(input: &[u8], line: usize, column: usize) -> Option<String> {
    json_field_frames(input, line, column).map(|frames| render_field_path(&frames, None))
}

/// Return the interior (lossy UTF-8) and the offset just after the closing
/// quote of the JSON string starting at `start` (`input[start] == b'"'`).
fn scan_json_string(input: &[u8], start: usize) -> Option<(String, usize)> {
    let mut index = start + 1;
    while index < input.len() {
        match input[index] {
            b'\\' => index += 2,
            b'"' => {
                let text = String::from_utf8_lossy(&input[start + 1..index]).into_owned();
                return Some((text, index + 1));
            }
            _ => index += 1,
        }
    }
    None
}

/// Only allow strict lowercase ASCII snake_case schema identifiers (never
/// JWTs, API tokens, dotted/hyphenated keys, or arbitrary untrusted map keys).
fn is_safe_schema_identifier(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    (first.is_ascii_lowercase() || first == b'_')
        && bytes.len() <= ARG_FIELD_SEGMENT_MAX_BYTES
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

fn render_field_path(frames: &[PathFrame], allowed_fields: Option<&[&str]>) -> String {
    let mut path = String::new();
    for frame in frames {
        match frame {
            PathFrame::Object { key: Some(key) } => {
                let permitted = is_safe_schema_identifier(key)
                    && allowed_fields.is_none_or(|allowed| allowed.contains(&key.as_str()));
                if !permitted {
                    // Stop extending the path once we hit an untrusted or
                    // non-allowlisted map/object key so arbitrary keys never
                    // appear in diagnostics.
                    break;
                }
                if !path.is_empty() {
                    path.push('.');
                }
                path.push_str(key);
            }
            PathFrame::Object { key: None } => {}
            PathFrame::Array { index } => {
                let _ = write!(path, "[{index}]");
            }
        }
    }
    path
}

type Dispatch =
    dyn Fn(&[u8], ToolContext<'_>) -> Result<serde_json::Value, ToolError> + Send + Sync;

struct RegisteredTool {
    identity: Tool,
    schema_version: SchemaVersion,
    dispatch: Box<Dispatch>,
}

/// Keep one registry alive for the run. Admitted IDs remain consumed for its
/// lifetime, including when argument decoding or execution fails, except
/// that the tracker is bounded (see [`MAX_TRACKED_CALL_IDS`]): once full,
/// the oldest IDs are evicted so recent IDs remain protected.
#[derive(Default)]
pub struct ToolRegistry {
    tools: HashMap<String, RegisteredTool>,
    calls: Mutex<CallTracker>,
}

impl ToolRegistry {
    pub fn register<H: ToolHandler>(
        &mut self,
        identity: Tool,
        schema_version: SchemaVersion,
        handler: H,
    ) -> Result<(), ToolError> {
        if !identity.is_valid() {
            return Err(ToolError::InvalidIdentity);
        }
        let std::collections::hash_map::Entry::Vacant(slot) =
            self.tools.entry(identity.name.clone())
        else {
            return Err(ToolError::DuplicateTool);
        };
        slot.insert(RegisteredTool {
            identity,
            schema_version,
            dispatch: Box::new(move |arguments, context| {
                let allowed_fields = handler.diagnostic_field_names();
                let request = serde_json::from_slice(arguments)
                    .map_err(|error| invalid_arguments(error, arguments, allowed_fields))?;
                let response = handler
                    .invoke(request, context)
                    .map_err(ToolError::Execution)?;
                serde_json::to_value(response).map_err(|_| ToolError::InvalidResponse)
            }),
        });
        Ok(())
    }

    pub fn invoke(
        &self,
        request: ToolRequest<'_>,
        context: ToolContext<'_>,
    ) -> Result<ToolResponse, ToolError> {
        let tool = self.tools.get(request.name).ok_or(ToolError::UnknownTool)?;
        context
            .policy
            .authorize(context.subject, &[Effect::Tool(&tool.identity)])?;
        if request.schema_version != tool.schema_version {
            return Err(ToolError::UnsupportedVersion);
        }
        if !self
            .calls
            .lock()
            .map_err(|_| ToolError::Unavailable)?
            .record(request.id)
        {
            return Err(ToolError::DuplicateCall);
        }
        let result = (tool.dispatch)(request.arguments, context)?;
        Ok(ToolResponse {
            id: request.id,
            schema_version: tool.schema_version,
            result,
        })
    }
}

#[cfg(test)]
mod call_tracker_tests {
    use super::*;

    #[test]
    fn call_tracker_rejects_duplicates_and_evicts_the_oldest() {
        let mut tracker = CallTracker::default();
        let first = ToolCallId::generate();
        let second = ToolCallId::generate();
        assert!(tracker.record(first));
        assert!(
            !tracker.record(first),
            "duplicate within the retained window"
        );
        assert!(tracker.record(second));
        assert!(!tracker.record(second));
        for _ in 0..MAX_TRACKED_CALL_IDS - 2 {
            assert!(tracker.record(ToolCallId::generate()));
        }
        assert_eq!(tracker.seen.len(), MAX_TRACKED_CALL_IDS);
        // A new id evicts the oldest (the first id).
        assert!(tracker.record(ToolCallId::generate()));
        assert!(!tracker.seen.contains(&first));
        assert!(tracker.seen.len() <= MAX_TRACKED_CALL_IDS);
        // The evicted id can be reused.
        assert!(tracker.record(first));
        assert!(tracker.seen.contains(&first));
    }
}

#[cfg(test)]
mod argument_diagnostic_tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Deserialize, Debug)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct FlatRequest {
        path: String,
        start_line: usize,
    }

    #[derive(Deserialize, Debug)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct OuterRequest {
        outer: FlatRequest,
        items: Vec<FlatRequest>,
    }

    fn detail_for<T: for<'de> Deserialize<'de> + std::fmt::Debug>(json: &str) -> String {
        let error = serde_json::from_str::<T>(json).unwrap_err();
        sanitize_argument_error(&error, json.as_bytes())
    }

    const SECRET: &str = "sk-live-SUPERSECRETVALUE1234567890";

    #[test]
    fn type_error_redacts_string_value_but_names_field_and_location() {
        let json = format!(r#"{{"path":"src/main.rs","start_line":"{SECRET}"}}"#);
        let detail = detail_for::<FlatRequest>(&json);
        assert!(!detail.contains(SECRET), "secret value leaked: {detail}");
        assert!(detail.contains("start_line"), "field not named: {detail}");
        assert!(detail.contains("line 1"), "line missing: {detail}");
        assert!(detail.contains("column"), "column missing: {detail}");
        assert!(detail.len() <= ARG_DIAGNOSTIC_MAX_BYTES);
        // The public Display of the ToolError stays safe too.
        let displayed = ToolError::InvalidArguments(detail.clone()).to_string();
        assert!(!displayed.contains(SECRET));
        assert!(displayed.contains("start_line"));
    }

    #[test]
    fn nested_type_error_names_full_path() {
        let json = format!(r#"{{"outer":{{"path":"x","start_line":"{SECRET}"}},"items":[]}}"#);
        let detail = detail_for::<OuterRequest>(&json);
        assert!(!detail.contains(SECRET), "secret leaked: {detail}");
        assert!(
            detail.contains("outer.start_line"),
            "nested field path missing: {detail}"
        );
    }

    #[test]
    fn array_element_error_names_indexed_path() {
        let json = format!(
            r#"{{"outer":{{"path":"x","start_line":1}},"items":[{{"path":"y","start_line":"{SECRET}"}}]}}"#
        );
        let detail = detail_for::<OuterRequest>(&json);
        assert!(!detail.contains(SECRET), "secret leaked: {detail}");
        assert!(
            detail.contains("items[0].start_line"),
            "indexed path missing: {detail}"
        );
    }

    #[test]
    fn unknown_field_name_that_is_a_secret_is_dropped() {
        let json = format!(r#"{{"path":"x","{SECRET}":1}}"#);
        let detail = detail_for::<FlatRequest>(&json);
        assert!(!detail.contains(SECRET), "unknown key leaked: {detail}");
        assert!(detail.contains("unknown field"));
        assert!(detail.len() <= ARG_DIAGNOSTIC_MAX_BYTES);
    }

    #[test]
    fn duplicate_field_name_is_not_echoed() {
        let json = r#"{"path":"x","start_line":1,"start_line":2}"#;
        let detail = detail_for::<FlatRequest>(json);
        assert!(detail.contains("duplicate field"));
        // The static label is present but the duplicated identifier is omitted
        // by the drop-final-segment policy.
        assert!(!detail.contains("start_line"));
    }

    #[test]
    fn missing_field_keeps_trusted_field_name() {
        let detail = detail_for::<FlatRequest>(r#"{"start_line":1}"#);
        assert!(detail.contains("missing field"));
        assert!(detail.contains("path"), "trusted field missing: {detail}");
    }

    #[test]
    fn syntax_error_is_bounded_and_has_no_path() {
        let json = r#"{"path":"x","start_line":1} trailing"#;
        let detail = detail_for::<FlatRequest>(json);
        assert!(detail.contains("trailing"));
        assert!(detail.len() <= ARG_DIAGNOSTIC_MAX_BYTES);
    }

    #[test]
    fn every_secret_placement_is_absent_and_bounded() {
        let payloads = [
            // Secret appears as an unquoted token (syntax error).
            format!(r#"{{"path":{SECRET},"start_line":1}}"#),
            // Secret appears as an unquoted numeric-field token (syntax).
            format!(r#"{{"path":"x","start_line":{SECRET}}}"#),
            // Secret is the value of an unknown field.
            format!(r#"{{"path":"x","start_line":1,"extra":"{SECRET}"}}"#),
            // Secret is a string value in a numeric field (data error echo).
            format!(r#"{{"path":"x","start_line":"{SECRET}"}}"#),
            // Secret is a numeric-looking value in a numeric field.
            format!(r#"{{"path":"x","start_line":"{SECRET}99"}}"#),
        ];
        for payload in &payloads {
            let error = serde_json::from_str::<FlatRequest>(payload).unwrap_err();
            let detail = sanitize_argument_error(&error, payload.as_bytes());
            assert!(!detail.contains(SECRET), "leak in {payload}: {detail}");
            assert!(detail.len() <= ARG_DIAGNOSTIC_MAX_BYTES);
            // Must never contain a raw quote-delimited payload.
            assert!(!detail.contains('"'), "raw quoted value in: {detail}");
        }
    }

    #[test]
    fn path_scanner_handles_pretty_printed_and_multibyte_input() {
        let json = "{\n  \"outer\": {\n    \"start_line\": \"é🦀\"\n  }\n}";
        let error = serde_json::from_str::<OuterRequest>(json).unwrap_err();
        let path = json_field_path(json.as_bytes(), error.line(), error.column()).unwrap();
        assert_eq!(path, "outer.start_line");
        let detail = sanitize_argument_error(&error, json.as_bytes());
        assert!(detail.contains("outer.start_line"));
        assert!(detail.len() <= ARG_DIAGNOSTIC_MAX_BYTES);
    }

    #[test]
    fn bound_bytes_respects_utf8_boundary() {
        let text = "é".repeat(100); // 200 bytes
        let bounded = bound_bytes(&text, 100);
        assert!(bounded.len() <= 100);
        assert!(std::str::from_utf8(bounded.as_bytes()).is_ok());
    }

    #[test]
    fn dotted_jwt_secret_key_never_leaks_and_allowlist_drops_untrusted_map_keys() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.SUPERSECRET_PAYLOAD_9999.SIG1234";
        // Unknown dotted JWT key must be popped structurally as a single frame.
        let json = format!(r#"{{"path":"x","start_line":1,"{jwt}":true}}"#);
        let detail = detail_for::<FlatRequest>(&json);
        assert!(!detail.contains("eyJhbGci"), "JWT header leaked: {detail}");
        assert!(
            !detail.contains("SUPERSECRET_PAYLOAD"),
            "JWT payload leaked: {detail}"
        );
        assert!(!detail.contains("SIG1234"), "JWT sig leaked: {detail}");
        assert!(detail.contains("unknown field"));

        // Untrusted snake_case map key must never leak when allowlist is enforced.
        #[derive(Deserialize, Debug)]
        #[serde(deny_unknown_fields)]
        #[allow(dead_code)]
        struct MapRequest {
            env: HashMap<String, u32>,
        }
        let map_json = r#"{"env":{"secret_api_token_key":"not-a-number"}}"#;
        let err = serde_json::from_str::<MapRequest>(map_json).unwrap_err();
        let detail =
            sanitize_argument_error_with_allowlist(&err, map_json.as_bytes(), Some(&["env"]));
        assert!(
            !detail.contains("secret_api_token_key"),
            "untrusted map key leaked: {detail}"
        );
        assert!(
            detail.contains("env"),
            "allowlisted parent missing: {detail}"
        );
    }

    #[test]
    fn position_to_offset_handles_leading_utf8_continuation_byte_without_panic() {
        assert_eq!(position_to_offset(b"\x80", 1, 1), 0);
        assert_eq!(position_to_offset(b"\x80\x80", 1, 2), 0);
        assert_eq!(position_to_offset(b"", 1, 1), 0);
        let err = serde_json::from_slice::<FlatRequest>(b"\x80").unwrap_err();
        let detail = sanitize_argument_error(&err, b"\x80");
        assert!(!detail.is_empty());
    }
}
