//! Bounded project inspection through the tool registry.

use std::{
    borrow::Cow,
    collections::{HashMap, VecDeque},
    ffi::OsStr,
    io::{self, BufRead, Read},
    num::NonZeroUsize,
    os::unix::ffi::OsStrExt,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use arma_domain::{SchemaVersion, Sha256Digest};
use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use regex::{Regex, RegexBuilder};
use rustix::fs::FileType;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::shell_tool::ShellTool;
use crate::{
    paths::{PathError, ProjectRoot, relative},
    permissions::Tool,
    tools::{ToolContext, ToolError, ToolFailure, ToolHandler, ToolRegistry},
};

const FILE_BYTES: usize = 256 * 1024;
const MAX_READ_BYTES: u64 = 16 * 1024 * 1024;
const SEARCH_BYTES: usize = 2 * 1024 * 1024;
const IGNORE_BYTES: usize = 32 * 1024;
const IGNORE_TOTAL_BYTES: usize = 512 * 1024;
const WALK_ENTRIES: usize = 4096;
const OUTPUT_BYTES: usize = 16 * 1024;
const OUTPUT_ITEMS: usize = 100;

const fn nonzero_one() -> NonZeroUsize {
    NonZeroUsize::MIN
}

/// Construct the builtin tool grant for the named handler. The controller
/// supplies the reviewed build digest when creating grants and registering tools.
pub fn identity(name: &str, digest: Sha256Digest) -> Tool {
    Tool {
        source: "builtin".into(),
        name: name.into(),
        digest,
    }
}

pub fn register(
    registry: &mut ToolRegistry,
    root: Arc<ProjectRoot>,
    digest: Sha256Digest,
) -> Result<(), ToolError> {
    registry.register(
        identity("read", digest),
        SchemaVersion::V1,
        ReadTool(root.clone()),
    )?;
    registry.register(
        identity("search", digest),
        SchemaVersion::V1,
        SearchTool(root.clone()),
    )?;
    registry.register(
        identity("list", digest),
        SchemaVersion::V1,
        ListTool(root.clone()),
    )?;
    registry.register(
        identity("grep", digest),
        SchemaVersion::V1,
        GrepTool(root.clone()),
    )?;
    registry.register(
        identity("glob", digest),
        SchemaVersion::V1,
        GlobTool(root.clone()),
    )?;
    registry.register(
        identity("shell", digest),
        SchemaVersion::V1,
        ShellTool::new(root.clone()),
    )?;
    Ok(())
}

/// Register every builtin tool: the project inspection tools
/// (read/search/list/grep/glob/shell) plus the edit tools
/// (write/patch/anchored_edit/delete/rename/mkdir).
///
/// This is the single registration entry point for engine, CLI, and tests.
pub fn register_builtin_tools(
    registry: &mut ToolRegistry,
    root: Arc<ProjectRoot>,
    digest: Sha256Digest,
) -> Result<(), ToolError> {
    register(registry, root.clone(), digest)?;
    crate::paths::edits::register(registry, root, digest)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadRequest {
    path: PathBuf,
    /// First 1-based line to return (inclusive). Defaults to line 1.
    #[serde(default = "nonzero_one")]
    start_line: NonZeroUsize,
    /// Optional last 1-based line to return (inclusive). When omitted, lines
    /// are returned from `start_line` until the output item/byte budget is hit.
    end_line: Option<NonZeroUsize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchRequest {
    #[serde(default)]
    directory: PathBuf,
    query: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListRequest {
    #[serde(default)]
    directory: PathBuf,
}

/// One line returned by `search`. Search spans many files, so each item carries
/// its project-relative path; file-level hashes live on the read header only.
#[derive(Serialize)]
struct SearchLine<'a> {
    path: &'a str,
    line: usize,
    text: Cow<'a, str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum LineEnding {
    Lf,
    Crlf,
    None,
}

/// One line returned by `read`. The byte offset is the absolute file offset of
/// the first byte of the line (after the preceding newline). `anchor_sha256`
/// covers the exact raw bytes of the line INCLUDING its line terminator
/// (`\r\n` or `\n`, or none at EOF), matching `anchored_edit`.
#[derive(Serialize)]
struct ReadLine<'a> {
    line: usize,
    text: &'a str,
    byte_offset: u64,
    anchor_sha256: Sha256Digest,
    line_ending: LineEnding,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "snake_case")]
enum ContentKind {
    #[default]
    Text,
    Binary,
}

/// File-level metadata is emitted exactly once at the response header. The
/// `sha256` covers the COMPLETE file even when only a line range is returned.
/// `range_anchor_sha256` covers the contiguous raw bytes of the returned line
/// range (including each line's terminator), ready to pass directly to
/// `anchored_edit`.
#[derive(Serialize)]
struct ReadResponse {
    kind: ContentKind,
    path: String,
    sha256: Sha256Digest,
    /// Exact anchor digest of the returned line range, or `null` when empty/binary.
    range_anchor_sha256: Option<Sha256Digest>,
    /// Total size of the complete file in bytes.
    bytes: u64,
    /// Total number of lines in the complete file.
    total_lines: usize,
    /// Requested first line (echoed; defaults to 1).
    start_line: usize,
    /// Requested inclusive last line, or `null` when the range is open-ended.
    end_line: Option<usize>,
    /// Byte offset of the first returned line; `null` when no line was returned.
    first_byte_offset: Option<u64>,
    /// Number of line items in `lines.items`.
    returned_lines: usize,
    lines: Results,
}

#[derive(Default, Serialize)]
struct Results {
    items: Vec<serde_json::Value>,
    truncated: bool,
    #[serde(skip)]
    encoded_bytes: usize,
}

impl Results {
    fn push(&mut self, item: impl Serialize) -> Result<bool, InspectError> {
        let item = serde_json::to_value(item)?;
        let size = serde_json::to_vec(&item)?.len().saturating_add(1);
        // Saturating arithmetic keeps the budget check panic-free even if a
        // single serialized item were unexpectedly large.
        let projected = self.encoded_bytes.saturating_add(size).saturating_add(2);
        if self.items.len() == OUTPUT_ITEMS || projected > OUTPUT_BYTES {
            self.truncated = true;
            return Ok(false);
        }
        self.encoded_bytes = self.encoded_bytes.saturating_add(size);
        self.items.push(item);
        Ok(true)
    }
}

#[derive(Debug, Error)]
pub(crate) enum InspectError {
    #[error(transparent)]
    Path(#[from] PathError),
    #[error("project inspection I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("path is ignored")]
    Ignored,
    #[error("project ignore rules exceed inspection limits or are invalid")]
    IgnoreRules,
    #[error("the search query must contain 1 to 256 bytes on one line")]
    Query,
    #[error("start_line must be less than or equal to end_line")]
    InvalidRange,
    #[error("file exceeds the read byte limit")]
    TooLarge,
    #[error("the grep pattern must contain at least one character")]
    GrepPattern,
    #[error("the grep pattern is not a valid regular expression")]
    Regex,
    #[error("invalid glob pattern")]
    GlobPattern,
    #[error("invalid search path")]
    InvalidPath,
    #[error("could not encode inspection output")]
    Encode(#[from] serde_json::Error),
}

struct ReadTool(Arc<ProjectRoot>);

impl ToolHandler for ReadTool {
    type Request = ReadRequest;
    type Response = ReadResponse;

    fn invoke(
        &self,
        request: ReadRequest,
        context: ToolContext<'_>,
    ) -> Result<ReadResponse, ToolFailure> {
        let path = relative(&request.path)?;
        let start_line = request.start_line.get();
        let end_line = request.end_line.map(NonZeroUsize::get);
        if end_line.is_some_and(|end| start_line > end) {
            return Err(InspectError::InvalidRange.into());
        }
        // Authorize Effect::Read and check protected/excluded names BEFORE any
        // ancestor `.gitignore` probe so unauthorized reads reveal zero layout
        // and protected files (such as `.env`) report Excluded even if ignored.
        self.0
            .authorize_read(&path, context.policy, context.subject)?;
        let mut rules = Visibility::new(&self.0, context);
        rules.check_ancestry(&path, false)?;
        let file = self.0.open_read(&path, context.policy, context.subject)?;
        if file.metadata().map_err(InspectError::Io)?.len() > MAX_READ_BYTES {
            return Err(InspectError::TooLarge.into());
        }
        let path_label = path.to_str().ok_or(PathError::InvalidPath)?.to_owned();

        // One streaming pass: hash the complete file and frame only the
        // requested line range. Skipped prefix bytes are never buffered.
        let scan = scan_range(file, start_line, end_line)?;
        let sha256 = Sha256Digest(scan.hasher.clone().finalize().into());
        let range_anchor_sha256 = scan
            .range_hasher
            .clone()
            .filter(|_| !scan.binary && scan.returned > 0)
            .map(|h| Sha256Digest(h.finalize().into()));
        let total_lines = scan.line_count();
        let binary = scan.binary;
        let bytes = scan.total_bytes;
        let first_byte_offset = scan.first_offset;
        let returned_lines = scan.returned;
        Ok(ReadResponse {
            kind: if binary {
                ContentKind::Binary
            } else {
                ContentKind::Text
            },
            path: path_label,
            sha256,
            range_anchor_sha256,
            bytes,
            total_lines,
            start_line,
            end_line,
            first_byte_offset,
            returned_lines,
            lines: scan.results,
        })
    }
}

struct SearchTool(Arc<ProjectRoot>);

impl ToolHandler for SearchTool {
    type Request = SearchRequest;
    type Response = Results;

    fn invoke(
        &self,
        request: SearchRequest,
        context: ToolContext<'_>,
    ) -> Result<Results, ToolFailure> {
        if request.query.is_empty()
            || request.query.len() > 256
            || request.query.contains(['\r', '\n', '\0'])
        {
            return Err(InspectError::Query.into());
        }
        let mut budget = SEARCH_BYTES;
        let mut results = Results::default();
        let complete =
            Visibility::new(&self.0, context).walk(&request.directory, |path, file| {
                let Some(file) = file else { return Ok(true) };
                if budget == 0 {
                    return Ok(false);
                }
                let window = Window::read(file, &mut budget)?;
                if let Some(text) = window.text() {
                    results.truncated |= window.truncated;
                    return collect_search_lines(path, text, 1, Some(&request.query), &mut results);
                }
                Ok(true)
            })?;
        results.truncated |= !complete;
        Ok(results)
    }
}

struct ListTool(Arc<ProjectRoot>);

#[derive(Serialize)]
struct ListEntry<'a> {
    path: &'a str,
    directory: bool,
}

impl ToolHandler for ListTool {
    type Request = ListRequest;
    type Response = Results;

    fn invoke(
        &self,
        request: ListRequest,
        context: ToolContext<'_>,
    ) -> Result<Results, ToolFailure> {
        let mut results = Results::default();
        let complete =
            Visibility::new(&self.0, context).walk(&request.directory, |path, file| {
                results.push(ListEntry {
                    path,
                    directory: file.is_none(),
                })
            })?;
        results.truncated |= !complete;
        Ok(results)
    }
}

// ---------------------------------------------------------------------------
// grep

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrepRequest {
    pattern: String,
    path: Option<PathBuf>,
    include: Option<String>,
    exclude: Option<String>,
    context_lines: Option<u32>,
    max_results: Option<u32>,
    case_sensitive: Option<bool>,
}

/// One regex match with the bounded line context that produced it.
#[derive(Serialize)]
struct GrepMatch {
    file_path: String,
    line_number: usize,
    match_text: String,
    context_before: Vec<String>,
    context_after: Vec<String>,
}

#[derive(Serialize)]
struct GrepResponse {
    items: Vec<GrepMatch>,
    truncated: bool,
}

/// Hard ceiling on `context_lines` (per side). Requesting more is clamped so
/// the context window and response stay bounded regardless of the `u32` value.
const GREP_CONTEXT_LINES_MAX: usize = 50;
/// Maximum bytes of one line retained for regex matching and context. Longer
/// lines are still drained to their newline (preserving line numbering and
/// whole-file binary detection), but only a char-boundary prefix is scanned;
/// such a line marks the response incomplete via `truncated`.
const GREP_LINE_MAX_BYTES: usize = 8 * 1024;

struct GrepTool(Arc<ProjectRoot>);

impl ToolHandler for GrepTool {
    type Request = GrepRequest;
    type Response = GrepResponse;

    fn invoke(
        &self,
        request: GrepRequest,
        context: ToolContext<'_>,
    ) -> Result<GrepResponse, ToolFailure> {
        if request.pattern.is_empty() {
            return Err(InspectError::GrepPattern.into());
        }
        let mut regex_builder = RegexBuilder::new(&request.pattern);
        if !request.case_sensitive.unwrap_or(true) {
            regex_builder.case_insensitive(true);
        }
        let regex = regex_builder.build().map_err(|_| InspectError::Regex)?;
        let base = search_base(&request.path)?;
        let include = glob_set_option(&request.include)?;
        let exclude = glob_set_option(&request.exclude)?;
        // Clamp the caller-controlled context width to the hard ceiling so a
        // huge `u32` cannot buffer the whole file or duplicate it per match.
        let context_lines =
            (request.context_lines.unwrap_or(0) as usize).min(GREP_CONTEXT_LINES_MAX);
        let max_results = request.max_results.unwrap_or(100) as usize;
        if max_results == 0 {
            return Ok(GrepResponse {
                items: Vec::new(),
                truncated: false,
            });
        }
        let mut scan = GrepScan::new(
            &regex,
            include.as_ref(),
            exclude.as_ref(),
            context_lines,
            max_results,
        );
        let complete =
            Visibility::new(&self.0, context).walk(&base, |path, file| scan.visit(path, file))?;
        // `line_capped` covers a line too long to scan in full; the walk cap
        // (`!complete`) covers the entry budget and an early stop, and
        // `reached_cap` covers the match cap. Any of them means the result may
        // be incomplete.
        let truncated = !complete || scan.reached_cap() || scan.had_capped_line();
        Ok(GrepResponse {
            items: scan.matches,
            truncated,
        })
    }
}

struct GrepScan<'a> {
    regex: &'a Regex,
    include: Option<&'a GlobSet>,
    exclude: Option<&'a GlobSet>,
    context_lines: usize,
    max_results: usize,
    matches: Vec<GrepMatch>,
    /// A committed text file contained a line too long to scan in full.
    line_capped: bool,
}

impl<'a> GrepScan<'a> {
    fn new(
        regex: &'a Regex,
        include: Option<&'a GlobSet>,
        exclude: Option<&'a GlobSet>,
        context_lines: usize,
        max_results: usize,
    ) -> Self {
        Self {
            regex,
            include,
            exclude,
            context_lines,
            max_results,
            matches: Vec::new(),
            line_capped: false,
        }
    }

    fn reached_cap(&self) -> bool {
        self.matches.len() >= self.max_results
    }

    fn had_capped_line(&self) -> bool {
        self.line_capped
    }

    fn visit(&mut self, path: &str, file: Option<std::fs::File>) -> Result<bool, InspectError> {
        let Some(file) = file else {
            return Ok(true);
        };
        if let Some(set) = self.include
            && !set.is_match(path)
        {
            return Ok(true);
        }
        if let Some(set) = self.exclude
            && set.is_match(path)
        {
            return Ok(true);
        }
        if self.matches.len() >= self.max_results {
            return Ok(false);
        }
        let regex = self.regex;
        let context_lines = self.context_lines;
        let max_matches = self.max_results - self.matches.len();
        // Matches of a binary (NUL / invalid UTF-8) file are discarded, so
        // the file is scanned into a local vector and committed only when
        // it was fully scanned as text.
        let mut lines = FileLines::new(file);
        let mut file_matches: Vec<GrepMatch> = Vec::new();
        let outcome = scan_grep_file(
            path,
            &mut lines,
            regex,
            context_lines,
            max_matches,
            &mut file_matches,
        );
        match outcome {
            ScanOutcome::CapReached => {
                // The cap cut this file short; keep the matches already
                // collected (they are within the cap) and stop the search.
                self.line_capped |= lines.had_capped_line();
                self.matches.extend(file_matches);
                return Ok(false);
            }
            ScanOutcome::Tainted => {}
            ScanOutcome::Complete => {
                self.line_capped |= lines.had_capped_line();
                self.matches.extend(file_matches);
                if self.reached_cap() {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
}

/// Why a file's scan ended.
enum ScanOutcome {
    /// Every line was scanned and the file was valid text.
    Complete,
    /// The match cap was reached before the file ended.
    CapReached,
    /// The file contains NUL or invalid UTF-8, so its matches are dropped.
    Tainted,
}

/// Stream one file's lines and collect matches up to `max_matches`.
fn scan_grep_file(
    path: &str,
    lines: &mut FileLines<std::fs::File>,
    regex: &Regex,
    context_lines: usize,
    max_matches: usize,
    matches: &mut Vec<GrepMatch>,
) -> ScanOutcome {
    let mut window: VecDeque<(usize, String)> = VecDeque::new();
    let mut next: usize = 1;
    // Once the per-file quota is full we stop collecting, but the line pump
    // keeps draining the file so a NUL / invalid-UTF-8 marker after the quota
    // is still observed and the whole file is classified as binary. Returning
    // early at the first surplus match would bypass that classification.
    let mut quota_full = false;
    loop {
        // Fill the window with line `next` and up to `context_lines`
        // following lines, so match context is complete without buffering
        // the whole file.
        while window
            .back()
            .is_none_or(|(number, _)| *number < next.saturating_add(context_lines))
        {
            match lines.next() {
                Some((number, text)) => window.push_back((number, text)),
                None => break,
            }
        }
        // Keep only the lines that can serve as context for upcoming matches.
        while window
            .front()
            .is_some_and(|(number, _)| *number < next.saturating_sub(context_lines))
        {
            window.pop_front();
        }
        let Some(position) = window.iter().position(|(number, _)| *number == next) else {
            break;
        };
        if !quota_full {
            let line_text = &window[position].1;
            // One leftmost match per line; its exact byte range drives the
            // bounded snippet (correct for zero-width and repeated matches).
            if let Some(match_range) = regex.find(line_text) {
                if matches.len() >= max_matches {
                    quota_full = true;
                } else {
                    let (context_before, context_after) =
                        context_window(&window, position, next, context_lines);
                    matches.push(GrepMatch {
                        file_path: path.to_owned(),
                        line_number: next,
                        match_text: line_snippet(line_text, match_range.start(), match_range.end()),
                        context_before,
                        context_after,
                    });
                    if matches.len() >= max_matches {
                        quota_full = true;
                    }
                }
            }
        }
        next += 1;
    }
    if lines.tainted() {
        return ScanOutcome::Tainted;
    }
    if quota_full {
        ScanOutcome::CapReached
    } else {
        ScanOutcome::Complete
    }
}

/// The `context_lines` lines immediately before and after `line_number`,
/// taken from the buffered window entries.
fn context_window(
    window: &VecDeque<(usize, String)>,
    position: usize,
    line_number: usize,
    context_lines: usize,
) -> (Vec<String>, Vec<String>) {
    let before = window
        .iter()
        .take(position)
        .filter(|(number, _)| number.saturating_add(context_lines) >= line_number)
        .map(|(_, text)| bound_context_line(text))
        .collect();
    let after = window
        .iter()
        .skip(position + 1)
        .filter(|(number, _)| *number <= line_number.saturating_add(context_lines))
        .map(|(_, text)| bound_context_line(text))
        .collect();
    (before, after)
}

/// Bound one context line to the same rendered-line budget as a match line,
/// so an arbitrarily long neighboring line cannot inflate the response.
fn bound_context_line(text: &str) -> String {
    if text.len() <= SEARCH_LINE_MAX_BYTES {
        text.to_owned()
    } else {
        truncate_search_line(text, None).into_owned()
    }
}

/// Render a matching line as a bounded window around the exact regex match
/// byte range `[match_start, match_end)`.
///
/// Short lines are returned unchanged. Long lines are reduced to a char-boundary
/// window containing the reported match and decorated with ellipsis markers.
/// Using the match range directly (instead of re-finding the matched substring)
/// keeps zero-width and repeated/overlapping matches anchored at the actual
/// match position. The result never exceeds [`SEARCH_LINE_SNIPPET_MAX_BYTES`].
fn line_snippet(text: &str, match_start: usize, match_end: usize) -> String {
    if text.len() <= SEARCH_LINE_MAX_BYTES {
        return text.to_owned();
    }
    let content_cap = SEARCH_LINE_MAX_BYTES - SEARCH_LINE_ELLIPSIS.len();
    let (start, end) = match_window(text, match_start, match_end, content_cap);
    let mut snippet = String::with_capacity(SEARCH_LINE_SNIPPET_MAX_BYTES);
    if start > 0 {
        snippet.push_str(SEARCH_LINE_ELLIPSIS);
    }
    snippet.push_str(&text[start..end]);
    // A trailing marker is always appended for a truncated line.
    snippet.push_str(SEARCH_LINE_ELLIPSIS);
    debug_assert!(snippet.len() <= SEARCH_LINE_SNIPPET_MAX_BYTES);
    snippet
}

/// Streaming line source for one file. Lines are produced in order; a file
/// that is not valid UTF-8 (or contains NUL) is marked tainted so the
/// caller can drop its matches.
///
/// Each line retains at most [`GREP_LINE_MAX_BYTES`] for matching/context. The
/// un-retained tail of an overlong line is still drained up to its newline so
/// line numbering stays correct and NUL bytes in the tail still taint the file.
struct FileLines<R: Read> {
    reader: std::io::BufReader<R>,
    buffer: Vec<u8>,
    produced: usize,
    tainted: bool,
    /// At least one line was longer than the retention cap.
    capped: bool,
    done: bool,
}

impl<R: Read> FileLines<R> {
    fn new(file: R) -> Self {
        Self {
            reader: std::io::BufReader::new(file),
            buffer: Vec::new(),
            produced: 1,
            tainted: false,
            capped: false,
            done: false,
        }
    }

    fn tainted(&self) -> bool {
        self.tainted
    }

    fn had_capped_line(&self) -> bool {
        self.capped
    }

    fn next(&mut self) -> Option<(usize, String)> {
        if self.done {
            return None;
        }
        self.buffer.clear();
        // Bound retained bytes: the `Take` adapter stops `read_until` from
        // growing `buffer` past the cap even for a newline-free giant line.
        let limit = GREP_LINE_MAX_BYTES as u64;
        let read = match self
            .reader
            .by_ref()
            .take(limit)
            .read_until(b'\n', &mut self.buffer)
        {
            Ok(read) => read,
            Err(_) => {
                self.done = true;
                return None;
            }
        };
        if read == 0 {
            self.done = true;
            return None;
        }
        let line_ended = self.buffer.last() == Some(&b'\n');
        // Whether THIS line extended past the retention cap (newline found
        // only while draining the un-retained tail).
        let mut overlong = false;
        if !line_ended {
            // No newline inside the retained prefix: this is either an
            // overlong line or an unterminated final line. Drain the rest
            // without retaining it, scanning for NUL and locating the newline.
            let mut found_newline = false;
            loop {
                let chunk = match self.reader.fill_buf() {
                    Ok([]) => break,
                    Ok(chunk) => chunk,
                    Err(_) => {
                        self.done = true;
                        return None;
                    }
                };
                let newline = chunk.iter().position(|&byte| byte == b'\n');
                let scan_end = newline.unwrap_or(chunk.len());
                if chunk[..scan_end].contains(&0) {
                    self.tainted = true;
                }
                let consume = newline.map_or(chunk.len(), |index| index + 1);
                self.reader.consume(consume);
                if newline.is_some() {
                    found_newline = true;
                    break;
                }
            }
            if self.tainted {
                self.done = true;
                return None;
            }
            if found_newline {
                // A newline existed beyond the retained prefix: the line was
                // genuinely longer than the cap, so its tail was not scanned.
                overlong = true;
                self.capped = true;
            }
        }
        let number = self.produced;
        self.produced += 1;
        let mut end = self.buffer.len();
        if end > 0 && self.buffer[end - 1] == b'\n' {
            end -= 1;
        }
        if end > 0 && self.buffer[end - 1] == b'\r' {
            end -= 1;
        }
        let content = &self.buffer[..end];
        if content.contains(&0) {
            // NUL anywhere in the retained prefix marks the file binary.
            self.tainted = true;
            self.done = true;
            return None;
        }
        let text = match std::str::from_utf8(content) {
            Ok(text) => text,
            Err(error) if error.error_len().is_none() && overlong => {
                // The byte cap cut inside a trailing multibyte sequence. Keep
                // the valid prefix; the discarded tail is not match-scanned.
                let valid_up_to = error.valid_up_to();
                std::str::from_utf8(&content[..valid_up_to])
                    .expect("valid_up_to is a UTF-8 boundary")
            }
            Err(_) => {
                // Invalid UTF-8 in a complete line: the file is not text.
                self.tainted = true;
                self.done = true;
                return None;
            }
        };
        Some((number, text.to_owned()))
    }
}

// ---------------------------------------------------------------------------
// glob

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GlobRequest {
    pattern: String,
    path: Option<PathBuf>,
    exclude: Option<String>,
    max_results: Option<u32>,
}

#[derive(Serialize)]
struct GlobResponse {
    items: Vec<String>,
    truncated: bool,
}

struct GlobTool(Arc<ProjectRoot>);

impl ToolHandler for GlobTool {
    type Request = GlobRequest;
    type Response = GlobResponse;

    fn invoke(
        &self,
        request: GlobRequest,
        context: ToolContext<'_>,
    ) -> Result<GlobResponse, ToolFailure> {
        if request.pattern.is_empty() {
            return Err(InspectError::GlobPattern.into());
        }
        let patterns = glob_patterns(&request.pattern)?;
        let set = build_globset(&patterns)?;
        let exclude = glob_set_option(&request.exclude)?;
        let max_results = request.max_results.unwrap_or(1000) as usize;
        let base = search_base(&request.path)?;
        let mut paths: Vec<String> = Vec::new();
        let complete = Visibility::new(&self.0, context).walk(&base, |path, _file| {
            if !set.is_match(path) {
                return Ok(true);
            }
            if let Some(exclude) = &exclude
                && exclude.is_match(path)
            {
                return Ok(true);
            }
            paths.push(path.to_owned());
            if paths.len() >= max_results {
                return Ok(false);
            }
            Ok(true)
        })?;
        paths.sort();
        paths.dedup();
        let truncated = !complete || paths.len() > max_results;
        if paths.len() > max_results {
            paths.truncate(max_results);
        }
        Ok(GlobResponse {
            items: paths,
            truncated,
        })
    }
}

/// Resolve the optional search base path. `None`, an empty path, or `"."`
/// mean the project root. Absolute paths and `..` traversal are rejected.
fn search_base(path: &Option<PathBuf>) -> Result<PathBuf, InspectError> {
    let Some(path) = path else {
        return Ok(PathBuf::new());
    };
    if path.as_os_str().is_empty() || path == Path::new(".") {
        return Ok(PathBuf::new());
    }
    if path.is_absolute() {
        return Err(InspectError::InvalidPath);
    }
    for component in path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(InspectError::InvalidPath);
        }
    }
    Ok(relative(path)?)
}

/// Split a glob filter into individual patterns. Commas and whitespace
/// separate multiple patterns.
fn glob_patterns(text: &str) -> Result<Vec<String>, InspectError> {
    let patterns = text
        .split([',', ' ', '\t'])
        .map(|pattern| pattern.trim().to_owned())
        .filter(|pattern| !pattern.is_empty())
        .collect::<Vec<_>>();
    if patterns.is_empty() {
        return Err(InspectError::GlobPattern);
    }
    Ok(patterns)
}

/// Build a [`GlobSet`] from the given glob patterns.
fn build_globset(patterns: &[String]) -> Result<GlobSet, InspectError> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = Glob::new(pattern).map_err(|_| InspectError::GlobPattern)?;
        builder.add(glob);
    }
    builder.build().map_err(|_| InspectError::GlobPattern)
}

/// Parse an optional glob filter (`include`/`exclude`) into a matcher.
fn glob_set_option(text: &Option<String>) -> Result<Option<GlobSet>, InspectError> {
    match text {
        None => Ok(None),
        Some(text) => {
            let patterns = glob_patterns(text)?;
            Ok(Some(build_globset(&patterns)?))
        }
    }
}

struct Window {
    bytes: Vec<u8>,
    truncated: bool,
}

impl Window {
    fn read(file: impl Read, budget: &mut usize) -> io::Result<Self> {
        let cap = FILE_BYTES.min(budget.saturating_sub(1));
        let mut bytes = Vec::new();
        file.take((cap + 1) as u64).read_to_end(&mut bytes)?;
        *budget -= bytes.len();
        let truncated = bytes.len() > cap;
        bytes.truncate(cap);
        Ok(Self { bytes, truncated })
    }

    fn text(&self) -> Option<&str> {
        if self.bytes.contains(&0) {
            return None;
        }
        let mut text = match std::str::from_utf8(&self.bytes) {
            Ok(text) => text,
            Err(error) if self.truncated && error.error_len().is_none() => {
                std::str::from_utf8(&self.bytes[..error.valid_up_to()]).ok()?
            }
            Err(_) => return None,
        };
        if self.truncated {
            // Keep complete lines when a newline exists inside the window;
            // for single-line files exceeding FILE_BYTES, retain the valid
            // UTF-8 prefix so matches in the first window are not silently dropped.
            if let Some((complete_lines, _)) = text.rsplit_once('\n') {
                text = &text[..complete_lines.len() + 1];
            }
        }
        Some(text)
    }
}

/// Collect matching lines from a decoded search window. Search windows are
/// bounded prefixes, so this operates on the already-decoded `&str`.
fn collect_search_lines(
    path: &str,
    text: &str,
    start: usize,
    query: Option<&str>,
    results: &mut Results,
) -> Result<bool, InspectError> {
    for (index, text) in text.lines().enumerate().skip(start - 1) {
        if query.is_some_and(|query| !text.contains(query)) {
            continue;
        }
        // Cap each matching line: a single overlong line yields a bounded
        // snippet that still contains the match, instead of dropping the
        // whole file/result.
        let truncated = text.len() > SEARCH_LINE_MAX_BYTES;
        let text = truncate_search_line(text, query);
        if truncated {
            results.truncated = true;
        }
        if !results.push(SearchLine {
            path,
            line: index + 1,
            text,
        })? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Target content bytes of a single search match line before the ellipsis
/// markers. Longer lines are cut at UTF-8 character boundaries and rendered as
/// a bounded window around the match.
const SEARCH_LINE_MAX_BYTES: usize = 1024;
const SEARCH_LINE_ELLIPSIS: &str = "…";
/// Hard ceiling for a rendered snippet: content plus a leading and trailing
/// ellipsis (each 3 bytes).
const SEARCH_LINE_SNIPPET_MAX_BYTES: usize = SEARCH_LINE_MAX_BYTES + SEARCH_LINE_ELLIPSIS.len();

/// Truncate an overlong search match line to a bounded window that still
/// contains the query match.
///
/// Short lines are returned unchanged. Long lines are reduced to a window
/// around the first match (falling back to the line prefix when no query is
/// available), expanded with surrounding context, and decorated with an
/// ellipsis on each cut side plus a trailing marker. Every cut lands on a
/// UTF-8 boundary and the result never exceeds
/// [`SEARCH_LINE_SNIPPET_MAX_BYTES`].
fn truncate_search_line<'a>(text: &'a str, query: Option<&str>) -> Cow<'a, str> {
    if text.len() <= SEARCH_LINE_MAX_BYTES {
        return Cow::Borrowed(text);
    }
    // Reserve room for both a leading and a trailing marker so the final
    // snippet stays within the hard ceiling regardless of window placement.
    let content_cap = SEARCH_LINE_MAX_BYTES - SEARCH_LINE_ELLIPSIS.len();
    let (match_start, match_end) = match query.and_then(|needle| text.find(needle)) {
        Some(start) => {
            let needle = query.expect("find returned a match only with a query");
            (start, start + needle.len())
        }
        None => (0, 0),
    };
    let (start, end) = match_window(text, match_start, match_end, content_cap);
    let mut truncated = String::with_capacity(SEARCH_LINE_SNIPPET_MAX_BYTES);
    if start > 0 {
        truncated.push_str(SEARCH_LINE_ELLIPSIS);
    }
    truncated.push_str(&text[start..end]);
    // A trailing marker is always appended for a truncated line, including
    // when the window reaches EOF, so callers can rely on the suffix.
    truncated.push_str(SEARCH_LINE_ELLIPSIS);
    debug_assert!(truncated.len() <= SEARCH_LINE_SNIPPET_MAX_BYTES);
    Cow::Owned(truncated)
}

/// Select a char-boundary-aligned window of at most `cap` bytes containing
/// `[match_start, match_end)`. Context after the match is taken first, then
/// context before it.
fn match_window(text: &str, match_start: usize, match_end: usize, cap: usize) -> (usize, usize) {
    let len = text.len();
    let mut start = match_start.min(len);
    let mut end = match_end.min(len);
    // A match larger than the cap cannot fit; fall back to a safe prefix.
    if end < start || end - start > cap {
        let mut prefix_end = cap.min(len);
        while prefix_end > 0 && !text.is_char_boundary(prefix_end) {
            prefix_end -= 1;
        }
        return (0, prefix_end);
    }
    // Expand forward for trailing context.
    while end < len && end - start < cap {
        let char_len = text[end..].chars().next().map_or(1, char::len_utf8);
        if end - start + char_len > cap {
            break;
        }
        end += char_len;
    }
    // Expand backward for leading context.
    while start > 0 && end - start < cap {
        let char_len = text[..start].chars().next_back().map_or(1, char::len_utf8);
        if end - (start - char_len) > cap {
            break;
        }
        start -= char_len;
    }
    debug_assert!(text.is_char_boundary(start) && text.is_char_boundary(end));
    debug_assert!(start <= match_start && match_end <= end);
    (start, end)
}

/// Streaming, bounded-memory scan backing the `read` tool.
///
/// A single pass over the file both hashes the COMPLETE content and frames the
/// requested line range. Lines before/after the range and lines beyond the
/// output budget are scanned for newline boundaries but never buffered, so a
/// high `start_line` in a large file does not materialize the skipped prefix.
struct RangeScan {
    start: usize,
    end: Option<usize>,
    hasher: Sha256,
    /// Incremental digest covering raw bytes of all emitted lines (with terminators).
    range_hasher: Option<Sha256>,
    results: Results,
    /// Absolute file offset of the first byte of the current line.
    line_start: u64,
    /// Number of newline bytes already consumed (== completed lines).
    newlines: usize,
    total_bytes: u64,
    /// Retained bytes of the current candidate line, excluding its `\n`.
    line_bytes: Vec<u8>,
    /// Whether the current line is being accumulated into `line_bytes`.
    retaining: bool,
    /// Set once the output budget or an overlong line stops further items.
    collecting: bool,
    binary: bool,
    first_offset: Option<u64>,
    returned: usize,
    ends_with_newline: bool,
}

const SCAN_CHUNK_BYTES: usize = 64 * 1024;

fn scan_range(
    mut reader: impl Read,
    start: usize,
    end: Option<usize>,
) -> Result<RangeScan, InspectError> {
    let mut scan = RangeScan {
        start,
        end,
        hasher: Sha256::new(),
        range_hasher: None,
        results: Results::default(),
        line_start: 0,
        newlines: 0,
        total_bytes: 0,
        line_bytes: Vec::new(),
        retaining: start == 1,
        collecting: true,
        binary: false,
        first_offset: None,
        returned: 0,
        ends_with_newline: false,
    };
    let mut chunk = [0u8; SCAN_CHUNK_BYTES];
    loop {
        let read = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        if scan.total_bytes.saturating_add(read as u64) > MAX_READ_BYTES {
            return Err(InspectError::TooLarge);
        }
        scan.ingest(&chunk[..read])?;
    }
    // A final line without a trailing newline is not terminated by `\n`.
    if scan.total_bytes > 0 && !scan.ends_with_newline {
        if scan.retaining {
            scan.finish_line(false)?;
        }
        scan.newlines += 1;
    }
    Ok(scan)
}

impl RangeScan {
    fn line_count(&self) -> usize {
        self.newlines
    }

    fn wanted(&self, line_number: usize) -> bool {
        line_number >= self.start && self.end.is_none_or(|end| line_number <= end)
    }

    fn ingest(&mut self, chunk: &[u8]) -> Result<(), InspectError> {
        let base_offset = self.total_bytes;
        self.total_bytes = self.total_bytes.saturating_add(chunk.len() as u64);
        self.hasher.update(chunk);
        if !self.binary && chunk.contains(&0) {
            // A NUL anywhere marks the file binary; discard any text items
            // already collected so binary responses never carry partial lines.
            self.binary = true;
            self.collecting = false;
            self.retaining = false;
            self.line_bytes.clear();
            self.results = Results::default();
            self.range_hasher = None;
            self.returned = 0;
            self.first_offset = None;
        }

        let mut segment_start = 0;
        for (index, &byte) in chunk.iter().enumerate() {
            if byte != b'\n' {
                continue;
            }
            let segment = &chunk[segment_start..index];
            self.append(segment);
            if self.retaining {
                self.finish_line(true)?;
            }
            self.newlines += 1;
            self.line_start = base_offset + index as u64 + 1;
            self.line_bytes.clear();
            let next_number = self.newlines + 1;
            self.retaining = self.collecting && self.wanted(next_number);
            segment_start = index + 1;
        }
        if segment_start < chunk.len() {
            self.append(&chunk[segment_start..]);
        }
        self.ends_with_newline = chunk.last() == Some(&b'\n');
        Ok(())
    }

    /// Append to the current candidate line, stopping at the single-line
    /// output cap so an overlong skipped/wanted line never grows without bound.
    fn append(&mut self, bytes: &[u8]) {
        if !self.retaining || bytes.is_empty() {
            return;
        }
        if self.line_bytes.len() + bytes.len() > OUTPUT_BYTES + 1 {
            self.line_bytes.clear();
            self.retaining = false;
            self.collecting = false;
            self.results.truncated = true;
            return;
        }
        self.line_bytes.extend_from_slice(bytes);
    }

    /// Emit the current line. `newlines` has not yet been incremented for its
    /// terminating `\n` (when `terminated` is true), so its 1-based number is
    /// `newlines + 1`. A trailing `\r` is stripped only for CRLF-terminated
    /// lines, matching `str::lines`.
    fn finish_line(&mut self, terminated: bool) -> Result<(), InspectError> {
        let number = self.newlines + 1;
        let offset = self.line_start;
        let mut buffer = std::mem::take(&mut self.line_bytes);
        let (content, line_ending) = if terminated {
            if let Some(stripped) = buffer.strip_suffix(b"\r") {
                (stripped, LineEnding::Crlf)
            } else {
                (buffer.as_slice(), LineEnding::Lf)
            }
        } else {
            (buffer.as_slice(), LineEnding::None)
        };

        if content.len() > OUTPUT_BYTES {
            buffer.clear();
            self.line_bytes = buffer;
            self.results.truncated = true;
            self.collecting = false;
            self.retaining = false;
            return Ok(());
        }

        match std::str::from_utf8(content) {
            Ok(text) => {
                let mut line_hasher = Sha256::new();
                line_hasher.update(&buffer);
                if terminated {
                    line_hasher.update(b"\n");
                }
                let anchor_sha256 = Sha256Digest(line_hasher.finalize().into());
                let pushed = self.results.push(ReadLine {
                    line: number,
                    text,
                    byte_offset: offset,
                    anchor_sha256,
                    line_ending,
                })?;
                if pushed {
                    if self.first_offset.is_none() {
                        self.first_offset = Some(offset);
                    }
                    let range_hasher = self.range_hasher.get_or_insert_with(Sha256::new);
                    range_hasher.update(&buffer);
                    if terminated {
                        range_hasher.update(b"\n");
                    }
                    self.returned += 1;
                } else {
                    self.collecting = false;
                    self.retaining = false;
                }
            }
            Err(_) => {
                // Invalid UTF-8 in an emitted line: report the file as binary
                // rather than emitting replacement characters.
                self.binary = true;
                self.collecting = false;
                self.retaining = false;
                self.results = Results::default();
                self.range_hasher = None;
                self.returned = 0;
                self.first_offset = None;
            }
        }
        buffer.clear();
        self.line_bytes = buffer;
        Ok(())
    }
}

pub(crate) struct Visibility<'a> {
    root: &'a ProjectRoot,
    context: ToolContext<'a>,
    rules: HashMap<PathBuf, Gitignore>,
    ignore_bytes: usize,
}

impl<'a> Visibility<'a> {
    pub(crate) fn new(root: &'a ProjectRoot, context: ToolContext<'a>) -> Self {
        Self {
            root,
            context,
            rules: HashMap::new(),
            ignore_bytes: 0,
        }
    }

    pub(crate) fn check_ancestry(
        &mut self,
        path: &Path,
        directory: bool,
    ) -> Result<(), InspectError> {
        let mut prefix = PathBuf::new();
        for component in path.components() {
            prefix.push(component);
            if self.ignored(&prefix, prefix != path || directory)? {
                return Err(InspectError::Ignored);
            }
        }
        Ok(())
    }

    fn ignored(&mut self, path: &Path, directory: bool) -> Result<bool, InspectError> {
        let absolute = self.root.path().join(path);
        for parent in path.ancestors().skip(1) {
            if !self.rules.contains_key(parent) {
                self.load_ignore_rules(parent)?;
            }
            let matched = self.rules[parent].matched(&absolute, directory);
            if !matched.is_none() {
                return Ok(matched.is_ignore());
            }
        }
        Ok(false)
    }

    /// Load the ignore rules of the `.gitignore` file in `parent`.
    ///
    /// The rules are rooted at the directory containing the ignore file.
    /// An ancestor ignore file that cannot be read due to an
    /// authorization/NotFound denial contributes no additional rules,
    /// while other errors (for example I/O corruption) still fail the walk.
    fn load_ignore_rules(&mut self, parent: &Path) -> Result<(), InspectError> {
        let base = if parent.as_os_str().is_empty() {
            self.root.path().to_path_buf()
        } else {
            self.root.path().join(parent)
        };
        let mut builder = GitignoreBuilder::new(&base);
        let file = match self
            .root
            .read_ignore(parent, self.context.policy, self.context.subject)
        {
            Ok(file) => file,
            Err(error) if is_ignore_unavailable(&error) => None,
            Err(error) => return Err(error.into()),
        };
        if let Some(file) = file {
            let cap = IGNORE_BYTES.min(IGNORE_TOTAL_BYTES - self.ignore_bytes);
            let mut bytes = Vec::new();
            file.take((cap + 1) as u64).read_to_end(&mut bytes)?;
            if bytes.len() > cap {
                return Err(InspectError::IgnoreRules);
            }
            self.ignore_bytes += bytes.len();
            let text = std::str::from_utf8(&bytes).map_err(|_| InspectError::IgnoreRules)?;
            // `add_line` expects the source path of the ignore file so
            // patterns containing `/` are rooted correctly.
            let source = base.join(".gitignore");
            for line in text.lines() {
                builder
                    .add_line(Some(source.clone()), line)
                    .map_err(|_| InspectError::IgnoreRules)?;
            }
        }
        self.rules.insert(
            parent.into(),
            builder.build().map_err(|_| InspectError::IgnoreRules)?,
        );
        Ok(())
    }

    fn walk(
        &mut self,
        directory: &Path,
        mut visit: impl FnMut(&str, Option<std::fs::File>) -> Result<bool, InspectError>,
    ) -> Result<bool, InspectError> {
        let mut current = if directory.as_os_str().is_empty() || directory == Path::new(".") {
            PathBuf::new()
        } else {
            relative(directory)?
        };
        let mut entries =
            self.root
                .read_directory(&current, self.context.policy, self.context.subject)?;
        self.check_ancestry(&current, true)?;
        let mut pending = VecDeque::new();
        let mut budget = WALK_ENTRIES;
        loop {
            let mut candidates = Vec::new();
            let mut exhausted = false;
            for entry in &mut entries {
                if budget == 0 {
                    exhausted = true;
                    break;
                }
                budget -= 1;
                let entry = entry.map_err(io::Error::from)?;
                let name = OsStr::from_bytes(entry.file_name().to_bytes());
                if name != "." && name != ".." && name.to_str().is_some() {
                    candidates.push((name.to_owned(), entry.file_type()));
                }
            }
            candidates.sort_unstable_by(|left, right| left.0.cmp(&right.0));
            for (name, kind) in candidates {
                // Entries whose directory type is unknown (DT_UNKNOWN)
                // are resolved via a confined NOFOLLOW stat in their
                // parent directory.
                let resolved = match kind {
                    FileType::Directory | FileType::RegularFile | FileType::Symlink => Some(kind),
                    _ => match self
                        .root
                        .resolve_entry_type(&current, OsStr::from_bytes(name.as_bytes()))
                    {
                        Ok(kind) => Some(kind),
                        Err(error) if unavailable(&error) => None,
                        Err(error) => return Err(error.into()),
                    },
                };
                let Some(kind) = resolved else { continue };
                let path = current.join(name);
                let is_dir = kind == FileType::Directory;
                // Check exclusions and `.gitignore` BEFORE opening any entry so
                // ignored/excluded chmod-000 entries never abort the walk, and
                // avoid double-opening directories (we only verify authorization
                // + confinement here and open `Dir` once when popped).
                if self.root.is_excluded_or_protected(&path) || self.ignored(&path, is_dir)? {
                    continue;
                }
                let file = match kind {
                    FileType::Directory => self
                        .root
                        .authorize_read(&path, self.context.policy, self.context.subject)
                        .and_then(|()| self.root.check_directory_path(&path))
                        .map(|_| None),
                    FileType::RegularFile => self
                        .root
                        .open_read(&path, self.context.policy, self.context.subject)
                        .map(Some),
                    _ => continue,
                };
                let file = match file {
                    Ok(file) => file,
                    Err(error) if unavailable(&error) => continue,
                    Err(error) => return Err(error.into()),
                };
                let Some(label) = path.to_str() else { continue };
                if !visit(label, file)? {
                    return Ok(false);
                }
                if is_dir {
                    pending.push_back(path);
                }
            }
            if exhausted {
                return Ok(false);
            }
            let Some(next) = pending.pop_front() else {
                return Ok(true);
            };
            current = next;
            // A directory that vanishes while walking is skipped (its
            // subtree is dropped) rather than failing the walk.
            match self
                .root
                .read_directory(&current, self.context.policy, self.context.subject)
            {
                Ok(new_entries) => entries = new_entries,
                Err(error) if unavailable(&error) => continue,
                Err(error) => return Err(error.into()),
            }
        }
    }
}

/// Whether an ancestor `.gitignore` read failure is an authorization or
/// NotFound denial: such a file simply contributes no rules, while other
/// errors (for example I/O corruption) still fail the walk.
fn is_ignore_unavailable(error: &PathError) -> bool {
    matches!(error, PathError::Permission(_) | PathError::Excluded)
        || matches!(error, PathError::Io(error) if error.kind() == io::ErrorKind::NotFound)
}

pub(crate) fn unavailable(error: &PathError) -> bool {
    matches!(
        error,
        PathError::Excluded
            | PathError::Permission(_)
            | PathError::RepositoryBoundary
            | PathError::InvalidFile
            | PathError::Unconfined
    ) || matches!(error, PathError::Io(error) if error.kind() == io::ErrorKind::NotFound)
}

#[cfg(test)]
mod project_tool_tests {
    use super::*;
    use crate::permissions::{Grants, PermissionPolicy, Subject};
    use arma_domain::{AttemptId, LeaseId, ProjectId, RootTaskId};
    use std::num::NonZeroU32;
    use std::os::unix::fs::symlink;

    fn test_subject() -> Subject {
        Subject {
            project_id: ProjectId::generate(),
            task_id: RootTaskId::generate(),
            attempt_id: AttemptId::generate(),
            lease_id: LeaseId::generate(),
        }
    }

    /// Build a project root in a fresh temp dir containing `.git` and the
    /// given root `.gitignore` content (if any). The temp dir is returned
    /// so callers can keep the fixture alive.
    fn test_env(
        gitignore: Option<&str>,
    ) -> (tempfile::TempDir, ProjectRoot, PermissionPolicy, Subject) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        if let Some(text) = gitignore {
            std::fs::write(dir.path().join(".gitignore"), text).unwrap();
        }
        let subject = test_subject();
        let root = ProjectRoot::discover(subject.project_id, dir.path(), vec![]).unwrap();
        let policy = PermissionPolicy::new(
            NonZeroU32::MIN,
            subject,
            Grants {
                read: vec![root.path().into()],
                tool: vec![],
                ..Grants::default()
            },
        )
        .unwrap();
        (dir, root, policy, subject)
    }

    fn assert_read_is_ignored(result: Result<ReadResponse, ToolFailure>) {
        let err = result
            .err()
            .unwrap_or_else(|| panic!("an ignored path must fail the read"));
        match err.downcast_ref::<InspectError>() {
            Some(InspectError::Ignored) => {}
            Some(other) => panic!("expected Ignored, got {other}"),
            None => panic!("expected InspectError, got {err}"),
        }
    }

    #[test]
    fn resolve_entry_type_reports_file_directory_symlink_and_missing() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        std::fs::write(dir.path().join("file.txt"), b"x").unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        symlink("file.txt", dir.path().join("link")).unwrap();
        let root = ProjectRoot::discover(test_subject().project_id, dir.path(), vec![]).unwrap();
        let kind = |name: &str| {
            root.resolve_entry_type(Path::new(""), OsStr::new(name))
                .unwrap()
        };
        assert!(matches!(kind("file.txt"), FileType::RegularFile));
        assert!(matches!(kind("sub"), FileType::Directory));
        assert!(matches!(kind("link"), FileType::Symlink));
        assert!(matches!(kind("missing"), FileType::Unknown));
    }

    #[test]
    fn walk_skips_a_directory_that_vanishes_mid_walk() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        std::fs::write(dir.path().join("top.txt"), b"top").unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/inner.txt"), b"inner").unwrap();
        let subject = test_subject();
        let root = ProjectRoot::discover(subject.project_id, dir.path(), vec![]).unwrap();
        let policy = PermissionPolicy::new(
            NonZeroU32::MIN,
            subject,
            Grants {
                read: vec![root.path().into()],
                tool: vec![],
                ..Grants::default()
            },
        )
        .unwrap();
        let context = ToolContext {
            policy: &policy,
            subject,
        };
        let mut visibility = Visibility::new(&root, context);
        let mut visited = Vec::new();
        let result = visibility.walk(Path::new("."), |label, _file| {
            visited.push(label.to_owned());
            if label == "sub" {
                let _ = std::fs::remove_dir_all(dir.path().join("sub"));
            }
            Ok(true)
        });
        match result {
            Ok(complete) => {
                assert!(complete, "the walk must complete");
            }
            Err(error) => panic!("the walk must tolerate a vanished directory: {error}"),
        }
        assert!(visited.contains(&"top.txt".to_owned()));
        assert!(!visited.iter().any(|label| label.starts_with("sub/")));
    }

    #[test]
    fn read_checks_ignore_rules_before_opening_the_file() {
        let (_dir, root, policy, subject) = test_env(Some("*.log\nmissing.txt\n"));
        std::fs::write(root.path().join("x.log"), b"log").unwrap();
        let tool = ReadTool(Arc::new(root));
        let context = ToolContext {
            policy: &policy,
            subject,
        };
        let request = ReadRequest {
            path: PathBuf::from("x.log"),
            start_line: NonZeroUsize::new(1).unwrap(),
            end_line: None,
        };
        assert_read_is_ignored(tool.invoke(request, context));

        let request = ReadRequest {
            path: PathBuf::from("missing.txt"),
            start_line: NonZeroUsize::new(1).unwrap(),
            end_line: None,
        };
        assert_read_is_ignored(tool.invoke(request, context));
    }

    #[test]
    fn ignored_path_with_missing_parent_is_ignored_not_not_found() {
        // The ignored path's parent does not exist; an ignore-before-open
        // order must surface Ignored rather than a filesystem NotFound.
        let (_dir, root, policy, subject) = test_env(Some("ghost/missing.txt\n"));
        let tool = ReadTool(Arc::new(root));
        let context = ToolContext {
            policy: &policy,
            subject,
        };
        let request = ReadRequest {
            path: PathBuf::from("ghost/missing.txt"),
            start_line: NonZeroUsize::new(1).unwrap(),
            end_line: None,
        };
        assert_read_is_ignored(tool.invoke(request, context));
    }

    #[test]
    fn walk_errors_when_the_requested_root_is_missing() {
        let (_dir, root, policy, subject) = test_env(None);
        let context = ToolContext {
            policy: &policy,
            subject,
        };
        let mut visibility = Visibility::new(&root, context);
        let result = visibility.walk(Path::new("ghost-root"), |_label, _file| Ok(true));
        assert!(
            result.is_err(),
            "a missing requested root must fail the walk, not return empty success"
        );
    }

    #[test]
    fn walk_errors_when_the_requested_root_is_denied() {
        let (_dir, root, _policy, subject) = test_env(None);
        let denied = PermissionPolicy::new(NonZeroU32::MIN, subject, Grants::default()).unwrap();
        let context = ToolContext {
            policy: &denied,
            subject,
        };
        let mut visibility = Visibility::new(&root, context);
        let result = visibility.walk(Path::new("."), |_label, _file| Ok(true));
        assert!(
            result.is_err(),
            "a denied root must fail closed rather than yield an empty walk"
        );
    }

    #[test]
    fn walk_errors_when_the_requested_existing_directory_is_excluded() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        std::fs::create_dir(dir.path().join("secret")).unwrap();
        std::fs::write(dir.path().join("secret/key.pem"), b"x").unwrap();
        let subject = test_subject();
        // `secret` is a runtime exclusion (independent of .gitignore).
        let root = ProjectRoot::discover(
            subject.project_id,
            dir.path(),
            vec![PathBuf::from("secret")],
        )
        .unwrap();
        let policy = PermissionPolicy::new(
            NonZeroU32::MIN,
            subject,
            Grants {
                read: vec![root.path().into()],
                ..Grants::default()
            },
        )
        .unwrap();
        let context = ToolContext {
            policy: &policy,
            subject,
        };
        let mut visibility = Visibility::new(&root, context);
        let result = visibility.walk(Path::new("secret"), |_label, _file| Ok(true));
        assert!(
            result.is_err(),
            "an existing but excluded requested directory must fail, not return empty success"
        );
    }

    #[test]
    fn walk_does_not_descend_into_a_symlinked_directory() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        std::fs::create_dir(dir.path().join("real")).unwrap();
        std::fs::write(dir.path().join("real/inside.txt"), b"x").unwrap();
        // A symlink to an in-tree directory and one to an out-of-tree dir.
        std::os::unix::fs::symlink("real", dir.path().join("link-in")).unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), b"secret").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link-out")).unwrap();

        let subject = test_subject();
        let root = ProjectRoot::discover(subject.project_id, dir.path(), vec![]).unwrap();
        let policy = PermissionPolicy::new(
            NonZeroU32::MIN,
            subject,
            Grants {
                read: vec![root.path().into()],
                ..Grants::default()
            },
        )
        .unwrap();
        let context = ToolContext {
            policy: &policy,
            subject,
        };
        let mut visibility = Visibility::new(&root, context);
        let mut visited = Vec::new();
        visibility
            .walk(Path::new("."), |label, _file| {
                visited.push(label.to_owned());
                Ok(true)
            })
            .unwrap();
        assert!(visited.contains(&"real/inside.txt".to_owned()));
        assert!(
            !visited.iter().any(|label| label.starts_with("link-in")),
            "symlinked dir must not be recursed: {visited:?}"
        );
        assert!(
            !visited.iter().any(|label| label.starts_with("link-out")),
            "out-of-tree symlink must never be followed: {visited:?}"
        );
        assert!(
            !visited.iter().any(|label| label.contains("secret")),
            "external target must never be visited: {visited:?}"
        );
    }

    #[test]
    fn truncation_keeps_match_near_start_and_end_within_budget() {
        let near_start = format!("needle {}", "h".repeat(20_000));
        let out = truncate_search_line(&near_start, Some("needle"));
        assert!(out.contains("needle"), "start match retained: {out}");
        assert!(out.ends_with(SEARCH_LINE_ELLIPSIS));
        assert!(out.len() <= SEARCH_LINE_SNIPPET_MAX_BYTES);
        assert!(out.len() < near_start.len());

        let near_end = format!("{} needle", "t".repeat(20_000));
        let out = truncate_search_line(&near_end, Some("needle"));
        assert!(out.contains("needle"), "end match retained: {out}");
        assert!(out.starts_with(SEARCH_LINE_ELLIPSIS), "prefix cut marked");
        assert!(out.ends_with(SEARCH_LINE_ELLIPSIS));
        assert!(out.len() <= SEARCH_LINE_SNIPPET_MAX_BYTES);
    }

    #[test]
    fn truncation_leaves_short_lines_unchanged() {
        let short = "needle in a short line";
        match truncate_search_line(short, Some("needle")) {
            Cow::Borrowed(returned) => assert_eq!(returned, short),
            Cow::Owned(_) => panic!("short lines must stay borrowed/unchanged"),
        }
    }

    #[test]
    fn truncation_multibyte_property_loop_is_valid_and_contiguous() {
        for character in ['é', '日', '🦀'] {
            let unit = character.to_string();
            for repeats in [400usize, 700, 2000, 6000] {
                let mut line = unit.repeat(repeats);
                line.push_str(" needle");
                let out = truncate_search_line(&line, Some("needle"));
                assert!(out.contains("needle"));
                assert!(out.len() <= SEARCH_LINE_SNIPPET_MAX_BYTES);
                // The retained content (markers removed) is a contiguous
                // substring of the original line.
                let retained = out.replace(SEARCH_LINE_ELLIPSIS, "");
                assert!(
                    line.contains(&retained),
                    "retained window must be contiguous for {character} x{repeats}"
                );
                assert!(!out.contains('\u{FFFD}'));
            }
        }
    }

    #[test]
    fn truncation_without_query_falls_back_to_bounded_prefix() {
        let line = "x".repeat(20_000);
        let out = truncate_search_line(&line, None);
        assert!(out.ends_with(SEARCH_LINE_ELLIPSIS));
        assert!(out.len() <= SEARCH_LINE_SNIPPET_MAX_BYTES);
        assert!(out.starts_with('x'));
    }
}
