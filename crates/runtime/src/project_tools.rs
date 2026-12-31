//! Bounded project inspection through the tool registry.

use std::{
    collections::{HashMap, VecDeque},
    ffi::OsStr,
    io::{self, Read},
    num::NonZeroUsize,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::Arc,
};

use arma_domain::{SchemaVersion, Sha256Digest};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use rustix::fs::FileType;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    paths::{PathError, ProjectRoot, relative},
    permissions::Tool,
    tools::{ToolContext, ToolError, ToolFailure, ToolHandler, ToolRegistry},
};

const FILE_BYTES: usize = 256 * 1024;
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
    registry.register(identity("list", digest), SchemaVersion::V1, ListTool(root))?;
    Ok(())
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
    text: &'a str,
}

/// One line returned by `read`. The byte offset is the absolute file offset of
/// the first byte of the line (after the preceding newline).
#[derive(Serialize)]
struct ReadLine<'a> {
    line: usize,
    text: &'a str,
    byte_offset: u64,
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
#[derive(Serialize)]
struct ReadResponse {
    kind: ContentKind,
    path: String,
    sha256: Sha256Digest,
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
        let size = serde_json::to_vec(&item)?.len() + 1;
        if self.items.len() == OUTPUT_ITEMS || self.encoded_bytes + size + 2 > OUTPUT_BYTES {
            self.truncated = true;
            return Ok(false);
        }
        self.encoded_bytes += size;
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
        let file = self.0.open_read(&path, context.policy, context.subject)?;
        let mut rules = Visibility::new(&self.0, context);
        rules.check_ancestry(&path, false)?;
        let path_label = path.to_str().ok_or(PathError::InvalidPath)?.to_owned();

        // One streaming pass: hash the complete file and frame only the
        // requested line range. Skipped prefix bytes are never buffered.
        let scan = scan_range(file, start_line, end_line)?;
        let sha256 = Sha256Digest(scan.hasher.clone().finalize().into());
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
            text = text
                .rsplit_once('\n')
                .map_or("", |(complete_lines, _)| &text[..complete_lines.len() + 1]);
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
        if text.len() > OUTPUT_BYTES {
            results.truncated = true;
            return Ok(false);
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
        let stripped = terminated.then(|| buffer.strip_suffix(b"\r")).flatten();
        let content = stripped.unwrap_or(buffer.as_slice());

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
                let pushed = self.results.push(ReadLine {
                    line: number,
                    text,
                    byte_offset: offset,
                })?;
                if pushed {
                    if self.first_offset.is_none() {
                        self.first_offset = Some(offset);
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
                let mut builder = GitignoreBuilder::new(self.root.path().join(parent));
                if let Some(file) =
                    self.root
                        .read_ignore(parent, self.context.policy, self.context.subject)?
                {
                    let cap = IGNORE_BYTES.min(IGNORE_TOTAL_BYTES - self.ignore_bytes);
                    let mut bytes = Vec::new();
                    file.take((cap + 1) as u64).read_to_end(&mut bytes)?;
                    if bytes.len() > cap {
                        return Err(InspectError::IgnoreRules);
                    }
                    self.ignore_bytes += bytes.len();
                    let text =
                        std::str::from_utf8(&bytes).map_err(|_| InspectError::IgnoreRules)?;
                    for line in text.lines() {
                        builder
                            .add_line(None, line)
                            .map_err(|_| InspectError::IgnoreRules)?;
                    }
                }
                self.rules.insert(
                    parent.into(),
                    builder.build().map_err(|_| InspectError::IgnoreRules)?,
                );
            }
            let matched = self.rules[parent].matched(&absolute, directory);
            if !matched.is_none() {
                return Ok(matched.is_ignore());
            }
        }
        Ok(false)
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
                let path = current.join(name);
                let is_dir = kind == FileType::Directory;
                let file = match kind {
                    FileType::Directory => self
                        .root
                        .read_directory(&path, self.context.policy, self.context.subject)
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
                if self.ignored(&path, is_dir)? {
                    continue;
                }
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
            entries =
                self.root
                    .read_directory(&current, self.context.policy, self.context.subject)?;
        }
    }
}

fn unavailable(error: &PathError) -> bool {
    matches!(
        error,
        PathError::Excluded
            | PathError::Permission(_)
            | PathError::RepositoryBoundary
            | PathError::InvalidFile
            | PathError::Unconfined
    ) || matches!(error, PathError::Io(error) if error.kind() == io::ErrorKind::NotFound)
}
