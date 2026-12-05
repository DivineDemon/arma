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
    #[serde(default = "nonzero_one")]
    start_line: NonZeroUsize,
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

#[derive(Serialize)]
struct ReferencedLine<'a> {
    path: &'a str,
    /// SHA-256 of the inspected prefix, including its original line endings.
    prefix_sha256: Sha256Digest,
    prefix_bytes: usize,
    line: usize,
    text: &'a str,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "snake_case")]
enum ContentKind {
    #[default]
    Text,
    Binary,
}

#[derive(Serialize)]
struct ReadResponse {
    kind: ContentKind,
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
        let file = self.0.open_read(&path, context.policy, context.subject)?;
        let mut rules = Visibility::new(&self.0, context);
        rules.check_ancestry(&path, false)?;
        let window = Window::read(file, &mut (FILE_BYTES + 1))?;
        let mut lines = Results {
            truncated: window.truncated,
            ..Results::default()
        };
        let Some(text) = window.text() else {
            return Ok(ReadResponse {
                kind: ContentKind::Binary,
                lines,
            });
        };
        let path = path.to_str().ok_or(PathError::InvalidPath)?;
        window.lines(path, text, request.start_line.get(), None, &mut lines)?;
        Ok(ReadResponse {
            kind: ContentKind::Text,
            lines,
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
                    return window.lines(path, text, 1, Some(&request.query), &mut results);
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

    fn lines(
        &self,
        path: &str,
        text: &str,
        start: usize,
        query: Option<&str>,
        results: &mut Results,
    ) -> Result<bool, InspectError> {
        let digest = Sha256Digest(Sha256::digest(&self.bytes).into());
        for (index, text) in text.lines().enumerate().skip(start - 1) {
            if query.is_some_and(|query| !text.contains(query)) {
                continue;
            }
            if text.len() > OUTPUT_BYTES {
                results.truncated = true;
                return Ok(false);
            }
            if !results.push(ReferencedLine {
                path,
                prefix_sha256: digest,
                prefix_bytes: self.bytes.len(),
                line: index + 1,
                text,
            })? {
                return Ok(false);
            }
        }
        Ok(true)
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
