//! Incremental symbol inventory over a permission-scoped repository capture.

use std::{
    collections::BTreeMap,
    io::{self, Read},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use arma_domain::{ProjectId, SchemaVersion, Sha256Digest, digest_payload};
use proc_macro2::{Ident, TokenStream, TokenTree};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::RepositoryManifest;
use crate::{
    paths::{PathError, ProjectRoot},
    permissions::Denial,
    project_tools::{InspectError, Visibility},
    subprocess::Cancellation,
    tools::ToolContext,
};

const FILE_BYTES: u64 = 256 * 1024;
const TOKEN_LIMIT: usize = 32_768;
const TOKEN_DEPTH: usize = 24;
const GROUP_TOKEN_LIMIT: usize = 512;
const REFRESH_TIME: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIndex {
    schema_version: SchemaVersion,
    project: ProjectId,
    revision: Option<String>,
    snapshot: Sha256Digest,
    files: BTreeMap<PathBuf, IndexedFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedFile {
    pub digest: Sha256Digest,
    pub status: SymbolStatus,
    pub symbols: Vec<Symbol>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolStatus {
    Parsed,
    UnsupportedLanguage,
    InvalidSource,
    LimitExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Symbol {
    pub name: String,
    pub kind: String,
    pub byte_start: usize,
    pub byte_end: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceAnchor {
    pub project: ProjectId,
    pub revision: Option<String>,
    pub snapshot: Sha256Digest,
    pub path: PathBuf,
    pub digest: Sha256Digest,
    pub byte_start: usize,
    pub byte_end: usize,
}

#[derive(Debug, Error)]
pub enum IndexError {
    #[error(transparent)]
    Path(#[from] PathError),
    #[error(transparent)]
    Denied(#[from] Denial),
    #[error("index read failed: {0}")]
    Io(#[from] io::Error),
    #[error("index input belongs to a different project or schema")]
    Scope,
    #[error("could not apply project ignore rules")]
    Ignore,
    #[error("index refresh cancelled or timed out")]
    Interrupted,
    #[error("file differs from the captured snapshot: {0:?}")]
    Changed(PathBuf),
}

impl FileIndex {
    /// The caller supplies a fresh manifest and serializes worktree changes
    /// during refresh. Reuse symbols only for the same project, path and hash.
    /// A failed refresh leaves the previous index available to its caller.
    pub fn refresh(
        root: &ProjectRoot,
        context: ToolContext<'_>,
        manifest: &RepositoryManifest,
        previous: Option<&Self>,
        cancellation: &Cancellation,
    ) -> Result<Self, IndexError> {
        let project = context.subject.project_id;
        root.check_subject_root(context.subject)?;
        if manifest.project.id != project
            || manifest.schema_version != SchemaVersion::V1
            || previous.is_some_and(|index| {
                index.project != project || index.schema_version != SchemaVersion::V1
            })
        {
            return Err(IndexError::Scope);
        }
        let mut visibility = Visibility::new(root, context);
        let deadline = Instant::now() + REFRESH_TIME;
        let mut files = BTreeMap::new();
        for (path, &digest) in &manifest.files {
            check_time(deadline, cancellation)?;
            // This also validates the relative path and authorizes cache hits.
            let file = root.open_read(path, context.policy, context.subject)?;
            match visibility.check_ancestry(path, false) {
                Ok(()) => {}
                Err(InspectError::Ignored) => continue,
                Err(InspectError::Path(error)) => return Err(error.into()),
                Err(InspectError::Io(error)) => return Err(error.into()),
                Err(_) => return Err(IndexError::Ignore),
            }
            let entry = match previous.and_then(|index| index.files.get(path)) {
                Some(entry) if entry.digest == digest => entry.clone(),
                _ => scan(path, digest, file)?,
            };
            files.insert(path.clone(), entry);
        }
        check_time(deadline, cancellation)?;
        Ok(Self {
            schema_version: SchemaVersion::V1,
            project,
            revision: manifest.revision.clone(),
            snapshot: manifest.worktree_fingerprint,
            files,
        })
    }

    pub fn files(&self) -> &BTreeMap<PathBuf, IndexedFile> {
        &self.files
    }

    pub fn anchor(&self, path: &Path, symbol_index: usize) -> Option<SourceAnchor> {
        let file = self.files.get(path)?;
        let symbol = file.symbols.get(symbol_index)?;
        Some(SourceAnchor {
            project: self.project,
            revision: self.revision.clone(),
            snapshot: self.snapshot,
            path: path.into(),
            digest: file.digest,
            byte_start: symbol.byte_start,
            byte_end: symbol.byte_end,
        })
    }
}

fn check_time(deadline: Instant, cancellation: &Cancellation) -> Result<(), IndexError> {
    if cancellation.is_cancelled() || Instant::now() >= deadline {
        return Err(IndexError::Interrupted);
    }
    Ok(())
}

fn scan(path: &Path, digest: Sha256Digest, file: std::fs::File) -> Result<IndexedFile, IndexError> {
    let mut entry = IndexedFile {
        digest,
        status: SymbolStatus::UnsupportedLanguage,
        symbols: Vec::new(),
    };
    if path.extension().is_none_or(|extension| extension != "rs") {
        return Ok(entry);
    }
    let mut bytes = Vec::new();
    file.take(FILE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > FILE_BYTES {
        entry.status = SymbolStatus::LimitExceeded;
        return Ok(entry);
    }
    if digest_payload(&bytes) != digest {
        return Err(IndexError::Changed(path.into()));
    }
    let Ok(source) = std::str::from_utf8(&bytes) else {
        entry.status = SymbolStatus::InvalidSource;
        return Ok(entry);
    };
    (entry.status, entry.symbols) = rust_symbols(source);
    Ok(entry)
}

fn rust_symbols(source: &str) -> (SymbolStatus, Vec<Symbol>) {
    // Bound token trees before invoking the AST parser. The tokenizer itself
    // sees at most FILE_BYTES and uses an explicit stack for delimiter groups.
    let Ok(tokens) = source.parse::<TokenStream>() else {
        return (SymbolStatus::InvalidSource, Vec::new());
    };
    let mut remaining = TOKEN_LIMIT;
    if !tokens_fit(tokens.clone(), TOKEN_DEPTH, &mut remaining) {
        return (SymbolStatus::LimitExceeded, Vec::new());
    }
    let Ok(file) = syn::parse2::<syn::File>(tokens) else {
        return (SymbolStatus::InvalidSource, Vec::new());
    };
    let mut pending: Vec<_> = file.items.iter().rev().collect();
    let mut symbols = Vec::new();
    while let Some(item) = pending.pop() {
        use syn::Item;
        let (kind, ident): (&str, &Ident) = match item {
            Item::Fn(item) => ("function", &item.sig.ident),
            Item::Struct(item) => ("struct", &item.ident),
            Item::Enum(item) => ("enum", &item.ident),
            Item::Union(item) => ("union", &item.ident),
            Item::Trait(item) => ("trait", &item.ident),
            Item::Type(item) => ("type", &item.ident),
            Item::Const(item) => ("const", &item.ident),
            Item::Static(item) => ("static", &item.ident),
            Item::Mod(item) => {
                if let Some((_, items)) = &item.content {
                    pending.extend(items.iter().rev());
                }
                ("module", &item.ident)
            }
            _ => continue,
        };
        let range = ident.span().byte_range();
        symbols.push(Symbol {
            name: ident.to_string(),
            kind: kind.into(),
            byte_start: range.start,
            byte_end: range.end,
        });
    }
    (SymbolStatus::Parsed, symbols)
}

fn tokens_fit(tokens: TokenStream, depth: usize, remaining: &mut usize) -> bool {
    for (index, token) in tokens.into_iter().enumerate() {
        if index == GROUP_TOKEN_LIMIT {
            return false;
        }
        let Some(next) = remaining.checked_sub(1) else {
            return false;
        };
        *remaining = next;
        if let TokenTree::Group(group) = token
            && (depth == 0 || !tokens_fit(group.stream(), depth - 1, remaining))
        {
            return false;
        }
    }
    true
}
