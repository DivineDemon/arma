//! Incremental symbol inventory over a permission-scoped repository capture.

use std::{
    collections::BTreeMap,
    io::{self, Read},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use arma_domain::{ProjectId, SchemaVersion, Sha256Digest, digest_payload};
use proc_macro2::{TokenStream, TokenTree};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use syn::spanned::Spanned;
use thiserror::Error;

use super::RepositoryManifest;
use crate::{
    paths::{PathError, ProjectRoot},
    permissions::Denial,
    project_tools::{InspectError, Visibility},
    subprocess::Cancellation,
    tools::ToolContext,
};

pub const DEFAULT_MAX_FILE_BYTES: u64 = 256 * 1024;
pub const DEFAULT_REFRESH_TIME: Duration = Duration::from_secs(10);

const MAX_VERIFY_BYTES: u64 = 128 * 1024 * 1024;
const VERIFY_CHUNK_BYTES: usize = 16 * 1024;
const MAX_TOKEN_DEPTH: usize = 64;
const MAX_TOTAL_TOKENS: usize = 131_072;
const MAX_AST_DEPTH: usize = 64;
const MAX_SYMBOLS_PER_FILE: usize = 4096;

/// Configurable execution bounds for [`FileIndex::refresh_with_config`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexConfig {
    pub refresh_timeout: Duration,
    pub max_file_bytes: u64,
}

impl IndexConfig {
    pub fn new(refresh_timeout: Duration) -> Self {
        Self {
            refresh_timeout,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        }
    }
}

impl Default for IndexConfig {
    fn default() -> Self {
        Self {
            refresh_timeout: DEFAULT_REFRESH_TIME,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        }
    }
}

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
    /// during refresh. Reuse symbols only for the same project, path and
    /// verified on-disk hash. A failed refresh leaves the previous index
    /// available to its caller.
    pub fn refresh(
        root: &ProjectRoot,
        context: ToolContext<'_>,
        manifest: &RepositoryManifest,
        previous: Option<&Self>,
        cancellation: &Cancellation,
    ) -> Result<Self, IndexError> {
        Self::refresh_with_config(
            root,
            context,
            manifest,
            previous,
            IndexConfig::default(),
            cancellation,
        )
    }

    /// Refresh with explicit timeout and file-size limits.
    pub fn refresh_with_config(
        root: &ProjectRoot,
        context: ToolContext<'_>,
        manifest: &RepositoryManifest,
        previous: Option<&Self>,
        config: IndexConfig,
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
        if config.refresh_timeout.is_zero() {
            return Err(IndexError::Interrupted);
        }
        let deadline = Instant::now()
            .checked_add(config.refresh_timeout)
            .ok_or(IndexError::Interrupted)?;
        let mut visibility = Visibility::new(root, context);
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
                Some(entry) if entry.digest == digest => {
                    // Always re-verify the on-disk content digest before
                    // serving a cache hit so post-manifest tampering fails.
                    verify_file_digest(path, digest, file, deadline, cancellation)?;
                    entry.clone()
                }
                _ => scan(
                    path,
                    digest,
                    file,
                    config.max_file_bytes,
                    deadline,
                    cancellation,
                )?,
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

fn verify_file_digest(
    path: &Path,
    expected: Sha256Digest,
    mut file: std::fs::File,
    deadline: Instant,
    cancellation: &Cancellation,
) -> Result<(), IndexError> {
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = [0u8; VERIFY_CHUNK_BYTES];
    loop {
        check_time(deadline, cancellation)?;
        let count = file.read(&mut buf)?;
        if count == 0 {
            break;
        }
        total = total.saturating_add(count as u64);
        if total > MAX_VERIFY_BYTES {
            return Err(IndexError::Changed(path.into()));
        }
        hasher.update(&buf[..count]);
    }
    if Sha256Digest(hasher.finalize().into()) != expected {
        return Err(IndexError::Changed(path.into()));
    }
    Ok(())
}

fn finish_stream_digest(
    path: &Path,
    expected: Sha256Digest,
    prefix: &[u8],
    mut rest: std::fs::File,
    deadline: Instant,
    cancellation: &Cancellation,
) -> Result<(), IndexError> {
    let mut hasher = Sha256::new();
    hasher.update(prefix);
    let mut total = prefix.len() as u64;
    let mut buf = [0u8; VERIFY_CHUNK_BYTES];
    loop {
        check_time(deadline, cancellation)?;
        let count = rest.read(&mut buf)?;
        if count == 0 {
            break;
        }
        total = total.saturating_add(count as u64);
        if total > MAX_VERIFY_BYTES {
            return Err(IndexError::Changed(path.into()));
        }
        hasher.update(&buf[..count]);
    }
    if Sha256Digest(hasher.finalize().into()) != expected {
        return Err(IndexError::Changed(path.into()));
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Language {
    Rust,
    TsJs,
    Python,
    Go,
}

fn detect_language(path: &Path) -> Option<Language> {
    match path.extension().and_then(|ext| ext.to_str()) {
        Some("rs") => Some(Language::Rust),
        Some("ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs") => Some(Language::TsJs),
        Some("py" | "pyi") => Some(Language::Python),
        Some("go") => Some(Language::Go),
        _ => None,
    }
}

fn scan(
    path: &Path,
    digest: Sha256Digest,
    mut file: std::fs::File,
    max_file_bytes: u64,
    deadline: Instant,
    cancellation: &Cancellation,
) -> Result<IndexedFile, IndexError> {
    let mut entry = IndexedFile {
        digest,
        status: SymbolStatus::UnsupportedLanguage,
        symbols: Vec::new(),
    };
    let Some(language) = detect_language(path) else {
        return Ok(entry);
    };
    let mut bytes = Vec::new();
    let cap = max_file_bytes.saturating_add(1);
    (&mut file).take(cap).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_file_bytes {
        finish_stream_digest(path, digest, &bytes, file, deadline, cancellation)?;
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
    (entry.status, entry.symbols) = match language {
        Language::Rust => rust_symbols(source),
        Language::TsJs => ts_js_symbols(source),
        Language::Python => python_symbols(source),
        Language::Go => go_symbols(source),
    };
    Ok(entry)
}

fn push_symbol(
    source: &str,
    symbols: &mut Vec<Symbol>,
    name: String,
    kind: &str,
    byte_start: usize,
    byte_end: usize,
) -> bool {
    if symbols.len() >= MAX_SYMBOLS_PER_FILE {
        return false;
    }
    if name.is_empty()
        || byte_start >= byte_end
        || byte_end > source.len()
        || !source.is_char_boundary(byte_start)
        || !source.is_char_boundary(byte_end)
    {
        return true;
    }
    symbols.push(Symbol {
        name,
        kind: kind.into(),
        byte_start,
        byte_end,
    });
    true
}

// ---------------------------------------------------------------------------
// Rust symbol extractor (bounded iterative token walk + syn AST + impl items)
// ---------------------------------------------------------------------------

fn rust_symbols(source: &str) -> (SymbolStatus, Vec<Symbol>) {
    let Ok(tokens) = source.parse::<TokenStream>() else {
        return (SymbolStatus::InvalidSource, Vec::new());
    };
    if !tokens_fit(tokens.clone()) {
        return (SymbolStatus::LimitExceeded, Vec::new());
    }
    let Ok(file) = syn::parse2::<syn::File>(tokens) else {
        return (SymbolStatus::InvalidSource, Vec::new());
    };
    let mut pending: Vec<(&syn::Item, usize)> =
        file.items.iter().rev().map(|item| (item, 0)).collect();
    let mut symbols = Vec::new();
    while let Some((item, depth)) = pending.pop() {
        if depth > MAX_AST_DEPTH {
            return (SymbolStatus::LimitExceeded, Vec::new());
        }
        use syn::Item;
        let span = item.span().byte_range();
        let ok = match item {
            Item::Fn(item) => push_symbol(
                source,
                &mut symbols,
                item.sig.ident.to_string(),
                "function",
                span.start,
                span.end,
            ),
            Item::Struct(item) => push_symbol(
                source,
                &mut symbols,
                item.ident.to_string(),
                "struct",
                span.start,
                span.end,
            ),
            Item::Enum(item) => push_symbol(
                source,
                &mut symbols,
                item.ident.to_string(),
                "enum",
                span.start,
                span.end,
            ),
            Item::Union(item) => push_symbol(
                source,
                &mut symbols,
                item.ident.to_string(),
                "union",
                span.start,
                span.end,
            ),
            Item::Trait(item) => {
                let trait_name = item.ident.to_string();
                let mut ok = push_symbol(
                    source,
                    &mut symbols,
                    trait_name.clone(),
                    "trait",
                    span.start,
                    span.end,
                );
                for trait_item in &item.items {
                    if !ok {
                        break;
                    }
                    if let syn::TraitItem::Fn(method) = trait_item {
                        let mspan = method.span().byte_range();
                        ok = push_symbol(
                            source,
                            &mut symbols,
                            format!("{trait_name}::{}", method.sig.ident),
                            "method",
                            mspan.start,
                            mspan.end,
                        );
                    }
                }
                ok
            }
            Item::Type(item) => push_symbol(
                source,
                &mut symbols,
                item.ident.to_string(),
                "type",
                span.start,
                span.end,
            ),
            Item::Const(item) => push_symbol(
                source,
                &mut symbols,
                item.ident.to_string(),
                "const",
                span.start,
                span.end,
            ),
            Item::Static(item) => push_symbol(
                source,
                &mut symbols,
                item.ident.to_string(),
                "static",
                span.start,
                span.end,
            ),
            Item::Mod(item) => {
                let ok = push_symbol(
                    source,
                    &mut symbols,
                    item.ident.to_string(),
                    "module",
                    span.start,
                    span.end,
                );
                if let Some((_, items)) = &item.content {
                    if depth + 1 > MAX_AST_DEPTH {
                        return (SymbolStatus::LimitExceeded, Vec::new());
                    }
                    pending.extend(items.iter().rev().map(|child| (child, depth + 1)));
                }
                ok
            }
            Item::Impl(item) => {
                let ty_name = format_impl_target(&item.self_ty);
                let mut ok = true;
                for impl_item in &item.items {
                    if !ok {
                        break;
                    }
                    let ispan = impl_item.span().byte_range();
                    match impl_item {
                        syn::ImplItem::Fn(method) => {
                            ok = push_symbol(
                                source,
                                &mut symbols,
                                format!("{ty_name}::{}", method.sig.ident),
                                "method",
                                ispan.start,
                                ispan.end,
                            );
                        }
                        syn::ImplItem::Const(c) => {
                            ok = push_symbol(
                                source,
                                &mut symbols,
                                format!("{ty_name}::{}", c.ident),
                                "const",
                                ispan.start,
                                ispan.end,
                            );
                        }
                        syn::ImplItem::Type(t) => {
                            ok = push_symbol(
                                source,
                                &mut symbols,
                                format!("{ty_name}::{}", t.ident),
                                "type",
                                ispan.start,
                                ispan.end,
                            );
                        }
                        _ => {}
                    }
                }
                ok
            }
            _ => true,
        };
        if !ok {
            return (SymbolStatus::LimitExceeded, Vec::new());
        }
    }
    (SymbolStatus::Parsed, symbols)
}

fn format_impl_target(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Reference(r) => format_impl_target(&r.elem),
        syn::Type::Group(g) => format_impl_target(&g.elem),
        syn::Type::Paren(p) => format_impl_target(&p.elem),
        syn::Type::Path(p) => p
            .path
            .segments
            .last()
            .map(|seg| seg.ident.to_string())
            .unwrap_or_else(|| "impl".into()),
        _ => "impl".into(),
    }
}

/// Iterative bounded token walk replacing the previous 512-token-per-group cap.
fn tokens_fit(root: TokenStream) -> bool {
    let mut stack = vec![(root.into_iter(), 0usize)];
    let mut remaining = MAX_TOTAL_TOKENS;
    while let Some((iter, depth)) = stack.last_mut() {
        let current_depth = *depth;
        if let Some(token) = iter.next() {
            let Some(next) = remaining.checked_sub(1) else {
                return false;
            };
            remaining = next;
            if let TokenTree::Group(group) = token {
                if current_depth >= MAX_TOKEN_DEPTH {
                    return false;
                }
                stack.push((group.stream().into_iter(), current_depth + 1));
            }
        } else {
            stack.pop();
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Shared lexical helpers for pure-Rust TS/JS and Go symbol extractors
// ---------------------------------------------------------------------------

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn skip_quoted(bytes: &[u8], start: usize, quote: u8) -> Option<usize> {
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i = i.checked_add(2)?,
            b if b == quote => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

fn skip_line_comment(bytes: &[u8], start: usize) -> usize {
    let mut i = start + 2;
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

fn skip_block_comment(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 2;
    while i + 1 < bytes.len() {
        if bytes[i] == b'*' && bytes[i + 1] == b'/' {
            return Some(i + 2);
        }
        i += 1;
    }
    None
}

fn skip_ws_and_comments(bytes: &[u8], mut i: usize) -> Option<usize> {
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => i = skip_line_comment(bytes, i),
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i = skip_block_comment(bytes, i)?
            }
            _ => break,
        }
    }
    Some(i)
}

fn read_ident(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    if start >= bytes.len() || !is_ident_start(bytes[start]) {
        return None;
    }
    let mut i = start + 1;
    while i < bytes.len() && is_ident_cont(bytes[i]) {
        i += 1;
    }
    Some((start, i))
}

fn skip_balanced(
    bytes: &[u8],
    start: usize,
    open: u8,
    close: u8,
    js_templates: bool,
) -> Option<usize> {
    if start >= bytes.len() || bytes[start] != open {
        return None;
    }
    let mut depth = 0usize;
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => i = skip_line_comment(bytes, i),
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i = skip_block_comment(bytes, i)?
            }
            b'"' | b'\'' => i = skip_quoted(bytes, i, bytes[i])?,
            b'`' if js_templates => i = skip_template_literal(bytes, i)?,
            b'`' => {
                // Go raw string literal: no backslash escapes.
                let end = bytes[i + 1..].iter().position(|b| *b == b'`')?;
                i = i + 2 + end;
            }
            b if b == open => {
                depth += 1;
                i += 1;
            }
            b if b == close => {
                depth = depth.checked_sub(1)?;
                i += 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => i += 1,
        }
    }
    None
}

fn skip_template_literal(bytes: &[u8], start: usize) -> Option<usize> {
    // Explicit stack tracks nested `${ ... }` brace depths inside templates.
    let mut i = start + 1;
    let mut expr_stack: Vec<usize> = Vec::new();
    while i < bytes.len() {
        if expr_stack.is_empty() {
            match bytes[i] {
                b'\\' => i = i.checked_add(2)?,
                b'`' => return Some(i + 1),
                b'$' if i + 1 < bytes.len() && bytes[i + 1] == b'{' => {
                    expr_stack.push(1);
                    i += 2;
                }
                _ => i += 1,
            }
        } else {
            match bytes[i] {
                b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                    i = skip_line_comment(bytes, i)
                }
                b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                    i = skip_block_comment(bytes, i)?
                }
                b'"' | b'\'' => i = skip_quoted(bytes, i, bytes[i])?,
                b'`' => i = skip_template_literal(bytes, i)?,
                b'{' => {
                    if let Some(top) = expr_stack.last_mut() {
                        *top += 1;
                    }
                    i += 1;
                }
                b'}' => {
                    let top = expr_stack.last_mut()?;
                    *top -= 1;
                    if *top == 0 {
                        expr_stack.pop();
                    }
                    i += 1;
                }
                _ => i += 1,
            }
        }
    }
    None
}

fn skip_js_regex(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    let mut in_class = false;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i = i.checked_add(2)?,
            b'\n' | b'\r' => return None,
            b'[' => {
                in_class = true;
                i += 1;
            }
            b']' => {
                in_class = false;
                i += 1;
            }
            b'/' if !in_class => {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                    i += 1;
                }
                return Some(i);
            }
            _ => i += 1,
        }
    }
    None
}

/// Find end offset of a declaration body starting from `pos`: stops at `;`,
/// newline at depth 0 (for JS/Go statements), or closing `}` of the body block.
fn find_decl_end(
    bytes: &[u8],
    mut i: usize,
    js_templates: bool,
    stop_on_newline: bool,
) -> Option<usize> {
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut angle = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => i = skip_line_comment(bytes, i),
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i = skip_block_comment(bytes, i)?
            }
            b'"' | b'\'' => i = skip_quoted(bytes, i, bytes[i])?,
            b'`' if js_templates => i = skip_template_literal(bytes, i)?,
            b'`' => {
                let end = bytes[i + 1..].iter().position(|b| *b == b'`')?;
                i = i + 2 + end;
            }
            b'(' => {
                paren += 1;
                i += 1;
            }
            b')' => {
                paren = paren.saturating_sub(1);
                i += 1;
            }
            b'[' => {
                bracket += 1;
                i += 1;
            }
            b']' => {
                bracket = bracket.saturating_sub(1);
                i += 1;
            }
            b'<' => {
                angle += 1;
                i += 1;
            }
            b'>' if i > 0 && bytes[i - 1] != b'=' => {
                angle = angle.saturating_sub(1);
                i += 1;
            }
            b'{' if paren == 0 && bracket == 0 => {
                return skip_balanced(bytes, i, b'{', b'}', js_templates);
            }
            b';' if paren == 0 && bracket == 0 && angle == 0 => return Some(i + 1),
            b'\n' if stop_on_newline && paren == 0 && bracket == 0 && angle == 0 => return Some(i),
            _ => i += 1,
        }
    }
    Some(bytes.len())
}

// ---------------------------------------------------------------------------
// TypeScript / JavaScript symbol extractor
// ---------------------------------------------------------------------------

fn prev_allows_regex(word: &str, last_sig: Option<u8>) -> bool {
    if matches!(
        word,
        "return"
            | "throw"
            | "case"
            | "delete"
            | "void"
            | "typeof"
            | "in"
            | "instanceof"
            | "new"
            | "of"
            | "yield"
            | "await"
    ) {
        return true;
    }
    matches!(
        last_sig,
        None | Some(
            b'(' | b'['
                | b'{'
                | b','
                | b';'
                | b':'
                | b'='
                | b'!'
                | b'&'
                | b'|'
                | b'?'
                | b'+'
                | b'-'
                | b'*'
                | b'%'
                | b'<'
                | b'>'
                | b'^'
                | b'~'
        )
    )
}

fn ts_js_symbols(source: &str) -> (SymbolStatus, Vec<Symbol>) {
    let bytes = source.as_bytes();
    let mut symbols = Vec::new();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut class_stack: Vec<(String, usize)> = Vec::new();
    let mut last_sig: Option<u8> = None;
    let mut last_word = String::new();
    let mut pending_decl_start: Option<usize> = None;
    let mut pending_async = false;
    let mut last_ident_at_stmt = true;

    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' => i += 1,
            b'\n' => {
                i += 1;
                if brace_depth == 0 || class_stack.last().is_some_and(|(_, d)| *d == brace_depth) {
                    last_ident_at_stmt = true;
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => i = skip_line_comment(bytes, i),
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                let Some(next) = skip_block_comment(bytes, i) else {
                    return (SymbolStatus::InvalidSource, Vec::new());
                };
                i = next;
            }
            b'"' | b'\'' => {
                let Some(next) = skip_quoted(bytes, i, bytes[i]) else {
                    return (SymbolStatus::InvalidSource, Vec::new());
                };
                i = next;
                last_sig = Some(b'"');
                last_word.clear();
                last_ident_at_stmt = false;
            }
            b'`' => {
                let Some(next) = skip_template_literal(bytes, i) else {
                    return (SymbolStatus::InvalidSource, Vec::new());
                };
                i = next;
                last_sig = Some(b'`');
                last_word.clear();
                last_ident_at_stmt = false;
            }
            b'/' if prev_allows_regex(&last_word, last_sig) => {
                if let Some(next) = skip_js_regex(bytes, i) {
                    i = next;
                    last_sig = Some(b'/');
                    last_word.clear();
                } else {
                    i += 1;
                    last_sig = Some(b'/');
                }
            }
            b'{' => {
                brace_depth += 1;
                i += 1;
                last_sig = Some(b'{');
                last_word.clear();
                pending_decl_start = None;
                pending_async = false;
                last_ident_at_stmt = true;
            }
            b'}' => {
                let Some(next_depth) = brace_depth.checked_sub(1) else {
                    return (SymbolStatus::InvalidSource, Vec::new());
                };
                brace_depth = next_depth;
                if class_stack
                    .last()
                    .is_some_and(|(_, open_depth)| brace_depth < *open_depth)
                {
                    class_stack.pop();
                }
                i += 1;
                last_sig = Some(b'}');
                last_word.clear();
                pending_decl_start = None;
                pending_async = false;
                last_ident_at_stmt = true;
            }
            b';' => {
                i += 1;
                last_sig = Some(b';');
                last_word.clear();
                pending_decl_start = None;
                pending_async = false;
                last_ident_at_stmt = true;
            }
            b if is_ident_start(b) => {
                let Some((ws, we)) = read_ident(bytes, i) else {
                    i += 1;
                    continue;
                };
                let word = &source[ws..we];
                let in_class_body = class_stack
                    .last()
                    .is_some_and(|(_, open_depth)| *open_depth == brace_depth);
                let decl_start = pending_decl_start.unwrap_or(ws);

                if matches!(word, "export" | "default" | "declare") && brace_depth == 0 {
                    if pending_decl_start.is_none() {
                        pending_decl_start = Some(ws);
                    }
                    i = we;
                    last_word = word.to_owned();
                    last_sig = None;
                    continue;
                }
                if word == "async" && (brace_depth == 0 || in_class_body) {
                    if pending_decl_start.is_none() {
                        pending_decl_start = Some(ws);
                    }
                    pending_async = true;
                    i = we;
                    last_word = word.to_owned();
                    last_sig = None;
                    continue;
                }
                if in_class_body
                    && matches!(
                        word,
                        "public"
                            | "private"
                            | "protected"
                            | "static"
                            | "readonly"
                            | "override"
                            | "abstract"
                            | "get"
                            | "set"
                    )
                {
                    if pending_decl_start.is_none() {
                        pending_decl_start = Some(ws);
                    }
                    i = we;
                    last_word = word.to_owned();
                    last_sig = None;
                    continue;
                }

                // Class methods directly inside a class body.
                if in_class_body
                    && last_ident_at_stmt
                    && !matches!(
                        word,
                        "if" | "for"
                            | "while"
                            | "switch"
                            | "catch"
                            | "return"
                            | "throw"
                            | "new"
                            | "super"
                            | "this"
                            | "class"
                            | "function"
                            | "interface"
                            | "type"
                            | "enum"
                            | "const"
                            | "let"
                            | "var"
                    )
                {
                    let Some(after) = skip_ws_and_comments(bytes, we) else {
                        return (SymbolStatus::InvalidSource, Vec::new());
                    };
                    let after_gen = if after < bytes.len() && bytes[after] == b'<' {
                        skip_balanced(bytes, after, b'<', b'>', true)
                            .and_then(|p| skip_ws_and_comments(bytes, p))
                    } else {
                        Some(after)
                    };
                    if let Some(p) = after_gen
                        && p < bytes.len()
                        && bytes[p] == b'('
                        && let Some(end) = find_decl_end(bytes, p, true, false)
                        && let Some((class_name, _)) = class_stack.last()
                    {
                        if !push_symbol(
                            source,
                            &mut symbols,
                            format!("{class_name}::{word}"),
                            "method",
                            decl_start,
                            end,
                        ) {
                            return (SymbolStatus::LimitExceeded, Vec::new());
                        }
                        i = end;
                        last_sig = Some(b'}');
                        last_word.clear();
                        pending_decl_start = None;
                        pending_async = false;
                        last_ident_at_stmt = true;
                        continue;
                    }
                }

                // Top-level declarations (and function/class/interface/type/enum/namespace).
                if brace_depth == 0 {
                    match word {
                        "function" => {
                            let Some(mut p) = skip_ws_and_comments(bytes, we) else {
                                return (SymbolStatus::InvalidSource, Vec::new());
                            };
                            if p < bytes.len() && bytes[p] == b'*' {
                                let Some(next) = skip_ws_and_comments(bytes, p + 1) else {
                                    return (SymbolStatus::InvalidSource, Vec::new());
                                };
                                p = next;
                            }
                            if let Some((ns, ne)) = read_ident(bytes, p) {
                                let Some(end) = find_decl_end(bytes, ne, true, false) else {
                                    return (SymbolStatus::InvalidSource, Vec::new());
                                };
                                if !push_symbol(
                                    source,
                                    &mut symbols,
                                    source[ns..ne].to_owned(),
                                    "function",
                                    decl_start,
                                    end,
                                ) {
                                    return (SymbolStatus::LimitExceeded, Vec::new());
                                }
                                i = end;
                                last_sig = Some(b'}');
                                last_word.clear();
                                pending_decl_start = None;
                                pending_async = false;
                                last_ident_at_stmt = true;
                                continue;
                            }
                        }
                        "class" => {
                            let Some(p) = skip_ws_and_comments(bytes, we) else {
                                return (SymbolStatus::InvalidSource, Vec::new());
                            };
                            if let Some((ns, ne)) = read_ident(bytes, p) {
                                let name = source[ns..ne].to_owned();
                                let Some(end) = find_decl_end(bytes, ne, true, false) else {
                                    return (SymbolStatus::InvalidSource, Vec::new());
                                };
                                if !push_symbol(
                                    source,
                                    &mut symbols,
                                    name.clone(),
                                    "class",
                                    decl_start,
                                    end,
                                ) {
                                    return (SymbolStatus::LimitExceeded, Vec::new());
                                }
                                // Step into the class body so methods are indexed.
                                if let Some(body_open) = find_body_open_brace(bytes, ne, true) {
                                    brace_depth += 1;
                                    class_stack.push((name, brace_depth));
                                    i = body_open + 1;
                                    last_sig = Some(b'{');
                                    last_word.clear();
                                    pending_decl_start = None;
                                    pending_async = false;
                                    last_ident_at_stmt = true;
                                    continue;
                                }
                                i = end;
                                pending_decl_start = None;
                                pending_async = false;
                                continue;
                            }
                        }
                        "interface" | "enum" | "namespace" | "module" => {
                            let kind = if word == "module" { "namespace" } else { word };
                            let Some(p) = skip_ws_and_comments(bytes, we) else {
                                return (SymbolStatus::InvalidSource, Vec::new());
                            };
                            if let Some((ns, ne)) = read_ident(bytes, p) {
                                let Some(end) = find_decl_end(bytes, ne, true, false) else {
                                    return (SymbolStatus::InvalidSource, Vec::new());
                                };
                                if !push_symbol(
                                    source,
                                    &mut symbols,
                                    source[ns..ne].to_owned(),
                                    kind,
                                    decl_start,
                                    end,
                                ) {
                                    return (SymbolStatus::LimitExceeded, Vec::new());
                                }
                                i = end;
                                last_sig = Some(b'}');
                                last_word.clear();
                                pending_decl_start = None;
                                pending_async = false;
                                last_ident_at_stmt = true;
                                continue;
                            }
                        }
                        "type" => {
                            let Some(p) = skip_ws_and_comments(bytes, we) else {
                                return (SymbolStatus::InvalidSource, Vec::new());
                            };
                            if let Some((ns, ne)) = read_ident(bytes, p)
                                && let Some(after) = skip_ws_and_comments(bytes, ne)
                                && after < bytes.len()
                                && (bytes[after] == b'=' || bytes[after] == b'<')
                            {
                                let Some(end) = find_decl_end(bytes, after, true, true) else {
                                    return (SymbolStatus::InvalidSource, Vec::new());
                                };
                                if !push_symbol(
                                    source,
                                    &mut symbols,
                                    source[ns..ne].to_owned(),
                                    "type",
                                    decl_start,
                                    end,
                                ) {
                                    return (SymbolStatus::LimitExceeded, Vec::new());
                                }
                                i = end;
                                last_sig = Some(b';');
                                last_word.clear();
                                pending_decl_start = None;
                                pending_async = false;
                                last_ident_at_stmt = true;
                                continue;
                            }
                        }
                        "const" | "let" | "var" => {
                            let Some(p) = skip_ws_and_comments(bytes, we) else {
                                return (SymbolStatus::InvalidSource, Vec::new());
                            };
                            if let Some((ns, ne)) = read_ident(bytes, p)
                                && source[ns..ne] != *"enum"
                                && let Some((is_fn, end)) = detect_js_fn_binding(bytes, ne)
                                && is_fn
                            {
                                if !push_symbol(
                                    source,
                                    &mut symbols,
                                    source[ns..ne].to_owned(),
                                    "function",
                                    decl_start,
                                    end,
                                ) {
                                    return (SymbolStatus::LimitExceeded, Vec::new());
                                }
                                i = end;
                                last_sig = Some(b'}');
                                last_word.clear();
                                pending_decl_start = None;
                                pending_async = false;
                                last_ident_at_stmt = true;
                                continue;
                            }
                        }
                        _ => {}
                    }
                }

                let _ = pending_async;
                pending_decl_start = None;
                pending_async = false;
                last_word = word.to_owned();
                last_sig = None;
                last_ident_at_stmt = false;
                i = we;
            }
            other => {
                last_sig = Some(other);
                last_word.clear();
                last_ident_at_stmt = false;
                pending_decl_start = None;
                pending_async = false;
                i += 1;
            }
        }
    }
    if brace_depth != 0 {
        return (SymbolStatus::InvalidSource, Vec::new());
    }
    (SymbolStatus::Parsed, symbols)
}

fn find_body_open_brace(bytes: &[u8], mut i: usize, js_templates: bool) -> Option<usize> {
    let mut paren = 0usize;
    let mut bracket = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => i = skip_line_comment(bytes, i),
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i = skip_block_comment(bytes, i)?
            }
            b'"' | b'\'' => i = skip_quoted(bytes, i, bytes[i])?,
            b'`' if js_templates => i = skip_template_literal(bytes, i)?,
            b'(' => {
                paren += 1;
                i += 1;
            }
            b')' => {
                paren = paren.saturating_sub(1);
                i += 1;
            }
            b'[' => {
                bracket += 1;
                i += 1;
            }
            b']' => {
                bracket = bracket.saturating_sub(1);
                i += 1;
            }
            b'{' if paren == 0 && bracket == 0 => return Some(i),
            b';' if paren == 0 && bracket == 0 => return None,
            _ => i += 1,
        }
    }
    None
}

fn detect_js_fn_binding(bytes: &[u8], after_name: usize) -> Option<(bool, usize)> {
    let mut i = after_name;
    // Skip optional TypeScript type annotation `: ...` before `=`.
    let mut depth = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => i = skip_line_comment(bytes, i),
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i = skip_block_comment(bytes, i)?
            }
            b'"' | b'\'' => i = skip_quoted(bytes, i, bytes[i])?,
            b'(' | b'[' | b'{' | b'<' => {
                depth += 1;
                i += 1;
            }
            b')' | b']' | b'}' | b'>' if depth > 0 => {
                depth -= 1;
                i += 1;
            }
            b'=' if depth == 0 && bytes.get(i + 1) != Some(&b'=') => {
                i += 1;
                break;
            }
            b';' | b'\n' if depth == 0 => return Some((false, i)),
            _ => i += 1,
        }
    }
    let mut p = skip_ws_and_comments(bytes, i)?;
    if let Some((ws, we)) = read_ident(bytes, p)
        && &bytes[ws..we] == b"async"
    {
        p = skip_ws_and_comments(bytes, we)?;
    }
    if let Some((ws, we)) = read_ident(bytes, p) {
        if &bytes[ws..we] == b"function" {
            let end = find_decl_end(bytes, we, true, false)?;
            return Some((true, end));
        }
        // Single-param arrow: `x => ...`
        let after = skip_ws_and_comments(bytes, we)?;
        if bytes.get(after..after + 2) == Some(b"=>") {
            let end = find_decl_end(bytes, after + 2, true, true)?;
            return Some((true, end));
        }
        return Some((false, after));
    }
    if bytes.get(p) == Some(&b'<') {
        p = skip_balanced(bytes, p, b'<', b'>', true)?;
        p = skip_ws_and_comments(bytes, p)?;
    }
    if bytes.get(p) == Some(&b'(') {
        let mut after = skip_balanced(bytes, p, b'(', b')', true)?;
        after = skip_ws_and_comments(bytes, after)?;
        // Optional return type annotation before `=>`.
        let mut scan = after;
        let mut adepth = 0usize;
        while scan < bytes.len() {
            match bytes[scan] {
                b'(' | b'[' | b'{' | b'<' => {
                    adepth += 1;
                    scan += 1;
                }
                b')' | b']' | b'}' | b'>' if adepth > 0 => {
                    adepth -= 1;
                    scan += 1;
                }
                b'=' if adepth == 0 && bytes.get(scan + 1) == Some(&b'>') => {
                    let end = find_decl_end(bytes, scan + 2, true, true)?;
                    return Some((true, end));
                }
                b';' | b'\n' if adepth == 0 => return Some((false, scan)),
                _ => scan += 1,
            }
        }
    }
    Some((false, p))
}

// ---------------------------------------------------------------------------
// Python symbol extractor (indentation + docstring/comment aware)
// ---------------------------------------------------------------------------

fn python_symbols(source: &str) -> (SymbolStatus, Vec<Symbol>) {
    let bytes = source.as_bytes();
    let mut symbols: Vec<Symbol> = Vec::new();
    // Active indentation scopes: (indent_columns, Option<class_name>)
    let mut scopes: Vec<(usize, Option<String>)> = Vec::new();
    // Open symbols awaiting their final body byte offset: (symbol_index, indent)
    let mut open_spans: Vec<(usize, usize)> = Vec::new();
    let mut in_triple: Option<u8> = None;
    let mut bracket_depth = 0usize;
    let mut last_content_end = 0usize;
    let mut pos = 0usize;

    while pos < bytes.len() {
        let line_start = pos;
        let line_end_nl = bytes[pos..]
            .iter()
            .position(|b| *b == b'\n')
            .map(|off| pos + off)
            .unwrap_or(bytes.len());
        let line_end = if line_end_nl > line_start && bytes[line_end_nl - 1] == b'\r' {
            line_end_nl - 1
        } else {
            line_end_nl
        };
        let next_pos = (line_end_nl + 1).min(bytes.len());
        let line = &bytes[line_start..line_end];

        let mut col = 0usize;
        let mut idx = 0usize;
        while idx < line.len() && (line[idx] == b' ' || line[idx] == b'\t') {
            col += if line[idx] == b'\t' { 8 - (col % 8) } else { 1 };
            idx += 1;
        }
        let is_blank_or_comment = idx >= line.len() || line[idx] == b'#';
        let started_in_continuation = in_triple.is_some() || bracket_depth > 0;

        if !started_in_continuation && !is_blank_or_comment {
            // Close any scopes and symbol spans whose body ended before this line.
            while scopes.last().is_some_and(|(ind, _)| col <= *ind) {
                scopes.pop();
            }
            while let Some((sym_idx, ind)) = open_spans.last().copied() {
                if col <= ind {
                    if last_content_end > symbols[sym_idx].byte_start {
                        symbols[sym_idx].byte_end = last_content_end;
                    }
                    open_spans.pop();
                } else {
                    break;
                }
            }

            let trimmed = &line[idx..];
            let decl_start = line_start + idx;
            let parsed = parse_python_header(trimmed);
            if let Some((is_class, name_start, name_end)) = parsed {
                let name = String::from_utf8_lossy(&trimmed[name_start..name_end]).into_owned();
                let parent_class = scopes.last().and_then(|(_, cls)| cls.clone());
                let (full_name, kind) = if is_class {
                    (name.clone(), "class")
                } else if let Some(cls) = parent_class {
                    (format!("{cls}::{name}"), "method")
                } else {
                    (name, "function")
                };
                if symbols.len() >= MAX_SYMBOLS_PER_FILE {
                    return (SymbolStatus::LimitExceeded, Vec::new());
                }
                let sym_idx = symbols.len();
                let provisional_end = line_end.max(decl_start + 1);
                if source.is_char_boundary(decl_start) && source.is_char_boundary(provisional_end) {
                    symbols.push(Symbol {
                        name: full_name,
                        kind: kind.into(),
                        byte_start: decl_start,
                        byte_end: provisional_end,
                    });
                    open_spans.push((sym_idx, col));
                }
                scopes.push((
                    col,
                    is_class.then(|| {
                        String::from_utf8_lossy(&trimmed[name_start..name_end]).into_owned()
                    }),
                ));
            }
        }

        // Advance string/triple-quote/bracket state across this line.
        let mut i = idx;
        while i < line.len() {
            if let Some(q) = in_triple {
                if line[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if i + 2 < line.len() && line[i] == q && line[i + 1] == q && line[i + 2] == q {
                    in_triple = None;
                    i += 3;
                    continue;
                }
                i += 1;
                continue;
            }
            match line[i] {
                b'#' => break,
                b'"' | b'\'' => {
                    let q = line[i];
                    if i + 2 < line.len() && line[i + 1] == q && line[i + 2] == q {
                        in_triple = Some(q);
                        i += 3;
                    } else if let Some(next) = skip_quoted(line, i, q) {
                        i = next;
                    } else {
                        return (SymbolStatus::InvalidSource, Vec::new());
                    }
                }
                b'(' | b'[' | b'{' => {
                    bracket_depth += 1;
                    i += 1;
                }
                b')' | b']' | b'}' => {
                    let Some(next) = bracket_depth.checked_sub(1) else {
                        return (SymbolStatus::InvalidSource, Vec::new());
                    };
                    bracket_depth = next;
                    i += 1;
                }
                _ => i += 1,
            }
        }

        if !is_blank_or_comment || started_in_continuation {
            last_content_end = line_end;
        }
        pos = next_pos;
    }

    if in_triple.is_some() || bracket_depth != 0 {
        return (SymbolStatus::InvalidSource, Vec::new());
    }
    for (sym_idx, _) in open_spans {
        if last_content_end > symbols[sym_idx].byte_start
            && source.is_char_boundary(last_content_end)
        {
            symbols[sym_idx].byte_end = last_content_end;
        }
    }
    (SymbolStatus::Parsed, symbols)
}

fn parse_python_header(trimmed: &[u8]) -> Option<(bool, usize, usize)> {
    let (is_class, rest_offset) =
        if trimmed.starts_with(b"class ") || trimmed.starts_with(b"class\t") {
            (true, 6)
        } else if trimmed.starts_with(b"def ") || trimmed.starts_with(b"def\t") {
            (false, 4)
        } else if let Some(after_async) = trimmed.strip_prefix(b"async") {
            let mut p = 0;
            while p < after_async.len() && (after_async[p] == b' ' || after_async[p] == b'\t') {
                p += 1;
            }
            if p == 0 {
                return None;
            }
            let tail = &after_async[p..];
            if tail.starts_with(b"def ") || tail.starts_with(b"def\t") {
                (false, 5 + p + 4)
            } else {
                return None;
            }
        } else {
            return None;
        };
    let mut p = rest_offset;
    while p < trimmed.len() && (trimmed[p] == b' ' || trimmed[p] == b'\t') {
        p += 1;
    }
    if p >= trimmed.len() || !(trimmed[p].is_ascii_alphabetic() || trimmed[p] == b'_') {
        return None;
    }
    let start = p;
    p += 1;
    while p < trimmed.len() && (trimmed[p].is_ascii_alphanumeric() || trimmed[p] == b'_') {
        p += 1;
    }
    Some((is_class, start, p))
}

// ---------------------------------------------------------------------------
// Go symbol extractor (functions, receiver methods, types, const/var)
// ---------------------------------------------------------------------------

fn go_symbols(source: &str) -> (SymbolStatus, Vec<Symbol>) {
    let bytes = source.as_bytes();
    let mut symbols = Vec::new();
    let mut i = 0usize;
    let mut brace_depth = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => i = skip_line_comment(bytes, i),
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                let Some(next) = skip_block_comment(bytes, i) else {
                    return (SymbolStatus::InvalidSource, Vec::new());
                };
                i = next;
            }
            b'"' | b'\'' => {
                let Some(next) = skip_quoted(bytes, i, bytes[i]) else {
                    return (SymbolStatus::InvalidSource, Vec::new());
                };
                i = next;
            }
            b'`' => {
                let Some(end) = bytes[i + 1..].iter().position(|b| *b == b'`') else {
                    return (SymbolStatus::InvalidSource, Vec::new());
                };
                i = i + 2 + end;
            }
            b'{' => {
                brace_depth += 1;
                i += 1;
            }
            b'}' => {
                let Some(next) = brace_depth.checked_sub(1) else {
                    return (SymbolStatus::InvalidSource, Vec::new());
                };
                brace_depth = next;
                i += 1;
            }
            b if brace_depth == 0 && (b.is_ascii_alphabetic() || b == b'_') => {
                let Some((ws, we)) = read_ident(bytes, i) else {
                    i += 1;
                    continue;
                };
                let word = &source[ws..we];
                match word {
                    "func" => {
                        let Some(mut p) = skip_ws_and_comments(bytes, we) else {
                            return (SymbolStatus::InvalidSource, Vec::new());
                        };
                        let mut receiver_type: Option<String> = None;
                        if p < bytes.len() && bytes[p] == b'(' {
                            let Some(recv_end) = skip_balanced(bytes, p, b'(', b')', false) else {
                                return (SymbolStatus::InvalidSource, Vec::new());
                            };
                            receiver_type = parse_go_receiver_type(&source[p + 1..recv_end - 1]);
                            let Some(next) = skip_ws_and_comments(bytes, recv_end) else {
                                return (SymbolStatus::InvalidSource, Vec::new());
                            };
                            p = next;
                        }
                        if let Some((ns, ne)) = read_ident(bytes, p) {
                            let end = match find_decl_end(bytes, ne, false, true) {
                                Some(end) => end,
                                None => return (SymbolStatus::InvalidSource, Vec::new()),
                            };
                            let (name, kind) = if let Some(recv) = receiver_type {
                                (format!("{recv}::{}", &source[ns..ne]), "method")
                            } else {
                                (source[ns..ne].to_owned(), "function")
                            };
                            if !push_symbol(source, &mut symbols, name, kind, ws, end) {
                                return (SymbolStatus::LimitExceeded, Vec::new());
                            }
                            i = end;
                            continue;
                        }
                    }
                    "type" => {
                        let Some(p) = skip_ws_and_comments(bytes, we) else {
                            return (SymbolStatus::InvalidSource, Vec::new());
                        };
                        if bytes.get(p) == Some(&b'(') {
                            let Some(group_end) = skip_balanced(bytes, p, b'(', b')', false) else {
                                return (SymbolStatus::InvalidSource, Vec::new());
                            };
                            if !parse_go_grouped_types(source, p + 1, group_end - 1, &mut symbols) {
                                return (SymbolStatus::LimitExceeded, Vec::new());
                            }
                            i = group_end;
                            continue;
                        }
                        if let Some((ns, ne)) = read_ident(bytes, p) {
                            let after = match skip_ws_and_comments(bytes, ne) {
                                Some(a) => a,
                                None => return (SymbolStatus::InvalidSource, Vec::new()),
                            };
                            let kind = go_type_kind(bytes, after);
                            let end = match find_decl_end(bytes, ne, false, true) {
                                Some(end) => end,
                                None => return (SymbolStatus::InvalidSource, Vec::new()),
                            };
                            if !push_symbol(
                                source,
                                &mut symbols,
                                source[ns..ne].to_owned(),
                                kind,
                                ws,
                                end,
                            ) {
                                return (SymbolStatus::LimitExceeded, Vec::new());
                            }
                            i = end;
                            continue;
                        }
                    }
                    "const" | "var" => {
                        let Some(p) = skip_ws_and_comments(bytes, we) else {
                            return (SymbolStatus::InvalidSource, Vec::new());
                        };
                        if bytes.get(p) == Some(&b'(') {
                            let Some(group_end) = skip_balanced(bytes, p, b'(', b')', false) else {
                                return (SymbolStatus::InvalidSource, Vec::new());
                            };
                            if !parse_go_grouped_values(
                                source,
                                word,
                                p + 1,
                                group_end - 1,
                                &mut symbols,
                            ) {
                                return (SymbolStatus::LimitExceeded, Vec::new());
                            }
                            i = group_end;
                            continue;
                        }
                        if let Some((ns, ne)) = read_ident(bytes, p)
                            && &source[ns..ne] != "_"
                        {
                            let end = match find_decl_end(bytes, ne, false, true) {
                                Some(end) => end,
                                None => return (SymbolStatus::InvalidSource, Vec::new()),
                            };
                            if !push_symbol(
                                source,
                                &mut symbols,
                                source[ns..ne].to_owned(),
                                word,
                                ws,
                                end,
                            ) {
                                return (SymbolStatus::LimitExceeded, Vec::new());
                            }
                            i = end;
                            continue;
                        }
                    }
                    _ => {}
                }
                i = we;
            }
            _ => i += 1,
        }
    }
    if brace_depth != 0 {
        return (SymbolStatus::InvalidSource, Vec::new());
    }
    (SymbolStatus::Parsed, symbols)
}

fn go_type_kind(bytes: &[u8], after_name: usize) -> &'static str {
    let mut p = after_name;
    if bytes.get(p) == Some(&b'[')
        && let Some(next) = skip_balanced(bytes, p, b'[', b']', false)
        && let Some(ws) = skip_ws_and_comments(bytes, next)
    {
        p = ws;
    }
    if let Some((ws, we)) = read_ident(bytes, p) {
        match &bytes[ws..we] {
            b"struct" => "struct",
            b"interface" => "interface",
            _ => "type",
        }
    } else {
        "type"
    }
}

fn parse_go_receiver_type(inner: &str) -> Option<String> {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return None;
    }
    let ty_part = trimmed.split_whitespace().last()?.trim_start_matches('*');
    let base = ty_part.split('[').next()?;
    let ident: String = base
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    (!ident.is_empty()).then_some(ident)
}

fn parse_go_grouped_types(
    source: &str,
    start: usize,
    end: usize,
    symbols: &mut Vec<Symbol>,
) -> bool {
    let bytes = source.as_bytes();
    let mut i = start;
    while i < end {
        let Some(next) = skip_ws_and_comments(bytes, i) else {
            return true;
        };
        i = next;
        if i >= end {
            break;
        }
        if let Some((ns, ne)) = read_ident(bytes, i) {
            let after = skip_ws_and_comments(bytes, ne).unwrap_or(ne);
            let kind = go_type_kind(bytes, after);
            let decl_end = find_decl_end(bytes, ne, false, true)
                .unwrap_or(end)
                .min(end);
            if &source[ns..ne] != "_"
                && !push_symbol(
                    source,
                    symbols,
                    source[ns..ne].to_owned(),
                    kind,
                    ns,
                    decl_end,
                )
            {
                return false;
            }
            i = decl_end;
        } else {
            i += 1;
        }
    }
    true
}

fn parse_go_grouped_values(
    source: &str,
    kind: &str,
    start: usize,
    end: usize,
    symbols: &mut Vec<Symbol>,
) -> bool {
    let bytes = source.as_bytes();
    let mut i = start;
    while i < end {
        let Some(next) = skip_ws_and_comments(bytes, i) else {
            return true;
        };
        i = next;
        if i >= end {
            break;
        }
        if let Some((ns, ne)) = read_ident(bytes, i) {
            let decl_end = find_decl_end(bytes, ne, false, true)
                .unwrap_or(end)
                .min(end);
            if &source[ns..ne] != "_"
                && !push_symbol(
                    source,
                    symbols,
                    source[ns..ne].to_owned(),
                    kind,
                    ns,
                    decl_end,
                )
            {
                return false;
            }
            i = decl_end;
        } else {
            i += 1;
        }
    }
    true
}
