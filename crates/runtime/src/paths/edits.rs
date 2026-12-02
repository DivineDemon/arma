//! Same-directory atomic replacement under the project write boundary.

use std::io::{Read, Write};

use arma_domain::{SchemaVersion, Sha256Digest};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::*;
use crate::{
    project_tools::identity,
    tools::{ToolContext, ToolError, ToolFailure, ToolHandler, ToolRegistry},
};

const MAX_FILE_BYTES: usize = 1024 * 1024;
const MAX_EDITS: usize = 1024;
pub(super) const STAGE_PREFIX: &str = ".arma-write-";

#[derive(Debug, Error)]
pub enum EditError {
    #[error(transparent)]
    Path(#[from] PathError),
    #[error("file edit I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("file content exceeds the edit byte limit")]
    TooLarge,
    #[error("the file does not match the expected base")]
    Conflict,
    #[error("patch edits must be ordered, disjoint, and within the base")]
    InvalidPatch,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ByteEdit {
    pub start: usize,
    pub end: usize,
    pub replacement: String,
}

#[derive(Serialize)]
pub struct EditResult {
    pub path: PathBuf,
    pub sha256: Sha256Digest,
    pub bytes: usize,
}

impl ProjectRoot {
    /// Replace an existing file at the given digest, or exclusively create
    /// a new file when the expected base is absent.
    pub fn write_file(
        &self,
        path: &Path,
        expected: Option<Sha256Digest>,
        content: &[u8],
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<EditResult, EditError> {
        if content.len() > MAX_FILE_BYTES {
            return Err(EditError::TooLarge);
        }
        self.edit_file(path, expected, policy, subject, |_| Ok(content.to_vec()))
    }

    /// Apply a single-file patch. Every range uses zero-based byte offsets
    /// into the original base and must be in ascending order.
    pub fn patch_file(
        &self,
        path: &Path,
        expected: Sha256Digest,
        edits: &[ByteEdit],
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<EditResult, EditError> {
        self.edit_file(path, Some(expected), policy, subject, |base| {
            apply(base, edits)
        })
    }

    fn edit_file(
        &self,
        path: &Path,
        expected: Option<Sha256Digest>,
        policy: &PermissionPolicy,
        subject: Subject,
        change: impl FnOnce(&[u8]) -> Result<Vec<u8>, EditError>,
    ) -> Result<EditResult, EditError> {
        let path = relative(path)?;
        self.authorize(&path, policy, subject, |path| Effect::Write(path))?;
        self.verify_root()?;

        // A fresh open description serializes edits across independent
        // handles and processes that use this boundary.
        let lock =
            platform::open_confined(&self.directory, Path::new("."), DIRECTORY, Mode::empty())?;
        unix::flock(&lock, unix::FlockOperation::LockExclusive).map_err(os_error)?;
        let parent = self.check_parents(&path)?;
        let name = file_name(&path)?;
        let base = self.edit_base(&parent, &path, name, policy, subject, expected)?;
        let content = change(base.as_ref().map_or(&[], |base| base.bytes.as_slice()))?;
        let result = EditResult {
            path: path.clone(),
            sha256: digest(&content),
            bytes: content.len(),
        };

        let stage = Stage::new(&parent)?;
        stage.write(&content, base.as_ref().map(|base| base.stat.st_mode))?;
        let refreshed = self.check_parents(&path)?;
        if !same_file(
            &unix::fstat(&parent).map_err(os_error)?,
            &unix::fstat(&refreshed).map_err(os_error)?,
        ) {
            return Err(EditError::Conflict);
        }
        let current = self.edit_base(&refreshed, &path, name, policy, subject, expected)?;
        match (base, current) {
            (Some(base), Some(current))
                if same_file(&base.stat, &current.stat)
                    && base.stat.st_mode == current.stat.st_mode =>
            {
                unix::renameat(&parent, &stage.name, &refreshed, name).map_err(os_error)?;
            }
            (None, None) => {
                match unix::renameat_with(
                    &parent,
                    &stage.name,
                    &refreshed,
                    name,
                    unix::RenameFlags::NOREPLACE,
                ) {
                    Ok(()) => {}
                    Err(Errno::EXIST) => return Err(EditError::Conflict),
                    Err(error) => return Err(os_error(error).into()),
                }
            }
            _ => return Err(EditError::Conflict),
        }
        Ok(result)
    }

    fn edit_base(
        &self,
        parent: &OwnedFd,
        path: &Path,
        name: &OsStr,
        policy: &PermissionPolicy,
        subject: Subject,
        expected: Option<Sha256Digest>,
    ) -> Result<Option<Base>, EditError> {
        let stat = entry(parent, name)?;
        let (stat, expected) = match (stat, expected) {
            (None, None) => return Ok(None),
            (Some(stat), Some(expected)) => (stat, expected),
            _ => return Err(EditError::Conflict),
        };
        regular(&stat)?;
        let file = self.open_read(path, policy, subject)?;
        let opened = unix::fstat(&file).map_err(os_error)?;
        if !same_file(&stat, &opened) {
            return Err(EditError::Conflict);
        }
        let mut bytes = Vec::new();
        file.take((MAX_FILE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_FILE_BYTES {
            return Err(EditError::TooLarge);
        }
        if digest(&bytes) != expected {
            return Err(EditError::Conflict);
        }
        Ok(Some(Base { stat, bytes }))
    }
}

struct Base {
    stat: Stat,
    bytes: Vec<u8>,
}

struct Stage<'a> {
    parent: &'a OwnedFd,
    name: String,
    file: File,
}

impl<'a> Stage<'a> {
    fn new(parent: &'a OwnedFd) -> Result<Self, EditError> {
        let name = format!("{STAGE_PREFIX}{}", Uuid::new_v4());
        let file = unix::openat(
            parent,
            &name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(os_error)?;
        Ok(Self {
            parent,
            name,
            file: File::from(file),
        })
    }

    fn write(&self, content: &[u8], mode: Option<unix::RawMode>) -> Result<(), EditError> {
        (&self.file).write_all(content)?;
        if let Some(mode) = mode {
            unix::fchmod(&self.file, Mode::from_raw_mode(mode & 0o777)).map_err(os_error)?;
        }
        self.file.sync_all()?;
        Ok(())
    }
}

impl Drop for Stage<'_> {
    fn drop(&mut self) {
        let _ = unix::unlinkat(self.parent, &self.name, AtFlags::empty());
    }
}

fn digest(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest(Sha256::digest(bytes).into())
}

fn apply(base: &[u8], edits: &[ByteEdit]) -> Result<Vec<u8>, EditError> {
    if edits.is_empty() || edits.len() > MAX_EDITS {
        return Err(EditError::InvalidPatch);
    }
    let mut removed = 0;
    let mut inserted = 0usize;
    let mut end = 0;
    let mut previous_start = None;
    for edit in edits {
        if edit.start < end
            || edit.start > edit.end
            || edit.end > base.len()
            || previous_start == Some(edit.start)
        {
            return Err(EditError::InvalidPatch);
        }
        removed += edit.end - edit.start;
        inserted = inserted
            .checked_add(edit.replacement.len())
            .ok_or(EditError::TooLarge)?;
        end = edit.end;
        previous_start = Some(edit.start);
    }
    let length = (base.len() - removed)
        .checked_add(inserted)
        .ok_or(EditError::TooLarge)?;
    if length > MAX_FILE_BYTES {
        return Err(EditError::TooLarge);
    }
    let mut output = Vec::with_capacity(length);
    let mut cursor = 0;
    for edit in edits {
        output.extend_from_slice(&base[cursor..edit.start]);
        output.extend_from_slice(edit.replacement.as_bytes());
        cursor = edit.end;
    }
    output.extend_from_slice(&base[cursor..]);
    Ok(output)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteRequest {
    path: PathBuf,
    expected: ExpectedBase,
    content: String,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ExpectedBase {
    Absent,
    Existing { sha256: Sha256Digest },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchRequest {
    path: PathBuf,
    sha256: Sha256Digest,
    edits: Vec<ByteEdit>,
}

struct WriteTool(std::sync::Arc<ProjectRoot>);
struct PatchTool(std::sync::Arc<ProjectRoot>);

impl ToolHandler for WriteTool {
    type Request = WriteRequest;
    type Response = EditResult;

    fn invoke(
        &self,
        request: WriteRequest,
        context: ToolContext<'_>,
    ) -> Result<EditResult, ToolFailure> {
        let base = match request.expected {
            ExpectedBase::Absent => None,
            ExpectedBase::Existing { sha256 } => Some(sha256),
        };
        Ok(self.0.write_file(
            &request.path,
            base,
            request.content.as_bytes(),
            context.policy,
            context.subject,
        )?)
    }
}

impl ToolHandler for PatchTool {
    type Request = PatchRequest;
    type Response = EditResult;

    fn invoke(
        &self,
        request: PatchRequest,
        context: ToolContext<'_>,
    ) -> Result<EditResult, ToolFailure> {
        Ok(self.0.patch_file(
            &request.path,
            request.sha256,
            &request.edits,
            context.policy,
            context.subject,
        )?)
    }
}

pub fn register(
    registry: &mut ToolRegistry,
    root: std::sync::Arc<ProjectRoot>,
    build_digest: Sha256Digest,
) -> Result<(), ToolError> {
    registry.register(
        identity("write", build_digest),
        SchemaVersion::V1,
        WriteTool(root.clone()),
    )?;
    registry.register(
        identity("patch", build_digest),
        SchemaVersion::V1,
        PatchTool(root),
    )
}
