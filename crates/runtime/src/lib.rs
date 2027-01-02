//! Tool permissions, subprocess supervision, and worktree isolation.

pub mod credentials;
pub mod git;
pub mod mcp;
pub mod paths;
pub mod permissions;
pub mod project_tools;
pub mod sandbox;
pub mod shell_tool;
pub mod subprocess;
pub mod tools;

/// Failure returned by [`open_regular_file_no_symlink`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafeOpenError {
    NotFound,
    Symlink,
    NotRegularFile,
    Io,
}

/// Atomically open a regular file without following symlinks and without
/// blocking on FIFOs (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`), then
/// verify the opened descriptor via a single `fstat` (eliminating lstat/open
/// TOCTOU races).
pub fn open_regular_file_no_symlink(
    path: &std::path::Path,
) -> Result<std::fs::File, SafeOpenError> {
    use rustix::{
        fs::{self as unix, FileType, Mode, OFlags},
        io::Errno,
    };

    let fd = unix::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| match err {
        Errno::NOENT => SafeOpenError::NotFound,
        Errno::LOOP => SafeOpenError::Symlink,
        _ => SafeOpenError::Io,
    })?;
    let stat = unix::fstat(&fd).map_err(|_| SafeOpenError::Io)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(SafeOpenError::NotRegularFile);
    }
    Ok(std::fs::File::from(fd))
}
