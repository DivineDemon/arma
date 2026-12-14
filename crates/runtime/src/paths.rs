//! Project-relative file access on Linux and macOS.
//!
//! The control plane selects the project directory and supplies current grants
//! and lease state. The workspace owner must serialize namespace mutations
//! by other actors. Process containment and atomic replacement are separate
//! runtime boundaries.

use std::{
    ffi::OsStr,
    fs::{self, File},
    io,
    os::fd::OwnedFd,
    path::{Component, Path, PathBuf},
};

use arma_domain::ProjectId;
use rustix::{
    fs::{self as unix, AtFlags, FileType, Mode, OFlags, Stat},
    io::Errno,
};
use thiserror::Error;

use crate::permissions::{Denial, Effect, PermissionPolicy, Subject};

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

#[derive(Debug, Error)]
pub enum PathError {
    #[error("expected a nonempty project-relative path without traversal")]
    InvalidPath,
    #[error("no Git working tree found")]
    NoProject,
    #[error("path crosses a Git repository boundary")]
    RepositoryBoundary,
    #[error("path is protected")]
    Excluded,
    #[error("path is a symlink, mount crossing, or alias outside its expected location")]
    Unconfined,
    #[error("target must be a singly linked regular file")]
    InvalidFile,
    #[error("project root has moved or been replaced")]
    RootChanged,
    #[error("this host cannot enforce confined path resolution")]
    Unsupported,
    #[error(transparent)]
    Permission(#[from] Denial),
    #[error("project file operation failed: {0}")]
    Io(#[from] io::Error),
}

pub mod edits;

pub struct ProjectRoot {
    project_id: ProjectId,
    path: PathBuf,
    directory: OwnedFd,
    excluded: Vec<PathBuf>,
    worker: Option<WorkerEnvironment>,
}

struct WorkerEnvironment {
    owner: Subject,
    home: PathBuf,
    temporary: PathBuf,
}

impl ProjectRoot {
    /// Find the nearest working-tree root from a trusted starting directory.
    /// Custom exclusions are anchored to that root and cover descendants.
    pub fn discover(
        project_id: ProjectId,
        start: &Path,
        excluded: Vec<PathBuf>,
    ) -> Result<Self, PathError> {
        let excluded = excluded
            .iter()
            .map(|path| relative(path))
            .collect::<Result<_, _>>()?;
        let start = fs::canonicalize(start)?;
        for path in start.ancestors() {
            let directory = platform::open_directory(path)?;
            if is_bare(&directory)? {
                return Err(PathError::RepositoryBoundary);
            }
            if let Some(marker) = entry(&directory, OsStr::new(".git"))? {
                if !matches!(
                    file_type(&marker),
                    FileType::Directory | FileType::RegularFile
                ) {
                    return Err(PathError::RepositoryBoundary);
                }
                platform::verify_support(&directory)?;
                let path = platform::descriptor_path(&directory)?;
                return Ok(Self {
                    project_id,
                    path,
                    directory,
                    excluded,
                    worker: None,
                });
            }
        }
        Err(PathError::NoProject)
    }

    pub(crate) fn worker_checkout(
        &self,
        checkout: &Path,
        owner: Subject,
        home: PathBuf,
        temporary: PathBuf,
    ) -> Result<Self, PathError> {
        self.check_subject_root(owner)?;
        let mut root = Self::discover(self.project_id, checkout, self.excluded.clone())?;
        if root.path != checkout {
            return Err(PathError::RepositoryBoundary);
        }
        root.worker = Some(WorkerEnvironment {
            owner,
            home,
            temporary,
        });
        Ok(root)
    }

    pub(crate) fn worker_environment(&self) -> Option<[(&'static str, &OsStr); 2]> {
        let worker = self.worker.as_ref()?;
        Some([
            ("HOME", worker.home.as_os_str()),
            ("TMPDIR", worker.temporary.as_os_str()),
        ])
    }

    fn check_subject(&self, subject: Subject) -> Result<(), PathError> {
        if subject.project_id != self.project_id
            || self
                .worker
                .as_ref()
                .is_some_and(|worker| worker.owner != subject)
        {
            return Err(Denial::SubjectMismatch.into());
        }
        Ok(())
    }

    pub(crate) fn check_subject_root(&self, subject: Subject) -> Result<(), PathError> {
        self.check_subject(subject)?;
        self.verify_root()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Create missing project-relative directories using checked parent handles.
    pub fn create_directories(
        &self,
        path: &Path,
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<(), PathError> {
        let mut prefix = PathBuf::new();
        for component in relative(path)?.components() {
            prefix.push(component);
            self.authorize(&prefix, policy, subject, |path| Effect::Write(path))?;
            let parent = self.check_parents(&prefix)?;
            let name = file_name(&prefix)?;
            if entry(&parent, name)?.is_none() {
                match unix::mkdirat(&parent, name, Mode::RWXU) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(error) => return Err(os_error(error)),
                }
            }
            self.check_directory_path(&prefix)?;
        }
        Ok(())
    }

    pub(crate) fn read_directory(
        &self,
        path: &Path,
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<unix::Dir, PathError> {
        if !path.as_os_str().is_empty() {
            let path = relative(path)?;
            self.authorize(&path, policy, subject, |path| Effect::Read(path))?;
            let directory = self.check_directory_path(&path)?;
            return unix::Dir::new(directory).map_err(os_error);
        }
        self.authorize(path, policy, subject, |path| Effect::Read(path))?;
        self.verify_root()?;
        unix::Dir::read_from(&self.directory).map_err(os_error)
    }

    pub(crate) fn read_ignore(
        &self,
        directory: &Path,
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<Option<File>, PathError> {
        self.check_subject(subject)?;
        let parent = self.check_directory_path(directory)?;
        match entry(&parent, OsStr::new(".gitignore"))? {
            None => Ok(None),
            Some(marker) if file_type(&marker) == FileType::Symlink => Ok(None),
            Some(_) => self
                .open_read(&directory.join(".gitignore"), policy, subject)
                .map(Some),
        }
    }

    /// Open an authorized regular file for reading without following links.
    pub fn open_read(
        &self,
        path: &Path,
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<File, PathError> {
        let path = relative(path)?;
        self.authorize(&path, policy, subject, |path| Effect::Read(path))?;
        let parent = self.check_parents(&path)?;
        let name = file_name(&path)?;
        let expected =
            entry(&parent, name)?.ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        regular(&expected)?;

        let fd = platform::open_confined(
            &self.directory,
            &path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY,
            Mode::empty(),
        )?;
        let actual = unix::fstat(&fd).map_err(os_error)?;
        regular(&actual)?;
        if !same_file(&expected, &actual) {
            return Err(PathError::Unconfined);
        }
        self.check_location(&fd, &path)?;
        self.verify_root()?;
        Ok(File::from(fd))
    }

    /// Create a private, empty file exclusively. Content writes and atomic
    /// replacement use the same confinement checks at their effect boundary.
    pub fn create_empty_file(
        &self,
        path: &Path,
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<(), PathError> {
        let path = relative(path)?;
        self.authorize(&path, policy, subject, |path| Effect::Write(path))?;
        let parent = self.check_parents(&path)?;
        if let Some(target) = entry(&parent, file_name(&path)?)? {
            regular(&target)?;
            return Err(io::Error::from(io::ErrorKind::AlreadyExists).into());
        }
        if let Some(parent_path) = path.parent().filter(|path| !path.as_os_str().is_empty()) {
            self.check_location(&parent, parent_path)?;
        }
        self.verify_root()?;
        let _file = platform::open_confined(
            &self.directory,
            &path,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?;
        Ok(())
    }

    fn authorize(
        &self,
        path: &Path,
        policy: &PermissionPolicy,
        subject: Subject,
        effect: for<'a> fn(&'a Path) -> Effect<'a>,
    ) -> Result<(), PathError> {
        self.check_subject(subject)?;
        self.check_exclusions(path)?;
        policy.authorize(subject, &[effect(&self.path.join(path))])?;
        Ok(())
    }

    fn verify_root(&self) -> Result<(), PathError> {
        let current = platform::open_directory(&self.path).map_err(|_| PathError::RootChanged)?;
        if !same_file(
            &unix::fstat(&current).map_err(os_error)?,
            &unix::fstat(&self.directory).map_err(os_error)?,
        ) {
            return Err(PathError::RootChanged);
        }
        Ok(())
    }

    fn check_parents(&self, path: &Path) -> Result<OwnedFd, PathError> {
        self.check_directory_path(path.parent().ok_or(PathError::InvalidPath)?)
    }

    fn check_directory_path(&self, parent: &Path) -> Result<OwnedFd, PathError> {
        self.verify_root()?;
        let mut directory = self.directory.try_clone()?;
        let mut prefix = PathBuf::new();
        for component in parent.components() {
            prefix.push(component);
            directory =
                platform::open_confined(&self.directory, &prefix, DIRECTORY, Mode::empty())?;
            self.check_location(&directory, &prefix)?;
            if entry(&directory, OsStr::new(".git"))?.is_some() || is_bare(&directory)? {
                return Err(PathError::RepositoryBoundary);
            }
        }
        Ok(directory)
    }

    fn check_location(&self, fd: &OwnedFd, expected: &Path) -> Result<(), PathError> {
        let actual = platform::descriptor_path(fd)?;
        let relative = actual
            .strip_prefix(&self.path)
            .map_err(|_| PathError::Unconfined)?;
        self.check_exclusions(relative)?;
        let root = unix::fstat(&self.directory).map_err(os_error)?;
        let target = unix::fstat(fd).map_err(os_error)?;
        if relative != expected || target.st_dev != root.st_dev {
            return Err(PathError::Unconfined);
        }
        Ok(())
    }

    pub(crate) fn check_result_path(&self, path: &Path) -> Result<(), PathError> {
        let normalized = relative(path)?;
        if normalized.as_os_str() != path.as_os_str() {
            return Err(PathError::InvalidPath);
        }
        self.check_exclusions(&normalized)
    }

    fn check_exclusions(&self, path: &Path) -> Result<(), PathError> {
        if path
            .components()
            .any(|part| protected_name(part.as_os_str()))
            || self.excluded.iter().any(|prefix| path.starts_with(prefix))
        {
            return Err(PathError::Excluded);
        }
        Ok(())
    }
}

pub(crate) fn relative(path: &Path) -> Result<PathBuf, PathError> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(name) if !name.as_encoded_bytes().contains(&0) => {
                normalized.push(name)
            }
            Component::CurDir => {}
            _ => return Err(PathError::InvalidPath),
        }
    }
    if normalized.as_os_str().is_empty() {
        return Err(PathError::InvalidPath);
    }
    Ok(normalized)
}

fn file_name(path: &Path) -> Result<&OsStr, PathError> {
    path.file_name().ok_or(PathError::InvalidPath)
}

fn protected_name(name: &OsStr) -> bool {
    let name = name.as_encoded_bytes().to_ascii_lowercase();
    let name = name.as_slice();
    if name.starts_with(edits::STAGE_PREFIX.as_bytes()) {
        return true;
    }
    matches!(
        name,
        b".git"
            | b".arma"
            | b".ssh"
            | b".aws"
            | b".gnupg"
            | b".kube"
            | b".env"
            | b".netrc"
            | b".git-credentials"
    ) || (name.starts_with(b".env.") && name != b".env.example")
        || [
            b".local.toml".as_slice(),
            b".sqlite",
            b".sqlite3",
            b".db",
            b".pem",
            b".key",
            b".p12",
            b".pfx",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
        || [b"-wal".as_slice(), b"-shm", b"-journal"]
            .iter()
            .any(|suffix| {
                name.strip_suffix(*suffix).is_some_and(|stem| {
                    stem.ends_with(b".sqlite")
                        || stem.ends_with(b".sqlite3")
                        || stem.ends_with(b".db")
                })
            })
}

fn is_bare(directory: &OwnedFd) -> Result<bool, PathError> {
    Ok(entry(directory, OsStr::new("HEAD"))?.is_some()
        && entry(directory, OsStr::new("objects"))?
            .is_some_and(|stat| file_type(&stat) == FileType::Directory))
}

fn entry(directory: &OwnedFd, name: &OsStr) -> Result<Option<Stat>, PathError> {
    match unix::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(Errno::NOENT) => Ok(None),
        Err(error) => Err(os_error(error)),
    }
}

fn file_type(stat: &Stat) -> FileType {
    FileType::from_raw_mode(stat.st_mode)
}

fn regular(stat: &Stat) -> Result<(), PathError> {
    match file_type(stat) {
        FileType::Symlink => Err(PathError::Unconfined),
        FileType::RegularFile if stat.st_nlink == 1 => Ok(()),
        _ => Err(PathError::InvalidFile),
    }
}

fn same_file(left: &Stat, right: &Stat) -> bool {
    left.st_ino == right.st_ino && left.st_dev == right.st_dev
}

fn os_error(error: Errno) -> PathError {
    match error {
        Errno::LOOP | Errno::XDEV => PathError::Unconfined,
        Errno::NOSYS | Errno::NOTSUP => PathError::Unsupported,
        _ => io::Error::from(error).into(),
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::os::fd::AsRawFd;

    use super::*;
    use rustix::fs::ResolveFlags;

    pub(super) fn open_directory(path: &Path) -> Result<OwnedFd, PathError> {
        unix::openat2(
            unix::CWD,
            path,
            DIRECTORY,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
        .map_err(os_error)
    }

    pub(super) fn open_confined(
        directory: &OwnedFd,
        path: &Path,
        flags: OFlags,
        mode: Mode,
    ) -> Result<OwnedFd, PathError> {
        unix::openat2(
            directory,
            path,
            flags,
            mode,
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )
        .map_err(os_error)
    }

    pub(super) fn verify_support(directory: &OwnedFd) -> Result<(), PathError> {
        open_confined(directory, Path::new("."), DIRECTORY, Mode::empty())?;
        Ok(())
    }

    pub(super) fn descriptor_path(fd: &OwnedFd) -> Result<PathBuf, PathError> {
        fs::read_link(Path::new("/proc/self/fd").join(fd.as_raw_fd().to_string()))
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn kernel_open_rechecks_intermediate_links_after_preflight() {
        let fixture = tempfile::tempdir().unwrap();
        let repo = fixture.path().join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir(repo.join("src")).unwrap();
        fs::create_dir(repo.join("other")).unwrap();
        let root = ProjectRoot::discover(ProjectId::generate(), &repo, vec![]).unwrap();
        let target = Path::new("src/new");
        let _parent = root.check_parents(target).unwrap();
        fs::rename(repo.join("src"), fixture.path().join("old-src")).unwrap();
        symlink("other", repo.join("src")).unwrap();

        assert!(matches!(
            platform::open_confined(
                &root.directory,
                target,
                OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            ),
            Err(PathError::Unconfined)
        ));
        assert!(!repo.join("other/new").exists());
        assert!(!fixture.path().join("old-src/new").exists());
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::os::unix::ffi::OsStrExt;

    use super::*;

    // Darwin sys/fcntl.h and sys/errno.h. The behavior probe protects hosts
    // whose kernel silently ignores the newer open flags.
    const NOFOLLOW_ANY: OFlags = OFlags::from_bits_retain(0x2000_0000);
    const RESOLVE_BENEATH: OFlags = OFlags::from_bits_retain(0x1000);
    const ENOTCAPABLE: Errno = Errno::from_raw_os_error(107);

    pub(super) fn open_directory(path: &Path) -> Result<OwnedFd, PathError> {
        unix::open(path, DIRECTORY | NOFOLLOW_ANY, Mode::empty()).map_err(os_error)
    }

    pub(super) fn open_confined(
        directory: &OwnedFd,
        path: &Path,
        flags: OFlags,
        mode: Mode,
    ) -> Result<OwnedFd, PathError> {
        unix::openat(
            directory,
            path,
            flags | NOFOLLOW_ANY | RESOLVE_BENEATH,
            mode,
        )
        .map_err(|error| {
            if error == ENOTCAPABLE {
                PathError::Unconfined
            } else {
                os_error(error)
            }
        })
    }

    pub(super) fn verify_support(directory: &OwnedFd) -> Result<(), PathError> {
        if matches!(
            unix::openat(directory, "..", DIRECTORY | RESOLVE_BENEATH, Mode::empty()),
            Err(ENOTCAPABLE)
        ) {
            Ok(())
        } else {
            Err(PathError::Unsupported)
        }
    }

    pub(super) fn descriptor_path(fd: &OwnedFd) -> Result<PathBuf, PathError> {
        let path = unix::getpath(fd).map_err(os_error)?;
        Ok(PathBuf::from(OsStr::from_bytes(path.as_bytes())))
    }
}
