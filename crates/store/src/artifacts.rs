use std::{
    fmt::Write as _,
    fs::{File, Permissions},
    io::{self, Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use arma_domain::{ArtifactRef, Provenance, Sha256Digest};
use rusqlite::params;
use sha2::{Digest, Sha256};

use crate::{
    Store, StoreError,
    retention::ensure_retained,
    state::{check_private_dir, check_private_file, create_private_dir, io_error},
};

impl Store {
    /// List retained artifact observations in this state scope. Callers must
    /// still use `read_artifact` before exposing bytes.
    pub fn list_artifact_metadata(&self) -> Result<Vec<ArtifactRef>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT digest, byte_length, media_type, provenance_json FROM artifact_metadata
             ORDER BY digest, media_type, provenance_json",
        )?;
        let mut rows = statement.query([])?;
        let mut artifacts = Vec::new();
        while let Some(row) = rows.next()? {
            let digest: Vec<u8> = row.get(0)?;
            let digest: [u8; 32] = digest
                .try_into()
                .map_err(|_| StoreError::InvalidEventField("artifact_digest"))?;
            let provenance_json: String = row.get(3)?;
            artifacts.push(ArtifactRef {
                digest: Sha256Digest(digest),
                byte_length: u64::from_be_bytes(row.get(1)?),
                media_type: row.get(2)?,
                provenance: serde_json::from_str(&provenance_json)
                    .map_err(StoreError::ArtifactProvenance)?,
            });
        }
        Ok(artifacts)
    }

    /// Store already-sanitized bytes and record their media type and provenance.
    /// Identical content shares one object within this state scope. Repeating the
    /// same observation is idempotent, and distinct observations are retained.
    pub fn put_artifact(
        &mut self,
        mut reader: impl Read,
        media_type: impl Into<String>,
        provenance: Provenance,
    ) -> Result<ArtifactRef, StoreError> {
        let directory = self.directory.join("artifacts");
        create_private_dir(&directory)?;
        let mut staged = tempfile::Builder::new()
            .prefix(".staged-")
            .permissions(Permissions::from_mode(0o600))
            .tempfile_in(&directory)
            .map_err(|error| io_error(&directory, error))?;
        let (digest, byte_length) = copy_with_digest(&mut reader, staged.as_file_mut())
            .map_err(|error| io_error(staged.path(), error))?;
        let artifact = ArtifactRef {
            digest,
            byte_length,
            media_type: media_type.into(),
            provenance,
        };
        let provenance_json =
            serde_json::to_string(&artifact.provenance).map_err(StoreError::ArtifactProvenance)?;
        let path = object_path(&directory, digest);

        // Serialize publication across connections to this scope. A crash
        // before the metadata commit can leave a staged file or a complete
        // object. A retry verifies and reuses an already published object.
        let transaction = crate::locking::begin_write(&mut self.connection)?;
        ensure_retained(&transaction, digest)?;
        match check_private_file(&path, false) {
            Ok(()) => verify_object(&path, &artifact, &mut io::sink())?,
            Err(StoreError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                staged
                    .as_file()
                    .sync_all()
                    .map_err(|error| io_error(staged.path(), error))?;
                staged
                    .persist(&path)
                    .map_err(|error| io_error(&path, error.error))?;
            }
            Err(error) => return Err(error),
        }
        sync_directory(&directory)?;
        sync_directory(&self.directory)?;
        transaction.execute(
            "INSERT INTO artifact_metadata (digest, byte_length, media_type, provenance_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (digest, media_type, provenance_json) DO NOTHING",
            params![
                digest.0,
                byte_length.to_be_bytes(),
                artifact.media_type,
                provenance_json,
            ],
        )?;
        transaction.commit()?;
        Ok(artifact)
    }

    /// Read an object in this state scope and return bytes only after verifying
    /// the digest and byte length in the reference.
    pub fn read_artifact(&self, artifact: &ArtifactRef) -> Result<Vec<u8>, StoreError> {
        ensure_retained(&self.connection, artifact.digest)?;
        let mut bytes = Vec::new();
        read_scoped_artifact(&self.directory, artifact, &mut bytes)?;
        Ok(bytes)
    }

    /// List the committed observations for a digest. Use `read_artifact` to
    /// check whether the referenced bytes are present and intact.
    pub fn artifact_metadata(&self, digest: Sha256Digest) -> Result<Vec<ArtifactRef>, StoreError> {
        ensure_retained(&self.connection, digest)?;
        let mut statement = self.connection.prepare(
            "SELECT byte_length, media_type, provenance_json FROM artifact_metadata
             WHERE digest = ?1 ORDER BY media_type, provenance_json",
        )?;
        let mut rows = statement.query([digest.0])?;
        let mut artifacts = Vec::new();
        while let Some(row) = rows.next()? {
            let provenance_json: String = row.get(2)?;
            artifacts.push(ArtifactRef {
                digest,
                byte_length: u64::from_be_bytes(row.get(0)?),
                media_type: row.get(1)?,
                provenance: serde_json::from_str(&provenance_json)
                    .map_err(StoreError::ArtifactProvenance)?,
            });
        }
        Ok(artifacts)
    }
}

pub(crate) fn read_scoped_artifact(
    scope: &Path,
    artifact: &ArtifactRef,
    output: &mut impl Write,
) -> Result<PathBuf, StoreError> {
    let directory = scope.join("artifacts");
    check_private_dir(&directory)?;
    let path = object_path(&directory, artifact.digest);
    check_private_file(&path, false)?;
    verify_object(&path, artifact, output)?;
    Ok(path)
}

pub(crate) fn object_path(directory: &Path, digest: Sha256Digest) -> PathBuf {
    directory.join(digest_hex(digest))
}

pub(crate) fn digest_hex(digest: Sha256Digest) -> String {
    let mut name = String::with_capacity(64);
    for byte in digest.0 {
        write!(name, "{byte:02x}").expect("writing to a String cannot fail");
    }
    name
}

pub(crate) fn sync_directory(directory: &Path) -> Result<(), StoreError> {
    File::open(directory)
        .and_then(|file| file.sync_all())
        .map_err(|error| io_error(directory, error))
}

fn verify_object(
    path: &Path,
    artifact: &ArtifactRef,
    output: &mut impl Write,
) -> Result<(), StoreError> {
    let file = File::open(path).map_err(|error| io_error(path, error))?;
    let metadata = file.metadata().map_err(|error| io_error(path, error))?;
    if metadata.len() != artifact.byte_length {
        return Err(StoreError::ArtifactIntegrity(path.to_owned()));
    }
    // Allow a byte beyond the expected length to detect growth after the
    // metadata check without buffering an arbitrarily larger file.
    let (digest, byte_length) = copy_with_digest(
        &mut file.take(artifact.byte_length.saturating_add(1)),
        output,
    )
    .map_err(|error| io_error(path, error))?;
    if digest != artifact.digest || byte_length != artifact.byte_length {
        return Err(StoreError::ArtifactIntegrity(path.to_owned()));
    }
    Ok(())
}

pub(crate) fn copy_with_digest(
    reader: &mut impl Read,
    writer: &mut impl Write,
) -> io::Result<(Sha256Digest, u64)> {
    let mut hasher = Sha256::new();
    let mut length = 0_u64;
    let mut buffer = [0; 16 * 1024];
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        let bytes = &buffer[..read];
        writer.write_all(bytes)?;
        hasher.update(bytes);
        length += read as u64;
    }
    Ok((Sha256Digest(hasher.finalize().into()), length))
}
