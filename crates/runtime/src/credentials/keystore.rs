use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

#[cfg(target_os = "linux")]
use std::{
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use arma_domain::Secret;
use chacha20::{
    ChaCha20Rng,
    rand_core::{Rng, SeedableRng},
};
use sha2::{Digest, Sha256};
#[cfg(target_os = "linux")]
use zeroize::Zeroizing;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{
    CredentialError, CredentialReference, CredentialStore, KeyringFailure, MAX_SECRET_BYTES,
    validate_secret,
};

const ENVELOPE_MAGIC: &[u8; 8] = b"ARMAKS01";
const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 32;
const MASTER_KEY_BYTES: usize = 32;
const MASTER_KEY_FILE: &str = ".master.key";
const HMAC_BLOCK_BYTES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeystoreFailure {
    #[error("no matching entry in encrypted keystore")]
    NotFound,
    #[error("encrypted keystore rejected insecure filesystem permissions or symlink: {reason}")]
    InsecurePermissions { reason: &'static str },
    #[error("encrypted keystore entry failed authentication or envelope integrity verification")]
    IntegrityFailure,
    #[error("OS CSPRNG entropy source is unavailable")]
    EntropyUnavailable,
    #[error("encrypted keystore {operation} failed: {kind:?}")]
    Io {
        operation: &'static str,
        kind: std::io::ErrorKind,
    },
}

struct MasterKey([u8; MASTER_KEY_BYTES]);

impl Zeroize for MasterKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for MasterKey {}

/// Authenticated encrypted-file credential store (`ChaCha20` + `HMAC-SHA256`
/// Encrypt-then-MAC with domain-separated subkeys, 192-bit random nonces,
/// per-reference AAD binding, `0o700`/`0o600` owner-only permission checks,
/// symlink rejection, and zero cached plaintext).
pub struct EncryptedFileKeystore {
    dir: PathBuf,
    explicit_key: Option<MasterKey>,
}

impl EncryptedFileKeystore {
    /// Open or initialize an encrypted keystore directory with `0o700`
    /// owner-only permissions and an owner-only `0o600` master key file.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, CredentialError> {
        let dir = dir.into();
        ensure_secure_directory(&dir, true)?;
        let _ = load_or_create_master_key(&dir)?;
        Ok(Self {
            dir,
            explicit_key: None,
        })
    }

    /// Open an encrypted keystore directory using a caller-supplied 256-bit
    /// master key (wrapped in [`ZeroizeOnDrop`]).
    pub fn with_master_key(
        dir: impl Into<PathBuf>,
        master_key: [u8; MASTER_KEY_BYTES],
    ) -> Result<Self, CredentialError> {
        let dir = dir.into();
        ensure_secure_directory(&dir, true)?;
        Ok(Self {
            dir,
            explicit_key: Some(MasterKey(master_key)),
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn open_default() -> Result<Self, CredentialError> {
        let dir = default_keystore_dir().ok_or(CredentialError::Keystore(KeystoreFailure::Io {
            operation: "resolve_default_dir",
            kind: std::io::ErrorKind::NotFound,
        }))?;
        Self::open(dir)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn open_default_existing() -> Result<Option<Self>, CredentialError> {
        let Some(dir) = default_keystore_dir() else {
            return Ok(None);
        };
        match fs::symlink_metadata(&dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CredentialError::Keystore(
                        KeystoreFailure::InsecurePermissions {
                            reason: "keystore directory must not be a symlink",
                        },
                    ));
                }
                ensure_secure_directory(&dir, false)?;
                Ok(Some(Self {
                    dir,
                    explicit_key: None,
                }))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(io_failure("stat_keystore_dir", err)),
        }
    }

    pub fn directory(&self) -> &Path {
        &self.dir
    }

    pub fn store(
        &self,
        reference: CredentialReference,
        secret: &Secret,
    ) -> Result<(), CredentialError> {
        validate_secret(secret)?;
        ensure_secure_directory(&self.dir, false)?;
        let master = self.resolve_master_key(true)?;
        let aad = reference_aad(reference);
        let envelope = seal_envelope(&master.0, aad.as_bytes(), secret.expose().as_bytes())?;

        let target = self.entry_path(reference);
        if let Ok(meta) = fs::symlink_metadata(&target)
            && meta.file_type().is_symlink()
        {
            return Err(CredentialError::Keystore(
                KeystoreFailure::InsecurePermissions {
                    reason: "credential entry must not be a symlink",
                },
            ));
        }

        let tmp_name = format!(".tmp-{}.enc", uuid::Uuid::new_v4());
        let tmp_path = self.dir.join(tmp_name);
        let write_result = (|| -> Result<(), CredentialError> {
            let mut file = open_private_new_file(&tmp_path, "create_temp_entry")?;
            verify_private_file_metadata(&file, "temp entry")?;
            file.write_all(&envelope)
                .map_err(|e| io_failure("write_temp_entry", e))?;
            file.sync_all()
                .map_err(|e| io_failure("sync_temp_entry", e))?;
            fs::rename(&tmp_path, &target).map_err(|e| io_failure("commit_entry", e))?;
            sync_directory(&self.dir)?;
            Ok(())
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_result
    }

    pub fn forget(&self, reference: CredentialReference) -> Result<(), CredentialError> {
        ensure_secure_directory(&self.dir, false)?;
        let target = self.entry_path(reference);
        match fs::symlink_metadata(&target) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CredentialError::Keystore(
                        KeystoreFailure::InsecurePermissions {
                            reason: "credential entry must not be a symlink",
                        },
                    ));
                }
                fs::remove_file(&target).map_err(|e| io_failure("remove_entry", e))?;
                sync_directory(&self.dir)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(io_failure("stat_entry", err)),
        }
    }

    fn resolve_master_key(&self, create_if_missing: bool) -> Result<MasterKey, CredentialError> {
        if let Some(explicit) = &self.explicit_key {
            return Ok(MasterKey(explicit.0));
        }
        if let Some(key_file) = std::env::var_os("ARMA_KEYSTORE_KEY_FILE") {
            return read_master_key_file(Path::new(&key_file));
        }
        if create_if_missing {
            load_or_create_master_key(&self.dir)
        } else {
            let path = self.dir.join(MASTER_KEY_FILE);
            match fs::symlink_metadata(&path) {
                Ok(_) => read_master_key_file(&path),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    Err(CredentialError::Keystore(KeystoreFailure::NotFound))
                }
                Err(err) => Err(io_failure("stat_master_key", err)),
            }
        }
    }

    fn entry_path(&self, reference: CredentialReference) -> PathBuf {
        let aad = reference_aad(reference);
        let digest = Sha256::digest(aad.as_bytes());
        let mut hex = String::with_capacity(68);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        hex.push_str(".enc");
        self.dir.join(hex)
    }
}

impl CredentialStore for EncryptedFileKeystore {
    fn load(&self, reference: CredentialReference) -> Result<Secret, CredentialError> {
        ensure_secure_directory(&self.dir, false)?;
        let target = self.entry_path(reference);
        let file = match open_private_existing_file(&target, "open_entry") {
            Ok(file) => file,
            Err(CredentialError::Keystore(KeystoreFailure::Io {
                kind: std::io::ErrorKind::NotFound,
                ..
            })) => return Err(CredentialError::Keystore(KeystoreFailure::NotFound)),
            Err(err) => return Err(err),
        };
        verify_private_file_metadata(&file, "credential entry")?;
        let master = self.resolve_master_key(false)?;

        let max_envelope = 8 + NONCE_BYTES + 4 + MAX_SECRET_BYTES + TAG_BYTES;
        let mut envelope = Vec::new();
        file.take((max_envelope + 1) as u64)
            .read_to_end(&mut envelope)
            .map_err(|e| io_failure("read_entry", e))?;
        if envelope.len() > max_envelope {
            return Err(CredentialError::Keystore(KeystoreFailure::IntegrityFailure));
        }

        let aad = reference_aad(reference);
        let mut plaintext = open_envelope(&master.0, aad.as_bytes(), &envelope)?;
        let utf8 = String::from_utf8(std::mem::take(&mut plaintext)).map_err(|err| {
            let mut bad = err.into_bytes();
            bad.zeroize();
            CredentialError::InvalidValue
        });
        plaintext.zeroize();
        let value = utf8?;
        let secret = Secret::from_value(value).map_err(|_| CredentialError::InvalidValue)?;
        validate_secret(&secret)?;
        Ok(secret)
    }
}

/// Composable credential store that consults a primary backend (such as
/// [`super::OsKeyring`]) and transparently falls back to a secondary backend
/// (such as [`EncryptedFileKeystore`]) when the primary backend is unavailable
/// in headless environments or lacks the requested entry, while failing closed
/// on any integrity, encoding, or permission violation.
pub struct FallbackCredentialStore<P, F> {
    primary: P,
    fallback: F,
}

impl<P, F> FallbackCredentialStore<P, F> {
    pub fn new(primary: P, fallback: F) -> Self {
        Self { primary, fallback }
    }

    pub fn primary(&self) -> &P {
        &self.primary
    }

    pub fn fallback(&self) -> &F {
        &self.fallback
    }
}

impl<P, F> CredentialStore for FallbackCredentialStore<P, F>
where
    P: CredentialStore,
    F: CredentialStore,
{
    fn load(&self, reference: CredentialReference) -> Result<Secret, CredentialError> {
        match self.primary.load(reference) {
            Ok(secret) => Ok(secret),
            Err(primary_err) if allows_headless_fallback(&primary_err) => {
                match self.fallback.load(reference) {
                    Ok(secret) => Ok(secret),
                    Err(CredentialError::Keystore(KeystoreFailure::NotFound))
                    | Err(CredentialError::Keyring(KeyringFailure::NotFound)) => Err(primary_err),
                    Err(fallback_err) => Err(fallback_err),
                }
            }
            Err(fatal_err) => Err(fatal_err),
        }
    }
}

pub(crate) fn allows_headless_fallback(err: &CredentialError) -> bool {
    matches!(
        err,
        CredentialError::Unavailable
            | CredentialError::Keyring(
                KeyringFailure::NotFound
                    | KeyringFailure::NoStorageAccess { .. }
                    | KeyringFailure::PlatformFailure { .. }
            )
    )
}

#[cfg(target_os = "linux")]
pub(crate) struct SecretServiceCli;

#[cfg(target_os = "linux")]
impl SecretServiceCli {
    const SECRET_TOOL_PATH: &'static str = "/usr/bin/secret-tool";

    pub(crate) fn is_available() -> bool {
        std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty())
            && Path::new(Self::SECRET_TOOL_PATH).is_file()
    }

    pub(crate) fn store(
        reference: CredentialReference,
        secret: &Secret,
    ) -> Result<(), CredentialError> {
        if !Self::is_available() {
            return Err(CredentialError::Keyring(KeyringFailure::NoStorageAccess {
                detail: "D-Bus Secret Service session bus unavailable".into(),
            }));
        }
        let account = reference_aad(reference);
        let mut child = Command::new(Self::SECRET_TOOL_PATH);
        child.env_clear();
        for key in ["DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "PATH"] {
            if let Some(val) = std::env::var_os(key) {
                child.env(key, val);
            }
        }
        child
            .args([
                "store",
                "--label=Arma Credential",
                "service",
                "dev.arma.credentials",
                "account",
                &account,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut proc_child = child.spawn().map_err(|e| {
            CredentialError::Keyring(KeyringFailure::PlatformFailure {
                detail: format!("secret-tool spawn failed: {:?}", e.kind()),
            })
        })?;
        if let Some(mut stdin) = proc_child.stdin.take() {
            use base64::{Engine as _, engine::general_purpose::STANDARD};
            let encoded = Zeroizing::new(format!(
                "arma-b64:{}",
                STANDARD.encode(secret.expose().as_bytes())
            ));
            let write_result = stdin.write_all(encoded.as_bytes());
            drop(stdin);
            if let Err(e) = write_result {
                let _ = proc_child.kill();
                let _ = proc_child.wait();
                return Err(CredentialError::Keyring(KeyringFailure::PlatformFailure {
                    detail: format!("secret-tool stdin failed: {:?}", e.kind()),
                }));
            }
        }
        let status = wait_with_deadline(&mut proc_child, Duration::from_secs(3))?;
        if status.success() {
            Ok(())
        } else {
            Err(CredentialError::Keyring(KeyringFailure::PlatformFailure {
                detail: format!("secret-tool exited with code {:?}", status.code()),
            }))
        }
    }

    pub(crate) fn load(reference: CredentialReference) -> Result<Secret, CredentialError> {
        if !Self::is_available() {
            return Err(CredentialError::Keyring(KeyringFailure::NoStorageAccess {
                detail: "D-Bus Secret Service session bus unavailable".into(),
            }));
        }
        let account = reference_aad(reference);
        let mut cmd = Command::new(Self::SECRET_TOOL_PATH);
        cmd.env_clear();
        for key in ["DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "PATH"] {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        cmd.current_dir("/")
            .args([
                "lookup",
                "service",
                "dev.arma.credentials",
                "account",
                &account,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd.spawn().map_err(|e| {
            CredentialError::Keyring(KeyringFailure::PlatformFailure {
                detail: format!("secret-tool spawn failed: {:?}", e.kind()),
            })
        })?;
        let stdout_pipe = child.stdout.take();
        let reader_handle = thread::spawn(move || -> Result<Zeroizing<Vec<u8>>, std::io::Error> {
            let mut raw = Zeroizing::new(Vec::new());
            if let Some(pipe) = stdout_pipe {
                pipe.take((MAX_SECRET_BYTES + 16) as u64)
                    .read_to_end(&mut raw)?;
            }
            Ok(raw)
        });
        let status = wait_with_deadline(&mut child, Duration::from_secs(3))?;
        let mut raw = reader_handle
            .join()
            .map_err(|_| {
                CredentialError::Keyring(KeyringFailure::PlatformFailure {
                    detail: "secret-tool reader thread panicked".into(),
                })
            })?
            .map_err(|e| {
                CredentialError::Keyring(KeyringFailure::PlatformFailure {
                    detail: format!("secret-tool stdout read failed: {:?}", e.kind()),
                })
            })?;
        if !status.success() || raw.is_empty() {
            return Err(CredentialError::Keyring(KeyringFailure::NotFound));
        }
        if raw.ends_with(b"\n") {
            raw.pop();
        }
        let owned = if let Some(b64) = raw.strip_prefix(b"arma-b64:") {
            use base64::{Engine as _, engine::general_purpose::STANDARD};
            STANDARD
                .decode(b64)
                .map_err(|_| CredentialError::Keyring(KeyringFailure::BadEncoding))?
        } else {
            std::mem::take(&mut *raw)
        };
        let utf8 = String::from_utf8(owned).map_err(|err| {
            let mut bad = err.into_bytes();
            bad.zeroize();
            CredentialError::Keyring(KeyringFailure::BadEncoding)
        })?;
        let secret = Secret::from_value(utf8).map_err(|_| CredentialError::InvalidValue)?;
        validate_secret(&secret)?;
        Ok(secret)
    }

    pub(crate) fn forget(reference: CredentialReference) -> Result<(), CredentialError> {
        if !Self::is_available() {
            return Ok(());
        }
        let account = reference_aad(reference);
        let mut cmd = Command::new(Self::SECRET_TOOL_PATH);
        cmd.env_clear();
        for key in ["DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "PATH"] {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        cmd.current_dir("/")
            .args([
                "clear",
                "service",
                "dev.arma.credentials",
                "account",
                &account,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Ok(mut child) = cmd.spawn() {
            let _ = wait_with_deadline(&mut child, Duration::from_secs(3));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn wait_with_deadline(
    child: &mut std::process::Child,
    timeout: Duration,
) -> Result<std::process::ExitStatus, CredentialError> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(CredentialError::Keyring(KeyringFailure::PlatformFailure {
                        detail: "secret-tool timed out".into(),
                    }));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                return Err(CredentialError::Keyring(KeyringFailure::PlatformFailure {
                    detail: format!("secret-tool wait failed: {:?}", e.kind()),
                }));
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn default_keystore_dir() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("ARMA_KEYSTORE_DIR")
        && !explicit.is_empty()
    {
        return Some(PathBuf::from(explicit));
    }
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("arma").join("keystore"));
    }
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|home| PathBuf::from(home).join(".local/share/arma/keystore"))
}

fn reference_aad(reference: CredentialReference) -> String {
    format!("{}/{}", reference.account_id, reference.id)
}

fn ensure_secure_directory(dir: &Path, create: bool) -> Result<(), CredentialError> {
    if !dir.is_absolute() {
        return Err(CredentialError::Keystore(
            KeystoreFailure::InsecurePermissions {
                reason: "keystore directory path must be absolute",
            },
        ));
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CredentialError::Keystore(
                    KeystoreFailure::InsecurePermissions {
                        reason: "keystore directory must not be a symlink",
                    },
                ));
            }
            if !meta.is_dir() {
                return Err(CredentialError::Keystore(
                    KeystoreFailure::InsecurePermissions {
                        reason: "keystore path is not a directory",
                    },
                ));
            }
            verify_owner_and_mode(&meta, "keystore directory")
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound && create => {
            if let Some(parent) = dir.parent() {
                fs::create_dir_all(parent).map_err(|e| io_failure("create_parent_dirs", e))?;
            }
            let mut builder = fs::DirBuilder::new();
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            match builder.create(dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(io_failure("create_keystore_dir", e)),
            }
            let meta = fs::symlink_metadata(dir).map_err(|e| io_failure("stat_keystore_dir", e))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(CredentialError::Keystore(
                    KeystoreFailure::InsecurePermissions {
                        reason: "keystore directory must be a real directory",
                    },
                ));
            }
            verify_owner_and_mode(&meta, "keystore directory")
        }
        Err(err) => Err(io_failure("stat_keystore_dir", err)),
    }
}

fn sync_directory(dir: &Path) -> Result<(), CredentialError> {
    let dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(o_nofollow_flag())
        .open(dir)
        .map_err(|e| io_failure("open_keystore_dir_sync", e))?;
    dir_file
        .sync_all()
        .map_err(|e| io_failure("sync_keystore_dir", e))
}

fn load_or_create_master_key(dir: &Path) -> Result<MasterKey, CredentialError> {
    let key_path = dir.join(MASTER_KEY_FILE);
    match fs::symlink_metadata(&key_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CredentialError::Keystore(
                    KeystoreFailure::InsecurePermissions {
                        reason: "master key file must not be a symlink",
                    },
                ));
            }
            read_master_key_file(&key_path)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut key = MasterKey([0u8; MASTER_KEY_BYTES]);
            getrandom::fill(&mut key.0)
                .map_err(|_| CredentialError::Keystore(KeystoreFailure::EntropyUnavailable))?;
            // Write to a private temp file, fsync it, then atomically publish
            // via hardlink (never overwrites a racing creator) and fsync dir so
            // no partial master key is ever observable.
            let tmp_path = dir.join(format!(".master.key.tmp-{}", uuid::Uuid::new_v4()));
            let publish = (|| -> Result<bool, CredentialError> {
                let mut file = open_private_new_file(&tmp_path, "create_master_key_tmp")?;
                verify_private_file_metadata(&file, "master key")?;
                file.write_all(&key.0)
                    .map_err(|e| io_failure("write_master_key", e))?;
                file.sync_all()
                    .map_err(|e| io_failure("sync_master_key", e))?;
                drop(file);
                match fs::hard_link(&tmp_path, &key_path) {
                    Ok(()) => {
                        sync_directory(dir)?;
                        Ok(true)
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
                    Err(e) => Err(io_failure("publish_master_key", e)),
                }
            })();
            let _ = fs::remove_file(&tmp_path);
            match publish {
                Ok(true) => Ok(key),
                Ok(false) => read_master_key_file(&key_path),
                Err(err) => Err(err),
            }
        }
        Err(err) => Err(io_failure("stat_master_key", err)),
    }
}

fn read_master_key_file(path: &Path) -> Result<MasterKey, CredentialError> {
    let file = open_private_existing_file(path, "open_master_key")?;
    verify_private_file_metadata(&file, "master key")?;
    let mut buf = Vec::with_capacity(MASTER_KEY_BYTES + 1);
    file.take((MASTER_KEY_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| io_failure("read_master_key", e))?;
    if buf.len() != MASTER_KEY_BYTES {
        buf.zeroize();
        return Err(CredentialError::Keystore(KeystoreFailure::IntegrityFailure));
    }
    let mut key = MasterKey([0u8; MASTER_KEY_BYTES]);
    key.0.copy_from_slice(&buf);
    buf.zeroize();
    Ok(key)
}

fn open_private_new_file(path: &Path, operation: &'static str) -> Result<File, CredentialError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(o_nofollow_flag())
        .open(path)
        .map_err(|e| io_failure(operation, e))
}

fn open_private_existing_file(
    path: &Path,
    operation: &'static str,
) -> Result<File, CredentialError> {
    let meta = fs::symlink_metadata(path).map_err(|e| io_failure(operation, e))?;
    if meta.file_type().is_symlink() {
        return Err(CredentialError::Keystore(
            KeystoreFailure::InsecurePermissions {
                reason: "keystore file must not be a symlink",
            },
        ));
    }
    OpenOptions::new()
        .read(true)
        .custom_flags(o_nofollow_flag())
        .open(path)
        .map_err(|e| io_failure(operation, e))
}

fn verify_private_file_metadata(file: &File, label: &'static str) -> Result<(), CredentialError> {
    let meta = file
        .metadata()
        .map_err(|e| io_failure("fstat_private_file", e))?;
    if !meta.is_file() {
        return Err(CredentialError::Keystore(
            KeystoreFailure::InsecurePermissions {
                reason: "keystore target must be a regular file",
            },
        ));
    }
    verify_owner_and_mode(&meta, label)
}

fn verify_owner_and_mode(meta: &fs::Metadata, label: &'static str) -> Result<(), CredentialError> {
    let euid = rustix::process::geteuid().as_raw();
    if meta.uid() != euid {
        return Err(CredentialError::Keystore(
            KeystoreFailure::InsecurePermissions {
                reason: "keystore path is not owned by the active user",
            },
        ));
    }
    if (meta.permissions().mode() & 0o077) != 0 {
        let reason = match label {
            "keystore directory" => "keystore directory allows group or world access",
            "master key" => "master key file allows group or world access",
            _ => "credential entry file allows group or world access",
        };
        return Err(CredentialError::Keystore(
            KeystoreFailure::InsecurePermissions { reason },
        ));
    }
    Ok(())
}

fn o_nofollow_flag() -> i32 {
    #[cfg(target_os = "linux")]
    {
        libc::O_NOFOLLOW
    }
    #[cfg(target_os = "macos")]
    {
        0x0100 // O_NOFOLLOW on Darwin
    }
}

fn io_failure(operation: &'static str, err: std::io::Error) -> CredentialError {
    // ELOOP indicates O_NOFOLLOW rejected a symlink at open time.
    if err.raw_os_error() == Some(eloop_errno()) {
        return CredentialError::Keystore(KeystoreFailure::InsecurePermissions {
            reason: "symlink rejected on keystore open",
        });
    }
    CredentialError::Keystore(KeystoreFailure::Io {
        operation,
        kind: err.kind(),
    })
}

const fn eloop_errno() -> i32 {
    #[cfg(target_os = "linux")]
    {
        libc::ELOOP
    }
    #[cfg(target_os = "macos")]
    {
        62 // ELOOP on Darwin
    }
}

fn seal_envelope(
    master_key: &[u8; MASTER_KEY_BYTES],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CredentialError> {
    let mut nonce = [0u8; NONCE_BYTES];
    getrandom::fill(&mut nonce)
        .map_err(|_| CredentialError::Keystore(KeystoreFailure::EntropyUnavailable))?;

    let mut enc_subkey = hmac_sha256(master_key, &[b"arma.keystore.v1.enc"]);
    let mut mac_subkey = hmac_sha256(master_key, &[b"arma.keystore.v1.auth"]);
    let mut stream_key = hmac_sha256(
        &enc_subkey,
        &[b"arma.keystore.v1.stream\0", aad, &[0], &nonce],
    );
    enc_subkey.zeroize();

    let mut ciphertext = plaintext.to_vec();
    xor_chacha20_stream(&stream_key, &mut ciphertext);
    stream_key.zeroize();

    let len_be = u32::try_from(ciphertext.len())
        .map_err(|_| CredentialError::InvalidValue)?
        .to_be_bytes();
    let tag = hmac_sha256(
        &mac_subkey,
        &[
            b"arma.keystore.v1.mac\0",
            aad,
            &[0],
            ENVELOPE_MAGIC,
            &nonce,
            &len_be,
            &ciphertext,
        ],
    );
    mac_subkey.zeroize();

    let mut envelope =
        Vec::with_capacity(ENVELOPE_MAGIC.len() + NONCE_BYTES + 4 + ciphertext.len() + TAG_BYTES);
    envelope.extend_from_slice(ENVELOPE_MAGIC);
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&len_be);
    envelope.extend_from_slice(&ciphertext);
    envelope.extend_from_slice(&tag);
    Ok(envelope)
}

fn open_envelope(
    master_key: &[u8; MASTER_KEY_BYTES],
    aad: &[u8],
    envelope: &[u8],
) -> Result<Vec<u8>, CredentialError> {
    let header_len = ENVELOPE_MAGIC.len() + NONCE_BYTES + 4;
    if envelope.len() < header_len + TAG_BYTES {
        return Err(CredentialError::Keystore(KeystoreFailure::IntegrityFailure));
    }
    if &envelope[..ENVELOPE_MAGIC.len()] != ENVELOPE_MAGIC {
        return Err(CredentialError::Keystore(KeystoreFailure::IntegrityFailure));
    }
    let nonce = &envelope[ENVELOPE_MAGIC.len()..ENVELOPE_MAGIC.len() + NONCE_BYTES];
    let len_offset = ENVELOPE_MAGIC.len() + NONCE_BYTES;
    let len_bytes: [u8; 4] = envelope[len_offset..len_offset + 4]
        .try_into()
        .map_err(|_| CredentialError::Keystore(KeystoreFailure::IntegrityFailure))?;
    let cipher_len = u32::from_be_bytes(len_bytes) as usize;
    if cipher_len > MAX_SECRET_BYTES || envelope.len() != header_len + cipher_len + TAG_BYTES {
        return Err(CredentialError::Keystore(KeystoreFailure::IntegrityFailure));
    }
    let ciphertext = &envelope[header_len..header_len + cipher_len];
    let actual_tag: &[u8; TAG_BYTES] = envelope[header_len + cipher_len..]
        .try_into()
        .map_err(|_| CredentialError::Keystore(KeystoreFailure::IntegrityFailure))?;

    let mut mac_subkey = hmac_sha256(master_key, &[b"arma.keystore.v1.auth"]);
    let expected_tag = hmac_sha256(
        &mac_subkey,
        &[
            b"arma.keystore.v1.mac\0",
            aad,
            &[0],
            ENVELOPE_MAGIC,
            nonce,
            &len_bytes,
            ciphertext,
        ],
    );
    mac_subkey.zeroize();

    if !ct_eq_32(&expected_tag, actual_tag) {
        return Err(CredentialError::Keystore(KeystoreFailure::IntegrityFailure));
    }

    let mut enc_subkey = hmac_sha256(master_key, &[b"arma.keystore.v1.enc"]);
    let mut stream_key = hmac_sha256(
        &enc_subkey,
        &[b"arma.keystore.v1.stream\0", aad, &[0], nonce],
    );
    enc_subkey.zeroize();

    let mut plaintext = ciphertext.to_vec();
    xor_chacha20_stream(&stream_key, &mut plaintext);
    stream_key.zeroize();
    Ok(plaintext)
}

fn xor_chacha20_stream(seed: &[u8; 32], buf: &mut [u8]) {
    let mut rng = ChaCha20Rng::from_seed(*seed);
    let mut keystream = [0u8; 256];
    for chunk in buf.chunks_mut(keystream.len()) {
        let n = chunk.len();
        rng.fill_bytes(&mut keystream[..n]);
        for (dst, ks) in chunk.iter_mut().zip(&keystream[..n]) {
            *dst ^= *ks;
        }
    }
    keystream.zeroize();
}

/// RFC 2104 HMAC-SHA256 with immediate zeroization of key pads.
fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; TAG_BYTES] {
    let mut key_block = [0u8; HMAC_BLOCK_BYTES];
    if key.len() > HMAC_BLOCK_BYTES {
        let hashed = Sha256::digest(key);
        key_block[..TAG_BYTES].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; HMAC_BLOCK_BYTES];
    let mut opad = [0x5cu8; HMAC_BLOCK_BYTES];
    for i in 0..HMAC_BLOCK_BYTES {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    key_block.zeroize();

    let mut inner = Sha256::new();
    inner.update(ipad);
    for part in parts {
        inner.update(part);
    }
    let mut inner_digest: [u8; TAG_BYTES] = inner.finalize().into();
    ipad.zeroize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let out: [u8; TAG_BYTES] = outer.finalize().into();
    opad.zeroize();
    inner_digest.zeroize();
    out
}

fn ct_eq_32(lhs: &[u8; TAG_BYTES], rhs: &[u8; TAG_BYTES]) -> bool {
    let mut diff = 0u8;
    for i in 0..TAG_BYTES {
        diff |= std::hint::black_box(lhs[i] ^ rhs[i]);
    }
    std::hint::black_box(diff) == 0
}
