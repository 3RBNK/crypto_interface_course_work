use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{AeadInPlace, OsRng, rand_core::RngCore},
};
use fs2::FileExt;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use super::repository::{StorageError, TokenRepository, TokenSnapshot};

pub(crate) struct FileStorage {
    path: PathBuf,
    directory: File,
    cipher: SnapshotCipher,
    lock: File,
}

impl FileStorage {
    pub(crate) fn from_environment() -> Result<Self, StorageError> {
        let path = env::var_os("HYBRID_PKCS11_STORAGE_PATH").ok_or(StorageError::Configuration)?;
        let key =
            env::var_os("HYBRID_PKCS11_STORAGE_KEY_FILE").ok_or(StorageError::Configuration)?;
        Self::open(Path::new(&path), Path::new(&key))
    }

    fn open(path: &Path, key: &Path) -> Result<Self, StorageError> {
        let name = path.file_name().ok_or(StorageError::Configuration)?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .canonicalize()?;
        let directory = Self::open_directory(&parent)?;

        let path = parent.join(name);
        let mut lock_name = name.to_os_string();
        lock_name.push(".lock");
        let lock_path = parent.join(lock_name);
        let key = key.canonicalize()?;
        if key == path || key == lock_path {
            return Err(StorageError::Configuration);
        }

        let cipher = SnapshotCipher::from_key(&key)?;
        let lock = Self::open_lock(&lock_path)?;
        Ok(Self {
            path,
            directory,
            cipher,
            lock,
        })
    }

    fn open_directory(path: &Path) -> Result<File, StorageError> {
        let directory = File::open(path)?;
        let metadata = directory.metadata()?;
        if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
            return Err(StorageError::Configuration);
        }
        Ok(directory)
    }

    fn open_lock(path: &Path) -> Result<File, StorageError> {
        match Self::check_file(path) {
            Ok(()) => (),
            Err(err) if err.kind() == ErrorKind::NotFound => (),
            Err(err) => return Err(err.into()),
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)?;
        FileExt::try_lock_exclusive(&lock)?;
        Ok(lock)
    }

    fn check_file(path: &Path) -> std::io::Result<()> {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
            return Err(ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    fn database_exists(&self) -> Result<bool, StorageError> {
        match Self::check_file(&self.path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == ErrorKind::NotFound => match self.lock.metadata()?.len() {
                0 => Ok(false),
                _ => Err(StorageError::InvalidSnapshot),
            },
            Err(err) => Err(err.into()),
        }
    }

    fn commit(&self, nonce: &XNonce, payload: &[u8]) -> Result<(), StorageError> {
        let parent = self.path.parent().ok_or(StorageError::Configuration)?;
        let mut temp = NamedTempFile::new_in(parent)?;
        temp.write_all(SnapshotCipher::HEADER)?;
        temp.write_all(nonce)?;
        temp.write_all(payload)?;
        temp.as_file().sync_all()?;
        temp.persist(&self.path).map_err(|_| StorageError::Io)?;

        if self.lock.metadata()?.len() == 0 {
            (&self.lock).write_all(SnapshotCipher::HEADER)?;
            self.lock.sync_all()?;
        }
        self.directory.sync_all()?;
        Ok(())
    }
}

impl TokenRepository for FileStorage {
    fn load(&self) -> Result<Option<TokenSnapshot>, StorageError> {
        if !self.database_exists()? {
            return Ok(None);
        }
        let mut data = Vec::new();
        File::open(&self.path)?
            .take((SnapshotCipher::MAX_FILE_LEN + 1) as u64)
            .read_to_end(&mut data)?;
        self.cipher.decode(data).map(Some)
    }

    fn save(&self, snapshot: &TokenSnapshot) -> Result<(), StorageError> {
        let (nonce, payload) = self.cipher.encode(snapshot)?;
        self.commit(&nonce, &payload)
    }
}

struct SnapshotCipher(XChaCha20Poly1305);

impl SnapshotCipher {
    const HEADER: &'static [u8] = b"HPK11DB\x01";
    const KEY_LEN: usize = 32;
    const PREFIX_LEN: usize = Self::HEADER.len() + 24;
    const TAG_LEN: usize = 16;
    const MAX_FILE_LEN: usize = 64 * 1024 * 1024;

    fn from_key(path: &Path) -> Result<Self, StorageError> {
        FileStorage::check_file(path)?;
        let mut key = Zeroizing::new(Vec::new());
        File::open(path)?
            .take((Self::KEY_LEN + 1) as u64)
            .read_to_end(&mut key)?;
        XChaCha20Poly1305::new_from_slice(&key)
            .map(Self)
            .map_err(|_| StorageError::Configuration)
    }

    fn decode(&self, mut data: Vec<u8>) -> Result<TokenSnapshot, StorageError> {
        if !(Self::PREFIX_LEN + Self::TAG_LEN..=Self::MAX_FILE_LEN).contains(&data.len())
            || !data.starts_with(Self::HEADER)
        {
            return Err(StorageError::InvalidSnapshot);
        }

        let mut payload = Zeroizing::new(data.split_off(Self::PREFIX_LEN));
        let nonce = XNonce::from_slice(&data[Self::HEADER.len()..]);
        self.0
            .decrypt_in_place(nonce, Self::HEADER, &mut *payload)
            .map_err(|_| StorageError::Encryption)?;
        serde_json::from_slice(&payload).map_err(|_| StorageError::InvalidSnapshot)
    }

    fn encode(
        &self,
        snapshot: &TokenSnapshot,
    ) -> Result<(XNonce, Zeroizing<Vec<u8>>), StorageError> {
        let mut payload = Zeroizing::new(Vec::new());
        serde_json::to_writer(&mut *payload, snapshot)
            .map_err(|_| StorageError::InvalidSnapshot)?;
        if payload.len() > Self::MAX_FILE_LEN - Self::PREFIX_LEN - Self::TAG_LEN {
            return Err(StorageError::InvalidSnapshot);
        }

        let mut nonce = XNonce::default();
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| StorageError::Encryption)?;
        self.0
            .encrypt_in_place(&nonce, Self::HEADER, &mut *payload)
            .map_err(|_| StorageError::Encryption)?;
        Ok((nonce, payload))
    }
}
