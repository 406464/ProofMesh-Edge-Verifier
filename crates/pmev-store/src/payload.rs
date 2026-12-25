//! Content-addressed payload files: `blobs/payloads/<sha256>.zst`.
use crate::error::{Result, StoreError};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
    },
};

/// Limit of one uncompressed payload. The largest accepted `LeanPayload` is
/// 2,621,440 bytes.
pub const MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// Incompressible input grows slightly under zstd.
const MAX_FILE_BYTES: u64 = MAX_PAYLOAD_BYTES as u64 + 64 * 1024;
const RELATIVE_DIR: &str = "blobs/payloads";
const TEMP_PREFIX: &str = ".tmp-";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) struct PayloadStore {
    dir: PathBuf,
    /// Held shared from writing a file until the row naming it has committed, and
    /// exclusively while unreferenced files are removed.
    gate: RwLock<()>,
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(crate) fn relative_path(sha256: &str) -> String {
    format!("{RELATIVE_DIR}/{sha256}.zst")
}

impl PayloadStore {
    pub fn open(root: &Path) -> Result<Self> {
        let dir = root.join(RELATIVE_DIR);
        create_private_dir(&dir)?;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().starts_with(TEMP_PREFIX) {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(Self {
            dir,
            gate: RwLock::new(()),
        })
    }

    pub fn hold(&self) -> RwLockReadGuard<'_, ()> {
        self.gate.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn hold_exclusive(&self) -> RwLockWriteGuard<'_, ()> {
        self.gate.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn path(&self, sha256: &str) -> PathBuf {
        self.dir.join(format!("{sha256}.zst"))
    }

    /// Store `bytes` durably. A damaged file of the same name is replaced.
    pub fn put(&self, sha256: &str, bytes: &[u8]) -> Result<()> {
        if matches!(self.load(sha256), Ok(existing) if existing == bytes) {
            return Ok(());
        }
        let compressed = zstd::bulk::compress(bytes, 3)?;
        let temp = self.dir.join(format!(
            "{TEMP_PREFIX}{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let written =
            write_new(&temp, &compressed).and_then(|()| fs::rename(&temp, self.path(sha256)));
        if let Err(err) = written {
            let _ = fs::remove_file(&temp);
            return Err(err.into());
        }
        // Windows offers no directory sync; NTFS journals the rename itself.
        #[cfg(unix)]
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    pub fn load(&self, sha256: &str) -> Result<Vec<u8>> {
        let corrupt = |what: &str| StoreError::Corrupt(format!("payload {sha256}: {what}"));
        // Read first and decode then, to tell a failing disk from damaged content.
        let mut compressed = Vec::new();
        let file = match open_no_follow(&self.path(sha256)) {
            // If the whole directory is away, the volume is the trouble, not the file.
            Err(err) if err.kind() == io::ErrorKind::NotFound && self.dir.is_dir() => {
                return Err(corrupt("missing"));
            }
            file => file?,
        };
        if !file.metadata()?.is_file() {
            return Err(corrupt("not a regular file"));
        }
        file.take(MAX_FILE_BYTES).read_to_end(&mut compressed)?;
        let mut bytes = Vec::new();
        zstd::stream::read::Decoder::new(compressed.as_slice())
            .and_then(|decoder| {
                decoder
                    .take(MAX_PAYLOAD_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
            })
            .map_err(|_| corrupt("cannot decompress"))?;
        if bytes.len() > MAX_PAYLOAD_BYTES || sha256_hex(&bytes) != sha256 {
            return Err(corrupt("digest mismatch"));
        }
        Ok(bytes)
    }

    /// The caller holds the exclusive gate.
    pub fn remove(&self, sha256: &str) -> Result<()> {
        match fs::remove_file(self.path(sha256)) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err.into()),
            _ => Ok(()),
        }
    }

    /// Digests of all stored files.
    pub fn list(&self) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let name = entry?.file_name();
            if let Some(sha) = name.to_str().and_then(|n| n.strip_suffix(".zst")) {
                out.push(sha.to_owned());
            }
        }
        Ok(out)
    }
}

pub(crate) fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn open_no_follow(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options.open(path)
}
