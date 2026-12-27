//! One immutable `.kproof` as both kernels see it.
//!
//! The bytes are read once, hashed, and written to a private directory. Both kernels read
//! that file, and it is hashed again after each check, so no verdict can be about other bytes.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use pmev_contract::kproof_meta::{inspect_kproof_header, MAX_KPROOF_BYTES};
use pmev_contract::pm_v1::is_valid_sha256_hex;
use sha2::{Digest, Sha256};

const PREFIX: &str = "pmev-";
const SUFFIX: &str = ".kproof";

/// Why a `.kproof` cannot be used as evidence. None of these says that the proof is wrong.
#[derive(Debug)]
pub enum KProofError {
    Malformed(String),
    /// Not the bytes that were announced.
    WrongDigest,
    Io(&'static str, io::Error),
}

impl fmt::Display for KProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "unusable .kproof: {why}"),
            Self::WrongDigest => f.write_str(".kproof differs from its announced digest"),
            Self::Io(what, err) => write!(f, "{what}: {err}"),
        }
    }
}

impl std::error::Error for KProofError {}

/// A `.kproof` held in memory together with its digest.
#[derive(Clone)]
pub struct KProof {
    bytes: Arc<[u8]>,
    sha256: String,
}

impl KProof {
    /// Checks size and header; everything after the header is left to the kernels.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, KProofError> {
        inspect_kproof_header(&bytes, bytes.len() as u64, MAX_KPROOF_BYTES)
            .map_err(|err| KProofError::Malformed(err.to_string()))?;
        let sha256 = hex::encode(Sha256::digest(&bytes));
        Ok(Self {
            bytes: bytes.into(),
            sha256,
        })
    }

    /// Reads a file that an untrusted worker produced. Links and special files are refused.
    pub fn open(path: &Path, expected_sha256: &str) -> Result<Self, KProofError> {
        if !is_valid_sha256_hex(expected_sha256) {
            return Err(KProofError::WrongDigest);
        }
        let file = open_regular(path)?;
        let len = file
            .metadata()
            .map_err(|err| KProofError::Io("inspect .kproof", err))?
            .len();
        if len > MAX_KPROOF_BYTES {
            return Err(KProofError::WrongDigest);
        }
        // The file may still grow, so the read itself is bounded too.
        let mut bytes = Vec::with_capacity(len as usize);
        file.take(MAX_KPROOF_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|err| KProofError::Io("read .kproof", err))?;
        // First, because damage done here must not pass for a malformed proof.
        if hex::encode(Sha256::digest(&bytes)) != expected_sha256 {
            return Err(KProofError::WrongDigest);
        }
        Self::from_bytes(bytes)
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

impl fmt::Debug for KProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KProof({} bytes, {})", self.bytes.len(), self.sha256)
    }
}

fn open_regular(path: &Path) -> Result<File, KProofError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    // Elsewhere there is no O_NOFOLLOW, so look at the entry itself first.
    #[cfg(not(unix))]
    if fs::symlink_metadata(path).is_ok_and(|meta| !meta.is_file()) {
        return Err(KProofError::Io(
            "open .kproof",
            io::Error::other("not a regular file"),
        ));
    }
    let file = options
        .open(path)
        .map_err(|err| KProofError::Io("open .kproof", err))?;
    let meta = file
        .metadata()
        .map_err(|err| KProofError::Io("inspect .kproof", err))?;
    if !meta.is_file() {
        return Err(KProofError::Io(
            "open .kproof",
            io::Error::other("not a regular file"),
        ));
    }
    Ok(file)
}

/// The directory both kernels read from. It belongs to one arbiter process.
#[derive(Debug)]
pub struct Staging {
    dir: PathBuf,
    next: AtomicU64,
}

impl Staging {
    /// Creates the directory if needed and removes what a killed predecessor left there.
    pub fn open(dir: &Path) -> io::Result<Arc<Self>> {
        fs::create_dir_all(dir)?;
        if !fs::symlink_metadata(dir)?.is_dir() {
            return Err(io::Error::other("staging path is not a directory"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let ours = name
                .to_str()
                .is_some_and(|name| name.starts_with(PREFIX) && name.ends_with(SUFFIX));
            if ours && !entry.file_type()?.is_dir() {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(Arc::new(Self {
            // Kernels resolve the path themselves, so it must not depend on their directory.
            dir: std::path::absolute(dir)?,
            next: AtomicU64::new(0),
        }))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Writes the proof under a fresh name. The file disappears with the returned handle.
    pub fn stage(self: &Arc<Self>, proof: &KProof) -> io::Result<StagedProof> {
        let serial = self.next.fetch_add(1, Ordering::Relaxed);
        let name = format!("{PREFIX}{}-{serial}{SUFFIX}", std::process::id());
        let path = self.dir.join(&name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let mut file = options.open(&path)?;
        // From here on the handle removes the file, also when writing fails.
        let staged = StagedProof {
            staging: Arc::clone(self),
            name,
            path,
            sha256: proof.sha256.clone(),
        };
        file.write_all(proof.bytes())?;
        Ok(staged)
    }
}

#[derive(Debug)]
pub struct StagedProof {
    staging: Arc<Staging>,
    name: String,
    path: PathBuf,
    sha256: String,
}

impl StagedProof {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// The name relative to `staging`, or `None` if it was staged elsewhere.
    pub(crate) fn name_in(&self, staging: &Arc<Staging>) -> Option<&str> {
        Arc::ptr_eq(&self.staging, staging).then_some(&self.name)
    }

    /// Hashes the file as it is on disk now.
    pub(crate) fn is_unchanged(&self) -> bool {
        open_regular(&self.path).is_ok_and(|file| {
            hash_reader(file, MAX_KPROOF_BYTES).is_ok_and(|hash| hash == self.sha256)
        })
    }
}

impl Drop for StagedProof {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Lower-case SHA-256 of at most `max` bytes; a longer file is an error.
pub(crate) fn hash_file(path: &Path, max: u64) -> io::Result<String> {
    hash_reader(File::open(path)?, max)
}

fn hash_reader(mut file: File, max: u64) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok(hex::encode(hasher.finalize()));
        }
        total += read as u64;
        if total > max {
            return Err(io::Error::other("file is too large"));
        }
        hasher.update(&buffer[..read]);
    }
}
