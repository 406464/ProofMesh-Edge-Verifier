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
pub struct KProof(Arc<ProofData>);

struct ProofData {
    // Keep the reference counts separate from the payload. An exact-size Vec becomes
    // a boxed slice in place, while spare capacity in a larger Vec is released.
    bytes: Box<[u8]>,
    sha256: String,
}

impl KProof {
    /// Checks size and header; everything after the header is left to the kernels.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, KProofError> {
        Self::check_header(&bytes)?;
        Ok(Self::with_digest(bytes))
    }

    fn check_header(bytes: &[u8]) -> Result<(), KProofError> {
        inspect_kproof_header(bytes, bytes.len() as u64, MAX_KPROOF_BYTES)
            .map(|_| ())
            .map_err(|err| KProofError::Malformed(err.to_string()))
    }

    fn with_digest(bytes: Vec<u8>) -> Self {
        let sha256 = hex::encode(Sha256::digest(&bytes));
        Self(Arc::new(ProofData {
            bytes: bytes.into_boxed_slice(),
            sha256,
        }))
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
        // Check the digest first: damage done here must not pass for a malformed proof.
        let proof = Self::with_digest(bytes);
        if proof.sha256() != expected_sha256 {
            return Err(KProofError::WrongDigest);
        }
        Self::check_header(proof.bytes())?;
        Ok(proof)
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0.bytes
    }

    pub fn sha256(&self) -> &str {
        &self.0.sha256
    }
}

impl fmt::Debug for KProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KProof({} bytes, {})", self.bytes().len(), self.sha256())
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
            sha256: proof.sha256().to_owned(),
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

    /// Reopen the staged path after each check and hash only the verified file handle.
    pub(crate) fn is_unchanged(&self) -> bool {
        let Ok(file) = open_regular(&self.path) else {
            return false;
        };
        hash_open_file(file, MAX_KPROOF_BYTES).is_ok_and(|hash| hash == self.sha256)
    }
}

impl Drop for StagedProof {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Lower-case SHA-256 of at most `max` bytes; a longer file is an error.
pub(crate) fn hash_file(path: &Path, max: u64) -> io::Result<String> {
    hash_open_file(File::open(path)?, max)
}

fn hash_open_file(mut file: File, max: u64) -> io::Result<String> {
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

#[cfg(test)]
mod tests {
    use super::*;

    const PROOF: &[u8] = include_bytes!("../official_replay/samples/good_nested.kproof.bin");

    #[test]
    fn exact_size_input_and_clones_share_the_payload() {
        let mut bytes = vec![0; 2 * 1024 * 1024];
        bytes[..PROOF.len()].copy_from_slice(PROOF);
        assert_eq!(bytes.len(), bytes.capacity());
        let original = bytes.as_ptr();
        let proof = KProof::from_bytes(bytes).unwrap();
        assert_eq!(proof.bytes().as_ptr(), original);
        let cloned = proof.clone();
        drop(proof);
        assert_eq!(cloned.bytes().as_ptr(), original);
        assert_eq!(cloned.sha256(), hex::encode(Sha256::digest(cloned.bytes())));
    }

    #[test]
    fn open_checks_the_announced_digest_before_the_header() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("input.kproof");
        let invalid = b"KPRF\x01\x01";
        fs::write(&path, invalid).unwrap();
        let expected = hex::encode(Sha256::digest(PROOF));
        assert!(matches!(
            KProof::open(&path, &expected),
            Err(KProofError::WrongDigest)
        ));
        let actual = hex::encode(Sha256::digest(invalid));
        assert!(matches!(
            KProof::open(&path, &actual),
            Err(KProofError::Malformed(_))
        ));
        assert!(matches!(
            KProof::from_bytes(invalid.to_vec()),
            Err(KProofError::Malformed(_))
        ));
        File::create(&path)
            .unwrap()
            .set_len(MAX_KPROOF_BYTES + 1)
            .unwrap();
        assert!(matches!(
            KProof::open(&path, &expected),
            Err(KProofError::WrongDigest)
        ));
    }

    #[test]
    fn staged_bytes_are_still_checked_independently() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("input.kproof");
        fs::write(&path, PROOF).unwrap();
        let expected = hex::encode(Sha256::digest(PROOF));
        let proof = KProof::open(&path, &expected).unwrap();
        assert_eq!(proof.bytes(), PROOF);
        assert_eq!(proof.sha256(), expected);
        let staging = Staging::open(&dir.path().join("staging")).unwrap();
        let staged = staging.stage(&proof).unwrap();
        assert_eq!(staged.sha256(), expected);
        assert!(staged.is_unchanged());
        let file = open_regular(staged.path()).unwrap();
        assert!(hash_open_file(file, PROOF.len() as u64 - 1).is_err());
        let mut changed = PROOF.to_vec();
        *changed.last_mut().unwrap() ^= 1;
        fs::write(staged.path(), changed).unwrap();
        assert!(!staged.is_unchanged());
        assert_eq!(proof.bytes(), PROOF);
    }

    #[cfg(unix)]
    #[test]
    fn staged_proof_rejects_a_symlink_to_identical_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let staging = Staging::open(dir.path()).unwrap();
        let proof = KProof::from_bytes(PROOF.to_vec()).unwrap();
        let staged = staging.stage(&proof).unwrap();
        let original = dir.path().join("original.kproof");
        fs::rename(staged.path(), &original).unwrap();
        std::os::unix::fs::symlink(original, staged.path()).unwrap();

        // Program pinning still follows links. Staged proofs must reject them.
        assert_eq!(hash_file(staged.path(), u64::MAX).unwrap(), proof.sha256());
        assert!(!staged.is_unchanged());
    }

    #[cfg(unix)]
    #[test]
    fn staged_proof_rejects_a_fifo_without_waiting_for_a_writer() {
        let dir = tempfile::tempdir().unwrap();
        let staging = Staging::open(dir.path()).unwrap();
        let proof = KProof::from_bytes(PROOF.to_vec()).unwrap();
        let staged = staging.stage(&proof).unwrap();
        fs::remove_file(staged.path()).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(staged.path())
            .status();
        assert!(made.unwrap().success());

        // Bound the test itself in case a future change drops O_NONBLOCK.
        let (tx, rx) = std::sync::mpsc::channel();
        let check = std::thread::spawn(move || {
            let _ = tx.send(staged.is_unchanged());
        });
        let result = rx.recv_timeout(std::time::Duration::from_secs(5));
        assert_eq!(result, Ok(false));
        check.join().unwrap();
    }
}
