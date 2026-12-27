//! Attachments of accepted results, named by the SHA-256 of their content.

use super::upload::StoredPart;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Grace period for certificates no job needs any more. Pending central reviews and
/// open quorums are always protected by `wanted` in [`Vault::sweep`]. Keeping 30 minutes
/// preserves an operational debugging window while [`MAX_VAULT_BYTES`] enforces a strict
/// LRU upper bound so high-throughput bursts can never exhaust a 6 GiB tmpfs.
const KEEP: Duration = Duration::from_secs(30 * 60);
/// Hard LRU upper bound for the vault directory (512 MiB). Unwanted files beyond this
/// cap are evicted oldest-mtime-first even within `KEEP`, except files younger than
/// [`MIN_INFLIGHT_GRACE`] (which may have been persisted by `keep()` before `store.submit()`
/// committed their `pending_verifications` reference); `wanted` files are never evicted.
const MAX_VAULT_BYTES: u64 = 512 << 20;
/// Minimum age before an unwanted file becomes eligible for LRU-cap eviction. Protects
/// in-flight `vault.keep()` -> `store.submit()` uploads even if `wanted >= MAX_VAULT_BYTES`.
const MIN_INFLIGHT_GRACE: Duration = Duration::from_secs(120);

#[derive(Debug, Clone)]
pub struct Vault {
    dir: PathBuf,
}

impl Vault {
    pub fn open(dir: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    fn path(&self, sha256: &str) -> Option<PathBuf> {
        pmev_contract::pm_v1::is_valid_sha256_hex(sha256).then(|| self.dir.join(sha256))
    }

    /// Keep a verified attachment. The digest was checked while receiving it.
    pub(super) fn keep(&self, part: StoredPart, sha256: &str) -> io::Result<()> {
        let path = self.path(sha256).ok_or(io::ErrorKind::InvalidInput)?;
        if let Err(failed) = part.file.persist(&path) {
            #[cfg(not(windows))]
            return Err(failed.error);
            // Windows may refuse replacement during another read. Reuse only
            // a regular file whose actual bytes equal this checked upload.
            #[cfg(windows)]
            {
                use sha2::{Digest, Sha256};
                use std::io::Read;
                let existing = open_checked(&path, true)?;
                let len = failed.file.as_file().metadata()?.len();
                if existing.metadata()?.len() != len {
                    return Err(failed.error);
                }
                let mut digest = Sha256::new();
                if io::copy(&mut (&existing).take(len.saturating_add(1)), &mut digest)? != len
                    || hex::encode(digest.finalize()) != sha256
                {
                    return Err(failed.error);
                }
                existing.set_modified(SystemTime::now())?;
            }
        }
        #[cfg(unix)]
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    /// Open an attachment for the central review. The bytes were written by this
    /// process, but the reader must hash what it checks again.
    pub fn read(&self, sha256: &str) -> io::Result<File> {
        let path = self.path(sha256).ok_or(io::ErrorKind::InvalidInput)?;
        open_regular(&path)
    }

    /// Delete old attachments that no job in `wanted` needs, then enforce [`MAX_VAULT_BYTES`]
    /// via oldest-mtime-first LRU over remaining unwanted files.
    pub(super) fn sweep(&self, wanted: &HashSet<String>, now: SystemTime) -> io::Result<usize> {
        self.sweep_with_cap(wanted, now, MAX_VAULT_BYTES)
    }

    fn sweep_with_cap(
        &self,
        wanted: &HashSet<String>,
        now: SystemTime,
        max_bytes: u64,
    ) -> io::Result<usize> {
        let mut removed = 0;
        let mut total_bytes: u64 = 0;
        let mut candidates: Vec<(SystemTime, u64, PathBuf)> = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str().filter(|n| self.path(n).is_some()) else {
                continue;
            };
            let meta = entry.metadata()?;
            let len = meta.len();
            let modified = meta.modified()?;
            if wanted.contains(name) {
                total_bytes = total_bytes.saturating_add(len);
                continue;
            }
            let age = now.duration_since(modified);
            if age.as_ref().is_ok_and(|age| *age > KEEP) {
                fs::remove_file(entry.path())?;
                removed += 1;
            } else {
                total_bytes = total_bytes.saturating_add(len);
                // Protect fresh uploads in the `vault.keep()` -> `store.submit()` window
                // (and any future-dated clock skew) even when `wanted >= max_bytes`.
                if age.is_ok_and(|age| age >= MIN_INFLIGHT_GRACE) {
                    candidates.push((modified, len, entry.path()));
                }
            }
        }
        if total_bytes > max_bytes {
            candidates.sort_unstable_by_key(|(modified, _, _)| *modified);
            for (_, len, path) in candidates {
                if total_bytes <= max_bytes {
                    break;
                }
                if fs::remove_file(&path).is_ok() {
                    total_bytes = total_bytes.saturating_sub(len);
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }

    pub fn directory(&self) -> &Path {
        &self.dir
    }
}

/// Open a file for reading that is neither a link nor a device.
pub(super) fn open_regular(path: &Path) -> io::Result<File> {
    open_checked(path, false)
}

fn open_checked(path: &Path, _refresh_mtime: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
        if _refresh_mtime {
            // GENERIC_READ | FILE_WRITE_ATTRIBUTES, without allowing data writes.
            options.access_mode(0x8000_0000 | 0x0100);
        }
    }
    let file = options.open(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if file.metadata()?.file_attributes() & 0x0400 != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sweeping_spares_recent_wanted_and_foreign_files() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::open(dir.path().to_owned()).unwrap();
        let (old, wanted) = ("a".repeat(64), "b".repeat(64));
        for name in [old.as_str(), wanted.as_str(), "other"] {
            fs::write(dir.path().join(name), b"x").unwrap();
        }
        let wanted_set = HashSet::from([wanted.clone()]);
        assert_eq!(vault.sweep(&wanted_set, SystemTime::now()).unwrap(), 0);
        let later = SystemTime::now() + KEEP + Duration::from_secs(60);
        assert_eq!(vault.sweep(&wanted_set, later).unwrap(), 1);
        assert!(vault.read(&old).is_err() && vault.read(&wanted).is_ok());
        assert!(dir.path().join("other").exists());
        assert!(vault.read("../other").is_err());
    }

    #[test]
    fn sweeping_enforces_lru_cap_for_unwanted_files() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::open(dir.path().to_owned()).unwrap();
        let (a, b, c) = ("1".repeat(64), "2".repeat(64), "3".repeat(64));
        let now = SystemTime::now();
        for (idx, name) in [a.as_str(), b.as_str(), c.as_str()].iter().enumerate() {
            let p = dir.path().join(name);
            fs::write(&p, vec![0u8; 1024]).unwrap();
            let f = OpenOptions::new().write(true).open(&p).unwrap();
            f.set_modified(now - Duration::from_secs(300 - idx as u64 * 60))
                .unwrap();
        }
        // `a` is oldest (300s), `b` middle (240s), `c` newest (180s), all within KEEP=30m.
        // Cap 2048 B with `c` wanted: must evict oldest unwanted `a` only.
        let wanted = HashSet::from([c.clone()]);
        assert_eq!(vault.sweep_with_cap(&wanted, now, 2048).unwrap(), 1);
        assert!(vault.read(&a).is_err());
        assert!(vault.read(&b).is_ok());
        assert!(vault.read(&c).is_ok());
    }

    #[test]
    fn sweeping_spares_inflight_upload_even_when_wanted_exceeds_cap() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::open(dir.path().to_owned()).unwrap();
        let (wanted_big, inflight_fresh, old_settled) =
            ("4".repeat(64), "5".repeat(64), "6".repeat(64));
        let now = SystemTime::now();

        let p_wanted = dir.path().join(&wanted_big);
        fs::write(&p_wanted, vec![0u8; 2048]).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&p_wanted)
            .unwrap()
            .set_modified(now - Duration::from_secs(600))
            .unwrap();

        // Persisted 5ms ago, not yet committed into SQLite `wanted` set.
        let p_inflight = dir.path().join(&inflight_fresh);
        fs::write(&p_inflight, vec![0u8; 1024]).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&p_inflight)
            .unwrap()
            .set_modified(now - Duration::from_millis(5))
            .unwrap();

        // Settled 5 minutes ago (>= MIN_INFLIGHT_GRACE, < KEEP): eligible for LRU cap eviction.
        let p_old = dir.path().join(&old_settled);
        fs::write(&p_old, vec![0u8; 1024]).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&p_old)
            .unwrap()
            .set_modified(now - Duration::from_secs(300))
            .unwrap();

        let wanted = HashSet::from([wanted_big.clone()]);
        // Cap is 1024 B while `wanted_big` alone is 2048 B: must evict `old_settled`,
        // must NEVER evict `wanted_big` or the 5ms-old `inflight_fresh` upload.
        assert_eq!(vault.sweep_with_cap(&wanted, now, 1024).unwrap(), 1);
        assert!(vault.read(&old_settled).is_err());
        assert!(vault.read(&wanted_big).is_ok());
        assert!(vault.read(&inflight_fresh).is_ok());
    }
}
