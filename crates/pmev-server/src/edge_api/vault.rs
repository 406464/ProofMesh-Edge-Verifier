//! Attachments of accepted results, named by the SHA-256 of their content.

use super::upload::StoredPart;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Those no job needs any more. Results that wait for the center keep theirs longer.
const KEEP: Duration = Duration::from_secs(48 * 60 * 60);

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
            // Windows refuses to replace a file someone is reading; it has the same content.
            if !path.is_file() {
                return Err(failed.error);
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

    /// Delete old attachments that no job in `wanted` needs.
    pub(super) fn sweep(&self, wanted: &HashSet<String>, now: SystemTime) -> io::Result<usize> {
        let mut removed = 0;
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str().filter(|n| self.path(n).is_some()) else {
                continue;
            };
            let age = now.duration_since(entry.metadata()?.modified()?);
            if !wanted.contains(name) && age.is_ok_and(|age| age > KEEP) {
                fs::remove_file(entry.path())?;
                removed += 1;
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
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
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
}
