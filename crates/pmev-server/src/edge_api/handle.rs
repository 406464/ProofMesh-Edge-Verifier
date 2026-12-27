//! Opaque job names for nodes.
//!
//! A node could look a real `request_id` up at the Host and tell a canary from the
//! answer. It therefore gets a keyed digest of lane, request id and epoch, for every
//! job alike. The center finds the job by `lease_id` and computes the digest again.

use hmac::{Hmac, Mac};
use pmev_contract::edge_v2::{JOB_HANDLE_HEX_LEN, JOB_HANDLE_PREFIX};
use sha2::Sha256;
use std::io::{self, Read, Write};
use std::path::Path;

const KEY_BYTES: usize = 32;

pub struct Handles {
    key: [u8; KEY_BYTES],
}

impl Handles {
    /// Read the key, or create it on the first start. It is kept so that running
    /// leases survive a restart, and it is used for nothing else.
    pub fn open(path: &Path) -> io::Result<Self> {
        match super::vault::open_regular(path) {
            Ok(file) => {
                let mut bytes = Vec::with_capacity(KEY_BYTES + 1);
                file.take((KEY_BYTES + 1) as u64).read_to_end(&mut bytes)?;
                let key = bytes.try_into().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "handle key has a wrong length")
                })?;
                return Ok(Self { key });
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let mut key = [0; KEY_BYTES];
        getrandom::fill(&mut key).map_err(|_| io::Error::other("no random numbers"))?;
        let parent = path.parent().unwrap_or(Path::new("."));
        std::fs::create_dir_all(parent)?;
        // Readable by the owner only, and never visible half written.
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        file.write_all(&key)?;
        file.as_file().sync_all()?;
        file.persist_noclobber(path).map_err(|e| e.error)?;
        Ok(Self { key })
    }

    fn mac(&self, lane_id: &str, request_id: &str, epoch: u64) -> Hmac<Sha256> {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.key).expect("HMAC takes keys of any length");
        mac.update(b"pmev-edge-handle-v1\n");
        for field in [lane_id, request_id] {
            mac.update(&(field.len() as u64).to_be_bytes());
            mac.update(field.as_bytes());
        }
        mac.update(&epoch.to_be_bytes());
        mac
    }

    pub fn seal(&self, lane_id: &str, request_id: &str, epoch: u64) -> String {
        let tag = self.mac(lane_id, request_id, epoch).finalize().into_bytes();
        let mut handle = JOB_HANDLE_PREFIX.to_owned();
        for byte in &tag[..JOB_HANDLE_HEX_LEN / 2] {
            handle.push_str(&format!("{byte:02x}"));
        }
        handle
    }

    /// Compares in constant time.
    pub fn matches(&self, handle: &str, lane_id: &str, request_id: &str, epoch: u64) -> bool {
        let expected = self.seal(lane_id, request_id, epoch);
        subtle::ConstantTimeEq::ct_eq(expected.as_bytes(), handle.as_bytes()).into()
    }

    /// Used on a separate persisted key for object naming and upload tickets.
    /// Both domains take the bounded canonical edge message as their input.
    pub(super) fn upload_tag(&self, domain: &'static [u8], deadline: u64, bytes: &[u8]) -> String {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.key).expect("HMAC accepts a 32-byte key");
        mac.update(domain);
        mac.update(&deadline.to_be_bytes());
        mac.update(bytes);
        hex::encode(mac.finalize().into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_handle_fits_only_its_own_job_and_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("edge").join("handle.key");
        let handles = Handles::open(&path).unwrap();
        let handle = handles.seal("L1", "pmjob-1", 3);
        assert!(pmev_contract::edge_v2::is_valid_job_handle(&handle));
        assert!(!handle.contains("pmjob"));
        // The key outlives a restart.
        let again = Handles::open(&path).unwrap();
        assert!(again.matches(&handle, "L1", "pmjob-1", 3));
        for (lane, request, epoch) in [
            ("L2", "pmjob-1", 3),
            ("L1", "pmjob-2", 3),
            ("L1", "pmjob-1", 4),
            ("L1p", "mjob-1", 3),
        ] {
            assert!(!again.matches(&handle, lane, request, epoch));
        }
        assert!(!again.matches("", "L1", "pmjob-1", 3));
        assert!(!again.matches(&handle[..handle.len() - 1], "L1", "pmjob-1", 3));
        let other = Handles::open(&dir.path().join("other.key")).unwrap();
        assert!(!other.matches(&handle, "L1", "pmjob-1", 3));
    }

    #[test]
    fn a_damaged_key_stops_the_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("handle.key");
        std::fs::write(&path, b"short").unwrap();
        assert!(Handles::open(&path).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn keys_must_be_regular_files_not_links() {
        let dir = tempfile::tempdir().unwrap();
        let other = dir.path().join("ordinary");
        let link = dir.path().join("ticket.key");
        std::fs::write(&other, [0u8; 32]).unwrap();
        std::os::unix::fs::symlink(other, &link).unwrap();
        assert!(Handles::open(&link).is_err());
    }
}
