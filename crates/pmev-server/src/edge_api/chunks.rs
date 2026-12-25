//! Certificates too large for one request, received in chunks (decision D28).
//!
//! One directory per lease holds the announcement and the chunks received so far, so an
//! upload survives a restart. Chunks are not trusted: joining them checks the size and
//! the digest of the whole certificate.

use super::upload::{self, PartSpec, StoredPart, UploadError};
use super::vault::open_regular;
use super::EdgeError;
use pmev_contract::edge_v2::KproofReport;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

const ANNOUNCED: &str = "announced.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Announced {
    worker_id: String,
    kproof: KproofReport,
}

pub struct Chunks {
    dir: PathBuf,
    /// Limit for the announced sizes of all unfinished uploads together.
    budget: u64,
    held: Mutex<HashMap<String, Announced>>,
}

impl Chunks {
    /// Continue with the uploads a previous process left behind.
    pub fn open(dir: PathBuf, budget: u64) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        let mut held = HashMap::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let announced = fs::read(entry.path().join(ANNOUNCED))
                .ok()
                .and_then(|text| serde_json::from_slice(&text).ok());
            match (entry.file_name().into_string(), announced) {
                (Ok(lease_id), Some(announced)) => {
                    held.insert(lease_id, announced);
                }
                _ => fs::remove_dir_all(entry.path())?,
            }
        }
        Ok(Self {
            dir,
            budget,
            held: Mutex::new(held),
        })
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Announced>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn path(&self, lease_id: &str, index: u32) -> PathBuf {
        self.dir.join(lease_id).join(index.to_string())
    }

    fn missing(&self, lease_id: &str, kproof: &KproofReport) -> Vec<u32> {
        (0..kproof.chunk_count())
            .filter(|index| {
                let size = fs::metadata(self.path(lease_id, *index)).map(|meta| meta.len());
                size.ok() != kproof.chunk_len(*index)
            })
            .collect()
    }

    fn remove(&self, held: &mut HashMap<String, Announced>, lease_id: &str) -> io::Result<()> {
        match fs::remove_dir_all(self.dir.join(lease_id)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => held.remove(lease_id),
        };
        Ok(())
    }

    /// Start or continue the upload of a lease and return what is missing. Announcing
    /// another certificate starts over. The caller has checked the lease; `alive` tells
    /// whether another one can still finish its upload.
    pub fn begin(
        &self,
        lease_id: &str,
        worker_id: &str,
        kproof: &KproofReport,
        alive: impl Fn(&str) -> bool,
    ) -> Result<Vec<u32>, EdgeError> {
        let wanted = Announced {
            worker_id: worker_id.to_owned(),
            kproof: kproof.clone(),
        };
        let mut held = self.lock();
        if held.get(lease_id) == Some(&wanted) {
            return Ok(self.missing(lease_id, kproof));
        }
        self.drop_dead(&mut held, |id| id != lease_id && alive(id));
        if held.contains_key(lease_id) {
            return Err(EdgeError::busy(5));
        }
        let reserved: u64 = held.values().map(|a| a.kproof.encoded_size_bytes).sum();
        if held.values().any(|a| a.worker_id == worker_id)
            || reserved.saturating_add(kproof.encoded_size_bytes) > self.budget
        {
            return Err(EdgeError::busy(30));
        }
        let directory = self.dir.join(lease_id);
        let text = serde_json::to_vec(&wanted).map_err(|_| EdgeError::INTERNAL)?;
        fs::create_dir_all(&directory)
            .and_then(|()| fs::write(directory.join(ANNOUNCED), text))
            .map_err(disk)?;
        held.insert(lease_id.to_owned(), wanted);
        Ok(self.missing(lease_id, kproof))
    }

    /// Keep a chunk whose size and digest were checked. A repeated one replaces the first.
    pub fn put(
        &self,
        lease_id: &str,
        kproof: &KproofReport,
        index: u32,
        part: StoredPart,
    ) -> Result<Vec<u32>, EdgeError> {
        let held = self.lock();
        // Replaced or given up while the chunk was on its way.
        if held.get(lease_id).map(|a| &a.kproof) != Some(kproof) {
            return Err(EdgeError::busy(1));
        }
        part.file
            .persist(self.path(lease_id, index))
            .map_err(|failed| disk(failed.error))?;
        Ok(self.missing(lease_id, kproof))
    }

    /// Join, unpack and check a complete upload. The chunks stay until [`Self::forget`],
    /// except when they do not add up to what was announced.
    pub fn assemble(
        &self,
        lease_id: &str,
        kproof: &KproofReport,
        staging: &Path,
    ) -> Result<StoredPart, EdgeError> {
        let files = {
            let held = self.lock();
            if held.get(lease_id).map(|a| &a.kproof) != Some(kproof)
                || !self.missing(lease_id, kproof).is_empty()
            {
                return Err(EdgeError::INCOMPLETE);
            }
            (0..kproof.chunk_count())
                .map(|index| open_regular(&self.path(lease_id, index)))
                .collect::<io::Result<Vec<_>>>()
                .map_err(disk)?
        };
        upload::join(files, PartSpec::kproof(kproof), staging).map_err(|error| {
            if error == UploadError::Invalid {
                self.forget(lease_id);
            }
            error.into()
        })
    }

    pub fn forget(&self, lease_id: &str) {
        let mut held = self.lock();
        self.drop_dead(&mut held, |id| id != lease_id);
    }

    /// Delete the uploads of leases that are over.
    pub fn sweep(&self, alive: impl Fn(&str) -> bool) {
        self.drop_dead(&mut self.lock(), alive);
    }

    fn drop_dead(&self, held: &mut HashMap<String, Announced>, alive: impl Fn(&str) -> bool) {
        let dead: Vec<String> = held.keys().filter(|id| !alive(id)).cloned().collect();
        for lease_id in dead {
            if let Err(error) = self.remove(held, &lease_id) {
                tracing::warn!(kind = ?error.kind(), "cannot remove an upload");
            }
        }
    }
}

fn disk(error: io::Error) -> EdgeError {
    tracing::error!(kind = ?error.kind(), "cannot store an upload");
    EdgeError::busy(30)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pmev_contract::edge_v2::{BlobEncoding, KPROOF_CHUNK_BYTES, MAX_DIRECT_KPROOF_BYTES};
    use std::io::Write;

    /// Two full chunks and one of a single byte.
    fn report(fill: char) -> KproofReport {
        KproofReport {
            kproof_sha256: fill.to_string().repeat(64),
            kproof_size_bytes: MAX_DIRECT_KPROOF_BYTES + 1,
            encoding: BlobEncoding::Identity,
            encoded_size_bytes: MAX_DIRECT_KPROOF_BYTES + 1,
        }
    }

    fn part(dir: &Path, bytes: &[u8]) -> StoredPart {
        let mut file = tempfile::NamedTempFile::new_in(dir).unwrap();
        file.write_all(bytes).unwrap();
        StoredPart {
            file,
            head: Vec::new(),
        }
    }

    fn is_busy(result: Result<Vec<u32>, EdgeError>) -> bool {
        result.is_err_and(|error| error.status == axum::http::StatusCode::SERVICE_UNAVAILABLE)
    }

    #[test]
    fn unfinished_uploads_are_limited_per_node_and_together() {
        let dir = tempfile::tempdir().unwrap();
        let budget = 2 * (MAX_DIRECT_KPROOF_BYTES + 1);
        let chunks = Chunks::open(dir.path().join("c"), budget).unwrap();
        let all = [0, 1, 2];
        assert_eq!(chunks.begin("a", "w1", &report('a'), |_| true).unwrap(), all);
        assert!(is_busy(chunks.begin("b", "w1", &report('b'), |_| true)));
        assert_eq!(chunks.begin("b", "w2", &report('b'), |_| true).unwrap(), all);
        assert!(is_busy(chunks.begin("c", "w3", &report('c'), |_| true)));
        // The lease of the first is over, which makes room.
        let alive = |id: &str| id != "a";
        assert_eq!(chunks.begin("c", "w3", &report('c'), alive).unwrap(), all);
        assert!(!dir.path().join("c").join("a").exists());
        chunks.sweep(|_| false);
        assert_eq!(fs::read_dir(dir.path().join("c")).unwrap().count(), 0);
    }

    #[test]
    fn a_reopened_directory_continues_and_drops_what_makes_no_sense() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("c");
        let chunks = Chunks::open(root.clone(), u64::MAX).unwrap();
        let kproof = report('a');
        chunks.begin("a", "w1", &kproof, |_| true).unwrap();
        let last = part(dir.path(), b"x");
        assert_eq!(chunks.put("a", &kproof, 2, last).unwrap(), [0, 1]);
        // Replaced by another announcement while this chunk was on its way.
        assert!(is_busy(chunks.put("a", &report('b'), 2, part(dir.path(), b"x"))));
        assert!(is_busy(chunks.put("b", &kproof, 2, part(dir.path(), b"x"))));
        drop(chunks);
        // A process that ended in the middle of starting an upload, or of writing.
        fs::create_dir(root.join("b")).unwrap();
        fs::create_dir(root.join("c")).unwrap();
        fs::write(root.join("c").join(ANNOUNCED), b"{").unwrap();
        fs::write(root.join("a").join("0"), b"too short").unwrap();

        let chunks = Chunks::open(root.clone(), u64::MAX).unwrap();
        assert!(!root.join("b").exists() && !root.join("c").exists());
        assert_eq!(chunks.begin("a", "w1", &kproof, |_| true).unwrap(), [0, 1]);
        let early = chunks.assemble("a", &kproof, dir.path());
        assert_eq!(early.err(), Some(EdgeError::INCOMPLETE));

        // Complete by size, but not what was announced: everything is dropped.
        let block = vec![1; KPROOF_CHUNK_BYTES as usize];
        for index in 0..2 {
            chunks.put("a", &kproof, index, part(dir.path(), &block)).unwrap();
        }
        assert!(chunks.assemble("a", &kproof, dir.path()).is_err());
        assert!(!root.join("a").exists());
        assert_eq!(chunks.begin("a", "w1", &kproof, |_| true).unwrap(), [0, 1, 2]);
    }
}
