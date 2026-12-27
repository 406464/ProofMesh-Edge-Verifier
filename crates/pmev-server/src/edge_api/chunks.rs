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
use std::time::Duration;

const ANNOUNCED: &str = "announced.json";

/// Unfinished uploads of one member, who may have many nodes.
const MAX_MEMBER_UPLOADS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sender {
    pub worker_id: String,
    /// In lower case.
    pub member_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Announced {
    sender: Sender,
    kproof: KproofReport,
}

/// How far an upload got, see decision D36.
#[derive(Debug, Clone, Copy)]
struct Progress {
    /// Most chunks ever held at once. Sending some again, or starting over, is none.
    most: usize,
    at_ms: u64,
}

#[derive(Debug, Default)]
struct State {
    held: HashMap<String, Announced>,
    /// Outlives a failed upload: its lease is not worth more time for a second one.
    progress: HashMap<String, Progress>,
}

pub struct Chunks {
    dir: PathBuf,
    /// Limit for the announced sizes of all unfinished uploads together.
    budget: u64,
    /// How long an upload may go without a new chunk.
    stall: Duration,
    state: Mutex<State>,
}

impl Chunks {
    /// Continue with the uploads a previous process left behind. The time it was not
    /// running does not count as a stall.
    pub fn open(dir: PathBuf, budget: u64, stall: Duration, now_ms: u64) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        let mut state = State::default();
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
                    state.held.insert(lease_id, announced);
                }
                _ => fs::remove_dir_all(entry.path())?,
            }
        }
        let chunks = Self {
            dir,
            budget,
            stall,
            state: Mutex::default(),
        };
        for (lease_id, Announced { kproof, .. }) in &state.held {
            let most = chunks.received(lease_id, kproof);
            let progress = Progress {
                most,
                at_ms: now_ms,
            };
            state.progress.insert(lease_id.clone(), progress);
        }
        *chunks.lock() = state;
        Ok(chunks)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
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

    fn received(&self, lease_id: &str, kproof: &KproofReport) -> usize {
        kproof.chunk_count() as usize - self.missing(lease_id, kproof).len()
    }

    /// How much longer the lease may live without a new chunk. `None` when it has not
    /// begun an upload.
    pub fn time_left_ms(&self, lease_id: &str, now_ms: u64) -> Option<u64> {
        let since = self.lock().progress.get(lease_id)?.at_ms;
        let stall = u64::try_from(self.stall.as_millis()).unwrap_or(u64::MAX);
        Some(since.saturating_add(stall).saturating_sub(now_ms))
    }

    /// The server had no room for a chunk. The node starts to wait anew.
    pub fn excuse(&self, lease_id: &str, now_ms: u64) {
        if let Some(progress) = self.lock().progress.get_mut(lease_id) {
            progress.at_ms = progress.at_ms.max(now_ms);
        }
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
        sender: Sender,
        kproof: &KproofReport,
        now_ms: u64,
        alive: impl Fn(&str) -> bool,
    ) -> Result<Vec<u32>, EdgeError> {
        let wanted = Announced {
            sender,
            kproof: kproof.clone(),
        };
        let mut state = self.lock();
        let State { held, progress } = &mut *state;
        if held.get(lease_id) == Some(&wanted) {
            return Ok(self.missing(lease_id, kproof));
        }
        progress.retain(|id, _| id == lease_id || alive(id));
        self.drop_dead(held, |id| id != lease_id && alive(id));
        if held.contains_key(lease_id) {
            return Err(EdgeError::busy(5));
        }
        let reserved: u64 = held.values().map(|a| a.kproof.encoded_size_bytes).sum();
        let mut senders = held.values().map(|a| &a.sender);
        let of_member = |of: &&Sender| of.member_id == wanted.sender.member_id;
        if senders.clone().filter(of_member).count() >= MAX_MEMBER_UPLOADS
            || senders.any(|of| of.worker_id == wanted.sender.worker_id)
            || reserved.saturating_add(kproof.encoded_size_bytes) > self.budget
        {
            return Err(EdgeError::busy(30));
        }
        let directory = self.dir.join(lease_id);
        let text = serde_json::to_vec(&wanted).map_err(|_| EdgeError::INTERNAL)?;
        let temp_announced = directory.join(".announced.tmp");
        let final_announced = directory.join(ANNOUNCED);
        let persisted = fs::create_dir_all(&directory)
            .and_then(|()| fs::write(&temp_announced, text))
            .and_then(|()| fs::rename(&temp_announced, &final_announced));
        if let Err(error) = persisted {
            // Avoid leaking an orphan upload directory or half-written `announced.json` on ENOSPC.
            let _ = fs::remove_dir_all(&directory);
            return Err(disk(error));
        }
        held.insert(lease_id.to_owned(), wanted);
        progress.entry(lease_id.to_owned()).or_insert(Progress {
            most: 0,
            at_ms: now_ms,
        });
        Ok(self.missing(lease_id, kproof))
    }

    /// Keep a chunk whose size and digest were checked. A repeated one replaces the first.
    pub fn put(
        &self,
        lease_id: &str,
        kproof: &KproofReport,
        index: u32,
        part: StoredPart,
        now_ms: u64,
    ) -> Result<Vec<u32>, EdgeError> {
        let mut state = self.lock();
        // Replaced or given up while the chunk was on its way.
        if state.held.get(lease_id).map(|a| &a.kproof) != Some(kproof) {
            return Err(EdgeError::busy(1));
        }
        if let Err(failed) = part.file.persist(self.path(lease_id, index)) {
            drop(state);
            self.excuse(lease_id, now_ms);
            return Err(disk(failed.error));
        }
        let missing = self.missing(lease_id, kproof);
        let received = kproof.chunk_count() as usize - missing.len();
        if let Some(progress) = state.progress.get_mut(lease_id) {
            if received > progress.most {
                *progress = Progress {
                    most: received,
                    at_ms: now_ms,
                };
            }
        }
        Ok(missing)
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
            let state = self.lock();
            if state.held.get(lease_id).map(|a| &a.kproof) != Some(kproof)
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
                self.drop_dead(&mut self.lock().held, |id| id != lease_id);
            }
            error.into()
        })
    }

    pub fn forget(&self, lease_id: &str) {
        self.sweep(|id| id != lease_id);
    }

    /// Delete the uploads of leases that are over.
    pub fn sweep(&self, alive: impl Fn(&str) -> bool) {
        let mut state = self.lock();
        state.progress.retain(|id, _| alive(id));
        self.drop_dead(&mut state.held, alive);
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

    const STALL: Duration = Duration::from_millis(100);

    /// Two full chunks and one of a single byte.
    fn report(fill: char) -> KproofReport {
        KproofReport {
            kproof_sha256: fill.to_string().repeat(64),
            kproof_size_bytes: MAX_DIRECT_KPROOF_BYTES + 1,
            encoding: BlobEncoding::Identity,
            encoded_size_bytes: MAX_DIRECT_KPROOF_BYTES + 1,
        }
    }

    /// Workers of different members.
    fn sender(worker_id: &str) -> Sender {
        Sender {
            worker_id: worker_id.into(),
            member_id: format!("member of {worker_id}"),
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
        let chunks = Chunks::open(dir.path().join("c"), budget, STALL, 0).unwrap();
        let all = [0, 1, 2];
        assert_eq!(
            chunks
                .begin("a", sender("w1"), &report('a'), 0, |_| true)
                .unwrap(),
            all
        );
        assert!(is_busy(chunks.begin(
            "b",
            sender("w1"),
            &report('b'),
            0,
            |_| true
        )));
        assert_eq!(
            chunks
                .begin("b", sender("w2"), &report('b'), 0, |_| true)
                .unwrap(),
            all
        );
        assert!(is_busy(chunks.begin(
            "c",
            sender("w3"),
            &report('c'),
            0,
            |_| true
        )));
        // The lease of the first is over, which makes room.
        let alive = |id: &str| id != "a";
        assert_eq!(
            chunks
                .begin("c", sender("w3"), &report('c'), 0, alive)
                .unwrap(),
            all
        );
        assert!(!dir.path().join("c").join("a").exists());
        chunks.sweep(|_| false);
        assert_eq!(fs::read_dir(dir.path().join("c")).unwrap().count(), 0);
    }

    #[test]
    fn a_member_with_many_nodes_leaves_room_for_others() {
        let dir = tempfile::tempdir().unwrap();
        let chunks = Chunks::open(dir.path().join("c"), u64::MAX, STALL, 0).unwrap();
        let begin = |lease_id: &str, worker_id: &str, member_id: &str| {
            let sender = Sender {
                worker_id: worker_id.into(),
                member_id: member_id.into(),
            };
            chunks.begin(lease_id, sender, &report('a'), 0, |_| true)
        };
        for n in 0..MAX_MEMBER_UPLOADS {
            begin(&format!("l{n}"), &format!("w{n}"), "m1").unwrap();
        }
        assert!(is_busy(begin("more", "more", "m1")));
        begin("other", "other", "m2").unwrap();
        // An upload that has its place goes on.
        begin("l0", "w0", "m1").unwrap();
    }

    #[test]
    fn waiting_for_the_server_is_no_stall() {
        let dir = tempfile::tempdir().unwrap();
        let chunks = Chunks::open(dir.path().join("c"), u64::MAX, STALL, 0).unwrap();
        chunks.excuse("a", 0);
        assert_eq!(chunks.time_left_ms("a", 0), None);
        chunks
            .begin("a", sender("w1"), &report('a'), 0, |_| true)
            .unwrap();
        chunks.excuse("a", 90);
        assert_eq!(chunks.time_left_ms("a", 120), Some(70));
        chunks.excuse("a", 50);
        assert_eq!(chunks.time_left_ms("a", 120), Some(70));
    }

    #[test]
    fn only_new_chunks_give_an_upload_more_time() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("c");
        let chunks = Chunks::open(root.clone(), u64::MAX, STALL, 0).unwrap();
        let kproof = report('a');
        let block = vec![1; KPROOF_CHUNK_BYTES as usize];
        let begin =
            |kproof: &KproofReport, now| chunks.begin("a", sender("w1"), kproof, now, |_| true);
        let put = |index: u32, now| {
            let bytes = if index == 2 { &block[..1] } else { &block[..] };
            let chunk = part(dir.path(), bytes);
            chunks.put("a", &kproof, index, chunk, now).unwrap();
            chunks.time_left_ms("a", now)
        };
        assert_eq!(chunks.time_left_ms("a", 0), None);
        begin(&kproof, 1_000).unwrap();
        begin(&kproof, 1_050).unwrap();
        assert_eq!(chunks.time_left_ms("a", 1_050), Some(50));
        assert_eq!(put(2, 1_060), Some(100));
        assert_eq!(put(2, 1_090), Some(70));
        // Starting over with something else is no progress before it gets further.
        begin(&report('b'), 1_100).unwrap();
        assert_eq!(begin(&kproof, 1_110).unwrap(), [0, 1, 2]);
        assert_eq!(put(2, 1_120), Some(40));
        assert_eq!(put(0, 1_130), Some(100));
        assert_eq!(put(1, 1_140), Some(100));
        // Neither is a complete upload of something else than announced.
        assert!(chunks.assemble("a", &kproof, dir.path()).is_err());
        begin(&kproof, 1_150).unwrap();
        for index in 0..3 {
            assert_eq!(put(index, 1_150), Some(90));
        }
        assert_eq!(chunks.time_left_ms("a", 1_240), Some(0));
        assert_eq!(chunks.time_left_ms("a", u64::MAX), Some(0));

        // The time without a server does not count, what was received does.
        let again = Chunks::open(root, u64::MAX, STALL, 5_000).unwrap();
        assert_eq!(again.time_left_ms("a", 5_000), Some(100));
        let chunk = part(dir.path(), &block);
        again.put("a", &kproof, 0, chunk, 5_010).unwrap();
        assert_eq!(again.time_left_ms("a", 5_010), Some(90));
        again.forget("a");
        assert_eq!(again.time_left_ms("a", 5_010), None);
    }

    #[test]
    fn a_reopened_directory_continues_and_drops_what_makes_no_sense() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("c");
        let chunks = Chunks::open(root.clone(), u64::MAX, STALL, 0).unwrap();
        let kproof = report('a');
        chunks
            .begin("a", sender("w1"), &kproof, 0, |_| true)
            .unwrap();
        let last = part(dir.path(), b"x");
        assert_eq!(chunks.put("a", &kproof, 2, last, 0).unwrap(), [0, 1]);
        // Replaced by another announcement while this chunk was on its way.
        assert!(is_busy(chunks.put(
            "a",
            &report('b'),
            2,
            part(dir.path(), b"x"),
            0
        )));
        assert!(is_busy(chunks.put(
            "b",
            &kproof,
            2,
            part(dir.path(), b"x"),
            0
        )));
        drop(chunks);
        // A process that ended in the middle of starting an upload, or of writing.
        fs::create_dir(root.join("b")).unwrap();
        fs::create_dir(root.join("c")).unwrap();
        fs::write(root.join("c").join(ANNOUNCED), b"{").unwrap();
        fs::write(root.join("a").join("0"), b"too short").unwrap();

        let chunks = Chunks::open(root.clone(), u64::MAX, STALL, 0).unwrap();
        assert!(!root.join("b").exists() && !root.join("c").exists());
        assert_eq!(
            chunks
                .begin("a", sender("w1"), &kproof, 0, |_| true)
                .unwrap(),
            [0, 1]
        );
        let early = chunks.assemble("a", &kproof, dir.path());
        assert_eq!(early.err(), Some(EdgeError::INCOMPLETE));

        // Complete by size, but not what was announced: everything is dropped.
        let block = vec![1; KPROOF_CHUNK_BYTES as usize];
        for index in 0..2 {
            chunks
                .put("a", &kproof, index, part(dir.path(), &block), 0)
                .unwrap();
        }
        assert!(chunks.assemble("a", &kproof, dir.path()).is_err());
        assert!(!root.join("a").exists());
        assert_eq!(
            chunks
                .begin("a", sender("w1"), &kproof, 0, |_| true)
                .unwrap(),
            [0, 1, 2]
        );
    }
}
