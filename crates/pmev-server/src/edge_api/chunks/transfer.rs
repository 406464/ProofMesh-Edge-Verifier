use super::{
    disk, Announced, Chunks, Progress, Sender, State, ANNOUNCED, MAX_MEMBER_UPLOADS, QUEUED,
};
use crate::edge_api::upload::{self, PartSpec, StoredPart, UploadError};
use crate::edge_api::vault::open_regular;
use crate::edge_api::EdgeError;
use pmev_contract::edge_v2::KproofReport;
use std::fs;
use std::io;
use std::path::Path;

impl Chunks {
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
        let State {
            held,
            queued,
            progress,
        } = &mut *state;
        if held.get(lease_id) == Some(&wanted) {
            return Ok(self.missing(lease_id, kproof));
        }
        if queued.get(lease_id).is_some_and(|entry| entry != &wanted) {
            return Err(EdgeError::INVALID);
        }
        progress.retain(|id, _| id == lease_id || alive(id));
        self.drop_dead(held, |id| id != lease_id && alive(id));
        self.drop_dead(queued, |id| id == lease_id || alive(id));
        if held.contains_key(lease_id) {
            return Err(EdgeError::busy(5));
        }
        if held
            .values()
            .any(|a| a.sender.worker_id == wanted.sender.worker_id)
        {
            return Err(EdgeError::busy(30));
        }
        if queued.contains_key(lease_id) {
            // Promotion neither consumes a second reservation nor resets the
            // stall clock. A queued entry alone never authorizes a data write.
            let dir = self.dir.join(lease_id);
            fs::rename(dir.join(QUEUED), dir.join(ANNOUNCED)).map_err(disk)?;
            queued.remove(lease_id);
        } else {
            // Do not let another client using this worker jump the queue
            // between completion and promotion. The current upload can restart.
            if (!progress.contains_key(lease_id)
                && queued
                    .values()
                    .any(|a| a.sender.worker_id == wanted.sender.worker_id))
                || !self.fits(held, queued, &wanted)
            {
                return Err(EdgeError::busy(30));
            }
            self.persist(lease_id, &wanted, ANNOUNCED)?;
        }
        held.insert(lease_id.to_owned(), wanted);
        progress.entry(lease_id.to_owned()).or_insert(Progress {
            most: 0,
            at_ms: now_ms,
        });
        Ok(self.missing(lease_id, kproof))
    }

    /// Reserve only the next certificate behind a live upload by the very
    /// same sender. Lack of room leaves the ordinary renewal unchanged.
    pub fn reserve_next(
        &self,
        lease_id: &str,
        sender: Sender,
        kproof: &KproofReport,
        now_ms: u64,
        alive: impl Fn(&str) -> Result<bool, EdgeError>,
    ) -> Result<bool, EdgeError> {
        let wanted = Announced {
            sender,
            kproof: kproof.clone(),
        };
        let mut state = self.lock();
        let State {
            held,
            queued,
            progress,
        } = &mut *state;
        if let Some(old) = queued.get(lease_id) {
            return Ok(old == &wanted);
        }
        if progress.contains_key(lease_id)
            || queued
                .values()
                .any(|a| a.sender.worker_id == wanted.sender.worker_id)
            || !self.fits(held, queued, &wanted)
        {
            return Ok(false);
        }
        let mut has_predecessor = false;
        for (id, entry) in held.iter() {
            if entry.sender == wanted.sender && alive(id)? {
                has_predecessor = true;
                break;
            }
        }
        if !has_predecessor {
            return Ok(false);
        }
        // Waiting for the lock or checking the predecessor can outlast this lease.
        if !alive(lease_id)? {
            return Err(EdgeError::STALE);
        }
        self.persist(lease_id, &wanted, QUEUED)?;
        queued.insert(lease_id.to_owned(), wanted);
        progress.insert(
            lease_id.to_owned(),
            Progress {
                most: 0,
                at_ms: now_ms,
            },
        );
        Ok(true)
    }

    fn fits(
        &self,
        held: &std::collections::HashMap<String, Announced>,
        queued: &std::collections::HashMap<String, Announced>,
        wanted: &Announced,
    ) -> bool {
        let all = held.values().chain(queued.values());
        let reserved = all.clone().fold(0u64, |sum, a| {
            sum.saturating_add(a.kproof.encoded_size_bytes)
        });
        all.filter(|a| a.sender.member_id == wanted.sender.member_id)
            .count()
            < MAX_MEMBER_UPLOADS
            && reserved.saturating_add(wanted.kproof.encoded_size_bytes) <= self.budget
    }

    fn persist(&self, lease_id: &str, wanted: &Announced, name: &str) -> Result<(), EdgeError> {
        let directory = self.dir.join(lease_id);
        let text = serde_json::to_vec(wanted).map_err(|_| EdgeError::INTERNAL)?;
        let temp_announced = directory.join(".announced.tmp");
        let final_announced = directory.join(name);
        let persisted = fs::create_dir_all(&directory)
            .and_then(|()| fs::write(&temp_announced, text))
            .and_then(|()| fs::rename(&temp_announced, &final_announced));
        if let Err(error) = persisted {
            // Never leave a partially written announcement behind.
            let _ = fs::remove_dir_all(&directory);
            return Err(disk(error));
        }
        Ok(())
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
}
