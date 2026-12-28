//! Reuse witness construction for an already verified pair of certificates.
//! Each reviewer owns a cache with the same lifetime as its pinned kernel pools.
//! No entry is a verdict. No entry is loaded from disk, R2 or a worker.

use super::{
    FrozenStatement, KProof, LeanPayload, LockError, LockedInput, PassedEvidence, Request,
};
use crate::guard_v2::ALLOWED_AXIOMS;
use crate::statement_lock::Frozen;
use pmev_contract::kproof_meta::SUBMISSION_MODULE;
use std::collections::VecDeque;
use std::mem::size_of_val;
use std::sync::{Arc, Mutex, PoisonError};

// Per environment. Leave large proofs on the normal uncached path. The item
// count separately bounds the bookkeeping for many tiny certificates.
const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_ENTRY_BYTES: usize = 2 * 1024 * 1024;
const MAX_ENTRIES: usize = 128;

pub(super) struct Candidate {
    pub(super) input: Arc<LockedInput>,
    // Only a fresh lock can be admitted after independent replay.
    fresh: Option<blake3::Hash>,
}

impl Candidate {
    pub(super) fn uncached(input: Arc<LockedInput>) -> Self {
        Self { input, fresh: None }
    }
}

pub(super) struct VerifiedLocks {
    secondary: bool,
    entries: Mutex<Entries>,
}

#[derive(Default)]
struct Entries {
    recent: VecDeque<Entry>,
    bytes: usize,
}

struct Entry {
    key: blake3::Hash,
    input: Arc<LockedInput>,
    bytes: usize,
}

impl VerifiedLocks {
    pub(super) fn new(secondary: bool) -> Self {
        Self {
            secondary,
            entries: Mutex::default(),
        }
    }

    pub(super) fn prepare(
        &self,
        payload: &LeanPayload,
        frozen: &FrozenStatement,
        proof: &KProof,
        central: &KProof,
    ) -> Result<Candidate, LockError> {
        let key = identity(payload, frozen, proof, central, self.secondary)?;
        let hit = self
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key);
        if let Some(input) = hit {
            return Ok(Candidate::uncached(input));
        }
        // Never hold the cache mutex across DAG processing or either kernel.
        let locked = Frozen::from_kproof(central.bytes(), &frozen.targets)?.lock(proof.bytes())?;
        let kernel = KProof::from_bytes(locked.kernel_bytes)
            .map_err(|err| LockError::Unconfirmed(format!("the locked proof: {err}")))?;
        Ok(Candidate {
            input: Arc::new(LockedInput {
                source_sha256: hex::encode(locked.source_sha256),
                kernel,
                roots: locked.roots,
                foreign_inductives: locked.foreign_inductives.into(),
            }),
            fresh: Some(key),
        })
    }

    pub(super) fn remember(&self, candidate: Candidate, accepted: &PassedEvidence) {
        let Some(key) = candidate.fresh else { return };
        let input = candidate.input;
        if accepted.kernel_sha256 != input.kernel.sha256()
            || input.kernel.bytes().len() > MAX_ENTRY_BYTES
        {
            return;
        }
        let bytes = retained_bytes(&input);
        if bytes > MAX_ENTRY_BYTES {
            return;
        }
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        // Another review may have finished the same lock in the meantime.
        if entries.get(key).is_some() {
            return;
        }
        while entries.recent.len() >= MAX_ENTRIES || entries.bytes + bytes > MAX_BYTES {
            let Some(old) = entries.recent.pop_back() else {
                return;
            };
            entries.bytes -= old.bytes;
        }
        entries.recent.push_front(Entry { key, input, bytes });
        entries.bytes += bytes;
    }
}

impl Entries {
    fn get(&mut self, key: blake3::Hash) -> Option<Arc<LockedInput>> {
        let index = self.recent.iter().position(|entry| entry.key == key)?;
        let entry = self.recent.remove(index)?;
        let input = Arc::clone(&entry.input);
        self.recent.push_front(entry);
        Some(input)
    }
}

fn retained_bytes(input: &LockedInput) -> usize {
    let names = input.roots.iter().chain(input.foreign_inductives.iter());
    size_of::<Entry>()
        + size_of::<LockedInput>()
        + 6 * size_of::<usize>() // three Arc allocations
        + input.source_sha256.capacity()
        + input.kernel.sha256().len()
        + input.kernel.bytes().len()
        + input.roots.capacity() * size_of::<String>()
        + size_of_val(input.foreign_inductives.as_ref())
        + names.map(String::capacity).sum::<usize>()
}

/// Both digests come from bytes in memory: the reopened attachment and this
/// review's trusted statement compilation. A changed compilation under the same
/// environment name is a miss. Request and delivery IDs belong to the new
/// receipt only. Destructure exhaustively so new policy fields need review.
fn identity(
    payload: &LeanPayload,
    frozen: &FrozenStatement,
    proof: &KProof,
    central: &KProof,
    secondary: bool,
) -> Result<blake3::Hash, LockError> {
    let LeanPayload {
        request,
        source: _, // payload.validate() checked content_sha256 against these bytes
        signatures,
        allowed_imports,
        required_modules,
        target_module,
        allow_sorry,
        submitter_member_id,
    } = payload;
    let Request {
        schema_version,
        request_id: _,
        project_id,
        bench_id,
        manifest_version,
        work_id,
        work_version,
        delivery_id: _,
        capability,
        environment_id,
        content_sha256,
    } = request;
    let targets: Vec<_> = frozen
        .targets
        .iter()
        .map(|target| (&target.constant, &target.expected_type))
        .collect();
    let mut hash = blake3::Hasher::new_derive_key("pmev-arbiter verified statement lock v1");
    // A structured encoding keeps every field and list boundary unambiguous.
    serde_json::to_writer(
        &mut hash,
        &(
            (
                schema_version,
                project_id,
                bench_id,
                manifest_version,
                work_id,
                work_version,
                capability,
                environment_id,
                content_sha256,
            ),
            (
                signatures,
                allowed_imports,
                required_modules,
                target_module,
                allow_sorry,
                submitter_member_id,
            ),
            (&frozen.source, targets, SUBMISSION_MODULE),
            (proof.sha256(), central.sha256(), ALLOWED_AXIOMS, secondary),
        ),
    )
    .map_err(|_| LockError::Unconfirmed("cannot identify the statement lock".into()))?;
    Ok(hash.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(id: usize) -> blake3::Hash {
        blake3::hash(&id.to_le_bytes())
    }

    fn remember(cache: &VerifiedLocks, id: usize, reserved: usize) {
        let bytes = include_bytes!("../statement_lock/samples/good.kproof.bin");
        let kernel = KProof::from_bytes(bytes.to_vec()).unwrap();
        let accepted = PassedEvidence {
            kernel_sha256: kernel.sha256().into(),
            foreign_inductives: Arc::default(),
        };
        let input = LockedInput {
            source_sha256: kernel.sha256().into(),
            kernel,
            roots: vec!["goal".into()],
            // Account for capacity held even by a short audit string.
            foreign_inductives: Arc::new([String::with_capacity(reserved)]),
        };
        let candidate = Candidate {
            input: Arc::new(input),
            fresh: Some(key(id)),
        };
        cache.remember(candidate, &accepted);
    }

    #[test]
    fn lock_cache_bounds_entries_and_bytes_and_evicts_least_recently_used() {
        let cache = VerifiedLocks::new(true);
        remember(&cache, 0, MAX_ENTRY_BYTES);
        assert_eq!(cache.entries.lock().unwrap().bytes, 0);
        for id in 0..MAX_ENTRIES {
            remember(&cache, id, 0);
        }
        let before = cache.entries.lock().unwrap().bytes;
        remember(&cache, 0, 0);
        assert_eq!(cache.entries.lock().unwrap().bytes, before);
        remember(&cache, MAX_ENTRIES, 0);
        {
            let mut entries = cache.entries.lock().unwrap();
            assert_eq!(entries.recent.len(), MAX_ENTRIES);
            assert!(entries.get(key(0)).is_some());
            assert!(entries.get(key(1)).is_none());
        }
        let count = 2 * MAX_BYTES / MAX_ENTRY_BYTES;
        for id in 0..count {
            remember(&cache, MAX_ENTRIES + 1 + id, MAX_ENTRY_BYTES / 2);
        }
        let entries = cache.entries.lock().unwrap();
        assert!(entries.bytes <= MAX_BYTES);
        assert_eq!(entries.recent.len(), count - 1);
        assert_eq!(
            entries.bytes,
            entries.recent.iter().map(|item| item.bytes).sum::<usize>()
        );
    }
}
