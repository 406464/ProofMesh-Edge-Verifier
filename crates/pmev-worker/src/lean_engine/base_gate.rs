//! Coordinate cold builds of a base view. The cache remains the only source of hits.

use std::collections::HashSet;
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::Duration;

use super::{FetchError, FetchFailure, Hash, JobControl};

#[derive(Default)]
pub(super) struct BaseGate {
    building: Mutex<HashSet<Hash>>,
    changed: Condvar,
    #[cfg(test)]
    waited: std::sync::atomic::AtomicBool,
}

pub(super) enum Access<'a, T> {
    Hit(T),
    Build(Permit<'a>),
}

/// Keep this alive until the new view is published or the build is abandoned.
pub(super) struct Permit<'a> {
    gate: &'a BaseGate,
    key: Hash,
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.gate
            .building
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
        self.gate.changed.notify_all();
    }
}

impl BaseGate {
    /// Run the caller's cache checks outside the gate. A waiter always looks up
    /// the view for itself, even after a successful build by another job.
    pub(super) fn acquire<T>(
        &self,
        key: Hash,
        control: &JobControl,
        mut lookup: impl FnMut() -> Result<Option<T>, FetchFailure>,
    ) -> Result<Access<'_, T>, FetchFailure> {
        let check = || {
            if control.cancelled() {
                return Err(FetchError::Cancelled);
            }
            Ok(())
        };
        let mut permit = None;
        loop {
            check()?;
            let cached = lookup()?;
            check()?;
            if let Some(view) = cached {
                return Ok(Access::Hit(view));
            }
            if let Some(owner) = permit.take() {
                return Ok(Access::Build(owner));
            }

            let mut building = self.building.lock().unwrap_or_else(PoisonError::into_inner);
            if building.insert(key) {
                // A previous owner may have published between our miss and
                // this insertion. Check again before starting any download.
                permit = Some(Permit { gate: self, key });
                continue;
            }
            while building.contains(&key) {
                check()?;
                #[cfg(test)]
                self.waited
                    .store(true, std::sync::atomic::Ordering::Release);
                building = self
                    .changed
                    .wait_timeout(building, Duration::from_millis(50))
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Instant;

    use super::*;
    use crate::loop_runner::Stop;

    const TIMEOUT: Duration = Duration::from_secs(5);

    fn control() -> JobControl {
        JobControl::new(Instant::now() + TIMEOUT)
    }

    fn reserve(gate: &BaseGate, key: Hash) -> Permit<'_> {
        match gate.acquire(key, &control(), || Ok(None::<()>)).unwrap() {
            Access::Build(permit) => permit,
            Access::Hit(()) => panic!("unexpected cache hit"),
        }
    }

    fn wait_for_waiter(gate: &BaseGate) {
        let until = Instant::now() + TIMEOUT;
        while !gate.waited.load(Ordering::Acquire) {
            assert!(Instant::now() < until, "no waiter arrived");
            thread::yield_now();
        }
    }

    #[test]
    fn hot_hits_bypass_the_gate() {
        let gate = BaseGate::default();
        let (tx, rx) = mpsc::channel();
        thread::scope(|scope| {
            let locked = gate.building.lock().unwrap();
            scope.spawn(|| {
                let hit = gate.acquire(blake3::hash(b"a"), &control(), || Ok(Some(7)));
                tx.send(matches!(hit, Ok(Access::Hit(7)))).unwrap();
            });
            let result = rx.recv_timeout(TIMEOUT);
            drop(locked);
            assert!(result.unwrap());
        });
    }

    #[test]
    fn rechecks_the_miss_after_reserving_and_releases_on_error() {
        let gate = BaseGate::default();
        let key = blake3::hash(b"a");
        let mut checks = 0;
        let result = gate.acquire(key, &control(), || {
            assert!(gate.building.try_lock().is_ok());
            checks += 1;
            Ok((checks == 2).then_some(7))
        });
        assert!(matches!(result, Ok(Access::Hit(7))));
        assert!(gate.building.lock().unwrap().is_empty());

        let result = gate.acquire(key, &control(), || {
            if gate.building.lock().unwrap().contains(&key) {
                Err(FetchFailure::Conflict)
            } else {
                Ok(None::<()>)
            }
        });
        assert!(matches!(result, Err(FetchFailure::Conflict)));
        assert!(gate.building.lock().unwrap().is_empty());
    }

    #[test]
    fn waiter_uses_its_own_lookup_after_publication() {
        let gate = BaseGate::default();
        let key = blake3::hash(b"a");
        let published = AtomicBool::new(false);
        thread::scope(|scope| {
            let owner = reserve(&gate, key);
            let waiter = scope.spawn(|| {
                let hit = gate.acquire(key, &control(), || {
                    Ok(published.load(Ordering::Acquire).then_some(7))
                });
                assert!(matches!(hit, Ok(Access::Hit(7))));
            });
            wait_for_waiter(&gate);
            published.store(true, Ordering::Release);
            drop(owner);
            waiter.join().unwrap();
        });
    }

    #[test]
    fn waiter_takes_over_when_the_owner_did_not_publish() {
        let gate = BaseGate::default();
        let key = blake3::hash(b"a");
        thread::scope(|scope| {
            let owner = reserve(&gate, key);
            let waiter = scope.spawn(|| reserve(&gate, key));
            wait_for_waiter(&gate);
            drop(owner);
            let replacement = waiter.join().unwrap();
            assert!(gate.building.lock().unwrap().contains(&key));
            drop(replacement);
        });
        assert!(gate.building.lock().unwrap().is_empty());
    }

    #[test]
    fn cancelling_a_waiter_leaves_the_builder_and_other_keys_alone() {
        let gate = BaseGate::default();
        let key = blake3::hash(b"a");
        let waiting = control();
        let (finished, done) = mpsc::channel();
        thread::scope(|scope| {
            let owner = reserve(&gate, key);
            let other = reserve(&gate, blake3::hash(b"b"));
            scope.spawn(|| {
                let result = gate.acquire(key, &waiting, || Ok(None::<()>));
                finished
                    .send(matches!(
                        result,
                        Err(FetchFailure::Fetch(FetchError::Cancelled))
                    ))
                    .unwrap();
            });
            wait_for_waiter(&gate);
            waiting.stop(Stop::HostBusy);
            assert!(done.recv_timeout(TIMEOUT).unwrap());
            assert_eq!(gate.building.lock().unwrap().len(), 2);
            drop((owner, other));
        });
        assert!(gate.building.lock().unwrap().is_empty());
    }
}
