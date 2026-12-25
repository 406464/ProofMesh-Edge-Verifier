use crate::common::*;
use pmev_contract::pm_v1::{FailureClass, InternalJobState, JobState, Outcome};
use pmev_store::*;
use std::sync::Barrier;

/// A job whose certificate is with the center.
fn uploaded(f: &Fixture) -> JobLease {
    f.enqueue("r");
    let lease = f.run("a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    lease
}

fn open(f: &Fixture, lease: &JobLease, state: &[u8]) -> Result<bool> {
    f.store
        .open_quorum(&lease.lease_ref(), &lease.worker_id, state.to_vec(), T0)
}

fn update(
    f: &Fixture,
    lease: &JobLease,
    revision: u64,
    state: &[u8],
    audits: &[(&str, bool)],
) -> Result<u64> {
    let audits = audits.iter().map(|(w, ok)| (w.to_string(), *ok)).collect();
    f.store.update_quorum(
        &lease.lease_ref(),
        &lease.worker_id,
        revision,
        state.to_vec(),
        audits,
        T0,
    )
}

fn audits(f: &Fixture, worker: &str) -> (u32, u32) {
    let w = f.store.worker(worker).unwrap().unwrap();
    (w.spot_audit_passed, w.spot_audit_failed)
}

fn not_permitted<T: std::fmt::Debug>(result: Result<T>) {
    assert!(
        matches!(result, Err(StoreError::VerdictNotPermitted(_))),
        "{result:?}"
    );
}

#[test]
fn a_certificate_of_any_size_goes_to_the_center() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.run("a", T0);
    let huge = WorkerReport::KproofUploaded {
        sha256: sha("huge"),
        size_bytes: 1 << 34,
    };
    assert_eq!(
        f.submit(&lease, huge, T0),
        Ok(SubmitOutcome::VerifyingCentral)
    );
    let pending = f.store.pending_verifications(None, 10).unwrap();
    assert_eq!(pending.len(), 1);
    assert!(!pending[0].has_quorum);
    for other in ["b", "c"] {
        assert_eq!(f.try_claim(other, T0), None);
    }
    f.settle(&lease, Outcome::Passed, None, T0).unwrap();
}

#[test]
fn state_survives_a_restart_byte_for_byte() {
    let f = Fixture::new();
    let lease = uploaded(&f);
    assert_eq!(f.store.quorum(&lease.lease_id).unwrap(), None);
    assert_eq!(open(&f, &lease, &[0, 255, 7]), Ok(true));
    assert_eq!(open(&f, &lease, b"second draw"), Ok(false));
    let f = f.reopen();
    let stored = f.store.open_quorums(10).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].lane_id, LANE);
    assert_eq!(stored[0].lease.lease_ref(), lease.lease_ref());
    assert_eq!(stored[0].lease.worker_id, "a");
    assert_eq!((stored[0].revision, stored[0].open), (1, true));
    assert_eq!(stored[0].state, [0, 255, 7]);
    assert_eq!(update(&f, &lease, 1, b"two", &[]), Ok(2));
    let f = f.reopen();
    let stored = f.store.quorum(&lease.lease_id).unwrap().unwrap();
    assert_eq!((stored.revision, stored.state.as_slice()), (2, &b"two"[..]));
    assert!(f.store.pending_verifications(None, 10).unwrap()[0].has_quorum);
}

#[test]
fn a_lost_race_changes_nothing() {
    let f = Fixture::new();
    let lease = uploaded(&f);
    assert_eq!(
        update(&f, &lease, 1, b"x", &[]),
        Err(StoreError::RevisionConflict)
    );
    open(&f, &lease, b"one").unwrap();
    assert_eq!(update(&f, &lease, 1, b"two", &[("b", true)]), Ok(2));
    for revision in [0, 1, 3] {
        assert_eq!(
            update(&f, &lease, revision, b"late", &[("b", true)]),
            Err(StoreError::RevisionConflict)
        );
    }
    assert_eq!(audits(&f, "b"), (1, 0));
    // An unknown voter rolls everything back.
    assert_eq!(
        update(&f, &lease, 2, b"bad", &[("c", false), ("nobody", true)]),
        Err(StoreError::UnknownWorker)
    );
    assert_eq!(audits(&f, "c"), (0, 0));
    let stored = f.store.quorum(&lease.lease_id).unwrap().unwrap();
    assert_eq!((stored.revision, stored.state.as_slice()), (2, &b"two"[..]));
}

#[test]
fn no_concurrent_update_is_lost() {
    const THREADS: usize = 8;
    const ROUNDS: usize = 10;
    let f = Fixture::new();
    let lease = uploaded(&f);
    let start = Barrier::new(THREADS);
    let opened = std::thread::scope(|s| {
        let all: Vec<_> = (0..THREADS)
            .map(|_| {
                s.spawn(|| {
                    start.wait();
                    let first = open(&f, &lease, &[0]).unwrap();
                    for _ in 0..ROUNDS {
                        loop {
                            let now = f.store.quorum(&lease.lease_id).unwrap().unwrap();
                            let next = [now.state[0] + 1];
                            match update(&f, &lease, now.revision, &next, &[("b", true)]) {
                                Ok(_) => break,
                                Err(StoreError::RevisionConflict) => {}
                                Err(err) => panic!("{err}"),
                            }
                        }
                    }
                    first
                })
            })
            .collect();
        all.into_iter()
            .map(|t| t.join().unwrap())
            .filter(|first| *first)
            .count()
    });
    assert_eq!(opened, 1);
    let total = THREADS * ROUNDS;
    let stored = f.store.quorum(&lease.lease_id).unwrap().unwrap();
    assert_eq!(usize::from(stored.state[0]), total);
    assert_eq!(stored.revision, total as u64 + 1);
    assert_eq!(audits(&f, "b"), (total as u32, 0));
}

#[test]
fn a_quorum_settles_only_as_infra_fault() {
    let f = Fixture::new();
    let lease = uploaded(&f);
    open(&f, &lease, b"endorsed").unwrap();
    not_permitted(f.settle(&lease, Outcome::Passed, None, T0));
    not_permitted(f.settle(
        &lease,
        Outcome::Failed,
        Some(FailureClass::ProofRejected),
        T0,
    ));
    let job = f.store.job(LANE, "r").unwrap().unwrap();
    assert_eq!(job.state, InternalJobState::VerifyingCentral);
    let class = Some(FailureClass::Environment);
    f.settle(&lease, Outcome::InfraFault, class, T0).unwrap();
    let view = f.store.job_status(LANE, "r").unwrap().unwrap().view;
    view.validate().unwrap();
    assert_eq!((view.state, view.attempts), (JobState::Completed, 1));

    stale(update(&f, &lease, 1, b"late", &[("b", false)]));
    stale(open(&f, &lease, b"again"));
    assert_eq!(audits(&f, "b"), (0, 0));
    assert_eq!(f.store.open_quorums(10).unwrap(), []);
    let kept = f.store.quorum(&lease.lease_id).unwrap().unwrap();
    assert_eq!(
        (kept.open, kept.state.as_slice()),
        (false, &b"endorsed"[..])
    );
    f.store.prune_settled(T0 + 1, 10).unwrap();
    assert_eq!(f.store.quorum(&lease.lease_id).unwrap(), None);
}

#[test]
fn losing_the_lease_closes_the_quorum() {
    let end: [fn(&Fixture, &JobLease); 2] = [
        |f, _| {
            let order = QuarantineOrder {
                worker_id: "a".into(),
                reason: "canary".into(),
                canary_kind: None,
                sample_request_id: None,
            };
            assert_eq!(f.store.quarantine_worker(order, T0), Ok(1));
        },
        |f, lease| {
            f.store
                .reject_evidence(&lease.lease_ref(), "a", "damaged", T0)
                .unwrap();
        },
    ];
    for end in end {
        let f = Fixture::new();
        let lease = uploaded(&f);
        open(&f, &lease, b"one").unwrap();
        end(&f, &lease);
        stale(update(&f, &lease, 1, b"two", &[]));
        assert_eq!(f.store.open_quorums(10).unwrap(), []);
        // The next certificate is judged by itself.
        let next = f.run("b", T0 + TTL);
        f.submit(&next, kproof(), T0 + TTL).unwrap();
        assert!(!f.store.pending_verifications(None, 10).unwrap()[0].has_quorum);
        f.settle(&next, Outcome::Passed, None, T0 + TTL).unwrap();
    }
}

#[test]
fn only_an_uploaded_certificate_may_get_a_quorum() {
    let f = Fixture::new();
    let mut glue = job("glue", FORMAL);
    glue.schedule.escalation_allowed = false;
    f.store.enqueue(glue, T0).unwrap();
    let lease = f.run("a", T0);
    stale(open(&f, &lease, b"running"));
    f.submit(&lease, kproof(), T0).unwrap();
    not_permitted(open(&f, &lease, b"glue"));
    f.settle(&lease, Outcome::Passed, None, T0).unwrap();

    f.enqueue("r");
    let lease = f.run("a", T0);
    let ends = f.submit(&lease, oom(None), T0).unwrap();
    assert!(matches!(ends, SubmitOutcome::NeedsReceipt { .. }));
    not_permitted(open(&f, &lease, b"no certificate"));
}

#[test]
fn bad_arguments_are_refused() {
    let f = Fixture::new();
    let lease = uploaded(&f);
    for size in [0, 4 * 1024 * 1024 + 1] {
        let refused = open(&f, &lease, &vec![1; size]);
        assert!(matches!(refused, Err(StoreError::Invalid(_))), "{size}");
    }
    for other in altered(&lease.lease_ref()) {
        stale(f.store.open_quorum(&other, "a", vec![1], T0));
    }
    stale(f.store.open_quorum(&lease.lease_ref(), "b", vec![1], T0));
    assert_eq!(open(&f, &lease, &vec![1; 4 * 1024 * 1024]), Ok(true));
    let twice = update(&f, &lease, 1, b"x", &[("b", true), ("b", true)]);
    assert!(matches!(twice, Err(StoreError::Invalid(_))));
    assert!(matches!(
        update(&f, &lease, u64::MAX, b"x", &[]),
        Err(StoreError::Invalid(_))
    ));
}
