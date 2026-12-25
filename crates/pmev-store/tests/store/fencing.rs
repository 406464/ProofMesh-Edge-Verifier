use crate::common::*;
use pmev_contract::{pm_v1::Outcome, tier::MemoryTier};
use pmev_store::*;

#[test]
fn a_lease_is_over_at_its_expiry_even_if_not_reaped() {
    let f = Fixture::new();
    f.enqueue("claimed");
    let claimed = f.claim("a", T0);
    let r = claimed.lease_ref();
    assert_eq!(claimed.expires_at_ms, T0 + TTL);
    stale(f.store.start(&r, "a", TTL, T0 + TTL));
    stale(f.store.decline(&r, "a", None, T0 + TTL));
    f.store.start(&r, "a", TTL, T0 + TTL - 1).unwrap();

    let end = T0 + 2 * TTL - 1;
    f.store.leased_payload(&r, "a", end - 1).unwrap();
    stale(f.store.leased_payload(&r, "a", end));
    stale(f.store.renew(&r, "a", TTL, end));
    stale(f.submit(&claimed, kproof(), end));
    assert_eq!(
        f.store.reap_expired(end - 1, 10).unwrap(),
        ReapSummary::default()
    );
    assert_eq!(
        f.submit(&claimed, kproof(), end - 1),
        Ok(SubmitOutcome::VerifyingCentral)
    );
}

#[test]
fn every_lease_field_is_checked() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.run("a", T0);
    let check = |r: &pmev_contract::edge_v2::LeaseRef, worker: &str| {
        stale(f.store.start(r, worker, TTL, T0));
        stale(f.store.renew(r, worker, TTL, T0));
        stale(f.store.decline(r, worker, None, T0));
        stale(f.store.leased_payload(r, worker, T0));
        let mut s = submission(&lease, kproof());
        s.lease = r.clone();
        s.worker_id = worker.into();
        stale(f.store.submit(s, T0));
        stale(f.store.reject_evidence(r, worker, "x", T0));
    };
    for wrong in altered(&lease.lease_ref()) {
        check(&wrong, "a");
    }
    check(&lease.lease_ref(), "b");
    f.store.leased_payload(&lease.lease_ref(), "a", T0).unwrap();
}

#[test]
fn a_worker_payload_does_not_name_the_submitter() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.claim("a", T0).lease_ref();
    let seen = f.store.leased_payload(&lease, "a", T0).unwrap();
    assert_eq!(seen.submitter_member_id, None);
    assert_eq!(seen.source, payload("r", FORMAL).source);
}

#[test]
fn an_expired_lease_cannot_disturb_its_successor() {
    let f = Fixture::new();
    f.enqueue("r");
    let old = f.run("a", T0);
    let now = T0 + TTL;
    f.store.reap_expired(now, 10).unwrap();
    let new = f.run("b", now);
    assert_eq!((old.epoch, new.epoch), (1, 2));
    assert_eq!((old.attempt, new.attempt), (1, 2));
    assert_ne!(old.lease_id, new.lease_id);
    stale(f.submit(&old, kproof(), now));
    // Not even with a clock set back to when it was valid.
    stale(f.submit(&old, kproof(), T0));
    stale(f.store.renew(&old.lease_ref(), "a", TTL, T0));
    f.submit(&new, kproof(), now).unwrap();
    stale(f.settle(&old, Outcome::Passed, None, now));
    f.settle(&new, Outcome::Passed, None, now).unwrap();
    assert_eq!(f.store.lease_history(LANE, "r").unwrap().len(), 2);
}

#[test]
fn starting_twice_charges_once() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.claim("a", T0);
    assert_eq!(f.attempts("r"), 0);
    assert_eq!(f.submit(&lease, kproof(), T0), Err(StoreError::NotStarted));
    let start = |now| f.store.start(&lease.lease_ref(), "a", TTL, now).unwrap();
    assert_eq!(start(T0 + 1), start(T0 + 2));
    assert_eq!(f.attempts("r"), 1);
    assert_eq!(
        f.store.decline(&lease.lease_ref(), "a", None, T0),
        Err(StoreError::AlreadyStarted)
    );
}

#[test]
fn a_repeated_submission_gets_the_first_answer() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.run("a", T0);
    let first = f.store.submit(submission(&lease, fault()), T0).unwrap();
    assert!(!first.replayed);
    let f = f.reopen();
    f.run("b", T0);
    let again = f
        .store
        .submit(submission(&lease, fault()), T0 + 50 * TTL)
        .unwrap();
    assert!(again.replayed);
    assert_eq!(again.outcome, first.outcome);
    stale(f.store.submit(submission(&lease, kproof()), T0));
    assert_eq!(f.attempts("r"), 2, "replays change nothing");
}

#[test]
fn a_clock_set_back_does_no_harm() {
    let f = Fixture::new();
    f.enqueue("r");
    let first = f.run("a", T0);
    f.submit(&first, fault(), T0).unwrap();
    let second = f.run("b", 5);
    assert_eq!((second.epoch, second.attempt), (2, 2));
    f.submit(&second, kproof(), 1).unwrap();
    f.settle(&second, Outcome::Passed, None, 0).unwrap();
    f.store.reap_expired(0, 10).unwrap();
    f.store
        .job_status(LANE, "r")
        .unwrap()
        .unwrap()
        .view
        .validate()
        .unwrap();
}

#[test]
fn extreme_numbers_are_errors_not_panics() {
    let f = Fixture::new();
    f.enqueue("r");
    let invalid = |ok: bool| assert!(ok);
    for now in [u64::MAX, i64::MAX as u64 + 1] {
        invalid(matches!(
            f.store.enqueue(job("x", FORMAL), now),
            Err(StoreError::Invalid(_))
        ));
        invalid(matches!(
            f.store.claim(filter("a"), now),
            Err(StoreError::Invalid(_))
        ));
        invalid(matches!(
            f.store.reap_expired(now, 1),
            Err(StoreError::Invalid(_))
        ));
        invalid(matches!(
            f.store.lane_stats(LANE, now),
            Err(StoreError::Invalid(_))
        ));
    }
    let lease = f.claim("a", T0).lease_ref();
    let edge = i64::MAX as u64;
    invalid(matches!(
        f.store.start(&lease, "a", TTL, edge),
        Err(StoreError::Invalid(_))
    ));
    for ttl in [0, u64::MAX] {
        invalid(matches!(
            f.store.start(&lease, "a", ttl, T0),
            Err(StoreError::Invalid(_))
        ));
    }
    let mut huge = job("huge", FORMAL);
    huge.payload.request.work_version = u64::MAX;
    huge.schedule.minhash = [u64::MAX, 1 << 63, 0];
    f.store.enqueue(huge, T0).unwrap();
    let stored = f.store.job(LANE, "huge").unwrap().unwrap();
    assert_eq!(stored.request.work_version, u64::MAX);
    assert_eq!(stored.schedule.minhash, [u64::MAX, 1 << 63, 0]);
}

#[test]
fn only_known_workers_of_sufficient_size_claim() {
    let f = Fixture::new();
    let mut big = job("big", FORMAL);
    big.schedule.min_memory_tier = MemoryTier::T2_32G;
    f.store.enqueue(big, T0).unwrap();
    assert_eq!(f.try_claim("a", T0), None);
    assert_eq!(
        f.store.claim(filter("nobody"), T0),
        Err(StoreError::UnknownWorker)
    );
    let mut other = filter("a");
    other.capabilities = vec![DRAFT.into()];
    f.enqueue("r");
    assert_eq!(f.store.claim(other, T0), Ok(None));
}
