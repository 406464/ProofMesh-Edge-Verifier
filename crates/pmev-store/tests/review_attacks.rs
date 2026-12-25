//! Attack cases of the independent review, see docs/REVIEW_CONTROL_PLANE.md. The letters are
//! those of the report. A case for an open defect is ignored and fails until it is fixed.

#[allow(dead_code, unused_imports)]
#[path = "store/common.rs"]
mod common;

use common::*;
use pmev_contract::pm_v1::{FailureClass, InternalJobState, Outcome};
use pmev_contract::tier::MemoryTier;
use pmev_store::*;

const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;

fn state(f: &Fixture, id: &str) -> InternalJobState {
    f.store.job(LANE, id).unwrap().unwrap().state
}

/// Another worker of the same member.
fn second_worker(f: &Fixture, id: &str, member: &str) {
    let mut worker = profile(id, MemoryTier::T1_16G);
    worker.member_id = member.into();
    f.store.register_worker(worker, T0).unwrap();
}

/// Whether the job ended, or only lacks the signature of a fault.
fn is_over(f: &Fixture, id: &str) -> bool {
    let pending = f.store.pending_verifications(None, 10).unwrap();
    let faulted = |item: &PendingVerification| item.reported_outcome == Outcome::InfraFault;
    pending.iter().any(faulted) || state(f, id) == InternalJobState::Completed
}

/// A: the proof of the last attempt waits for a slow center, also across a restart.
#[test]
fn a_slow_center_does_not_lose_the_last_proof() {
    let f = Fixture::new();
    f.enqueue("r");
    for worker in ["a", "b"] {
        let lease = f.run(worker, T0);
        f.submit(&lease, fault(), T0).unwrap();
    }
    let lease = f.run("c", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    let f = f.reopen();
    f.store.reap_expired(T0 + 3 * DAY, 256).unwrap();
    assert_eq!(state(&f, "r"), InternalJobState::VerifyingCentral);
    f.settle(&lease, Outcome::Passed, None, T0 + 3 * DAY)
        .unwrap();
    assert_eq!(state(&f, "r"), InternalJobState::Completed);
}

/// B: a failure two members confirmed survives a long outage of the center.
#[test]
fn a_confirmed_failure_survives_an_outage() {
    let f = Fixture::new();
    f.enqueue("r");
    let first = f.run("a", T0);
    f.submit(&first, failed(), T0).unwrap();
    let second = f.run("b", T0 + 1);
    f.submit(&second, failed(), T0 + 1).unwrap();
    f.store.reap_expired(T0 + 3 * DAY, 256).unwrap();
    let class = Some(FailureClass::ProofRejected);
    f.settle(&second, Outcome::Failed, class, T0 + 3 * DAY)
        .unwrap();
}

/// E: new worker IDs do not give a member with a worthless proof another turn.
#[test]
fn a_member_hands_in_a_worthless_proof_only_once() {
    let f = Fixture::new();
    f.enqueue("r");
    let mut rounds = 0;
    for n in 0..50 {
        let (id, now) = (format!("m{n}"), T0 + n * DAY / 100);
        second_worker(&f, &id, "mallory");
        let Some(claimed) = f.try_claim(&id, now) else {
            continue;
        };
        let lease = claimed.lease.lease_ref();
        f.store.start(&lease, &id, TTL, now).unwrap();
        f.submit(&claimed.lease, kproof(), now).unwrap();
        f.store
            .reject_evidence(&lease, &id, "garbage", now)
            .unwrap();
        rounds += 1;
    }
    assert_eq!(rounds, 1);
}

/// I: running out the budget of a run does not end a formal job.
#[test]
fn one_member_cannot_run_out_the_budget() {
    let f = Fixture::new();
    let mut glue = job("r", FORMAL);
    glue.schedule.run_budget_ms = Some(18_000);
    f.store.enqueue(glue, T0).unwrap();
    f.run("a", T0);
    let now = T0 + TTL + 18_001;
    f.store.reap_expired(now, 256).unwrap();
    assert!(!is_over(&f, "r"));
    assert!(f.try_claim("b", now + 1).is_some());
}

/// K and N: a member with two workers claims a job and lets go of it, again and again. An
/// honest worker that asks right after it must get the job soon.
fn rounds_until_an_honest_worker_gets_the_job(let_go: impl Fn(&Fixture, &JobLease, u64)) -> u32 {
    let f = Fixture::new();
    second_worker(&f, "a2", "member-a");
    f.enqueue("r");
    let mut now = T0;
    for round in 0..1_000 {
        let took = ["a", "a2"].into_iter().find_map(|id| f.try_claim(id, now));
        let Some(claimed) = took else {
            assert!(f.try_claim("b", now).is_some());
            return round;
        };
        let_go(&f, &claimed.lease, now + 20_000);
        now += TTL + 1;
        f.store.reap_expired(now, 256).unwrap();
    }
    panic!("one member kept the job for 1000 rounds");
}

#[test]
fn a_member_cannot_hoard_a_job_by_never_starting() {
    let rounds = rounds_until_an_honest_worker_gets_the_job(|_, _, _| {});
    assert!(rounds <= 3, "{rounds}");
}

#[test]
fn a_member_cannot_hoard_a_job_by_declining() {
    let rounds = rounds_until_an_honest_worker_gets_the_job(|f, lease, now| {
        let answer = f
            .store
            .decline(&lease.lease_ref(), &lease.worker_id, Some(0), now);
        answer.unwrap();
    });
    assert!(rounds <= 3, "{rounds}");
}

/// O: the center cannot make up its mind about the proof of one member, for example because
/// it refers to a constant that does not exist, or is built to exceed the time limit. That
/// must not end the job for everybody (D40). Only a second member in the same place does.
#[test]
fn an_undecidable_proof_of_one_member_does_not_end_the_job() {
    let f = Fixture::new();
    f.enqueue("r");
    let give_up_on = |member: &str, mut now: u64| {
        let lease = f.run(member, now);
        f.submit(&lease, kproof(), now).unwrap();
        let reference = lease.lease_ref();
        for _ in 0..10 {
            now += HOUR / 2;
            let begun = f.store.begin_verification(&reference, member, now);
            if matches!(begun, Ok(CentralAttempt::GaveUp)) {
                break;
            }
        }
        f.store
            .dispute_evidence(&reference, member, "no verdict", now)
            .unwrap();
        now
    };
    let now = give_up_on("a", T0);
    assert!(!is_over(&f, "r"), "one member ended the job");
    give_up_on("b", now + HOUR);
    assert!(is_over(&f, "r"), "two members should be enough");
}
