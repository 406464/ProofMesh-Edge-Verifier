//! Decision D32: a delivered result survives trouble of the center, and one member
//! cannot end a job.
use crate::common::*;
use pmev_contract::{
    pm_v1::{FailureClass, JobState, Outcome},
    tier::MemoryTier::{T1_16G as T1, T2_32G as T2},
};
use pmev_store::*;

const LONG: u64 = 1_000 * TTL;
const MEMBER_BACKOFF: u64 = 600_000;

fn state(f: &Fixture, id: &str) -> (JobState, u32) {
    let view = f.store.job_status(LANE, id).unwrap().unwrap().view;
    view.validate().unwrap();
    (view.state, view.attempts)
}

fn add_worker(f: &Fixture, id: &str, member: &str) {
    let mut twin = profile(id, T1);
    twin.member_id = member.into();
    f.store.register_worker(twin, T0).unwrap();
}

#[test]
fn a_certificate_outlives_any_downtime() {
    let f = Fixture::new();
    f.enqueue("r");
    for worker in ["a", "b"] {
        let lease = f.run(worker, T0);
        f.submit(&lease, fault(), T0).unwrap();
    }
    let last = f.run("c", T0);
    f.submit(&last, kproof(), T0).unwrap();
    let f = f.reopen();
    assert_eq!(
        f.store.reap_expired(T0 + LONG, 256).unwrap(),
        ReapSummary::default()
    );
    let pending = f.store.pending_verifications(None, 10).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].kproof_sha256.as_deref(), Some(&*sha("kproof")));
    f.settle(&last, Outcome::Passed, None, T0 + LONG).unwrap();
    assert_eq!(state(&f, "r"), (JobState::Completed, 3));
}

#[test]
fn a_verdict_waits_for_its_signature() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.run("a", T0);
    f.submit(&lease, failed(), T0).unwrap();
    let lease = f.run("b", T0);
    f.submit(&lease, failed(), T0).unwrap();
    let f = f.reopen();
    assert_eq!(
        f.store.reap_expired(T0 + LONG, 256).unwrap(),
        ReapSummary::default()
    );
    let pending = f.store.pending_verifications(None, 10).unwrap();
    assert_eq!(pending[0].reported_outcome, Outcome::Failed);
    let class = Some(FailureClass::ProofRejected);
    f.settle(&pending[0].lease, Outcome::Failed, class, T0 + LONG)
        .unwrap();
    assert_eq!(state(&f, "r"), (JobState::Completed, 1));
}

/// Decision D40: a certificate the center cannot judge costs its member the turn, but
/// not everybody the job.
#[test]
fn the_center_gives_up_on_a_certificate_but_not_on_the_job() {
    let f = Fixture::with(StoreOptions {
        max_central_attempts: 2,
        ..StoreOptions::default()
    });
    add_worker(&f, "a2", "MEMBER-A");
    f.enqueue("r");
    let first = f.run("a", T0);
    let begin = |f: &Fixture, lease: &JobLease, now| {
        f.store
            .begin_verification(&lease.lease_ref(), &lease.worker_id, now)
    };
    let dispute = |f: &Fixture, lease: &JobLease, now| {
        f.store
            .dispute_evidence(&lease.lease_ref(), &lease.worker_id, "no verdict", now)
    };
    stale(begin(&f, &first, T0));
    f.submit(&first, kproof(), T0).unwrap();
    assert_eq!(
        begin(&f, &first, T0),
        Ok(CentralAttempt::Begun { number: 1 })
    );
    assert_eq!(
        begin(&f, &first, T0),
        Ok(CentralAttempt::Begun { number: 2 })
    );
    for _ in 0..2 {
        assert_eq!(begin(&f, &first, T0), Ok(CentralAttempt::GaveUp));
        let pending = f.store.pending_verifications(None, 10).unwrap();
        assert_eq!(pending[0].reported_outcome, Outcome::Passed);
    }
    let remaining_attempts = 2;
    let again = Ok(SubmitOutcome::Requeued { remaining_attempts });
    assert_eq!(dispute(&f, &first, T0), again);

    // The same member once more, under another worker ID, does not make it two.
    let f = f.reopen();
    let now = T0 + MEMBER_BACKOFF;
    let second = f.run("a2", now);
    f.submit(&second, kproof(), now).unwrap();
    assert_eq!(dispute(&f, &second, now), again);
    let third = f.run("b", now);
    f.submit(&third, kproof(), now).unwrap();
    let class = FailureClass::Environment;
    assert_eq!(
        dispute(&f, &third, now),
        Ok(SubmitOutcome::NeedsReceipt {
            outcome: Outcome::InfraFault,
            failure_class: class
        })
    );
    assert!(matches!(
        begin(&f, &third, now),
        Err(StoreError::VerdictNotPermitted(_))
    ));
    let once = MemberFaults { runs: 1, faults: 1 };
    assert_eq!(f.store.member_faults("member-b", 0), Ok(once));
    assert_eq!(f.store.invalid_certificates("member-a", 0), Ok(0));
    f.settle(&third, Outcome::InfraFault, Some(class), now)
        .unwrap();
}

/// However few attempts the job has: the center's own nodes come next.
#[test]
fn an_undecided_certificate_of_the_last_attempt_ends_nothing() {
    let f = Fixture::new();
    let mut new = job("r", FORMAL);
    new.schedule.max_attempts = 1;
    f.store.enqueue(new, T0).unwrap();
    let lease = f.run("a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    let remaining_attempts = 0;
    assert_eq!(
        f.store
            .dispute_evidence(&lease.lease_ref(), "a", "no verdict", T0),
        Ok(SubmitOutcome::Requeued { remaining_attempts })
    );
    assert_eq!(f.try_claim("b", T0), None);
    let lease = f.run_trusted("b", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    f.settle(&lease, Outcome::Passed, None, T0).unwrap();
}

#[test]
fn trouble_of_the_center_costs_neither_tries_nor_members() {
    let f = Fixture::with(StoreOptions {
        max_central_attempts: 2,
        ..StoreOptions::default()
    });
    f.enqueue("r");
    let lease = f.run("a", T0);
    let day = T0 + 86_400_000;
    let postpone = |now| {
        f.store
            .postpone_verification(&lease.lease_ref(), "a", "pool is down", now)
    };
    let begin = || {
        f.store
            .begin_verification(&lease.lease_ref(), "a", T0)
            .unwrap()
    };
    stale(postpone(T0));
    f.submit(&lease, kproof(), T0).unwrap();
    assert_eq!(postpone(T0), Ok(None), "nothing begun yet");
    for _ in 0..5 {
        assert_eq!(begin(), CentralAttempt::Begun { number: 1 });
        assert_eq!(postpone(day - 1), Ok(None));
    }
    // Tries that did run still count.
    begin();
    assert_eq!(begin(), CentralAttempt::Begun { number: 2 });
    assert_eq!(postpone(day - 1), Ok(None));
    assert_eq!(begin(), CentralAttempt::Begun { number: 2 });

    let class = FailureClass::Environment;
    assert_eq!(
        postpone(day),
        Ok(Some(SubmitOutcome::NeedsReceipt {
            outcome: Outcome::InfraFault,
            failure_class: class
        }))
    );
    assert!(matches!(
        postpone(day),
        Err(StoreError::VerdictNotPermitted(_))
    ));
    let innocent = MemberFaults { runs: 1, faults: 0 };
    assert_eq!(f.store.member_faults("member-a", 0), Ok(innocent));
    f.settle(&lease, Outcome::InfraFault, Some(class), day)
        .unwrap();
}

#[test]
fn a_job_with_a_certificate_can_be_abandoned() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.run("a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    let class = FailureClass::Environment;
    let abandon = || {
        f.store
            .abandon(&lease.lease_ref(), "a", class, "payload is damaged", T0)
    };
    assert_eq!(
        abandon(),
        Ok(SubmitOutcome::NeedsReceipt {
            outcome: Outcome::InfraFault,
            failure_class: class
        })
    );
    assert!(matches!(abandon(), Err(StoreError::VerdictNotPermitted(_))));
    // Refuting is for `complete`, once a certificate is there.
    stale(f.store.reject(&lease.lease_ref(), "a", "no", T0));
    let innocent = MemberFaults { runs: 1, faults: 0 };
    assert_eq!(f.store.member_faults("member-a", 0), Ok(innocent));
    f.settle(&lease, Outcome::InfraFault, Some(class), T0)
        .unwrap();
}

#[test]
fn central_tries_survive_a_restart() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.run("a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    let begin = |f: &Fixture| f.store.begin_verification(&lease.lease_ref(), "a", T0);
    begin(&f).unwrap();
    let f = f.reopen();
    assert_eq!(begin(&f), Ok(CentralAttempt::Begun { number: 2 }));
}

#[test]
fn only_certificates_are_checked_again() {
    let f = Fixture::new();
    f.store.enqueue(job("r", FORMAL), T0).unwrap();
    let lease = f.claim("a", T0);
    f.store
        .reject(&lease.lease_ref(), "a", "axiom", T0)
        .unwrap();
    assert!(matches!(
        f.store.begin_verification(&lease.lease_ref(), "a", T0),
        Err(StoreError::VerdictNotPermitted(_))
    ));
}

/// By faults or by silence, and under any worker ID.
#[test]
fn one_member_cannot_use_up_the_attempts() {
    for silent in [false, true] {
        let f = Fixture::new();
        add_worker(&f, "a2", "MEMBER-A");
        f.enqueue("r");
        let lease = f.run("a", T0);
        let now = if silent {
            f.store.reap_expired(T0 + TTL, 10).unwrap();
            T0 + TTL
        } else {
            f.submit(&lease, fault(), T0).unwrap();
            T0
        };
        for worker in ["a", "a2"] {
            assert_eq!(f.try_claim(worker, now + MEMBER_BACKOFF - 1), None);
        }
        let waiting = f.store.waiting_jobs(LANE, None, 10, now).unwrap();
        assert_eq!(waiting[0].spent_members, ["member-a"]);
        assert_eq!(state(&f, "r"), (JobState::Queued, 1));
        // Others are not held up, and with few nodes the member gets another chance.
        let lease = f.claim("b", now);
        f.store
            .decline(&lease.lease_ref(), "b", Some(0), now)
            .unwrap();
        assert_eq!(f.claim("a2", now + MEMBER_BACKOFF).attempt, 2);
    }
}

#[test]
fn machines_of_the_center_take_a_short_break() {
    let f = Fixture::new();
    add_worker(&f, "a2", "member-a");
    f.enqueue("r");
    let lease = f.store.claim(trusted("a"), T0).unwrap().unwrap().lease;
    f.store.start(&lease.lease_ref(), "a", TTL, T0).unwrap();
    f.submit(&lease, fault(), T0).unwrap();
    assert_eq!(f.store.claim(trusted("a"), T0 + 29_999), Ok(None));
    let other = f.store.claim(trusted("a2"), T0).unwrap().unwrap().lease;
    f.store
        .decline(&other.lease_ref(), "a2", Some(0), T0)
        .unwrap();
    assert!(f.store.claim(trusted("a"), T0 + 30_000).unwrap().is_some());
}

#[test]
fn a_worthless_certificate_bars_the_member_for_good() {
    let f = Fixture::new();
    for n in 0..4 {
        add_worker(&f, &format!("m{n}"), "Mallory");
        f.enqueue(&format!("r{n}"));
    }
    for n in 0..3 {
        let lease = f.run("m0", T0 + n);
        f.submit(&lease, kproof(), T0 + n).unwrap();
        f.store
            .reject_evidence(&lease.lease_ref(), "m0", "garbage", T0 + n)
            .unwrap();
        assert_eq!(lease.request_id, format!("r{n}"));
        assert_eq!(f.attempts(&lease.request_id), 0);
    }
    for n in 0..4 {
        let mut wants = trusted(&format!("m{n}"));
        wants.request_id = Some("r0".into());
        assert_eq!(f.store.claim(wants, T0 + LONG), Ok(None), "m{n}");
    }
    let count = |since| f.store.invalid_certificates("mallory", since).unwrap();
    assert_eq!([count(0), count(T0 + 1), count(T0 + 3)], [3, 2, 0]);
    assert_eq!(f.store.invalid_certificates("member-a", 0), Ok(0));
    assert_eq!(f.claim("a", T0 + LONG).request_id, "r0");
}

#[test]
fn a_refuted_job_ends_in_one_step() {
    let f = Fixture::new();
    f.enqueue("r");
    f.store.enqueue(job("d", DRAFT), T0 + 1).unwrap();
    let reject = |lease: &JobLease| f.store.reject(&lease.lease_ref(), "a", "axiom", T0 + 1);
    let formal = f.claim("a", T0 + 1);
    let class = FailureClass::ProofRejected;
    assert_eq!(
        reject(&formal),
        Ok(SubmitOutcome::NeedsReceipt {
            outcome: Outcome::Failed,
            failure_class: class
        })
    );
    stale(reject(&formal));
    f.settle(&formal, Outcome::Failed, Some(class), T0 + 1)
        .unwrap();
    let draft = f.claim("a", T0 + 1);
    assert_eq!(reject(&draft), Ok(SubmitOutcome::DraftCompleted));
    for id in ["r", "d"] {
        assert_eq!(state(&f, id), (JobState::Completed, 1));
    }
}

/// One page full of certificates must not hide a verdict that lacks its signature.
#[test]
fn pending_work_can_be_paged() {
    let f = Fixture::new();
    let mut leases = Vec::new();
    for n in 0..5 {
        f.enqueue(&format!("r{n}"));
        let lease = f.run("a", T0);
        f.submit(&lease, kproof(), T0).unwrap();
        leases.push(lease.lease_id);
    }
    let mut seen: Vec<String> = Vec::new();
    loop {
        let after = seen.last().map(String::as_str);
        let page = f.store.pending_verifications(after, 2).unwrap();
        if page.is_empty() {
            break;
        }
        seen.extend(page.into_iter().map(|p| p.lease.lease_id));
    }
    assert_eq!(seen, leases);
}

/// Two members have to lack memory where it is needed now, and no center decides.
#[test]
fn a_job_nobody_has_the_memory_for_says_so() {
    let report = |trusted_only| WorkerReport::OomExceededTier {
        detail: "oom".into(),
        next: ResourceDecision::Retry {
            min_tier: T1,
            min_offer_mb: 0,
            preferred_tier: T1,
            trusted_only,
        },
        exclude_member: true,
        state: "state".into(),
    };
    let end = |members: &[&str], trusted_only| {
        let f = Fixture::new();
        add_worker(&f, "a2", "Member-A");
        let mut new = job("r", FORMAL);
        new.schedule.run_budget_ms = Some(TTL);
        f.store.enqueue(new, T0).unwrap();
        for member in members {
            let lease = if *member == "a2" {
                f.run_trusted(member, T0)
            } else {
                f.run(member, T0)
            };
            f.submit(&lease, report(trusted_only && *member == "b"), T0 + 1)
                .unwrap();
        }
        let waiting = f.store.reap_expired(T0 + TTL - 1, 10).unwrap();
        assert_eq!(waiting, ReapSummary::default());
        f.store.reap_expired(T0 + TTL, 10).unwrap();
        let pending = f.store.pending_verifications(None, 10).unwrap();
        pending.first().and_then(|p| p.reported_failure_class)
    };
    assert_eq!(end(&["a"], false), None);
    assert_eq!(end(&["a", "a2"], false), None, "the same member");
    assert_eq!(end(&["a", "b"], true), None, "the center decides");
    assert_eq!(end(&["a", "b"], false), Some(FailureClass::ResourceLimit));
}

#[test]
fn a_member_is_charged_once_per_job() {
    let f = Fixture::new();
    add_worker(&f, "a2", "MEMBER-A");
    f.enqueue("r");
    let mut now = T0;
    for n in 0..12 {
        let lease = f.run(["a", "a2"][n % 2], now);
        assert_eq!(lease.attempt, 1 + u32::from(n > 0));
        if n % 3 == 0 {
            now += TTL;
            f.store.reap_expired(now, 10).unwrap();
        } else {
            f.submit(&lease, fault(), now).unwrap();
        }
        assert_eq!(state(&f, "r"), (JobState::Queued, 1));
        now += MEMBER_BACKOFF;
    }
    let lease = f.run("b", now);
    f.submit(&lease, fault(), now).unwrap();
    assert_eq!(state(&f, "r"), (JobState::Queued, 2));
}

#[test]
fn trouble_of_the_center_is_counted_apart_and_isolates_the_job() {
    let f = Fixture::with(StoreOptions {
        max_transient_failures: 3,
        ..StoreOptions::default()
    });
    f.enqueue("r");
    let postpone = |f: &Fixture, now| {
        let lease = f.claim("a", now).lease_ref();
        let answer = f.store.postpone(&lease, "a", 10, now);
        assert_eq!(f.store.postpone(&lease, "a", 10, now), answer, "repeated");
        answer
    };
    assert_eq!(postpone(&f, T0), Ok(Postponed::Again { count: 1 }));
    assert_eq!(f.try_claim("b", T0 + 9), None, "held back for all");
    assert_eq!(f.store.waiting_jobs(LANE, None, 10, T0 + 9), Ok(vec![]));
    assert_eq!(postpone(&f, T0 + 10), Ok(Postponed::Again { count: 2 }));

    // A start proves that the job can be served.
    let lease = f.run("b", T0 + 20);
    let late = f.store.postpone(&lease.lease_ref(), "b", 10, T0 + 20);
    assert_eq!(late, Err(StoreError::AlreadyStarted));
    f.submit(&lease, fault(), T0 + 20).unwrap();
    assert_eq!(postpone(&f, T0 + 20), Ok(Postponed::Again { count: 1 }));
    assert_eq!(postpone(&f, T0 + 30), Ok(Postponed::Again { count: 2 }));
    assert_eq!(f.store.isolated_count(), Ok(0));
    assert_eq!(postpone(&f, T0 + 40), Ok(Postponed::Isolated));

    // It waits for an operator, not for a deadline.
    let f = f.reopen();
    let key = (LANE.to_owned(), "r".to_owned());
    assert_eq!(f.store.isolated_jobs(10), Ok(vec![key]));
    assert_eq!(f.store.isolated_count(), Ok(1));
    assert_eq!(f.store.claim(trusted("c"), T0 + LONG), Ok(None));
    let day = T0 + 2 * 86_400_000;
    assert_eq!(
        f.store.reap_expired(day, 10).unwrap(),
        ReapSummary::default()
    );
    assert_eq!(state(&f, "r"), (JobState::Queued, 1));
    assert_eq!(f.store.release_isolated(LANE, "r", day), Ok(true));
    assert_eq!(f.store.release_isolated(LANE, "r", day), Ok(false));
    assert_eq!(
        f.store.reap_expired(day, 10).unwrap(),
        ReapSummary::default()
    );
    assert_eq!(f.claim("a", day).attempt, 2);
}

#[test]
fn faults_of_a_member_are_counted_across_jobs() {
    let f = Fixture::new();
    add_worker(&f, "a2", "MEMBER-A");
    for n in 0..6 {
        f.enqueue(&format!("r{n}"));
    }
    f.store.enqueue(job("draft", DRAFT), T0 + 1).unwrap();
    let proven = f.run("a", T0);
    f.submit(&proven, kproof(), T0).unwrap();
    let broken = f.run("a", T0 + 1);
    f.submit(&broken, fault(), T0 + 1).unwrap();
    let small = f.run("a2", T0 + 2);
    f.submit(&small, oom(Some(T2)), T0 + 2).unwrap();
    f.run("a2", T0 + 3); // goes silent
    f.claim("a", T0 + 3); // never starts
    f.store.reap_expired(T0 + 3 + TTL, 10).unwrap();
    let mut wants = filter("a");
    wants.capabilities = vec![DRAFT.into()];
    let draft = f.store.claim(wants, T0 + 4).unwrap().unwrap().lease;
    f.store.start(&draft.lease_ref(), "a", TTL, T0 + 4).unwrap();
    f.submit(&draft, fault(), T0 + 4).unwrap();
    // The center gives up on the certificate: not the fault of the member.
    for _ in 0..6 {
        f.store
            .begin_verification(&proven.lease_ref(), "a", T0 + 5)
            .unwrap();
    }

    let count = |member, since| f.store.member_faults(member, since).unwrap();
    assert_eq!(count("member-A", 0), MemberFaults { runs: 4, faults: 2 });
    assert_eq!(
        count("member-a", T0 + 2),
        MemberFaults { runs: 2, faults: 1 }
    );
    assert_eq!(count("member-b", 0), MemberFaults::default());
}

/// Decision D35. Two machines of one member used to take turns for ever.
#[test]
fn a_member_cannot_hoard_a_job_it_never_starts() {
    let f = Fixture::new();
    add_worker(&f, "a2", "MEMBER-A");
    f.enqueue("r");
    f.claim("a", T0);
    f.store.reap_expired(T0 + TTL, 10).unwrap();
    // Once may be an accident of one machine.
    let none = MemberFaults::default();
    assert_eq!(f.store.member_faults("member-a", 0), Ok(none));
    assert_eq!(f.try_claim("a", T0 + TTL), None);
    f.claim("a2", T0 + TTL);
    let now = T0 + 2 * TTL;
    f.store.reap_expired(now, 10).unwrap();
    let f = f.reopen();
    for worker in ["a", "a2"] {
        assert_eq!(f.try_claim(worker, now + MEMBER_BACKOFF - 1), None);
    }
    let waiting = f.store.waiting_jobs(LANE, None, 10, now).unwrap();
    assert_eq!(waiting[0].spent_members, ["MEMBER-A"]);
    let once = MemberFaults { runs: 1, faults: 1 };
    assert_eq!(f.store.member_faults("member-a", now), Ok(once));
    assert_eq!(f.store.member_faults("member-a", now + 1), Ok(none));
    assert_eq!(state(&f, "r"), (JobState::Queued, 0));
    // Its first real fault still costs an attempt, and others are not affected.
    let lease = f.run("a", now + MEMBER_BACKOFF);
    f.submit(&lease, fault(), now + MEMBER_BACKOFF).unwrap();
    assert_eq!(state(&f, "r"), (JobState::Queued, 1));
    f.run("b", now + MEMBER_BACKOFF);
}

/// The attack of the review: the machines of one member are always first in line, every
/// minute for a day, and never start anything.
#[test]
fn an_honest_node_gets_its_turn_among_hoarders() {
    let f = Fixture::new();
    add_worker(&f, "a2", "MEMBER-A");
    f.enqueue("r");
    for minute in 0..25 * 60 {
        let now = T0 + minute * 60_000;
        f.store.reap_expired(now, 10).unwrap();
        for hoarder in ["a", "a2"] {
            f.try_claim(hoarder, now);
        }
        if f.try_claim("b", now).is_some() {
            assert_eq!(minute, 2, "after one lease of each machine");
            return;
        }
    }
    panic!("the honest node never got the job");
}

/// The same attack without waiting for the expiry: hand the job back just before the
/// next round. The attacker is always first in line.
#[test]
fn declining_is_no_way_around_the_hoarding_rule() {
    let f = Fixture::new();
    add_worker(&f, "a2", "MEMBER-A");
    f.enqueue("r");
    let mut turns = 0;
    for round in 0..4_500 {
        let now = T0 + round * 20_000;
        let claimed = ["a", "a2"].iter().find_map(|w| f.try_claim(w, now));
        if f.try_claim("b", now).is_some() {
            break;
        }
        let lease = claimed.expect("somebody has the job").lease;
        turns += 1;
        f.store
            .decline(&lease.lease_ref(), &lease.worker_id, Some(0), now + 19_999)
            .unwrap();
    }
    assert_eq!(turns, 2, "then the honest node gets it");
    let once = MemberFaults { runs: 1, faults: 1 };
    assert_eq!(f.store.member_faults("member-a", 0), Ok(once));
}

#[test]
fn expiry_and_decline_count_together() {
    for expire_first in [true, false] {
        let f = Fixture::new();
        add_worker(&f, "a2", "MEMBER-A");
        f.enqueue("r");
        let mut now = T0;
        for (worker, expires) in [("a", expire_first), ("a2", !expire_first)] {
            let lease = f.claim(worker, now);
            if expires {
                now += TTL;
                f.store.reap_expired(now, 10).unwrap();
            } else {
                f.store
                    .decline(&lease.lease_ref(), worker, Some(0), now)
                    .unwrap();
            }
        }
        let f = f.reopen();
        for worker in ["a", "a2"] {
            assert_eq!(f.try_claim(worker, now + MEMBER_BACKOFF - 1), None);
        }
        let once = MemberFaults { runs: 1, faults: 1 };
        assert_eq!(f.store.member_faults("member-a", 0), Ok(once));
        assert_eq!(state(&f, "r"), (JobState::Queued, 0));
        f.claim("a2", now + MEMBER_BACKOFF);
    }
}

#[test]
fn an_occasional_decline_costs_nothing() {
    let f = Fixture::new();
    add_worker(&f, "a2", "MEMBER-A");
    for id in ["r1", "r2", "r3"] {
        f.enqueue(id);
        let lease = f.claim("a", T0);
        assert_eq!(lease.request_id, id);
        f.store
            .decline(&lease.lease_ref(), "a", Some(0), T0)
            .unwrap();
        // Once per job: the member keeps its turn, on this machine as well.
        assert_eq!(f.run("a", T0).attempt, 1);
    }
    let none = MemberFaults { runs: 3, faults: 0 };
    assert_eq!(f.store.member_faults("member-a", 0), Ok(none));
}

#[test]
fn what_the_center_takes_back_is_not_held_against_the_member() {
    let f = Fixture::new();
    f.enqueue("r");
    for round in 0..5 {
        let lease = f.claim("a", T0 + round).lease_ref();
        f.store.give_back(&lease, "a", 1, T0 + round).unwrap();
        f.store.give_back(&lease, "a", 1, T0 + round).unwrap();
        assert_eq!(f.try_claim("a", T0 + round), None, "a short rest");
    }
    let lease = f.claim("a", T0 + 5).lease_ref();
    f.store.postpone(&lease, "a", 1, T0 + 5).unwrap();
    // None of these is the first decline of the member.
    let lease = f.claim("a", T0 + 6).lease_ref();
    f.store.decline(&lease, "a", Some(0), T0 + 6).unwrap();
    let none = MemberFaults::default();
    assert_eq!(f.store.member_faults("member-a", 0), Ok(none));
    f.store
        .start(&f.claim("a", T0 + 6).lease_ref(), "a", TTL, T0 + 6)
        .unwrap();
    stale(f.store.give_back(&lease, "b", 1, T0 + 6));
}

/// A worker that can never run the job stays away after the member is allowed back.
#[test]
fn a_second_decline_for_good_binds_the_worker_for_good() {
    let f = Fixture::new();
    add_worker(&f, "a2", "MEMBER-A");
    f.enqueue("r");
    for worker in ["a", "a2"] {
        let lease = f.claim(worker, T0).lease_ref();
        f.store.decline(&lease, worker, None, T0).unwrap();
    }
    add_worker(&f, "a3", "MEMBER-A");
    assert_eq!(f.try_claim("a3", T0 + MEMBER_BACKOFF - 1), None);
    for worker in ["a", "a2"] {
        assert_eq!(f.try_claim(worker, T0 + 1_000 * MEMBER_BACKOFF), None);
    }
    f.claim("a3", T0 + MEMBER_BACKOFF);
}

/// Decision D34: the kernels disagree. Suspicious, but no proof against the member.
#[test]
fn a_disputed_certificate_is_a_fault_but_no_bar() {
    let f = Fixture::new();
    add_worker(&f, "a2", "MEMBER-A");
    f.enqueue("r");
    let mut now = T0;
    for round in 1..=2 {
        let lease = f.run(["a", "a2"][round - 1], now);
        let dispute = |now| {
            f.store
                .dispute_evidence(&lease.lease_ref(), &lease.worker_id, "disagreement", now)
        };
        stale(dispute(now));
        f.submit(&lease, kproof(), now).unwrap();
        let remaining_attempts = 2;
        assert_eq!(
            dispute(now),
            Ok(SubmitOutcome::Requeued { remaining_attempts })
        );
        stale(dispute(now));
        assert_eq!(state(&f, "r"), (JobState::Queued, 1), "charged once");
        assert_eq!(f.try_claim("a", now + MEMBER_BACKOFF - 1), None);
        assert_eq!(f.try_claim("a2", now + MEMBER_BACKOFF - 1), None);
        now += MEMBER_BACKOFF;
        let faults = round as u32;
        let expected = MemberFaults {
            runs: faults,
            faults,
        };
        assert_eq!(f.store.member_faults("member-a", 0), Ok(expected));
    }
    assert_eq!(f.store.invalid_certificates("member-a", 0), Ok(0));

    // Only certificates can be disputed.
    f.enqueue("refuted");
    let lease = f.run("b", now);
    let mut report = failed();
    if let WorkerReport::Failed { confirmations, .. } = &mut report {
        *confirmations = 1;
    }
    f.submit(&lease, report, now).unwrap();
    let answer = f
        .store
        .dispute_evidence(&lease.lease_ref(), "b", "disagreement", now);
    assert!(matches!(answer, Err(StoreError::VerdictNotPermitted(_))));
}

#[test]
fn a_dispute_over_the_last_try_of_the_center_ends_the_job() {
    let f = Fixture::new();
    let mut new = job("r", FORMAL);
    new.schedule.max_attempts = 1;
    f.store.enqueue(new, T0).unwrap();
    let lease = f.run_trusted("a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    let class = FailureClass::Environment;
    assert_eq!(
        f.store
            .dispute_evidence(&lease.lease_ref(), "a", "disagreement", T0),
        Ok(SubmitOutcome::NeedsReceipt {
            outcome: Outcome::InfraFault,
            failure_class: class
        })
    );
    f.settle(&lease, Outcome::InfraFault, Some(class), T0)
        .unwrap();
}

/// Two members that agree to lie, and the honest center. Decision D41.
fn refuted_by_two(f: &Fixture) {
    f.enqueue("r");
    for worker in ["a", "b"] {
        f.store.let_center_confirm_failure(LANE, "r").unwrap();
        let lease = f.run(worker, T0);
        assert_eq!(
            f.submit(&lease, failed(), T0),
            Ok(SubmitOutcome::AwaitingConfirmation)
        );
    }
}

#[test]
fn members_cannot_refute_a_job_the_center_can_run() {
    let f = Fixture::new();
    refuted_by_two(&f);
    let f = f.reopen();
    let waiting = f.store.waiting_jobs(LANE, None, 10, T0).unwrap();
    assert!(waiting[0].trusted_only);
    assert_eq!(f.store.pending_verifications(None, 10), Ok(vec![]));
    assert_eq!(f.try_claim("c", T0), None, "no third member");
    let lease = f.run_trusted("c", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    f.settle(&lease, Outcome::Passed, None, T0).unwrap();
    assert_eq!(state(&f, "r"), (JobState::Completed, 1));
}

#[test]
fn the_center_confirms_a_failure() {
    let f = Fixture::new();
    refuted_by_two(&f);
    let lease = f.run_trusted("c", T0);
    let class = FailureClass::ProofRejected;
    let refuted = Ok(SubmitOutcome::NeedsReceipt {
        outcome: Outcome::Failed,
        failure_class: class,
    });
    assert_eq!(f.submit(&lease, failed(), T0), refuted);
    f.settle(&lease, Outcome::Failed, Some(class), T0).unwrap();

    // Having come first is as good.
    f.enqueue("early");
    f.store.let_center_confirm_failure(LANE, "early").unwrap();
    let lease = f.run_trusted("c", T0);
    f.submit(&lease, failed(), T0).unwrap();
    let lease = f.run("a", T0);
    assert_eq!(f.submit(&lease, failed(), T0), refuted);
}

#[test]
fn a_failure_waits_for_the_center_only_until_the_limit() {
    let f = Fixture::new();
    refuted_by_two(&f);
    let day = T0 + 86_400_000;
    let nothing = ReapSummary::default();
    assert_eq!(f.store.reap_expired(day - 1, 10), Ok(nothing));
    assert_eq!(f.store.reap_expired(day, 10).unwrap().timed_out.len(), 1);
    let pending = f.store.pending_verifications(None, 10).unwrap();
    assert_eq!(pending[0].reported_outcome, Outcome::InfraFault);
    assert_eq!(
        f.store.let_center_confirm_failure(LANE, "unknown"),
        Err(StoreError::UnknownJob)
    );
}

/// Two members with a worthless certificate each say nothing about the statement either.
#[test]
fn after_two_worthless_certificates_the_center_decides_alone() {
    for refuted in [false, true] {
        let f = Fixture::new();
        f.enqueue("r");
        let first = f.run("a", T0);
        let reject_last = |lease: &JobLease, worker: &str| {
            f.store
                .reject_evidence_for_center(&lease.lease_ref(), worker, "garbage", T0)
        };
        stale(reject_last(&first, "a"));
        f.submit(&first, kproof(), T0).unwrap();
        f.store
            .reject_evidence(&first.lease_ref(), "a", "garbage", T0)
            .unwrap();
        let waiting = f.store.waiting_jobs(LANE, None, 10, T0).unwrap();
        assert!(!waiting[0].trusted_only, "one is not enough");
        let second = f.run("b", T0);
        f.submit(&second, kproof(), T0).unwrap();
        assert_eq!(reject_last(&second, "b"), Ok(()));

        assert_eq!(f.attempts("r"), 0);
        assert_eq!(f.store.invalid_certificates("member-b", 0), Ok(1));
        let waiting = f.store.waiting_jobs(LANE, None, 10, T0).unwrap();
        assert!(waiting[0].trusted_only);
        assert_eq!(f.try_claim("c", T0), None);
        let lease = f.run_trusted("c", T0);
        let (outcome, class) = if refuted {
            // No member reported a failure, still the center needs nobody to agree.
            let class = FailureClass::ProofRejected;
            assert_eq!(
                f.submit(&lease, failed(), T0),
                Ok(SubmitOutcome::NeedsReceipt {
                    outcome: Outcome::Failed,
                    failure_class: class
                })
            );
            (Outcome::Failed, Some(class))
        } else {
            f.submit(&lease, kproof(), T0).unwrap();
            (Outcome::Passed, None)
        };
        f.settle(&lease, outcome, class, T0).unwrap();
        assert_eq!(state(&f, "r"), (JobState::Completed, 1));
    }
}
