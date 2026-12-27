use crate::common::*;
use pmev_contract::{
    edge_v2::TrustState,
    pm_v1::{EnqueueStatus, FailureClass, InternalJobState, JobState, LeanPayload, Outcome},
    tier::MemoryTier,
};
use pmev_store::*;

type Change = fn(&mut LeanPayload);

#[test]
fn enqueue_replays_equal_payloads_and_rejects_any_difference() {
    let f = Fixture::new();
    let first = f.store.enqueue(job("r", FORMAL), T0).unwrap();
    assert_eq!(first.status, EnqueueStatus::Enqueued);
    let again = f.store.enqueue(job("r", FORMAL), T0 + 9).unwrap();
    assert_eq!(again.status, EnqueueStatus::Replayed);
    assert_eq!(again.enqueue_seq, first.enqueue_seq);

    let changes: [Change; 6] = [
        |p| p.request.work_version = 2,
        |p| p.request.delivery_id = "other".into(),
        |p| p.signatures.push("theorem u : True".into()),
        |p| p.allowed_imports = None,
        |p| p.target_module = Some("M".into()),
        |p| p.submitter_member_id = None,
    ];
    for change in changes {
        let mut other = job("r", FORMAL);
        change(&mut other.payload);
        assert_eq!(f.store.enqueue(other, T0), Err(StoreError::RequestConflict));
    }
    assert_eq!(
        f.store.load_payload(LANE, "r").unwrap(),
        payload("r", FORMAL)
    );
}

#[test]
fn lanes_are_independent_queues() {
    let f = Fixture::new();
    f.enqueue("r");
    let mut other = job("r", FORMAL);
    other.lane_id = "l2".into();
    other.payload.request.work_version = 7;
    assert_eq!(
        f.store.enqueue(other, T0).unwrap().status,
        EnqueueStatus::Enqueued
    );

    let version = |lane| {
        f.store
            .job_status(lane, "r")
            .unwrap()
            .unwrap()
            .view
            .request
            .work_version
    };
    assert_eq!((version(LANE), version("l2")), (1, 7));
    assert_eq!(f.store.job_status("l3", "r").unwrap(), None);
    assert_eq!(f.store.load_payload("l3", "r"), Err(StoreError::UnknownJob));
    assert_eq!(f.claim("a", T0).request_id, "r");
    assert_eq!(f.try_claim("b", T0), None, "the job of the other lane");
    assert_eq!(f.store.lane_stats("l2", T0).unwrap().formal.queued, 1);
}

#[test]
fn request_envelope_is_returned_byte_for_byte() {
    let f = Fixture::new();
    let mut new = job("r", FORMAL);
    let text = serde_json::to_string_pretty(&new.payload.request).unwrap();
    new.request_envelope = Some(text.clone());
    f.store.enqueue(new, T0).unwrap();
    let f = f.reopen();
    assert_eq!(
        f.store
            .job_status(LANE, "r")
            .unwrap()
            .unwrap()
            .request_envelope,
        text
    );

    let mut wrong = job("s", FORMAL);
    wrong.request_envelope = Some(text);
    assert!(matches!(
        f.store.enqueue(wrong, T0),
        Err(StoreError::Invalid(_))
    ));
    assert_eq!(f.store.job_status(LANE, "s").unwrap(), None);
}

#[test]
fn a_verified_proof_completes_once_and_never_changes() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.run("a", T0);
    assert_eq!(
        f.submit(&lease, kproof(), T0),
        Ok(SubmitOutcome::VerifyingCentral)
    );
    let view = f.store.job_status(LANE, "r").unwrap().unwrap().view;
    assert_eq!((view.state, view.attempts), (JobState::Leased, 1));

    let signed = receipt(&f.store, &lease, Outcome::Passed, None);
    let complete = |f: &Fixture, signed| {
        f.store
            .complete(&lease.lease_ref(), "a", Verdict::Signed(signed), T0 + 1)
    };
    assert_eq!(
        complete(&f, signed.clone()),
        Ok(CompletionStatus::Completed)
    );
    let done = f.store.job_status(LANE, "r").unwrap().unwrap();
    done.view.validate().unwrap();
    assert_eq!(done.view.signed.as_ref(), Some(&signed));

    let f = f.reopen();
    assert_eq!(complete(&f, signed), Ok(CompletionStatus::Replayed));
    let other = receipt(
        &f.store,
        &lease,
        Outcome::Failed,
        Some(FailureClass::ProofRejected),
    );
    assert_eq!(complete(&f, other), Err(StoreError::AlreadySettled));
    // Neither time nor direct SQL changes it.
    f.store.reap_expired(T0 + 10 * TTL, 100).unwrap();
    f.store.reap_expired(0, 100).unwrap();
    let err = f
        .sql()
        .execute("UPDATE jobs SET outcome = 'failed'", [])
        .unwrap_err();
    assert!(err.to_string().contains("immutable"), "{err}");
    assert_eq!(f.store.job_status(LANE, "r").unwrap().unwrap(), done);
    f.store.integrity_check().unwrap();
}

/// Three nodes failed one way or the other. None of them may end the job.
fn exhaust_the_edge(f: &Fixture, silent: bool) -> u64 {
    f.enqueue("r");
    let mut now = T0;
    for (n, worker) in ["a", "b", "c"].into_iter().enumerate() {
        let lease = f.run(worker, now);
        if silent {
            now += TTL;
            let summary = f.store.reap_expired(now, 100).unwrap();
            assert_eq!(summary.requeued, [(LANE.to_owned(), "r".to_owned())]);
        } else {
            let remaining_attempts = 2 - n as u32;
            assert_eq!(
                f.submit(&lease, fault(), now),
                Ok(SubmitOutcome::Requeued { remaining_attempts })
            );
        }
    }
    assert_eq!(f.try_claim("d", now), None, "only the center may go on");
    let waiting = f.store.waiting_jobs(LANE, None, 10, now).unwrap();
    assert!(waiting[0].trusted_only);
    now
}

#[test]
fn a_fault_of_the_center_completes_with_a_signed_receipt() {
    let f = Fixture::new();
    let now = exhaust_the_edge(&f, false);
    let lease = f.run_trusted("d", now);
    assert_eq!(lease.attempt, 4);
    let class = FailureClass::Environment;
    assert_eq!(
        f.submit(&lease, fault(), now),
        Ok(SubmitOutcome::NeedsReceipt {
            outcome: Outcome::InfraFault,
            failure_class: class
        })
    );
    // The evidence does not support a pass.
    assert!(matches!(
        f.settle(&lease, Outcome::Passed, None, now),
        Err(StoreError::VerdictNotPermitted(_))
    ));
    f.settle(&lease, Outcome::InfraFault, Some(class), now)
        .unwrap();
    let view = f.store.job_status(LANE, "r").unwrap().unwrap().view;
    view.validate().unwrap();
    assert_eq!((view.state, view.attempts), (JobState::Completed, 4));
}

#[test]
fn a_lost_machine_of_the_center_exhausts_the_job() {
    let f = Fixture::new();
    let now = exhaust_the_edge(&f, true);
    f.run_trusted("d", now);
    let summary = f.store.reap_expired(now + TTL, 100).unwrap();
    assert_eq!(summary.exhausted, [(LANE.to_owned(), "r".to_owned())]);
    let view = f.store.job_status(LANE, "r").unwrap().unwrap().view;
    view.validate().unwrap();
    assert_eq!((view.state, view.attempts), (JobState::Exhausted, 4));
    assert_eq!(view.signed, None);
}

#[test]
fn the_center_can_still_prove_what_the_edge_could_not() {
    let f = Fixture::new();
    let now = exhaust_the_edge(&f, false);
    let lease = f.run_trusted("d", now);
    f.submit(&lease, kproof(), now).unwrap();
    f.settle(&lease, Outcome::Passed, None, now).unwrap();
    let view = f.store.job_status(LANE, "r").unwrap().unwrap().view;
    view.validate().unwrap();
    assert_eq!((view.state, view.attempts), (JobState::Completed, 4));
}

#[test]
fn leases_that_never_started_cost_nothing() {
    let f = Fixture::new();
    f.enqueue("r");
    let mut now = T0;
    for _ in 0..5 {
        let lease = f.claim("a", now);
        assert_eq!(lease.attempt, 1);
        f.store.give_back(&lease.lease_ref(), "a", 10, now).unwrap();
        f.store.give_back(&lease.lease_ref(), "a", 10, now).unwrap();
        assert_eq!(f.try_claim("a", now + 9), None, "backing off");
        now += 10;
    }
    for _ in 0..5 {
        f.claim("b", now);
        now += TTL;
        assert_eq!(f.store.reap_expired(now, 10).unwrap().requeued.len(), 1);
        assert_eq!(f.try_claim("b", now), None, "backing off");
        // The whole member waits from the second time on, see decision D35.
        now += 600_000;
    }
    assert_eq!(f.attempts("r"), 0);
    assert_eq!(f.store.worker("b").unwrap().unwrap().unstarted_leases, 5);
    let lease = f.claim("a", now);
    f.store.decline(&lease.lease_ref(), "a", None, now).unwrap();
    assert_eq!(f.try_claim("a", now + 1_000 * TTL), None, "never again");
}

#[test]
fn a_lease_cannot_be_renewed_forever_without_a_start() {
    let options = StoreOptions {
        max_unstarted_ms: 2 * TTL,
        ..StoreOptions::default()
    };
    let f = Fixture::with(options);
    f.enqueue("r");
    let lease = f.claim("a", T0).lease_ref();
    let renew = |now| f.store.renew(&lease, "a", TTL, now);
    assert_eq!(renew(T0 + 50_000), Ok(T0 + 110_000));
    assert_eq!(renew(T0 + 100_000), Ok(T0 + 2 * TTL));
    stale(renew(T0 + 2 * TTL));
}

#[test]
fn a_run_cannot_be_renewed_past_its_timeout() {
    let options = StoreOptions {
        run_grace_ms: 1_000,
        ..StoreOptions::default()
    };
    let f = Fixture::with(options);
    let mut new = job("r", FORMAL);
    new.schedule.timeout_secs = 100;
    f.store.enqueue(new, T0).unwrap();
    let lease = f.claim("a", T0).lease_ref();
    let start = T0 + 5;
    assert_eq!(
        f.store.start(&lease, "a", 24 * 3_600_000, start),
        Ok(start + 101_000)
    );
    assert_eq!(f.store.active_leases("a", start), Ok(1));
    let renew = |now| f.store.renew(&lease, "a", TTL, now);
    assert_eq!(renew(start + 10_000), Ok(start + 70_000));
    assert_eq!(renew(start + 60_000), Ok(start + 101_000));
    stale(renew(start + 101_000));
    assert_eq!(f.store.active_leases("a", start + 101_000), Ok(0));
}

#[test]
fn memory_escalation_is_free_and_ends_at_the_top_tier() {
    let f = Fixture::new();
    let tiers = ["a", "m2", "m3", "m4"].into_iter().zip(MemoryTier::ALL);
    for (name, tier) in tiers.clone() {
        f.store.register_worker(profile(name, tier), T0).unwrap();
    }
    f.enqueue("r");
    for (name, tier) in tiers {
        let lease = f.run(name, T0);
        assert_eq!(lease.attempt, 1);
        let outcome = f.submit(&lease, oom(tier.next()), T0).unwrap();
        let Some(next) = tier.next() else {
            let class = FailureClass::ResourceLimit;
            assert_eq!(
                outcome,
                SubmitOutcome::NeedsReceipt {
                    outcome: Outcome::InfraFault,
                    failure_class: class
                }
            );
            f.settle(&lease, Outcome::InfraFault, Some(class), T0)
                .unwrap();
            break;
        };
        assert_eq!(outcome, SubmitOutcome::Escalated { tier: next });
        assert_eq!(f.try_claim(name, T0), None, "too small now");
        assert_eq!(f.attempts("r"), 0);
    }
    let job = f.store.job(LANE, "r").unwrap().unwrap();
    assert_eq!((job.attempts, job.oom_escalations), (1, 3));
    f.store
        .job_status(LANE, "r")
        .unwrap()
        .unwrap()
        .view
        .validate()
        .unwrap();
}

#[test]
fn glue_jobs_go_first_and_do_not_escalate() {
    let f = Fixture::new();
    f.enqueue("leaf");
    let mut glue = job("glue", "lean4:l1-glue");
    glue.schedule.priority = 9;
    glue.schedule.escalation_allowed = false;
    f.store.enqueue(glue, T0 + 5).unwrap();
    let mut wants = filter("a");
    wants.capabilities.push("lean4:l1-glue".into());
    let order: Vec<_> = f.store.candidates(&wants, T0 + 5, 10).unwrap();
    assert_eq!(order[0].request_id, "glue");
    assert_eq!(order[1].request_id, "leaf");
    let lease = f.store.claim(wants, T0 + 5).unwrap().unwrap().lease;
    assert_eq!(lease.request_id, "glue");
    f.store.start(&lease.lease_ref(), "a", TTL, T0 + 5).unwrap();
    assert!(matches!(
        f.submit(&lease, oom(Some(MemoryTier::T2_32G)), T0 + 5),
        Err(StoreError::Invalid(_))
    ));
    assert!(matches!(
        f.submit(&lease, oom(None), T0 + 5),
        Ok(SubmitOutcome::NeedsReceipt { .. })
    ));
}

/// Decision D29: waiting never ends a job; the budget runs from the first start.
#[test]
fn a_formal_job_is_retried_for_a_day_and_an_untried_one_forever() {
    const HOUR: u64 = 3_600_000;
    let f = Fixture::new();
    for id in ["escalating", "faulty", "silent", "waiting"] {
        let mut new = job(id, FORMAL);
        new.schedule.run_budget_ms = Some(TTL / 2);
        f.store.enqueue(new, T0).unwrap();
    }
    let start = T0 + 10 * HOUR;
    let nothing = ReapSummary::default();
    assert_eq!(f.store.reap_expired(start, 10).unwrap(), nothing);
    let escalating = f.run("a", start);
    let faulty = f.run("b", start);
    f.run("c", start);
    let record = f.store.job(LANE, "faulty").unwrap().unwrap();
    assert_eq!(record.first_started_at_ms, Some(start));
    let late = start + TTL / 2;
    f.submit(&faulty, fault(), late).unwrap();
    let larger = MemoryTier::T2_32G;
    assert_eq!(
        f.submit(&escalating, oom(Some(larger)), late),
        Ok(SubmitOutcome::Escalated { tier: larger })
    );
    assert_eq!(
        f.store
            .reap_expired(start + TTL, 10)
            .unwrap()
            .requeued
            .len(),
        1
    );

    // A day after the enqueueing, not after the start.
    let end = T0 + 24 * HOUR;
    assert_eq!(f.store.reap_expired(end - 1, 10).unwrap(), nothing);
    let summary = f.store.reap_expired(end, 10).unwrap();
    assert_eq!(summary.timed_out.len(), 3);
    assert!(summary.exhausted.is_empty() && summary.requeued.is_empty());
    let f = f.reopen();
    let pending = f.store.pending_verifications(None, 10).unwrap();
    assert_eq!(pending.len(), 3);
    for item in pending {
        let class = Some(FailureClass::Environment);
        assert_eq!(item.reported_failure_class, class);
        f.settle(&item.lease, Outcome::InfraFault, class, end + 1)
            .unwrap();
        let id = &item.lease.request_id;
        let view = f.store.job_status(LANE, id).unwrap().unwrap().view;
        view.validate().unwrap();
        assert_eq!(view.attempts, 1, "{id}");
        assert!(view.signed.is_some());
    }
    let waiting = f.store.job(LANE, "waiting").unwrap().unwrap();
    assert_eq!(waiting.state, InternalJobState::Queued);

    // Taking a job after days gives nobody the power to end it at once.
    let lease = f.run("a", T0 + 100 * HOUR);
    f.submit(&lease, fault(), T0 + 100 * HOUR).unwrap();
    let end = T0 + 101 * HOUR;
    assert_eq!(f.store.reap_expired(end - 1, 10).unwrap(), nothing);
    assert_eq!(f.store.reap_expired(end, 10).unwrap().timed_out.len(), 1);
}

#[test]
fn a_draft_out_of_budget_ends_unsigned() {
    let f = Fixture::new();
    let mut new = job("draft", DRAFT);
    new.schedule.run_budget_ms = Some(TTL / 2);
    f.store.enqueue(new, T0).unwrap();
    let lease = f.run("a", T0);
    let summary = f.store.reap_expired(T0 + TTL, 10).unwrap();
    assert_eq!(summary.timed_out, [(LANE.to_owned(), "draft".to_owned())]);
    let view = f.store.job_status(LANE, "draft").unwrap().unwrap().view;
    view.validate().unwrap();
    assert!(view.signed.is_none());
    assert_eq!(f.store.pending_verifications(None, 10).unwrap(), []);
    stale(f.submit(&lease, kproof(), T0 + TTL));
}

#[test]
fn workers_get_only_environments_they_can_run() {
    let f = Fixture::new();
    for n in 0..50 {
        let mut new = job(&format!("old{n}"), FORMAL);
        new.payload.request.environment_id = "lean435".into();
        f.store.enqueue(new, T0).unwrap();
    }
    f.store.enqueue(job("new", FORMAL), T0 + 1).unwrap();

    let mut wants = filter("a");
    wants.request_id = Some("old0".into());
    assert_eq!(f.store.claim(wants.clone(), T0 + 1), Ok(None), "by name");
    wants.request_id = None;
    // Older jobs it cannot run are not in the way, even with a limit of one.
    let found = f.store.candidates(&wants, T0 + 1, 1).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].request_id, "new");
    assert_eq!(f.claim("a", T0 + 1).request_id, "new");
    assert_eq!(f.try_claim("a", T0 + 1), None);

    wants.environment_ids.clear();
    assert_eq!(f.store.claim(wants.clone(), T0 + 1), Ok(None));
    wants.environment_ids = vec!["lean436".into(), "lean435".into()];
    assert!(f.store.claim(wants.clone(), T0 + 1).unwrap().is_some());
    wants.environment_ids = vec!["\"]".into()];
    assert!(matches!(
        f.store.claim(wants, T0 + 1),
        Err(StoreError::Invalid(_))
    ));
}

#[test]
fn submitters_do_not_verify_their_own_work() {
    let f = Fixture::new();
    let mut own = job("own", FORMAL);
    own.payload.submitter_member_id = Some("MEMBER-A".into());
    f.store.enqueue(own, T0).unwrap();
    assert_eq!(f.try_claim("a", T0), None);
    let mut named = filter("a");
    named.request_id = Some("own".into());
    assert_eq!(f.store.claim(named, T0), Ok(None));
    assert_eq!(
        f.try_claim("b", T0)
            .unwrap()
            .job
            .submitter_member_id
            .unwrap(),
        "MEMBER-A"
    );

    // Unknown is reported as such, not as "somebody else".
    let mut unknown = job("unknown", FORMAL);
    unknown.payload.submitter_member_id = None;
    f.store.enqueue(unknown, T0).unwrap();
    assert_eq!(f.try_claim("a", T0).unwrap().job.submitter_member_id, None);
}

#[test]
fn a_failure_needs_a_second_member() {
    let f = Fixture::new();
    let mut twin = profile("a2", MemoryTier::T1_16G);
    twin.member_id = "Member-A".into();
    f.store.register_worker(twin, T0).unwrap();
    f.enqueue("r");
    let lease = f.run("a", T0);
    assert_eq!(
        f.submit(&lease, failed(), T0),
        Ok(SubmitOutcome::AwaitingConfirmation)
    );
    assert_eq!(f.attempts("r"), 0);
    assert_eq!(f.try_claim("a", T0 + 100 * TTL), None);
    assert_eq!(f.try_claim("a2", T0), None, "same member");
    let lease = f.run("b", T0);
    let class = FailureClass::ProofRejected;
    assert_eq!(
        f.submit(&lease, failed(), T0),
        Ok(SubmitOutcome::NeedsReceipt {
            outcome: Outcome::Failed,
            failure_class: class
        })
    );
    f.settle(&lease, Outcome::Failed, Some(class), T0).unwrap();
    f.store
        .job_status(LANE, "r")
        .unwrap()
        .unwrap()
        .view
        .validate()
        .unwrap();
}

#[test]
fn drafts_finish_without_a_signature() {
    let f = Fixture::new();
    for id in ["good", "bad"] {
        f.store.enqueue(job(id, DRAFT), T0).unwrap();
    }
    let good = f.run("a", T0);
    assert!(matches!(
        f.submit(&good, kproof(), T0),
        Err(StoreError::VerdictNotPermitted(_))
    ));
    let pass = WorkerReport::DraftPassed { detail: None };
    assert_eq!(
        f.submit(&good, pass.clone(), T0),
        Ok(SubmitOutcome::DraftCompleted)
    );
    let bad = f.run("a", T0);
    assert_eq!(
        f.submit(&bad, failed(), T0),
        Ok(SubmitOutcome::DraftCompleted)
    );
    for (id, outcome) in [("good", Outcome::Passed), ("bad", Outcome::Failed)] {
        let view = f.store.job_status(LANE, id).unwrap().unwrap().view;
        view.validate().unwrap();
        assert_eq!((view.attempts, view.signed), (1, None));
        assert_eq!(view.draft_result.unwrap().outcome, outcome);
    }
    f.enqueue("formal");
    let formal = f.run("a", T0);
    assert!(matches!(
        f.submit(&formal, pass, T0),
        Err(StoreError::VerdictNotPermitted(_))
    ));
}

#[test]
fn not_run_and_foreign_receipts_settle_nothing() {
    let f = Fixture::new();
    f.enqueue("r");
    f.enqueue("s");
    let lease = f.run("a", T0);
    let other = f.run("b", T0);
    stale(f.settle(&lease, Outcome::Passed, None, T0));
    f.submit(&lease, kproof(), T0).unwrap();
    let complete = |signed| {
        f.store
            .complete(&lease.lease_ref(), "a", Verdict::Signed(signed), T0)
    };
    let not_run = receipt(&f.store, &lease, Outcome::NotRun, None);
    assert!(matches!(
        complete(not_run),
        Err(StoreError::VerdictNotPermitted(_))
    ));
    let mut bad = vec![receipt(&f.store, &other, Outcome::Passed, None)];
    let good = receipt(&f.store, &lease, Outcome::Passed, None);
    for (from, to) in [
        ("\"attempt\":1", "\"attempt\":2"),
        ("\"epoch\":1", "\"epoch\":2"),
        ("\"trusted\":true", "\"trusted\":false"),
        ("{", "{ "),
    ] {
        let mut signed = good.clone();
        signed.payload = signed.payload.replacen(from, to, 1);
        assert_ne!(signed, good);
        bad.push(signed);
    }
    let mut signed = good.clone();
    signed.mac = "AB".into();
    bad.push(signed);
    for signed in bad {
        let result = complete(signed.clone());
        assert!(
            matches!(result, Err(StoreError::Invalid(_))),
            "{signed:?} {result:?}"
        );
    }
    let state = f.store.job(LANE, "r").unwrap().unwrap().state;
    assert_eq!(state, InternalJobState::VerifyingCentral);
    assert_eq!(complete(good), Ok(CompletionStatus::Completed));
}

#[test]
fn bad_evidence_returns_the_job_at_no_cost() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.run("a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    f.store
        .reject_evidence(&lease.lease_ref(), "a", "damaged", T0)
        .unwrap();
    stale(f.settle(
        &lease,
        Outcome::Failed,
        Some(FailureClass::ProofRejected),
        T0,
    ));
    assert_eq!(f.attempts("r"), 0);
    assert_eq!(f.try_claim("a", T0 + 1_000 * TTL), None);
    assert_eq!(f.claim("b", T0).attempt, 1);
}

#[test]
fn an_undeliverable_assignment_ends_the_job() {
    let f = Fixture::new();
    f.enqueue("r");
    f.store.enqueue(job("d", DRAFT), T0 + 1).unwrap();
    let class = FailureClass::Environment;
    let abandon = |lease: &JobLease| {
        f.store
            .abandon(&lease.lease_ref(), "a", class, "too large", T0 + 1)
    };
    let formal = f.claim("a", T0 + 1);
    assert!(matches!(
        abandon(&formal),
        Ok(SubmitOutcome::NeedsReceipt { .. })
    ));
    f.settle(&formal, Outcome::InfraFault, Some(class), T0 + 1)
        .unwrap();
    let draft = f.claim("a", T0 + 1);
    assert_eq!(abandon(&draft), Ok(SubmitOutcome::DraftCompleted));
    for id in ["r", "d"] {
        let view = f.store.job_status(LANE, id).unwrap().unwrap().view;
        view.validate().unwrap();
        assert_eq!((view.state, view.attempts), (JobState::Completed, 1));
    }
}

#[test]
fn stats_and_capacity_follow_unfinished_jobs() {
    let f = Fixture::with(StoreOptions {
        max_unsettled_jobs: 3,
        ..StoreOptions::default()
    });
    f.enqueue("r1");
    f.enqueue("r2");
    f.store.enqueue(job("d", DRAFT), T0).unwrap();
    let full = || f.store.enqueue(job("r3", FORMAL), T0);
    assert_eq!(full(), Err(StoreError::CapacityExceeded));
    assert_eq!(
        f.store.enqueue(job("r1", FORMAL), T0).unwrap().status,
        EnqueueStatus::Replayed,
        "repeats are fine when full"
    );
    let lease = f.run("a", T0);
    let stats = f.store.lane_stats(LANE, T0).unwrap();
    assert_eq!(
        stats.formal,
        QueueCounts {
            queued: 1,
            leased: 1
        }
    );
    assert_eq!(
        stats.draft,
        QueueCounts {
            queued: 1,
            leased: 0
        }
    );
    assert_eq!(stats.active_by_worker, [("a".to_owned(), 1)].into());
    let late = f.store.lane_stats(LANE, T0 + TTL).unwrap();
    assert!(late.active_by_worker.is_empty());
    assert_eq!(
        late.formal,
        QueueCounts {
            queued: 2,
            leased: 0
        }
    );
    f.submit(&lease, kproof(), T0).unwrap();
    let pending = f.store.lane_stats(LANE, T0 + TTL).unwrap();
    assert_eq!(pending.formal, stats.formal);
    assert!(pending.active_by_worker.is_empty());
    assert_eq!(full(), Err(StoreError::CapacityExceeded));
    f.settle(&lease, Outcome::Passed, None, T0).unwrap();
    full().unwrap();
}

#[test]
fn host_stats_limits_owned_details_after_counting_the_whole_window() {
    let f = Fixture::new();
    let since = T0 - 86_400_000;
    let online = T0 - 120_000;
    for (id, seen) in [("a", T0), ("b", online), ("c", since), ("d", since - 1)] {
        f.store.touch_worker(id, seen).unwrap();
        f.store
            .update_trust(id, |trust| trust.state = TrustState::Active)
            .unwrap();
    }
    f.enqueue("local");
    f.claim("a", T0);
    let mut other = job("other", FORMAL);
    other.lane_id = "ax".into();
    f.store.enqueue(other, T0).unwrap();
    let mut claim = filter("a");
    claim.lane_id = "ax".into();
    f.store.claim(claim, T0).unwrap().unwrap();

    // The newest worker, a, is busy in both lanes but belongs to ax. It
    // contributes load to l1 without taking its only detail slot from b.
    let snapshot = |lane, limit| {
        f.store
            .host_stats(lane, LANE, T0, since, online, limit)
            .unwrap()
    };
    let local = snapshot(LANE, 1);
    assert_eq!(local.workers.len(), 1);
    assert_eq!(local.workers[0].record.profile.worker_id, "b");
    assert_eq!(local.total_workers, 2);
    assert_eq!(local.online_workers, 1);
    assert_eq!((local.busy_slots, local.total_slots), (1, 2));
    let other = snapshot("ax", 1);
    assert_eq!(other.workers[0].record.profile.worker_id, "a");
    assert_eq!(other.workers[0].active_jobs, 2);
    assert_eq!((other.busy_slots, other.total_slots), (1, 1));
    for (lane, mut full) in [(LANE, local), ("ax", other)] {
        assert_eq!(full.formal.leased, 1);
        full.workers.clear();
        assert_eq!(snapshot(lane, 0), full);
    }
}

/// Decision D36: more time for a large certificate, granted once by its size.
#[test]
fn an_upload_extends_the_run_once() {
    let options = StoreOptions {
        run_grace_ms: 1_000,
        ..StoreOptions::default()
    };
    let f = Fixture::with(options);
    f.enqueue("r");
    let lease = f.claim("a", T0);
    let reference = lease.lease_ref();
    let extend = |f: &Fixture, ms, now| f.store.extend_for_upload(&reference, "a", ms, now);
    assert_eq!(extend(&f, 5_000, T0), Err(StoreError::NotStarted));
    f.store.start(&reference, "a", TTL, T0).unwrap();
    let cap = T0 + 180_000 + 1_000;
    let late = T0 + TTL - 1;
    assert_eq!(f.store.renew(&reference, "a", 10 * TTL, late), Ok(cap));
    assert!(matches!(
        extend(&f, 86_400_001, late),
        Err(StoreError::Invalid(_))
    ));
    for other in altered(&reference) {
        let result = f.store.extend_for_upload(&other, "a", 5_000, late);
        stale(result);
    }
    stale(f.store.extend_for_upload(&reference, "b", 5_000, late));
    assert_eq!(extend(&f, 5_000, late), Ok(cap + 5_000));
    assert_eq!(extend(&f, 80_000_000, late), Ok(cap + 5_000), "only once");
    assert_eq!(
        f.store.renew(&reference, "a", 10 * TTL, late),
        Ok(cap + 5_000)
    );

    // The default grace applies after reopening, the extension is still there.
    let f = f.reopen();
    let cap = T0 + 180_000 + 600_000 + 5_000;
    assert_eq!(extend(&f, 1, late), Ok(cap));
    assert_eq!(f.store.renew(&reference, "a", 100 * TTL, late), Ok(cap));
    stale(extend(&f, 1, cap));
    // Who stops sending is not renewed, and the job goes on elsewhere.
    assert_eq!(f.store.reap_expired(cap, 10).unwrap().requeued.len(), 1);
    f.run("b", cap);
}

fn timeout_fault() -> WorkerReport {
    WorkerReport::InfraFault {
        failure_class: FailureClass::Timeout,
        detail: Some("the job exceeded its time limit".into()),
    }
}

#[test]
fn trusted_timeout_concludes_immediately_without_amplification() {
    let f = Fixture::new();
    f.enqueue("formal-slow");
    f.store.enqueue(job("draft-slow", DRAFT), T0).unwrap();

    // Trusted formal timeout ends on attempt 1 instead of repeating 3x180s.
    let lease = f.run_trusted("a", T0);
    assert_eq!(lease.request_id, "formal-slow");
    assert_eq!(lease.attempt, 1);
    assert_eq!(
        f.submit(&lease, timeout_fault(), T0 + 30_000),
        Ok(SubmitOutcome::NeedsReceipt {
            outcome: Outcome::InfraFault,
            failure_class: FailureClass::Timeout,
        })
    );
    f.settle(
        &lease,
        Outcome::InfraFault,
        Some(FailureClass::Timeout),
        T0 + 30_000,
    )
    .unwrap();
    let view = f
        .store
        .job_status(LANE, "formal-slow")
        .unwrap()
        .unwrap()
        .view;
    view.validate().unwrap();
    assert_eq!((view.state, view.attempts), (JobState::Completed, 1));

    // Trusted draft timeout also concludes on attempt 1.
    let dlease = f.run_trusted("b", T0);
    assert_eq!(dlease.request_id, "draft-slow");
    assert_eq!(
        f.submit(&dlease, timeout_fault(), T0 + 30_000),
        Ok(SubmitOutcome::DraftCompleted)
    );
    let dview = f
        .store
        .job_status(LANE, "draft-slow")
        .unwrap()
        .unwrap()
        .view;
    dview.validate().unwrap();
    assert_eq!((dview.state, dview.attempts), (JobState::Completed, 1));
    assert_eq!(
        dview.draft_result.unwrap().failure_class,
        Some(FailureClass::Timeout)
    );
}

#[test]
fn untrusted_timeouts_escalate_formal_to_center_and_conclude_draft_after_two_members() {
    let f = Fixture::new();
    f.enqueue("formal-edge");
    // Member A alone cannot finalize or force trusted_only (preserves D33/D35).
    let l1 = f.run("a", T0);
    assert_eq!(
        f.submit(&l1, timeout_fault(), T0 + 30_000),
        Ok(SubmitOutcome::Requeued {
            remaining_attempts: 2
        })
    );
    let waiting = f.store.waiting_jobs(LANE, None, 10, T0 + 30_000).unwrap();
    assert!(!waiting[0].trusted_only);

    // Distinct member B confirms timeout -> routes to trusted center without finalizing.
    let l2 = f.run("b", T0 + 30_000);
    assert_eq!(
        f.submit(&l2, timeout_fault(), T0 + 60_000),
        Ok(SubmitOutcome::Requeued {
            remaining_attempts: 1
        })
    );
    assert_eq!(
        f.try_claim("c", T0 + 60_000),
        None,
        "untrusted member C cannot claim after 2 distinct untrusted timeouts"
    );
    let waiting = f.store.waiting_jobs(LANE, None, 10, T0 + 60_000).unwrap();
    assert!(waiting[0].trusted_only);

    // Trusted center worker D runs once and finalizes immediately with a signed receipt.
    let l3 = f.run_trusted("d", T0 + 60_000);
    assert_eq!(
        f.submit(&l3, timeout_fault(), T0 + 90_000),
        Ok(SubmitOutcome::NeedsReceipt {
            outcome: Outcome::InfraFault,
            failure_class: FailureClass::Timeout,
        })
    );
    f.settle(
        &l3,
        Outcome::InfraFault,
        Some(FailureClass::Timeout),
        T0 + 90_000,
    )
    .unwrap();

    // Draft: 1 untrusted member cannot kill it, 2 distinct untrusted members conclude it.
    f.store.enqueue(job("draft-edge", DRAFT), T0).unwrap();
    let d1 = f.run("a", T0);
    assert_eq!(
        f.submit(&d1, timeout_fault(), T0 + 30_000),
        Ok(SubmitOutcome::Requeued {
            remaining_attempts: 2
        })
    );
    let d2 = f.run("b", T0 + 30_000);
    assert_eq!(
        f.submit(&d2, timeout_fault(), T0 + 60_000),
        Ok(SubmitOutcome::DraftCompleted)
    );
}

#[test]
fn requeued_timeout_moves_behind_fresh_jobs_without_changing_created_at() {
    let f = Fixture::new();
    f.store.enqueue(job("slow", FORMAL), T0).unwrap();
    let l1 = f.run("a", T0);

    // Fresh jobs arrive while `slow` is running.
    f.store.enqueue(job("fresh1", FORMAL), T0 + 10_000).unwrap();
    f.store.enqueue(job("fresh2", FORMAL), T0 + 20_000).unwrap();

    // `slow` times out at T0 + 30s and is requeued behind fresh jobs.
    let timeout_at = T0 + 30_000;
    assert_eq!(
        f.submit(&l1, timeout_fault(), timeout_at),
        Ok(SubmitOutcome::Requeued {
            remaining_attempts: 2
        })
    );

    // Both `waiting_jobs` and `candidates` place fresh jobs ahead of `slow`,
    // while `slow`'s immutable `created_at_ms` stays T0.
    let waiting = f.store.waiting_jobs(LANE, None, 10, timeout_at).unwrap();
    let waiting_ids: Vec<_> = waiting.iter().map(|j| j.request_id.as_str()).collect();
    assert_eq!(waiting_ids, ["fresh1", "fresh2", "slow"]);
    assert_eq!(waiting[2].created_at_ms, T0);

    let candidates = f.store.candidates(&filter("b"), timeout_at, 10).unwrap();
    let cand_ids: Vec<_> = candidates.iter().map(|j| j.request_id.as_str()).collect();
    assert_eq!(cand_ids, ["fresh1", "fresh2", "slow"]);
    assert_eq!(candidates[2].created_at_ms, T0);

    // Pagination across page size 1 stays exact with the demoted cursor.
    let mut paged = Vec::new();
    let mut after = None;
    loop {
        let page = f.store.waiting_jobs(LANE, after, 1, timeout_at).unwrap();
        let Some(last) = page.last() else { break };
        after = Some(last.cursor);
        paged.push(last.request_id.clone());
    }
    assert_eq!(paged, ["fresh1", "fresh2", "slow"]);

    // Fresh jobs claim first; then `slow` still gets its turn (no starvation).
    assert_eq!(f.claim("b", timeout_at).request_id, "fresh1");
    assert_eq!(f.claim("c", timeout_at).request_id, "fresh2");
    assert_eq!(f.claim("d", timeout_at).request_id, "slow");
}

#[test]
fn environment_fault_still_uses_full_max_attempts_even_when_trusted() {
    let f = Fixture::new();
    f.enqueue("env-job");
    let l1 = f.run_trusted("a", T0);
    assert_eq!(
        f.submit(&l1, fault(), T0 + 1_000),
        Ok(SubmitOutcome::Requeued {
            remaining_attempts: 2
        })
    );
    let l2 = f.run_trusted("b", T0 + 1_000);
    assert_eq!(
        f.submit(&l2, fault(), T0 + 2_000),
        Ok(SubmitOutcome::Requeued {
            remaining_attempts: 1
        })
    );
    let l3 = f.run_trusted("c", T0 + 2_000);
    assert_eq!(
        f.submit(&l3, fault(), T0 + 3_000),
        Ok(SubmitOutcome::NeedsReceipt {
            outcome: Outcome::InfraFault,
            failure_class: FailureClass::Environment,
        })
    );
}
