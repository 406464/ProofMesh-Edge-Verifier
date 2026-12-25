use crate::common::*;
use pmev_contract::{
    edge_v2::TrustState,
    pm_v1::{InternalJobState, JobState, Outcome},
    tier::MemoryTier,
};
use pmev_store::*;

fn quarantine(f: &Fixture, worker: &str) -> u32 {
    let order = QuarantineOrder {
        worker_id: worker.into(),
        reason: "canary accepted".into(),
        canary_kind: Some("false_statement".into()),
        sample_request_id: None,
    };
    f.store.quarantine_worker(order, T0).unwrap()
}

#[test]
fn quarantine_on_the_last_attempt_leaves_the_job_runnable() {
    let f = Fixture::new();
    f.enqueue("r");
    for worker in ["a", "b"] {
        let lease = f.run(worker, T0);
        f.submit(&lease, fault(), T0).unwrap();
    }
    let last = f.run("c", T0);
    assert_eq!((last.attempt, f.attempts("r")), (3, 3));
    assert_eq!(quarantine(&f, "c"), 1);
    let view = f.store.job_status(LANE, "r").unwrap().unwrap().view;
    assert_eq!((view.state, view.attempts), (JobState::Queued, 2));
    stale(f.submit(&last, kproof(), T0));
    assert_eq!(
        f.store.claim(filter("c"), T0),
        Err(StoreError::WorkerQuarantined)
    );

    let next = f.run("d", T0);
    assert_eq!((next.attempt, next.epoch), (3, 4));
    f.submit(&next, kproof(), T0).unwrap();
    f.settle(&next, Outcome::Passed, None, T0).unwrap();
    f.store
        .job_status(LANE, "r")
        .unwrap()
        .unwrap()
        .view
        .validate()
        .unwrap();
}

#[test]
fn quarantine_persists_and_is_reported_until_acknowledged() {
    let f = Fixture::new();
    quarantine(&f, "a");
    assert_eq!(quarantine(&f, "a"), 0, "no second report");
    let f = f.reopen();
    // Registering again does not help, and the ID cannot change hands.
    let again = f
        .store
        .register_worker(profile("a", MemoryTier::T1_16G), T0);
    assert_eq!(again, Ok(TrustState::Quarantined));
    let mut stolen = profile("b", MemoryTier::T1_16G);
    stolen.member_id = "thief".into();
    assert_eq!(
        f.store.register_worker(stolen, T0),
        Err(StoreError::WorkerConflict)
    );
    let freed = f
        .store
        .update_trust("a", |trust| trust.state = TrustState::Active);
    assert!(matches!(freed, Err(StoreError::Invalid(_))));

    let due = f.store.due_quarantine_reports(T0, 10).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(
        (due[0].member_id.as_str(), due[0].attempts),
        ("member-a", 0)
    );
    let id = due[0].report_id;
    assert!(f.store.quarantine_report_failed(id, T0 + 5).unwrap());
    assert_eq!(f.store.due_quarantine_reports(T0 + 4, 10).unwrap(), []);
    assert_eq!(
        f.store.due_quarantine_reports(T0 + 5, 10).unwrap()[0].attempts,
        1
    );
    assert!(f.store.quarantine_report_done(id, T0 + 6).unwrap());
    assert!(!f.store.quarantine_report_done(id, T0 + 7).unwrap());
    assert_eq!(f.store.due_quarantine_reports(T0 + 9, 10).unwrap(), []);
    assert!(f.store.release_quarantine("a").unwrap());
    assert_eq!(f.store.touch_worker("a", T0 + 9), Ok(TrustState::Probation));
}

#[test]
fn quorum_needs_equal_votes_from_different_members_and_networks() {
    let f = Fixture::new();
    f.enqueue("r");
    let one = f.run("a", T0);
    assert_eq!(
        f.submit(&one, vote("x", "a"), T0),
        Ok(SubmitOutcome::AwaitingQuorum { votes: 1 })
    );
    let view = f.store.job_status(LANE, "r").unwrap().unwrap().view;
    assert_eq!((view.state, view.attempts), (JobState::Leased, 1));
    assert_eq!(f.try_claim("a", T0), None);
    let mut neighbour = filter("b");
    neighbour.ip_prefix_16 = "net-a".into();
    assert_eq!(f.store.claim(neighbour, T0), Ok(None));

    let two = f.run("b", T0);
    assert_eq!(
        f.submit(&two, vote("y", "b"), T0),
        Ok(SubmitOutcome::AwaitingQuorum { votes: 2 })
    );
    let three = f.run("c", T0);
    assert!(matches!(
        f.submit(&three, kproof(), T0),
        Err(StoreError::VerdictNotPermitted(_))
    ));
    assert_eq!(
        f.submit(&three, vote("x", "c"), T0),
        Ok(SubmitOutcome::QuorumReached)
    );
    assert_eq!((three.attempt, f.attempts("r")), (1, 1));
    f.settle(&three, Outcome::Passed, None, T0).unwrap();
    f.store
        .job_status(LANE, "r")
        .unwrap()
        .unwrap()
        .view
        .validate()
        .unwrap();
    assert_eq!(f.store.quorum_votes(LANE, "r").unwrap().len(), 3);
}

#[test]
fn votes_of_a_quarantined_worker_do_not_count() {
    let f = Fixture::new();
    f.enqueue("r");
    let one = f.run("a", T0);
    f.submit(&one, vote("x", "a"), T0).unwrap();
    let two = f.run("b", T0);
    assert_eq!(
        f.submit(&two, vote("x", "b"), T0),
        Ok(SubmitOutcome::QuorumReached)
    );
    quarantine(&f, "a");
    assert!(matches!(
        f.settle(&two, Outcome::Passed, None, T0),
        Err(StoreError::VerdictNotPermitted(_))
    ));
}

#[test]
fn a_split_vote_is_reported() {
    let f = Fixture::new();
    f.enqueue("r");
    for (worker, result) in [("a", "x"), ("b", "y")] {
        let lease = f.run(worker, T0);
        f.submit(&lease, vote(result, worker), T0).unwrap();
    }
    let last = f.run("c", T0);
    assert_eq!(
        f.submit(&last, vote("z", "c"), T0),
        Ok(SubmitOutcome::QuorumSplit)
    );
    let state = f.store.job(LANE, "r").unwrap().unwrap().state;
    assert_eq!(state, InternalJobState::VerifyingCentral);
    assert!(matches!(
        f.settle(&last, Outcome::Passed, None, T0),
        Err(StoreError::VerdictNotPermitted(_))
    ));
}

#[test]
fn spot_audits_stay_in_range_and_resolve_once() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.run("a", T0);
    f.submit(&lease, vote("x", "a"), T0).unwrap();
    let audit = |id: &str, byte_offset, byte_len| NewSpotAudit {
        audit_id: id.into(),
        lease_id: lease.lease_id.clone(),
        byte_offset,
        byte_len,
        deadline_ms: T0 + 10,
    };
    for (offset, len) in [(0, 0), (0, 1_001), (1_000, 1), (u64::MAX, 1), (1, u64::MAX)] {
        let result = f.store.open_spot_audit(audit("bad", offset, len), T0);
        assert!(
            matches!(result, Err(StoreError::Invalid(_))),
            "{offset} {len}"
        );
    }
    f.store.open_spot_audit(audit("s1", 0, 1_000), T0).unwrap();
    assert_eq!(f.store.pending_spot_audits(Some("b"), 10).unwrap(), []);
    assert_eq!(f.store.pending_spot_audits(None, 10).unwrap().len(), 1);
    assert!(f.store.resolve_spot_audit("s1", false, T0).unwrap());
    assert!(!f.store.resolve_spot_audit("s1", true, T0).unwrap());
    let worker = f.store.worker("a").unwrap().unwrap();
    assert_eq!((worker.spot_audit_passed, worker.spot_audit_failed), (0, 1));
}

#[test]
fn trust_changes_and_listing() {
    let f = Fixture::new();
    let passes = f.store.update_trust("a", |trust| {
        trust.custody_passed += 2;
        trust.canary_due = false;
        trust.state = TrustState::Active;
        trust.custody_passed
    });
    assert_eq!(passes, Ok(2));
    let record = f.store.worker("a").unwrap().unwrap();
    assert_eq!((record.custody_passed, record.custody_failed), (2, 0));
    assert_eq!(record.trust_state, TrustState::Active);
    assert!(!record.canary_due);
    let barred = f
        .store
        .update_trust("a", |trust| trust.state = TrustState::Quarantined);
    assert!(matches!(barred, Err(StoreError::Invalid(_))));
    assert_eq!(f.store.worker("a").unwrap(), Some(record));
    assert_eq!(
        f.store.update_trust("nobody", |_| ()),
        Err(StoreError::UnknownWorker)
    );
    f.store.touch_worker("b", T0 + 9).unwrap();
    let recent = f.store.list_workers(T0 + 1, 10).unwrap();
    assert_eq!(recent.len(), 1);
    assert_eq!(recent[0].profile.worker_id, "b");
    assert_eq!(
        f.store.touch_worker("nobody", T0),
        Err(StoreError::UnknownWorker)
    );
}

#[test]
fn module_profiles_round_trip() {
    let f = Fixture::new();
    let module = ModuleArtifact {
        module_key: sha("m"),
        module_name: "Mathlib.Order.Basic".into(),
        environment_id: "lean436".into(),
        source_zst_bytes: 1,
        public_olean_bytes: 2,
        bao_root_hash: sha("root"),
        packfile: Some(("pack".into(), 4_096)),
        r2_object_url: "https://r2.example/pack".into(),
        median_compile_ms: 3,
        median_peak_rss_mb: 4,
    };
    let mut bad = module.clone();
    bad.module_key = "../x".into();
    assert!(f.store.put_modules(vec![module.clone(), bad]).is_err());
    assert_eq!(f.store.module(&module.module_key).unwrap(), None);
    f.store.put_modules(vec![module.clone()]).unwrap();
    assert_eq!(
        f.store.module(&module.module_key).unwrap().as_ref(),
        Some(&module)
    );
    let named = f
        .store
        .modules_named("lean436", "Mathlib.Order.Basic")
        .unwrap();
    assert_eq!(named, [module]);
}
