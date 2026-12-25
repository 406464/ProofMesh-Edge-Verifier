use crate::common::*;
use pmev_contract::{
    edge_v2::TrustState,
    pm_v1::{JobState, Outcome},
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
