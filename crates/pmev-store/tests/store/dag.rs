use crate::common::*;
use pmev_contract::pm_v1::{EnqueueStatus, FailureClass, InternalJobState, Outcome};
use pmev_store::*;

const DAG: &str = "lean4:dag-l2";

fn dag_job(id: &str) -> NewJob {
    let mut new = job(id, DAG);
    new.payload.target_module = Some("Main".into());
    new
}

fn dag(id: &str, sources: &[&str]) -> NewDag {
    NewDag {
        job: dag_job(id),
        sources: sources.iter().map(|s| (*s).to_owned()).collect(),
        progress: "start".into(),
    }
}

fn blobs(f: &Fixture) -> usize {
    std::fs::read_dir(f.dir.path().join("blobs/payloads"))
        .unwrap()
        .count()
}

#[test]
fn a_dag_is_stored_with_sources_and_progress() {
    let f = Fixture::new();
    let ack = f.store.enqueue_dag(dag("d", &["A", "B", "A"]), T0).unwrap();
    assert_eq!(ack.status, EnqueueStatus::Enqueued);
    assert_eq!(f.store.save_dag(LANE, "d", 1, "half".into(), T0 + 1), Ok(2));

    // Repeating the request changes nothing, whatever progress it brings.
    let again = f.store.enqueue_dag(dag("d", &["B", "A"]), T0 + 2).unwrap();
    assert_eq!(again.status, EnqueueStatus::Replayed);
    for other in [&["A"][..], &["A", "B", "C"], &["A", "C"]] {
        assert_eq!(
            f.store.enqueue_dag(dag("d", other), T0),
            Err(StoreError::RequestConflict)
        );
    }
    let mut other = dag("d", &["A", "B"]);
    other.job.payload.signatures.push("theorem u : True".into());
    assert_eq!(
        f.store.enqueue_dag(other, T0),
        Err(StoreError::RequestConflict)
    );

    let f = f.reopen();
    let found = f.store.dag(LANE, "d").unwrap().unwrap();
    assert_eq!(found.payload, dag_job("d").payload);
    assert_eq!((found.progress.as_str(), found.revision), ("half", 2));
    assert_eq!(found.state, InternalJobState::Queued);
    assert_eq!(f.store.dag_source(LANE, "d", &sha("B")).unwrap(), "B");
    assert_eq!(f.store.open_dags(LANE, 10).unwrap(), ["d"]);
    assert_eq!(f.store.open_dags("other", 10).unwrap(), [""; 0]);
    assert_eq!(f.store.dag(LANE, "none").unwrap(), None);
}

#[test]
fn a_dag_reveals_only_its_own_sources() {
    let f = Fixture::new();
    f.store.enqueue_dag(dag("one", &["A"]), T0).unwrap();
    f.store.enqueue_dag(dag("two", &["B"]), T0).unwrap();
    for digest in [sha("B"), "../../meta".into(), String::new()] {
        assert!(matches!(
            f.store.dag_source(LANE, "one", &digest),
            Err(StoreError::Invalid(_))
        ));
    }
    assert_eq!(
        f.store.dag_source("other", "one", &sha("A")),
        Err(StoreError::UnknownJob)
    );
    f.enqueue("plain");
    assert_eq!(
        f.store.dag_source(LANE, "plain", &sha("A")),
        Err(StoreError::UnknownJob)
    );
}

#[test]
fn progress_needs_the_current_revision() {
    let f = Fixture::new();
    f.store.enqueue_dag(dag("d", &["A"]), T0).unwrap();
    let results: Vec<_> = std::thread::scope(|s| {
        let threads: Vec<_> = (0..8)
            .map(|n| {
                let store = &f.store;
                s.spawn(move || store.save_dag(LANE, "d", 1, n.to_string(), T0))
            })
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    });
    assert_eq!(results.iter().filter(|r| **r == Ok(2)).count(), 1);
    let lost = Err(StoreError::RevisionConflict);
    assert_eq!(results.iter().filter(|r| **r == lost).count(), 7);
    assert_eq!(
        f.store.save_dag(LANE, "none", 1, String::new(), T0),
        Err(StoreError::UnknownJob)
    );
}

#[test]
fn dags_are_bounded() {
    let f = Fixture::new();
    let long = |bytes: usize| "x".repeat(bytes);
    let mib = 1024 * 1024;
    let with = |sources: Vec<String>, progress: String| NewDag {
        job: dag_job("d"),
        sources,
        progress,
    };
    let many = |n: usize| (0..n).map(|i| i.to_string()).collect::<Vec<_>>();
    let mut plain = dag("d", &["A"]);
    plain.job = job("d", FORMAL);
    for bad in [
        with(Vec::new(), String::new()),
        with(many(1_025), String::new()),
        with(vec![long(2 * mib + 1)], String::new()),
        with(vec![long(2 * mib); 17], String::new()),
        with(many(1), long(2 * mib + 1)),
        plain,
    ] {
        assert!(matches!(
            f.store.enqueue_dag(bad, T0),
            Err(StoreError::Invalid(_))
        ));
    }
    assert!(matches!(
        f.store.enqueue(dag_job("d"), T0),
        Err(StoreError::Invalid(_))
    ));
    f.store
        .enqueue_dag(with(many(1_024), long(2 * mib)), T0)
        .unwrap();
    assert!(matches!(
        f.store.save_dag(LANE, "d", 1, long(2 * mib + 1), T0),
        Err(StoreError::Invalid(_))
    ));
}

#[test]
fn no_worker_gets_a_dag() {
    let f = Fixture::new();
    f.store.enqueue_dag(dag("d", &["A"]), T0).unwrap();
    let mut wants = filter("a");
    wants.capabilities.push(DAG.into());
    assert_eq!(f.store.candidates(&wants, T0, 10).unwrap(), []);
    assert_eq!(f.store.claim(wants.clone(), T0), Ok(None));
    wants.request_id = Some("d".into());
    assert_eq!(f.store.claim(wants, T0), Ok(None));
    assert_eq!(f.store.waiting_jobs(LANE, None, 10, T0).unwrap(), []);
    assert_eq!(f.store.lane_stats(LANE, T0).unwrap().formal.queued, 1);
    // Other jobs pass it.
    f.enqueue("plain");
    assert_eq!(f.claim("a", T0).request_id, "plain");
}

#[test]
fn a_dag_settles_with_a_signed_failure() {
    let f = Fixture::new();
    f.store.enqueue_dag(dag("d", &["A"]), T0).unwrap();
    let first = f.store.settle_dag(LANE, "d", "center", T0).unwrap();
    let f = f.reopen();
    // Interrupted before signing: take it again.
    let lease = f.store.settle_dag(LANE, "d", "center", T0 + 1).unwrap();
    assert_eq!(lease.epoch, first.epoch + 1);
    assert_eq!((first.attempt, lease.attempt), (1, 1));
    assert_eq!(f.store.pending_verifications(None, 10).unwrap(), []);
    assert_eq!(
        f.store.reap_expired(T0 + 1_000 * TTL, 10).unwrap(),
        ReapSummary::default()
    );

    let class = Some(FailureClass::ProofRejected);
    stale(f.settle(&first, Outcome::Failed, class, T0 + 2));
    assert!(matches!(
        f.settle(&lease, Outcome::Passed, None, T0 + 2),
        Err(StoreError::VerdictNotPermitted(_))
    ));
    f.settle(&lease, Outcome::Failed, class, T0 + 2).unwrap();
    let view = f.store.job_status(LANE, "d").unwrap().unwrap().view;
    view.validate().unwrap();
    assert!(view.signed.is_some());

    assert_eq!(f.store.open_dags(LANE, 10).unwrap(), [""; 0]);
    let settled = StoreError::AlreadySettled;
    assert_eq!(
        f.store.save_dag(LANE, "d", 1, String::new(), T0 + 3),
        Err(settled.clone())
    );
    assert_eq!(
        f.store.settle_dag(LANE, "d", "center", T0 + 3),
        Err(settled)
    );
    f.enqueue("plain");
    assert_eq!(
        f.store.settle_dag(LANE, "plain", "center", T0),
        Err(StoreError::UnknownJob)
    );
}

#[test]
fn a_dag_may_end_as_infra_fault() {
    let f = Fixture::new();
    f.store.enqueue_dag(dag("d", &["A"]), T0).unwrap();
    let lease = f.store.settle_dag(LANE, "d", "center", T0).unwrap();
    let class = Some(FailureClass::Environment);
    f.settle(&lease, Outcome::InfraFault, class, T0).unwrap();
    let view = f.store.job_status(LANE, "d").unwrap().unwrap().view;
    view.validate().unwrap();
}

#[test]
fn sources_live_as_long_as_a_dag_uses_them() {
    let f = Fixture::new();
    f.store
        .enqueue_dag(dag("one", &["A", "shared"]), T0)
        .unwrap();
    f.store
        .enqueue_dag(dag("two", &["B", "shared"]), T0)
        .unwrap();
    assert_eq!(blobs(&f), 5);
    f.store.sweep_payloads().unwrap();
    assert_eq!(blobs(&f), 5);

    let lease = f.store.settle_dag(LANE, "one", "center", T0).unwrap();
    let class = Some(FailureClass::ProofRejected);
    f.settle(&lease, Outcome::Failed, class, T0).unwrap();
    f.store.prune_settled(T0 + 1, 10).unwrap();
    assert_eq!(f.store.dag(LANE, "one").unwrap(), None);
    assert_eq!(blobs(&f), 3);
    f.store.sweep_payloads().unwrap();
    assert_eq!(blobs(&f), 3);
    for source in ["B", "shared"] {
        assert_eq!(
            f.store.dag_source(LANE, "two", &sha(source)).unwrap(),
            source
        );
    }
}

/// The module itself would be easy to verify. Its receipt must wait for the whole lane.
#[test]
fn no_receipt_is_accepted_for_a_module() {
    let f = Fixture::new();
    let mut wants = filter("a");
    wants.capabilities = vec!["lean4:dag-module".into()];
    let rejected = Some(FailureClass::ProofRejected);
    let broken = Some(FailureClass::Environment);
    for (id, report, outcome, class) in [
        ("passed", kproof(), Outcome::Passed, None),
        ("failed", failed_alone(), Outcome::Failed, rejected),
        ("faulty", kproof(), Outcome::InfraFault, broken),
    ] {
        let mut new = job(id, "lean4:dag-module");
        new.payload.target_module = Some("Main".into());
        f.store.enqueue(new, T0).unwrap();
        let lease = f.store.claim(wants.clone(), T0).unwrap().unwrap().lease;
        f.store.start(&lease.lease_ref(), "a", TTL, T0).unwrap();
        f.submit(&lease, report, T0).unwrap();
        assert_eq!(
            f.settle(&lease, outcome, class, T0),
            Err(StoreError::VerdictNotPermitted(
                "modules of a dag are not signed yet"
            )),
            "{id}"
        );
        let job = f.store.job(LANE, id).unwrap().unwrap();
        assert_eq!(job.state, InternalJobState::VerifyingCentral);
        // `lean4:dag-module` is internal and hidden from Host `/v1/status` (D30).
        assert_eq!(f.store.job_status(LANE, id).unwrap(), None);
        let receipt_json: Option<String> = f
            .sql()
            .query_row(
                "SELECT signed_payload FROM jobs WHERE lane_id = ?1 AND request_id = ?2",
                [LANE, id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(receipt_json, None);
    }
}

fn failed_alone() -> WorkerReport {
    WorkerReport::Failed {
        detail: "error: no".into(),
        confirmations: 1,
    }
}

fn dag_module_job(id: &str) -> NewJob {
    let mut new = job(id, "lean4:dag-module");
    new.payload.target_module = Some("Big.Mod".into());
    new
}

#[test]
fn draft_verdict_is_also_refused_for_dag_module() {
    let f = Fixture::new();
    f.store.enqueue(dag_module_job("dm-draft"), T0).unwrap();
    let mut wants = filter("a");
    wants.capabilities = vec!["lean4:dag-module".into()];
    let lease = f.store.claim(wants, T0).unwrap().unwrap().lease;
    f.store.start(&lease.lease_ref(), "a", TTL, T0).unwrap();
    assert_eq!(
        f.submit(&lease, WorkerReport::DraftPassed { detail: None }, T0 + 1),
        Err(StoreError::VerdictNotPermitted("job is not a draft"))
    );
}

#[test]
fn conclude_dag_module_retires_every_state_idempotently_and_rejects_other_jobs() {
    let options = StoreOptions {
        max_transient_failures: 2,
        ..StoreOptions::default()
    };
    let f = Fixture::with(options);
    let mut wants = filter("a");
    wants.capabilities = vec!["lean4:dag-module".into()];

    // 1. Queued module job.
    f.store.enqueue(dag_module_job("dm-queued"), T0).unwrap();
    assert_eq!(
        f.store.conclude_dag_module(LANE, "dm-queued", T0 + 1),
        Ok(true)
    );
    assert_eq!(
        f.store.conclude_dag_module(LANE, "dm-queued", T0 + 2),
        Ok(false)
    );
    assert_eq!(
        f.store.job(LANE, "dm-queued").unwrap().unwrap().state,
        InternalJobState::Exhausted
    );
    assert_eq!(f.store.job_status(LANE, "dm-queued").unwrap(), None);
    let receipt_json: Option<String> = f
        .sql()
        .query_row(
            "SELECT signed_payload FROM jobs WHERE lane_id = ?1 AND request_id = ?2",
            [LANE, "dm-queued"],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(receipt_json, None);

    // 2. Claimed (unstarted) module job.
    f.store.enqueue(dag_module_job("dm-claimed"), T0).unwrap();
    let claimed = f.store.claim(wants.clone(), T0).unwrap().unwrap().lease;
    assert_eq!(f.store.active_leases("a", T0).unwrap(), 1);
    assert_eq!(
        f.store.conclude_dag_module(LANE, "dm-claimed", T0 + 1),
        Ok(true)
    );
    assert_eq!(f.store.active_leases("a", T0 + 1).unwrap(), 0);
    stale(f.store.start(&claimed.lease_ref(), "a", TTL, T0 + 2));
    let hist = f.store.lease_history(LANE, "dm-claimed").unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(
        (hist[0].state, hist[0].active),
        (LeaseState::Revoked, false)
    );

    // 3. Started module job.
    f.store.enqueue(dag_module_job("dm-started"), T0).unwrap();
    let started = f.store.claim(wants.clone(), T0).unwrap().unwrap().lease;
    f.store.start(&started.lease_ref(), "a", TTL, T0).unwrap();
    assert_eq!(
        f.store.conclude_dag_module(LANE, "dm-started", T0 + 1),
        Ok(true)
    );
    stale(f.submit(&started, kproof(), T0 + 2));

    // 4. VerifyingCentral (submitted kproof) module job.
    f.store.enqueue(dag_module_job("dm-submitted"), T0).unwrap();
    let submitted = f.store.claim(wants.clone(), T0).unwrap().unwrap().lease;
    f.store.start(&submitted.lease_ref(), "a", TTL, T0).unwrap();
    f.submit(&submitted, kproof(), T0).unwrap();
    assert_eq!(f.store.pending_verifications(None, 10).unwrap().len(), 1);
    assert_eq!(
        f.store.conclude_dag_module(LANE, "dm-submitted", T0 + 1),
        Ok(true)
    );
    assert!(f.store.pending_verifications(None, 10).unwrap().is_empty());
    assert_eq!(
        f.settle(&submitted, Outcome::Passed, None, T0 + 2),
        Err(StoreError::VerdictNotPermitted(
            "modules of a dag are not signed yet"
        ))
    );

    // 5. Isolated module job (must clear isolated=0 to satisfy schema CHECK).
    f.store.enqueue(dag_module_job("dm-isolated"), T0).unwrap();
    for step in 0..2u64 {
        let now = T0 + step * 10;
        let lease = f.store.claim(wants.clone(), now).unwrap().unwrap().lease;
        f.store.postpone(&lease.lease_ref(), "a", 1, now).unwrap();
    }
    assert_eq!(f.store.isolated_count().unwrap(), 1);
    assert_eq!(
        f.store.conclude_dag_module(LANE, "dm-isolated", T0 + 100),
        Ok(true)
    );
    assert_eq!(f.store.isolated_count().unwrap(), 0);

    // 6. Refuses non-dag-module jobs and unknown jobs.
    f.enqueue("formal-1");
    f.store.enqueue(job("draft-1", DRAFT), T0).unwrap();
    f.store.enqueue_dag(dag("dag-1", &["A"]), T0).unwrap();
    for non_module in ["formal-1", "draft-1", "dag-1"] {
        assert!(
            matches!(
                f.store.conclude_dag_module(LANE, non_module, T0 + 1),
                Err(StoreError::Invalid(_))
            ),
            "{non_module}"
        );
    }
    assert_eq!(
        f.store.conclude_dag_module(LANE, "missing", T0 + 1),
        Err(StoreError::UnknownJob)
    );

    // 7. Survives reopen, passes integrity check, and frees unsettled capacity.
    let f = f.reopen();
    f.store.integrity_check().unwrap();
    assert_eq!(
        f.store.conclude_dag_module(LANE, "dm-submitted", T0 + 200),
        Ok(false)
    );

    let tight = StoreOptions {
        max_unsettled_jobs: 1,
        ..StoreOptions::default()
    };
    let cap = Fixture::with(tight);
    cap.store.enqueue(dag_module_job("dm-cap-1"), T0).unwrap();
    assert_eq!(
        cap.store.enqueue(dag_module_job("dm-cap-2"), T0),
        Err(StoreError::CapacityExceeded)
    );
    assert_eq!(
        cap.store.conclude_dag_module(LANE, "dm-cap-1", T0 + 1),
        Ok(true)
    );
    cap.store
        .enqueue(dag_module_job("dm-cap-2"), T0 + 2)
        .unwrap();
}

#[test]
fn dag_settles_as_passed_only_via_complete_dag_passed_with_closure_digest() {
    let f = Fixture::new();
    f.store.enqueue_dag(dag("d", &["A", "B"]), T0).unwrap();
    let stale_lease = f.store.settle_dag(LANE, "d", "center", T0).unwrap();
    let lease = f.store.settle_dag(LANE, "d", "center", T0 + 1).unwrap();
    let closure = sha("verified-full-closure-kproof");

    let passed_receipt = receipt(&f.store, &lease, Outcome::Passed, None);
    let failed_receipt = receipt(
        &f.store,
        &lease,
        Outcome::Failed,
        Some(FailureClass::ProofRejected),
    );
    let fault_receipt = receipt(
        &f.store,
        &lease,
        Outcome::InfraFault,
        Some(FailureClass::Environment),
    );

    // Ordinary `complete` continues to refuse `Passed` on `lean4:dag-l2`.
    assert!(matches!(
        f.store.complete(
            &lease.lease_ref(),
            "center",
            Verdict::Signed(passed_receipt.clone()),
            T0 + 2
        ),
        Err(StoreError::VerdictNotPermitted(_))
    ));

    // Invalid closure digests are refused.
    for bad_digest in ["", "xyz", &"AB".repeat(32), &sha("x")[..63]] {
        assert!(
            matches!(
                f.store.complete_dag_passed(
                    &lease.lease_ref(),
                    "center",
                    passed_receipt.clone(),
                    bad_digest,
                    T0 + 2
                ),
                Err(StoreError::Invalid(_))
            ),
            "{bad_digest}"
        );
    }

    // Non-passed receipts are refused by `complete_dag_passed`.
    for non_pass in [failed_receipt, fault_receipt] {
        assert!(matches!(
            f.store
                .complete_dag_passed(&lease.lease_ref(), "center", non_pass, &closure, T0 + 2),
            Err(StoreError::VerdictNotPermitted(_))
        ));
    }

    // Stale lease is refused.
    let stale_receipt = receipt(&f.store, &stale_lease, Outcome::Passed, None);
    stale(f.store.complete_dag_passed(
        &stale_lease.lease_ref(),
        "center",
        stale_receipt,
        &closure,
        T0 + 2,
    ));

    // Non-DAG jobs cannot use `complete_dag_passed`.
    f.enqueue("plain");
    let plain_lease = f.run("a", T0);
    f.submit(&plain_lease, kproof(), T0).unwrap();
    let plain_passed = receipt(&f.store, &plain_lease, Outcome::Passed, None);
    assert!(matches!(
        f.store.complete_dag_passed(
            &plain_lease.lease_ref(),
            "a",
            plain_passed,
            &closure,
            T0 + 2
        ),
        Err(StoreError::VerdictNotPermitted(_))
    ));

    // Valid call completes the DAG as `Passed` and records `closure_sha256`.
    assert_eq!(
        f.store.complete_dag_passed(
            &lease.lease_ref(),
            "center",
            passed_receipt.clone(),
            &closure,
            T0 + 3
        ),
        Ok(CompletionStatus::Completed)
    );
    let view = f.store.job_status(LANE, "d").unwrap().unwrap().view;
    view.validate().unwrap();
    assert_eq!(view.signed.as_ref(), Some(&passed_receipt));
    assert!(f.store.open_dags(LANE, 10).unwrap().is_empty());

    let history = f.store.lease_history(LANE, "d").unwrap();
    let winner = history.last().unwrap();
    assert!(!winner.active);
    assert_eq!(winner.reported_outcome, Some(Outcome::Passed));
    assert_eq!(winner.kproof_sha256.as_deref(), Some(closure.as_str()));

    // Exact replay succeeds as Replayed; altered closure digest or receipt is AlreadySettled.
    assert_eq!(
        f.store.complete_dag_passed(
            &lease.lease_ref(),
            "center",
            passed_receipt.clone(),
            &closure,
            T0 + 4
        ),
        Ok(CompletionStatus::Replayed)
    );
    assert_eq!(
        f.store.complete_dag_passed(
            &lease.lease_ref(),
            "center",
            passed_receipt,
            &sha("other-closure"),
            T0 + 4
        ),
        Err(StoreError::AlreadySettled)
    );
    assert_eq!(
        f.store.save_dag(LANE, "d", 1, "late".into(), T0 + 5),
        Err(StoreError::AlreadySettled)
    );
    assert_eq!(
        f.store.settle_dag(LANE, "d", "center", T0 + 5),
        Err(StoreError::AlreadySettled)
    );

    let f = f.reopen();
    f.store.integrity_check().unwrap();
    assert_eq!(
        f.store.dag(LANE, "d").unwrap().unwrap().state,
        InternalJobState::Completed
    );
}

#[test]
fn dag_module_jobs_are_hidden_from_host_status_and_lane_stats() {
    let f = Fixture::new();
    f.store.enqueue(dag_module_job("dm-hidden"), T0).unwrap();

    // Hidden from `/v1/status` and `/v1/stats` while queued (D30).
    assert_eq!(f.store.job_status(LANE, "dm-hidden").unwrap(), None);
    let stats = f.store.lane_stats(LANE, T0).unwrap();
    assert_eq!(stats.formal.queued, 0);
    assert_eq!(stats.formal.leased, 0);
    assert!(stats.active_by_worker.is_empty());

    // Still hidden while leased.
    let claim = f
        .store
        .claim(
            ClaimFilter {
                capabilities: vec!["lean4:dag-module".into()],
                ..filter("a")
            },
            T0,
        )
        .unwrap()
        .unwrap();
    assert_eq!(claim.lease.request_id, "dm-hidden");
    assert_eq!(f.store.job_status(LANE, "dm-hidden").unwrap(), None);
    let stats = f.store.lane_stats(LANE, T0 + 1).unwrap();
    assert_eq!(stats.formal.queued, 0);
    assert_eq!(stats.formal.leased, 0);
    assert!(stats.active_by_worker.is_empty());

    // Still hidden after retirement via `conclude_dag_module`.
    assert_eq!(
        f.store.conclude_dag_module(LANE, "dm-hidden", T0 + 2),
        Ok(true)
    );
    assert_eq!(f.store.job_status(LANE, "dm-hidden").unwrap(), None);
}
