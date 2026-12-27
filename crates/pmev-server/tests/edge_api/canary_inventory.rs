//! The real edge listener and SQLite store, with a deterministic central checker.
use super::*;

async fn inventory(rig: &Rig, reason: &str, ready: usize) {
    let status = format!(r#"pmev_canary_stock_status{{lane="L1",reason="{reason}"}} 1"#);
    rig.eventually(&status, |rig| {
        rig.rendered().lines().any(|line| line == status)
    })
    .await;
    let text = rig.rendered();
    let mut statuses = text
        .lines()
        .filter(|line| line.starts_with("pmev_canary_stock_status{"));
    assert_eq!(statuses.next(), Some(status.as_str()));
    assert_eq!(statuses.next(), None, "one current reason per lane");
    let attached = u8::from(reason != "checker_unavailable");
    assert!(text.contains(&format!(
        "pmev_canary_checker_attached{{lane=\"L1\"}} {attached}\n"
    )));
    assert!(text.contains(&format!("pmev_canaries_ready{{lane=\"L1\"}} {ready}\n")));
    assert_eq!(
        rig.store
            .ready_canaries("L1", "lean4:l1", ENVIRONMENT, 16)
            .unwrap()
            .len(),
        ready
    );
}

async fn complete_draft(rig: &Rig) {
    let node = rig.stranger(7, "draft_verifier");
    assert_eq!(node.heartbeat(true).await.0, 200);
    // Give the draft the same mutable proof and ID shape as a usable formal origin.
    let mut draft = real_job(7);
    draft.request.capability = DRAFT_CAPABILITY.into();
    let id = draft.request.request_id.clone();
    rig.enqueue_as(draft, JobSchedule::default());
    let answer = node.claim_for(5, DRAFT_CAPABILITY).await;
    assert_eq!(answer.0, 200);
    let assignment = ClaimAssignment::decode(&answer.1).unwrap();
    assert_eq!(
        assignment.execution_spec.delivery_mode,
        DeliveryMode::DraftDiagnostics
    );
    let lease = lease_of(&assignment);
    assert_eq!(rig.behind(&lease), (id.clone(), false));
    assert_eq!(node.start(&lease).await.0, 200);
    let pass = EdgeResult::DraftPassed(DraftPassedReport { diagnostics: None });
    assert_eq!(node.submit(&lease, pass, &[]).await.0, 200);
    let view = rig.store.job_status("L1", &id).unwrap().unwrap().view;
    assert!(view.signed.is_none());
    assert_eq!(view.draft_result.unwrap().outcome, Outcome::Passed);
    let worker = rig.store.worker(&node.worker_id).unwrap().unwrap();
    assert!(worker.canary_due && worker.canary_passed == 0);
}

#[tokio::test]
async fn draft_pilot_has_no_formal_origins_even_with_a_checker() {
    let rig = rig().await;
    inventory(&rig, "checker_unavailable", 0).await;
    complete_draft(&rig).await;
    rig.canaries.attach(ENVIRONMENT, Box::new(Kernel));
    inventory(&rig, "no_formal_origins", 0).await;
}

#[tokio::test]
async fn unforgeable_signed_jobs_do_not_hide_an_eligible_origin() {
    let rig = rig().await;
    common::register(&rig.store, "seed");
    let sign = signer(&rig.dir);
    let seed = |job| {
        rig.enqueue_as(job, JobSchedule::default());
        let claimed = common::run_job(&rig.store, "L1", "lean4:l1", "seed");
        common::submit(
            &rig.store,
            &claimed,
            WorkerReport::KproofUploaded {
                sha256: sha(b"proof"),
                size_bytes: 5,
            },
        );
        let lease = &claimed.lease;
        let receipt = Receipt::from_request_and_lease(
            &claimed.job.request,
            &lease.execution_lease(),
            Outcome::Passed,
            None,
            true,
            None,
        );
        let verdict = Verdict::Signed(sign.sign(&receipt).unwrap());
        rig.store
            .complete(&lease.lease_ref(), &lease.worker_id, verdict, now_ms())
            .unwrap();
    };
    for number in 0..6 {
        let mut job = real_job(number);
        job.request.request_id = format!("opaque-{number}");
        seed(job);
    }
    rig.canaries.attach(ENVIRONMENT, Box::new(Kernel));
    inventory(&rig, "ineligible_origins", 0).await;
    // The six structurally unusable IDs do not exhaust the four-origin checker budget.
    seed(real_job(0xab));
    rig.canaries.attach(ENVIRONMENT, Box::new(Kernel));
    inventory(&rig, "ready", 1).await;
}

struct CountVariants(Arc<AtomicUsize>);

impl TrustedChecker for CountVariants {
    fn environment_fingerprint(&self) -> String {
        Kernel.environment_fingerprint()
    }

    fn check(&mut self, task: &EdgeTask) -> CheckVerdict {
        if task.source != PROVEN {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        Kernel.check(task)
    }
}

#[tokio::test]
async fn only_a_first_formal_assignment_consumes_stock_and_wakes_replenishment() {
    let rig = rig_in(with_a_passed_job(), EdgeHooks::default(), |_| {}).await;
    let checked = Arc::new(AtomicUsize::new(0));
    rig.canaries
        .attach(ENVIRONMENT, Box::new(CountVariants(checked.clone())));
    inventory(&rig, "ready", 1).await;
    complete_draft(&rig).await;
    inventory(&rig, "ready", 1).await;
    let formal = rig.node(1).await;
    rig.enqueue_as(real_job(1), JobSchedule::default());
    assert!(rig.behind(&formal.begin().await).1);
    // PROVEN has just one possible mutation. It stays assigned and cannot become
    // someone else's stock. The refresh happens well before the 60-second timer.
    inventory(&rig, "duplicate_or_rejected", 0).await;
    assert_eq!(
        checked.load(Ordering::Relaxed),
        1,
        "duplicate skipped before invoking Lean"
    );
    assert!(rig
        .store
        .outstanding_canary(&formal.worker_id, "L1", "lean4:l1", ENVIRONMENT)
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn mixed_capability_claim_preserves_a_draft_pick_and_the_formal_canary_debt() {
    let rig = canary_rig().await;
    let node = rig.node(2).await;
    let mut request = claim_request(&node.worker_id, 5, "lean4:l1");
    request.capabilities.insert(DRAFT_CAPABILITY.to_owned());
    rig.enqueue_as(
        lean_payload("draft", DRAFT_CAPABILITY, GOOD),
        JobSchedule::default(),
    );
    let answer = node.json(PATH_CLAIM, &request).await;
    assert_eq!(answer.0, 200);
    let assignment = ClaimAssignment::decode(&answer.1).unwrap();
    let lease = lease_of(&assignment);
    assert_eq!(rig.behind(&lease), ("draft".into(), false));
    assert_eq!(node.start(&lease).await.0, 200);
    let pass = EdgeResult::DraftPassed(DraftPassedReport { diagnostics: None });
    assert_eq!(node.submit(&lease, pass, &[]).await.0, 200);
    inventory(&rig, "ready", 1).await;
    assert!(
        rig.store
            .worker(&node.worker_id)
            .unwrap()
            .unwrap()
            .canary_due
    );
    rig.enqueue_as(real_job(2), JobSchedule::default());
    let answer = node.json(PATH_CLAIM, &request).await;
    assert_eq!(answer.0, 200);
    let formal = ClaimAssignment::decode(&answer.1).unwrap();
    assert!(rig.behind(&lease_of(&formal)).1);
}

struct Unconfirmed {
    baseline_passes: bool,
}

impl TrustedChecker for Unconfirmed {
    fn environment_fingerprint(&self) -> String {
        "replacement-snapshot".into()
    }

    fn check(&mut self, task: &EdgeTask) -> CheckVerdict {
        if self.baseline_passes && task.source == PROVEN {
            CheckVerdict::Accepted
        } else {
            CheckVerdict::Inconclusive
        }
    }
}

#[tokio::test]
async fn baseline_and_mutation_must_both_be_confirmed_in_the_current_environment() {
    let rig = rig_in(with_a_passed_job(), EdgeHooks::default(), |_| {}).await;
    for (baseline_passes, reason) in [
        (false, "baseline_unconfirmed"),
        (true, "mutation_unconfirmed"),
    ] {
        rig.canaries
            .attach(ENVIRONMENT, Box::new(Unconfirmed { baseline_passes }));
        inventory(&rig, reason, 0).await;
    }
    rig.canaries.attach(ENVIRONMENT, Box::new(Kernel));
    inventory(&rig, "ready", 1).await;
    // Replacing the checker invalidates old stock, without reducing trust.
    rig.canaries.attach(
        ENVIRONMENT,
        Box::new(Unconfirmed {
            baseline_passes: false,
        }),
    );
    inventory(&rig, "baseline_unconfirmed", 0).await;
    assert_eq!(rig.metrics.canaries_false_pass.get(), 0);
    assert_eq!(rig.metrics.canaries_caught.get(), 0);
}
