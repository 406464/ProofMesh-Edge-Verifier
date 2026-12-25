//! `POST /v1/enqueue` with plan files written by the Host. Unix only, like the server.
#![cfg(unix)]

use pm_domain::DomainError;
use pm_service::verifier::client::{ExternalVerifierApi, TrustedJobStatus};
use pmev_contract::pm_v1::Outcome;
use pmev_host_e2e::*;
use std::path::Path;

fn files(directory: &Path) -> usize {
    std::fs::read_dir(directory).unwrap().count()
}

#[tokio::test]
async fn plans_are_accepted_and_removed_after_the_verdict() {
    let dir = tempfile::tempdir().unwrap();
    let shared = dir.path().join("plans");
    std::fs::create_dir(&shared).unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir(&state).unwrap();
    let mut vars = vars(&state);
    vars.insert("PM_VERIFY_PLANS".into(), shared.to_str().unwrap().into());
    let verifier = Verifier::start(&vars).await;
    let mut config = l1_config(verifier.url("L1"));
    config.same_host_plans = Some(plans(&shared));
    let host = client(config);

    let body = payload("plan-1", "lean4:l1");
    assert_eq!(host.enqueue_trusted_lean(&body).await.unwrap(), "enqueued");
    assert_eq!(files(&shared), 1);
    assert_eq!(host.enqueue_trusted_lean(&body).await.unwrap(), "replayed");
    let job = verifier.run("L1", "lean4:l1");
    verifier.settle("L1", &job, Outcome::Passed);
    let status = host.poll_trusted_status(&body.request).await.unwrap();
    assert!(matches!(
        status,
        TrustedJobStatus::Completed { verified: true, .. }
    ));
    assert_eq!(files(&shared), 0);
    // Without the plan a repeated request is answered from the store.
    assert_eq!(
        host.enqueue_trusted_request(&body.request).await.unwrap(),
        "replayed"
    );

    // Drafts never use a plan.
    let draft = payload("draft-1", "lean4:l1-draft");
    assert_eq!(host.enqueue_trusted_lean(&draft).await.unwrap(), "enqueued");
    assert_eq!(files(&shared), 0);

    // Refused, and the client takes its plan back.
    let mut changed = body.clone();
    changed.request.work_version = 2;
    let conflict = host.enqueue_trusted_lean(&changed).await;
    assert!(
        matches!(conflict, Err(DomainError::Conflict(_))),
        "{conflict:?}"
    );
    let missing = host
        .enqueue_trusted_request(&payload("plan-2", "lean4:l1").request)
        .await;
    assert!(
        matches!(missing, Err(DomainError::BadRequest(_))),
        "{missing:?}"
    );
    assert_eq!(files(&shared), 0);
    verifier.stop().await;
}
