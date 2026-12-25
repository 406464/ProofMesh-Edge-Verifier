//! `HttpExternalVerifier` and the verifier statistics of the Host against pmev-server.

use axum::http::StatusCode;
use axum::routing::post;
use pm_domain::DomainError;
use pm_service::live::tiers::TierConfig;
use pm_service::live::LiveService;
use pm_service::verifier::client::{ExternalVerifierApi, TrustedJobStatus};
use pmev_contract::pm_v1::Outcome;
use pmev_host_e2e::*;
use pmev_store::WorkerReport;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{copy, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn unavailable<T: std::fmt::Debug>(result: Result<T, DomainError>) -> String {
    match result {
        Err(DomainError::ServiceUnavailable(message)) => message,
        other => panic!("expected ServiceUnavailable, got {other:?}"),
    }
}

#[tokio::test]
async fn formal_jobs_run_from_submission_to_verified_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let verifier = Verifier::start(&vars(dir.path())).await;
    for (lane, config, capability) in [
        ("L1", l1_config(verifier.url("L1")), "lean4:l1"),
        (
            "AXIOMS",
            axioms_config(verifier.url("AXIOMS")),
            "lean4:axioms",
        ),
    ] {
        let host = client(config);
        for outcome in [Outcome::Passed, Outcome::Failed] {
            let passed = outcome == Outcome::Passed;
            let body = payload(&format!("{lane}-{passed}"), capability);
            assert_eq!(host.enqueue_trusted_lean(&body).await.unwrap(), "enqueued");
            assert_eq!(host.enqueue_trusted_lean(&body).await.unwrap(), "replayed");
            let poll = || host.poll_trusted_status(&body.request);
            let pending = |state: &str| TrustedJobStatus::Pending {
                state: state.into(),
            };
            assert_eq!(poll().await.unwrap(), pending("queued"));
            let job = verifier.run(lane, capability);
            assert_eq!(poll().await.unwrap(), pending("leased"));
            verifier.settle(lane, &job, outcome);
            let TrustedJobStatus::Completed {
                outcome: reported,
                trusted,
                verified,
                ..
            } = poll().await.unwrap()
            else {
                panic!("not completed");
            };
            assert!(trusted);
            assert_eq!(reported, if passed { "passed" } else { "failed" });
            // The Host takes only passes of the L1 capabilities for verified proofs.
            assert_eq!(verified, passed && lane == "L1");
            assert_eq!(host.enqueue_trusted_lean(&body).await.unwrap(), "replayed");
        }
    }
    verifier.stop().await;
}

/// `PM_VERIFY_WORKER_ID` of the Host has to be `*` for the L1 lane.
#[tokio::test]
async fn a_host_that_pins_one_worker_refuses_l1_receipts() {
    let dir = tempfile::tempdir().unwrap();
    let verifier = Verifier::start(&vars(dir.path())).await;
    let mut pinned = l1_config(verifier.url("L1"));
    pinned.worker_id = "canonical-worker".into();
    let host = client(pinned);
    let body = payload("pinned", "lean4:l1");
    host.enqueue_trusted_lean(&body).await.unwrap();
    let job = verifier.run("L1", "lean4:l1");
    verifier.settle("L1", &job, Outcome::Passed);
    match host.poll_trusted_status(&body.request).await {
        Err(DomainError::Internal(message)) => {
            assert_eq!(message, "external verifier receipt binding mismatch");
        }
        other => panic!("{other:?}"),
    }
    verifier.stop().await;
}

#[tokio::test]
async fn drafts_come_back_unsigned() {
    let dir = tempfile::tempdir().unwrap();
    let verifier = Verifier::start(&vars(dir.path())).await;
    let host = client(l1_config(verifier.url("L1")));
    let body = payload("draft-1", "lean4:l1-draft");
    assert_eq!(host.enqueue_trusted_lean(&body).await.unwrap(), "enqueued");
    let job = verifier.run("L1", "lean4:l1-draft");
    let report = WorkerReport::DraftPassed {
        detail: Some("uses sorry".into()),
    };
    verifier.report(&job, report);
    let TrustedJobStatus::DraftCompleted {
        outcome,
        detail,
        worker_id,
        ..
    } = host.poll_trusted_status(&body.request).await.unwrap()
    else {
        panic!("not a completed draft");
    };
    assert_eq!(outcome, "passed");
    assert_eq!(detail.as_deref(), Some("uses sorry"));
    assert_eq!(worker_id.as_deref(), Some(WORKER));
    verifier.stop().await;
}

#[tokio::test]
async fn refusals_reach_the_host_as_the_intended_error() {
    let dir = tempfile::tempdir().unwrap();
    let verifier = Verifier::start(&vars(dir.path())).await;
    let url = verifier.url("L1");
    let host = client(l1_config(url.clone()));

    // 404
    let body = payload("known", "lean4:l1");
    let unknown = host.poll_trusted_status(&body.request).await;
    assert!(
        matches!(unknown, Err(DomainError::NotFound(_))),
        "{unknown:?}"
    );

    // 409
    host.enqueue_trusted_lean(&body).await.unwrap();
    let mut changed = body.clone();
    changed.request.work_version = 2;
    let conflict = host.enqueue_trusted_lean(&changed).await;
    assert!(
        matches!(conflict, Err(DomainError::Conflict(_))),
        "{conflict:?}"
    );

    // 422 for the wrong scope, 400 for an invalid field, 413 for the size
    let mut scope = payload("scope", "lean4:l1");
    scope.request.environment_id = "env-other".into();
    let mut field = payload("field", "lean4:l1");
    field.request.content_sha256 = "ab".repeat(32);
    let mut large = payload("large", "lean4:l1");
    large.source = format!("-- {}\n", "x".repeat(4 * 1024 * 1024));
    large.request.content_sha256 = sha256(&large.source);
    for refused in [scope, field, large] {
        let result = host.enqueue_trusted_lean(&refused).await;
        assert!(
            matches!(result, Err(DomainError::BadRequest(_))),
            "{result:?}"
        );
        let stored = host.poll_trusted_status(&refused.request).await;
        assert!(
            matches!(stored, Err(DomainError::NotFound(_))),
            "{stored:?}"
        );
    }

    // 401
    let mut wrong = l1_config(url);
    wrong.submit_token = "another-submit-token-0123456789abcdef".into();
    let stranger = client(wrong);
    let enqueue = stranger.enqueue_trusted_lean(&body).await;
    assert!(unavailable(enqueue).ends_with("HTTP 401"));
    let status = stranger.poll_trusted_status(&body.request).await;
    assert!(unavailable(status).ends_with("HTTP 401"));
    verifier.stop().await;
}

/// Uploads that never finish take all slots for large bodies.
#[tokio::test]
async fn an_overloaded_server_defers_new_jobs_and_confirms_known_ones() {
    let dir = tempfile::tempdir().unwrap();
    let verifier = Verifier::start(&vars(dir.path())).await;
    let url = verifier.url("L1");
    let host = client(l1_config(url.clone()));
    let known = payload("known", "lean4:l1");
    host.enqueue_trusted_lean(&known).await.unwrap();

    let head = format!(
        "POST /v1/enqueue-lean HTTP/1.1\r\nhost: v\r\nauthorization: Bearer {SUBMIT}\r\n\
         content-type: application/json\r\ncontent-length: 100\r\n\r\n{{"
    );
    let mut stuck = Vec::new();
    for _ in 0..16 {
        let mut stream = TcpStream::connect(url.trim_start_matches("http://"))
            .await
            .unwrap();
        stream.write_all(head.as_bytes()).await.unwrap();
        stuck.push(stream);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;

    let new = payload("new", "lean4:l1");
    let started = Instant::now();
    assert!(unavailable(host.enqueue_trusted_lean(&new).await).ends_with("HTTP 503"));
    assert!(started.elapsed() < Duration::from_secs(5));
    // The client asks for the status after a 5xx and learns that the job is there.
    assert_eq!(host.enqueue_trusted_lean(&known).await.unwrap(), "enqueued");

    drop(stuck);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(host.enqueue_trusted_lean(&new).await.unwrap(), "enqueued");
    verifier.stop().await;
}

/// The previous verifier answered 429 where pmev-server answers 503.
#[tokio::test]
async fn the_host_treats_429_and_503_alike_except_for_one_status_request() {
    for (code, status_requests) in [(429, 0), (503, 1)] {
        let polls = Arc::new(AtomicUsize::new(0));
        let count = polls.clone();
        let refuse = move || async move { StatusCode::from_u16(code).unwrap() };
        let app = axum::Router::new()
            .route("/v1/enqueue-lean", post(refuse))
            .route(
                "/v1/status",
                post(move || async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    StatusCode::NOT_FOUND
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let host = client(l1_config(url));
        let result = host.enqueue_trusted_lean(&payload("r", "lean4:l1")).await;
        assert!(unavailable(result).ends_with(&format!("HTTP {code}")));
        assert_eq!(polls.load(Ordering::SeqCst), status_requests, "{code}");
    }
}

/// Forwards connections, but drops the first one when the answer arrives.
async fn cutting_proxy(target: String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let mut cut = true;
        loop {
            let (host, _) = listener.accept().await.unwrap();
            let server = TcpStream::connect(&target).await.unwrap();
            let (mut from_host, mut to_host) = host.into_split();
            let (mut from_server, mut to_server) = server.into_split();
            let upload =
                tokio::spawn(async move { copy(&mut from_host, &mut to_server).await.map(drop) });
            if std::mem::take(&mut cut) {
                let _ = from_server.read(&mut [0; 1]).await;
                upload.abort();
            } else {
                tokio::spawn(async move { copy(&mut from_server, &mut to_host).await.map(drop) });
            }
        }
    });
    url
}

#[tokio::test]
async fn a_lost_answer_is_recovered_and_a_dead_server_is_deferred() {
    let dir = tempfile::tempdir().unwrap();
    let verifier = Verifier::start(&vars(dir.path())).await;
    let direct = verifier.url("L1");
    let proxy = cutting_proxy(direct.trim_start_matches("http://").to_owned()).await;
    let body = payload("lost", "lean4:l1");
    let through = client(l1_config(proxy));
    assert_eq!(
        through.enqueue_trusted_lean(&body).await.unwrap(),
        "enqueued"
    );
    let host = client(l1_config(direct));
    // It was stored by the first request, not sent twice.
    assert_eq!(host.enqueue_trusted_lean(&body).await.unwrap(), "replayed");
    verifier.stop().await;

    let refused = host
        .enqueue_trusted_lean(&payload("late", "lean4:l1"))
        .await;
    assert_eq!(unavailable(refused), "external verifier request failed");
    let status = host.poll_trusted_status(&body.request).await;
    assert_eq!(unavailable(status), "external verifier request failed");
}

#[tokio::test]
async fn statistics_are_understood_by_the_host() {
    let dir = tempfile::tempdir().unwrap();
    let verifier = Verifier::start(&vars(dir.path())).await;
    let host = client(l1_config(verifier.url("L1")));
    for id in ["a", "b"] {
        host.enqueue_trusted_lean(&payload(id, "lean4:l1"))
            .await
            .unwrap();
    }
    let draft = payload("d", "lean4:l1-draft");
    host.enqueue_trusted_lean(&draft).await.unwrap();
    verifier.run("L1", "lean4:l1");

    let live = |token: &str| {
        // Never connects: the verifier views do not read the database.
        let pool = pm_data::PgPoolConfig::new("postgres://e2e@127.0.0.1:1/e2e");
        let pool = pm_data::PgPoolHandle::connect_lazy(&pool).unwrap();
        let system = pm_data::MockSystemRepository::new(runtime());
        LiveService::new(
            pm_data::PgRepositories::new(pool),
            system,
            &Default::default(),
            TierConfig::default(),
        )
        .with_trusted_verifier_stats(verifier.url("L1"), token.into())
    };
    let auth = pm_service::auth::AuthContext {
        primary_role: Some("admin".into()),
        roles: ["admin".to_owned()].into(),
        ..Default::default()
    };
    let service = live(SUBMIT);
    let view = service.cluster_verifiers(&auth, 0.0).await.unwrap().payload;
    assert_eq!(view["queued"]["count"], 2, "{view}");
    let workers = view["workers"].as_array().unwrap();
    assert_eq!(workers.len(), 1, "{view}");
    assert_eq!(workers[0]["worker_id"], WORKER);
    // Member names are compared without case.
    let own = service.member_verifiers(&MEMBER.to_lowercase()).await;
    assert_eq!(own.len(), 1);
    assert_eq!(own[0]["worker_id"], WORKER);
    assert!(service.member_verifiers("somebody").await.is_empty());

    // A wrong token hides the pool without an error.
    let blind = live("another-submit-token-0123456789abcdef");
    let view = blind.cluster_verifiers(&auth, 0.0).await.unwrap().payload;
    assert_eq!(view["workers"], serde_json::json!([]));
    verifier.stop().await;
}

fn runtime() -> pm_domain::RuntimeInfo {
    let none = String::new;
    pm_domain::RuntimeInfo {
        service: none(),
        version: none(),
        api_mode: none(),
        database_backend: none(),
        backend: "lean".into(),
        verifier_mode: "remote".into(),
        public_dashboard: false,
        auth_required: true,
        github_login: false,
        endpoints: pm_domain::RuntimeEndpoints {
            runtime: none(),
            health: none(),
            live: none(),
            tasks: none(),
            verifiers: none(),
            mcp: none(),
        },
    }
}
