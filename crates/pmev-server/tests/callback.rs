//! Quarantine notices against a stand-in for the Host route.

mod common;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::post;
use axum::{Json, Router};
use common::*;
use pmev_server::callback::{deliver_due, QuarantineClient};
use pmev_server::config::{CallbackConfig, Secret};
use pmev_server::http_util::BlockingGate;
use pmev_server::metrics::Metrics;
use pmev_server::now_ms;
use pmev_store::{QuarantineOrder, Store, StoreOptions};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Copy)]
enum Reply {
    Demoted(u64),
    Fail(u16),
    WrongWorker,
    Redirect,
    NotJson,
    Endless,
}

#[derive(Clone)]
struct FakeHost {
    reply: Arc<Mutex<Reply>>,
    seen: Arc<Mutex<Vec<(String, Value)>>>,
    redirected: Arc<Mutex<u32>>,
}

async fn quarantine(
    State(host): State<FakeHost>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let auth = headers["authorization"].to_str().unwrap().to_owned();
    host.seen.lock().unwrap().push((auth, body.clone()));
    let reply = *host.reply.lock().unwrap();
    match reply {
        Reply::Demoted(demoted) => {
            Json(json!({"ok": true, "worker_id": body["worker_id"], "demoted": demoted}))
                .into_response()
        }
        Reply::Fail(status) => StatusCode::from_u16(status).unwrap().into_response(),
        Reply::WrongWorker => {
            Json(json!({"ok": true, "worker_id": "other", "demoted": 1})).into_response()
        }
        Reply::Redirect => Redirect::temporary("/elsewhere").into_response(),
        Reply::NotJson => "<html>".into_response(),
        Reply::Endless => " ".repeat(1 << 20).into_response(),
    }
}

async fn elsewhere(State(host): State<FakeHost>) -> Response {
    *host.redirected.lock().unwrap() += 1;
    Json(json!({"ok": true, "worker_id": "edge-1", "demoted": 1})).into_response()
}

struct Setup {
    host: FakeHost,
    origin: String,
    client: QuarantineClient,
    store: Store,
    dir: tempfile::TempDir,
}

async fn setup(reply: Reply) -> Setup {
    let host = FakeHost {
        reply: Arc::new(Mutex::new(reply)),
        seen: Arc::default(),
        redirected: Arc::default(),
    };
    let app = Router::new()
        .route("/internal/verifiers/quarantine", post(quarantine))
        .route("/elsewhere", post(elsewhere))
        .with_state(host.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = QuarantineClient::new(&CallbackConfig {
        origin: origin.clone(),
        token: Secret::new(CALLBACK).unwrap(),
    })
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    register(&store, "edge-1");
    quarantine_edge(&store);
    Setup {
        host,
        origin,
        client,
        store,
        dir,
    }
}

fn quarantine_edge(store: &Store) {
    let order = QuarantineOrder {
        worker_id: "edge-1".into(),
        reason: "accepted a false proof".into(),
        canary_kind: Some("negative".into()),
        sample_request_id: Some("req-canary".into()),
    };
    store.quarantine_worker(order, now_ms()).unwrap();
}

impl Setup {
    async fn deliver(&self) -> Metrics {
        let metrics = Metrics::default();
        let gate = BlockingGate::new(1, Duration::from_secs(1));
        deliver_due(&self.store, &self.client, &gate, &metrics).await;
        metrics
    }

    fn due_in(&self, ms: u64) -> usize {
        self.store
            .due_quarantine_reports(now_ms() + ms, 16)
            .unwrap()
            .len()
    }
}

#[tokio::test]
async fn a_confirmed_notice_is_sent_once() {
    let setup = setup(Reply::Demoted(1)).await;
    let metrics = setup.deliver().await;
    assert_eq!(
        (
            metrics.callback_delivered.get(),
            metrics.callback_demoted_zero.get()
        ),
        (1, 0)
    );
    setup.deliver().await;
    let seen = setup.host.seen.lock().unwrap();
    let [(auth, body)] = seen.as_slice() else {
        panic!("{seen:?}");
    };
    assert_eq!(auth, &format!("Bearer {CALLBACK}"));
    assert_eq!(body["worker_id"], "edge-1");
    assert_eq!(body["member_id"], "member-edge-1");
    assert_eq!(body["sample_request_id"], "req-canary");
    assert!(
        body["detected_at"].as_u64().unwrap() < 100_000_000_000,
        "seconds"
    );
    assert_eq!(setup.due_in(86_400_000), 0);
}

#[tokio::test]
async fn zero_demotions_are_counted_apart() {
    let setup = setup(Reply::Demoted(0)).await;
    let metrics = setup.deliver().await;
    assert_eq!(metrics.callback_demoted_zero.get(), 1);
    assert_eq!(setup.due_in(86_400_000), 0);
}

#[tokio::test]
async fn unconfirmed_notices_stay_queued() {
    for reply in [
        Reply::Fail(401),
        Reply::Fail(503),
        Reply::WrongWorker,
        Reply::Redirect,
        Reply::NotJson,
        Reply::Endless,
    ] {
        let setup = setup(reply).await;
        let metrics = setup.deliver().await;
        assert_eq!(
            (
                metrics.callback_failed.get(),
                metrics.callback_delivered.get()
            ),
            (1, 0)
        );
        assert_eq!(
            *setup.host.redirected.lock().unwrap(),
            0,
            "followed a redirect"
        );
        assert_eq!(
            (setup.due_in(0), setup.due_in(10_000)),
            (0, 1),
            "retried after a pause"
        );
    }
}

#[tokio::test]
async fn a_notice_survives_a_restart_and_is_then_delivered() {
    let setup = setup(Reply::Demoted(1)).await;
    let Setup {
        host,
        origin,
        client,
        store,
        dir,
    } = setup;
    drop((client, store));
    // The server finds the undelivered notice in the store it opens.
    let mut vars = vars(dir.path());
    vars.insert("PM_VERIFY_HOST_URL".into(), origin);
    vars.insert("PM_VERIFY_HOST_CALLBACK_TOKEN".into(), CALLBACK.into());

    // Held back during a trial run, delivered once the switch is removed.
    vars.insert("PM_VERIFY_HOLD_QUARANTINE_NOTICES".into(), "1".into());
    let running = Running::start(config(&vars)).await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(host.seen.lock().unwrap().is_empty());
    running.stop().await;
    vars.remove("PM_VERIFY_HOLD_QUARANTINE_NOTICES");

    let running = Running::start(config(&vars)).await;
    for _ in 0..100 {
        if !host.seen.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(host.seen.lock().unwrap().len(), 1);
    running.stop().await;
}
