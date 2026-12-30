//! Quarantine notices of pmev-server against the router of the Host. The database
//! behind the account service is replaced by [`Account`].

use async_trait::async_trait;
use pm_domain::*;
use pm_router::{build_router, AccountControlService, AppState, LiveResponse, ReadService};
use pm_service::auth::{AuthContext, Credentials, ReadRoute};
use pmev_host_e2e::*;
use pmev_store::QuarantineOrder;
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

#[derive(Default)]
struct Account(Mutex<Vec<(String, String)>>);

#[async_trait]
impl AccountControlService for Account {
    async fn prover_snapshot(
        &self,
        _: &AuthContext,
        _: bool,
        _: f64,
    ) -> Result<ProverInstancesSnapshot, DomainError> {
        Err(DomainError::ServiceUnavailable("unwired".into()))
    }

    async fn prover_configure(
        &self,
        _: &AuthContext,
        _: ProverConfigureCommand,
        _: f64,
    ) -> Result<ProverInstancesSnapshot, DomainError> {
        Err(DomainError::ServiceUnavailable("unwired".into()))
    }

    async fn prover_attach(
        &self,
        _: &AuthContext,
        _: &str,
        _: i32,
        _: f64,
    ) -> Result<ProverAttachResult, DomainError> {
        Err(DomainError::ServiceUnavailable("unwired".into()))
    }

    async fn prover_revoke(
        &self,
        _: &AuthContext,
        _: &str,
        _: &str,
        _: f64,
    ) -> Result<ProverInstancesSnapshot, DomainError> {
        Err(DomainError::ServiceUnavailable("unwired".into()))
    }

    async fn prover_pulse(
        &self,
        _: &str,
        _: bool,
        _: f64,
    ) -> Result<ProverPulseResult, DomainError> {
        Err(DomainError::ServiceUnavailable("unwired".into()))
    }

    async fn list_member_tokens(
        &self,
        _: &AuthContext,
        _: f64,
    ) -> Result<Vec<AdminMemberTokenRecord>, DomainError> {
        Err(DomainError::ServiceUnavailable("unwired".into()))
    }

    async fn revoke_member_token(
        &self,
        _: &AuthContext,
        _: &str,
        _: f64,
    ) -> Result<AdminMemberTokenRecord, DomainError> {
        Err(DomainError::ServiceUnavailable("unwired".into()))
    }

    async fn set_member_token_trusted(
        &self,
        _: &AuthContext,
        _: &str,
        _: bool,
        _: f64,
    ) -> Result<AdminMemberTokenRecord, DomainError> {
        Err(DomainError::ServiceUnavailable("unwired".into()))
    }

    async fn publish_notice(
        &self,
        _: &AuthContext,
        _: PublishNoticeInput,
        _: f64,
    ) -> Result<SiteNoticeRecord, DomainError> {
        Err(DomainError::ServiceUnavailable("unwired".into()))
    }

    async fn revoke_notice(&self, _: &AuthContext, _: i64, _: f64) -> Result<i64, DomainError> {
        Err(DomainError::ServiceUnavailable("unwired".into()))
    }

    async fn set_maintenance(
        &self,
        _: &AuthContext,
        _: bool,
        _: f64,
    ) -> Result<MaintenanceState, DomainError> {
        Err(DomainError::ServiceUnavailable("unwired".into()))
    }

    async fn quarantine_verifier_worker(
        &self,
        worker_id: &str,
        member_id: Option<&str>,
        reason: &str,
        _: f64,
    ) -> Result<usize, DomainError> {
        assert_eq!(member_id, Some(MEMBER));
        let mut calls = self.0.lock().unwrap();
        calls.push((worker_id.into(), reason.into()));
        Ok(1)
    }
}

struct Reads;

#[async_trait]
impl ReadService for Reads {
    fn runtime(&self) -> Result<RuntimeInfo, DomainError> {
        Err(DomainError::ServiceUnavailable("unwired".into()))
    }

    async fn authorize(
        &self,
        _: Credentials<'_>,
        _: ReadRoute,
        _: f64,
    ) -> Result<AuthContext, DomainError> {
        Err(DomainError::ServiceUnavailable("unwired".into()))
    }

    async fn health(&self, _: &AuthContext) -> Result<Value, DomainError> {
        Err(DomainError::ServiceUnavailable("unwired".into()))
    }

    fn model_tiers(&self, _: &AuthContext, _: Option<&str>) -> Result<Value, DomainError> {
        Err(DomainError::ServiceUnavailable("unwired".into()))
    }

    async fn cluster_live(
        &self,
        _: &AuthContext,
        _: f64,
        _: bool,
        _: Option<f64>,
        _: f64,
        _: pm_service::live::LiveSections,
    ) -> Result<LiveResponse, DomainError> {
        Err(DomainError::ServiceUnavailable("unwired".into()))
    }

    async fn leaderboard(&self, _: f64, _: f64) -> Result<Value, DomainError> {
        Err(DomainError::ServiceUnavailable("unwired".into()))
    }

    async fn site_notices(
        &self,
        _: &AuthContext,
        _: f64,
        _: Option<&str>,
        _: Option<&str>,
    ) -> Result<Value, DomainError> {
        Err(DomainError::ServiceUnavailable("unwired".into()))
    }

    async fn list_tasks(
        &self,
        _: &AuthContext,
        _: f64,
        _: TaskQuery,
    ) -> Result<Vec<Value>, DomainError> {
        Err(DomainError::ServiceUnavailable("unwired".into()))
    }
}

/// The first notice meets a Host that expects another token.
#[tokio::test]
async fn a_quarantine_reaches_the_host_and_survives_a_refusal() {
    let account = Arc::new(Account::default());
    let host = |token: &str| {
        let state = AppState::new(Arc::new(Reads))
            .with_account_service(account.clone())
            .with_verifier_quarantine_token(Some(token.into()));
        build_router(state).into_make_service_with_connect_info::<SocketAddr>()
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let refusing = host("another-callback-token-0123456789abcd");
    let server = tokio::spawn(async move { axum::serve(listener, refusing).await.unwrap() });

    let dir = tempfile::tempdir().unwrap();
    let mut vars = vars(dir.path());
    vars.insert("PM_VERIFY_HOST_URL".into(), format!("http://{address}"));
    vars.insert("PM_VERIFY_HOST_CALLBACK_TOKEN".into(), CALLBACK.into());
    let verifier = Verifier::start(&vars).await;
    let client = client(l1_config(verifier.url("L1")));
    use pm_service::verifier::client::ExternalVerifierApi;
    let body = payload("job", "lean4:l1");
    client.enqueue_trusted_lean(&body).await.unwrap();
    verifier.run("L1", "lean4:l1");
    let order = QuarantineOrder {
        worker_id: WORKER.into(),
        reason: "CANARY_FALSE_PASS".into(),
        canary_kind: None,
        sample_request_id: Some("job".into()),
    };
    verifier
        .store()
        .quarantine_worker(order, pmev_server::now_ms())
        .unwrap();
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(account.0.lock().unwrap().is_empty());

    // Listeners close with the task, connections of the client with the server.
    server.abort();
    let _ = server.await;
    let listener = loop {
        match TcpListener::bind(address).await {
            Ok(listener) => break listener,
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    };
    let accepting = host(CALLBACK);
    tokio::spawn(async move { axum::serve(listener, accepting).await.unwrap() });
    let deadline = Instant::now() + Duration::from_secs(40);
    while account.0.lock().unwrap().is_empty() {
        assert!(Instant::now() < deadline, "the notice was not repeated");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    let calls = account.0.lock().unwrap().clone();
    assert_eq!(calls, [(WORKER.to_owned(), "CANARY_FALSE_PASS".to_owned())]);
    verifier.stop().await;
}
