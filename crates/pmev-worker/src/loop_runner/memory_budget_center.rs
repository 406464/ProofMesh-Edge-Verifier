//! Loopback fixture. The worker uses the production HTTP client and never supplies a job cap.
use super::*;
use pmev_server::{app, config::ServerConfig};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::watch;

const SUBMIT: &str = "test-submit-token-0123456789abcdef-01";

pub(super) struct Server {
    server: app::Server,
    shutdown: watch::Sender<bool>,
    runtime: tokio::runtime::Runtime,
    _dir: tempfile::TempDir,
}

impl Server {
    pub(super) fn start() -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (shutdown, rx) = watch::channel(false);
        let server =
            runtime.block_on(async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let origin = format!("http://{}", listener.local_addr().unwrap());
                let identity = axum::Router::new().route(
                    "/api/health",
                    axum::routing::get(|| async {
                        r#"{"ok":true,"member_id":"member-worker","role":"trusted_verifier"}"#
                    }),
                );
                tokio::spawn(async move { axum::serve(listener, identity).await.unwrap() });
                let environments = dir.path().join("environments.json");
                fs::write(&environments, json!({
                "env-v1": {"toolchain": TOOLCHAIN, "base_packs": [{
                    "pack_id":"unused", "bao_root":"ab".repeat(32), "size":1048576,
                    "r2_url":"https://packs.example.org/base.pack",
                    "manifest_url":"https://packs.example.org/base.json", "manifest_size":4096,
                    "outboard_url":"https://packs.example.org/base.obao", "p2p_peers":[]
                }]}
            }).to_string()).unwrap();
                let vars = HashMap::from([
                    ("PM_VERIFY_STATE", dir.path().to_str().unwrap()),
                    ("PM_VERIFY_BIND", "127.0.0.1:0"),
                    ("PM_VERIFY_ENVIRONMENT", "env-v1"),
                    ("PM_VERIFY_SUBMIT_TOKEN", SUBMIT),
                    (
                        "PM_VERIFY_RECEIPT_KEY",
                        "test-receipt-key-0123456789abcdef-001",
                    ),
                    ("PM_VERIFY_HOST_URL", origin.as_str()),
                    (
                        "PM_VERIFY_HOST_CALLBACK_TOKEN",
                        "test-callback-token-0123456789abcdef-001",
                    ),
                    ("PM_VERIFY_EDGE_BIND", "127.0.0.1:0"),
                    (
                        "PM_VERIFY_EDGE_ENVIRONMENTS",
                        environments.to_str().unwrap(),
                    ),
                ]);
                let config =
                    ServerConfig::load(&|key| Ok(vars.get(key).map(|s| s.to_string()))).unwrap();
                app::start(config, rx).await.unwrap()
            });
        Self {
            server,
            shutdown,
            runtime,
            _dir: dir,
        }
    }

    pub(super) fn client(&self) -> Arc<EdgeClient> {
        let url = format!("http://{}", self.server.address("edge").unwrap());
        Arc::new(EdgeClient::new(&url, &Token::parse(TOKEN).unwrap()).unwrap())
    }

    pub(super) fn enqueue(&self, id: &str, imports: &str) {
        let source = format!("{imports}theorem Demo.ok : True := trivial\n");
        let body = json!({
            "request": {
                "schema_version": 1, "request_id": id, "project_id": "project-1",
                "bench_id": "lean4", "manifest_version": "m1", "work_id": "work-1",
                "work_version": 1, "delivery_id": "delivery-1",
                "capability": DRAFT_CAPABILITY, "environment_id": "env-v1",
                "content_sha256": hex::encode(Sha256::digest(source.as_bytes()))
            },
            "source": source, "signatures": ["theorem Demo.ok : True"],
            "allowed_imports": [], "submitter_member_id": "member-submitter"
        });
        let addr = self.server.address("L1").unwrap();
        let response = ureq::Agent::config_builder()
            .proxy(None)
            .build()
            .new_agent()
            .post(format!("http://{addr}/v1/enqueue-lean"))
            .header("authorization", format!("Bearer {SUBMIT}"))
            .header("content-type", "application/json")
            .send(body.to_string())
            .unwrap();
        assert_eq!(response.status(), 200);
    }

    pub(super) fn started(&self, id: &str) -> bool {
        self.server
            .store
            .job("L1", id)
            .unwrap()
            .unwrap()
            .first_started_at_ms
            .is_some()
    }

    pub(super) fn stop(self) {
        self.shutdown.send(true).unwrap();
        self.runtime.block_on(self.server.wait()).unwrap();
    }
}
