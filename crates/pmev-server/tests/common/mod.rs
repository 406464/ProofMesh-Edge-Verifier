//! Shared by the end-to-end tests: a server on real sockets, a client that behaves
//! like the Host, and an edge worker that talks to the store directly.
#![allow(dead_code)]

use hmac::{Hmac, Mac};
use pmev_contract::edge_v2::{
    CacheReport, ClaimRequest, HeartbeatRequest, NatType, NodeProfile, P2pStatus,
    EDGE_PROTOCOL_VERSION,
};
use pmev_contract::tier::MemoryTier;
use pmev_server::app::{self, Server};
use pmev_server::config::ServerConfig;
use pmev_server::now_ms;
use pmev_store::{ClaimFilter, ClaimedJob, Store, Submission, WorkerProfile, WorkerReport};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

/// Only the opt-in real Lean chains may replace the server under test.
/// Pair this with PMEV_TEST_WORKER to exercise both rolling-upgrade orders.
pub fn real_server_binary() -> std::path::PathBuf {
    std::env::var_os("PMEV_TEST_SERVER")
        .map_or_else(|| env!("CARGO_BIN_EXE_pmev-server").into(), Into::into)
}

pub const SUBMIT: &str = "e2e-submit-token-0123456789abcdef-01";
pub const RECEIPT: &str = "e2e-receipt-key-0123456789abcdef-001";
pub const AX_SUBMIT: &str = "e2e-ax-submit-token-0123456789abcdef";
pub const AX_RECEIPT: &str = "e2e-ax-receipt-key-0123456789abcdef0";
pub const CALLBACK: &str = "e2e-callback-token-0123456789abcdef0";
pub const ADMIN: &str = "e2e-admin-token-0123456789abcdef-001";
pub const SECRETS: [&str; 6] = [SUBMIT, RECEIPT, AX_SUBMIT, AX_RECEIPT, CALLBACK, ADMIN];

pub type Vars = BTreeMap<String, String>;

/// Two lanes and the admin port, all on free loopback ports.
pub fn vars(state: &Path) -> Vars {
    [
        ("PM_VERIFY_STATE", state.to_str().unwrap()),
        ("PM_VERIFY_BIND", "127.0.0.1:0"),
        ("PM_VERIFY_ENVIRONMENT", "env-v1"),
        ("PM_VERIFY_SUBMIT_TOKEN", SUBMIT),
        ("PM_VERIFY_RECEIPT_KEY", RECEIPT),
        ("PM_VERIFY_RECEIPT_KEY_ID", "k1"),
        ("PM_VERIFY_LANES", "AXIOMS"),
        ("PM_VERIFY_AXIOMS_BIND", "127.0.0.1:0"),
        ("PM_VERIFY_AXIOMS_ENVIRONMENT", "env-ax"),
        ("PM_VERIFY_AXIOMS_SUBMIT_TOKEN", AX_SUBMIT),
        ("PM_VERIFY_AXIOMS_RECEIPT_KEY", AX_RECEIPT),
        ("PM_VERIFY_AXIOMS_WORKER_ID", "axioms-worker"),
        ("PM_VERIFY_ADMIN_BIND", "127.0.0.1:0"),
        ("PM_VERIFY_ADMIN_TOKEN", ADMIN),
    ]
    .map(|(key, value)| (key.to_owned(), value.to_owned()))
    .into()
}

pub fn config(vars: &Vars) -> ServerConfig {
    ServerConfig::load(&|name| Ok(vars.get(name).cloned())).unwrap()
}

pub struct Running {
    pub server: Server,
    stop: watch::Sender<bool>,
}

impl Running {
    pub async fn start(config: ServerConfig) -> Self {
        let (stop, shutdown) = watch::channel(false);
        let server = app::start(config, shutdown).await.unwrap();
        Self { server, stop }
    }

    pub fn address(&self, name: &str) -> SocketAddr {
        self.server.address(name).unwrap()
    }

    pub fn host(&self, lane: &str) -> Host {
        let token = if lane == "L1" { SUBMIT } else { AX_SUBMIT };
        Host::new(self.address(lane), token)
    }

    pub fn store(&self) -> &Store {
        &self.server.store
    }

    pub fn request_stop(&self) {
        self.stop.send(true).unwrap();
    }

    pub async fn stop(self) {
        self.request_stop();
        self.wait().await;
    }

    pub async fn wait(self) {
        tokio::time::timeout(Duration::from_secs(20), self.server.wait())
            .await
            .expect("shutdown takes too long")
            .unwrap();
    }
}

/// Sends what `pm-service/src/verifier/client.rs` sends.
pub struct Host {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl Host {
    pub fn new(address: SocketAddr, token: &str) -> Self {
        Self {
            http: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap(),
            base: format!("http://{address}"),
            token: token.to_owned(),
        }
    }

    /// Status and raw body. The Host reads at most 262144 bytes.
    pub async fn post_bytes(&self, path: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
        let response = self
            .http
            .post(format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let bytes = response.bytes().await.unwrap().to_vec();
        assert!(bytes.len() < 262_144);
        (status, bytes)
    }

    pub async fn post(&self, path: &str, body: &Value) -> (u16, Value) {
        let (status, bytes) = self.post_bytes(path, body.to_string().into_bytes()).await;
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    pub async fn get(&self, path: &str) -> (u16, String) {
        let response = self
            .http
            .get(format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .send()
            .await
            .unwrap();
        (response.status().as_u16(), response.text().await.unwrap())
    }

    pub async fn enqueue(&self, payload: &Value) -> (u16, Value) {
        self.post("/v1/enqueue-lean", payload).await
    }

    pub async fn status(&self, request_id: &str) -> (u16, Value) {
        self.post("/v1/status", &json!({ "request_id": request_id }))
            .await
    }
}

pub fn error(code: &str) -> Value {
    json!({ "error": code })
}

/// `VerifierLeanPayload` as the Host serializes it.
pub fn payload(request_id: &str) -> Value {
    payload_for(
        request_id,
        "lean4:l1",
        "env-v1",
        "theorem Demo.ok : True := trivial\n",
    )
}

pub fn payload_for(request_id: &str, capability: &str, environment: &str, source: &str) -> Value {
    json!({
        "request": {
            "schema_version": 1,
            "request_id": request_id,
            "project_id": "project-1",
            "bench_id": "lean4",
            "manifest_version": "m1",
            "work_id": "work-1",
            "work_version": 1,
            "delivery_id": "delivery-1",
            "capability": capability,
            "environment_id": environment,
            "content_sha256": hex::encode(Sha256::digest(source.as_bytes())),
        },
        "source": source,
        "signatures": ["theorem Demo.ok : True"],
        "allowed_imports": [],
        "submitter_member_id": "member-submitter",
    })
}

pub fn axioms_payload(request_id: &str) -> Value {
    let source = "theorem Demo.ok : True := trivial\n";
    let mut body = payload_for(request_id, "lean4:axioms", "env-ax", source);
    body["target_module"] = json!("Demo.ok");
    body
}

/// What the Host checks before it believes a receipt, without our signer.
pub fn mac_is_valid(key: &str, signed: &Value) -> bool {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
    mac.update(b"pm-verifier-v1\n");
    mac.update(signed["payload"].as_str().unwrap().as_bytes());
    hex::encode(mac.finalize().into_bytes()) == signed["mac"].as_str().unwrap()
}

pub fn register(store: &Store, worker_id: &str) {
    let profile = WorkerProfile {
        worker_id: worker_id.into(),
        member_id: format!("member-{worker_id}"),
        display_name: None,
        memory_tier: MemoryTier::T1_16G,
        total_ram_mb: 16_384,
        sandbox_cap_ram_mb: 8_192,
        zram_cap_mb: 0,
        cpu_logical_cores: 8,
        nat_type: NatType::Cone,
        uplink_kbps: 20_000,
        isp_region_tag: "test".into(),
        iroh_node_id: None,
    };
    store.register_worker(profile, now_ms()).unwrap();
}

/// Claim and start one job, as the edge listener does for a worker.
pub fn run_job(store: &Store, lane: &str, capability: &str, worker_id: &str) -> ClaimedJob {
    let filter = ClaimFilter {
        lane_id: lane.into(),
        worker_id: worker_id.into(),
        capabilities: vec![capability.into()],
        ip_prefix_16: "203.0".into(),
        start_ttl_ms: 30_000,
        trusted: true,
        memory_cap_mb: 8_192,
        request_id: None,
        environment_ids: ["env-v1", "env-ax"].map(String::from).into(),
    };
    let job = store.claim(filter, now_ms()).unwrap().expect("a job");
    store
        .start(&job.lease.lease_ref(), worker_id, 60_000, now_ms())
        .unwrap();
    job
}

pub fn submit(store: &Store, job: &ClaimedJob, report: WorkerReport) {
    let submission = Submission {
        lease: job.lease.lease_ref(),
        worker_id: job.lease.worker_id.clone(),
        digest: hex::encode(Sha256::digest(format!("{report:?}"))),
        report,
    };
    store.submit(submission, now_ms()).unwrap();
}

/// Write bytes as they are and return everything until the server closes.
pub async fn raw(address: SocketAddr, bytes: &[u8]) -> String {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(bytes).await.unwrap();
    read_all(&mut stream).await
}

/// A reset after the answer is not an error: the server closes without reading on.
pub async fn read_all(stream: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let mut chunk = [0; 4096];
    let read = async {
        while let Ok(n @ 1..) = stream.read(&mut chunk).await {
            out.extend_from_slice(&chunk[..n]);
        }
    };
    tokio::time::timeout(Duration::from_secs(15), read)
        .await
        .expect("the server keeps the connection open");
    String::from_utf8(out).unwrap()
}

/// A child process whose log is read all the time, so that it never blocks on it.
/// Killed when dropped.
pub struct Process {
    pub child: Child,
    log: Arc<Mutex<String>>,
    reader: Option<JoinHandle<()>>,
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Process {
    pub fn server(vars: &Vars) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pmev-server"));
        command.envs(vars);
        Self::spawn(command)
    }

    pub fn spawn(mut command: Command) -> Self {
        let mut child = command.stderr(Stdio::piped()).spawn().unwrap();
        let lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let log = Arc::new(Mutex::new(String::new()));
        let sink = log.clone();
        let reader = std::thread::spawn(move || {
            for line in lines.map_while(Result::ok) {
                *sink.lock().unwrap() += &(line + "\n");
            }
        });
        Self {
            child,
            log,
            reader: Some(reader),
        }
    }

    pub fn log(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    /// Address of a listener, from the log.
    pub fn address(&self, listener: &str) -> SocketAddr {
        let name = format!("listener=\"{listener}\"");
        for _ in 0..1_500 {
            let ended = self.reader.as_ref().unwrap().is_finished();
            let log = self.log();
            if let Some(line) = log.lines().find(|line| line.contains(&name)) {
                let address = line.split("address=").nth(1).unwrap();
                return address.trim().parse().unwrap();
            }
            assert!(!ended, "exited: {log}");
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("no listener {listener}: {}", self.log());
    }

    /// The whole log of a process that has ended.
    pub fn rest(&mut self) -> String {
        self.reader.take().unwrap().join().unwrap();
        let log = self.log();
        assert!(SECRETS.iter().all(|secret| !log.contains(secret)));
        log
    }
}

/// Stands in for the identity check of the Host. Every token starting with `pmt_`
/// belongs to a trusted member of its own. Returns the origin.
pub async fn identity_host() -> String {
    async fn health(headers: axum::http::HeaderMap) -> Result<String, axum::http::StatusCode> {
        let token = headers
            .get("authorization")
            .and_then(|value| value.to_str().ok()?.strip_prefix("Bearer "))
            .filter(|token| token.starts_with("pmt_"))
            .ok_or(axum::http::StatusCode::UNAUTHORIZED)?;
        let digest = hex::encode(Sha256::digest(token));
        let member = format!("member-{}", &digest[..12]);
        Ok(json!({ "ok": true, "member_id": member, "role": "trusted_verifier" }).to_string())
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new().route("/api/health", axum::routing::get(health));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    origin
}

/// [`vars`] with an edge listener that serves `env-v1` from one pack.
pub fn edge_vars(state: &Path, host_origin: &str, pack: &Value) -> Vars {
    let file = state.join("environments.json");
    let environments = json!({
        "env-v1": { "toolchain": "leanprover/lean4:v4.36.0", "base_packs": [pack] },
    });
    std::fs::write(&file, environments.to_string()).unwrap();
    let mut vars = vars(state);
    for (name, value) in [
        ("PM_VERIFY_HOST_URL", host_origin),
        ("PM_VERIFY_HOST_CALLBACK_TOKEN", CALLBACK),
        ("PM_VERIFY_EDGE_BIND", "127.0.0.1:0"),
        ("PM_VERIFY_EDGE_ENVIRONMENTS", file.to_str().unwrap()),
        // All nodes of a test share one address.
        ("PM_VERIFY_EDGE_SOURCE_PER_MINUTE", "1000000"),
    ] {
        vars.insert(name.into(), value.into());
    }
    vars
}

/// A pack no test downloads.
pub fn unused_pack() -> Value {
    json!({
        "pack_id": "unused",
        "bao_root": "ab".repeat(32),
        "size": 1 << 20,
        "r2_url": "https://packs.example.org/base.pack",
        "manifest_url": "https://packs.example.org/base.json",
        "manifest_size": 4096,
        "outboard_url": "https://packs.example.org/base.obao",
        "p2p_peers": [],
    })
}

pub fn node_profile() -> NodeProfile {
    NodeProfile {
        display_name: None,
        client_version: "0.1.0".into(),
        memory_tier: MemoryTier::T1_16G,
        total_ram_mb: 16_384,
        sandbox_cap_ram_mb: 8_192,
        zram_cap_mb: 0,
        cpu_logical_cores: 2,
        isp_region_tag: "test".into(),
    }
}

pub fn first_heartbeat(worker_id: &str) -> HeartbeatRequest {
    HeartbeatRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: worker_id.into(),
        free_ram_mb: 12_000,
        sandbox_slots_free: 1,
        p2p: P2pStatus {
            iroh_node_id: None,
            listen_port: None,
            nat_type: NatType::Cone,
            uplink_kbps: 20_000,
            upload_limit_kbps: 4_000,
        },
        cache: CacheReport::default(),
        profile: Some(node_profile()),
        custody_response: None,
        trust_root_version: None,
    }
}

pub fn claim_request(worker_id: &str, capability: &str, wait_secs: u8) -> ClaimRequest {
    ClaimRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: worker_id.into(),
        wait_secs,
        memory_tier: MemoryTier::T1_16G,
        free_ram_mb: 12_000,
        capabilities: [capability.to_owned()].into(),
        toolchains: ["leanprover/lean4:v4.36.0".to_owned()].into(),
    }
}
