//! 用本地假中心驱动运行器。

use super::*;
use crate::config::Token;
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use sha2::Digest as _;
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::time::SystemTime;

mod r2;

pub(crate) const TOKEN: &str = "pmt_loop_test_token";
pub(crate) const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
/// 这么久没有任何进展才算卡住。
const PATIENCE: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------- 假中心

#[derive(Default)]
pub(crate) struct Inner {
    r2: r2::Scenario,
    pub jobs: VecDeque<ClaimAssignment>,
    pub heartbeats: Vec<HeartbeatRequest>,
    pub claims: Vec<ClaimRequest>,
    claim_times: Vec<Instant>,
    pending_claims: usize,
    peak_claims: usize,
    pub starts: Vec<LeaseRef>,
    /// 记下开工之后、答复之前等待的时间。
    pub start_delay: Duration,
    pub renews: Vec<ExecutionPhase>,
    pub declines: Vec<DeclineReason>,
    /// 原始请求体与解出的元数据。
    pub submissions: Vec<(Vec<u8>, SubmitResultRequest)>,
    /// 断网：不答复就关闭连接，也不处理请求。
    pub offline: bool,
    pub refused_connections: usize,
    /// 处理了请求但丢掉这么多次响应。
    pub lost_replies: HashMap<&'static str, usize>,
    pub refuse: HashMap<&'static str, EdgeErrorCode>,
    pub cancel: bool,
    pub drain: bool,
    pub custody: Option<CustodyChallenge>,
    pub prewarm_packs: Vec<PackRef>,
    pub min_trust_root_version: Option<u64>,
    pub trust_root_base_url: Option<String>,
    pub lease_ms: u64,
    pub poll_ms: u64,
    /// 收到的凭证块，以及每次分块请求带的序号。
    pub chunks: HashMap<u32, Vec<u8>>,
    pub chunk_requests: Vec<Option<u32>>,
    /// 收下块却当作没收到。
    pub drop_chunks: bool,
    /// 声称收齐，提交时却丢了第 0 块，发生这么多次。
    pub lose_at_submit: usize,
    /// 凭证解压后超过服务端上限。
    pub too_large_at_submit: bool,
    /// 收到的请求数，不含心跳、领单和续租：它们不管任务有没有进展都会来。
    pub progress: usize,
    /// 每一块都对，但拼起来与声明不符。
    pub reject_whole: bool,
    started: HashSet<String>,
}

impl Inner {
    fn missing(&self, report: &KproofReport) -> Vec<u32> {
        (0..report.chunk_count())
            .filter(|index| !self.chunks.contains_key(index))
            .collect()
    }
}

pub(crate) struct Center {
    pub url: String,
    pub inner: Arc<Mutex<Inner>>,
    stop: Arc<AtomicBool>,
}

impl Drop for Center {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl Center {
    pub fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let center = Self {
            url: format!("http://{}", listener.local_addr().unwrap()),
            inner: Arc::new(Mutex::new(Inner {
                lease_ms: 60_000,
                poll_ms: 50,
                ..Inner::default()
            })),
            stop: Arc::default(),
        };
        let (inner, stop) = (Arc::clone(&center.inner), Arc::clone(&center.stop));
        thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let inner = Arc::clone(&inner);
                        thread::spawn(move || serve(stream, &inner));
                    }
                    Err(_) => thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        center
    }

    pub fn with<T>(&self, call: impl FnOnce(&mut Inner) -> T) -> T {
        call(&mut lock(&self.inner))
    }

    #[track_caller]
    pub fn wait(&self, what: &str, ready: impl Fn(&Inner) -> bool) {
        let mut seen = self.with(|inner| inner.progress);
        let mut until = Instant::now() + PATIENCE;
        while !self.with(|inner| ready(inner)) {
            let progress = self.with(|inner| inner.progress);
            if progress != seen {
                seen = progress;
                until = Instant::now() + PATIENCE;
            }
            assert!(Instant::now() < until, "stuck waiting for {what}");
            thread::sleep(Duration::from_millis(5));
        }
    }

    pub fn client(&self) -> Arc<EdgeClient> {
        let mut client = EdgeClient::new(&self.url, &Token::parse(TOKEN).unwrap()).unwrap();
        if let Some(origin) = self.with(|inner| inner.r2.pin.clone()) {
            client = client.with_r2_upload_endpoint(&origin).unwrap();
        }
        Arc::new(client)
    }

    fn results(&self) -> Vec<EdgeResult> {
        self.with(|inner| {
            inner
                .submissions
                .iter()
                .map(|(_, meta)| meta.result.clone())
                .collect()
        })
    }
}

#[track_caller]
pub(crate) fn wait_until(what: &str, patience: Duration, ready: impl Fn() -> bool) {
    let until = Instant::now() + patience;
    while !ready() {
        assert!(Instant::now() < until, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

fn header<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn read_request(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut bytes = Vec::new();
    let mut chunk = [0; 16 * 1024];
    let head = loop {
        if let Some(at) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        match stream.read(&mut chunk).ok()? {
            0 => return None,
            n => bytes.extend_from_slice(&chunk[..n]),
        }
    };
    let text = String::from_utf8(bytes[..head].to_vec()).ok()?;
    let length: usize = header(&text, "content-length")?.parse().ok()?;
    let mut body = bytes.split_off(head);
    while body.len() < length {
        match stream.read(&mut chunk).ok()? {
            0 => return None,
            n => body.extend_from_slice(&chunk[..n]),
        }
    }
    let path = text.split(' ').nth(1)?.to_owned();
    Some((path, text, body))
}

fn serve(mut stream: TcpStream, inner: &Mutex<Inner>) {
    // Windows 上接受的连接会继承监听套接字的非阻塞模式。
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    let Some((path, headers, body)) = read_request(&mut stream) else {
        return;
    };
    if lock(inner).offline {
        lock(inner).refused_connections += 1;
        return;
    }
    assert_eq!(
        header(&headers, "authorization").unwrap(),
        format!("Bearer {TOKEN}")
    );
    if matches!(
        path.as_str(),
        PATH_KPROOF_UPLOAD_TICKET | PATH_KPROOF_UPLOAD_COMPLETE
    ) {
        assert_eq!(header(&headers, "content-type"), Some("application/json"));
    }
    if ![PATH_HEARTBEAT, PATH_CLAIM, PATH_RENEW].contains(&path.as_str()) {
        lock(inner).progress += 1;
    }
    let (status, reply) = match answer(&path, &body, inner) {
        Ok(Some(reply)) => (200, reply),
        Ok(None) => (204, Vec::new()),
        Err(code) => {
            let status = match code {
                EdgeErrorCode::Unauthorized => 401,
                EdgeErrorCode::ServerBusy => 503,
                EdgeErrorCode::InvalidRequest => 400,
                EdgeErrorCode::PayloadTooLarge => 413,
                _ => 409,
            };
            (
                status,
                serde_json::to_vec(&EdgeErrorBody { error: code }).unwrap(),
            )
        }
    };
    if let Some(left) = lock(inner).lost_replies.get_mut(path.as_str()) {
        if *left > 0 {
            *left -= 1;
            return;
        }
    }
    let offer = if path == PATH_CLAIM && lock(inner).r2.advertise {
        format!("{HEADER_KPROOF_UPLOAD}: {KPROOF_UPLOAD_R2_PUT_V1}\r\n")
    } else {
        String::new()
    };
    let head = format!(
        "HTTP/1.1 {status} X\r\n{offer}Date: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        httpdate::fmt_http_date(SystemTime::now()),
        reply.len()
    );
    let _ = stream.write_all(&[head.as_bytes(), &reply].concat());
}

fn answer(path: &str, body: &[u8], inner: &Mutex<Inner>) -> Result<Option<Vec<u8>>, EdgeErrorCode> {
    if let Some(code) = lock(inner).refuse.get(path) {
        return Err(*code);
    }
    let now = system_now_ms();
    let mut state = lock(inner);
    let expires_at_ms = now + state.lease_ms;
    let encoded = match path {
        PATH_HEARTBEAT => {
            state
                .heartbeats
                .push(HeartbeatRequest::decode(body).unwrap());
            HeartbeatResponse {
                protocol_version: EDGE_PROTOCOL_VERSION,
                drain: state.drain,
                next_heartbeat_secs: 1,
                need_profile: false,
                need_baseline: state.heartbeats.len() == 1,
                custody_challenge: state.custody.take(),
                prewarm_packs: state.prewarm_packs.clone(),
                min_trust_root_version: state.min_trust_root_version,
                trust_root_base_url: state.trust_root_base_url.clone(),
            }
            .encode()
        }
        PATH_CLAIM => {
            state.claims.push(ClaimRequest::decode(body).unwrap());
            state.claim_times.push(Instant::now());
            state.pending_claims += 1;
            state.peak_claims = state.peak_claims.max(state.pending_claims);
            let until = Instant::now() + Duration::from_millis(state.poll_ms);
            loop {
                if let Some(mut job) = state.jobs.pop_front() {
                    state.pending_claims -= 1;
                    job.lease.expires_at_ms = system_now_ms() + state.lease_ms;
                    break job.encode();
                }
                if Instant::now() >= until {
                    state.pending_claims -= 1;
                    return Ok(None);
                }
                drop(state);
                thread::sleep(Duration::from_millis(5));
                state = lock(inner);
            }
        }
        PATH_START => {
            let lease = StartRequest::decode(body).unwrap().lease;
            state.started.insert(lease.lease_id.clone());
            state.starts.push(lease);
            let delay = state.start_delay;
            drop(state);
            thread::sleep(delay);
            StartResponse {
                protocol_version: EDGE_PROTOCOL_VERSION,
                expires_at_ms,
            }
            .encode()
        }
        PATH_RENEW => {
            let request = RenewRequest::decode(body).unwrap();
            let started = state.started.contains(&request.lease.lease_id);
            if !started && request.phase != ExecutionPhase::FetchingDeps {
                return Err(EdgeErrorCode::NotStarted);
            }
            state.renews.push(request.phase);
            RenewResponse {
                protocol_version: EDGE_PROTOCOL_VERSION,
                expires_at_ms,
                cancel: state.cancel,
            }
            .encode()
        }
        PATH_DECLINE => {
            let request = DeclineRequest::decode(body).unwrap();
            if state.started.contains(&request.lease.lease_id) {
                return Err(EdgeErrorCode::AlreadyStarted);
            }
            state.declines.push(request.reason);
            return Ok(None);
        }
        PATH_KPROOF_UPLOAD_TICKET => {
            let ticket = KproofUploadTicketRequest::decode(body).unwrap();
            assert!(state.started.contains(&ticket.lease.lease_id));
            state.r2.ticket(ticket, expires_at_ms).encode()
        }
        PATH_KPROOF_UPLOAD_COMPLETE => {
            let complete = KproofUploadCompleteRequest::decode(body).unwrap();
            assert!(state.started.contains(&complete.submit.lease.lease_id));
            state.r2.complete(complete, body)?.encode()
        }
        PATH_KPROOF_CHUNK => {
            let mark = body.windows(2).position(|w| w == b"\r\n").unwrap();
            let at = body.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let len = body[at..].windows(4).position(|w| w == b"\r\n--").unwrap();
            let request = KproofChunkRequest::decode(&body[at..at + len]).unwrap();
            assert!(state.started.contains(&request.lease.lease_id));
            state
                .chunk_requests
                .push(request.chunk.as_ref().map(|chunk| chunk.index));
            if let Some(chunk) = request.chunk {
                let rest = &body[at + len + 2..];
                let at = rest.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                // 结尾是 `\r\n`、分隔符、`--\r\n`。
                let bytes = &rest[at..rest.len() - mark - 6];
                assert_eq!(
                    request.kproof.chunk_len(chunk.index),
                    Some(bytes.len() as u64)
                );
                assert_eq!(chunk.sha256, hex::encode(sha2::Sha256::digest(bytes)));
                if !state.drop_chunks {
                    state.chunks.insert(chunk.index, bytes.to_vec());
                }
            }
            KproofChunkResponse {
                protocol_version: EDGE_PROTOCOL_VERSION,
                missing: state.missing(&request.kproof),
            }
            .encode()
        }
        PATH_SUBMIT_RESULT => {
            let at = body.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let len = body[at..].windows(4).position(|w| w == b"\r\n--").unwrap();
            let meta = SubmitResultRequest::decode(&body[at..at + len]).unwrap();
            if !state.started.contains(&meta.lease.lease_id) {
                return Err(EdgeErrorCode::NotStarted);
            }
            let disposition = match meta.result {
                EdgeResult::OomExceededTier(_) => SubmitDisposition::Escalated,
                EdgeResult::InfraFault(_) => SubmitDisposition::Requeued,
                _ => SubmitDisposition::Accepted,
            };
            if let EdgeResult::KproofUploaded(report) = &meta.result {
                if state.too_large_at_submit {
                    return Err(EdgeErrorCode::PayloadTooLarge);
                }
                if report.is_chunked() {
                    if state.lose_at_submit > 0 {
                        state.lose_at_submit -= 1;
                        state.chunks.remove(&0);
                    }
                    if !state.missing(report).is_empty() {
                        return Err(EdgeErrorCode::IncompleteUpload);
                    }
                    if state.reject_whole {
                        state.chunks.clear();
                        return Err(EdgeErrorCode::InvalidRequest);
                    }
                }
            }
            state.submissions.push((body.to_vec(), meta));
            SubmitResultResponse {
                protocol_version: EDGE_PROTOCOL_VERSION,
                disposition,
                retain_kproof_until_ms: None,
            }
            .encode()
        }
        _ => panic!("unexpected path {path}"),
    };
    Ok(Some(encoded.unwrap()))
}

pub(crate) fn job(number: u64) -> ClaimAssignment {
    ClaimAssignment {
        protocol_version: EDGE_PROTOCOL_VERSION,
        lease: EdgeLease {
            lease_id: format!("lease-{number:016x}"),
            request_id: format!("job-{number:048x}"),
            epoch: 1,
            attempt: 1,
            expires_at_ms: 1,
        },
        execution_spec: ExecutionSpec {
            capability: DRAFT_CAPABILITY.into(),
            environment_id: "env-1".into(),
            toolchain: TOOLCHAIN.into(),
            allow_sorry: false,
            memory_cap_mb: 1024,
            zram_cap_mb: 0,
            fsize_cap_mb: 16,
            timeout_secs: 60,
            max_heartbeats: 200_000,
            delivery_mode: DeliveryMode::DraftDiagnostics,
        },
        dependency_plan: DependencyPlan::default(),
        target_payload: TargetPayload {
            assembled_lean_source_zst_b64: "AAAA".into(),
            target_module: None,
            target_constants: Vec::new(),
            frozen_type_check_snippet: None,
        },
    }
}

// ---------------------------------------------------------------- 替身

type Execute = dyn Fn(&ClaimAssignment, &JobControl) -> Submission + Send + Sync;
type Prepare = dyn Fn(&JobControl) -> Result<(), DeclineReason> + Send + Sync;
type Prewarm = dyn Fn(&PackRef, &Arc<AtomicBool>) -> PrewarmOutcome + Send + Sync;

struct FakeEngine {
    prepare: Box<Prepare>,
    execute: Box<Execute>,
    prewarm: Box<Prewarm>,
    capabilities: BTreeSet<String>,
    /// 尚未清理的工作区数。
    live: Arc<AtomicUsize>,
    executed: AtomicUsize,
}

struct Workspace(Arc<AtomicUsize>);

impl Drop for Workspace {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl FakeEngine {
    fn new(
        execute: impl Fn(&ClaimAssignment, &JobControl) -> Submission + Send + Sync + 'static,
    ) -> Self {
        Self {
            prepare: Box::new(|_| Ok(())),
            execute: Box::new(execute),
            prewarm: Box::new(|_, _| PrewarmOutcome::Skipped),
            capabilities: [DRAFT_CAPABILITY.to_owned()].into(),
            live: Arc::default(),
            executed: AtomicUsize::new(0),
        }
    }

    fn executed(&self) -> usize {
        self.executed.load(Ordering::SeqCst)
    }
}

impl JobEngine for FakeEngine {
    type Prepared = Workspace;

    fn capabilities(&self) -> BTreeSet<String> {
        self.capabilities.clone()
    }

    fn toolchains(&self) -> BTreeSet<String> {
        [TOOLCHAIN.to_owned()].into()
    }

    fn prewarm_pack(&self, pack: &PackRef, cancel: &Arc<AtomicBool>) -> PrewarmOutcome {
        (self.prewarm)(pack, cancel)
    }

    fn prepare(
        &self,
        _: &ClaimAssignment,
        control: &JobControl,
    ) -> Result<Workspace, DeclineReason> {
        self.live.fetch_add(1, Ordering::SeqCst);
        let workspace = Workspace(Arc::clone(&self.live));
        (self.prepare)(control).map(|()| workspace)
    }

    fn execute(&self, _: Workspace, job: &ClaimAssignment, control: &JobControl) -> Submission {
        self.executed.fetch_add(1, Ordering::SeqCst);
        (self.execute)(job, control)
    }

    fn store(&self) -> Option<&LocalStore> {
        None
    }
}

pub(crate) struct FakeHost {
    pub hold: Mutex<Option<Hold>>,
    pub total_mb: u64,
    pub free_mb: AtomicU64,
}

impl Default for FakeHost {
    fn default() -> Self {
        Self {
            hold: Mutex::default(),
            total_mb: 32_768,
            free_mb: AtomicU64::new(20_000),
        }
    }
}

impl HostProbe for FakeHost {
    fn memory(&self) -> Option<HostMemory> {
        Some(HostMemory {
            total_bytes: self.total_mb * MIB,
            available_bytes: self.free_mb.load(Ordering::SeqCst) * MIB,
        })
    }
    fn hold(&self, _: bool) -> Option<Hold> {
        *lock(&self.hold)
    }
    fn memory_pressure(&self) -> f64 {
        0.0
    }
}

pub(crate) fn profile() -> NodeProfile {
    NodeProfile {
        display_name: None,
        client_version: "0.1.0".into(),
        memory_tier: MemoryTier::T2_32G,
        total_ram_mb: 32_768,
        sandbox_cap_ram_mb: 16_384,
        zram_cap_mb: 0,
        cpu_logical_cores: 8,
        isp_region_tag: "unknown".into(),
    }
}

pub(crate) fn quick() -> Settings {
    Settings {
        claim_wait_secs: 1,
        renew_interval: Duration::from_millis(50),
        backoff_base: Duration::from_millis(20),
        backoff_max: Duration::from_millis(200),
        refused_wait: Duration::from_millis(200),
        hold_poll: Duration::from_millis(20),
        shutdown_submit: Duration::from_millis(500),
        ..Settings::default()
    }
}

/// 运行 `body`，结束（或 panic）时要求退出，并等运行器收尾。
pub(crate) fn drive<E: JobEngine>(
    center: &Center,
    engine: &E,
    host: &FakeHost,
    settings: Settings,
    body: impl FnOnce(&AtomicBool),
) {
    let shutdown = AtomicBool::new(false);
    let runner = Runner::new(
        center.client(),
        engine,
        host,
        profile(),
        settings,
        &shutdown,
    );
    thread::scope(|scope| {
        scope.spawn(|| runner.run());
        let _stop = Done(&shutdown);
        body(&shutdown);
    });
}

fn passed() -> Submission {
    EdgeResult::DraftPassed(DraftPassedReport { diagnostics: None }).into()
}

/// 像真实引擎那样一直运行到被取消。
fn until_cancelled(_: &ClaimAssignment, control: &JobControl) -> Submission {
    let until = Instant::now() + PATIENCE;
    while !control.cancelled() && Instant::now() < until {
        thread::sleep(Duration::from_millis(5));
    }
    let reason = control.stop_reason().map_or("never stopped", Stop::as_str);
    infra_fault(FailureClass::Environment, reason)
}

fn fault_detail(result: &EdgeResult) -> &str {
    match result {
        EdgeResult::InfraFault(fault) => fault.detail.as_deref().unwrap_or(""),
        other => panic!("expected a fault, got {other:?}"),
    }
}

// ---------------------------------------------------------------- 完整流程

#[test]
fn a_job_runs_from_claim_to_submission() {
    let center = Center::new();
    center.with(|inner| inner.jobs.push_back(job(1)));
    let engine = FakeEngine::new(|_, control| {
        control.set_phase(ExecutionPhase::ElaboratingTarget);
        thread::sleep(Duration::from_millis(400));
        passed()
    });
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("submission", |inner| !inner.submissions.is_empty());
    });
    assert_eq!(center.results(), [*passed().result]);
    assert_eq!(engine.live.load(Ordering::SeqCst), 0);
    center.with(|inner| {
        assert_eq!(inner.starts.len(), 1);
        assert_eq!(inner.starts[0], inner.submissions[0].1.lease);
        assert!(inner.submissions[0].1.elapsed_ms >= 400);
        assert!(inner.renews.contains(&ExecutionPhase::ElaboratingTarget));
        assert!(inner.declines.is_empty());
        // 第一次心跳就带上节点资料，之后不重复。
        assert_eq!(inner.heartbeats[0].profile, Some(profile()));
        assert_eq!(inner.heartbeats[0].worker_id, edge_worker_id(TOKEN));
        assert!(inner.claims[0].capabilities.contains(DRAFT_CAPABILITY));
        assert!(inner.claims[0].toolchains.contains(TOOLCHAIN));
    });
}

#[test]
fn empty_claim_delay_is_short_and_only_for_early_replies() {
    let center = Center::new();
    let engine = FakeEngine::new(|_, _| passed());
    let host = FakeHost::default();
    let shutdown = AtomicBool::new(false);
    let mut runner = Runner::new(
        center.client(),
        &engine,
        &host,
        profile(),
        quick(),
        &shutdown,
    );
    runner.settings.claim_wait_secs = 2;
    let base = runner.settings.backoff_base;
    for _ in 0..5 {
        let delay = runner.empty_claim_delay(Duration::from_millis(120));
        assert!((base / 2..=base).contains(&delay));
    }
    for elapsed in [1, 2, 3] {
        assert_eq!(
            runner.empty_claim_delay(Duration::from_secs(elapsed)),
            Duration::ZERO
        );
    }
    runner.settings.claim_wait_secs = 0;
    assert_eq!(runner.empty_claim_delay(Duration::ZERO), Duration::ZERO);
}

#[test]
fn one_poll_per_node_backs_off_on_early_empty_then_fills_all_slots() {
    for slots in [1, 2, 8] {
        let center = Center::new();
        let engine = FakeEngine::new(until_cancelled);
        let settings = Settings {
            slots,
            claim_wait_secs: MAX_CLAIM_WAIT_SECS,
            backoff_base: Duration::from_millis(200),
            ..quick()
        };
        let min_backoff = settings.backoff_base / 2;
        drive(&center, &engine, &FakeHost::default(), settings, |_| {
            center.wait("second claim", |inner| inner.claims.len() >= 2);
            center.with(|inner| {
                // 第一次空答远早于请求的等待上限，其他空槽也必须遵守退避。
                let interval = inner.claim_times[1] - inner.claim_times[0];
                assert_eq!(inner.peak_claims, 1, "{slots} slots");
                assert!(
                    interval >= Duration::from_millis(inner.poll_ms) + min_backoff,
                    "{slots} slots: {interval:?}"
                );
                inner.jobs.extend((1..=u64::from(slots)).map(job));
            });
            // 每个任务均等到停机才结束，必须交出领单权才能填满其余槽位。
            wait_until("all jobs executing", PATIENCE, || {
                engine.executed() == usize::from(slots)
            });
            center.with(|inner| {
                assert_eq!(inner.peak_claims, 1);
                assert_eq!(inner.pending_claims, 0);
                assert_eq!(inner.starts.len(), usize::from(slots));
            });
        });
        assert_eq!(engine.live.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn slots_run_in_parallel_within_the_memory_budget() {
    let center = Center::new();
    center.with(|inner| {
        for number in 1..=2 {
            let mut job = job(number);
            job.execution_spec.memory_cap_mb = 3_000;
            inner.jobs.push_back(job);
        }
    });
    let engine = FakeEngine::new(until_cancelled);
    let settings = Settings {
        slots: 3,
        max_memory_mb: Some(8_000),
        ..quick()
    };
    drive(&center, &engine, &FakeHost::default(), settings, |_| {
        center.wait("two starts", |inner| inner.starts.len() == 2);
        // 两个都占着内存时才派第三个，它单独运行是放得下的。
        let mut third = job(3);
        third.execution_spec.memory_cap_mb = 7_000;
        center.with(|inner| inner.jobs.push_back(third));
        center.wait("a refusal", |inner| !inner.declines.is_empty());
    });
    center.with(|inner| assert_eq!(inner.declines, [DeclineReason::InsufficientMemory]));
    assert_eq!(engine.executed(), 2);
}

/// 与 `pmev-server` 的 `edge_api/assign.rs` 用同一条规则。
fn center_cap(profile: &NodeProfile, free_ram_mb: u32) -> u32 {
    let now = if profile.memory_tier == MemoryTier::T4_128G {
        free_ram_mb
    } else {
        home_sandbox_cap_mb(profile.total_ram_mb, free_ram_mb)
    };
    now.min(profile.sandbox_cap_ram_mb)
        .min(profile.memory_tier.sandbox_ram_mb())
}

#[test]
fn a_cap_derived_from_the_claim_still_fits_when_the_job_arrives() {
    let center = Center::new();
    let engine = FakeEngine::new(until_cancelled);
    let shutdown = AtomicBool::new(false);
    for (total, free, max) in [
        (32_768, 6_200, None),
        (32_768, 30_000, None),
        (32_768, 30_000, Some(8_000)),
        (262_144, 200_000, None),
        (262_144, 20_000, None),
    ] {
        let case = format!("total {total}, free {free}, max {max:?}");
        let host = FakeHost {
            total_mb: total.into(),
            free_mb: AtomicU64::new(free),
            ..FakeHost::default()
        };
        let profile = NodeProfile {
            memory_tier: MemoryTier::from_total_ram_mb(total).unwrap(),
            total_ram_mb: total,
            sandbox_cap_ram_mb: (total / 2).min(max.unwrap_or(u32::MAX)),
            ..profile()
        };
        let settings = Settings {
            max_memory_mb: max,
            ..quick()
        };
        let runner = Runner::new(
            center.client(),
            &engine,
            &host,
            profile.clone(),
            settings,
            &shutdown,
        );
        // 第一个任务占用一部分后，第二个槽位的上报值也要对得上。
        let first = center_cap(&profile, runner.claimable_memory_mb());
        assert!(first >= 2_048, "{case}: {first}");
        host.free_mb.store(free * 9 / 10, Ordering::SeqCst);
        let half = runner.reserve(first / 2).expect(&case);
        let second = center_cap(&profile, runner.claimable_memory_mb());
        host.free_mb.store(free * 8 / 10, Ordering::SeqCst);
        let rest = runner.reserve(second).expect(&case);
        drop((half, rest));

        // 余量用完后仍按当时的内存拒绝。
        host.free_mb.store(u64::from(first), Ordering::SeqCst);
        assert!(runner.reserve(first).is_none(), "{case}");
    }
}

#[test]
fn cumulative_memory_reservation_enforces_60_percent_available_cap() {
    // 复现审查发现 O3：32 GiB 总内存、20 GiB 可用时，60% 规则上限为 12 GiB。
    // 第一个槽预留 12 GiB 后，第二个槽即使主机尚未扣减可用内存，也不能再预留 4.8 GiB。
    let center = Center::new();
    let engine = FakeEngine::new(until_cancelled);
    let shutdown = AtomicBool::new(false);
    let host = FakeHost {
        total_mb: 32_768,
        free_mb: AtomicU64::new(20_000),
        ..FakeHost::default()
    };
    let settings = Settings {
        slots: 3,
        ..quick()
    };
    let runner = Runner::new(
        center.client(),
        &engine,
        &host,
        profile(),
        settings,
        &shutdown,
    );

    let first = runner
        .reserve(12_000)
        .expect("12_000 MiB fits 60% of 20_000");
    assert!(
        runner.reserve(4_800).is_none(),
        "second slot must not push cumulative reservation past 60% of available memory"
    );
    assert!(runner.reserve(256).is_none());
    drop(first);

    // 部分拆分时，合计仍不得超过 60%（12_000 MiB）。
    let a = runner.reserve(8_000).expect("8_000 MiB fits");
    assert!(runner.reserve(4_001).is_none());
    let b = runner.reserve(4_000).expect("8_000 + 4_000 == 12_000 fits");
    assert!(runner.reserve(256).is_none());
    drop((a, b));

    // 可用内存很高时，受限于总内存 50%（16_384 MiB）。
    host.free_mb.store(30_000, Ordering::SeqCst);
    let c = runner.reserve(10_000).expect("10_000 MiB fits");
    assert!(runner.reserve(6_385).is_none());
    let d = runner
        .reserve(6_384)
        .expect("10_000 + 6_384 == 16_384 fits");
    drop((c, d));
}

#[test]
fn missing_trust_root_fails_closed_when_center_requires_minimum_version() {
    let center = Center::new();
    center.with(|inner| {
        inner.min_trust_root_version = Some(1);
        inner.jobs.push_back(job(1));
    });
    // FakeEngine 未配置信任根（trust_root_version() == None）。
    let engine = FakeEngine::new(|_, _| passed());
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        wait_until("two heartbeats while outdated", PATIENCE, || {
            center.with(|inner| inner.heartbeats.len() >= 2)
        });
        center.with(|inner| {
            assert!(inner.claims.is_empty(), "must not claim without trust root");
            assert_eq!(inner.heartbeats[0].trust_root_version, None);
            assert_eq!(inner.heartbeats[1].sandbox_slots_free, 0);
            // 清除要求后恢复领单。
            inner.min_trust_root_version = None;
        });
        center.wait("submission after requirement cleared", |inner| {
            !inner.submissions.is_empty()
        });
    });
}

// ---------------------------------------------------------------- 断网

#[test]
fn reconnects_after_an_outage() {
    let center = Center::new();
    center.with(|inner| {
        inner.offline = true;
        inner.jobs.push_back(job(1));
    });
    let engine = FakeEngine::new(|_, _| passed());
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("retries", |inner| inner.refused_connections >= 4);
        center.with(|inner| {
            assert!(inner.claims.is_empty());
            inner.offline = false;
        });
        center.wait("submission", |inner| !inner.submissions.is_empty());
    });
}

#[test]
fn lost_replies_are_retried_with_identical_bytes() {
    let center = Center::new();
    center.with(|inner| {
        inner.jobs.push_back(job(1));
        inner.lost_replies = HashMap::from([(PATH_START, 2), (PATH_SUBMIT_RESULT, 2)]);
    });
    let engine = FakeEngine::new(|_, _| passed());
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("three submissions", |inner| inner.submissions.len() == 3);
    });
    assert_eq!(engine.executed(), 1);
    center.with(|inner| {
        assert_eq!(inner.starts.len(), 3);
        assert!(inner
            .submissions
            .windows(2)
            .all(|pair| pair[0].0 == pair[1].0));
    });
}

#[test]
fn a_job_stops_when_its_lease_runs_out_offline() {
    let center = Center::new();
    center.with(|inner| {
        inner.lease_ms = 3_000;
        inner.jobs.push_back(job(1));
    });
    let reason = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&reason);
    let engine = FakeEngine::new(move |job, control| {
        let submission = until_cancelled(job, control);
        *lock(&seen) = control.stop_reason();
        submission
    });
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("start", |inner| !inner.starts.is_empty());
        center.with(|inner| inner.offline = true);
        let began = Instant::now();
        wait_until("the engine to stop", PATIENCE, || lock(&reason).is_some());
        // 必须早于服务端的到期时刻停下。
        assert!(began.elapsed() < Duration::from_secs(3));
        center.with(|inner| inner.offline = false);
        thread::sleep(Duration::from_millis(300));
    });
    assert_eq!(*lock(&reason), Some(Stop::LeaseLost));
    assert!(center.results().is_empty());
}

// ---------------------------------------------------------------- 取消与失效

#[test]
fn cancel_and_stale_lease_stop_the_job_and_discard_its_result() {
    for stale in [false, true] {
        let center = Center::new();
        center.with(|inner| inner.jobs.push_back(job(1)));
        let reason = Arc::new(Mutex::new(None));
        let seen = Arc::clone(&reason);
        let engine = FakeEngine::new(move |job, control| {
            let submission = until_cancelled(job, control);
            *lock(&seen) = control.stop_reason();
            submission
        });
        drive(&center, &engine, &FakeHost::default(), quick(), |_| {
            center.wait("start", |inner| !inner.starts.is_empty());
            center.with(|inner| {
                if stale {
                    inner.refuse.insert(PATH_RENEW, EdgeErrorCode::StaleLease);
                } else {
                    inner.cancel = true;
                }
            });
            wait_until("the engine to stop", PATIENCE, || lock(&reason).is_some());
            thread::sleep(Duration::from_millis(100));
        });
        let expected = if stale {
            Stop::LeaseLost
        } else {
            Stop::Cancelled
        };
        assert_eq!(*lock(&reason), Some(expected));
        assert!(center.results().is_empty());
        assert_eq!(engine.live.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn a_stale_lease_at_start_runs_nothing() {
    let center = Center::new();
    center.with(|inner| {
        inner.jobs.push_back(job(1));
        inner.refuse.insert(PATH_START, EdgeErrorCode::StaleLease);
    });
    let engine = FakeEngine::new(|_, _| passed());
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        // 领完任务后又回来领，说明上一个已经放弃。
        center.wait("another claim", |inner| {
            inner.jobs.is_empty() && inner.claims.len() >= 3
        });
    });
    assert_eq!(engine.executed(), 0);
    assert_eq!(engine.live.load(Ordering::SeqCst), 0);
    center.with(|inner| assert!(inner.submissions.is_empty() && inner.declines.is_empty()));
}

// ---------------------------------------------------------------- 分块上传

const LARGE: usize = 2 * KPROOF_CHUNK_BYTES as usize + 1;

fn certificate(len: usize) -> Vec<u8> {
    // 每一块内容都不同，送错次序会被发现。
    let mut bytes = vec![0; len];
    for (at, part) in bytes.chunks_mut(65_521).enumerate() {
        part.fill(at as u8);
    }
    bytes
}

/// 让引擎交出一份要分三块的凭证，运行到 `body` 返回。
fn upload_large(center: &Center, body: impl FnOnce(&AtomicBool)) {
    upload(center, LARGE, body);
}

fn upload(center: &Center, len: usize, body: impl FnOnce(&AtomicBool)) {
    center.with(|inner| {
        let mut job = job(1);
        job.execution_spec.capability = "lean4:l1".into();
        job.execution_spec.delivery_mode = DeliveryMode::KproofUploadUnder16Mb;
        job.target_payload.target_constants = vec!["t".into()];
        inner.jobs.push_back(job);
    });
    let mut engine = FakeEngine::new(move |_, _| {
        let certificate = certificate(len);
        Submission {
            result: Box::new(EdgeResult::KproofUploaded(KproofReport {
                kproof_sha256: hex::encode(sha2::Sha256::digest(&certificate)),
                kproof_size_bytes: len as u64,
                encoding: BlobEncoding::Identity,
                encoded_size_bytes: len as u64,
            })),
            attachments: vec![(PART_KPROOF, certificate)],
        }
    });
    engine.capabilities.insert("lean4:l1".into());
    // 机器很忙时，退出前上报也要来得及。
    let settings = Settings {
        shutdown_submit: Duration::from_secs(6),
        ..quick()
    };
    drive(center, &engine, &FakeHost::default(), settings, body);
    assert_eq!(engine.executed(), 1);
}

#[test]
fn a_large_certificate_is_sent_in_chunks_and_resumed() {
    let center = Center::new();
    center.with(|inner| {
        // Even a negotiated R2 grant covers only direct-sized uploads.
        inner.r2.pin = Some("http://127.0.0.1:1".into());
        inner.r2.advertise = true;
        inner.lost_replies = HashMap::from([(PATH_KPROOF_CHUNK, 2)]);
        inner.lose_at_submit = 1;
    });
    upload_large(&center, |_| {
        center.wait("submission", |inner| !inner.submissions.is_empty());
    });
    center.with(|inner| {
        let stored: Vec<u8> = (0..3)
            .flat_map(|index| inner.chunks[&index].clone())
            .collect();
        assert!(stored == certificate(LARGE));
        assert!(inner.r2.tickets.is_empty());
        // 前两次的答复丢了；补发时先问进度，只发缺的第 0 块。
        assert_eq!(
            inner.chunk_requests,
            [Some(0), None, None, Some(1), Some(2), None, Some(0)]
        );
        let (body, meta) = &inner.submissions[0];
        assert!(matches!(&meta.result, EdgeResult::KproofUploaded(_)));
        assert!(body.len() < 4096);
        assert!(inner.renews.contains(&ExecutionPhase::ExportingKproof));
    });
}

#[test]
fn a_lost_chunk_reply_does_not_send_the_chunk_again() {
    let center = Center::new();
    upload_large(&center, |_| {
        center.wait("the first request", |inner| {
            !inner.chunk_requests.is_empty()
        });
        center.with(|inner| {
            inner.lost_replies.insert(PATH_KPROOF_CHUNK, 1);
        });
        center.wait("submission", |inner| !inner.submissions.is_empty());
    });
    center.with(|inner| {
        let mut sent: Vec<u32> = inner.chunk_requests.iter().flatten().copied().collect();
        assert!(inner.chunk_requests.len() >= 4, "no reply was lost");
        sent.sort_unstable();
        assert_eq!(sent, [0, 1, 2]);
    });
}

#[test]
fn an_upload_that_cannot_finish_is_an_infrastructure_fault() {
    // 服务端总说没收到；总说摘要不符；拒收；收齐后又总说缺块；整体对不上。
    for (case, class, expected) in [
        (0, FailureClass::Environment, "losing chunk 0"),
        (1, FailureClass::Environment, "cannot upload"),
        (2, FailureClass::ResourceLimit, "too large"),
        (3, FailureClass::Environment, "losing chunks"),
        (4, FailureClass::Environment, "reassemble"),
    ] {
        let center = Center::new();
        center.with(|inner| match case {
            0 => inner.drop_chunks = true,
            1 => {
                inner
                    .refuse
                    .insert(PATH_KPROOF_CHUNK, EdgeErrorCode::InvalidRequest);
            }
            2 => {
                inner
                    .refuse
                    .insert(PATH_KPROOF_CHUNK, EdgeErrorCode::PayloadTooLarge);
            }
            3 => inner.lose_at_submit = usize::MAX,
            _ => inner.reject_whole = true,
        });
        upload_large(&center, |_| {
            center.wait("submission", |inner| !inner.submissions.is_empty());
        });
        let results = center.results();
        assert!(fault_detail(&results[0]).contains(expected), "{results:?}");
        let EdgeResult::InfraFault(fault) = &results[0] else {
            unreachable!()
        };
        assert_eq!(fault.failure_class, class);
        center.with(|inner| assert!(inner.chunk_requests.len() <= 12));
    }
}

#[test]
fn a_direct_certificate_the_center_finds_too_large_becomes_a_resource_fault() {
    let center = Center::new();
    center.with(|inner| inner.too_large_at_submit = true);
    upload(&center, 1000, |_| {
        center.wait("submission", |inner| !inner.submissions.is_empty());
    });
    let results = center.results();
    assert_eq!(results.len(), 1);
    let EdgeResult::InfraFault(fault) = &results[0] else {
        panic!("{results:?}");
    };
    assert_eq!(fault.failure_class, FailureClass::ResourceLimit);
    assert!(fault_detail(&results[0]).contains("too large"));
    center.with(|inner| assert!(inner.chunk_requests.is_empty()));
}

#[test]
fn a_lost_lease_ends_the_upload_without_a_result() {
    for stale in [false, true] {
        let center = Center::new();
        let code = if stale {
            EdgeErrorCode::StaleLease
        } else {
            EdgeErrorCode::ServerBusy
        };
        center.with(|inner| inner.refuse.insert(PATH_KPROOF_CHUNK, code));
        upload_large(&center, |_| {
            center.wait("the upload", |inner| {
                inner.renews.contains(&ExecutionPhase::ExportingKproof)
                    || (stale && inner.claims.len() >= 3)
            });
            center.with(|inner| inner.cancel = true);
            // 又来领单，说明已经放手。
            let claims = center.with(|inner| inner.claims.len());
            center.wait("another claim", |inner| inner.claims.len() > claims);
        });
        assert!(center.results().is_empty());
    }
}

#[test]
fn shutting_down_reports_an_unfinished_upload() {
    let center = Center::new();
    center.with(|inner| {
        inner
            .refuse
            .insert(PATH_KPROOF_CHUNK, EdgeErrorCode::ServerBusy)
    });
    upload_large(&center, |_| {
        center.wait("the upload", |inner| {
            inner.renews.contains(&ExecutionPhase::ExportingKproof)
        });
    });
    let results = center.results();
    assert_eq!(results.len(), 1);
    assert!(
        fault_detail(&results[0]).contains("shut down"),
        "{results:?}"
    );
}

// ---------------------------------------------------------------- 升档与拒单

#[test]
fn running_out_of_memory_is_reported_for_escalation() {
    let oom = || OomReport {
        trigger: OomTrigger::MemoryMax,
        peak_rss_mb: 1024,
        peak_zram_mb: 0,
        samples: vec![MemorySample {
            at_ms: 1,
            rss_mb: 1024,
        }],
    };
    let center = Center::new();
    center.with(|inner| inner.jobs.push_back(job(1)));
    let engine = FakeEngine::new(move |job, _| {
        if job.execution_spec.memory_cap_mb < 2048 {
            EdgeResult::OomExceededTier(oom()).into()
        } else {
            passed()
        }
    });
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("oom report", |inner| inner.submissions.len() == 1);
        // 升档后再派来的任务句柄和租约都是新的；先派一个本机给不出内存的档位。
        center.with(|inner| {
            for (n, memory_cap_mb) in [(2, 16_000), (3, 2_048)] {
                let mut next = job(n);
                next.execution_spec.memory_cap_mb = memory_cap_mb;
                inner.jobs.push_back(next);
            }
        });
        center.wait("second result", |inner| inner.submissions.len() == 2);
    });
    assert_eq!(
        center.results(),
        [EdgeResult::OomExceededTier(oom()), *passed().result]
    );
    center.with(|inner| {
        assert_eq!(inner.declines, [DeclineReason::InsufficientMemory]);
        assert_eq!(inner.starts.len(), 2);
    });
}

#[test]
fn missing_dependencies_are_declined_before_start() {
    let center = Center::new();
    center.with(|inner| inner.jobs.push_back(job(1)));
    let mut engine = FakeEngine::new(|_, _| passed());
    engine.prepare = Box::new(|_| Err(DeclineReason::DependencyUnavailable));
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("decline", |inner| !inner.declines.is_empty());
    });
    center.with(|inner| {
        assert_eq!(inner.declines, [DeclineReason::DependencyUnavailable]);
        assert!(inner.starts.is_empty());
    });
    assert_eq!(engine.executed() + engine.live.load(Ordering::SeqCst), 0);
}

#[test]
fn engine_mistakes_never_become_a_verdict() {
    let center = Center::new();
    center.with(|inner| {
        inner.jobs.push_back(job(1));
        let mut formal = job(2);
        formal.execution_spec.capability = "lean4:l1".into();
        formal.execution_spec.delivery_mode = DeliveryMode::KproofUploadUnder16Mb;
        formal.target_payload.target_constants = vec!["t".into()];
        inner.jobs.push_back(formal);
    });
    let mut engine = FakeEngine::new(|job, _| {
        assert!(
            !job.lease.request_id.ends_with('1'),
            "expected panic of this test"
        );
        passed()
    });
    engine.capabilities.insert("lean4:l1".into());
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("two results", |inner| inner.submissions.len() == 2);
    });
    let results = center.results();
    assert_eq!(fault_detail(&results[0]), "internal worker error");
    assert_eq!(
        fault_detail(&results[1]),
        "result does not fit the capability"
    );
    assert_eq!(engine.live.load(Ordering::SeqCst), 0);
}

#[test]
fn a_job_outside_the_declared_capabilities_is_declined() {
    let center = Center::new();
    center.with(|inner| {
        let mut formal = job(1);
        formal.execution_spec.capability = "lean4:l1".into();
        formal.execution_spec.delivery_mode = DeliveryMode::KproofUploadUnder16Mb;
        formal.target_payload.target_constants = vec!["t".into()];
        inner.jobs.push_back(formal);
    });
    let engine = FakeEngine::new(|_, _| passed());
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("decline", |inner| !inner.declines.is_empty());
    });
    center.with(|inner| assert_eq!(inner.declines, [DeclineReason::UnsupportedEnvironment]));
}

// ---------------------------------------------------------------- 退出与让出

#[test]
fn shutdown_reports_a_started_job_as_a_fault() {
    let center = Center::new();
    center.with(|inner| inner.jobs.push_back(job(1)));
    let engine = FakeEngine::new(until_cancelled);
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("start", |inner| !inner.starts.is_empty());
    });
    // `drive` 返回时运行器已收尾，结果应当已经送达。
    let results = center.results();
    assert_eq!(results.len(), 1);
    assert_eq!(fault_detail(&results[0]), Stop::Shutdown.as_str());
    assert_eq!(engine.live.load(Ordering::SeqCst), 0);
}

#[test]
fn shutdown_is_prompt_offline_and_returns_late_claims() {
    for slots in [1, 2, 8] {
        let center = Center::new();
        center.with(|inner| inner.poll_ms = 4_000);
        let engine = FakeEngine::new(|_, _| passed());
        let mut asked = Instant::now();
        let settings = Settings { slots, ..quick() };
        drive(&center, &engine, &FakeHost::default(), settings, |_| {
            center.wait("claim", |inner| !inner.claims.is_empty());
            asked = Instant::now();
        });
        // 长轮询还挂着，不应拖住退出。等待领单权的槽位也不能再发请求。
        assert!(
            asked.elapsed() < Duration::from_secs(2),
            "{:?}",
            asked.elapsed()
        );
        center.with(|inner| inner.jobs.push_back(job(1)));
        center.wait("decline", |inner| !inner.declines.is_empty());
        center.with(|inner| {
            assert_eq!(inner.claims.len(), 1);
            assert_eq!(inner.declines, [DeclineReason::ShuttingDown]);
        });
        assert_eq!(engine.executed(), 0);
    }
}

#[test]
fn shutdown_during_claim_returns_the_assignment_before_start() {
    let center = Center::new();
    center.with(|inner| inner.poll_ms = 4_000);
    let engine = FakeEngine::new(|_, _| passed());
    let settings = Settings {
        slots: 8,
        ..quick()
    };
    drive(
        &center,
        &engine,
        &FakeHost::default(),
        settings,
        |shutdown| {
            center.wait("claim", |inner| !inner.claims.is_empty());
            center.with(|inner| {
                shutdown.store(true, Ordering::SeqCst);
                inner.jobs.push_back(job(1));
            });
        },
    );
    center.wait("claim outcome", |inner| {
        !inner.declines.is_empty() || !inner.starts.is_empty()
    });
    center.with(|inner| {
        assert_eq!(inner.claims.len(), 1);
        assert_eq!(inner.declines, [DeclineReason::ShuttingDown]);
        assert!(inner.starts.is_empty());
    });
    assert_eq!(engine.executed(), 0);
}

#[test]
fn an_active_owner_blocks_new_work_but_not_running_work() {
    let center = Center::new();
    let host = FakeHost::default();
    *lock(&host.hold) = Some(Hold::OwnerActive);
    center.with(|inner| {
        inner.jobs.push_back(job(1));
        // 主人在服务端计次之后、答复到达之前回来，也算已开工。
        inner.start_delay = Duration::from_millis(150);
    });
    let release = Arc::new(AtomicBool::new(false));
    let wait = Arc::clone(&release);
    let engine = FakeEngine::new(move |_, control| {
        while !wait.load(Ordering::SeqCst) && !control.cancelled() {
            thread::sleep(Duration::from_millis(5));
        }
        if control.cancelled() {
            return infra_fault(FailureClass::Environment, "stopped");
        }
        passed()
    });
    drive(&center, &engine, &host, quick(), |_| {
        center.wait("heartbeats", |inner| inner.heartbeats.len() >= 2);
        center.with(|inner| assert!(inner.claims.is_empty()));
        *lock(&host.hold) = None;
        center.wait("start", |inner| !inner.starts.is_empty());
        *lock(&host.hold) = Some(Hold::OwnerActive);
        thread::sleep(Duration::from_millis(200));
        release.store(true, Ordering::SeqCst);
        center.wait("submission", |inner| !inner.submissions.is_empty());
    });
    assert_eq!(center.results(), [*passed().result]);
}

#[test]
fn the_owner_returning_during_download_gives_the_job_back() {
    let center = Center::new();
    center.with(|inner| inner.jobs.push_back(job(1)));
    let host = FakeHost::default();
    let mut engine = FakeEngine::new(|_, _| passed());
    let downloading = Arc::new(AtomicBool::new(false));
    let began = Arc::clone(&downloading);
    engine.prepare = Box::new(move |control| {
        began.store(true, Ordering::SeqCst);
        let until = Instant::now() + PATIENCE;
        while !control.cancelled() && Instant::now() < until {
            thread::sleep(Duration::from_millis(5));
        }
        Err(DeclineReason::DependencyUnavailable)
    });
    drive(&center, &engine, &host, quick(), |_| {
        wait_until("download", PATIENCE, || downloading.load(Ordering::SeqCst));
        *lock(&host.hold) = Some(Hold::OwnerActive);
        center.wait("decline", |inner| !inner.declines.is_empty());
    });
    center.with(|inner| {
        assert_eq!(inner.declines, [DeclineReason::HostBusy]);
        assert!(inner.starts.is_empty());
    });
}

#[test]
fn a_low_battery_stops_running_work() {
    let center = Center::new();
    center.with(|inner| inner.jobs.push_back(job(1)));
    let host = FakeHost::default();
    let engine = FakeEngine::new(until_cancelled);
    drive(&center, &engine, &host, quick(), |_| {
        center.wait("start", |inner| !inner.starts.is_empty());
        *lock(&host.hold) = Some(Hold::LowBattery);
        center.wait("submission", |inner| !inner.submissions.is_empty());
    });
    assert_eq!(
        fault_detail(&center.results()[0]),
        Stop::LowBattery.as_str()
    );
}

#[test]
fn no_claims_without_capabilities_or_while_draining() {
    for case in 0..2 {
        let center = Center::new();
        center.with(|inner| {
            inner.jobs.push_back(job(1));
            inner.drain = case == 1;
        });
        let mut engine = FakeEngine::new(|_, _| passed());
        if case == 0 {
            engine.capabilities.clear();
        }
        drive(&center, &engine, &FakeHost::default(), quick(), |_| {
            center.wait("heartbeats", |inner| inner.heartbeats.len() >= 2);
        });
        center.with(|inner| {
            assert!(inner.claims.is_empty(), "case {case}");
            if case == 0 {
                assert_eq!(inner.heartbeats[0].sandbox_slots_free, 0);
            }
        });
    }
}

#[test]
fn a_quarantined_node_backs_off_and_stays_online() {
    let center = Center::new();
    center.with(|inner| {
        inner
            .refuse
            .insert(PATH_CLAIM, EdgeErrorCode::WorkerQuarantined);
    });
    let engine = FakeEngine::new(|_, _| passed());
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("heartbeats", |inner| inner.heartbeats.len() >= 3);
    });
    assert_eq!(engine.executed(), 0);
}

#[test]
fn a_refused_token_keeps_the_worker_waiting_not_exiting() {
    let center = Center::new();
    center.with(|inner| {
        inner
            .refuse
            .insert(PATH_HEARTBEAT, EdgeErrorCode::Unauthorized);
        inner.jobs.push_back(job(1));
    });
    let engine = FakeEngine::new(|_, _| passed());
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        thread::sleep(Duration::from_millis(400));
        center.with(|inner| {
            assert!(inner.claims.is_empty());
            inner.refuse.clear();
        });
        center.wait("submission", |inner| !inner.submissions.is_empty());
    });
}

// ---------------------------------------------------------------- 缓存与持有证明

#[test]
fn cache_deltas_are_numbered_and_repeated_until_acknowledged() {
    let mut cache = CacheReporter::new(7);
    assert_eq!(cache.diff(&HashSet::new()).delta_seq, 0);
    let first = cache.diff(&HashSet::from([1, 2]));
    assert_eq!(
        (first.incarnation, first.delta_seq, first.delta_added.len()),
        (7, 1, 2)
    );
    // 没有确认就原样重发，哪怕缓存又变了。
    assert_eq!(cache.next(None), first);
    cache.acknowledged(false);
    let second = cache.diff(&HashSet::from([2, 3]));
    assert_eq!(second.delta_seq, 2);
    assert_eq!(
        (second.delta_added, second.delta_evicted),
        (vec![3], vec![1])
    );
    cache.acknowledged(false);
    let many: HashSet<u64> = (10..10 + 2 * MAX_DELTA_KEYS as u64).collect();
    let third = cache.diff(&many);
    assert_eq!(
        third.delta_added.len() + third.delta_evicted.len(),
        MAX_DELTA_KEYS
    );
    assert_eq!(third.delta_evicted.len(), 2);
}

#[test]
fn a_requested_baseline_replaces_all_deltas() {
    let dir = tempfile::tempdir().unwrap();
    let store = LocalStore::open(dir.path().join("cas"), 1 << 20).unwrap();
    let key = |data: &[u8]| {
        store.put_bytes(blake3::hash(data), data).unwrap();
        digest_key(blake3::hash(data).as_bytes())
    };
    let mut cache = CacheReporter::new(7);
    let a = key(b"a");
    assert_eq!(cache.next(Some(&store)).delta_added, [a]);
    cache.acknowledged(true);
    let b = key(b"b");
    let report = cache.next(Some(&store));
    assert!(report.delta_seq == 0 && report.delta_added.is_empty());
    let baseline = report.baseline.clone().unwrap();
    assert_eq!((baseline.generation, baseline.covers_seq), (1, 1));
    let wire = base64::engine::general_purpose::STANDARD
        .decode(&baseline.filter_b64)
        .unwrap();
    let filter = BaselineFilter::decode(&wire).unwrap();
    assert!(filter.key_count() == 2 && filter.contains(a) && filter.contains(b));
    // 没有确认就原样重发；确认后接着原来的编号发增量。
    assert_eq!(cache.next(Some(&store)), report);
    cache.acknowledged(false);
    let c = key(b"c");
    let delta = cache.next(Some(&store));
    assert_eq!(
        (delta.delta_seq, delta.delta_added, delta.baseline),
        (2, vec![c], None)
    );
    cache.acknowledged(true);
    assert_eq!(cache.next(Some(&store)).baseline.unwrap().generation, 2);
}

#[test]
fn the_heartbeat_after_a_request_carries_the_baseline() {
    let center = Center::new();
    let engine = FakeEngine::new(|_, _| passed());
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("three heartbeats", |inner| inner.heartbeats.len() >= 3);
    });
    center.with(|inner| {
        let sent: Vec<bool> = inner
            .heartbeats
            .iter()
            .take(3)
            .map(|h| h.cache.baseline.is_some())
            .collect();
        assert_eq!(sent, [false, true, false]);
    });
}

#[test]
fn custody_answers_come_from_the_file_or_admit_its_absence() {
    let dir = tempfile::tempdir().unwrap();
    let store = LocalStore::open(dir.path().join("cas"), 1 << 20).unwrap();
    let data: Vec<u8> = (0..10_000u32).map(|n| (n % 251) as u8).collect();
    let hash = blake3::hash(&data);
    let _held = store.put_bytes(hash, &data).unwrap();
    let ask = |byte_offset, file: String| {
        let challenge = CustodyChallenge {
            file_blake3: file,
            byte_offset,
            nonce: "ab".repeat(32),
        };
        answer_custody(&challenge, Some(&store)).digest
    };
    let digest = |slice: &[u8]| {
        blake3::hash(&[&[0xab; 32][..], slice].concat())
            .to_hex()
            .to_string()
    };
    let known = hash.to_hex().to_string();
    assert_eq!(ask(4096, known.clone()), Some(digest(&data[4096..8192])));
    assert_eq!(ask(8192, known.clone()), Some(digest(&data[8192..])));
    assert_eq!(ask(10_000, known), None);
    assert_eq!(ask(0, "00".repeat(32)), None);
}

fn sample_prewarm_pack(id: &str, root_byte: u8) -> PackRef {
    PackRef {
        pack_id: id.into(),
        bao_root: hex::encode([root_byte; 32]),
        size: 4096,
        r2_url: format!("https://r2.example/{id}.lcas"),
        manifest_url: format!("https://r2.example/{id}.ltoc"),
        manifest_size: 256,
        outboard_url: format!("https://r2.example/{id}.obao"),
        dictionary_url: None,
        p2p_peers: vec![],
    }
}

#[test]
fn idle_worker_prewarms_packs_without_holding_a_job_lease() {
    let dir = tempfile::tempdir().unwrap();
    let status_file = dir.path().join("status.json");
    let center = Center::new();
    center.with(|inner| {
        inner.prewarm_packs = vec![
            sample_prewarm_pack("mathlib-0000", 1),
            sample_prewarm_pack("mathlib-0001", 2),
        ];
    });

    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_ref = Arc::clone(&seen);
    let mut engine = FakeEngine::new(|_, _| passed());
    engine.prewarm = Box::new(move |pack, _cancel| {
        lock(&seen_ref).push(pack.pack_id.clone());
        PrewarmOutcome::Downloaded
    });

    let mut settings = quick();
    settings.status_file = Some(status_file.clone());
    drive(&center, &engine, &FakeHost::default(), settings, |_| {
        let deadline = Instant::now() + PATIENCE;
        while Instant::now() < deadline {
            if lock(&seen).len() == 2 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(lock(&seen).as_slice(), ["mathlib-0000", "mathlib-0001"]);
        // Wait for one more heartbeat to flush updated prewarm counts into status.json.
        let hb_before = center.with(|inner| inner.heartbeats.len());
        center.wait("status refresh after prewarm", |inner| {
            inner.heartbeats.len() > hb_before
        });
    });

    center.with(|inner| {
        assert!(inner.starts.is_empty());
        assert!(inner.declines.is_empty());
    });
    let status: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&status_file).unwrap()).unwrap();
    assert_eq!(status["prewarm_packs_done"], 2);
    assert_eq!(status["prewarm_packs_total"], 2);
}

#[test]
fn incoming_job_cancels_prewarm_promptly_and_resumes_when_idle() {
    let center = Center::new();
    center.with(|inner| {
        inner.prewarm_packs = vec![sample_prewarm_pack("mathlib-0000", 3)];
    });

    let started_prewarm = Arc::new(AtomicBool::new(false));
    let cancelled_once = Arc::new(AtomicBool::new(false));
    let finished_prewarm = Arc::new(AtomicBool::new(false));
    let (s1, c1, f1) = (
        Arc::clone(&started_prewarm),
        Arc::clone(&cancelled_once),
        Arc::clone(&finished_prewarm),
    );
    let mut engine = FakeEngine::new(|_, _| passed());
    engine.prewarm = Box::new(move |_pack, cancel| {
        if !c1.load(Ordering::SeqCst) {
            s1.store(true, Ordering::SeqCst);
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if cancel.load(Ordering::SeqCst) {
                    c1.store(true, Ordering::SeqCst);
                    return PrewarmOutcome::Cancelled;
                }
                thread::sleep(Duration::from_millis(5));
            }
            panic!("prewarm was not cancelled when job arrived");
        }
        f1.store(true, Ordering::SeqCst);
        PrewarmOutcome::Downloaded
    });

    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        let deadline = Instant::now() + PATIENCE;
        while !started_prewarm.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "prewarm never started");
            thread::sleep(Duration::from_millis(10));
        }
        center.with(|inner| inner.jobs.push_back(job(1)));
        center.wait("job submitted", |inner| inner.submissions.len() == 1);
        while !finished_prewarm.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "prewarm never resumed after job");
            thread::sleep(Duration::from_millis(10));
        }
    });
    assert!(cancelled_once.load(Ordering::SeqCst));
    assert!(finished_prewarm.load(Ordering::SeqCst));
}

#[test]
fn prewarm_capacity_exceeded_pauses_without_spinning() {
    let center = Center::new();
    center.with(|inner| {
        inner.prewarm_packs = vec![
            sample_prewarm_pack("mathlib-0000", 4),
            sample_prewarm_pack("mathlib-0001", 5),
        ];
    });
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&calls);
    let mut engine = FakeEngine::new(|_, _| passed());
    engine.prewarm = Box::new(move |_pack, _cancel| {
        calls_ref.fetch_add(1, Ordering::SeqCst);
        PrewarmOutcome::CapacityExceeded
    });

    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        let deadline = Instant::now() + PATIENCE;
        while calls.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
        thread::sleep(Duration::from_millis(150));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    });
}
