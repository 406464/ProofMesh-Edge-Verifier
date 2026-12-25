//! 用本地假中心驱动运行器。

use super::*;
use crate::config::Token;
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use pmev_contract::tier::MemoryTier;
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::AtomicUsize;
use std::time::SystemTime;

pub(crate) const TOKEN: &str = "pmt_loop_test_token";
pub(crate) const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
const PATIENCE: Duration = Duration::from_secs(20);

// ---------------------------------------------------------------- 假中心

#[derive(Default)]
pub(crate) struct Inner {
    pub jobs: VecDeque<ClaimAssignment>,
    pub heartbeats: Vec<HeartbeatRequest>,
    pub claims: Vec<ClaimRequest>,
    pub starts: Vec<LeaseRef>,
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
    pub lease_ms: u64,
    pub poll_ms: u64,
    started: HashSet<String>,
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
        wait_until(what, PATIENCE, || self.with(|inner| ready(inner)));
    }

    pub fn client(&self) -> Arc<EdgeClient> {
        Arc::new(EdgeClient::new(&self.url, &Token::parse(TOKEN).unwrap()).unwrap())
    }

    fn results(&self) -> Vec<EdgeResult> {
        self.with(|inner| inner.submissions.iter().map(|(_, meta)| meta.result.clone()).collect())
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
    let header = |name: &str| {
        text.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim().to_owned())
        })
    };
    let length: usize = header("content-length")?.parse().ok()?;
    let mut body = bytes.split_off(head);
    while body.len() < length {
        match stream.read(&mut chunk).ok()? {
            0 => return None,
            n => body.extend_from_slice(&chunk[..n]),
        }
    }
    let path = text.split(' ').nth(1)?.to_owned();
    Some((path, header("authorization")?, body))
}

fn serve(mut stream: TcpStream, inner: &Mutex<Inner>) {
    // Windows 上接受的连接会继承监听套接字的非阻塞模式。
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    let Some((path, authorization, body)) = read_request(&mut stream) else {
        return;
    };
    if lock(inner).offline {
        lock(inner).refused_connections += 1;
        return;
    }
    assert_eq!(authorization, format!("Bearer {TOKEN}"));
    let (status, reply) = match answer(&path, &body, inner) {
        Ok(Some(reply)) => (200, reply),
        Ok(None) => (204, Vec::new()),
        Err(code) => {
            let status = match code {
                EdgeErrorCode::Unauthorized => 401,
                EdgeErrorCode::ServerBusy => 503,
                _ => 409,
            };
            (status, serde_json::to_vec(&EdgeErrorBody { error: code }).unwrap())
        }
    };
    if let Some(left) = lock(inner).lost_replies.get_mut(path.as_str()) {
        if *left > 0 {
            *left -= 1;
            return;
        }
    }
    let head = format!(
        "HTTP/1.1 {status} X\r\nDate: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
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
            state.heartbeats.push(HeartbeatRequest::decode(body).unwrap());
            HeartbeatResponse {
                protocol_version: EDGE_PROTOCOL_VERSION,
                drain: state.drain,
                next_heartbeat_secs: 1,
                need_profile: false,
                need_baseline: false,
                custody_challenge: state.custody.take(),
                prewarm_packs: Vec::new(),
            }
            .encode()
        }
        PATH_CLAIM => {
            state.claims.push(ClaimRequest::decode(body).unwrap());
            let until = Instant::now() + Duration::from_millis(state.poll_ms);
            loop {
                if let Some(mut job) = state.jobs.pop_front() {
                    job.lease.expires_at_ms = system_now_ms() + state.lease_ms;
                    break job.encode();
                }
                drop(state);
                if Instant::now() >= until {
                    return Ok(None);
                }
                thread::sleep(Duration::from_millis(5));
                state = lock(inner);
            }
        }
        PATH_START => {
            let lease = StartRequest::decode(body).unwrap().lease;
            state.started.insert(lease.lease_id.clone());
            state.starts.push(lease);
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

struct FakeEngine {
    prepare: Box<Prepare>,
    execute: Box<Execute>,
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

#[derive(Default)]
pub(crate) struct FakeHost {
    pub hold: Mutex<Option<Hold>>,
}

impl HostProbe for FakeHost {
    fn memory(&self) -> Option<HostMemory> {
        Some(HostMemory {
            total_bytes: 32_768 * MIB,
            available_bytes: 20_000 * MIB,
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
    let runner = Runner::new(center.client(), engine, host, profile(), settings, &shutdown);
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
    assert_eq!(center.results(), [passed().result]);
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
    });
}

#[test]
fn slots_run_in_parallel_within_the_memory_budget() {
    let center = Center::new();
    center.with(|inner| {
        for number in 1..=3 {
            let mut job = job(number);
            // 空闲 20000 MiB 的六成是 12000，两个 7000 放不下。
            job.execution_spec.memory_cap_mb = if number == 3 { 7_000 } else { 3_000 };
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
        center.wait("two starts and a refusal", |inner| {
            inner.starts.len() == 2 && !inner.declines.is_empty()
        });
    });
    center.with(|inner| assert_eq!(inner.declines, [DeclineReason::InsufficientMemory]));
    assert_eq!(engine.executed(), 2);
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
        assert!(inner.submissions.windows(2).all(|pair| pair[0].0 == pair[1].0));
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
        let expected = if stale { Stop::LeaseLost } else { Stop::Cancelled };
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
        center.wait("another claim", |inner| inner.jobs.is_empty() && inner.claims.len() >= 3);
    });
    assert_eq!(engine.executed(), 0);
    assert_eq!(engine.live.load(Ordering::SeqCst), 0);
    center.with(|inner| assert!(inner.submissions.is_empty() && inner.declines.is_empty()));
}

// ---------------------------------------------------------------- 升档与拒单

#[test]
fn running_out_of_memory_is_reported_for_escalation() {
    let oom = || OomReport {
        trigger: OomTrigger::MemoryMax,
        peak_rss_mb: 1024,
        peak_zram_mb: 0,
        samples: vec![MemorySample { at_ms: 1, rss_mb: 1024 }],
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
        // 中心换新租约再派，计次不变；先派一个本机给不出内存的档位。
        center.with(|inner| {
            for (epoch, memory_cap_mb) in [(2, 16_000), (3, 2_048)] {
                let mut next = job(epoch);
                next.lease.request_id = job(1).lease.request_id;
                next.lease.epoch = epoch;
                next.execution_spec.memory_cap_mb = memory_cap_mb;
                inner.jobs.push_back(next);
            }
        });
        center.wait("second result", |inner| inner.submissions.len() == 2);
    });
    assert_eq!(
        center.results(),
        [EdgeResult::OomExceededTier(oom()), passed().result]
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
        assert!(!job.lease.request_id.ends_with('1'), "expected panic of this test");
        passed()
    });
    engine.capabilities.insert("lean4:l1".into());
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("two results", |inner| inner.submissions.len() == 2);
    });
    let results = center.results();
    assert_eq!(fault_detail(&results[0]), "internal worker error");
    assert_eq!(fault_detail(&results[1]), "result does not fit the capability");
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
    let center = Center::new();
    center.with(|inner| inner.poll_ms = 4_000);
    let engine = FakeEngine::new(|_, _| passed());
    let mut asked = Instant::now();
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("claim", |inner| !inner.claims.is_empty());
        asked = Instant::now();
    });
    // 长轮询还挂着，不应拖住退出。
    assert!(asked.elapsed() < Duration::from_secs(2), "{:?}", asked.elapsed());
    center.with(|inner| inner.jobs.push_back(job(1)));
    center.wait("decline", |inner| !inner.declines.is_empty());
    center.with(|inner| assert_eq!(inner.declines, [DeclineReason::ShuttingDown]));
    assert_eq!(engine.executed(), 0);
}

#[test]
fn an_active_owner_blocks_new_work_but_not_running_work() {
    let center = Center::new();
    let host = FakeHost::default();
    *lock(&host.hold) = Some(Hold::OwnerActive);
    center.with(|inner| inner.jobs.push_back(job(1)));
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
    assert_eq!(center.results(), [passed().result]);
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
    assert_eq!(fault_detail(&center.results()[0]), Stop::LowBattery.as_str());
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
        inner.refuse.insert(PATH_CLAIM, EdgeErrorCode::WorkerQuarantined);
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
        inner.refuse.insert(PATH_HEARTBEAT, EdgeErrorCode::Unauthorized);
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
    assert_eq!((first.incarnation, first.delta_seq, first.delta_added.len()), (7, 1, 2));
    // 没有确认就原样重发，哪怕缓存又变了。
    assert_eq!(cache.next(None), first);
    cache.acknowledged();
    let second = cache.diff(&HashSet::from([2, 3]));
    assert_eq!(second.delta_seq, 2);
    assert_eq!((second.delta_added, second.delta_evicted), (vec![3], vec![1]));
    cache.acknowledged();
    let many: HashSet<u64> = (10..10 + 2 * MAX_DELTA_KEYS as u64).collect();
    let third = cache.diff(&many);
    assert_eq!(third.delta_added.len() + third.delta_evicted.len(), MAX_DELTA_KEYS);
    assert_eq!(third.delta_evicted.len(), 2);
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
        blake3::hash(&[&[0xab; 32][..], slice].concat()).to_hex().to_string()
    };
    let known = hash.to_hex().to_string();
    assert_eq!(ask(4096, known.clone()), Some(digest(&data[4096..8192])));
    assert_eq!(ask(8192, known.clone()), Some(digest(&data[8192..])));
    assert_eq!(ask(10_000, known), None);
    assert_eq!(ask(0, "00".repeat(32)), None);
}
