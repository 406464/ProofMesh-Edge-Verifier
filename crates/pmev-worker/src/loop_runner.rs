//! 主循环：心跳、领单、开工、执行、提交和清理。
//!
//! 每个执行槽一个线程，另有一个心跳线程。每个任务再带两个辅助线程：一个续租，
//! 一个盯着租约期限、退出信号和主人是否回来。任何一处要求停止都会置位同一个取消标志，
//! 沙箱和下载都检查它。
//!
//! 顺序遵守决策 D14：`start` 成功之前只取依赖、续租和拒单；之后不能拒单，
//! 放弃时只能提交 `infra_fault`。

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use pmev_cas::local_store::LocalStore;
use pmev_contract::edge_v2::*;
use pmev_contract::pm_v1::{sanitize_detail, FailureClass};
use pmev_contract::tier::home_sandbox_cap_mb;
use pmev_sandbox::limits::{HostMemory, MIB};

use crate::client::{system_now_ms, Assigned, Backoff, CallError, EdgeClient, EncodedSubmission};
use crate::self_updater::{ActivityGate, TaskGuard};

/// 写一行运行日志。调用处只传类别和标识符，不传令牌、源码或诊断全文。
#[macro_export]
macro_rules! log {
    ($($arg:tt)*) => { eprintln!("pmev-worker: {}", format_args!($($arg)*)) };
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------- 宿主机状态

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hold {
    /// 主人正在使用机器，或机器正忙。
    OwnerActive,
    /// 正在用电池供电，但电量还够跑完手上的任务。
    OnBattery,
    /// 电量不足，正在跑的任务也要停。
    LowBattery,
}

pub trait HostProbe: Sync {
    fn memory(&self) -> Option<HostMemory>;
    /// `own_jobs` 为真时本进程的任务正在占用 CPU，不能把它算成主人在用。
    fn hold(&self, own_jobs: bool) -> Option<Hold>;
    /// `/proc/pressure/memory` 的 `some avg10`，测不到时为零。
    fn memory_pressure(&self) -> f64;
}

// ---------------------------------------------------------------- 任务控制

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// 租约过期，或服务端说它已失效。结果作废。
    LeaseLost,
    /// 服务端不再需要结果。
    Cancelled,
    Shutdown,
    HostBusy,
    LowBattery,
}

impl Stop {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LeaseLost => "lease lost",
            Self::Cancelled => "cancelled by the server",
            Self::Shutdown => "worker is shutting down",
            Self::HostBusy => "owner is using the machine",
            Self::LowBattery => "battery is low",
        }
    }
}

/// 一个任务的共享状态。
#[derive(Debug)]
pub struct JobControl {
    cancel: Arc<AtomicBool>,
    stop: Mutex<Option<Stop>>,
    phase: Mutex<ExecutionPhase>,
    deadline: Mutex<Instant>,
    started: AtomicBool,
    done: AtomicBool,
}

impl JobControl {
    pub fn new(deadline: Instant) -> Self {
        Self {
            cancel: Arc::new(AtomicBool::new(false)),
            stop: Mutex::new(None),
            phase: Mutex::new(ExecutionPhase::FetchingDeps),
            deadline: Mutex::new(deadline),
            started: AtomicBool::new(false),
            done: AtomicBool::new(false),
        }
    }

    /// 交给沙箱和下载器检查。
    pub fn cancel_flag(&self) -> &Arc<AtomicBool> {
        &self.cancel
    }

    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    /// 只记第一个原因。
    pub fn stop(&self, reason: Stop) {
        lock(&self.stop).get_or_insert(reason);
        self.cancel.store(true, Ordering::SeqCst);
    }

    pub fn stop_reason(&self) -> Option<Stop> {
        *lock(&self.stop)
    }

    pub fn set_phase(&self, phase: ExecutionPhase) {
        *lock(&self.phase) = phase;
    }

    fn phase(&self) -> ExecutionPhase {
        *lock(&self.phase)
    }

    fn deadline(&self) -> Instant {
        *lock(&self.deadline)
    }

    fn set_deadline(&self, deadline: Instant) {
        *lock(&self.deadline) = deadline;
    }
}

// ---------------------------------------------------------------- 执行引擎接口

#[derive(Debug, Clone)]
pub struct Submission {
    pub result: EdgeResult,
    /// `result` 所声明的 multipart 附件，按声明顺序。
    pub attachments: Vec<(&'static str, Vec<u8>)>,
}

impl From<EdgeResult> for Submission {
    fn from(result: EdgeResult) -> Self {
        Self {
            result,
            attachments: Vec::new(),
        }
    }
}

pub fn infra_fault(class: FailureClass, detail: &str) -> Submission {
    EdgeResult::InfraFault(InfraFaultReport {
        failure_class: class,
        detail: sanitize_detail(detail),
    })
    .into()
}

pub trait JobEngine: Sync {
    /// 已就绪的工作区。丢弃它就会清理磁盘。
    type Prepared;

    /// 本机现在确实能执行的能力。为空时不领单。
    fn capabilities(&self) -> BTreeSet<String>;
    /// `start` 之前的工作：取依赖、校验、拼装工作区。不得运行沙箱。
    fn prepare(
        &self,
        job: &ClaimAssignment,
        control: &JobControl,
    ) -> Result<Self::Prepared, DeclineReason>;
    /// `start` 之后的工作。
    fn execute(
        &self,
        prepared: Self::Prepared,
        job: &ClaimAssignment,
        control: &JobControl,
    ) -> Submission;
    fn store(&self) -> Option<&LocalStore>;
}

// ---------------------------------------------------------------- 运行器

#[derive(Debug, Clone)]
pub struct Settings {
    pub slots: u16,
    pub claim_wait_secs: u8,
    /// 全部任务合计的内存上限，由配置给出，只会比自动计算的更低。
    pub max_memory_mb: Option<u32>,
    pub renew_interval: Duration,
    pub backoff_base: Duration,
    pub backoff_max: Duration,
    /// 令牌无效或版本过旧时，重试间隔至少这么长。
    pub refused_wait: Duration,
    /// 宿主机忙时多久再看一次。
    pub hold_poll: Duration,
    /// 退出时最多花这么久提交已有结果。
    pub shutdown_submit: Duration,
    pub status_file: Option<PathBuf>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            slots: 1,
            claim_wait_secs: MAX_CLAIM_WAIT_SECS,
            max_memory_mb: None,
            renew_interval: Duration::from_secs(RENEW_INTERVAL_SECS.into()),
            backoff_base: Duration::from_secs(1),
            backoff_max: Duration::from_secs(300),
            refused_wait: Duration::from_secs(300),
            hold_poll: Duration::from_secs(5),
            shutdown_submit: Duration::from_secs(10),
            status_file: None,
        }
    }
}

const TICK: Duration = Duration::from_millis(50);

pub struct Runner<'a, E> {
    client: Arc<EdgeClient>,
    engine: &'a E,
    host: &'a dyn HostProbe,
    gate: Option<ActivityGate>,
    profile: NodeProfile,
    settings: Settings,
    shutdown: &'a AtomicBool,
    on_online: Option<Box<dyn Fn() + Send + Sync + 'a>>,
    /// 升级器要换版时置位，槽位不再领新任务。
    paused: AtomicBool,
    online: AtomicBool,
    draining: AtomicBool,
    running: Mutex<Running>,
}

#[derive(Debug, Default)]
struct Running {
    jobs: u16,
    memory_mb: u32,
}

/// 任务占用的槽位和内存额度，丢弃时归还。
struct Slot<'a> {
    running: &'a Mutex<Running>,
    memory_mb: u32,
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut running = lock(self.running);
        running.jobs -= 1;
        running.memory_mb -= self.memory_mb;
    }
}

/// 作用域内的辅助线程靠它退出，发生 panic 时也会置位。
struct Done<'a>(&'a AtomicBool);

impl Drop for Done<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl<'a, E: JobEngine> Runner<'a, E> {
    pub fn new(
        client: Arc<EdgeClient>,
        engine: &'a E,
        host: &'a dyn HostProbe,
        profile: NodeProfile,
        settings: Settings,
        shutdown: &'a AtomicBool,
    ) -> Self {
        Self {
            client,
            engine,
            host,
            gate: None,
            profile,
            settings,
            shutdown,
            on_online: None,
            paused: AtomicBool::new(false),
            online: AtomicBool::new(false),
            draining: AtomicBool::new(false),
            running: Mutex::default(),
        }
    }

    pub fn with_gate(mut self, gate: ActivityGate) -> Self {
        self.gate = Some(gate);
        self
    }

    /// 首次心跳成功后调用一次，用来确认新版本可用。
    pub fn with_on_online(mut self, call: impl Fn() + Send + Sync + 'a) -> Self {
        self.on_online = Some(Box::new(call));
        self
    }

    pub fn pause_claims(&self, paused: bool) {
        self.paused.store(paused, Ordering::SeqCst);
    }

    /// 一直运行到 `shutdown` 置位，返回前所有任务都已停止并清理。
    pub fn run(&self) {
        thread::scope(|scope| {
            scope.spawn(|| self.heartbeat_loop());
            for _ in 0..self.settings.slots {
                scope.spawn(|| self.slot_loop());
            }
        });
    }

    fn stopping(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    fn backoff(&self) -> Backoff {
        Backoff::new(self.settings.backoff_base, self.settings.backoff_max)
    }

    /// 可被退出信号打断的等待。
    fn pause(&self, wait: Duration) {
        let until = Instant::now() + wait;
        while !self.stopping() {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            thread::sleep(left.min(TICK));
        }
    }

    /// 服务端明确拒绝本节点时等久一些，但不退出：退出会耗尽新版本的试启动次数。
    fn wait_after(&self, error: &CallError, backoff: &mut Backoff) -> Duration {
        let wait = backoff.after(error);
        if error.is_transient() {
            wait
        } else {
            wait.max(self.settings.refused_wait)
        }
    }

    // ------------------------------------------------------------ 心跳

    fn heartbeat_loop(&self) {
        let mut cache = CacheReporter::new(system_now_ms());
        let mut backoff = self.backoff();
        let mut send_profile = true;
        let mut custody: Option<CustodyResponse> = None;
        let mut answered_early = false;
        let mut confirmed = false;
        while !self.stopping() {
            let request = HeartbeatRequest {
                protocol_version: EDGE_PROTOCOL_VERSION,
                worker_id: self.client.worker_id().to_owned(),
                free_ram_mb: self.free_memory_mb(),
                sandbox_slots_free: self.free_slots(),
                // P2P 尚未接入：如实上报不提供上传。
                p2p: P2pStatus {
                    iroh_node_id: None,
                    nat_type: NatType::Symmetric,
                    uplink_kbps: 0,
                    upload_limit_kbps: 0,
                },
                cache: cache.next(self.engine.store()),
                profile: send_profile.then(|| self.profile.clone()),
                custody_response: custody.clone(),
            };
            let wait = match self.client.heartbeat(&request) {
                Ok(reply) => {
                    backoff.reset();
                    cache.acknowledged();
                    send_profile = reply.need_profile;
                    self.draining.store(reply.drain, Ordering::SeqCst);
                    if !self.online.swap(true, Ordering::SeqCst) {
                        log!("online as {}", self.client.worker_id());
                    }
                    if !confirmed {
                        confirmed = true;
                        if let Some(call) = &self.on_online {
                            call();
                        }
                    }
                    self.write_status(&reply);
                    custody = reply
                        .custody_challenge
                        .map(|challenge| answer_custody(&challenge, self.engine.store()));
                    // 质询有时限，尽快答复；但不连续提前，否则一答一问会变成空转。
                    if custody.is_some() && !answered_early {
                        answered_early = true;
                        TICK
                    } else {
                        answered_early = false;
                        Duration::from_secs(reply.next_heartbeat_secs.into())
                    }
                }
                Err(error) => {
                    let wait = self.wait_after(&error, &mut backoff);
                    if self.online.swap(false, Ordering::SeqCst) || !error.is_transient() {
                        log!("heartbeat failed: {error}; retrying in {}s", wait.as_secs());
                    }
                    wait
                }
            };
            self.pause(wait);
        }
    }

    fn free_memory_mb(&self) -> u32 {
        self.host
            .memory()
            .map_or(0, |memory| to_mb(memory.available_bytes))
    }

    fn free_slots(&self) -> u16 {
        if self.engine.capabilities().is_empty() || self.paused.load(Ordering::SeqCst) {
            return 0;
        }
        self.settings
            .slots
            .saturating_sub(lock(&self.running).jobs)
    }

    /// 供 `status` 子命令读取。写失败不影响运行。
    fn write_status(&self, reply: &HeartbeatResponse) {
        let Some(path) = &self.settings.status_file else {
            return;
        };
        let usage = self.engine.store().map(LocalStore::usage);
        let status = serde_json::json!({
            "worker_id": self.client.worker_id(),
            "updated_at_ms": system_now_ms(),
            "draining": reply.drain,
            "running_jobs": lock(&self.running).jobs,
            "slots": self.settings.slots,
            "capabilities": self.engine.capabilities(),
            "cache_used_bytes": usage.map(|usage| usage.used),
            "cache_capacity_bytes": usage.map(|usage| usage.capacity),
        });
        let staged = path.with_extension("tmp");
        let _ = fs::write(&staged, status.to_string()).and_then(|()| fs::rename(&staged, path));
    }

    // ------------------------------------------------------------ 领单

    /// 此刻是否适合领新任务。
    fn may_claim(&self) -> bool {
        self.online.load(Ordering::SeqCst)
            && !self.paused.load(Ordering::SeqCst)
            && !self.draining.load(Ordering::SeqCst)
            && self.host_hold().is_none()
    }

    fn host_hold(&self) -> Option<Hold> {
        let own_jobs = lock(&self.running).jobs > 0;
        self.host.hold(own_jobs)
    }

    fn slot_loop(&self) {
        let mut backoff = self.backoff();
        while !self.stopping() {
            let capabilities = self.engine.capabilities();
            if capabilities.is_empty() || !self.may_claim() {
                self.pause(self.settings.hold_poll);
                continue;
            }
            // 换版与任务互斥：先占住守卫再领单。
            let guard = match self.gate.as_ref().map(ActivityGate::begin_task) {
                None => None,
                Some(Ok(Some(guard))) => Some(guard),
                Some(Ok(None)) => {
                    self.pause(self.settings.hold_poll);
                    continue;
                }
                Some(Err(error)) => {
                    log!("cannot take the activity lock: {error}");
                    self.pause(backoff.next());
                    continue;
                }
            };
            let request = ClaimRequest {
                protocol_version: EDGE_PROTOCOL_VERSION,
                worker_id: self.client.worker_id().to_owned(),
                wait_secs: self.settings.claim_wait_secs,
                memory_tier: self.profile.memory_tier,
                free_ram_mb: self.free_memory_mb(),
                capabilities,
            };
            let (claimed, guard) = match self.claim(request, guard) {
                Some(answer) => answer,
                None => return,
            };
            match claimed {
                Ok(None) => backoff.reset(),
                Ok(Some(assigned)) => {
                    let kept = self.run_job(assigned);
                    drop(guard);
                    if kept {
                        backoff.reset();
                    } else {
                        // 拒单后立刻再领，多半还是同一个做不了的任务。
                        self.pause(backoff.next());
                    }
                }
                Err(error) => {
                    drop(guard);
                    let wait = self.wait_after(&error, &mut backoff);
                    log!("claim failed: {error}; retrying in {}s", wait.as_secs());
                    self.pause(wait);
                }
            }
        }
    }

    /// 长轮询放在独立线程里，收到退出信号时不必等它结束。
    /// 返回 `None` 表示正在退出；此后若仍领到任务，由该线程负责退回。
    #[allow(clippy::type_complexity)]
    fn claim(
        &self,
        request: ClaimRequest,
        guard: Option<TaskGuard>,
    ) -> Option<(Result<Option<Assigned>, CallError>, Option<TaskGuard>)> {
        let (sender, receiver) = mpsc::sync_channel(0);
        let client = Arc::clone(&self.client);
        thread::spawn(move || {
            let claimed = client.claim(&request);
            if let Err(mpsc::SendError((Ok(Some(assigned)), _guard))) = sender.send((claimed, guard))
            {
                let lease = assigned.assignment.lease.lease_ref();
                let _ = client.decline(&lease, DeclineReason::ShuttingDown);
            }
        });
        loop {
            match receiver.recv_timeout(TICK) {
                Ok(answer) => return Some(answer),
                Err(mpsc::RecvTimeoutError::Timeout) if !self.stopping() => {}
                Err(mpsc::RecvTimeoutError::Timeout) => return None,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let error = CallError::Protocol("claim thread failed".into());
                    return Some((Err(error), None));
                }
            }
        }
    }

    /// 按任务要求的上限预留内存。给不出时拒绝，不会悄悄降低上限再跑：
    /// 那样触顶会被误当成任务需要更大的机器。
    fn reserve(&self, memory_mb: u32) -> Option<Slot<'_>> {
        let host = self.host.memory()?;
        let mut running = lock(&self.running);
        let total = to_mb(host.total_bytes);
        // 已预留但尚未用掉的部分仍显示为空闲，所以先扣除。
        let free = to_mb(host.available_bytes).saturating_sub(running.memory_mb);
        let after = running.memory_mb.checked_add(memory_mb)?;
        let fits = memory_mb <= home_sandbox_cap_mb(total, free)
            && after <= total / 2
            && self.settings.max_memory_mb.is_none_or(|max| after <= max);
        if !fits {
            return None;
        }
        running.memory_mb = after;
        running.jobs += 1;
        Some(Slot {
            running: &self.running,
            memory_mb,
        })
    }

    // ------------------------------------------------------------ 任务

    /// 返回 `false` 表示拒了单或没能开工。
    fn run_job(&self, assigned: Assigned) -> bool {
        let Assigned {
            assignment,
            deadline,
        } = assigned;
        let lease = assignment.lease.lease_ref();
        log!(
            "claimed {} ({}, attempt {})",
            lease.lease_id,
            assignment.execution_spec.capability,
            lease.attempt
        );
        let control = JobControl::new(deadline);
        thread::scope(|scope| {
            let _done = Done(&control.done);
            scope.spawn(|| self.watch(&control));
            scope.spawn(|| self.renew_loop(&lease, &control));
            self.drive(&assignment, &lease, &control)
        })
    }

    fn drive(&self, job: &ClaimAssignment, lease: &LeaseRef, control: &JobControl) -> bool {
        let began = Instant::now();
        let prepared = self.prepare(job, control);
        let (prepared, _slot) = match prepared {
            Ok(ready) => ready,
            Err(reason) => {
                self.give_back(lease, control, reason);
                return false;
            }
        };
        if !self.start(lease, control) {
            // 先清理工作区再答复服务端。
            drop(prepared);
            self.give_back(lease, control, DeclineReason::DependencyUnavailable);
            return false;
        }
        let submission = catch_unwind(AssertUnwindSafe(|| {
            self.engine.execute(prepared, job, control)
        }))
        .unwrap_or_else(|_| infra_fault(FailureClass::Environment, "internal worker error"));
        if let Some(stop @ (Stop::LeaseLost | Stop::Cancelled)) = control.stop_reason() {
            log!("{}: {}; result discarded", lease.lease_id, stop.as_str());
            return true;
        }
        // 引擎不能替草稿声称正式通过，反之亦然。
        let submission = if submission
            .result
            .fits_capability(&job.execution_spec.capability)
        {
            submission
        } else {
            infra_fault(FailureClass::Environment, "result does not fit the capability")
        };
        self.submit(lease, control, began, submission);
        true
    }

    fn prepare(
        &self,
        job: &ClaimAssignment,
        control: &JobControl,
    ) -> Result<(E::Prepared, Slot<'_>), DeclineReason> {
        if !self
            .engine
            .capabilities()
            .contains(&job.execution_spec.capability)
        {
            return Err(DeclineReason::UnsupportedEnvironment);
        }
        let slot = self
            .reserve(job.execution_spec.memory_cap_mb)
            .ok_or(DeclineReason::InsufficientMemory)?;
        let prepared = catch_unwind(AssertUnwindSafe(|| self.engine.prepare(job, control)))
            .unwrap_or(Err(DeclineReason::DependencyUnavailable))?;
        // 下载可能花了很久，开工前再看一眼主人是否回来了。
        if self.host_hold_before_start() {
            control.stop(Stop::HostBusy);
        }
        if control.cancelled() {
            return Err(DeclineReason::HostBusy);
        }
        Ok((prepared, slot))
    }

    fn host_hold_before_start(&self) -> bool {
        // 自己已占着一个槽位，但还没有运行编译；只有别的任务才算自己的负载。
        let other_jobs = lock(&self.running).jobs > 1;
        self.host.hold(other_jobs).is_some()
    }

    /// 得到服务端许可才返回 `true`。响应丢失时重发，服务端只计一次。
    fn start(&self, lease: &LeaseRef, control: &JobControl) -> bool {
        let mut backoff = self.backoff();
        while !control.cancelled() {
            match self.client.start(lease) {
                Ok(deadline) => {
                    control.set_deadline(deadline);
                    control.started.store(true, Ordering::SeqCst);
                    // 即使停止信号同时到达，也已经计次，按已开工处理。
                    return true;
                }
                Err(error) if error.is_transient() => {
                    let until = Instant::now() + backoff.after(&error);
                    while Instant::now() < until && !control.cancelled() {
                        thread::sleep(TICK);
                    }
                }
                Err(CallError::Edge(EdgeErrorCode::StaleLease)) => control.stop(Stop::LeaseLost),
                Err(error) => {
                    log!("{}: start refused: {error}", lease.lease_id);
                    return false;
                }
            }
        }
        false
    }

    /// 开工前放弃任务。
    fn give_back(&self, lease: &LeaseRef, control: &JobControl, reason: DeclineReason) {
        let reason = match control.stop_reason() {
            Some(stop @ (Stop::LeaseLost | Stop::Cancelled)) => {
                log!("{}: {}", lease.lease_id, stop.as_str());
                return;
            }
            Some(Stop::Shutdown) => DeclineReason::ShuttingDown,
            Some(Stop::HostBusy | Stop::LowBattery) => DeclineReason::HostBusy,
            None => reason,
        };
        log!("{}: declining: {reason:?}", lease.lease_id);
        let mut backoff = self.backoff();
        for _ in 0..3 {
            match self.client.decline(lease, reason) {
                Err(error) if error.is_transient() && Instant::now() < control.deadline() => {
                    thread::sleep(backoff.next().min(Duration::from_secs(2)));
                }
                // `start` 其实成功了，只是响应丢失；此时只能如实报故障。
                Err(CallError::Edge(EdgeErrorCode::AlreadyStarted)) => {
                    let fault = infra_fault(
                        FailureClass::Environment,
                        "the node gave up before running the job",
                    );
                    self.submit(lease, control, Instant::now(), fault);
                    return;
                }
                _ => return,
            }
        }
    }

    /// 提交结果。响应丢失时原样重发，直到成功、被拒绝或租约到期。
    fn submit(
        &self,
        lease: &LeaseRef,
        control: &JobControl,
        began: Instant,
        submission: Submission,
    ) {
        let meta = SubmitResultRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.client.worker_id().to_owned(),
            lease: lease.clone(),
            elapsed_ms: u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX),
            result: submission.result,
        };
        let encoded = match EncodedSubmission::new(&meta, &submission.attachments) {
            Ok(encoded) => encoded,
            Err(error) => {
                log!("{}: cannot encode the result: {error}", lease.lease_id);
                return;
            }
        };
        let mut backoff = self.backoff();
        let mut give_up: Option<Instant> = None;
        loop {
            match self.client.submit(&encoded) {
                Ok(reply) => {
                    log!("{}: submitted: {:?}", lease.lease_id, reply.disposition);
                    return;
                }
                Err(error) if error.is_transient() => {
                    let wait = backoff.after(&error);
                    log!("{}: submit failed: {error}", lease.lease_id);
                    let until = Instant::now() + wait;
                    loop {
                        if self.stopping() && give_up.is_none() {
                            give_up = Some(Instant::now() + self.settings.shutdown_submit);
                        }
                        let now = Instant::now();
                        if now >= control.deadline() || give_up.is_some_and(|end| now >= end) {
                            log!("{}: gave up submitting", lease.lease_id);
                            return;
                        }
                        if now >= until {
                            break;
                        }
                        thread::sleep(TICK);
                    }
                }
                Err(error) => {
                    log!("{}: result refused: {error}", lease.lease_id);
                    return;
                }
            }
        }
    }

    /// 不做网络请求，所以断网时也能准时停下。
    fn watch(&self, control: &JobControl) {
        let mut next_host_check = Instant::now() + self.settings.hold_poll;
        while !control.done.load(Ordering::SeqCst) {
            if Instant::now() >= control.deadline() {
                control.stop(Stop::LeaseLost);
            }
            if self.stopping() {
                control.stop(Stop::Shutdown);
            }
            if Instant::now() >= next_host_check {
                next_host_check = Instant::now() + self.settings.hold_poll;
                let started = control.started.load(Ordering::SeqCst);
                match self.host.hold(true) {
                    Some(Hold::LowBattery) => control.stop(Stop::LowBattery),
                    // 已开工的任务受内存上限约束且优先级低，让它跑完，免得白费一次尝试。
                    Some(_) if !started => control.stop(Stop::HostBusy),
                    _ => {}
                }
            }
            thread::sleep(TICK);
        }
    }

    fn renew_loop(&self, lease: &LeaseRef, control: &JobControl) {
        let mut backoff = self.backoff();
        let mut last = Instant::now();
        let mut retry_at: Option<Instant> = None;
        while !control.done.load(Ordering::SeqCst) {
            let now = Instant::now();
            // 租约比默认间隔短时，剩余时间过三分之一就续。
            let left = control.deadline().saturating_duration_since(last);
            let due = retry_at.unwrap_or(last + self.settings.renew_interval.min(left / 3));
            if now < due || now >= control.deadline() {
                thread::sleep(TICK);
                continue;
            }
            match self
                .client
                .renew(lease, control.phase(), self.host.memory_pressure())
            {
                Ok(renewed) => {
                    backoff.reset();
                    retry_at = None;
                    last = Instant::now();
                    control.set_deadline(renewed.deadline);
                    if renewed.cancel {
                        control.stop(Stop::Cancelled);
                        return;
                    }
                }
                Err(error) if error.is_transient() => {
                    let wait = backoff.after(&error).min(Duration::from_secs(10));
                    retry_at = Some(Instant::now() + wait);
                }
                Err(error) => {
                    // 提交成功后租约随即失效，此时的拒绝不必记录。
                    if !control.done.load(Ordering::SeqCst) {
                        control.stop(Stop::LeaseLost);
                        log!("{}: renew refused: {error}", lease.lease_id);
                    }
                    return;
                }
            }
        }
    }
}

fn to_mb(bytes: u64) -> u32 {
    u32::try_from(bytes / MIB).unwrap_or(u32::MAX)
}

// ---------------------------------------------------------------- 缓存上报

/// 产生连续编号的缓存增量。未获确认的一条会原样重发，服务端按编号去重。
struct CacheReporter {
    incarnation: u64,
    seq: u64,
    reported: HashSet<u64>,
    pending: Option<CacheReport>,
}

impl CacheReporter {
    fn new(incarnation: u64) -> Self {
        Self {
            incarnation,
            seq: 0,
            reported: HashSet::new(),
            pending: None,
        }
    }

    fn next(&mut self, store: Option<&LocalStore>) -> CacheReport {
        if let Some(pending) = &self.pending {
            return pending.clone();
        }
        let held: HashSet<u64> = store
            .map(LocalStore::hashes)
            .unwrap_or_default()
            .iter()
            .filter_map(|hash| module_key64(hash.to_hex().as_str()))
            .collect();
        self.diff(&held)
    }

    fn diff(&mut self, held: &HashSet<u64>) -> CacheReport {
        // 先报淘汰：误称持有比漏报更糟。
        let evicted: Vec<u64> = self
            .reported
            .difference(held)
            .copied()
            .take(MAX_DELTA_KEYS)
            .collect();
        let added: Vec<u64> = held
            .difference(&self.reported)
            .copied()
            .take(MAX_DELTA_KEYS - evicted.len())
            .collect();
        if evicted.is_empty() && added.is_empty() {
            return CacheReport {
                incarnation: self.incarnation,
                ..CacheReport::default()
            };
        }
        self.seq += 1;
        for key in &evicted {
            self.reported.remove(key);
        }
        self.reported.extend(&added);
        let report = CacheReport {
            incarnation: self.incarnation,
            delta_seq: self.seq,
            delta_added: added,
            delta_evicted: evicted,
            baseline: None,
        };
        self.pending = Some(report.clone());
        report
    }

    fn acknowledged(&mut self) {
        self.pending = None;
    }
}

/// `BLAKE3(nonce || 文件片段)`。文件不在、读不到或偏移越界都答“没有”，不编造。
fn answer_custody(challenge: &CustodyChallenge, store: Option<&LocalStore>) -> CustodyResponse {
    let digest = || -> Option<String> {
        let hash = pmev_cas::Hash::from_hex(&challenge.file_blake3).ok()?;
        let nonce = hex::decode(&challenge.nonce).ok()?;
        let object = store?.get(&hash)?;
        if challenge.byte_offset >= object.len() {
            return None;
        }
        let mut file = object.open().ok()?;
        file.seek(SeekFrom::Start(challenge.byte_offset)).ok()?;
        let mut slice = Vec::new();
        file.take(CUSTODY_SLICE_BYTES).read_to_end(&mut slice).ok()?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(&nonce).update(&slice);
        Some(hasher.finalize().to_hex().to_string())
    };
    CustodyResponse {
        nonce: challenge.nonce.clone(),
        digest: digest(),
    }
}

#[cfg(test)]
pub(crate) mod tests;
