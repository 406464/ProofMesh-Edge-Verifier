//! A supervised set of warm processes: start, ping, lend out, kill, restart with back-off.

use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::process::{Fault, LineProcess, Watch};

/// Grace window before confirming a soft high-watermark recycle, giving allocators such as
/// mimalloc (`MIMALLOC_PURGE_DELAY=200`) time to return freed segments to the OS so transient
/// heavy-proof spikes do not trigger unnecessary restarts.
const RECYCLE_PURGE_GRACE: Duration = Duration::from_millis(300);

/// Bounds of one pool. All of them are finite on purpose.
#[derive(Debug, Clone)]
pub struct PoolLimits {
    pub workers: usize,
    /// Callers allowed to wait for a free process. Further ones are turned away at once.
    pub max_waiting: usize,
    pub queue_timeout: Duration,
    /// Covers the load of the whole base environment.
    pub startup_timeout: Duration,
    pub check_timeout: Duration,
    pub ping_interval: Duration,
    pub ping_timeout: Duration,
    /// Per process. Sampled about ten times a second, so short peaks can exceed it.
    pub memory_limit_bytes: u64,
    /// Optional soft RSS ceiling checked AFTER a process finishes serving (or on idle ping).
    /// When strictly above the process's freshly-warmed baseline, exceeding this ceiling after
    /// [`RECYCLE_PURGE_GRACE`] cleanly replaces the worker without recording an error or backoff.
    pub recycle_memory_bytes: Option<u64>,
    /// Optional soft RSS growth ceiling above each worker's freshly-warmed baseline.
    /// Automatically prevents a single giant proof from leaving a resident kernel bloated for
    /// hours, while remaining immune to boot-thrash loops on any base size.
    pub recycle_growth_bytes: Option<u64>,
    pub backoff_min: Duration,
    pub backoff_max: Duration,
}

impl PoolLimits {
    pub(crate) fn validate(&self) -> Result<(), String> {
        let sane = (1..=64).contains(&self.workers)
            && self.max_waiting <= 100_000
            && self.memory_limit_bytes > 0
            && self
                .recycle_memory_bytes
                .is_none_or(|b| b > 0 && b <= self.memory_limit_bytes)
            && self
                .recycle_growth_bytes
                .is_none_or(|b| b > 0 && b <= self.memory_limit_bytes)
            && self.backoff_min > Duration::ZERO
            && self.backoff_min <= self.backoff_max
            && [
                self.queue_timeout,
                self.startup_timeout,
                self.check_timeout,
                self.ping_interval,
                self.ping_timeout,
                self.backoff_max,
            ]
            .iter()
            .all(|limit| *limit > Duration::ZERO && *limit <= Duration::from_secs(24 * 3600));
        if sane {
            Ok(())
        } else {
            Err("pool limits must be positive and bounded".into())
        }
    }

    pub(crate) fn should_soft_recycle(&self, used: u64, baseline: u64) -> bool {
        let over_abs = self
            .recycle_memory_bytes
            .is_some_and(|cap| baseline < cap && used > cap);
        let over_growth = self
            .recycle_growth_bytes
            .is_some_and(|growth| baseline > 0 && used > baseline.saturating_add(growth));
        over_abs || over_growth
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PoolStatus {
    pub idle: usize,
    pub busy: usize,
    /// Starting, or waiting out the back-off after a failure.
    pub down: usize,
    pub waiting: usize,
    /// Processes that became ready, the first start of each worker included.
    pub starts: u64,
    pub last_error: Option<String>,
}

/// What differs between the programs a pool can run.
pub(crate) trait Engine: Send + Sync + 'static {
    /// Runs before every start; checks that the files about to be used are the pinned ones.
    fn prepare(&self, stop: &AtomicBool) -> Result<(), Fault>;
    fn command(&self) -> Command;
    /// Returns once the process has loaded its base and answers.
    fn await_ready(
        &self,
        process: &mut LineProcess,
        timeout: Duration,
        watch: Watch<'_>,
    ) -> Result<(), Fault>;
    fn ping(
        &self,
        process: &mut LineProcess,
        timeout: Duration,
        watch: Watch<'_>,
    ) -> Result<(), Fault>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RunError {
    /// No process became free; nothing was checked.
    Unavailable(String),
    /// The process failed during this request and was replaced.
    Fault(Fault),
}

/// Whether the process may serve another request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Health {
    Good,
    /// It did its work and is replaced as planned.
    Spent,
    Recycle,
}

enum Slot {
    Down,
    Idle(Box<LineProcess>, Instant),
    Busy,
    /// Handed back. The supervisor weighs or kills it, so that the answer need not wait: asking
    /// Windows for the memory of one process takes about 100 ms.
    Returned {
        process: Box<LineProcess>,
        keep: bool,
    },
}

struct State {
    slots: Vec<Slot>,
    waiting: usize,
    starts: u64,
    /// Consecutive failures per slot, for the back-off.
    failures: Vec<u32>,
    last_error: Option<String>,
}

struct Shared<E> {
    engine: E,
    limits: PoolLimits,
    stop: AtomicBool,
    state: Mutex<State>,
    changed: Condvar,
    /// Loading a base takes gigabytes and all cores, so processes start one at a time.
    starting: Mutex<()>,
}

pub(crate) struct WorkerPool<E: Engine> {
    shared: Arc<Shared<E>>,
    supervisors: Vec<JoinHandle<()>>,
}

impl<E: Engine> WorkerPool<E> {
    pub(crate) fn start(engine: E, limits: PoolLimits) -> Result<Self, String> {
        limits.validate()?;
        let workers = limits.workers;
        let shared = Arc::new(Shared {
            engine,
            limits,
            stop: AtomicBool::new(false),
            state: Mutex::new(State {
                slots: (0..workers).map(|_| Slot::Down).collect(),
                waiting: 0,
                starts: 0,
                failures: vec![0; workers],
                last_error: None,
            }),
            changed: Condvar::new(),
            starting: Mutex::new(()),
        });
        let mut pool = Self {
            shared,
            supervisors: Vec::with_capacity(workers),
        };
        for index in 0..workers {
            let shared = Arc::clone(&pool.shared);
            let handle = thread::Builder::new()
                .name(format!("pmev-kernel-{index}"))
                .spawn(move || shared.supervise(index))
                .map_err(|err| format!("cannot start supervisor thread: {err}"))?;
            pool.supervisors.push(handle);
        }
        Ok(pool)
    }

    pub(crate) fn engine(&self) -> &E {
        &self.shared.engine
    }

    pub(crate) fn limits(&self) -> &PoolLimits {
        &self.shared.limits
    }

    pub(crate) fn watch(&self) -> Watch<'_> {
        self.shared.watch()
    }

    /// Lends a warm process to `body`. A fault discards the process; the request is not
    /// repeated, because the request may be what broke it.
    pub(crate) fn run<T>(
        &self,
        body: impl FnOnce(&mut LineProcess, Watch<'_>) -> Result<(T, Health), Fault>,
    ) -> Result<T, RunError> {
        let mut lease = self.shared.acquire()?;
        let Some(process) = lease.process.as_deref_mut() else {
            return Err(RunError::Unavailable("no process".into()));
        };
        match body(process, self.shared.watch()) {
            Ok((value, health)) => {
                // A complete answer stays valid even if the process is then recycled.
                lease.served = true;
                match health {
                    Health::Good => lease.reusable = true,
                    Health::Spent => {}
                    Health::Recycle => lease.error = Some("session was poisoned".into()),
                }
                Ok(value)
            }
            Err(fault) => {
                lease.error = Some(fault.to_string());
                Err(RunError::Fault(fault))
            }
        }
    }

    pub(crate) fn status(&self) -> PoolStatus {
        let state = self.shared.lock();
        let mut status = PoolStatus {
            waiting: state.waiting,
            starts: state.starts,
            last_error: state.last_error.clone(),
            ..PoolStatus::default()
        };
        for slot in &state.slots {
            match slot {
                Slot::Down | Slot::Returned { keep: false, .. } => status.down += 1,
                Slot::Idle(..) => status.idle += 1,
                Slot::Busy | Slot::Returned { keep: true, .. } => status.busy += 1,
            }
        }
        status
    }

    /// True once every worker is warm.
    pub(crate) fn wait_ready(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut state = self.shared.lock();
        loop {
            if !state
                .slots
                .iter()
                .any(|slot| matches!(slot, Slot::Down | Slot::Returned { keep: false, .. }))
            {
                return true;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            state = self.shared.wait(state, left);
        }
    }
}

impl<E: Engine> Drop for WorkerPool<E> {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        // Taken so that no supervisor misses the wake-up between its check and its wait.
        drop(self.shared.lock());
        self.shared.changed.notify_all();
        for handle in self.supervisors.drain(..) {
            let _ = handle.join();
        }
    }
}

/// A lent process. Dropping it without `reusable`, also by unwinding, condemns the process.
struct Lease<'a, E: Engine> {
    shared: &'a Shared<E>,
    index: usize,
    process: Option<Box<LineProcess>>,
    served: bool,
    reusable: bool,
    error: Option<String>,
}

impl<E: Engine> Drop for Lease<'_, E> {
    fn drop(&mut self) {
        let mut state = self.shared.lock();
        if self.served {
            state.failures[self.index] = 0;
        } else {
            state.failures[self.index] = state.failures[self.index].saturating_add(1);
        }
        if let Some(error) = self.error.take() {
            state.last_error = Some(error);
        }
        state.slots[self.index] = match self.process.take() {
            Some(process) => Slot::Returned {
                process,
                keep: self.reusable,
            },
            None => Slot::Down,
        };
        drop(state);
        self.shared.changed.notify_all();
    }
}

impl<E: Engine> Shared<E> {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait<'a>(&self, state: MutexGuard<'a, State>, timeout: Duration) -> MutexGuard<'a, State> {
        self.changed
            .wait_timeout(state, timeout)
            .unwrap_or_else(PoisonError::into_inner)
            .0
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    fn watch(&self) -> Watch<'_> {
        Watch {
            stop: &self.stop,
            memory_limit: self.limits.memory_limit_bytes,
        }
    }

    fn acquire(&self) -> Result<Lease<'_, E>, RunError> {
        let deadline = Instant::now() + self.limits.queue_timeout;
        let mut state = self.lock();
        let mut queued = false;
        let result = loop {
            if self.stopping() {
                break Err("shutting down".to_owned());
            }
            if let Some(lease) = self.take(&mut state) {
                break Ok(lease);
            }
            if !queued {
                if state.waiting >= self.limits.max_waiting {
                    break Err("too many requests are waiting".to_owned());
                }
                state.waiting += 1;
                queued = true;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break Err(match &state.last_error {
                    Some(error) => format!("no process became ready in time: {error}"),
                    None => "no process became ready in time".to_owned(),
                });
            }
            state = self.wait(state, left);
        };
        if queued {
            state.waiting -= 1;
        }
        result.map_err(RunError::Unavailable)
    }

    fn take<'a>(&'a self, state: &mut State) -> Option<Lease<'a, E>> {
        let index = state
            .slots
            .iter()
            .position(|slot| matches!(slot, Slot::Idle(..)))?;
        self.take_at(state, index)
    }

    fn take_at<'a>(&'a self, state: &mut State, index: usize) -> Option<Lease<'a, E>> {
        match std::mem::replace(&mut state.slots[index], Slot::Busy) {
            Slot::Idle(process, _) => Some(Lease {
                shared: self,
                index,
                process: Some(process),
                served: false,
                reusable: false,
                error: None,
            }),
            other => {
                state.slots[index] = other;
                None
            }
        }
    }

    fn supervise(&self, index: usize) {
        while !self.stopping() {
            let failures = {
                let state = self.lock();
                match &state.slots[index] {
                    Slot::Down => state.failures[index],
                    Slot::Busy => {
                        drop(self.wait(state, self.limits.ping_interval));
                        continue;
                    }
                    Slot::Idle(_, since) => {
                        let due = self.limits.ping_interval.saturating_sub(since.elapsed());
                        if !due.is_zero() {
                            drop(self.wait(state, due));
                            continue;
                        }
                        drop(state);
                        self.ping(index);
                        continue;
                    }
                    Slot::Returned { .. } => {
                        drop(state);
                        self.take_back(index);
                        continue;
                    }
                }
            };
            if failures > 0 && !self.back_off(failures) {
                return;
            }
            let started = self.launch();
            let mut state = self.lock();
            match started {
                Ok(process) => {
                    state.starts += 1;
                    state.slots[index] = Slot::Idle(Box::new(process), Instant::now());
                }
                Err(fault) => {
                    state.failures[index] = state.failures[index].saturating_add(1);
                    state.last_error = Some(fault.to_string());
                }
            }
            drop(state);
            self.changed.notify_all();
        }
    }

    /// Makes a returned process available again, or kills it before the slot is freed, so that
    /// two generations never overlap.
    fn take_back(&self, index: usize) {
        let slot = {
            let slot = &mut self.lock().slots[index];
            let meanwhile = match slot {
                Slot::Returned { keep: false, .. } => Slot::Down,
                _ => Slot::Busy,
            };
            std::mem::replace(slot, meanwhile)
        };
        let (next, error) = match slot {
            Slot::Returned {
                mut process,
                keep: true,
            } => match process.sample_memory_within(self.limits.memory_limit_bytes) {
                Ok(used) => {
                    let baseline = process.baseline_memory();
                    if self.limits.should_soft_recycle(used, baseline) {
                        if !self.wait_purge_grace() {
                            drop(process);
                            (Slot::Down, None)
                        } else {
                            match process.sample_memory_within(self.limits.memory_limit_bytes) {
                                Ok(settled)
                                    if self.limits.should_soft_recycle(settled, baseline) =>
                                {
                                    // Graceful high-watermark recycle: drop swollen process before
                                    // opening the slot so generations never overlap; leave
                                    // `last_error` untouched and `failures = 0` (no backoff).
                                    drop(process);
                                    (Slot::Down, None)
                                }
                                Ok(_) => (Slot::Idle(process, Instant::now()), None),
                                Err(fault) => {
                                    drop(process);
                                    (Slot::Down, Some(fault.to_string()))
                                }
                            }
                        }
                    } else {
                        (Slot::Idle(process, Instant::now()), None)
                    }
                }
                Err(fault) => {
                    drop(process);
                    (Slot::Down, Some(fault.to_string()))
                }
            },
            Slot::Returned { process, .. } => {
                drop(process);
                (Slot::Down, None)
            }
            other => (other, None),
        };
        let mut state = self.lock();
        state.slots[index] = next;
        if error.is_some() {
            state.last_error = error;
        }
        drop(state);
        self.changed.notify_all();
    }

    /// Doubles from `backoff_min` up to `backoff_max`. False when the pool is stopping.
    fn back_off(&self, failures: u32) -> bool {
        let factor = 1u32 << (failures - 1).min(20);
        let delay = self
            .limits
            .backoff_min
            .saturating_mul(factor)
            .min(self.limits.backoff_max);
        let deadline = Instant::now() + delay;
        let mut state = self.lock();
        while !self.stopping() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return true;
            }
            state = self.wait(state, left);
        }
        false
    }

    /// Waits [`RECYCLE_PURGE_GRACE`] without blocking shutdown. False when the pool is stopping.
    fn wait_purge_grace(&self) -> bool {
        let deadline = Instant::now() + RECYCLE_PURGE_GRACE;
        let mut state = self.lock();
        while !self.stopping() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return true;
            }
            state = self.wait(state, left);
        }
        false
    }

    fn launch(&self) -> Result<LineProcess, Fault> {
        let _turn = self.starting.lock().unwrap_or_else(PoisonError::into_inner);
        if self.stopping() {
            return Err(Fault::Stopped);
        }
        self.engine.prepare(&self.stop)?;
        let mut process = LineProcess::spawn(self.engine.command())?;
        self.engine
            .await_ready(&mut process, self.limits.startup_timeout, self.watch())?;
        let baseline = process.sample_memory_within(self.limits.memory_limit_bytes)?;
        process.set_baseline_memory(baseline);
        Ok(process)
    }

    fn ping(&self, index: usize) {
        let lease = self.take_at(&mut self.lock(), index);
        let Some(mut lease) = lease else { return };
        let Some(process) = lease.process.as_deref_mut() else {
            return;
        };
        let answer = self
            .engine
            .ping(process, self.limits.ping_timeout, self.watch());
        match answer {
            Ok(()) => {
                lease.served = true;
                lease.reusable = true;
            }
            Err(fault) => lease.error = Some(fault.to_string()),
        }
    }
}
