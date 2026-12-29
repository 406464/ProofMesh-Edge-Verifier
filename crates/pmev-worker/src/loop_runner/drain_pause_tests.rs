//! 真正阻塞领单、准备或执行，等运行器收到暂停指令后再放行。
use super::tests::{job, profile, quick, wait_until, Center, FakeHost, TOOLCHAIN};
use super::*;
use pmev_contract::pm_v1::DRAFT_CAPABILITY;

const WAIT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Debug)]
enum Block {
    Claim,
    Prepare,
    Execute,
}

struct Engine {
    block: Block,
    release: AtomicBool,
    prepares: AtomicUsize,
    executions: AtomicUsize,
}

impl Engine {
    fn new(block: Block) -> Self {
        Self {
            block,
            release: AtomicBool::new(false),
            prepares: AtomicUsize::new(0),
            executions: AtomicUsize::new(0),
        }
    }

    fn wait(&self, phase: Block, control: &JobControl) {
        if self.block == phase {
            wait_until("release or cancellation", WAIT, || {
                self.release.load(Ordering::SeqCst) || control.cancelled()
            });
        }
    }
}

impl JobEngine for Engine {
    type Prepared = ();

    fn capabilities(&self) -> BTreeSet<String> {
        [DRAFT_CAPABILITY.to_owned()].into()
    }

    fn toolchains(&self) -> BTreeSet<String> {
        [TOOLCHAIN.to_owned()].into()
    }

    fn prepare(&self, _: &ClaimAssignment, control: &JobControl) -> Result<(), DeclineReason> {
        self.prepares.fetch_add(1, Ordering::SeqCst);
        self.wait(Block::Prepare, control);
        Ok(())
    }

    fn execute(&self, _: (), _: &ClaimAssignment, control: &JobControl) -> Submission {
        self.executions.fetch_add(1, Ordering::SeqCst);
        self.wait(Block::Execute, control);
        assert!(
            !control.cancelled(),
            "graceful drain cancelled running work"
        );
        EdgeResult::DraftPassed(DraftPassedReport { diagnostics: None }).into()
    }

    fn store(&self) -> Option<&LocalStore> {
        None
    }
}

fn exercise(block: Block, drain: bool, slots: u16) {
    let center = Center::new();
    center.with(|inner| {
        if block == Block::Claim {
            inner.poll_ms = 10_000;
        } else {
            inner.jobs.push_back(job(1));
        }
    });
    let engine = Engine::new(block);
    let host = FakeHost::default();
    let shutdown = AtomicBool::new(false);
    let runner = Runner::new(
        center.client(),
        &engine,
        &host,
        profile(),
        Settings { slots, ..quick() },
        &shutdown,
    );
    let available = runner.capacity_report().available_slots;
    assert!(available > 0);
    let started = usize::from(block == Block::Execute);
    thread::scope(|scope| {
        scope.spawn(|| runner.run());
        let _stop = Done(&shutdown);
        wait_until("blocked job", WAIT, || match block {
            Block::Claim => center.with(|inner| !inner.claims.is_empty()),
            Block::Prepare => engine.prepares.load(Ordering::SeqCst) == 1,
            Block::Execute => engine.executions.load(Ordering::SeqCst) == 1,
        });
        if drain {
            center.with(|inner| inner.drain = true);
            wait_until("drain applied", WAIT, || lock(&runner.admission).draining);
        } else {
            runner.pause_claims(true);
        }
        assert_eq!(runner.capacity_report().available_slots, 0);
        if block == Block::Claim {
            center.with(|inner| {
                assert_eq!(inner.claims.len(), 1);
                inner.poll_ms = 50;
                inner.jobs.push_back(job(1));
            });
        }
        engine.release.store(true, Ordering::SeqCst);
        wait_until("first lease settled", WAIT, || {
            center.with(|inner| !inner.declines.is_empty() || !inner.submissions.is_empty())
        });
        wait_until("reservation returned", WAIT, || {
            lock(&runner.running).jobs == 0
        });
        assert_eq!(lock(&runner.running).memory_mb, 0);
        assert_eq!(
            engine.prepares.load(Ordering::SeqCst),
            usize::from(block != Block::Claim)
        );
        assert_eq!(engine.executions.load(Ordering::SeqCst), started);
        center.with(|inner| {
            assert_eq!(inner.starts.len(), started);
            assert_eq!(inner.submissions.len(), started);
            if started == 0 {
                assert_eq!(inner.declines, [DeclineReason::ShuttingDown]);
            } else {
                assert!(inner.declines.is_empty());
                assert_eq!(inner.starts[0], job(1).lease.lease_ref());
                assert!(matches!(
                    inner.submissions[0].1.result,
                    EdgeResult::DraftPassed(_)
                ));
            }
        });
        if drain {
            let previous = center.with(|inner| inner.heartbeats.len());
            center.wait("heartbeat after all reservations returned", |inner| {
                inner.heartbeats.len() > previous
            });
            center.with(|inner| assert_eq!(inner.heartbeats[previous].sandbox_slots_free, 0));
            center.with(|inner| inner.drain = false);
        } else {
            runner.pause_claims(false);
        }
        wait_until("all slots available again", WAIT, || {
            runner.capacity_report().available_slots == available
        });
        center.with(|inner| inner.jobs.push_back(job(2)));
        center.wait("resumed submission", |inner| {
            inner.submissions.len() > started
        });
    });
    center.with(|inner| {
        assert_eq!(inner.starts.len(), started + 1);
        assert_eq!(inner.starts[started], job(2).lease.lease_ref());
        assert_eq!(inner.submissions.len(), started + 1);
        assert_eq!(inner.declines.len(), 1 - started);
    });
    assert_eq!(engine.executions.load(Ordering::SeqCst), started + 1);
    let running = lock(&runner.running);
    assert_eq!((running.jobs, running.memory_mb), (0, 0));
}

#[test]
fn pause_or_drain_during_claim() {
    for slots in [1, 2, 8] {
        for drain in [false, true] {
            exercise(Block::Claim, drain, slots);
        }
    }
}

#[test]
fn pause_or_drain_during_prepare() {
    for slots in [1, 2, 8] {
        for drain in [false, true] {
            exercise(Block::Prepare, drain, slots);
        }
    }
}

#[test]
fn pause_or_drain_lets_running_work_finish() {
    for slots in [1, 2, 8] {
        for drain in [false, true] {
            exercise(Block::Execute, drain, slots);
        }
    }
}

#[test]
fn last_start_check_observes_pause_drain_quarantine_and_shutdown() {
    let center = Center::new();
    let engine = Engine::new(Block::Claim);
    let host = FakeHost::default();
    let shutdown = AtomicBool::new(false);
    let runner = Runner::new(
        center.client(),
        &engine,
        &host,
        profile(),
        quick(),
        &shutdown,
    );
    let assignment = job(1);
    let control = JobControl::new(Instant::now() + WAIT);
    runner.prepare(&assignment, &control).unwrap();
    let check = || {
        assert_eq!(
            runner.start(&assignment.lease.lease_ref(), &control),
            Err(DeclineReason::ShuttingDown)
        );
        assert!(!control.started.load(Ordering::SeqCst));
        assert_eq!(runner.capacity_report().available_slots, 0);
    };
    runner.pause_claims(true);
    check();
    runner.pause_claims(false);
    lock(&runner.admission).draining = true;
    check();
    lock(&runner.admission).draining = false;
    runner.note_quarantine(&CallError::Edge(EdgeErrorCode::WorkerQuarantined));
    check();
    lock(&runner.admission).quarantined = false;
    shutdown.store(true, Ordering::SeqCst);
    check();
    center.with(|inner| assert!(inner.starts.is_empty()));
}

#[test]
fn pause_prevents_a_start_retry_when_the_first_reply_was_lost() {
    let center = Center::new();
    center.with(|inner| {
        inner.jobs.push_back(job(1));
        inner.lost_replies.insert(PATH_START, 1);
        inner.start_delay = Duration::from_millis(200);
    });
    let engine = Engine::new(Block::Claim);
    let host = FakeHost::default();
    let shutdown = AtomicBool::new(false);
    let runner = Runner::new(
        center.client(),
        &engine,
        &host,
        profile(),
        quick(),
        &shutdown,
    );
    thread::scope(|scope| {
        scope.spawn(|| runner.run());
        let _stop = Done(&shutdown);
        center.wait("center counted start", |inner| !inner.starts.is_empty());
        runner.pause_claims(true);
        // D14: the center refuses decline with AlreadyStarted. Report a fault once.
        center.wait("fault", |inner| !inner.submissions.is_empty());
    });
    center.with(|inner| {
        assert_eq!(inner.starts.len(), 1);
        assert!(inner.declines.is_empty());
        assert_eq!(inner.submissions.len(), 1);
        assert!(matches!(
            inner.submissions[0].1.result,
            EdgeResult::InfraFault(_)
        ));
    });
    assert_eq!(engine.executions.load(Ordering::SeqCst), 0);
}
