//! With a real store and a clock the test sets.

use super::*;
use pmev_contract::edge_v2::{BaselineDigest, NatType, P2pStatus, EDGE_PROTOCOL_VERSION};
use pmev_store::{
    ClaimFilter, ClaimedJob, JobSchedule, NewJob, StoreOptions, Submission, SubmitOutcome,
    WorkerProfile,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::atomic::AtomicU64;
use tempfile::TempDir;

const LANE: &str = "L1";
const HOUR: u64 = 3_600_000;
const T1: MemoryTier = MemoryTier::T1_16G;
const T2: MemoryTier = MemoryTier::T2_32G;
const T4: MemoryTier = MemoryTier::T4_128G;

fn pack(byte: u8, size: u64) -> PackRef {
    PackRef {
        pack_id: format!("pack-{byte}"),
        bao_root: hex::encode([byte; 32]),
        size,
        r2_url: "https://packs.example.org/a".into(),
        manifest_url: "https://packs.example.org/b".into(),
        manifest_size: 4096,
        outboard_url: "https://packs.example.org/c".into(),
        dictionary_url: None,
        p2p_peers: Vec::new(),
    }
}

/// `env-a` and `env-b` need different packs.
fn environments() -> BTreeMap<String, EdgeEnvironment> {
    [("env-a", 1), ("env-b", 2)]
        .map(|(id, byte)| {
            let environment = EdgeEnvironment {
                toolchain: format!("leanprover/lean4:v4.{byte}.0"),
                base_packs: vec![pack(byte, 3 << 30)],
            };
            (id.to_owned(), environment)
        })
        .into()
}

/// A node; its member has the same number unless set.
#[derive(Clone)]
struct Node {
    worker_id: String,
    member_id: String,
    tier: MemoryTier,
    environments: Vec<&'static str>,
    trusted: bool,
}

fn node(number: u32, tier: MemoryTier) -> Node {
    Node {
        worker_id: format!("draft-{number:012x}"),
        member_id: format!("member-{number}"),
        tier,
        environments: vec!["env-a", "env-b"],
        trusted: false,
    }
}

impl Node {
    fn only(mut self, environment: &'static str) -> Self {
        self.environments = vec![environment];
        self
    }

    fn filter(&self) -> ClaimFilter {
        ClaimFilter {
            lane_id: LANE.into(),
            worker_id: self.worker_id.clone(),
            capabilities: vec!["lean4:l1".into()],
            ip_prefix_16: "20.1".into(),
            environment_ids: self.environments.iter().map(|e| (*e).to_owned()).collect(),
            start_ttl_ms: 60_000,
            trusted: self.trusted,
            memory_cap_mb: 8_192,
            request_id: None,
        }
    }
}

struct Rig {
    dir: TempDir,
    now: Arc<AtomicU64>,
    store: Store,
    scheduler: Scheduler,
}

fn scheduler(store: &Store, now: &Arc<AtomicU64>) -> Scheduler {
    let now = now.clone();
    let counter = AtomicU64::new(1);
    Scheduler::new(
        store.clone(),
        &environments(),
        Arc::new(move || now.load(Ordering::SeqCst)),
        Arc::new(move |bytes| {
            let n = counter.fetch_add(1, Ordering::SeqCst);
            let random = Sha256::digest(n.to_le_bytes());
            bytes
                .iter_mut()
                .zip(random)
                .for_each(|(to, from)| *to = from);
            true
        }),
    )
}

impl Rig {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
        let now = Arc::new(AtomicU64::new(1_800_000_000_000));
        let scheduler = scheduler(&store, &now);
        Self {
            dir,
            now,
            store,
            scheduler,
        }
    }

    /// Forget everything that is not in the store.
    fn restart(self) -> Self {
        let Self {
            dir,
            now,
            store,
            scheduler: old,
        } = self;
        drop((old, store));
        let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
        let scheduler = scheduler(&store, &now);
        Self {
            dir,
            now,
            store,
            scheduler,
        }
    }

    fn now(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }

    fn wait(&self, ms: u64) {
        self.now.fetch_add(ms, Ordering::SeqCst);
    }

    fn join(&self, node: &Node) {
        let profile = WorkerProfile {
            worker_id: node.worker_id.clone(),
            member_id: node.member_id.clone(),
            display_name: None,
            memory_tier: node.tier,
            total_ram_mb: 16_384,
            sandbox_cap_ram_mb: 8_192,
            zram_cap_mb: 0,
            cpu_logical_cores: 4,
            nat_type: NatType::Cone,
            uplink_kbps: 20_000,
            isp_region_tag: "test".into(),
            iroh_node_id: None,
        };
        self.store.register_worker(profile, self.now()).unwrap();
    }

    /// Tell the scheduler what the node holds.
    fn holds(&self, node: &Node, keys: &[u64]) -> Advice {
        let filter = BaselineFilter::build(keys).unwrap();
        let request = HeartbeatRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: node.worker_id.clone(),
            free_ram_mb: 12_000,
            sandbox_slots_free: 1,
            p2p: P2pStatus {
                iroh_node_id: None,
                nat_type: NatType::Cone,
                uplink_kbps: 20_000,
                upload_limit_kbps: 4_000,
            },
            cache: CacheReport {
                incarnation: 1,
                delta_seq: 0,
                delta_added: Vec::new(),
                delta_evicted: Vec::new(),
                baseline: Some(BaselineDigest {
                    generation: 1,
                    covers_seq: 0,
                    filter_b64: STANDARD.encode(filter.encode()),
                }),
            },
            profile: None,
            custody_response: None,
        };
        self.scheduler.heartbeat(node.trusted, &request).unwrap()
    }

    fn enqueue(&self, id: &str, environment: &str, submitter: &str, schedule: JobSchedule) {
        let source = "theorem Demo.ok : True := trivial\n";
        let payload = json!({
            "request": {
                "schema_version": 1,
                "request_id": id,
                "project_id": "project-1",
                "bench_id": "lean4",
                "manifest_version": "m1",
                "work_id": "work-1",
                "work_version": 1,
                "delivery_id": "delivery-1",
                "capability": "lean4:l1",
                "environment_id": environment,
                "content_sha256": hex::encode(Sha256::digest(source)),
            },
            "source": source,
            "signatures": ["theorem Demo.ok : True"],
            "allowed_imports": [],
            "submitter_member_id": submitter,
        });
        let job = NewJob {
            lane_id: LANE.into(),
            payload: serde_json::from_value(payload).unwrap(),
            request_envelope: None,
            schedule,
        };
        self.store.enqueue(job, self.now()).unwrap();
    }

    fn leaf(&self, id: &str, environment: &str) {
        self.enqueue(id, environment, "member-submitter", JobSchedule::default());
    }

    /// Plan for these nodes as if all of them were waiting. Pairs of worker and job.
    fn plan(&self, nodes: &[&Node]) -> Vec<(String, String)> {
        let demands: Vec<Demand> = nodes
            .iter()
            .map(|node| Demand {
                worker_id: node.worker_id.clone(),
                trusted: node.trusted,
                filters: vec![node.filter()],
                memory_cap_mb: 8_192,
                active_leases: 0,
                slots: 1,
            })
            .collect();
        let seekers: Vec<Seeker<'_>> = demands
            .iter()
            .map(|demand| Seeker {
                demand,
                active_leases: 0,
                slots: 1,
            })
            .collect();
        let picks = self.scheduler.plan(&seekers).unwrap();
        picks
            .into_iter()
            .map(|pick| (pick.worker_id, pick.request_id))
            .collect()
    }

    /// Claim exactly this job, as the listener does with a pick.
    fn claim(&self, node: &Node, id: &str) -> Option<ClaimedJob> {
        let filter = ClaimFilter {
            request_id: Some(id.into()),
            ..node.filter()
        };
        self.store.claim(filter, self.now()).unwrap()
    }

    /// Plan, claim, start and run out of memory.
    fn run_out_of_memory(&self, node: &Node, id: &str) -> SubmitOutcome {
        assert_eq!(
            self.plan(&[node]),
            [(node.worker_id.clone(), id.to_owned())]
        );
        let job = self.claim(node, id).expect("the store agrees");
        let lease = job.lease.lease_ref();
        let worker = node.worker_id.as_str();
        self.store
            .start(&lease, worker, 600_000, self.now())
            .unwrap();
        let held = self.store.find_lease(&lease.lease_id).unwrap().unwrap();
        let report = OomReport {
            trigger: OomTrigger::MemoryMax,
            peak_rss_mb: 8_192,
            peak_zram_mb: 0,
            samples: Vec::new(),
        };
        let report = self
            .scheduler
            .resource_report(&held, worker, node.trusted, &report)
            .unwrap();
        let submission = Submission {
            digest: hex::encode(Sha256::digest(&lease.lease_id)),
            lease,
            worker_id: worker.into(),
            report,
        };
        self.store.submit(submission, self.now()).unwrap().outcome
    }
}

#[test]
fn jobs_go_where_their_packs_are() {
    let rig = Rig::new();
    let (a, b) = (node(1, T1), node(2, T1));
    for (node, byte) in [(&a, 1), (&b, 2)] {
        rig.join(node);
        let root = [byte; 32];
        rig.holds(node, &[digest_key(&root)]);
    }
    for round in 0..10 {
        let (for_a, for_b) = (format!("a-{round}"), format!("b-{round}"));
        rig.leaf(&for_b, "env-b");
        rig.leaf(&for_a, "env-a");
        let mut picks = rig.plan(&[&a, &b]);
        picks.sort();
        assert_eq!(
            picks,
            [
                (a.worker_id.clone(), for_a.clone()),
                (b.worker_id.clone(), for_b.clone())
            ]
        );
        for (node, id) in [(&a, for_a), (&b, for_b)] {
            assert!(rig.claim(node, &id).is_some());
        }
        rig.wait(1_000);
    }
}

#[test]
fn jobs_without_a_node_for_their_toolchain_hold_up_nobody() {
    let rig = Rig::new();
    let node_a = node(1, T1).only("env-a");
    rig.join(&node_a);
    // Older, urgent, and more than one plan reads.
    for i in 0..2_000 {
        let urgent = JobSchedule {
            priority: 100,
            ..JobSchedule::default()
        };
        rig.enqueue(&format!("b-{i}"), "env-b", "member-submitter", urgent);
    }
    rig.wait(HOUR);
    for i in 0..3 {
        rig.leaf(&format!("a-{i}"), "env-a");
    }
    let mut done = Vec::new();
    for _ in 0..12 {
        for (worker, id) in rig.plan(&[&node_a]) {
            assert_eq!(worker, node_a.worker_id);
            assert!(id.starts_with("a-"), "{id} needs another toolchain");
            assert!(rig.claim(&node_a, &id).is_some());
            done.push(id);
        }
        rig.wait(1_000);
    }
    done.sort();
    assert_eq!(done, ["a-0", "a-1", "a-2"]);
    // The store would not have given them out either.
    assert!(rig.claim(&node_a, "b-0").is_none());
    // They run as soon as somebody can.
    let node_b = node(2, T1).only("env-b");
    rig.join(&node_b);
    let picks = rig.plan(&[&node_a, &node_b]);
    assert_eq!(picks, [(node_b.worker_id.clone(), "b-0".into())]);
}

#[test]
fn nobody_gets_a_job_of_their_own() {
    let rig = Rig::new();
    let own = node(1, T1);
    // Another machine of the same member, and even one of the center.
    let second = Node {
        member_id: "MEMBER-1".into(),
        trusted: true,
        ..node(2, T1)
    };
    let other = node(3, T1);
    for node in [&own, &second, &other] {
        rig.join(node);
    }
    rig.enqueue("r1", "env-a", "member-1", JobSchedule::default());
    for _ in 0..5 {
        assert_eq!(rig.plan(&[&own, &second]), []);
        rig.wait(HOUR);
    }
    assert_eq!(
        rig.plan(&[&own, &second, &other]),
        [(other.worker_id.clone(), "r1".into())]
    );
}

#[test]
fn waiting_an_hour_costs_nothing_and_an_escalation_moves_the_job_up() {
    let rig = Rig::new();
    let (small, same_member, large) = (
        node(1, T1),
        Node {
            member_id: "member-1".into(),
            ..node(2, T2)
        },
        node(3, T2),
    );
    for node in [&small, &same_member, &large] {
        rig.join(node);
    }
    rig.leaf("r1", "env-a");
    // Longer than the whole run budget, see decision D29.
    rig.wait(HOUR);
    assert_eq!(
        rig.run_out_of_memory(&small, "r1"),
        SubmitOutcome::Escalated { tier: T2 }
    );
    let job = rig.store.job(LANE, "r1").unwrap().unwrap();
    // The attempt is given back until the next start.
    assert_eq!((job.attempts, job.oom_escalations), (0, 1));
    // Neither the small node nor the larger one of the same member gets it back,
    // however long it waits and even after a restart.
    let rig = rig.restart();
    for _ in 0..5 {
        assert_eq!(rig.plan(&[&small, &same_member]), []);
        assert!(rig.claim(&same_member, "r1").is_none());
        rig.wait(60_000);
    }
    let picks = rig.plan(&[&small, &same_member, &large]);
    assert_eq!(picks, [(large.worker_id.clone(), "r1".into())]);
    let again = rig.claim(&large, "r1").unwrap();
    rig.store
        .start(
            &again.lease.lease_ref(),
            &large.worker_id,
            60_000,
            rig.now(),
        )
        .unwrap();
    let job = rig.store.job(LANE, "r1").unwrap().unwrap();
    assert_eq!(job.attempts, 1, "moving up is not a new attempt");
}

#[test]
fn one_member_cannot_end_a_job_on_the_largest_tier() {
    let rig = Rig::new();
    let machines: Vec<Node> = (1..=4)
        .map(|number| Node {
            member_id: "member-1".into(),
            ..node(number, T4)
        })
        .collect();
    machines.iter().for_each(|node| rig.join(node));
    let other = node(9, T4);
    rig.join(&other);
    let schedule = JobSchedule {
        min_memory_tier: T4,
        ..JobSchedule::default()
    };
    rig.enqueue("r1", "env-a", "member-submitter", schedule);
    let first = rig.run_out_of_memory(&machines[0], "r1");
    assert!(
        !matches!(first, SubmitOutcome::NeedsReceipt { .. }),
        "{first:?}"
    );
    // From now on the member is out, on every machine and after a restart.
    let rig = rig.restart();
    for _ in 0..5 {
        assert_eq!(rig.plan(&machines.iter().collect::<Vec<_>>()), []);
        for machine in &machines {
            assert!(rig.claim(machine, "r1").is_none());
        }
        rig.wait(60_000);
    }
    let escalation = rig.store.escalation(LANE, "r1").unwrap().unwrap();
    assert!(
        !escalation.trusted_only,
        "there is no machine of the center"
    );
    // A second member settles it.
    let second = rig.run_out_of_memory(&other, "r1");
    assert!(
        matches!(second, SubmitOutcome::NeedsReceipt { .. }),
        "{second:?}"
    );
}

#[test]
fn refused_picks_go_to_somebody_else_first() {
    let rig = Rig::new();
    let (a, b) = (node(1, T1), node(2, T1));
    rig.join(&a);
    rig.join(&b);
    rig.leaf("r1", "env-a");
    let (worker_id, request_id) = rig.plan(&[&a, &b]).remove(0);
    let first = if worker_id == a.worker_id { &a } else { &b };
    rig.scheduler.refused(&Pick {
        worker_id: worker_id.clone(),
        lane_id: LANE.into(),
        request_id,
    });
    assert_eq!(rig.plan(&[first]), []);
    assert_ne!(rig.plan(&[&a, &b])[0].0, worker_id);
    rig.wait(REFUSAL_MS);
    assert_eq!(rig.plan(&[first]).len(), 1);
}

#[test]
fn malformed_cache_reports_do_no_harm() {
    let rig = Rig::new();
    let a = node(1, T1);
    // Not registered yet.
    assert_eq!(rig.holds(&a, &[1]), Advice::default());
    rig.join(&a);
    assert!(!rig.holds(&a, &[1]).need_baseline);
    let b = node(2, T1);
    rig.join(&b);
    let mut state = rig.scheduler.state();
    let record = rig.store.worker(&b.worker_id).unwrap().unwrap();
    state.admit(&record, false, rig.now());
    for filter_b64 in [String::new(), "!".into(), STANDARD.encode([0xff; 64])] {
        let report = CacheReport {
            incarnation: 1,
            delta_seq: 0,
            delta_added: Vec::new(),
            delta_evicted: Vec::new(),
            baseline: Some(BaselineDigest {
                generation: 1,
                covers_seq: 0,
                filter_b64,
            }),
        };
        state.absorb(&b.worker_id, &report);
        assert!(state.router.wants_baseline(&b.worker_id));
    }
}
