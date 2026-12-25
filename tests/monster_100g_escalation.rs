//! A proof that needs 79.2 GiB moves from a 16 GiB home machine to the mothership in one
//! attempt. This is a SIMULATION: nodes only state how much memory a run would have
//! taken. No Lean runs and no memory is used, so it shows that the scheduler and the
//! store decide correctly, not that such a proof really passes. The quorum half of the
//! scenario is in `quorum_das_test.rs`.

use pmev_contract::edge_v2::{NatType, OomReport, OomTrigger};
use pmev_contract::pm_v1::{
    FailureClass, InternalJobState, LeanPayload, Outcome, Receipt, Request,
};
use pmev_contract::tier::{home_sandbox_cap_mb, MemoryTier};
use pmev_server::app::lane_signer;
use pmev_server::config::ServerConfig;
use pmev_server::scheduling::Scheduler;
use pmev_store::{
    ClaimFilter, JobLease, JobRecord, JobSchedule, NewJob, Store, StoreOptions, Submission,
    SubmitOutcome, Verdict, WorkerProfile, WorkerReport,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tempfile::TempDir;

const LANE: &str = "L1";
const ENVIRONMENT: &str = "env-v1";
/// 79.2 GiB, the largest proof seen in production.
const MONSTER_MB: u32 = 81_101;
const RUN_MS: u64 = 120_000;

#[derive(Clone)]
struct Node {
    worker_id: String,
    member_id: String,
    tier: MemoryTier,
    trusted: bool,
}

fn node(tier: MemoryTier, number: usize) -> Node {
    Node {
        worker_id: format!("node-t{}-{number}", tier.as_u8()),
        member_id: format!("member-t{}-{number}", tier.as_u8()),
        tier,
        trusted: false,
    }
}

impl Node {
    /// Limit of one sandbox on an idle machine.
    fn ram_mb(&self) -> u32 {
        let nominal = self.tier.nominal_ram_mb();
        match self.tier {
            MemoryTier::T4_128G => self.tier.sandbox_ram_mb(),
            _ => home_sandbox_cap_mb(nominal, nominal).min(self.tier.sandbox_ram_mb()),
        }
    }

    fn holds(&self, need_mb: u32) -> bool {
        need_mb <= self.ram_mb() + self.tier.zram_mb()
    }
}

struct Rig {
    dir: TempDir,
    now: Arc<AtomicU64>,
    store: Store,
    scheduler: Scheduler,
}

fn open(dir: &TempDir, now: &Arc<AtomicU64>) -> (Store, Scheduler) {
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let now = now.clone();
    let scheduler = Scheduler::new(
        store.clone(),
        &BTreeMap::new(),
        Arc::new(move || now.load(Ordering::SeqCst)),
        Arc::new(|bytes| {
            bytes.fill(7);
            true
        }),
    );
    (store, scheduler)
}

impl Rig {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let now = Arc::new(AtomicU64::new(1_800_000_000_000));
        let (store, scheduler) = open(&dir, &now);
        Self {
            dir,
            now,
            store,
            scheduler,
        }
    }

    /// The center restarts and keeps only what is in the store.
    fn restart(self) -> Self {
        let Self {
            dir,
            now,
            store,
            scheduler,
        } = self;
        drop((store, scheduler));
        let (store, scheduler) = open(&dir, &now);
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

    fn wait(&self) {
        self.now.fetch_add(RUN_MS, Ordering::SeqCst);
    }

    fn join(&self, node: &Node) {
        let profile = WorkerProfile {
            worker_id: node.worker_id.clone(),
            member_id: node.member_id.clone(),
            display_name: None,
            memory_tier: node.tier,
            total_ram_mb: node.tier.nominal_ram_mb(),
            sandbox_cap_ram_mb: node.ram_mb(),
            zram_cap_mb: node.tier.zram_mb(),
            cpu_logical_cores: 8,
            nat_type: NatType::Cone,
            uplink_kbps: 20_000,
            isp_region_tag: "test".into(),
            iroh_node_id: None,
        };
        self.store.register_worker(profile, self.now()).unwrap();
    }

    fn enqueue(&self, id: &str) {
        let source = "theorem Demo.ok : True := trivial\n";
        let payload = LeanPayload {
            request: Request {
                schema_version: 1,
                request_id: id.into(),
                project_id: "project-1".into(),
                bench_id: "lean4".into(),
                manifest_version: "m1".into(),
                work_id: "work-1".into(),
                work_version: 1,
                delivery_id: "delivery-1".into(),
                capability: "lean4:l1".into(),
                environment_id: ENVIRONMENT.into(),
                content_sha256: hex::encode(Sha256::digest(source)),
            },
            source: source.into(),
            signatures: vec!["theorem Demo.ok : True".into()],
            allowed_imports: None,
            required_modules: BTreeSet::new(),
            target_module: None,
            allow_sorry: false,
            submitter_member_id: Some("member-submitter".into()),
        };
        let job = NewJob {
            lane_id: LANE.into(),
            payload,
            request_envelope: None,
            schedule: JobSchedule::default(),
        };
        self.store.enqueue(job, self.now()).unwrap();
    }

    fn job(&self, id: &str) -> JobRecord {
        self.store.job(LANE, id).unwrap().unwrap()
    }

    /// Start whatever the store lets the node have next.
    fn claim(&self, node: &Node) -> Option<JobLease> {
        let filter = ClaimFilter {
            lane_id: LANE.into(),
            worker_id: node.worker_id.clone(),
            capabilities: vec!["lean4:l1".into()],
            ip_prefix_16: format!("net-{}", node.worker_id),
            environment_ids: vec![ENVIRONMENT.into()],
            start_ttl_ms: 60_000,
            trusted: node.trusted,
            memory_cap_mb: node.ram_mb(),
            request_id: None,
        };
        let lease = self.store.claim(filter, self.now()).unwrap()?.lease;
        let (held, worker) = (lease.lease_ref(), &node.worker_id);
        self.store
            .start(&held, worker, 2 * RUN_MS, self.now())
            .unwrap();
        Some(lease)
    }

    /// Hand in what comes of a run that needs this much memory.
    fn run(&self, node: &Node, lease: &JobLease, need_mb: u32) -> SubmitOutcome {
        let (held, worker) = (lease.lease_ref(), node.worker_id.as_str());
        let report = if node.holds(need_mb) {
            WorkerReport::KproofUploaded {
                sha256: hex::encode(Sha256::digest(&lease.request_id)),
                size_bytes: 1 << 30,
            }
        } else {
            let lease = self.store.find_lease(&held.lease_id).unwrap().unwrap();
            let report = OomReport {
                trigger: OomTrigger::MemoryMax,
                peak_rss_mb: node.ram_mb(),
                peak_zram_mb: node.tier.zram_mb(),
                samples: Vec::new(),
            };
            self.scheduler
                .resource_report(&lease, worker, node.trusted, &report)
                .unwrap()
        };
        let submission = Submission {
            digest: hex::encode(Sha256::digest(&held.lease_id)),
            lease: held,
            worker_id: worker.into(),
            report,
        };
        self.store.submit(submission, self.now()).unwrap().outcome
    }

    /// Sign as the center does after its own check, then read the receipt as the Host.
    fn settle(&self, lease: &JobLease, outcome: Outcome, class: Option<FailureClass>) -> Receipt {
        let receipt = Receipt::from_request_and_lease(
            &self.job(&lease.request_id).request,
            &lease.execution_lease(),
            outcome,
            class,
            outcome == Outcome::Passed,
            None,
        );
        let state = self.dir.path().to_str().unwrap().to_owned();
        let config = ServerConfig::load(&|name| {
            Ok(match name {
                "PM_VERIFY_STATE" => Some(state.clone()),
                "PM_VERIFY_BIND" => Some("127.0.0.1:0".into()),
                "PM_VERIFY_ENVIRONMENT" => Some(ENVIRONMENT.into()),
                "PM_VERIFY_SUBMIT_TOKEN" => Some("monster-submit-token-0123456789abcdef".into()),
                "PM_VERIFY_RECEIPT_KEY" => Some("monster-receipt-key-0123456789abcdef0".into()),
                _ => None,
            })
        })
        .unwrap();
        let signer = lane_signer(self.dir.path(), &config.lanes[0]).unwrap();
        let verdict = Verdict::Signed(signer.sign(&receipt).unwrap());
        self.store
            .complete(&lease.lease_ref(), &lease.worker_id, verdict, self.now())
            .unwrap();
        let status = self.store.job_status(LANE, &lease.request_id).unwrap();
        let view = status.unwrap().view;
        let signed: Receipt = serde_json::from_str(&view.signed.unwrap().payload).unwrap();
        assert_eq!(signed, receipt);
        assert_eq!(signed.attempt, view.attempts);
        signed
    }
}

#[test]
fn a_monster_reaches_the_mothership_in_one_attempt() {
    let mut rig = Rig::new();
    let nodes: Vec<Node> = MemoryTier::ALL
        .iter()
        .flat_map(|&tier| [node(tier, 1), node(tier, 2)])
        .collect();
    nodes.iter().for_each(|n| rig.join(n));
    rig.enqueue("monster");

    for (step, tier) in MemoryTier::ALL.into_iter().enumerate() {
        // One report only makes the scheduler prefer the next tier, see decision D35. The
        // tiers below, where a second member's report agrees, do not get the job any more.
        let too_small = |n: &&Node| n.tier.next().is_some_and(|t| t < tier);
        for small in nodes.iter().filter(too_small) {
            assert_eq!(rig.claim(small), None, "{}", small.worker_id);
        }
        let runner = nodes.iter().find(|n| n.tier == tier).unwrap();
        let lease = rig.claim(runner).expect("the next tier may run it");
        assert_eq!(lease.attempt, 1);
        assert_eq!(lease.epoch, step as u64 + 1);
        let before = rig.store.worker(&runner.worker_id).unwrap().unwrap();
        rig.wait();
        let outcome = rig.run(runner, &lease, MONSTER_MB);
        let Some(next) = tier.next() else {
            assert_eq!(outcome, SubmitOutcome::VerifyingCentral);
            let receipt = rig.settle(&lease, Outcome::Passed, None);
            assert_eq!((receipt.outcome, receipt.attempt), (Outcome::Passed, 1));
            break;
        };
        assert_eq!(outcome, SubmitOutcome::Escalated { tier: next });
        let job = rig.job("monster");
        assert_eq!(job.state, InternalJobState::Queued);
        // The attempt was given back, so the next lease carries the same number.
        assert_eq!((job.attempts, job.oom_escalations), (0, step as u32 + 1));
        // Running out of memory is not held against the node.
        let mut after = rig.store.worker(&runner.worker_id).unwrap().unwrap();
        after.last_seen_at_ms = before.last_seen_at_ms;
        assert_eq!(after, before);
        rig = rig.restart();
    }
    let job = rig.job("monster");
    assert_eq!((job.attempts, job.oom_escalations), (1, 3));
    assert_eq!(job.state, InternalJobState::Completed);
}

/// More than even the mothership has: an infrastructure fault, never `exhausted` and
/// never a rejected proof.
#[test]
fn a_proof_too_large_for_every_machine_is_an_infrastructure_fault() {
    for central in [true, false] {
        let rig = Rig::new();
        let mut nodes = MemoryTier::ALL.map(|tier| node(tier, 1)).to_vec();
        nodes[3].trusted = central;
        if !central {
            // One member alone cannot end the job.
            nodes.push(node(MemoryTier::T4_128G, 2));
        }
        nodes.iter().for_each(|n| rig.join(n));
        rig.enqueue("r");
        let mut last = None;
        for (i, node) in nodes.iter().enumerate() {
            let lease = rig.claim(node).unwrap();
            rig.wait();
            let outcome = rig.run(node, &lease, u32::MAX);
            let ended = SubmitOutcome::NeedsReceipt {
                outcome: Outcome::InfraFault,
                failure_class: FailureClass::ResourceLimit,
            };
            assert_eq!(outcome == ended, i + 1 == nodes.len(), "{outcome:?}");
            last = Some(lease);
        }
        let class = Some(FailureClass::ResourceLimit);
        let receipt = rig.settle(&last.unwrap(), Outcome::InfraFault, class);
        assert_eq!((receipt.attempt, receipt.trusted), (1, false));
        let job = rig.job("r");
        assert_eq!(job.state, InternalJobState::Completed);
        assert_eq!((job.attempts, job.oom_escalations), (1, 3));
    }
}

/// 64 shards from 1 GiB to 79.2 GiB on a mixed fleet, where every node takes whatever it
/// may have, with a restart in the middle.
#[test]
fn all_shards_of_a_monster_find_a_machine() {
    let mut rig = Rig::new();
    let fleet = [(20, 0), (6, 1), (4, 2), (2, 3)];
    let nodes: Vec<Node> = fleet
        .into_iter()
        .flat_map(|(count, tier)| (0..count).map(move |i| node(MemoryTier::ALL[tier], i)))
        .collect();
    nodes.iter().for_each(|n| rig.join(n));
    // Quadratic, so that most shards are small.
    let need = |shard: u32| 1_024 + (MONSTER_MB - 1_024) * shard * shard / (63 * 63);
    assert_eq!(need(63), MONSTER_MB);
    for shard in 0..64 {
        rig.enqueue(&format!("shard-{shard}"));
    }

    let (mut passed, mut ooms) = (0, BTreeMap::<u32, Vec<MemoryTier>>::new());
    for round in 0.. {
        assert!(round < 50, "only {passed} shards finished");
        for node in &nodes {
            let Some(lease) = rig.claim(node) else {
                continue;
            };
            let shard: u32 = lease.request_id[6..].parse().unwrap();
            assert_eq!(lease.attempt, 1);
            match rig.run(node, &lease, need(shard)) {
                SubmitOutcome::VerifyingCentral => {
                    assert!(node.holds(need(shard)));
                    rig.settle(&lease, Outcome::Passed, None);
                    passed += 1;
                }
                SubmitOutcome::Escalated { tier } => {
                    assert!(Some(tier) >= node.tier.next());
                    ooms.entry(shard).or_default().push(node.tier);
                }
                other => panic!("shard {shard}: {other:?}"),
            }
        }
        if passed == 64 {
            break;
        }
        // The nodes of one round run at the same time.
        rig.wait();
        if round == 0 {
            rig = rig.restart();
        }
    }
    for shard in 0..64 {
        let job = rig.job(&format!("shard-{shard}"));
        let tiers = ooms.remove(&shard).unwrap_or_default();
        assert_eq!(job.state, InternalJobState::Completed);
        // Failing on a larger size of machine than before counts, a second opinion does not.
        let (mut largest, mut raised) = (None, 0);
        for tier in &tiers {
            if Some(tier) > largest {
                (largest, raised) = (Some(tier), raised + 1);
            }
            let same = tiers.iter().filter(|t| *t == tier).count();
            assert!(same <= 2, "shard {shard}: {tiers:?}");
        }
        assert_eq!((job.attempts, job.oom_escalations), (1, raised));
    }
}
