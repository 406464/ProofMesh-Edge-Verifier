//! Cache-affine placement: byte-weighted MinHash anchors pick candidates on a
//! consistent-hash ring with bounded loads (c = 1.25), and the candidate that would have
//! to fetch the fewest bytes wins.
//!
//! The router performs no I/O and reads no clock. Digests are untrusted hints: a lie can
//! attract work but never changes a verdict. Callers clear affinity through
//! [`Router::set_affinity`] when a custody challenge fails.

use std::collections::HashMap;
use std::fmt;

use pmev_contract::tier::MemoryTier;

use crate::digest::NodeDigest;
use crate::mix64;

pub const MAX_CLOSURE_MODULES: usize = 16_384;
pub const MAX_NODES: usize = 16_384;
pub const MAX_SLOTS: u32 = 1_024;
pub const ANCHORS: usize = 3;
/// How long a fresh job may wait for a busy node that already holds most of its data.
pub const AFFINITY_PATIENCE_MS: u64 = 2_000;

/// Modules checked per candidate node. The estimate's standard error is at most about
/// 4.5% of the closure's bytes.
const SAMPLE: usize = 128;
const VNODES: u64 = 64;
const CANDIDATES_PER_ANCHOR: usize = 4;
const MAX_CANDIDATES: usize = ANCHORS * CANDIDATES_PER_ANCHOR;
const MAX_WALK_STEPS: usize = 2_048;
/// Using a node one tier larger than needed costs as much as fetching this much.
const TIER_WASTE_BYTES: u64 = 128 << 20;
/// Waiting for a busy node is pointless when the difference is below this.
const DEFER_GAIN_BYTES: u64 = 64 << 20;
/// After this many urgent placements in a row, one ordinary job goes first.
const URGENT_BURST: u32 = 7;
const MAX_DEFERRALS_PER_CALL: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouterError {
    TooManyModules,
    /// The same module appears twice with different sizes.
    ConflictingSize(u64),
    TooManyNodes,
    InvalidSlots,
    DuplicateWorker,
}

impl fmt::Display for RouterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyModules => f.write_str("import closure is too large"),
            Self::ConflictingSize(key) => write!(f, "module {key:016x} has conflicting sizes"),
            Self::TooManyNodes => f.write_str("too many registered nodes"),
            Self::InvalidSlots => f.write_str("slot count out of range"),
            Self::DuplicateWorker => f.write_str("worker is already registered"),
        }
    }
}

impl std::error::Error for RouterError {}

/// One module: its digest key and the total size of its file group, sidecars included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleWeight {
    pub key: u64,
    pub bytes: u64,
}

/// Everything a job needs. Build once, when the job is queued.
#[derive(Clone, Debug)]
pub struct Closure {
    /// At most [`SAMPLE`] modules, largest first, whose weights add up to about
    /// `total_bytes`. Exact for closures of up to `SAMPLE` modules.
    sample: Vec<ModuleWeight>,
    total_bytes: u64,
    anchors: [u64; ANCHORS],
}

impl Closure {
    /// `base` is the shared toolchain and library pack. It counts as missing data but does
    /// not choose anchors unless there is nothing else, because a pack that every job
    /// imports would give every job the same anchors.
    pub fn new(base: &[ModuleWeight], modules: &[ModuleWeight]) -> Result<Self, RouterError> {
        if base.len().saturating_add(modules.len()) > MAX_CLOSURE_MODULES {
            return Err(RouterError::TooManyModules);
        }
        let anchors = anchors(if modules.is_empty() { base } else { modules });
        let mut all: Vec<ModuleWeight> = base.iter().chain(modules).copied().collect();
        all.sort_unstable_by_key(|m| (m.key, m.bytes));
        if let Some(w) = all
            .windows(2)
            .find(|w| w[0].key == w[1].key && w[0].bytes != w[1].bytes)
        {
            return Err(RouterError::ConflictingSize(w[0].key));
        }
        all.dedup();
        all.sort_unstable_by_key(|m| (std::cmp::Reverse(m.bytes), m.key));
        let total_bytes = all.iter().fold(0u64, |sum, m| sum.saturating_add(m.bytes));
        Ok(Self {
            sample: sample(all, total_bytes),
            total_bytes,
            anchors,
        })
    }

    pub fn anchors(&self) -> [u64; ANCHORS] {
        self.anchors
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
}

/// Systematic sampling proportional to size: `SAMPLE` evenly spaced points over the
/// concatenated bytes, each standing for an equal share. Scoring a node then costs the
/// same for any closure size, and every module larger than one share is always checked.
fn sample(modules: Vec<ModuleWeight>, total_bytes: u64) -> Vec<ModuleWeight> {
    if modules.len() <= SAMPLE {
        return modules;
    }
    let share = total_bytes / SAMPLE as u64;
    let mut out: Vec<ModuleWeight> = Vec::with_capacity(SAMPLE);
    let mut end = 0u128;
    let mut point = u128::from(share / 2);
    let mut left = SAMPLE;
    for m in modules {
        end += u128::from(m.bytes);
        let mut bytes = 0u64;
        while left > 0 && point < end {
            bytes = bytes.saturating_add(share);
            point += u128::from(share.max(1));
            left -= 1;
        }
        if bytes > 0 {
            out.push(ModuleWeight { key: m.key, bytes });
        }
    }
    out
}

/// Weighted MinHash by exponential races: two closures share an anchor with probability
/// close to their byte-weighted Jaccard similarity.
fn anchors(modules: &[ModuleWeight]) -> [u64; ANCHORS] {
    let mut out = [0; ANCHORS];
    for (seed, slot) in (1u64..).zip(out.iter_mut()) {
        let salt = mix64(seed);
        let mut best = (f64::INFINITY, 0u64);
        for m in modules {
            // Uniform in (0, 1].
            let u = ((mix64(m.key ^ salt) >> 11) + 1) as f64 / (1u64 << 53) as f64;
            let arrival = -u.ln() / m.bytes.max(1) as f64;
            if arrival < best.0 || (arrival == best.0 && m.key < best.1) {
                best = (arrival, m.key);
            }
        }
        *slot = mix64(best.1 ^ salt.rotate_left(17));
    }
    out
}

#[derive(Clone, Debug)]
pub struct NodeSpec {
    pub worker_id: String,
    pub member_id: String,
    pub tier: MemoryTier,
    pub slots: u32,
    /// Central machines and nodes whose reports are accepted without a second opinion.
    pub trusted: bool,
}

#[derive(Debug)]
struct Node {
    spec: NodeSpec,
    digest: NodeDigest,
    in_flight: u32,
    waiting: bool,
    quarantined: bool,
    draining: bool,
    affinity: bool,
    last_seen_ms: u64,
}

impl Node {
    fn active(&self) -> bool {
        !self.quarantined && !self.draining
    }

    fn ready(&self) -> bool {
        self.active() && self.waiting && self.in_flight < self.spec.slots
    }

    fn allowed(&self, job: &JobDemand) -> bool {
        self.active()
            && self.spec.tier >= job.min_tier
            && (self.spec.trusted || !job.trusted_only)
            && job.submitter.as_deref() != Some(self.spec.member_id.as_str())
            && !job.excluded_members.contains(&self.spec.member_id)
    }

    /// Stops early once the sum passes `limit`; the result is then a lower bound.
    fn missing_bytes(&self, closure: &Closure, limit: u64) -> u64 {
        if !self.affinity {
            return closure.total_bytes;
        }
        let mut missing = 0u64;
        for m in &closure.sample {
            if !self.digest.contains(m.key) {
                missing = missing.saturating_add(m.bytes);
                if missing > limit {
                    break;
                }
            }
        }
        missing
    }

    fn waste(&self, job: &JobDemand) -> u64 {
        let extra = self.spec.tier.as_u8().saturating_sub(job.min_tier.as_u8());
        u64::from(extra) * TIER_WASTE_BYTES
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct TierLoad {
    slots: u64,
    in_flight: u64,
    ready: u32,
    ready_trusted: u32,
}

#[derive(Clone, Debug)]
pub struct JobDemand {
    pub closure: Closure,
    pub min_tier: MemoryTier,
    /// `None` when the Host does not name a submitter; self-verification then cannot be
    /// ruled out and [`Placement::submitter_unknown`] is set.
    pub submitter: Option<String>,
    pub trusted_only: bool,
    pub excluded_members: Vec<String>,
    /// Glue checks: the Host waits about 20 s for them, so they go first and never wait
    /// for a better node.
    pub urgent: bool,
    pub queued_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placement {
    pub worker_id: String,
    pub tier: MemoryTier,
    /// Bytes the node must fetch according to its own digest; an estimate when the closure
    /// has more than 128 modules.
    pub missing_bytes: u64,
    pub total_bytes: u64,
    pub submitter_unknown: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    Assigned(Placement),
    /// A busy node holds much more of the data; retry before the patience runs out.
    Deferred,
    /// No waiting node may run this job.
    NoCapacity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct RingPoint {
    hash: u64,
    node: u32,
}

#[derive(Debug, Default)]
pub struct Router {
    nodes: Vec<Option<Node>>,
    free: Vec<u32>,
    index: HashMap<String, u32>,
    /// `rings[t]` holds every node whose tier is at least `t + 1`.
    rings: [Vec<RingPoint>; 4],
    load: [TierLoad; 4],
    /// Walk stamps, so that visiting a node twice costs one comparison.
    seen: Vec<u64>,
    stamp: u64,
    urgent_streak: u32,
}

fn tier_index(tier: MemoryTier) -> usize {
    usize::from(tier.as_u8() - 1)
}

impl Router {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// The node starts idle, not waiting, and with an empty digest.
    pub fn register(&mut self, spec: NodeSpec, now_ms: u64) -> Result<(), RouterError> {
        if spec.slots == 0 || spec.slots > MAX_SLOTS {
            return Err(RouterError::InvalidSlots);
        }
        if self.index.contains_key(&spec.worker_id) {
            return Err(RouterError::DuplicateWorker);
        }
        if self.index.len() >= MAX_NODES {
            return Err(RouterError::TooManyNodes);
        }
        let id = self.free.pop().unwrap_or_else(|| {
            self.nodes.push(None);
            self.seen.push(0);
            // Bounded by MAX_NODES.
            (self.nodes.len() - 1) as u32
        });
        // Placement on the ring depends only on the worker ID, so a restart of the server
        // or the node keeps its affinity.
        let digest = blake3::hash(spec.worker_id.as_bytes());
        let [a, b, c, d, e, f, g, h, ..] = *digest.as_bytes();
        let origin = u64::from_le_bytes([a, b, c, d, e, f, g, h]);
        for ring in &mut self.rings[..=tier_index(spec.tier)] {
            ring.extend((0..VNODES).map(|v| RingPoint {
                hash: mix64(origin.wrapping_add(v)),
                node: id,
            }));
            ring.sort_unstable();
        }
        self.load[tier_index(spec.tier)].slots += u64::from(spec.slots);
        self.index.insert(spec.worker_id.clone(), id);
        self.nodes[id as usize] = Some(Node {
            spec,
            digest: NodeDigest::new(),
            in_flight: 0,
            waiting: false,
            quarantined: false,
            draining: false,
            affinity: true,
            last_seen_ms: now_ms,
        });
        Ok(())
    }

    pub fn remove(&mut self, worker_id: &str) -> bool {
        // Take the node out of the load totals before dropping it.
        if !self.mutate(worker_id, |n| n.quarantined = true) {
            return false;
        }
        let Some(id) = self.index.remove(worker_id) else {
            return false;
        };
        for ring in &mut self.rings {
            ring.retain(|p| p.node != id);
        }
        self.nodes[id as usize] = None;
        self.free.push(id);
        true
    }

    /// Removes nodes not heard from for more than `max_silence_ms` and returns their IDs.
    pub fn evict_stale(&mut self, now_ms: u64, max_silence_ms: u64) -> Vec<String> {
        let stale: Vec<String> = self
            .nodes
            .iter()
            .flatten()
            .filter(|n| now_ms.saturating_sub(n.last_seen_ms) > max_silence_ms)
            .map(|n| n.spec.worker_id.clone())
            .collect();
        for worker in &stale {
            self.remove(worker);
        }
        stale
    }

    fn node(&self, id: u32) -> Option<&Node> {
        self.nodes.get(id as usize)?.as_ref()
    }

    fn account(load: &mut [TierLoad; 4], node: &Node, add: bool) {
        if !node.active() {
            return;
        }
        let t = &mut load[tier_index(node.spec.tier)];
        let ready = u32::from(node.ready());
        let trusted = u32::from(node.ready() && node.spec.trusted);
        let (slots, in_flight) = (u64::from(node.spec.slots), u64::from(node.in_flight));
        if add {
            t.slots += slots;
            t.in_flight += in_flight;
            t.ready += ready;
            t.ready_trusted += trusted;
        } else {
            t.slots -= slots;
            t.in_flight -= in_flight;
            t.ready -= ready;
            t.ready_trusted -= trusted;
        }
    }

    /// The only way node load or status changes, so the totals cannot drift.
    fn mutate(&mut self, worker_id: &str, change: impl FnOnce(&mut Node)) -> bool {
        let Some(&id) = self.index.get(worker_id) else {
            return false;
        };
        let Some(node) = self.nodes.get_mut(id as usize).and_then(Option::as_mut) else {
            return false;
        };
        Self::account(&mut self.load, node, false);
        change(node);
        Self::account(&mut self.load, node, true);
        true
    }

    /// Records a heartbeat.
    pub fn touch(&mut self, worker_id: &str, now_ms: u64) -> bool {
        self.mutate(worker_id, |n| n.last_seen_ms = n.last_seen_ms.max(now_ms))
    }

    /// Whether the node has an open claim that a placement can answer.
    pub fn set_waiting(&mut self, worker_id: &str, waiting: bool) -> bool {
        self.mutate(worker_id, |n| n.waiting = waiting)
    }

    pub fn set_quarantined(&mut self, worker_id: &str, quarantined: bool) -> bool {
        self.mutate(worker_id, |n| n.quarantined = quarantined)
    }

    pub fn set_draining(&mut self, worker_id: &str, draining: bool) -> bool {
        self.mutate(worker_id, |n| n.draining = draining)
    }

    /// With affinity off, every module counts as missing whatever the digest claims.
    pub fn set_affinity(&mut self, worker_id: &str, affinity: bool) -> bool {
        self.mutate(worker_id, |n| n.affinity = affinity)
    }

    /// Restores the lease count after a restart. Values above the slot count are kept.
    pub fn set_in_flight(&mut self, worker_id: &str, in_flight: u32) -> bool {
        self.mutate(worker_id, |n| n.in_flight = in_flight)
    }

    /// Records that a placement became a lease and consumed the node's open claim.
    pub fn commit(&mut self, worker_id: &str) -> bool {
        self.mutate(worker_id, |n| {
            n.in_flight = n.in_flight.saturating_add(1);
            n.waiting = false;
        })
    }

    /// Records the end of a lease, whatever its outcome.
    pub fn release(&mut self, worker_id: &str) -> bool {
        self.mutate(worker_id, |n| n.in_flight = n.in_flight.saturating_sub(1))
    }

    pub fn digest_mut(&mut self, worker_id: &str) -> Option<&mut NodeDigest> {
        let id = *self.index.get(worker_id)?;
        Some(&mut self.nodes.get_mut(id as usize)?.as_mut()?.digest)
    }

    fn totals(&self, min_tier: MemoryTier) -> TierLoad {
        let mut sum = TierLoad::default();
        for t in &self.load[tier_index(min_tier)..] {
            sum.slots += t.slots;
            sum.in_flight += t.in_flight;
            sum.ready += t.ready;
            sum.ready_trusted += t.ready_trusted;
        }
        sum
    }

    /// Whether one more job keeps the node within `ceil(1.25 * average load)`, where the
    /// average includes the new job and is weighted by slots.
    fn within_bound(node: &Node, totals: &TierLoad) -> bool {
        let share = 5 * u128::from(totals.in_flight + 1) * u128::from(node.spec.slots);
        let bound = share.div_ceil(4 * u128::from(totals.slots.max(1)));
        u128::from(node.in_flight) < bound
    }

    /// Picks a node without changing any load; call [`Router::commit`] once leased.
    pub fn route(&mut self, job: &JobDemand, now_ms: u64) -> Route {
        let totals = self.totals(job.min_tier);
        let ready = if job.trusted_only {
            totals.ready_trusted
        } else {
            totals.ready
        };
        if ready == 0 {
            return Route::NoCapacity;
        }
        let mut candidates: Vec<u32> = Vec::with_capacity(MAX_CANDIDATES);
        let mut busy: Vec<u32> = Vec::with_capacity(ANCHORS);
        self.walk(job, &totals, &mut candidates, &mut busy);
        if candidates.is_empty() || ready as usize <= MAX_CANDIDATES {
            self.scan(job, &mut candidates);
        }

        let mut best: Option<(u64, u32)> = None;
        for &id in &candidates {
            let Some(node) = self.node(id) else { continue };
            let waste = node.waste(job);
            let limit = best.map_or(u64::MAX, |(score, _)| score);
            if waste > limit {
                continue;
            }
            let missing = node.missing_bytes(&job.closure, limit - waste);
            let score = missing.saturating_add(waste);
            let better = match best.and_then(|(s, b)| Some((s, self.node(b)?))) {
                None => true,
                Some((s, b)) => {
                    let load = |n: &Node, other: &Node| {
                        u64::from(n.in_flight) * u64::from(other.spec.slots)
                    };
                    score < s || (score == s && load(node, b) < load(b, node))
                }
            };
            if better {
                best = Some((score, id));
            }
        }
        let Some((score, node)) = best.and_then(|(s, id)| Some((s, self.node(id)?))) else {
            return Route::NoCapacity;
        };

        let waited = now_ms.saturating_sub(job.queued_at_ms);
        if !job.urgent && waited < AFFINITY_PATIENCE_MS && score > DEFER_GAIN_BYTES {
            let target = (score / 2).min(score - DEFER_GAIN_BYTES);
            let worth_waiting = busy.iter().filter_map(|&id| self.node(id)).any(|n| {
                let waste = n.waste(job);
                waste <= target && n.missing_bytes(&job.closure, target) <= target - waste
            });
            if worth_waiting {
                return Route::Deferred;
            }
        }
        Route::Assigned(Placement {
            worker_id: node.spec.worker_id.clone(),
            tier: node.spec.tier,
            missing_bytes: score - node.waste(job),
            total_bytes: job.closure.total_bytes,
            submitter_unknown: job.submitter.is_none(),
        })
    }

    /// Collects ready nodes clockwise from each anchor, plus the nearest busy one.
    fn walk(
        &mut self,
        job: &JobDemand,
        totals: &TierLoad,
        candidates: &mut Vec<u32>,
        busy: &mut Vec<u32>,
    ) {
        self.stamp += 1;
        let ring = &self.rings[tier_index(job.min_tier)];
        for anchor in job.closure.anchors {
            let start = ring.partition_point(|p| p.hash < anchor);
            let mut found = 0;
            let mut primary_busy = false;
            for step in 0..ring.len().min(MAX_WALK_STEPS) {
                let id = ring[(start + step) % ring.len()].node;
                let seen = &mut self.seen[id as usize];
                if *seen == self.stamp {
                    continue;
                }
                *seen = self.stamp;
                let Some(node) = self.nodes[id as usize].as_ref() else {
                    continue;
                };
                if !node.allowed(job) {
                    continue;
                }
                if !node.ready() {
                    if !primary_busy {
                        primary_busy = true;
                        busy.push(id);
                    }
                } else if Self::within_bound(node, totals) {
                    candidates.push(id);
                    found += 1;
                    if found == CANDIDATES_PER_ANCHOR {
                        break;
                    }
                }
            }
        }
    }

    /// Finds ready nodes the walk missed. The load bound is dropped here: leaving a free
    /// node idle while a job waits helps nobody.
    fn scan(&self, job: &JobDemand, candidates: &mut Vec<u32>) {
        let count = self.nodes.len();
        if count == 0 {
            return;
        }
        let start = (job.closure.anchors[0] % count as u64) as usize;
        for step in 0..count {
            if candidates.len() >= MAX_CANDIDATES {
                return;
            }
            let id = (start + step) % count;
            if let Some(node) = &self.nodes[id] {
                if node.ready() && node.allowed(job) && !candidates.contains(&(id as u32)) {
                    candidates.push(id as u32);
                }
            }
        }
    }

    /// Routes the first job that can run now and returns its index in `jobs`.
    ///
    /// Urgent jobs go first, then the oldest. After seven urgent placements in a
    /// row the oldest ordinary job gets one turn. A job that no waiting node can take never
    /// blocks the jobs behind it.
    pub fn route_next(&mut self, jobs: &[&JobDemand], now_ms: u64) -> Option<(usize, Placement)> {
        let ordinary_first = self.urgent_streak >= URGENT_BURST;
        let mut order: Vec<usize> = (0..jobs.len()).collect();
        order.sort_by_key(|&i| (jobs[i].urgent == ordinary_first, jobs[i].queued_at_ms));
        let mut deferred = 0;
        for i in order {
            match self.route(jobs[i], now_ms) {
                Route::Assigned(placement) => {
                    let overtakes = jobs[i].urgent && jobs.iter().any(|j| !j.urgent);
                    self.urgent_streak = if overtakes {
                        self.urgent_streak.saturating_add(1)
                    } else {
                        0
                    };
                    return Some((i, placement));
                }
                Route::Deferred => {
                    deferred += 1;
                    if deferred >= MAX_DEFERRALS_PER_CALL {
                        return None;
                    }
                }
                Route::NoCapacity => {}
            }
        }
        None
    }
}

#[cfg(test)]
#[path = "chbl_router_tests.rs"]
mod tests;
