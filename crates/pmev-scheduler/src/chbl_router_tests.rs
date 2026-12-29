use super::MemoryTier::{T1_16G as T1, T2_32G as T2, T3_64G as T3, T4_128G as T4};
use super::*;
use crate::digest::{Baseline, BaselineFilter, MAX_REPORTED_KEYS};

const MIB: u64 = 1 << 20;

fn module(key: u64, mib: u64) -> ModuleWeight {
    ModuleWeight {
        key: mix64(key),
        bytes: mib * MIB,
    }
}

fn closure(keys: std::ops::Range<u64>, mib: u64) -> Closure {
    let modules: Vec<_> = keys.map(|k| module(k, mib)).collect();
    Closure::new(&[], &modules).unwrap()
}

fn job(closure: Closure) -> JobDemand {
    JobDemand {
        submitter: Some("submitter".into()),
        ..JobDemand::new(Arc::new(closure), T1)
    }
}

fn add(router: &mut Router, id: &str, tier: MemoryTier, slots: u32) {
    let spec = NodeSpec {
        worker_id: id.into(),
        member_id: format!("m-{id}"),
        tier,
        slots,
        trusted: false,
    };
    router.register(spec, 0).unwrap();
    router.set_waiting(id, true);
}

fn cache(router: &mut Router, id: &str, generation: u64, closure: &Closure) {
    let keys: Vec<u64> = closure.sample.iter().map(|m| m.key).collect();
    let baseline = Baseline {
        incarnation: 1,
        generation,
        covers_seq: 0,
        filter: BaselineFilter::build(&keys).unwrap(),
    };
    router.apply_baseline(id, baseline).unwrap().unwrap();
}

fn placed(route: Route) -> Placement {
    match route {
        Route::Assigned(p) => p,
        other => panic!("expected a placement, got {other:?}"),
    }
}

fn chosen(router: &mut Router, job: &JobDemand, now: u64) -> String {
    placed(router.route(job, now)).worker_id
}

/// Recomputes the load totals from scratch.
fn check_totals(router: &Router) {
    let mut expected = [TierLoad::default(); 4];
    for node in router.nodes.iter().flatten() {
        Router::account(&mut expected, node, true);
    }
    assert_eq!(format!("{expected:?}"), format!("{:?}", router.load));
}

#[test]
fn an_empty_eligibility_mask_skips_all_walks_without_consuming_a_slot() {
    let mut router = Router::default();
    add(&mut router, "available", T2, 1);
    let mut eligible = job(closure(1..3, 2));
    eligible.preferred_tier = T2;
    eligible.hold_until_ms = 200;
    let mut no_class = eligible.clone();
    no_class.classes = 0;
    let mut no_environment = eligible.clone();
    no_environment.environments = 0;
    no_environment.urgent = true;
    let before = router.stamp;
    for request in [&no_class, &no_environment] {
        assert_eq!(router.route(request, 100), Route::NoCapacity);
    }
    assert_eq!(router.stamp, before);
    let placed = router.route_all(&[no_class, no_environment, eligible], 100);
    assert_eq!(placed.len(), 1);
    assert_eq!(placed[0].0, 2);
    assert_eq!(placed[0].1.worker_id, "available");
    check_totals(&router);
}

#[test]
fn closures_are_deduplicated_and_validated() {
    let c = Closure::new(&[module(1, 5)], &[module(2, 9), module(1, 5), module(2, 9)]).unwrap();
    assert_eq!(c.total_bytes(), 14 * MIB);
    assert_eq!(c.sample, [module(2, 9), module(1, 5)]);
    assert_eq!(
        Closure::new(&[module(1, 5)], &[module(1, 6)]).unwrap_err(),
        RouterError::ConflictingSize(mix64(1))
    );
    let many: Vec<_> = (0..=MAX_CLOSURE_MODULES as u64)
        .map(|k| module(k, 1))
        .collect();
    assert_eq!(
        Closure::new(&[], &many).unwrap_err(),
        RouterError::TooManyModules
    );
    let huge = [1, 2].map(|key| ModuleWeight {
        key,
        bytes: u64::MAX,
    });
    assert_eq!(Closure::new(&[], &huge).unwrap().total_bytes(), u64::MAX);
    Closure::new(&[], &[]).unwrap();
}

#[test]
fn sampled_cost_stays_close_to_the_exact_cost() {
    let mut x = 3;
    let modules: Vec<_> = (0..8_000u64)
        .map(|k| {
            x = mix64(x);
            ModuleWeight {
                key: mix64(k),
                bytes: (1 << (14 + x % 10)) + (x >> 50),
            }
        })
        .collect();
    let c = Closure::new(&[], &modules).unwrap();
    assert!(c.sample.len() <= SAMPLE);
    let weight: u64 = c.sample.iter().map(|m| m.bytes).sum();
    assert!(weight <= c.total_bytes() && c.total_bytes() - weight < SAMPLE as u64);
    let mut r = Router::new();
    add(&mut r, "a", T1, 1);
    for percent in [0, 10, 50, 90, 100] {
        let (held, lost): (Vec<_>, Vec<_>) =
            modules.iter().partition(|m| mix64(m.key) % 100 < percent);
        let keys: Vec<u64> = held.iter().map(|m: &ModuleWeight| m.key).collect();
        let baseline = Baseline {
            incarnation: 1,
            generation: percent + 1,
            covers_seq: 0,
            filter: BaselineFilter::build(&keys).unwrap(),
        };
        r.apply_baseline("a", baseline).unwrap().unwrap();
        let exact: u64 = lost.iter().map(|m: &ModuleWeight| m.bytes).sum();
        let estimate = placed(r.route(&job(c.clone()), u64::MAX)).missing_bytes;
        let error = exact.abs_diff(estimate) as f64 / c.total_bytes() as f64;
        assert!(error < 0.15, "{percent}%: error {error}");
    }
    // Zero-size modules must not loop or divide by zero.
    let empty: Vec<_> = (0..500).map(|key| ModuleWeight { key, bytes: 0 }).collect();
    assert_eq!(Closure::new(&[], &empty).unwrap().total_bytes(), 0);
}

#[test]
fn anchors_track_weighted_similarity_and_ignore_the_shared_base() {
    let base: Vec<_> = (0..50).map(|k| module(k, 100)).collect();
    let agreement = |shared_mib: u64| {
        let mut same = 0;
        for i in 0..400u64 {
            let k = 1_000 + i * 10;
            // One shared module against one private module of 10 MiB on each side.
            let shared = module(k, shared_mib);
            let a = Closure::new(&base, &[shared, module(k + 1, 10)]).unwrap();
            let b = Closure::new(&base, &[module(k + 2, 10), shared]).unwrap();
            same += (0..ANCHORS)
                .filter(|&j| a.anchors[j] == b.anchors[j])
                .count();
        }
        same as f64 / (400 * ANCHORS) as f64
    };
    // Weighted Jaccard: 80 / 100 and 5 / 25.
    assert!((agreement(80) - 0.8).abs() < 0.05);
    assert!((agreement(5) - 0.2).abs() < 0.05);
}

#[test]
fn fewest_missing_bytes_wins_over_module_count() {
    let mut r = Router::new();
    add(&mut r, "many-small", T1, 1);
    add(&mut r, "one-big", T1, 1);
    let small: Vec<_> = (0..50).map(|k| module(k, 1)).collect();
    let big = module(99, 500);
    cache(&mut r, "many-small", 1, &Closure::new(&[], &small).unwrap());
    cache(&mut r, "one-big", 1, &Closure::new(&[], &[big]).unwrap());
    let j = job(Closure::new(&[big], &small).unwrap());
    let p = placed(r.route(&j, 0));
    assert_eq!(p.worker_id, "one-big");
    // Filter false positives can only lower the reported amount.
    assert!(p.missing_bytes <= 50 * MIB && p.missing_bytes > 40 * MIB);
    assert_eq!(p.total_bytes, 550 * MIB);
}

#[test]
fn ineligible_nodes_are_never_chosen() {
    let mut r = Router::new();
    let c = closure(0..10, 100);
    for (id, tier) in [
        ("low", T1),
        ("own", T3),
        ("bad", T3),
        ("out", T3),
        ("gone", T3),
    ] {
        add(&mut r, id, tier, 1);
        cache(&mut r, id, 1, &c);
    }
    r.set_quarantined("bad", true);
    r.set_draining("gone", true);
    let mut j = job(c);
    j.min_tier = T2;
    j.submitter = Some("m-own".into());
    j.excluded_members = vec!["m-out".into()];
    assert_eq!(r.route(&j, 0), Route::NoCapacity);
    add(&mut r, "fresh", T4, 1);
    assert_eq!(chosen(&mut r, &j, u64::MAX), "fresh");
    j.trusted_only = true;
    assert_eq!(r.route(&j, u64::MAX), Route::NoCapacity);
    let spec = NodeSpec {
        worker_id: "center".into(),
        member_id: "m-center".into(),
        tier: T4,
        slots: 1,
        trusted: true,
    };
    r.register(spec, 0).unwrap();
    r.set_waiting("center", true);
    assert_eq!(chosen(&mut r, &j, u64::MAX), "center");
    j.submitter = None;
    assert!(placed(r.route(&j, u64::MAX)).submitter_unknown);
}

/// Every rule of `Store::claim` that the router can check, for both kinds of node.
#[test]
fn members_environments_and_limits_are_respected() {
    let c = closure(0..3, 1);
    let open = job(c.clone());
    let rejected = |trusted: bool, change: fn(&mut JobDemand)| {
        let mut r = Router::new();
        let spec = NodeSpec {
            worker_id: "w".into(),
            member_id: "Alice".into(),
            tier: T2,
            slots: 4,
            trusted,
        };
        r.register(spec, 0).unwrap();
        let offer = Offer {
            classes: 0b0110,
            memory_cap_mb: 4_096,
            memory_class: None,
            environments: 0b0011,
        };
        assert!(r.set_offer("w", offer));
        let mut j = open.clone();
        j.classes = 0b0100;
        j.environments = 0b0010;
        j.peak_ram_mb = 4_096;
        assert_eq!(chosen(&mut r, &j, u64::MAX), "w");
        change(&mut j);
        let route = r.route(&j, u64::MAX);
        assert_eq!(
            r.route_all(&[j], u64::MAX).is_empty(),
            route == Route::NoCapacity
        );
        route == Route::NoCapacity
    };
    for trusted in [false, true] {
        assert!(rejected(trusted, |j| j.classes = 0b1001));
        assert!(rejected(trusted, |j| j.peak_ram_mb = 4_097));
        assert!(rejected(trusted, |j| j.submitter = Some("aLICE".into())));
        assert!(rejected(trusted, |j| j.spent_members = vec!["alice".into()]));
        assert!(rejected(trusted, |j| j.environments = 0b0100));
        assert!(rejected(trusted, |j| j.environments = 0));
        assert!(rejected(trusted, |j| j.barred_workers = vec!["w".into()]));
        assert!(!rejected(trusted, |j| j.environments = 0b0001));
        // Only this list spares trusted nodes.
        let excluded = rejected(trusted, |j| j.excluded_members = vec!["ALICE".into()]);
        assert_eq!(excluded, !trusted);
    }
}

/// However long it has waited, a job nobody can run goes to nobody and holds up nothing.
#[test]
fn jobs_without_a_capable_node_do_not_block_the_others() {
    let mut r = Router::new();
    for i in 0..4 {
        add(&mut r, &format!("n{i}"), T1, 1);
        let offer = Offer {
            environments: 0b01,
            ..Offer::default()
        };
        assert!(r.set_offer(&format!("n{i}"), offer));
    }
    let mut jobs = Vec::new();
    for k in 0..100 {
        let mut stuck = job(closure(k..k + 1, 1));
        stuck.environments = 0b10;
        stuck.urgent = k % 2 == 0;
        jobs.push(stuck);
    }
    for k in 0..4 {
        let mut fine = job(closure(k..k + 1, 1));
        fine.environments = 0b01;
        fine.queued_at_ms = u64::MAX - 1;
        jobs.push(fine);
    }
    let mut placed: Vec<usize> = r
        .route_all(&jobs, u64::MAX)
        .into_iter()
        .map(|(index, _)| index)
        .collect();
    placed.sort_unstable();
    assert_eq!(placed, [100, 101, 102, 103]);
}

#[test]
fn a_batch_gives_each_node_one_job_and_balances() {
    let mut r = Router::new();
    for i in 0..10 {
        add(&mut r, &format!("n{i}"), T1, 4);
    }
    let jobs: Vec<_> = (0..25).map(|k| job(closure(k * 9..k * 9 + 9, 1))).collect();
    let placed = r.route_all(&jobs, u64::MAX);
    let order: Vec<usize> = placed.iter().map(|(i, _)| *i).collect();
    assert_eq!(order, (0..10).collect::<Vec<_>>());
    let workers: std::collections::HashSet<_> = placed.iter().map(|(_, p)| &p.worker_id).collect();
    assert_eq!(workers.len(), 10);
    assert!(r.route_all(&jobs, u64::MAX).is_empty());
    r.clear_waiting();
    r.set_offer("n3", Offer::default());
    check_totals(&r);
    assert_eq!(r.route_all(&jobs, u64::MAX)[0].1.worker_id, "n3");
}

/// The budget holds for any number of nodes, and untrusted ones cannot use all of it.
#[test]
fn digests_share_one_memory_budget() {
    const BUDGET: usize = 4 << 20;
    let mut r = Router::with_digest_budget(BUDGET);
    let keys: Vec<u64> = (0..MAX_REPORTED_KEYS as u64).map(mix64).collect();
    let filter = BaselineFilter::build(&keys).unwrap();
    let fill = |r: &mut Router, id: &str, trusted: bool| {
        let spec = NodeSpec {
            worker_id: id.into(),
            member_id: id.into(),
            tier: T1,
            slots: 1,
            trusted,
        };
        r.register(spec, 0).unwrap();
        let wanted = r.wants_baseline(id);
        let baseline = Baseline {
            incarnation: 1,
            generation: 1,
            covers_seq: 0,
            filter: filter.clone(),
        };
        r.apply_baseline(id, baseline).unwrap().unwrap();
        let held = r.digest(id).unwrap().contains(keys[0]);
        // Whatever is asked for also fits.
        assert!(held || !wanted);
        held
    };
    let crowd = (0..200)
        .filter(|i| fill(&mut r, &format!("u{i}"), false))
        .count();
    // Three quarters of the budget, at 9 bits and a little more per key.
    assert!((70..90).contains(&crowd), "{crowd}");
    assert!(!r.wants_baseline("u199"));
    assert!(fill(&mut r, "center", true));
    assert!(r.digest_bytes() <= BUDGET);
    // Leaving makes room again.
    for i in 0..10 {
        r.remove(&format!("u{i}"));
    }
    assert!(r.wants_baseline("u199"));
    r.reset_digest("center");
    for i in 10..200 {
        r.remove(&format!("u{i}"));
    }
    assert_eq!((r.digest_bytes(), r.untrusted_digest_bytes), (0, 0));
}

#[test]
fn losing_affinity_removes_the_benefit_of_a_forged_digest() {
    let mut r = Router::new();
    let c = closure(0..10, 100);
    add(&mut r, "liar", T1, 1);
    add(&mut r, "honest", T1, 1);
    cache(&mut r, "liar", 1, &c);
    cache(&mut r, "honest", 1, &closure(0..5, 100));
    let j = job(c);
    assert_eq!(chosen(&mut r, &j, 0), "liar");
    r.set_affinity("liar", false);
    assert_eq!(chosen(&mut r, &j, 0), "honest");
}

#[test]
fn smaller_tier_is_preferred_until_the_data_saving_is_large() {
    let mut r = Router::new();
    add(&mut r, "small", T1, 1);
    add(&mut r, "large", T4, 1);
    let c = closure(0..10, 10);
    cache(&mut r, "large", 1, &c);
    // 100 MiB saved against three extra tiers.
    assert_eq!(chosen(&mut r, &job(c), 0), "small");
    let c = closure(0..10, 100);
    cache(&mut r, "large", 2, &c);
    let p = placed(r.route(&job(c), 0));
    assert_eq!((p.worker_id.as_str(), p.missing_bytes), ("large", 0));
}

/// After one report of too little memory, see decision D35.
#[test]
fn a_preferred_tier_is_tried_first_but_binds_nobody() {
    let mut r = Router::new();
    add(&mut r, "small", T1, 1);
    add(&mut r, "large", T3, 1);
    let j = JobDemand {
        preferred_tier: T2,
        hold_until_ms: 30_000,
        ..job(closure(0..4, 100))
    };
    // The saved download does not outweigh another run out of memory.
    cache(&mut r, "small", 1, &j.closure);
    assert_eq!(chosen(&mut r, &j, 0), "large");
    // Online, but not asking for work: wait a little.
    r.set_waiting("large", false);
    assert_eq!(r.route(&j, 29_999), Route::NoCapacity);
    assert_eq!(chosen(&mut r, &j, 30_000), "small");
    // A larger node that may not run the job is no reason to wait.
    let excluded = JobDemand {
        excluded_members: vec!["m-large".into()],
        ..j.clone()
    };
    assert_eq!(chosen(&mut r, &excluded, 0), "small");
    r.remove("large");
    assert_eq!(chosen(&mut r, &j, 0), "small");
}

#[test]
fn bounded_load_holds_for_a_single_hot_closure() {
    let mut r = Router::new();
    let c = closure(0..10, 100);
    for i in 0..40 {
        add(&mut r, &format!("n{i}"), T1, 16);
    }
    // Only one node has the data, so affinity alone would send everything there.
    cache(&mut r, "n0", 1, &c);
    let j = job(c);
    for placed_so_far in 1..=400u64 {
        let id = chosen(&mut r, &j, u64::MAX);
        r.commit(&id);
        r.set_waiting(&id, true);
        let max = r.nodes.iter().flatten().map(|n| n.in_flight).max().unwrap();
        let bound = (1.25 * placed_so_far as f64 / 40.0).ceil() as u32;
        assert!(max <= bound, "{max} > {bound} after {placed_so_far}");
        check_totals(&r);
    }
}

#[test]
fn fresh_jobs_wait_briefly_for_the_node_with_the_data() {
    let mut r = Router::new();
    let c = closure(0..10, 100);
    add(&mut r, "warm", T1, 1);
    add(&mut r, "cold", T1, 1);
    cache(&mut r, "warm", 1, &c);
    r.commit("warm");
    let mut j = job(c);
    j.queued_at_ms = 1_000;
    assert_eq!(
        r.route(&j, 1_000 + AFFINITY_PATIENCE_MS - 1),
        Route::Deferred
    );
    // A clock that runs backwards must not panic.
    assert_eq!(r.route(&j, 0), Route::Deferred);
    assert_eq!(chosen(&mut r, &j, 1_000 + AFFINITY_PATIENCE_MS), "cold");
    j.urgent = true;
    assert_eq!(chosen(&mut r, &j, 1_000), "cold");
}

#[test]
fn one_free_node_among_many_busy_ones_is_found() {
    let mut r = Router::new();
    for i in 0..500 {
        add(&mut r, &format!("n{i}"), T1, 1);
        if i != 321 {
            r.commit(&format!("n{i}"));
        }
    }
    for k in 0..50 {
        let j = job(closure(k * 10..k * 10 + 10, 1));
        assert_eq!(chosen(&mut r, &j, 0), "n321");
    }
}

#[test]
fn unplaceable_jobs_do_not_block_the_queue() {
    let mut r = Router::new();
    add(&mut r, "a", T1, 1);
    let mut heavy = job(closure(0..5, 1));
    heavy.min_tier = T4;
    let mut jobs = vec![heavy; 200];
    jobs.push(job(closure(0..5, 1)));
    let placed = r.route_all(&jobs, 20);
    assert_eq!(placed.len(), 1);
    assert_eq!((placed[0].0, placed[0].1.worker_id.as_str()), (200, "a"));
    // The placement took the only slot.
    assert!(r.route_all(&jobs, u64::MAX).is_empty());
}

#[test]
fn urgent_jobs_go_first_without_starving_the_rest() {
    let mut r = Router::new();
    add(&mut r, "a", T1, 1);
    let first = job(closure(0..5, 1));
    let second = job(closure(5..9, 1));
    let mut glue = job(closure(0..5, 1));
    glue.urgent = true;
    glue.queued_at_ms = 100;
    let jobs = [first, second, glue];
    let picks: Vec<usize> = (0..16)
        .map(|_| {
            r.release("a");
            r.set_waiting("a", true);
            let placed = r.route_all(&jobs, 20_000);
            assert_eq!(placed.len(), 1);
            placed[0].0
        })
        .collect();
    assert_eq!(picks, [2, 2, 2, 2, 2, 2, 2, 0, 2, 2, 2, 2, 2, 2, 2, 0]);
}

#[test]
fn registration_limits_and_removal_keep_state_consistent() {
    let mut r = Router::new();
    let spec = |slots| NodeSpec {
        worker_id: "a".into(),
        member_id: "m".into(),
        tier: T2,
        slots,
        trusted: true,
    };
    assert_eq!(r.register(spec(0), 0), Err(RouterError::InvalidSlots));
    assert_eq!(
        r.register(spec(MAX_SLOTS + 1), 0),
        Err(RouterError::InvalidSlots)
    );
    r.register(spec(1), 0).unwrap();
    assert_eq!(r.register(spec(1), 0), Err(RouterError::DuplicateWorker));
    add(&mut r, "b", T4, 2);
    r.set_in_flight("b", u32::MAX);
    r.release("a");
    r.touch("b", 100);
    check_totals(&r);
    assert_eq!(r.evict_stale(100, 50), ["a"]);
    assert!(!r.remove("a") && !r.commit("a") && r.digest("a").is_none());
    check_totals(&r);
    // The freed index is reused without inheriting ring points or state.
    add(&mut r, "c", T1, 1);
    assert_eq!(r.rings.each_ref().map(Vec::len), [128, 64, 64, 64]);
    assert_eq!(chosen(&mut r, &job(closure(0..3, 1)), 0), "c");
    r.remove("b");
    r.remove("c");
    assert!(r.is_empty() && r.rings.iter().all(Vec::is_empty));
    assert_eq!(r.route(&job(closure(0..3, 1)), 0), Route::NoCapacity);
    check_totals(&r);
}

#[test]
fn batched_joins_and_expiry_preserve_clockwise_placement() {
    let mut lazy = Router::new();
    let mut eager = Router::new();
    for wave in 0..3 {
        for n in 0..96 {
            let id = format!("node-{wave}-{n}");
            for router in [&mut lazy, &mut eager] {
                add(router, &id, MemoryTier::ALL[n % 4], 2);
                if n % 3 == 0 {
                    router.touch(&id, 100);
                }
            }
            for ring in &mut eager.rings {
                ring.sort_unstable();
            }
            eager.unsorted.fill(false);
        }
        let expired = lazy.evict_stale(100, 50);
        assert_eq!(expired.len(), 64);
        for id in expired {
            assert!(eager.remove(&id));
        }
        check_totals(&lazy);
        for tier in MemoryTier::ALL.into_iter().rev() {
            for k in 0..32 {
                let request = JobDemand {
                    min_tier: tier,
                    preferred_tier: tier,
                    ..job(closure(k..k + 4, 1))
                };
                let expected = placed(eager.route(&request, 101));
                assert_eq!(placed(lazy.route(&request, 101)), expected);
            }
            let t = tier_index(tier);
            assert!(!lazy.unsorted[t]);
            assert_eq!(lazy.rings[t], eager.rings[t]);
        }
    }
}

#[test]
fn random_operations_never_panic_or_drift() {
    let mut r = Router::new();
    let tiers = MemoryTier::ALL;
    let mut x = 42;
    let mut rnd = |n: u64| {
        x = mix64(x);
        x % n
    };
    for now in 0..20_000 {
        let id = format!("n{}", rnd(30));
        match rnd(10) {
            0 => {
                let spec = NodeSpec {
                    worker_id: id.clone(),
                    member_id: format!("m{}", rnd(10)),
                    tier: tiers[rnd(4) as usize],
                    slots: 1 + rnd(4) as u32,
                    trusted: rnd(5) == 0,
                };
                let _ = r.register(spec, now);
            }
            1 => {
                r.remove(&id);
            }
            2 => {
                r.set_quarantined(&id, rnd(3) == 0);
            }
            3 => {
                r.release(&id);
            }
            4 => {
                r.set_draining(&id, rnd(3) == 0);
            }
            5 | 6 => {
                r.set_waiting(&id, true);
            }
            _ => {
                let k = rnd(50);
                let mut j = job(closure(k..k + 5, 10));
                j.min_tier = tiers[rnd(4) as usize];
                j.trusted_only = rnd(4) == 0;
                j.submitter = Some(format!("m{}", rnd(10)));
                match r.route(&j, u64::MAX) {
                    Route::Assigned(p) => {
                        let node = r.node(r.index[&p.worker_id]).unwrap();
                        assert!(node.ready() && node.allowed(&j));
                        r.commit(&p.worker_id);
                    }
                    // Work-conserving: nothing suitable was free.
                    _ => assert!(!r.nodes.iter().flatten().any(|n| n.ready() && n.allowed(&j))),
                }
            }
        }
        check_totals(&r);
    }
}

/// 60 nodes, 40 projects with a skewed popularity, room for 4 projects per node. Affinity
/// must beat uniformly random placement by a wide margin. This is a model, not a
/// measurement of real traffic.
#[test]
fn affinity_beats_random_placement_in_simulation() {
    fn simulate(affine: bool) -> f64 {
        let projects: Vec<Closure> = (0..40u64)
            .map(|p| closure(p * 100..p * 100 + 20, 10))
            .collect();
        let ids: Vec<String> = (0..60).map(|i| format!("n{i}")).collect();
        let mut r = Router::new();
        for id in &ids {
            add(&mut r, id, T1, 1);
        }
        let mut held: Vec<Vec<usize>> = vec![Vec::new(); 60];
        let mut running = std::collections::VecDeque::new();
        let (mut warm, mut total) = (0, 0);
        let mut x = 7;
        for step in 0..6_000u64 {
            x = mix64(x);
            let u = (x >> 11) as f64 / (1u64 << 53) as f64;
            let project = (u * u * 40.0) as usize;
            let j = job(projects[project].clone());
            let worker = if affine {
                chosen(&mut r, &j, u64::MAX)
            } else {
                let free: Vec<&String> = ids
                    .iter()
                    .filter(|id| r.node(r.index[*id]).unwrap().ready())
                    .collect();
                free[(mix64(x) % free.len() as u64) as usize].clone()
            };
            let n = r.index[&worker] as usize;
            if step >= 1_000 {
                total += 1;
                warm += usize::from(held[n].contains(&project));
            }
            held[n].retain(|&p| p != project);
            held[n].push(project);
            if held[n].len() > 4 {
                held[n].remove(0);
            }
            let modules: Vec<_> = held[n]
                .iter()
                .flat_map(|&p| projects[p].sample.clone())
                .collect();
            cache(
                &mut r,
                &worker,
                step + 1,
                &Closure::new(&[], &modules).unwrap(),
            );
            r.commit(&worker);
            running.push_back(worker);
            // Half of the nodes are busy at any time.
            if running.len() > 30 {
                let done = running.pop_front().unwrap();
                r.release(&done);
                r.set_waiting(&done, true);
            }
        }
        f64::from(warm as u32) / f64::from(total as u32)
    }
    let (affine, random) = (simulate(true), simulate(false));
    println!("warm placements: affinity {affine:.3}, random {random:.3}");
    assert!(
        affine > 0.8 && affine > random + 0.4,
        "{affine} vs {random}"
    );
}
