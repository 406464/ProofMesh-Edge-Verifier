//! Quorum-DAS：流程、恶意输入，以及概率公式与实际代码的对照。
//!
//! `docs/QUORUM_THREAT_MODEL.md` 中的数值表由 `tables()` 生成，`document_matches_formulas`
//! 检查文档没有与公式脱节。重新生成：
//! `cargo test -p pmev-scheduler --test quorum_das_test print_tables -- --ignored --nocapture`

use pmev_cas::bao_verify::{Outboard, GROUP_LEN};
use pmev_contract::{
    edge_v2::{LocalVerdict, ReceiptSummary, TrustState},
    pm_v1::Outcome,
};
use pmev_scheduler::{quorum_das::*, stealth_canary::RandomSource};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::OnceLock,
};

const REV: &str = "07954486ef74b383fd9a522983a9822d0af9f8cd";
const HOUR: u64 = 3_600_000;

/// 可复现的随机源，并记录取用次数。
struct Rng {
    state: u64,
    calls: usize,
}

impl Rng {
    fn new(state: u64) -> Self {
        Self { state, calls: 0 }
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    fn chance(&mut self, p: f64) -> bool {
        (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64) < p
    }
}

impl RandomSource for Rng {
    fn next_u64(&mut self) -> u64 {
        self.calls += 1;
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

fn node(i: usize) -> Candidate {
    Candidate {
        worker_id: format!("draft-{i:012x}"),
        member_id: format!("member{i}"),
        machine_id: format!("machine{i}"),
        network: format!("10.{i}"),
        os: ["linux", "windows", "macos"][i % 3].into(),
        kernel_build: ["k0", "k1", "k2"][i % 3].into(),
        trust: TrustState::Active,
        available: true,
    }
}

fn pool(n: usize) -> Vec<Candidate> {
    (0..n).map(node).collect()
}

fn job() -> JobBinding {
    JobBinding {
        lane_id: "l1".into(),
        request_id: "pmjob-1".into(),
        content_sha256: "a".repeat(64),
        environment_id: "env".into(),
        target_type_sha256: vec!["b".repeat(64)],
    }
}

fn policy() -> Policy {
    Policy::new([REV.to_owned()].into(), ["6".repeat(40)].into())
}

/// 不要求系统与内核互异，用于核对只含成员比例的公式。
fn plain_policy() -> Policy {
    Policy {
        min_distinct_os: 1,
        min_distinct_kernels: 1,
        ..policy()
    }
}

fn admission() -> Admission {
    Admission::new(
        CenterLimit::Memory {
            limit_bytes: 10,
            observed_bytes: 10,
        },
        false,
    )
    .unwrap()
}

fn open(pool: &[Candidate], policy: Policy, rng: &mut Rng) -> Result<Quorum, QuorumError> {
    let exclusions = Exclusions {
        submitter: Some("someone-else".into()),
        ..Exclusions::default()
    };
    Quorum::open(
        admission(),
        job(),
        policy,
        pool,
        &exclusions,
        10 * HOUR,
        0,
        rng,
    )
}

/// 一份略大于直传上限的“证明”。内容是任意字节，恰好说明抽查不看内容。
struct Blob {
    data: Vec<u8>,
    tree: Outboard,
    encoded: Vec<u8>,
}

fn blob() -> &'static Blob {
    static BLOB: OnceLock<Blob> = OnceLock::new();
    BLOB.get_or_init(|| {
        let data: Vec<u8> = (0..16 * 1024 * 1024 + 20_001u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
            .collect();
        let tree = Outboard::create(&data).unwrap();
        let encoded = tree.encode();
        Blob {
            data,
            tree,
            encoded,
        }
    })
}

fn summary() -> ReceiptSummary {
    ReceiptSummary {
        kernel_git_rev: REV.into(),
        verdict: LocalVerdict::TaintedVerified,
        target_type_sha256: job().target_type_sha256,
        axioms: ["propext".to_owned()].into(),
        taint_reasons: ["olean_base".to_owned()].into(),
    }
}

fn accept_with(summary: ReceiptSummary) -> Ballot {
    Ballot::Accept {
        kproof_sha256: "c".repeat(64),
        kproof_size_bytes: blob().data.len() as u64,
        bao_root_hash: blob().tree.root().to_hex().to_string(),
        public_olean_sha256: "d".repeat(64),
        receipt_summary: summary,
        official_lean_commit: "6".repeat(40),
    }
}

fn accept() -> Ballot {
    accept_with(summary())
}

fn reject() -> Ballot {
    Ballot::Reject {
        rejected_by: Checker::OfficialLean,
    }
}

fn opening(tag: usize, ballot: Ballot) -> Opening {
    Opening {
        nonce: [tag as u8; 32],
        ballot,
    }
}

fn ids(q: &Quorum) -> Vec<String> {
    q.voters().map(|c| c.worker_id.clone()).collect()
}

/// 全体承诺并揭示给定的选票。
fn vote(q: &mut Quorum, ballots: Vec<Ballot>, rng: &mut Rng) {
    let voters = ids(q);
    let openings: Vec<Opening> = ballots
        .into_iter()
        .enumerate()
        .map(|(i, b)| opening(i, b))
        .collect();
    for (w, o) in voters.iter().zip(&openings) {
        q.commit(w, commitment(q.id(), q.job(), w, o), 1).unwrap();
    }
    for (w, o) in voters.iter().zip(openings) {
        q.reveal(w, o, 2, rng).unwrap();
    }
}

fn slices(groups: &[u64]) -> Vec<Vec<u8>> {
    groups
        .iter()
        .map(|g| {
            let start = *g as usize * GROUP_LEN;
            blob().data[start..(start + GROUP_LEN).min(blob().data.len())].to_vec()
        })
        .collect()
}

fn answer(q: &mut Quorum, worker: &str, now: u64) -> Result<(), QuorumError> {
    let groups = q.challenge(worker).unwrap().groups;
    q.answer_audit(worker, &blob().encoded, &slices(&groups), now)
}

fn in_audit(seed: u64) -> (Quorum, Vec<String>) {
    let mut rng = Rng::new(seed);
    let mut q = open(&pool(9), policy(), &mut rng).unwrap();
    vote(&mut q, vec![accept(); 3], &mut rng);
    assert_eq!(q.phase(), Phase::Audit);
    let voters = ids(&q);
    (q, voters)
}

// ------------------------------------------------------------------ 准入与选取

#[test]
fn admission_needs_a_measured_center_limit() {
    let memory = |limit_bytes, observed_bytes| CenterLimit::Memory {
        limit_bytes,
        observed_bytes,
    };
    assert_eq!(
        Admission::new(memory(10, 9), false),
        Err(QuorumError::WithinCenterLimits)
    );
    assert_eq!(
        Admission::new(memory(0, 9), false),
        Err(QuorumError::WithinCenterLimits)
    );
    assert_eq!(
        Admission::new(memory(10, 10), true),
        Err(QuorumError::GlueJob)
    );
    let time = CenterLimit::Time {
        limit_ms: 5,
        observed_ms: 6,
    };
    assert!(Admission::new(time, false).is_ok());
}

#[test]
fn voters_differ_in_every_dimension() {
    let mut rng = Rng::new(1);
    // 成员、机器、网络各自大量重复。
    let nodes: Vec<Candidate> = (0..120)
        .map(|i| Candidate {
            member_id: format!("{}{}", if i % 2 == 0 { "M" } else { "m" }, i / 4),
            machine_id: format!("machine{}", i / 3),
            network: format!("10.{}", i % 7),
            ..node(i)
        })
        .collect();
    for _ in 0..300 {
        let q = open(&nodes, policy(), &mut rng).unwrap();
        let v: Vec<&Candidate> = q.voters().collect();
        assert_eq!(v.len(), 3);
        for field in [
            |c: &Candidate| c.member_id.to_lowercase(),
            |c: &Candidate| c.machine_id.clone(),
            |c: &Candidate| c.network.clone(),
            |c: &Candidate| c.os.clone(),
            |c: &Candidate| c.kernel_build.clone(),
        ] {
            assert_eq!(v.iter().map(|c| field(c)).collect::<BTreeSet<_>>().len(), 3);
        }
    }
}

#[test]
fn missing_diversity_is_an_error_not_a_relaxation() {
    let mut rng = Rng::new(2);
    let refuse = |nodes: Vec<Candidate>, rng: &mut Rng| {
        assert_eq!(
            open(&nodes, policy(), rng).unwrap_err(),
            QuorumError::NotEnoughDiverseVoters
        );
    };
    refuse(Vec::new(), &mut rng);
    refuse(pool(2), &mut rng);
    for change in [
        |c: &mut Candidate| c.os = "linux".into(),
        |c: &mut Candidate| c.kernel_build = "k".into(),
        |c: &mut Candidate| c.network = "10.0".into(),
        |c: &mut Candidate| c.machine_id = "same".into(),
        |c: &mut Candidate| c.member_id = "same".into(),
        |c: &mut Candidate| c.trust = TrustState::Probation,
        |c: &mut Candidate| c.trust = TrustState::Quarantined,
        |c: &mut Candidate| c.available = false,
    ] {
        let mut nodes = pool(30);
        nodes.iter_mut().for_each(change);
        refuse(nodes, &mut rng);
    }
}

#[test]
fn submitter_side_is_excluded_transitively() {
    let mut rng = Rng::new(3);
    let mut nodes = pool(12);
    // 提交者的离线机器上还有 member1；member1 的另一台机器上还有 member2；
    // member3 与 member2 同网段；member4 接过这一单；member5 是另行得知的关联成员。
    nodes[0].member_id = "Submitter".into();
    nodes[0].available = false;
    nodes[1].machine_id = "machine0".into();
    let mut second = node(20);
    second.member_id = "MEMBER1".into();
    nodes[2].machine_id = "machine20".into();
    nodes[3].network = nodes[2].network.clone();
    nodes.push(second);
    let exclusions = Exclusions {
        submitter: Some("submitter".into()),
        linked_members: ["Member5".to_owned()].into(),
        prior_workers: [nodes[4].worker_id.clone()].into(),
    };
    let mut seen = BTreeSet::new();
    for _ in 0..300 {
        let q = Quorum::open(
            admission(),
            job(),
            plain_policy(),
            &nodes,
            &exclusions,
            HOUR,
            0,
            &mut rng,
        )
        .unwrap();
        seen.extend(q.voters().map(|c| c.member_id.clone()));
    }
    let expected: BTreeSet<String> = (6..12).map(|i| format!("member{i}")).collect();
    assert_eq!(seen, expected);
}

#[test]
fn extra_machines_buy_no_extra_chance() {
    let mut rng = Rng::new(4);
    let mut nodes = pool(20);
    for i in 100..300 {
        nodes.push(Candidate {
            member_id: "member0".into(),
            ..node(i)
        });
    }
    let trials = 6_000;
    let hits = (0..trials)
        .filter(|_| {
            open(&nodes, plain_policy(), &mut rng)
                .unwrap()
                .voters()
                .any(|c| c.member_id == "member0")
        })
        .count();
    close(hits, trials, 3.0 / 20.0);
}

// ------------------------------------------------------------------ 承诺与揭示

#[test]
fn commitment_binds_every_input() {
    let id = [1; 32];
    let base = commitment(&id, &job(), "w", &opening(0, accept()));
    let mut seen = BTreeSet::from([base]);
    let mut differs = |c: [u8; 32]| assert!(seen.insert(c));
    differs(commitment(&[2; 32], &job(), "w", &opening(0, accept())));
    differs(commitment(&id, &job(), "v", &opening(0, accept())));
    differs(commitment(&id, &job(), "w", &opening(1, accept())));
    for rejected_by in [Checker::Elaboration, Checker::Sieve, Checker::OfficialLean] {
        differs(commitment(
            &id,
            &job(),
            "w",
            &opening(0, Ballot::Reject { rejected_by }),
        ));
    }
    for change in [
        |j: &mut JobBinding| j.lane_id.push('x'),
        |j: &mut JobBinding| j.request_id.push('x'),
        |j: &mut JobBinding| j.content_sha256 = "e".repeat(64),
        |j: &mut JobBinding| j.environment_id.push('x'),
        |j: &mut JobBinding| j.target_type_sha256.push("e".repeat(64)),
        // 字段边界不可移动。
        |j: &mut JobBinding| {
            j.lane_id = "l1p".into();
            j.request_id = "mjob-1".into();
        },
    ] {
        let mut j = job();
        change(&mut j);
        differs(commitment(&id, &j, "w", &opening(0, accept())));
    }
    // 选票的每个 JSON 叶子都要影响承诺，新增字段若漏进哈希会在这里失败。
    let json = serde_json::to_value(accept()).unwrap();
    let edits = [
        ("/kproof_sha256", serde_json::json!("e".repeat(64))),
        ("/kproof_size_bytes", serde_json::json!(1)),
        ("/bao_root_hash", serde_json::json!("e".repeat(64))),
        ("/public_olean_sha256", serde_json::json!("e".repeat(64))),
        ("/official_lean_commit", serde_json::json!("e".repeat(40))),
        (
            "/receipt_summary/kernel_git_rev",
            serde_json::json!("e".repeat(40)),
        ),
        ("/receipt_summary/verdict", serde_json::json!("verified")),
        ("/receipt_summary/target_type_sha256", serde_json::json!([])),
        ("/receipt_summary/axioms", serde_json::json!([])),
        ("/receipt_summary/taint_reasons", serde_json::json!([])),
    ];
    let leaves =
        json.as_object().unwrap().len() - 2 + json["receipt_summary"].as_object().unwrap().len();
    assert_eq!(edits.len(), leaves);
    for (path, value) in edits {
        let mut changed = json.clone();
        *changed.pointer_mut(path).unwrap() = value;
        let ballot = serde_json::from_value(changed).unwrap();
        differs(commitment(&id, &job(), "w", &opening(0, ballot)));
    }
}

#[test]
fn openings_must_match_and_commitments_are_final() {
    let mut rng = Rng::new(5);
    let mut q = open(&pool(9), policy(), &mut rng).unwrap();
    let other = open(&pool(9), policy(), &mut rng).unwrap();
    let v = ids(&q);
    let c = |q: &Quorum, w: &str, tag| commitment(q.id(), q.job(), w, &opening(tag, accept()));

    assert_eq!(
        q.commit("stranger", [0; 32], 1),
        Err(QuorumError::NotAVoter)
    );
    assert_eq!(
        q.reveal(&v[0], opening(0, accept()), 1, &mut rng),
        Err(QuorumError::WrongPhase)
    );
    let first = c(&q, &v[0], 0);
    q.commit(&v[0], first, 1).unwrap();
    q.commit(&v[0], first, 1).unwrap();
    assert_eq!(
        q.commit(&v[0], [9; 32], 1),
        Err(QuorumError::CommitmentConflict)
    );
    // 照抄别人的承诺，以及拿另一场的承诺。
    q.commit(&v[1], first, 1).unwrap();
    q.commit(&v[2], c(&other, &v[2], 2), 1).unwrap();
    assert_eq!(q.phase(), Phase::Reveal);
    assert_eq!(
        q.commit(&v[0], [9; 32], 1),
        Err(QuorumError::CommitmentConflict)
    );
    assert_eq!(q.report_fault(&v[0], 1), Err(QuorumError::WrongPhase));
    for (worker, tag, ballot) in [
        (0, 0, reject()),
        (0, 7, accept()),
        (1, 0, accept()),
        (2, 2, accept()),
    ] {
        assert_eq!(
            q.reveal(&v[worker], opening(tag, ballot), 1, &mut rng),
            Err(QuorumError::BadOpening)
        );
    }
    q.reveal(&v[0], opening(0, accept()), 1, &mut rng).unwrap();
    q.advance(HOUR);
    assert_eq!(
        q.terminal(),
        Some(&Terminal::Incomplete {
            missing: v[1..].to_vec()
        })
    );
}

#[test]
fn seed_is_drawn_only_after_the_last_reveal() {
    let mut rng = Rng::new(6);
    let mut q = open(&pool(9), policy(), &mut rng).unwrap();
    let v = ids(&q);
    let calls = rng.calls;
    for (i, w) in v.iter().enumerate() {
        q.commit(w, commitment(q.id(), q.job(), w, &opening(i, accept())), 1)
            .unwrap();
    }
    for (i, w) in v[..2].iter().enumerate() {
        q.reveal(w, opening(i, accept()), 1, &mut rng).unwrap();
        assert!(q.challenge(w).is_none());
    }
    assert_eq!(rng.calls, calls);
    // 同一份记录、同样的选票，只有此刻的随机数不同，题目就不同。
    let mut twin = q.clone();
    q.reveal(&v[2], opening(2, accept()), 1, &mut rng).unwrap();
    twin.reveal(&v[2], opening(2, accept()), 1, &mut Rng::new(999))
        .unwrap();
    let groups = |q: &Quorum, w: &str| q.challenge(w).unwrap().groups;
    assert_ne!(groups(&q, &v[0]), groups(&twin, &v[0]));
    assert_ne!(groups(&q, &v[0]), groups(&q, &v[1]));
}

// ------------------------------------------------------------------ 裁定

#[test]
fn no_terminal_is_a_pass() {
    // 常量属于类型而不是某个取值，所以没有哪种终态能例外。
    const _: () = assert!(matches!(Terminal::OUTCOME, Outcome::InfraFault));
    let (mut q, v) = in_audit(7);
    for w in &v {
        answer(&mut q, w, 3).unwrap();
    }
    let Some(Terminal::Endorsed(e)) = q.terminal() else {
        panic!("{:?}", q.terminal());
    };
    assert_eq!(
        (e.distinct_os, e.distinct_kernels, e.replacements),
        (3, 3, 0)
    );
    assert!(e.submitter_known);
    assert_eq!(e.ballots.len(), 3);
}

#[test]
fn one_objection_outweighs_two_colluders() {
    let mut rng = Rng::new(8);
    let mut run = |ballots| {
        let mut q = open(&pool(9), policy(), &mut rng).unwrap();
        vote(&mut q, ballots, &mut rng);
        (ids(&q), q.terminal().cloned())
    };
    let (v, t) = run(vec![accept(), reject(), accept()]);
    assert_eq!(
        t,
        Some(Terminal::Disputed {
            rejecting: vec![v[1].clone()],
            invalid: vec![]
        })
    );
    assert_eq!(run(vec![reject(); 3]).1, Some(Terminal::RejectedByAll));
}

#[test]
fn unsound_or_inconsistent_accepts_are_disputed() {
    let mut rng = Rng::new(9);
    let mut run = |ballot: Ballot| {
        let mut q = open(&pool(9), policy(), &mut rng).unwrap();
        vote(&mut q, vec![accept(), accept(), ballot], &mut rng);
        let v = ids(&q);
        (v, q.terminal().cloned())
    };
    let json = serde_json::to_value(accept()).unwrap();
    let edits = [
        ("/kproof_sha256", serde_json::json!("C".repeat(64))),
        ("/kproof_size_bytes", serde_json::json!(16 * 1024 * 1024)),
        ("/kproof_size_bytes", serde_json::json!(u64::MAX)),
        ("/bao_root_hash", serde_json::json!("")),
        ("/official_lean_commit", serde_json::json!("7".repeat(40))),
        (
            "/receipt_summary/kernel_git_rev",
            serde_json::json!("7".repeat(40)),
        ),
        ("/receipt_summary/verdict", serde_json::json!("verified")),
        (
            "/receipt_summary/target_type_sha256",
            serde_json::json!(["e".repeat(64)]),
        ),
        ("/receipt_summary/axioms", serde_json::json!(["sorryAx"])),
    ];
    for (path, value) in edits {
        let mut changed = json.clone();
        *changed.pointer_mut(path).unwrap() = value;
        let (v, t) = run(serde_json::from_value(changed).unwrap());
        let expected = Terminal::Disputed {
            rejecting: vec![],
            invalid: vec![v[2].clone()],
        };
        assert_eq!(t, Some(expected), "{path}");
    }
    // 各自成立但互不一致。
    for (path, value) in [
        ("/public_olean_sha256", serde_json::json!("e".repeat(64))),
        ("/receipt_summary/axioms", serde_json::json!([])),
        (
            "/receipt_summary/taint_reasons",
            serde_json::json!(["other"]),
        ),
    ] {
        let mut changed = json.clone();
        *changed.pointer_mut(path).unwrap() = value;
        let expected = Terminal::Disputed {
            rejecting: vec![],
            invalid: vec![],
        };
        assert_eq!(
            run(serde_json::from_value(changed).unwrap()).1,
            Some(expected),
            "{path}"
        );
    }
}

#[test]
fn different_kernels_may_agree() {
    let mut rng = Rng::new(10);
    let mut p = policy();
    p.sieve_revisions.insert("7".repeat(40));
    let mut q = open(&pool(9), p, &mut rng).unwrap();
    let other = ReceiptSummary {
        kernel_git_rev: "7".repeat(40),
        ..summary()
    };
    vote(
        &mut q,
        vec![accept(), accept_with(other), accept()],
        &mut rng,
    );
    assert_eq!(q.phase(), Phase::Audit);
}

// ------------------------------------------------------------------ 超时与换人

#[test]
fn faults_and_silence_bring_unrelated_replacements_until_the_budget_ends() {
    let mut rng = Rng::new(11);
    let mut q = open(&pool(12), policy(), &mut rng).unwrap();
    let first = ids(&q);
    q.commit(&first[1], [1; 32], 0).unwrap();
    q.report_fault(&first[0], 1).unwrap();
    let second = ids(&q);
    assert!(!first.contains(&second[0]));
    assert_eq!(second[1..], first[1..]);
    assert_eq!(q.voters().map(|c| &c.os).collect::<BTreeSet<_>>().len(), 3);
    assert_eq!(q.commit(&first[0], [1; 32], 2), Err(QuorumError::NotAVoter));
    // first[2] 先到期；接替者的时限从换人时算起。
    let due = q.next_deadline_ms().unwrap();
    q.advance(due);
    let third = ids(&q);
    assert_eq!((&third[1], third[2] != second[2]), (&first[1], true));
    assert!(q.next_deadline_ms().unwrap() > due);
    // 预算是两次，第三次即终止。
    q.advance(due + HOUR);
    assert_eq!(q.terminal(), Some(&Terminal::Unavailable));
}

#[test]
fn the_overall_deadline_caps_every_window() {
    let mut rng = Rng::new(12);
    let open_until = |deadline, now, rng: &mut Rng| {
        Quorum::open(
            admission(),
            job(),
            policy(),
            &pool(9),
            &Exclusions::default(),
            deadline,
            now,
            rng,
        )
    };
    assert!(open_until(5, 5, &mut rng).is_err());
    let mut q = open_until(1_000, 0, &mut rng).unwrap();
    assert_eq!(q.next_deadline_ms(), Some(1_000));
    q.advance(1_000);
    assert_eq!(q.terminal(), Some(&Terminal::Unavailable));
    let q = open_until(u64::MAX, u64::MAX - 1, &mut rng).unwrap();
    assert_eq!(q.next_deadline_ms(), Some(u64::MAX));
}

// ------------------------------------------------------------------ 抽查

#[test]
fn audits_reject_wrong_bytes_and_silence() {
    let (base, v) = in_audit(13);
    let groups = base.challenge(&v[0]).unwrap().groups;
    assert_eq!(groups.len(), 65);
    let good = slices(&groups);
    let mut flipped = good.clone();
    flipped[40][7] ^= 1;
    let mut swapped = good.clone();
    swapped.swap(0, 1);
    let mut short = good.clone();
    short.pop();
    let mut empty = good.clone();
    empty[3].clear();
    let mut tree = blob().encoded.clone();
    tree[100] ^= 1;
    for (outboard, groups) in [
        (&blob().encoded, &flipped),
        (&blob().encoded, &swapped),
        (&blob().encoded, &short),
        (&blob().encoded, &empty),
        (&blob().encoded, &Vec::new()),
        (&tree, &good),
        (&Vec::new(), &good),
    ] {
        let mut q = base.clone();
        for _ in 0..MAX_AUDIT_ATTEMPTS {
            assert_eq!(
                q.answer_audit(&v[0], outboard, groups, 3),
                Err(QuorumError::AuditMismatch)
            );
        }
        assert_eq!(
            q.terminal(),
            Some(&Terminal::AuditFailed {
                mismatched: vec![v[0].clone()],
                unanswered: vec![]
            })
        );
        assert_eq!(
            q.answer_audit(&v[0], &blob().encoded, &good, 3),
            Err(QuorumError::WrongPhase)
        );
    }
    // 一次损坏后重传成功；另一人答错过；第三人始终不答。
    let mut q = base.clone();
    assert!(q.answer_audit(&v[0], &tree, &good, 3).is_err());
    answer(&mut q, &v[0], 3).unwrap();
    assert!(q.answer_audit(&v[1], &tree, &good, 3).is_err());
    q.advance(HOUR);
    assert_eq!(
        q.terminal(),
        Some(&Terminal::AuditFailed {
            mismatched: vec![v[1].clone()],
            unanswered: vec![v[2].clone()]
        })
    );
}

#[test]
fn a_false_size_claim_fails_the_audit() {
    for delta in [-1i64, 1, GROUP_LEN as i64] {
        let mut rng = Rng::new(14);
        let mut q = open(&pool(9), policy(), &mut rng).unwrap();
        let mut ballot = accept();
        if let Ballot::Accept {
            kproof_size_bytes, ..
        } = &mut ballot
        {
            *kproof_size_bytes = kproof_size_bytes.checked_add_signed(delta).unwrap();
        }
        vote(&mut q, vec![ballot; 3], &mut rng);
        let w = ids(&q)[0].clone();
        let groups = q.challenge(&w).unwrap().groups;
        let held = blob().data.len().div_ceil(GROUP_LEN) as u64;
        let data = slices(
            &groups
                .iter()
                .map(|g| (*g).min(held - 1))
                .collect::<Vec<_>>(),
        );
        assert_eq!(
            q.answer_audit(&w, &blob().encoded, &data, 3),
            Err(QuorumError::AuditMismatch)
        );
    }
}

/// 本测试记录一个事实，不是期望的性质：三个串通者提交任意字节，保管完好，
/// 就能通过全部抽查。所以 `Endorsed` 不得当作证明。
#[test]
fn complete_garbage_passes_every_audit() {
    assert!(!blob().data.starts_with(b"KPRF"));
    let (mut q, v) = in_audit(15);
    for w in &v {
        answer(&mut q, w, 3).unwrap();
    }
    assert!(matches!(q.terminal(), Some(Terminal::Endorsed(_))));
}

#[test]
fn audit_groups_are_distinct_uniform_and_include_the_last() {
    let seed = |i: u64| *blake3::hash(&i.to_le_bytes()).as_bytes();
    assert!(audit_groups(&seed(0), "w", 0, 5).is_empty());
    assert_eq!(audit_groups(&seed(0), "w", 1, 5), [0]);
    assert_eq!(audit_groups(&seed(0), "w", 6, 5), [0, 1, 2, 3, 4, 5]);
    assert_eq!(
        audit_groups(&seed(0), "w", u64::MAX, usize::MAX).len(),
        1_025
    );
    let trials = 20_000;
    let mut pairs: BTreeMap<Vec<u64>, usize> = BTreeMap::new();
    for i in 0..trials {
        let g = audit_groups(&seed(i), "w", 7, 2);
        assert_eq!((g.len(), g[2]), (3, 6));
        *pairs.entry(g[..2].to_vec()).or_default() += 1;
    }
    assert_eq!(pairs.len(), 15);
    for hits in pairs.into_values() {
        close(hits, trials as usize, 1.0 / 15.0);
    }
}

#[test]
fn state_survives_a_restart() {
    let (q, v) = in_audit(16);
    let mut back: Quorum = serde_json::from_str(&serde_json::to_string(&q).unwrap()).unwrap();
    assert_eq!(back, q);
    for w in &v {
        answer(&mut back, w, 3).unwrap();
    }
    assert_eq!(back.phase(), Phase::Done);
}

/// 随机操作序列：不得 panic；只有全体真实接受且答完抽查时才可能 `Endorsed`；终态不再变化。
#[test]
fn random_operations_keep_the_invariants() {
    let mut endorsed = 0;
    for round in 0..400u64 {
        let mut rng = Rng::new(round * 7_919);
        let mut q = open(&pool(12), policy(), &mut rng).unwrap();
        let honest_ballots = rng.below(3) > 0;
        let mut opened: BTreeMap<String, Ballot> = BTreeMap::new();
        let mut answered = BTreeSet::new();
        let mut now = 0;
        for step in 0..60 {
            let before = q.terminal().cloned();
            let w = match rng.below(20) {
                0 => "stranger".to_owned(),
                _ => ids(&q)[rng.below(3)].clone(),
            };
            // 选票由节点决定，同一节点前后一致。
            let tag = w.bytes().map(usize::from).sum::<usize>();
            let ballot = if honest_ballots || tag % 4 != 0 {
                accept()
            } else {
                reject()
            };
            now += [0, 1, 1_000, 200_000][rng.below(if step % 9 == 0 { 4 } else { 3 })];
            match rng.below(8) {
                0 if rng.below(10) == 0 => {
                    let _ = q.report_fault(&w, now);
                }
                0..=2 => {
                    let c = commitment(q.id(), q.job(), &w, &opening(tag, ballot));
                    let _ = q.commit(&w, c, now);
                }
                3 | 4 => {
                    if q.reveal(&w, opening(tag, ballot.clone()), now, &mut rng)
                        .is_ok()
                    {
                        opened.insert(w, ballot);
                    }
                }
                5 | 6 if q.challenge(&w).is_some() => {
                    if answer(&mut q, &w, now).is_ok() {
                        answered.insert(w);
                    }
                }
                _ => {
                    let _ = q.answer_audit(&w, &[1; 64], &[vec![], vec![0; 9]], now);
                }
            }
            if before.is_some() {
                assert_eq!(q.terminal().cloned(), before);
            }
        }
        if let Some(Terminal::Endorsed(_)) = q.terminal() {
            endorsed += 1;
            for w in ids(&q) {
                assert!(answered.contains(&w) && opened[&w] == accept());
            }
        }
    }
    assert!(endorsed > 10, "{endorsed}");
}

// ------------------------------------------------------------------ 概率

/// 观测频率与理论值之差不超过 5 个标准差。种子固定，结果可复现。
fn close(hits: usize, trials: usize, p: f64) {
    let n = trials as f64;
    let sigma = (p * (1.0 - p) / n).sqrt();
    let seen = hits as f64 / n;
    assert!(
        (seen - p).abs() <= 5.0 * sigma + 1e-12,
        "seen {seen}, expected {p}"
    );
}

fn choose(n: u64, k: u64) -> f64 {
    if k > n {
        return 0.0;
    }
    (0..k).map(|i| (n - i) as f64 / (i + 1) as f64).product()
}

/// 从 `m` 人（其中 `c` 个串通）里不放回抽 `n` 人，至少 `k` 个串通的概率。
fn at_least(m: u64, c: u64, n: u64, k: u64) -> f64 {
    (k..=n)
        .map(|i| choose(c, i) * choose(m - c, n - i) / choose(m, n))
        .sum()
}

/// `total` 组中缺 `missing` 组，不放回抽 `samples` 组一组都没碰到的概率。
fn unseen(total: u64, missing: u64, samples: u64) -> f64 {
    (0..samples)
        .map(|i| (total - missing).saturating_sub(i) as f64 / (total - i) as f64)
        .product()
}

fn colluding(m: usize, c: usize) -> Vec<Candidate> {
    let mut nodes = pool(m);
    for bad in &mut nodes[..c] {
        bad.member_id.insert_str(0, "bad-");
    }
    nodes
}

fn bad(c: &Candidate) -> bool {
    c.member_id.starts_with("bad-")
}

#[test]
fn panel_capture_matches_the_formula() {
    let mut rng = Rng::new(17);
    let (m, c, trials) = (60, 24, 12_000);
    let nodes = colluding(m, c);
    let (mut all, mut majority) = (0, 0);
    for _ in 0..trials {
        let q = open(&nodes, plain_policy(), &mut rng).unwrap();
        let k = q.voters().filter(|c| bad(c)).count();
        all += usize::from(k == 3);
        majority += usize::from(k >= 2);
    }
    close(all, trials, at_least(m as u64, c as u64, 3, 3));
    close(majority, trials, at_least(m as u64, c as u64, 3, 2));
}

/// 攻击者能让诚实节点掉线：名单里有诚实节点就阻断它，直到换人预算用完。
#[test]
fn blocking_honest_voters_matches_the_formula() {
    let mut rng = Rng::new(18);
    let (m, c, trials) = (60, 24, 8_000);
    let nodes = colluding(m, c);
    let mut captured = 0;
    for _ in 0..trials {
        let mut q = open(&nodes, plain_policy(), &mut rng).unwrap();
        while q.phase() == Phase::Commit {
            let honest = q.voters().find(|c| !bad(c)).map(|c| c.worker_id.clone());
            let Some(w) = honest else {
                captured += 1;
                break;
            };
            q.report_fault(&w, 1).unwrap();
        }
    }
    close(captured, trials, at_least(m as u64, c as u64, 5, 3));
}

/// 要求系统互异时，稀少的系统会放大串通者的机会：概率是各系统内串通比例之积。
#[test]
fn rare_platforms_favour_colluders() {
    let mut rng = Rng::new(19);
    let mut nodes = pool(60);
    for (i, c) in nodes.iter_mut().enumerate() {
        // 30 个 linux 中 6 个串通，27 个 windows 中 6 个，3 个 macos 全是。
        let (os, is_bad) = match i {
            0..=29 => ("linux", i < 6),
            30..=56 => ("windows", i < 36),
            _ => ("macos", true),
        };
        c.os = os.into();
        if is_bad {
            c.member_id.insert_str(0, "bad-");
        }
    }
    let policy = Policy {
        min_distinct_kernels: 1,
        ..policy()
    };
    let trials = 12_000;
    let hits = (0..trials)
        .filter(|_| {
            open(&nodes, policy.clone(), &mut rng)
                .unwrap()
                .voters()
                .all(bad)
        })
        .count();
    let p = 6.0 / 30.0 * 6.0 / 27.0;
    assert!(p > 3.0 * at_least(60, 15, 3, 3));
    close(hits, trials, p);
}

/// 缺字节的造假者被抽查漏过的频率，用实际的选组函数。
#[test]
fn missing_bytes_escape_as_often_as_the_formula_says() {
    let (total, trials) = (500u64, 20_000);
    for (missing, samples) in [(5u64, 64usize), (50, 16), (250, 4)] {
        let escaped = (0..trials as u64)
            .filter(|i| {
                let seed = *blake3::hash(&i.to_le_bytes()).as_bytes();
                // 末组必查，所以造假者会保留它；其余 total - 1 组中缺前 missing 组。
                audit_groups(&seed, "w", total, samples)
                    .iter()
                    .all(|g| *g >= missing)
            })
            .count();
        close(escaped, trials, unseen(total - 1, missing, samples as u64));
    }
}

/// 端到端：错误证明，诚实节点反对，串通者接受且保管完整字节；另以概率 a 全量复核。
#[test]
fn false_acceptance_matches_the_end_to_end_formula() {
    let mut rng = Rng::new(20);
    let (m, c, a, trials) = (30, 18, 0.05, 1_500);
    let nodes = colluding(m, c);
    let (mut endorsed, mut undetected) = (0, 0);
    for _ in 0..trials {
        let mut q = open(
            &nodes,
            Policy {
                audit_groups: 2,
                ..plain_policy()
            },
            &mut rng,
        )
        .unwrap();
        let ballots = q
            .voters()
            .map(|c| if bad(c) { accept() } else { reject() })
            .collect();
        vote(&mut q, ballots, &mut rng);
        if q.phase() == Phase::Audit {
            for w in ids(&q) {
                answer(&mut q, &w, 3).unwrap();
            }
        }
        if let Some(Terminal::Endorsed(_)) = q.terminal() {
            endorsed += 1;
            undetected += usize::from(!rng.chance(a));
        }
    }
    let p = at_least(m as u64, c as u64, 3, 3);
    close(endorsed, trials, p);
    close(undetected, trials, p * (1.0 - a));
}

// ------------------------------------------------------------------ 文档中的表

fn pct(p: f64) -> String {
    if p == 0.0 || p >= 0.001 {
        format!("{:.2}%", p * 100.0)
    } else {
        format!("{:.1e}", p)
    }
}

fn tables() -> Vec<String> {
    let m = 200;
    let mut rows = vec![
        "| 串通比例 | 本实现：3 票全体一致 | 计划书：2-of-3 | 首票由串通者自选，2-of-3 | 全体一致，且可阻断诚实节点（换人 2 次） |".to_owned(),
        "|---|---|---|---|---|".to_owned(),
    ];
    for percent in [1, 5, 10, 20, 30, 50] {
        let c = m * percent / 100;
        rows.push(format!(
            "| {percent}% | {} | {} | {} | {} |",
            pct(at_least(m, c, 3, 3)),
            pct(at_least(m, c, 3, 2)),
            pct(at_least(m - 1, c - 1, 2, 1)),
            pct(at_least(m, c, 5, 3)),
        ));
    }
    rows.push("| 持有字节的比例 | 抽 16 组 | 抽 64 组 | 抽 256 组 |".into());
    rows.push("|---|---|---|---|".into());
    // 1 GiB 证明，65536 组，末组必查且假定造假者持有。
    let total = 65_535;
    for (label, missing) in [
        ("0", 65_535),
        ("50%", 32_768),
        ("90%", 6_554),
        ("99%", 655),
        ("只缺 1 组", 1),
        ("100%（内容是错的）", 0),
    ] {
        rows.push(format!(
            "| {label} | {} | {} | {} |",
            pct(unseen(total, missing, 16)),
            pct(unseen(total, missing, 64)),
            pct(unseen(total, missing, 256)),
        ));
    }
    rows.push(
        "| 重查的声明数（共 10000） | 1 处错误漏过 | 10 处错误漏过 | 100 处错误漏过 |".into(),
    );
    rows.push("|---|---|---|---|".into());
    for samples in [64, 500, 5_000, 10_000] {
        rows.push(format!(
            "| {samples} | {} | {} | {} |",
            pct(unseen(10_000, 1, samples)),
            pct(unseen(10_000, 10, samples)),
            pct(unseen(10_000, 100, samples)),
        ));
    }
    rows.push("| 串通比例 | 尝试 1 次 | 尝试 100 次 | 尝试 1000 次 |".into());
    rows.push("|---|---|---|---|".into());
    for percent in [5, 10, 20] {
        let p = at_least(m, m * percent / 100, 3, 3);
        let any = |n: i32| pct(1.0 - (1.0 - p).powi(n));
        rows.push(format!(
            "| {percent}% | {} | {} | {} |",
            any(1),
            any(100),
            any(1_000)
        ));
    }
    rows
}

#[test]
#[ignore = "prints the tables for the document"]
fn print_tables() {
    println!("{}", tables().join("\n"));
}

#[test]
fn document_matches_formulas() {
    let document = include_str!("../docs/QUORUM_THREAT_MODEL.md");
    for row in tables() {
        assert!(document.lines().any(|line| line == row), "missing: {row}");
    }
}
