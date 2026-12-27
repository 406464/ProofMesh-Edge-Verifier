//! 超大证明的异构盲投与抽查（Quorum-DAS）。
//!
//! 流程：中心给出准入依据，随机抽取互异的投票节点；全体提交承诺后名单封定；全体揭示；
//! 票一致时才产生抽查种子，每个节点交出指定的 16 KiB 组；最后进入终态。
//!
//! # 终态不是证明
//!
//! 抽查只说明节点拿得出与承诺根哈希相符的若干组字节，不说明这些字节是正确的证明，
//! 也不说明节点运行过内核。`ReceiptSummary` 的内容可由题面推出，不验证也能填对。
//! 因此本模块没有任何路径给出 `Passed`：[`Terminal::OUTCOME`] 是常量 `InfraFault`，
//! 最好的结果 [`Endorsement`] 也只是一份供人工或更强的中心机器参考的记录（决策 D21）。
//! 概率分析见 `docs/QUORUM_THREAT_MODEL.md`。
//!
//! # 为什么要求全体一致
//!
//! 对错误证明，唯一有用的信号是诚实节点的反对。2-of-3 会让两个串通者压过这个信号，
//! 所以任何反对都停止流程，不靠加票表决。
//!
//! # 调用方须保证
//!
//! - 随机源是操作系统的密码学随机数。
//! - 只有名单内的节点能领到这一单。若改由先到先得，节点可靠抢单提高入选率。
//! - 每次状态变化先落库再对外应答，否则重启会重抽名单或种子。
//! - `machine_id`、`os`、`kernel_build` 是节点自报的，只能防无意的同源，防不了说谎。
//!   `machine_id` 不得公开，否则提交者可冒用它把诚实节点关联到自己名下而排除掉。

use crate::stealth_canary::{below, RandomSource, TrustState};
use pmev_cas::bao_verify::{Outboard, GROUP_LEN, MAX_OBJECT_LEN};
use pmev_contract::{
    edge_v2::{
        LocalVerdict, ReceiptSummary, MAX_DIRECT_KPROOF_BYTES, MAX_SUMMARY_NAMES,
        MAX_TARGET_CONSTANTS,
    },
    pm_v1::{is_valid_sha256_hex, FailureClass, Outcome},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fmt,
};

pub const MIN_VOTERS: usize = 3;
pub const MAX_VOTERS: usize = 8;
pub const MAX_AUDIT_GROUPS: usize = 1_024;
/// 种子已定，重试不会增加造假者的机会，只用来容忍传输损坏。
pub const MAX_AUDIT_ATTEMPTS: u8 = 3;
const MAX_REPLACEMENTS: u8 = 8;
const MAX_FIELD_LEN: usize = 512;
const DRAW_TRIES: usize = 64;
const ALLOWED_AXIOMS: [&str; 3] = ["Classical.choice", "Quot.sound", "propext"];

const COMMIT_CONTEXT: &str = "pm-aegis quorum-das v1 ballot commitment";
const SEED_CONTEXT: &str = "pm-aegis quorum-das v1 audit seed";
const SAMPLE_CONTEXT: &str = "pm-aegis quorum-das v1 audit groups";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuorumError {
    /// 胶水任务不走 Quorum（决策 D11）。
    GlueJob,
    /// 中心并没有超限。
    WithinCenterLimits,
    InvalidPolicy(&'static str),
    InvalidJob(&'static str),
    /// 找不到满足互异要求的名单。要求不会自动放宽。
    NotEnoughDiverseVoters,
    NotAVoter,
    WrongPhase,
    /// 同一节点交了不同的承诺，保留第一份。
    CommitmentConflict,
    /// 揭示内容与承诺不符。
    BadOpening,
    /// 抽查材料与承诺的根哈希不符。
    AuditMismatch,
}

impl fmt::Display for QuorumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::GlueJob => "glue jobs may not use a quorum",
            Self::WithinCenterLimits => "the center did not exceed its limits",
            Self::InvalidPolicy(why) | Self::InvalidJob(why) => why,
            Self::NotEnoughDiverseVoters => "not enough diverse voters",
            Self::NotAVoter => "not a voter of this quorum",
            Self::WrongPhase => "not possible in the current phase",
            Self::CommitmentConflict => "a different commitment was already recorded",
            Self::BadOpening => "the opening does not match the commitment",
            Self::AuditMismatch => "the audit material does not match the committed root",
        })
    }
}

impl std::error::Error for QuorumError {}

// ---------------------------------------------------------------------------
// 准入与配置
// ---------------------------------------------------------------------------

/// 中心自己运行时测得的超限事实。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CenterLimit {
    Memory {
        limit_bytes: u64,
        observed_bytes: u64,
    },
    Time {
        limit_ms: u64,
        observed_ms: u64,
    },
}

/// 进入 Quorum 的许可。依据只能来自中心的运行；节点上报的证明大小不能作为依据，
/// 否则节点谎报一个大尺寸就能把任务引到较弱的路径上。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Admission(CenterLimit);

impl Admission {
    pub fn new(measured: CenterLimit, is_glue: bool) -> Result<Self, QuorumError> {
        if is_glue {
            return Err(QuorumError::GlueJob);
        }
        let (limit, observed) = match measured {
            CenterLimit::Memory {
                limit_bytes,
                observed_bytes,
            } => (limit_bytes, observed_bytes),
            CenterLimit::Time {
                limit_ms,
                observed_ms,
            } => (limit_ms, observed_ms),
        };
        if limit == 0 || observed < limit {
            return Err(QuorumError::WithinCenterLimits);
        }
        Ok(Self(measured))
    }
}

/// 投票针对的冻结任务。承诺绑定全部字段。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobBinding {
    pub lane_id: String,
    pub request_id: String,
    pub content_sha256: String,
    pub environment_id: String,
    /// 中心独立求得的目标类型摘要，顺序同 `target_constants`。
    pub target_type_sha256: Vec<String>,
}

impl JobBinding {
    fn validate(&self) -> Result<(), QuorumError> {
        let text = |s: &String| (1..=MAX_FIELD_LEN).contains(&s.len());
        if ![&self.lane_id, &self.request_id, &self.environment_id]
            .into_iter()
            .all(text)
        {
            return Err(QuorumError::InvalidJob("invalid job identifier"));
        }
        if !is_valid_sha256_hex(&self.content_sha256)
            || !(1..=MAX_TARGET_CONSTANTS).contains(&self.target_type_sha256.len())
            || !self
                .target_type_sha256
                .iter()
                .all(|h| is_valid_sha256_hex(h))
        {
            return Err(QuorumError::InvalidJob("invalid job digest"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub voters: usize,
    /// 成员、机器、网络总是两两不同；系统与内核构建至少要有这么多种。默认等于票数。
    pub min_distinct_os: usize,
    pub min_distinct_kernels: usize,
    /// 封定名单前最多换几次人。每次换人都给了阻断诚实节点的攻击者多一次机会。
    pub max_replacements: u8,
    /// 每个节点抽查的组数，另外总是加上最后一组以核对长度。
    pub audit_groups: usize,
    pub commit_window_ms: u64,
    pub reveal_window_ms: u64,
    pub audit_window_ms: u64,
    /// 认可的 sieve 提交，40 位小写十六进制。
    pub sieve_revisions: BTreeSet<String>,
    /// 认可的官方 Lean 提交，40 位小写十六进制。
    pub lean_commits: BTreeSet<String>,
}

impl Policy {
    pub fn new(sieve_revisions: BTreeSet<String>, lean_commits: BTreeSet<String>) -> Self {
        Self {
            voters: 3,
            min_distinct_os: 3,
            min_distinct_kernels: 3,
            max_replacements: 2,
            audit_groups: 64,
            commit_window_ms: 15 * 60 * 1_000,
            reveal_window_ms: 2 * 60 * 1_000,
            audit_window_ms: 10 * 60 * 1_000,
            sieve_revisions,
            lean_commits,
        }
    }

    fn validate(&self) -> Result<(), QuorumError> {
        let ensure = |ok, why| {
            if ok {
                Ok(())
            } else {
                Err(QuorumError::InvalidPolicy(why))
            }
        };
        ensure(
            (MIN_VOTERS..=MAX_VOTERS).contains(&self.voters),
            "invalid number of voters",
        )?;
        ensure(
            (1..=self.voters).contains(&self.min_distinct_os)
                && (1..=self.voters).contains(&self.min_distinct_kernels),
            "invalid diversity requirement",
        )?;
        ensure(
            self.max_replacements <= MAX_REPLACEMENTS,
            "too many replacements",
        )?;
        ensure(
            (1..=MAX_AUDIT_GROUPS).contains(&self.audit_groups),
            "invalid number of audit groups",
        )?;
        ensure(
            self.commit_window_ms > 0 && self.reveal_window_ms > 0 && self.audit_window_ms > 0,
            "empty time window",
        )?;
        let revisions = |set: &BTreeSet<String>| {
            !set.is_empty()
                && set.iter().all(|r| {
                    r.len() == 40 && r.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                })
        };
        ensure(
            revisions(&self.sieve_revisions) && revisions(&self.lean_commits),
            "invalid checker revision",
        )
    }
}

// ---------------------------------------------------------------------------
// 选取
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    pub worker_id: String,
    pub member_id: String,
    pub machine_id: String,
    /// 中心看到的 IPv4 /16 或 IPv6 /32。
    pub network: String,
    pub os: String,
    pub kernel_build: String,
    pub trust: TrustState,
    /// 在线且资源足够。离线节点也要传入，它们用来找出关联关系。
    pub available: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Exclusions {
    /// 合并、重规划和 v4 交付没有提交者，此时为 `None`，终态会记下这一点。
    pub submitter: Option<String>,
    /// 其他途径得知与提交者有关的成员。
    pub linked_members: BTreeSet<String>,
    /// 先前执行过这一单的节点。它们是自己抢到任务的，不是抽中的，所以不参加投票。
    pub prior_workers: BTreeSet<String>,
}

/// 排除提交者一方：沿共用成员或共用机器传递，再加上这些节点所在的网络。
/// 网络只排除一层，因为一个 /16 里有大量互不相干的人。
fn eligible<'a>(pool: &'a [Candidate], exclusions: &Exclusions) -> Vec<&'a Candidate> {
    let mut by_member: HashMap<String, Vec<usize>> = HashMap::new();
    let mut by_machine: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, c) in pool.iter().enumerate() {
        by_member
            .entry(c.member_id.to_ascii_lowercase())
            .or_default()
            .push(i);
        by_machine.entry(&c.machine_id).or_default().push(i);
    }
    let mut queue: Vec<String> = exclusions
        .linked_members
        .iter()
        .chain(&exclusions.submitter)
        .map(|m| m.to_ascii_lowercase())
        .collect();
    queue.extend(
        pool.iter()
            .filter(|c| exclusions.prior_workers.contains(&c.worker_id))
            .map(|c| c.member_id.to_ascii_lowercase()),
    );
    let mut members: HashSet<String> = HashSet::new();
    let mut networks: HashSet<&str> = HashSet::new();
    while let Some(member) = queue.pop() {
        for &i in by_member.get(&member).into_iter().flatten() {
            networks.insert(&pool[i].network);
            // 取出后不再重复访问同一台机器。
            for j in by_machine
                .remove(pool[i].machine_id.as_str())
                .into_iter()
                .flatten()
            {
                let other = pool[j].member_id.to_ascii_lowercase();
                if !members.contains(&other) {
                    queue.push(other);
                }
            }
        }
        by_member.remove(&member);
        members.insert(member);
    }
    pool.iter()
        .filter(|c| {
            c.available
                && matches!(c.trust, TrustState::Active | TrustState::HighTrust)
                && !members.contains(&c.member_id.to_ascii_lowercase())
                && !networks.contains(c.network.as_str())
        })
        .collect()
}

fn unrelated(a: &Candidate, b: &Candidate) -> bool {
    !a.member_id.eq_ignore_ascii_case(&b.member_id)
        && a.machine_id != b.machine_id
        && a.network != b.network
}

/// `next` 入座后，剩余的空位是否还够凑齐种类数。
fn diverse_enough(seated: &[&Candidate], next: &Candidate, policy: &Policy) -> bool {
    let open = policy.voters.saturating_sub(seated.len() + 1);
    let kinds = |field: fn(&Candidate) -> &str| {
        seated
            .iter()
            .map(|c| field(c))
            .chain([field(next)])
            .collect::<HashSet<_>>()
            .len()
    };
    kinds(|c| &c.os) + open >= policy.min_distinct_os
        && kinds(|c| &c.kernel_build) + open >= policy.min_distinct_kernels
}

/// 随机排出名单与候补顺序。每个成员只有一签，机器再多也不增加机会。
fn draw(
    eligible: &[&Candidate],
    policy: &Policy,
    rng: &mut dyn RandomSource,
) -> Result<(Vec<Candidate>, Vec<Candidate>), QuorumError> {
    let mut members: BTreeMap<String, Vec<&Candidate>> = BTreeMap::new();
    for c in eligible {
        members
            .entry(c.member_id.to_ascii_lowercase())
            .or_default()
            .push(c);
    }
    for _ in 0..DRAW_TRIES {
        let mut order: Vec<&Candidate> = members
            .values()
            .map(|nodes| nodes[below(rng, nodes.len())])
            .collect();
        for i in (1..order.len()).rev() {
            order.swap(i, below(rng, i + 1));
        }
        let mut seats: Vec<&Candidate> = Vec::new();
        let mut reserve = Vec::new();
        for c in order {
            if seats.len() < policy.voters
                && seats.iter().all(|s| unrelated(s, c))
                && diverse_enough(&seats, c, policy)
            {
                seats.push(c);
            } else {
                reserve.push(c.clone());
            }
        }
        if seats.len() == policy.voters {
            return Ok((seats.into_iter().cloned().collect(), reserve));
        }
    }
    Err(QuorumError::NotEnoughDiverseVoters)
}

// ---------------------------------------------------------------------------
// 选票与承诺
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Checker {
    Elaboration,
    Sieve,
    OfficialLean,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "vote", rename_all = "snake_case")]
// 每场最多 8 张票，不值得装箱。
#[allow(clippy::large_enum_variant)]
pub enum Ballot {
    /// 节点声称两个内核都接受了同一份证明。
    Accept {
        kproof_sha256: String,
        kproof_size_bytes: u64,
        /// 整个 `.kproof` 的 BLAKE3。抽查只能核对它，核对不了 `kproof_sha256`。
        bao_root_hash: String,
        public_olean_sha256: String,
        receipt_summary: ReceiptSummary,
        /// 重放所用官方 Lean 的提交。
        official_lean_commit: String,
    },
    Reject {
        rejected_by: Checker,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Opening {
    /// 节点自选的随机数，使中心日志或旁观者无法由承诺猜出选票。
    pub nonce: [u8; 32],
    pub ballot: Ballot,
}

fn put(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

/// 节点与中心用同一算法计算承诺。`quorum_id` 防止跨场重放，`worker_id` 防止照抄他人。
pub fn commitment(
    quorum_id: &[u8; 32],
    job: &JobBinding,
    worker_id: &str,
    opening: &Opening,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(COMMIT_CONTEXT);
    put(&mut h, quorum_id);
    for field in [
        &job.lane_id,
        &job.request_id,
        &job.content_sha256,
        &job.environment_id,
    ] {
        put(&mut h, field.as_bytes());
    }
    put(&mut h, &(job.target_type_sha256.len() as u64).to_le_bytes());
    for digest in &job.target_type_sha256 {
        put(&mut h, digest.as_bytes());
    }
    put(&mut h, worker_id.as_bytes());
    put(&mut h, &opening.nonce);
    match &opening.ballot {
        Ballot::Accept {
            kproof_sha256,
            kproof_size_bytes,
            bao_root_hash,
            public_olean_sha256,
            receipt_summary: s,
            official_lean_commit,
        } => {
            put(&mut h, b"accept");
            put(&mut h, kproof_sha256.as_bytes());
            put(&mut h, &kproof_size_bytes.to_le_bytes());
            put(&mut h, bao_root_hash.as_bytes());
            put(&mut h, public_olean_sha256.as_bytes());
            put(&mut h, official_lean_commit.as_bytes());
            put(&mut h, s.kernel_git_rev.as_bytes());
            put(
                &mut h,
                match s.verdict {
                    LocalVerdict::Verified => b"verified",
                    LocalVerdict::TaintedVerified => b"tainted_verified",
                },
            );
            let mut list = |items: Vec<&String>| {
                put(&mut h, &(items.len() as u64).to_le_bytes());
                for item in items {
                    put(&mut h, item.as_bytes());
                }
            };
            list(s.target_type_sha256.iter().collect());
            list(s.axioms.iter().collect());
            list(s.taint_reasons.iter().collect());
        }
        Ballot::Reject { rejected_by } => {
            put(&mut h, b"reject");
            put(
                &mut h,
                match rejected_by {
                    Checker::Elaboration => b"elaboration",
                    Checker::Sieve => b"sieve",
                    Checker::OfficialLean => b"official_lean",
                },
            );
        }
    }
    *h.finalize().as_bytes()
}

/// 接受票自身是否成立。不成立的票按反对处理。
fn accept_is_sound(ballot: &Ballot, job: &JobBinding, policy: &Policy) -> bool {
    let Ballot::Accept {
        kproof_sha256,
        kproof_size_bytes,
        bao_root_hash,
        public_olean_sha256,
        receipt_summary: s,
        official_lean_commit,
    } = ballot
    else {
        return false;
    };
    [kproof_sha256, bao_root_hash, public_olean_sha256]
        .into_iter()
        .all(|h| is_valid_sha256_hex(h))
        // 能直传的证明应当交给中心复核；超过 bao 上限的无法抽查。
        && (MAX_DIRECT_KPROOF_BYTES + 1..=MAX_OBJECT_LEN).contains(kproof_size_bytes)
        && policy.sieve_revisions.contains(&s.kernel_git_rev)
        && policy.lean_commits.contains(official_lean_commit)
        && s.target_type_sha256 == job.target_type_sha256
        && s.axioms.iter().all(|a| ALLOWED_AXIOMS.contains(&a.as_str()))
        && s.taint_reasons.len() <= MAX_SUMMARY_NAMES
        && (s.verdict == LocalVerdict::Verified) == s.taint_reasons.is_empty()
}

/// 两张接受票是否一致。内核提交可以不同，那正是异构的目的；证明字节也可以不同。
/// 公共 `.olean` 必须相同，因为下游会导入它。
fn agree(a: &Ballot, b: &Ballot) -> bool {
    let key = |ballot: &Ballot| match ballot {
        Ballot::Accept {
            public_olean_sha256,
            receipt_summary: s,
            ..
        } => Some((
            public_olean_sha256.clone(),
            s.verdict,
            s.target_type_sha256.clone(),
            s.axioms.clone(),
            s.taint_reasons.clone(),
        )),
        Ballot::Reject { .. } => None,
    };
    key(a).is_some_and(|k| key(b) == Some(k))
}

// ---------------------------------------------------------------------------
// 抽查
// ---------------------------------------------------------------------------

/// 由种子确定某个节点要交出的组号，升序、不重复。末组必查，用来核对长度；
/// 其余 `samples` 组从前面各组中等概率不放回抽取。公开种子后任何人都能重算。
pub fn audit_groups(
    seed: &[u8; 32],
    worker_id: &str,
    group_count: u64,
    samples: usize,
) -> Vec<u64> {
    let Some(last) = group_count.checked_sub(1) else {
        return Vec::new();
    };
    let samples = samples.min(MAX_AUDIT_GROUPS) as u64;
    if samples >= last {
        return (0..group_count).collect();
    }
    let mut h = blake3::Hasher::new_derive_key(SAMPLE_CONTEXT);
    put(&mut h, seed);
    put(&mut h, worker_id.as_bytes());
    let mut stream = h.finalize_xof();
    let mut chosen = BTreeSet::from([last]);
    // Floyd 算法：每个大小为 samples 的子集概率相同。
    for j in last - samples..last {
        let mut word = [0; 8];
        stream.fill(&mut word);
        let pick = ((u128::from(u64::from_le_bytes(word)) * (u128::from(j) + 1)) >> 64) as u64;
        if !chosen.insert(pick) {
            chosen.insert(j);
        }
    }
    chosen.into_iter().collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditChallenge {
    pub worker_id: String,
    pub bao_root_hash: String,
    pub kproof_size_bytes: u64,
    /// 16 KiB 组号，升序。回答按同样顺序给出各组字节。
    pub groups: Vec<u64>,
}

// ---------------------------------------------------------------------------
// 终态与状态机
// ---------------------------------------------------------------------------

/// 全体一致且抽查答对。这不是证明，也不能换成可签的 `passed`；见模块说明。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Endorsement {
    pub job: JobBinding,
    pub admission: Admission,
    /// `(worker_id, 选票)`。
    pub ballots: Vec<(String, Ballot)>,
    pub audit_seed: [u8; 32],
    pub distinct_os: usize,
    pub distinct_kernels: usize,
    pub replacements: u8,
    /// 为假时无法排除提交者自己参加了投票。
    pub submitter_known: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Terminal {
    Endorsed(Endorsement),
    /// 全体反对。仍只是节点的说法，判 `proof_rejected` 要由中心确认。
    RejectedByAll,
    /// 有人反对、有票不成立或接受票互不一致。两个列表都空表示最后一种。
    /// 无法由票数判断谁在说谎，查明之前不得处罚任何一方。
    Disputed {
        rejecting: Vec<String>,
        invalid: Vec<String>,
    },
    /// 名单封定后有人不揭示。此时不能换人，否则新人的承诺会晚于他人的揭示。
    Incomplete {
        missing: Vec<String>,
    },
    /// 未能在期限内交出与承诺相符的字节。只追究列出的节点，不连坐。
    AuditFailed {
        mismatched: Vec<String>,
        unanswered: Vec<String>,
    },
    /// 换人次数、候补或时间用尽。
    Unavailable,
}

impl Terminal {
    /// 所有终态共用，与 [`crate::escalation::Terminal`] 的做法相同。
    pub const OUTCOME: Outcome = Outcome::InfraFault;
    pub const FAILURE_CLASS: FailureClass = FailureClass::Environment;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Seat {
    node: Candidate,
    commit_by_ms: u64,
    commitment: Option<[u8; 32]>,
    ballot: Option<Ballot>,
    audit_attempts: u8,
    audited: bool,
}

impl Seat {
    fn new(node: Candidate, commit_by_ms: u64) -> Self {
        Self {
            node,
            commit_by_ms,
            commitment: None,
            ballot: None,
            audit_attempts: 0,
            audited: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum State {
    Commit,
    Reveal { by_ms: u64 },
    Audit { by_ms: u64, seed: [u8; 32] },
    Done(Terminal),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Commit,
    Reveal,
    Audit,
    Done,
}

/// 一场投票。可序列化以便落库；只能从中心自己的数据库还原。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quorum {
    id: [u8; 32],
    job: JobBinding,
    admission: Admission,
    policy: Policy,
    deadline_ms: u64,
    submitter_known: bool,
    seats: Vec<Seat>,
    reserve: Vec<Candidate>,
    /// 被换下的节点。候补不得与它们有关联。
    replaced: Vec<Candidate>,
    state: State,
}

fn random_32(rng: &mut dyn RandomSource) -> [u8; 32] {
    let mut out = [0; 32];
    for word in out.as_chunks_mut::<8>().0 {
        word.copy_from_slice(&rng.next_u64().to_le_bytes());
    }
    out
}

impl Quorum {
    /// `pool` 是全部已登记的节点，不只是在线的。`deadline_ms` 是总期限（决策 D11）。
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        admission: Admission,
        job: JobBinding,
        policy: Policy,
        pool: &[Candidate],
        exclusions: &Exclusions,
        deadline_ms: u64,
        now_ms: u64,
        rng: &mut dyn RandomSource,
    ) -> Result<Self, QuorumError> {
        job.validate()?;
        policy.validate()?;
        if deadline_ms <= now_ms {
            return Err(QuorumError::InvalidPolicy("deadline already passed"));
        }
        let (seats, reserve) = draw(&eligible(pool, exclusions), &policy, rng)?;
        let commit_by = now_ms
            .saturating_add(policy.commit_window_ms)
            .min(deadline_ms);
        Ok(Self {
            id: random_32(rng),
            job,
            admission,
            deadline_ms,
            submitter_known: exclusions.submitter.is_some(),
            seats: seats
                .into_iter()
                .map(|node| Seat::new(node, commit_by))
                .collect(),
            policy,
            reserve,
            replaced: Vec::new(),
            state: State::Commit,
        })
    }

    pub fn id(&self) -> &[u8; 32] {
        &self.id
    }

    pub fn job(&self) -> &JobBinding {
        &self.job
    }

    pub fn phase(&self) -> Phase {
        match self.state {
            State::Commit => Phase::Commit,
            State::Reveal { .. } => Phase::Reveal,
            State::Audit { .. } => Phase::Audit,
            State::Done(_) => Phase::Done,
        }
    }

    pub fn terminal(&self) -> Option<&Terminal> {
        match &self.state {
            State::Done(t) => Some(t),
            _ => None,
        }
    }

    pub fn voters(&self) -> impl Iterator<Item = &Candidate> {
        self.seats.iter().map(|s| &s.node)
    }

    /// 当前阶段还欠东西的节点。
    pub fn pending(&self) -> Vec<&str> {
        self.seats
            .iter()
            .filter(|s| match self.state {
                State::Commit => s.commitment.is_none(),
                State::Reveal { .. } => s.ballot.is_none(),
                State::Audit { .. } => !s.audited,
                State::Done(_) => false,
            })
            .map(|s| s.node.worker_id.as_str())
            .collect()
    }

    /// 下一次需要调用 [`Quorum::advance`] 的时刻。
    pub fn next_deadline_ms(&self) -> Option<u64> {
        match self.state {
            State::Commit => self
                .seats
                .iter()
                .filter(|s| s.commitment.is_none())
                .map(|s| s.commit_by_ms)
                .min(),
            State::Reveal { by_ms } | State::Audit { by_ms, .. } => Some(by_ms),
            State::Done(_) => None,
        }
    }

    fn window(&self, now_ms: u64, len_ms: u64) -> u64 {
        now_ms.saturating_add(len_ms).min(self.deadline_ms)
    }

    fn seat_index(&self, worker_id: &str) -> Result<usize, QuorumError> {
        self.seats
            .iter()
            .position(|s| s.node.worker_id == worker_id)
            .ok_or(QuorumError::NotAVoter)
    }

    /// 处理到期。其他操作会先调用它。
    pub fn advance(&mut self, now_ms: u64) {
        match self.state {
            State::Commit => {
                for i in 0..self.seats.len() {
                    if self.seats[i].commitment.is_none() && self.seats[i].commit_by_ms <= now_ms {
                        self.replace(i, now_ms);
                    }
                }
            }
            State::Reveal { by_ms } if by_ms <= now_ms => {
                let missing = self.pending().into_iter().map(str::to_owned).collect();
                self.state = State::Done(Terminal::Incomplete { missing });
            }
            State::Audit { by_ms, .. } if by_ms <= now_ms => {
                let (tried, silent): (Vec<&Seat>, Vec<&Seat>) = self
                    .seats
                    .iter()
                    .filter(|s| !s.audited)
                    .partition(|s| s.audit_attempts > 0);
                let ids =
                    |seats: Vec<&Seat>| seats.iter().map(|s| s.node.worker_id.clone()).collect();
                self.state = State::Done(Terminal::AuditFailed {
                    mismatched: ids(tried),
                    unanswered: ids(silent),
                });
            }
            _ => {}
        }
    }

    /// 按开场时排好的候补顺序换人，换不了就结束。
    fn replace(&mut self, index: usize, now_ms: u64) {
        if !matches!(self.state, State::Commit) {
            return;
        }
        let exhausted = now_ms >= self.deadline_ms
            || self.replaced.len() >= usize::from(self.policy.max_replacements);
        let next = if exhausted {
            None
        } else {
            let leaving = &self.seats[index].node;
            let staying: Vec<&Candidate> = self
                .seats
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != index)
                .map(|(_, s)| &s.node)
                .collect();
            self.reserve.iter().position(|c| {
                staying
                    .iter()
                    .copied()
                    .chain(&self.replaced)
                    .chain([leaving])
                    .all(|other| unrelated(other, c))
                    && diverse_enough(&staying, c, &self.policy)
            })
        };
        let Some(next) = next else {
            self.state = State::Done(Terminal::Unavailable);
            return;
        };
        let node = self.reserve.remove(next);
        let seat = Seat::new(node, self.window(now_ms, self.policy.commit_window_ms));
        let old = std::mem::replace(&mut self.seats[index], seat);
        self.replaced.push(old.node);
    }

    /// 节点在承诺前报告环境故障或内存不足。这不算反对，换人继续。
    pub fn report_fault(&mut self, worker_id: &str, now_ms: u64) -> Result<(), QuorumError> {
        self.advance(now_ms);
        let index = self.seat_index(worker_id)?;
        if self.phase() != Phase::Commit || self.seats[index].commitment.is_some() {
            return Err(QuorumError::WrongPhase);
        }
        self.replace(index, now_ms);
        Ok(())
    }

    /// 记录承诺。最后一份到齐时名单封定。重发同一份是幂等的。
    pub fn commit(
        &mut self,
        worker_id: &str,
        commitment: [u8; 32],
        now_ms: u64,
    ) -> Result<(), QuorumError> {
        self.advance(now_ms);
        let index = self.seat_index(worker_id)?;
        match self.seats[index].commitment {
            Some(known) if known == commitment => return Ok(()),
            Some(_) => return Err(QuorumError::CommitmentConflict),
            None if self.phase() != Phase::Commit => return Err(QuorumError::WrongPhase),
            None => self.seats[index].commitment = Some(commitment),
        }
        if self.seats.iter().all(|s| s.commitment.is_some()) {
            self.state = State::Reveal {
                by_ms: self.window(now_ms, self.policy.reveal_window_ms),
            };
        }
        Ok(())
    }

    /// 揭示选票。全部揭示且一致后才从 `rng` 取抽查种子，此前不会取用随机数。
    pub fn reveal(
        &mut self,
        worker_id: &str,
        opening: Opening,
        now_ms: u64,
        rng: &mut dyn RandomSource,
    ) -> Result<(), QuorumError> {
        self.advance(now_ms);
        let index = self.seat_index(worker_id)?;
        if self.phase() != Phase::Reveal {
            return Err(QuorumError::WrongPhase);
        }
        let expected = commitment(&self.id, &self.job, worker_id, &opening);
        if self.seats[index].commitment != Some(expected) {
            return Err(QuorumError::BadOpening);
        }
        self.seats[index].ballot = Some(opening.ballot);
        if self.seats.iter().all(|s| s.ballot.is_some()) {
            self.state = match self.dispute() {
                Some(terminal) => State::Done(terminal),
                None => State::Audit {
                    by_ms: self.window(now_ms, self.policy.audit_window_ms),
                    seed: self.draw_seed(rng),
                },
            };
        }
        Ok(())
    }

    /// 全部揭示后的裁定；`None` 表示一致接受。
    fn dispute(&self) -> Option<Terminal> {
        let ids = |keep: &dyn Fn(&Ballot) -> bool| -> Vec<String> {
            self.seats
                .iter()
                .filter(|s| s.ballot.as_ref().is_some_and(keep))
                .map(|s| s.node.worker_id.clone())
                .collect()
        };
        let is_reject = |b: &Ballot| matches!(b, Ballot::Reject { .. });
        let rejecting = ids(&is_reject);
        if rejecting.len() == self.seats.len() {
            return Some(Terminal::RejectedByAll);
        }
        let invalid = ids(&|b| !is_reject(b) && !accept_is_sound(b, &self.job, &self.policy));
        let ballots: Vec<&Ballot> = self.seats.iter().flat_map(|s| &s.ballot).collect();
        let consistent = ballots.iter().all(|b| agree(ballots[0], b));
        (!rejecting.is_empty() || !invalid.is_empty() || !consistent)
            .then_some(Terminal::Disputed { rejecting, invalid })
    }

    /// 不可预测性来自此刻新取的随机数；混入承诺只是把种子固定在这一场上。
    fn draw_seed(&self, rng: &mut dyn RandomSource) -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key(SEED_CONTEXT);
        put(&mut h, &random_32(rng));
        put(&mut h, &self.id);
        for seat in &self.seats {
            put(&mut h, seat.node.worker_id.as_bytes());
            put(&mut h, &seat.commitment.unwrap_or_default());
        }
        *h.finalize().as_bytes()
    }

    /// 某个节点尚未完成的抽查。
    pub fn challenge(&self, worker_id: &str) -> Option<AuditChallenge> {
        let State::Audit { seed, .. } = &self.state else {
            return None;
        };
        let seat = self
            .seats
            .iter()
            .find(|s| s.node.worker_id == worker_id && !s.audited)?;
        let Some(Ballot::Accept {
            kproof_size_bytes,
            bao_root_hash,
            ..
        }) = &seat.ballot
        else {
            return None;
        };
        Some(AuditChallenge {
            worker_id: worker_id.to_owned(),
            bao_root_hash: bao_root_hash.clone(),
            kproof_size_bytes: *kproof_size_bytes,
            groups: audit_groups(
                seed,
                worker_id,
                kproof_size_bytes.div_ceil(GROUP_LEN as u64),
                self.policy.audit_groups,
            ),
        })
    }

    /// 核对抽查回答：`outboard` 是整棵哈希树，`groups` 按题目顺序给出各组字节。
    /// 接收方应先用 [`Outboard::encoded_len`] 限制上传大小。
    pub fn answer_audit(
        &mut self,
        worker_id: &str,
        outboard: &[u8],
        groups: &[Vec<u8>],
        now_ms: u64,
    ) -> Result<(), QuorumError> {
        self.advance(now_ms);
        let index = self.seat_index(worker_id)?;
        let challenge = self.challenge(worker_id).ok_or(QuorumError::WrongPhase)?;
        if holds(&challenge, outboard, groups) {
            self.seats[index].audited = true;
            if self.seats.iter().all(|s| s.audited) {
                self.finish();
            }
            return Ok(());
        }
        self.seats[index].audit_attempts += 1;
        if self.seats[index].audit_attempts >= MAX_AUDIT_ATTEMPTS {
            self.state = State::Done(Terminal::AuditFailed {
                mismatched: vec![worker_id.to_owned()],
                unanswered: Vec::new(),
            });
        }
        Err(QuorumError::AuditMismatch)
    }

    fn finish(&mut self) {
        let State::Audit { seed, .. } = self.state else {
            return;
        };
        let kinds =
            |field: fn(&Candidate) -> &str| self.voters().map(field).collect::<HashSet<_>>().len();
        self.state = State::Done(Terminal::Endorsed(Endorsement {
            job: self.job.clone(),
            admission: self.admission,
            ballots: self
                .seats
                .iter()
                .filter_map(|s| Some((s.node.worker_id.clone(), s.ballot.clone()?)))
                .collect(),
            audit_seed: seed,
            distinct_os: kinds(|c| &c.os),
            distinct_kernels: kinds(|c| &c.kernel_build),
            replacements: self.replaced.len() as u8,
            submitter_known: self.submitter_known,
        }));
    }
}

fn holds(challenge: &AuditChallenge, outboard: &[u8], groups: &[Vec<u8>]) -> bool {
    let Ok(root) = blake3::Hash::from_hex(&challenge.bao_root_hash) else {
        return false;
    };
    groups.len() == challenge.groups.len()
        && Outboard::parse(root, challenge.kproof_size_bytes, outboard).is_ok_and(|tree| {
            challenge
                .groups
                .iter()
                .zip(groups)
                .all(|(index, data)| tree.verify_group(index * GROUP_LEN as u64, data).is_ok())
        })
}
