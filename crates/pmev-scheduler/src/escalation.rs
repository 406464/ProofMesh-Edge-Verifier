//! Lossless escalation of resource failures through the memory tiers T1 to T4.
//!
//! A resource report never proves anything about the proof: it either sends the job to
//! another node under the same attempt number or ends it as `infra_fault/resource_limit`.
//! It never becomes `proof_rejected`, which the Host treats as final.
//!
//! Reports come from untrusted machines. An untrusted report can move a job up one tier,
//! but the reporting member is excluded from the job afterwards, each member has a budget
//! of believed reports, and only a trusted node or a second member can end a job early.

use std::collections::{HashMap, VecDeque};
use std::fmt;

use pmev_contract::pm_v1::{FailureClass, Outcome};
use pmev_contract::tier::MemoryTier;

/// Believed untrusted reports per member and window.
pub const REPORT_QUOTA: usize = 6;
pub const REPORT_WINDOW_MS: u64 = 60 * 60 * 1_000;
const MAX_TRACKED_MEMBERS: usize = 16_384;
/// Unbelieved reports on one job before only trusted nodes may run it.
const MAX_UNCONFIRMED: u8 = 3;
/// Pressure stall limits of the sandbox: more than 20% for 60 s.
const PSI_PERCENT: u8 = 20;
const PSI_DURATION_MS: u64 = 60_000;
/// 2 GiB/s of resident-set growth and 2 GiB written.
const RUNAWAY_BYTES: u64 = 2 << 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceEvidence {
    /// The sandbox hit its hard memory limit.
    MemoryCap,
    /// The worker stopped a job that was thrashing.
    PressureStall {
        stalled_percent: u8,
        duration_ms: u64,
    },
    /// Resident memory grew faster than 2 GiB/s.
    RssSlope { bytes_per_second: u64 },
    /// The job wrote more than the file-size limit.
    FileSizeCap { written_bytes: u64 },
}

#[derive(Clone, Copy, Debug)]
pub struct ResourceReport<'a> {
    pub worker_id: &'a str,
    /// Both from the authenticated session, as is `worker_tier`.
    pub member_id: &'a str,
    pub worker_tier: MemoryTier,
    pub trusted: bool,
    pub evidence: ResourceEvidence,
    pub peak_bytes: u64,
    /// The memory limit written into the lease, not a value from the report.
    pub limit_bytes: u64,
    /// `authoritative_attempts` of the lease; returned unchanged.
    pub attempt: u32,
}

impl ResourceReport<'_> {
    /// Checks the numbers against each other. It rejects careless lies only.
    fn consistent(&self) -> bool {
        let peak_at_least = |percent: u128| {
            self.limit_bytes > 0
                && u128::from(self.peak_bytes) * 100 >= u128::from(self.limit_bytes) * percent
        };
        match self.evidence {
            ResourceEvidence::MemoryCap => peak_at_least(90),
            ResourceEvidence::PressureStall {
                stalled_percent,
                duration_ms,
            } => {
                (PSI_PERCENT..=100).contains(&stalled_percent)
                    && duration_ms >= PSI_DURATION_MS
                    && peak_at_least(50)
            }
            ResourceEvidence::RssSlope { bytes_per_second } => bytes_per_second >= RUNAWAY_BYTES,
            ResourceEvidence::FileSizeCap { written_bytes } => written_bytes >= RUNAWAY_BYTES,
        }
    }

    fn runaway(&self) -> bool {
        matches!(
            self.evidence,
            ResourceEvidence::RssSlope { .. } | ResourceEvidence::FileSizeCap { .. }
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminalCause {
    /// Confirmed out of memory on T4.
    TopTier,
    /// This kind of job may not move to a larger tier.
    EscalationNotAllowed,
    /// Confirmed runaway memory growth or disk writes.
    Runaway,
    /// No time left for another run.
    DeadlineExceeded,
    /// Even trusted nodes returned reports that contradict themselves.
    Unverifiable,
}

impl fmt::Display for TerminalCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TopTier => "memory limit exceeded on the largest tier",
            Self::EscalationNotAllowed => {
                "memory limit exceeded and this job is not eligible for a larger tier"
            }
            Self::Runaway => "runaway memory growth or disk writes",
            Self::DeadlineExceeded => "time budget exhausted before a run could finish",
            Self::Unverifiable => "resource failure could not be verified",
        })
    }
}

/// Final state of a job that ran out of resources: `completed` with a signed
/// `infra_fault/resource_limit` receipt. The Host may retry it under a new request ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terminal {
    pub cause: TerminalCause,
    pub attempt: u32,
    pub detail: String,
}

impl Terminal {
    pub const OUTCOME: Outcome = Outcome::InfraFault;
    pub const FAILURE_CLASS: FailureClass = FailureClass::ResourceLimit;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Queue again under the same `attempt`. `escalated` means `infra_oom_escalations`
    /// grew by one; `min_tier` and `trusted_only` are the new routing constraints.
    Retry {
        attempt: u32,
        min_tier: MemoryTier,
        trusted_only: bool,
        escalated: bool,
    },
    Finish(Terminal),
    /// The job has already moved past the reporter's tier. Drop the report.
    Stale,
}

/// The one report an untrusted member may file on a job.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Reporter {
    worker_id: String,
    member_id: String,
    tier: MemoryTier,
    limit_bytes: u64,
    runaway: bool,
    believed: bool,
}

/// Limits fixed when the job is queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EscalationPolicy {
    /// Zero for glue checks, which must answer within the Host's 20 s wait.
    pub max_escalations: u8,
    /// Absolute end of the total budget, below the Host's node lease (1800 s by default).
    pub deadline_ms: u64,
    /// Shortest run worth starting. A job with less time left finishes immediately.
    pub min_run_ms: u64,
}

impl EscalationPolicy {
    pub fn leaf(queued_at_ms: u64) -> Self {
        Self {
            max_escalations: 3,
            deadline_ms: queued_at_ms.saturating_add(1_500_000),
            min_run_ms: 60_000,
        }
    }

    pub fn glue(queued_at_ms: u64) -> Self {
        Self {
            max_escalations: 0,
            deadline_ms: queued_at_ms.saturating_add(18_000),
            min_run_ms: 2_000,
        }
    }
}

#[derive(Clone, Debug)]
pub struct EscalationState {
    policy: EscalationPolicy,
    min_tier: MemoryTier,
    escalations: u8,
    trusted_only: bool,
    unconfirmed: u8,
    reporters: Vec<Reporter>,
}

impl EscalationState {
    /// `min_tier` and `escalations` are zero-history values for a new job, or the stored
    /// `min_memory_tier` and `infra_oom_escalations` after a restart.
    pub fn new(policy: EscalationPolicy, min_tier: MemoryTier, escalations: u8) -> Self {
        Self {
            policy,
            min_tier,
            escalations,
            trusted_only: false,
            unconfirmed: 0,
            reporters: Vec::new(),
        }
    }

    pub fn min_tier(&self) -> MemoryTier {
        self.min_tier
    }

    pub fn escalations(&self) -> u8 {
        self.escalations
    }

    pub fn trusted_only(&self) -> bool {
        self.trusted_only
    }

    /// Members that may not run this job again. Trusted nodes are never excluded.
    pub fn excluded_members(&self) -> Vec<String> {
        self.reporters.iter().map(|r| r.member_id.clone()).collect()
    }

    /// Ends a queued job once too little time is left, for example because no T4 node is
    /// online. Call it periodically and before each lease.
    pub fn check_deadline(&self, attempt: u32, now_ms: u64) -> Option<Terminal> {
        (now_ms.saturating_add(self.policy.min_run_ms) > self.policy.deadline_ms)
            .then(|| self.terminal(TerminalCause::DeadlineExceeded, attempt))
    }

    pub fn observe(
        &mut self,
        budget: &mut ReportBudget,
        report: &ResourceReport<'_>,
        now_ms: u64,
    ) -> Decision {
        if report.worker_tier < self.min_tier {
            return Decision::Stale;
        }
        // An untrusted member speaks once per job, whichever of its machines reports.
        let repeated = !report.trusted
            && self
                .reporters
                .iter()
                .any(|r| r.member_id == report.member_id);
        let believed = report.consistent()
            && !repeated
            && (report.trusted || budget.spend(report.member_id, now_ms));
        let runaway = report.runaway();
        let confirmed = believed
            && (report.trusted
                || self
                    .reporters
                    .iter()
                    .any(|r| r.believed && r.runaway == runaway && r.tier == report.worker_tier));
        if !repeated && !report.trusted {
            self.reporters.push(Reporter {
                worker_id: report.worker_id.to_owned(),
                member_id: report.member_id.to_owned(),
                tier: report.worker_tier,
                limit_bytes: report.limit_bytes,
                runaway,
                believed,
            });
        }

        let next_tier = report
            .worker_tier
            .next()
            .filter(|_| self.escalations < self.policy.max_escalations);
        let mut escalated = false;
        let cause = if !believed {
            if report.trusted && self.trusted_only {
                Some(TerminalCause::Unverifiable)
            } else {
                self.unconfirmed = self.unconfirmed.saturating_add(1);
                self.trusted_only |= report.trusted || self.unconfirmed >= MAX_UNCONFIRMED;
                None
            }
        } else if runaway {
            // The limits are the same on every tier, so a larger machine does not help.
            self.trusted_only = true;
            confirmed.then_some(TerminalCause::Runaway)
        } else if let Some(next) = next_tier {
            self.min_tier = next;
            self.escalations += 1;
            escalated = true;
            None
        } else {
            self.trusted_only = true;
            confirmed.then_some(if report.worker_tier.next().is_none() {
                TerminalCause::TopTier
            } else {
                TerminalCause::EscalationNotAllowed
            })
        };
        if let Some(cause) = cause {
            return Decision::Finish(self.terminal(cause, report.attempt));
        }
        if let Some(terminal) = self.check_deadline(report.attempt, now_ms) {
            return Decision::Finish(terminal);
        }
        Decision::Retry {
            attempt: report.attempt,
            min_tier: self.min_tier,
            trusted_only: self.trusted_only,
            escalated,
        }
    }

    /// Names untrusted workers whose memory reports a later run contradicts. Only a trusted
    /// run that peaked at no more than half the reporter's limit counts, because peak
    /// memory varies between machines. Feed the result to reputation, not to quarantine.
    pub fn contradicted_by(&self, trusted_run: bool, peak_bytes: u64) -> Vec<&str> {
        if !trusted_run || peak_bytes == 0 {
            return Vec::new();
        }
        self.reporters
            .iter()
            .filter(|r| !r.runaway && peak_bytes <= r.limit_bytes / 2)
            .map(|r| r.worker_id.as_str())
            .collect()
    }

    fn terminal(&self, cause: TerminalCause, attempt: u32) -> Terminal {
        Terminal {
            cause,
            attempt,
            detail: format!(
                "{cause} (tier T{}, {} escalations)",
                self.min_tier.as_u8(),
                self.escalations
            ),
        }
    }
}

/// Sliding-window budget of believed reports per member, shared by all jobs.
#[derive(Debug, Default)]
pub struct ReportBudget {
    spent: HashMap<String, VecDeque<u64>>,
}

impl ReportBudget {
    pub fn new() -> Self {
        Self::default()
    }

    fn expire(times: &mut VecDeque<u64>, now_ms: u64) {
        while times
            .front()
            .is_some_and(|&t| now_ms.saturating_sub(t) >= REPORT_WINDOW_MS)
        {
            times.pop_front();
        }
    }

    fn spend(&mut self, member_id: &str, now_ms: u64) -> bool {
        if !self.spent.contains_key(member_id) && self.spent.len() >= MAX_TRACKED_MEMBERS {
            self.spent.retain(|_, times| {
                Self::expire(times, now_ms);
                !times.is_empty()
            });
            if self.spent.len() >= MAX_TRACKED_MEMBERS {
                return false;
            }
        }
        let times = self.spent.entry(member_id.to_owned()).or_default();
        Self::expire(times, now_ms);
        if times.len() >= REPORT_QUOTA {
            return false;
        }
        times.push_back(now_ms);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::MemoryTier::{T1_16G as T1, T2_32G as T2, T3_64G as T3, T4_128G as T4};
    use super::*;

    const GIB: u64 = 1 << 30;

    fn oom<'a>(member: &'a str, tier: MemoryTier, trusted: bool) -> ResourceReport<'a> {
        ResourceReport {
            worker_id: member,
            member_id: member,
            worker_tier: tier,
            trusted,
            evidence: ResourceEvidence::MemoryCap,
            peak_bytes: 8 * GIB,
            limit_bytes: 8 * GIB,
            attempt: 2,
        }
    }

    fn leaf(tier: MemoryTier) -> EscalationState {
        EscalationState::new(EscalationPolicy::leaf(0), tier, 0)
    }

    fn retry(min_tier: MemoryTier, trusted_only: bool, escalated: bool) -> Decision {
        Decision::Retry {
            attempt: 2,
            min_tier,
            trusted_only,
            escalated,
        }
    }

    fn cause(decision: Decision) -> Option<TerminalCause> {
        match decision {
            Decision::Finish(t) => {
                assert_eq!(t.attempt, 2);
                assert!(!t.detail.is_empty() && t.detail.len() < 200);
                Some(t.cause)
            }
            _ => None,
        }
    }

    #[test]
    fn climbs_every_tier_without_spending_attempts_then_ends() {
        let (mut s, mut b) = (leaf(T1), ReportBudget::new());
        assert_eq!(
            s.observe(&mut b, &oom("a", T1, false), 0),
            retry(T2, false, true)
        );
        assert_eq!(
            s.observe(&mut b, &oom("b", T2, false), 0),
            retry(T3, false, true)
        );
        assert_eq!(
            s.observe(&mut b, &oom("c", T3, false), 0),
            retry(T4, false, true)
        );
        assert_eq!(s.escalations(), 3);
        assert_eq!(s.excluded_members(), ["a", "b", "c"]);
        // One untrusted T4 report is not enough; a trusted one is.
        assert_eq!(
            s.observe(&mut b, &oom("d", T4, false), 0),
            retry(T4, true, false)
        );
        let end = s.observe(&mut b, &oom("center", T4, true), 0);
        assert_eq!(cause(end), Some(TerminalCause::TopTier));
        assert_eq!(Terminal::OUTCOME, Outcome::InfraFault);
        assert_eq!(Terminal::FAILURE_CLASS, FailureClass::ResourceLimit);
    }

    #[test]
    fn second_independent_member_confirms_the_top_tier() {
        let (mut s, mut b) = (leaf(T4), ReportBudget::new());
        s.observe(&mut b, &oom("a", T4, false), 0);
        // The same member on another machine confirms nothing.
        let mut again = oom("a", T4, false);
        again.worker_id = "a2";
        assert_eq!(cause(s.observe(&mut b, &again, 0)), None);
        assert_eq!(
            cause(s.observe(&mut b, &oom("b", T4, false), 0)),
            Some(TerminalCause::TopTier)
        );
    }

    #[test]
    fn escalates_past_the_tier_that_actually_failed() {
        let (mut s, mut b) = (leaf(T1), ReportBudget::new());
        assert_eq!(
            s.observe(&mut b, &oom("a", T3, false), 0),
            retry(T4, false, true)
        );
        assert_eq!(s.escalations(), 1);
        assert_eq!(s.observe(&mut b, &oom("b", T1, false), 0), Decision::Stale);
        assert_eq!(s.min_tier(), T4);
    }

    #[test]
    fn one_member_moves_a_job_at_most_one_tier() {
        let (mut s, mut b) = (leaf(T1), ReportBudget::new());
        s.observe(&mut b, &oom("evil", T1, false), 0);
        for _ in 0..5 {
            s.observe(&mut b, &oom("evil", T2, false), 0);
        }
        assert_eq!((s.min_tier(), s.escalations()), (T2, 1));
        assert!(s.trusted_only());
    }

    #[test]
    fn member_quota_limits_false_reports_across_jobs() {
        let mut b = ReportBudget::new();
        let mut raised = |now| {
            let mut s = EscalationState::new(EscalationPolicy::leaf(now), T1, 0);
            s.observe(&mut b, &oom("evil", T1, false), now) == retry(T2, false, true)
        };
        assert_eq!((0..50).filter(|_| raised(0)).count(), REPORT_QUOTA);
        assert!(!raised(REPORT_WINDOW_MS - 1));
        assert!(raised(REPORT_WINDOW_MS));
        // Another member and a trusted node are unaffected.
        for r in [oom("good", T1, false), oom("evil", T1, true)] {
            assert_eq!(leaf(T1).observe(&mut b, &r, 0), retry(T2, false, true));
        }
    }

    #[test]
    fn inconsistent_reports_do_not_escalate() {
        let stall = |stalled_percent, duration_ms| ResourceEvidence::PressureStall {
            stalled_percent,
            duration_ms,
        };
        let cases = [
            (ResourceEvidence::MemoryCap, GIB, 8 * GIB),
            (ResourceEvidence::MemoryCap, u64::MAX, 0),
            (stall(19, 60_000), 8 * GIB, 8 * GIB),
            (stall(101, 60_000), 8 * GIB, 8 * GIB),
            (stall(50, 59_999), 8 * GIB, 8 * GIB),
            (stall(50, 60_000), GIB, 8 * GIB),
        ];
        for (evidence, peak_bytes, limit_bytes) in cases {
            let report = ResourceReport {
                evidence,
                peak_bytes,
                limit_bytes,
                ..oom("a", T1, false)
            };
            let decision = leaf(T1).observe(&mut ReportBudget::new(), &report, 0);
            assert_eq!(decision, retry(T1, false, false), "{evidence:?}");
        }
        let report = ResourceReport {
            evidence: stall(20, 60_000),
            peak_bytes: 4 * GIB,
            ..oom("a", T1, false)
        };
        let decision = leaf(T1).observe(&mut ReportBudget::new(), &report, 0);
        assert_eq!(decision, retry(T2, false, true));
    }

    #[test]
    fn unbelieved_reports_lead_to_trusted_nodes_and_an_end() {
        let (mut s, mut b) = (leaf(T1), ReportBudget::new());
        let bad = |member, trusted| ResourceReport {
            peak_bytes: 0,
            ..oom(member, T1, trusted)
        };
        assert_eq!(
            s.observe(&mut b, &bad("a", false), 0),
            retry(T1, false, false)
        );
        assert_eq!(
            s.observe(&mut b, &bad("b", false), 0),
            retry(T1, false, false)
        );
        assert_eq!(
            s.observe(&mut b, &bad("c", false), 0),
            retry(T1, true, false)
        );
        assert_eq!(
            cause(s.observe(&mut b, &bad("center", true), 0)),
            Some(TerminalCause::Unverifiable)
        );
    }

    #[test]
    fn runaway_is_a_resource_limit_after_confirmation() {
        for evidence in [
            ResourceEvidence::RssSlope {
                bytes_per_second: 3 * GIB,
            },
            ResourceEvidence::FileSizeCap {
                written_bytes: 2 * GIB,
            },
        ] {
            let (mut s, mut b) = (leaf(T1), ReportBudget::new());
            let report = |member, trusted| ResourceReport {
                evidence,
                ..oom(member, T1, trusted)
            };
            assert_eq!(
                s.observe(&mut b, &report("a", false), 0),
                retry(T1, true, false)
            );
            assert_eq!(
                cause(s.observe(&mut b, &report("center", true), 0)),
                Some(TerminalCause::Runaway)
            );
        }
    }

    #[test]
    fn glue_never_climbs_and_one_untrusted_report_cannot_end_it() {
        let mut s = EscalationState::new(EscalationPolicy::glue(0), T1, 0);
        let mut b = ReportBudget::new();
        assert_eq!(
            s.observe(&mut b, &oom("a", T1, false), 1_000),
            retry(T1, true, false)
        );
        assert_eq!(
            cause(s.observe(&mut b, &oom("center", T1, true), 2_000)),
            Some(TerminalCause::EscalationNotAllowed)
        );
        assert_eq!(s.escalations(), 0);
    }

    #[test]
    fn the_time_budget_ends_the_chain() {
        let policy = EscalationPolicy::leaf(1_000);
        let last_start = policy.deadline_ms - policy.min_run_ms;
        let s = EscalationState::new(policy, T1, 0);
        assert_eq!(s.check_deadline(2, last_start), None);
        assert!(s.check_deadline(2, last_start + 1).is_some());
        assert!(s.check_deadline(2, u64::MAX).is_some());
        let mut b = ReportBudget::new();
        let report = oom("a", T1, false);
        assert_eq!(
            s.clone().observe(&mut b, &report, last_start),
            retry(T2, false, true)
        );
        assert_eq!(
            cause(s.clone().observe(&mut b, &report, last_start + 1)),
            Some(TerminalCause::DeadlineExceeded)
        );
    }

    #[test]
    fn only_a_clear_trusted_run_contradicts_a_report() {
        let (mut s, mut b) = (leaf(T1), ReportBudget::new());
        s.observe(&mut b, &oom("a", T1, false), 0);
        assert!(s.contradicted_by(false, GIB).is_empty());
        assert!(s.contradicted_by(true, 4 * GIB + 1).is_empty());
        assert!(s.contradicted_by(true, 0).is_empty());
        assert_eq!(s.contradicted_by(true, 4 * GIB), ["a"]);
    }
}
