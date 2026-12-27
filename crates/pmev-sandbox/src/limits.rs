//! Platform-neutral resource limits, execution request and watchdog logic.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::Duration;

use crate::outcome::{KillReason, SandboxError};

pub const MIB: u64 = 1 << 20;
pub const GIB: u64 = 1 << 30;

/// Lean's Linux RSS counter includes clean, file-backed Mathlib mappings even
/// when the page cache belongs to the parent cgroup. Using the job's charge
/// limit as the RSS cutoff can abort a simple `import Mathlib` before any
/// theorem runs. Large files on Lean 4.36 mapped about 7 GiB of clean files
/// in the home-node tests. Allow up to 8 GiB for mappings, with a 16 GiB
/// ceiling on the adjusted RSS check. Leave other platforms, small probes
/// and larger budgets unchanged.
///
/// Only use this for Lean's `-M` **inside** the enforced OS sandbox. Never use
/// it to request, reserve or advertise memory. The job and aggregate cgroups,
/// swap controls and pressure watchdog keep their original, tighter limits.
pub fn lean_rss_limit_mb(sandbox_mb: u64) -> u64 {
    if cfg!(target_os = "linux") && (2_048..16_384).contains(&sandbox_mb) {
        (sandbox_mb + 8_192).min(16_384)
    } else {
        sandbox_mb
    }
}

/// Below this ceiling a run cannot do useful work, so it is refused.
pub const MIN_MEMORY_BYTES: u64 = 64 * MIB;
const MAX_ARGS: usize = 1024;
const MAX_ENV: usize = 128;
const MAX_READ_ONLY: usize = 256;
const MAX_OUTPUTS: usize = 64;
const MAX_STDIN_BYTES: usize = 64 * MIB as usize;
const MAX_STREAM_BYTES: usize = 64 * MIB as usize;

/// Host memory sampled immediately before a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostMemory {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

impl HostMemory {
    /// `min(60% of available, 50% of total)`, rounded down.
    pub fn sandbox_cap(self) -> u64 {
        let available = self.available_bytes.min(self.total_bytes);
        let sixty_percent = available / 5 * 3 + available % 5 * 3 / 5;
        sixty_percent.min(self.total_bytes / 2)
    }
}

/// Computes the memory ceiling (in bytes) that may be granted to a new sandbox
/// given `host` memory, `already_reserved_bytes` held by concurrent sandboxes,
/// and `requested_bytes`.
///
/// Enforces BOTH cumulative invariants (audit finding O3):
/// - `already_reserved_bytes + granted <= host.total_bytes / 2`
/// - `already_reserved_bytes + granted <= floor(host.available_bytes.min(host.total_bytes) * 3 / 5)`
///
/// Returns `None` if either the remaining budget or `requested_bytes` is below
/// [`MIN_MEMORY_BYTES`].
pub fn reserve_memory_cap(
    host: HostMemory,
    already_reserved_bytes: u64,
    requested_bytes: u64,
) -> Option<u64> {
    let remaining = host.sandbox_cap().saturating_sub(already_reserved_bytes);
    let granted = requested_bytes.min(remaining);
    (granted >= MIN_MEMORY_BYTES).then_some(granted)
}

/// In-process cumulative memory budget shared across ALL `Sandbox` instances in this
/// process (e.g. `CenterCompiler` + `CenterCanaryChecker`, or multi-slot workers) so
/// concurrent sandboxes coordinate on [`HostMemory::sandbox_cap`] (O3).
#[derive(Debug, Default)]
#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
pub(crate) struct MemoryBudget {
    reserved: Mutex<u64>,
}

#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
pub(crate) fn process_memory_budget() -> &'static MemoryBudget {
    static PROCESS_BUDGET: LazyLock<MemoryBudget> = LazyLock::new(MemoryBudget::default);
    &PROCESS_BUDGET
}

#[derive(Debug)]
#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
pub(crate) struct MemoryLease<'a> {
    budget: &'a MemoryBudget,
    bytes: u64,
}

#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
impl MemoryBudget {
    pub(crate) fn try_reserve(
        &self,
        host: HostMemory,
        requested_bytes: u64,
    ) -> Result<MemoryLease<'_>, SandboxError> {
        let mut reserved = self.reserved.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(granted) = reserve_memory_cap(host, *reserved, requested_bytes) else {
            let allowed_bytes = requested_bytes.min(host.sandbox_cap().saturating_sub(*reserved));
            return Err(SandboxError::InsufficientMemory {
                allowed_bytes,
                required_bytes: MIN_MEMORY_BYTES,
            });
        };
        *reserved = reserved.saturating_add(granted);
        Ok(MemoryLease {
            budget: self,
            bytes: granted,
        })
    }
}

#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
impl MemoryLease<'_> {
    pub(crate) fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl Drop for MemoryLease<'_> {
    fn drop(&mut self) {
        let mut reserved = self
            .budget
            .reserved
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *reserved = reserved.saturating_sub(self.bytes);
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct WatchdogLimits {
    pub interval: Duration,
    /// Growth of private memory between two samples, per second. Off by default: loading
    /// Mathlib alone can exceed 2 GB/s (docs/DECISIONS.md D43).
    pub max_growth_bytes_per_sec: Option<u64>,
    /// `None` disables the pressure check explicitly. When set, a platform that
    /// cannot measure pressure must refuse to run.
    pub pressure: Option<PressureLimit>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PressureLimit {
    /// Share of time stalled on memory, 0 to 100.
    pub percent: f64,
    pub sustained: Duration,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Limits {
    /// Requested ceiling. The effective one is never above `HostMemory::sandbox_cap`.
    pub memory_bytes: u64,
    /// Upper bound on compressed-RAM swap. Disk swap is never allowed.
    pub swap_bytes: u64,
    pub max_processes: u32,
    pub max_file_bytes: u64,
    /// Total size of the writable scratch directory.
    pub scratch_bytes: u64,
    pub wall_time: Duration,
    /// Bytes retained for each of stdout and stderr. The rest is drained and dropped.
    pub max_stream_bytes: usize,
    pub watchdog: WatchdogLimits,
}

impl Limits {
    /// Blueprint defaults for a tier ceiling and a wall clock budget.
    pub fn new(memory_bytes: u64, wall_time: Duration) -> Self {
        Self {
            memory_bytes,
            swap_bytes: 0,
            max_processes: 256,
            max_file_bytes: 2 * GIB,
            scratch_bytes: 2 * GIB,
            wall_time,
            max_stream_bytes: MIB as usize,
            watchdog: WatchdogLimits {
                interval: Duration::from_millis(500),
                max_growth_bytes_per_sec: None,
                pressure: Some(PressureLimit {
                    percent: 20.0,
                    sustained: Duration::from_secs(60),
                }),
            },
        }
    }

    /// The memory ceiling to enforce on this host right now.
    pub fn effective_memory(&self, host: HostMemory) -> Result<u64, SandboxError> {
        let bytes = self.memory_bytes.min(host.sandbox_cap());
        if bytes < MIN_MEMORY_BYTES {
            return Err(SandboxError::InsufficientMemory {
                allowed_bytes: bytes,
                required_bytes: MIN_MEMORY_BYTES,
            });
        }
        Ok(bytes)
    }

    pub fn validate(&self) -> Result<(), SandboxError> {
        let w = &self.watchdog;
        let ok = self.max_processes > 0
            && self.max_file_bytes > 0
            && self.scratch_bytes >= MIB
            && !self.wall_time.is_zero()
            && self.max_stream_bytes <= MAX_STREAM_BYTES
            && w.interval >= Duration::from_millis(10)
            && w.interval <= Duration::from_secs(5)
            && w.max_growth_bytes_per_sec != Some(0)
            && w.pressure
                .is_none_or(|p| p.percent > 0.0 && p.percent <= 100.0);
        if ok {
            Ok(())
        } else {
            Err(SandboxError::invalid("resource limits are out of range"))
        }
    }
}

/// One command to run. Paths keep the same absolute location inside the sandbox.
#[derive(Clone, Debug, Default)]
pub struct ExecSpec {
    /// Must lie inside a `read_only` entry.
    pub program: PathBuf,
    pub args: Vec<OsString>,
    /// The complete child environment. Nothing is inherited.
    pub env: BTreeMap<OsString, OsString>,
    /// Host files and directories the child may read and execute.
    pub read_only: Vec<PathBuf>,
    /// Existing empty directory. It is the working directory and the only writable place.
    pub scratch: PathBuf,
    /// Files relative to `scratch` that the caller needs afterwards. Only these are kept.
    pub outputs: Vec<PathBuf>,
    pub stdin: Vec<u8>,
}

impl ExecSpec {
    /// Lexical checks only. Existence and file types are checked by the platform code.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.args.len() > MAX_ARGS
            || self.env.len() > MAX_ENV
            || self.read_only.len() > MAX_READ_ONLY
            || self.outputs.len() > MAX_OUTPUTS
            || self.stdin.len() > MAX_STDIN_BYTES
        {
            return Err(SandboxError::invalid("execution request is too large"));
        }
        for path in self.read_only.iter().chain([&self.program, &self.scratch]) {
            if !is_plain_absolute(path) {
                return Err(SandboxError::invalid(
                    "sandbox paths must be absolute, below the root and free of `..`",
                ));
            }
        }
        if self
            .read_only
            .iter()
            .any(|p| p.starts_with(&self.scratch) || self.scratch.starts_with(p))
        {
            return Err(SandboxError::invalid("scratch overlaps a read-only path"));
        }
        if !self.read_only.iter().any(|p| self.program.starts_with(p)) {
            return Err(SandboxError::invalid(
                "program is not covered by a read-only path",
            ));
        }
        for (i, output) in self.outputs.iter().enumerate() {
            let plain = output.components().next().is_some()
                && output
                    .components()
                    .all(|c| matches!(c, Component::Normal(_)));
            if !plain || self.outputs[..i].contains(output) {
                return Err(SandboxError::invalid(
                    "outputs must be distinct relative paths",
                ));
            }
        }
        if self
            .env
            .keys()
            .any(|k| k.is_empty() || k.to_string_lossy().contains('='))
        {
            return Err(SandboxError::invalid("invalid environment variable name"));
        }
        Ok(())
    }
}

fn is_plain_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path.file_name().is_some()
        && !path.components().any(|c| matches!(c, Component::ParentDir))
}

/// Turns periodic samples into a kill decision. It holds no clock of its own.
#[derive(Debug)]
pub struct Watchdog {
    limits: WatchdogLimits,
    last: Option<(Duration, u64)>,
    pressure_since: Option<Duration>,
}

impl Watchdog {
    pub fn new(limits: WatchdogLimits) -> Self {
        Self {
            limits,
            last: None,
            pressure_since: None,
        }
    }

    /// `elapsed` is time since the run started. `private_bytes` excludes file-backed
    /// pages, so mapping a large library is not mistaken for growth.
    pub fn observe(
        &mut self,
        elapsed: Duration,
        private_bytes: u64,
        pressure_percent: Option<f64>,
    ) -> Option<KillReason> {
        if let Some((then, before)) = self.last {
            let nanos = elapsed.saturating_sub(then).as_nanos();
            // Very short gaps would turn one allocation into an absurd rate.
            if nanos < self.limits.interval.as_nanos() / 2 {
                return None;
            }
            let grown = u128::from(private_bytes.saturating_sub(before)) * 1_000_000_000;
            let limit = self.limits.max_growth_bytes_per_sec;
            if limit.is_some_and(|limit| grown > u128::from(limit) * nanos) {
                return Some(KillReason::MemoryGrowth);
            }
        }
        self.last = Some((elapsed, private_bytes));

        let limit = self.limits.pressure?;
        if pressure_percent.is_some_and(|p| p > limit.percent) {
            let since = *self.pressure_since.get_or_insert(elapsed);
            (elapsed.saturating_sub(since) >= limit.sustained).then_some(KillReason::MemoryPressure)
        } else {
            self.pressure_since = None;
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(total: u64, available: u64) -> HostMemory {
        HostMemory {
            total_bytes: total,
            available_bytes: available,
        }
    }

    #[test]
    fn cap_is_the_smaller_of_both_shares() {
        assert_eq!(host(16 * GIB, 16 * GIB).sandbox_cap(), 8 * GIB);
        assert_eq!(host(16 * GIB, 5 * GIB).sandbox_cap(), 3 * GIB);
        assert_eq!(host(100, 9).sandbox_cap(), 5);
        assert_eq!(host(0, 0).sandbox_cap(), 0);
        assert_eq!(host(u64::MAX, u64::MAX).sandbox_cap(), u64::MAX / 2);
        // A bogus sample must not raise the ceiling.
        assert_eq!(host(100, u64::MAX).sandbox_cap(), 50);
    }

    #[test]
    fn lean_rss_allowance_does_not_change_the_hard_budget() {
        for mib in [256, 1_024, 2_047, 16_384, 32_768, u64::MAX] {
            assert_eq!(lean_rss_limit_mb(mib), mib);
        }
        for (mib, rss) in [
            (2_048, 10_240),
            (2_764, 10_956),
            (3_071, 11_263),
            (3_072, 11_264),
            (4_096, 12_288),
            (8_192, 16_384),
            (16_383, 16_384),
        ] {
            assert_eq!(
                lean_rss_limit_mb(mib),
                if cfg!(target_os = "linux") { rss } else { mib }
            );
        }
        for bytes in [2 * GIB, 2_764 * MIB, 4 * GIB] {
            let limits = Limits::new(bytes, Duration::from_secs(30));
            assert_eq!(
                limits.effective_memory(host(8 * GIB, 8 * GIB)).unwrap(),
                bytes
            );
            assert_eq!(limits.swap_bytes, 0);
        }
    }

    #[test]
    fn effective_memory_never_exceeds_request_or_host() {
        let limits = Limits::new(4 * GIB, Duration::from_secs(1));
        assert_eq!(
            limits.effective_memory(host(32 * GIB, 30 * GIB)).unwrap(),
            4 * GIB
        );
        assert_eq!(
            limits.effective_memory(host(6 * GIB, 6 * GIB)).unwrap(),
            3 * GIB
        );
        assert!(matches!(
            limits.effective_memory(host(16 * GIB, 100 * MIB)),
            Err(SandboxError::InsufficientMemory { .. })
        ));
    }

    #[test]
    fn cumulative_reserve_memory_cap_enforces_60_percent_available_and_50_percent_total() {
        // Exact O3 scenario: 32 GiB total, 20 GiB available -> 60% cap is 12 GiB.
        let h = host(32 * GIB, 20 * GIB);
        assert_eq!(reserve_memory_cap(h, 0, 16 * GIB), Some(12 * GIB));
        assert_eq!(reserve_memory_cap(h, 0, 12 * GIB), Some(12 * GIB));
        // Once 12 GiB is reserved (even before pages are faulted), slot 2 gets nothing.
        assert_eq!(reserve_memory_cap(h, 12 * GIB, 5 * GIB), None);
        assert_eq!(reserve_memory_cap(h, 12 * GIB, MIN_MEMORY_BYTES), None);
        // Partial split respects the cumulative 12 GiB ceiling.
        assert_eq!(reserve_memory_cap(h, 8 * GIB, 5 * GIB), Some(4 * GIB));
        // Remaining below MIN_MEMORY_BYTES is refused.
        assert_eq!(
            reserve_memory_cap(h, 12 * GIB - (MIN_MEMORY_BYTES - 1), GIB),
            None
        );
        // Requests below MIN_MEMORY_BYTES are refused.
        assert_eq!(reserve_memory_cap(h, 0, MIN_MEMORY_BYTES - 1), None);

        // When available is high, 50% of total RAM is the binding cumulative cap.
        let high = host(32 * GIB, 30 * GIB);
        assert_eq!(reserve_memory_cap(high, 10 * GIB, 8 * GIB), Some(6 * GIB));
        assert_eq!(reserve_memory_cap(high, 16 * GIB, GIB), None);

        // Extreme / bogus inputs never overflow or exceed total / 2.
        assert_eq!(reserve_memory_cap(h, u64::MAX, GIB), None);
        assert_eq!(
            reserve_memory_cap(host(16 * GIB, u64::MAX), 0, 16 * GIB),
            Some(8 * GIB)
        );
    }

    #[test]
    fn memory_budget_tracks_concurrent_leases_and_releases_on_drop() {
        let budget = MemoryBudget::default();
        let h = host(32 * GIB, 20 * GIB);
        let first = budget.try_reserve(h, 8 * GIB).unwrap();
        assert_eq!(first.bytes(), 8 * GIB);
        let second = budget.try_reserve(h, 8 * GIB).unwrap();
        assert_eq!(second.bytes(), 4 * GIB);
        assert!(matches!(
            budget.try_reserve(h, GIB),
            Err(SandboxError::InsufficientMemory {
                allowed_bytes: 0,
                ..
            })
        ));
        drop(first);
        let third = budget.try_reserve(h, 8 * GIB).unwrap();
        assert_eq!(third.bytes(), 8 * GIB);
        drop((second, third));
        assert_eq!(budget.try_reserve(h, 12 * GIB).unwrap().bytes(), 12 * GIB);
    }

    #[test]
    fn limits_reject_degenerate_values() {
        let good = Limits::new(GIB, Duration::from_secs(1));
        good.validate().unwrap();
        let bad: [fn(&mut Limits); 8] = [
            |l| l.max_processes = 0,
            |l| l.wall_time = Duration::ZERO,
            |l| l.scratch_bytes = 0,
            |l| l.max_file_bytes = 0,
            |l| l.max_stream_bytes = usize::MAX,
            |l| l.watchdog.interval = Duration::ZERO,
            |l| l.watchdog.max_growth_bytes_per_sec = Some(0),
            |l| {
                l.watchdog.pressure = Some(PressureLimit {
                    percent: f64::NAN,
                    sustained: Duration::ZERO,
                })
            },
        ];
        for change in bad {
            let mut limits = good.clone();
            change(&mut limits);
            assert!(limits.validate().is_err(), "{limits:?}");
        }
    }

    fn root(tail: &str) -> PathBuf {
        Path::new(if cfg!(windows) { "C:\\" } else { "/" }).join(tail)
    }

    fn spec() -> ExecSpec {
        ExecSpec {
            program: root("lean/bin/lean"),
            read_only: vec![root("lean")],
            scratch: root("job/scratch"),
            outputs: vec!["out/a.kproof".into()],
            ..ExecSpec::default()
        }
    }

    #[test]
    fn spec_rejects_escaping_and_overlapping_paths() {
        spec().validate().unwrap();
        let bad: [fn(&mut ExecSpec); 12] = [
            |s| s.program = "lean".into(),
            |s| s.program = root("other/lean"),
            |s| s.program = root("lean/../etc/x"),
            |s| s.read_only.push(root("")),
            |s| s.read_only.push(root("job")),
            |s| s.read_only.push(root("job/scratch/in")),
            |s| s.scratch = root(""),
            |s| s.outputs = vec!["../x".into()],
            |s| s.outputs = vec![root("etc/x")],
            |s| s.outputs = vec!["".into()],
            |s| s.outputs = vec!["a".into(), "a".into()],
            |s| {
                s.env.insert("A=B".into(), "".into());
            },
        ];
        for (i, change) in bad.iter().enumerate() {
            let mut spec = spec();
            change(&mut spec);
            assert!(spec.validate().is_err(), "case {i} was accepted");
        }
    }

    fn watchdog() -> Watchdog {
        Watchdog::new(Limits::new(GIB, Duration::from_secs(1)).watchdog)
    }

    #[test]
    fn growth_uses_the_real_interval() {
        let ms = Duration::from_millis;
        let watchdog = || {
            let mut limits = watchdog().limits;
            limits.max_growth_bytes_per_sec = Some(2_000_000_000);
            Watchdog::new(limits)
        };
        let mut dog = watchdog();
        assert_eq!(dog.observe(ms(0), 0, None), None);
        assert_eq!(dog.observe(ms(500), 1_000_000_000, None), None);
        assert_eq!(
            dog.observe(ms(1000), 2_000_000_001, None),
            Some(KillReason::MemoryGrowth)
        );
        // A late sample spreads the same growth over more time.
        let mut dog = watchdog();
        dog.observe(ms(0), 0, None);
        assert_eq!(dog.observe(ms(1000), 1_500_000_000, None), None);
        // Shrinking and extreme values stay well defined.
        assert_eq!(dog.observe(ms(1500), 0, None), None);
        assert_eq!(
            dog.observe(ms(2000), u64::MAX, None),
            Some(KillReason::MemoryGrowth)
        );
    }

    #[test]
    fn growth_alone_kills_nothing_by_default() {
        let mut dog = watchdog();
        assert_eq!(dog.observe(Duration::ZERO, 0, None), None);
        assert_eq!(
            dog.observe(Duration::from_millis(500), u64::MAX, None),
            None
        );
    }

    #[test]
    fn pressure_must_be_sustained() {
        let s = Duration::from_secs;
        let mut dog = watchdog();
        assert_eq!(dog.observe(s(0), 0, Some(90.0)), None);
        assert_eq!(dog.observe(s(59), 0, Some(90.0)), None);
        assert_eq!(dog.observe(s(60), 0, Some(20.0)), None);
        assert_eq!(dog.observe(s(61), 0, Some(20.1)), None);
        assert_eq!(dog.observe(s(120), 0, Some(20.1)), None);
        assert_eq!(
            dog.observe(s(121), 0, Some(20.1)),
            Some(KillReason::MemoryPressure)
        );
    }
}
