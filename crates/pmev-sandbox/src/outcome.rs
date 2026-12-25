//! What a sandboxed run did. These are observations from an untrusted edge machine.
//! None of them is a verdict: only the centre may turn one into `proof_rejected`.

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

/// Why the supervisor or the kernel stopped the whole process group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KillReason {
    /// The hard memory ceiling was hit.
    MemoryLimit,
    /// Stalled on memory above the threshold for the whole window.
    MemoryPressure,
    /// Private memory grew faster than the threshold. Valid proofs can do this too.
    MemoryGrowth,
    /// A file reached the single-file limit.
    FileSizeLimit,
    WallTimeout,
    /// The caller asked to stop.
    Cancelled,
}

impl KillReason {
    /// Stable name for logs and reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MemoryLimit => "memory_limit",
            Self::MemoryPressure => "memory_pressure",
            Self::MemoryGrowth => "memory_growth",
            Self::FileSizeLimit => "file_size_limit",
            Self::WallTimeout => "wall_timeout",
            Self::Cancelled => "cancelled",
        }
    }

    /// A machine with more memory might finish the same job.
    pub fn may_fit_larger_tier(self) -> bool {
        matches!(
            self,
            Self::MemoryLimit | Self::MemoryPressure | Self::MemoryGrowth
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Termination {
    Exited(i32),
    /// Died from a signal nobody in the supervisor sent. Unix only.
    Signaled(i32),
    Killed(KillReason),
}

/// Captured stream, cut at the configured limit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Captured {
    pub bytes: Vec<u8>,
    pub truncated: bool,
}

#[derive(Clone, Debug)]
pub struct ExecReport {
    pub termination: Termination,
    pub stdout: Captured,
    pub stderr: Captured,
    /// Requested outputs now present as regular files under `ExecSpec::scratch`.
    pub outputs: Vec<PathBuf>,
    pub wall_time: Duration,
    /// Ceiling that was actually enforced, after applying the host cap.
    pub memory_limit_bytes: u64,
    pub peak_memory_bytes: u64,
    /// Process creations refused by the process limit.
    pub process_limit_hits: u64,
    /// Scratch had no space left when the program ended.
    pub scratch_exhausted: bool,
}

impl ExecReport {
    pub fn success(&self) -> bool {
        self.termination == Termination::Exited(0)
    }

    /// The run failed while a resource limit was in play, so the failure says nothing
    /// about the proof. Timeouts and cancellation are reported separately.
    pub fn resource_limited(&self) -> bool {
        match self.termination {
            Termination::Killed(reason) => {
                !matches!(reason, KillReason::WallTimeout | KillReason::Cancelled)
            }
            Termination::Exited(0) => false,
            _ => self.scratch_exhausted || self.process_limit_hits > 0,
        }
    }
}

/// The run did not happen, or its result is unknown. Never treat this as a failed proof.
#[derive(Debug)]
pub enum SandboxError {
    InvalidRequest(String),
    /// The host cannot allow enough memory right now.
    InsufficientMemory {
        allowed_bytes: u64,
        required_bytes: u64,
    },
    /// A required isolation feature is missing. There is no weaker fallback.
    Unsupported {
        capability: &'static str,
        detail: String,
    },
    Io {
        context: &'static str,
        source: io::Error,
    },
}

impl SandboxError {
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::InvalidRequest(message.into())
    }

    pub fn unsupported(capability: &'static str, detail: impl fmt::Display) -> Self {
        Self::Unsupported {
            capability,
            detail: detail.to_string(),
        }
    }

    /// For `map_err`.
    pub fn io(context: &'static str) -> impl FnOnce(io::Error) -> Self {
        move |source| Self::Io { context, source }
    }
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(message) => write!(f, "invalid sandbox request: {message}"),
            Self::InsufficientMemory {
                allowed_bytes,
                required_bytes,
            } => write!(
                f,
                "host allows {allowed_bytes} bytes of memory, {required_bytes} required"
            ),
            Self::Unsupported { capability, detail } => {
                write!(f, "required isolation unavailable: {capability}: {detail}")
            }
            Self::Io { context, source } => write!(f, "{context}: {source}"),
        }
    }
}

impl std::error::Error for SandboxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_failures_are_kept_apart_from_ordinary_ones() {
        let report = |termination, scratch_exhausted, process_limit_hits| ExecReport {
            termination,
            stdout: Captured::default(),
            stderr: Captured::default(),
            outputs: Vec::new(),
            wall_time: Duration::ZERO,
            memory_limit_bytes: 0,
            peak_memory_bytes: 0,
            process_limit_hits,
            scratch_exhausted,
        };
        use KillReason::*;
        use Termination::*;
        for reason in [MemoryLimit, MemoryPressure, MemoryGrowth, FileSizeLimit] {
            assert!(report(Killed(reason), false, 0).resource_limited());
        }
        for reason in [WallTimeout, Cancelled] {
            assert!(!report(Killed(reason), true, 1).resource_limited());
        }
        assert!(report(Exited(1), true, 0).resource_limited());
        assert!(report(Signaled(6), false, 1).resource_limited());
        assert!(!report(Exited(1), false, 0).resource_limited());
        assert!(!report(Exited(0), true, 1).resource_limited());
    }
}
