//! “算力换带宽”决策：缺失模块是下发源码让边缘自编，还是下发预编译产物。
//!
//! 一个模块的 `.olean`、侧车和 `.ir` 必须成套（docs/DECISIONS.md D7），
//! 所以下载代价按整组文件中节点尚缺的字节计算。

/// 模块的历史编译画像。零表示从未测得，Lean 的真实编译不会出现零值。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompileProfile {
    pub compile_ms: u64,
    pub peak_rss_mb: u64,
}

/// 模块应有的一个文件。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileCost {
    pub zst_bytes: u64,
    /// 节点本地 CAS 已有。
    pub cached: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// 整组文件都在本地，不需要下发。
    AlreadyCached,
    CompileFromSource,
    Precompiled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Complete,
    /// 编译快、内存小、缺失字节多，重编比下载划算。
    CheapToCompile,
    /// 画像或文件大小为零，或没有文件清单，无法证明自编安全。
    Unmeasured,
    CompileTooSlow,
    TooMuchMemory,
    /// 缺失字节相对编译时间足够少，直接下载更划算。
    CompactArtifact,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    pub delivery: Delivery,
    pub reason: Reason,
    /// 预编译方式需要下载的字节数，溢出时取 `u64::MAX`。
    pub missing_zst_bytes: u64,
}
/// 计划书第 1 章模式 3 策略 B 的阈值。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArtifactFetchPolicy {
    /// 含端点。
    pub max_compile_ms: u64,
    /// 含端点。
    pub max_peak_rss_mb: u64,
    /// 不含端点：缺失字节数除以编译秒数必须严格大于它。
    pub min_bytes_per_compile_sec: u64,
}

impl Default for ArtifactFetchPolicy {
    fn default() -> Self {
        Self {
            max_compile_ms: 15_000,
            max_peak_rss_mb: 4096,
            min_bytes_per_compile_sec: 512 * 1024,
        }
    }
}

impl ArtifactFetchPolicy {
    pub fn decide(&self, profile: &CompileProfile, files: &[FileCost]) -> Decision {
        let missing = files
            .iter()
            .filter(|file| !file.cached)
            .fold(0u64, |sum, file| sum.saturating_add(file.zst_bytes));
        let decision = |delivery, reason| Decision {
            delivery,
            reason,
            missing_zst_bytes: missing,
        };
        if !files.is_empty() && files.iter().all(|file| file.cached) {
            return decision(Delivery::AlreadyCached, Reason::Complete);
        }
        // 未知内存占用的源码不能派给家用机，零值一律走预编译。
        if profile.compile_ms == 0
            || profile.peak_rss_mb == 0
            || files.is_empty()
            || files.iter().any(|file| !file.cached && file.zst_bytes == 0)
        {
            return decision(Delivery::Precompiled, Reason::Unmeasured);
        }
        if profile.compile_ms > self.max_compile_ms {
            return decision(Delivery::Precompiled, Reason::CompileTooSlow);
        }
        if profile.peak_rss_mb > self.max_peak_rss_mb {
            return decision(Delivery::Precompiled, Reason::TooMuchMemory);
        }
        // bytes / (ms / 1000) > min，交叉相乘以避免除法截断；u128 容得下两个 u64 之积。
        let bytes = u128::from(missing) * 1000;
        let floor = u128::from(self.min_bytes_per_compile_sec) * u128::from(profile.compile_ms);
        if bytes > floor {
            decision(Delivery::CompileFromSource, Reason::CheapToCompile)
        } else {
            decision(Delivery::Precompiled, Reason::CompactArtifact)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    fn missing(zst_bytes: u64) -> FileCost {
        FileCost {
            zst_bytes,
            cached: false,
        }
    }

    fn cached(zst_bytes: u64) -> FileCost {
        FileCost {
            zst_bytes,
            cached: true,
        }
    }

    fn decide(compile_ms: u64, peak_rss_mb: u64, files: &[FileCost]) -> Decision {
        let profile = CompileProfile {
            compile_ms,
            peak_rss_mb,
        };
        let decision = ArtifactFetchPolicy::default().decide(&profile, files);
        let delivery = match decision.reason {
            Reason::Complete => Delivery::AlreadyCached,
            Reason::CheapToCompile => Delivery::CompileFromSource,
            _ => Delivery::Precompiled,
        };
        assert_eq!(decision.delivery, delivery);
        decision
    }

    fn reason(compile_ms: u64, bytes: u64, peak_rss_mb: u64) -> Reason {
        decide(compile_ms, peak_rss_mb, &[missing(bytes)]).reason
    }

    #[test]
    fn thresholds_are_exact() {
        assert_eq!(reason(15_000, 20 * MIB, 4096), Reason::CheapToCompile);
        assert_eq!(reason(15_001, 20 * MIB, 4096), Reason::CompileTooSlow);
        assert_eq!(reason(15_000, 20 * MIB, 4097), Reason::TooMuchMemory);
        // 恰好 512 KiB/s 不满足严格大于。
        assert_eq!(reason(2_000, MIB, 1024), Reason::CompactArtifact);
        assert_eq!(reason(2_000, MIB + 1, 1024), Reason::CheapToCompile);
    }

    #[test]
    fn sub_second_compile_is_not_truncated_to_zero_seconds() {
        assert_eq!(reason(1, 524, 1), Reason::CompactArtifact);
        assert_eq!(reason(1, 525, 1), Reason::CheapToCompile);
        assert_eq!(reason(999, 100, 1), Reason::CompactArtifact);
    }

    #[test]
    fn whole_file_set_counts_and_cached_files_do_not() {
        // 单看 .olean 不够阈值，加上缺失的 .olean.private 才值得重编。
        assert_eq!(
            decide(2_000, 1024, &[missing(MIB / 2)]).reason,
            Reason::CompactArtifact
        );
        let both = decide(2_000, 1024, &[missing(MIB / 2), missing(4 * MIB)]);
        assert_eq!(both.reason, Reason::CheapToCompile);
        assert_eq!(both.missing_zst_bytes, 4 * MIB + MIB / 2);
        let partial = decide(2_000, 1024, &[missing(MIB / 2), cached(4 * MIB)]);
        assert_eq!(partial.reason, Reason::CompactArtifact);
        assert_eq!(partial.missing_zst_bytes, MIB / 2);
        let complete = decide(0, 0, &[cached(MIB), cached(0)]);
        assert_eq!(complete.reason, Reason::Complete);
        assert_eq!(complete.missing_zst_bytes, 0);
    }

    #[test]
    fn zero_or_absent_measurements_mean_unmeasured() {
        assert_eq!(reason(0, MIB, 100), Reason::Unmeasured);
        assert_eq!(reason(100, 0, 100), Reason::Unmeasured);
        assert_eq!(reason(100, MIB, 0), Reason::Unmeasured);
        assert_eq!(decide(100, 100, &[]).reason, Reason::Unmeasured);
        // 一个文件大小未知时，其余文件再大也不能据此判断。
        assert_eq!(
            decide(100, 100, &[missing(20 * MIB), missing(0)]).reason,
            Reason::Unmeasured
        );
    }

    #[test]
    fn extreme_values_do_not_overflow() {
        assert_eq!(reason(1, u64::MAX, 1), Reason::CheapToCompile);
        assert_eq!(reason(u64::MAX, u64::MAX, u64::MAX), Reason::CompileTooSlow);
        let sum = decide(1, 1, &[missing(u64::MAX), missing(u64::MAX)]);
        assert_eq!(sum.missing_zst_bytes, u64::MAX);
        assert_eq!(sum.reason, Reason::CheapToCompile);
        let widest = ArtifactFetchPolicy {
            max_compile_ms: u64::MAX,
            max_peak_rss_mb: u64::MAX,
            min_bytes_per_compile_sec: u64::MAX,
        };
        let profile = CompileProfile {
            compile_ms: u64::MAX,
            peak_rss_mb: u64::MAX,
        };
        assert_eq!(
            widest.decide(&profile, &[missing(u64::MAX)]).reason,
            Reason::CompactArtifact
        );
    }
}
