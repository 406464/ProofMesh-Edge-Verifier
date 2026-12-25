//! Memory tiers used for placement and lossless out-of-memory escalation.
//!
//! All sizes are MiB. The numeric value of a tier is what `jobs.min_memory_tier`
//! and the edge protocol carry.
use crate::pm_v1::ProtocolError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
#[repr(u8)]
pub enum MemoryTier {
    T1_16G = 1,
    T2_32G = 2,
    T3_64G = 3,
    T4_128G = 4,
}

impl MemoryTier {
    pub const ALL: [Self; 4] = [Self::T1_16G, Self::T2_32G, Self::T3_64G, Self::T4_128G];

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// The next larger tier, or `None` when escalation is exhausted.
    pub const fn next(self) -> Option<Self> {
        match self {
            Self::T1_16G => Some(Self::T2_32G),
            Self::T2_32G => Some(Self::T3_64G),
            Self::T3_64G => Some(Self::T4_128G),
            Self::T4_128G => None,
        }
    }

    /// Nominal installed memory of the tier.
    pub const fn nominal_ram_mb(self) -> u32 {
        match self {
            Self::T1_16G => 16 * 1024,
            Self::T2_32G => 32 * 1024,
            Self::T3_64G => 64 * 1024,
            Self::T4_128G => 128 * 1024,
        }
    }

    /// Classify a machine by installed memory. Firmware and integrated graphics
    /// reserve part of the nominal size, so 7/8 of it is enough. Machines below
    /// the first tier get `None` and must not claim work.
    pub fn from_total_ram_mb(total_ram_mb: u32) -> Option<Self> {
        Self::ALL
            .into_iter()
            .rev()
            .find(|tier| total_ram_mb >= tier.nominal_ram_mb() / 8 * 7)
    }

    /// Design ceiling of one sandbox. A home machine must additionally respect
    /// [`home_sandbox_cap_mb`], which is lower than this value on a 64 GiB host.
    pub const fn sandbox_ram_mb(self) -> u32 {
        match self {
            Self::T1_16G => 8 * 1024,
            Self::T2_32G => 16 * 1024,
            Self::T3_64G => 40 * 1024,
            Self::T4_128G => 251 * 1024,
        }
    }

    /// Design ceiling of compressed swap for one sandbox.
    pub const fn zram_mb(self) -> u32 {
        match self {
            Self::T1_16G => 0,
            Self::T2_32G => 12 * 1024,
            Self::T3_64G => 32 * 1024,
            Self::T4_128G => 768 * 1024,
        }
    }
}

impl From<MemoryTier> for u8 {
    fn from(tier: MemoryTier) -> Self {
        tier.as_u8()
    }
}

impl TryFrom<u8> for MemoryTier {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::ALL
            .into_iter()
            .find(|tier| tier.as_u8() == value)
            .ok_or_else(|| ProtocolError::new("memory tier must be between 1 and 4"))
    }
}

/// Hard memory ceiling on a volunteer machine:
/// `min(60% of free memory, 50% of installed memory)`.
pub fn home_sandbox_cap_mb(total_ram_mb: u32, free_ram_mb: u32) -> u32 {
    let by_free = u64::from(free_ram_mb) * 60 / 100;
    // The result is at most half of a u32, so the conversion cannot fail.
    u32::try_from(by_free.min(u64::from(total_ram_mb) / 2)).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiers_escalate_one_step_and_stop() {
        let mut tier = MemoryTier::T1_16G;
        let mut seen = vec![tier.as_u8()];
        while let Some(next) = tier.next() {
            assert!(next > tier);
            tier = next;
            seen.push(tier.as_u8());
        }
        assert_eq!(seen, [1, 2, 3, 4]);
    }

    #[test]
    fn wire_form_is_a_bounded_number() {
        assert_eq!(serde_json::to_string(&MemoryTier::T3_64G).unwrap(), "3");
        assert_eq!(
            serde_json::from_str::<MemoryTier>("4").unwrap(),
            MemoryTier::T4_128G
        );
        for bad in ["0", "5", "256", "-1", "\"1\"", "null"] {
            assert!(serde_json::from_str::<MemoryTier>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn classification_tolerates_reserved_memory() {
        assert_eq!(MemoryTier::from_total_ram_mb(14_335), None);
        assert_eq!(
            MemoryTier::from_total_ram_mb(14_336),
            Some(MemoryTier::T1_16G)
        );
        assert_eq!(
            MemoryTier::from_total_ram_mb(28_671),
            Some(MemoryTier::T1_16G)
        );
        assert_eq!(
            MemoryTier::from_total_ram_mb(32_000),
            Some(MemoryTier::T2_32G)
        );
        assert_eq!(
            MemoryTier::from_total_ram_mb(65_000),
            Some(MemoryTier::T3_64G)
        );
        assert_eq!(
            MemoryTier::from_total_ram_mb(u32::MAX),
            Some(MemoryTier::T4_128G)
        );
    }

    #[test]
    fn home_cap_takes_the_smaller_limit_without_overflow() {
        assert_eq!(home_sandbox_cap_mb(16_384, 16_384), 8_192);
        assert_eq!(home_sandbox_cap_mb(16_384, 10_000), 6_000);
        assert_eq!(home_sandbox_cap_mb(65_536, 65_536), 32_768);
        assert_eq!(home_sandbox_cap_mb(u32::MAX, u32::MAX), u32::MAX / 2);
        assert_eq!(home_sandbox_cap_mb(16_384, 0), 0);
    }
}
