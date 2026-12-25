//! Placement, cache custody and escalation. Pure logic: callers supply time and randomness.
#![forbid(unsafe_code)]

pub mod chbl_router;
pub mod custody;
pub mod dag_l2;
pub mod digest;
pub mod escalation;

/// SplitMix64 finalizer: a fixed bijection, used to spread keys. Not a cryptographic hash.
pub(crate) fn mix64(value: u64) -> u64 {
    let mut z = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

pub mod quorum_das;
pub mod stealth_canary;
