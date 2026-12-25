//! Cache summaries and custody answers, shared by the center and the nodes.
//!
//! A node reports 64-bit keys, the first eight bytes of a hash: the Bao root of every
//! pack it holds completely, and the BLAKE3 of every other cached file. Both sides must
//! build and read the filter alike, so there is one implementation.

use std::fmt;

use xorf::{BinaryFuse8, Descriptor, Filter};

use crate::edge_v2::MAX_BASELINE_FILTER_BYTES;

/// Most keys the format allows.
pub const MAX_BASELINE_KEYS: usize = 1 << 19;
/// Most keys the center accepts from one node. A node with more reports those it used
/// last. Whole packs count as one key.
pub const MAX_REPORTED_KEYS: usize = 32_768;

const MAGIC: [u8; 4] = *b"PMF8";
const WIRE_VERSION: u8 = 1;
const HEADER_LEN: usize = 28;
const MAX_SEGMENT_LENGTH: u32 = 1 << 18;

/// First eight bytes of a hash, little endian, as in `edge_v2::module_key64`.
pub fn digest_key(module_key: &[u8; 32]) -> u64 {
    let [a, b, c, d, e, f, g, h, ..] = *module_key;
    u64::from_le_bytes([a, b, c, d, e, f, g, h])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestError {
    TooLarge,
    Malformed(&'static str),
    /// One delta both adds and evicts the same key.
    ContradictoryDelta,
    BuildFailed,
}

impl fmt::Display for DigestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("cache digest exceeds its size limit"),
            Self::Malformed(why) => write!(f, "malformed cache digest: {why}"),
            Self::ContradictoryDelta => f.write_str("delta adds and evicts the same key"),
            Self::BuildFailed => f.write_str("binary fuse construction failed"),
        }
    }
}

impl std::error::Error for DigestError {}

/// Immutable membership filter with a false-positive rate near 1/256.
#[derive(Clone, Debug)]
pub struct BaselineFilter {
    key_count: u32,
    /// `None` represents the empty set, which must not produce false positives.
    filter: Option<BinaryFuse8>,
}

impl BaselineFilter {
    pub fn build(keys: &[u64]) -> Result<Self, DigestError> {
        let mut keys = keys.to_vec();
        // xorf requires distinct keys.
        keys.sort_unstable();
        keys.dedup();
        if keys.len() > MAX_BASELINE_KEYS {
            return Err(DigestError::TooLarge);
        }
        let key_count = u32::try_from(keys.len()).map_err(|_| DigestError::TooLarge)?;
        let filter = if keys.is_empty() {
            None
        } else {
            Some(BinaryFuse8::try_from(&keys).map_err(|_| DigestError::BuildFailed)?)
        };
        Ok(Self { key_count, filter })
    }

    pub fn key_count(&self) -> u32 {
        self.key_count
    }

    /// Heap memory held by the filter.
    pub fn heap_bytes(&self) -> usize {
        self.filter.as_ref().map_or(0, |f| f.fingerprints.len())
    }

    pub fn contains(&self, key: u64) -> bool {
        self.filter.as_ref().is_some_and(|f| f.contains(&key))
    }

    /// Little-endian layout: magic, version, 3 zero bytes, key count (u32), seed (u64),
    /// segment length (u32), segment count length (u32), fingerprints.
    pub fn encode(&self) -> Vec<u8> {
        let (seed, segment, count, fingerprints): (u64, u32, u32, &[u8]) = match &self.filter {
            Some(f) => (
                f.descriptor.seed,
                f.descriptor.segment_length,
                f.descriptor.segment_count_length,
                &f.fingerprints,
            ),
            None => (0, 0, 0, &[]),
        };
        let mut out = Vec::with_capacity(HEADER_LEN + fingerprints.len());
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&[WIRE_VERSION, 0, 0, 0]);
        out.extend_from_slice(&self.key_count.to_le_bytes());
        out.extend_from_slice(&seed.to_le_bytes());
        out.extend_from_slice(&segment.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(fingerprints);
        out
    }

    /// Accepts only shapes for which every xorf probe is in bounds.
    pub fn decode(wire: &[u8]) -> Result<Self, DigestError> {
        if wire.len() > MAX_BASELINE_FILTER_BYTES {
            return Err(DigestError::TooLarge);
        }
        let Some((header, fingerprints)) = wire.split_first_chunk::<HEADER_LEN>() else {
            return Err(DigestError::Malformed("truncated header"));
        };
        let u32_at =
            |i: usize| u32::from_le_bytes([header[i], header[i + 1], header[i + 2], header[i + 3]]);
        if header[..4] != MAGIC || header[4..8] != [WIRE_VERSION, 0, 0, 0] {
            return Err(DigestError::Malformed("unknown magic or version"));
        }
        let key_count = u32_at(8);
        let seed = u64::from(u32_at(12)) | (u64::from(u32_at(16)) << 32);
        let (segment, count) = (u32_at(20), u32_at(24));
        if key_count as usize > MAX_BASELINE_KEYS {
            return Err(DigestError::TooLarge);
        }
        if key_count == 0 {
            if seed != 0 || segment != 0 || count != 0 || !fingerprints.is_empty() {
                return Err(DigestError::Malformed("empty filter carries data"));
            }
            return Ok(Self {
                key_count,
                filter: None,
            });
        }
        if !segment.is_power_of_two()
            || segment > MAX_SEGMENT_LENGTH
            || u64::from(segment) > 8 * u64::from(key_count)
        {
            return Err(DigestError::Malformed("segment length"));
        }
        if count < segment || count % segment != 0 {
            return Err(DigestError::Malformed("segment count"));
        }
        // h0 < count, h1 < count + segment, h2 < count + 2 * segment.
        let expected = u64::from(count) + 2 * u64::from(segment);
        let len = fingerprints.len() as u64;
        if len != expected {
            return Err(DigestError::Malformed("fingerprint length"));
        }
        // A filter cannot store more keys than slots, and an honest one is not much larger.
        let keys = u64::from(key_count);
        if len < keys || len > 2 * keys + 4 * u64::from(segment) {
            return Err(DigestError::Malformed("key count does not match size"));
        }
        Ok(Self {
            key_count,
            filter: Some(BinaryFuse8 {
                descriptor: Descriptor {
                    seed,
                    segment_length: segment,
                    segment_length_mask: segment - 1,
                    segment_count_length: count,
                },
                fingerprints: fingerprints.into(),
            }),
        })
    }
}

/// `BLAKE3(nonce || slice)`; a node returns its hex form.
pub fn custody_digest(nonce: &[u8; 32], slice: &[u8]) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(nonce);
    hasher.update(slice);
    hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edge_v2::module_key64;

    fn mix64(value: u64) -> u64 {
        let mut z = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn keys(range: std::ops::Range<u64>) -> Vec<u64> {
        range.map(mix64).collect()
    }

    #[test]
    fn roundtrip_has_no_false_negatives_at_many_sizes() {
        for n in [0, 1, 2, 3, 4, 5, 10, 63, 64, 65, 100, 1_000, 4_097, 50_000] {
            let set = keys(0..n);
            let built = BaselineFilter::build(&set).unwrap();
            let decoded = BaselineFilter::decode(&built.encode()).unwrap();
            assert_eq!(u64::from(decoded.key_count()), n);
            assert!(set.iter().all(|&k| decoded.contains(k)), "size {n}");
        }
        assert!(!keys(0..10_000)
            .iter()
            .any(|&k| BaselineFilter::build(&[]).unwrap().contains(k)));
    }

    #[test]
    fn false_positive_rate_is_near_one_in_256() {
        let filter = BaselineFilter::build(&keys(0..50_000)).unwrap();
        let hits = keys(1_000_000..1_200_000)
            .iter()
            .filter(|&&k| filter.contains(k))
            .count();
        assert!((400..1_300).contains(&hits), "{hits} of 200000");
    }

    #[test]
    fn duplicate_keys_are_accepted_and_counted_once() {
        let filter = BaselineFilter::build(&[7, 7, 9, 7]).unwrap();
        assert_eq!(filter.key_count(), 2);
        assert!(filter.contains(7) && filter.contains(9));
    }

    /// Any header or length corruption is rejected, or yields a filter that can be probed
    /// without going out of bounds.
    #[test]
    fn corrupted_wire_never_panics() {
        let good = BaselineFilter::build(&keys(0..500)).unwrap().encode();
        for len in 0..good.len() {
            assert!(BaselineFilter::decode(&good[..len]).is_err());
        }
        let probe = |wire: &[u8]| {
            if let Ok(f) = BaselineFilter::decode(wire) {
                for k in keys(0..2_000) {
                    f.contains(k);
                }
                f.contains(0);
                f.contains(u64::MAX);
            }
        };
        for at in 0..HEADER_LEN {
            for value in 0..=255 {
                let mut bad = good.clone();
                bad[at] = value;
                probe(&bad);
            }
        }
        let mut state = 1;
        for _ in 0..20_000 {
            let mut bad = good.clone();
            for _ in 0..3 {
                state = mix64(state);
                bad[8 + (state % 20) as usize] = (state >> 32) as u8;
            }
            probe(&bad);
        }
    }

    #[test]
    fn zero_segment_count_is_rejected() {
        let mut wire = Vec::from(MAGIC);
        wire.extend_from_slice(&[WIRE_VERSION, 0, 0, 0]);
        wire.extend_from_slice(&8u32.to_le_bytes());
        wire.extend_from_slice(&1u64.to_le_bytes());
        wire.extend_from_slice(&4u32.to_le_bytes());
        wire.extend_from_slice(&0u32.to_le_bytes());
        wire.extend_from_slice(&[0; 8]);
        assert_eq!(
            BaselineFilter::decode(&wire).unwrap_err(),
            DigestError::Malformed("segment count")
        );
    }

    #[test]
    fn keys_and_limits_match_the_edge_protocol() {
        let hash = blake3::hash(b"module");
        assert_eq!(
            Some(digest_key(hash.as_bytes())),
            module_key64(hash.to_hex().as_str())
        );
        let full = BaselineFilter::build(&keys(0..MAX_BASELINE_KEYS as u64)).unwrap();
        assert!(full.encode().len() <= MAX_BASELINE_FILTER_BYTES);
        assert!(BaselineFilter::decode(&full.encode()).is_ok());
        // What a node may report costs the center little more than a byte per key.
        let node = BaselineFilter::build(&keys(0..MAX_REPORTED_KEYS as u64)).unwrap();
        assert!(node.encode().len() <= 48 * 1024, "{}", node.encode().len());
    }

    #[test]
    fn oversized_filters_are_refused() {
        let too_many: Vec<u64> = (0..=MAX_BASELINE_KEYS as u64).collect();
        assert_eq!(
            BaselineFilter::build(&too_many).unwrap_err(),
            DigestError::TooLarge
        );
        assert_eq!(
            BaselineFilter::decode(&vec![0; MAX_BASELINE_FILTER_BYTES + 1]).unwrap_err(),
            DigestError::TooLarge
        );
    }

    #[test]
    fn custody_digest_is_plain_blake3_of_nonce_then_slice() {
        let mut joined = vec![3u8; 32];
        joined.extend_from_slice(b"slice");
        assert_eq!(custody_digest(&[3; 32], b"slice"), blake3::hash(&joined));
    }
}
