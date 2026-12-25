//! Bounded inspection of a `KPRF\x01` certificate before it reaches the kernel.
//!
//! The layout was read from `crates/flk-frontend/src/parse/kproof.rs` of the
//! kernel repository (commit `a5319442a615b27bc0c1211c75fa30c7fccb370d`): a 5 byte
//! magic followed by the entry count of the name table as a LEB128 `u64`. Module
//! name, extras and constants come after the full name, level and expression
//! tables, so they are out of reach for a header check. Passing this check says
//! nothing about validity; only the kernel decides that. The whole file is read by
//! [`dag`].
use crate::pm_v1::ProtocolError;

pub mod dag;

/// Module name Lean gives to source read with `--stdin`. It becomes part of private names,
/// so the edge and the centre must compile the same way.
pub const SUBMISSION_MODULE: &str = "_stdin";

pub const KPROOF_MAGIC: &[u8; 5] = b"KPRF\x01";
/// Limits of the kernel's own parser.
pub const MAX_KPROOF_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_KPROOF_NAMES: u64 = 2_000_000;
/// How many leading bytes [`inspect_kproof_header`] may need.
pub const KPROOF_HEADER_BYTES: usize = KPROOF_MAGIC.len() + MAX_VARINT_BYTES;

const MAX_VARINT_BYTES: usize = 10;
/// Tag, parent index and payload take at least one byte each.
const MIN_NAME_BYTES: u64 = 3;
/// Counts of levels, expressions, extras and constants, plus the module index.
const MIN_TRAILER_BYTES: u64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KproofHeader {
    pub version: u8,
    /// Entries of the name table, including the anonymous root.
    pub name_count: u64,
    pub total_bytes: u64,
}

/// Check the leading bytes of a certificate of `total_bytes` bytes. `head` may be
/// the whole file or any prefix of at least [`KPROOF_HEADER_BYTES`] bytes.
pub fn inspect_kproof_header(
    head: &[u8],
    total_bytes: u64,
    max_bytes: u64,
) -> Result<KproofHeader, ProtocolError> {
    if total_bytes > max_bytes.min(MAX_KPROOF_BYTES) {
        return Err(ProtocolError::new("kproof exceeds the size limit"));
    }
    if head.len() as u64 > total_bytes {
        return Err(ProtocolError::new("kproof size does not match its content"));
    }
    let Some(rest) = head.strip_prefix(KPROOF_MAGIC) else {
        return Err(ProtocolError::new("kproof has an unknown magic"));
    };
    let (name_count, used) =
        read_varint(rest).ok_or_else(|| ProtocolError::new("kproof has an invalid name count"))?;
    if !(1..=MAX_KPROOF_NAMES).contains(&name_count) {
        return Err(ProtocolError::new("kproof name count is out of range"));
    }
    // Bounded by MAX_KPROOF_NAMES, so this cannot overflow.
    let least =
        (KPROOF_MAGIC.len() + used) as u64 + (name_count - 1) * MIN_NAME_BYTES + MIN_TRAILER_BYTES;
    if total_bytes < least {
        return Err(ProtocolError::new("kproof is truncated"));
    }
    Ok(KproofHeader {
        version: KPROOF_MAGIC[4],
        name_count,
        total_bytes,
    })
}

/// Same acceptance as the kernel's reader: at most ten bytes, no `u64` overflow.
fn read_varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for (index, byte) in bytes.iter().take(MAX_VARINT_BYTES).enumerate() {
        let low = u64::from(byte & 0x7f);
        if index == MAX_VARINT_BYTES - 1 && low > 1 {
            return None;
        }
        value |= low << (7 * index);
        if byte & 0x80 == 0 {
            return Some((value, index + 1));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inspect(bytes: &[u8]) -> Result<KproofHeader, ProtocolError> {
        inspect_kproof_header(bytes, bytes.len() as u64, MAX_KPROOF_BYTES)
    }

    fn with_count(count: &[u8], padding: usize) -> Vec<u8> {
        let mut out = KPROOF_MAGIC.to_vec();
        out.extend_from_slice(count);
        out.resize(out.len() + padding, 0);
        out
    }

    #[test]
    fn accepts_the_smallest_plausible_file() {
        let header = inspect(&with_count(&[1], 5)).unwrap();
        assert_eq!((header.version, header.name_count), (1, 1));
        assert!(inspect(&with_count(&[1], 4)).is_err());
        // 300 names need 299 * 3 more bytes.
        assert_eq!(
            inspect(&with_count(&[0xac, 0x02], 902)).unwrap().name_count,
            300
        );
        assert!(inspect(&with_count(&[0xac, 0x02], 901)).is_err());
    }

    #[test]
    fn rejects_wrong_magic_and_every_truncation() {
        for bad in [
            &b""[..],
            b"KPRF",
            b"KPRF\x01",
            b"KPRF\x02\x01\0\0\0\0\0",
            b"kprf\x01\x01\0\0\0\0\0",
        ] {
            assert!(inspect(bad).is_err(), "{bad:?}");
        }
        let whole = with_count(&[0x80, 0x80, 0x01], 49_200);
        for len in 0..64 {
            assert!(inspect(&whole[..len]).is_err(), "{len}");
        }
    }

    #[test]
    fn rejects_hostile_counts() {
        assert!(inspect(&with_count(&[0], 64)).is_err());
        assert!(inspect(&with_count(&[0xff; 9], 0)).is_err());
        assert!(inspect(&with_count(&[0xff; 10], 64)).is_err());
        let mut max = [0xff; 10];
        max[9] = 1;
        assert_eq!(read_varint(&max), Some((u64::MAX, 10)));
        assert!(inspect(&with_count(&max, 64)).is_err());
        max[9] = 2;
        assert_eq!(read_varint(&max), None);
    }

    #[test]
    fn size_limits_use_the_declared_size() {
        let head = with_count(&[1], 5);
        assert!(inspect_kproof_header(&head, 1 << 20, 1 << 20).is_ok());
        assert!(inspect_kproof_header(&head, (1 << 20) + 1, 1 << 20).is_err());
        assert!(inspect_kproof_header(&head, MAX_KPROOF_BYTES + 1, u64::MAX).is_err());
        assert!(inspect_kproof_header(&head, head.len() as u64 - 1, u64::MAX).is_err());
    }
}
