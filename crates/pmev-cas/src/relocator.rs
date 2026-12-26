//! Bounded relocation of Lean `.olean` groups and deterministic address slots.
//!
//! Checked against Lean v4.36.0 (`src/library/module.cpp`, `src/runtime/compact.cpp`,
//! `src/include/lean/lean.h`).
//!
//! A file is an 88-byte header, one root pointer, then tightly packed 8-byte aligned objects.
//! Every pointer equals `base_addr + file offset`, header included. The parts of one module
//! (`.olean`, `.olean.server`, `.olean.private`, and likewise `.ir.sig`, `.ir`) come from one
//! compactor: each later part starts at the next 64 KiB boundary after the previous one and may
//! point into any earlier part. A group therefore moves as a unit, by a single delta.
//!
//! The compactor emits children before parents, so a valid pointer always targets the start of
//! an object that was already scanned. Enforcing this bounds the walk and rules out cycles,
//! forward references, interior pointers and overlapping objects.

use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

pub const HEADER_LEN: usize = 88;
/// Alignment of `base_addr`: the Windows mapping granularity, used by Lean on every platform.
pub const REGION_ALIGN: u64 = 1 << 16;
/// Upper bound for one file. The largest file in the Lean 4.36.0 toolchain is far below this.
pub const MAX_PART_BYTES: usize = 1 << 31;
pub const MAX_PARTS: usize = 3;

/// Address pool `[64 GiB, 448 GiB)` from the blueprint.
pub const POOL_START: u64 = 0x10_0000_0000;
pub const POOL_END: u64 = 0x70_0000_0000;
/// Never allocated. With 39-bit addresses arm64 loads PIE executables at
/// `2 * 2^39 / 3 = 0x55_5555_5554` plus up to 64 GiB of randomization, followed by the heap.
pub const POOL_HOLE_START: u64 = 0x55_0000_0000;
pub const POOL_HOLE_END: u64 = 0x66_0000_0000;

const MARKER: &[u8; 5] = b"olean";
const FORMAT_VERSION: u8 = 2;
const FLAG_GMP: u8 = 1;
const FIRST_OBJECT: usize = HEADER_LEN + 8;
/// Longest module name, in components, that [`module_imports`] reads.
const MAX_NAME_PARTS: usize = 64;
/// Lean user space ends here on every supported platform; keeps all address sums in range.
const ADDRESS_LIMIT: u64 = 1 << 47;

const TAG_MAX_CTOR: u8 = 243;
const TAG_PROMISE: u8 = 244;
const TAG_CLOSURE: u8 = 245;
const TAG_ARRAY: u8 = 246;
const TAG_SCALAR_ARRAY: u8 = 248;
const TAG_STRING: u8 = 249;
const TAG_MPZ: u8 = 250;
const TAG_THUNK: u8 = 251;
const TAG_TASK: u8 = 252;
const TAG_REF: u8 = 253;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OleanError {
    #[error("expected 1 to {MAX_PARTS} parts, got {0}")]
    PartCount(usize),
    #[error("part {0}: larger than {MAX_PART_BYTES} bytes")]
    PartTooLarge(usize),
    #[error("part {part}: truncated")]
    Truncated { part: usize },
    #[error("part {part}: missing olean marker")]
    BadMarker { part: usize },
    /// Includes version 3 snapshots, which carry closures and code pointers.
    #[error("part {part}: unsupported olean version {version}")]
    UnsupportedVersion { part: usize, version: u8 },
    #[error("part {part}: unsupported olean flags {flags:#x}")]
    UnsupportedFlags { part: usize, flags: u8 },
    #[error("part {part}: toolchain differs from the first part")]
    MixedToolchain { part: usize },
    /// The base is unaligned, out of range, or does not follow the previous part.
    #[error("part {part}: invalid base {base:#x}")]
    BadBase { part: usize, base: u64 },
    #[error("part {part}: object at {offset:#x}: {reason}")]
    BadObject {
        part: usize,
        offset: usize,
        reason: &'static str,
    },
    #[error("part {part}: invalid pointer {value:#x} at {offset:#x}")]
    BadPointer {
        part: usize,
        offset: usize,
        value: u64,
    },
    #[error("root object is not Lean.ModuleData")]
    NotModuleData,
    /// A `module` without its `.olean.server` or `.olean.private` part, or the reverse.
    #[error("isModule is {is_module} but {parts} part(s) are present; a module needs .olean, .olean.server and .olean.private")]
    IncompleteModule { is_module: bool, parts: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub flags: u8,
    /// NUL padded, as stored.
    pub lean_version: [u8; 33],
    /// NUL padded, as stored.
    pub githash: [u8; 40],
    pub base_addr: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupInfo {
    /// `base_addr` of the first part.
    pub base: u64,
    /// Bytes from `base` to the end of the last part, rounded up to [`REGION_ALIGN`].
    pub span: u64,
    pub objects: u64,
    /// Pointers that depend on the base, root pointers included.
    pub pointers: u64,
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    let raw = bytes.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(raw.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let raw = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(raw.try_into().ok()?))
}

fn align_up(value: u64) -> Option<u64> {
    Some(value.checked_add(REGION_ALIGN - 1)? & !(REGION_ALIGN - 1))
}

/// Parses and checks one header. `part` is only used in errors.
pub fn parse_header(bytes: &[u8], part: usize) -> Result<Header, OleanError> {
    if bytes.len() < 5 || &bytes[..5] != MARKER {
        return Err(OleanError::BadMarker { part });
    }
    if bytes.len() < HEADER_LEN {
        return Err(OleanError::Truncated { part });
    }
    let version = bytes[5];
    if version != FORMAT_VERSION {
        return Err(OleanError::UnsupportedVersion { part, version });
    }
    let flags = bytes[6];
    if flags & !FLAG_GMP != 0 {
        return Err(OleanError::UnsupportedFlags { part, flags });
    }
    let mut lean_version = [0; 33];
    lean_version.copy_from_slice(&bytes[7..40]);
    let mut githash = [0; 40];
    githash.copy_from_slice(&bytes[40..80]);
    let base_addr = u64_at(bytes, 80).ok_or(OleanError::Truncated { part })?;
    if !base_addr.is_multiple_of(REGION_ALIGN) || base_addr >= ADDRESS_LIMIT {
        return Err(OleanError::BadBase {
            part,
            base: base_addr,
        });
    }
    Ok(Header {
        flags,
        lean_version,
        githash,
        base_addr,
    })
}

/// Object starts already scanned in one part, one bit per 8-byte word.
struct Part {
    base: u64,
    len: u64,
    starts: Vec<u64>,
}

impl Part {
    fn mark(&mut self, offset: usize) {
        self.starts[offset / 512] |= 1 << (offset / 8 % 64);
    }

    fn is_start(&self, offset: u64) -> bool {
        offset.is_multiple_of(8)
            && usize::try_from(offset / 512)
                .ok()
                .and_then(|word| self.starts.get(word))
                .is_some_and(|bits| bits >> (offset / 8 % 64) & 1 == 1)
    }
}

struct Scan<'a, F> {
    parts: Vec<Part>,
    index: usize,
    bytes: &'a [u8],
    objects: u64,
    pointers: u64,
    on_pointer: F,
}

impl<F: FnMut(usize, usize, u64)> Scan<'_, F> {
    fn bad(&self, offset: usize, reason: &'static str) -> OleanError {
        OleanError::BadObject {
            part: self.index,
            offset,
            reason,
        }
    }

    /// Checks the object reference stored at `at` and reports it unless it is a boxed scalar.
    fn reference(&mut self, at: usize) -> Result<(), OleanError> {
        let part = self.index;
        let value = u64_at(self.bytes, at).ok_or(OleanError::Truncated { part })?;
        if value & 1 == 1 {
            return Ok(());
        }
        let valid = self
            .parts
            .iter()
            .rev()
            .find(|p| value >= p.base && value - p.base < p.len)
            .is_some_and(|p| p.is_start(value - p.base));
        if !valid {
            return Err(OleanError::BadPointer {
                part,
                offset: at,
                value,
            });
        }
        self.pointers += 1;
        (self.on_pointer)(part, at, value);
        Ok(())
    }

    fn null(&self, start: usize, at: usize) -> Result<(), OleanError> {
        match u64_at(self.bytes, at) {
            Some(0) => Ok(()),
            _ => Err(self.bad(start, "field must be null")),
        }
    }

    /// Checks one object and returns its unpadded size.
    fn object(&mut self, start: usize) -> Result<usize, OleanError> {
        let bytes = self.bytes;
        let header = u64_at(bytes, start).ok_or_else(|| self.bad(start, "truncated header"))?;
        let rc = header as u32;
        let small_size = usize::from((header >> 32) as u16);
        let other = (header >> 48) as u8;
        let tag = (header >> 56) as u8;
        if rc != 0 {
            return Err(self.bad(start, "reference count must be zero"));
        }
        let room = bytes.len() - start;
        let fits = |size: usize| {
            if size <= room {
                Ok(size)
            } else {
                Err(OleanError::BadObject {
                    part: self.index,
                    offset: start,
                    reason: "object exceeds file",
                })
            }
        };
        // Arrays and strings store their element count twice and `m_cs_sz = 1`.
        let big = |prefix: usize, width: usize| -> Result<(usize, usize), OleanError> {
            fits(prefix)?;
            let count = u64_at(bytes, start + 8);
            if small_size != 1 || count != u64_at(bytes, start + 16) {
                return Err(self.bad(start, "invalid size fields"));
            }
            let count = count.and_then(|n| usize::try_from(n).ok());
            let size = count.and_then(|n| n.checked_mul(width)?.checked_add(prefix));
            match (count, size) {
                (Some(count), Some(size)) => Ok((count, fits(size)?)),
                _ => Err(self.bad(start, "size overflow")),
            }
        };
        let fixed = |size: usize| {
            if small_size == size && other == 0 {
                fits(size)
            } else {
                Err(self.bad(start, "invalid fixed-size header"))
            }
        };
        match tag {
            0..=TAG_MAX_CTOR => {
                let fields = usize::from(other);
                if !small_size.is_multiple_of(8) || small_size < 8 + 8 * fields {
                    return Err(self.bad(start, "invalid constructor size"));
                }
                let size = fits(small_size)?;
                for i in 0..fields {
                    self.reference(start + 8 + 8 * i)?;
                }
                Ok(size)
            }
            TAG_ARRAY => {
                let (count, size) = big(24, 8)?;
                if other != 0 {
                    return Err(self.bad(start, "invalid array header"));
                }
                for i in 0..count {
                    self.reference(start + 24 + 8 * i)?;
                }
                Ok(size)
            }
            TAG_SCALAR_ARRAY => {
                if !matches!(other, 1 | 2 | 4 | 8) {
                    return Err(self.bad(start, "invalid scalar element size"));
                }
                Ok(big(24, usize::from(other))?.1)
            }
            TAG_STRING => {
                let (count, size) = big(32, 1)?;
                let text = &bytes[start + 32..start + size];
                if other != 0 || count == 0 || text[count - 1] != 0 {
                    return Err(self.bad(start, "string is not NUL terminated"));
                }
                let chars = std::str::from_utf8(&text[..count - 1])
                    .map_err(|_| self.bad(start, "string is not UTF-8"))?
                    .chars()
                    .count();
                if u64_at(bytes, start + 24) != u64::try_from(chars).ok() {
                    return Err(self.bad(start, "wrong string length"));
                }
                Ok(size)
            }
            TAG_MPZ => self.mpz(start, small_size, other),
            TAG_THUNK | TAG_TASK => {
                let size = fixed(24)?;
                self.null(start, start + 16)?;
                self.reference(start + 8)?;
                Ok(size)
            }
            TAG_REF | TAG_PROMISE => {
                let size = fixed(16)?;
                self.reference(start + 8)?;
                Ok(size)
            }
            TAG_CLOSURE => Err(self.bad(start, "closures are not allowed")),
            _ => Err(self.bad(start, "unknown tag")),
        }
    }

    fn mpz(&mut self, start: usize, small_size: usize, other: u8) -> Result<usize, OleanError> {
        let bytes = self.bytes;
        let (pointer_at, prefix, width, digits) = if bytes[6] & FLAG_GMP != 0 {
            // `__mpz_struct`: alloc, signed size, limb pointer.
            let alloc = u32_at(bytes, start + 8);
            let size = u32_at(bytes, start + 12).map(|n| (n as i32).unsigned_abs());
            if alloc != size {
                return Err(self.bad(start, "invalid GMP size fields"));
            }
            (16, 24, 8, size.map(u64::from))
        } else {
            if u64_at(bytes, start + 8).is_none_or(|sign| sign > 1) {
                return Err(self.bad(start, "invalid sign field"));
            }
            (24, 32, 4, u64_at(bytes, start + 16))
        };
        let size = digits
            .and_then(|n| usize::try_from(n).ok())
            .and_then(|n| n.checked_mul(width)?.checked_add(prefix))
            .filter(|size| *size <= bytes.len() - start)
            .ok_or_else(|| self.bad(start, "object exceeds file"))?;
        // `m_cs_sz` is 16 bits wide and silently truncated by the writer.
        if small_size != size & 0xffff || other != 0 {
            return Err(self.bad(start, "invalid mpz header"));
        }
        let at = start + pointer_at;
        let value = u64_at(bytes, at).ok_or_else(|| self.bad(start, "truncated mpz"))?;
        if value != self.parts[self.index].base + (start + prefix) as u64 {
            return Err(OleanError::BadPointer {
                part: self.index,
                offset: at,
                value,
            });
        }
        self.pointers += 1;
        (self.on_pointer)(self.index, at, value);
        Ok(size)
    }
}

/// Walks a whole group, calling `on_pointer(part, file offset, value)` for every pointer.
fn scan<F: FnMut(usize, usize, u64)>(
    group: &[&[u8]],
    on_pointer: F,
) -> Result<GroupInfo, OleanError> {
    if group.is_empty() || group.len() > MAX_PARTS {
        return Err(OleanError::PartCount(group.len()));
    }
    let first = parse_header(group[0], 0)?;
    let mut scan = Scan {
        parts: Vec::with_capacity(group.len()),
        index: 0,
        bytes: &[],
        objects: 0,
        pointers: 0,
        on_pointer,
    };
    let mut next_base = first.base_addr;
    for (index, bytes) in group.iter().copied().enumerate() {
        if bytes.len() > MAX_PART_BYTES {
            return Err(OleanError::PartTooLarge(index));
        }
        let header = parse_header(bytes, index)?;
        if (header.flags, header.lean_version, header.githash)
            != (first.flags, first.lean_version, first.githash)
        {
            return Err(OleanError::MixedToolchain { part: index });
        }
        let base = header.base_addr;
        let end = base.checked_add(bytes.len() as u64).and_then(align_up);
        match end {
            Some(end) if base == next_base && end <= ADDRESS_LIMIT => next_base = end,
            _ => return Err(OleanError::BadBase { part: index, base }),
        }
        if bytes.len() < FIRST_OBJECT || !bytes.len().is_multiple_of(8) {
            return Err(OleanError::Truncated { part: index });
        }
        scan.index = index;
        scan.bytes = bytes;
        scan.parts.push(Part {
            base,
            len: bytes.len() as u64,
            starts: vec![0; bytes.len().div_ceil(512)],
        });
        let mut offset = FIRST_OBJECT;
        while offset < bytes.len() {
            let size = scan.object(offset)?;
            let end = offset + size;
            // The file length is a multiple of 8, so the padding is always in bounds.
            let padded = end.next_multiple_of(8);
            if bytes[end..padded].iter().any(|b| *b != 0) {
                return Err(scan.bad(offset, "nonzero padding"));
            }
            scan.parts[index].mark(offset);
            scan.objects += 1;
            offset = padded;
        }
        // Checked last: the root is the only pointer that precedes its target.
        scan.reference(HEADER_LEN)?;
    }
    Ok(GroupInfo {
        base: first.base_addr,
        span: next_base - first.base_addr,
        objects: scan.objects,
        pointers: scan.pointers,
    })
}

/// Validates every object and pointer of a group without copying it.
pub fn verify_group(parts: &[&[u8]]) -> Result<GroupInfo, OleanError> {
    scan(parts, |_, _, _| {})
}

/// Validates a group and returns copies whose first part is based at `new_base`.
///
/// Only the pointers and the `base_addr` fields change, so relocating back to the original base
/// restores the input byte for byte.
pub fn relocate_group(
    parts: &[&[u8]],
    new_base: u64,
) -> Result<(Vec<Vec<u8>>, GroupInfo), OleanError> {
    let bad_base = OleanError::BadBase {
        part: 0,
        base: new_base,
    };
    if !new_base.is_multiple_of(REGION_ALIGN) || new_base >= ADDRESS_LIMIT {
        return Err(bad_base);
    }
    if let Some(index) = parts.iter().position(|p| p.len() > MAX_PART_BYTES) {
        return Err(OleanError::PartTooLarge(index));
    }
    if parts.is_empty() || parts.len() > MAX_PARTS {
        return Err(OleanError::PartCount(parts.len()));
    }
    let old_base = parse_header(parts[0], 0)?.base_addr;
    // Two's complement delta: every checked pointer lies in `[old_base, old_base + span)`, and
    // the target range is checked below, so the wrapped sums are exact.
    let delta = new_base.wrapping_sub(old_base);
    let mut out: Vec<Vec<u8>> = parts.iter().map(|p| p.to_vec()).collect();
    let mut info = scan(parts, |part, at, value| {
        out[part][at..at + 8].copy_from_slice(&value.wrapping_add(delta).to_le_bytes());
    })?;
    if new_base + info.span > ADDRESS_LIMIT {
        return Err(bad_base);
    }
    for (index, bytes) in out.iter_mut().enumerate() {
        let base = parse_header(parts[index], index)?.base_addr;
        bytes[80..HEADER_LEN].copy_from_slice(&base.wrapping_add(delta).to_le_bytes());
    }
    info.base = new_base;
    Ok((out, info))
}

/// Reads objects of a verified first part, relative to its base.
struct Reader<'a> {
    bytes: &'a [u8],
    base: u64,
}

impl<'a> Reader<'a> {
    /// The object referenced by the word at `at`, up to the end of the file.
    fn follow(&self, at: usize) -> Option<&'a [u8]> {
        let offset = u64_at(self.bytes, at)?.checked_sub(self.base)?;
        self.bytes.get(usize::try_from(offset).ok()?..)
    }

    fn offset(&self, object: &[u8]) -> usize {
        self.bytes.len() - object.len()
    }

    /// Root object, checked to have the shape of `ModuleData`: five object fields and a `Bool`.
    fn module_data(&self) -> Option<&'a [u8]> {
        self.follow(HEADER_LEN)
            .filter(|root| root.len() >= 56 && root[..8] == [0, 0, 0, 0, 56, 0, 5, 0])
    }

    /// Dotted form of the `Name` referenced by the word at `at`.
    fn name(&self, mut at: usize) -> Option<String> {
        let mut parts = Vec::new();
        while u64_at(self.bytes, at)? != 1 {
            let name = self.follow(at)?;
            at = self.offset(name) + 8;
            match name.get(..8)? {
                [0, 0, 0, 0, 32, 0, 2, 1] => {
                    let text = self.follow(at + 8)?;
                    let len = usize::try_from(u64_at(text, 8)?.checked_sub(1)?).ok()?;
                    let text = text.get(32..len.checked_add(32)?)?;
                    parts.push(std::str::from_utf8(text).ok()?.to_owned());
                }
                [0, 0, 0, 0, 32, 0, 2, 2] => {
                    let number = u64_at(self.bytes, at + 8).filter(|n| n & 1 == 1)?;
                    parts.push((number >> 1).to_string());
                }
                _ => return None,
            }
            if parts.len() > MAX_NAME_PARTS {
                return None;
            }
        }
        parts.reverse();
        Some(parts.join("."))
    }
}

/// Checks that an `.olean` group has exactly the parts its `isModule` flag calls for.
///
/// Without `.olean.private`, theorems of a `module` are visible only as axioms: `importModules`
/// refuses the module, but `leanchecker` 4.36.0 accepts it without checking any proof. Packs must
/// therefore never ship or accept a partial group. The group must already be verified.
pub fn check_module_parts(parts: &[&[u8]]) -> Result<bool, OleanError> {
    let bytes = *parts.first().ok_or(OleanError::PartCount(0))?;
    let base = parse_header(bytes, 0)?.base_addr;
    let is_module = match (Reader { bytes, base }).module_data().map(|root| root[48]) {
        Some(0) => false,
        Some(1) => true,
        _ => return Err(OleanError::NotModuleData),
    };
    if parts.len() != if is_module { 3 } else { 1 } {
        return Err(OleanError::IncompleteModule {
            is_module,
            parts: parts.len(),
        });
    }
    Ok(is_module)
}

/// Names of the modules an `.olean` imports directly. The file must already be verified.
pub fn module_imports(olean: &[u8]) -> Result<Vec<String>, OleanError> {
    let base = parse_header(olean, 0)?.base_addr;
    let reader = Reader { bytes: olean, base };
    let imports = || {
        let imports = reader.follow(reader.offset(reader.module_data()?) + 8)?;
        if imports.get(..8)? != [0, 0, 0, 0, 1, 0, 0, TAG_ARRAY] {
            return None;
        }
        let count = usize::try_from(u64_at(imports, 8)?).ok()?;
        let items = imports.get(24..count.checked_mul(8)?.checked_add(24)?)?;
        let first = reader.offset(imports) + 24;
        (0..items.len() / 8)
            .map(|i| {
                // `Import`: a `Name` and three `Bool`s.
                let import = reader.follow(first + 8 * i)?;
                if import.get(..8)? != [0, 0, 0, 0, 24, 0, 1, 0] {
                    return None;
                }
                reader.name(reader.offset(import) + 8)
            })
            .collect()
    };
    imports().ok_or(OleanError::NotModuleData)
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SlotError {
    /// Names are nonempty, printable and at most 1024 bytes.
    #[error("invalid group name {0:?}")]
    BadName(String),
    #[error("duplicate group {0:?}")]
    DuplicateName(String),
    /// The slot is misaligned, outside the pool, or overlaps another one.
    #[error("invalid or overlapping slot for {0:?}")]
    BadSlot(String),
    #[error("group {0:?} does not fit any slot")]
    GroupTooLarge(String),
    #[error("address pool exhausted at {0:?}")]
    PoolExhausted(String),
    /// Line 0 means the table as a whole is not in canonical form.
    #[error("invalid slot table, line {line}")]
    BadTable { line: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slot {
    pub base: u64,
    /// Power of two; `base` is a multiple of it.
    pub size: u64,
}

/// Free blocks by size. Block bases are multiples of their size.
struct Buddy(BTreeMap<u64, BTreeSet<u64>>);

impl Buddy {
    fn new() -> Self {
        let mut free = Self(BTreeMap::new());
        for (mut base, end) in [(POOL_START, POOL_HOLE_START), (POOL_HOLE_END, POOL_END)] {
            while base < end {
                let mut size = 1 << base.trailing_zeros();
                while size > end - base {
                    size /= 2;
                }
                free.insert(base, size);
                base += size;
            }
        }
        free
    }

    fn insert(&mut self, base: u64, size: u64) {
        self.0.entry(size).or_default().insert(base);
    }

    /// Splits the free block `[base, base + size)` around `slot`.
    fn carve(&mut self, mut base: u64, mut size: u64, slot: Slot) {
        if let Some(blocks) = self.0.get_mut(&size) {
            blocks.remove(&base);
        }
        while size > slot.size {
            size /= 2;
            if slot.base >= base + size {
                self.insert(base, size);
                base += size;
            } else {
                self.insert(base + size, size);
            }
        }
    }

    /// Takes exactly `slot`; false if any of it is not free.
    fn take(&mut self, slot: Slot) -> bool {
        let found = self.0.range(slot.size..).find_map(|(size, blocks)| {
            let base = slot.base & !(size - 1);
            blocks.contains(&base).then_some((base, *size))
        });
        if let Some((base, size)) = found {
            self.carve(base, size, slot);
        }
        found.is_some()
    }

    /// Takes the lowest block of the smallest sufficient size.
    fn allocate(&mut self, size: u64) -> Option<Slot> {
        let (block, base) = self
            .0
            .range(size..)
            .find_map(|(block, bases)| Some((*block, *bases.first()?)))?;
        let slot = Slot { base, size };
        self.carve(base, block, slot);
        Some(slot)
    }
}

/// Deterministic map from group name to address slot.
///
/// Persist it with each base pack and pass it to the next [`SlotTable::plan`] call: that is what
/// keeps unchanged modules at their addresses when others are added, removed or grow.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SlotTable(BTreeMap<String, Slot>);

const TABLE_MAGIC: &str = "pmev-slots-v1";

impl SlotTable {
    pub fn get(&self, name: &str) -> Option<Slot> {
        self.0.get(name).copied()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, Slot)> {
        self.0.iter().map(|(name, slot)| (name.as_str(), *slot))
    }

    /// Assigns a slot to every `(name, span)`. The result does not depend on input order.
    ///
    /// A group keeps its previous slot while it fits. New and outgrown groups get
    /// `next_power_of_two(2 * span)` bytes, at least 64 KiB. Absent groups release their slot.
    pub fn plan(
        previous: &SlotTable,
        groups: impl IntoIterator<Item = (String, u64)>,
    ) -> Result<SlotTable, SlotError> {
        Self::plan_with_reserved(previous, &[], groups)
    }

    /// Like [`Self::plan`], while keeping every slot in `reserved` occupied in the address pool.
    ///
    /// Use this when relocating an extension pack alongside already-published base or sibling
    /// packs: reserved slots are blocked in the buddy allocator and are omitted from the returned
    /// table. Rejects overlapping reserved slots, group names that collide with a reserved group,
    /// and any `previous` slot that overlaps a reserved slot.
    pub fn plan_with_reserved(
        previous: &SlotTable,
        reserved: &[&SlotTable],
        groups: impl IntoIterator<Item = (String, u64)>,
    ) -> Result<SlotTable, SlotError> {
        let mut spans = BTreeMap::new();
        for (name, span) in groups {
            check_name(&name)?;
            if spans.insert(name.clone(), span).is_some() {
                return Err(SlotError::DuplicateName(name));
            }
        }
        let mut free = Buddy::new();
        let mut reserved_names = BTreeSet::new();
        for table in reserved {
            for (name, slot) in table.iter() {
                if !reserved_names.insert(name) || spans.contains_key(name) {
                    return Err(SlotError::DuplicateName(name.to_owned()));
                }
                if !free.take(slot) {
                    return Err(SlotError::BadSlot(name.to_owned()));
                }
            }
        }
        let mut slots = BTreeMap::new();
        let mut pending = Vec::new();
        for (name, span) in spans {
            match previous.get(&name) {
                Some(slot) if span <= slot.size => {
                    if !free.take(slot) {
                        return Err(SlotError::BadSlot(name));
                    }
                    slots.insert(name, slot);
                }
                _ => {
                    let size = span
                        .checked_mul(2)
                        .and_then(u64::checked_next_power_of_two)
                        .filter(|size| *size <= POOL_END - POOL_START);
                    match size {
                        Some(size) => pending.push((size.max(REGION_ALIGN), name)),
                        None => return Err(SlotError::GroupTooLarge(name)),
                    }
                }
            }
        }
        // Large blocks first avoids fragmentation; names break ties.
        pending.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        for (size, name) in pending {
            match free.allocate(size) {
                Some(slot) => slots.insert(name, slot),
                None => return Err(SlotError::PoolExhausted(name)),
            };
        }
        Ok(SlotTable(slots))
    }

    /// One `base size name` line per group, in name order.
    pub fn to_text(&self) -> String {
        let mut text = format!("{TABLE_MAGIC}\n");
        for (name, slot) in &self.0 {
            text.push_str(&format!("{:x} {:x} {name}\n", slot.base, slot.size));
        }
        text
    }

    /// Parses [`SlotTable::to_text`] output, rejecting any non-canonical or overlapping table.
    pub fn from_text(text: &str) -> Result<SlotTable, SlotError> {
        let mut slots = BTreeMap::new();
        let mut free = Buddy::new();
        for (index, line) in text.lines().enumerate() {
            let line_error = SlotError::BadTable { line: index + 1 };
            if index == 0 {
                if line != TABLE_MAGIC {
                    return Err(line_error);
                }
                continue;
            }
            let mut fields = line.splitn(3, ' ');
            let mut number = || u64::from_str_radix(fields.next()?, 16).ok();
            let (Some(base), Some(size)) = (number(), number()) else {
                return Err(line_error);
            };
            let name = fields.next().ok_or(line_error)?.to_owned();
            check_name(&name)?;
            let slot = Slot { base, size };
            if !size.is_power_of_two()
                || size < REGION_ALIGN
                || !base.is_multiple_of(size)
                || !free.take(slot)
            {
                return Err(SlotError::BadSlot(name));
            }
            if slots.insert(name.clone(), slot).is_some() {
                return Err(SlotError::DuplicateName(name));
            }
        }
        let table = SlotTable(slots);
        if table.to_text() != text {
            return Err(SlotError::BadTable { line: 0 });
        }
        Ok(table)
    }
}

fn check_name(name: &str) -> Result<(), SlotError> {
    if name.is_empty() || name.len() > 1024 || name.chars().any(char::is_control) {
        return Err(SlotError::BadName(name.chars().take(64).collect()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x1234_5678_0000;

    fn header(base: u64) -> Vec<u8> {
        let mut bytes = b"olean\x02\x01".to_vec();
        bytes.extend_from_slice(b"4.36.0");
        bytes.resize(40, 0);
        bytes.extend_from_slice(&[b'a'; 40]);
        bytes.extend_from_slice(&base.to_le_bytes());
        bytes.extend_from_slice(&1u64.to_le_bytes()); // root: box 0
        bytes
    }

    struct Builder {
        base: u64,
        bytes: Vec<u8>,
    }

    impl Builder {
        fn new(base: u64) -> Self {
            Self {
                base,
                bytes: header(base),
            }
        }

        fn raw(&mut self, size: u16, other: u8, tag: u8, words: &[u64], tail: &[u8]) -> u64 {
            let at = self.base + self.bytes.len() as u64;
            self.bytes.extend_from_slice(&[0; 4]);
            self.bytes.extend_from_slice(&size.to_le_bytes());
            self.bytes.extend_from_slice(&[other, tag]);
            for word in words {
                self.bytes.extend_from_slice(&word.to_le_bytes());
            }
            self.bytes.extend_from_slice(tail);
            self.bytes.resize(self.bytes.len().next_multiple_of(8), 0);
            at
        }

        fn ctor(&mut self, fields: &[u64], scalars: &[u64]) -> u64 {
            let words = [fields, scalars].concat();
            let size = 8 + 8 * words.len() as u16;
            self.raw(size, fields.len() as u8, 0, &words, &[])
        }

        fn array(&mut self, items: &[u64]) -> u64 {
            let n = items.len() as u64;
            self.raw(1, 0, TAG_ARRAY, &[&[n, n], items].concat(), &[])
        }

        fn string(&mut self, text: &str) -> u64 {
            let n = text.len() as u64 + 1;
            let words = [n, n, text.chars().count() as u64];
            self.raw(1, 0, TAG_STRING, &words, &[text.as_bytes(), &[0]].concat())
        }

        fn root(mut self, root: u64) -> Vec<u8> {
            self.bytes[88..96].copy_from_slice(&root.to_le_bytes());
            self.bytes
        }
    }

    /// Every supported object kind.
    fn rich(base: u64) -> Vec<u8> {
        let mut b = Builder::new(base);
        let text = b.string("∀ naïve");
        let digits = b.base + b.bytes.len() as u64 + 24;
        let gmp_size = 2 | u64::from((-2i32) as u32) << 32;
        let mpz = b.raw(40, 0, TAG_MPZ, &[gmp_size, digits, 6, 8], &[]);
        let floats = b.raw(1, 8, TAG_SCALAR_ARRAY, &[2, 2, 4, 6], &[]);
        let raw = b.raw(1, 1, TAG_SCALAR_ARRAY, &[3, 3], &[2, 4, 6]);
        let thunk = b.raw(24, 0, TAG_THUNK, &[text, 0], &[]);
        let task = b.raw(24, 0, TAG_TASK, &[mpz, 0], &[]);
        let cell = b.raw(16, 0, TAG_REF, &[thunk], &[]);
        let promise = b.raw(16, 0, TAG_PROMISE, &[task], &[]);
        let array = b.array(&[text, floats, raw, cell, promise, 7]);
        // The scalar looks exactly like a pointer and must survive unchanged.
        let root = b.ctor(&[array, text], &[text]);
        b.root(root)
    }

    /// `ModuleData` with the given `isModule` flag.
    fn module_data(base: u64, is_module: u64) -> Vec<u8> {
        let mut b = Builder::new(base);
        let empty = b.array(&[]);
        let root = b.ctor(&[empty; 5], &[is_module]);
        b.root(root)
    }

    fn set(bytes: &mut [u8], at: usize, value: u64) {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn relocates_every_kind_and_round_trips() {
        let original = rich(BASE);
        for target in [REGION_ALIGN, POOL_START, 0x7000_0000_0000] {
            let (moved, info) = relocate_group(&[&original], target).unwrap();
            assert_eq!((info.base, info.span), (target, REGION_ALIGN));
            assert_eq!(info.objects, 10);
            // Root, two fields, five array items, four wrappers, one limb pointer.
            assert_eq!(info.pointers, 13);
            // Relocation must equal compaction at the new base, except for the decoy scalar.
            let mut expected = rich(target);
            let decoy = expected.len() - 8;
            expected[decoy..].copy_from_slice(&original[decoy..]);
            assert_eq!(moved[0], expected);
            let (back, _) = relocate_group(&[&moved[0]], BASE).unwrap();
            assert_eq!(back[0], original);
        }
    }

    #[test]
    fn later_parts_point_into_earlier_parts_and_move_together() {
        let mut first = Builder::new(BASE);
        let shared = first.string("shared");
        let first = first.root(shared);
        let mut second = Builder::new(BASE + REGION_ALIGN);
        let pair = second.ctor(&[shared, 1], &[]);
        let second = second.root(pair);
        // A root deduplicated into an earlier part, with no objects of its own.
        let third = Builder::new(BASE + 2 * REGION_ALIGN).root(pair);
        let group: [&[u8]; 3] = [&first, &second, &third];
        let (moved, info) = relocate_group(&group, POOL_START).unwrap();
        assert_eq!(info.span, 3 * REGION_ALIGN);
        assert_eq!(u64_at(&moved[2], 80), Some(POOL_START + 2 * REGION_ALIGN));
        assert_eq!(
            u64_at(&moved[1], 104),
            Some(shared - BASE + POOL_START),
            "cross-part pointer"
        );
        let moved: Vec<&[u8]> = moved.iter().map(Vec::as_slice).collect();
        let (back, _) = relocate_group(&moved, BASE).unwrap();
        assert_eq!(back, group);

        // On its own, or in another order, a later part is invalid.
        assert!(matches!(
            verify_group(&[&second]),
            Err(OleanError::BadPointer { .. })
        ));
        assert!(matches!(
            verify_group(&[&first, &third]),
            Err(OleanError::BadBase { part: 1, .. })
        ));
    }

    #[test]
    fn rejects_bad_headers() {
        let good = rich(BASE);
        let edit = |at: usize, byte: u8| {
            let mut bytes = good.clone();
            bytes[at] = byte;
            verify_group(&[&bytes]).unwrap_err()
        };
        assert_eq!(edit(0, b'x'), OleanError::BadMarker { part: 0 });
        assert_eq!(
            edit(5, 3),
            OleanError::UnsupportedVersion {
                part: 0,
                version: 3
            }
        );
        assert_eq!(
            edit(6, 3),
            OleanError::UnsupportedFlags { part: 0, flags: 3 }
        );
        assert!(matches!(edit(80, 8), OleanError::BadBase { .. }));
        assert!(matches!(edit(87, 0xff), OleanError::BadBase { .. }));
        assert_eq!(verify_group(&[]), Err(OleanError::PartCount(0)));
        assert!(matches!(
            relocate_group(&[&good], POOL_START + 4096),
            Err(OleanError::BadBase { .. })
        ));
        assert!(matches!(
            relocate_group(&[&good], ADDRESS_LIMIT),
            Err(OleanError::BadBase { .. })
        ));
        let mut other = Builder::new(BASE + REGION_ALIGN).root(1);
        other[40] = b'b';
        assert_eq!(
            verify_group(&[&good, &other]),
            Err(OleanError::MixedToolchain { part: 1 })
        );
    }

    #[test]
    fn rejects_bad_pointers() {
        let reject = |value: u64| {
            let mut b = Builder::new(BASE);
            let text = b.string("x");
            assert_eq!(text, BASE + 96);
            let root = b.ctor(&[value], &[]);
            assert!(
                matches!(
                    verify_group(&[&b.root(root)]),
                    Err(OleanError::BadPointer { .. })
                ),
                "{value:#x}"
            );
        };
        reject(0);
        reject(BASE); // header
        reject(BASE + 88); // root slot
        reject(BASE + 104); // inside the string
        reject(BASE + 98); // misaligned
        reject(BASE + 136); // the constructor itself: a cycle
        reject(BASE + 152); // end of file
        reject(BASE - REGION_ALIGN);
        reject(u64::MAX - 1);

        // Forward reference to a real object.
        let mut b = Builder::new(BASE);
        let root = b.ctor(&[BASE + 112], &[]);
        b.string("later");
        assert!(matches!(
            verify_group(&[&b.root(root)]),
            Err(OleanError::BadPointer { .. })
        ));
    }

    #[test]
    fn rejects_bad_objects() {
        let reject = |size: u16, other: u8, tag: u8, words: &[u64], tail: &[u8]| {
            let mut b = Builder::new(BASE);
            let object = b.raw(size, other, tag, words, tail);
            let result = verify_group(&[&b.root(object)]);
            assert!(
                matches!(result, Err(OleanError::BadObject { .. })),
                "tag {tag}: {result:?}"
            );
        };
        for tag in [TAG_CLOSURE, 247, 254, 255] {
            reject(24, 0, tag, &[1, 1], &[]);
        }
        reject(0, 0, 0, &[], &[]); // zero size must not loop
        reject(12, 0, 0, &[1], &[]);
        reject(8, 1, 0, &[1], &[]); // fields exceed the object
        reject(24, 1, 0, &[1], &[]); // exceeds the file
        reject(1, 0, TAG_ARRAY, &[2, 2, 1], &[]);
        reject(1, 0, TAG_ARRAY, &[1, 2, 1], &[]);
        reject(1, 0, TAG_ARRAY, &[1 << 61, 1 << 61], &[]); // count * 8 overflows
        reject(1, 0, TAG_ARRAY, &[u64::MAX, u64::MAX], &[]);
        reject(0, 0, TAG_ARRAY, &[0, 0], &[]);
        reject(1, 0, TAG_ARRAY, &[0], &[]); // truncated size fields
        reject(1, 3, TAG_SCALAR_ARRAY, &[0, 0], &[]);
        reject(1, 0, TAG_SCALAR_ARRAY, &[0, 0], &[]);
        reject(1, 1, TAG_SCALAR_ARRAY, &[1, 1], &[7, 7]); // dirty padding
        reject(1, 0, TAG_STRING, &[0, 0, 0], &[]);
        reject(1, 0, TAG_STRING, &[2, 2, 1], b"ab");
        reject(1, 0, TAG_STRING, &[2, 2, 2], b"a\0"); // wrong character count
        reject(1, 0, TAG_STRING, &[2, 2, 1], b"\xff\0");
        reject(24, 0, TAG_THUNK, &[1, 8], &[]);
        reject(24, 0, TAG_TASK, &[1, 8], &[]);
        reject(24, 0, TAG_REF, &[1, 1], &[]);
        reject(32, 0, TAG_MPZ, &[1, 0, 5], &[]); // alloc != size
        reject(24, 0, TAG_MPZ, &[1 | 1 << 32, 0], &[]); // limbs exceed the file
        reject(24, 0, TAG_MPZ, &[1 << 31 | 1 << 63, 0], &[]);

        let mut b = Builder::new(BASE);
        let object = b.ctor(&[], &[]);
        let mut bytes = b.root(object);
        bytes[96] = 1; // reference count
        assert!(matches!(
            verify_group(&[&bytes]),
            Err(OleanError::BadObject { .. })
        ));
    }

    #[test]
    fn bignum_limb_pointer_must_target_its_own_limbs() {
        for (flags, words, pointer) in [
            (1, vec![1 | 1 << 32, BASE + 120, 9], 112),
            (0, vec![1, 1, BASE + 128, 9], 120),
        ] {
            let mut b = Builder::new(BASE);
            let size = 8 + 8 * words.len() as u16;
            let object = b.raw(size, 0, TAG_MPZ, &words, &[]);
            let mut bytes = b.root(object);
            bytes[6] = flags;
            if flags == 0 {
                // One 32-bit digit: the object is 36 bytes long.
                bytes[100] = 36;
            }
            let (moved, _) = relocate_group(&[&bytes], POOL_START).unwrap();
            let value = u64_at(&bytes, pointer).unwrap();
            assert_eq!(u64_at(&moved[0], pointer), Some(value - BASE + POOL_START));
            set(&mut bytes, pointer, value - 8);
            assert!(matches!(
                verify_group(&[&bytes]),
                Err(OleanError::BadPointer { .. })
            ));
        }
    }

    /// Truncation and corruption at every position: no panic, and whatever is still accepted
    /// round-trips exactly.
    #[test]
    fn corrupted_input_never_panics() {
        let good = rich(BASE);
        for len in 0..good.len() {
            let _ = relocate_group(&[&good[..len]], POOL_START);
        }
        for at in 0..good.len() {
            for byte in [
                0,
                1,
                0x7f,
                0x80,
                0xff,
                good[at] ^ 8,
                good[at].wrapping_add(1),
            ] {
                let mut bytes = good.clone();
                bytes[at] = byte;
                if let Ok((moved, info)) = relocate_group(&[&bytes], POOL_START) {
                    let base = parse_header(&bytes, 0).unwrap().base_addr;
                    assert_eq!(info.base, POOL_START);
                    assert_eq!(relocate_group(&[&moved[0]], base).unwrap().0[0], bytes);
                }
            }
        }
    }

    #[test]
    fn module_flag_must_match_part_count() {
        let legacy = module_data(BASE, 0);
        let module = module_data(BASE, 1);
        let server = Builder::new(BASE + REGION_ALIGN).root(1);
        let private = Builder::new(BASE + 2 * REGION_ALIGN).root(1);
        assert_eq!(check_module_parts(&[&legacy]), Ok(false));
        assert_eq!(check_module_parts(&[&module, &server, &private]), Ok(true));
        for parts in [
            vec![&module[..]],
            vec![&module, &server],
            vec![&legacy, &server, &private],
        ] {
            assert!(matches!(
                check_module_parts(&parts),
                Err(OleanError::IncompleteModule { .. })
            ));
        }
        for bytes in [rich(BASE), header(BASE), module_data(BASE, 2)] {
            assert_eq!(
                check_module_parts(&[&bytes]),
                Err(OleanError::NotModuleData)
            );
        }
    }

    #[test]
    fn reads_imports_and_rejects_malformed_ones() {
        let build = |hidden_number: u64, import_tag: u8| {
            let mut b = Builder::new(BASE);
            let mut name = |prefix: u64, text: &str| {
                let text = b.string(text);
                b.raw(32, 2, 1, &[prefix, text, 9], &[])
            };
            let init = name(1, "Init");
            let mathlib = name(1, "Mathlib");
            let sub = name(mathlib, "Ωx");
            let numbered = b.raw(32, 2, 2, &[sub, hidden_number, 9], &[]);
            let items = [init, numbered].map(|n| b.raw(24, 1, import_tag, &[n, 1], &[]));
            let imports = b.array(&items);
            let empty = b.array(&[]);
            let root = b.ctor(&[imports, empty, empty, empty, empty], &[1]);
            b.root(root)
        };
        let good = build(7 << 1 | 1, 0);
        verify_group(&[&good]).unwrap();
        assert_eq!(module_imports(&good).unwrap(), ["Init", "Mathlib.Ωx.7"]);
        assert_eq!(module_imports(&module_data(BASE, 1)).unwrap(), [""; 0]);
        for bad in [build(8, 0), build(3, 1), rich(BASE), header(BASE)] {
            assert_eq!(module_imports(&bad), Err(OleanError::NotModuleData));
        }
        // Unverified input: a name that is its own prefix must not loop, and nothing may panic.
        let at = good
            .windows(8)
            .position(|w| w == [0, 0, 0, 0, 32, 0, 2, 1])
            .unwrap();
        let mut cyclic = good.clone();
        set(&mut cyclic, at + 8, BASE + at as u64);
        assert_eq!(module_imports(&cyclic), Err(OleanError::NotModuleData));
        for at in (HEADER_LEN..good.len()).step_by(8) {
            for value in [0, 1, BASE, BASE + good.len() as u64 - 8, u64::MAX] {
                let mut bytes = good.clone();
                set(&mut bytes, at, value);
                let _ = module_imports(&bytes);
            }
        }
        for len in 0..good.len() {
            let _ = module_imports(&good[..len]);
        }
    }

    fn groups(spans: &[(&str, u64)]) -> Vec<(String, u64)> {
        spans.iter().map(|(n, s)| (n.to_string(), *s)).collect()
    }

    fn assert_disjoint(table: &SlotTable) {
        let mut slots: Vec<Slot> = table.iter().map(|(_, slot)| slot).collect();
        slots.sort_by_key(|slot| slot.base);
        for slot in &slots {
            let end = slot.base + slot.size;
            assert!(slot.size.is_power_of_two() && slot.base.is_multiple_of(slot.size));
            assert!(slot.base >= POOL_START && end <= POOL_END);
            assert!(end <= POOL_HOLE_START || slot.base >= POOL_HOLE_END);
        }
        for pair in slots.windows(2) {
            assert!(pair[0].base + pair[0].size <= pair[1].base);
        }
    }

    #[test]
    fn plan_is_deterministic_and_stable() {
        let empty = SlotTable::default();
        let mut input = groups(&[("B", 350 << 10), ("A", 350 << 10), ("C", 1), ("D", 5 << 20)]);
        let first = SlotTable::plan(&empty, input.clone()).unwrap();
        input.reverse();
        assert_eq!(SlotTable::plan(&empty, input).unwrap(), first);
        assert_disjoint(&first);
        assert_eq!(first.get("A").unwrap().size, 1 << 20); // blueprint example
        assert_eq!(first.get("C").unwrap().size, REGION_ALIGN);
        assert_eq!(first.get("D").unwrap().size, 16 << 20);
        assert!(first.get("A").unwrap().base < first.get("B").unwrap().base);

        // A grows inside its slot, B outgrows its slot, C is removed, E is new.
        let next = groups(&[
            ("A", 1 << 20),
            ("B", (1 << 20) + 1),
            ("D", 5 << 20),
            ("E", 9),
        ]);
        let second = SlotTable::plan(&first, next).unwrap();
        assert_disjoint(&second);
        assert_eq!(second.get("A"), first.get("A"));
        assert_eq!(second.get("D"), first.get("D"));
        assert_eq!(second.get("B").unwrap().size, 4 << 20);
        assert_eq!(second.get("C"), None);
        assert!(second.get("E").is_some());
    }

    #[test]
    fn plan_with_reserved_avoids_reserved_slots_and_omits_them() {
        let empty = SlotTable::default();
        let base =
            SlotTable::plan(&empty, groups(&[("Init", 3 << 20), ("Mathlib", 1 << 20)])).unwrap();
        let ext1 = SlotTable::plan_with_reserved(
            &empty,
            &[&base],
            groups(&[("Conjectures.A", 350 << 10), ("Conjectures.B", 1 << 20)]),
        )
        .unwrap();
        assert_eq!(ext1.get("Init"), None);
        assert_eq!(ext1.get("Mathlib"), None);
        assert_eq!(ext1.iter().count(), 2);

        // Combined base + ext1 + ext2 must all be pairwise disjoint.
        let ext2 = SlotTable::plan_with_reserved(
            &empty,
            &[&base, &ext1],
            groups(&[("Conjectures.C", 350 << 10)]),
        )
        .unwrap();
        let mut combined = BTreeMap::new();
        for table in [&base, &ext1, &ext2] {
            for (name, slot) in table.iter() {
                assert!(combined.insert(name.to_owned(), slot).is_none());
            }
        }
        assert_disjoint(&SlotTable(combined));

        // Re-planning ext1 with previous keeps unchanged extension addresses stable.
        let ext1_v2 = SlotTable::plan_with_reserved(
            &ext1,
            &[&base],
            groups(&[
                ("Conjectures.A", 350 << 10),
                ("Conjectures.B", 1 << 20),
                ("Conjectures.D", 1),
            ]),
        )
        .unwrap();
        assert_eq!(ext1_v2.get("Conjectures.A"), ext1.get("Conjectures.A"));
        assert_eq!(ext1_v2.get("Conjectures.B"), ext1.get("Conjectures.B"));
    }

    #[test]
    fn plan_with_reserved_rejects_conflicts() {
        let empty = SlotTable::default();
        let base = SlotTable::plan(&empty, groups(&[("Base", 1 << 20)])).unwrap();
        let same_addr = SlotTable::plan(&empty, groups(&[("Other", 1 << 20)])).unwrap();
        assert_eq!(
            base.get("Base"),
            same_addr.get("Other"),
            "identical fresh plans pick the same slot"
        );
        // Overlapping slots across two reserved tables.
        assert_eq!(
            SlotTable::plan_with_reserved(&empty, &[&base, &same_addr], groups(&[("Ext", 1)])),
            Err(SlotError::BadSlot("Other".into()))
        );
        // Duplicate group name across two reserved tables.
        assert_eq!(
            SlotTable::plan_with_reserved(&empty, &[&base, &base], groups(&[("Ext", 1)])),
            Err(SlotError::DuplicateName("Base".into()))
        );
        // Extension group collides with a reserved group name.
        assert_eq!(
            SlotTable::plan_with_reserved(&empty, &[&base], groups(&[("Base", 1)])),
            Err(SlotError::DuplicateName("Base".into()))
        );
        // Previous slot of an extension group overlaps a newly reserved slot.
        assert_eq!(
            SlotTable::plan_with_reserved(&same_addr, &[&base], groups(&[("Other", 1 << 20)])),
            Err(SlotError::BadSlot("Other".into()))
        );
        // Reserved tables exhaust the pool.
        let full_base = SlotTable::plan(
            &empty,
            (0..316)
                .map(|i| (format!("B{i}"), 1 << 29))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert_eq!(
            SlotTable::plan_with_reserved(&empty, &[&full_base], groups(&[("Ext", 1)])),
            Err(SlotError::PoolExhausted("Ext".into()))
        );
    }

    #[test]
    fn plan_reports_limits() {
        let empty = SlotTable::default();
        let plan = |spans: &[(&str, u64)]| SlotTable::plan(&empty, groups(spans));
        for span in [u64::MAX, 1 << 63, POOL_END] {
            assert!(matches!(
                plan(&[("A", span)]),
                Err(SlotError::GroupTooLarge(_))
            ));
        }
        assert_eq!(
            plan(&[("A", 1), ("A", 2)]),
            Err(SlotError::DuplicateName("A".into()))
        );
        assert!(matches!(plan(&[("a\nb", 1)]), Err(SlotError::BadName(_))));
        assert!(matches!(plan(&[("", 1)]), Err(SlotError::BadName(_))));
        // The two windows hold 276 GiB and 40 GiB: 316 slots of 1 GiB and not one more.
        let many: Vec<_> = (0..317).map(|i| (format!("M{i}"), 1 << 29)).collect();
        let full = SlotTable::plan(&empty, many[..316].to_vec()).unwrap();
        assert_disjoint(&full);
        assert!(matches!(
            SlotTable::plan(&empty, many),
            Err(SlotError::PoolExhausted(_))
        ));
    }

    #[test]
    fn table_text_round_trips_and_rejects_tampering() {
        let spans = groups(&[("Mathlib.«a b»", 1), ("Init", 3 << 20)]);
        let table = SlotTable::plan(&SlotTable::default(), spans).unwrap();
        let text = table.to_text();
        assert_eq!(SlotTable::from_text(&text).unwrap(), table);
        let bad = |body: &str| SlotTable::from_text(&format!("{TABLE_MAGIC}\n{body}"));
        assert!(bad("1000000000 10000 A\n").is_ok());
        for body in [
            "1000000000 10000 A\n1000000000 10000 B\n", // overlap
            "1000000000 20000 A\n1000010000 10000 B\n", // nested
            "1000010000 20000 A\n",                     // misaligned
            "1000000000 8000 A\n",                      // below the minimum
            "5500000000 10000 A\n",                     // reserved hole
            "7000000000 10000 A\n",                     // past the pool
            "0 8000000000000000 A\n",
            "1000000000 0 A\n",
            "1000000000 10000\n",
            "+1000000000 10000 A\n",
            "1000010000 10000 B\n1000000000 10000 A\n", // not sorted
            "1000000000 10000 A\n1000010000 10000 A\n",
            "1000000000 10000 A", // no final newline
        ] {
            assert!(bad(body).is_err(), "{body:?}");
        }
        assert!(SlotTable::from_text("").is_err());
    }

    /// The preload hook must reserve exactly the windows this allocator uses.
    #[test]
    fn preload_hook_uses_the_same_pool() {
        let hook = include_str!("../../../preload/aegis_mmap_lock.c");
        for (name, value) in [
            ("POOL_START", POOL_START),
            ("POOL_END", POOL_END),
            ("HOLE_START", POOL_HOLE_START),
            ("HOLE_END", POOL_HOLE_END),
            ("UNIT", REGION_ALIGN),
        ] {
            let line = format!("#define {name} 0x{value:x}ULL");
            assert!(hook.lines().any(|l| l == line), "{line}");
        }
    }
}
