//! Blocked streaming columnar transport codec (`KPZ2\x02`) for `KPRF\x01` `.kproof` blobs.
//!
//! Pure wire-layer transform (zero dependency on `zstd`, zero `unsafe`, zero changes to
//! frozen `KProof.lean` / `Replay.lean` / `kproof_meta.rs`). Wrapped inside a single
//! continuous `zstd -1` stream (`BlobEncoding::KproofZ2`), it turns high-entropy interleaved
//! absolute LEB128 `ExprId` references into low-entropy columnar relative deltas (`cur - child`),
//! shrinking production `.kproof` payloads by `-53%..-55%` vs bare `zstd -3` while bounding
//! both encoder and server streaming decoder memory to `O(DEFAULT_BLOCK_EXPRS)` (~0.4-1.8 MiB).

use std::io::{self, Write};

const KPRF_MAGIC: &[u8; 5] = b"KPRF\x01";
pub const KPZ2_MAGIC: &[u8; 5] = b"KPZ2\x02";
/// Expressions per columnar block (~260-400 KiB raw). Bounds server heap even on 64 MiB proofs.
pub const DEFAULT_BLOCK_EXPRS: u64 = 65_536;
/// Hard anti-bomb ceiling on `block_max_exprs` declared by an untrusted sender.
pub const MAX_BLOCK_EXPRS: u64 = 262_144;
/// Hard anti-bomb ceiling on any single framed section or block inside the decompressed stream.
pub const MAX_SECTION_BYTES: usize = 8 * 1024 * 1024;
/// Buffer headroom above `MAX_SECTION_BYTES`: must exceed `ZSTD_DStreamOutSize()` (128 KiB)
/// plus varint framing so a legal `[8 MiB - 128 KiB, 8 MiB]` section fed in 128 KiB chunks
/// never hits a false anti-bomb rejection.
const MAX_STREAM_BUF_BYTES: usize = MAX_SECTION_BYTES + 256 * 1024;

const NAME_STREAMS: usize = 5;
const EXPR_STREAMS: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kpz2Error(&'static str);

impl std::fmt::Display for Kpz2Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Kpz2Error {}

impl From<Kpz2Error> for io::Error {
    fn from(err: Kpz2Error) -> Self {
        io::Error::new(io::ErrorKind::InvalidData, err.0)
    }
}

#[inline]
fn put_var_u64(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            out.push(b | 0x80);
        } else {
            out.push(b);
            return;
        }
    }
}

#[inline]
fn read_var_u64(buf: &[u8], pos: &mut usize) -> Result<u64, Kpz2Error> {
    let mut acc: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        let &b = buf.get(*pos).ok_or(Kpz2Error("unexpected EOF in varint"))?;
        *pos += 1;
        if shift == 63 && b > 1 {
            return Err(Kpz2Error("varint overflow"));
        }
        acc |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok(acc);
        }
        shift += 7;
        if shift > 63 {
            return Err(Kpz2Error("varint too long"));
        }
    }
}

#[inline]
fn take_slice<'a>(buf: &'a [u8], pos: &mut usize, len: u64) -> Result<&'a [u8], Kpz2Error> {
    let len = usize::try_from(len).map_err(|_| Kpz2Error("length overflow"))?;
    let end = pos.checked_add(len).ok_or(Kpz2Error("slice overflow"))?;
    let slice = buf.get(*pos..end).ok_or(Kpz2Error("unexpected EOF in slice"))?;
    *pos = end;
    Ok(slice)
}

#[inline]
fn delta_u64(cur: u64, child: u64) -> Result<u64, Kpz2Error> {
    cur.checked_sub(child)
        .ok_or(Kpz2Error("non-topological forward reference"))
}

/// Encodes a complete `KPRF\x01` `.kproof` blob into blocked streaming `KPZ2\x02` format
/// (prior to outer `zstd -3` stream compression).
pub fn encode_kpz2_stream(raw: &[u8]) -> Result<Vec<u8>, Kpz2Error> {
    if raw.len() < 5 || &raw[..5] != KPRF_MAGIC {
        return Err(Kpz2Error("not a KPRF\\x01 certificate"));
    }
    let mut pos = 5usize;
    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(KPZ2_MAGIC);

    // Section 1: Name DAG table -> 5 columnar streams
    let n_names = read_var_u64(raw, &mut pos)?;
    if n_names == 0 {
        return Err(Kpz2Error("empty name table"));
    }
    let mut nst: [Vec<u8>; NAME_STREAMS] = std::array::from_fn(|_| Vec::new());
    for i in 1..n_names {
        let &tag = raw.get(pos).ok_or(Kpz2Error("truncated name tag"))?;
        pos += 1;
        let parent = read_var_u64(raw, &mut pos)?;
        nst[0].push(tag);
        put_var_u64(&mut nst[1], delta_u64(i, parent)?);
        match tag {
            1 => {
                let slen = read_var_u64(raw, &mut pos)?;
                let sb = take_slice(raw, &mut pos, slen)?;
                put_var_u64(&mut nst[2], slen);
                nst[3].extend_from_slice(sb);
            }
            2 => {
                let num = read_var_u64(raw, &mut pos)?;
                put_var_u64(&mut nst[4], num);
            }
            _ => return Err(Kpz2Error("unknown name tag")),
        }
    }
    let mut name_body = Vec::new();
    put_var_u64(&mut name_body, n_names);
    for s in &nst {
        put_var_u64(&mut name_body, s.len() as u64);
    }
    for s in &nst {
        name_body.extend_from_slice(s);
    }
    if name_body.len() > MAX_SECTION_BYTES {
        return Err(Kpz2Error("name section exceeds block cap"));
    }
    put_var_u64(&mut out, name_body.len() as u64);
    out.extend_from_slice(&name_body);

    // Section 2: Level DAG table (copied verbatim, ~0.3% of size)
    let levels_start = pos;
    let n_levels = read_var_u64(raw, &mut pos)?;
    if n_levels == 0 {
        return Err(Kpz2Error("empty level table"));
    }
    for _ in 1..n_levels {
        let &tag = raw.get(pos).ok_or(Kpz2Error("truncated level tag"))?;
        pos += 1;
        match tag {
            1 | 4 => {
                let _ = read_var_u64(raw, &mut pos)?;
            }
            2 | 3 => {
                let _ = read_var_u64(raw, &mut pos)?;
                let _ = read_var_u64(raw, &mut pos)?;
            }
            _ => return Err(Kpz2Error("unknown level tag")),
        }
    }
    let levels_raw = &raw[levels_start..pos];
    if levels_raw.len() > MAX_SECTION_BYTES {
        return Err(Kpz2Error("levels section exceeds block cap"));
    }
    put_var_u64(&mut out, levels_raw.len() as u64);
    out.extend_from_slice(levels_raw);

    // Section 3: Expr DAG table in bounded columnar blocks of DEFAULT_BLOCK_EXPRS
    let n_exprs = read_var_u64(raw, &mut pos)?;
    put_var_u64(&mut out, n_exprs);
    put_var_u64(&mut out, DEFAULT_BLOCK_EXPRS);

    let mut est: [Vec<u8>; EXPR_STREAMS] = std::array::from_fn(|_| Vec::new());
    let mut blk = Vec::new();
    let mut base_id = 0u64;
    while base_id < n_exprs {
        for s in &mut est {
            s.clear();
        }
        let count = DEFAULT_BLOCK_EXPRS.min(n_exprs - base_id);
        for off in 0..count {
            let i = base_id + off;
            let &tag = raw.get(pos).ok_or(Kpz2Error("truncated expr tag"))?;
            pos += 1;
            est[0].push(tag);
            match tag {
                0 => put_var_u64(&mut est[9], read_var_u64(raw, &mut pos)?),
                1 => put_var_u64(&mut est[10], read_var_u64(raw, &mut pos)?),
                2 => {
                    let nm = read_var_u64(raw, &mut pos)?;
                    let ll = read_var_u64(raw, &mut pos)?;
                    put_var_u64(&mut est[7], nm);
                    put_var_u64(&mut est[8], ll);
                    for _ in 0..ll {
                        put_var_u64(&mut est[8], read_var_u64(raw, &mut pos)?);
                    }
                }
                3 => {
                    let f = read_var_u64(raw, &mut pos)?;
                    let a = read_var_u64(raw, &mut pos)?;
                    put_var_u64(&mut est[1], delta_u64(i, f)?);
                    put_var_u64(&mut est[2], delta_u64(i, a)?);
                }
                4 | 5 => {
                    let nm = read_var_u64(raw, &mut pos)?;
                    let ty = read_var_u64(raw, &mut pos)?;
                    let bd = read_var_u64(raw, &mut pos)?;
                    let &bi = raw.get(pos).ok_or(Kpz2Error("truncated binder info"))?;
                    pos += 1;
                    put_var_u64(&mut est[3], nm);
                    put_var_u64(&mut est[4], delta_u64(i, ty)?);
                    put_var_u64(&mut est[5], delta_u64(i, bd)?);
                    est[6].push(bi);
                }
                6 => {
                    let nm = read_var_u64(raw, &mut pos)?;
                    let ty = read_var_u64(raw, &mut pos)?;
                    let vl = read_var_u64(raw, &mut pos)?;
                    let bd = read_var_u64(raw, &mut pos)?;
                    let &nd = raw.get(pos).ok_or(Kpz2Error("truncated let nondep"))?;
                    pos += 1;
                    put_var_u64(&mut est[3], nm);
                    put_var_u64(&mut est[4], delta_u64(i, ty)?);
                    put_var_u64(&mut est[11], delta_u64(i, vl)?);
                    put_var_u64(&mut est[5], delta_u64(i, bd)?);
                    est[6].push(nd);
                }
                7 => {
                    let n0 = pos;
                    loop {
                        let &b = raw.get(pos).ok_or(Kpz2Error("truncated nat literal"))?;
                        pos += 1;
                        if (b & 0x80) == 0 {
                            break;
                        }
                    }
                    est[11].extend_from_slice(&raw[n0..pos]);
                }
                8 => {
                    let slen = read_var_u64(raw, &mut pos)?;
                    let sb = take_slice(raw, &mut pos, slen)?;
                    put_var_u64(&mut est[11], slen);
                    est[11].extend_from_slice(sb);
                }
                9 => {
                    let tn = read_var_u64(raw, &mut pos)?;
                    let idx = read_var_u64(raw, &mut pos)?;
                    let st = read_var_u64(raw, &mut pos)?;
                    put_var_u64(&mut est[3], tn);
                    put_var_u64(&mut est[11], idx);
                    put_var_u64(&mut est[11], delta_u64(i, st)?);
                }
                _ => return Err(Kpz2Error("unknown expr tag")),
            }
        }
        blk.clear();
        for s in &est {
            put_var_u64(&mut blk, s.len() as u64);
        }
        for s in &est {
            blk.extend_from_slice(s);
        }
        if blk.len() > MAX_SECTION_BYTES {
            return Err(Kpz2Error("expr block exceeds cap"));
        }
        put_var_u64(&mut out, blk.len() as u64);
        out.extend_from_slice(&blk);
        base_id += count;
    }

    // Section 4: Module + Decl tail (copied verbatim)
    let tail_raw = &raw[pos..];
    if tail_raw.len() > MAX_SECTION_BYTES {
        return Err(Kpz2Error("decls tail exceeds block cap"));
    }
    put_var_u64(&mut out, tail_raw.len() as u64);
    out.extend_from_slice(tail_raw);
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Magic,
    NameLen,
    NameBody(usize),
    LevelsLen,
    LevelsBody(usize),
    ExprCount,
    ExprBlockMax,
    ExprBlockLen,
    ExprBlockBody(usize),
    DeclsLen,
    DeclsBody(usize),
    Done,
}

/// Bounded-RAM incremental `KPZ2\x02 -> KPRF\x01` stream decoder implementing [`io::Write`].
///
/// Designed to sit directly beneath `zstd::stream::write::Decoder` (`window_log_max(24)`).
/// Buffers at most one framed section/block (`<= MAX_SECTION_BYTES`), immediately emits
/// reconstructed `KPRF\x01` bytes into `inner`, and clears the block buffer.
pub struct Kpz2StreamDecoder<W: Write> {
    inner: W,
    buf: Vec<u8>,
    stage: Stage,
    n_exprs: u64,
    block_max: u64,
    expr_done: u64,
    scratch_out: Vec<u8>,
}

impl<W: Write> Kpz2StreamDecoder<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            buf: Vec::new(),
            stage: Stage::Magic,
            n_exprs: 0,
            block_max: 0,
            expr_done: 0,
            scratch_out: Vec::new(),
        }
    }

    pub fn into_inner(self) -> W {
        self.inner
    }

    /// Confirms the stream reached the clean `Done` state with zero trailing bytes.
    pub fn finish(mut self) -> Result<W, (W, io::Error)> {
        if let Err(err) = self.inner.flush() {
            return Err((self.inner, err));
        }
        if self.stage != Stage::Done || !self.buf.is_empty() {
            return Err((
                self.inner,
                io::Error::new(io::ErrorKind::InvalidData, "truncated or trailing KPZ2 stream"),
            ));
        }
        Ok(self.inner)
    }

    fn try_varint(&mut self) -> io::Result<Option<u64>> {
        let mut acc: u64 = 0;
        let mut shift: u32 = 0;
        for (idx, &b) in self.buf.iter().enumerate() {
            if shift == 63 && b > 1 {
                return Err(Kpz2Error("varint overflow").into());
            }
            acc |= u64::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                self.buf.drain(..=idx);
                return Ok(Some(acc));
            }
            shift += 7;
            if shift > 63 {
                return Err(Kpz2Error("varint too long").into());
            }
        }
        Ok(None)
    }

    fn take_section_len(&mut self) -> io::Result<Option<usize>> {
        let Some(v) = self.try_varint()? else {
            return Ok(None);
        };
        let len = usize::try_from(v).map_err(|_| Kpz2Error("section length overflow"))?;
        if len > MAX_SECTION_BYTES {
            return Err(Kpz2Error("KPZ2 section exceeds anti-bomb limit").into());
        }
        Ok(Some(len))
    }

    fn decode_names(&mut self, body: &[u8]) -> io::Result<()> {
        let mut pos = 0usize;
        let n_names = read_var_u64(body, &mut pos)?;
        if n_names == 0 {
            return Err(Kpz2Error("empty name table").into());
        }
        let mut lens = [0u64; NAME_STREAMS];
        for slot in &mut lens {
            *slot = read_var_u64(body, &mut pos)?;
        }
        let mut s: [&[u8]; NAME_STREAMS] = [&[]; NAME_STREAMS];
        for (i, &len) in lens.iter().enumerate() {
            s[i] = take_slice(body, &mut pos, len)?;
        }
        if pos != body.len() {
            return Err(Kpz2Error("trailing bytes in name section").into());
        }
        let mut p = [0usize; NAME_STREAMS];
        self.scratch_out.clear();
        put_var_u64(&mut self.scratch_out, n_names);
        for i in 1..n_names {
            let &tag = s[0].get(p[0]).ok_or(Kpz2Error("short name_tags"))?;
            p[0] += 1;
            let pd = read_var_u64(s[1], &mut p[1])?;
            let parent = delta_u64(i, pd)?;
            self.scratch_out.push(tag);
            put_var_u64(&mut self.scratch_out, parent);
            match tag {
                1 => {
                    let sl = read_var_u64(s[2], &mut p[2])?;
                    let sb = take_slice(s[3], &mut p[3], sl)?;
                    put_var_u64(&mut self.scratch_out, sl);
                    self.scratch_out.extend_from_slice(sb);
                }
                2 => {
                    let num = read_var_u64(s[4], &mut p[4])?;
                    put_var_u64(&mut self.scratch_out, num);
                }
                _ => return Err(Kpz2Error("unknown name tag").into()),
            }
        }
        for i in 0..NAME_STREAMS {
            if p[i] != s[i].len() {
                return Err(Kpz2Error("unconsumed bytes in name stream").into());
            }
        }
        self.inner.write_all(&self.scratch_out)
    }

    fn decode_expr_block(&mut self, blk: &[u8], base_id: u64, count: u64) -> io::Result<()> {
        let mut pos = 0usize;
        let mut lens = [0u64; EXPR_STREAMS];
        for slot in &mut lens {
            *slot = read_var_u64(blk, &mut pos)?;
        }
        let mut s: [&[u8]; EXPR_STREAMS] = [&[]; EXPR_STREAMS];
        for (i, &len) in lens.iter().enumerate() {
            s[i] = take_slice(blk, &mut pos, len)?;
        }
        if pos != blk.len() {
            return Err(Kpz2Error("trailing bytes in expr block").into());
        }
        let mut p = [0usize; EXPR_STREAMS];
        self.scratch_out.clear();
        for off in 0..count {
            let i = base_id + off;
            let &tag = s[0].get(p[0]).ok_or(Kpz2Error("short expr_tags"))?;
            p[0] += 1;
            self.scratch_out.push(tag);
            match tag {
                0 => put_var_u64(&mut self.scratch_out, read_var_u64(s[9], &mut p[9])?),
                1 => put_var_u64(&mut self.scratch_out, read_var_u64(s[10], &mut p[10])?),
                2 => {
                    let nm = read_var_u64(s[7], &mut p[7])?;
                    let ll = read_var_u64(s[8], &mut p[8])?;
                    put_var_u64(&mut self.scratch_out, nm);
                    put_var_u64(&mut self.scratch_out, ll);
                    for _ in 0..ll {
                        put_var_u64(&mut self.scratch_out, read_var_u64(s[8], &mut p[8])?);
                    }
                }
                3 => {
                    let fd = read_var_u64(s[1], &mut p[1])?;
                    let ad = read_var_u64(s[2], &mut p[2])?;
                    put_var_u64(&mut self.scratch_out, delta_u64(i, fd)?);
                    put_var_u64(&mut self.scratch_out, delta_u64(i, ad)?);
                }
                4 | 5 => {
                    let nm = read_var_u64(s[3], &mut p[3])?;
                    let tyd = read_var_u64(s[4], &mut p[4])?;
                    let bdd = read_var_u64(s[5], &mut p[5])?;
                    let &bi = s[6].get(p[6]).ok_or(Kpz2Error("short bind_bi"))?;
                    p[6] += 1;
                    put_var_u64(&mut self.scratch_out, nm);
                    put_var_u64(&mut self.scratch_out, delta_u64(i, tyd)?);
                    put_var_u64(&mut self.scratch_out, delta_u64(i, bdd)?);
                    self.scratch_out.push(bi);
                }
                6 => {
                    let nm = read_var_u64(s[3], &mut p[3])?;
                    let tyd = read_var_u64(s[4], &mut p[4])?;
                    let vld = read_var_u64(s[11], &mut p[11])?;
                    let bdd = read_var_u64(s[5], &mut p[5])?;
                    let &nd = s[6].get(p[6]).ok_or(Kpz2Error("short let nondep"))?;
                    p[6] += 1;
                    put_var_u64(&mut self.scratch_out, nm);
                    put_var_u64(&mut self.scratch_out, delta_u64(i, tyd)?);
                    put_var_u64(&mut self.scratch_out, delta_u64(i, vld)?);
                    put_var_u64(&mut self.scratch_out, delta_u64(i, bdd)?);
                    self.scratch_out.push(nd);
                }
                7 => {
                    let n0 = p[11];
                    loop {
                        let &b = s[11].get(p[11]).ok_or(Kpz2Error("short nat literal"))?;
                        p[11] += 1;
                        if (b & 0x80) == 0 {
                            break;
                        }
                    }
                    self.scratch_out.extend_from_slice(&s[11][n0..p[11]]);
                }
                8 => {
                    let sl = read_var_u64(s[11], &mut p[11])?;
                    let sb = take_slice(s[11], &mut p[11], sl)?;
                    put_var_u64(&mut self.scratch_out, sl);
                    self.scratch_out.extend_from_slice(sb);
                }
                9 => {
                    let nm = read_var_u64(s[3], &mut p[3])?;
                    let idx = read_var_u64(s[11], &mut p[11])?;
                    let std = read_var_u64(s[11], &mut p[11])?;
                    put_var_u64(&mut self.scratch_out, nm);
                    put_var_u64(&mut self.scratch_out, idx);
                    put_var_u64(&mut self.scratch_out, delta_u64(i, std)?);
                }
                _ => return Err(Kpz2Error("unknown expr tag").into()),
            }
        }
        for i in 0..EXPR_STREAMS {
            if p[i] != s[i].len() {
                return Err(Kpz2Error("unconsumed bytes in expr stream").into());
            }
        }
        self.inner.write_all(&self.scratch_out)
    }

    fn step(&mut self) -> io::Result<()> {
        loop {
            match self.stage {
                Stage::Magic => {
                    if self.buf.len() < 5 {
                        return Ok(());
                    }
                    if &self.buf[..5] != KPZ2_MAGIC {
                        return Err(Kpz2Error("invalid KPZ2 magic").into());
                    }
                    self.buf.drain(..5);
                    self.inner.write_all(KPRF_MAGIC)?;
                    self.stage = Stage::NameLen;
                }
                Stage::NameLen => match self.take_section_len()? {
                    Some(n) => self.stage = Stage::NameBody(n),
                    None => return Ok(()),
                },
                Stage::NameBody(n) => {
                    if self.buf.len() < n {
                        return Ok(());
                    }
                    let body: Vec<u8> = self.buf.drain(..n).collect();
                    self.decode_names(&body)?;
                    self.stage = Stage::LevelsLen;
                }
                Stage::LevelsLen => match self.take_section_len()? {
                    Some(n) => self.stage = Stage::LevelsBody(n),
                    None => return Ok(()),
                },
                Stage::LevelsBody(rem) => {
                    if rem == 0 {
                        self.stage = Stage::ExprCount;
                        continue;
                    }
                    if self.buf.is_empty() {
                        return Ok(());
                    }
                    let take = rem.min(self.buf.len());
                    self.inner.write_all(&self.buf[..take])?;
                    self.buf.drain(..take);
                    self.stage = if take == rem {
                        Stage::ExprCount
                    } else {
                        Stage::LevelsBody(rem - take)
                    };
                }
                Stage::ExprCount => match self.try_varint()? {
                    Some(n) => {
                        self.n_exprs = n;
                        let mut hdr = Vec::with_capacity(10);
                        put_var_u64(&mut hdr, n);
                        self.inner.write_all(&hdr)?;
                        self.stage = Stage::ExprBlockMax;
                    }
                    None => return Ok(()),
                },
                Stage::ExprBlockMax => match self.try_varint()? {
                    Some(bmax) => {
                        if bmax == 0 || bmax > MAX_BLOCK_EXPRS {
                            return Err(Kpz2Error("invalid KPZ2 block_max_exprs").into());
                        }
                        self.block_max = bmax;
                        self.stage = if self.n_exprs > 0 {
                            Stage::ExprBlockLen
                        } else {
                            Stage::DeclsLen
                        };
                    }
                    None => return Ok(()),
                },
                Stage::ExprBlockLen => match self.take_section_len()? {
                    Some(n) => self.stage = Stage::ExprBlockBody(n),
                    None => return Ok(()),
                },
                Stage::ExprBlockBody(n) => {
                    if self.buf.len() < n {
                        return Ok(());
                    }
                    let blk: Vec<u8> = self.buf.drain(..n).collect();
                    let count = self.block_max.min(self.n_exprs - self.expr_done);
                    self.decode_expr_block(&blk, self.expr_done, count)?;
                    self.expr_done += count;
                    self.stage = if self.expr_done < self.n_exprs {
                        Stage::ExprBlockLen
                    } else {
                        Stage::DeclsLen
                    };
                }
                Stage::DeclsLen => match self.take_section_len()? {
                    Some(n) => self.stage = Stage::DeclsBody(n),
                    None => return Ok(()),
                },
                Stage::DeclsBody(rem) => {
                    if rem == 0 {
                        self.stage = Stage::Done;
                        continue;
                    }
                    if self.buf.is_empty() {
                        return Ok(());
                    }
                    let take = rem.min(self.buf.len());
                    self.inner.write_all(&self.buf[..take])?;
                    self.buf.drain(..take);
                    self.stage = if take == rem {
                        Stage::Done
                    } else {
                        Stage::DeclsBody(rem - take)
                    };
                }
                Stage::Done => {
                    if !self.buf.is_empty() {
                        return Err(Kpz2Error("trailing bytes after KPZ2 stream").into());
                    }
                    return Ok(());
                }
            }
        }
    }
}

impl<W: Write> Write for Kpz2StreamDecoder<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > MAX_STREAM_BUF_BYTES {
            return Err(Kpz2Error("KPZ2 stream buffer exceeded anti-bomb limit").into());
        }
        self.buf.extend_from_slice(data);
        self.step()?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_kproof(n_exprs: u64) -> Vec<u8> {
        let mut raw = KPRF_MAGIC.to_vec();
        // 3 names: anon, Foo, Foo.bar
        put_var_u64(&mut raw, 3);
        raw.push(1);
        put_var_u64(&mut raw, 0);
        put_var_u64(&mut raw, 3);
        raw.extend_from_slice(b"Foo");
        raw.push(1);
        put_var_u64(&mut raw, 1);
        put_var_u64(&mut raw, 3);
        raw.extend_from_slice(b"bar");
        // 1 level: zero
        put_var_u64(&mut raw, 1);
        // n_exprs expressions spanning multiple blocks when n_exprs > DEFAULT_BLOCK_EXPRS
        put_var_u64(&mut raw, n_exprs);
        for i in 0..n_exprs {
            if i == 0 {
                raw.push(0);
                put_var_u64(&mut raw, 0);
            } else if i == 1 {
                raw.push(2);
                put_var_u64(&mut raw, 2);
                put_var_u64(&mut raw, 1);
                put_var_u64(&mut raw, 0);
            } else {
                raw.push(3);
                put_var_u64(&mut raw, i - 1);
                put_var_u64(&mut raw, i - 2);
            }
        }
        // empty module/decl tail
        put_var_u64(&mut raw, 0);
        raw
    }

    #[test]
    fn multi_block_roundtrip_is_bit_exact() {
        let raw = synthetic_kproof(DEFAULT_BLOCK_EXPRS + 123);
        let encoded = encode_kpz2_stream(&raw).unwrap();
        let mut decoder = Kpz2StreamDecoder::new(Vec::new());
        // Feed tiny 113-byte slices to stress every cross-boundary varint & section split.
        for chunk in encoded.chunks(113) {
            decoder.write_all(chunk).unwrap();
        }
        let decoded = decoder.finish().unwrap();
        assert_eq!(decoded, raw);
    }

    #[test]
    fn rejects_oversized_section_and_truncated_stream() {
        let mut bomb = KPZ2_MAGIC.to_vec();
        put_var_u64(&mut bomb, (MAX_SECTION_BYTES as u64) + 1);
        let mut decoder = Kpz2StreamDecoder::new(Vec::new());
        assert!(decoder.write_all(&bomb).is_err());

        let raw = synthetic_kproof(32);
        let encoded = encode_kpz2_stream(&raw).unwrap();
        let mut trunc = Kpz2StreamDecoder::new(Vec::new());
        trunc.write_all(&encoded[..encoded.len() - 1]).unwrap();
        assert!(trunc.finish().is_err());
    }

    #[test]
    fn accepts_exact_8mib_section_in_128kib_zstd_chunks() {
        // Regression for ZSTD_DStreamOutSize() == 128 KiB boundary: both `8 MiB - 32 KiB`
        // and exact `8 MiB` framed NameBody and streamed DeclsBody must succeed cleanly.
        for target_section_len in [MAX_SECTION_BYTES - 32 * 1024, MAX_SECTION_BYTES] {
            // 1. Construct a legal KPRF\x01 whose NameBody section equals `target_section_len`
            //    (single long string name) and feed KPZ2\x02 in 128 KiB chunks.
            //    NameBody header overhead for 2 names (anon + 1 str) with ~8 MiB string:
            //    n_names(1) + 5 stream lens(1+1+1+4+1=8) + tag(1) + par_d(1) + slen(4) = 15 B.
            let overhead = 15usize;
            let str_len = target_section_len - overhead;
            let mut raw = KPRF_MAGIC.to_vec();
            put_var_u64(&mut raw, 2);
            raw.push(1);
            put_var_u64(&mut raw, 0);
            put_var_u64(&mut raw, str_len as u64);
            raw.resize(raw.len() + str_len, b'A');
            put_var_u64(&mut raw, 1); // levels
            put_var_u64(&mut raw, 0); // exprs
            // Also attach a legal exact `target_section_len` Decls tail to exercise streaming passthrough.
            let tail_start = raw.len();
            raw.resize(tail_start + target_section_len, 0x5Au8);

            let encoded = encode_kpz2_stream(&raw).unwrap();
            let mut decoder = Kpz2StreamDecoder::new(Vec::new());
            for chunk in encoded.chunks(128 * 1024) {
                decoder.write_all(chunk).unwrap();
            }
            let decoded = decoder.finish().unwrap();
            assert_eq!(decoded, raw);
        }
    }
}
