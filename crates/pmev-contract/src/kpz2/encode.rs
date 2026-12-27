//! The encoder writes one frame at a time. Both the slice API and the worker
//! use the same transform, so that they agree on column order and framing.

use std::io::{self, BufRead, Read, Write};

use super::{
    delta_u64, put_var_u64, read_var_u64, Kpz2Error, DEFAULT_BLOCK_EXPRS, EXPR_STREAMS, KPRF_MAGIC,
    KPZ2_MAGIC, MAX_SECTION_BYTES, NAME_STREAMS,
};

/// In-memory convenience API for callers that need the uncompressed wire image.
pub fn encode_kpz2_stream(raw: &[u8]) -> Result<Vec<u8>, Kpz2Error> {
    let mut buf = Vec::with_capacity(raw.len());
    encode_kpz2_io(raw, &mut buf).map_err(|err| {
        err.get_ref()
            .and_then(|source| source.downcast_ref::<Kpz2Error>())
            .copied()
            .unwrap_or(Kpz2Error("truncated KPRF certificate"))
    })?;
    Ok(buf)
}

#[inline]
fn byte(input: &mut impl BufRead) -> io::Result<u8> {
    let mut b = [0];
    input.read_exact(&mut b)?;
    Ok(b[0])
}

/// Decode a varint in place for the common case. A value straddling reads
/// still uses the same overflow checks as the decoder.
#[inline]
fn var(input: &mut impl BufRead) -> io::Result<u64> {
    let data = input.fill_buf()?;
    // Most expression IDs fit in the first three LEB128 groups. One bounds
    // check covers all three. Leave longer values untouched for the full
    // decoder, including its tenth-byte overflow check.
    if data.len() >= 3 {
        let a = u64::from(data[0]);
        if a < 128 {
            input.consume(1);
            return Ok(a);
        }
        let b = u64::from(data[1]);
        let lo = a & 127;
        if b < 128 {
            input.consume(2);
            return Ok(lo | b << 7);
        }
        let c = u64::from(data[2]);
        if c < 128 {
            input.consume(3);
            return Ok(lo | (b & 127) << 7 | c << 14);
        }
    }
    if data.len() >= 10 {
        let mut used = 0;
        let value = read_var_u64(data, &mut used)?;
        input.consume(used);
        return Ok(value);
    }
    copy_var(input, None)
}

#[cfg(test)]
#[test]
fn varints_stop_at_the_first_final_byte_across_refills() {
    use std::io::BufReader;
    let mut encoded = Vec::new();
    let mut expected = vec![0, 1, u64::MAX];
    for bits in (7..=63).step_by(7) {
        expected.extend([(1u64 << bits) - 1, 1u64 << bits]);
    }
    for &value in &expected {
        put_var_u64(&mut encoded, value);
    }
    encoded.extend_from_slice(&[0x80, 0, 0x81, 0x80, 0, 42]);
    expected.extend([0, 1, 42]);
    for cap in [1, 2, 3, 4, 9, 10, 11, 128] {
        let mut input = BufReader::with_capacity(cap, encoded.as_slice());
        for &value in &expected {
            assert_eq!(var(&mut input).unwrap(), value);
        }
        assert!(var(&mut input).is_err());
        for last in [2, 127, 128, 255] {
            let mut overflow = [0x80; 10];
            overflow[9] = last;
            let mut input = BufReader::with_capacity(cap, overflow.as_slice());
            assert_eq!(
                var(&mut input).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}

/// Preserve the original bytes for the levels section, including any
/// non-minimal (but representable) varint.
fn copy_var(input: &mut impl BufRead, dst: Option<&mut Vec<u8>>) -> io::Result<u64> {
    let mut bytes = [0; 10];
    for i in 0..bytes.len() {
        bytes[i] = byte(input)?;
        if bytes[i] < 128 {
            let mut pos = 0;
            let value = read_var_u64(&bytes[..=i], &mut pos)?;
            if let Some(dst) = dst {
                dst.extend_from_slice(&bytes[..=i]);
            }
            return Ok(value);
        }
    }
    Err(Kpz2Error("varint overflow").into())
}

fn check(size: usize) -> io::Result<()> {
    if size > MAX_SECTION_BYTES {
        return Err(Kpz2Error("KPZ2 section exceeds block cap").into());
    }
    Ok(())
}

/// Never allocate memory based on an unbounded string length.
fn append_bytes(input: &mut impl BufRead, dst: &mut Vec<u8>, len: u64) -> io::Result<()> {
    let len = usize::try_from(len).map_err(|_| Kpz2Error("length overflow"))?;
    check(dst.len().saturating_add(len))?;
    let end = dst.len() + len;
    while dst.len() < end {
        let bytes = input.fill_buf()?;
        if bytes.is_empty() {
            return Err(Kpz2Error("unexpected EOF in slice").into());
        }
        let used = (end - dst.len()).min(bytes.len());
        dst.extend_from_slice(&bytes[..used]);
        input.consume(used);
    }
    Ok(())
}

/// Arbitrary-precision nat literals have no u64 bound.
fn append_nat(input: &mut impl BufRead, dst: &mut Vec<u8>) -> io::Result<()> {
    loop {
        let b = byte(input)?;
        check(dst.len() + 1)?;
        dst.push(b);
        if b < 128 {
            return Ok(());
        }
    }
}

fn columns_len(columns: &[Vec<u8>]) -> usize {
    columns.iter().map(Vec::len).sum()
}

/// Each frame starts with a length followed by an optional count, the column
/// lengths and the column data. Stream the data without concatenating it.
fn write_columns(out: &mut impl Write, count: Option<u64>, columns: &[Vec<u8>]) -> io::Result<()> {
    let mut header = Vec::with_capacity((columns.len() + 1) * 10);
    if let Some(n) = count {
        put_var_u64(&mut header, n);
    }
    for data in columns {
        put_var_u64(&mut header, data.len() as u64);
    }
    let size = header.len() + columns_len(columns);
    check(size)?;
    let mut len = Vec::with_capacity(10);
    put_var_u64(&mut len, size as u64);
    out.write_all(&len)?;
    out.write_all(&header)?;
    for data in columns {
        out.write_all(data)?;
    }
    Ok(())
}

fn write_section(out: &mut impl Write, section: &[u8]) -> io::Result<()> {
    check(section.len())?;
    let mut len = Vec::with_capacity(10);
    put_var_u64(&mut len, section.len() as u64);
    out.write_all(&len)?;
    out.write_all(section)
}

/// Encode one KPRF certificate, through EOF, into an uncompressed KPZ2 stream.
/// The caller bounds the overall input length and applies the negotiated zstd
/// layer. On error the caller must discard the partially written frame stream.
pub fn encode_kpz2_io<R: BufRead, W: Write>(mut input: R, mut out: W) -> io::Result<()> {
    let mut magic = [0; 5];
    input.read_exact(&mut magic)?;
    if &magic != KPRF_MAGIC {
        return Err(Kpz2Error("not a KPRF\\x01 certificate").into());
    }
    out.write_all(KPZ2_MAGIC)?;
    names(&mut input, &mut out)?;
    levels(&mut input, &mut out)?;
    expressions(&mut input, &mut out)?;

    // The tail has no length in KPRF. Buffer at most one frame and an EOF probe.
    let mut tail = Vec::new();
    input
        .take(MAX_SECTION_BYTES as u64 + 1)
        .read_to_end(&mut tail)?;
    write_section(&mut out, &tail)
}

fn names(input: &mut impl BufRead, out: &mut impl Write) -> io::Result<()> {
    let n_names = var(input)?;
    if n_names == 0 {
        return Err(Kpz2Error("empty name table").into());
    }
    let mut nst: [Vec<u8>; NAME_STREAMS] = std::array::from_fn(|_| Vec::new());
    for i in 1..n_names {
        if i % 256 == 0 {
            check(columns_len(&nst))?;
        }
        let tag = byte(input)?;
        let parent = var(input)?;
        nst[0].push(tag);
        put_var_u64(&mut nst[1], delta_u64(i, parent)?);
        match tag {
            1 => {
                let slen = var(input)?;
                put_var_u64(&mut nst[2], slen);
                append_bytes(input, &mut nst[3], slen)?;
            }
            2 => put_var_u64(&mut nst[4], var(input)?),
            _ => return Err(Kpz2Error("unknown name tag").into()),
        }
    }
    write_columns(out, Some(n_names), &nst)
}

fn levels(input: &mut impl BufRead, out: &mut impl Write) -> io::Result<()> {
    let mut levels = Vec::new();
    let n = copy_var(input, Some(&mut levels))?;
    if n == 0 {
        return Err(Kpz2Error("empty level table").into());
    }
    for _ in 1..n {
        let tag = byte(input)?;
        levels.push(tag);
        let arity = match tag {
            1 | 4 => 1,
            2 | 3 => 2,
            _ => return Err(Kpz2Error("unknown level tag").into()),
        };
        for _ in 0..arity {
            copy_var(input, Some(&mut levels))?;
        }
        check(levels.len())?;
    }
    write_section(out, &levels)
}

fn expressions(input: &mut impl BufRead, out: &mut impl Write) -> io::Result<()> {
    let n_exprs = var(input)?;
    let mut header = Vec::with_capacity(20);
    put_var_u64(&mut header, n_exprs);
    put_var_u64(&mut header, DEFAULT_BLOCK_EXPRS);
    out.write_all(&header)?;
    let mut est: [Vec<u8>; EXPR_STREAMS] = std::array::from_fn(|_| Vec::new());
    let mut base_id = 0u64;
    while base_id < n_exprs {
        for s in &mut est {
            s.clear();
        }
        let count = DEFAULT_BLOCK_EXPRS.min(n_exprs - base_id);
        for off in 0..count {
            if off % 256 == 0 {
                check(columns_len(&est))?;
            }
            let i = base_id + off;
            let tag = byte(input)?;
            est[0].push(tag);
            match tag {
                0 => put_var_u64(&mut est[9], var(input)?),
                1 => put_var_u64(&mut est[10], var(input)?),
                2 => {
                    let nm = var(input)?;
                    let ll = var(input)?;
                    put_var_u64(&mut est[7], nm);
                    put_var_u64(&mut est[8], ll);
                    for _ in 0..ll {
                        put_var_u64(&mut est[8], var(input)?);
                        check(est[8].len())?;
                    }
                }
                3 => {
                    let f = var(input)?;
                    let a = var(input)?;
                    put_var_u64(&mut est[1], delta_u64(i, f)?);
                    put_var_u64(&mut est[2], delta_u64(i, a)?);
                }
                4 | 5 => {
                    let nm = var(input)?;
                    let ty = var(input)?;
                    let bd = var(input)?;
                    let bi = byte(input)?;
                    put_var_u64(&mut est[3], nm);
                    put_var_u64(&mut est[4], delta_u64(i, ty)?);
                    put_var_u64(&mut est[5], delta_u64(i, bd)?);
                    est[6].push(bi);
                }
                6 => {
                    let nm = var(input)?;
                    let ty = var(input)?;
                    let vl = var(input)?;
                    let bd = var(input)?;
                    let nd = byte(input)?;
                    put_var_u64(&mut est[3], nm);
                    put_var_u64(&mut est[4], delta_u64(i, ty)?);
                    put_var_u64(&mut est[11], delta_u64(i, vl)?);
                    put_var_u64(&mut est[5], delta_u64(i, bd)?);
                    est[6].push(nd);
                }
                7 => append_nat(input, &mut est[11])?,
                8 => {
                    let slen = var(input)?;
                    put_var_u64(&mut est[11], slen);
                    append_bytes(input, &mut est[11], slen)?;
                }
                9 => {
                    let tn = var(input)?;
                    let idx = var(input)?;
                    let st = var(input)?;
                    put_var_u64(&mut est[3], tn);
                    put_var_u64(&mut est[11], idx);
                    put_var_u64(&mut est[11], delta_u64(i, st)?);
                }
                _ => return Err(Kpz2Error("unknown expr tag").into()),
            }
        }
        write_columns(out, None, &est)?;
        base_id += count;
    }
    Ok(())
}
