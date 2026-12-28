//! 将凭证编码到可重传的附件。摘要始终覆盖原文，直传阈值按编码后长度计算。

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Seek, Write};
use std::path::Path;

use pmev_contract::edge_v2::{
    BlobEncoding, EdgeResult, KproofReport, KPROOF_Z2_MIN_BYTES, MAX_DIRECT_KPROOF_BYTES,
    PART_KPROOF,
};
use pmev_contract::kproof_meta::{KPROOF_MAGIC, MAX_KPROOF_BYTES};
use pmev_contract::kpz2::encode_kpz2_io;
use pmev_contract::pm_v1::FailureClass;
use sha2::{Digest, Sha256};

use crate::loop_runner::{infra_fault, Submission};

const BLOCK: usize = 128 * 1024;

pub(crate) fn open_regular_file(path: &Path) -> io::Result<(fs::File, u64)> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::other("output is not a regular file"));
    }
    let mut options = fs::File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::other("output is not a regular file"));
    }
    Ok((file, metadata.len()))
}

#[cfg(test)]
fn read_output(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let (file, size) = open_regular_file(path)?;
    if size > limit {
        return Err(io::Error::other("output is too large"));
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other("output is too large"));
    }
    Ok(bytes)
}

/// 已知长度的分块直传从第一个字节起写入匿名文件。压缩时长度未知，
/// 超过直传上限后复制一次前缀并释放向量，只保留文件句柄。
#[derive(Default)]
struct PackedBody {
    bytes: Vec<u8>,
    file: Option<fs::File>,
    len: usize,
    limit: usize,
    not_smaller: bool,
    storage_failed: bool,
}

impl PackedBody {
    fn for_encoding(size: u64, encoding: BlobEncoding) -> io::Result<Self> {
        let plain = encoding == BlobEncoding::Identity;
        let file = if plain && size > MAX_DIRECT_KPROOF_BYTES {
            Some(tempfile::tempfile()?)
        } else {
            None
        };
        Ok(Self {
            file,
            limit: (if plain { size } else { size.saturating_sub(1) }) as usize,
            ..Self::default()
        })
    }

    fn append(&mut self, buf: &[u8], needed: usize) -> io::Result<()> {
        let direct = MAX_DIRECT_KPROOF_BYTES as usize;
        if needed > direct && self.file.is_none() {
            let mut file = tempfile::tempfile()?;
            file.write_all(&self.bytes)?;
            self.bytes = Vec::new();
            self.file = Some(file);
        }
        if let Some(file) = &mut self.file {
            file.write_all(buf)?;
        } else {
            if needed > self.bytes.capacity() {
                let capacity = needed.max(self.bytes.capacity().saturating_mul(2));
                self.bytes
                    .try_reserve_exact(capacity.min(self.limit).min(direct) - self.len)
                    .map_err(|_| io::ErrorKind::OutOfMemory)?;
            }
            self.bytes.extend_from_slice(buf);
        }
        self.len = needed;
        Ok(())
    }

    fn submission(self, size: u64, digest: String, encoding: BlobEncoding) -> Submission {
        let report = KproofReport {
            kproof_sha256: digest,
            kproof_size_bytes: size,
            encoding,
            encoded_size_bytes: self.len as u64,
        };
        debug_assert_eq!(report.is_chunked(), self.file.is_some());
        let mut submission = Submission::from(EdgeResult::KproofUploaded(report));
        if let Some(file) = self.file {
            submission.chunk_file = Some(file);
        } else {
            submission.attachments.push((PART_KPROOF, self.bytes));
        }
        submission
    }
}

impl Write for PackedBody {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let needed = self.len.saturating_add(buf.len());
        if needed > self.limit {
            self.not_smaller = true;
            return Err(io::Error::other(
                "compression did not reduce the certificate",
            ));
        }
        self.append(buf, needed)
            .inspect_err(|_| self.storage_failed = true)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// 放在 BufReader 之下，连同已预读但解码器尚未消费的字节一起计入摘要。
struct RawInput<R> {
    source: R,
    digest: Sha256,
    len: u64,
    failed: bool,
}

impl<R: Read> Read for RawInput<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = loop {
            match self.source.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    self.failed = true;
                    return Err(e);
                }
                Ok(n) => break n,
            }
        };
        self.digest.update(&buf[..n]);
        self.len += n as u64;
        Ok(n)
    }
}

fn unreadable_certificate() -> Submission {
    infra_fault(FailureClass::Environment, "cannot read the certificate")
}

fn storage_fault(error: io::Error) -> Submission {
    use std::io::ErrorKind::{OutOfMemory, QuotaExceeded, StorageFull};
    let class = match error.kind() {
        OutOfMemory | QuotaExceeded | StorageFull => FailureClass::ResourceLimit,
        _ => FailureClass::Environment,
    };
    infra_fault(class, "cannot store the certificate for upload")
}

fn write_encoded(
    input: &mut impl BufRead,
    output: &mut PackedBody,
    size: u64,
    encoding: BlobEncoding,
) -> io::Result<()> {
    match encoding {
        BlobEncoding::Identity => {
            io::copy(input, output)?;
        }
        BlobEncoding::Zstd => {
            let mut encoder = zstd::stream::write::Encoder::new(output, 3)?;
            encoder.set_pledged_src_size(Some(size))?;
            io::copy(input, &mut encoder)?;
            encoder.finish()?;
        }
        BlobEncoding::KproofZ2 => {
            // 单帧 zstd-1。内层变换后的长度事先未知，不能用原文长度作承诺。
            let mut encoder = zstd::stream::write::Encoder::new(output, 1)?;
            encode_kpz2_io(input, &mut encoder)?;
            encoder.finish()?;
        }
    }
    Ok(())
}

pub(super) fn upload(
    path: &Path,
    use_kpz2: bool,
    prefer_identity: bool,
) -> Result<Submission, Submission> {
    let (mut file, size) = open_regular_file(path).map_err(|_| unreadable_certificate())?;
    encode_certificate(&mut file, size, use_kpz2, prefer_identity)
}

fn encode_certificate(
    file: &mut (impl Read + Seek),
    size: u64,
    use_kpz2: bool,
    prefer_identity: bool,
) -> Result<Submission, Submission> {
    use BlobEncoding::{Identity, KproofZ2, Zstd};
    if size > MAX_KPROOF_BYTES {
        return Err(infra_fault(
            FailureClass::ResourceLimit,
            &format!("the certificate has {size} bytes, more than the center accepts"),
        ));
    }
    let invalid = || {
        infra_fault(
            FailureClass::Environment,
            "the exporter wrote something else than a certificate",
        )
    };
    if size < KPROOF_MAGIC.len() as u64 {
        return Err(invalid());
    }
    let mut encoding = if prefer_identity {
        Identity
    } else if use_kpz2 && size >= KPROOF_Z2_MIN_BYTES {
        KproofZ2
    } else {
        Zstd
    };
    let mut expected = None;
    loop {
        let mut magic = [0; KPROOF_MAGIC.len()];
        file.read_exact(&mut magic)
            .map_err(|_| unreadable_certificate())?;
        if &magic != KPROOF_MAGIC {
            return Err(invalid());
        }
        // 多读一字节以检出增长，不跟随不断追加的输出。
        let rest = (&mut *file).take(size - magic.len() as u64 + 1);
        let mut raw = RawInput {
            source: io::Cursor::new(magic).chain(rest),
            digest: Sha256::new(),
            len: 0,
            failed: false,
        };
        let mut packed = PackedBody::for_encoding(size, encoding).map_err(storage_fault)?;
        let mut input = BufReader::with_capacity(BLOCK.min(size as usize), &mut raw);
        let result = write_encoded(&mut input, &mut packed, size, encoding);
        if input.get_ref().failed {
            return Err(unreadable_certificate());
        }
        let retry = match result {
            Ok(()) => false,
            Err(e) if packed.storage_failed => return Err(storage_fault(e)),
            Err(_) if encoding != Identity && packed.not_smaller => true,
            Err(e)
                if encoding == KproofZ2
                    && matches!(
                        e.kind(),
                        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
                    ) =>
            {
                true
            }
            Err(_) => return Err(unreadable_certificate()),
        };
        if retry {
            // 即使 KPZ2 在前几字节就不能编码，重读时也要核对完整原文。
            io::copy(&mut input, &mut io::sink()).map_err(|_| unreadable_certificate())?;
        }
        if !matches!(input.read(&mut [0]), Ok(0)) || raw.len != size {
            return Err(unreadable_certificate());
        }
        let digest = hex::encode(raw.digest.finalize());
        if expected.as_ref().is_some_and(|first| first != &digest) {
            return Err(unreadable_certificate());
        }
        if !retry {
            return Ok(packed.submission(size, digest, encoding));
        }
        expected = Some(digest);
        encoding = if encoding == KproofZ2 { Zstd } else { Identity };
        file.rewind().map_err(|_| unreadable_certificate())?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pmev_contract::kpz2::{encode_kpz2_stream, Kpz2StreamDecoder, DEFAULT_BLOCK_EXPRS};
    use std::path::PathBuf;
    use std::time::Instant;

    /// 同中心的解码顺序，逐段比对，不再为大凭证分配一份解压输出。
    struct Expected<'a>(&'a [u8]);

    impl Write for Expected<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            assert!(self.0.starts_with(buf));
            self.0 = &self.0[buf.len()..];
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn round_trip(raw: &[u8], kpz2: bool, local: bool, want: BlobEncoding) -> KproofReport {
        let size = raw.len() as u64;
        let mut upload = encode_certificate(&mut io::Cursor::new(raw), size, kpz2, local).unwrap();
        let EdgeResult::KproofUploaded(report) = *upload.result else {
            panic!("missing certificate");
        };
        assert_eq!(report.encoding, want);
        assert_eq!(report.kproof_size_bytes, size);
        assert_eq!(report.kproof_sha256, hex::encode(Sha256::digest(raw)));
        assert_eq!(report.is_chunked(), upload.chunk_file.is_some());
        let mut input: Box<dyn Read> = if let Some(mut file) = upload.chunk_file {
            assert!(upload.attachments.is_empty());
            assert_eq!(file.metadata().unwrap().len(), report.encoded_size_bytes);
            file.rewind().unwrap();
            Box::new(file)
        } else {
            assert_eq!(upload.attachments.len(), 1);
            let (name, body) = upload.attachments.pop().unwrap();
            assert_eq!(name, PART_KPROOF);
            assert_eq!(body.len() as u64, report.encoded_size_bytes);
            assert!(body.capacity() <= MAX_DIRECT_KPROOF_BYTES as usize);
            Box::new(io::Cursor::new(body))
        };
        let mut checked = Expected(raw);
        match want {
            BlobEncoding::Identity => {
                io::copy(&mut input, &mut checked).unwrap();
            }
            BlobEncoding::Zstd => {
                let mut decoder = zstd::stream::write::Decoder::new(&mut checked).unwrap();
                decoder.window_log_max(24).unwrap();
                io::copy(&mut input, &mut decoder).unwrap();
                decoder.flush().unwrap();
            }
            BlobEncoding::KproofZ2 => {
                let inner = Kpz2StreamDecoder::new(&mut checked);
                let mut decoder = zstd::stream::write::Decoder::new(inner).unwrap();
                decoder.window_log_max(24).unwrap();
                io::copy(&mut input, &mut decoder).unwrap();
                // Flush zstd's final output block before checking KPZ2 EOF,
                // exactly as the server does in edge_api::upload.
                decoder.flush().unwrap();
                decoder.into_inner().finish().map_err(|(_, e)| e).unwrap();
            }
        }
        assert!(checked.0.is_empty());
        report
    }

    #[test]
    fn certificate_encoding_round_trips_across_partial_blocks() {
        let mut raw = vec![0; 4 * BLOCK + 17];
        raw[..KPROOF_MAGIC.len()].copy_from_slice(KPROOF_MAGIC);
        blake3::Hasher::new()
            .finalize_xof()
            .fill(&mut raw[1024..130_000]);
        let report = round_trip(&raw, false, false, BlobEncoding::Zstd);
        assert!(report.encoded_size_bytes < report.kproof_size_bytes);
    }

    #[test]
    fn kpz2_requires_negotiation_and_minimum_size_and_never_overrides_loopback() {
        // 只模拟传输格式。表中只有匿名名称和零宇宙，表达式表为空。
        let mut raw = KPROOF_MAGIC.to_vec();
        raw.extend_from_slice(&[1, 1, 0]);
        raw.resize(KPROOF_Z2_MIN_BYTES as usize, 0);
        round_trip(&raw[..raw.len() - 1], true, false, BlobEncoding::Zstd);
        round_trip(&raw, false, false, BlobEncoding::Zstd);
        round_trip(&raw, true, false, BlobEncoding::KproofZ2);
        round_trip(&raw, true, true, BlobEncoding::Identity);
        // 空名称表及在名称中提前结束都要退回 zstd-3。
        raw[5] = 0;
        round_trip(&raw, true, false, BlobEncoding::Zstd);
        raw[5..11].copy_from_slice(&[2, 1, 0, 0x80, 0x80, 2]);
        round_trip(&raw, true, false, BlobEncoding::Zstd);
        // 名称正好在文件末尾结束，读取下一张表的第一个字节会得到 UnexpectedEof。
        let mut prefix = vec![2, 1, 0];
        put_varint(&mut prefix, raw.len() as u64 - 11);
        raw[5..11].copy_from_slice(&prefix);
        round_trip(&raw, true, false, BlobEncoding::Zstd);
    }

    #[test]
    fn neither_compressor_may_expand_an_incompressible_certificate() {
        let mut raw = KPROOF_MAGIC.to_vec();
        raw.extend_from_slice(&[1, 1, 0]);
        raw.resize(BLOCK + 1, 0);
        blake3::Hasher::new().finalize_xof().fill(&mut raw[8..]);
        assert!(encode_kpz2_stream(&raw).is_ok());
        round_trip(&raw, true, false, BlobEncoding::Identity);
    }

    #[test]
    fn known_chunked_identity_never_allocates_a_direct_prefix() {
        let above = MAX_DIRECT_KPROOF_BYTES + 1;
        let mut body = PackedBody::for_encoding(above, BlobEncoding::Identity).unwrap();
        body.write_all(KPROOF_MAGIC).unwrap();
        assert_eq!(body.bytes.capacity(), 0);
        assert_eq!(
            body.file.unwrap().metadata().unwrap().len(),
            KPROOF_MAGIC.len() as u64
        );
        for (size, mode) in [
            (MAX_DIRECT_KPROOF_BYTES, BlobEncoding::Identity),
            (above, BlobEncoding::Zstd),
            (above, BlobEncoding::KproofZ2),
        ] {
            let mut body = PackedBody::for_encoding(size, mode).unwrap();
            body.write_all(KPROOF_MAGIC).unwrap();
            assert!(body.file.is_none());
            assert_eq!(body.bytes, KPROOF_MAGIC);
        }
    }

    #[test]
    fn encoded_bytes_spill_only_above_the_direct_limit() {
        let mut packed = PackedBody {
            limit: MAX_DIRECT_KPROOF_BYTES as usize + 1,
            ..PackedBody::default()
        };
        let block = vec![42; BLOCK];
        for _ in 0..MAX_DIRECT_KPROOF_BYTES as usize / BLOCK {
            packed.write_all(&block).unwrap();
        }
        assert!(packed.file.is_none());
        assert_eq!(packed.bytes.len(), MAX_DIRECT_KPROOF_BYTES as usize);
        packed.write_all(&[17]).unwrap();
        assert_eq!(packed.bytes.capacity(), 0);
        assert!(packed.write_all(&[18]).is_err());
        assert!(packed.not_smaller && !packed.storage_failed);
        let file = packed.file.unwrap();
        assert_eq!(file.metadata().unwrap().len(), MAX_DIRECT_KPROOF_BYTES + 1);
    }

    fn put_varint(raw: &mut Vec<u8>, mut value: u64) {
        while value >= 128 {
            raw.push((value as u8) | 0x80);
            value >>= 7;
        }
        raw.push(value as u8);
    }

    #[test]
    fn compressed_chunked_certificate_round_trips_from_the_temporary_file() {
        // 三个合法 KPZ2 块各含一个 6 MiB 高熵字面量，其余为可压缩的变量。
        let mut raw = Vec::with_capacity(19 * 1024 * 1024);
        raw.extend_from_slice(KPROOF_MAGIC);
        raw.extend_from_slice(&[1, 1]);
        put_varint(&mut raw, 2 * DEFAULT_BLOCK_EXPRS + 1);
        let mut random = blake3::Hasher::new().finalize_xof();
        for index in 0..3 {
            raw.push(8);
            let n = 6 * 1024 * 1024;
            put_varint(&mut raw, n as u64);
            let start = raw.len();
            raw.resize(start + n, 0);
            random.fill(&mut raw[start..]);
            if index != 2 {
                raw.resize(raw.len() + (DEFAULT_BLOCK_EXPRS as usize - 1) * 2, 0);
            }
        }
        raw.push(0);
        for (kpz2, local, encoding) in [
            (true, false, BlobEncoding::KproofZ2),
            (false, false, BlobEncoding::Zstd),
            (true, true, BlobEncoding::Identity),
        ] {
            let report = round_trip(&raw, kpz2, local, encoding);
            assert!(report.is_chunked());
            assert_eq!(report.chunk_count(), 3);
        }
    }

    #[test]
    fn retries_recheck_even_an_unparsed_suffix_on_the_same_handle() {
        struct Changed(io::Cursor<Vec<u8>>);
        impl Read for Changed {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0.read(buf)
            }
        }
        impl Seek for Changed {
            fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
                *self.0.get_mut().last_mut().unwrap() ^= 1;
                self.0.seek(pos)
            }
        }
        // 短凭证压缩无收益，长凭证在名称表开头就退回 zstd。
        for (n, kpz2) in [(6, false), (3 * BLOCK + 1, true)] {
            let mut raw = KPROOF_MAGIC.to_vec();
            raw.resize(n, 0);
            let mut file = Changed(io::Cursor::new(raw));
            let fault = encode_certificate(&mut file, n as u64, kpz2, false).unwrap_err();
            assert!(matches!(*fault.result, EdgeResult::InfraFault(ref f)
                if f.failure_class == FailureClass::Environment));
            assert!(fault.attachments.is_empty() && fault.chunk_file.is_none());
        }
    }

    #[test]
    fn invalid_size_magic_and_source_io_fail_closed() {
        for (declared, bytes) in [
            (5, &b"KPRF\x01x"[..]),
            (7, &b"KPRF\x01x"[..]),
            (5, &b"other"[..]),
            (4, &b"KPRF"[..]),
        ] {
            for local in [true, false] {
                let mut file = io::Cursor::new(bytes);
                assert!(encode_certificate(&mut file, declared, false, local).is_err());
            }
        }
        struct Broken(usize, io::ErrorKind);
        impl Read for Broken {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 => {
                        buf.copy_from_slice(KPROOF_MAGIC);
                        Ok(buf.len())
                    }
                    2 => Err(self.1.into()),
                    _ => panic!("retried a source I/O error"),
                }
            }
        }
        impl Seek for Broken {
            fn seek(&mut self, _: io::SeekFrom) -> io::Result<u64> {
                panic!("unexpected retry");
            }
        }
        let mut file = Broken(0, io::ErrorKind::PermissionDenied);
        let fault = encode_certificate(&mut file, MAX_KPROOF_BYTES + 1, true, false).unwrap_err();
        assert_eq!(file.0, 0);
        assert!(matches!(*fault.result, EdgeResult::InfraFault(ref f)
            if f.failure_class == FailureClass::ResourceLimit));
        for kind in [
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::PermissionDenied,
        ] {
            let mut file = Broken(0, kind);
            let fault =
                encode_certificate(&mut file, KPROOF_Z2_MIN_BYTES, true, false).unwrap_err();
            assert_eq!(file.0, 2);
            assert!(matches!(*fault.result, EdgeResult::InfraFault(ref f)
                if f.failure_class == FailureClass::Environment));
        }
    }

    #[cfg(unix)]
    #[test]
    fn certificate_symlinks_and_pipes_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::write(&real, KPROOF_MAGIC).unwrap();
        let link = dir.path().join("link.kproof");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(upload(&link, true, false).is_err());
        let fifo = dir.path().join("pipe.kproof");
        if std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success())
        {
            assert!(upload(&fifo, true, false).is_err());
        }
    }

    /// 固定 0.2.0 整块压缩的协商顺序，供独立进程测量峰值 RSS。
    fn bulk_reference(raw: Vec<u8>, kpz2: bool, local: bool) -> (BlobEncoding, Vec<u8>) {
        if local {
            return (BlobEncoding::Identity, raw);
        }
        if kpz2 && raw.len() as u64 >= KPROOF_Z2_MIN_BYTES {
            if let Some(packed) = encode_kpz2_stream(&raw)
                .ok()
                .and_then(|inner| zstd::bulk::compress(&inner, 1).ok())
                .filter(|packed| packed.len() < raw.len())
            {
                return (BlobEncoding::KproofZ2, packed);
            }
        }
        match zstd::bulk::compress(&raw, 3)
            .ok()
            .filter(|packed| packed.len() < raw.len())
        {
            Some(packed) => (BlobEncoding::Zstd, packed),
            None => (BlobEncoding::Identity, raw),
        }
    }

    fn fixture(path: &Path, kpz2: bool, percent: usize) {
        assert!(percent <= 100);
        let mut file = fs::File::create_new(path).unwrap();
        let mut random = blake3::Hasher::new().finalize_xof();
        let mut block = vec![0; BLOCK];
        if kpz2 {
            // 仅用于传输测量。每个 4 MiB 块含一个长字面量和若干变量，
            // 使基准真正走 KPZ2，避免把随机字节的回退路径算作 KPZ2。
            let mut header = KPROOF_MAGIC.to_vec();
            header.extend_from_slice(&[1, 1]);
            put_varint(&mut header, 32 * DEFAULT_BLOCK_EXPRS);
            file.write_all(&header).unwrap();
            let vars = vec![0; 2 * (DEFAULT_BLOCK_EXPRS as usize - 1)];
            for index in 0..32 {
                let overhead = if index == 0 { header.len() } else { 0 };
                let mut left = 4 * 1024 * 1024 - vars.len() - 5 - overhead;
                let mut tag = vec![8];
                put_varint(&mut tag, left as u64);
                assert_eq!(tag.len(), 5);
                file.write_all(&tag).unwrap();
                while left != 0 {
                    let n = left.min(BLOCK);
                    block[..n].fill(0);
                    random.fill(&mut block[..n * percent / 100]);
                    file.write_all(&block[..n]).unwrap();
                    left -= n;
                }
                file.write_all(&vars).unwrap();
            }
        } else {
            for index in 0..1024 {
                random.fill(&mut block[..BLOCK * percent / 100]);
                if index == 0 {
                    block[..KPROOF_MAGIC.len()].copy_from_slice(KPROOF_MAGIC);
                }
                file.write_all(&block).unwrap();
            }
        }
    }

    /// 每个用例单独运行。PMEV_UPLOAD_BENCH_FILE 指向真实导出文件，
    /// 未设时用 128 MiB 合成数据，PMEV_UPLOAD_BENCH_RANDOM_PERCENT 默认 25。
    fn measure_certificate_upload(bulk: bool) {
        let mode = std::env::var("PMEV_UPLOAD_BENCH_MODE").unwrap_or_else(|_| "zstd".into());
        let (kpz2, local) = match mode.as_str() {
            "kpz2" => (true, false),
            "zstd" => (false, false),
            "identity" => (false, true),
            _ => panic!("PMEV_UPLOAD_BENCH_MODE must be kpz2, zstd or identity"),
        };
        let dir = tempfile::tempdir().unwrap();
        let path = match std::env::var_os("PMEV_UPLOAD_BENCH_FILE") {
            Some(path) => PathBuf::from(path),
            None => {
                let path = dir.path().join("fixture");
                let percent = std::env::var("PMEV_UPLOAD_BENCH_RANDOM_PERCENT")
                    .map_or(25, |v| v.parse::<usize>().unwrap());
                fixture(&path, kpz2, percent);
                path
            }
        };
        let start = Instant::now();
        let (size, digest, encoding, encoded, capacity, spilled) = if bulk {
            let raw = read_output(&path, MAX_KPROOF_BYTES).unwrap();
            assert!(raw.starts_with(KPROOF_MAGIC));
            let digest = hex::encode(Sha256::digest(&raw));
            let size = raw.len() as u64;
            let (encoding, body) = bulk_reference(raw, kpz2, local);
            (
                size,
                digest,
                encoding,
                body.len() as u64,
                body.capacity(),
                false,
            )
        } else {
            let submission = upload(&path, kpz2, local).unwrap();
            let EdgeResult::KproofUploaded(report) = *submission.result else {
                panic!("missing certificate");
            };
            let capacity = submission.attachments.first().map_or(0, |p| p.1.capacity());
            let spilled = submission.chunk_file.is_some();
            assert_eq!(spilled, report.is_chunked());
            (
                report.kproof_size_bytes,
                report.kproof_sha256,
                report.encoding,
                report.encoded_size_bytes,
                capacity,
                spilled,
            )
        };
        eprintln!(
            "bulk={bulk} input={size} encoded={encoded} capacity={capacity} sha256={digest} elapsed_ms={:.3} mode={mode} encoding={encoding:?} spilled={spilled}",
            start.elapsed().as_secs_f64() * 1000.0
        );
    }

    #[test]
    #[ignore = "standalone reference for peak RSS and throughput"]
    fn bench_certificate_upload_bulk() {
        measure_certificate_upload(true);
    }

    #[test]
    #[ignore = "standalone streaming encoder for peak RSS and throughput"]
    fn bench_certificate_upload_stream() {
        measure_certificate_upload(false);
    }
}
