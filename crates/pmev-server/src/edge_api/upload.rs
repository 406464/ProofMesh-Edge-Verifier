//! Receives the multipart bodies of `submit-result` and `kproof-chunk` without buffering
//! attachments.
//!
//! The announcement (`meta`) must come first. Until the caller has checked it, the
//! client can send no more than it may contain; afterwards the budget grows by the
//! announced sizes. Attachments are unpacked, hashed and written to a temporary file
//! that disappears unless the caller keeps it.

use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap};
use futures_util::StreamExt;
use multer::{Field, Multipart};
use pmev_contract::edge_v2::{
    BlobEncoding, KproofReport, MAX_DIRECT_KPROOF_BYTES, PART_CHUNK, PART_KPROOF, PART_META,
};
use pmev_contract::kpz2::Kpz2StreamDecoder;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::future::Future;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{ready, Poll};
use std::time::Duration;
use tempfile::NamedTempFile;
use tokio::sync::mpsc;
use tokio::time::{timeout, timeout_at, Instant};

pub const MAX_META_BYTES: usize = 64 * 1024;
/// Boundary, part headers and line breaks around one part.
const PART_OVERHEAD: u64 = 4 * 1024;
const DISCARD_WAIT: Duration = Duration::from_secs(20);
const MAX_UPLOAD_BYTES: u64 = 128 * 1024 + MAX_DIRECT_KPROOF_BYTES;
/// Large enough for every level up to 19 and far below what a hostile frame can ask for.
const MAX_ZSTD_WINDOW_LOG: u32 = 24;
const TEMP_PREFIX: &str = ".upload-";
pub const HEAD_BYTES: usize = 16;
const COPY_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadError {
    /// Malformed, cut off, or different from what was announced.
    Invalid,
    TooLarge,
    Timeout,
    /// The local disk failed.
    Storage,
}

/// One announced attachment. Sizes were bounded by the contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartSpec {
    pub name: &'static str,
    pub sha256: String,
    pub size: u64,
    pub encoding: BlobEncoding,
    pub encoded_size: u64,
}

impl PartSpec {
    fn plain(name: &'static str, sha256: &str, size: u64) -> Self {
        Self {
            name,
            sha256: sha256.to_owned(),
            size,
            encoding: BlobEncoding::Identity,
            encoded_size: size,
        }
    }

    pub fn kproof(report: &KproofReport) -> Self {
        Self {
            encoding: report.encoding,
            encoded_size: report.encoded_size_bytes,
            ..Self::plain(PART_KPROOF, &report.kproof_sha256, report.kproof_size_bytes)
        }
    }

    /// A chunk is stored as it was sent.
    pub fn chunk(sha256: &str, size: u64) -> Self {
        Self::plain(PART_CHUNK, sha256, size)
    }
}

/// A complete attachment whose size and digest match the announcement. Dropping it
/// deletes the file.
#[derive(Debug)]
pub struct StoredPart {
    pub file: NamedTempFile,
    /// The first bytes, up to [`HEAD_BYTES`].
    pub head: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
pub struct UploadTimeouts {
    /// Longest pause between two pieces of the body.
    pub idle: Duration,
    pub total: Duration,
}

#[derive(Clone, Copy)]
struct Clock {
    idle: Duration,
    end: Instant,
}

/// Bytes that may still be taken from the connection. The parser reads ahead as far
/// as it can, so an empty budget pauses the stream instead of failing it. Only a
/// caller that cannot continue without more bytes reports the excess.
struct Meter {
    left: AtomicU64,
    paused: AtomicBool,
}

impl Meter {
    fn grant(&self, bytes: u64) {
        self.left.fetch_add(bytes, Ordering::Relaxed);
        self.paused.store(false, Ordering::Relaxed);
    }

    async fn step<T>(
        &self,
        clock: Clock,
        read: impl Future<Output = multer::Result<T>>,
    ) -> Result<T, UploadError> {
        tokio::pin!(read);
        let within_budget = std::future::poll_fn(|cx| match read.as_mut().poll(cx) {
            Poll::Ready(result) => Poll::Ready(result.map_err(|_| UploadError::Invalid)),
            Poll::Pending if self.paused.load(Ordering::Relaxed) => {
                Poll::Ready(Err(UploadError::TooLarge))
            }
            Poll::Pending => Poll::Pending,
        });
        timeout_at(clock.end.min(Instant::now() + clock.idle), within_budget)
            .await
            .map_err(|_| UploadError::Timeout)?
    }
}

pub struct Upload {
    multipart: Multipart<'static>,
    meter: Arc<Meter>,
    clock: Clock,
}

impl Upload {
    /// Read the announcement. Call this only after authentication.
    pub async fn open(
        headers: &HeaderMap,
        body: Body,
        timeouts: UploadTimeouts,
    ) -> Result<(Vec<u8>, Self), UploadError> {
        let boundary = headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| multer::parse_boundary(value).ok())
            .filter(|boundary| (1..=70).contains(&boundary.len()))
            .ok_or(UploadError::Invalid)?;
        let meter = Arc::new(Meter {
            left: AtomicU64::new(MAX_META_BYTES as u64 + PART_OVERHEAD),
            paused: AtomicBool::new(false),
        });
        let metered = {
            let meter = meter.clone();
            let mut data = body.into_data_stream();
            futures_util::stream::poll_fn(move |cx| {
                let left = meter.left.load(Ordering::Relaxed);
                if left == 0 {
                    // Polled again by `step` after the budget has grown.
                    meter.paused.store(true, Ordering::Relaxed);
                    return Poll::Pending;
                }
                let next = ready!(data.poll_next_unpin(cx));
                if let Some(Ok(chunk)) = &next {
                    let rest = left.saturating_sub(chunk.len() as u64);
                    meter.left.store(rest, Ordering::Relaxed);
                }
                Poll::Ready(next)
            })
        };
        let mut upload = Self {
            multipart: Multipart::new(metered, boundary),
            meter,
            clock: Clock {
                idle: timeouts.idle,
                end: Instant::now() + timeouts.total,
            },
        };
        let mut field = upload.expect_part(PART_META).await?;
        let mut meta = Vec::new();
        while let Some(chunk) = upload.next_chunk(&mut field).await? {
            if meta.len() + chunk.len() > MAX_META_BYTES {
                return Err(UploadError::TooLarge);
            }
            meta.extend_from_slice(&chunk);
        }
        drop(field);
        Ok((meta, upload))
    }

    /// Receive exactly the announced attachments, in order, into files in `dir`.
    pub async fn receive(
        mut self,
        specs: Vec<PartSpec>,
        dir: &Path,
    ) -> Result<Vec<StoredPart>, UploadError> {
        // More than announced is not what was announced, whichever check sees it first.
        // `TooLarge` is for announcements beyond a limit; nodes report that as a fault.
        let result = match self.receive_parts(specs, dir).await {
            Err(UploadError::TooLarge) => Err(UploadError::Invalid),
            result => result,
        };
        if result.is_err() {
            self.discard().await;
        }
        result
    }

    async fn receive_parts(
        &mut self,
        specs: Vec<PartSpec>,
        dir: &Path,
    ) -> Result<Vec<StoredPart>, UploadError> {
        let budget = specs
            .iter()
            .fold(PART_OVERHEAD, |sum, spec| {
                sum.saturating_add(spec.encoded_size)
                    .saturating_add(PART_OVERHEAD)
            })
            .min(MAX_UPLOAD_BYTES);
        self.meter.grant(budget);
        let mut stored = Vec::with_capacity(specs.len());
        for spec in specs {
            let mut field = self.expect_part(spec.name).await?;
            let (chunks, writer) = part_writer(spec, dir);
            // The writer sees the channel close when feeding ends, for whatever reason
            // and even if this future is dropped, and then removes an incomplete file.
            let fed = self.feed(&mut field, chunks).await;
            let written = writer.await.map_err(|_| UploadError::Storage)?;
            fed?;
            stored.push(written?);
        }
        let next = self.meter.step(self.clock, self.multipart.next_field());
        match next.await? {
            None => Ok(stored),
            Some(_) => Err(UploadError::Invalid),
        }
    }

    /// Read and discard the rest of the body, within limits. Answering while the
    /// client still sends could reset the connection and lose the answer.
    pub async fn discard(mut self) {
        self.meter.grant(MAX_UPLOAD_BYTES);
        let _ = timeout(DISCARD_WAIT, async {
            while let Ok(Some(_)) = self.multipart.next_field().await {}
        })
        .await;
    }

    async fn feed(
        &self,
        field: &mut Field<'static>,
        chunks: mpsc::Sender<Bytes>,
    ) -> Result<(), UploadError> {
        while let Some(chunk) = self.next_chunk(field).await? {
            // The writer gave up; it reports why.
            if chunks.send(chunk).await.is_err() {
                break;
            }
        }
        Ok(())
    }

    async fn expect_part(&mut self, name: &str) -> Result<Field<'static>, UploadError> {
        let next = self.meter.step(self.clock, self.multipart.next_field());
        match next.await? {
            Some(field) if field.name() == Some(name) => Ok(field),
            _ => Err(UploadError::Invalid),
        }
    }

    async fn next_chunk(&self, field: &mut Field<'static>) -> Result<Option<Bytes>, UploadError> {
        self.meter.step(self.clock, field.chunk()).await
    }
}

/// Remove files a crashed process left behind.
pub fn clean_directory(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let ours = entry.file_name().to_string_lossy().starts_with(TEMP_PREFIX);
        if ours && entry.file_type()?.is_file() {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Hashes and stores output, and refuses to grow past the announced size.
struct Sink {
    file: NamedTempFile,
    hasher: Sha256,
    size: u64,
    limit: u64,
    head: Vec<u8>,
    disk_failed: bool,
}

impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.limit - self.size {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if let Err(error) = self.file.write_all(bytes) {
            self.disk_failed = true;
            return Err(error);
        }
        self.hasher.update(bytes);
        self.size += bytes.len() as u64;
        let missing = HEAD_BYTES.saturating_sub(self.head.len()).min(bytes.len());
        self.head.extend_from_slice(&bytes[..missing]);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum Unpack {
    Identity(Sink),
    Zstd(Box<zstd::stream::write::Decoder<'static, Sink>>),
    KproofZ2(Box<zstd::stream::write::Decoder<'static, Kpz2StreamDecoder<Sink>>>),
}

impl Unpack {
    fn new(encoding: BlobEncoding, sink: Sink) -> io::Result<Self> {
        Ok(match encoding {
            BlobEncoding::Identity => Self::Identity(sink),
            BlobEncoding::Zstd => {
                let mut decoder = zstd::stream::write::Decoder::new(sink)?;
                decoder.window_log_max(MAX_ZSTD_WINDOW_LOG)?;
                Self::Zstd(Box::new(decoder))
            }
            BlobEncoding::KproofZ2 => {
                let mut decoder = zstd::stream::write::Decoder::new(Kpz2StreamDecoder::new(sink))?;
                decoder.window_log_max(MAX_ZSTD_WINDOW_LOG)?;
                Self::KproofZ2(Box::new(decoder))
            }
        })
    }

    fn writer(&mut self) -> &mut dyn Write {
        match self {
            Self::Identity(sink) => sink,
            Self::Zstd(decoder) => decoder,
            Self::KproofZ2(decoder) => decoder,
        }
    }

    fn finish_into_sink(self, already_failed: bool) -> (Sink, io::Result<()>) {
        match self {
            Self::Identity(sink) => (sink, Ok(())),
            Self::Zstd(decoder) => (decoder.into_inner(), Ok(())),
            Self::KproofZ2(decoder) => {
                let kpz2 = decoder.into_inner();
                if already_failed {
                    (kpz2.into_inner(), Ok(()))
                } else {
                    match kpz2.finish() {
                        Ok(sink) => (sink, Ok(())),
                        Err((sink, err)) => (sink, Err(err)),
                    }
                }
            }
        }
    }
}

/// Shared streaming decoder for authenticated multipart and R2 transports.
/// A dropped sender terminates the writer and removes incomplete staging files.
pub(super) fn part_writer(
    spec: PartSpec,
    dir: &Path,
) -> (
    mpsc::Sender<Bytes>,
    tokio::task::JoinHandle<Result<StoredPart, UploadError>>,
) {
    let (chunks, mut input) = mpsc::channel(4);
    let dir = dir.to_owned();
    let writer = tokio::task::spawn_blocking(move || {
        store_part(|| input.blocking_recv().map(Ok), spec, &dir)
    });
    (chunks, writer)
}

/// Unpack and check an attachment that arrived in several files.
pub fn join(files: Vec<File>, spec: PartSpec, dir: &Path) -> Result<StoredPart, UploadError> {
    let mut files = files.into_iter();
    let mut current = files.next();
    let next = || loop {
        let mut piece = Vec::with_capacity(COPY_BYTES);
        let read = current
            .as_mut()?
            .take(COPY_BYTES as u64)
            .read_to_end(&mut piece);
        match read {
            Ok(0) => current = files.next(),
            read => return Some(read.map(|_| Bytes::from(piece))),
        }
    };
    store_part(next, spec, dir)
}

fn store_part(
    mut next: impl FnMut() -> Option<io::Result<Bytes>>,
    spec: PartSpec,
    dir: &Path,
) -> Result<StoredPart, UploadError> {
    let disk = |error: io::Error| {
        tracing::error!(kind = ?error.kind(), "cannot store an upload");
        UploadError::Storage
    };
    let file = tempfile::Builder::new()
        .prefix(TEMP_PREFIX)
        .tempfile_in(dir)
        .map_err(disk)?;
    let sink = Sink {
        file,
        hasher: Sha256::new(),
        size: 0,
        limit: spec.size,
        head: Vec::new(),
        disk_failed: false,
    };
    let mut unpack = Unpack::new(spec.encoding, sink).map_err(disk)?;
    let mut received: u64 = 0;
    let mut unpacked = Ok(());
    while let Some(chunk) = next() {
        let chunk = chunk.map_err(disk)?;
        received += chunk.len() as u64;
        if received > spec.encoded_size {
            return Err(UploadError::Invalid);
        }
        unpacked = unpack.writer().write_all(&chunk);
        if unpacked.is_err() {
            break;
        }
    }
    if unpacked.is_ok() {
        unpacked = unpack.writer().flush();
    }
    let (sink, finish_res) = unpack.finish_into_sink(unpacked.is_err());
    let unpacked = unpacked.and(finish_res);
    if let Err(error) = unpacked {
        return Err(if sink.disk_failed {
            disk(error)
        } else {
            UploadError::Invalid
        });
    }
    if received != spec.encoded_size
        || sink.size != spec.size
        || !hex_matches(&sink.hasher.finalize(), &spec.sha256)
    {
        return Err(UploadError::Invalid);
    }
    sink.file.as_file().sync_all().map_err(disk)?;
    Ok(StoredPart {
        file: sink.file,
        head: sink.head,
    })
}

fn hex_matches(digest: &[u8], expected: &str) -> bool {
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    hex == expected
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMEOUTS: UploadTimeouts = UploadTimeouts {
        idle: Duration::from_millis(300),
        total: Duration::from_secs(5),
    };

    fn hex(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn spec(plain: &[u8], encoded: &[u8], encoding: BlobEncoding) -> PartSpec {
        PartSpec::kproof(&KproofReport {
            kproof_sha256: hex(plain),
            kproof_size_bytes: plain.len() as u64,
            encoding,
            encoded_size_bytes: encoded.len() as u64,
        })
    }

    fn part(name: &str, bytes: &[u8]) -> Vec<u8> {
        let mut out =
            format!("--XX\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n").into_bytes();
        out.extend_from_slice(bytes);
        out.extend_from_slice(b"\r\n");
        out
    }

    fn form(parts: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out: Vec<u8> = parts.iter().flat_map(|(n, b)| part(n, b)).collect();
        out.extend_from_slice(b"--XX--\r\n");
        out
    }

    /// Small chunks, so budgets are enforced while streaming.
    fn body(bytes: Vec<u8>) -> Body {
        let chunks: Vec<io::Result<Bytes>> = bytes
            .chunks(8 * 1024)
            .map(|chunk| Ok(Bytes::copy_from_slice(chunk)))
            .collect();
        Body::from_stream(futures_util::stream::iter(chunks))
    }

    fn headers() -> HeaderMap {
        let mut map = HeaderMap::new();
        map.insert(
            header::CONTENT_TYPE,
            "multipart/form-data; boundary=XX".parse().unwrap(),
        );
        map
    }

    async fn run(
        form: Vec<u8>,
        specs: Vec<PartSpec>,
        dir: &Path,
    ) -> Result<Vec<StoredPart>, UploadError> {
        let (_, upload) = Upload::open(&headers(), body(form), TIMEOUTS).await?;
        upload.receive(specs, dir).await
    }

    fn files(dir: &Path) -> usize {
        std::fs::read_dir(dir).unwrap().count()
    }

    #[tokio::test]
    async fn stores_plain_and_compressed_attachments() {
        let dir = tempfile::tempdir().unwrap();
        let plain: Vec<u8> = (0..300_000u32).flat_map(|n| n.to_le_bytes()).collect();
        let packed = zstd::bulk::compress(&plain, 3).unwrap();
        for (encoded, encoding) in [
            (&plain, BlobEncoding::Identity),
            (&packed, BlobEncoding::Zstd),
        ] {
            let form = form(&[(PART_META, b"{}"), (PART_KPROOF, encoded)]);
            let stored = run(form, vec![spec(&plain, encoded, encoding)], dir.path())
                .await
                .unwrap();
            assert_eq!(std::fs::read(stored[0].file.path()).unwrap(), plain);
            assert_eq!(stored[0].head, plain[..HEAD_BYTES]);
            drop(stored);
            assert_eq!(files(dir.path()), 0);
        }
    }

    #[tokio::test]
    async fn refuses_anything_that_differs_from_the_announcement() {
        let dir = tempfile::tempdir().unwrap();
        let plain = vec![7u8; 100_000];
        let packed = zstd::bulk::compress(&plain, 3).unwrap();
        let good = spec(&plain, &packed, BlobEncoding::Zstd);
        let cut = &packed[..packed.len() / 2];
        let cases: Vec<(&str, Vec<u8>, PartSpec)> = vec![
            (
                "digest",
                form(&[(PART_META, b""), (PART_KPROOF, &packed)]),
                PartSpec {
                    sha256: hex(b"x"),
                    ..good.clone()
                },
            ),
            (
                "short",
                form(&[(PART_META, b""), (PART_KPROOF, &packed)]),
                PartSpec {
                    size: good.size + 1,
                    ..good.clone()
                },
            ),
            (
                "encoded size",
                form(&[(PART_META, b""), (PART_KPROOF, &packed)]),
                PartSpec {
                    encoded_size: good.encoded_size + 1,
                    ..good.clone()
                },
            ),
            (
                "not zstd",
                form(&[(PART_META, b""), (PART_KPROOF, &plain)]),
                PartSpec {
                    encoded_size: plain.len() as u64,
                    ..good.clone()
                },
            ),
            (
                "truncated frame",
                form(&[(PART_META, b""), (PART_KPROOF, cut)]),
                PartSpec {
                    encoded_size: cut.len() as u64,
                    ..good.clone()
                },
            ),
            (
                "wrong name",
                form(&[(PART_META, b""), ("other", &packed)]),
                good.clone(),
            ),
            ("missing", form(&[(PART_META, b"")]), good.clone()),
            (
                "extra",
                form(&[(PART_META, b""), (PART_KPROOF, &packed), ("x", b"1")]),
                good.clone(),
            ),
            (
                "cut off",
                part(PART_META, b"")
                    .into_iter()
                    .chain(part(PART_KPROOF, cut))
                    .collect(),
                good.clone(),
            ),
        ];
        for (name, form, spec) in cases {
            let result = run(form, vec![spec], dir.path()).await;
            assert_eq!(result.err(), Some(UploadError::Invalid), "{name}");
            assert_eq!(files(dir.path()), 0, "{name}");
        }
    }

    #[tokio::test]
    async fn a_compression_bomb_stops_at_the_announced_size() {
        let dir = tempfile::tempdir().unwrap();
        let bomb = zstd::bulk::compress(&vec![0u8; 256 * 1024 * 1024], 3).unwrap();
        assert!(bomb.len() < 64 * 1024);
        let small = PartSpec {
            size: 1_000,
            ..spec(b"", &bomb, BlobEncoding::Zstd)
        };
        let form = form(&[(PART_META, b""), (PART_KPROOF, &bomb)]);
        assert_eq!(
            run(form, vec![small], dir.path()).await.err(),
            Some(UploadError::Invalid)
        );
        assert_eq!(files(dir.path()), 0);
    }

    #[tokio::test]
    async fn an_oversized_window_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let plain = vec![1u8; 1024];
        let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
        encoder.window_log(27).unwrap();
        encoder.write_all(&plain).unwrap();
        let packed = encoder.finish().unwrap();
        let spec = spec(&plain, &packed, BlobEncoding::Zstd);
        let form = form(&[(PART_META, b""), (PART_KPROOF, &packed)]);
        assert_eq!(
            run(form, vec![spec], dir.path()).await.err(),
            Some(UploadError::Invalid)
        );
    }

    #[tokio::test]
    async fn budgets_apply_before_and_after_the_announcement() {
        let dir = tempfile::tempdir().unwrap();
        let big = vec![b'a'; 1024 * 1024];
        let open = Upload::open(&headers(), body(form(&[(PART_META, &big)])), TIMEOUTS).await;
        assert_eq!(open.err().unwrap(), UploadError::TooLarge);
        // Endless part headers count as well.
        let mut endless = b"--XX\r\nX-A: ".to_vec();
        endless.extend_from_slice(&big);
        let open = Upload::open(&headers(), body(endless), TIMEOUTS).await;
        assert_eq!(open.err().unwrap(), UploadError::TooLarge);

        let form = form(&[(PART_META, b""), (PART_KPROOF, &big)]);
        let small = spec(b"abc", b"abc", BlobEncoding::Identity);
        let error = run(form, vec![small], dir.path()).await.err();
        assert_eq!(error, Some(UploadError::Invalid));
        assert_eq!(files(dir.path()), 0);
    }

    #[tokio::test]
    async fn a_stalled_client_times_out_and_leaves_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut start = part(PART_META, b"");
        start.extend_from_slice(&part(PART_KPROOF, &[0; 4096])[..2048]);
        let stream = futures_util::stream::iter([Ok::<_, io::Error>(Bytes::from(start))])
            .chain(futures_util::stream::pending());
        let (_, upload) = Upload::open(&headers(), Body::from_stream(stream), TIMEOUTS)
            .await
            .unwrap();
        let spec = spec(&[0; 4096], &[0; 4096], BlobEncoding::Identity);
        assert_eq!(
            upload.receive(vec![spec], dir.path()).await.err(),
            Some(UploadError::Timeout)
        );
        assert_eq!(files(dir.path()), 0);
    }

    #[tokio::test]
    async fn a_missing_or_absurd_boundary_is_refused() {
        for value in [
            "application/json",
            "multipart/form-data",
            &format!("multipart/form-data; boundary={}", "x".repeat(71)),
        ] {
            let mut map = HeaderMap::new();
            map.insert(header::CONTENT_TYPE, value.parse().unwrap());
            let open = Upload::open(&map, Body::empty(), TIMEOUTS).await;
            assert_eq!(open.err(), Some(UploadError::Invalid));
        }
    }

    #[test]
    fn startup_removes_only_leftover_uploads() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".upload-old"), b"x").unwrap();
        std::fs::write(dir.path().join("keep"), b"x").unwrap();
        clean_directory(dir.path()).unwrap();
        assert_eq!(files(dir.path()), 1);
        assert!(dir.path().join("keep").exists());
    }
}
