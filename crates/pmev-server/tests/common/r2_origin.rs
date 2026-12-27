//! Private path-style S3 fixture for the small and Mathlib worker chains.
//! Only unsigned pack paths and counters persist. Certificates stay in memory.

use crate::common::{Host, Process, Vars, SECRETS};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use jiff::Timestamp;
use pmev_contract::edge_v2::{KPROOF_UPLOAD_SHA256_HEADER, MAX_DIRECT_KPROOF_BYTES};
use pmev_contract::kproof_meta::KPROOF_MAGIC;
use pmev_contract::kpz2::KPZ2_MAGIC;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use url::Url;

const PACKS: &str = "/private-test/packs";
const CERTS: &str = "/private-test/certificates/";
// Public test values accepted only by this loopback fixture.
const ACCESS_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SECRET: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

#[derive(Clone, Copy, Default, Debug)]
pub struct Counts {
    manifest: usize,
    outboard: usize,
    pub ranges: usize,
    range_bytes: u64,
    put: usize,
    readback: usize,
    pub rejected: usize,
    bytes: usize,
}

#[derive(Default)]
struct Bucket {
    certificates: HashMap<String, Bytes>,
    downloaded: HashSet<String>,
    counts: Counts,
}

#[derive(Clone)]
pub struct Origin {
    base: String,
    pack_dir: Arc<PathBuf>,
    bucket: Arc<Mutex<Bucket>>,
}

impl Origin {
    pub async fn serve(pack_dir: &Path) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = Self {
            base: format!("http://{}", listener.local_addr().unwrap()),
            pack_dir: Arc::new(pack_dir.into()),
            bucket: Arc::default(),
        };
        let app = axum::Router::new()
            .fallback(Self::object)
            .layer(DefaultBodyLimit::max(MAX_DIRECT_KPROOF_BYTES as usize))
            .with_state(origin.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        origin
    }

    pub fn packs_url(&self) -> String {
        format!("{}{PACKS}", self.base)
    }

    pub fn start_server(&self, state: &Path, mut vars: Vars, ids: &[&str]) -> Process {
        let pack_ids = ids.join(",");
        for (key, value) in [
            ("ENDPOINT", self.base.as_str()),
            ("BUCKET", "private-test"),
            ("PACK_PREFIX", "packs"),
            ("CERT_PREFIX", "certificates"),
            ("ACCESS_KEY_ID", ACCESS_ID),
            ("SECRET_ACCESS_KEY", SECRET),
            ("UPLOADS_ENABLED", "1"),
            ("PACK_IDS", pack_ids.as_str()),
            ("TTL_SECS", "900"),
        ] {
            vars.insert(format!("PM_VERIFY_R2_{key}"), value.into());
        }
        let program = Path::new(env!("CARGO_BIN_EXE_pmev-server"));
        let mut command = scoped(program, state);
        command.envs(vars);
        Process::spawn(command)
    }

    pub fn start_worker(&self, binary: &Path, home: &Path, config: &Path, token: &str) -> Process {
        let mut command = scoped(binary, home);
        command
            .args(["start", "--config"])
            .arg(config)
            .env("PMEV_WORKER_TOKEN", token)
            .env("PMEV_R2_UPLOAD_ENDPOINT", &self.base);
        Process::spawn(command)
    }

    pub fn counts(&self) -> Counts {
        self.bucket.lock().unwrap().counts
    }

    pub async fn expect_transfers(&self, admin: &Host, jobs: usize, packs: usize) -> Counts {
        let counts = {
            let bucket = self.bucket.lock().unwrap();
            assert_eq!(bucket.certificates.len(), jobs);
            assert_eq!(bucket.downloaded.len(), packs);
            bucket.counts
        };
        // The center verifies each manifest before dispatch, then the worker
        // fetches the signed manifest, outboard and byte ranges on its cold run.
        assert!(
            counts.manifest >= 2 * packs && counts.outboard >= packs && counts.ranges >= packs,
            "{counts:?}"
        );
        assert!(counts.range_bytes > 0 && counts.bytes > 0);
        assert_eq!(
            (counts.put, counts.readback, counts.rejected),
            (jobs, jobs, 0)
        );
        expect_metrics(admin, jobs, packs, counts.bytes).await;
        counts
    }

    // Re-sign the actual method, host, key and PUT headers. Keep signed URLs
    // out of the fixture state, diagnostics and assertion failure messages.
    fn authorize(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Option<()> {
        use rusty_s3::Method as S3;
        if headers.contains_key(header::AUTHORIZATION)
            || headers.get(header::HOST)?.to_str().ok()? != self.base.strip_prefix("http://")?
        {
            return None;
        }
        let url = Url::parse(&format!("{}{uri}", self.base)).ok()?;
        let query: HashMap<_, _> = url.query_pairs().collect();
        let date = query.get("X-Amz-Date")?.strip_suffix('Z')?;
        let issued = Timestamp::strptime("%Y%m%dT%H%M%S%z", format!("{date}+0000")).ok()?;
        let ttl: u64 = query.get("X-Amz-Expires")?.parse().ok()?;
        let age = Timestamp::now().as_second() - issued.as_second();
        if !(1..=900).contains(&ttl) || !(0..ttl as i64).contains(&age) {
            return None;
        }
        let (method, signed) = match *method {
            Method::GET => (S3::Get, vec![]),
            Method::PUT if uri.path().starts_with(CERTS) => {
                let size = headers.get(header::CONTENT_LENGTH)?.to_str().ok()?;
                let digest = headers.get(KPROOF_UPLOAD_SHA256_HEADER)?.to_str().ok()?;
                if size != body.len().to_string()
                    || digest != hex::encode(Sha256::digest(body))
                    || !certificate_header(body)
                {
                    return None;
                }
                (
                    S3::Put,
                    vec![
                        ("content-length", size),
                        (KPROOF_UPLOAD_SHA256_HEADER, digest),
                    ],
                )
            }
            _ => return None,
        };
        let unsigned = Url::parse(&format!("{}{}", self.base, uri.path())).ok()?;
        let expected = rusty_s3::signing::sign(
            &issued,
            method,
            unsigned,
            ACCESS_ID,
            SECRET,
            None,
            "auto",
            ttl,
            std::iter::empty(),
            signed.into_iter(),
        );
        (url == expected).then_some(())
    }

    async fn object(
        State(origin): State<Self>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
        bytes: Bytes,
    ) -> Response {
        if origin.authorize(&method, &uri, &headers, &bytes).is_some() {
            let path = uri.path();
            if method == Method::PUT {
                let mut bucket = origin.bucket.lock().unwrap();
                bucket.counts.put += 1;
                bucket.counts.bytes += bytes.len();
                bucket.certificates.insert(path.into(), bytes);
                return StatusCode::OK.into_response();
            }
            if path.starts_with(CERTS) {
                let mut bucket = origin.bucket.lock().unwrap();
                if let Some(body) = bucket.certificates.get(path).cloned() {
                    bucket.counts.readback += 1;
                    return body.into_response();
                }
            } else if let Some(response) = origin.read_pack(path, &headers) {
                return response;
            }
        }
        origin.bucket.lock().unwrap().counts.rejected += 1;
        StatusCode::FORBIDDEN.into_response()
    }

    // Serve only the generated pack files. Read one requested range at a time
    // rather than copying the entire relocated Mathlib closure into memory.
    fn read_pack(&self, path: &str, headers: &HeaderMap) -> Option<Response> {
        let name = path.strip_prefix(PACKS)?.strip_prefix('/')?;
        let (stem, ext) = name.rsplit_once('.')?;
        if stem.is_empty()
            || !stem
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            || !matches!(ext, "lcas" | "ltoc" | "obao")
        {
            return None;
        }
        let mut file = File::open(self.pack_dir.join(name)).ok()?;
        let mut body = Vec::new();
        if ext == "lcas" {
            let size = file.metadata().ok()?.len();
            let range = headers
                .get(header::RANGE)?
                .to_str()
                .ok()?
                .strip_prefix("bytes=")?;
            let (from, to) = range.split_once('-')?;
            let (from, to) = (from.parse::<u64>().ok()?, to.parse::<u64>().ok()?);
            if from > to || to >= size {
                return None;
            }
            let len = to - from + 1;
            file.seek(SeekFrom::Start(from)).ok()?;
            if file.take(len).read_to_end(&mut body).ok()? as u64 != len {
                return None;
            }
            let mut bucket = self.bucket.lock().unwrap();
            bucket.downloaded.insert(name.to_owned());
            bucket.counts.ranges += 1;
            bucket.counts.range_bytes += len;
            return Some(
                (
                    StatusCode::PARTIAL_CONTENT,
                    [(header::CONTENT_RANGE, format!("bytes {from}-{to}/{size}"))],
                    Bytes::from(body),
                )
                    .into_response(),
            );
        }
        file.read_to_end(&mut body).ok()?;
        let mut bucket = self.bucket.lock().unwrap();
        if ext == "ltoc" {
            bucket.counts.manifest += 1;
        } else {
            bucket.counts.outboard += 1;
        }
        Some(Bytes::from(body).into_response())
    }
}

// Only inspect the header. Return the original encoded bytes for central review.
fn certificate_header(body: &[u8]) -> bool {
    if body.starts_with(KPROOF_MAGIC) {
        return true;
    }
    let Ok(mut decoder) = zstd::stream::read::Decoder::new(body) else {
        return false;
    };
    let mut magic = [0; 5];
    decoder.window_log_max(24).is_ok()
        && decoder.read_exact(&mut magic).is_ok()
        && (&magic == KPROOF_MAGIC || &magic == KPZ2_MAGIC)
}

fn scoped(program: &Path, home: &Path) -> Command {
    let mut command = Command::new("systemd-run");
    command.env_clear().stdout(Stdio::null());
    for name in [
        "PATH",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "LANG",
        "USER",
        "LOGNAME",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
        .env("HOME", home)
        .env("LOCALAPPDATA", home)
        .args(["--user", "--scope", "--quiet", "-p", "Delegate=yes", "--"])
        .arg(program);
    command
}

pub fn check_redacted(log: &str) {
    assert!(!log.to_ascii_lowercase().contains("x-amz-"));
    assert!(!log.contains("pmt_") && !log.contains(ACCESS_ID) && !log.contains(SECRET));
    assert!(SECRETS.iter().all(|secret| !log.contains(secret)));
}

async fn expect_metrics(admin: &Host, jobs: usize, packs: usize, bytes: usize) {
    // A signed receipt can become visible just before the center increments its counter.
    let passed = format!("pmev_central_reviews_total{{result=\"passed\"}} {jobs}");
    let deadline = Instant::now() + Duration::from_secs(5);
    let metrics = loop {
        let (code, metrics) = admin.get("/metrics").await;
        assert_eq!(code, 200);
        check_redacted(&metrics);
        if metrics.lines().any(|line| line == passed) {
            break metrics;
        }
        assert!(Instant::now() < deadline, "missing {passed}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    for (name, value) in [
        ("pack_grants", jobs * packs),
        ("upload_tickets", jobs),
        ("uploads_staged", jobs),
        ("upload_errors", 0),
        ("upload_bytes", bytes),
    ] {
        let expected = format!("pmev_r2_{name}_total {value}");
        assert!(
            metrics.lines().any(|line| line == expected),
            "missing {expected}"
        );
    }
}
