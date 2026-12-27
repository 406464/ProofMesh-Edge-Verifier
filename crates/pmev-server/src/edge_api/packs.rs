//! Contents of the configured packs, among them the compressed file sizes.
//!
//! The only source is the signed `.ltoc` manifest of a pack, checked against the trust
//! root and against what the center announces to nodes. A manifest is bound to the Bao
//! root of its pack, so an entry never goes stale and is loaded once per process.

use super::assign::EdgeEnvironment;
use crate::metrics::Metrics;
use pmev_cas::packfile::{
    ExpectedPack, TrustRoot, TrustRootLedger, TrustRootLedgerError, TrustRootSpec, TrustStore,
    VerifiedManifest, BASE_NAMESPACES, MAX_TRUST_ROOT_LEN,
};
use pmev_cas::r2_fetcher::HttpFetcher;
use pmev_cas::Hash;
use pmev_contract::edge_v2::{trust_root_rotation_url, PackRef};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

const MAX_TRUST_FILE_BYTES: u64 = 256 * 1024;
/// Maximum consecutive rotation steps fetched in a single refresh pass.
const MAX_ROTATIONS_PER_REFRESH: usize = 16;
const MAX_ROTATION_REDIRECTS: usize = 5;
const ROTATION_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const ROTATION_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Same shape as `pack_trust_root` in the configuration of a node. Public keys only.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustFile {
    version: u64,
    base_keys: Vec<String>,
    base_threshold: u8,
    #[serde(default)]
    extension_keys: Vec<String>,
    extension_threshold: u8,
    #[serde(default)]
    reserved_namespaces: Vec<String>,
}

fn public_key(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut key = [0; 32];
    for (byte, pair) in key.iter_mut().zip(text.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(key)
}

pub(super) fn read_trust_root(path: &Path) -> Result<TrustStore, &'static str> {
    let size = std::fs::metadata(path).map_err(|_| "cannot be read")?.len();
    if size > MAX_TRUST_FILE_BYTES {
        return Err("is too large");
    }
    let text = std::fs::read(path).map_err(|_| "cannot be read")?;
    let file: TrustFile =
        serde_json::from_slice(&text).map_err(|_| "is not valid JSON of the expected shape")?;
    let keys = |keys: &[String]| -> Option<Vec<_>> { keys.iter().map(|k| public_key(k)).collect() };
    let mut reserved: BTreeSet<String> = BASE_NAMESPACES.iter().map(|n| (*n).into()).collect();
    reserved.extend(file.reserved_namespaces);
    let root = TrustRoot::new(TrustRootSpec {
        version: file.version,
        base_keys: keys(&file.base_keys).ok_or("contains an invalid key")?,
        base_threshold: file.base_threshold,
        extension_keys: keys(&file.extension_keys).ok_or("contains an invalid key")?,
        extension_threshold: file.extension_threshold,
        reserved_namespaces: reserved.into_iter().collect(),
    })
    .map_err(|_| "is not a valid trust root")?;
    Ok(TrustStore::new(root))
}

enum TrustState {
    InMemory(TrustStore),
    Persisted(TrustRootLedger),
}

impl TrustState {
    fn store(&self) -> &TrustStore {
        match self {
            Self::InMemory(store) => store,
            Self::Persisted(ledger) => ledger.store(),
        }
    }

    fn version(&self) -> u64 {
        self.store().root().version()
    }

    fn apply_rotation(&mut self, signed: &[u8]) -> Result<u64, TrustRootLedgerError> {
        match self {
            Self::InMemory(store) => {
                store.rotate(signed)?;
                Ok(store.root().version())
            }
            Self::Persisted(ledger) => ledger.apply_rotation(signed),
        }
    }
}

pub struct PackIndex {
    trust: Mutex<TrustState>,
    r2: Option<super::PrivateR2>,
    fetcher: HttpFetcher,
    trust_root_base_url: Option<String>,
    rotation_http: Option<reqwest::Client>,
    metrics: Option<Arc<Metrics>>,
    /// By Bao root.
    known: Mutex<HashMap<String, Arc<VerifiedManifest>>>,
}

impl PackIndex {
    pub fn new(trust: TrustStore, fetcher: HttpFetcher) -> Self {
        Self {
            trust: Mutex::new(TrustState::InMemory(trust)),
            r2: None,
            fetcher,
            trust_root_base_url: None,
            rotation_http: None,
            metrics: None,
            known: Mutex::default(),
        }
    }

    /// Creates a pack index backed by [`TrustRootLedger`] when `trust_roots_dir` is set,
    /// strictly replaying persisted `v<N>.pmroot` files on startup (failing closed on
    /// corruption, symlinks, or version gaps) and optionally polling `trust_root_base_url`.
    pub fn with_rotation(
        trust: TrustStore,
        fetcher: HttpFetcher,
        trust_roots_dir: Option<PathBuf>,
        trust_root_base_url: Option<String>,
        metrics: Option<Arc<Metrics>>,
    ) -> Result<Self, TrustRootLedgerError> {
        let state = match trust_roots_dir {
            Some(dir) => TrustState::Persisted(TrustRootLedger::open(trust.root().clone(), dir)?),
            None => TrustState::InMemory(trust),
        };
        if let Some(metrics) = &metrics {
            metrics.set_trust_root_version(state.version());
        }
        let allow_loopback_http = trust_root_base_url
            .as_deref()
            .is_some_and(|url| url.starts_with("http://"));
        let rotation_http = trust_root_base_url
            .as_ref()
            .and_then(|_| build_rotation_client(allow_loopback_http).ok());
        Ok(Self {
            trust: Mutex::new(state),
            r2: None,
            fetcher,
            trust_root_base_url,
            rotation_http,
            metrics,
            known: Mutex::default(),
        })
    }

    /// Current active trust root version.
    pub fn trust_root_version(&self) -> u64 {
        self.trust
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .version()
    }

    /// Snapshot of the current trust store.
    pub fn trust_store(&self) -> TrustStore {
        self.trust
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .store()
            .clone()
    }

    pub fn polls_trust_root(&self) -> bool {
        self.trust_root_base_url.is_some()
    }

    /// `None` while the manifest is not loaded.
    pub fn manifest(&self, bao_root: &str) -> Option<Arc<VerifiedManifest>> {
        let known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        known.get(bao_root).cloned()
    }

    pub fn fetcher(&self) -> &HttpFetcher {
        &self.fetcher
    }

    pub(super) fn set_r2(&mut self, r2: Option<super::PrivateR2>) {
        self.r2 = r2;
    }

    /// Do not retain bearer URLs in the index. Mint a fresh grant for each
    /// manifest refresh and each custody read, including after a long outage.
    pub(crate) fn for_read<'a>(&self, pack: &'a PackRef) -> Option<std::borrow::Cow<'a, PackRef>> {
        if let Some(r2) = self.r2.as_ref().filter(|r2| r2.is_private(pack)) {
            let mut owned = pack.clone();
            r2.sign_pack(&mut owned).ok()?;
            Some(std::borrow::Cow::Owned(owned))
        } else {
            Some(std::borrow::Cow::Borrowed(pack))
        }
    }

    /// Poll `trust_root_base_url` for consecutive `v<N>.pmroot` rotation documents, verify
    /// and persist each via [`TrustRootLedger::apply_rotation`], and advance the in-memory
    /// trust store. Returns how many rotations were accepted.
    pub fn poll_trust_root(&self) -> usize {
        let Some(base_url) = self.trust_root_base_url.as_deref() else {
            return 0;
        };
        let allow_loopback_http = base_url.starts_with("http://");
        let mut rotated = 0;
        for _ in 0..MAX_ROTATIONS_PER_REFRESH {
            let current = self.trust_root_version();
            let Some(next) = current.checked_add(1) else {
                break;
            };
            let url = trust_root_rotation_url(base_url, next);
            let bytes = match self.fetch_rotation_document(&url, allow_loopback_http) {
                RotationFetch::Found(bytes) => bytes,
                RotationFetch::NotFound => break,
                RotationFetch::Error => break,
            };
            let mut guard = self.trust.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.version() != current {
                continue;
            }
            match guard.apply_rotation(&bytes) {
                Ok(new_version) => {
                    drop(guard);
                    if let Some(metrics) = &self.metrics {
                        metrics.set_trust_root_version(new_version);
                    }
                    tracing::info!(version = new_version, "rotated pack trust root");
                    rotated += 1;
                }
                Err(error) => {
                    tracing::warn!(version = next, %error, "refused or failed to persist pack trust root rotation");
                    break;
                }
            }
        }
        rotated
    }

    fn fetch_rotation_document(&self, url: &str, allow_loopback_http: bool) -> RotationFetch {
        let url = url.to_owned();
        match tokio::runtime::Handle::try_current() {
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                let client = self
                    .rotation_http
                    .clone()
                    .or_else(|| build_rotation_client(allow_loopback_http).ok());
                let Some(client) = client else {
                    return RotationFetch::Error;
                };
                tokio::task::block_in_place(|| {
                    handle.block_on(fetch_rotation_async(&client, &url, allow_loopback_http))
                })
            }
            Ok(_) => {
                // Inside a `current_thread` runtime (such as a `#[tokio::test]`): run on a
                // short helper thread with its own runtime so we never block or nest runtimes.
                std::thread::spawn(move || fetch_rotation_blocking(&url, allow_loopback_http))
                    .join()
                    .unwrap_or(RotationFetch::Error)
            }
            Err(_) => fetch_rotation_blocking(&url, allow_loopback_http),
        }
    }

    /// Poll trust root rotations (when configured), then load the manifests still missing
    /// and return how many manifests could not be loaded. Blocks on the network.
    pub fn refresh(&self, environments: &BTreeMap<String, EdgeEnvironment>) -> usize {
        if self.poll_trust_root() > 0 {
            // Audit MEDIUM #13: after O1 trust-root rotation (possible key revocation),
            // drop previously cached manifests so every pack is re-verified under the new root.
            self.known
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
        }
        // Collect missing manifests (deduped by bao_root) and fetch them with bounded
        // concurrency (C=6, Pareto-optimal knee across 1-200ms WAN RTTs) instead of
        // 46 sequential WAN round-trips on server startup.
        let mut missing: Vec<(&PackRef, &str)> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for environment in environments.values() {
            for pack in environment
                .base_packs
                .iter()
                .chain(&environment.extension_packs)
            {
                if self.manifest(&pack.bao_root).is_some()
                    || !seen.insert((pack.bao_root.as_str(), environment.toolchain.as_str()))
                {
                    continue;
                }
                missing.push((pack, environment.toolchain.as_str()));
            }
        }
        if missing.is_empty() {
            return 0;
        }
        const MAX_REFRESH_CONCURRENCY: usize = 6;
        let workers = missing.len().min(MAX_REFRESH_CONCURRENCY);
        let next = std::sync::atomic::AtomicUsize::new(0);
        let failed = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    let idx = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(&(pack, toolchain)) = missing.get(idx) else {
                        break;
                    };
                    match self.load(pack, toolchain) {
                        Some(manifest) => {
                            self.known
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .insert(pack.bao_root.clone(), Arc::new(manifest));
                        }
                        None => {
                            failed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        failed.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn load(&self, pack: &PackRef, toolchain: &str) -> Option<VerifiedManifest> {
        let private = self.r2.as_ref().is_some_and(|r2| r2.is_private(pack));
        let pack = self.for_read(pack)?;
        let expected = ExpectedPack {
            pack_id: &pack.pack_id,
            bao_root: Hash::from_hex(&pack.bao_root).ok()?,
            lcas_len: pack.size,
            toolchain,
            modules: &[],
        };
        let trust = self.trust_store();
        let result = if private {
            self.fetcher.fetch_manifest_bounded(
                &pack.manifest_url,
                &trust,
                &expected,
                pack.manifest_size,
            )
        } else {
            self.fetcher
                .fetch_manifest(&pack.manifest_url, &trust, &expected)
        };
        match result {
            Ok(manifest) => Some(manifest),
            Err(error) => {
                tracing::warn!(pack = %pack.pack_id, kind = ?error.kind(), "cannot use a pack manifest");
                None
            }
        }
    }
}

enum RotationFetch {
    Found(Vec<u8>),
    NotFound,
    Error,
}

fn build_rotation_client(allow_loopback_http: bool) -> Result<reqwest::Client, reqwest::Error> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(ROTATION_CONNECT_TIMEOUT)
        .timeout(ROTATION_REQUEST_TIMEOUT);
    if allow_loopback_http {
        builder = builder.no_proxy();
    }
    builder.build()
}

fn fetch_rotation_blocking(url: &str, allow_loopback_http: bool) -> RotationFetch {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return RotationFetch::Error;
    };
    let Ok(client) = build_rotation_client(allow_loopback_http) else {
        return RotationFetch::Error;
    };
    runtime.block_on(fetch_rotation_async(&client, url, allow_loopback_http))
}

fn check_rotation_url(url: &reqwest::Url, allow_loopback_http: bool) -> bool {
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
        Some(url::Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
        Some(url::Host::Domain(_)) | None => false,
    };
    match url.scheme() {
        "https" => true,
        "http" => allow_loopback_http && loopback,
        _ => false,
    }
}

fn redacted_url(url: &reqwest::Url) -> String {
    let mut clean = url.clone();
    clean.set_query(None);
    clean.set_fragment(None);
    clean.to_string()
}

async fn fetch_rotation_async(
    client: &reqwest::Client,
    initial_url: &str,
    allow_loopback_http: bool,
) -> RotationFetch {
    let Ok(mut url) = reqwest::Url::parse(initial_url) else {
        tracing::warn!("invalid trust root rotation URL");
        return RotationFetch::Error;
    };
    let mut allow_http = allow_loopback_http && url.scheme() == "http";
    if !check_rotation_url(&url, allow_http) {
        tracing::warn!(url = %redacted_url(&url), "refused trust root rotation URL");
        return RotationFetch::Error;
    }
    for _ in 0..=MAX_ROTATION_REDIRECTS {
        let mut response = match client.get(url.clone()).send().await {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!(url = %redacted_url(&url), %error, "cannot fetch trust root rotation");
                return RotationFetch::Error;
            }
        };
        let status = response.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let Some(next) = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|loc| url.join(loc).ok())
            else {
                tracing::warn!(url = %redacted_url(&url), "trust root redirect without valid location");
                return RotationFetch::Error;
            };
            // Never allow downgrading from HTTPS to HTTP across redirects.
            if url.scheme() == "https" {
                allow_http = false;
            }
            if !check_rotation_url(&next, allow_http) {
                tracing::warn!(url = %redacted_url(&next), "refused trust root redirect target");
                return RotationFetch::Error;
            }
            url = next;
            continue;
        }
        // Object stores return 401/403/404/410 when the next rotation document does not exist yet.
        if matches!(status, 401 | 403 | 404 | 410) {
            return RotationFetch::NotFound;
        }
        if status != 200 {
            tracing::warn!(url = %redacted_url(&url), status, "unexpected status fetching trust root rotation");
            return RotationFetch::Error;
        }
        if response
            .content_length()
            .is_some_and(|len| len > MAX_TRUST_ROOT_LEN as u64)
        {
            tracing::warn!(url = %redacted_url(&url), "trust root rotation document exceeds size limit");
            return RotationFetch::Error;
        }
        let mut bytes = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if bytes.len().saturating_add(chunk.len()) > MAX_TRUST_ROOT_LEN {
                        tracing::warn!(
                            url = %redacted_url(&url),
                            "trust root rotation document exceeds size limit"
                        );
                        return RotationFetch::Error;
                    }
                    bytes.extend_from_slice(&chunk);
                }
                Ok(None) => return RotationFetch::Found(bytes),
                Err(error) => {
                    tracing::warn!(url = %redacted_url(&url), %error, "cannot read trust root rotation body");
                    return RotationFetch::Error;
                }
            }
        }
    }
    tracing::warn!(url = %redacted_url(&url), "too many redirects fetching trust root rotation");
    RotationFetch::Error
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use pmev_cas::packfile::{
        build_pack, sign_manifest, BuiltPack, FileInput, FileKind, ModuleInput, ModuleLayout,
        PackSpec, BASE_WINDOW,
    };
    use pmev_cas::r2_fetcher::FetchConfig;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
    const MODULE: &str = "Mathlib.Algebra.Test";

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    /// A trust root file as an operator writes it.
    fn trust_file(key: &str) -> String {
        serde_json::json!({
            "version": 1,
            "base_keys": [key],
            "base_threshold": 1,
            "extension_threshold": 1,
        })
        .to_string()
    }

    fn read_text(text: &str) -> Result<TrustStore, &'static str> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trust.json");
        std::fs::write(&path, text).unwrap();
        read_trust_root(&path)
    }

    fn public(seed: u8) -> String {
        let bytes = key(seed).verifying_key().to_bytes();
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn pack() -> BuiltPack {
        let mut data = b"olean\x02\x01".to_vec();
        data.resize(80, 0);
        data.extend_from_slice(&BASE_WINDOW.start.to_le_bytes());
        data.resize(50_000, 9);
        let modules = [ModuleInput {
            name: MODULE,
            layout: ModuleLayout::Plain,
            files: vec![FileInput {
                kind: FileKind::Olean,
                data: &data,
            }],
        }];
        let spec = PackSpec {
            pack_id: "pack-0001",
            toolchain: TOOLCHAIN,
            epoch: 1,
            zstd_level: 3,
        };
        build_pack(&spec, &modules, None).unwrap()
    }

    /// Serves one document to everyone and counts the requests.
    fn serve(document: Vec<u8>) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/pack.ltoc", listener.local_addr().unwrap());
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                seen.fetch_add(1, Ordering::SeqCst);
                let mut request = Vec::new();
                let mut chunk = [0; 1024];
                while !request.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut chunk) {
                        Ok(n @ 1..) => request.extend_from_slice(&chunk[..n]),
                        _ => break,
                    }
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    document.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&document);
            }
        });
        (url, count)
    }

    fn index() -> PackIndex {
        let config = FetchConfig {
            allow_loopback_http: true,
            max_attempts: 1,
            backoff_base: Duration::from_millis(1),
            ..FetchConfig::default()
        };
        PackIndex::new(
            read_text(&trust_file(&public(1))).unwrap(),
            HttpFetcher::new(config),
        )
    }

    fn environments(pack: &BuiltPack, url: &str) -> BTreeMap<String, EdgeEnvironment> {
        let announced = PackRef {
            pack_id: pack.manifest.pack_id.clone(),
            bao_root: pack.manifest.lcas_root.to_hex().to_string(),
            size: pack.manifest.lcas_len,
            r2_url: "https://packs.example.org/p.lcas".into(),
            manifest_url: url.into(),
            manifest_size: 1,
            outboard_url: "https://packs.example.org/p.obao".into(),
            dictionary_url: None,
            p2p_peers: vec![],
        };
        let environment = EdgeEnvironment {
            toolchain: TOOLCHAIN.into(),
            base_packs: vec![announced],
            extension_packs: vec![],
        };
        BTreeMap::from([("env-v1".to_owned(), environment)])
    }

    #[test]
    fn sizes_come_from_the_signed_manifest_and_are_kept() {
        let pack = pack();
        let (url, requests) = serve(sign_manifest(&pack.manifest, &[key(1)]).unwrap());
        let environments = environments(&pack, &url);
        let root = &environments["env-v1"].base_packs[0].bao_root;
        let index = index();
        assert!(index.manifest(root).is_none());
        assert_eq!(index.refresh(&environments), 0);
        let manifest = index.manifest(root).unwrap();
        assert_eq!(**manifest, pack.manifest);
        let file = &manifest.module(MODULE).unwrap().files[0];
        assert!(file.stored_len < file.raw_len);
        assert_eq!(index.refresh(&environments), 0);
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn manifests_of_other_signers_or_packs_are_not_used() {
        let pack = pack();
        let (url, _) = serve(sign_manifest(&pack.manifest, &[key(2)]).unwrap());
        let forged = environments(&pack, &url);
        let root = forged["env-v1"].base_packs[0].bao_root.clone();
        let index = index();
        assert_eq!(index.refresh(&forged), 1);
        assert!(index.manifest(&root).is_none());

        // Correctly signed, but not the pack that nodes are told to use.
        let (url, _) = serve(sign_manifest(&pack.manifest, &[key(1)]).unwrap());
        let mut other = environments(&pack, &url);
        let announced = &mut other.get_mut("env-v1").unwrap().base_packs[0];
        announced.bao_root = "ab".repeat(32);
        assert_eq!(index.refresh(&other), 1);
        assert!(index.manifest(&"ab".repeat(32)).is_none());
    }

    #[test]
    fn a_doubtful_trust_root_is_refused() {
        assert!(read_text(&trust_file(&public(1))).is_ok());
        for text in [
            String::new(),
            trust_file("00"),
            trust_file(&"zz".repeat(32)),
            trust_file(&public(1)).replace("\"base_threshold\":1", "\"base_threshold\":2"),
            trust_file(&public(1)).replace("\"version\"", "\"secret_key\":1,\"version\""),
            " ".repeat(MAX_TRUST_FILE_BYTES as usize + 1),
        ] {
            assert!(read_text(&text).is_err());
        }
    }

    fn root_spec(version: u64, signing_key: &SigningKey) -> TrustRoot {
        TrustRoot::new(TrustRootSpec {
            version,
            base_keys: vec![signing_key.verifying_key().to_bytes()],
            base_threshold: 1,
            extension_keys: Vec::new(),
            extension_threshold: 1,
            reserved_namespaces: BASE_NAMESPACES.map(str::to_owned).to_vec(),
        })
        .unwrap()
    }

    /// Serves a dynamic map of path -> document over local HTTP (404 when absent).
    fn serve_map(files: Arc<Mutex<HashMap<String, Vec<u8>>>>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut request = Vec::new();
                let mut chunk = [0; 1024];
                while !request.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut chunk) {
                        Ok(n @ 1..) => request.extend_from_slice(&chunk[..n]),
                        _ => break,
                    }
                }
                let line = String::from_utf8_lossy(&request);
                let path = line
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body = files.lock().unwrap().get(path).cloned();
                match body {
                    Some(doc) => {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                            doc.len()
                        );
                        let _ = stream.write_all(head.as_bytes());
                        let _ = stream.write_all(&doc);
                    }
                    None => {
                        let _ = stream.write_all(
                            b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                        );
                    }
                }
            }
        });
        base
    }

    #[test]
    fn trust_root_rotates_persists_and_replays_across_restart() {
        use pmev_cas::packfile::sign_trust_root;

        let dir = tempfile::tempdir().unwrap();
        let roots_dir = dir.path().join("trust-roots");
        let files: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::default();
        let base_url = serve_map(files.clone());

        let k1 = key(1);
        let k2 = key(2);
        let k3 = key(3);
        let v1 = TrustStore::new(root_spec(1, &k1));
        let v2_doc = sign_trust_root(&root_spec(2, &k2), &[k1.clone(), k2.clone()]).unwrap();
        let v3_doc = sign_trust_root(&root_spec(3, &k3), &[k2.clone(), k3.clone()]).unwrap();

        let pack = pack();
        let v2_manifest = sign_manifest(&pack.manifest, std::slice::from_ref(&k2)).unwrap();
        let (manifest_url, _) = serve(v2_manifest);
        let envs = environments(&pack, &manifest_url);
        let root_hex = envs["env-v1"].base_packs[0].bao_root.clone();

        let fetch_cfg = FetchConfig {
            allow_loopback_http: true,
            max_attempts: 1,
            backoff_base: Duration::from_millis(1),
            ..FetchConfig::default()
        };
        let metrics = Arc::new(Metrics::default());
        let index = PackIndex::with_rotation(
            v1.clone(),
            HttpFetcher::new(fetch_cfg.clone()),
            Some(roots_dir.clone()),
            Some(base_url.clone()),
            Some(metrics.clone()),
        )
        .unwrap();
        assert_eq!(index.trust_root_version(), 1);
        // Before v2 is published, manifest signed by k2 is untrusted and 404 is benign.
        assert_eq!(index.refresh(&envs), 1);
        assert_eq!(index.trust_root_version(), 1);
        assert!(index.manifest(&root_hex).is_none());

        // Publish v2.pmroot: refresh rotates v1 -> v2, persists v2.pmroot, and now accepts k2's manifest.
        files
            .lock()
            .unwrap()
            .insert("/v2.pmroot".into(), v2_doc.clone());
        assert_eq!(index.refresh(&envs), 0);
        assert_eq!(index.trust_root_version(), 2);
        assert!(index.manifest(&root_hex).is_some());
        assert_eq!(std::fs::read(roots_dir.join("v2.pmroot")).unwrap(), v2_doc);

        // Publish v3.pmroot as well and verify consecutive advance + metric update.
        files
            .lock()
            .unwrap()
            .insert("/v3.pmroot".into(), v3_doc.clone());
        assert_eq!(index.poll_trust_root(), 1);
        assert_eq!(index.trust_root_version(), 3);
        let mut rendered = String::new();
        metrics.render(&mut rendered);
        assert!(
            rendered.contains("pmev_trust_root_version 3\n"),
            "{rendered}"
        );

        // Restart from genesis v1 with NO network base URL: persisted v2 and v3 replay cleanly.
        let restarted =
            PackIndex::with_rotation(v1, HttpFetcher::new(fetch_cfg), Some(roots_dir), None, None)
                .unwrap();
        assert_eq!(restarted.trust_root_version(), 3);
    }

    #[test]
    fn invalid_rotation_document_is_rejected_and_not_persisted() {
        use pmev_cas::packfile::sign_trust_root;

        let dir = tempfile::tempdir().unwrap();
        let roots_dir = dir.path().join("trust-roots");
        let files: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::default();
        let base_url = serve_map(files.clone());

        let k1 = key(1);
        let k2 = key(2);
        // Signed ONLY by k2 (missing old root k1's signature) -> must fail rotation.
        let forged = sign_trust_root(&root_spec(2, &k2), &[k2]).unwrap();
        files.lock().unwrap().insert("/v2.pmroot".into(), forged);

        let fetch_cfg = FetchConfig {
            allow_loopback_http: true,
            max_attempts: 1,
            backoff_base: Duration::from_millis(1),
            ..FetchConfig::default()
        };
        let index = PackIndex::with_rotation(
            TrustStore::new(root_spec(1, &k1)),
            HttpFetcher::new(fetch_cfg),
            Some(roots_dir.clone()),
            Some(base_url),
            None,
        )
        .unwrap();
        assert_eq!(index.poll_trust_root(), 0);
        assert_eq!(index.trust_root_version(), 1);
        assert!(!roots_dir.join("v2.pmroot").exists());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_persisted_trust_root_is_refused() {
        use pmev_cas::packfile::sign_trust_root;

        let dir = tempfile::tempdir().unwrap();
        let roots_dir = dir.path().join("trust-roots");
        std::fs::create_dir_all(&roots_dir).unwrap();
        let k1 = key(1);
        let k2 = key(2);
        let real = dir.path().join("real.pmroot");
        let v2_doc = sign_trust_root(&root_spec(2, &k2), &[k1.clone(), k2]).unwrap();
        std::fs::write(&real, &v2_doc).unwrap();
        std::os::unix::fs::symlink(&real, roots_dir.join("v2.pmroot")).unwrap();

        // Fail-closed: a symlinked persisted rotation causes startup refusal rather than silent rollback.
        let result = PackIndex::with_rotation(
            TrustStore::new(root_spec(1, &k1)),
            HttpFetcher::new(FetchConfig::default()),
            Some(roots_dir),
            None,
            None,
        );
        assert!(result.is_err());
    }
}
