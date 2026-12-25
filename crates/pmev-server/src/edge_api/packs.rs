//! Contents of the configured packs, among them the compressed file sizes.
//!
//! The only source is the signed `.ltoc` manifest of a pack, checked against the trust
//! root and against what the center announces to nodes. A manifest is bound to the Bao
//! root of its pack, so an entry never goes stale and is loaded once per process.

use super::assign::EdgeEnvironment;
use pmev_cas::packfile::{
    ExpectedPack, TrustRoot, TrustRootSpec, TrustStore, VerifiedManifest, BASE_NAMESPACES,
};
use pmev_cas::r2_fetcher::HttpFetcher;
use pmev_cas::Hash;
use pmev_contract::edge_v2::PackRef;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

const MAX_TRUST_FILE_BYTES: u64 = 256 * 1024;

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

pub struct PackIndex {
    trust: TrustStore,
    fetcher: HttpFetcher,
    /// By Bao root.
    known: Mutex<HashMap<String, Arc<VerifiedManifest>>>,
}

impl PackIndex {
    pub fn new(trust: TrustStore, fetcher: HttpFetcher) -> Self {
        Self {
            trust,
            fetcher,
            known: Mutex::default(),
        }
    }

    /// `None` while the manifest is not loaded.
    pub fn manifest(&self, bao_root: &str) -> Option<Arc<VerifiedManifest>> {
        let known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        known.get(bao_root).cloned()
    }

    pub fn fetcher(&self) -> &HttpFetcher {
        &self.fetcher
    }

    /// Load the manifests still missing and return how many could not be loaded.
    /// Blocks on the network.
    pub fn refresh(&self, environments: &BTreeMap<String, EdgeEnvironment>) -> usize {
        let mut failed = 0;
        for environment in environments.values() {
            for pack in &environment.base_packs {
                if self.manifest(&pack.bao_root).is_some() {
                    continue;
                }
                let Some(manifest) = self.load(pack, &environment.toolchain) else {
                    failed += 1;
                    continue;
                };
                self.known
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(pack.bao_root.clone(), Arc::new(manifest));
            }
        }
        failed
    }

    fn load(&self, pack: &PackRef, toolchain: &str) -> Option<VerifiedManifest> {
        let expected = ExpectedPack {
            pack_id: &pack.pack_id,
            bao_root: Hash::from_hex(&pack.bao_root).ok()?,
            lcas_len: pack.size,
            toolchain,
            modules: &[],
        };
        match self
            .fetcher
            .fetch_manifest(&pack.manifest_url, &self.trust, &expected)
        {
            Ok(manifest) => Some(manifest),
            Err(error) => {
                tracing::warn!(pack = %pack.pack_id, kind = ?error.kind(), "cannot use a pack manifest");
                None
            }
        }
    }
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
}
