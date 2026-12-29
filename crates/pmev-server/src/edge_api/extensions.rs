// @author 署名：406464 — 大肥鱼 @ DeepSeek Harness
//! Operator-only hot registration of self-contained, signed public extensions.
//! Independent of the static strategy-B catalog. No management endpoint or URL fetch.
//! A lease gets a complete immutable pack reference, never a mutable alias.

use super::{
    heartbeat_answer, strategy_b, Advice, EdgeConfig, EdgeEnvironment, PackIndex, PrivateR2,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use pmev_cas::packfile::{ExpectedPack, VerifiedManifest};
use pmev_contract::edge_v2::{
    EdgeMessage, PackRef, PrecompiledModule, MAX_PACK_MANIFEST_BYTES, MAX_PRECOMPILED_MODULES,
};
use pmev_contract::lane::valid_module_name;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

const LIMIT: u64 = 12 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    environment: String,
    pack: PackRef,
    signed_ltoc_b64: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    current: Release,
    previous: Option<Release>,
    highest: u64,
    command: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Change {
    Publish(Release),
    Rollback(Rollback),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rollback {
    rollback_from: String,
    rollback_to: String,
}

struct Snapshot {
    pack: PackRef,
    manifest: VerifiedManifest,
    manifest_digest: blake3::Hash,
    trust_version: u64,
}

/// Dynamic releases may never change the visibility of an existing pack,
/// even if it belongs to a different environment served by the same center.
#[derive(Default)]
struct PublicScope {
    r2: Option<PrivateR2>,
    private_roots: BTreeSet<String>,
}

impl PublicScope {
    fn new<'a>(r2: Option<&PrivateR2>, envs: impl Iterator<Item = &'a EdgeEnvironment>) -> Self {
        let Some(r2) = r2 else {
            return Self::default();
        };
        let private_roots = envs
            .flat_map(|env| env.base_packs.iter().chain(&env.extension_packs))
            .filter(|pack| r2.is_private(pack))
            .map(|pack| pack.bao_root.clone())
            .collect();
        Self {
            r2: Some(r2.clone()),
            private_roots,
        }
    }

    fn permits(&self, pack: &PackRef) -> bool {
        if self.private_roots.contains(&pack.bao_root)
            || self.r2.as_ref().is_some_and(|r2| r2.is_private(pack))
        {
            return false;
        }
        [&pack.r2_url, &pack.manifest_url, &pack.outboard_url]
            .into_iter()
            .chain(&pack.dictionary_url)
            .all(|url| {
                url.starts_with("https://")
                    && !url.contains(['?', '#', '@', '\\'])
                    && url::Url::parse(url).is_ok_and(|parsed| parsed.as_str() == url)
                    && self
                        .r2
                        .as_ref()
                        .is_none_or(|r2| r2.signer.pack_relative_path(url).is_err())
            })
    }
}

impl Release {
    fn verify(
        &self,
        index: &PackIndex,
        env_id: &str,
        env: &EdgeEnvironment,
        scope: &PublicScope,
    ) -> Result<Arc<Snapshot>, ()> {
        let pack = &self.pack;
        let trust = index.trust_store();
        if self.environment != env_id
            || !env.extension_packs.is_empty()
            || !pack.p2p_peers.is_empty()
            || pack.manifest_size > MAX_PACK_MANIFEST_BYTES
            || heartbeat_answer(
                false,
                false,
                Advice::default(),
                std::slice::from_ref(pack),
                None,
                None,
            )
            .encode()
            .is_err()
            || !scope.permits(pack)
        {
            return Err(());
        }
        let signed = STANDARD.decode(&self.signed_ltoc_b64).map_err(|_| ())?;
        if signed.len() != pack.manifest_size as usize {
            return Err(());
        }
        let manifest = trust
            .verify_manifest(
                &signed,
                &ExpectedPack {
                    pack_id: &pack.pack_id,
                    bao_root: pmev_cas::Hash::from_hex(&pack.bao_root).map_err(|_| ())?,
                    lcas_len: pack.size,
                    toolchain: &env.toolchain,
                    modules: &[],
                },
            )
            .map_err(|_| ())?;
        if manifest.epoch == 0
            || manifest.modules.is_empty()
            || manifest.modules.len() > MAX_PRECOMPILED_MODULES
            || manifest.dictionary.is_some() != pack.dictionary_url.is_some()
        {
            return Err(());
        }
        let reserved = &trust.root().spec().reserved_namespaces;
        let mut names = BTreeSet::new();
        for entry in &manifest.modules {
            let first = entry.name.split('.').next().ok_or(())?;
            // CAS permits names that Edge v2 cannot encode. Reject them
            // before promotion, not after a job has been claimed.
            if !valid_module_name(&entry.name)
                || reserved.iter().any(|part| part.eq_ignore_ascii_case(first))
                || !names.insert(entry.name.to_ascii_lowercase())
                || strategy_b::verify_d7_manifest_entry(entry).is_err()
            {
                return Err(());
            }
        }
        for base in &env.base_packs {
            let known = index.manifest(&base.bao_root).ok_or(())?;
            if base.pack_id == pack.pack_id
                || base.bao_root == pack.bao_root
                || known.toolchain != env.toolchain
                || known.pack_id != base.pack_id
                || known.lcas_len != base.size
                || known
                    .modules
                    .iter()
                    .any(|m| names.contains(&m.name.to_ascii_lowercase()))
            {
                return Err(());
            }
        }
        Ok(Arc::new(Snapshot {
            pack: pack.clone(),
            manifest,
            manifest_digest: blake3::hash(self.signed_ltoc_b64.as_bytes()),
            trust_version: trust.root().version(),
        }))
    }
}

fn read(path: &Path, limit: u64) -> Result<Option<Vec<u8>>, ()> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Ok(m) if m.is_file() => strategy_b::read_regular_bounded(path, limit)
            .map(Some)
            .map_err(|_| ()),
        _ => Err(()),
    }
}

fn commit(folder: &Path, journal: &Journal) -> Result<(), ()> {
    let mut tmp = tempfile::NamedTempFile::new_in(folder).map_err(|_| ())?;
    let bytes = serde_json::to_vec(journal).map_err(|_| ())?;
    if bytes.len() as u64 > 2 * LIMIT + 4096 {
        return Err(());
    }
    tmp.write_all(&bytes).map_err(|_| ())?;
    tmp.as_file().sync_all().map_err(|_| ())?;
    tmp.persist(folder.join("active.json")).map_err(|_| ())?;
    #[cfg(unix)]
    std::fs::File::open(folder)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| ())?;
    Ok(())
}

fn activate(
    folder: &Path,
    index: &PackIndex,
    env_id: &str,
    env: &EdgeEnvironment,
    cached: Option<&Arc<Snapshot>>,
    scope: &PublicScope,
) -> Result<Arc<Snapshot>, ()> {
    let active = read(&folder.join("active.json"), 2 * LIMIT + 4096)?;
    let old: Option<Journal> = active
        .as_deref()
        .map(serde_json::from_slice)
        .transpose()
        .map_err(|_| ())?;
    // Losing a journal must not silently reset the epoch watermark.
    if cached.is_some() && old.is_none() {
        return Err(());
    }
    let pending = read(&folder.join("next.json"), LIMIT)?;
    let changed = pending
        .as_deref()
        .map(|b| blake3::hash(b).to_hex().to_string());
    if pending.is_none()
        || old
            .as_ref()
            .is_some_and(|o| Some(&o.command) == changed.as_ref())
    {
        let current = old.ok_or(())?.current;
        if let Some(cached) = cached {
            if cached.trust_version == index.trust_root_version()
                && cached.pack == current.pack
                && cached.manifest_digest == blake3::hash(current.signed_ltoc_b64.as_bytes())
                && current.environment == env_id
            {
                return Ok(cached.clone());
            }
        }
        return current.verify(index, env_id, env, scope);
    }
    let command = changed.ok_or(())?;
    let change: Change = serde_json::from_slice(&pending.ok_or(())?).map_err(|_| ())?;
    let highest = old.as_ref().map_or(0, |journal| journal.highest);
    let (current, rollback) = match change {
        Change::Publish(release) => (release, false),
        Change::Rollback(request) => {
            let journal = old.as_ref().ok_or(())?;
            let previous = journal.previous.as_ref().ok_or(())?;
            if request.rollback_from != journal.current.pack.bao_root
                || request.rollback_to != previous.pack.bao_root
            {
                return Err(());
            }
            (previous.clone(), true)
        }
    };
    let snapshot = current.verify(index, env_id, env, scope)?;
    let epoch = snapshot.manifest.epoch;
    if !rollback && epoch <= highest {
        return Err(());
    }
    if old
        .as_ref()
        .is_some_and(|o| o.current.pack.bao_root == current.pack.bao_root)
    {
        return Err(());
    }
    if index.trust_root_version() != snapshot.trust_version {
        return Err(());
    }
    commit(
        folder,
        &Journal {
            current,
            previous: old.map(|o| o.current),
            highest: highest.max(epoch),
            command,
        },
    )?;
    Ok(snapshot)
}

fn in_base(index: &PackIndex, env: &EdgeEnvironment, name: &str) -> bool {
    env.base_packs.iter().any(|base| {
        index
            .manifest(&base.bao_root)
            .is_some_and(|m| m.module(name).is_some())
    })
}

pub(super) struct Extensions {
    root: PathBuf,
    scope: PublicScope,
    active: Mutex<HashMap<String, Arc<Snapshot>>>,
    // Heartbeats must not wait for disk I/O, fsync or signature verification.
    pinned: Mutex<HashMap<String, (u64, Arc<Snapshot>)>>,
}

impl Extensions {
    pub(super) fn new(state_dir: &Path, config: &EdgeConfig) -> Self {
        Self::with_scope(
            state_dir,
            PublicScope::new(config.r2.as_ref(), config.environments.values()),
        )
    }

    fn with_scope(state_dir: &Path, scope: PublicScope) -> Self {
        Self {
            root: state_dir.join("edge/extensions"),
            scope,
            active: Mutex::default(),
            pinned: Mutex::default(),
        }
    }

    pub(super) fn renew(&self, id: &str, expires: u64) {
        let mut pins = self.pinned.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((until, _)) = pins.get_mut(id) {
            *until = (*until).max(expires);
        }
    }

    /// Called on the blocking read pool, never on the async executor.
    pub(super) fn plan(
        &self,
        index: Option<&PackIndex>,
        env: &EdgeEnvironment,
        payload: &pmev_contract::pm_v1::LeanPayload,
        lease: &pmev_store::JobLease,
        now: u64,
    ) -> Result<Option<strategy_b::ResolvedDependencies>, ()> {
        let id = &payload.request.environment_id;
        if lease.request_id != payload.request.request_id || lease.expires_at_ms <= now {
            return Err(());
        }
        let folder = self.root.join(hex::encode(id.as_bytes()));
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        let existing = {
            let mut pins = self.pinned.lock().unwrap_or_else(PoisonError::into_inner);
            pins.retain(|_, (until, _)| *until > now);
            pins.get(&lease.lease_id)
                .map(|(_, snapshot)| snapshot.clone())
        };
        let snapshot = if let Some(pinned) = existing {
            pinned
        } else {
            match std::fs::symlink_metadata(&folder) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && !active.contains_key(id) => {
                    return Ok(None)
                }
                Ok(m)
                    if m.is_dir()
                        && std::fs::symlink_metadata(&self.root).is_ok_and(|m| m.is_dir()) => {}
                _ => return Err(()),
            }
            let index = index.ok_or(())?;
            // A broken extension must not block a base-only job.
            if payload
                .required_modules
                .iter()
                .all(|name| in_base(index, env, name))
            {
                return Ok(None);
            }
            let snapshot = match activate(&folder, index, id, env, active.get(id), &self.scope) {
                Ok(snapshot) => snapshot,
                Err(()) => {
                    tracing::warn!("extension registration refused, retaining verified release");
                    match active.get(id) {
                        Some(snapshot) => snapshot.clone(),
                        None => {
                            let bytes =
                                read(&folder.join("active.json"), 2 * LIMIT + 4096)?.ok_or(())?;
                            let journal: Journal =
                                serde_json::from_slice(&bytes).map_err(|_| ())?;
                            journal.current.verify(index, id, env, &self.scope)?
                        }
                    }
                }
            };
            active.insert(id.clone(), snapshot.clone());
            snapshot
        };
        let index = index.ok_or(())?;
        if snapshot.trust_version != index.trust_root_version() {
            return Err(());
        }
        let mut used = false;
        for name in &payload.required_modules {
            if snapshot.manifest.module(name).is_some() {
                used = true;
            } else if !in_base(index, env, name) {
                return Err(());
            }
        }
        if !used {
            return Ok(None);
        }
        self.pinned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(lease.lease_id.clone())
            .or_insert_with(|| (lease.expires_at_ms, snapshot.clone()));
        drop(active);
        // A signed extension is one closed release. No unsigned dependency list
        // or rows of a different release can change the files in this plan.
        let precompiled_modules = snapshot
            .manifest
            .modules
            .iter()
            .map(|m| PrecompiledModule {
                module: m.name.clone(),
                pack: snapshot.pack.clone(),
            })
            .collect();
        Ok(Some(strategy_b::ResolvedDependencies {
            precompiled_modules,
            ..Default::default()
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use pmev_cas::packfile::{
        build_pack, sign_manifest, FileInput, FileKind, ModuleInput, ModuleLayout, PackSpec,
        TrustRoot, TrustRootSpec, TrustStore, BASE_NAMESPACES, BASE_WINDOW,
    };
    use pmev_cas::r2_fetcher::{FetchConfig, HttpFetcher};

    fn signer() -> SigningKey {
        SigningKey::from_bytes(&[42; 32])
    }

    fn release(epoch: u64, name: &str) -> Release {
        let mut bytes = b"olean\x02\x01".to_vec();
        bytes.resize(80, 0);
        bytes.extend_from_slice(&BASE_WINDOW.start.to_le_bytes());
        bytes.resize(1200, epoch as u8);
        let spec = PackSpec {
            pack_id: "extra",
            toolchain: "leanprover/lean4:v4.36.0",
            epoch,
            zstd_level: 3,
        };
        let module = ModuleInput {
            name,
            layout: ModuleLayout::Plain,
            files: vec![FileInput {
                kind: FileKind::Olean,
                data: &bytes,
            }],
        };
        let manifest = build_pack(&spec, &[module], None).unwrap().manifest;
        let signed = sign_manifest(&manifest, &[signer()]).unwrap();
        let pack = PackRef {
            pack_id: manifest.pack_id.clone(),
            bao_root: manifest.lcas_root.to_hex().to_string(),
            size: manifest.lcas_len,
            manifest_size: signed.len() as u32,
            manifest_url: format!("https://packs.example.org/{epoch}.ltoc"),
            r2_url: format!("https://packs.example.org/{epoch}.lcas"),
            outboard_url: format!("https://packs.example.org/{epoch}.obao"),
            dictionary_url: None,
            p2p_peers: vec![],
        };
        Release {
            environment: "env".into(),
            pack,
            signed_ltoc_b64: STANDARD.encode(signed),
        }
    }

    fn setup() -> (PackIndex, EdgeEnvironment) {
        let trust = TrustStore::new(
            TrustRoot::new(TrustRootSpec {
                version: 1,
                base_keys: vec![signer().verifying_key().to_bytes()],
                extension_keys: vec![],
                base_threshold: 1,
                extension_threshold: 1,
                reserved_namespaces: BASE_NAMESPACES.map(String::from).into(),
            })
            .unwrap(),
        );
        (
            PackIndex::new(trust, HttpFetcher::new(FetchConfig::default())),
            EdgeEnvironment {
                toolchain: "leanprover/lean4:v4.36.0".into(),
                base_packs: vec![],
                extension_packs: vec![],
            },
        )
    }

    #[test]
    fn validates_full_binding_and_rejects_base_or_mixed_release() {
        let (index, env) = setup();
        let scope = PublicScope::default();
        let mut a = release(1, "Project.A");
        assert!(a.verify(&index, "env", &env, &scope).is_ok());
        assert!(a.verify(&index, "other", &env, &scope).is_err());
        assert!(release(1, "Mathlib.Test")
            .verify(&index, "env", &env, &scope)
            .is_err());
        let b = release(2, "Project.A");
        a.pack = b.pack;
        assert!(a.verify(&index, "env", &env, &scope).is_err());
        let mut signed = STANDARD.decode(&a.signed_ltoc_b64).unwrap();
        *signed.last_mut().unwrap() ^= 1;
        a.signed_ltoc_b64 = STANDARD.encode(signed);
        a.pack = release(1, "Project.A").pack;
        assert!(a.verify(&index, "env", &env, &scope).is_err());
    }

    #[test]
    fn signed_release_missing_required_sidecars_never_replaces_the_journal() {
        let temp = tempfile::tempdir().unwrap();
        let folder = temp.path();
        let (index, env) = setup();
        let scope = PublicScope::default();
        let a = release(1, "Project.A");
        let mut b = release(2, "Project.A");
        let verified = b.verify(&index, "env", &env, &scope).unwrap();
        let mut incomplete = (*verified.manifest).clone();
        incomplete.modules[0].layout = ModuleLayout::WithSidecars;
        let signed = sign_manifest(&incomplete, &[signer()]).unwrap();
        b.pack.manifest_size = signed.len() as u32;
        b.signed_ltoc_b64 = STANDARD.encode(signed);
        let next = folder.join("next.json");
        std::fs::write(&next, serde_json::to_vec(&a).unwrap()).unwrap();
        let first = activate(folder, &index, "env", &env, None, &scope).unwrap();
        let committed = std::fs::read(folder.join("active.json")).unwrap();
        std::fs::write(&next, serde_json::to_vec(&b).unwrap()).unwrap();
        for cached in [Some(&first), None] {
            assert!(activate(folder, &index, "env", &env, cached, &scope).is_err());
            assert_eq!(
                std::fs::read(folder.join("active.json")).unwrap(),
                committed
            );
        }
    }

    #[test]
    fn incompatible_module_or_url_is_refused_before_publication() {
        let (index, env) = setup();
        let scope = PublicScope::default();
        for name in ["Project.Bad-Name", "Project.0Bad", "Project.λ"] {
            assert!(release(1, name)
                .verify(&index, "env", &env, &scope)
                .is_err());
        }
        let mut a = release(1, "Project.A");
        for url in [
            "https://packs.example.org/../private/file",
            "https://packs.example.org/a?token=unused",
            "https://packs.example.org/a#fragment",
            "http://127.0.0.1/public",
        ] {
            a.pack.r2_url = url.into();
            assert!(a.verify(&index, "env", &env, &scope).is_err());
        }
    }

    #[test]
    fn cannot_register_another_environments_private_id_root_or_path() {
        use crate::config::Env;
        use std::collections::BTreeMap;
        let (index, env) = setup();
        let a = release(1, "Project.A");
        let base = format!("https://{}.r2.cloudflarestorage.com", "1".repeat(32));
        let mut other = env.clone();
        let mut pack = a.pack.clone();
        pack.pack_id = "private".into();
        pack.r2_url = format!("{base}/pilot/packs/a.lcas");
        pack.manifest_url = format!("{base}/pilot/packs/a.ltoc");
        pack.outboard_url = format!("{base}/pilot/packs/a.obao");
        other.base_packs.push(pack);
        let envs = BTreeMap::from([("other".into(), other)]);
        let vars = Env {
            lookup: &|key| {
                Ok(Some(match key {
                    "PM_VERIFY_R2_ENDPOINT" => base.clone(),
                    "PM_VERIFY_R2_BUCKET" => "pilot".into(),
                    "PM_VERIFY_R2_ACCESS_KEY_ID" => "A".repeat(32),
                    "PM_VERIFY_R2_SECRET_ACCESS_KEY" => "s".repeat(64),
                    "PM_VERIFY_R2_PACK_IDS" => "private".into(),
                    _ => return Ok(None),
                }))
            },
        };
        let r2 = PrivateR2::load(&vars, &envs, true, std::time::Duration::from_secs(10)).unwrap();
        let scope = PublicScope::new(r2.as_ref(), envs.values());
        assert!(a.verify(&index, "env", &env, &scope).is_err());
        let b = release(2, "Project.A");
        assert!(b.verify(&index, "env", &env, &scope).is_ok());
        let mut alias = b.pack.clone();
        alias.pack_id = "private".into();
        assert!(!scope.permits(&alias));
        let mut alias = b.pack;
        alias.dictionary_url = Some(format!("{base}/pilot/packs/dict"));
        assert!(!scope.permits(&alias));
    }

    #[test]
    fn activation_pins_lease_and_survives_interruption_restart_and_rollback() {
        let temp = tempfile::tempdir().unwrap();
        let folder = temp.path().join("edge/extensions").join(hex::encode("env"));
        std::fs::create_dir_all(&folder).unwrap();
        let next = folder.join("next.json");
        let (index, env) = setup();
        let hot = Extensions::with_scope(temp.path(), PublicScope::default());
        let a = release(1, "Project.A");
        let b = release(2, "Project.A");
        let payload: pmev_contract::pm_v1::LeanPayload =
            serde_json::from_value(serde_json::json!({
                "request":{"schema_version":1,"request_id":"req1","project_id":"p","bench_id":"b",
                    "manifest_version":"v1","work_id":"w","work_version":1,"delivery_id":"d",
                    "capability":"lean4:l1","environment_id":"env","content_sha256":"0".repeat(64)},
                "source":"", "signatures":[], "required_modules":["Project.A"]
            }))
            .unwrap();
        let assigned = |hot: &Extensions, id: &str, now: u64| {
            let lease = pmev_store::JobLease {
                lease_id: id.into(),
                request_id: "req1".into(),
                worker_id: "worker".into(),
                epoch: 1,
                attempt: 1,
                acquired_at_ms: now,
                expires_at_ms: now + 100,
            };
            hot.plan(Some(&index), &env, &payload, &lease, now)
                .unwrap()
                .unwrap()
                .precompiled_modules[0]
                .pack
                .bao_root
                .clone()
        };
        std::fs::write(&next, serde_json::to_vec(&a).unwrap()).unwrap();
        assert_eq!(assigned(&hot, "old", 1), a.pack.bao_root);
        assert_eq!(assigned(&hot, "same", 1), a.pack.bao_root);
        {
            let pins = hot.pinned.lock().unwrap();
            assert!(Arc::ptr_eq(&pins["old"].1, &pins["same"].1));
        }
        hot.renew("old", 500);
        std::fs::write(&next, b"{").unwrap();
        assert_eq!(assigned(&hot, "during", 2), a.pack.bao_root);
        std::fs::write(&next, serde_json::to_vec(&b).unwrap()).unwrap();
        assert_eq!(assigned(&hot, "new", 3), b.pack.bao_root);
        assert_eq!(assigned(&hot, "old", 105), a.pack.bao_root);
        let restarted = Extensions::with_scope(temp.path(), PublicScope::default());
        assert_eq!(assigned(&restarted, "after", 110), b.pack.bao_root);
        std::fs::write(&next, serde_json::to_vec(&a).unwrap()).unwrap();
        assert_eq!(assigned(&restarted, "stale", 111), b.pack.bao_root);
        let rollback =
            serde_json::json!({"rollback_from":b.pack.bao_root,"rollback_to":a.pack.bao_root});
        std::fs::write(&next, serde_json::to_vec(&rollback).unwrap()).unwrap();
        assert_eq!(assigned(&restarted, "back", 112), a.pack.bao_root);
        assert_eq!(assigned(&restarted, "after", 113), b.pack.bao_root);
        assert_eq!(assigned(&restarted, "later", 300), a.pack.bao_root);
        assert_eq!(restarted.pinned.lock().unwrap().len(), 1);
        // A valid but stale command after loss of the journal cannot reset
        // the in-memory watermark or flip the selected release.
        std::fs::rename(folder.join("active.json"), folder.join("saved.json")).unwrap();
        std::fs::write(&next, serde_json::to_vec(&b).unwrap()).unwrap();
        assert_eq!(
            assigned(&restarted, "still-rolled-back", 301),
            a.pack.bao_root
        );
        assert!(!folder.join("active.json").exists());
    }
}
