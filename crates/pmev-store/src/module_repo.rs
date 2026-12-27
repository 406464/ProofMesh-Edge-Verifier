//! Compile profiles and content addresses of library modules (Strategy B, D38).
use crate::{
    convert::{check, int, small, uint},
    db::{Durability, Store},
    error::{Result, StoreError},
};
use pmev_contract::{
    lane::valid_module_name,
    pm_v1::{is_valid_identifier, is_valid_sha256_hex},
};
use rusqlite::{params, OptionalExtension, Row};
use std::collections::{BTreeMap, BTreeSet};

const MAX_URL_BYTES: usize = 2_048;
const MAX_BATCH_LOOKUP_NAMES: usize = 4_096;
const MAX_FILE_KEY_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleArtifact {
    /// 64 lowercase hex characters, like all digests here.
    pub module_key: String,
    pub module_name: String,
    pub environment_id: String,
    pub source_zst_bytes: u64,
    pub public_olean_bytes: u64,
    pub bao_root_hash: String,
    /// Pack and byte offset, if the module is part of one.
    pub packfile: Option<(String, u64)>,
    pub r2_object_url: String,
    pub median_compile_ms: u64,
    pub median_peak_rss_mb: u32,
}

/// One Strategy-B module index entry prepared offline for import (decision D38).
///
/// `expected_file_digests` records the per-file BLAKE3 digests (`.olean` and, for
/// module-ized libraries, `.olean.server`, `.olean.private`, `.ir`, `.ir.sig` per D7)
/// that must exactly match the verified `.ltoc` manifest before admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleIndexEntry {
    pub artifact: ModuleArtifact,
    pub expected_file_digests: BTreeMap<String, String>,
}

/// Operator-supplied digests extracted from verified, signed `.ltoc` manifests (D13, D38).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestModuleDigests {
    /// Verified Bao root hash (64 lowercase hex) of the pack or object carrying this module.
    pub bao_root_hash: String,
    /// Exact map of file identifier (extension or relative path) to 64-hex BLAKE3 digest
    /// from the signed `.ltoc` manifest.
    pub file_digests: BTreeMap<String, String>,
}

const COLUMNS: &str = "module_key, module_name, environment_id, source_zst_bytes,
    public_olean_bytes, bao_root_hash, packfile_id, packfile_offset, r2_object_url,
    median_compile_ms, median_peak_rss_mb";

/// HTTPS, or plain HTTP to a literal loopback address (`127.0.0.1` or `[::1]`).
/// No userinfo, backslashes, whitespace or control characters.
fn is_valid_artifact_url(value: &str) -> bool {
    if value.is_empty()
        || value.len() > MAX_URL_BYTES
        || !value.bytes().all(|b| b.is_ascii_graphic())
    {
        return false;
    }
    let (rest, needs_loopback) = match (
        value.strip_prefix("https://"),
        value.strip_prefix("http://"),
    ) {
        (Some(rest), _) => (rest, false),
        (_, Some(rest)) => (rest, true),
        _ => return false,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains(['@', '\\']) {
        return false;
    }
    let port_ok = |port: &str| {
        port.is_empty()
            || port
                .strip_prefix(':')
                .is_some_and(|digits| !digits.is_empty() && digits.parse::<u16>().is_ok())
    };
    let loopback = ["127.0.0.1", "[::1]"]
        .into_iter()
        .any(|host| authority.strip_prefix(host).is_some_and(port_ok));
    if needs_loopback {
        return loopback;
    }
    // For https://, reject bare `:` or invalid port suffix when a port is present.
    if let Some(rest_host) = authority.strip_prefix('[') {
        match rest_host.split_once(']') {
            Some((ipv6, suffix)) => !ipv6.is_empty() && port_ok(suffix),
            None => false,
        }
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        !host.is_empty() && !port.is_empty() && port.parse::<u16>().is_ok()
    } else {
        true
    }
}

fn validate_artifact(m: &ModuleArtifact) -> Result<()> {
    check(is_valid_sha256_hex(&m.module_key), "invalid module_key")?;
    check(
        is_valid_sha256_hex(&m.bao_root_hash),
        "invalid bao_root_hash",
    )?;
    check(valid_module_name(&m.module_name), "invalid module_name")?;
    check(
        is_valid_identifier(&m.environment_id),
        "invalid environment_id",
    )?;
    check(
        m.packfile
            .as_ref()
            .is_none_or(|(id, _)| is_valid_identifier(id)),
        "invalid packfile_id",
    )?;
    check(
        is_valid_artifact_url(&m.r2_object_url),
        "invalid r2_object_url",
    )?;
    int(m.source_zst_bytes)?;
    int(m.public_olean_bytes)?;
    int(m.median_compile_ms)?;
    if let Some((_, offset)) = &m.packfile {
        int(*offset)?;
    }
    Ok(())
}

fn valid_file_map(map: &BTreeMap<String, String>) -> bool {
    !map.is_empty()
        && map.iter().all(|(key, digest)| {
            (1..=MAX_FILE_KEY_BYTES).contains(&key.len())
                && !key.chars().any(char::is_control)
                && is_valid_sha256_hex(digest)
        })
}

/// D38 consistency check: verifies every candidate module index entry against the
/// operator-supplied map of verified `.ltoc` manifest digests (`module_name -> digests`).
///
/// Rejects the entire batch if any entry is malformed, duplicates a key or module name,
/// is absent from `manifest_digests`, has a mismatched `bao_root_hash`, or does not match
/// the exact per-file digest set (`.olean` plus all sidecars / `.ir` per D7 & D38).
pub fn verify_against_manifest_hashes(
    entries: &[ModuleIndexEntry],
    manifest_digests: &BTreeMap<String, ManifestModuleDigests>,
) -> Result<Vec<ModuleArtifact>> {
    let mut seen_keys = BTreeSet::new();
    let mut seen_names = BTreeSet::new();
    let mut verified = Vec::with_capacity(entries.len());

    for entry in entries {
        validate_artifact(&entry.artifact)?;
        check(
            seen_keys.insert(entry.artifact.module_key.as_str()),
            "duplicate module_key in index batch",
        )?;
        check(
            seen_names.insert((
                entry.artifact.environment_id.as_str(),
                entry.artifact.module_name.as_str(),
            )),
            "duplicate module_name in index batch",
        )?;
        check(
            valid_file_map(&entry.expected_file_digests),
            "invalid expected_file_digests",
        )?;
        let expected = manifest_digests
            .get(&entry.artifact.module_name)
            .ok_or(StoreError::Invalid("module absent from signed manifest"))?;
        check(
            is_valid_sha256_hex(&expected.bao_root_hash) && valid_file_map(&expected.file_digests),
            "invalid manifest digest entry",
        )?;
        check(
            entry.artifact.bao_root_hash == expected.bao_root_hash,
            "bao_root_hash does not match signed manifest",
        )?;
        check(
            entry.expected_file_digests == expected.file_digests,
            "expected file digests do not match signed manifest",
        )?;
        verified.push(entry.artifact.clone());
    }
    Ok(verified)
}

fn artifact(r: &Row<'_>) -> rusqlite::Result<ModuleArtifact> {
    let pack_id: Option<String> = r.get(6)?;
    let offset: Option<i64> = r.get(7)?;
    Ok(ModuleArtifact {
        module_key: r.get(0)?,
        module_name: r.get(1)?,
        environment_id: r.get(2)?,
        source_zst_bytes: uint(r.get(3)?),
        public_olean_bytes: uint(r.get(4)?),
        bao_root_hash: r.get(5)?,
        packfile: pack_id.zip(offset.map(uint)),
        r2_object_url: r.get(8)?,
        median_compile_ms: uint(r.get(9)?),
        median_peak_rss_mb: small(r.get(10)?),
    })
}

fn insert_modules(conn: &rusqlite::Connection, modules: &[ModuleArtifact]) -> Result<()> {
    let mut stmt = conn.prepare_cached(&format!(
        "INSERT OR REPLACE INTO module_artifacts ({COLUMNS})
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"
    ))?;
    for m in modules {
        let (pack_id, offset) = match &m.packfile {
            Some((id, offset)) => (Some(id), Some(int(*offset)?)),
            None => (None, None),
        };
        stmt.execute(params![
            m.module_key,
            m.module_name,
            m.environment_id,
            int(m.source_zst_bytes)?,
            int(m.public_olean_bytes)?,
            m.bao_root_hash,
            pack_id,
            offset,
            m.r2_object_url,
            int(m.median_compile_ms)?,
            m.median_peak_rss_mb,
        ])?;
    }
    Ok(())
}

impl Store {
    /// Insert or replace profiles, all or none.
    pub fn put_modules(&self, modules: Vec<ModuleArtifact>) -> Result<()> {
        for m in &modules {
            validate_artifact(m)?;
        }
        self.write(Durability::Normal, move |conn, _| {
            insert_modules(conn, &modules)
        })
    }

    pub fn module(&self, module_key: &str) -> Result<Option<ModuleArtifact>> {
        self.read(|conn| {
            Ok(conn
                .prepare_cached(&format!(
                    "SELECT {COLUMNS} FROM module_artifacts WHERE module_key = ?1"
                ))?
                .query_row([module_key], artifact)
                .optional()?)
        })
    }

    /// All builds of a module in an environment.
    pub fn modules_named(
        &self,
        environment_id: &str,
        module_name: &str,
    ) -> Result<Vec<ModuleArtifact>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {COLUMNS} FROM module_artifacts
                 WHERE environment_id = ?1 AND module_name = ?2 ORDER BY module_key"
            ))?;
            let rows = stmt.query_map([environment_id, module_name], artifact)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Batch lookup for `ArtifactFetchPolicy` planning: returns one deterministic
    /// artifact entry (lowest `module_key`) per requested module name present in
    /// `environment_id`. Unknown module names are omitted from the returned map.
    pub fn modules_for_names(
        &self,
        environment_id: &str,
        names: &[String],
    ) -> Result<BTreeMap<String, ModuleArtifact>> {
        check(
            is_valid_identifier(environment_id),
            "invalid environment_id",
        )?;
        check(
            names.len() <= MAX_BATCH_LOOKUP_NAMES,
            "too many module names",
        )?;
        let mut unique = BTreeSet::new();
        for name in names {
            check(valid_module_name(name), "invalid module_name")?;
            unique.insert(name.as_str());
        }
        if unique.is_empty() {
            return Ok(BTreeMap::new());
        }
        let names_json = serde_json::to_string(&unique)
            .map_err(|_| StoreError::Invalid("module names are not serializable"))?;
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {COLUMNS} FROM module_artifacts
                 WHERE environment_id = ?1
                   AND module_name IN (SELECT value FROM json_each(?2))
                 ORDER BY module_name, module_key"
            ))?;
            let rows = stmt.query_map(params![environment_id, names_json], artifact)?;
            let mut out = BTreeMap::new();
            for row in rows {
                let m = row?;
                out.entry(m.module_name.clone()).or_insert(m);
            }
            Ok(out)
        })
    }

    /// List indexed module artifacts of an environment in deterministic
    /// `(module_name, module_key)` order, up to `limit` entries.
    pub fn list_environment_modules(
        &self,
        environment_id: &str,
        limit: u32,
    ) -> Result<Vec<ModuleArtifact>> {
        check(
            is_valid_identifier(environment_id),
            "invalid environment_id",
        )?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {COLUMNS} FROM module_artifacts
                 WHERE environment_id = ?1
                 ORDER BY module_name, module_key
                 LIMIT ?2"
            ))?;
            let rows = stmt.query_map(params![environment_id, limit], artifact)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Delete all indexed module artifacts of `environment_id` (for clean D38 re-import).
    /// Returns the number of rows removed. Other environments are untouched.
    pub fn delete_environment_modules(&self, environment_id: &str) -> Result<u64> {
        check(
            is_valid_identifier(environment_id),
            "invalid environment_id",
        )?;
        let env_id = environment_id.to_owned();
        self.write(Durability::Normal, move |conn, _| {
            let removed = conn
                .prepare_cached("DELETE FROM module_artifacts WHERE environment_id = ?1")?
                .execute([env_id])?;
            Ok(removed as u64)
        })
    }

    /// Verify a Strategy-B index batch against signed `.ltoc` manifest digests (D38) and
    /// atomically store it for `environment_id`. When `replace_environment` is true,
    /// previous entries of `environment_id` are removed in the same transaction.
    pub fn import_verified_modules(
        &self,
        environment_id: &str,
        entries: &[ModuleIndexEntry],
        manifest_digests: &BTreeMap<String, ManifestModuleDigests>,
        replace_environment: bool,
    ) -> Result<usize> {
        check(
            is_valid_identifier(environment_id),
            "invalid environment_id",
        )?;
        for entry in entries {
            check(
                entry.artifact.environment_id == environment_id,
                "entry environment_id does not match target environment",
            )?;
        }
        let verified = verify_against_manifest_hashes(entries, manifest_digests)?;
        let count = verified.len();
        let env_id = environment_id.to_owned();
        self.write(Durability::Normal, move |conn, _| {
            if replace_environment {
                conn.prepare_cached("DELETE FROM module_artifacts WHERE environment_id = ?1")?
                    .execute([&env_id])?;
            }
            insert_modules(conn, &verified)?;
            Ok(count)
        })
    }
}
