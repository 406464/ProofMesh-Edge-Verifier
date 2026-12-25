//! Compile profiles and content addresses of library modules.
use crate::{
    convert::{check, int, small, uint},
    db::{Durability, Store},
    error::Result,
};
use pmev_contract::pm_v1::{is_valid_identifier, is_valid_sha256_hex};
use rusqlite::{params, OptionalExtension, Row};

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

const COLUMNS: &str = "module_key, module_name, environment_id, source_zst_bytes,
    public_olean_bytes, bao_root_hash, packfile_id, packfile_offset, r2_object_url,
    median_compile_ms, median_peak_rss_mb";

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

impl Store {
    /// Insert or replace profiles, all or none.
    pub fn put_modules(&self, modules: Vec<ModuleArtifact>) -> Result<()> {
        for m in &modules {
            check(is_valid_sha256_hex(&m.module_key), "invalid module_key")?;
            check(
                is_valid_sha256_hex(&m.bao_root_hash),
                "invalid bao_root_hash",
            )?;
            check(
                (1..=512).contains(&m.module_name.len()),
                "invalid module_name",
            )?;
            check(
                is_valid_identifier(&m.environment_id),
                "invalid environment_id",
            )?;
            check(
                (1..=2_048).contains(&m.r2_object_url.len()),
                "invalid r2_object_url",
            )?;
        }
        self.write(Durability::Normal, move |conn, _| {
            let mut stmt = conn.prepare_cached(&format!(
                "INSERT OR REPLACE INTO module_artifacts ({COLUMNS})
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"
            ))?;
            for m in &modules {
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
}
