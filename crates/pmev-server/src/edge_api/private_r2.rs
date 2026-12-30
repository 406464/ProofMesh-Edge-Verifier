//! Private R2 is an optional transport, never a second trust root.
//! Only the configured pack ids are eligible. Server-side metadata and custody
//! readers use the same exact paths. No signed URLs go to the store or prewarm.
use super::{EdgeEnvironment, PackRef};
use crate::config::{err, ConfigError, Env};
use crate::r2::{R2Error, R2Signer};
use pmev_contract::edge_v2::DependencyPlan;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

#[cfg(test)]
mod tests;

#[derive(Clone, Debug)]
pub struct PrivateR2 {
    pub(crate) signer: R2Signer,
    pub(super) uploads: bool,
    pack_ids: BTreeSet<String>,
}

impl PrivateR2 {
    pub(super) fn load(
        env: &Env<'_>,
        environments: &BTreeMap<String, EdgeEnvironment>,
        has_trust_root: bool,
        max_unstarted: Duration,
    ) -> Result<Option<Self>, ConfigError> {
        let uploads = env.flag("PM_VERIFY_R2_UPLOADS_ENABLED")?;
        let ids = env.list("PM_VERIFY_R2_PACK_IDS")?;
        let Some(signer) = R2Signer::load(env)? else {
            if uploads || !ids.is_empty() {
                return err("R2 delivery requires private bucket credentials");
            }
            return Ok(None);
        };
        if ids.is_empty() && !uploads {
            return err("select PM_VERIFY_R2_PACK_IDS and/or PM_VERIFY_R2_UPLOADS_ENABLED");
        }
        if uploads {
            signer.validate_staging_key()?;
            if signer.ttl_secs() < 4 {
                return err(
                    "PM_VERIFY_R2_TTL_SECS must allow the worker's two-second expiry margin (minimum 4)",
                );
            }
        }
        let count = ids.len();
        let pack_ids = ids.into_iter().collect::<BTreeSet<_>>();
        if pack_ids.len() != count {
            return err("PM_VERIFY_R2_PACK_IDS contains duplicates");
        }
        if !pack_ids.is_empty() {
            if !has_trust_root {
                return err("private R2 packs require PM_VERIFY_EDGE_PACK_TRUST_ROOT");
            }
            // Credentials are minted on claim, not at process startup. Cover
            // the maximum pre-start fetch window, including clock granularity.
            if signer.ttl_secs() < max_unstarted.as_secs().saturating_add(30) {
                return err(
                    "private pack TTL must cover PM_VERIFY_EDGE_MAX_UNSTARTED_SECS plus 30 seconds",
                );
            }
        }
        let config = Self {
            signer,
            uploads,
            pack_ids,
        };
        let mut missing = config.pack_ids.clone();
        // A single content root is shared across the custody and manifest
        // indexes. It must never have both a public and a private binding.
        let mut by_root = BTreeMap::new();
        let mut by_id = BTreeMap::new();
        for (toolchain, pack) in environments.values().flat_map(|e| {
            e.base_packs
                .iter()
                .chain(&e.extension_packs)
                .map(|pack| (&e.toolchain, pack))
        }) {
            let private = config.is_private(pack);
            if let Some(previous) = by_root.insert(&pack.bao_root, (toolchain, pack)) {
                if (private || config.is_private(previous.1)) && previous != (toolchain, pack) {
                    return err("private pack Bao root has conflicting metadata or visibility");
                }
            }
            if private
                && by_id
                    .insert(&pack.pack_id, (toolchain, pack))
                    .is_some_and(|previous| previous != (toolchain, pack))
            {
                return err("private pack id must identify one immutable pack");
            }
            for url in [&pack.manifest_url, &pack.outboard_url, &pack.r2_url]
                .into_iter()
                .chain(&pack.dictionary_url)
            {
                if private != config.signer.pack_relative_path(url).is_ok() {
                    return err("R2 pack ids must match all and only canonical URLs under the private pack prefix");
                }
            }
            missing.remove(&pack.pack_id);
        }
        if !missing.is_empty() {
            return err(
                "PM_VERIFY_R2_PACK_IDS contains a pack outside the configured environments",
            );
        }
        Ok(Some(config))
    }

    pub(super) fn serves_packs(&self) -> bool {
        !self.pack_ids.is_empty()
    }

    pub(super) fn is_private(&self, pack: &PackRef) -> bool {
        self.pack_ids.contains(&pack.pack_id)
    }

    pub(super) fn sign_pack(&self, pack: &mut PackRef) -> Result<(), R2Error> {
        if !self.is_private(pack) {
            return Ok(());
        }
        for url in [
            &mut pack.manifest_url,
            &mut pack.outboard_url,
            &mut pack.r2_url,
        ]
        .into_iter()
        .chain(&mut pack.dictionary_url)
        {
            let object = self.signer.pack_relative_path(url)?;
            *url = self.signer.pack_get(&object)?.into_string();
        }
        pack.p2p_peers.clear();
        Ok(())
    }

    /// A module plan can name the same pack thousands of times. Issue exactly
    /// one set of URLs per pack so these references stay byte-identical.
    pub(super) fn grant(&self, plan: &mut DependencyPlan) -> Result<u64, R2Error> {
        let mut sent: BTreeMap<String, PackRef> = BTreeMap::new();
        for pack in plan.base_packs.iter_mut().chain(
            plan.precompiled_modules
                .iter_mut()
                .map(|module| &mut module.pack),
        ) {
            if !self.is_private(pack) {
                continue;
            }
            if let Some(signed) = sent.get(&pack.pack_id) {
                if (pack.bao_root.as_str(), pack.size, pack.manifest_size)
                    != (signed.bao_root.as_str(), signed.size, signed.manifest_size)
                {
                    return Err(R2Error::InvalidObject);
                }
                pack.clone_from(signed);
            } else {
                self.sign_pack(pack)?;
                sent.insert(pack.pack_id.clone(), pack.clone());
            }
        }
        Ok(sent.len() as u64)
    }
}
