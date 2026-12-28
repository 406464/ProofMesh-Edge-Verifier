//! Checks specific to center-generated DAG assignments. Keep only the seal
//! names and a commitment to the lease and its inputs, never a second source tree.

// @author 署名：406464 — 大肥鱼 @ DeepSeek Harness
use std::collections::{BTreeMap, BTreeSet};

use super::{CachedBaseView, Toolchain};
use pmev_cas::packfile::BASE_NAMESPACES;
use pmev_contract::edge_v2::{ClaimAssignment, DeliveryMode, EdgeMessage, MAX_SOURCE_MODULES};
use pmev_contract::lane::valid_module_name;
use pmev_contract::pm_v1::{MAX_ALLOWED_IMPORTS, MAX_SOURCE_BYTES};

pub(super) const DAG_MODULE: &str = "lean4:dag-module";

pub(super) struct DagJob {
    pub target: String,
    pub seals: BTreeSet<String>,
    fingerprint: blake3::Hash,
    // Every supplied dependency must be imported later, directly or transitively.
    imported: BTreeMap<String, bool>,
    local_roots: BTreeSet<String>,
    external: BTreeSet<String>,
    bytes: usize,
}

// Match the scheduler's portable module paths before writing any sources.
fn portable_module(name: &str) -> bool {
    valid_module_name(name)
        && name.split('.').all(|part| {
            let part = part.to_ascii_lowercase();
            !(matches!(part.as_str(), "con" | "prn" | "aux" | "nul")
                || part.len() == 4
                    && (part.starts_with("com") || part.starts_with("lpt"))
                    && part.ends_with(|c: char| c.is_ascii_digit()))
        })
}

fn seal_name(name: &str) -> bool {
    name.len() <= 256
        && !matches!(
            name,
            "sorryAx" | "propext" | "Classical.choice" | "Quot.sound"
        )
        && name.split('.').all(|part| {
            let mut bytes = part.bytes();
            bytes
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'\''))
        })
}

fn fingerprint(job: &ClaimAssignment) -> Option<blake3::Hash> {
    let mut digest = blake3::Hasher::new();
    serde_json::to_writer(&mut digest, job).ok()?;
    Some(digest.finalize())
}

impl DagJob {
    pub fn new(job: &ClaimAssignment) -> Option<Self> {
        job.validate().ok()?;
        let spec = &job.execution_spec;
        let plan = &job.dependency_plan;
        if spec.delivery_mode != DeliveryMode::KproofUploadUnder16Mb
            || spec.max_heartbeats != 400_000
            || !plan.precompiled_modules.is_empty()
            || plan.compile_from_source_modules.len() >= MAX_SOURCE_MODULES
        {
            return None;
        }
        let target = job.target_payload.target_module.as_ref()?;
        let mut names = BTreeSet::new();
        let mut local_roots = BTreeSet::new();
        for name in plan
            .compile_from_source_modules
            .iter()
            .map(|m| &m.module)
            .chain([target])
        {
            let root = name.split('.').next()?.to_ascii_lowercase();
            if !portable_module(name)
                || BASE_NAMESPACES
                    .iter()
                    .any(|base| base.eq_ignore_ascii_case(&root))
                || !names.insert(name.to_ascii_lowercase())
            {
                return None;
            }
            local_roots.insert(root);
        }
        Some(Self {
            target: target.clone(),
            seals: BTreeSet::new(),
            fingerprint: fingerprint(job)?,
            imported: BTreeMap::new(),
            local_roots,
            external: BTreeSet::new(),
            bytes: 0,
        })
    }

    pub fn matches(&self, job: &ClaimAssignment) -> bool {
        fingerprint(job) == Some(self.fingerprint)
    }

    // The center constructs canonical import lines, followed by either a
    // definitions module, an axiom-only seal, or the guard-assembled target.
    fn check_header<'a>(&mut self, source: &'a [u8]) -> Option<&'a str> {
        let mut text = std::str::from_utf8(source).ok()?;
        if !text.starts_with("import ") || text.contains('\0') {
            return None;
        }
        let mut previous = "";
        let mut count = 0;
        while let Some(line) = text.strip_prefix("import ") {
            let (module, rest) = line.split_once('\n')?;
            count += 1;
            if count > MAX_ALLOWED_IMPORTS || module <= previous || !portable_module(module) {
                return None;
            }
            previous = module;
            if self
                .local_roots
                .contains(&module.split('.').next()?.to_ascii_lowercase())
            {
                *self.imported.get_mut(module)? = true;
            } else {
                self.external.insert(module.to_owned());
            }
            text = rest;
        }
        // The scheduler also forbids an import token outside the generated header.
        if text
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|word| word == "import")
        {
            return None;
        }
        Some(text)
    }

    pub fn check_dependency(&mut self, module: &str, source: &[u8]) -> Option<()> {
        self.bytes = self.bytes.checked_add(source.len())?;
        // 32 MiB of source plus generated import headers and seal signatures.
        if self.bytes > 64 * 1024 * 1024 || source.len() > MAX_SOURCE_BYTES {
            return None;
        }
        let body = self.check_header(source)?;
        self.imported.insert(module.to_owned(), false);
        // Only the exact axiom-only form emitted by generate_seal_source
        // contributes names. The fingerprint is checked again at execution,
        // and the public .olean must match before the target can run.
        if body.starts_with("axiom ") {
            for line in body.lines() {
                let rest = line.strip_prefix("axiom ")?.trim_start();
                let end = rest.find(|c: char| c.is_whitespace() || "({[⦃:".contains(c))?;
                let name = &rest[..end];
                if !seal_name(name)
                    || !rest[end..].contains(':')
                    || self.seals.len() >= 4096
                    || !self.seals.insert(name.to_string())
                {
                    return None;
                }
            }
        }
        Some(())
    }

    pub fn check_target(&mut self, source: &[u8]) -> Option<()> {
        self.check_header(source)?;
        self.imported.values().all(|used| *used).then_some(())
    }

    // A missing cross-namespace dependency would otherwise look like a regular
    // library import and a compiler failure could be reported as a bad proof.
    pub fn imports_available(&self, toolchain: &Toolchain, base: Option<&CachedBaseView>) -> bool {
        let library = toolchain.root.join("lib/lean");
        self.external.iter().all(|module| {
            base.is_some_and(|view| view.modules.values().any(|names| names.contains(module)))
                || library
                    .join(format!("{}.olean", module.replace('.', "/")))
                    .is_file()
        })
    }
}
