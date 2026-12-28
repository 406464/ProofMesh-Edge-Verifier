//! Compares the proof of an edge worker with the statements the center compiled (D16).
//!
//! The center compiles the frozen prefix of the source. The edge compiled the same prefix
//! followed by the submission. Everything the expected types rest on must be declared in the
//! proof exactly as in the center's file. That each target proves its expected type is left
//! to the kernels: the lock appends a witness theorem of that type to the proof and names it
//! as a root. Nothing here decides that a proof is valid.
use std::collections::{HashMap, HashSet};
use std::fmt;

use pmev_contract::kproof_meta::dag::{
    AppendedTheorem, Constant, ConstantKind, Digest, Expr, KproofDag, Name,
};
use pmev_contract::kproof_meta::SUBMISSION_MODULE;
use sha2::{Digest as _, Sha256};

use crate::guard_v2::FrozenTarget;

const WITNESS: &str = "proofMeshWitness";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockError {
    /// The proof does not fit the frozen statements. An edge worker alone can cause this, so
    /// it does not speak against the submission.
    Refused(String),
    /// The center's own file is unusable.
    Unconfirmed(String),
}

impl fmt::Display for LockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(why) => write!(f, "proof refused: {why}"),
            Self::Unconfirmed(why) => write!(f, "statement not confirmed: {why}"),
        }
    }
}

impl std::error::Error for LockError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedProof {
    /// Of the proof as the edge sent it.
    pub source_sha256: [u8; 32],
    /// The proof plus the witnesses. Both kernels must check exactly these bytes.
    pub kernel_bytes: Vec<u8>,
    pub kernel_sha256: [u8; 32],
    /// Targets, then witnesses. The verdict needs all of them.
    pub roots: Vec<String>,
    /// Inductive types, constructors and recursors that the center's file does not have.
    pub foreign_inductives: Vec<String>,
}

/// The statements as the center compiled them.
#[derive(Debug, Clone)]
pub struct Frozen {
    /// Name and definition of every constant in the center's file.
    declared: HashMap<Digest, Digest>,
    /// The ones the expected types rest on, with a name for messages.
    needed: Vec<(Digest, String)>,
    /// Names the needed constants take from the base.
    external: HashSet<Digest>,
    targets: Vec<FrozenTarget>,
    /// Trusted module name used to compile the statement, never supplied by the certificate.
    module_name: String,
}

impl Frozen {
    /// `central` is the export of the center's own compilation of the frozen source. The
    /// result is only as trustworthy as that file.
    pub fn from_kproof(central: &[u8], targets: &[FrozenTarget]) -> Result<Self, LockError> {
        Self::from_kproofs(central, &[], targets)
    }

    /// As [`Self::from_kproof`], for a statement that builds on definition modules. Each of
    /// those must be given as the center's own export too, not as part of a merged file: the
    /// lock is what makes a faulty merge harmless.
    pub fn from_kproofs(
        statement: &[u8],
        definitions: &[&[u8]],
        targets: &[FrozenTarget],
    ) -> Result<Self, LockError> {
        Self::from_module_kproofs(statement, definitions, targets, SUBMISSION_MODULE)
    }

    /// Lock the private abbreviations of one named module. Its name comes from
    /// the center's compilation plan. No lookup by suffix or fallback to stdin.
    pub fn from_module_kproofs(
        statement: &[u8],
        definitions: &[&[u8]],
        targets: &[FrozenTarget],
        module_name: &str,
    ) -> Result<Self, LockError> {
        let unconfirmed = |why: String| LockError::Unconfirmed(why);
        if module_name != SUBMISSION_MODULE && !pmev_contract::lane::valid_module_name(module_name)
        {
            return Err(unconfirmed("invalid statement module name".into()));
        }
        if targets.is_empty() {
            return Err(unconfirmed("there are no targets".into()));
        }
        let mut dags = Vec::with_capacity(1 + definitions.len());
        for file in std::iter::once(&statement).chain(definitions) {
            let dag = KproofDag::parse(file).map_err(|e| unconfirmed(e.to_string()))?;
            check_declarations(&dag).map_err(unconfirmed)?;
            dags.push(dag);
        }
        let digests: Vec<_> = dags.iter().map(KproofDag::digests).collect();
        let mut declared = HashMap::new();
        let mut home: HashMap<Digest, (usize, u32)> = HashMap::new();
        for (file, (dag, digests)) in dags.iter().zip(&digests).enumerate() {
            let all: Vec<&Constant> = dag.constants().iter().collect();
            for (constant, digest) in all.iter().zip(digests.constants(&all)) {
                let name = digests.name(constant.name);
                if *declared.entry(name).or_insert(digest) != digest {
                    let name = dag.display(constant.name);
                    return Err(unconfirmed(format!("{name} is defined in two ways")));
                }
                home.entry(name).or_insert((file, constant.name));
            }
        }

        let mut pending = Vec::new();
        for target in targets {
            let name = find_expected(&dags[0], target, module_name)
                .ok_or_else(|| unconfirmed(format!("{} is missing", target.expected_type)))?;
            pending.push(digests[0].name(name));
        }
        let mut reaches: Vec<_> = dags.iter().map(Reach::new).collect();
        let (mut needed, mut external) = (HashMap::new(), HashSet::new());
        while let Some(name) = pending.pop() {
            if needed.contains_key(&name) {
                continue;
            }
            let Some((file, index)) = home.get(&name).copied() else {
                external.insert(name);
                continue;
            };
            for found in reaches[file].extend(vec![index]) {
                let name = digests[file].name(found);
                if reaches[file].declaration(found).is_some() {
                    needed.insert(name, dags[file].display(found));
                } else {
                    pending.push(name);
                }
            }
        }
        let mut needed: Vec<(Digest, String)> = needed.into_iter().collect();
        needed.sort_by(|a, b| a.1.cmp(&b.1));
        Ok(Self {
            needed,
            external,
            declared,
            targets: targets.to_vec(),
            module_name: module_name.to_owned(),
        })
    }

    pub fn lock(&self, edge: &[u8]) -> Result<LockedProof, LockError> {
        let refused = |why: String| LockError::Refused(why);
        let dag = KproofDag::parse(edge).map_err(|e| refused(e.to_string()))?;
        check_declarations(&dag).map_err(refused)?;
        let digests = dag.digests();
        let by_name: HashMap<Digest, &Constant> = dag
            .constants()
            .iter()
            .map(|constant| (digests.name(constant.name), constant))
            .collect();

        if let Some(name) = by_name.keys().find(|name| self.external.contains(*name)) {
            let name = dag.display(by_name[name].name);
            return Err(refused(format!(
                "{name} is redeclared, but the statement uses it"
            )));
        }
        let mut found = Vec::with_capacity(self.needed.len());
        for (name, shown) in &self.needed {
            let constant = by_name
                .get(name)
                .ok_or_else(|| refused(format!("{shown} of the statement is missing")))?;
            found.push(*constant);
        }
        for ((name, shown), digest) in self.needed.iter().zip(digests.constants(&found)) {
            if self.declared[name] != digest {
                return Err(refused(format!(
                    "{shown} differs from the frozen statement"
                )));
            }
        }

        let declaration = |name: u32| by_name.get(&digests.name(name)).copied();
        let mut witnesses = Vec::with_capacity(self.targets.len());
        let mut targets = HashMap::new();
        for (index, target) in self.targets.iter().enumerate() {
            let goal = find_target(&dag, target)
                .and_then(declaration)
                .ok_or_else(|| refused(format!("{} is not declared", target.constant)))?;
            if !goal.is_theorem() {
                return Err(refused(format!("{} is not a theorem", target.constant)));
            }
            let expected = find_expected(&dag, target, &self.module_name)
                .and_then(declaration)
                .ok_or_else(|| refused(format!("{} is missing", target.expected_type)))?;
            // Both elaborate the same text, which names its universes.
            if sorted(&goal.level_params) != sorted(&expected.level_params) {
                return Err(refused(format!(
                    "{} has other universe parameters than its statement",
                    target.constant
                )));
            }
            targets.insert(target.constant.as_str(), goal.name);
            witnesses.push(AppendedTheorem {
                name: format!("w{index}"),
                level_params: expected.level_params.clone(),
                ty: expected.name,
                value: goal.name,
                value_levels: goal.level_params.clone(),
            });
        }

        // The kernels take roots as text, so nothing else may print like one.
        let witness_roots: Vec<String> = (0..witnesses.len())
            .map(|index| format!("{WITNESS}.w{index}"))
            .collect();
        for constant in dag.constants() {
            let taken = witness_roots
                .iter()
                .any(|root| dag.prints_as(constant.name, root))
                || targets.iter().any(|(root, name)| {
                    *name != constant.name && dag.prints_as(constant.name, root)
                });
            if taken {
                let name = dag.display(constant.name);
                return Err(refused(format!(
                    "another declaration is also called {name}"
                )));
            }
        }

        let kernel_bytes = dag
            .with_theorems(WITNESS, &witnesses)
            .map_err(|e| refused(e.to_string()))?;
        Ok(LockedProof {
            source_sha256: Sha256::digest(edge).into(),
            kernel_sha256: Sha256::digest(&kernel_bytes).into(),
            kernel_bytes,
            roots: self
                .targets
                .iter()
                .map(|target| target.constant.clone())
                .chain(witness_roots)
                .collect(),
            foreign_inductives: dag
                .constants()
                .iter()
                .filter(|constant| constant.is_inductive_part())
                .filter(|constant| !self.declared.contains_key(&digests.name(constant.name)))
                .map(|constant| dag.display(constant.name))
                .collect(),
        })
    }
}

/// What holds for every file, whoever compiled it. Axioms of the base are not visible here;
/// the kernels look for them.
fn check_declarations(dag: &KproofDag<'_>) -> Result<(), String> {
    for constant in dag.constants() {
        let what = if constant.is_axiom() {
            "an axiom"
        } else if !constant.is_safe() {
            "unsafe or partial"
        } else {
            continue;
        };
        return Err(format!("{} is {what}", dag.display(constant.name)));
    }
    if let Some(sorry) = dag.find_name(&[Name::Str(0, "sorryAx")]) {
        if dag.referenced_names().contains(&sorry) {
            return Err("the file uses sorry".into());
        }
    }
    Ok(())
}

/// The target by its components. A single component containing dots prints the same but is
/// another name, and is not found.
fn find_target(dag: &KproofDag<'_>, target: &FrozenTarget) -> Option<u32> {
    let parts: Vec<Name<'_>> = target
        .constant
        .split('.')
        .map(|s| Name::Str(0, s))
        .collect();
    dag.find_name(&parts)
}

/// The guard declares it private, and Lean puts the module into private names.
fn find_expected(dag: &KproofDag<'_>, target: &FrozenTarget, module_name: &str) -> Option<u32> {
    let mut parts = vec![Name::Str(0, "_private")];
    parts.extend(module_name.split('.').map(|part| Name::Str(0, part)));
    parts.extend([Name::Num(0, &[0]), Name::Str(0, &target.expected_type)]);
    let name = dag.find_name(&parts)?;
    let declared = dag.constants().iter().any(|constant| {
        constant.name == name && matches!(constant.kind, ConstantKind::Definition { .. })
    });
    declared.then_some(name)
}

/// Follows references from name to name inside one file.
pub(crate) struct Reach<'d, 'a> {
    dag: &'d KproofDag<'a>,
    by_name: HashMap<u32, &'d Constant>,
    /// A recursor names its types, but nothing names the recursor of an inductive type.
    recursors: HashMap<u32, Vec<u32>>,
    seen: HashSet<u32>,
    visited: Vec<bool>,
}

impl<'d, 'a> Reach<'d, 'a> {
    pub(crate) fn new(dag: &'d KproofDag<'a>) -> Self {
        let mut recursors: HashMap<u32, Vec<u32>> = HashMap::new();
        for constant in dag.constants() {
            if let ConstantKind::Recursor { all, .. } = &constant.kind {
                for name in all {
                    recursors.entry(*name).or_default().push(constant.name);
                }
            }
        }
        Self {
            dag,
            by_name: dag.constants().iter().map(|c| (c.name, c)).collect(),
            recursors,
            seen: HashSet::new(),
            visited: vec![false; dag.expr_count()],
        }
    }

    pub(crate) fn declaration(&self, name: u32) -> Option<&'d Constant> {
        self.by_name.get(&name).copied()
    }

    /// `start` and every name its declarations lead to, declared in the file or not, except
    /// what an earlier call returned.
    pub(crate) fn extend(&mut self, start: Vec<u32>) -> Vec<u32> {
        let mut new = Vec::new();
        let mut names = start;
        while let Some(name) = names.pop() {
            if !self.seen.insert(name) {
                continue;
            }
            new.push(name);
            let Some(constant) = self.declaration(name) else {
                continue;
            };
            match &constant.kind {
                ConstantKind::Inductive { all, ctors, .. } => {
                    names.extend(all.iter().chain(ctors));
                    names.extend(self.recursors.get(&name).into_iter().flatten());
                }
                ConstantKind::Constructor { inductive, .. } => names.push(*inductive),
                ConstantKind::Recursor { all, rules, .. } => {
                    names.extend(all.iter().chain(rules.iter().map(|rule| &rule.ctor)));
                }
                _ => {}
            }
            let mut exprs = constant.exprs();
            while let Some(index) = exprs.pop() {
                if std::mem::replace(&mut self.visited[index as usize], true) {
                    continue;
                }
                let expr = self.dag.expr(index);
                if let Expr::Const { name, .. } | Expr::Proj { name, .. } = &expr {
                    names.push(*name);
                }
                exprs.extend(expr.children());
            }
        }
        new
    }
}

fn sorted(names: &[u32]) -> Vec<u32> {
    let mut names = names.to_vec();
    names.sort_unstable();
    names
}

#[cfg(test)]
pub(crate) mod tests;
