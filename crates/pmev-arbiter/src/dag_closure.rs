//! Joins the reviewed proofs of several modules into one `.kproof` (D30).
//!
//! Each proof module was checked with the theorems it takes from other modules declared as
//! axioms. Here those axioms are replaced by the theorems, so that the whole can be checked
//! once more without them. Constants of definition modules and public theorems keep their
//! names. All other constants of a module that is not the root are moved below a prefix of
//! their own.
//!
//! # This file is not trusted
//!
//! Its result is a proposal, to be handled like a file from an edge worker. It must go through
//! [`Frozen::lock`] and both kernels, and `Frozen` must be built with
//! [`Frozen::from_kproofs`] from the center's own exports, never from anything this file
//! returned. Then the verdict rests on the following, none of which depends on how the file
//! came about:
//!
//! - the lock compares every definition the root statement rests on with the center's, and
//!   appends a witness that the root theorem has the frozen type;
//! - it refuses axioms, so a seal that was left over cannot pass;
//! - the kernels check every declaration from the base up, by its content. A wrong renaming,
//!   a lost constant or a theorem that does not have the sealed type either fails there or
//!   leaves another valid proof of the same statement.
//!
//! The checks below serve to name the cause early. Only the outcome "not accepted" can depend
//! on them.
//!
//! [`Frozen::lock`]: crate::statement_lock::Frozen::lock
//! [`Frozen::from_kproofs`]: crate::statement_lock::Frozen::from_kproofs
use std::collections::hash_map::{DefaultHasher, Entry};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::hash::{Hash, Hasher};

use pmev_contract::kproof_meta::dag::{
    put_list, put_string, put_varint, Constant, ConstantKind, Expr, KproofDag, Level, Name,
    MAX_KPROOF_CONSTANTS, MAX_KPROOF_EXPRS, MAX_KPROOF_LEVELS,
};
use pmev_contract::kproof_meta::{KPROOF_MAGIC, MAX_KPROOF_BYTES, MAX_KPROOF_NAMES};

use crate::statement_lock::Reach;

/// Everything below it was renamed by this file. No input may use it.
const PREFIX: &str = "pmevClosure";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModuleKind<'a> {
    /// Compiled by the center. Visible to other modules as a whole.
    Definitions,
    /// Other modules see only these theorems, given by their full names.
    Proof { theorems: Vec<&'a str> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosureModule<'a> {
    pub name: &'a str,
    /// Direct dependencies among the given modules.
    pub deps: Vec<&'a str>,
    pub kind: ModuleKind<'a>,
    /// For definitions the center's export, for a proof module what [`assemble`] returned.
    /// The result of an earlier [`merge`] does not fit, because helpers were renamed there.
    pub kproof: &'a [u8],
}

/// None of these says that a submitted proof is wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClosureError {
    /// The modules do not form a complete, acyclic graph.
    Graph(String),
    /// Beyond what the center can check.
    TooLarge(String),
    /// The files do not fit together.
    Module { module: String, why: String },
}

impl fmt::Display for ClosureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Graph(why) => write!(f, "module graph: {why}"),
            Self::TooLarge(why) => write!(f, "closure too large: {why}"),
            Self::Module { module, why } => write!(f, "module {module}: {why}"),
        }
    }
}

impl std::error::Error for ClosureError {}

/// Adds to the export of a proof module what it imports: the definition modules and the sealed
/// theorems of all modules upstream, direct or not, as exported by the center. The result
/// declares the sealed theorems as axioms and is meant for [`merge`].
pub fn assemble(own: &[u8], upstream: &[&[u8]]) -> Result<Vec<u8>, ClosureError> {
    let total: u64 = upstream.iter().chain([&own]).map(|f| f.len() as u64).sum();
    if total > MAX_KPROOF_BYTES {
        return Err(too_many_bytes(total));
    }
    let mut merge = Merge::new(0);
    for (index, bytes) in upstream.iter().chain([&own]).enumerate() {
        let label = if index == upstream.len() {
            "to assemble".into()
        } else {
            format!("upstream #{index}")
        };
        merge
            .append(bytes, index == upstream.len())
            .map_err(|stop| stop.at(&label))?;
    }
    merge.finish().map_err(|stop| stop.at("to assemble"))
}

fn too_many_bytes(total: u64) -> ClosureError {
    ClosureError::TooLarge(format!(
        "the modules have {total} bytes, the limit is {MAX_KPROOF_BYTES}"
    ))
}

/// Returns one file with the proofs of all modules and no axioms. The constants of `root`
/// keep their names, because the statement lock looks for them.
pub fn merge(modules: &[ClosureModule<'_>], root: &str) -> Result<Vec<u8>, ClosureError> {
    let graph = Graph::new(modules, root)?;
    let total: u64 = modules.iter().map(|m| m.kproof.len() as u64).sum();
    if total > MAX_KPROOF_BYTES {
        return Err(too_many_bytes(total));
    }
    let mut merge = Merge::new(modules.len());
    for &index in &graph.order {
        let module = &modules[index];
        merge
            .add(index, module, &graph.upstream[index], index == graph.root)
            .map_err(|stop| stop.at(module.name))?;
    }
    for (index, module) in modules.iter().enumerate() {
        merge
            .check_borrowed(index, &graph.upstream[index])
            .map_err(|stop| stop.at(module.name))?;
    }
    merge.finish().map_err(|stop| stop.at(root))
}

struct Graph {
    /// Definition modules first, every module after its dependencies.
    order: Vec<usize>,
    /// Direct and indirect dependencies.
    upstream: Vec<HashSet<usize>>,
    root: usize,
}

impl Graph {
    fn new(modules: &[ClosureModule<'_>], root: &str) -> Result<Self, ClosureError> {
        let graph = |why: String| ClosureError::Graph(why);
        let mut by_name = HashMap::new();
        let mut theorems = HashSet::new();
        for (index, module) in modules.iter().enumerate() {
            if by_name.insert(module.name, index).is_some() {
                return Err(graph(format!("{} is given twice", module.name)));
            }
            if let ModuleKind::Proof { theorems: own } = &module.kind {
                if let Some(twice) = own.iter().find(|name| !theorems.insert(**name)) {
                    return Err(graph(format!("theorem {twice} is given twice")));
                }
            }
        }
        let root = match by_name.get(root) {
            Some(&index) if modules[index].kind != ModuleKind::Definitions => index,
            Some(_) => return Err(graph(format!("the root {root} proves nothing"))),
            None => return Err(graph(format!("the root {root} is missing"))),
        };
        let mut deps = vec![HashSet::new(); modules.len()];
        let mut users = vec![Vec::new(); modules.len()];
        for (index, module) in modules.iter().enumerate() {
            for name in &module.deps {
                let &dep = by_name.get(name).ok_or_else(|| {
                    graph(format!("{} needs {name}, which is missing", module.name))
                })?;
                if module.kind == ModuleKind::Definitions
                    && modules[dep].kind != ModuleKind::Definitions
                {
                    let module = module.name;
                    return Err(graph(format!("the definitions {module} need proof {name}")));
                }
                if deps[index].insert(dep) {
                    users[dep].push(index);
                }
            }
        }
        let mut waiting: Vec<usize> = deps.iter().map(HashSet::len).collect();
        let mut ready: VecDeque<usize> = (0..modules.len()).filter(|i| waiting[*i] == 0).collect();
        let mut order = Vec::with_capacity(modules.len());
        let mut upstream = vec![HashSet::new(); modules.len()];
        while let Some(index) = ready.pop_front() {
            order.push(index);
            let mut all = deps[index].clone();
            for dep in &deps[index] {
                all.extend(&upstream[*dep]);
            }
            upstream[index] = all;
            for &user in &users[index] {
                waiting[user] -= 1;
                if waiting[user] == 0 {
                    ready.push_back(user);
                }
            }
        }
        if let Some(index) = waiting.iter().position(|left| *left > 0) {
            let module = modules[index].name;
            return Err(graph(format!("{module} is on or behind a cycle")));
        }
        if let Some(extra) = (0..modules.len()).find(|i| *i != root && !upstream[root].contains(i))
        {
            let (extra, root) = (modules[extra].name, modules[root].name);
            return Err(graph(format!("{extra} is not upstream of {root}")));
        }
        order.sort_by_key(|index| modules[*index].kind != ModuleKind::Definitions);
        Ok(Self {
            order,
            upstream,
            root,
        })
    }
}

enum Stop {
    TooLarge(String),
    Refused(String),
}

impl Stop {
    fn at(self, module: &str) -> ClosureError {
        match self {
            Self::TooLarge(why) => ClosureError::TooLarge(why),
            Self::Refused(why) => ClosureError::Module {
                module: module.into(),
                why,
            },
        }
    }
}

/// A table of the new file that lists equal entries once, so that equal terms have equal
/// indices.
struct Table {
    bytes: Vec<u8>,
    ends: Vec<usize>,
    index: HashMap<u64, u32>,
    limit: u64,
}

impl Table {
    /// `implicit` entries come first and are not written.
    fn new(implicit: usize, limit: u64) -> Self {
        Self {
            bytes: Vec::new(),
            ends: vec![0; implicit],
            index: HashMap::new(),
            limit,
        }
    }

    fn entry(&self, index: u32) -> &[u8] {
        let index = index as usize;
        let start = index.checked_sub(1).map_or(0, |before| self.ends[before]);
        &self.bytes[start..self.ends[index]]
    }

    fn intern(&mut self, entry: &[u8]) -> Result<u32, Stop> {
        // Fixed keys keep the output reproducible. Entries with the same hash are compared,
        // and a second one is listed again, which at worst makes equal terms look different.
        let mut hasher = DefaultHasher::new();
        entry.hash(&mut hasher);
        let key = hasher.finish();
        if let Some(&known) = self.index.get(&key) {
            if self.entry(known) == entry {
                return Ok(known);
            }
        }
        if self.ends.len() as u64 >= self.limit
            || (self.bytes.len() + entry.len()) as u64 > MAX_KPROOF_BYTES
        {
            return Err(Stop::TooLarge(format!(
                "a table exceeds {} entries or {MAX_KPROOF_BYTES} bytes",
                self.limit
            )));
        }
        let index = self.ends.len() as u32;
        self.bytes.extend_from_slice(entry);
        self.ends.push(self.bytes.len());
        self.index.entry(key).or_insert(index);
        Ok(index)
    }
}

/// A declaration of the new file.
struct Placed {
    bytes: Vec<u8>,
    level_params: Vec<u32>,
    ty: u32,
    /// The definition modules that declare it. Empty for constants of proof modules.
    definers: Vec<usize>,
}

/// What becomes of a declaration of an input file.
#[derive(Clone, Copy, PartialEq)]
enum Fate {
    /// Goes into the new file.
    Keep,
    /// Stands for a theorem that is already there.
    Seal,
    /// Repeats a declaration that is already there.
    Repeat,
}

struct Merge {
    names: Table,
    levels: Table,
    exprs: Table,
    placed: HashMap<u32, Placed>,
    order: Vec<u32>,
    /// By the new name of the theorem.
    owners: HashMap<u32, usize>,
    /// For each proof module, its declarations by their old and their new name.
    renamed: Vec<HashMap<u32, u32>>,
    /// Names that a module uses without declaring them.
    borrowed: Vec<HashSet<u32>>,
    module: u32,
}

impl Merge {
    fn new(modules: usize) -> Self {
        Self {
            names: Table::new(1, MAX_KPROOF_NAMES),
            levels: Table::new(1, MAX_KPROOF_LEVELS),
            exprs: Table::new(0, MAX_KPROOF_EXPRS),
            placed: HashMap::new(),
            order: Vec::new(),
            owners: HashMap::new(),
            renamed: vec![HashMap::new(); modules],
            borrowed: vec![HashSet::new(); modules],
            module: 0,
        }
    }

    /// Copies all declarations under their own names.
    fn append(&mut self, bytes: &[u8], own: bool) -> Result<(), Stop> {
        let dag = KproofDag::parse(bytes).map_err(|e| Stop::Refused(e.to_string()))?;
        let mut file = File::new(&dag);
        file.translate(self)?;
        for constant in dag.constants() {
            if own && constant.is_axiom() {
                let name = dag.display(constant.name);
                return Err(Stop::Refused(format!("{name} is an axiom")));
            }
            let (new, placed) = file.place(self, constant)?;
            match self.placed.entry(new) {
                Entry::Vacant(free) => {
                    free.insert(placed);
                    self.order.push(new);
                }
                Entry::Occupied(known) if known.get().bytes == placed.bytes => {}
                Entry::Occupied(_) => {
                    let name = dag.display(constant.name);
                    return Err(Stop::Refused(format!(
                        "{name} is declared twice, differently"
                    )));
                }
            }
        }
        self.check_size()?;
        if own {
            self.module = file.name(self, dag.module())?;
        }
        Ok(())
    }

    fn check_size(&self) -> Result<(), Stop> {
        if self.placed.len() as u64 > MAX_KPROOF_CONSTANTS {
            return Err(Stop::TooLarge(format!(
                "more than {MAX_KPROOF_CONSTANTS} declarations"
            )));
        }
        Ok(())
    }

    fn add(
        &mut self,
        index: usize,
        module: &ClosureModule<'_>,
        upstream: &HashSet<usize>,
        is_root: bool,
    ) -> Result<(), Stop> {
        let dag = KproofDag::parse(module.kproof).map_err(|e| Stop::Refused(e.to_string()))?;
        if dag.find_name(&[Name::Str(0, PREFIX)]).is_some() {
            return Err(Stop::Refused(format!("the name {PREFIX} is reserved")));
        }
        let mut file = File::new(&dag);
        if is_root {
            self.module = file.name(self, dag.module())?;
        }

        let public = match &module.kind {
            ModuleKind::Definitions => &[][..],
            ModuleKind::Proof { theorems } => theorems,
        };
        let mut theorems = HashSet::new();
        for theorem in public {
            let parts: Vec<Name<'_>> = theorem.split('.').map(|s| Name::Str(0, s)).collect();
            let name = dag
                .find_name(&parts)
                .filter(|name| {
                    dag.constants()
                        .iter()
                        .any(|c| c.name == *name && c.is_theorem())
                })
                .ok_or_else(|| Stop::Refused(format!("{theorem} is not proved here")))?;
            theorems.insert(name);
        }

        let mut fates: HashMap<u32, Fate> = HashMap::new();
        let mut seals = Vec::new();
        for constant in dag.constants() {
            let shown = || dag.display(constant.name);
            let name = file.name(self, constant.name)?;
            if constant.is_axiom() {
                let owner = self.owners.get(&name).filter(|o| upstream.contains(o));
                let Some(&owner) = owner else {
                    return Err(Stop::Refused(format!(
                        "{} is an axiom, but no theorem of an upstream module",
                        shown()
                    )));
                };
                seals.push((constant.name, owner));
                fates.insert(constant.name, Fate::Seal);
                file.renamed.insert(name, name);
            } else if !constant.is_safe() {
                return Err(Stop::Refused(format!("{} is unsafe or partial", shown())));
            } else if theorems.contains(&constant.name) {
                fates.insert(constant.name, Fate::Keep);
                file.renamed.insert(name, name);
            } else if let Some(placed) = self.placed.get_mut(&name) {
                let own = module.kind == ModuleKind::Definitions;
                if own {
                    placed.definers.push(index);
                }
                if own || placed.definers.iter().any(|d| upstream.contains(d)) {
                    fates.insert(constant.name, Fate::Repeat);
                    file.renamed.insert(name, name);
                }
            }
        }
        // The type of a sealed theorem may rest on helpers that Lean generated along with it,
        // such as matchers. They are the same constants as those of the theorem's own module.
        let mut reach = Reach::new(&dag);
        for (seal, owner) in seals {
            for found in reach.extend(vec![seal]) {
                if fates.contains_key(&found) || reach.declaration(found).is_none() {
                    continue;
                }
                let name = file.name(self, found)?;
                let Some(&new) = self.renamed[owner].get(&name) else {
                    return Err(Stop::Refused(format!(
                        "the sealed type of {} uses {}, which its module does not have",
                        dag.display(seal),
                        dag.display(found)
                    )));
                };
                fates.insert(found, Fate::Repeat);
                file.renamed.insert(name, new);
            }
        }
        drop(reach);
        for constant in dag.constants() {
            if let Entry::Vacant(fate) = fates.entry(constant.name) {
                fate.insert(Fate::Keep);
                let name = file.name(self, constant.name)?;
                let new = if is_root || module.kind == ModuleKind::Definitions {
                    name
                } else {
                    file.graft(self, constant.name, index)?
                };
                file.renamed.insert(name, new);
            }
        }

        file.translate(self)?;
        for constant in dag.constants() {
            let (new, placed) = file.place(self, constant)?;
            let refused = |why: &str| {
                let name = dag.display(constant.name);
                Err(Stop::Refused(format!("{name} {why}")))
            };
            match (fates[&constant.name], self.placed.entry(new)) {
                (Fate::Keep, Entry::Vacant(free)) => {
                    let definers = match module.kind {
                        ModuleKind::Definitions => vec![index],
                        ModuleKind::Proof { .. } => Vec::new(),
                    };
                    free.insert(Placed { definers, ..placed });
                    self.order.push(new);
                    if theorems.contains(&constant.name) {
                        self.owners.insert(new, index);
                    }
                }
                (Fate::Keep, _) => return refused("is also declared by another module"),
                (Fate::Seal, Entry::Occupied(known)) => {
                    let known = known.get();
                    if known.ty != placed.ty || known.level_params != placed.level_params {
                        return refused("was sealed with another type than its theorem has");
                    }
                }
                (Fate::Repeat, Entry::Occupied(known)) if known.get().bytes == placed.bytes => {}
                _ => return refused("differs from the declaration of the same name upstream"),
            }
        }
        self.check_size()?;
        self.borrowed[index] = std::mem::take(&mut file.borrowed);
        self.renamed[index] = file.renamed;
        Ok(())
    }

    /// Names taken from elsewhere must come from the base or from definition modules upstream.
    /// Anything else was used without a seal whose type could be compared.
    fn check_borrowed(&self, index: usize, upstream: &HashSet<usize>) -> Result<(), Stop> {
        for name in &self.borrowed[index] {
            let Some(placed) = self.placed.get(name) else {
                continue;
            };
            if !placed.definers.iter().any(|d| upstream.contains(d)) {
                return Err(Stop::Refused(
                    "it uses a constant of another module without a seal or a dependency".into(),
                ));
            }
        }
        Ok(())
    }

    fn finish(self) -> Result<Vec<u8>, Stop> {
        let mut out = KPROOF_MAGIC.to_vec();
        for table in [&self.names, &self.levels, &self.exprs] {
            put_varint(&mut out, table.ends.len() as u64);
            out.extend_from_slice(&table.bytes);
        }
        put_varint(&mut out, self.module.into());
        put_varint(&mut out, 0);
        put_varint(&mut out, self.order.len() as u64);
        for name in &self.order {
            out.extend_from_slice(&self.placed[name].bytes);
        }
        if out.len() as u64 > MAX_KPROOF_BYTES {
            return Err(Stop::TooLarge(format!(
                "the result has {} bytes, the limit is {MAX_KPROOF_BYTES}",
                out.len()
            )));
        }
        Ok(out)
    }
}

const UNSET: u32 = u32::MAX;

/// An input file and where its entries are in the new one.
struct File<'d, 'a> {
    dag: &'d KproofDag<'a>,
    /// New index of each name, unchanged. `UNSET` until it is asked for.
    names: Vec<u32>,
    levels: Vec<u32>,
    exprs: Vec<u32>,
    /// New name of each declaration, by its old name. Both are indices of the new file.
    renamed: HashMap<u32, u32>,
    borrowed: HashSet<u32>,
}

impl<'d, 'a> File<'d, 'a> {
    fn new(dag: &'d KproofDag<'a>) -> Self {
        let mut names = vec![UNSET; dag.names().len()];
        names[0] = 0;
        Self {
            dag,
            names,
            levels: Vec::new(),
            exprs: Vec::new(),
            renamed: HashMap::new(),
            borrowed: HashSet::new(),
        }
    }

    fn name(&mut self, merge: &mut Merge, index: u32) -> Result<u32, Stop> {
        let mut path = Vec::new();
        let mut at = index;
        while self.names[at as usize] == UNSET {
            path.push(at);
            at = parent(self.dag.names()[at as usize]);
        }
        let mut new = self.names[at as usize];
        for at in path.into_iter().rev() {
            new = component(merge, new, self.dag.names()[at as usize])?;
            self.names[at as usize] = new;
        }
        Ok(new)
    }

    /// The name below `PREFIX.module`. Different names stay different, whatever their module,
    /// and the last components, by which kernels name recursors, are kept.
    fn graft(&self, merge: &mut Merge, index: u32, module: usize) -> Result<u32, Stop> {
        let mut path = Vec::new();
        let mut at = index;
        while at != 0 {
            path.push(at);
            at = parent(self.dag.names()[at as usize]);
        }
        let mut number = Vec::new();
        put_varint(&mut number, module as u64);
        let mut new = component(merge, 0, Name::Str(0, PREFIX))?;
        new = component(merge, new, Name::Num(0, &number))?;
        for at in path.into_iter().rev() {
            new = component(merge, new, self.dag.names()[at as usize])?;
        }
        Ok(new)
    }

    /// The new name of a constant that the file refers to.
    fn constant(&mut self, merge: &mut Merge, index: u32) -> Result<u32, Stop> {
        let name = self.name(merge, index)?;
        if let Some(new) = self.renamed.get(&name) {
            return Ok(*new);
        }
        self.borrowed.insert(name);
        Ok(name)
    }

    fn constants(&mut self, merge: &mut Merge, list: &[u32]) -> Result<Vec<u64>, Stop> {
        list.iter()
            .map(|name| self.constant(merge, *name).map(u64::from))
            .collect()
    }

    /// Fills `levels` and `exprs`. Expressions that no declaration uses are left out.
    fn translate(&mut self, merge: &mut Merge) -> Result<(), Stop> {
        let mut entry = Vec::new();
        self.levels.push(0);
        for level in &self.dag.levels()[1..] {
            entry.clear();
            let (tag, parts) = match *level {
                Level::Zero => {
                    self.levels.push(0);
                    continue;
                }
                Level::Succ(a) => (1, vec![self.levels[a as usize]]),
                Level::Max(a, b) => (2, vec![self.levels[a as usize], self.levels[b as usize]]),
                Level::IMax(a, b) => (3, vec![self.levels[a as usize], self.levels[b as usize]]),
                Level::Param(name) => (4, vec![self.name(merge, name)?]),
            };
            entry.push(tag);
            put_indices(&mut entry, &parts);
            self.levels.push(merge.levels.intern(&entry)?);
        }

        let mut wanted = vec![false; self.dag.expr_count()];
        for constant in self.dag.constants() {
            for index in constant.exprs() {
                wanted[index as usize] = true;
            }
        }
        for index in (0..wanted.len()).rev() {
            if wanted[index] {
                for child in self.dag.expr(index as u32).children() {
                    wanted[child as usize] = true;
                }
            }
        }
        self.exprs = vec![UNSET; wanted.len()];
        for index in (0..wanted.len()).filter(|index| wanted[*index]) {
            entry.clear();
            let expr = self.dag.expr(index as u32);
            let parts: Vec<u32> = expr.children().map(|c| self.exprs[c as usize]).collect();
            match &expr {
                Expr::BVar(index) => {
                    entry.push(0);
                    put_indices(&mut entry, &[*index]);
                }
                Expr::Sort(level) => {
                    entry.push(1);
                    put_indices(&mut entry, &[self.levels[*level as usize]]);
                }
                Expr::Const { name, levels } => {
                    entry.push(2);
                    let name = self.constant(merge, *name)?;
                    put_indices(&mut entry, &[name]);
                    let levels: Vec<u64> = levels
                        .iter()
                        .map(|level| self.levels[*level as usize].into())
                        .collect();
                    put_list(&mut entry, &levels);
                }
                Expr::App(..) => {
                    entry.push(3);
                    put_indices(&mut entry, &parts);
                }
                // Binder names and annotations mean nothing to the kernel and are dropped.
                Expr::Lam { .. } | Expr::Forall { .. } => {
                    entry.push(if matches!(expr, Expr::Lam { .. }) {
                        4
                    } else {
                        5
                    });
                    put_indices(&mut entry, &[0, parts[0], parts[1], 0]);
                }
                Expr::Let { .. } => {
                    entry.push(6);
                    put_indices(&mut entry, &[0, parts[0], parts[1], parts[2], 0]);
                }
                Expr::Nat(digits) => {
                    entry.push(7);
                    entry.extend_from_slice(digits);
                }
                Expr::Str(text) => {
                    entry.push(8);
                    put_string(&mut entry, text);
                }
                Expr::Proj { name, index, .. } => {
                    entry.push(9);
                    let name = self.constant(merge, *name)?;
                    put_indices(&mut entry, &[name, *index, parts[0]]);
                }
            }
            self.exprs[index] = merge.exprs.intern(&entry)?;
        }
        Ok(())
    }

    /// The declaration as it reads in the new file, and its new name.
    fn place(&mut self, merge: &mut Merge, constant: &Constant) -> Result<(u32, Placed), Stop> {
        let new = self.constant(merge, constant.name)?;
        let ty = self.exprs[constant.ty as usize];
        let mut level_params = Vec::with_capacity(constant.level_params.len());
        for name in &constant.level_params {
            level_params.push(self.name(merge, *name)?);
        }
        let mut out = Vec::new();
        out.push(match constant.kind {
            ConstantKind::Theorem { .. } => 0,
            ConstantKind::Definition { .. } => 1,
            ConstantKind::Opaque { .. } => 2,
            ConstantKind::Axiom { .. } => 3,
            ConstantKind::Inductive { .. } => 4,
            ConstantKind::Constructor { .. } => 5,
            ConstantKind::Recursor { .. } => 6,
        });
        put_indices(&mut out, &[new]);
        let params: Vec<u64> = level_params.iter().map(|p| u64::from(*p)).collect();
        put_list(&mut out, &params);
        put_indices(&mut out, &[ty]);
        match &constant.kind {
            ConstantKind::Theorem { value, all } => {
                put_indices(&mut out, &[self.exprs[*value as usize]]);
                put_list(&mut out, &self.block(merge, all)?);
            }
            ConstantKind::Definition {
                value,
                hints,
                safety,
                all,
            } => {
                put_indices(&mut out, &[self.exprs[*value as usize]]);
                out.push(hints.0);
                put_indices(&mut out, &[hints.1]);
                out.push(*safety);
                put_list(&mut out, &self.block(merge, all)?);
            }
            ConstantKind::Opaque {
                value,
                is_unsafe,
                all,
            } => {
                put_indices(&mut out, &[self.exprs[*value as usize]]);
                out.push((*is_unsafe).into());
                put_list(&mut out, &self.block(merge, all)?);
            }
            ConstantKind::Axiom { is_unsafe } => out.push((*is_unsafe).into()),
            ConstantKind::Inductive {
                params,
                indices,
                all,
                ctors,
                nested,
                is_rec,
                is_unsafe,
                is_reflexive,
            } => {
                put_varint(&mut out, *params);
                put_varint(&mut out, *indices);
                put_list(&mut out, &self.constants(merge, all)?);
                put_list(&mut out, &self.constants(merge, ctors)?);
                put_varint(&mut out, *nested);
                out.extend([is_rec, is_unsafe, is_reflexive].map(|flag| u8::from(*flag)));
            }
            ConstantKind::Constructor {
                inductive,
                index,
                params,
                fields,
                is_unsafe,
            } => {
                let inductive = self.constant(merge, *inductive)?;
                put_indices(&mut out, &[inductive]);
                for number in [index, params, fields] {
                    put_varint(&mut out, *number);
                }
                out.push((*is_unsafe).into());
            }
            ConstantKind::Recursor {
                all,
                counts,
                rules,
                k,
                is_unsafe,
            } => {
                put_list(&mut out, &self.constants(merge, all)?);
                for count in counts {
                    put_varint(&mut out, *count);
                }
                put_varint(&mut out, rules.len() as u64);
                for rule in rules {
                    let ctor = self.constant(merge, rule.ctor)?;
                    put_indices(&mut out, &[ctor]);
                    put_varint(&mut out, rule.fields);
                    put_indices(&mut out, &[self.exprs[rule.rhs as usize]]);
                }
                out.extend([u8::from(*k), u8::from(*is_unsafe)]);
            }
        }
        let placed = Placed {
            bytes: out,
            level_params,
            ty,
            definers: Vec::new(),
        };
        Ok((new, placed))
    }

    /// The names declared together with a definition. The export leaves out unsafe ones, so
    /// they need not be declared.
    fn block(&mut self, merge: &mut Merge, all: &[u32]) -> Result<Vec<u64>, Stop> {
        all.iter()
            .map(|index| {
                let name = self.name(merge, *index)?;
                Ok(self.renamed.get(&name).copied().unwrap_or(name).into())
            })
            .collect()
    }
}

fn parent(name: Name<'_>) -> u32 {
    match name {
        Name::Anonymous => 0,
        Name::Str(parent, _) | Name::Num(parent, _) => parent,
    }
}

/// The name with the last component of `name` below `parent`, an index of the new file.
fn component(merge: &mut Merge, parent: u32, name: Name<'_>) -> Result<u32, Stop> {
    let mut entry = Vec::new();
    match name {
        Name::Anonymous => return Ok(parent),
        Name::Str(_, text) => {
            entry.push(1);
            put_indices(&mut entry, &[parent]);
            put_string(&mut entry, text);
        }
        Name::Num(_, digits) => {
            entry.push(2);
            put_indices(&mut entry, &[parent]);
            entry.extend_from_slice(digits);
        }
    }
    merge.names.intern(&entry)
}

fn put_indices(out: &mut Vec<u8>, values: &[u32]) {
    for value in values {
        put_varint(out, u64::from(*value));
    }
}

#[cfg(test)]
mod tests;
