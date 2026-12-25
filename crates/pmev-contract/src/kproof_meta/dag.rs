//! Complete, bounded parser for `KPRF\x01` files.
//!
//! It accepts a subset of what the kernel's reader accepts: varints must be minimal and
//! the name table must not list a name twice, so within one file equal names have equal
//! indices. Every table entry refers only to earlier entries, so nothing here recurses.
//! Expressions are kept as offsets and decoded again on access; the tables may hold 50
//! million of them.
use super::{KPROOF_MAGIC, MAX_KPROOF_BYTES, MAX_KPROOF_NAMES};
use crate::pm_v1::ProtocolError;
use sha2::{Digest as _, Sha256};
use std::collections::{HashMap, HashSet};

pub const MAX_KPROOF_LEVELS: u64 = 500_000;
pub const MAX_KPROOF_EXPRS: u64 = 50_000_000;
pub const MAX_KPROOF_CONSTANTS: u64 = 200_000;
const MAX_LIST: u64 = 100_000;
const MAX_STRING_BYTES: u64 = 4 * 1024 * 1024;
const MAX_NAT_BYTES: usize = 65_536;
/// Lean packs the loose bound variable range into 20 bits.
const MAX_BVAR: u64 = (1 << 20) - 2;
/// Longest rendering of a name in messages.
const MAX_DISPLAY_BYTES: usize = 200;

pub type Digest = [u8; 32];

/// Index 0 is the anonymous name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Name<'a> {
    Anonymous,
    Str(u32, &'a str),
    /// The number as minimal LEB128 bytes.
    Num(u32, &'a [u8]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Zero,
    Succ(u32),
    Max(u32, u32),
    IMax(u32, u32),
    Param(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr<'a> {
    BVar(u32),
    Sort(u32),
    Const {
        name: u32,
        levels: Vec<u32>,
    },
    App(u32, u32),
    Lam {
        ty: u32,
        body: u32,
    },
    Forall {
        ty: u32,
        body: u32,
    },
    Let {
        ty: u32,
        value: u32,
        body: u32,
    },
    Nat(&'a [u8]),
    Str(&'a str),
    Proj {
        name: u32,
        index: u32,
        structure: u32,
    },
}

impl Expr<'_> {
    pub fn children(&self) -> impl Iterator<Item = u32> {
        let (a, b, c) = match *self {
            Self::App(f, a) => (Some(f), Some(a), None),
            Self::Lam { ty, body } | Self::Forall { ty, body } => (Some(ty), Some(body), None),
            Self::Let { ty, value, body } => (Some(ty), Some(value), Some(body)),
            Self::Proj { structure, .. } => (Some(structure), None, None),
            _ => (None, None, None),
        };
        a.into_iter().chain(b).chain(c)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecursorRule {
    pub ctor: u32,
    pub fields: u64,
    pub rhs: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConstantKind {
    Theorem {
        value: u32,
        all: Vec<u32>,
    },
    Definition {
        value: u32,
        /// 0 opaque, 1 abbreviation, 2 regular with a height.
        hints: (u8, u32),
        /// 0 unsafe, 1 safe, 2 partial.
        safety: u8,
        all: Vec<u32>,
    },
    Opaque {
        value: u32,
        is_unsafe: bool,
        all: Vec<u32>,
    },
    Axiom {
        is_unsafe: bool,
    },
    Inductive {
        params: u64,
        indices: u64,
        all: Vec<u32>,
        ctors: Vec<u32>,
        nested: u64,
        is_rec: bool,
        is_unsafe: bool,
        is_reflexive: bool,
    },
    Constructor {
        inductive: u32,
        index: u64,
        params: u64,
        fields: u64,
        is_unsafe: bool,
    },
    Recursor {
        all: Vec<u32>,
        /// Parameters, indices, motives, minor premises.
        counts: [u64; 4],
        rules: Vec<RecursorRule>,
        k: bool,
        is_unsafe: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Constant {
    pub name: u32,
    pub level_params: Vec<u32>,
    pub ty: u32,
    pub kind: ConstantKind,
}

impl Constant {
    pub fn is_theorem(&self) -> bool {
        matches!(self.kind, ConstantKind::Theorem { .. })
    }

    pub fn is_axiom(&self) -> bool {
        matches!(self.kind, ConstantKind::Axiom { .. })
    }

    /// Neither unsafe nor partial.
    pub fn is_safe(&self) -> bool {
        match &self.kind {
            ConstantKind::Theorem { .. } => true,
            ConstantKind::Definition { safety, .. } => *safety == 1,
            ConstantKind::Opaque { is_unsafe, .. }
            | ConstantKind::Axiom { is_unsafe }
            | ConstantKind::Inductive { is_unsafe, .. }
            | ConstantKind::Constructor { is_unsafe, .. }
            | ConstantKind::Recursor { is_unsafe, .. } => !is_unsafe,
        }
    }

    /// An inductive type, one of its constructors or one of its recursors.
    pub fn is_inductive_part(&self) -> bool {
        matches!(
            self.kind,
            ConstantKind::Inductive { .. }
                | ConstantKind::Constructor { .. }
                | ConstantKind::Recursor { .. }
        )
    }

    /// The expressions the declaration consists of.
    pub fn exprs(&self) -> Vec<u32> {
        let mut out = vec![self.ty];
        match &self.kind {
            ConstantKind::Theorem { value, .. }
            | ConstantKind::Definition { value, .. }
            | ConstantKind::Opaque { value, .. } => out.push(*value),
            ConstantKind::Recursor { rules, .. } => out.extend(rules.iter().map(|rule| rule.rhs)),
            _ => {}
        }
        out
    }
}

/// Where the tables end, so that entries can be appended without touching existing ones.
#[derive(Debug, Clone, Copy)]
struct Sections {
    names: (usize, usize),
    levels: (usize, usize),
    exprs: (usize, usize),
    /// Module name and extras.
    module: (usize, usize),
    constants: (usize, usize),
}

#[derive(Debug)]
pub struct KproofDag<'a> {
    bytes: &'a [u8],
    names: Vec<Name<'a>>,
    levels: Vec<Level>,
    exprs: Vec<u32>,
    module: u32,
    constants: Vec<Constant>,
    sections: Sections,
}

/// A theorem to append, see [`KproofDag::with_theorems`]. Its type and its value are both a
/// constant applied to the theorem's own universe parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendedTheorem {
    /// Second component of the new name, below the common prefix.
    pub name: String,
    pub level_params: Vec<u32>,
    pub ty: u32,
    pub value: u32,
    /// Universe arguments of `value`, as names out of `level_params`.
    pub value_levels: Vec<u32>,
}

impl<'a> KproofDag<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ProtocolError> {
        if bytes.len() as u64 > MAX_KPROOF_BYTES {
            return Err(ProtocolError::new("kproof exceeds the size limit"));
        }
        if !bytes.starts_with(KPROOF_MAGIC) {
            return Err(ProtocolError::new("kproof has an unknown magic"));
        }
        let mut at = Cursor {
            bytes,
            pos: KPROOF_MAGIC.len(),
        };

        let count = at.count(MAX_KPROOF_NAMES)?;
        let start = at.pos;
        let mut names = Vec::with_capacity(at.capacity(count));
        names.push(Name::Anonymous);
        if count == 0 {
            return Err(ProtocolError::new("kproof has no name table"));
        }
        let mut seen = HashSet::with_capacity(at.capacity(count));
        for _ in 1..count {
            let tag = at.byte()?;
            let parent = at.index(names.len())?;
            let name = match tag {
                1 => Name::Str(parent, at.string()?),
                2 => Name::Num(parent, at.nat()?),
                _ => return Err(ProtocolError::new("kproof has an unknown name tag")),
            };
            if !seen.insert(name) {
                return Err(ProtocolError::new("kproof lists a name twice"));
            }
            names.push(name);
        }
        drop(seen);
        let names_span = (start, at.pos);

        let count = at.count(MAX_KPROOF_LEVELS)?;
        let start = at.pos;
        let mut levels = Vec::with_capacity(at.capacity(count));
        levels.push(Level::Zero);
        if count == 0 {
            return Err(ProtocolError::new("kproof has no level table"));
        }
        for _ in 1..count {
            let level = match at.byte()? {
                1 => Level::Succ(at.index(levels.len())?),
                2 => Level::Max(at.index(levels.len())?, at.index(levels.len())?),
                3 => Level::IMax(at.index(levels.len())?, at.index(levels.len())?),
                4 => Level::Param(at.index(names.len())?),
                _ => return Err(ProtocolError::new("kproof has an unknown level tag")),
            };
            levels.push(level);
        }
        let levels_span = (start, at.pos);

        let count = at.count(MAX_KPROOF_EXPRS)?;
        let start = at.pos;
        let mut exprs = Vec::with_capacity(at.capacity(count));
        for index in 0..count as usize {
            // Offsets fit: the file is at most 256 MiB.
            exprs.push(at.pos as u32);
            at.expr(names.len(), levels.len(), index)?;
        }
        let exprs_span = (start, at.pos);

        let start = at.pos;
        let module = at.index(names.len())?;
        at.indices(names.len())?;
        let module_span = (start, at.pos);

        let count = at.count(MAX_KPROOF_CONSTANTS)?;
        let start = at.pos;
        let mut constants = Vec::with_capacity(at.capacity(count));
        let mut declared = HashSet::with_capacity(at.capacity(count));
        for _ in 0..count {
            let constant = at.constant(names.len(), exprs.len())?;
            if !declared.insert(constant.name) {
                return Err(ProtocolError::new("kproof declares a constant twice"));
            }
            constants.push(constant);
        }
        if at.pos != bytes.len() {
            return Err(ProtocolError::new("kproof has trailing bytes"));
        }
        Ok(Self {
            bytes,
            names,
            levels,
            exprs,
            module,
            constants,
            sections: Sections {
                names: names_span,
                levels: levels_span,
                exprs: exprs_span,
                module: module_span,
                constants: (start, bytes.len()),
            },
        })
    }

    pub fn constants(&self) -> &[Constant] {
        &self.constants
    }

    pub fn module(&self) -> u32 {
        self.module
    }

    /// Every entry refers only to earlier ones.
    pub fn names(&self) -> &[Name<'a>] {
        &self.names
    }

    /// Every entry refers only to earlier ones.
    pub fn levels(&self) -> &[Level] {
        &self.levels
    }

    pub fn expr_count(&self) -> usize {
        self.exprs.len()
    }

    /// # Panics
    /// If `index` did not come from this file.
    pub fn expr(&self, index: u32) -> Expr<'a> {
        let mut at = Cursor {
            bytes: self.bytes,
            pos: self.exprs[index as usize] as usize,
        };
        at.expr(self.names.len(), self.levels.len(), index as usize)
            .expect("the entry was checked by parse")
    }

    /// Index of the name with these components, outermost first.
    pub fn find_name(&self, components: &[Name<'_>]) -> Option<u32> {
        let mut parent = 0;
        // Parents precede their children, so one pass is enough.
        let mut rest = components.iter();
        let mut wanted = rest.next();
        for (index, name) in self.names.iter().enumerate() {
            let Some(component) = wanted else { break };
            let hit = match (component, name) {
                (Name::Str(_, a), Name::Str(p, b)) => *p == parent && a == b,
                (Name::Num(_, a), Name::Num(p, b)) => *p == parent && a == b,
                _ => false,
            };
            if hit {
                parent = index as u32;
                wanted = rest.next();
            }
        }
        wanted.is_none().then_some(parent)
    }

    /// Whether the name prints as `dotted`, without escapes. Several names may.
    pub fn prints_as(&self, name: u32, dotted: &str) -> bool {
        let mut rest = dotted;
        let mut index = name;
        loop {
            let (parent, stripped) = match self.names[index as usize] {
                Name::Anonymous => return false,
                Name::Str(parent, text) => (parent, rest.strip_suffix(text)),
                Name::Num(parent, digits) => {
                    let Some(text) = small_nat(digits).map(|value| value.to_string()) else {
                        return false;
                    };
                    (parent, rest.strip_suffix(text.as_str()))
                }
            };
            let Some(stripped) = stripped else {
                return false;
            };
            if parent == 0 {
                return stripped.is_empty();
            }
            let Some(stripped) = stripped.strip_suffix('.') else {
                return false;
            };
            (rest, index) = (stripped, parent);
        }
    }

    /// For messages. Long names lose their beginning.
    pub fn display(&self, name: u32) -> String {
        let mut parts = Vec::new();
        let (mut index, mut bytes) = (name, 0);
        loop {
            let (parent, part) = match self.names[index as usize] {
                Name::Anonymous => break,
                Name::Str(parent, text) => (parent, text.chars().take(64).collect::<String>()),
                Name::Num(parent, digits) => (
                    parent,
                    small_nat(digits).map_or_else(|| "?".into(), |value| value.to_string()),
                ),
            };
            bytes += part.len() + 1;
            if bytes > MAX_DISPLAY_BYTES {
                parts.push("…".into());
                break;
            }
            parts.push(part);
            index = parent;
        }
        parts.reverse();
        parts.join(".")
    }

    /// Names that some expression of the file refers to.
    pub fn referenced_names(&self) -> HashSet<u32> {
        (0..self.exprs.len() as u32)
            .filter_map(|index| match self.expr(index) {
                Expr::Const { name, .. } | Expr::Proj { name, .. } => Some(name),
                _ => None,
            })
            .collect()
    }

    pub fn digests(&self) -> Digests<'_, 'a> {
        let mut names: Vec<Digest> = Vec::with_capacity(self.names.len());
        for name in &self.names {
            let digest = match *name {
                Name::Anonymous => hash(0, &[], &[]),
                Name::Str(parent, text) => hash(1, &[&names[parent as usize]], text.as_bytes()),
                Name::Num(parent, digits) => hash(2, &[&names[parent as usize]], digits),
            };
            names.push(digest);
        }
        let mut levels: Vec<Digest> = Vec::with_capacity(self.levels.len());
        for level in &self.levels {
            let at = |index: u32| &levels[index as usize];
            let digest = match *level {
                Level::Zero => hash(10, &[], &[]),
                Level::Succ(a) => hash(11, &[at(a)], &[]),
                Level::Max(a, b) => hash(12, &[at(a), at(b)], &[]),
                Level::IMax(a, b) => hash(13, &[at(a), at(b)], &[]),
                Level::Param(name) => hash(14, &[&names[name as usize]], &[]),
            };
            levels.push(digest);
        }
        Digests {
            dag: self,
            names,
            levels,
        }
    }

    /// The same file with theorems `<prefix>.<name>` added at the end. Existing entries keep
    /// their bytes and indices. The prefix must be new to the file.
    pub fn with_theorems(
        &self,
        prefix: &str,
        theorems: &[AppendedTheorem],
    ) -> Result<Vec<u8>, ProtocolError> {
        if self.find_name(&[Name::Str(0, prefix)]).is_some() {
            return Err(ProtocolError::new("kproof uses a reserved name"));
        }
        let (mut names, mut levels, mut exprs, mut constants) = (
            Table::new(self.names.len()),
            Table::new(self.levels.len()),
            Table::new(self.exprs.len()),
            Table::new(self.constants.len()),
        );
        let root = names.entry(|out| {
            out.extend([1, 0]);
            put_string(out, prefix);
        });
        for theorem in theorems {
            let name = names.entry(|out| {
                out.push(1);
                put_varint(out, root);
                put_string(out, &theorem.name);
            });
            let mut param = |name: &u32| {
                levels.entry(|out| {
                    out.push(4);
                    put_varint(out, u64::from(*name));
                })
            };
            let ty_levels: Vec<u64> = theorem.level_params.iter().map(&mut param).collect();
            let value_levels: Vec<u64> = theorem.value_levels.iter().map(&mut param).collect();
            let mut constant = |name: u32, levels: &[u64]| {
                exprs.entry(|out| {
                    out.push(2);
                    put_varint(out, u64::from(name));
                    put_list(out, levels);
                })
            };
            let ty = constant(theorem.ty, &ty_levels);
            let value = constant(theorem.value, &value_levels);
            let params: Vec<u64> = theorem.level_params.iter().map(|p| u64::from(*p)).collect();
            constants.entry(|out| {
                out.push(0);
                put_varint(out, name);
                put_list(out, &params);
                put_varint(out, ty);
                put_varint(out, value);
                put_list(out, &[name]);
            });
        }
        let mut out = Vec::with_capacity(self.bytes.len() + 256 * (theorems.len() + 1));
        out.extend_from_slice(KPROOF_MAGIC);
        let old = |(start, end): (usize, usize)| &self.bytes[start..end];
        for (table, span) in [
            (&names, self.sections.names),
            (&levels, self.sections.levels),
            (&exprs, self.sections.exprs),
        ] {
            table.write(&mut out, old(span));
        }
        out.extend_from_slice(old(self.sections.module));
        constants.write(&mut out, old(self.sections.constants));
        if out.len() as u64 > MAX_KPROOF_BYTES {
            return Err(ProtocolError::new("kproof exceeds the size limit"));
        }
        Ok(out)
    }
}

/// Content digests that do not depend on table order, so they compare across files. Binder
/// names, binder annotations and the `nondep` flag of `let` are left out: the kernel ignores
/// them.
pub struct Digests<'d, 'a> {
    dag: &'d KproofDag<'a>,
    names: Vec<Digest>,
    levels: Vec<Digest>,
}

impl Digests<'_, '_> {
    pub fn name(&self, index: u32) -> Digest {
        self.names[index as usize]
    }

    /// Digest of everything the given declarations consist of, in the given order.
    pub fn constants(&self, constants: &[&Constant]) -> Vec<Digest> {
        let exprs = self.exprs(constants.iter().flat_map(|constant| constant.exprs()));
        constants
            .iter()
            .map(|constant| self.constant(constant, &exprs))
            .collect()
    }

    /// Digest of the name, the universe parameters and the type. A theorem and an axiom that
    /// states it have the same one.
    pub fn signature(&self, constant: &Constant) -> Digest {
        let axiom = Constant {
            kind: ConstantKind::Axiom { is_unsafe: false },
            ..constant.clone()
        };
        self.constants(&[&axiom])[0]
    }

    fn exprs(&self, roots: impl Iterator<Item = u32>) -> HashMap<u32, Digest> {
        let mut wanted = vec![false; self.dag.exprs.len()];
        for root in roots {
            wanted[root as usize] = true;
        }
        // Children come before their parents in the table.
        for index in (0..wanted.len()).rev() {
            if wanted[index] {
                for child in self.dag.expr(index as u32).children() {
                    wanted[child as usize] = true;
                }
            }
        }
        let mut out = HashMap::new();
        for index in (0..wanted.len() as u32).filter(|index| wanted[*index as usize]) {
            let expr = self.dag.expr(index);
            let children: Vec<Digest> = expr.children().map(|child| out[&child]).collect();
            let children: Vec<&Digest> = children.iter().collect();
            let digest = match &expr {
                Expr::BVar(index) => hash(20, &[], &index.to_le_bytes()),
                Expr::Sort(level) => hash(21, &[&self.levels[*level as usize]], &[]),
                Expr::Const { name, levels } => {
                    let mut parts = vec![&self.names[*name as usize]];
                    parts.extend(levels.iter().map(|level| &self.levels[*level as usize]));
                    hash(22, &parts, &[])
                }
                Expr::App(..) => hash(23, &children, &[]),
                Expr::Lam { .. } => hash(24, &children, &[]),
                Expr::Forall { .. } => hash(25, &children, &[]),
                Expr::Let { .. } => hash(26, &children, &[]),
                Expr::Nat(digits) => hash(27, &[], digits),
                Expr::Str(text) => hash(28, &[], text.as_bytes()),
                Expr::Proj { name, index, .. } => hash(
                    29,
                    &[&self.names[*name as usize], children[0]],
                    &index.to_le_bytes(),
                ),
            };
            out.insert(index, digest);
        }
        out
    }

    fn constant(&self, constant: &Constant, exprs: &HashMap<u32, Digest>) -> Digest {
        let names = |list: &[u32]| {
            let parts: Vec<&Digest> = list.iter().map(|n| &self.names[*n as usize]).collect();
            hash(30, &parts, &[])
        };
        let numbers = |list: &[u64]| {
            let bytes: Vec<u8> = list.iter().flat_map(|n| n.to_le_bytes()).collect();
            hash(31, &[], &bytes)
        };
        let mut parts = vec![
            self.name(constant.name),
            names(&constant.level_params),
            exprs[&constant.ty],
        ];
        let tag = match &constant.kind {
            ConstantKind::Theorem { value, all } => {
                parts.extend([exprs[value], names(all)]);
                40
            }
            ConstantKind::Definition {
                value,
                hints,
                safety,
                all,
            } => {
                let flags = numbers(&[hints.0.into(), hints.1.into(), (*safety).into()]);
                parts.extend([exprs[value], flags, names(all)]);
                41
            }
            ConstantKind::Opaque {
                value,
                is_unsafe,
                all,
            } => {
                parts.extend([exprs[value], numbers(&[(*is_unsafe).into()]), names(all)]);
                42
            }
            ConstantKind::Axiom { is_unsafe } => {
                parts.push(numbers(&[(*is_unsafe).into()]));
                43
            }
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
                let flags = [is_rec, is_unsafe, is_reflexive].map(|flag| u64::from(*flag));
                parts.extend([
                    numbers(&[*params, *indices, *nested, flags[0], flags[1], flags[2]]),
                    names(all),
                    names(ctors),
                ]);
                44
            }
            ConstantKind::Constructor {
                inductive,
                index,
                params,
                fields,
                is_unsafe,
            } => {
                parts.extend([
                    self.name(*inductive),
                    numbers(&[*index, *params, *fields, (*is_unsafe).into()]),
                ]);
                45
            }
            ConstantKind::Recursor {
                all,
                counts,
                rules,
                k,
                is_unsafe,
            } => {
                parts.extend([
                    names(all),
                    numbers(counts),
                    numbers(&[(*k).into(), (*is_unsafe).into()]),
                ]);
                for rule in rules {
                    parts.extend([
                        self.name(rule.ctor),
                        numbers(&[rule.fields]),
                        exprs[&rule.rhs],
                    ]);
                }
                46
            }
        };
        let parts: Vec<&Digest> = parts.iter().collect();
        hash(tag, &parts, &[])
    }
}

/// `tag` fixes the meaning, the count separates `parts` from `data`.
fn hash(tag: u8, parts: &[&Digest], data: &[u8]) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update([tag]);
    hasher.update((parts.len() as u64).to_le_bytes());
    for part in parts {
        hasher.update(part);
    }
    hasher.update(data);
    hasher.finalize().into()
}

fn small_nat(digits: &[u8]) -> Option<u64> {
    super::read_varint(digits).map(|(value, _)| value)
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    /// A hostile count must not cause a large allocation before the data runs out.
    fn capacity(&self, count: u64) -> usize {
        (count as usize).min((self.bytes.len() - self.pos) / 2 + 1)
    }

    fn byte(&mut self) -> Result<u8, ProtocolError> {
        let byte = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| ProtocolError::new("kproof is truncated"))?;
        self.pos += 1;
        Ok(byte)
    }

    fn flag(&mut self) -> Result<bool, ProtocolError> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ProtocolError::new("kproof has an invalid flag")),
        }
    }

    fn varint(&mut self) -> Result<u64, ProtocolError> {
        let (value, used) = super::read_varint(&self.bytes[self.pos..])
            .ok_or_else(|| ProtocolError::new("kproof has an invalid number"))?;
        self.pos += used;
        if used > 1 && self.bytes[self.pos - 1] == 0 {
            return Err(ProtocolError::new("kproof has a number with padding"));
        }
        Ok(value)
    }

    fn count(&mut self, limit: u64) -> Result<u64, ProtocolError> {
        let value = self.varint()?;
        if value > limit {
            return Err(ProtocolError::new("kproof has a count above its limit"));
        }
        Ok(value)
    }

    fn small(&mut self) -> Result<u32, ProtocolError> {
        u32::try_from(self.varint()?)
            .map_err(|_| ProtocolError::new("kproof has a number above its limit"))
    }

    fn index(&mut self, len: usize) -> Result<u32, ProtocolError> {
        let value = self.small()?;
        if value as usize >= len {
            return Err(ProtocolError::new("kproof refers to a missing entry"));
        }
        Ok(value)
    }

    fn indices(&mut self, len: usize) -> Result<Vec<u32>, ProtocolError> {
        let count = self.count(MAX_LIST)?;
        let mut out = Vec::with_capacity(self.capacity(count));
        for _ in 0..count {
            out.push(self.index(len)?);
        }
        Ok(out)
    }

    fn string(&mut self) -> Result<&'a str, ProtocolError> {
        let len = self.count(MAX_STRING_BYTES)? as usize;
        let text = self
            .bytes
            .get(self.pos..self.pos + len)
            .ok_or_else(|| ProtocolError::new("kproof is truncated"))?;
        self.pos += len;
        std::str::from_utf8(text).map_err(|_| ProtocolError::new("kproof has invalid UTF-8"))
    }

    fn nat(&mut self) -> Result<&'a [u8], ProtocolError> {
        let rest = &self.bytes[self.pos..];
        let last = rest
            .iter()
            .take(MAX_NAT_BYTES)
            .position(|byte| byte & 0x80 == 0)
            .ok_or_else(|| ProtocolError::new("kproof has an invalid number"))?;
        if last > 0 && rest[last] == 0 {
            return Err(ProtocolError::new("kproof has a number with padding"));
        }
        self.pos += last + 1;
        Ok(&rest[..=last])
    }

    fn expr(&mut self, names: usize, levels: usize, own: usize) -> Result<Expr<'a>, ProtocolError> {
        let tag = self.byte()?;
        Ok(match tag {
            0 => {
                let index = self.varint()?;
                if index > MAX_BVAR {
                    return Err(ProtocolError::new("kproof has a variable above its limit"));
                }
                Expr::BVar(index as u32)
            }
            1 => Expr::Sort(self.index(levels)?),
            2 => Expr::Const {
                name: self.index(names)?,
                levels: self.indices(levels)?,
            },
            3 => Expr::App(self.index(own)?, self.index(own)?),
            4 | 5 => {
                self.index(names)?;
                let (ty, body) = (self.index(own)?, self.index(own)?);
                if self.byte()? > 3 {
                    return Err(ProtocolError::new("kproof has an unknown binder kind"));
                }
                if tag == 4 {
                    Expr::Lam { ty, body }
                } else {
                    Expr::Forall { ty, body }
                }
            }
            6 => {
                self.index(names)?;
                let expr = Expr::Let {
                    ty: self.index(own)?,
                    value: self.index(own)?,
                    body: self.index(own)?,
                };
                self.flag()?;
                expr
            }
            7 => Expr::Nat(self.nat()?),
            8 => Expr::Str(self.string()?),
            9 => Expr::Proj {
                name: self.index(names)?,
                index: self.small()?,
                structure: self.index(own)?,
            },
            _ => return Err(ProtocolError::new("kproof has an unknown expression tag")),
        })
    }

    fn constant(&mut self, names: usize, exprs: usize) -> Result<Constant, ProtocolError> {
        let tag = self.byte()?;
        let name = self.index(names)?;
        let level_params = self.indices(names)?;
        let ty = self.index(exprs)?;
        let kind = match tag {
            0 => ConstantKind::Theorem {
                value: self.index(exprs)?,
                all: self.indices(names)?,
            },
            1 => {
                let value = self.index(exprs)?;
                let hints = (self.byte()?, self.small()?);
                let safety = self.byte()?;
                if hints.0 > 2 || safety > 2 {
                    return Err(ProtocolError::new("kproof has an invalid definition"));
                }
                ConstantKind::Definition {
                    value,
                    hints,
                    safety,
                    all: self.indices(names)?,
                }
            }
            2 => ConstantKind::Opaque {
                value: self.index(exprs)?,
                is_unsafe: self.flag()?,
                all: self.indices(names)?,
            },
            3 => ConstantKind::Axiom {
                is_unsafe: self.flag()?,
            },
            4 => ConstantKind::Inductive {
                params: self.varint()?,
                indices: self.varint()?,
                all: self.indices(names)?,
                ctors: self.indices(names)?,
                nested: self.varint()?,
                is_rec: self.flag()?,
                is_unsafe: self.flag()?,
                is_reflexive: self.flag()?,
            },
            5 => ConstantKind::Constructor {
                inductive: self.index(names)?,
                index: self.varint()?,
                params: self.varint()?,
                fields: self.varint()?,
                is_unsafe: self.flag()?,
            },
            6 => {
                let all = self.indices(names)?;
                let counts = [
                    self.varint()?,
                    self.varint()?,
                    self.varint()?,
                    self.varint()?,
                ];
                let count = self.count(MAX_LIST)?;
                let mut rules = Vec::with_capacity(self.capacity(count));
                for _ in 0..count {
                    rules.push(RecursorRule {
                        ctor: self.index(names)?,
                        fields: self.varint()?,
                        rhs: self.index(exprs)?,
                    });
                }
                ConstantKind::Recursor {
                    all,
                    counts,
                    rules,
                    k: self.flag()?,
                    is_unsafe: self.flag()?,
                }
            }
            _ => return Err(ProtocolError::new("kproof has an unknown constant tag")),
        };
        Ok(Constant {
            name,
            level_params,
            ty,
            kind,
        })
    }
}

/// Entries to append to a table that already has some.
struct Table {
    len: u64,
    bytes: Vec<u8>,
}

impl Table {
    fn new(len: usize) -> Self {
        Self {
            len: len as u64,
            bytes: Vec::new(),
        }
    }

    /// Returns the index of the new entry.
    fn entry(&mut self, write: impl FnOnce(&mut Vec<u8>)) -> u64 {
        write(&mut self.bytes);
        self.len += 1;
        self.len - 1
    }

    fn write(&self, out: &mut Vec<u8>, existing: &[u8]) {
        put_varint(out, self.len);
        out.extend_from_slice(existing);
        out.extend_from_slice(&self.bytes);
    }
}

pub fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

pub fn put_list(out: &mut Vec<u8>, values: &[u64]) {
    put_varint(out, values.len() as u64);
    for value in values {
        put_varint(out, *value);
    }
}

pub fn put_string(out: &mut Vec<u8>, text: &str) {
    put_varint(out, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
}

#[cfg(test)]
mod tests;
