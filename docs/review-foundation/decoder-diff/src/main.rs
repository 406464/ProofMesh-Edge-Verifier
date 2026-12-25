use flk_ir::arena::intern::GlobalArena;
use flk_ir::types::*;
use pmev_arbiter::guard_v2::FrozenTarget;
use pmev_arbiter::statement_lock::{Frozen, LockError};
use pmev_contract::kproof_meta::dag::{
    put_list, put_varint, Constant, ConstantKind, Expr, KproofDag,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
type D = [u8; 32];
fn h(tag: u8, parts: &[D], data: &[u8]) -> D {
    let mut s = Sha256::new();
    s.update([tag]);
    s.update((parts.len() as u64).to_le_bytes());
    for p in parts {
        s.update(p)
    }
    s.update(data);
    s.finalize().into()
}
fn mx(a: u64, b: u64) -> u64 {
    let mut x = (a ^ b.wrapping_mul(0x9E3779B97F4A7C15)).wrapping_mul(0xBF58476D1CE4E5B9);
    x ^= x >> 29;
    x = x.wrapping_mul(0x94D049BB133111EB);
    x ^ (x >> 32)
}
fn ms(t: u64, v: &[u64]) -> u64 {
    let mut a = mx(t, v.len() as u64);
    for x in v {
        a = mx(a, *x)
    }
    a
}
fn mb(t: u64, b: &[u8]) -> u64 {
    let mut a = mx(t, b.len() as u64);
    for x in b {
        a = mx(a, *x as u64)
    }
    a
}
type P = (D, u64);
fn leb(mut n: num_bigint::BigUint) -> Vec<u8> {
    let mut o = vec![];
    let m = num_bigint::BigUint::from(128u8);
    let z = num_bigint::BigUint::from(0u8);
    loop {
        let r = (&n % &m).to_u64_digits().first().copied().unwrap_or(0) as u8;
        n >>= 7;
        if n == z {
            o.push(r);
            return o;
        }
        o.push(r | 128)
    }
}
struct S {
    n: Vec<P>,
    l: Vec<P>,
    e: Vec<P>,
}
impl S {
    fn new(a: &GlobalArena) -> Self {
        let mut s = S {
            n: vec![],
            l: vec![],
            e: vec![],
        };
        for i in 0..a.num_names() {
            let v = match a.get_name(NameId(i as u32)) {
                NameNode::Anonymous => (h(0, &[], &[]), ms(0, &[])),
                NameNode::Str { parent, s: t } => {
                    let p = s.n[parent.0 as usize];
                    (
                        h(1, &[p.0], t.as_bytes()),
                        ms(1, &[p.1, mb(1, t.as_bytes())]),
                    )
                }
                NameNode::Num { parent, n: num } => {
                    let p = s.n[parent.0 as usize];
                    let b = leb((*num).into());
                    (h(2, &[p.0], &b), ms(2, &[p.1, mb(2, &b)]))
                }
            };
            s.n.push(v)
        }
        for i in 0..a.num_levels() {
            let g = |x: LevelId| s.l[x.0 as usize];
            let v = match a.get_level(LevelId(i as u32)) {
                LevelNode::Zero => (h(10, &[], &[]), ms(10, &[])),
                LevelNode::Succ(x) => (h(11, &[g(x).0], &[]), ms(11, &[g(x).1])),
                LevelNode::Max(x, y) => (h(12, &[g(x).0, g(y).0], &[]), ms(12, &[g(x).1, g(y).1])),
                LevelNode::IMax(x, y) => (h(13, &[g(x).0, g(y).0], &[]), ms(13, &[g(x).1, g(y).1])),
                LevelNode::Param(n) => {
                    let p = s.n[n.0 as usize];
                    (h(14, &[p.0], &[]), ms(14, &[p.1]))
                }
            };
            s.l.push(v)
        }
        for i in 0..a.num_exprs() {
            let id = ExprId(i as u32);
            let x = a.get_expr(id);
            let g = |j: u32| s.e[j as usize];
            let k2 = |t: u8| {
                (
                    h(t, &[g(x.a).0, g(x.b).0], &[]),
                    ms(t as u64, &[g(x.a).1, g(x.b).1]),
                )
            };
            let v = match x.tag {
                ExprTag::BVar => (h(20, &[], &x.a.to_le_bytes()), ms(20, &[x.a as u64])),
                ExprTag::Sort => {
                    let p = s.l[x.a as usize];
                    (h(21, &[p.0], &[]), ms(21, &[p.1]))
                }
                ExprTag::Const => {
                    let mut p = vec![s.n[x.a as usize].0];
                    let mut q = vec![s.n[x.a as usize].1];
                    for l in a.get_const_levels(id) {
                        p.push(s.l[l.0 as usize].0);
                        q.push(s.l[l.0 as usize].1)
                    }
                    (h(22, &p, &[]), ms(22, &q))
                }
                ExprTag::App => k2(23),
                ExprTag::Lam => k2(24),
                ExprTag::ForallE => k2(25),
                ExprTag::LetE => (
                    h(26, &[g(x.a).0, g(x.b).0, g(x.c).0], &[]),
                    ms(26, &[g(x.a).1, g(x.b).1, g(x.c).1]),
                ),
                ExprTag::LitNat => {
                    let n = match a.get_lit_nat_u64(id) {
                        Some(n) => n.into(),
                        None => a.get_lit_bignat(id).unwrap().clone(),
                    };
                    let b = leb(n);
                    (h(27, &[], &b), mb(27, &b))
                }
                ExprTag::LitStr => {
                    let t = a.get_lit_str(id);
                    (h(28, &[], t.as_bytes()), mb(28, t.as_bytes()))
                }
                ExprTag::Proj => {
                    let n = s.n[x.a as usize];
                    (
                        h(29, &[n.0, g(x.c).0], &x.b.to_le_bytes()),
                        ms(29, &[n.1, g(x.c).1, x.b as u64]),
                    )
                }
                _ => panic!("tag"),
            };
            s.e.push(v)
        }
        s
    }
    fn ns(&self, l: &[NameId]) -> P {
        let v: Vec<P> = l.iter().map(|n| self.n[n.0 as usize]).collect();
        (
            h(30, &v.iter().map(|x| x.0).collect::<Vec<_>>(), &[]),
            ms(30, &v.iter().map(|x| x.1).collect::<Vec<_>>()),
        )
    }
    fn decl(&self, d: &Decl) -> (P, P) {
        let nu = |l: &[u64]| {
            (
                h(
                    31,
                    &[],
                    &l.iter().flat_map(|n| n.to_le_bytes()).collect::<Vec<_>>(),
                ),
                ms(31, l),
            )
        };
        let e = |x: &ExprId| self.e[x.0 as usize];
        let n1 = |x: &NameId| self.n[x.0 as usize];
        let (t, nm, lp, ty, rest): (u8, NameId, &[NameId], ExprId, Vec<P>) = match d {
            Decl::Theorem {
                name,
                level_params,
                ty,
                val,
                all,
            } => (40, *name, level_params, *ty, vec![e(val), self.ns(all)]),
            Decl::Definition {
                name,
                level_params,
                ty,
                val,
                hints,
                safety,
                all,
            } => {
                let (a, b) = match hints {
                    ReducibilityHints::Opaque => (0, 0),
                    ReducibilityHints::Abbrev => (1, 0),
                    ReducibilityHints::Regular(x) => (2, *x as u64),
                };
                let s = match safety {
                    DefinitionSafety::Unsafe => 0,
                    DefinitionSafety::Safe => 1,
                    DefinitionSafety::Partial => 2,
                };
                (
                    41,
                    *name,
                    level_params,
                    *ty,
                    vec![e(val), nu(&[a, b, s]), self.ns(all)],
                )
            }
            Decl::Opaque {
                name,
                level_params,
                ty,
                val,
                is_unsafe,
                all,
            } => (
                42,
                *name,
                level_params,
                *ty,
                vec![e(val), nu(&[*is_unsafe as u64]), self.ns(all)],
            ),
            Decl::Axiom {
                name,
                level_params,
                ty,
                is_unsafe,
            } => (43, *name, level_params, *ty, vec![nu(&[*is_unsafe as u64])]),
            Decl::Inductive(i) => (
                44,
                i.name,
                &i.level_params,
                i.ty,
                vec![
                    nu(&[
                        i.num_params as u64,
                        i.num_indices as u64,
                        i.num_nested as u64,
                        i.is_rec as u64,
                        i.is_unsafe as u64,
                        i.is_reflexive as u64,
                    ]),
                    self.ns(&i.all),
                    self.ns(&i.ctors),
                ],
            ),
            Decl::Constructor(c) => (
                45,
                c.name,
                &c.level_params,
                c.ty,
                vec![
                    n1(&c.indep_ind),
                    nu(&[
                        c.cidx as u64,
                        c.num_params as u64,
                        c.num_fields as u64,
                        c.is_unsafe as u64,
                    ]),
                ],
            ),
            Decl::Recursor(r) => {
                let mut v = vec![
                    self.ns(&r.all),
                    nu(&[
                        r.num_params as u64,
                        r.num_indices as u64,
                        r.num_motives as u64,
                        r.num_minors as u64,
                    ]),
                    nu(&[r.k as u64, r.is_unsafe as u64]),
                ];
                for u in r.rules.iter() {
                    v.extend([n1(&u.ctor), nu(&[u.nfields as u64]), e(&u.rhs)])
                }
                (46, r.name, &r.level_params, r.ty, v)
            }
            Decl::Quot { .. } => panic!("quot"),
        };
        let mut p = vec![n1(&nm), self.ns(lp), e(&ty)];
        p.extend(rest);
        (
            n1(&nm),
            (
                h(t, &p.iter().map(|x| x.0).collect::<Vec<_>>(), &[]),
                ms(t as u64, &p.iter().map(|x| x.1).collect::<Vec<_>>()),
            ),
        )
    }
}
fn sieve(b: &[u8]) -> Result<(BTreeMap<D, D>, u64), String> {
    let mut a = GlobalArena::new();
    flk_frontend::parse::kproof::load_kproof_bytes(b, &mut a).map_err(|e| e.to_string())?;
    let s = S::new(&a);
    let mut m = BTreeMap::new();
    let mut t = 0u64;
    for i in 0..a.num_decls() {
        let (n, d) = s.decl(a.get_decl(DeclId(i as u32)));
        m.insert(n.0, d.0);
        t = t.wrapping_add(d.1)
    }
    Ok((m, t))
}
fn dag(b: &[u8]) -> Result<BTreeMap<D, D>, String> {
    let d = KproofDag::parse(b).map_err(|e| e.to_string())?;
    let g = d.digests();
    let c: Vec<_> = d.constants().iter().collect();
    Ok(c.iter()
        .map(|x| g.name(x.name))
        .zip(g.constants(&c))
        .collect())
}
fn hint_only(b: &[u8], x: &BTreeMap<D, D>, y: &BTreeMap<D, D>) -> bool {
    use pmev_contract::kproof_meta::dag::ConstantKind as K;
    let d = KproofDag::parse(b).unwrap();
    let g = d.digests();
    x.len() == y.len()
        && d.constants().iter().all(|c| {
            let n = g.name(c.name);
            if x.get(&n) == y.get(&n) {
                return true;
            }
            if !y.contains_key(&n) {
                return false;
            }
            let mut c2 = c.clone();
            if let K::Definition { hints, .. } = &mut c2.kind {
                if hints.0 != 2 && hints.1 != 0 {
                    hints.1 = 0;
                    return g.constants(&[&c2])[0] == y[&n];
                }
            }
            false
        })
}
fn vi(o: &mut Vec<u8>, mut n: u64) {
    while n > 127 {
        o.push(n as u8 | 128);
        n >>= 7
    }
    o.push(n as u8)
}
fn mem(n: u64) {
    let mut b = b"KPRF\x01".to_vec();
    b.extend([2, 1, 0, 1, 65, 1]);
    vi(&mut b, n);
    b.extend([1, 0]);
    for i in 1..n {
        b.push(3);
        vi(&mut b, i - 1);
        vi(&mut b, 0)
    }
    b.extend([1, 0, 1, 0, 1, 0, 0]);
    vi(&mut b, n - 1);
    b.extend([1, 1]);
    let t = std::time::Instant::now();
    let d = KproofDag::parse(&b).unwrap();
    let p = t.elapsed();
    let c: Vec<_> = d.constants().iter().collect();
    let g = d.digests().constants(&c);
    println!(
        "exprs {n} file {} parse {p:?} total {:?} {}",
        b.len(),
        t.elapsed(),
        g.len()
    );
}
fn lockfuzz(seed: u64, n: usize, center: &[u8], good: &[u8]) {
    let t: Vec<_> = ["goal", "goal2"]
        .iter()
        .enumerate()
        .map(|(i, x)| FrozenTarget {
            constant: format!("ProofMesh.Node_a.{x}"),
            expected_type: format!("proofMeshExecutorExpectedType_{i}"),
        })
        .collect();
    let f = Frozen::from_kproof(center, &t).unwrap();
    let base = f.lock(good).unwrap();
    let w = dag(&base.kernel_bytes).unwrap();
    let g0 = dag(good).unwrap();
    let wit: BTreeMap<D, D> = w.into_iter().filter(|(k, _)| !g0.contains_key(k)).collect();
    assert_eq!(wit.len(), 2);
    let mut r = R(seed);
    let (mut parsed, mut locked, mut changed, mut sieve_no, mut bad) = (0, 0, 0, 0, 0);
    for _ in 0..n {
        let m = mutate(&mut r, good);
        let Ok(mut e) = dag(&m) else { continue };
        parsed += 1;
        let Ok(l) = f.lock(&m) else { continue };
        locked += 1;
        if e != g0 {
            changed += 1
        }
        e.extend(wit.clone());
        if dag(&l.kernel_bytes).unwrap() != e || l.roots != base.roots {
            bad += 1
        }
        match sieve(&l.kernel_bytes) {
            Ok(y) => {
                if y.0 != e && !hint_only(&l.kernel_bytes, &e, &y.0) {
                    bad += 1
                }
            }
            Err(_) => sieve_no += 1,
        }
    }
    println!("lockfuzz seed {seed} n {n} parsed {parsed} locked {locked} changed {changed} sieve-refuses {sieve_no} violations {bad}");
}

/// Re-encodes a file with other constants over the same tables.
fn with_constants(b: &[u8], all: &KproofDag, keep: &[Constant]) -> Vec<u8> {
    let mut full = vec![];
    put_varint(&mut full, all.constants().len() as u64);
    for c in all.constants() {
        encode(&mut full, c);
    }
    assert!(b.ends_with(&full), "the encoder must reproduce the file");
    let mut out = b[..b.len() - full.len()].to_vec();
    put_varint(&mut out, keep.len() as u64);
    for c in keep {
        encode(&mut out, c);
    }
    out
}
fn encode(o: &mut Vec<u8>, c: &Constant) {
    use ConstantKind as K;
    let l =
        |o: &mut Vec<u8>, v: &[u32]| put_list(o, &v.iter().map(|x| *x as u64).collect::<Vec<_>>());
    let tag = match c.kind {
        K::Theorem { .. } => 0,
        K::Definition { .. } => 1,
        K::Opaque { .. } => 2,
        K::Axiom { .. } => 3,
        K::Inductive { .. } => 4,
        K::Constructor { .. } => 5,
        K::Recursor { .. } => 6,
    };
    o.push(tag);
    put_varint(o, c.name as u64);
    l(o, &c.level_params);
    put_varint(o, c.ty as u64);
    match &c.kind {
        K::Theorem { value, all } => {
            put_varint(o, *value as u64);
            l(o, all)
        }
        K::Definition {
            value,
            hints,
            safety,
            all,
        } => {
            put_varint(o, *value as u64);
            o.push(hints.0);
            put_varint(o, hints.1 as u64);
            o.push(*safety);
            l(o, all)
        }
        K::Opaque {
            value,
            is_unsafe,
            all,
        } => {
            put_varint(o, *value as u64);
            o.push(*is_unsafe as u8);
            l(o, all)
        }
        K::Axiom { is_unsafe } => o.push(*is_unsafe as u8),
        K::Inductive {
            params,
            indices,
            all,
            ctors,
            nested,
            is_rec,
            is_unsafe,
            is_reflexive,
        } => {
            put_varint(o, *params);
            put_varint(o, *indices);
            l(o, all);
            l(o, ctors);
            put_varint(o, *nested);
            o.extend([*is_rec as u8, *is_unsafe as u8, *is_reflexive as u8])
        }
        K::Constructor {
            inductive,
            index,
            params,
            fields,
            is_unsafe,
        } => {
            put_varint(o, *inductive as u64);
            put_varint(o, *index);
            put_varint(o, *params);
            put_varint(o, *fields);
            o.push(*is_unsafe as u8)
        }
        K::Recursor {
            all,
            counts,
            rules,
            k,
            is_unsafe,
        } => {
            l(o, all);
            for n in counts {
                put_varint(o, *n)
            }
            put_varint(o, rules.len() as u64);
            for r in rules {
                put_varint(o, r.ctor as u64);
                put_varint(o, r.fields);
                put_varint(o, r.rhs as u64)
            }
            o.extend([*k as u8, *is_unsafe as u8])
        }
    }
}
/// Names a declaration mentions anywhere, found without the visited marks of the lock.
fn mentions(d: &KproofDag, c: &Constant) -> BTreeSet<u32> {
    use ConstantKind as K;
    let mut out = BTreeSet::new();
    match &c.kind {
        K::Inductive { all, ctors, .. } => out.extend(all.iter().chain(ctors)),
        K::Constructor { inductive, .. } => {
            out.insert(*inductive);
        }
        K::Recursor { all, rules, .. } => {
            out.extend(all.iter().chain(rules.iter().map(|r| &r.ctor)))
        }
        _ => {}
    }
    let mut seen = BTreeSet::new();
    let mut stack = c.exprs();
    while let Some(i) = stack.pop() {
        if !seen.insert(i) {
            continue;
        }
        let e = d.expr(i);
        if let Expr::Const { name, .. } | Expr::Proj { name, .. } = &e {
            out.insert(*name);
        }
        stack.extend(e.children());
    }
    out
}
/// from_kproofs against an independent closure: random splits of one center file over several
/// files, with duplicates, contradictions and omissions, and one tampered declaration each.
fn split(seed: u64, n: usize, center: &[u8], good: &[u8]) {
    let targets: Vec<_> = ["goal", "goal2"]
        .iter()
        .enumerate()
        .map(|(i, x)| FrozenTarget {
            constant: format!("ProofMesh.Node_a.{x}"),
            expected_type: format!("proofMeshExecutorExpectedType_{i}"),
        })
        .collect();
    let d = KproofDag::parse(center).unwrap();
    let cs = d.constants();
    let roots: Vec<u32> = cs
        .iter()
        .filter(|c| d.display(c.name).contains("proofMeshExecutorExpectedType_"))
        .map(|c| c.name)
        .collect();
    assert_eq!(roots.len(), 2);
    let closure = |have: &dyn Fn(u32) -> bool| {
        let (mut seen, mut todo) = (BTreeSet::new(), roots.clone());
        while let Some(x) = todo.pop() {
            if !seen.insert(x) || !have(x) {
                continue;
            }
            if let Some(c) = cs.iter().find(|c| c.name == x) {
                todo.extend(mentions(&d, c));
            }
            todo.extend(
                cs.iter()
                    .filter(|r| {
                        have(r.name)
                            && matches!(&r.kind, ConstantKind::Recursor{all,..} if all.contains(&x))
                    })
                    .map(|r| r.name),
            );
        }
        seen
    };
    let whole = Frozen::from_kproof(center, &targets)
        .unwrap()
        .lock(good)
        .unwrap();
    let g = KproofDag::parse(good).unwrap();
    let mut r = R(seed);
    let mut count = [0usize; 6];
    for _ in 0..n {
        let files = 1 + r.n(4);
        let omit = r.n(3) == 0;
        let mut parts: Vec<Vec<Constant>> = vec![vec![]; files];
        let mut gone = BTreeSet::new();
        for c in cs {
            if roots.contains(&c.name) {
                parts[0].push(c.clone());
                continue;
            }
            if omit && r.n(12) == 0 {
                gone.insert(c.name);
                continue;
            }
            parts[r.n(files)].push(c.clone());
            if r.n(4) == 0 {
                let k = r.n(files);
                if !parts[k].iter().any(|x| x.name == c.name) {
                    parts[k].push(c.clone());
                }
            }
        }
        for p in &mut parts {
            for i in (1..p.len()).rev() {
                let j = r.n(i + 1);
                p.swap(i, j);
            }
        }
        let twice = files > 1 && r.n(5) == 0;
        if twice {
            let c = cs[r.n(cs.len())].clone();
            let mut changed = c.clone();
            changed.level_params.push(changed.name);
            for (k, x) in [(0, c), (1, changed)] {
                parts[k].retain(|y| y.name != x.name);
                parts[k].push(x);
            }
        }
        let bytes: Vec<Vec<u8>> = parts
            .iter()
            .map(|p| with_constants(center, &d, p))
            .collect();
        let rest: Vec<&[u8]> = bytes[1..].iter().map(|b| b.as_slice()).collect();
        let frozen = Frozen::from_kproofs(&bytes[0], &rest, &targets);
        if twice {
            assert!(
                matches!(&frozen, Err(LockError::Unconfirmed(w)) if w.contains("two ways")),
                "{frozen:?}"
            );
            count[0] += 1;
            continue;
        }
        let frozen = frozen.unwrap();
        let reach = closure(&|x| !gone.contains(&x));
        let lost: Vec<_> = gone.iter().filter(|x| reach.contains(x)).collect();
        match frozen.lock(good) {
            Ok(l) => {
                assert!(lost.is_empty(), "a needed declaration was dropped silently");
                assert_eq!(l.kernel_bytes, whole.kernel_bytes);
                assert_eq!(l.roots, whole.roots);
                count[1] += 1;
            }
            Err(e) => {
                assert!(!lost.is_empty(), "{e}");
                assert!(e.to_string().contains("redeclared"), "{e}");
                count[2] += 1;
                continue;
            }
        }
        // One tampered or missing declaration in the proof.
        let mut edge = g.constants().to_vec();
        let k = r.n(edge.len());
        let shown = g.display(edge[k].name);
        let gd = g.digests();
        let dd = d.digests();
        let needed = reach
            .iter()
            .any(|x| dd.name(*x) == gd.name(edge[k].name) && cs.iter().any(|c| c.name == *x));
        let is_goal = targets.iter().any(|t| t.constant == shown);
        if r.n(2) == 0 {
            edge.remove(k);
        } else {
            let own = edge[k].name;
            edge[k].level_params.push(own);
        }
        let ok = frozen.lock(&with_constants(good, &g, &edge)).is_ok();
        assert_eq!(ok, !needed && !is_goal, "{shown}");
        count[if ok { 4 } else { 3 }] += 1;
    }
    println!("split seed {seed} n {n} closure {} of {} declared {} | contradictions refused {} complete {} omissions refused {} tampered-needed refused {} tampered-other passed-to-kernels {}", closure(&|_| true).len(), cs.len(), closure(&|_| true).iter().filter(|x| cs.iter().any(|c| c.name == **x)).count(), count[0], count[1], count[2], count[3], count[4]);
}
struct R(u64);
impl R {
    fn n(&mut self, k: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        (mx(self.0, 7) % (k as u64)) as usize
    }
}
fn mutate(r: &mut R, b: &[u8]) -> Vec<u8> {
    let mut v = b.to_vec();
    for _ in 0..1 + r.n(2) {
        let i = 5 + r.n(v.len() - 5);
        match r.n(8) {
            0 => v[i] ^= 1 << r.n(8),
            1 => v[i] = r.n(256) as u8,
            2 => v[i] = v[i].wrapping_add(1),
            3 => v[i] = v[i].wrapping_sub(1),
            4 => v.insert(i, r.n(256) as u8),
            5 => {
                v.remove(i);
                if v.len() < 8 {
                    return b.to_vec();
                }
            }
            6 => {
                let j = 5 + r.n(v.len() - 5);
                let x = v[j];
                v[i] = x
            }
            _ => {
                v[i] |= 128;
                v.insert(i + 1, r.n(3) as u8)
            }
        }
    }
    v
}
fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a[1].as_str() {
        "mem" => mem(a[2].parse().unwrap()),
        "split" => split(
            a[2].parse().unwrap(),
            a[3].parse().unwrap(),
            &std::fs::read(&a[4]).unwrap(),
            &std::fs::read(&a[5]).unwrap(),
        ),
        "lock" => lockfuzz(
            a[2].parse().unwrap(),
            a[3].parse().unwrap(),
            &std::fs::read(&a[4]).unwrap(),
            &std::fs::read(&a[5]).unwrap(),
        ),
        "one" => {
            for f in &a[2..] {
                let b = std::fs::read(f).unwrap();
                let d = dag(&b);
                let s = sieve(&b);
                println!(
                    "{} dag={} sieve={} same={}",
                    f,
                    d.as_ref()
                        .map(|m| m.len().to_string())
                        .unwrap_or_else(|e| e.clone()),
                    s.as_ref()
                        .map(|m| format!("{} {:016x}", m.0.len(), m.1))
                        .unwrap_or_else(|e| e.clone()),
                    matches!((&d,&s),(Ok(x),Ok(y)) if *x==y.0)
                );
            }
        }
        "fuzz" => {
            let seed: u64 = a[2].parse().unwrap();
            let n: usize = a[3].parse().unwrap();
            let out = &a[4];
            std::fs::create_dir_all(out).unwrap();
            let mut r = R(seed);
            let mut c = [0usize; 6];
            let mut list = String::new();
            let mut shown = 0;
            let files: Vec<Vec<u8>> = a[5..].iter().map(|f| std::fs::read(f).unwrap()).collect();
            for k in 0..n {
                let i = r.n(files.len());
                let m = mutate(&mut r, &files[i]);
                let d = dag(&m);
                let s = sieve(&m);
                let t = match (&d, &s) {
                    (Ok(x), Ok(y)) => {
                        if *x == y.0 {
                            0
                        } else if hint_only(&m, x, &y.0) {
                            5
                        } else {
                            1
                        }
                    }
                    (Ok(_), Err(_)) => 2,
                    (Err(_), Ok(_)) => 3,
                    _ => 4,
                };
                c[t] += 1;
                if (t == 1 || t == 2) && shown < 25 {
                    shown += 1;
                    println!(
                        "kind{} base{} {:?} {:?}",
                        t,
                        i,
                        d.as_ref().err(),
                        s.as_ref().err()
                    );
                    std::fs::write(format!("{out}/x{t}_{k}.kproof"), &m).unwrap();
                }
                if t < 4 && list.lines().count() < 6000 {
                    let p = format!("{out}/m{k}.kproof");
                    std::fs::write(&p, &m).unwrap();
                    list += &format!(
                        "{p} {} {}\n",
                        s.as_ref()
                            .map(|y| format!("{:016x}", y.1))
                            .unwrap_or("err".into()),
                        d.is_ok()
                    );
                }
            }
            std::fs::write(format!("{out}/list.txt"), list).unwrap();
            println!(
                "same {} differ {} dagonly {} sieveonly {} neither {} unused-hint-height {}",
                c[0], c[1], c[2], c[3], c[4], c[5]
            );
        }
        _ => {}
    }
}
