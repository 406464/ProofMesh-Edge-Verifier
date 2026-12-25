# kproof-export

Lean 4.36.0 tools around `KPRF\x01` files. They need only the toolchain in `lean-toolchain`.

```
lake build        # kproof-export and kproof-replay in .lake/build/bin
lake test         # builds forge, writes the forged samples and checks every answer
```

`lake test` asks for each sample in a process of its own, then for every ordered pair of samples
in one process, and requires the same answers. `forge --isolated-pairs` also starts a process for
each pair; `forge <dir>` only writes the samples.

`lake env lean Issue446.lean` checks that this Lean refuses the nested inductive type of sieve commit
726f487. Lean 4.36.0 does, with `(kernel) unknown constant 'T'`. That covers this one example, not
other faults of the same kind.

The files `*.kproof.bin` in `crates/pmev-arbiter/src/{statement_lock,dag_closure}/samples` are copies of
what `lake test` writes to `.lake/build/forged/{lock,closure}`; their sources are in `Forge.lean`.

## kproof-export

`kproof-export <module> <file.olean> <file.kproof>` writes the declarations of one compiled module.
Imported modules are not read. For source compiled with `lean --stdin` the module is `_stdin`.

Unsafe and partial declarations are left out, since the kernel accepts only safe ones. If a safe
declaration refers to one of them the export fails. Leaving something out cannot make a proof pass:
the reader checks every declaration in the file against the base and the declarations before it.

## kproof-replay

`kproof-replay <root module>...` loads the base once, then answers one JSON line per request on
standard input. `LEAN_PATH` locates the base. `LEAN_ABORT_ON_PANIC=1` is required.

```
{"id":"a","kproof":"C:/x/a.kproof","roots":["Forge.goal"]}
{"axioms":["propext"],"declarations":1,"error":null,"id":"a","kind":null,"outcome":"accepted"}
```

Every declaration goes through the official kernel. `accepted` also means that each root is a theorem
of the file, that all axioms below the roots are among `propext`, `Classical.choice` and
`Quot.sound`, and that the file describes exactly what the kernel derived. It says nothing about
which statement a root proves.

| `outcome` | `kind` | meaning |
| --- | --- | --- |
| `rejected` | `invalid` | the kernel refused a declaration |
| `rejected` | `missing` | a constant is in neither the file nor the base |
| `rejected` | `limit` | the file is too large, nests too deeply, or the kernel ran out of a resource |
| `rejected` | `malformed` | the file cannot be read, or differs from what the kernel derived |
| `rejected` | `not_allowed` | an axiom, an unsafe declaration, a redeclared base constant, or a root that is not a theorem |
| `error` | `internal` | the request could not be processed |

`limit` is recognised by the kernel's message; an unknown message counts as `invalid`. A rejection is
therefore no proof that the submission is wrong.

The caller must limit the time of each request and restart the process after a timeout or an exit:
checking can recurse much deeper than the terms in the file. The base itself is trusted, not checked.

Measured once on Windows with the base `Mathlib` (11,125 modules): 53 s to load, 8.0 GB of private
memory. Two real proofs of about 0.6 MB took 4.2 s and 8.3 s in their first request, 2.7 s and 1.4 s
in the second.

## Tests with both kernels

Tests marked `ignored` in `pmev-arbiter` and `pmev-worker` run the real programs. These variables
name them, with absolute paths:

| variable | program |
| --- | --- |
| `PMEV_TOOLCHAIN`, `PMEV_TEST_LEAN` | directory of Lean 4.36.0, from <https://github.com/leanprover/lean4/releases/tag/v4.36.0> |
| `PMEV_REPLAY` | `kproof-replay` from `lake build` |
| `PMEV_EXPORT`, `PMEV_TEST_EXPORT` | `kproof-export` from `lake build`, alone in its directory |
| `PMEV_SIEVE` | `fast-lean-kernel` from `cargo build --release --locked` in <https://github.com/goldbach-proofs-resources/sieve> at commit `07954486ef74b383fd9a522983a9822d0af9f8cd`; its child `be176ad` added a check that refuses Mathlib |

```
cargo test -p pmev-arbiter --lib -- dag_closure statement_lock --include-ignored --nocapture
cargo test -p pmev-worker kproof_exporter -- --include-ignored
```

## Origin

`KProof.lean` comes from `lean/CheckLemma.lean` of
<https://github.com/OurGoldbachProofs/goldbach-proofs> (commit
`824ca2f119fe1abc85909fe5b701f25ac807f098`) under Apache-2.0, see `LICENSE-APACHE`. Its header lists
the changes. The other files are part of this repository and under its licence.
