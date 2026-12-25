# Official Lean 4.36.0 C++ Kernel Cross-Request Global State & Cache Security Audit (D34)

## 1. Audit Scope & Target Artifacts

This document closes the open C++ kernel audit item in `docs/DECISIONS.md` **D34** (and supports **D46** Route A official-only operation, where `kproof-replay` serves as the sole required verification kernel).

| Artifact | Exact Version / Identifier | SHA-256 |
|---|---|---|
| Official Lean 4 source | `leanprover/lean4` tag `v4.36.0`, commit `611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9` (`official_replay::LEAN_GITHASH`) | Verified via `lean --version` (`4.36.0`, Release, `x86_64-unknown-linux-gnu`) |
| `tools/kproof-export/Replay.lean` (frozen) | Worktree `wt-kernel-audit` (`6e44c8f`) | `43FA4A55620E17E70C055D3710274A34AAD8BE8790CEE88241F1F017329628C3` |
| `tools/kproof-export/KProof.lean` (frozen) | Worktree `wt-kernel-audit` (`6e44c8f`) | `6B86016474AE825CA854EF0FFEF371333CCF3AE9A9B6D04906C33EFDB0BCEE48` |
| `crates/pmev-arbiter/src/official_replay.rs` | `ReplayPool` / `ReplayConfig` / `read_reply` | Audited & patched (Finding A; frozen `.lean` files untouched) |

**Source files exhaustively audited:**
- 100% of `src/kernel/*.{h,cpp}` (34 files: `abstract`, `declaration`, `environment`, `expr`, `expr_eq_fn`, `expr_maps`, `expr_sets`, `find_fn`, `for_each_fn`, `inductive`, `init_module`, `instantiate`, `kernel_exception`, `level`, `local_ctx`, `quot`, `replace_fn`, `trace`, `type_checker`).
- All reachable `src/util/` (`init_module.cpp`, `name.{h,cpp}`, `name_generator.cpp`, `options.cpp`, `option_declarations.cpp`, `kvmap.cpp`, `alloc.h`), `src/runtime/` (`init_module.cpp`, `alloc.cpp`, `alloc_tls.h`, `mimalloc.cpp`, `compact.cpp`, `debug.cpp`, `exception.cpp`, `flet.h`, `hash.cpp`, `interrupt.{h,cpp}`, `io.cpp`, `memory.cpp`, `mpn.cpp`, `mpz.cpp`, `object.{h,cpp}`, `object_ref.h`, `sharecommon.{h,cpp}`, `stackinfo.cpp`, `stack_overflow.cpp`, `thread.{h,cpp}`), and `src/library/` (`init_module.cpp`, `constants.cpp`, `util.cpp`, `module.cpp`, `elab_environment.cpp`, `profiling.cpp`, `time_task.cpp`, `scope_cache.h`, `ir_interpreter.cpp`, `instantiate_mvars.cpp`).
- Lean 4.36.0 stdlib bridge modules: `src/Lean/Environment.lean`, `src/Lean/Declaration.lean`, `src/lean/Lean/Replay.lean`, `src/lean/Lean/Data/SMap.lean`, `src/lean/Lean/Data/PersistentHashMap.lean`, `src/lean/Lean/Message.lean`, `src/lean/Lean/Expr.lean`, `src/lean/Lean/Level.lean`, `src/lean/Lean/LocalContext.lean`, `src/lean/Init/Core.lean`, `src/lean/Lean/Compiler/LCNF/EmitC.lean`, and compiled `lib/lean/libleanrt.a` defaults (`thread.cpp.o`, `interrupt.cpp.o`, `memory.cpp.o`).

---

## 2. Executive Summary & D34 Verdict

### D34 Verdict: **SOUNDNESS CLEAR (NO CROSS-REQUEST KERNEL CACHE POLLUTION)**

An exhaustive line-by-line audit of the official Lean `v4.36.0` C++ kernel (`src/kernel/`) and its reachable runtime/util/stdlib support establishes:

1. **Zero `CONCERN_SOUNDNESS` findings.**
   - Every static global inside `src/kernel/` is initialized once at process startup (`IMMUTABLE_INIT`) and never mutated during requests.
   - `src/kernel/` contains **zero** `thread_local` / `MK_THREAD_LOCAL_GET` caches (its lone TLS variable, `trace.cpp:16` `g_opts`, is unused).
   - Every `type_checker` cache (`m_infer_type[2]`, `m_whnf_core`, `m_whnf`, `m_success`, `m_failure`, `m_unfold`, `m_ngen`, `m_lctx`) is freshly constructed per declaration check and unconditionally destroyed by RAII on both normal return and C++ exception unwinding. (`equiv_manager` union-find was removed in Lean 4.36.0.)
   - Every pointer-keyed cache (`expr_eq_fn::m_cache`, `for_each_fn::m_cache`, `for_each_offset_fn::m_cache`, `replace_rec_fn::m_cache`, `replace_fn::m_cache`, `sharecommon_persistent_fn::{m_cache, m_set}`) is strictly call-scoped and ABA-safe (all keyed objects are pinned alive for the duration of the call and tables are destroyed before return).
   - The preloaded base `Kernel.Environment` (`base`) is doubly protected against in-place copy-on-write mutation: `finalizeImport` switches `base.constants` to `stage₁ = false` (`SMap.fromHashMap privateConstantMap false`), and `IO.asTask ... .dedicated` calls `lean_mark_mt` on the task closure capturing `base`, making `lean_is_exclusive(o) == false` permanently for `base` and every heap object reachable from it.
   - Furthermore, `Replay.lean:294` dispatches **every single request** via `IO.asTask (check base memo path roots) .dedicated` (`Task.Priority.dedicated = 9 > LEAN_MAX_PRIO = 8`), which causes `task_manager::spawn_dedicated_worker` (`src/runtime/object.cpp:869-878`) to spawn a **brand-new OS thread** per request and tear down all thread-local state (`lean_finalize_thread()` + mimalloc thread teardown) on exit.
2. **Three `CONCERN_AVAILABILITY` / classification findings were identified** (zero soundness impact, all documented in §5):
   - **Finding A (PROVEN BUG — fixed in `crates/pmev-arbiter/src/official_replay.rs`)**: In Lean 4.36.0, `Kernel.Exception.deepRecursion` formats to `"(kernel) deep recursion detected, use \`set_option maxRecDepth <num>\` to increase the limit"` (`Lean/Message.lean:895`), which fails frozen `Replay.lean:105-107`'s `endsWith "(kernel) deep recursion detected"` check and is emitted as `kind: "invalid"` instead of `kind: "limit"`. The same occurs for `LEAN_NAT_MAX_SIZE` / 32-bit `Nat.{pow,shiftLeft}` kernel caps (`type_checker.cpp:299-313,636-639`). Without mitigation, `ReplayPool` misclassified those resource caps as `ProofRejected` (violating D22) and skipped process recycling (violating D34). Fixed cleanly in `official_replay::read_reply` without touching frozen `Replay.lean`.
   - **Finding B (Availability — 1 GiB per-request thread stack & disabled kernel internal limits)**: Verified in compiled Lean 4.36.0 `libleanrt.a` (`thread.cpp.o` `.data` = `0x40000000`), `LEAN_DEFAULT_THREAD_STACK_SIZE` is **1 GiB** on 64-bit platforms (not 8 MiB as assumed in the comment at `Replay.lean:292`), and `Lean/Replay.lean:60` calls `addDeclCore 0 0 d (cancelTk? := none)` (`maxHeartbeats = 0`, `maxRecDepth = 0`, `g_max_memory = 0`). Hostile deep-recursion proofs rely on `ReplayPool`'s `check_timeout` and OS memory limits.
   - **Finding C (Availability — mimalloc segment/RSS retention)**: While the kernel leaks zero heap objects across requests, mimalloc retains freed segments/arenas after large-proof RSS spikes across sequential dedicated threads; periodic recycling via `proofs_per_process` remains essential.

---

## 3. Complete Execution Path of a Resident `kproof-replay` Process

```text
1. Process Startup (generated C `main`, Lean/Compiler/LCNF/EmitC.lean:1116-1135)
   ├─ initialize_Replay(1) -> lean_initialize()
   │   ├─ initialize_runtime_module()   (runtime/init_module.cpp:23)
   │   ├─ initialize_util_module()      (util/init_module.cpp:14)
   │   ├─ initialize_kernel_module()    (kernel/init_module.cpp:19)
   │   └─ initialize_library_{core_,}module() (library/init_module.cpp:17,29)
   ├─ lean_io_mark_end_initialization()
   ├─ lean_init_task_manager()          (runtime/object.cpp:1119 -> g_task_manager)
   └─ lean_run_main(&run_main, argc, argv) (runtime/thread.cpp:173)
       ├─ set_thread_stack_size_from_env() (reads LEAN_STACK_SIZE_KB; default 1 GiB)
       └─ run_with_thread_stack(...) -> Replay.lean:main
           ├─ verify LEAN_ABORT_ON_PANIC == "1"        (Replay.lean:309)
           ├─ initSearchPath (← findSysroot)           (Replay.lean:311)
           ├─ importModules imports {} (trustLevel := 0) (loadExts := false)
           │   └─ finalizeImport (Environment.lean:2672-2790)
           │       ├─ mmap/read .olean* compacted regions (library/module.cpp:427)
           │       ├─ SMap.fromHashMap privateConstantMap false  (stage₁ := false!)
           │       ├─ quotInit := true, diagnostics.enabled := false
           │       └─ leakEnv := false, loadExts := false (IR interpreter never used)
           ├─ base : Kernel.Environment := env.toKernelEnv (Replay.lean:314)
           │   (drops Lean.Environment.importRealizationCtx? IO.Ref)
           ├─ memo : IO.Ref (Std.HashMap Name UInt8) ← IO.mkRef {} (Replay.lean:316)
           └─ emit {"ready":true,"lean":"4.36.0","githash":"611c117b...","modules":N}

2. Per-Request Loop (Replay.lean:322-326 -> handle -> IO.asTask .dedicated)
   ├─ stdin.getLine -> Json.parse
   ├─ IO.asTask (check base memo path roots) Task.Priority.dedicated (prio = 9)
   │   ├─ lean_io_as_task -> lean_task_spawn_core (object.cpp:1184)
   │   ├─ alloc_task -> lean_mark_mt(closure) (object.cpp:1165)
   │   │   (marks `base` and `memo` as MT on request #1; rc < 0 forever)
   │   └─ task_manager::enqueue_core (prio 9 > LEAN_MAX_PRIO 8)
   │       └─ spawn_dedicated_worker (object.cpp:869) -> NEW OS thread (`lthread`)
   │           ├─ thread_main -> lean_initialize_thread() -> lean_mi_theap_cache_init()
   │           ├─ mk_thread_proc -> set_max_heartbeat(0)
   │           ├─ save_stack_info(false) (captures fresh thread stack base/threshold)
   │           ├─ run_task -> reset_heartbeat() -> check base memo path roots
   │           │   ├─ metadata + readBinFile (<= 256 MiB)
   │           │   ├─ KProof.decodeModule (pure Lean; depth <= 20,000; tags 0..6 only)
   │           │   ├─ collect base decoded.constants (rejects dups/unsafe/partial/axiom/base redef)
   │           │   ├─ roots.mapM (findRoot decoded.constants)
   │           │   ├─ base.replay fresh (Lean/Replay.lean:176-190)
   │           │   │   └─ for each decl in topological order:
   │           │   │       └─ env.addDeclCore 0 0 d (cancelTk? := none)
   │           │   │           └─ C++ lean_add_decl (kernel/environment.cpp:286)
   │           │   │               ├─ scope_max_heartbeat(0)
   │           │   │               ├─ scope_max_rec_depth(0)
   │           │   │               ├─ scope_cancel_tk(nullptr)
   │           │   │               └─ catch_kernel_exceptions -> environment::add(d, true)
   │           │   │                   ├─ add_definition / add_theorem / add_opaque / add_inductive
   │           │   │                   │   (add_axiom blocked by collect; add_quot unreachable)
   │           │   │                   ├─ fresh stack-local type_checker(env, nullptr, safe)
   │           │   │                   ├─ (add_theorem) fresh stack-local sharecommon_persistent_fn
   │           │   │                   └─ lean_environment_add -> PHashMap.insert on map₂
   │           │   ├─ compare base env fresh (exact BEq via expr_eq_fn<false>)
   │           │   └─ axiomsBelow base env (← memoRef.get) names -> memoRef.set memo
   │           ├─ resolve_core -> mark_mt(verdict), notify main thread
   │           └─ thread exit -> lean_finalize_thread() -> run_thread_finalizers() + mimalloc teardown
   └─ IO.wait task -> serialize JSON response -> stdout.flush
```

---

## 4. Complete Inventory of Static, Thread-Local & Global State

Classification legend:
- `IMMUTABLE_INIT`: allocated/set once during module initialization, read-only during requests.
- `SCOPED_FRESH`: constructed fresh per call/request or RAII-saved/restored on normal return & exception.
- `BOUNDED_BENIGN`: persists across requests with bounded size/range and zero soundness impact.
- `CONCERN_AVAILABILITY`: can affect availability, latency, RSS, or error classification across/during requests (no soundness impact).
- `CONCERN_SOUNDNESS`: could cause an unsound proof to be accepted (**0 entries found**).

### 4.1 `src/kernel/` (100% of files audited)

| File:Line | Symbol | Storage / Type | Lifecycle & Usage | Classification |
|---|---|---|---|---|
| `kernel/declaration.cpp:217,241-246` | `g_opaque` | `static reducibility_hints *` | Persistent scalar `Opaque` hint; init once, read-only | `IMMUTABLE_INIT` |
| `kernel/expr.cpp:122-129,462,473` | `g_dummy` | `static expr *` | Persistent default-ctor dummy `Expr`; initialized eagerly in `initialize_expr()` before threads start | `IMMUTABLE_INIT` |
| `kernel/expr.cpp:168,463-464,474` | `g_default_name` | `static name *` | Persistent `Name "a"` for `mk_arrow`; init once, read-only | `IMMUTABLE_INIT` |
| `kernel/expr.cpp:178,465-466,472` | `g_Prop` | `static expr *` | Persistent `Sort 0` for `mk_Prop()`; init once, read-only | `IMMUTABLE_INIT` |
| `kernel/inductive.cpp:20,1374-1375,1397` | `g_ind_fresh` | `static name *` | Persistent prefix `"_ind_fresh"` for per-call `add_inductive_fn::m_ngen` | `IMMUTABLE_INIT` |
| `kernel/inductive.cpp:871,1372-1373,1396` | `g_nested` | `static name *` | Persistent prefix `"_nested"`; init once, read-only | `IMMUTABLE_INIT` |
| `kernel/inductive.cpp:872,1376-1377,1398` | `g_nested_fresh` | `static name *` | Persistent prefix `"_nested_fresh"` for per-call `elim_nested_inductive_fn::m_ngen` | `IMMUTABLE_INIT` |
| `kernel/inductive.cpp:1340-1345,1378-1403` | `g_nat_zero`, `g_nat_succ`, `g_string_mk`, `g_list_cons_char`, `g_list_nil_char`, `g_char_of_nat` | 6 × `static expr *` | Persistent literal-expansion constants; init once, read-only (minor nit: `g_char_of_nat` omitted from `finalize_inductive()`, shutdown-only) | `IMMUTABLE_INIT` |
| `kernel/level.cpp:99-100,516-524` | `g_level_zero`, `g_level_one` | 2 × `static level *` | Persistent `Level.zero` / `Level.succ zero`; init once, read-only | `IMMUTABLE_INIT` |
| `kernel/quot.h:14-17`, `quot.cpp:14-17,107-121` | `quot_consts::g_quot`, `g_quot_lift`, `g_quot_ind`, `g_quot_mk` | 4 × `static name *` | Persistent `Quot*` names; init once, read-only | `IMMUTABLE_INIT` |
| `kernel/trace.cpp:16` | `g_opts` | `LEAN_THREAD_PTR(const options)` | Always `nullptr`; zero `lean_trace` call sites exist in `src/kernel/` | `SCOPED_FRESH` (unused) |
| `kernel/type_checker.cpp:27-29,1243-1248` | `g_kernel_fresh`, `g_dont_care`, `g_bool_true` | `static name *` / `expr *` | Persistent constants; init once, read-only | `IMMUTABLE_INIT` |
| `kernel/type_checker.cpp:30,169-171,1247` | `g_eager_reduce` | `static name *` | `new name{"eagerReduce"}`; init once, read-only. **Note**: `mark_persistent` is omitted at line 1247, but safe because only read via borrowed `b_obj_arg` in `lean_name_eq` (`rc` untouched) | `IMMUTABLE_INIT` |
| `kernel/type_checker.cpp:35-36,1242` | `g_nat_max_size`, `LEAN_NAT_MAX_SIZE_DEFAULT` | `static size_t` | Read once from `LEAN_NAT_MAX_SIZE` env var (default 128 MiB); read-only thereafter | `IMMUTABLE_INIT` |
| `kernel/type_checker.cpp:37-52,1100,1249-1265` | `g_nat_zero`..`g_nat_shiftRight` (16), `g_string_mk` (1) | 17 × `static expr *` | Persistent `Nat.*` and `String.ofList` constants via `new_persistent_expr_const`; init once, read-only | `IMMUTABLE_INIT` |
| `kernel/type_checker.h:29-42`, `type_checker.cpp:1211-1220` | `type_checker::state` (`m_infer_type[2]`, `m_whnf_core`, `m_whnf`, `m_success`, `m_failure`, `m_unfold`, `m_ngen`) | Heap member of stack `type_checker` (`m_st_owner = true`) | Freshly allocated per `type_checker` ctor, deleted in `~type_checker()` on return/throw | `SCOPED_FRESH` |
| `kernel/expr_eq_fn.cpp:30-37,117` | `expr_eq_fn::m_cache` | Heap `unordered_set<(lean_object*, lean_object*)>` on stack functor | Lazily allocated per structural equality call, deleted in `~expr_eq_fn()` | `SCOPED_FRESH` |
| `kernel/for_each_fn.cpp:22,98` | `for_each_fn::m_cache`, `for_each_offset_fn::m_cache` | Stack-local `unordered_set` | Created per `for_each` call, destroyed on return/throw | `SCOPED_FRESH` |
| `kernel/replace_fn.cpp:22,88` | `replace_rec_fn::m_cache`, `replace_fn::m_cache` | Stack-local `unordered_map` | Created per `replace` / `lean_replace_expr` call, destroyed on return/throw | `SCOPED_FRESH` |
| `kernel/environment.cpp:34-48` | `scoped_diagnostics::m_diag` | Stack-local RAII pointer | Always `nullptr` in `kproof-replay` (`env.diagnostics.enabled == false`); RAII-deleted if enabled | `SCOPED_FRESH` |

### 4.2 Reachable `src/util/`, `src/runtime/`, and `src/library/` State

| File:Line | Symbol | Storage / Type | Lifecycle & Impact in `kproof-replay` | Classification |
|---|---|---|---|---|
| `util/name_generator.cpp:11-12,47-55` | `g_ngen_prefixes`, `g_tmp_prefix` | `static name_set *`, `static name *` | Populated only during `initialize_*` (`_uniq`, `_kernel_fresh`, `_ind_fresh`, `_nested_fresh`, `_cnstr_fresh`); read-only during requests | `IMMUTABLE_INIT` |
| `runtime/init_module.cpp:22` | `g_initialized` | `static bool` | One-time startup guard | `IMMUTABLE_INIT` |
| `runtime/interrupt.cpp:17-18,28-52` | `g_max_heartbeat`, `g_heartbeat` | `LEAN_THREAD_VALUE(size_t)` | TLS; `scope_max_heartbeat(0)` saves/restores via `flet`; fresh `0` on every dedicated request thread + `reset_heartbeat()` in `run_task`. Unbounded (`0`) in `Lean/Replay.lean:60` | `SCOPED_FRESH` |
| `runtime/interrupt.cpp:54-55,63-76` | `g_max_rec_depth`, `g_rec_depth` | `LEAN_THREAD_VALUE(size_t)` | TLS; `scope_max_rec_depth(0)` saves/resets via `flet`; `scope_rec_depth` RAII inc/dec. Unbounded (`0`) in `Lean/Replay.lean:60` | `SCOPED_FRESH` |
| `runtime/interrupt.cpp:78-80` | `g_cancel_tk` | `LEAN_THREAD_VALUE(lean_object *)` | TLS; `scope_cancel_tk(nullptr)` saves/restores via `flet` | `SCOPED_FRESH` |
| `runtime/memory.cpp:114-115` | `g_max_memory`, `g_counter` | `static size_t`, `LEAN_THREAD_VALUE(size_t)` | `g_max_memory == 0` (verified in `libleanrt.a`); `check_memory()` is a no-op | `IMMUTABLE_INIT` |
| `runtime/stackinfo.cpp:93-96` | `g_stack_info_init`, `g_stack_size`, `g_stack_base`, `g_stack_threshold` | 4 × `LEAN_THREAD_VALUE` | TLS initialized per dedicated thread in `spawn_dedicated_worker` (`save_stack_info(false)`). Uses 1 GiB stack size by default (see Finding B) | `CONCERN_AVAILABILITY` |
| `runtime/thread.cpp:56` | `lthread::m_thread_stack_size` | `static size_t` | Initialized once at startup to `1024*1024*1024` (1 GiB, verified in `libleanrt.a` `thread.cpp.o`) or `LEAN_STACK_SIZE_KB` | `CONCERN_AVAILABILITY` |
| `runtime/thread.cpp:195-214` | `g_finalizers` | `LEAN_THREAD_PTR(thread_finalizers)` | Per-thread finalizer list; executed & freed in `lean_finalize_thread()` on dedicated thread exit | `SCOPED_FRESH` |
| `runtime/stack_overflow.cpp:26` | `g_stack_guard` | `static stack_guard *` | Main thread altstack / Windows VEH handler; per-thread `stack_guard` on Linux `lthread::_main` (`thread.cpp:104`). Calls `abort()` on hard overflow | `IMMUTABLE_INIT` |
| `runtime/alloc_tls.h:35-41`, `alloc.cpp:15-47`, `mimalloc.cpp:30-46` | `lean_g_tls.{heartbeat, mi_theap_default}` | `__thread` / `__declspec(thread)` struct | Per-thread allocation heartbeat (unused by C++ kernel) + mimalloc thread heap cache; fresh per dedicated thread, torn down at thread exit. Mimalloc global arenas/abandoned segments retain high-water-mark RSS | `CONCERN_AVAILABILITY` |
| `runtime/sharecommon.h:34-36,61-68` | `sharecommon_persistent_fn::{m_cache, m_set, m_saved}` | Stack-local in `environment::add_theorem` | Created fresh per theorem check (`environment.cpp:198`), destroyed on return/throw | `SCOPED_FRESH` |
| `runtime/object.cpp:90,114-115` | `g_saved_stderr`, `g_exit_on_panic`, `g_panic_messages` | Process globals | Panic reporting; with `LEAN_ABORT_ON_PANIC=1`, any panic immediately calls `abort()` (fail-closed) | `IMMUTABLE_INIT` |
| `runtime/object.cpp:495,2898-2899` | `g_array_empty` | `static object *` | Persistent empty array; init once, read-only | `IMMUTABLE_INIT` |
| `runtime/object.cpp:725,749-751` | `g_current_task_object` | `LEAN_THREAD_PTR(lean_task_object)` | TLS scoped via `flet` in `task_manager::run_task` | `SCOPED_FRESH` |
| `runtime/object.cpp:1095` | `g_task_manager` | `static task_manager *` | Dispatches `.dedicated` tasks (`m_std_workers` stays empty, `m_num_dedicated_workers` oscillates `0 -> 1 -> 0`) | `BOUNDED_BENIGN` |
| `runtime/object.cpp:1219` | `g_lean_report_task_get_blocked_time` | Function pointer | Always `nullptr` in `kproof-replay` | `IMMUTABLE_INIT` |
| `runtime/object.cpp:2884-2885` | `g_ext_classes`, `g_ext_classes_mutex` | `static vector*`, `static mutex*` | Registered only at startup | `IMMUTABLE_INIT` |
| `runtime/io.cpp:78,93,112-117` | `g_initializing`, `g_io_handle_external_class`, `g_stream_std*`, `get_stream_current_std*` | Statics + `MK_THREAD_LOCAL_GET` | Init once; TLS stream wrappers only on threads accessing stdio (main loop) and registered with `register_thread_finalizer` | `IMMUTABLE_INIT` / `SCOPED_FRESH` |
| `runtime/debug.cpp:24` | `g_enabled_debug_tags` | `static std::set<std::string> *` | Always `nullptr` in `kproof-replay` | `IMMUTABLE_INIT` |
| `runtime/compact.cpp:161,425` | `g_null_offset`, (`g_tag_counters` `#ifdef LEAN_TAG_COUNTERS` off) | Constant sentinel | Compactor not invoked during `kproof-replay` requests | `IMMUTABLE_INIT` |
| `library/constants.cpp:6-21`, `library/util.cpp:21-28,39-45` | `g_bool_{false,true}`, `g_punit*`, `g_uint32`, `g_short_version_string` | Persistent `name*` / `expr*` / `string*` | Used by `type_checker::reduce_bin_nat_pred` (`mk_bool_true`/`mk_bool_false`); init once, read-only | `IMMUTABLE_INIT` |
| `library/time_task.cpp:14-16` | `g_cum_times`, `g_cum_times_mutex`, `g_current_time_task` | Statics + TLS | Never populated (`Replay.lean` passes empty `{}` options so `get_profiler(opts) == false`) | `IMMUTABLE_INIT` (unused) |
| `library/ir_interpreter.cpp:203-209,366,377-378` | `g_init_globals`, `g_native_symbol_cache`, `g_interpreter` | Global hash maps + TLS | **Unreachable** in `kproof-replay` (`importModules (loadExts := false)`, `enableInitializersExecution` never called) | Unreachable |
| `library/instantiate_mvars.cpp`, `library/scope_cache.h` | `scope_cache`, `m_cache` | Call-local | **Unreachable** from `src/kernel/` (kernel rejects metavariables via `check_no_metavar`) | Unreachable |
| `Replay.lean:316` (Lean state) | `memo : IO.Ref (Std.HashMap Name UInt8)` | Cross-request `IO.Ref` | Caches base-only block axiom bitmasks (`if (base.find? n).isSome`); strictly bounded by `|base|`, deterministic function of immutable `base` (D27/D34 verified) | `BOUNDED_BENIGN` |

---

## 5. Deep-Dive Technical Analysis

### 5.1 Environment Immutability & Refcount / CoW Safety
- **Stage-2 split (`SMap`)**: `importModules` (`Environment.lean:2808`) -> `finalizeImport` (`Environment.lean:2730`) constructs `base.constants` via `SMap.fromHashMap privateConstantMap false`. With `stage₁ == false`, `SMap.insert` (`SMap.lean:52-54`) **never** writes to `map₁` (`Std.HashMap`); every `lean_environment_add` (`Environment.lean:268-270`) only inserts into `map₂` (`PHashMap`, a persistent 32-way hash array mapped trie).
- **Double CoW immutability proof**:
  1. `Replay.lean:314` holds `base : Kernel.Environment` live across the entire `repeat` loop (`rc >= 2` whenever passed to `check`).
  2. On Request #1, `IO.asTask (check base memo path roots) .dedicated` invokes `alloc_task` -> `lean_mark_mt(c)` (`object.cpp:1165,654-717`), recursively transitioning every heap object reachable from `base` from positive single-threaded `rc` to negative multi-threaded `rc < 0` (while compacted `.olean` objects have `rc == 0`).
  3. `lean_is_exclusive(o)` (`lean.h:776-782`) returns `true` **only** when `lean_is_st(o) && rc == 1`. Therefore, `lean_is_exclusive(o)` is permanently `false` for `base`, `base.constants`, `base.constants.map₁`, `base.constants.map₂`, and every sub-object of `base`.
  4. Every C++ mutator (`environment::add` at `environment.cpp:149`, `environment::add_core` at `environment.cpp:145`, `add_mutual`, `add_inductive_fn`, `add_inductive`) either calls `to_obj_arg()` (incrementing `rc`) or copies `environment new_env = *this` before invoking `lean_environment_add`. Because `base` is MT, the first insertion allocates fresh ST `Kernel.Environment` / `SMap` / `PHashMap` path nodes without ever touching `base`'s memory.
  5. If `addDeclCore` fails with any `Kernel.Exception`, `Lean/Replay.lean:62` throws `IO.userError` out of `StateRefT'`, discarding the intermediate `State.env`; `base` is untouched.
- **Auxiliary fields**: `Replay.lean:314` calls `env.toKernelEnv`, discarding `Lean.Environment.importRealizationCtx?` (which contains an `IO.Ref`). `base.quotInit` is `true` (and `KProof.lean` tags `0..6` cannot emit `quotInfo`, so `add_quot` is unreachable). `base.diagnostics.enabled` is `false`, so `scoped_diagnostics` (`environment.cpp:34-43`) always leaves `m_diag == nullptr`. `const2ModIdx` and `extensions` are never accessed or modified by `src/kernel/`.

### 5.2 Per-Call `type_checker` Caches & Removal of `equiv_manager`
- Lean 4.36.0 intentionally removed union-find `equiv_manager` from the kernel (`type_checker.h:30-40`) because transitive closure of an incomplete `is_def_eq` semi-decision procedure could introduce order-dependence.
- All six caches (`m_infer_type[0]`, `m_infer_type[1]`, `m_whnf_core`, `m_whnf`, `m_success`, `m_failure`, `m_unfold`) plus `m_ngen` live inside `type_checker::state`.
- `type_checker` has a single constructor (`type_checker.cpp:1211-1215`) setting `m_st_owner = true` and `m_st = new state(env)`, and `~type_checker()` unconditionally deletes `m_st`. Every call site in `environment.cpp` (`135, 167, 172, 182, 197, 215, 236, 261`) and `inductive.cpp` (`202, 1303, 1318`) creates a stack-local `type_checker` whose lifetime ends before `lean_add_decl` returns or unwinds.

### 5.3 Pointer-Keyed Caches & ABA Safety
Every pointer-keyed hash table in `src/kernel/` and reachable `src/runtime/` was audited for stale-pointer / address-reuse (ABA) hazards:
1. `expr_eq_fn::m_cache` (`kernel/expr_eq_fn.cpp:30-42,117`): keys are `(a.raw(), b.raw())` for shared subterms of `expr const & a, b`. Both roots remain alive for the full call; `m_cache` is deleted in `~expr_eq_fn()`. Note: inserting before recursing is sound because Lean `Expr` is a finite acyclic DAG and any mismatch immediately propagates `false` up the entire call chain without re-querying `m_cache`.
2. `for_each_fn::m_cache` & `for_each_offset_fn::m_cache` (`kernel/for_each_fn.cpp:22,98`): stack-local, destroyed at end of `for_each`; root `expr const & e` stays pinned alive throughout.
3. `replace_rec_fn::m_cache` & `replace_fn::m_cache` (`kernel/replace_fn.cpp:22,88`): stack-local, destroyed at end of `replace`; root `expr const & e` stays pinned alive throughout.
4. `sharecommon_persistent_fn` (`runtime/sharecommon.h:34-36,61-68`, `runtime/sharecommon.cpp:324-476`), invoked only at `kernel/environment.cpp:198-200` (`add_theorem`): stack-local inside `add_theorem`. `m_saved` holds strong `object_ref`s to both input roots (`v.get_value()`, `v.get_type()`) and both maximally-shared outputs for the entire lifetime of `share`. Although C++ destroys derived `m_saved` before base `m_cache`/`m_set`, `~unordered_map<lean_object*, lean_object*>` and `~unordered_set<lean_object*, ...>` only free table buckets and never dereference stored `lean_object*` keys.
   - *Stack safety note*: `sharecommon_quick_fn::visit` (`sharecommon.cpp:433-463`) does not call `check_stack`, but only traverses the raw decoded theorem type/proof DAG whose depth is pre-capped at `maxDepth = 20,000` by `Replay.lean:243` (and `m_cache` ensures each DAG node is visited once).

### 5.4 Heartbeats, Stack, Limits, Diagnostics & Exception Unwinding
- **Per-request thread isolation**: Every request runs on a fresh OS thread (`IO.asTask ... .dedicated` -> `spawn_dedicated_worker`). All TLS state (`g_heartbeat`, `g_max_heartbeat`, `g_rec_depth`, `g_max_rec_depth`, `g_cancel_tk`, `g_counter`, `g_stack_info_*`, `lean_g_tls.heartbeat`, `g_finalizers`) starts freshly zero-initialized per request and is destroyed at thread exit.
- **Two heartbeat counters**: C++ kernel `check_heartbeat()` (`interrupt.cpp:48-51`) checks `g_heartbeat` against `g_max_heartbeat`; allocation/eqv counter `lean_g_tls.heartbeat` (`alloc_tls.h:35`, `mimalloc.cpp:41`, `expr_eq_fn.cpp:118`) is never checked by C++ kernel. Note that `lean_add_decl` does not call `reset_heartbeat()`, which would accumulate `g_heartbeat` across `addDeclCore` calls on the same thread if `maxHeartbeats > 0`; under `kproof-replay` this is doubly benign because `Lean/Replay.lean:60` passes `maxHeartbeats = 0` AND each request gets a fresh thread where `run_task` calls `reset_heartbeat()`.
- **Exception unwinding**: Every resource guard in `lean_add_decl` (`scope_max_heartbeat`, `scope_max_rec_depth`, `scope_cancel_tk`, `scope_rec_depth`, `scoped_diagnostics`, `type_checker`, `sharecommon_persistent_fn`, `flet<local_ctx>`, `flet<bool>`, `flet<names const *>`, `expr_eq_fn`) is RAII. `environment(env)` and `declaration(decl, true)` balance refcounts on both normal return and exception. Uncaught `std::bad_alloc` (not a `lean::throwable`) terminates the process (`std::terminate`) -> fail-closed `NotChecked` + restart by `ReplayPool`. With `LEAN_ABORT_ON_PANIC=1` (enforced by `Replay.lean:309` and `official_replay.rs:129`), any `lean_internal_panic` or `lean_panic` calls `abort()`.
- **Finding A (PROVEN BUG — fixed in `official_replay.rs`)**:
  - `Lean/Message.lean:895` formats `Kernel.Exception.deepRecursion` as:
    `"(kernel) deep recursion detected, use \`set_option maxRecDepth <num>\` to increase the limit"`
  - Frozen `Replay.lean:105-107` checks `message.endsWith "(kernel) deep recursion detected"`, which **never matches** the Lean 4.36.0 string, causing `kproof-replay` to return `{"outcome":"rejected","kind":"invalid",...}` instead of `kind: "limit"`.
  - Similarly, `type_checker.cpp:299-313,636-639` throws `kernel_exception` (`Kernel.Exception.other`) on `LEAN_NAT_MAX_SIZE` (default 128 MiB) or >32-bit `Nat.pow`/`Nat.shiftLeft` exponents, which `Replay.lean` also labels `kind: "invalid"`.
  - **Fix applied in `crates/pmev-arbiter/src/official_replay.rs`**: `read_reply` now checks `kind == "invalid"` against exact line-terminated suffixes (`MISCLASSIFIED_LIMIT_SUFFIXES`) for these five Lean 4.36.0 resource-limit messages, reclassifying them as `Reply::Error(KernelFailureKind::NotChecked)` — preserving D22 (no false `ProofRejected` blame) and triggering `Health::Spent` process recycling (D34), with anti-spoofing unit tests verifying declaration names cannot spoof the suffix.
- **Finding B (1 GiB per-request stack & zero kernel caps)**:
  - Disassembly/section inspection of compiled Lean 4.36.0 `libleanrt.a` (`thread.cpp.o` `.data`: `00000040 00000000` = `0x40000000`) confirms `LEAN_DEFAULT_THREAD_STACK_SIZE = 1 GiB` on 64-bit, contradicting the outdated 8 MiB comment at `Replay.lean:292`.
  - Because `Lean/Replay.lean:60` passes `maxHeartbeats = 0, maxRecDepth = 0` and `g_max_memory = 0`, an adversarial `.kproof` triggering deep whnf/iota recursion can commit up to ~1 GiB of native stack before `check_stack` fires (bounded by `ReplayPool`'s `check_timeout` and host/cgroup memory limits).
  - *Recommendation*: Keep the 1 GiB default until real Mathlib proof suites are benchmarked under a lower `LEAN_STACK_SIZE_KB` (e.g., `65536`–`131072` KiB), as Lean FRO raised the default from 8 MiB specifically to avoid false `deepRecursion` on deep `simp`/`grind` proofs. Ensure container/cgroup memory sizing budgets `~1 GiB` stack headroom per concurrent `kproof-replay` worker.

### 5.5 Memory Retention Across Requests
- **No name interning leak**: Lean 4 `Name` (`util/name.cpp`, `Init/Prelude.lean:4914`) is an ordinary refcounted tree, not globally interned; all request-local `Name`/`Level`/`Expr`/`ConstantInfo` objects are freed at request completion.
- **No refcount drift on `base`**: Compacted `.olean` objects have `rc == 0` (no-op); MT heap objects in `base` have balanced `inc`/`dec` per request (`rc` stays near `-2`, never approaching `LEAN_RC_STICKY`).
- **Bounded `memo`**: `Replay.lean`'s `memo : IO.Ref (Std.HashMap Name UInt8)` stores only base block names (`|memo| <= |base|`), strictly bounded (tens of MiB worst-case for full Mathlib). Note: because `memoRef` is marked MT and `check` calls `memoRef.get` + `memoRef.set`, inserting a new base block copies the `Std.HashMap` bucket array once per request that discovers new base blocks, immediately freeing the old array on `memoRef.set` — bounded and leak-free, decaying to zero allocations once hot base blocks are cached.
- **Mimalloc RSS retention (Finding C)**: Freed large-proof allocations (e.g., 64 MiB `.kproof` expanding `type_checker` caches + `sharecommon` tables) may remain retained in mimalloc's OS segment cache across sequential dedicated threads until process exit.

---

## 6. Operational Policy & Recommendations for D46 Official-Only Production

1. **Close D34 C++ kernel soundness risk**: No cross-request soundness contamination exists in official Lean `v4.36.0` C++ kernel (`611c117b`) under `kproof-replay`'s exact execution model.
2. **Recommended `proofs_per_process` policy (D46)**:
   - Under full Mathlib (~53 s warmup, ~8 GiB private memory per D34), the current default **`proofs_per_process = 100`** (hard-bounded to `1..=10_000` in `crates/pmev-server/src/central_setup.rs:86,162`) is **well-calibrated and recommended for production**:
     - Amortizes the ~53 s Mathlib preload to ~0.53 s/proof across 100 proofs while capping mimalloc high-water-mark RSS retention and periodically re-executing the 7-sample startup self-test (`SAMPLES`).
     - High-memory servers with large proofs (approaching the 64 MiB upload cap, D42) may lower `proofs_per_process` to `50` with `workers >= 2` for staggered zero-downtime rotation; low-churn deployments may raise it up to `250–500` without soundness risk.
     - Recycling after any `Reply::Error` (now including misclassified `deepRecursion` / `LEAN_NAT_MAX_SIZE` limits via Finding A) or timeout/crash ensures potentially swollen or degraded worker processes are discarded immediately.
3. **Retained residual assumptions & defense-in-depth**:
   - `LEAN_ABORT_ON_PANIC=1` MUST remain enforced (already required by both `Replay.lean:309` and `official_replay.rs:129`).
   - `Replay.lean` and `KProof.lean` MUST remain frozen (any edit invalidates this audit's call-chain assumptions, especially `IO.asTask ... .dedicated`, `loadExts := false`, `trustLevel := 0`, and base-only `memo`).
   - Pairwise cross-request ordering tests (`lake test` / D27/D34) MUST remain in automated CI, and when a Mathlib-4.36-compatible second kernel (`sieve` or `.kproof`-capable `leck`) becomes ready, re-enabling dual-kernel mode under D46 restores heterogeneous defense-in-depth against bugs in the Lean kernel logic itself.
