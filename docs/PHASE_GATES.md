# PHASE_GATES.md — Implementation Roadmap & Reviewer Checkpoints

> **Mandatory Phase-by-Phase Acceptance Gates for the Implementation Agent**
> The Planner & Reviewer grades every phase strictly against the empirical tests, `--plant` fault-injection kills, timing SLAs, and size limits below. **Do not advance to Phase `N+1` until Phase `N`'s gate report passes review.**

---

## Universal Rules Checked at Every Gate

1. **400-Line Cap:** `python dp.py sizes` exits `0` (every `.py` file `<= 400` lines; zero exceptions).
2. **Dependency Hygiene:** `pytest tests/test_sizes_and_reqs.py` verifies every imported third-party package is pinned in `requirements.txt`.
3. **Static-Only Binary Safety:** `grep` / AST audit confirms `subprocess` calls never execute target/corpus binaries and always pass `shell=False`.
4. **Clean-Room Compliance:** Zero imports, paths, strings, or test fixtures referencing `CLEANROOM.md` repositories (`ac-decomp`, `melee`, `pikmin`, `pikmin2`, `pso-decomp`, `tp`).
5. **Planted-Fault Proof (`--plant`):** Every new matcher or verifier reports `0` surviving planted faults. Bug fixes include `Fails-before:` trailers.

---

## Phase 0 — Core Skeleton, Schemas, Stamps & Short-Temp Isolation

### Deliverables
- `dp.py` (`sizes`, `doctor`, subcommands)
- `config.json`, `core/schema.py`, `core/stamp.py`, `core/filelock.py`, `core/wave/verdict_memo.py`
- `tests/test_sizes_and_reqs.py`, `tests/test_stamps_and_locks.py`

### Reviewer Acceptance Gate
- [x] `python dp.py sizes` passes (`<= 400` lines/file).
- [x] Short temp directory helper resolves strictly under `C:\tmp\dp-<8hex>` (or `/tmp/dp-<8hex>` on POSIX), rejecting paths `> 32` chars to protect MSVC 6 RTTI COMDAT ordering.
- [x] **Stamp invariance & sensitivity proof:**
  - Copying/renaming a workspace directory produces **byte-identical** `stamp.py` hashes.
  - Flipping 1 byte in compiler flags, 1 byte in a projected header, or 1 byte in target slice bytes **changes** the verdict key and invalidates memo reuse.
- [x] Concurrent multi-process stress test (`8` processes × `200` atomic updates on `filelock.py` + `core/wave/verdict_memo.py`) finishes with `0` lost updates and `0` unhandled Windows `PermissionError` (`[Errno 13]`).

---

## Phase 1 — Multi-Format Loaders, x86 + PPC Adapters & `< 50 ms` Fast Verifier

### Deliverables
- `formats/{base,pe_coff,elf,nintendo,apple,xbox_xbe_xex}.py`
- `arch/{base,x86,ppc}.py`
- `matching/{fast_verify,multi_ver}.py`
- `tests/test_fast_verify_plants.py`

### Reviewer Acceptance Gate
- [x] **Dual-ISA Real Object Slicing:** Parses and verifies both:
  1. Little-endian Win32 COFF `.obj` (including associative COMDAT `.text$mn`, `.rdata$r` RTTI, `__real@` float COMDATs, and EH tables from `bw1-decomp`), and
  2. Big-endian PowerPC ELF `.o` / GameCube `.dol` + `.rel` (`dolsdk2004` / `Bratz_NGC_M.elf`), including split algebraic relocations (`R_PPC_ADDR16_HA` + `R_PPC_ADDR16_LO`, `R_PPC_REL24`, `R_PPC_EMB_SDA21`) and PowerPC Mac `PEF` code/loader sections (`BW1M119`).
- [x] **Latency SLA:** In-memory slice + recursive relocation comparison runs in **`< 50 ms` p95** per function (excluding compiler subprocess time); 5-version parallel compile + verify on `bw1-decomp` finishes in **`< 1.5 s` median** against prebuilt `.pch`. Measured by `python dp.py verify --bench-5ver`, which gives no verdict on a busy host; `pytest` checks only the pipeline's own overhead (`< 50 ms` per build).
- [x] **`--plant` Fault-Injection Gate (`100%` rejection required):**
  1. 1-bit / 1-byte non-relocated opcode mutation → **REJECTED**
  2. Swapped relocation symbol target at identical instruction encoding → **REJECTED**
  3. Mutated float constant (`__real@` / `.rodata` literal word off by 1 ULP) → **REJECTED**
  4. Mutated jump-table branch target entry → **REJECTED**
  5. Stack-frame size mismatch (`sub esp, 0x24` vs `0x28` / `stwu r1, -0x30(r1)` vs `-0x38`) → **REJECTED** with exact `frame_delta` reported.

---

## Phase 2 — Compiler Fingerprinter & 5-Stream Symbol Unification Engine

### Deliverables
- `compilers/{registry,fingerprint,mwcc}.py`, `compilers/msvc/{msvc6,modern,rich,ltcg_reduced}.py`
- `symbols/{graph,sdk_matcher,cross_build,cross_game}.py`, `symbols/readers/{debug_readers,rtc_rtti_asserts}.py`
- `tests/test_symbol_gates_plants.py`

### Reviewer Acceptance Gate
- [x] **Compiler Fingerprinter Proof:** Correctly distinguishes `MSVC 6.4 SP4`, `MSVC 6.5 SP5`, `MSVC 7.0`, `ICC 5.0.1`, `MSVC 6 RTM/SP3` (automatically flagging `bw1-decomp`'s `LHDLL` cdecl stack-pop merge difference as a Mode-B compiler gap), and `MWCC EPPC` / `Mac CodeWarrior PPC`.
- [x] **Classic & Modern Debug Format Coverage:** Reads symbols + types from `MSF7 PDB`, classic MSVC 6 **`pdb2` (`NB10`)** (tested on `Laptop2`'s `Thief 2 [2000]` / `Dark Reign 2 [2000]`), `DWARF 2–4` (+ graceful DWARF 5 fallback via Zword/`llvm-dwarfdump`), `STABS`, `MDEBUG`, `PEF` traceback tables, and `_RTC_framedesc` local variable descriptors.
- [x] **SDK `.lib`/`.a` Sweeper SLA & Precision:** Sweeps a full binary against SDK archives in **`< 25 s`** with **`0` false positives** on planted short/padding/thunk lookalikes.
- [x] **Cross-Build / Cross-ISA Aligner Proof:** Automatically aligns Win32 x86 `BW1W120` functions to PowerPC Mac `BW1M119` PEF symbols (and `SkiesOfArcadia` Dreamcast SH-4 ↔ GameCube PPC benchmark pairs), measuring precision `>= 99%` against known ground truth.
- [x] **Cross-Game Blind-Callee Proof (`--plant`):** Tested against `Laptop2`'s 242-build index with a rotated-address control binary; enforces `>= 50` callee pairs, `>= 90%` callee agreement, `>= 50%` margin over rotated control, `MIN_OWN = 50`, and ambiguity refusal (`0` false game-symbol transplants accepted).

---

## Phase 3 — Wave-Frozen Lean Headers, Warm Zword+Ghidra Broker & Starters

### Deliverables
- `core/broker.py`, `core/headers/{snapshot,lean_select,lean_proof,requests}.py`
- `matching/starter/starter.py`, `matching/dossier.py`
- `tests/test_header_snapshot.py`

### Reviewer Acceptance Gate
- [x] **Zero Mid-Wave PCH Rebuild Proof:** Generates wave-immutable `.pch` snapshots across all 5 `bw1-decomp` versions; parallel workers compile against read-only snapshots with **`0` `.pch` invalidations**.
- [x] **Lean Header Projection + `static_assert` Proof:** Slices `bw1-decomp`'s `6.2 MB` header tree down to **`<= 20 KB`** per unit while `lean_proof.py` compiles and passes `static_assert(sizeof(...) && offsetof(...))` against the master PCH.
- [x] **Out-of-Band `HeaderChangeRequest` Canary:** Queuing a struct-field update runs the canary check in **`<= 15 s`** and catches a planted offset shift (`--plant` wrong field size) before refreshing the wave snapshot.
- [x] **Warm Broker Throughput:** Served Ghidra JVM slot + Zword `0.2.7` produces fused multi-build `dossier.md` (`<= 12 KB`) + starter C/C++ (incorporating aligned PowerPC Mac PEF or `-O0` DWARF pseudocode) in **`<= 2.0 s` median** per function, with deadlock-free slot release under `85%` RAM-brake testing.

---

## Phase 4 — Diff Doctor, Batch `compile_many` Permuter, `c2.dll` Solver & Sandbox

### Deliverables
- `core/worker/sandbox.py`, `core/wave/orch.py`
- `matching/doctor/{doctor,permuter,tiebreak_solver}.py`
- `tests/test_doctor_permuter.py`

### Reviewer Acceptance Gate
- [x] **Sandbox Anti-Tamper Gate:** Planted worker attempt that modifies `check.py`, `lean_context.h`, or reads outside allowed paths is caught immediately as `TAMPER` and rejected.
- [x] **2-Stall Cutoff & Output Token Cap:** Worker session automatically terminates after `2` non-improving checks or hitting `output_token_cap`, handing off to Subtier 6D (`doctor` + `permuter`).
- [x] **Batch `compile_many` Speedup:** `matching/doctor/permuter.py` (`--batch 8`) demonstrates **`>= 6–8×` higher variants/sec** than single-variant compiler invocations, with exact verdict parity against single-function `fast_verify`.
- [x] **Zero-Token Doctor & Tie-Break Benchmark:** Deterministically closes a regression suite of `>= 12` real x86 MSVC 6/7 & PowerPC MWCC near-miss fixtures (`bool-result`, `exit-order`, `store-run`, `ftol`, `hoisted-load`, `reg-swap`, `r_self_this`, `r_store_via_ref`, `minmax`, `5-version 64-decl symbol-numbering window`, PPC `cror`, PPC `fmadds`) in **`< 45 s` each with `0` LLM tokens**.

---

## Phase 5 — Graduated Mode A/B/C Judges & Dual Proving-Ground Qualification

### Deliverables
- `modes/mode_a/linked.py`, `modes/mode_b/object.py`, `modes/mode_c/oracle.py`
- `games/bw1/adapter.py`, `projects/dtk/adapter.py`, `projects/splat/adapter.py`
- `ui/` (lightweight status/wave monitor) & `tests/test_dual_proving_ground.py`

### Reviewer Acceptance Gate (Final v1 Sign-Off)
1. **Proving Ground A — `openblack/bw1-decomp` (`D:\bw1-decomp`):** **[PASSED @ `a5c1785`]**
   - Ran a **50-function stratified holdout wave** (`38` matched, `4` preflight Mode-B caps) across 5 Win32 versions (`BW1W100..CI`) + 4 Mac PEF reference builds (`BW1M110..CI119`).
   - **Verified Metrics:**
     - `0` mid-wave PCH rebuilds.
     - Preflight automatically routed `LHDLL` / `LHVersion`-class compiler/order exceptions to **Mode B** with `0` wasted LLM tokens.
     - Median wall-clock per matched function **`1.983 s`** (target `<= 2.5 min`), verify p50/p95 **`3.39 / 14.92 ms`**.
     - `0` placeholder names (`fn_`/`sub_`/`field_0x`/`param_N`) in Mode-A units (`31` functions across `18` units).
     - Amortized wave link gate (`dtk` + `lld-link`) passed **50/50 Windows hashes**, **25/25 independent relinks**, and **4/4 Mac PEF checks**.
2. **Proving Ground B — GameCube MWCC PowerPC (`dolsdk2004` + `Bratz_NGC_M.elf` + `SkiesOfArcadia`):** **[PASSED @ `a5c1785` + Laptop2 static audit]**
   - Ran a **50-function stratified wave** (`38` matched) using the exact same `core/` and `matching/` modules (zero `if project == "bw1"` branches outside `games/`).
   - **Verified Metrics:**
     - `0.482 ms` p50 / `3.650 ms` p95 (`16.827 ms` max; REL max `0.451 ms`) big-endian ELF/DOL/REL slice + `R_PPC_*` relocation verification (target `< 50 ms`).
     - SDK alignment **151/151**, Dreamcast SH-4 ↔ GameCube PPC alignment **164/165**, and Mode C 96-vector behavioral oracle **6/6** (`0` surviving seeded mutants).
     - *Note on `Bratz_NGC_M.elf`:* Static audit on `Laptop2` passed (`15,320` functions, `5,003` DWARF 1 types, `0.297 ms` p95 slice+verify), but its `8,860` game CUs are SN GNU C++ 2.95.3 (only `2` HVQM4 SDK CUs are MWCC) with zero `SHT_REL`/`SHT_RELA` sections; MWCC `-O0`↔optimized & `R_PPC_EMB_SDA21` relocation coverage is proven via `dolsdk2004` and synthetic/compiled MWCC fixtures (`fa1693e`).

---

## Required Phase-Completion Report Format (Implementation Agent → Reviewer)

At the end of each phase, submit a concise report containing:
1. `python dp.py sizes` output summary (max file line count & total files).
2. `pytest` + `--plant` fault-injection table (`planted_faults_tested`, `rejected`, `survived` — must be `0`).
3. Measured p50 / p95 timings (before vs. after where applicable) on real inputs.
4. `Redundancy check:` line confirming zero duplicate computations or unkeyed caches introduced.
