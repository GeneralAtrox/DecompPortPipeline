# OpenBlack2 50-Function Calibration Pilot Report

**Date:** 2026-12-29  
**Pipeline commit:** `7544117` (`D:\DecompilePipeline` `main`)  
**Target binaries (read-only, never executed):**
- `D:\OpenBlack2\orig\BW2W120\ScriptLibraryR.dll` (Gate 1 flags: `/nologo /c /MT /O2 /G7 /GS /EHsc /GR-`)
- `D:\OpenBlack2\orig\BW2W120\white-merged.exe` (Gate 2 flags: `/nologo /c /MT /O2 /G7 /arch:SSE /GR`)

**Compiler:** Real `cl 13.10.3077` (`msvc7.1`, `Toolchain.stamp = 6dda9942...` covering `cl.exe`, `c1.dll`, `c1xx.dll`, `c2.dll`, `mspdb71.dll`, `msvcr71.dll`, `msvcp71.dll`, with per-invocation `/Fd{tmp}\vc71.pdb` isolation).  
**Clean-room firewall:** Strict. Inputs limited exclusively to `D:\BW2\Analysis\wave3\`, `wave4\`, `cleanroom_export\function_names_v12.tsv` (with all `67/67` `abi_reconciliation_v12.tsv` discrepancy rows excluded, exact `0`-row diff vs `D:\OpenBlack2\config\BW2W120\abi_exclusions.txt`), `D:\OpenBlack2\config\BW2W120\*\symbols.txt`, and Zword 0.2.7 static analysis. No `bw2modtools`, `info_fields.tsv`, `dp_prior`, `matched_cpp`, or `D:\OpenBlack2\src` files were read. `D:\OpenBlack2` was not modified.

---

## 1. Pre-Pilot Carbon Hardening Fixes (`7544117`)

All five Carbon-flagged pipeline items were implemented, tested (`195/195` tests green, `dp.py sizes` 864 files / 0 over 400 lines, `dp.py doctor` ok, `test_no_module_decides_by_a_projects_name` passing), and committed on `main`:

1. **VC 7.1 companion DLLs & `/Fd` isolation (`M2`):** `compilers/catalogue.py` hashes all 7 VC 7.1 binaries; `core/wave/headers.py` and `matching/multi_ver.py` enforce per-invocation `/Fd{tmp}\vc71.pdb`.
2. **Literal `source_token` / `cl_dir` staging (`M2`):** `CompileJob` supports literal relative `source_token` + `cl_dir` (refusing `/FC`), verified under real `cl 13.10.3077` to emit exact `.rdata` `__FILE__` strings without temp-path leakage.
3. **Strict C++ pragma & BW2 clean-room policy:** `core/worker/policy.py` adds `strict_pragmas=True` (banning `intrinsic`, `function`, `pack`, `vtordisp`, `pointers_to_members`, wired to `dp.py wave --strict-pragmas`); `core/cleanroom.py` adds BW2 bans (`bw2modtools`, `gtasa-windows-matching`, `sa_modern`, `black-and-white-decomp-verified`, `info_fields.tsv`) enforced on both directories and archive/file entries.
4. **Escalation `technique_stamp` & `>800` B reasoning tier (`M8`):** `core/wave/profile.py`, `orch_types.py`, `orch_loop.py`, and `cli.py` bump `technique_stamp` on tier escalation (preventing zero-token `exhausted_6c` skips) and set `output_token_cap = 24,000` for functions `>800` B.
5. **Clean-room PE table loader & Zword 0.2.7 / VC 7.1 starter lowering (`M5`):** `core/onboard/pe_tables.py` + `matching/starter/win32.py` + `matching/starter/win32_tables.py` lifted real VC 7.1 0-token starter compile rate from **`5/50` (`10.0%`)** to **`50/50` (`100.0%`)** across all six buckets in `10.5 s`.

---

## 2. Measured 50-Function Pilot Results

### Sample Composition (8,829 Target Bytes Total)
- **`sl_export` (6 fns, 119 B):** `ScriptLibraryR.dll` pilot exports (`Initialise`, `Process`, `UnInitialise`, `ParsedFile`, `StartScript`, `FindScript`).
- **`tier1_leaf` (20 fns, 2,068 B):** All functions in 3 strict two-hard-edge Tier 1 `white-merged.exe` leaves from `wave4/leaf_hardening_v12.tsv` (`FighterCollisionInfo.cpp` 2 fns, `FormationAgentContainer.cpp` 4 fns, `PlatoonAtEaseBehaviour.cpp` 14 fns).
- **Stratified `white-merged.exe` (24 fns, 6,642 B):** `small_8_64` (8), `med_65_256` (8), `large_257_800` (5), `xlarge_801_1500` (3).

### Summary by Stage / Subtier

| Stage | Scope | Compiles (VC 7.1) | Strict Verified (`bytes && relocs`) | Exact Instruction Bytes (`bytes=True`) | Attempts / Variants |
|---|---:|---:|---:|---:|---:|
| **6A (0-token starter)** | 50 | **50/50 (100.0%)** | **2/50 (4.0%)** (6 B) | 2/50 (4.0%) | 0 tokens, 10.5 s |
| **6D (`doctor_round`, 0-token)** | 48 | 48/48 | +0 | +0 | 2,549 variants, 407 compiles (84 s) |
| **6C Shard 1 (`claude-sonnet-5-6` med)** | 16 | 16/16 | **8/16 (50.0%)** | **13/16 (81.3%)** | 22 attempts (1.38/fn) |
| **6C Shard 2 (`claude-sonnet-5-6` med)** | 16 | 16/16 | **5/16 (31.3%)** | **11/16 (68.8%)** | 35 attempts (2.19/fn) |
| **6C Shard 3 (`gpt-6.3-astra` med)** | 16 | 16/16 | **1/16 (6.3%)** | **5/16 (31.3%)** | 52 attempts (3.25/fn) |
| **Combined 6A + 6D + 6C** | **50** | **50/50 (100.0%)** | **16/50 (32.0%)** (438 B) | **31/50 (62.0%)** (1,512 B) | **109 logged 6C attempts (2.27/open fn)** |

> **Transparency note:** `idx 31` (`0x006a1cc0`, 43 B) achieved `verified=True` using a literal `reinterpret_cast` table address (`1` lint hit); excluding it, charter-clean strict byte+reloc matches are **`15/50` (`30.0%`)**. Across all 50 functions, **`15/50` (`30.0%`, 1,074 B)** matched **every instruction byte identically (`bytes=True`)** and failed only `exact_relocs` because standalone headerless files invented clean unmapped symbol names (`g_game`, `IsListed`, `CreateObject`, etc.) rather than binding to `symbols.txt` / shared headers.

### Breakdown by Size / Module Bucket

| Bucket | n | Strict Verified | Exact Bytes | Avg Ratio | `clean_lint=0` | 6C Attempts |
|---|---:|---:|---:|---:|---:|---:|
| `sl_export` (`ScriptLibraryR.dll`) | 6 | **5/6 (83%)** | **6/6 (100%)** | 0.933 | 0* | 7 (1.17/fn) |
| `tier1_leaf` (`white-merged.exe`) | 20 | **7/20 (35%)** | **14/20 (70%)** | 0.663 | 8/20 | 33 (1.83/open) |
| `small_8_64` | 8 | **3/8 (38%)** | **6/8 (75%)** | 0.672 | 1/8 | 17 (2.13/fn) |
| `med_65_256` | 8 | **1/8 (13%)** | **5/8 (63%)** | 0.874 | 5/8 | 22 (2.75/fn) |
| `large_257_800` | 5 | 0/5 (0%) | 0/5 (0%) | 0.539 | 3/5 | 15 (3.00/fn, cap) |
| `xlarge_801_1500` | 3 | 0/3 (0%) | 0/3 (0%) | 0.587 | 2/3 | 15 (5.00/fn, cap) |

*\*`sl_export` hits were exclusively standalone `extern "C"` callee declarations and `WinBody_<HEX>` callee placeholders (zero body casts/magic numbers/pragmas).*

---

## 3. Quality-Gate & Link Compatibility Measurements

### `SourcePolicy(strict_pragmas=True)` & `D:\OpenBlack2\tools\review-lint.py`
- **`SourcePolicy(strict_pragmas=True)`:** **`50/50` (`100%`)** pass (zero banned pragmas, zero policy violations).
- **`review-lint.py` (substituting work symbol `WinBody_<HEX>` -> real method name):**
  - `19/50` (`38%`) total at **0 lint hits** (`5/16` strict verified, `11/31` exact-bytes).
  - Top lint hit categories across the 31 exact-bytes candidates:
    - `placeholder or prefixed name` (`21` hits — mostly inline `g_*` global stubs in standalone `.cpp`),
    - `extern in implementation` (`19` hits — inline forward declarations without shared headers),
    - `address-suffixed name` (`16` hits — `WinBody_<HEX>` callees in standalone `.cpp`),
    - `return 0/1` (`7` hits — `int` vs `bool32_t` return conventions),
    - `C++ cast` (`4` hits), `C cast` (`1` hit), `forbidden source commentary` (`1` hit).
  - Once standalone `extern`/header boilerplate is excluded, **`26/31` (`83.9%`)** of exact-bytes function bodies had zero cast/comment/magic-number violations.

### `dtk coff fold` -> Byte-Identical Link Compatibility Proof (Isolated Scratch)
Tested end-to-end inside `D:\BW2\calibration_pilot_50\fold_test\` (zero writes to `D:\OpenBlack2`) using our verified `Process` (`0x10004160`, 16 B) and `UnInitialise` (`0x10004170`, 13 B) exports compiled into `pilot_exports.cpp`:
1. `dtk coff split` (`0.74 s`, 1,350 objects)
2. `cl 13.10.3077` (`/MT /O2 /G7 /GS /EHsc /GR-`)
3. `dtk coff fold --unit pilot_exports.cpp --needs pilot__exports.o`
4. `lld-link /OPT:NOLLDTAILMERGE`
5. `D:\OpenBlack2\tools\post_link_patch.py --module ScriptLibraryR`
6. **Result:** Exact byte-identical DLL rebuild:
   - `SHA-1`: `d0209b5d94ffcf0d343be52f83276488609728a5` (**exact match**)
   - `SHA-256`: `f9670f04b8d4cf435cf71397927a17fa6dba0351a2596fdeb8723453600e84b3` (**exact match**)

**Two `OpenBlack2` mechanical findings from the fold proof:**
1. C `__cdecl` callees/exports called from `.cpp` TUs must carry COFF leading `_` prefixes in `symbols.txt` (matching `zlib`: `_uncompress`, `_adler32`).
2. `dtk` auto-splits pad function sizes to 16-byte boundaries (`UnInitialise` `size:0x10` includes 3 trailing `0xCC` bytes), whereas `cl 13.10.3077` ends `.text` at the last function's true end (`0x1D` B). Partial-TU splits in `splits.txt` / `symbols.txt` must either cover a full TU ending on a 16-byte boundary or set the trailing function's exact body size (`size:0xD`) so inter-TU `0xCC` padding stays outside the compiled object.

---

## 4. Failure-Mode Breakdown (34 Non-Strict-Verified Functions)

| Failure Mode | Count | Examples / Mechanism |
|---|---:|---|
| **Unbound external references despite exact instruction bytes (`bytes=True, relocs=False`)** | **15** | `idx` 01, 07, 09–11, 19–20, 23, 27, 30, 34–36, 38, 42 — standalone files lacked shared headers / `symbols.txt` bindings (including vtable RTTI names and overloaded `GRand` / STL calls). |
| **Instruction / float / SSE scheduling & struct-copy order (`bytes=False`)** | **7** | `idx` 08, 18, 25, 37, 41, 44, 50 — `fsub`/`xorps` ordering, float store scheduling, SSE register allocation in loops (`idx` 18, 25, 37, 41 already exact byte length!). |
| **Register allocation / stack frame layout on larger bodies (`bytes=False`)** | **6** | `idx` 24, 26, 43, 46, 48, 49 — hit 3- or 5-attempt cap without converged member struct layouts or sibling TU context (`idx` 43, 46 already exact byte length!). |
| **Missing STL / container / EH prologue declarations** | **4** | `idx` 12, 40, 45, 47 — `std::vector` / `LHLinkedList` layouts and MSVC 7.1 `/EHsc` unwind prologues (`idx` 47 `732 B -> 682 B`). |
| **Code-shape / small global mismatch** | **2** | `idx` 29 (17 B -> 15 B, absolute global vs register), `idx` 33 (61 B -> 58 B, float-max branch shape). |

---

## 5. Token/Cost Calibration & AWS `wibo` Spot Fleet Sizing

### Measured Payload & Iteration Metrics (48 Open Functions)
- **Dossier input size:** `261,550` chars total (`~65.4k` tokens across 48 fns; mean `~1.36k` tokens/fn).
- **Final candidate size:** `53,951` chars total (`~13.5k` tokens across 48 fns; mean `~281` tokens/fn).
- **Verified attempts:** `109` total (`2.27` attempts/open fn: `1.17` on `sl_export`, `1.83` on `tier1_leaf`, `2.13` on `small`, `2.75` on `med`, `3.00` cap on `large`, `5.00` cap on `xlarge`).
- **Estimated token spend per attempt** (derived from measured dossier + diff + candidate chars, as T3 child threads do not expose provider billing counters):
  - Fast tier (`<=256` B): `~5–8k` input + `~1.5–3k` output tokens/attempt -> `~12–18k` input + `~3–6k` output tokens/fn (`~$0.05–$0.12`/fn at typical frontier fast-tier list pricing, or `~$0.08–$0.17`/matched fn at `~70%` closure once symbol-bound).
  - Reasoning tier (`257–800` B & `>800` B): `~12–20k` input + `~6–15k` output+reasoning tokens/attempt over `4–6` attempts -> `~$0.40–$1.50`/fn.

### Concrete AWS `wibo` Spot Fleet & Rollout Recommendations
1. **Prerequisite before launching any AWS swarm (highest ROI fix):**
   - Wire clean-room `symbols.txt` + minimal shared headers (`include/` stubs generated from `wave3/rtti_classes_v12.tsv`, `vtable_slots_v12.tsv`, `globals_v12.tsv`) into `dp.py wave` so workers compile against real header symbols and `LinkedTarget` binds every call/global/vtable symbol cleanly. In this pilot, that single change converts **`+15/50` (`+30%`)** immediately from `bytes=True, relocs=False` into strict verified matches (`16/50 -> 31/50 = 62%` overall, and **`31/42 = 73.8%`** on functions `<=256` B!) while eliminating `~85%` of `review-lint.py` hits (`extern`, `g_*`, `WinBody_*`).
   - Also filter out placeholder `str_0x...` / `lbl_...` names from `LinkedTarget.symbols` so `.rdata` string literals (`??_C@...`) always verify by exact byte content.
2. **AWS `wibo` Spot fleet sizing:**
   - **Compile side is NOT the bottleneck:** Local `cl 13.10.3077` compiles averaged `~110–210 ms` (6D: `407` compiles in `84 s`). Under Linux `wibo` + `cl 13.10.3077`, 1 vCPU sustains `3–5` compiles/sec, whereas frontier LLM turns take `5–20 s` (a `25–80x` ratio).
   - **Recommended fleet:** **`2–4x c7i.2xlarge` Spot instances** (8 vCPU / 16 GiB RAM each, ~$0.10–$0.14/hr Spot per node, `<$0.60/hr` total) running `wibo` + `cl 13.10.3077` + warm in-process `BinaryImage`/`LinkedTarget` workers, backed by a checkpointed queue. That easily sustains **64–128 concurrent LLM workers** with Spot-interruption tolerance at negligible compute cost (`<$15` compute per 24h vs LLM token spend).
3. **Recommended token budget & phased rollout:**
   - **Phase 1 — `ScriptLibraryR.dll` full Gate 1 sweep (`~1,397` fns):** Pilot achieved `6/6` (`100%`) exact-bytes at `1.17` attempts/fn + proven `dtk coff fold` byte-identical SHA-1. Budget **`~$100–$200`** fast-tier tokens to close the module end-to-end and validate header convergence + automated `dtk coff fold` CI.
   - **Phase 2 — `white-merged.exe` `<=256` B sweep (`~18k–20k` of `26,287` clean-room game fns):** Run fast tier (`cap=3–4` attempts) in TU-grouped waves (`tier1_leaf` first) with `HeaderChangeRequest` promotion enabled. Expected first-pass closure `60–75%` once symbol-bound; estimated fast-tier token budget **`~$1,200–$2,400`**.
   - **Phase 3 — `257–800` B and `>800` B (`~6k–8k` fns):** Escalate ONLY after Phase 2 headers/structs/callees converge, using reasoning tier (`output_token_cap >= 24,000`, `cap=6` attempts) with `HeaderChangeRequest` + STL/EH templates available; estimated reasoning budget **`~$2,500–$6,000`** (run in budgeted `500`-fn waves with early-stop gates).
