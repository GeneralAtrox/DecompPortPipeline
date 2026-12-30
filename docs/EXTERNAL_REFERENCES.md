# EXTERNAL_REFERENCES.md — Audited External Decompilation References & Extracted Pipeline Findings

Authoritative ledger of external decompilation repositories, tools, and research corpora audited for `DecompilePipeline` (and sister `PortPipeline`), recording the **exact concrete findings, compiler/format discoveries, adopted mechanics, and rejected anti-patterns** extracted from each.

> **Clean-Room & Licensing Boundary:** Every repo marked `CLEANROOM.md` in `C:\Projects\Phangrade\External\` (including `halo2-decompiled` [GPL-3.0] and `nfsu2-gba`) is strictly **methodology & test-truth reference only**. Zero source code, names, or types are copied into `DecompilePipeline`, and none are fed as hints to matching agents or translators.

---

## 1. Audited High-Impact References

### 1.1 `kirklandsig/halo2-decompiled` (Original Xbox `.xbe`, MSVC 7.1 `13.10.3077` `/GL` + `/GL-`)
- **Upstream / Local Clone:** `https://github.com/kirklandsig/halo2-decompiled` → `C:\Projects\Phangrade\External\halo2-decompiled` @ `5c84e99` (`CLEANROOM.md`, GPL-3.0-or-later)
- **Scale & Milestone:** 100% byte-exact retail Original Xbox Halo 2 (`11,326` `/O2 /GL /Gr` game functions + `1,436` `/O2 /GL-` Havok functions) + cross-platform native port.
- **Concrete Findings & Data Extracted (Carbon-Validated):**

| # | Concrete Finding / Data Extracted | `DecompilePipeline` Impact / Target | Status |
|---|---|---|---|
| **H1** | **`/GL` Rich product IDs.** The verified decimal UTC LTCG C/C++ pairs include VC 7.0 `43/44`, VC 7.1 `99/100`, VC 8.0 `113/114`, VC 9.0 `137/138` and VC 10.0 `174/175`. | `compilers/msvc/rich.py` counts these objects. `compilers/msvc/modern.py` checks register reads before writes at entry. | **Landed on `main` (`fcb4756`)** |
| **H2** | **Anonymous `/GL` COFF truncation.** The four-byte signature alone admits short headers and incomplete object payloads. | `formats/coff_ppc.py` checks the anonymous header and bounds `SizeOfData` before `compilers/x360/drivers.py` accepts an LTCG object. | **Landed (`e4b8806`)** |
| **H3** | **Score-Steer Poisoning of `state/best/` (`steer_lint`):** Allowing local `volatile`, dead overwrites (`x=a; x=b`), identical arms, or 1-use dummy aliases to raise `match_ratio` on near-misses poisons subsequent waves' starting seeds. | `modes/mode_a/lint_flow.py` and `modes/mode_a/lint_steers.py` landed in `fcb4756`. The `ban` tier (global/static `volatile`, dead overwrites, identical arms, `__assume`) rejected in `modes/mode_a/lint.py`; `match_only` tier blocked from persisting to `state/best/` (`core/wave/orch_attempts.py`) or `core/wave/idiom_index.py`. | **Landed on `main` (`b42dd41`, Rank 2)** |
| **H4** | **Pre-Wave Cheap-Scorer Calibration Gate:** Scoring `<= 8` already-matched functions (bypassing `VerdictMemo`) + `<= 4` same-scope unmatched functions before launching a wave immediately catches cheap-vs-authoritative mismatches (prevents silent `0/N` wave runs like BW1 `PSysProperties`/`Wallhug`). | `core/wave/calibrate.py` called at `Orchestrator.run_wave` startup (exit `2` on discrepancy). | **Landed on `main` (`b42dd41`, Rank 2)** |
| **H5** | **Failure-Cause Clustering + Host-Only Dead-End Ledger:** Group/track open functions by host-computed `MismatchClass` + `sem_excess` (already landed at `matching/mismatch.py` @ `a3e4664`) rather than raw score, with `exhausted_6c_scope` stop rules and **zero persisted worker prose** (`core/wave/orch_attempts.py:4`). | Plumb `MismatchClass` + `sem_excess` into `CheckResult`/`AttemptRecord`/`LedgerEntry`; stop blind cross-wave 6C retries unless `check_scope` / headers / technique stamp changed. | **Landed on `main` (`b42dd41`, Rank 2)** |
| **H6** | **Header declaration order and C2 ties.** Empirical probes of both `/TC` and `/TP` show `mod 64` header-declaration tie-breaking in `msvc6.*`, `msvc7.0` and `msvc7.1` with `/GL-`. The tested `/GL` LTCG and `msvc14.x` builds were invariant under the same shifts. The LTCG observations about first IL appearance and register ties do not generalize to 7.1 `/GL-`. | Scope `matching/doctor/tiebreak_solver.py` by compiler and LTCG mode. Keep loop rewrites in `matching/doctor/rewrites_loop.py` and frame, temporary-ID and SIMD rules in `matching/doctor/rules_msvc7.py`. | Original rules landed on `main` (`fcb4756`). Scope corrected by probes. |
| **H7** | **Stage 4 Float/Bitmask Near-Miss Constant Synthesis:** Extracting retail `.rdata` float32/64 loads and testing `a*a`, `a-b`, `1/a`, `deg*(pi/180)` against in-scope header constants in float32 vs. float64 saves 3–5 LLM compile turns per constant mismatch. | `matching/dossier_constants.py` explains constants. `matching/win32/msvc7_plants.py` tests the helper. | **Landed on `main` (`fcb4756`)** |
| **H8** | **Reduced-Image Fast `/LTCG` Link + `CAVEAT` Diffing + `signature_scan`:** Link minimal transitive neighborhood with `/OPT:REF` + `/INCLUDE` + `/OPT:NOICF` (never `/OPT:NOREF` with ballast) and compare unchanged callees vs. full build to emit `CAVEAT`s (100% disagreement recall across 212 functions); verify `(entry_read_regs, ret_pop_bytes)` to block `/LTCG` arg-swap false matches. | `compilers/msvc/ltcg_reduced.py` links the reachable objects in a private sandbox. `matching/win32/ltcg_caveats.py` compares independently sized bodies and calls `matching/win32/ltcg_signatures.py` to check ordered entry reads and return cleanup on x86 and Xenon. The 212-function result is upstream evidence. Local checks use synthetic inputs. | **Landed @ `fd223d7`** |
| **H9** | **Global Base & Struct-Split Consensus + Declarative Thunk Triggers (`??_G`/`??_E`/`??_9`) & `ENTRY_FIRST` SCC Link Order:** Tallying `(symbol, retail_disp_va - compiled_sym_offset)` across matched functions catches over-merged or over-split globals; minimal class-hierarchy triggers emit bit-exact compiler thunks natively. | `symbols/global_consensus.py` counts distinct functions per base and orders reachable SCCs. `matching/win32/thunk_triggers.py` emits C++ and checks for a unique defined thunk body. `python -m tests.test_ltcg_h8_h9 --plant` rejected 41 H8 and 13 H9 faults. | **Landed @ `fd223d7`** |
| **H10** | **Sister `PortPipeline` Takeaways (not `DecompilePipeline`):** Per-basic-block LLVM IR x87 80-bit precision pass (`float_unit.py`) without source pollution; proven Clang legacy-C++ flag set (`-mllvm -enable-load-in-loop-pre=false -fno-finite-loops -fno-strict-aliasing -fwrapv -fno-delete-null-pointer-checks -fno-strict-return`) + static `wait`-to-`endless` loop verifier. | Logged for `C:\Projects\Phangrade\Tools\PortPipeline`. | **`PortPipeline`** |

- **Explicitly Rejected Anti-Patterns (Do NOT Adopt):**
  - Do NOT apply `/GL` scratch-register `inline` oracles (`INLINE_LIMIT.md` §4) to `/GL-` targets (`bw1-decomp` MSVC 6, MWCC, Saturn, `/GL-` X360) — `/GL-` emits zero interprocedural register-kill records.
  - Do NOT run `fecheck`-style behavioral emulation ahead of `< 50 ms` Mode-A `fast_verify` (200x–6,000x slowdown + Hard Invariant #3 if running binaries).
  - Do NOT persist LLM prose notes in dead-end ledgers (prompt-injection & hallucination-anchoring hazard).

---

### 1.2 `sparklinghammer/nfsu2-gba` (GBA `ARM7TDMI` + IWRAM ARM, `agbcc` / `old_agbcc` / `agbcc_arm`)
- **Upstream / Local Clone:** `https://github.com/sparklinghammer/nfsu2-gba` → `C:\Projects\Phangrade\External\nfsu2-gba` @ `6beed27` (`CLEANROOM.md`)
- **Scale & Milestone:** 100% SHA-256 cartridge rebuild (`8,388,608` B; `1,517` functions: `1,499` C / original author ASM, `18` commented ASM with side-by-side C; zero third-party Python deps).
- **Concrete Findings & Data Extracted:**

| # | Concrete Finding / Data Extracted | `DecompilePipeline` Impact / Target | Status |
|---|---|---|---|
| **N1** | **Compiled-Object Unplaced `.data`/`.bss` Refusal (`scripts/match_functions.py`):** Every compiled `.o` emitting `.data` or `.bss` without an explicit `(source, section, address, evidence)` placement row in `src/sections.csv` is hard-refused; `.rodata` tables verified identically. | Directly validates Carbon's Rank 4 COFF `.obj`-backed data/block-scope `static` check (replaces regex guessing in `games/bw1/data_lint.py` / `games/bw1/mac_source.py` that missed block-scope `static`s, `static const int k = fn();`, and `static LHPoint P(...)`). | **Implemented for BW1 writable COFF symbols in `games/bw1/coff_data.py`** |
| **N2** | **GBA 3-Compiler & IWRAM Blueprint (`build_agbcc.sh`, `build_agbcc_arm.sh`, `docs/NFSU2_IWRAM_CODE.md`):** Documents exact per-file compiler matrix (`agbcc` Thumb, `old_agbcc` `-undef` for libgcc/newlib, `agbcc_arm` `-marm` / `-mthumb-interwork` for IWRAM ARM) on Windows MSYS2. | Blueprint for future GBA (`arm7tdmi`) adapter. | **Deferred (Future GBA Adapter)** |
| **N3** | **`docs/attempts/` Dead-End Archive + Measurement-vs-Interpretation Separation (`STATUS.md`):** Separates machine-verified facts from inferred names/notes and archives failed attempts to stop repeat thrashing. | Reinforces host-computed dead-end ledger in Rank 2. | **Landed on `main` (`b42dd41`, Rank 2)** |

---

### 1.3 `openblack/bw1-decomp` (Win32 MSVC 6.0/6.4/6.5/7.0 + ICC 5.0.1 + PowerPC Mac PEF CodeWarrior)
- **Live Production Ground Truth (`D:\bw1-decomp`, ~38 PRs/day):**
- **Concrete Findings & Pipeline Fixes Driven by Production Runs:**
  - MSVC 6 `< 18`-char `TMP`/`TEMP` limit (`C:\t\<10hex>` `15` bytes) + process-unique `short_temp_dir` + `SandboxExec` (`ProcessTree` + `RamBrake` + crash-safe named Win32 mutexes `Global\dp-heavy-link-{0,1}`) → **Landed on `main` (`5898cdc`, Rank 1).**
  - Clean-worktree `BW1W100`/`BW1W110`/`BW1WCI` 11-object `libcmt_lhlog` (`msvc6.4` vs. `msvc7.0`) split mismatch + `games/bw1/split_scope.py` strict `<` interval overlap + Windows `os.replace` cache retry → **Landed on `main`.**
  - BW1 Mac crosscheck fixes in `games/bw1/mac_crosscheck.py` and its source, symbol and PE checks landed on `main` in `c2ef063`.
  - Rank 2 landed on `main` in `b42dd41`. `core/wave/stamp.py` makes repeated stamp checks O(1), `core/onboard/prepare.py` scopes preparation to the requested unit, and `core/cleanroom.py` extends clean-room checks. See H3 through H5 for the wave checks.
  - Per-library `configure.py`/`build.ninja` compiler/PCH divergence (`LH3DLib`, `LHAudio` 6.4, `LHLog` 7.0, `LHMultiplayer`, `LHDialog`, `ICC`, non-PCH `Black`), scalar `BuildSpec.symbols_hint` dropping 4 Windows DLLs & Mac sub-libs, hardcoded `_WIN_PATH_*` (`LHWin`/`DirectX`/`Win32`), and `label-objects` (`_$E`/`_$S`/`$L`) pairing → **Landed on `main` (`9569d40`, Ranks 3–4).**

---

### 1.4 `lemiur/gblanes` (Game Boy SM83 CFG/Graph Explorer — Audited 2026-12-26)
- **Upstream:** `https://github.com/lemiur/gblanes`
- **Concrete Findings:**
  - Confirmed `DecompilePipeline` has no SM83/GB loader today; coupling `dp.py` mid-flight would worsen unbounded scope.
  - **Actionable lesson:** Unbounded 24/7 corpus-thrashing loops require explicit scope tiers, 2-stall cutoffs, and `--plant` proof gates; if SM83 support is ever added, consume `gblanes --export` (`.graph.json` + `.sym`) as a Stage-1/Stage-4 static frontend feeding a `dp.py sm83-verify` Mode C backend modeled on `matching/m68k/verify.py`.

---

### 1.5 `GaetanVigner/Any360` (Xbox 360 Analysis / Recomp — Audited 2026-12-26)
- **Upstream:** `https://github.com/GaetanVigner/Any360`
- **Concrete Findings (Carbon Architectural Evaluation):**
  - Reinforced prioritizing authoritative **Xenon `.pdata` non-leaf bounds + inter-`.pdata` leaf clamping** (`symbols/function_ranges.py`, `symbols/function_starts.py`, skipping bogus GameCube SDA scan on Xenon) → **Landed on `main` (`a3e4664`, Rank 5b).**
  - Xbox 360 verifier and linter fixes from `t3/x360-b5-1-fixes` landed on `main` in `a047a42`.

---

### 1.6 [consolesplayingconsoles/dc-decomp-kickoff](https://github.com/consolesplayingconsoles/dc-decomp-kickoff/tree/0460f009) (Dreamcast SH-4, Hitachi SHC 5.1)

The audit of `0460f009` used methodology only. The repository carries a `CLEANROOM.md` and attribution and noncommercial license terms. No code, names or types may be copied or supplied as hints.

| Finding | Pipeline decision | Status |
| --- | --- | --- |
| 1. Pool contents can decode as saves or branches. | `symbols/function_starts.py` excludes PC-relative cells and their alignment fill, then checks calls and pointers against the same map. | Landed on `main` (`de407da`) |
| 2. Dreamcast SHC targets little-endian SH-4. | `compilers/sh2/drivers.py` accepts `fixed=compiler.dreamcast_flags()` with optional `align16=True`. The default remains big-endian SH-2. | Landed on `main` (`de407da`) |
| 3. Upstream describes R9 as Release 08. | Static inspection identified installed R9 as Release 04 and R10.1 as Release 11. Both entries in `compilers/catalogue.py` already agree with the installations. | Unchanged |
| 4. Relaxed SDK literal-pool matching, mixed ASM+C and behavioral equivalence can conceal byte differences. | None qualifies as proof of an exact compiled C match. | Rejected Anti-Pattern |

---

### 1.7 Win32 verifier audit (Rank 6)

Documentation only. The verifier uses synthetic fixtures and imports no game code, names or types.

| Audited source | Finding and pipeline decision | Status |
| --- | --- | --- |
| 1. [gruntz-decomp/docs/inline-solver.md](https://github.com/sushi-shi/gruntz-decomp/blob/b5b6262c0c1e8e74db88d35b63d2a9989e9f8915/docs/inline-solver.md) · VC5, CC0 | Inline budgets depend on the traced root and call order. Forced-inline replay cannot establish an ordinary build match in `matching/fast_verify.py`. | Rejected Anti-Pattern |
| 2. [homm2-decomp/docs/compiler-re-allocation-order.md](https://github.com/sushi-shi/homm2-decomp/blob/7b2d92806c9dd7b061d0ca481ff7629fbb07829e/docs/compiler-re-allocation-order.md) · VC6 SP5, CC0 | Deferred emission depends on queue and source ownership. `formats/object_unit.py` follows recorded associations without a universal COMDAT ordering rewrite. | Rejected Anti-Pattern |
| 3. [homm2-decomp/docs/linked-data-section-walls.md](https://github.com/sushi-shi/homm2-decomp/blob/7b2d92806c9dd7b061d0ca481ff7629fbb07829e/docs/linked-data-section-walls.md) · VC6, CC0 | Correct referents can coexist with different linked bytes. Rank 6 checks independent vtable extents and slot targets in `matching/linked_target.py` and `symbols/win32_vtable.py`. Raw-image normalization remains excluded. | Landed @ `c6e77e3` |
| 4. [scarface_decomp/docs/COMPILER_NOTES.md](https://github.com/scarface-decomp/scarface_decomp/blob/0e21e50fba64a2485c21ca0906e5ec5563ac45ed/docs/COMPILER_NOTES.md) · VC7.1, GPL-3.0 | Equal callers can have different cleanup paths or share a folded stub. Rank 6 follows the handler, state predecessors and cleanup relocations in `formats/object_unit.py`, `matching/reloc_compare.py` and `modes/mode_b/object.py`. `symbols/readers/rtti.py` supplies the hierarchy for secondary-table ownership. Callee visibility can explain scratch-register preservation, so it cannot establish `/GL`. | Landed @ `c6e77e3` |

---

### 1.8 [freeqaz/rb3-xenon](https://github.com/freeqaz/rb3-xenon/tree/2545980) (Xbox 360, MSVC 16.00.10224)

Upstream revision `2545980` is CC0. The `CLEANROOM.md` marker exists only in the local `rb3-xenon` checkout. This entry records methodology only. Keep upstream code, names and types out of the pipeline, fixtures and hints.

| Finding | Pipeline decision | Status |
| --- | --- | --- |
| 1. MSVC `16.00.10224` produced ordinary machine code with `/O1 /Oi /GR /EHsc`. Identical COMDAT folding (ICF) can occur in this non-LTCG build. | `compilers/x360/probe.py` classifies builds from compiler product records. Folded addresses alone cannot establish `/GL`. | Rejected Anti-Pattern |
| 2. A readable Rich record can still contain a damaged build or count. | `compilers/msvc/rich.py` verifies the DOS stub and rotated tool records against the stored key. `compilers/x360/probe.py` reads the embedded PE for plain and basic XEX files. | Landed @ `2dbc072` |
| 3. Relocation fields can carry nonzero addends. | `formats/coff_ppc.py` decodes the addends and `matching/x360/verify.py` checks the referents. Reject objdiff-style relocation relaxation and assumptions of zero addends. | Rejected Anti-Pattern |
| 4. Exception funclets can differ even when the main body agrees. | `matching/x360/unit.py` retains declared extents and `matching/x360/verify.py` compares the complete words and unwind records. Masked EH funclets earn no match credit. | Rejected Anti-Pattern |

---

### 1.9 GameCube and Wii PowerPC (Rank 8)

The revisions below identify the build metadata reviewed for this entry. Compiler versions are examples from the build configurations, which can select different CodeWarrior versions by unit. The seven marked checkouts have local `CLEANROOM.md` files outside the pinned revisions. All eight serve as methodology references only. Keep their source, symbol names and types out of the pipeline, synthetic tests and hints.

| Pinned upstream revision | Platform and compiler | License at revision | Local marker |
| --- | --- | --- | --- |
| [doldecomp/melee](https://github.com/doldecomp/melee/tree/cf1955f4cc84b60289d83509cea5031749318946) | GameCube MWCC GC/1.2.5 | No top-level license found | Yes |
| [zeldaret/tp](https://github.com/zeldaret/tp/tree/36575911f47b9f837de679def00659ee2a03f6f2) | GameCube and Wii MWCC GC/3.0a5, Wii/1.0 | CC0-1.0 | Yes |
| [projectPiki/pikmin](https://github.com/projectPiki/pikmin/tree/9a2163626a269ae7c699fc195cf91a5ca791044d) | GameCube MWCC GC/1.1p1, GC/1.2.5 | CC0-1.0 | Yes |
| [projectPiki/pikmin2](https://github.com/projectPiki/pikmin2/tree/33278d4d1bae66b2acad12e02b9dfb9e84350285) | GameCube MWCC GC/1.2.5n, GC/2.6 | CC0-1.0 | Yes |
| [ACreTeam/ac-decomp](https://github.com/ACreTeam/ac-decomp/tree/986dce2514c2d4a2ba5fefb75360fa3e4f3a04c0) | GameCube MWCC GC/1.3.2, GC/2.6 | CC0-1.0 | Yes |
| [Cenzo239/radiant-dawn-decomp](https://github.com/Cenzo239/radiant-dawn-decomp/tree/bff30ad7d254ca1e8fa1f77be2f58916e6ae4207) | Wii MWCC GC/3.0a5.2 | CC0-1.0 | Yes |
| [doldecomp/dolsdk2004](https://github.com/doldecomp/dolsdk2004/tree/2328b4164b1a98422a2255d83ce9a5a7548990cc) | GameCube MWCC SDK archives | No top-level license found | No |
| [zeroz41/pso-decomp](https://github.com/zeroz41/pso-decomp/tree/5a79d15c4b39dc4cc72658fcbd9f6d1de883f984) | GameCube MWCC GC/1.2.5, GC/2.7 | MIT | Yes |

| Verification finding from synthetic fixtures | Pipeline decision | Status |
| --- | --- | --- |
| 1. The same offset can describe a branch, a split address or a pointer. | `arch/ppc.py` and `matching/linked_target.py` check instruction form and refuse duplicate REL writes before resolving references. | Landed @ `14b0aea` |
| 2. Scheduling can interleave address loads. Startup instructions and linker anchors can disagree. | `matching/linked_addrs.py` pairs halves by register and symbol and requires a unique consistent base per small-data bank. | Landed @ `14b0aea` |
| 3. REL import records, field widths and lifecycle offsets have separate bounds. DOL BSS can surround initialized data. | `formats/nintendo.py` validates the extents. `formats/base.py` checks actual field widths and refuses reads across initialized and zero-filled ranges. | Landed @ `14b0aea` |
| 4. SDA21 rewrites the base register and displacement. | `symbols/sdk_signature.py` keeps mask `0xFFE00000` for discovery. `matching/fast_verify.py` and `matching/linked_target.py` still check the register and bank. `tests/test_gc_rank8.py` exercises all four rows. | Landed @ `14b0aea` |

---

### 1.10 PlayStation (Rank 9)

All six checkouts are methodology references only. The marker column records local `CLEANROOM.md` presence separately from the pinned commits. Keep source, names and types out of the pipeline, tests, prompts and hints even where no marker is present. The verification cases below use synthetic bytes.

| Pinned upstream revision | Platform and toolchain | License at revision | Local marker | Method |
| --- | --- | --- | --- | --- |
| [celophi/lom-decomp](https://github.com/celophi/lom-decomp/tree/5db075bb490639163c55f023ebf69ae2f68c56c9) | PS1 R3000A, multiple compiler profiles | MIT | Yes | Separate compiler selection by unit from whole-image equality. |
| [celophi/so3-decomp](https://github.com/celophi/so3-decomp/tree/9bab1bcc8bcc73ad01600cca320df6d902b0a993) | PS2 EE CodeWarrior 3.0 b38 | MIT | Yes | Check object relocations and the final linked layout independently. A rebuild that is byte-exact proves only the layout while sources include original assembly: at this commit 888 `INCLUDE_ASM` in 27 of 1,265 source files, and the README calls the compiler provisional. |
| [OpenThievius/sly1-decomp](https://github.com/OpenThievius/sly1-decomp/tree/ba65811f65e5bbf8e70cec5fbec7ec554d6fc459) | PS2 R5900 SN Systems GCC 2.95.3 | CC0-1.0 | No | Preserve delay slots when slicing split objects. |
| [jeff-strutb/ridgeracerpsp](https://github.com/jeff-strutb/ridgeracerpsp/tree/74f73b9ca86b5a5ab4de75a9e0faaf4daaa37615) | PSP Allegrex SCE GCC 3.3.3 | No top-level license found | No | Keep M1 byte equality separate from M2 symbolic proof. |
| [amritadyne/White-Knight-Chronicles-2-JP-Byte-Match](https://github.com/amritadyne/White-Knight-Chronicles-2-JP-Byte-Match/tree/b76977aa6e7953e3fe7bc5e788300782d09d2070) | PS3 Cell PPU Sony GCC 4.1.1 | MIT | Yes | Preserve PPC64 branch form and TOC field placement. |
| [nathanialf/tlg](https://github.com/nathanialf/tlg/tree/6bfe4cf53fa9642b9b361f95659617aea95684f0) | PS4 Orbis x86-64 Clang 3.3/3.7.1 | MIT | Yes | Distinguish relative displacements from absolute operands. |

| Synthetic verification finding | Pipeline decision | Status |
| --- | --- | --- |
| 1. A mask can hide a contradictory instruction or field offset. | `arch/ppc.py`, `arch/x86.py`, `matching/fast_verify.py`, `matching/linked_target.py` and `matching/reloc_compare.py` check operands and exact write locations. | Landed (`f148eee`) |
| 2. An isolated high half or a guessed GP cannot prove a MIPS address. | `arch/mips.py` and `formats/elf_addends.py` check pairing, signed carry and explicit GP evidence. `formats/psx_exe.py` bounds the load image and exposes initial GP. | Landed (`f148eee`) |
| 3. An ELF section address can be nonzero in a relocatable object. | `formats/elf.py` preserves section-relative offsets for ET_REL. | Landed (`f148eee`) |
| 4. Shared frame patterns and masked calls can obscure platform differences. | `compilers/fingerprint.py` limits GameCube heuristics to PPC32. `symbols/sdk_signature.py` and `symbols/sdk_callees.py` retain instruction bits and decode linked destinations. See `tests/test_ps_rank9.py`. | Landed (`f148eee`) |

**PlayStation 2 tool kit, read on 2026-12-26.** [JessiGodsibb/decomp-compat-kit](https://github.com/JessiGodsibb/decomp-compat-kit/tree/0f6be51b2f138e40934a5dda197b68f01c575bfa) (MIT). Only its two CodeWarrior documents were read. Do not run it, install its agents or its server, use its symbols of games, or follow its licence recipe. Its rules were tested on programs with symbol tables:

| Its rule for telling Metrowerks from Sony GCC, or for dating Metrowerks | Measured here | Used |
| --- | --- | --- |
| Metrowerks saves `$s` registers with `sq`, GCC with `sd` | Holds, with two exceptions seen | Yes, `symbols/ps2/compilers.py` |
| Metrowerks functions start on 16 bytes | Holds for every one; about half of GCC's start at 8 of 16 | Yes, a start at 8 of 16 is GCC's |
| Two `nop`s before `div.s` mark GCC | Does not hold: Metrowerks code has them too | No |
| `addi` before and `addiu` after a change in 2003 for the lowest case of a `switch` | The programs and the compilers that run without a licence agree with it; the month is only others' claim | Yes, as a sign only |
| `madda.s` and branch-likely only in later 3.0.1 builds | Not tested against those builds, which need a licence | No |

---

### 1.11 Sega and SuperH (Rank 10)

Local HEADs and license notices were checked on 2026-12-27. None of these seven checkouts had a root `CLEANROOM.md`. The review used documentation and metadata only. All fixtures are synthetic. No external code, names or types entered the pipeline.

| Local source at the audited commit | Platform and toolchain | License scope |
| --- | --- | --- |
| [reshaped/sonic-adventure](https://github.com/reshaped/sonic-adventure/tree/81db8bd9112d789a2758aee0f661edf8aea74f65) | Dreamcast SH-4, Hitachi SHC | MIT covers listed tooling, engine, tests and build files only, subject to file notices |
| [reshaped/sonic-adventure-2](https://github.com/reshaped/sonic-adventure-2/tree/b57ac30a9abad37e342f0eaa5d2b89b5cb2d83c0) | Dreamcast SH-4, Hitachi SHC | Same limited MIT scope as specified in its README |
| [reshaped/jet-set-radio](https://github.com/reshaped/jet-set-radio/tree/fed6789237bde7be45fdf471760ac552bcdef5f0) | Dreamcast SH-4, CodeWarrior and SHC | MIT only for the README list, with separate vendored notices |
| [gibletto/cvs2-naomi-dc](https://github.com/gibletto/cvs2-naomi-dc/tree/2e30196a6561019ea10f6d69dbec191f8d0be81b) | NAOMI and Dreamcast SH-4, SHC 5.1 | AGPL-3.0 with exclusions in `NOTICE.md` |
| [blythos/atolm](https://github.com/blythos/atolm/tree/3c79a0b67a37ae84bcc25d089399a066799728d0) | Saturn SH-2, SHC 5.0 R31 reference | No repository license found |
| [gibletto/sfIII-cps3-decomp](https://github.com/gibletto/sfIII-cps3-decomp/tree/f9b0553a44bd15bf82b71290f29e3aebf3e33edd) | CPS3 SH-2, SHC 5.0 | AGPL-3.0 with exclusions in `NOTICE.md` |
| [mooki000/toejam-earl-decomp](https://github.com/mooki000/toejam-earl-decomp/tree/57fc83fc54781af8e992bbc3b32afe788c1dbd01) | Genesis 68000 and Z80, MCC68K 3.3K | No repository license found. Outside the SuperH implementation |

| Rank 10 decision | Status |
| --- | --- |
| 1. `formats/elf.py` and `formats/sysrof.py` preserve section alignment. `arch/sh.py` and `matching/sh/pool.py` check effective offsets and complete literal reads in fast and whole-file verification. | Landed (`5b84be5`) |
| 2. `matching/fast_verify.py` and `matching/linked_target.py` validate instruction fields before masking. Linked SH REL32 values count from the relocation address. | Landed (`5b84be5`) |
| 3. `compilers/sh2/probe.py` excludes pool cells. `matching/sh/function.py` denies exact scores for unavailable reads. | Landed (`5b84be5`) |
| 4. `projects/sh2/cli.py` selects Dreamcast with `--arch sh4_le` or `--profile dreamcast`. `compilers/sh2/matrix.py` reports the fixed SHC flags and `projects/sh2/manifest.py` reuses them with `arch: sh4_le`. `tests/test_sega_rank10.py` covers all four decisions. | Landed (`5b84be5`) |

---

### 1.12 Nintendo handhelds, N64 and Switch (Rank 11)

Local Git HEADs and top-level license files were checked separately from local `CLEANROOM.md` markers. A dash means no top-level license file was found. Marked checkouts are test truth only. No code, names, types or build inputs from these repositories enter the adapters or fixtures.

| Pinned revision | Platform / compiler context | License file | Marker |
| --- | --- | --- | --- |
| [zeldaret/oot](https://github.com/zeldaret/oot/tree/9c488d1fc73b1706eeabaf6cda76798161ca1ede) | N64 MIPS BE / IDO | — | No |
| [zeldaret/mm](https://github.com/zeldaret/mm/tree/c632c7afa7c1501e44cff42e5f45f8ef14d40b69) | N64 MIPS BE / IDO | — | No |
| [sholdee/conker-decomp](https://github.com/sholdee/conker-decomp/tree/20a059bd66cd80f77c58eba743a79821d236afb4) | N64 MIPS BE / splat | MIT | No |
| [n64decomp/libreultra](https://github.com/n64decomp/libreultra/tree/1aca5c13ca041cef86f8dc194b727361dad9c09b) | N64 SDK / MIPS BE | — | No |
| [sparklinghammer/nfsu2-gba](https://github.com/sparklinghammer/nfsu2-gba/tree/6beed279ea0eef4263545bf789be2e314fd0c0ee) | GBA ARM7TDMI / agbcc family | MIT for specified tools and wiki material only | Yes |
| [zeldaret/tmc](https://github.com/zeldaret/tmc/tree/beaf1ade00984b666fd625ba0c76686eae75cc69) | GBA ARM7TDMI / agbcc | — | No |
| [kh-recoded-decomp/kh-recoded-decomp](https://github.com/kh-recoded-decomp/kh-recoded-decomp/tree/ed8b4cfc7a904399acb49f4d56d281c184366450) | DS ARM9/ARM7 | MIT, separate CC0 notice | No |
| [Megami-Decomps/smt4-decomp](https://github.com/Megami-Decomps/smt4-decomp/tree/87bfc2c8f2b0d5d1dc7bda325b7e7068cdf384be) | 3DS ARMv6K / ARMCC | — | Yes |
| [7akeem0/albw-decomp-ai](https://github.com/7akeem0/albw-decomp-ai/tree/c84a86aa8c2d94f3b4efa05efa9bb2640c13823d) | 3DS ARMv6K | MIT | No |
| [KevinBonnoron/xc2-decomp](https://github.com/KevinBonnoron/xc2-decomp/tree/fd164ef1f5c9559e9056053d9a5bdb36ab6df49a) | Switch AArch64 / Clang | CC0-1.0 | Yes |
| [sbergeron42/ssbu-decomp](https://github.com/sbergeron42/ssbu-decomp/tree/d55c91c94d18ee476bd7ffb596cedc3259c5e9f0) | Switch AArch64 | — | No |
| [zeldaret/botw](https://github.com/zeldaret/botw/tree/fa8169dd31c2d0878e64e7c32b6c865f71d56ac5) | Switch AArch64 | — | No |

| Synthetic finding | Adoption | Status |
| --- | --- | --- |
| 1. A Thumb function tag shifts a byte slice. A relocation can overlap a second write. | `formats/elf.py`, `formats/base.py` and `formats/object_unit.py` preserve mode, name type 299 and validate field extents. | Landed @ `eb7c2c8` |
| 2. Two splat paths can normalize to the same ID. | `projects/splat/adapter.py` assigns IDs once for discovery and source membership. | Landed @ `eb7c2c8` |
| 3. A mask can hide an incorrect branch, pool pointer, register or access width. | `arch/arm.py`, `arch/arm64.py`, `matching/field_proof.py`, `matching/linked_target.py` and `matching/fast_verify.py` check instruction form and linked destinations. | Landed @ `eb7c2c8` |
| 4. N64 fields reverse the byte order of the Rank 9 subset. | `arch/mips.py` shares register, GP and delay-slot proofs across byte orders. `tests/test_nintendo_rank11.py` exercises all four findings. | Landed @ `eb7c2c8` |
| 5. Container decoding and compiler selection are separate from instruction verification. | NSO/NRO decompression and the full compiler matrix remain outside Rank 11. | Deferred |

---

### 1.13 Other Core Corpus Benchmarks (`C:\Projects\Phangrade\External\`)
- **Saturn SH-1.** GNU `-m1` and Hitachi `-cpu=sh1` selection in `compilers/sh2/drivers.py` and `compilers/sh2/matrix.py` landed on `main` in `127f97e`.
- **`scarface_decomp`** (Win32 MSVC 7.1, 23,809/23,819 fns) & **`f4_decomp` / `f4_decomp_exe`** (Win64 MSVC 2012, 273,058/273,101 fns): Reference for large-scale MSVC function slicing, per-function isolation, and multi-version linker verification.
- **`C:\Tools\zword`** (`zword` 0.2.7, `9b04013`, Apache-2.0): Primary multi-arch static analysis, disassembly/lifter, and Mode C emulation backend (also exposed architecture-prefixed ABI parameter names `arm_r0`, `mips32_r4`, `ppc_r3` fixed in `t3/wave-failure-typed-starters` `049d7cf`).
- **`C:\Tools\dp-x86-interp`** (`dp-x86-interp` 1.0.0, MIT): Standalone i386/x87/MMX/SSE Mode C behavioral interpreter built from MIT `box64` interpreter sources + freshly written MIT runner/shims (`modes/mode_c/x86_box64.py`, landed @ `729f617`). No GPL files are included.

### 1.14 [majbal87/silent-hill-4-decomp](https://github.com/majbal87/silent-hill-4-decomp) (PC and Xbox, MSVC 7.0 `/O2 /GS`)

Upstream revision `bd004934da002d431fa5f91862e5a1f306625efe`, GPL-3.0. Methodology only. Exclude Konami material and PS2 prototype DWARF, including derived identifiers and types, from all hints and inputs. No code, names or types imported.

| ID | Observation | Pipeline disposition | Status |
| --- | --- | --- | --- |
| SH1 | Header declarations shift the low six bits of symbol numbers used by `C2.DLL` to resolve ties (H6). | Investigate authentic declaration order in `matching/doctor/tiebreak_solver.py`. Reject binary patches to `C2.DLL` and Mode A `// TIE` dummy declarations under `modes/mode_a/lint.py`. | Rejected Anti-Pattern |
| SH2 | In `C1.DLL`, implicit zero storage follows a 10-bit name hash in `.bss`. Explicit `= 0` definitions form a separate tail. | Preserve the distinction when examining data order against `core/tu/model.py` spans. | Deferred |
| SH3 | The unstable `/OPT:ICF` `qsort` can reorder ties on relocation count and size. Even a COMDAT later discarded by `/OPT:REF` can change which identical body survives. | `core/tu/icf_diag.py` checks redirected references and whole bodies. `modes/mode_a/linked.py` reports possible Mode B `link_order` provenance while retaining the SHA-1 failure. Linked bytes alone cannot establish which input was missing. | In Gate |
| SH4 | Stack-slot-neutral diffing helps separate slot assignment from instruction selection. | Use only for triage. `modes/mode_a/linked.py` requires exact objects and linked files. | Deferred |

---

### 1.15 [wootbeer/bulkslashdecomp](https://github.com/wootbeer/bulkslashdecomp/tree/e3a3f50c) (Sega Saturn SH-2, Cygnus GCC 2.7-96Q3 `-O -m2`)

At `e3a3f50c` (GPL-3.0), the audit used methodology only. No source, names or types were imported.
`tools/build.py` rebuilds retail binaries from generated `.s` disassembly. Separately, `tools/cmatch.py` checks
`match/*.c` one function at a time. A successful image rebuild therefore gives no measure of matched C coverage.

| ID | Observation | Pipeline disposition | Status |
| --- | --- | --- | --- |
| SB1 | A function can start two bytes into a four-byte-aligned section. | `arch/sh.py` permits that shift only without aligned PC references or four-byte relocations. `compilers/catalogue.py` keeps Katana GCC headers out of Saturn GCC. Reject `.S` edits inserting `.short 9` for `between=2`. | In Gate |
| SB2 | SH-COFF can place static constants and `LC*` strings inside `.text`. | Track object ownership in `formats/sh_coff.py` and `formats/sh_unit.py` and prove the full unit in `matching/sh/verify.py`. Reject slice-only `sh-elf-ld --defsym` matches and borrowing retail strings via `rfind`. | In Gate |
| SB3 | Local renaming after a match can change storage. | `modes/mode_a/cleanup.py` must check local identifier replacements and preserve non-code sections including `.bss`. Reject dummy unused stack arrays to force a frame size. | In Gate |

---

## 2. How to Maintain This Document
Whenever a new external repository, compiler study, or production incident exposes a concrete `DecompilePipeline` bug, compiler rule, or verification pattern:
1. Record the upstream URL, commit SHA, platform/compiler, license, and clean-room boundary.
2. Add a numbered row with the **exact `DecompilePipeline` file/module impacted** and its status (`Queued`, `In Gate`, `Landed @ <sha>`, `Deferred`, or `Rejected Anti-Pattern`).
3. Update the status column when the corresponding branch merges to `main`.
