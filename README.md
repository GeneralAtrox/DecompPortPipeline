# DecompilePipeline

Static, proof-gated matching and behavioral decompilation pipeline (`dp.py`). Target/retail binaries are treated as read-only static inputs and are never executed.

## Why Decompile Instead of Patching & Hooking?

Binary patches, DLL detours, and Gecko/Action Replay codes break across builds, cannot grow structs or functions cleanly, and carry no compiler checks against silent stack or register corruption. `DecompilePipeline` verifies the retail executable first—byte-exact (`Mode A` / `Mode B`) or behaviorally equivalent (`Mode C`)—so downstream changes are written as normal, type-checked C/C++ modules.

### Showcase: Skies of Arcadia Legends (GameCube MWCC PPC)

| Retail Equipment UI | Live Battle Party Slot | Native Add-on Toggle Menu |
| :---: | :---: | :---: |
| ![Playable Galcian comparing custom blades](docs/assets/compare.png) | ![Playable Ramirez in active battle party slot](docs/assets/ramirez.png) | ![Native Playable Humans menu](docs/assets/selector.png) |
| Playable Galcian comparing custom weapons (`At 742 -> 791`) inside the native menu. | Playable Ramirez in the active turn camera with custom portrait, weapon, and battle HUD. | 13 modular C add-ons compiled with `/W4 /WX` (`0` warnings across 77 units). |

- **Retail baseline stays intact:** With `--addons off`, zero guest hooks are active and the build matches **61/61** retail PNG frame hashes over 10,420 frames.
- **Pipeline foundation:** `0.48 ms` p50 DOL/REL verification, **151/151** Dolphin SDK alignment, **164/165** Dreamcast SH-4 ↔ GameCube PPC function alignment, **38/50** holdout byte-exact matches, and **6/6** 96-vector Mode C behavioral passes.

### Measured Impact: Without the Kit vs. With `DecompilePipeline`

| Project | Without the Kit | With `DecompilePipeline` |
|---|---|---|
| **Black & White 1**<br>`5 Win32 + 4 Mac PEF` | Patches and hooks break across `BW1W100`–`CI` (shifted VAs, MSVC 6.4/6.5/7.0 + ICC codegen, build-only statics). Manual PCH rebuilds and hand-checked Mac parity cost hours per PR. | **50/50** Windows SHA-1 hashes & **25/25** independent relinks from one C++ tree; **4/4** Mac PEF checks; **0** mid-wave PCH rebuilds; **0** wasted tokens on Mode B caps; **3.39 ms** p50 verify; **274/274** planted gate faults caught. |
| **Black & White 2**<br>`Stripped Win32 VC71` | No decomp repo or PDB: modding means raw VA detours into stripped x86 (e.g. `0x4FB970`) with unverified calling conventions and no way to prove a readable C++ rewrite behaves identically. | Typed starters compile **6/6** from scratch (**5/6** byte-exact at 6A). Non-exact `/Od` & `/O1` C++ rebuilds (`EndPhysics`, `Get2DRadius` with x87 `fmul`) pass Mode C **96/96** vectors & kill **100%** of seeded mutants. |
| **Skies of Arcadia**<br>`GC MWCC + DC SH-4` | Gecko codes & fixed-byte DOL patches cannot expand structs, retarget animations cleanly, or cross-reference Dreamcast SH-4 routines automatically. | **38/50** holdout matched (**0.48 ms** p50), **151/151** Dolphin SDK + **164/165** DC↔GC alignment, **6/6** Mode C passes—backing the clean C add-ons above with **61/61** retail frame parity when disabled. |

## Supported Platforms & Capabilities

### Architectures & Consoles

| Platform / Family | Architectures | Binary & Object Formats |
|---|---|---|
| **Windows (x86 / x64)** | `x86_32`, `x86_64` | PE32 / PE32+ (`.pdata`/`.xdata` unwind, `ADDR32NB`, PDB DBI), COFF `.obj` (COMDAT, `__real@`, RTTI, Win32 EH), `.lib` |
| **GameCube / Wii / Wii U** | `ppc_32_be` (Gekko/Broadway) | `.dol`, `.rel`, `.rpx` (zlib), big-endian ELF `.o` / `.a` |
| **Xbox / Xbox 360** | `x86_32`, `ppc_xenon_be` (VMX128) | `.xbe`, `.xex`, Xenon PE / `.pdata`, COFF `.obj` (incl. `/GL` LTCG metadata) |
| **PlayStation 1 / 2 / PSP / N64** | `mips_r3000`, `mips_r5900` (EE), `mips_allegrex`, `mips_32_be` | PSX-EXE, PS2 ELF & MWo3 overlays, ELF32 `.o` / `.a` |
| **Sega Saturn / Dreamcast** | `sh2`, `sh4` | SH-COFF, SYSROF, ELF, flat images & overlays |
| **Sega Mega Drive / Genesis** | `m68k` | Cartridge ROM, COFF/ELF objects |
| **GBA / NDS / 3DS / Switch** | `arm_32`, `thumb`, `aarch64` | ELF32 / ELF64, interworking veneers |
| **Classic Mac / macOS** | `ppc_32_be`, `x86_32`, `x86_64`, `aarch64` | PEF (traceback tables & pidata), thin & universal Mach-O |

### Compilers

| Family | Supported Toolchains | Location |
|---|---|---|
| **Microsoft Visual C++** | MSVC 6.0–6.5 SP5, 7.0, 7.1, modern MSVC x86/x64 & MinGW x64, `/GL` LTCG fingerprinting & reduced verification | `compilers/msvc/` (`msvc6.py`, `modern.py`, `rich.py`, `ltcg_reduced.py`), `matching/win32/`, `projects/msvc/` |
| **Xbox 360 Xenon MSVC** | Multi-build XDK probe, LTCG/ordinary verification, kit macros & stand-ins | `compilers/x360/`, `projects/x360/`, `matching/x360/` |
| **Metrowerks CodeWarrior** | MWCC EPPC (GC/Wii), MWCC PS2 EE (3.0 / 3.0.1 builds), Mac CodeWarrior | `compilers/mwcc.py`, `compilers/ps2/`, `projects/dtk/` |
| **Hitachi / Renesas SHC & GCC** | SH-2 / SH-4 Saturn & Dreamcast compiler matrix & probes | `compilers/sh2/`, `projects/sh2/`, `matching/sh/` |
| **Mega Drive / 68k** | C-to-cartridge verification & bounded 68k harness | `projects/m68k/`, `matching/m68k/` |

### Debug & Symbol Recovery

- **Debug formats:** MSF7 PDB, classic MSVC 6 PDB2 (`NB10`), DWARF 1–5 (with `llvm-dwarfdump`/Zword), STABS, MDEBUG, PsyQ `.sym`, PEF traceback tables, MSVC `.map`, `_RTC_framedesc`, RTTI (`symbols/readers/`).
- **Automated recovery:** SDK `.lib`/`.a` signature matching, cross-build & cross-ISA alignment (e.g., x86 Win32 ↔ PPC Mac PEF, SH-4 Dreamcast ↔ PPC GameCube), cold-start ABI/type recovery (`symbols/cold/`), and PS2 archive/function recovery (`symbols/ps2/`).

### Automatic Match Refinement & Cleanup

- **Zero-token code refinements:** Automatically resolves common compiler layout, floating-point grouping, and control-flow mismatches without spending model calls.
- **Clearer mismatch feedback:** Separates stack-slot and register-layout shifts from real logic differences when diagnosing remaining diffs.
- **Post-match readability cleanup:** Replaces placeholder local variable names (`v1`, `a1`, `local_*`, etc.) with readable names and only keeps changes that verify byte-for-byte identical across code and data sections in every target build.

### Verification Modes

| Mode | Guarantee | Scope |
|---|---|---|
| **Mode A** (`modes/mode_a/linked.py`) | Whole-image linked exactness (SHA-1 match, 0 placeholders, lint clean) | Full build / relinked units |
| **Mode B** (`modes/mode_b/object.py`) | Object-exact slice + relocation proof with recorded blocker provenance | Functions blocked by compiler/link-order gaps |
| **Mode C** (`modes/mode_c/`) | 96-vector behavioral equivalence (dev + hidden, zero + junk fills, coverage & mutant kills) | PPC32, x86-64/AArch64 (Zword), x86-32 (incl. x87/SSE) & MIPS32/R5900 (incl. `sq`/`lq` & COP1 FP) |

Verdicts for Mode A, Mode B, and Mode C are tracked strictly separately.

## Quick Start & CLI (`dp.py`)

```bash
# Machine & repository health
python dp.py doctor
python dp.py sizes

# Workspace onboarding, preparation, matching wave & audit
python dp.py onboard --project <workspace>/project.json --until headers
python dp.py map-functions --project <workspace>/project.json
python dp.py prepare --project <workspace>/project.json --wave wave-001
python dp.py wave --project <workspace>/project.json --wave wave-001
python dp.py stitch --workspace <workspace> --proven-tu <tu.json> --project <workspace>/project.json
python dp.py campaign --workspace <workspace> --proven-tu <tu.json> --project <workspace>/project.json
python dp.py audit --project <workspace>/project.json
python dp.py serve --project <workspace>/project.json

# Direct function verification & behavioral Mode C
python dp.py verify --project <workspace>/project.json --compiled <obj> --symbol <sym>
python dp.py permute --fixtures
python dp.py mode-c --job <job.json>

# Platform-specific verifiers & probes
python dp.py x360-probe ...       # Xbox 360 compiler probe
python dp.py x360-verify ...      # Xbox 360 function verifier
python dp.py ps2-functions ...    # PS2 ELF/overlay function inventory
python dp.py ps2-verify ...       # PS2 function verifier
python dp.py sh2-probe ...        # SuperH compiler probe
python dp.py sh2-verify ...       # SuperH verifier
python dp.py m68k-verify ...      # Mega Drive 68k verifier

# Fault-injection proof gates (--plant)
python dp.py verify --plant
python dp.py map-functions --plant
python dp.py mode-c --plant
python dp.py stitch --plant
python dp.py campaign --plant
python dp.py wave --plant
python dp.py audit --plant
```

## Repository Layout

```text
DecompilePipeline/
├── dp.py                  # Main CLI entry point
├── config.json            # Pipeline settings & 400-line per-file cap
├── README.md              # This overview & support matrix
├── AGENTS.md              # Agent workspace rules & reference corpus index
├── docs/                  # Architecture, phase gates, external references, wave reports & showcase assets
├── games/                 # Game-specific integrations (isolated from generic pipeline)
│   ├── bw1/               #   Black & White (5 Win32 builds + 4 Mac PEF builds)
│   └── skies/             #   Skies of Arcadia (GameCube MWCC + Dreamcast alignment)
├── projects/              # Generic build-system & platform adapters
│   ├── dtk/               #   decomp-toolkit / MWCC generic adapter
│   ├── m68k/              #   Mega Drive / 68k CLI & manifest
│   ├── msvc/              #   Generic Win32 MSVC adapter, witness & bounds proofs
│   ├── ps2/               #   PlayStation 2 CLI
│   ├── sh2/               #   SuperH SH-2 CLI, lint & manifests
│   ├── splat/             #   splat (N64/PS1/PS2) generic adapter
│   └── x360/              #   Xbox 360 CLI, lint & kit preprocessing
├── compilers/             # Compiler registry, fingerprinting & toolchain driver packs
│   ├── msvc/              #   MSVC 6/modern, Rich/@comp.id & /GL LTCG reduced verification
│   ├── ps2/               #   PS2 CodeWarrior drivers
│   ├── sh2/               #   SuperH compiler matrix & probes
│   └── x360/              #   Xbox 360 Xenon compiler matrix & probes
├── arch/                  # ISA adapters (x86, PPC/VMX128, MIPS/R5900, SH, m68k, ARM/ARM64)
├── formats/               # Binary/object loaders (PE/COFF, ELF, DOL/REL/RPX, XBE/XEX, PS2, PEF, Mach-O, SH, MD)
├── matching/              # Fast verifier, dossier, multi-ver runner, jump tables & subpackages
│   ├── doctor/            #   Subtier 6D: Diff Doctor, rewrites, batched permuter & solvers
│   ├── m68k/              #   68k verifier & bounded emulator
│   ├── ppc/               #   PowerPC flow, frame, stand-in & Nintendo plant checks
│   ├── ps2/               #   PS2 overlay & relocation verifier
│   ├── sh/                #   SuperH verifier & pool checks
│   ├── starter/           #   Starter draft generation, signatures & ABI/shape checks
│   ├── win32/             #   Win32 unwind, templates, thunks & LTCG caveat/signature checks
│   └── x360/              #   Xbox 360 verifier, LTCG & unwind checks
├── modes/                 # Verification mode gates & behavioral oracles
│   ├── mode_a/            #   Mode A whole-image linked gate, lint & cleanup
│   ├── mode_b/            #   Mode B object-exact gate, evidence & records
│   └── mode_c/            #   Mode C 96-vector behavioral oracles (PPC, x86, MIPS/R5900, Zword)
├── symbols/               # Symbol graph, SDK matcher, cross-build/cross-game alignment
│   ├── cold/              #   Cold-start ABI/type recovery engine
│   ├── ps2/               #   PS2 archive & function inventory recovery
│   └── readers/           #   Debug & map readers (PDB/MSF, DWARF 1–5, STABS/MDEBUG, PsyQ, RTTI, PEF)
├── core/                  # Core primitives (config, schema, stamp, lock, audit, broker, serve)
│   ├── campaign/          #   Closed-loop multi-wave campaign driver & whole-TU repair loop
│   ├── cxx/               #   C++ phases, declarators, overloads, mangled & written types
│   ├── headers/           #   Header snapshots, lean projection, canary, promotion & type records
│   ├── onboard/           #   Onboarding, preparation, indexed inputs & function mapping
│   ├── tu/                #   Proven-TU loaders (PDB DBI, map, dtk, SH), preamble splitter & whole-TU stitch/verify
│   ├── wave/              #   Orchestrator, wave runner/calibration, attempts, ledger, idiom index & trajectory hooks
│   └── worker/            #   Sandbox execution/guards, local/CLI workers, batched patch mode & trajectory logging
├── capture/               # Runtime snapshot capture & comparison tooling
├── ui/                    # Local wave/status monitor server
└── tests/                 # Pytest & --plant fault-injection regression suites (flat for discovery)
```

## Proven Game Integrations & Pilots

- **Black & White (`games/bw1/`)** — Proving Ground A: 5 Win32 versions (`BW1W100`–`CI`) + 4 Mac PEF builds (`BW1M110`–`CI119`), multi-library compiler/PCH resolution, `dtk` split & relink gates, and Mac cross-check (`dp.py bw1-split`, `dp.py bw1-lint`).
- **Skies of Arcadia (`games/skies/`)** — Proving Ground B: GameCube MWCC PPC `.dol`/`.rel` verification, Dreamcast SH-4 ↔ GameCube PPC alignment, and Mode C behavioral verification.
- **External indexed & whole-TU pilots** — PlayStation 2 *S.L.A.I.* (MWCC PS2 EE + packed MWo3 overlays), Win32 *Black & White 2* (VC71), Win64 PE32+ PDB (*vkQuake*), Dreamcast SH-4 (*Crazy Taxi*), and Xbox 360 `/LTCG` (*FullAuto*, *TooHuman*, *Viva Piñata*).

## Further Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — System specification, module contracts, JSON schemas, and execution stages.
- [docs/PHASE_GATES.md](docs/PHASE_GATES.md) — Phase 0–5 acceptance gates, `--plant` criteria, and latency SLAs.
- [docs/EXTERNAL_REFERENCES.md](docs/EXTERNAL_REFERENCES.md) — Audited external corpus findings and adoption ledger.
- [docs/PIPELINE_WAVES.md](docs/PIPELINE_WAVES.md) — Indexed wave pilot results for S.L.A.I. and Black & White 2.
- [docs/X360_LTCG_QUALIFICATION.md](docs/X360_LTCG_QUALIFICATION.md) — Xbox 360 `/LTCG` qualification across FullAuto, TooHuman, and Viva Piñata.
- [docs/WIN64_PDB_TU_PILOT.md](docs/WIN64_PDB_TU_PILOT.md) — Real Win64 PE32+ PDB DBI + whole-TU verification pilot (`vkQuake`).
- [docs/DC_SH4_TU_PILOT.md](docs/DC_SH4_TU_PILOT.md) — Real Dreamcast SH-4 wave + whole-TU stitch bring-up (`Crazy Taxi`).
- [docs/LIVE_CAMPAIGN_TU_PILOT.md](docs/LIVE_CAMPAIGN_TU_PILOT.md) — Hands-off `dp.py campaign` + trajectory-harvesting TU pilot results.
- [docs/BURN_IN_6C_REPORT.md](docs/BURN_IN_6C_REPORT.md) — Local 6C + Mode C multi-wave burn-in report.
- [docs/OPENBLACK2_CALIBRATION_PILOT_50.md](docs/OPENBLACK2_CALIBRATION_PILOT_50.md) — 50-function VC 7.1 calibration pilot metrics and gate analysis.
