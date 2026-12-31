# AGENTS.md — DecompilePipeline Workspace Rules, Reference Data & External Corpus

Authoritative documents for agents working in `D:\DecompilePipeline`:
- **[README.md](README.md)** — User-facing support matrix, CLI quick start, and repository layout.
- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — Full `DecompilePipeline` system specification, `<= 400`-line module tree, JSON schemas, 8-stage execution contracts, and distributed machine topology.
- **[docs/PHASE_GATES.md](docs/PHASE_GATES.md)** — Mandatory Phase 0 → Phase 5 implementation roadmap, `--plant` fault-injection proof gates, timing SLAs, and Reviewer checkpoint format.
- **[docs/EXTERNAL_REFERENCES.md](docs/EXTERNAL_REFERENCES.md)** — Audited external decompilation repos, extracted compiler/format findings (e.g., `halo2-decompiled` `/GL` Rich IDs, `nfsu2-gba` object-level `.data`/`.bss` refusal), rejected anti-patterns, and adoption status.
- **Sister Pipeline Reference:** `C:\Projects\Phangrade\Tools\PortPipeline\AGENTS.md` (operational & proof-gate heritage).

Notes below catalogue the existing decompilation repositories, symbol libraries, maps, Ghidra analyses, and SDK references available for `DecompilePipeline` research and testing.

## Safety & Clean-Room Rules

- **Clean-room truth clones:** Repos in `C:\Projects\Phangrade\External` that contain a `CLEANROOM.md` (`ac-decomp`, `halo2-decompiled`, `lom-decomp`, `melee`, `nfsu2-gba`, `pikmin`, `pikmin2`, `pso-decomp`, `radiant-dawn-decomp`, `rb3-xenon`, `smt4-decomp`, `so3-decomp`, `tlg`, `tp`, `White-Knight-Chronicles-2-JP-Byte-Match`, `xc2-decomp`) are **test truth only**. Do not copy their C, names, or types into DecompPipeline, and never pass them as hints to agents or translators.
- **Dreamcast methodology only.** `consolesplayingconsoles/dc-decomp-kickoff` at `0460f009` has a `CLEANROOM.md` and attribution and noncommercial terms. Never import its code, names or types, including as hints. The installed Katana R9 has SHC 5.1 Release 04 despite the upstream Release 08 label. R10.1 has Release 11. We adopted SH-4 pool exclusion and an opt-in little-endian SHC profile. Relaxed SDK pool comparisons, mixed ASM+C and behavioral agreement cannot establish exact matches.
- **Shipped binaries / PDB libraries:** Treat all `.exe`/`.dll`/binary artifacts in `Laptop2`'s PDB library and `C:\Projects\Phangrade` as **read-only static-analysis data — never execute them**.
- **Custom local branches:** Do not blindly pull/overwrite `dp-fixes` branches on `dcrecomp`, `xboxrecomp`, or `XenonRecomp`.
- **Shared-header TU-local constants & `#include` order:** Any TU-local `static`/`const` object or `.CRT$XCU` dynamic initializer that recurs across multiple TUs is evidence of a shared header and original `#include` order. Never copy-paste or rename shared-header constants into `.cpp` files, never remove a shared-constants `#include` to replace it with local statics, never place `#include` directives mid-file after definitions, never manipulate `.bss` name-hash order, and never invent unbacked `*Inline.h` / `*Helpers.h` / `*Utils.h` / duplicate `*Constants.h` headers. Enforced across worker prompts (`core/worker/local.py`), `core/tu/shared_constants.py` + `core/tu/data_synth.py`, `core/wave/lint_gate.py`, `modes/mode_a/lint_shared_consts.py`, `modes/mode_a/lint_integration.py`, `modes/mode_a/lint.py`, and `games/bw1/lint.py`.
- **Mandatory Post-Match Integration & Inline-Factorization Stage:** Before opening a PR after matching a TU in isolation, run a cross-TU integration & factorization pass: (1) move inline utilities directly into the owning class's existing header (re-verifying PCH + all target versions) instead of inventing new `*Inline.h`/`*Helpers.h`/`*Utils.h`/`*Constants.h` files; (2) hard-gate any brand-new `.h` file unless backed by a binary `__FILE__` string, real debug/RTTI/PEF class name, or explicit human approval; (3) fold repeated inline/static helper bodies and TU-local constants across neighboring TUs into shared headers (`modes/mode_a/lint_integration.py`, `modes/mode_a/lint.py`, `games/bw1/lint.py`).

---

## 1. Internal Phangrade Maps, Symbols, PDBs & Analyses (`C:\Projects\Phangrade`)

Machine layout map: `C:\Projects\Phangrade\LOCATIONS.md`. Over **2,281** map/symbol/truth files live outside `External\` (at depth <= 4):

- **Arcade**
  - `C:\Projects\Phangrade\Integrations\Arcade\GainGround`: **1,299** files (function packets, source admissions, split paths)
- **Dreamcast (SH-4)**
  - `C:\Projects\Phangrade\Integrations\DreamCast\`: `symbols.json`, `function_bodies.txt`, `ghidra_restore.txt`, `port.map`, and truth notes across:
    - `MarvelVsCapcom2` (712), `SegaRally2` (76), `Lodoss` (37), `Spawn In the Demon's Hand` (27), `ToyCommander` (19, incl. `rotor_truth.txt`), `play` (14), `Rune Jade` (12), `SonicAdventure` (10), `GigaWing` (10), `PowerStone2` (9), `Shenmue` (7), `Railroad Tycoon 2` (6), `NFL2K` (6), `Urban Chaos` (6), `HydroThunder` (5), `Vigilante8` (5), `SoulCalibur` (5)
- **GameCube (PPC)**
  - `C:\Projects\Phangrade\Integrations\GameCube\SkiesOfArcadia`: **130** files, including cross-console **`dc_to_gc_function_map.csv`**
  - `C:\Projects\Phangrade\Integrations\GameCube\Legend of Zelda The - The Wind Waker`: 4 files (incl. `stream_syms.txt`)
- **Xbox (Original, x86)**
  - `C:\Projects\Phangrade\Research\Xbox\Halo`: **24** `.map` files (`a10.map`, `a30.map`, `a50.map`, ...)
  - `C:\Projects\Phangrade\Research\Xbox\AliensVsPredatorExtinction`: 8 files (`xbsymbols.json`, `manual_functions.json`, `seeds_structural.json`)
  - `C:\Projects\Phangrade\Integrations\Xbox\PhantomCrash`: 6 files (`symbols.json`, split JSONs)
- **Xbox 360 (PPC)**
  - `C:\Projects\Phangrade\Integrations\Xbox360\`: `TooHuman` (8, incl. `xbox_run.map`), `FullAuto` (6, incl. `vtables.json`), `VivaPinata` (4)
  - `C:\Projects\Phangrade\Research\Xbox360\XDK-samples`
- **N64 (MIPS)**
  - `C:\Projects\Phangrade\Integrations\N64\Wave2`: 6 files (incl. `san.pdb`)
- **PS2 (MIPS EE / DWARF)**
  - `C:\Projects\Phangrade\Integrations\PS2\PDBs`: **8** symbol/DWARF directories (seven have a symbol table; `SLPM-65900` has only DWARF 1, which does not describe its libraries):
    - `Kunoichi (Japan) [SLPM-65447]`
    - `Nightshade (USA) [SLUS-20810]`
    - `Sakura Taisen 3 - Paris wa Moeteiru ka (Japan) [SLPM-65900] (DWARF)`
    - `Sakura Taisen Monogatari - Mysterious Paris (Japan) [SLPM-65515]`
    - `Shinobi (Japan) [SLPM-65200]`
    - `Shinobi (USA) (Demo) (DWARF)`
    - `Shinobi (USA) (En,Ja) [SLUS-20459] [2002-09-15]`
    - `Shinobi (USA) [SLUS-20459] [2002-09-12]`
- **Ghidra analyses**
  - `C:\Projects\Phangrade\Tools\DecompGhidra\`: Saturn (`DF2_BTL`, `DF_DF`, `RoboPit_MAIN`, `SatBomb_KRNL`) and Dreamcast (`Spawn` + overlays `SpawnGEND`, `SpawnOvl`, `SpawnSST*`)
- **SDKs & scratch symbols**
  - `C:\Projects\Phangrade\Tools\Xbox\`: `2002-06 - 4627 - Dash files, SDK`, `XboxSDK 2005-03 - 5849.6, 5849.17 - RecoveryEXE, SDK`, `XDK-tools`, `xbox-re-tools`, `reference`
  - `C:\Projects\Phangrade\Tools\Xbox360\`: `XDK-tools`, `xma-decoder`, `reference`
  - `C:\Projects\Phangrade\Tools\DreamCast\`: `SegaSDK`, `SegaSDK_work`, `sh4-fsca-rom`, `reference`
  - `C:\Projects\Phangrade\.work\bgda-symbols\`: Baldur's Gate: Dark Alliance 1 & 2 extracted symbols (`NOTES.md`)

---

## 2. External Reference Corpus (`C:\Projects\Phangrade\External` — 90 directories)

- **GameCube / Wii (PPC):** `ac-decomp`, `melee`, `pikmin`, `pikmin2`, `tp`, `oot-gc`, `forecast`, `dolsdk2004`, `pso-decomp` *(WIP)*, `radiant-dawn-decomp` (Wii PPC CW GC/3.0a5.2, 100% byte-exact `main.dol`, CC0, `CLEANROOM.md`)
- **N64 (MIPS):** `oot`, `mm`, `conker-decomp`, `libreultra`
- **NES / SNES / GB / GBA / NDS / 3DS / Switch / PC Engine:**
  - `zelda1-disassembly` (NES 6502 ASM), `stuntracefx` (SNES 65816 + Super FX), `rondoofblood` (PC Engine / TurboGrafx-16 CD HuC6280, bit-exact), `pokered` (GB SM83 ASM), `tmc` (GBA ARM7TDMI), `nfsu2-gba` (GBA ARM7TDMI + IWRAM ARM, `agbcc`/`old_agbcc`/`agbcc_arm`, 100% SHA-256 rebuild, `CLEANROOM.md`)
  - `kh-recoded-decomp` (NDS ARM9/ARM7, EU 100%), `albw-decomp-ai` (3DS ARMv6K, 73.2% per-function — note caveats), `smt4-decomp` (3DS ARMv6K `armcc 4.1`, ~70% 1st-party fns / byte-identical `.code` relink, `CLEANROOM.md`)
  - `xc2-decomp` (Switch AArch64 Clang 3.9.1, 88.1% code / 98.0% fns per-fn, CC0, `CLEANROOM.md`), `ssbu-decomp` (Switch AArch64, ~25.3%), `botw` (Switch AArch64, ~20.8%)
- **PlayStation (PS1 / PS2 / PS3 / PS4 / PSP):**
  - `lom-decomp` (PS1 MIPS R3000 4-compiler routing, 100% byte-exact disc image, MIT, `CLEANROOM.md`), `lain` (PS1), `psx-bios-decomp` (25 PS1 BIOS images)
  - `so3-decomp` (PS2 EE CodeWarrior 3.0 b38 by its own provisional account, MIT, `CLEANROOM.md`; its modules rebuild byte for byte, but most of the code is still original assembly, so this is **not** 100% matched C), `sly1-decomp` (PS2), `sotn-decomp` (PS1/Saturn/PSP WIP)
  - `White-Knight-Chronicles-2-JP-Byte-Match` (PS3 Cell PPU Sony GCC 4.1.1, 21.7% code / 67.8% fns, MIT, `CLEANROOM.md`), `tlg` (PS4 x86-64 Orbis Clang LLVM 3.3/3.7.1, 82.5% fns / 34.6% text, `CLEANROOM.md`)
  - `ridgeracerpsp` (PSP Allegrex SCE GCC 3.3.3, **100% M1 byte-exact & 100% M2 symbolic** + `docs/HANDBOOK.md`), `LBP-PSP-Decomp` (PSP, 20.1%), `psp-decomp-tools`
- **Sega (Genesis / Saturn / Dreamcast / Arcade):** `toejam-earl-decomp` (Genesis 68k+Z80), `atolm` (Saturn SH-2), `sonic-adventure`, `sonic-adventure-2`, `jet-set-radio` (DC SH-4), `cvs2-naomi-dc` (NAOMI/DC SH-4), `sfIII-cps3-decomp` (CPS3 SH-2)
- **Xbox / Xbox 360 / Embedded:** `Jet2Decomp` (Original Xbox XBE, 100%), `halo2-decompiled` (Original Xbox XBE MSVC 7.1 `/GL` + `/GL-`, 100% byte-exact 11,326 game + 1,436 Havok fns, GPL-3.0, `CLEANROOM.md`), `rb3-xenon` (Xbox 360 Xenon PPC MSVC 16.00.10224, 57.9% bytes / 77.7% fns / 98.9% game fns, CC0, `CLEANROOM.md`), `pw` (H8/300H Pokéwalker firmware)
- **Windows / DOS / Linux / Mac / Mobile / WASM:**
  - `homm2-decomp` (Win32 MSVC, 100%), `Lemmings-For-Windows-95` (Win32 MSVC 2.2, 1 EXE + 7 DLLs, 100%), `scarface_decomp` (Win32 MSVC 7.1, 100%* PC `Scarface.exe` 1.00.2 — 23,809/23,819 fns)
  - `f4_decomp` (Win64 MSVC 2012 Update 5 + 2010/2008/2005, PC `Fallout4.exe` 1.10.163 — 273,058/273,101 fns matched, per-fn `f4m_<addr>` namespaces) & `f4_decomp_exe` (full/custom EXE linker & verifier tools for `f4_decomp`)
  - `homm1-decomp` (Win32 MSVC 6.0 SP5, `HEROES.EXE` + `EDITOR.EXE`, 100%), `homm3-decomp` (Win32 MSVC 6.0 SP3, 100% byte-exact `HEROES3.EXE` + map/campaign editors, 227k LOC), `gruntz-decomp` (Win32 MSVC, 1999 Monolith WAP32, WIP: 91.64% of functions exact)
  - `no-one-lives-forever` (official Monolith v1.003 Win32 MSVC 6 source), `nolfsrc` (NOLF recreation/modern port, built with the original 2000-era compilers)
  - `HoAE_Evolution_Legacy_Engine` & `HoAE_Evolution_Engine` (GSC Game World 2006 Win32 MSVC; the second is ported from VS2003 to VS2022)
  - `borland-reborn` (DOS Borland C++ 2.0), `poolrad-decomp` (DOS Turbo Pascal 6.0), `theme-hospital-decomp` (DOS Watcom C, 100%), `KKND-Decomp` (DOS Watcom C, WIP)
  - `harvest` (Linux amd64 ELF GCC 4.4.3, 65.34% + Mac debug map)
  - `mac_rom` (Classic 68k Mac ROM, bit-identical), `apple_68lc040_dyarec` (PowerPC Mac 680x0 emu ROM)
  - `gtasa-android-matching` (Android ARMv7 `.so`, 100%, unstripped DWARF)
  - `SpaceRangersHD_decomp` (Win32 Delphi / Object Pascal)
  - `UrnaDecomp` (WebAssembly, Emscripten C++ byte-for-byte)
- **Compilers / Tooling / Shaders / Metadata Recovery:**
  - `ido-matching-decomp` (SGI IDO compiler), `swiftdc` (Swift/Obj-C Mach-O), `GoReSym` (Go), `HLSL-Decompiler` (DXBC/DXIL/SPIR-V), `XenosRecomp` (Xenos shaders), `SPIRV-Cross` (SPIR-V)
  - Recompilers & local translators: `dcrecomp`, `DolRecomp`, `xboxrecomp`, `XenonRecomp`, `N64-Decomp-Kit`, `ppc-translate`, `sh2-translate`, `sh4-translate`, `xenon-translate`

---

## 3. Remote PDB & Symbol Library on `Laptop2` + Public Symbol Archives

Full index and cherry-pick table: `C:\Projects\Phangrade\External\LAPTOP2_PDBS.md`.

- **Location:** `Laptop2` (`a0971f9c-744c-43ef-8c87-1d131c4f18bd`) → `D:\Workspaces\samuel_DevTools\Dev-Tools\PDBs` (uncommitted Perforce pending CL `71558` holds the 2026-12-22 expansion — **never run `p4 submit` without owner approval**)
- **Size & Span:** ~6,860+ files / **~151.8 GiB** (`Games`: **242 indexed builds** across **147 engines** spanning **`1996-04-09` → `2026-10-19`**, **156 builds** with full type layouts, **13 symbol formats** incl. classic MSVC 6 `pdb2`; plus `Unreal` 41 pairs, `Godot` DWARF 5 LTO, `Unity`, and `tools`)
- **Covers every major platform, debug format & optimization tier:**
  - **Same-build multi-optimization & cross-OS pairs:** `Amped 3 [X360]` (all 4 configs: `Debug`, `Debug Optimized`, `Release`, `Armor` + `PDB+MAP`), `Skate. [X360]` (`Debug` + `Release`), `Ghost Recon Future Soldier [X360]` (`[2011-07-26]` `/Od`+`/RTC` + `Release` paired with `[2011-07-28]` `Release`+`Final`), `Nintendo EAD Standard Library (Pia)` across **3DS** (ARMCC `-O0` DWARF) + **Wii U** (Green Hills PPC SYMTAB) + **Switch** (Clang ARM64/MSVC x64 DWARF+LIB), `PlayFirst Playground SDK` across Win + Mac, plus `Unreal` 4.0.2–5.9.0 (VS2013->VS2026 Dev vs Shipping, 32- vs 64-bit).
  - **Classic Win32 MSVC 4/5/6 `pdb2` (`bw1-decomp` era), DOS & Lionhead/Bullfrog family:** `Thief 2 [2000-03-27]` (`/Od` + PDB2), `Dark Reign 2 [2000]`, `MechCommander 2 [2001]`, `Duke Nukem Forever [2001]`, `Star Trek Armada II [2002]`, `SimCopter [1996]`, DOS `C&C Red Alert` & `Redneck Rampage`, Mac `Black & White [2001-12-22]`, `Black & White 2`, `Fable TLC`, X360 `Fable Anniversary`, and PS1 `Syndicate Wars`.
  - **Confirmed `-O0` / `/Od` (+ `/RTC`) full-debug ground truth:** Windows (`Duck Dynasty`, `Microsoft Allegiance` Client+Server, `PvZ Debug`), Original Xbox (`Starcraft Ghost`, `Ghost Recon 2`, `From Russia With Love`, `The Godfather`), Xbox 360 (`Dead Space 2` 104k fns, `Monopoly Streets`, `GRFS`), GameCube (`Bratz: Rock Angelz` 15.5k fns), PS2 (`MTV Music Generator 2`, `Hard Hitter`, `RPG Tkool 5`, `Disney Sing It`), PS3 (`Death Jr` 10.5k fns), Linux (`Minecraft Bedrock Server v1.14.60.5` — **521,313 named fns**), and Android (`Scribblenauts Remix`).
  - **Full console, desktop, arcade & mobile matrix:** Original Xbox (`.xbe`/`.elf`+PDB/MAP), Xbox 360 (`.xex`/`.xdb`/`.pe`+LTCG), Xbox One, Xbox Series X (`Hi-Fi RUSH`), GameCube, Wii (`.elf`/`.sel`+DWARF+MAP), Wii U (`.rpx`+GHS SYMTAB), 3DS (DWARF+`.crr`/`.cro`+Unity 3DS), Switch (full DWARF+`.nro`+`.smap`), PS1 (PsyQ `.cpe`/`.sym`), PS2 (`DWARF` + `MDEBUG` + `STABS`), PSP (Allegrex DWARF), PS Vita (`.BINMAP`), PS3 (Cell PPU + explicit **Cell SPU** `NFS Carbon SPU`), PS4 (`CTR Nitro-Fueled` Debug DWARF+SYMTAB, `Shadow of the Tomb Raider` MAP+PY), PS5 (`A53.ELF` & `Hypervisor 10.6` DWARF), Dreamcast (`.abs`/DWARF/SYM/MAP), Arcade (Sega Lindbergh, Namco System 246/ES1/N2), macOS (1998 PPC `PEF`, `CodeWarrior Pro 7.0`, Universal `PPC+x86` Mach-O, `STABS`, DWARF), Linux (DWARF 2–5 + Breakpad `.sym`), Rust (`bevy`), IL2CPP (`unity_il2cpp`), .NET CLR (`0xc0ee`), Android, iOS (full DWARF + Mach-O), BlackBerry QNX, MeeGo, Bada, Palm, and SDK noise-filter libraries (`ubiservices`, `Granny2`, `Steamworks`, `EA Nimble`, `PlayFirst`, `Pia`).
- **Upstream Public Debug/Symbol Archives (for future on-demand pulls):**
  - Live index (**7,877 archives / 345.00 GiB**, actively updated): `https://debugging.games/` (JSON search API: `https://debugging.games/search?base=/&input=<query>`, direct files: `https://debugging.games/_files/<encoded_path>`)
  - Archive.org mirror (**5,812 `.7z` archives / 214.49 GiB**, `2023-12-02` snapshot): `https://archive.org/details/debugging-games` (`https://archive.org/metadata/debugging-games`)

---

## 4. Local Reverse-Engineering Engine & Benchmark Suite (`C:\Tools\zword`)

- **Source / Remote:** `https://github.com/sai2fast/zword.git` @ `9b04013` (**Zword 0.2.7**, Apache-2.0, Rust)
- **Prebuilt binaries:** `C:\Tools\zword\bin\zword-v0.2.7-x86_64-pc-windows-msvc` (active pipeline default; older `v0.2.2` and `v0.2.3` builds retained alongside)
- **Coverage:** ELF/PE/PE32+/16-bit NE/Mach-O/DOS EXE+COM/GBA ROM/Intel HEX+SREC+UF2/raw firmware; x86-16/32/64, AArch64 (`arm64e`), ARM32/Thumb, RISC-V, PowerPC, MIPS32/64, R5900, Cell PPU/SPU, SPARC, AVR, Xtensa, 68k; Apple IPSW/kernelcache/dyld shared cache/Obj-C/Swift; .NET CIL, Android DEX, Java class/JAR/JMOD, WebAssembly; PS1–5 discs/packages & Xbox XBE; Go runtime tables; MSVC/Itanium/Rust/Swift demangling.
- **Benchmarks (`C:\Tools\zword\benchmarks\`, 1,963 files):** Key reference notes covering areas not present as full retail decomps locally — e.g., `ps4-orbis-packages.md`, `ps5-native-preview.md`, `ps5-sweep-smoke.md`, `ps3-ppu-whole-export.md`, `playstation-cell-and-xa.md`, `cil-newtonsoft.md`, `dex-paging.md`, `jvm-methods.md`, `wasm-sql-js.md`, `matched-go-export.md`, `aarch64-whole-qualification.md`, `xbox-kernel-imports.md`, `corpus.md`, `function-corpus.md`, and `evidence-status.md`.
- **Docs (`C:\Tools\zword\docs\`, 29 files) & tests (310 files):** Includes `apple-platform.md`, `objc-swift-metadata.md`, `dyld-shared-cache.md`, `ne-16bit.md`, `m68k.md`, `pseudocode-semantics.md`.
- **Mode C x86/x87/MMX/SSE interpreter (`C:\Tools\dp-x86-interp`):** Standalone 100%-MIT native binary (`bin\dp-x86-interp.exe`, `box64` interpreter core + fresh MIT shims) used by `modes/mode_c/x86_box64.py` for behavioral verification of i386/x87/MMX/SSE functions without executing target binaries.

