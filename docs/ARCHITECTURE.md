# ARCHITECTURE.md — DecompilePipeline System Specification

> **Authoritative Architecture Contract for Implementation & Review**
> Companion documents: [AGENTS.md](AGENTS.md) (Corpus, Clean-Room & Binary Safety Rules), [PHASE_GATES.md](PHASE_GATES.md) (Phase 0–5 Reviewer Checkpoints & `--plant` Proof Requirements), and [EXTERNAL_REFERENCES.md](EXTERNAL_REFERENCES.md) (Audited External Decomps, Extracted Compiler/Format Findings & Adoption Ledger).

---

## 1. Mission & Performance Targets

`DecompilePipeline` (`dp.py`) is a standalone, zero-game-data, universal decompilation system modeled on the operational discipline of `C:\Projects\Phangrade\Tools\PortPipeline` and the multi-version byte-matching mechanics of `GeneralAtrox/DecompPortPipeline` and `scarface_decomp/portal`.

It must handle **any binary format, CPU architecture, and period compiler** while meeting the **`bw1-decomp` accuracy standard** at **near-static-recompilation velocity**:

1. **Whole-Project Onboarding in `2–8 Minutes` (`0` LLM tokens):**
   - Unpack multi-build/multi-patch executables, libraries, overlays, and alternate-platform builds.
   - Fingerprint per-TU compilers & flags up front (catching missing-compiler blockers before spending tokens).
   - Recover and unify function/type/global names across **5 deterministic symbol streams** (`PDB`/`pdb2`/`DWARF`/`STABS`/`MDEBUG`/`SYM`/`MAP`, `/RTC_framedesc` + RTTI + vtables + asserts, static SDK `.lib`/`.a` sweeps in `< 25 s`, cross-build/cross-OS alignment such as Win32 PE ↔ PowerPC Mac PEF or `-O0` debug builds, and `Laptop2`'s 242-build symbol library under blind-callee proof gates).
   - Freeze wave-immutable `.pch` + projected `~10 KB` lean headers with `static_assert` layout proofs.
2. **Per-Function Matching in `1–3 Minutes` (`< 50 ms` inner-loop slice verifier):**
   - Eliminate `10–40 min` whole-binary `dtk` re-splits from the inner loop via direct in-memory object slicing + recursive relocation graph verification (`matching/fast_verify.py`).
   - Eliminate `12–19 min/version` mid-wave PCH invalidations by routing struct/header discoveries into queued `HeaderChangeRequest` batch waves gated by a `~10 s` canary compile.
   - Solve deterministic compiler quirks (`c2.dll` 64-declaration symbol-numbering tie-breaks, x87 cumulative-IL operand order, register swaps, store barriers, MWCC `cror`/`fmadds`/const-pool slabs) in **`5–45 s` for `0` LLM tokens** via **Diff Doctor + Batch `compile_many` AST Permuter + Tie-Break Solver**.
3. **Graduated Completion Modes (`Mode A` / `Mode B` / `Mode C`):**
   - **Mode A (Default — `bw1-decomp` bar):** 100% linked multi-version byte-match (`build.sha1` across all target patches/builds), 0 placeholders (`fn_`/`sub_`/`field_0x`/`param_N`), shared-COMDAT & `.bss` parity, clean lint.
   - **Mode B (Object-Exact Holdout):** 100% per-function instruction bytes + verified symbolic relocation graph when a single TU is blocked strictly by whole-TU link order (`LHVersion` cl 7.0) or an unacquired minor compiler patch (`LHDLL` MSVC 6 RTM/SP3).
   - **Mode C (Behavioral & Structural Oracle):** `PortPipeline` 96-vector (`48 dev + 48 hidden`) Zword/Ghidra p-code equivalence + `>= 90%` block coverage + seeded mutant-kill gate + junk-RAM check for `-O3 -flto` or lost-compiler targets.

---

## 2. Hard Invariants (Enforced by CI & Reviewer Gates)

1. **Zero Game Data in `D:\DecompilePipeline`:** No game binaries, retail `.pdb`/`.map` dumps, or game-specific headers live in this repo. Each game is an external workspace directory containing `project.json` and `LOCATIONS.md`.
2. **`<= 400` Lines Per Source File (`python dp.py sizes`):** Every `.py` file in `D:\DecompilePipeline` must be `<= 400` lines. Split responsibilities cleanly rather than growing monoliths.
3. **Static-Only Binary Safety:** **Never execute** any target or reference `.exe`, `.dll`, `.xbe`, `.xex`, or `.elf` binary. Only vetted toolchain binaries configured in `config.local.json` (`cl.exe`, `mwcceppc.exe`, `lld-link.exe`, `dtk.exe`, `zword.exe`, `wibo`, `ghidra`) may be executed, always with literal `shell=False`. `core/worker/sandbox_exec.py` owns all production launches with zero AST lint exemptions.
4. **Strict Clean-Room Isolation:** Repositories with `CLEANROOM.md` (`ac-decomp`, `halo2-decompiled`, `lom-decomp`, `melee`, `nfsu2-gba`, `pikmin`, `pikmin2`, `pso-decomp`, `radiant-dawn-decomp`, `rb3-xenon`, `smt4-decomp`, `so3-decomp`, `tlg`, `tp`, `White-Knight-Chronicles-2-JP-Byte-Match`, `xc2-decomp`) are **forbidden** as symbol, type, header, prompt, or starter inputs. If ever used for post-hoc accuracy scoring, the scorer runs offline outside `dp.py` and writes nothing back.
5. **Short Private Workspaces (`C:\tmp\dp-<8hex>`):** Atomically reserve a new name per process and call. Only explicit shared cache users may request a stable locked name. Every sandbox launch sets `TMP`, `TEMP` and `TMPDIR` to a fresh 15-byte ASCII path (`C:\t\<10hex>` or `/tmp/<10hex>`), removed after tree shutdown. Never use `tempfile.gettempdir()` (`C:\Users\...\AppData\Local\Temp\...`) for compiler runs. Embedded source/temp path lengths alter MSVC 6 RTTI (`??_R0`..`??_R4`) COMDAT ordering and COFF debug records. A `--plant` run scopes its paths per checkout and process (`DP_TEMP_SCOPE`, `core/run_scope.py`) and gives compilers 180 s (`DP_COMPILER_TIMEOUT_S` raises usual timeouts for any command).
6. **Content-Addressed Stamps Only:** Cache keys (`core/stamp.py`, `core/wave/verdict_memo.py`) hash **content** (compiler binary SHA-256, SDK header tree hash, frozen lean-PCH hash, exact flags, source bytes, target slice bytes + relocations) — never file mtimes or install directory paths. `FAIL` verdicts are never cached across tool/rule updates: the memo holds none, and the sources that `state/attempts.jsonl` calls tried count only under the same headers, compilers, flags, targets, policy and verifier (§4.5).
7. **Planted-Fault Proof (`--plant`):** Every verifier, relocation comparator, SDK `.lib` matcher, cross-build aligner, and behavioral oracle must expose a `--plant` self-test mode that injects known wrong answers and proves `100%` rejection.

---

## 3. Repository & Module Layout (`<= 400` Lines Each)

```text
D:\DecompilePipeline\
├── AGENTS.md                     # Reference data & clean-room rules
├── ARCHITECTURE.md               # This specification
├── PHASE_GATES.md                # Phase 0-5 implementation & review gates
├── README.md                     # Operator quickstart
├── requirements.txt              # Checked by tests/test_sizes_and_reqs.py
├── config.json                   # Default model, token, attempt, worker & RAM-brake settings
├── config.local.json             # Git-ignored local paths (zword, ghidra, llvm, compilers, short_tmp)
├── machines.local.json           # Distributed hosts (local, Laptop2, MAGNUS)
├── dp.py                         # CLI entrypoint: onboard | map-functions | prepare | verify | permute | wave | audit | sizes | serve | sh2-probe | sh2-verify | m68k-verify | x360-probe | x360-verify | ps2-functions | ps2-verify | bw1-split | bw1-lint
│
├── core/
│   ├── codec.py                  # Strict JSON decoding (duplicate/unknown keys, BOM, exact types) into typed records
│   ├── cleanroom.py              # Clean-room guard: markers, repository names, folder contents, paths in compiler flags
│   ├── schema.py                 # Typed dataclasses & JSON validators for all workspace/state schemas
│   ├── config.py                 # Typed config.json settings (models, limits, short temp root)
│   ├── short_root.py             # Short compiler temp root rule (<= 32 chars, no AppData, no drive root)
│   ├── stamp.py                  # Scoped content hashes (compiler, SDK, PCH, Zword, Ghidra identity)
│   ├── run_scope.py              # What a `--plant` run has to itself: its temp folders, and compilers that may take 180 s
│   ├── run_scope_plants.py       # Temp folders that two checkouts or runs share, and compilers given up too early, to reject
│   ├── filelock.py               # Cross-process msvcrt/fcntl atomic RMW locks + 5s Windows Errno-13 backoff
│   ├── verdict_memo.py           # Content-addressed PASS memoization, with every build that shares a key
│   ├── remote_command.py         # The only commands and ssh hosts that a settings file may name
│   ├── header_sources.py         # Header files of a tree: finding, reading, clean-room guard
│   ├── header_parse.py           # Headers to declarations: conditionals, macros, scopes, enum values
│   ├── header_members.py         # The members of a class: fields, virtual functions, bases
│   ├── free_declarations.py      # The declarations of one function without a class, out of a header's text, within a limit
│   ├── header_index.py           # All declarations of a header tree by name; virtual functions with bases
│   ├── header_compile.py         # A build's compiler with, without and for its .pch
│   ├── header_snapshot.py        # Wave-immutable header tree & precompiled .pch snapshot builder
│   ├── snapshot_model.py         # The manifest of a snapshot
│   ├── header_escape.py          # Refuses include folders, mapped paths and `#include`s that lead out of a snapshot
│   ├── header_opened.py          # Asks MSVC (`/E`) which files it opens: all must be in the snapshot
│   ├── c_phases.py               # What a header may ask a compiler to read: trigraphs, joined lines, comments, macros, pragmas
│   ├── lean_select.py            # Per-unit transitive struct/enum/decl slicer (<= 20 KB output)
│   ├── lean_names.py             # Forward declarations, typedefs, constants & enums of a lean header
│   ├── lean_emit.py              # Classes of a lean header, from vtable slots only to every member
│   ├── lean_text.py              # Text of members and placeholder slots
│   ├── lean_system.py            # System names that headers use, and the headers they come from
│   ├── lean_proof.py             # Every field, bit field and virtual slot of a lean header against the full one
│   ├── type_records.py           # Fields, bit fields & access of classes, and the rows of arrays, from MSVC type records (`/Z7`)
│   ├── virtual_tables.py         # The exact order of a class's virtual functions, from the tables it compiles to
│   ├── type_facts.py             # Where two compiles differ about the same classes, and what neither could show
│   ├── header_edit.py            # One HeaderChangeRequest as a text edit, and the layout it may change
│   ├── header_declaration.py     # Which declarations a `decl_count_window` may add
│   ├── header_dependents.py      # Classes whose layout hangs on a changed one
│   ├── header_overriders.py      # Classes that may override a changed slot where no compile shows it
│   ├── header_macros.py          # Every definition of a macro, and code with them expanded, for `header_overriders`
│   ├── header_canary.py          # Tries requests on a copy, with every build's compiler and all dependents
│   ├── header_requests.py        # Out-of-band HeaderChangeRequest queue + <= 15s canary batch applier
│   ├── header_mock.py            # Stand-in compiler that lays out simple classes, for the plants
│   ├── header_mock_types.py      # Type records and virtual tables of the stand-in compiler
│   ├── header_plants.py          # Faults that the snapshot, the proof & the canary must reject
│   ├── recheck_plants.py         # Hidden includes, hidden overriders, declarations & enumerators to reject
│   ├── hidden_plants.py          # Includes and overriders hidden by blanks, zero bytes, pragmas & macros to reject
│   ├── layout_plants.py          # Layout faults for the stand-in and for a real compiler
│   ├── sandbox.py                # Read-only SHA-256-guarded worker sandbox (TAMPER detection, output caps)
│   ├── sandbox_guard.py          # The seal's manifest, path checks and what `work.cpp` may ask for
│   ├── sealed_text.py            # A file whose bytes and SHA-256 stay in the host, checked at every compile
│   ├── worker_policy.py          # What a source may hold: no assembler, no pragma that makes or moves code
│   ├── worker_expansion.py       # The same after the compiler's own preprocessor has run (`/E`), for all but hashed headers
│   ├── windows_names.py          # The one usual form of a file name that Windows takes in many
│   ├── source_definitions.py     # What an object holds that the source defines itself, or that no hashed header does
│   ├── unit_text.py              # The expanded text of a whole unit, with every literal and value kept
│   ├── unit_lines.py             # The line numbers that a unit from before has in the filled-in one
│   ├── unit_lock.py              # Whether all of a unit but its one function is what it was before
│   ├── definition_scan.py        # Every definition in an expanded text, with its full name and whose text it is
│   ├── declarators.py            # Which functions and variables the head of a declaration names, and which are parameters
│   ├── head_tokens.py            # The tokens of a C++ declaration's head, and which of them stand in brackets
│   ├── head_angles.py            # Which `<`, `>` and `>>` in such a head are brackets, and which compare or shift
│   ├── symbol_scopes.py          # The qualified name behind a decorated symbol of MSVC or CodeWarrior
│   ├── symbol_types.py           # The parameters and template arguments behind a decorated symbol
│   ├── written_types.py          # The signature of a function that an expanded text writes, its typedefs followed
│   ├── written_parts.py          # Each type and list of arguments in it, and what qualifies them
│   ├── written_places.py         # Where the qualifiers of an array stand, which CodeWarrior and a template's parameters move
│   ├── written_scopes.py         # What an expanded text declares, and in which namespace or class
│   ├── written_heads.py          # What the head of one declaration says: its names, and what a template takes
│   ├── written_names.py          # Which of those a name means, and what an instance of a template has
│   ├── written_numbers.py        # What the value of an enumerator or a template's argument comes to, where that is sure
│   ├── open_types.py             # Whether two types may be the same, and what a template's parameters stand for
│   ├── special_types.py          # Which specializations of a template may be meant, as CodeWarrior takes them, however many
│   ├── tied_types.py             # Whether one parameter of a template would have to be two types, in a specialization or in what is asked for
│   ├── overloads.py              # Which of several overloads in a text is that of a symbol, or none
│   ├── object_audit.py           # Refuses an object that defines more than its one function
│   ├── wave_project.py           # The functions of a wave and the orchestrator's hooks for them
│   ├── wave_headers.py           # Hashes or redirects every header folder that a wave's compiles read
│   ├── wave_check.py             # What a source scores in every build, alone or as a whole unit against its baseline; also behind the worker's `check.py`
│   ├── wave_stamp.py             # File identity and change times for cached wave content hashes
│   ├── wave_calibrate.py         # Pre-wave live controls from matches and same-scope attempts
│   ├── wave_calibrate_plants.py  # Live scorer disagreements, seed rejection and worker exhaustion
│   ├── wave_fixture.py           # A small linked game and a wave over it, for the plants
│   ├── wave_plants.py            # Hostile sources, broken seals and invented definitions to reject
│   ├── attempt_fixture.py        # Waves over one function with a table for a verifier, for the two below
│   ├── attempt_plants.py         # Best sources that were changed or come from tampering, noted ratios and old failures that must not be believed
│   ├── attempt_wave_plants.py    # The same over several waves: builds without an answer, near misses that lock the worker out, two policies, links, and headers read too often
│   ├── reason_plants.py          # Open functions whose reason is empty, wrong, too long or written over what an outcome says already, and errors in 6D that cost it, to reject
│   ├── escape_plants.py          # Sources that include themselves, and inline functions of their own, to reject
│   ├── definition_plants.py      # Definitions in unusual forms to reject, and headers' functions of the same name to accept
│   ├── live_header_plants.py     # Headers edited during or after a match, and compilers without an answer
│   ├── inline_plants.py          # Helpers that the compiler inlines away, in the source's own text, to reject
│   ├── inline_cases.py           # Those helpers, and which of them no other file can see, as the compilers' symbols say
│   ├── overload_plants.py        # Edits of one overload that pass for the filling in of another, to reject
│   ├── overload_cases.py         # Those overloads, as units for real compilers
│   ├── overload_hidden.py        # More of them, whose types have a name that hides another
│   ├── overload_heads.py         # More with a head whose `<` are hard to tell apart, and how such heads are read
│   ├── overload_picks.py         # Which function of a text each symbol means, told without a compiler
│   ├── overload_templates.py     # More of both kinds, where the function comes from a template or a parameter of one hides a name
│   ├── overload_special.py       # More of both kinds, with qualifiers of arrays, references and functions, and with specializations
│   ├── overload_bound.py         # More of both kinds, where the symbol tells what the parameters of a template stand for
│   ├── overload_loose.py         # More of both kinds, where CodeWarrior GC 2.6 takes more or other than C++ says
│   ├── overload_tied.py          # More of both kinds, where one parameter of a template stands at several places
│   ├── overload_member.py        # More of both kinds, with pointers to members and to member functions
│   ├── overload_array.py         # More of both kinds, with qualified arrays of pointers
│   ├── line_end_plants.py        # Text behind a lone carriage return, and `#line`s whose file a macro tells, to reject
│   ├── lock_plants.py            # Changes to a whole unit beside its one function that no object shows, to reject
│   ├── baseline_plants.py        # What is remembered of a unit from before: raced for, failed or mixed up, to reject
│   ├── control_plants.py         # Control bytes that hide a directive from the checks, to reject
│   ├── ledger_plants.py          # Lost or unproven matches, compiler gaps, dummy padding & wasted turns to reject
│   ├── broker.py                 # One door to Zword, warm Ghidra slots and the RAM brake
│   ├── broker_zword.py           # Zword 0.2.7 as a static parser: content-addressed store, bounded calls
│   ├── broker_ghidra.py          # Bounded pool of warm headless Ghidra slots that cannot leak or deadlock
│   ├── ghidra_server.py          # The Ghidra script that answers decompile requests
│   ├── sandbox_exec.py           # RamBrake, two Global\dp-heavy-link permits, private TEMP and ProcessTree
│   ├── exec_lint.py              # AST rules for shell, subprocess and temporary directory ownership
│   ├── exec_plants.py            # dp.py audit --plant --sandbox, four workers and 100 ms tree timeouts
│   ├── process_tree.py           # Ends a started program with all that it started
│   ├── ram_brake.py              # 85% host RAM admission brake and slot accounting
│   ├── onboard_align.py          # Stage 2: which programs of two builds are compared, shared by several processes
│   ├── process_share.py          # Long Python work in several processes, as many as the RAM brake leaves room for
│   ├── onboard_headers.py        # Stage 3: freeze header roots & PCHs into the next wave when they change
│   ├── prepare.py                # Stage 4 (`dp.py prepare`): clusters, starters and dossiers of a project
│   ├── runtime_evidence.py       # Version 1 build-bound observer JSON and per-RVA dossier summaries
│   ├── function_mapping.py       # Primary x86-32 PE mapping, prepare ordering and map-functions CLI
│   ├── prepare_inputs.py         # Each build's named functions, cut out of its program
│   ├── prepare_neighbors.py      # Matched functions of the same unit, and one of another, as examples for a dossier
│   ├── idiom_index.py            # `state/idiom_index.json`: matches of all units by types and callees, pinned to their headers
│   ├── idiom_plants.py           # Stale, tampered, permissive and clean-room examples that no dossier may show
│   ├── prepare_types.py          # Frozen (else live) headers and a class's lean header lines for a dossier
│   ├── input_plants.py           # Builds whose known functions neither `prepare` nor `onboard` may leave out without a word
│   ├── access_plants.py          # Constants and variables of a dump that marks all memory writable, judged as a wave judges them
│   ├── prepare_gates.py          # `dp.py prepare --plant`
│   ├── gate.py                   # dp.py gate selects synthetic plants, historical BW1 replay and starter compilation
│   ├── starter_rate.py           # Compile Stage 4 drafts individually and require at least 95 percent
│   ├── prepare_plants.py         # Waves, projects and full hosts that `prepare` must refuse before it opens a program
│   ├── project_files.py          # Whether the files that a project names are there
│   ├── workspace_facts.py       # What a workspace says about itself, for the audit and the monitor
│   ├── audit.py                 # `dp.py audit`: whether a workspace's claims are still backed; `--plant` also runs `modes/mode_plants.py`, `games/bw1/mac_null_plants.py`, `games/bw1/ref_plants.py`, `games/bw1/split_plants.py`, `games/bw1/split_input_plants.py`, `games/bw1/gate_plants.py` and `projects/msvc/plants.py`
│   ├── audit_checks.py          # The checks of the audit
│   ├── audit_fixture.py         # One small, sound workspace for those plants and the tests
│   ├── audit_plants.py          # Tampered workspaces to reject
│   ├── serve.py                 # `dp.py serve`: the monitor as a local page or once in the terminal
│   ├── worker_local.py           # 6C's worker on a local model: Ollama, LM Studio, llama-server (loopback only)
│   ├── worker_local_http.py      # Which addresses a model server may have, and one bounded request to it
│   ├── worker_local_plants.py    # Addresses, replies and clean-room texts that it must reject, on a planted server
│   ├── orch_loop.py              # The subtiers of one function: 6A, 6B, 6C, 6D
│   ├── failure_reason.py         # Why a function is still open: the last check's answer as one line of the ledger
│   ├── orch_matched.py           # Matched sources on disk, and which of them still hold
│   ├── orch_attempts.py          # What earlier waves tried on an open function: its best source, checked again before use, and what failed under the same headers
│   ├── orch.py                   # Louvain system queue, 1-deep prefetch, 85% RAM brake, rate-limit backoff
│   ├── __init__.py               # Shared foundations: schemas, content stamps, file locks and the verdict memo.
│   ├── louvain.py                # Louvain communities of a call graph, and a leaf-first order to match its functions in.
│   ├── onboard.py                # `dp.py onboard`: stage 1 reads every binary of a project and names its compilers.
│   ├── onboard_gates.py          # `dp.py onboard --plant`: every planted fault of Phase 2, in one table.
│   ├── onboard_priors.py         # The donors that a project's `symbol_priors` name, for the cross-game stream.
│   ├── onboard_symbols.py        # Stage 2 of onboarding: the five streams of names, unified in one `SymbolGraph`.
│   ├── onboard_units.py          # Which functions of a linked program came from one source file, for the compiler verdicts.
│   ├── orch_support.py           # Rate-limit backoff, the 1-deep prefetch and the wave ledger.
│   ├── orch_types.py             # What the orchestrator is given, the hooks it calls and what it writes down.
│   ├── sandbox_plants.py         # Faults that the worker sandbox must reject.
│   └── wave_cli.py               # `dp.py permute` and `dp.py wave`. What they run is imported where it is used, so that `doctor`
│
├── formats/
│   ├── base.py                   # SectionView, SymbolDef, BinaryImage (slices by address)
│   ├── object_unit.py            # ObjectUnit: slices by symbol, relocations resolved down to constant bytes
│   ├── win32_eh.py               # MSVC x86 exception contributions and associative COMDAT ownership
│   ├── archive.py                # `ar` members: Windows .lib, GNU and BSD .a
│   ├── pe_coff.py                # PE32/PE32+, DLLs, base relocations, .lib; finds the code and the constants of a dump that flags neither (SafeDisc)
│   ├── coff_object.py            # COFF .obj and /bigobj, COMDATs, associative .rdata$r/.xdata
│   ├── xbox_xbe_xex.py           # Original Xbox .xbe & Xbox 360 .xex / Xenon PE
│   ├── coff_ppc.py              # Relocations of Xbox 360 COFF objects (machine 0x01F2): split addresses, branches, DS fields
│   ├── xenon_pe.py              # Unpacked Xbox 360 programs and DLLs of the linker: sections, base relocations, and the names a project gives
│   ├── xenon_pdata.py           # Unwind table of Xbox 360 programs, and the 236 entries of its register save routines
│   ├── xenon_names.py           # Names in the symbol files of Xbox 360 programs that only say that nobody knows the real one: placeholders, with or without the address
│   ├── coff_debug.py            # What an object says for a debugger (/Z7): the source file and the lines of each function, and the variables that the source names
│   ├── elf.py                    # 32/64-bit LE/BE ELF, .o/.a, PS2 EE, PS3 PPU/SPU, PSP PRX, Linux, Android
│   ├── ps2.py                   # A PlayStation 2 program with its overlays, `MWo3` files or a container of them. An address that several overlays have is refused until one is named, by name or number
│   ├── elf_addends.py            # Addends that SHT_REL keeps in the relocated field (x86, MIPS, ARM)
│   ├── elf_sh.py                # SuperH relocations in ELF: GNU as' hints for relaxation become marks, addends come out of the field
│   ├── sh_unit.py               # `ShObjectUnit`: which bytes are data, switch entries, gaps for the linker, and names as in C
│   ├── sysrof.py                # Hitachi SYSROF objects of SHC and asmsh, with the postfix expressions of their relocations
│   ├── sh_coff.py               # SuperH COFF objects of older GNU tools (magic 0x0500), with relocations of 16, 12 or 10 bytes
│   ├── flat_image.py            # A console's memory without a header: base address, byte order and gaps come from the caller
│   ├── md_rom.py                # Mega Drive cartridges: vectors, header, checksum; refuses interleaved .smd dumps
│   ├── psx_exe.py               # PS-X EXE load range, BSS, entry point and initial GP and stack registers
│   ├── nintendo.py               # GC/Wii .dol/.rel/.rso/.sel, Wii U .rpx, 3DS .axf/.cro, Switch .nro/.nso
│   ├── apple.py                  # Classic PowerPC Mac PEF (loader/traceback symbols) & thin/fat Mach-O
│   ├── legacy.py                 # PS1 PsyQ .cpe, DOS MZ/LE/NE, Dreamcast/Saturn flat/ABS images
│   ├── __init__.py               # Binary loaders. `load_object`, `load_archive` and `load_binary` recognise the format; the caller
│   ├── apple_pef.py              # Classic PowerPC Mac PEF containers: sections, the loader section and an image view.
│   └── apple_traceback.py        # PowerPC traceback tables: the name and extent a compiler records after each function.
│
├── arch/
│   ├── base.py                   # ArchAdapter protocol: disasm, mask_relocs, frame_info, normalize_insns
│   ├── x86.py                    # x86-16/32/64, x87 FPU stack tracking, cdecl/stdcall/thiscall/fastcall
│   ├── ppc.py                    # Gekko/Broadway, Xenon VMX128, Cell PPU, Mac PPC PEF (TOC/r2/r13 SDA)
│   ├── ppc_vmx128.py            # Vector instructions of the Xenon processor that capstone does not decode
│   ├── mips.py                   # MIPS32 LE (PlayStation) and BE (N64), split addresses, GP and delay slots
│   ├── mips_r5900.py            # The R5900 word by word: branches, calls, constants made of two halves, frames. Reads what a general MIPS disassembler gets wrong
│   ├── arm.py                    # ARM and Thumb instruction boundaries, branch forms and PC-relative literal pools
│   ├── arm64.py                  # AArch64 branches and register-tracked ADRP with ADD or scaled LDR/STR
│   ├── sh.py                    # `ShAdapter` for `sh2_be` and `sh4_le`: relocation fields, frames of SHC and GNU C, padding
│   ├── sh_insns.py              # Single SuperH instructions: branches and PC-relative loads
│   ├── sh_code.py               # Follows SuperH code through its branches and the forms of switch dispatch that compilers make
│   ├── sh_values.py             # Which registers hold the same value, and what limit a comparison and its branch put on it
│   ├── m68k.py                  # `M68kAdapter` for `m68k_be`: relocation and PC-relative fields, frames, blocks, callees
│   ├── m68k_decode.py           # Single MC68000 instructions, with what Capstone 5 gets wrong put right
│   ├── m68k_flow.py             # Follows MC68000 code from several entries, through jump tables as well
│   ├── superh_m68k.py            # SH-2, SH-4 (mova/literal pools/FPSCR), 680x0, Cell SPU
│   ├── __init__.py               # Architecture adapters, looked up by the arch names used in project.json.
│   └── x86_tables.py             # Inline x86 jump tables: where they end, so that decoding can go on behind them.
│
├── compilers/
│   ├── registry.py               # Toolchain resolver (native, wibo/wine, remote host, decomp.me fallback)
│   ├── fingerprint.py            # Per-TU prologue/epilogue/stack-pop/CRT/codegen compiler classifier
│   ├── msvc6.py                  # MSVC 4.2-6.5 + c2.dll IL/inliner/scheduler/64-decl tie-break probes
│   ├── msvc_modern.py            # MSVC 7.0/7.1 -> VS2026, Xbox XDK, Xenon XDK, Intel C++ 5.0.1
│   ├── mwcc.py                   # Metrowerks CodeWarrior (GC/Wii/NDS/PS2/Mac PEF) + pragma/pool probes
│   ├── ps2_drivers.py           # Runs a Metrowerks compiler for the PlayStation 2 from the local config. One that stops for a licence counts as missing
│   ├── gnu_llvm.py               # PsyQ, IDO, EE-GCC, SNC, ARMCC/RVCT, GCC 2.95-15, Clang/Orbis/NX
│   ├── sh2_drivers.py           # Runs SHC and GNU C for SH-2 (and opt-in Dreamcast SH-4 SHC profile) with private outputs and content-keyed read-only installations
│   ├── sh2_cpu_plants.py        # `dp.py sh2-probe --plant`: flags for another CPU, two CPUs at once, and small SH-1 and SH-2 games
│   ├── sh2_probe.py             # Stage A identifies compiler families in 64 KiB bands of SuperH code, excluding literal cells
│   ├── sh2_matrix.py            # Stage B: known functions compiled with every compiler and flag; `locked` only with five kinds exact
│   ├── sh2_report.py            # `compiler_probe.json` and `COMPILER_PROBE.md`, written into the game's workspace
│   ├── x360_drivers.py          # Runs the Xbox 360's C++ compiler and linker in a short folder; `/GL` code comes from a DLL that is only read
│   ├── x360_units.py            # Several objects of one Xbox 360 program read as one; static variables of one name vouch for none of them
│   ├── x360_stand_ins.py        # An object that defines whatever a unit lacks, so that the linker can finish; what a unit lacks, and how far its calls reach
│   ├── x360_statics.py          # Where the linker put the static variables of a unit, from its program database
│   ├── x360_traits.py           # Compiler habits that show in code without a source: frames, register saves, nops, fused floats, tables
│   ├── x360_matrix.py           # Every sensible set of flags against the habits of a game, and exactly against functions with known source
│   ├── x360_probe.py            # `probe_report.json` and `COMPILER_PROBE.md`: compilers, unwind data, vector code, tables, missing compilers
│   ├── watcom_borland.py         # Watcom C/C++, Borland C++, Delphi
│   ├── __init__.py               # Period compilers: where each one is, and which one produced a given object or program.
│   ├── callees.py                # The names of the functions that a piece of 32-bit x86 code calls.
│   ├── catalogue.py              # The period compilers that the pipeline knows by name.
│   ├── clues.py                  # One observation about which compiler made some code, and how observations are combined.
│   ├── plants.py                 # Faults for the compiler fingerprinter: it must not name a compiler it cannot know, and must not
│   └── rich.py                   # Microsoft's build records: the Rich header of a program and `@comp.id` of an object file.
│
├── symbols/
│   ├── graph.py                  # SymbolGraph: multi-build merging, confidence scoring, provenance, 0-placeholder check
│   ├── debug_readers.py          # MSF7 PDB/XDB, MSVC6 pdb2 (NB10), DWARF 2-5, STABS, MDEBUG, PsyQ SYM, MAP
│   ├── rtc_rtti_asserts.py       # MSVC _RTC_framedesc locals, MSVC/Itanium/MWCC RTTI & vtables, __FILE__ macros
│   ├── sdk_matcher.py            # Relocation-masked static .lib/.a matcher (neighbor & range guards)
│   ├── cross_build.py            # Same-game patch & cross-OS aligner (strings -> RTTI/vtables -> consts -> call graph)
│   ├── function_starts.py        # x86, PPC and Dreamcast SH-4 function starts, excluding SH-4 literal pools and their alignment fill
│   ├── function_map.py           # Per-module call graph, shared resources, unlock ROI and complexity
│   ├── function_ranges.py        # Where each function of a program begins and ends, without its padding; an error if all known ones would be lost
│   ├── range_plants.py           # Data that must not pass for code or constants, and known functions that must not get lost, for `dp.py onboard --plant`
│   ├── symbol_library.py         # Catalogue of a PDB library: builds, their files and names, here or on another host
│   ├── library_probes.py         # How a library on another host is read: ssh (read-only script on stdin) or a mount
│   ├── cross_game.py             # Laptop2 242-build library matcher (blind callee >=50 pairs, >=90%, MIN_OWN=50)
│   ├── cold_types.py             # Classes of a stripped x86-32 program: vtables, inheritance, fields and sizes
│   ├── cold_lineage.py           # Constructors, destructors and what they say of inheritance
│   ├── cold_model.py             # What the cold synthesizer gives back, and a class while its evidence is gathered
│   ├── cold_code.py              # x86-32 functions of a stripped program, decoded into basic blocks, and which registers an instruction writes to
│   ├── cold_facts.py             # The facts gathered of one function, the values they are made of, and x87 code
│   ├── cold_places.py            # What registers and stack slots hold, and what is read and written through them
│   ├── cold_ways.py              # The ways from an instruction to the end of a function, and where the stack has to be there
│   ├── cold_ahead.py             # What the rest of a function does with its stack: arguments, a local, or an object made in place
│   ├── cold_stack.py             # Which pushed or stored dwords belong to which call, and which callees leave all of them
│   ├── cold_guess.py             # What a callee that is not known takes off, from what is still there behind it
│   ├── cold_calls.py             # What a call or a jump out of a function passes on, and what the function returns
│   ├── cold_flow.py              # Follows `this`, arguments and results through one function
│   ├── cold_floats.py            # Floats that code only ever moves as integers, as most callers have it
│   ├── cold_layout.py            # From the reads and writes of an object to its fields
│   ├── cold_sigs.py              # Calling conventions, argument bytes and results of functions without names
│   ├── cold_held.py              # What `ecx` has at a call where it was not written for that call alone, and which functions that makes methods
│   ├── cold_receivers.py         # How virtual functions get their object, as the places that call them show
│   ├── cold_thunks.py            # Takes out the jump table of an incremental link
│   ├── cold_emit.py              # Recovered classes as a C++ header that MSVC 6 compiles to the same layout, with checks
│   ├── cold_truth.py             # What a program's own PDB says, as the held-out truth
│   ├── cold_eval.py              # Scores `cold_types` against it (`python -m symbols.cold_eval game.exe game.pdb`)
│   ├── cold_fixtures.py          # Two small programs with known classes, with and without RTTI, for the plants
│   ├── cold_shapes.py            # Two more programs: a debug build with a jump table and COM, and an optimised one
│   ├── cold_inline_shapes.py     # Two more: inlined constructors, shared stack clean-ups, and a class with two vtables
│   ├── cold_shape_plants.py      # Wrong answers for real games that must not come back, asked of these programs
│   ├── cold_call_shapes.py       # Six more: object in `ecx` or on the stack, shared clean-ups, nested calls, bases in a line and side by side
│   ├── cold_call_plants.py       # Wrong answers that only calls can correct, asked of these programs
│   ├── cold_slot_shapes.py       # Three more: arguments stored with `fstp`, copied or made in place, in new room or in what an earlier call left
│   ├── cold_slot_plants.py       # Wrong answers about such arguments, asked of these programs
│   ├── cold_object_shapes.py     # Two more: objects that constructors make, or callees return, where they are passed, in new room or over earlier arguments
│   ├── cold_object_plants.py     # Wrong answers about such objects, asked of these programs
│   ├── cold_entry_shapes.py      # Two more: `push ecx` as room for a local or an object, callees behind a pointer inside arguments, and a lone COM method
│   ├── cold_entry_plants.py      # Wrong answers about these, asked of these programs
│   ├── cold_local_shapes.py      # Two more: inner calls cleaned up before the outer one, locals filled on some ways only, `ecx` with an object by chance, and a COM method that calls another
│   ├── cold_local_plants.py      # Wrong answers about these, asked of these programs
│   ├── cold_branch_shapes.py     # One more: what a branch hides from a look ahead, pointers compared in `ecx`, and lone methods that a factory's result or a local shows
│   ├── cold_branch_plants.py     # Wrong answers about these, asked of this program
│   ├── cold_check_shapes.py      # One more: objects checked for NULL before a call, several callees in one block that are not known, and lone methods
│   ├── cold_check_plants.py      # Wrong answers about these, asked of this program
│   ├── cold_batch_shapes.py      # One more: objects compared with another one behind the check for NULL, pointers in a register, and one clean-up behind several calls
│   ├── cold_batch_plants.py      # Wrong answers about these, asked of this program
│   ├── cold_reuse_shapes.py      # One more: a register that has an import first and another callee later, by a load, a copy, `xchg`, `xadd`, `cpuid`, or in part; functions whose address code takes
│   ├── cold_reuse_plants.py      # Wrong answers about these, asked of this program
│   ├── cold_plants.py            # Programs, vtables, headers and claims to refuse, for `dp.py onboard --plant`; needs MSVC 6.5
│   ├── __init__.py               # Symbol recovery: the five streams and the graph that ranks their claims.
│   ├── build_twins.py            # Functions that share their code with another one of the same build.
│   ├── build_votes.py            # Evidence that a function of one build is a certain function of another, as weighted votes.
│   ├── code_xrefs.py             # Where code takes an address, and where functions begin, found without a disassembler.
│   ├── cross_build_plants.py     # Misleading pairs of builds for the build aligner, with the pair it must not report.
│   ├── cross_game_plants.py      # Donors that must not give any name, each just short of one gate, and good ones that must.
│   ├── debug_fixtures.py         # Small synthetic debug files and programs, built in memory for the plants and tests.
│   ├── debug_model.py            # Records that every debug reader returns. No dependency on the symbol graph.
│   ├── debug_plants.py           # Planted faults for every debug reader and metadata scanner: each must be refused.
│   ├── dwarf1_reader.py          # DWARF 1: the `.debug` and `.line` sections that MetroWerks wrote for PS2 and others.
│   ├── ps2_walk.py              # Follows R5900 code from one start: its end, calls, jumps out, jump tables, and what is doubtful
│   ├── ps2_functions.py         # The functions of a stripped PlayStation 2 program with start, end and evidence; whatever is not proven is marked unsure
│   ├── ps2_compilers.py         # Metrowerks or Sony GCC for each function, from register saves, starts and neighbours; signs that date the Metrowerks compiler
│   ├── ps2_library.py           # Functions of builds with symbols, with the fields that a linker fills in set apart
│   ├── ps2_archive.py           # Functions of `.a` archives as such a library: each object is linked by itself to made-up addresses, and the relocations say which halves belong together
│   ├── ps2_names.py             # Names for the same code in another program, by code or by callers; what several names fit is listed as ambiguous
│   ├── ps2_truth.py             # Bounds and names from a symbol table or DWARF 1, and the score of a list against them
│   ├── ps2_fixture.py           # A small made-up program with two overlays at one address, for planted faults
│   ├── ps2_plants.py            # The faults that `dp.py ps2-functions --plant` must reject, 45 with those of the next file, and its 20 controls
│   ├── ps2_archive_plants.py    # 17 of these faults and 6 of the controls: archives written byte for byte from the made-up program
│   ├── dwarf_reader.py           # DWARF 2 to 4 through pyelftools, the ELF symbol table, and a fallback for DWARF 5.
│   ├── facts_ppc.py              # Facts of 32-bit PowerPC functions: GameCube, Wii and Mac.
│   ├── facts_sh4.py              # Facts of SH-4 functions, which keep their constants in tables between the code.
│   ├── facts_x86.py              # Facts of 32-bit x86 functions.
│   ├── function_facts.py         # What a function refers to, in terms that do not depend on the processor or the compiler.
│   ├── library_plants.py         # Symbol libraries on another machine that must not be read, and sound ones that must.
│   ├── map_reader.py             # Linker maps and symbol lists: MSVC, MWCC, SN Systems, `.smap`, `.BINMAP` and `symbols.txt`.
│   ├── neutral_names.py          # `Class::Method` from Visual C++ and CodeWarrior names, so that two systems can be compared.
│   ├── pdb_msf.py                # The multi-stream container of PDB files: MSF 7.00, and MSF 2.00 of MSVC 6 and earlier.
│   ├── pdb_reader.py             # Program databases: MSF 7.00 (and XDB) and MSVC 6 `pdb2`. Symbol addresses are RVAs.
│   ├── pdb_types.py              # CodeView type records of a PDB's TPI stream, in all three generations.
│   ├── pef_pointers.py           # The pointers of a Mac program, as the Mac's loader would fill them in.
│   ├── plant_report.py           # The result of giving a matcher faults that it has to refuse.
│   ├── psyq_reader.py            # PsyQ PS1 `.sym` files (`MND`): labels, source lines, functions, locals and types.
│   ├── rtti.py                   # C++ run-time type information and vtables read from a program: MSVC, Itanium and MWCC.
│   ├── win32_vtable.py           # Per-address MSVC x86 vtable bounds and complete object locator ownership
│   ├── sdk_callees.py            # What the functions that a library function refers to look like in the program.
│   ├── sdk_plants.py             # Lookalikes of library functions that `sdk_matcher` must refuse, on a program made for this.
│   ├── sdk_signature.py          # The functions of static libraries, with every bit that a linker fills in left out.
│   ├── stabs_mdebug.py           # STABS (ELF `.stab` and Mach-O symbol tables) and MIPS MDEBUG (ECOFF) symbol information.
│   ├── table_alignment.py        # Line up the vtables that one class has in two builds of a game.
│   └── unit_image.py             # An object file laid out as if linked, so the program scanners can read it.
│
├── matching/
│   ├── fast_verify.py            # <50 ms in-memory object slice + recursive relocation + frame comparator
│   ├── mismatch.py               # Typed mismatch classes from complete instruction alignments
│   ├── linked_target.py          # Linked-image target slice builder & relocation resolver for .dol/.rel/.exe/.xbe
│   ├── nintendo_plants.py        # ARM, Thumb, AArch64 and MIPS32 BE operand faults for verify --plant
│   ├── win32_plants.py           # Win32 handler, unwind state, cleanup and vtable faults for verify --plant
│   ├── field_proof.py            # Validate relocation extents and recheck linked ARM and MIPS addresses before masking
│   ├── linked_addrs.py           # Small-data base discovery (PPC r2/r13) & 32-bit high/low relocation half joiner
│   ├── address_proof.py          # Whether two names are one address by a list of symbols: the end of a variable, or a place in it
│   ├── verify_inputs.py          # What `dp.py verify` compares: files, `--symbols`, or the program and symbols of a `--project` build
│   ├── past_end_plants.py        # References behind a variable, and lists of symbols, that `dp.py verify --plant` must refuse
│   ├── address_plants.py         # Names that a list of symbols does not make one: functions, statics, other sections, wrapped sums
│   ├── verify_input_plants.py    # Damaged and wrong lists of symbols, and programs of several builds, for `dp.py verify`
│   ├── jump_tables.py            # Which `@N` objects of CodeWarrior are the jump tables of a function's own `switch`es
│   ├── ppc_flow.py               # What each PowerPC instruction writes, and which values reach a place along the branches
│   ├── ppc_frame.py              # Whether a PowerPC function still has its caller's address where a `blr` takes it from
│   ├── jump_flow_plants.py       # Arrays that a function loads but does not jump through, and tables in reused registers
│   ├── jump_table_plants.py      # Wrong jump tables, and arrays that look like one, from the real `mwcceppc`, to reject
│   ├── bench_5ver.py             # Real 5-build compile + verify timing (`dp.py verify --bench-5ver`)
│   ├── multi_ver.py              # Parallel multi-build compile_many runner & twin auto-porter
│   ├── identical_twins.py        # Builds whose functions are the same bytes and relocations
│   ├── subtier_6d.py             # Sources that 6D offers, or the number of declarations that are missing
│   ├── twin_cluster.py           # Identical / compiler-variant / patch-delta twin classes
│   ├── broker_plants.py          # Faults that the broker, dossier and RAM brake must refuse
│   ├── starter.py                # Fused Zword 0.2.7 + warm Ghidra + sibling-build (-O0/Mac PEF) C/C++ lifter
│   ├── starter_signature.py      # The prototype that a starter has: as the headers declare it, else as its mangled name says
│   ├── starter_declarator.py     # One declaration read by its parentheses: its name, result and parameters, or nothing
│   ├── starter_draft.py          # What a draft lists as its parameters, and the head it gets where no prototype is known
│   ├── starter_places.py         # Which declared parameter, `this` or result each of them is, by the registers and stack slots
│   ├── starter_names.py          # Recovered names as C++ writes them, operators and conversions too
│   ├── code_aside.py             # Comments and literals, set aside while the code around them is edited
│   ├── starter_body.py           # A draft's body under that prototype: the declared names, and casts where a type is another
│   ├── starter_plants.py         # Heads of other overloads, words that only stand in a class, and bodies that do not fit their head, to reject
│   ├── starter_abi_plants.py     # Heads of operators and calling conventions, `this` on the stack, and comments and literals edited as code, to reject
│   ├── starter_shape_plants.py   # Operators, nested declarators, arguments off by one place and whole headers for one declaration, to reject
│   ├── dossier.py                # Compact <12 KB unit/function packet builder for workers & reviewers
│   ├── delay_slots.py            # Stores in the delay slots of MIPS and SuperH, which a dossier warns of, and what SuperH forbids there
│   ├── sh_pool.py               # Which halfword of SuperH code is an instruction, a constant, a switch entry or padding, and who uses it
│   ├── sh_frames.py             # What a SuperH function saves on its stack, and whether code behind it is only its unused end
│   ├── sh_link.py               # Puts a SuperH object at its addresses and works out every relocation
│   ├── sh_storage.py            # `.bss` and common symbols of a SuperH file against how many bytes the game has for them
│   ├── sh_verify.py             # Byte-exact check of a whole SuperH file: code, constants, tables, padding, data; nothing is masked
│   ├── sh_standin.py            # Checks some functions of a file, with the game's own bytes for the others; never proof of the file
│   ├── sh_function.py           # How near one function is to the game's while names may stand for any address; only for the probe
│   ├── sh_fixtures.py           # Four small SuperH objects made by hand in SYSROF, ELF and COFF, and what a game has for them
│   ├── m68k_bus.py              # The Mega Drive's memory for the interpreter: ROM, work RAM, scripted devices, address errors
│   ├── m68k_alu.py              # What MC68000 arithmetic does to the five condition codes, and how long MUL and DIV take
│   ├── m68k_ea.py               # Operands of the MC68000: addresses, loads, stores and their clocks
│   ├── m68k_ops.py              # Its instructions on data
│   ├── m68k_control.py          # Its branches, calls, returns, MOVEM and status register
│   ├── m68k_cpu.py              # `M68kCpu`: runs a routine, counts clocks, notes observers and stands in for callees
│   ├── m68k_vint.py             # The frame interrupt for routines that wait for it: the looks until it comes, what it writes, and its event
│   ├── m68k_spec.py             # `M68kRoutineSpec`: entries, inputs, devices, callees, frame waits, exits and cycles of a routine
│   ├── m68k_vectors.py          # 48 dev and 48 hidden inputs for each entry, and the machine that each starts with
│   ├── m68k_trace.py            # What is compared of a run, with registers that only pass through told apart
│   ├── m68k_header.py           # The kit's `gen_native.h`, which candidates include
│   ├── m68k_runner_kit.py       # First half of the harness's C: the kit's functions, the trace that they write, and the frame interrupt
│   ├── m68k_runner.py           # Second half: the program around the candidates, which stops between runs when its answer is full
│   ├── m68k_answers.py          # Reads the runs out of one or many answers of that program, most of them packed
│   ├── m68k_msvc.py             # Finds Visual C++ and runs its compiler and linker, at most two at the same time
│   ├── m68k_object.py           # Reads a candidate's object before it is linked: no host function, no kept variable, no ROM dump, no promise in words only
│   ├── m68k_names.py            # What a name in a candidate means where it stands: a type, a constant or a variable
│   ├── m68k_reach.py            # Probes: which branches of a candidate no vector comes to; mutants of the routine and its helpers
│   ├── m68k_harness.py          # One compiler, one linker and one program for a candidate and its mutants, and all vectors run in it
│   ├── m68k_verify.py           # `verify_m68k_routine`: lint, spec, and Mode C for every entry of a routine
│   ├── m68k_plants.py           # 39 fault classes that `dp.py m68k-verify --plant` must refuse, for the reason given
│   ├── m68k_plant_controls.py   # The four routines that it must accept: machine code, spec and C
│   ├── m68k_plant_escapes.py    # Four of the fault classes: C that hides from the lint what it does, and longs across a boundary
│   ├── m68k_plant_gate.py       # Thirteen more, and right C that is close to them and must be accepted
│   ├── m68k_plant_frames.py     # Four more, and right C beside them: frame waits, and runs that do not fit into one answer
│   ├── m68k_plant_waits.py      # Four more, and right C beside them: how a wait looks at the flag, whose wait it is, and V-Ints of any input
│   ├── m68k_plant_code.py       # Small routines for the other faults, and how a cartridge is made of them
│   ├── sh_plants.py             # 48 faults that `dp.py sh2-verify --plant` must refuse, and the 21 files that it must accept
│   ├── sh_review_plants.py      # Eight of them, from a review: lent bytes, hidden declarations, switch sizes, damaged files, short data
│   ├── sh_gate_plants.py        # Five more, from its second gate: common symbols, other branches of `#if`, `({ ... })`, foreign switch bounds
│   ├── sh_confirm_plants.py     # Six more, from its third gate: sizes behind an alignment, calls outside functions, divided statements, `__typeof__`, limits of other values
│   ├── sh_recheck_plants.py     # Seven more, from its fourth gate: sizes in front of a known one, names behind types, casts and operators, switches cut short, extra functions
│   ├── sh_closing_plants.py     # Nine more, from its fifth and sixth gates: variables that are not there or beside foreign ones, `0[p]`, `(q - q)[p]`, types in another branch, ends that undo no start or load a value
│   ├── sh_outcomes.py           # What a checker made of a SuperH plant, and whether that is the refusal that was wanted
│   ├── ps2_verify.py            # Byte-exact check of one PlayStation 2 function; every relocated field is read back and must lead where the source says, and names that only their use ties are listed
│   ├── ps2_source.py            # Judges a source file: lint, compile, compare
│   ├── ps2_plants.py            # The 39 faults that `dp.py ps2-verify --plant` must reject and its 8 controls; four of these need an installed compiler
│   ├── x360_code_map.py         # Which words of an Xbox 360 function are code, and which are tables of its `switch`es
│   ├── x360_switch_plants.py     # Bounded byte, halfword and word switches on both edges of a comparison
│   ├── x360_flow.py             # Which `lis` gives the upper half of each split address, along branches and through stack slots
│   ├── x360_signature.py       # The argument registers and the return of a function, from its decorated C++ name
│   ├── x360_escape.py          # Whether an address behind a variable is only where a loop stops, or the next variable: follows the register to compares, memory, calls and returns
│   ├── x360_code.py             # What compiled Xbox 360 code is made of: functions, relocated fields, where they lead, data
│   ├── x360_unit.py             # Compiled Xbox 360 code in one form, from an object or from a DLL of the linker
│   ├── x360_binding.py          # Which address of the game each name stands for: one address a name, one name an address, literals by content, no two in one place; a static variable needs a name of the project
│   ├── x360_places.py           # Which variable each address reaches: outside its own bytes there has to be another one, and only a limit that is compared may lie there
│   ├── x360_verify.py           # Byte-exact check of one Xbox 360 function: code, linked fields, tables, literals, unwind record
│   ├── x360_source.py           # Judges a source file: how it is written, what else it defines, and the code it gives
│   ├── x360_identity.py         # Whether the decorated name of a function is the one that the project has at its address
│   ├── x360_names.py            # Scope, name and operator of a decorated name and of a name that a project wrote, to compare the two
│   ├── x360_siblings.py         # The other functions and variables of the source: each has to match the original at its own address
│   ├── x360_variables.py        # The variables of the source against the program's, also unused ones, and the functions that they lead to
│   ├── x360_remade.py           # The source compiled without expansion, or without optimisation: what was expanded, and what is only named in dead code, across the units that are linked together
│   ├── x360_kit.py              # What the kit's headers give by themselves, without any macro of the project: their lines and their variables; and a source as the compiler reads it behind them
│   ├── x360_pauses.py           # Whether each db16cyc of a source is in a function whose original has one; one that no code is made of is refused
│   ├── x360_programs.py         # Seven small programs and the originals that the period linker makes of them
│   ├── x360_plants.py           # The 69 kinds of fault that `dp.py x360-verify --plant` must refuse, and the 41 correct inputs it must accept
│   ├── x360_review_plants.py    # Eight more kinds of fault, from a review: statics, names, hidden instructions, copied addresses, helpers
│   ├── x360_gate_plants.py     # Six more, from the second confirmation: neighbouring statics, statics of one name, renamed intrinsics, headers, cut records
│   ├── x360_confirm_plants.py  # Eleven more, from the third and fourth confirmation and after: neighbours passed beside floats, vectors and returned structures, places outside a variable, also 32 KiB away or outside every section, seven ways past the reader of the source
│   ├── x360_fifth_plants.py    # Two more, from the fifth confirmation: comments that end in a backslash with something behind it, vectors below a variable by an address in one register
│   ├── x360_sixth_plants.py    # Four more, from batch B5-1: names of another function, wrong functions beside the judged one, variables and constants at a wrong distance
│   ├── x360_unit_plants.py     # Three more, from batch B5-1: wrong units beside the judged one, emitted opcodes, flags; and the flag sets that the probe has to try
│   ├── x360_seventh_plants.py  # Four more, from the first confirmation of B5-1: functions that only a variable leads to, names of another scope or operator, functions in code that is never made, unused variables
│   ├── x360_pause_plants.py    # Two more, from the same: a db16cyc in a function whose original has none, vector code where nobody names the function
│   ├── x360_kit_plants.py       # Four more, from the second to the fourth confirmation of B5-1: definitions that a macro puts into the kit's headers, banned intrinsics that a macro of the kit puts together, casts with a number added, and anything else that the lint refuses
│   ├── x360_header_plants.py    # Three more, from the fifth to the seventh confirmation of B5-1: casts like those of the kit's vector macros, code in the project's headers, selectany with parentheses around its name or behind a macro
│   ├── x360_eighth_plants.py   # Six more from confirmations eight and nine of B5-1, covering vector destinations, numeric offsets in constructors, conditional declarations, class scopes and selectany behind macros
│   ├── x360_forged.py           # Xbox 360 objects and programs of a few words, put together by hand
│   ├── dossier_inlines.py        # Headers' inline functions and macros, and matched neighbours, for a dossier
│   ├── dossier_constants.py      # Header expressions matching float32 and float64 constants within four ULPs
│   ├── doctor.py                 # (arch, compiler) near-miss diff shape detector & deterministic rewriter
│   ├── doctor_rules_msvc7.py     # VC7+ frame and scheduling diagnostics, and aligned x86 locals under /GL
│   ├── rewrites_loop.py          # 6D loop, bit-test and multi-use local reference rewrites
│   ├── msvc7_plants.py           # Compiler isolation, rewrite compilation and floating-point precision checks
│   ├── rewrites_alias.py         # Pointer casts kept in a typed local, and references that stand for a parameter
│   ├── rewrites_x86_fp.py        # Other spellings of float arithmetic that MSVC 6 compiles to other x87 code
│   ├── permuter_plants.py        # Rewrites that change a number, lose a `const` or do not compile, to reject
│   ├── permuter.py               # Batch compile_many AST permuter + r_self_this / r_store_via_ref steerer
│   ├── tiebreak_solver.py        # Multi-version constraint solver (MSVC6 64-decl window, COMDAT/.bss order)
│   ├── __init__.py               # Matching: the fast verifier and the multi-version runner built on it.
│   ├── alignment.py              # Line up the instructions of two functions that do not match, and show where they differ.
│   ├── bench_headers.py          # The headers and PCHs of bw1-decomp as the header modules take them. The checkout is only read.
│   ├── cxx_source.py             # A small, tolerant reader of C and C++ text: tokens, one function's statements, and expressions.
│   ├── cxx_types.py              # The types that a source text itself shows: members of its classes, globals, locals, parameters.
│   ├── doctor_evidence.py        # What a failed comparison shows, taken apart so that the rules can ask about it.
│   ├── doctor_fixtures.py        # Near misses that the Doctor and the permuter must close: `python -m matching.doctor_fixtures`.
│   ├── doctor_rules_ppc.py       # How near misses of CodeWarrior for PowerPC look, and which rewrites answer them.
│   ├── doctor_rules_x86.py       # How near misses of MSVC 6 and 7 look, and which rewrites answer them.
│   ├── order_solver.py           # Orders that a compiler takes from the source: x87 operands, `.bss`, and CodeWarrior's pool.
│   ├── permuter_batch.py         # Many variants of one function in one compiler run.
│   ├── permuter_steerer.py       # Which variants to try, and in which order: every rewrite of a compiler's rules, the ones that a
│   ├── phase4_plants.py          # Faults that the Doctor, the permuter and the tie-break solver must refuse.
│   ├── plants.py                 # Planted faults: known wrong answers that the verifier must reject (`dp.py verify --plant`).
│   ├── ppc_standin.py            # A stand-in for CodeWarrior's PowerPC compiler, for machines that do not have it.
│   ├── reloc_compare.py          # Decide whether two relocations refer to the same thing.
│   ├── rewrites_data.py          # Rewrites of how a function reads, keeps and stores values: operand and declaration order, stores,
│   ├── rewrites_flow.py          # Rewrites of what a function decides: truth values, branches, the order of exits, minimum,
│   ├── rewrites_ppc.py           # Rewrites for near misses of Metrowerks CodeWarrior for PowerPC.
│   ├── symbol_names.py           # The function that a decorated symbol names, as the source writes it.
│   └── variant_compile.py        # Compile variants of a source and compare each with the target.
│
├── modes/
│   ├── lint_text.py             # C++ without comments and strings, one arm of each `#if` at a time, cut into functions
│   ├── lint_code.py             # Tricks, decompiler names and hard-coded places that the lint refuses
│   ├── lint_flow.py             # Member offsets written as numbers, and jumps
│   ├── lint_steers.py           # Score steers banned outright or usable only after verification
│   ├── lint_scope.py            # What a source has at file scope: inline helpers of its own, and dummy variables
│   ├── lint_facts.py            # Aliases, constants, overlays and macros that could hide a cast of `this`
│   ├── mode_a_lint.py           # Carbon lint; what one project allows comes in as its `LintPolicy`
│   ├── mode_a_cleanup.py        # Clean-ups without a model, each kept only where every build's bytes stay the same
│   ├── mode_a_linked.py         # Amortized wave link gate (dtk/splat + linker + all-version build.sha1 + lint)
│   ├── matched_items.py         # Functions and data of one unit that are the original's, by section and name
│   ├── mode_b_object.py         # Object-level byte+relocation proof + explicit link-blocker provenance
│   ├── mode_b_evidence.py       # Whether the words of a Mode B blocker show anything: filler and excuses do not
│   ├── mode_b_records.py        # `state/mode_b.json`: accepted Mode B verdicts, read by the audit and the monitor
│   ├── mode_c_vectors.py        # 48 dev + 48 hidden vectors, memory fills, and the trace of a run
│   ├── mode_c_memory.py         # What each callee can see of memory at the moment it is called
│   ├── mode_c_blocks.py         # Basic blocks, for the coverage
│   ├── mode_c_mutants.py        # Seeded wrong versions, and tags for those that are equivalent
│   ├── mode_c_oracle.py         # 96-vector behavioral judge (48 dev + 48 hidden) + block cov + mutation kills
│   ├── mode_c_callable.py       # Backend on small Python functions, to prove the judge itself
│   ├── mode_c_ppc.py            # Backend for PowerPC: the retail code against what mwcceppc makes; nothing is started
│   ├── jump_ranges.py           # What each way to an instruction leaves known of the registers: an index's bound, its copies
│   ├── jump_tables.py           # Where PowerPC `switch` jumps lead; one that can't be read refuses the function
│   ├── jump_tables_64.py        # The same for x86-64 and AArch64
│   ├── linked_x64.py            # The code of an x86-64 object that nobody linked, as it reads in an image
│   ├── ppc_model.py             # What 32-bit PowerPC integer code does, instruction by instruction
│   ├── mode_c_portpipeline.py   # Backend for PowerPC through PortPipeline's emulator and judge
│   ├── mode_c_zword.py          # Backend for x86-64 and AArch64 through Zword 0.2.7's emulator
│   ├── x86_box64.py             # Backend for i386/x87/MMX/SSE through standalone MIT `dp-x86-interp` (box64 core)
│   ├── pool.py                  # Synthetic constant-pool binder & source policy guard for 32-bit Mode C objects
│   ├── records.py               # `state/mode_c.json`: quarantined Mode C behavioral verdicts and sources
│   ├── wave_bridge.py           # Opt-in `--enable-mode-c` host bridge from `dp.py wave` to Mode C jobs
│   ├── audit.py                 # Quarantine and integrity checks for `state/mode_c.json` in `dp.py audit`
│   ├── zword_run.py             # Zword process lifetime, masked function identities and ABI return registers
│   ├── plants_mode_a.py         # Faults that the lint, the clean-up and the link gate must reject
│   ├── plants_scope.py          # Faults at file scope and in the data of a unit, to reject
│   ├── plants_mode_c.py         # Candidates that behave otherwise, to reject
│   ├── plants_mode_c_code.py    # Faults behind jump tables and in the memory that callees see, to reject
│   ├── mode_plants.py           # All of these in one table, for `dp.py audit --plant`
│   └── __init__.py               # The three ways in which a unit can be finished: linked bit for bit (A), exact in its object where
│
├── projects/
│   ├── bw1/                     # All of the below is for openblack/bw1-decomp alone
│   │   ├── adapter.py               # 5-version Win32 + 4-version Mac PEF adapter for openblack/bw1-decomp
│   │   ├── ninja.py                 # Per-unit compiler commands, flags and PCH from BW1 Ninja edges
│   │   ├── build_plants.py          # Per-unit, module and host-tool selection faults and controls
│   │   ├── layout.py                # Each binary’s symbols_path and splits_path, including embedded PEF fragments
│   │   ├── coff_data.py             # Check writable COFF definitions against source and header addresses
│   │   ├── rank4_plants.py          # Plants for BW1 object placement, score steers, clamps and Mac checks
│   │   ├── compile.py               # Whole units of it for all five builds against one frozen snapshot
│   │   ├── gates.py                 # Its own hashes, lint tools and split coverage, and Mode A's lint beside them
│   │   ├── replay.py                # Read committed BW1 changes through Git and check each against its first parent
│   │   ├── minmax_check.py          # Fails on the hand-written min/max that the project's own minmax-scan.py only lists; writes nothing
│   │   ├── data_lint.py             # Variables at file scope without an address comment
│   │   ├── gate_plants.py           # Planted faults and controls for its gates and variables, for `dp.py audit --plant`
│   │   ├── mac_crosscheck.py        # Its Mac cross-check by command line, required by the strict static and wave gates
│   │   ├── mac_check.py             # Every address comment, declaration and body that a change touches, against the Mac symbols
│   │   ├── mac_absent.py            # Whether a `null` or `inlined` is false: which Mac symbols could be the same item
│   │   ├── mac_usage.py             # Whether such an item should say `null` or `inlined`: what calls it, in the Windows binary and in the sources
│   │   ├── mac_pe.py                # What refers to an address of the Windows programs and DLLs, read as data
│   │   ├── mac_callees.py           # What the Mac body of a function calls against what ours names
│   │   ├── mac_inlines.py           # Which functions of ours are inline on Mac, those of a .cpp file that a header has as `inlined` too, and what they call
│   │   ├── mac_missing.py           # Declarations that a change adds without an address comment, where no other declaration of them has one
│   │   ├── mac_source.py            # Declarations, bodies and address comments of one C++ file, without a compiler
│   │   ├── mac_statement.py         # What one statement of such a file declares: names, pointers to functions, types defined with a variable
│   │   ├── mac_declarators.py       # Each variable of `int a = 1, b[2];` by itself, and the macros without `;` before a declaration
│   │   ├── mac_symbols.py           # What the Windows and Mac symbols.txt name at each address
│   │   ├── mac_types.py             # CodeWarrior's mangled names, C++ types, and whether two of them agree
│   │   ├── mac_pef.py               # The Mac executable's PEF containers as data: code and imports
│   │   ├── mac_tree.py              # Files of a checkout on disk or at a revision, and the lines a change edits
│   │   ├── mac_virtual.py           # Whether a wrong signature is inherited: the virtual of a base class that a declaration overrides
│   │   ├── ref_plants.py            # Planted faults and positive controls for the cross-check of a revision and of overrides, for `dp.py audit --plant`
│   │   ├── split_check.py           # `dp.py bw1-split`: whether a second `dtk coff split` leaves a build's config alone, in a temp folder, and whether a change keeps to its units
│   │   ├── split_inputs.py          # What dtk splits a build from, and for which builds a change of config/, configure.py or its tools made that another
│   │   ├── split_input_plants.py    # Planted faults and controls for it, for `dp.py audit --plant`
│   │   ├── split_pass.py            # What one pass of dtk did to a build's config, and what the passes say together
│   │   ├── split_scope.py           # Whether a change that works on some units edits the symbols of others
│   │   ├── split_cache.py           # The passes over a commit, kept outside of every checkout by commit, build, dtk and inputs
│   │   ├── split_run_plants.py      # Planted faults and controls for the scope, for worktrees without build/ and for the kept passes; `split_input_plants.py` runs them
│   │   ├── split_edits.py           # The line edits of a split pass, and whether another pass made them too
│   │   ├── split_plants.py          # Planted faults and positive controls for it, for `dp.py audit --plant`
│   │   ├── cli.py                   # `dp.py bw1-split` (`--repo`, `--base`, `--build`, `--ref`) and `dp.py bw1-lint` (`--repo`, `--base`, `--ref`, files)
│   │   ├── change.py                # Its files before and after a change, and the units that the change newly calls matching
│   │   ├── lint.py                  # `dp.py bw1-lint`: Mode A's lint, with this project's policy, over what a change touches; units that newly match as a whole
│   │   ├── lint_plants.py           # Planted faults and controls for it and for its places in the gates; `gate_plants.py` runs them
│   │   ├── comments.py              # The comments that it writes itself, by their whole form
│   │   ├── mac_null.py              # The part of `null`-vs-`inlined` that the changed files show without the checkout, and the rules shared with `mac_usage.py`
│   │   ├── mac_data_use.py          # Whether a name in a function body is a use of a global or class `static`, for `mac_null.py`
│   │   ├── mac_null_plants.py       # Planted faults and positive controls for `mac_null.py`, wired into `dp.py audit --plant`
│   │   ├── mac_change_plants.py     # Planted faults and controls for the Mac check: missing addresses, inlined calls, second slots, long command lines; `ref_plants.py` runs them
│   │   ├── mac_unit_plants.py       # The same for a unit's own header that the change leaves alone, and for LHDLL, which Mac has too
│   │   ├── mac_bypass_plants.py     # The same for declarations that a scanner overlooks, comments taken away, unreadable slots, searches in no file and folded numbers
│   │   ├── mac_inline_plants.py     # The same for the calls that an inline function hides, and for the headers of a unit that have another name
│   │   ├── project_copy.py          # Its project files at a commit or as they stand, configured in a temp folder; the shared libraries made again
│   │   ├── link_inputs.py           # Which of its builds are older than their sources, headers or split, the objects in its libraries included
│   │   ├── includes.py              # Which files a source reads through `#include`, from the texts alone, for `link_inputs.py`
│   │   ├── relink_plants.py         # Planted faults and controls for stale objects, a wave's object in a library, and the copy of the project
│   │   ├── relink.py                # Its five Windows builds linked again in a temp folder, against 25 SHA-1s
│   │   ├── judges.py                # Ground A before the real Mode A and Mode B judges
│   │   ├── holdout.py               # Proving Ground A: 50 functions in five builds
│   │   └── __init__.py              # What the folder is for
│   ├── bw1_mac_crosscheck.py    # The old path of `bw1/mac_crosscheck.py`, for scripts that still start it from here
│   ├── base.py                  # ProjectAdapter protocol, its records, and the registry of adapters
│   ├── ninja_graph.py           # The build edges of a `build.ninja`
│   ├── generic_dtk.py           # decomp-toolkit + objdiff + ninja adapter (GameCube/Wii)
│   ├── dtk_layout.py            # The three shapes of dtk projects, read into one
│   ├── dtk_files.py             # configure.py, symbols.txt, splits.txt & config.yml, read and never run
│   ├── dtk_tools.py             # dtk, objdiff and ninja, each with a time limit
│   ├── generic_msvc.py          # Any Win32 MSVC project whose build writes a `compile_commands.json`
│   ├── msvc_layout.py           # Its units, flags, linked programs and linker maps, as its own build describes them
│   ├── msvc_target.py           # The program that a unit has to match: image, names and where each function ends
│   ├── msvc_compile.py          # Any unit compiled on its own with the project's flags, against the linked program
│   ├── msvc_fixture.py          # A small Windows program built by MSVC 6.5 in a temp folder, for the plants
│   ├── msvc_witness.py          # Where a unit's `static` variables and start-up functions are, by witnesses that owe nothing to the function compared
│   ├── msvc_origins.py          # Which functions a reference comes from, as MSVC puts small ones into others
│   ├── msvc_bounds.py           # References that lead out of the variable they name, unless `msvc_reach.py` proves them right; variables that share a byte
│   ├── msvc_values.py           # What a register holds: a variable's address, a number and multiples of unknowns, with the ranges that are known of them
│   ├── msvc_jumps.py            # What a comparison and the jump behind it tell, and which instructions may stand between them
│   ├── msvc_looks.py            # What a comparison of only some bits of a number tells of the number: a mask, a shift, a `char` or a `short` of it
│   ├── msvc_ranges.py          # The ends of what an instruction makes of two numbers, however far away they are, and all that is told of a value where ways meet, gaps included
│   ├── msvc_sums.py            # What sums and multiples tell of the unknowns in them, each alone and several together
│   ├── msvc_state.py            # What the registers, the stack and memory hold at one instruction, and what a write or a call may change of it
│   ├── msvc_parts.py            # What is told of a value by how few bits an instruction takes or leaves of it: a mask, a shift, a division, a `char` or a `short`, with the name that some bits of a value have wherever they are asked for
│   ├── msvc_operands.py         # Where the operands of an instruction stand and what they hold, and which of that the stack was known to hold but nobody knows any more
│   ├── msvc_rows.py             # The rows of numbers that the low bits of a value may be in, whatever a write makes of the others, and what an `or` sets of bits that were 0
│   ├── msvc_types.py            # How far apart the elements of each row in a variable are, as the type records of its unit (`/Z7`) or the name of a `static` one within a function say; records that are cut short tell nothing
│   ├── msvc_elements.py        # What one element of a variable is, and of which rows, as its Visual C++ name says
│   ├── msvc_few.py              # What an instruction makes of how few bits its operands have, or leaves of them, and what a register or a place on the stack holds once a byte or two were written into it
│   ├── msvc_steps.py            # What single instructions and calls do to that, and where the end of the stack is behind them
│   ├── msvc_flow.py             # The same at each instruction of a function, through its branches and `switch` tables, but ways that are never taken
│   ├── msvc_loops.py            # The loops of a function, and where a value that they move starts and which way it goes
│   ├── msvc_counts.py           # The same values told by how often each loop went round, and the most that its comparisons leave of that count
│   ├── msvc_told.py            # What is told of an unknown at an instruction: by the bits that others share with it, by sums, and by the ways into a block where something else met that is asked for
│   ├── msvc_spans.py            # The least and the most that a value can be, on every way that leads to it and through loops: once as a proof, where no sum may wrap at 32 bits, and once as the comparisons alone tell, which only speaks against a value
│   ├── msvc_ends.py             # What such a least or most is made of, and which part of it the rounds of loops add
│   ├── msvc_names.py            # How a function takes its arguments, how many bytes of them are on the stack and how many it gives back in `eax` and `edx`, as a number or as what may be an address, read from its Visual C++ name
│   ├── msvc_uses.py             # What a function does with the addresses it holds: reads, writes, hands on, gives back, stores or loses them
│   ├── msvc_made.py             # What was made of an address or of how far a walk is, by any instruction, in memory, on the stack, as a float or by a function that was given it
│   ├── msvc_given.py           # Whether a function may write into a variable by a pointer that it was given to another one or to an unknown place
│   ├── msvc_back.py            # Whether an address that went into instructions, callees or memory comes back as one: read by, handed on, put away or given back, whole or in a sum
│   ├── msvc_reach.py            # Which distances out of a variable the code proves right: `array[i - 1]`, and a walk that ends there and does nothing behind it
│   ├── msvc_led.py              # Which fields within their variables make an address that is told to leave them: by a register, where ways meet, by the rounds of a loop, behind a search, past a row, or handed on
│   ├── msvc_width.py            # How many bytes of what an instruction loads are ever used, as MSVC reads a `char` or a `short` as four, and whether anybody uses the rest of a register of which one part is written
│   ├── msvc_listing.py          # The compiles that write a listing: the true sizes of variables without a value, and the code with its variables' names
│   ├── msvc_locals.py           # Which instructions use a variable on the stack that nobody has the address of, by the listing of the code, or that this is not understood
│   ├── msvc_trap_plants.py      # Wrong functions that their own unit or a folded one seems to vouch for, and forged `#line`s, for `msvc_plants.py`
│   ├── msvc_alias_plants.py     # Wrong functions whose own `static`s are taken for another object's variable or function, for `msvc_plants.py`
│   ├── msvc_bounds_plants.py    # Wrong functions that leave their variable's bytes, silence who contradicts them, or need a list without objects, for `msvc_plants.py`
│   ├── msvc_walk_plants.py      # Wrong indexes ahead of an array and ends that no loop walks to, right ones in MSVC's shapes, and a path with a space, for `msvc_plants.py`
│   ├── msvc_loop_plants.py      # Wrong functions whose loop passes its end, asks too late or reads with a pointer that is past it, and right ones that come close, for `msvc_plants.py`
│   ├── msvc_slip_plants.py      # Wrong functions with an index, a pointer or a local on the stack that a proof can't know, and right ones that come close, for `msvc_plants.py`
│   ├── msvc_escape_plants.py    # Wrong functions with a pointer that was subtracted and made again, an index that two comparisons leave nothing of, or a moved stack, for `msvc_plants.py`
│   ├── msvc_drift_plants.py     # Wrong functions whose pointer or index gets past a proof where ways meet or behind a call, and right ones that come close, for `msvc_plants.py`
│   ├── msvc_hidden_plants.py    # Wrong functions that hide an address or an index from a proof, by an earlier round, a long sum, a mask, a callee or a wrapped multiple, and right ones that come close, for `msvc_plants.py`
│   ├── msvc_wash_plants.py      # Wrong functions that wash an address or a walk's distance through masks, products, floats, memory or functions that give it back, and right ones that come close, for `msvc_plants.py`
│   ├── msvc_regain_plants.py    # Wrong functions that get back an address or a number that a proof had given up: from memory, from a callee, in parts, by a field of another variable, at the far end of 32 bits or behind a mask, and right ones that come close, for `msvc_plants.py`
│   ├── msvc_split_plants.py     # Wrong functions that read behind a variable where no field alone says so: by a chosen or handed address, a wide read, a moved pointer, a search, a sum that wraps or a number that is no pointer, and right ones that come close, for `msvc_plants.py`
│   ├── msvc_side_plants.py      # Wrong functions that look right as long as only one side is asked for: a sum or column whose most nobody tells, a load that is used as an address, a place on the stack that a function wrote to later, a mask with a number added, and right ones that come close, for `msvc_plants.py`
│   ├── msvc_rest_plants.py      # Wrong functions of which a proof forgets what it knew: what a local holds, a way that leaves an index open, a row that is unknown, the few bits of an index that is brought back, or an earlier value of an instruction, and right ones that come close, for `msvc_plants.py`
│   ├── msvc_open_plants.py      # Wrong functions of which a proof takes for well what it has no answer to: a local in a frame that it does not understand, a number added to an unknown index, a column with an open end or in no row, a mask with a sign, or a register of which one byte is written, and right ones that come close, for `msvc_plants.py`
│   ├── msvc_lost_plants.py      # Wrong functions of which a proof forgets what the stack held: a `short` read back, an index beside a struct that is handed on, the frame of `__EH_prolog`; and those that give back an address that left its variable, and right ones that come close, for `msvc_plants.py`
│   ├── msvc_sign_plants.py      # Wrong functions with an index that has few bits and a sign, by a shift, a mask, a division, a `char` or a `short`, or a loop from an unknown place beside such a one, and right ones that come close, for `msvc_plants.py`
│   ├── msvc_slot_plants.py      # Wrong functions with an index that a call may have changed on the stack, or of which only some bytes were asked for or moved, and those that give back an address in a sum, and right ones that come close, for `msvc_plants.py`
│   ├── msvc_carry_plants.py     # Wrong functions with an index of few bits by a carry, a product, a division or a shift by a number that is not told, or an address that a loop moves and chooses anew in each round, and right ones that come close, for `msvc_plants.py`
│   ├── msvc_look_plants.py      # Wrong functions that ask for some bits of an index only, by a mask, a shift, a `char` or a `short`, or that write only some of a register, and right ones that come close, for `msvc_plants.py`
│   ├── msvc_turn_plants.py      # Wrong functions with a loop whose rounds differ or that starts or ends at a number of few bits, a division by a number below 0 or by a great one, the upper half of a product, or an address that is given back as a float or beside a great number, and right ones that come close, for `msvc_plants.py`
│   ├── msvc_far_plants.py      # Wrong functions with an index that is told to be further away than any program is long, that is asked for by what was made of it, or of which a write leaves some bytes alone, and right ones that come close, for `msvc_plants.py`
│   ├── msvc_step_plants.py     # Wrong functions with a loop whose rounds are told ahead of it or by an inner one, or that give back an address beside an open number, by a local or as a float, and right ones that come close, for `msvc_plants.py`
│   ├── msvc_row_plants.py      # Wrong functions with an index made of what is the same as some low bits, or of which a write leaves the lower bytes, with an inner loop that a sum tells, or with an address read as a float, and right ones that come close, for `msvc_plants.py`
│   ├── msvc_loose_plants.py    # Wrong functions of which a proof lost what it had been told: an index that is the same as some low bits, less a number or multiplied, a lower half written ahead of the upper one, a sum of even numbers, a float that others were given the address of; and right ones that come close
│   ├── msvc_type_plants.py     # Wrong functions with rows whose elements a union, a pointer to a member or a namesake makes look longer or shorter, right ones with the same types, and damaged type records, for `msvc_plants.py`
│   ├── msvc_gap_plants.py      # Wrong functions of which a proof forgets a byte that a write leaves, a gap that a loop keeps, a float that a function may reach by a pointer or what several sums tell together, and right ones that come close, for `msvc_plants.py`
│   ├── msvc_wrap_plants.py      # Wrong functions with a number that wraps at 32 bits or a stack that ends elsewhere behind a call, right ones where ways meet in a loop, and what comparisons tell, for `msvc_plants.py`
│   ├── msvc_plants.py           # Faults that the adapter has to refuse, for `dp.py audit --plant`; needs MSVC 6.5
│   ├── generic_splat.py         # splat + asm-differ adapter (N64/PS1/PS2/PSP/Saturn/GBA/NDS)
│   ├── splat_yaml.py            # The part of YAML that splat's files use
│   ├── wave_judge.py            # A proving wave before the Mode A judge in rounds, until one is accepted
│   ├── waves.py                 # A finished wave for Mode A, with every text as it stood at the wave's first commit; units that newly match are judged as a whole
│   ├── authentic.py             # Real sources that the lint must accept, each with its project's policy
│   ├── worker_adapter.py        # Subtier 6C's worker: a model or a script, with four tools, a budget and a sandbox
│   ├── mwcc.py                  # SDK sources and dtk units through the real mwcceppc
│   ├── holdout.py               # What both proving grounds share: the draw, stubs, scripts and the scan for project names
│   ├── sh2_c_text.py           # C files of an SH-2 game as tokens, and whatever could make a compiler read them otherwise
│   ├── sh2_branches.py         # In which branches of `#if` a name is given, and whether that covers its use
│   ├── sh2_macros.py           # Expands the macros of those tokens, once for each way in which a macro is defined
│   ├── sh2_declared.py         # Which types and names C89 declarations give
│   ├── sh2_splits.py           # Gives a statement that a branch of `#if` divides once for each way
│   ├── sh2_scopes.py           # What a name stands for in its block and branch: type, value or function, and pointers to these
│   ├── sh2_reader.py           # Reads declarations, statements and values in order, and finds undeclared calls and prototypes
│   ├── sh2_operators.py        # Brackets, operators and lists in those tokens, for the reader
│   ├── sh2_foreign.py          # Which names a C file uses or declares that are not its own and in no shared header
│   ├── sh2_compiler_names.py   # Headers, types and runtime helpers that SHC and GNU C bring along
│   ├── sh2_lint.py             # Each type once, names of other files only in headers, no assembler but one pinned header, no unlisted function
│   ├── sh2_manifest.py         # SuperH manifest, image addresses and sizes, Saturn flags or the fixed Dreamcast SHC profile
│   ├── m68k_lint.py            # What the C of a Mega Drive routine must not hold: host pointers, ROM dumps, foreign calls, missing observers
│   ├── m68k_macros.py          # That C with every macro replaced by what it stands for, and macros that may not be
│   ├── m68k_tables.py          # How many bytes of data its lists of values hold
│   ├── m68k_words.py           # How its declarations are read, and the rules on single words: pointers into host memory, variables that outlive a call
│   ├── m68k_manifest.py        # The kit's manifest against a routine's spec: lengths, budgets, overlaps
│   ├── m68k_cli.py             # `dp.py m68k-verify` (`--rom --spec --source --manifest`, `--plant`)
│   ├── sh2_cpu_plants.py       # `dp.py sh2-verify --plant`: wrong CPU flags and SH-2-only instructions compiled for SH-1
│   ├── sh2_cli.py              # `dp.py sh2-probe` (`--image`, `--arch`, `--profile`, `--plant`) and `dp.py sh2-verify` (`--manifest`, `--plant`)
│   ├── ps2_cli.py               # `dp.py ps2-functions` (`--library`, `--shared`, `--find`, `--check`, `--out`, `--plant`) and `dp.py ps2-verify` (`--at NAME=ADDRESS`, `--plant`)
│   ├── x360_lint.py             # What the source of an Xbox 360 function must not have, and the headers that it includes; the headers and vector intrinsics of the kit are allowed
│   ├── x360_hints.py            # The one opcode that a source may emit: `__emit(0x7FFFFB78);`, where the original has a db16cyc
│   ├── x360_preprocessed.py     # An Xbox 360 source as the compiler reads it: the project's own text with all macros replaced, and the lines of the kit that it changes
│   ├── x360_expanded.py         # What no Xbox 360 source may have, looked for once all macros are replaced: selectany, names of a decompiler, types of a header, code in arrays, and in the project's headers and in what it puts into the kit's all that a source must not have
│   ├── x360_bodies.py          # The functions of an Xbox 360 source with their whole heads, and the places in an object as numbers in them, also where a constructor sets its members
│   ├── x360_openly.py           # What a file of the project says openly: the names of the definitions that any other may replace, also by the kit's words for them
│   ├── x360_vectors.py          # Which casts are from the vector macros of 14.00: the compiler gives the text once more without these, and the rest has to be the same
│   ├── x360_vector_values.py    # Whether such a load or store is of a whole vector: only where its value surely goes into one, and not to a reference or a class
│   ├── x360_vector_names.py     # Which names of a project are plain vectors, types of them, or the kit's functions, and which may be anything else
│   ├── x360_vector_statements.py # Brackets and statements for that: what is between declarations or in a function, the members that a constructor sets, where a function has its body
│   ├── x360_text.py            # An Xbox 360 source with the project's headers in it, found as the compiler finds them, and each way that its macros can read
│   ├── x360_macros.py           # The macros of an Xbox 360 source and its flags in the order in which they change, with one choice for each `#if`
│   ├── x360_pieces.py          # C++ text cut into functions, types and variables, with what each one names
│   ├── x360_used.py             # What a piece of C++ text uses: names, members, operators, and types with how far each is used
│   ├── x360_reach.py           # Which vector intrinsics of a source or its headers one function can get
│   ├── x360_cli.py              # `dp.py x360-probe` and `dp.py x360-verify` (`--plant`, `--extra-unit PATH`, `--sibling NAME=ADDRESS[:SIZE]`)
│   ├── skies_holdout.py         # Proving Ground B: 50 GameCube functions, and the Dreamcast build beside them
│   ├── skies_relink.py          # Its retail DOL split by dtk and linked again by mwldeppc, in a temp folder
│   ├── skies_behaviour.py       # Ground B's Mode C: retail functions against the same written anew
│   ├── debug_pair.py            # Ground B's `-O0 -g` build aligned with its `-O4,p` build, and starters from it
│   └── __init__.py               # What each project needs that the pipeline itself must not know.
│
├── ui/
│   ├── status.py                # One snapshot of a workspace: stages, ledger, header requests, RAM
│   ├── monitor.py               # It as terminal text, JSON and one self-contained page
│   ├── server.py                # Read-only HTTP on 127.0.0.1 only
│   └── __init__.py               # The status monitor: a snapshot of a workspace, shown in a terminal or as a page on 127.0.0.1.
│
└── tests/
    ├── binary_fixtures.py
    ├── bw1_mac_fixtures.py
    ├── conftest.py
    ├── test_apple_xbox_formats.py
    ├── test_broker_and_starter.py
    ├── test_bw1_rank4.py
    ├── test_bw1_coff_data.py       # Versioned writable definitions and change-aware COFF placement
    ├── test_bw1_data_lint.py       # Shared COFF definitions and per-unit VC6 iostream storage
    ├── test_bw1_build.py
    ├── test_dossier_constants.py
    ├── test_reloc_initializers.py
    ├── test_bw1_mac_crosscheck.py
    ├── test_bw1_mac_inlines.py     # Recursive overloads and hidden calls in the Mac cross-check
    ├── test_bw1_mac_moves.py       # Header diagnostics when a definition moves between translation units
    ├── test_bw1_change_checks.py
    ├── test_bw1_split_check.py
    ├── test_bw1_mac_null.py
    ├── test_cleanroom_plants.py
    ├── test_compilers_and_polish.py
    ├── test_mwcc_dtk_rank8b.py     # MWCC comment headers, section boundaries and DTK compiler precedence
    ├── test_debug_and_rtc.py
    ├── test_doctor_permuter.py
    ├── test_dual_proving_ground.py
    ├── test_fast_verify_plants.py
    ├── test_formats_and_arch.py
    ├── test_gc_rank8.py
    ├── test_gc_rank8_relocations.py
    ├── test_nintendo_rank11.py    # Synthetic ELF, splat IDs, ARM, Thumb, AArch64 and MIPS32 BE proofs
    ├── test_nintendo_rank11_r1.py # Thumb reachability, MIPS replay, linked ELF extents and ARM interworking
    ├── test_nintendo_rank11_r2.py # AArch64 dynamic write extents and internal/absolute ARM function modes
    ├── test_ps_rank9.py           # Synthetic PPC64, x86-64, MIPS32 LE, PS-X EXE, ELF and SDK proof gates
    ├── test_ps_rank9_relocations.py # EIP-relative operands, MIPS link registers and incoming control flow
    ├── test_header_snapshot.py
    ├── test_mode_a_gates.py
    ├── test_mode_b_object.py
    ├── test_win32_vtable.py
    ├── test_idiom_index.py
    ├── test_modes_and_carbon_lint.py
    ├── test_m68k_verify_plants.py
    ├── test_md_rom_and_m68k_cpu.py
    ├── test_multi_ver.py
    ├── test_orch_attempts.py
    ├── test_wave_rank2.py
    ├── test_phase2_review_plants.py
    ├── test_phase3_hidden_plants.py
    ├── test_phase3_recheck_plants.py
    ├── test_phase3_review_plants.py
    ├── test_rank5c.py
    ├── test_phase4_cli.py
    ├── test_phase5_hooks.py
    ├── test_prepare_cli.py
    ├── test_function_map_and_runtime.py
    ├── benchmark_function_map.py # Offline anonymized answer-key scoring, aggregate counts only
    ├── test_project_adapters.py
    ├── test_reference_proof_plants.py
    ├── test_sandbox_and_orch.py
    ├── test_schema.py
    ├── test_sega_rank10.py       # SuperH placement, pool ownership, relocation kinds and compiler probes
    ├── test_sega_rank10_r2.py    # SuperH relocation boundaries and relocated branch destinations
    ├── test_sega_rank10_r3.py    # SuperH ELF branch addends and pending loader fixups
    ├── sh2_workspace.py
    ├── test_sh2_closing.py
    ├── test_sh2_formats_and_verify.py
    ├── test_sh2_loops.py
    ├── test_sh2_releases.py
    ├── test_sh2_review.py
    ├── test_short_temp.py
    ├── test_sizes_and_reqs.py
    ├── test_slicing_plants.py
    ├── test_stamps_and_locks.py
    ├── test_symbol_gates_plants.py
    ├── test_symbol_matchers_plants.py
    ├── test_symbol_priors_plants.py
    ├── test_tree_plants.py
    ├── test_ui_and_audit.py
    ├── test_v11a_rank1.py
    ├── test_worker_adapter.py
    ├── test_worker_local.py
    ├── test_x360_formats_and_verify.py
    ├── test_x360_expanded.py
    ├── test_x360_names.py
    ├── test_x360_rank7.py         # COFF and LTCG relocations, stored code extents, PE and XEX compiler records, inferred anchor sizes
    ├── test_onboard_align.py
    └── test_wave_frozen_pch.py
```

---

## 4. Core Workspace & State Schemas (`core/schema.py`)

Every target game lives in an external `<workspace>/` folder with `LOCATIONS.md` and `project.json`:

### 4.1 `project.json`
```json
{
  "schema": "decompile-pipeline-project/1",
  "name": "bw1-decomp",
  "adapter": "bw1_adapter",
  "default_mode": "mode_a",
  "primary_build": "BW1W120",
  "builds": [
    {
      "id": "BW1W120",
      "role": "target",
      "format": "pe_coff",
      "arch": "x86_32",
      "binaries": [{"name": "runblack.exe", "path": "orig/BW1W120/runblack.decrypted.exe", "sha1": "bccccbd3a08fe9a5d6cf59cd114e916401abfb51"}],
      "default_compiler": "msvc6.5_sp5",
      "unit_compiler_overrides": {"LH3DP3": "icc5.0.1", "LHLogR": "msvc7.0"},
      "base_cflags": ["/nologo", "/W0", "/O2", "/Og", "/Ob1", "/MT", "/GR", "/G6", "/DNDEBUG=1", "/Zi"],
      "pch": {"header": "src/core/BlackPCH.h", "pch_name": "BlackPCH.pch"}
    },
    {
      "id": "BW1M119",
      "role": "reference",
      "format": "apple_pef",
      "arch": "ppc_32_be",
      "binaries": [{"name": "Black & White", "path": "orig/BW1M119/Black & White"}],
      "symbols_hint": "config/BW1M119/symbols.txt"
    }
  ],
  "header_roots": ["src", "include"],
  "sdk_libraries": ["orig/libs/msvc6.5", "orig/libs/amaths-2.0", "orig/directx7.0/lib"],
  "symbol_priors": ["laptop2:lionhead/[MAC] Black & White [2001-12-22]", "laptop2:dark_engine/Thief 2 [v1.18] [2000-03-27]"]
}
```

`header_roots` are the folders of the project's own headers (not the compiler's). Without it the folders of the builds' `pch.header` are taken. A folder that holds the whole workspace is refused. A `pch.header` is a path from the workspace or an absolute one; if it leads nowhere, it is the end of the path of exactly one file below `header_roots`, so that the workspace may lie apart from the sources.

`ignored_unit_prefixes` (default none) lists third-party units that nobody has to match, such as `"zlib/"`. A unit is ignored if its name begins with one; neither case nor the kind of slash counts. `dp.py prepare` writes no packets for them, says how many functions that were (`ignored_third_party`), and refuses `--unit` for such a unit. Their names still count for all other functions.

Each entry of `symbol_priors` is one of these (a folder of a library must hold an `index.json`):
- another workspace's `project.json`, or the folder that holds it;
- a `pdb-library-root/1` folder on this machine, one of its collections, or one build in it;
- `host:engine/build` or `host:engine`, relative to that host's `pdb_library_root` in `machines.local.json`, or `host:` and an absolute path.

Only the files that a donor needs are copied, to `.work/onboard/library/`, and checked against the catalogue's SHA-256. The clean-room check covers the folder and the resolved path of every file. A host that is not configured or does not answer is a warning.

### 4.2 `SliceRecord` & `FastVerifyResult`
- `SliceRecord`: `{build_id, binary_id, arch, symbol_id, va, size, section, section_alignment, executable, raw_bytes_b64, relocs: [{offset, kind, target_kind, target_name, addend, target_const_bytes_b64, target_relocs, symbol_va?, target_thumb?}], frame_bytes, saved_regs, compiler_fingerprint, gp_base?}`. ARM ELF functions retain Thumb mode as `thumb_32_le` at an even address. Linked ARM and MIPS sites can carry `symbol_va` to recheck their decoded destination after serialization. ARM branches retain the destination function’s ELF mode in `target_thumb` when known. Linked MIPS slices carry `gp_base` only when explicit GP evidence agrees.
- `FastVerifyResult`: `{build_id, symbol_id, exact_bytes: bool, exact_relocs: bool, verified: bool, match_ratio: float, compiled_size: int, target_size: int, frame_delta: int, saved_reg_diff: [str], reloc_mismatches: [str], diff_shapes: [str], elapsed_ms: float}`

### 4.3 `HeaderChangeRequest`
```json
{
  "request_id": "hcr_0042",
  "unit": "WorshipSite",
  "function": "?SaveObject@WorshipSite@@UAEIAAULHOSFile@@PBULHPoint@@@Z",
  "kind": "add_struct_field | fix_vtable_slot | decl_count_window",
  "target_type": "WorshipSite",
  "byte_offset": "0x114",
  "proposed_c_decl": "uint32_t field_0x114_worship_flags;",
  "synthetic_pad": false,
  "evidence": [{"build_id": "BW1W120", "va": "0x0077A140", "insn": "mov eax, [esi+114h]"}, {"build_id": "BW1M119", "va": "0x10248810", "mac_sym": "WorshipSite::GetWorshipFlags(void)"}]
}
```

`synthetic_pad` is `true` for a `decl_count_window` that the tie-break solver made: its declarations are dummies (`_dp_tiebreak_pad_*`) that only show how many real ones are missing. Mode A never writes them into a header: the queue skips them, and applying one is refused with that number.

### 4.4 `LedgerEntry` (`state/wave_ledger.json`)
- `{outcome, match_ratio, closed_builds, attempts, output_tokens, reason, closed_by, matched_source_path, source_sha256, verdict_keys: {build_id: key}, padding_count, header_wave_id, allow_asm, allow_tuning, allow_tu_local_inline, mismatch_class, sem_excess}`
- `header_wave_id` is the content ID of the headers that a match was verified with (of the frozen copies with `--wave`, else of the live ones), and the `allow_*` are its source policy. A match that is taken over or compiled again gets those of the present wave. Older entries lack them and still load. `core/wave/idiom_index.py` shows a match only under the headers that its entry names, and none that was allowed anything.
- `reason` is never empty for a function that ends `UNMATCHED` or `MODE_B_CAPPED`, and `dp.py wave` prints it. All of it is one line of at most 240 printable ASCII characters. After `last check: ` it says what the check of the best source found first (`failure_reason.py`): `V1: compile error: work.cpp(3) : error C2065: ...`, `V1: FormatError: no symbol ...`, `not compiled: ...` for what the policy refuses, or `V1: mismatch, 41.50% match; ...`. A header request's ID, what a worker tampered with and `no compiler here for ...` say it themselves, cut to one such line where they are longer or have other characters: the audit cuts the IDs of the queue in the same way before it looks for one. The last one is followed by the check only if the source gave no object in any build, or was refused by the policy, and leaves room for that. A source from which Subtier 6D can't start, because it does not compile or its object lacks the function, is no failure of 6D: the outcome, attempts and tokens of the wave stay, and the last check says what is wrong. What stands after `last check: ` is no blocker, so it grounds no Mode B in the audit.
- The source of every match is kept in `.work/wave/matched/<safe_id>.cpp`. The next wave takes it without a compile or a token if its SHA-256 is the ledger's and the memo holds a PASS for every target build. If only the keys changed, it is compiled once more before anything else is tried. A match is taken from the ledger only when its own source fails. If the host can't check it, this wave says `RETRY` and the entry stays.

### 4.5 `AttemptRecord` (`state/attempts.jsonl`) and `state/best/<safe_id>[.<policy8>].cpp`
- Each unsuccessful wave records `fn_id`, `header_wave_id`, `outcome`, `best_ratio`, `timestamp_utc`, `best_source_sha256`, `tried_sha256s`, `check_scope`, `is_transient`, `attempts`, `output_tokens`, `policy`, `mismatch_class`, `sem_excess` and `exhausted_6c_scope`. Legacy `detail` stays empty so diagnostics cannot echo worker prose. Tampering leaves no attempt or seed.
- The host takes mismatch flags and surplus opcode counts from the lowest-scoring compiled mismatch. `sem_excess` counts surplus occurrences of each mnemonic relative to the target, ignoring padding and undecoded bytes. A `match_only` steer cannot seed `state/best/` or the idiom index.
- A completed 6C budget or stall cutoff with no gain exhausts that technique under the current check scope. Different headers, build inputs or a new technique stamp reopen 6C. The host still runs deterministic tools.
- Each policy has a best source of its own, in `<safe_id>.cpp` for the strict one and `<safe_id>.<policy8>.cpp` for another, so that a strict wave replaces nothing that only a loose one may use. A wave begins with its own; one of another policy is compiled too if the present policy lets it through and it claims a higher ratio. No link may be on the way from the workspace to these files or the log.
- The next wave takes the best source only if its SHA-256 is that of the newest line of its policy that names one and `source_escape` and `source_doubt` let it through under the present policy. It is then compiled again; the noted ratio decides nothing. A match closes the function as `MATCHED_6A` (`closed_by` is `best_source`) with no token. Otherwise 6B, 6C and 6D begin with it if it comes closer than the starter. If anything is wrong with it, the starter is used as before. An earlier match that new headers undid is only gone on from if it comes closer than the best source.
- A best source that 6D already had under the same `header_wave_id` and `check_scope` (its line ended in `UNMATCHED` or `MODE_B_CAPPED`) is no reason to pass over 6C, even at `>= 92%`.
- `check_scope` is a hash of `header_wave_id`, the policy, the builds without a compiler and the verdict keys of an empty source, which cover compilers, flags, headers, targets and the verifier. Only under the same one does a source in `tried_sha256s` count as a stall without a compile. It is empty, and nothing counts, where the headers have no ID or changed during the wave.
- The wave checks file membership and permissions and caches content digests per file by identity, size, modification time and filesystem change time. An unavailable change stamp forces a fresh digest. The final header check withdraws provisional scopes, exhaustion and dead ends on any difference.
- A compiler that gives no answer in any build (`CheckResult.has_transient`) makes no source a failed one and costs no best source, whatever the other builds said. An earlier match is still refuted by one build that differs (`is_transient` is then false).

---

## 5. Stage-by-Stage Execution Contracts

### Stage 1: Resumable Onboarding & Per-TU Compiler Fingerprinting (`dp.py onboard --until ingest`)
- Writes `.work/onboard/ingest.json`.
- `dp.py map-functions --project project.json [--runtime-evidence capture.json]` writes
  `.work/prepare/function_map.json` for the primary build's first x86-32 PE. The map uses
  integer RVAs, directed caller/callee pairs, and shared-resource membership lists. Virtual
  targets inferred from slot displacements and receiver tables are estimates. Ranking rewards
  lifecycle methods, unmatched siblings and call bridges. Code size and reference density
  cost priority, while observed hits and scene coverage add priority.
- `prepare --runtime-evidence capture.json` uses the same ranking for packet order. Wave
  scheduling puts each strongly connected component of callees before its external callers.
  Rank breaks ties among ready components and within cycles. Only dossiers for the bound binary receive
  observations. No capture is required for ordinary prepare, and neither command uses
  observations for starter synthesis, compiler inputs, matching or verification.
- Observer JSON requires `schema_version` equal to integer 1, the primary executable's
  `exe_sha256` as 64 hex digits, and three arrays, which may be empty. The optional
  `scenes` catalogue and per-record scene lists contain ASCII tags. Tags and field kinds
  consist of alphanumerics and underscores separated by single dots, slashes, colons,
  double colons, at signs or hyphens. RVAs and field offsets are uint32 integers or
  `0x` hex strings. Sample values (including arguments and returns) are finite numbers,
  booleans, null or ASCII strings representing decimal numbers, hex values or identifiers
  optionally qualified with `.` or `::`. Whitespace, markup and role prompts are forbidden.
  Scene names and string samples allow 1–128 characters and field kinds allow 1–64.
  - `hot_functions` holds one `{rva, hits, scenes, callers}` per reported function.
    Hits are unsigned 64-bit counts and callers are function RVAs.
  - `call_samples` holds `{rva, this_vtable_rva, args, ret, scene}` records.
    A null receiver is allowed. Arguments are a list of sample values.
  - `heap_observations` holds one `{vtable_rva, size, fields}` per reported table.
    Each field has a unique in-bounds `offset`, a `kind` tag, `sample_values` and
    `changed_in_scenes` lists.
- Extracts all `target` and `reference` binaries in `project.json`.
- Runs `compilers/fingerprint.py` across every discovered function/TU:
  - Classifies exact compiler family + patch level (e.g., MSVC 6.0 RTM/SP3 variadic cdecl stack-pop merging vs SP4/SP5 `add esp, N`, MSVC 7.0 SEH cookies/prologues, ICC 5.0.1 scheduling idioms, MWCC 1.2.5 vs 2.4.7 epilogue helpers `_savegpr_*`/`__save_gpr`, PsyQ vs EE-GCC vs SNC).
  - Any TU whose detected compiler binary is absent from `compilers/registry.py` is immediately tagged `mode_cap: "mode_b"` with `compiler_gap_reason`, preventing wasted Mode-A link attempts.

### Stage 2: 5-Stream Symbol & Type Unification (`dp.py onboard --until symbols`)
- Writes `.work/onboard/symbols.json` + `state/symbol_graph.sqlite` (or compact atomic JSONL) + `provenance.json`.
- Executes in strict precedence:
  1. **Exact Binary Debug Info** (`PDB`/`XDB`, `pdb2` NB10, `DWARF 2–5`, `STABS`, `MDEBUG`, `PsyQ SYM`, `PEF` traceback, `.map`/`.smap`/`.BINMAP`).
  2. **Embedded Metadata** (`_RTC_framedesc` local variable tables, RTTI class hierarchies + vtables, `__FILE__`/assert macros).
  3. **SDK & Middleware Static `.lib`/`.a` Sweeper** (`sdk_matcher.py`: masked code hash + >=16 unmasked non-padding bytes + unique symbol check + section range affinity + adjacent-object neighbor check).
  4. **Same-Game Multi-Patch & Cross-Platform Aligner** (`cross_build.py`: anchors across patches `BW1W100..CI` and across OS/ISA builds `BW1W120 <-> BW1M119` or `SkiesOfArcadia DC <-> GC` via string xrefs, vtable slot index, float/magic constants, and call-graph isomorphism).
  5. **Cross-Game `Laptop2` Symbol Library Transplant** (`cross_game.py`: gated strictly by `>= 50` blind callee pairs, `>= 90%` callee agreement, `>= 50%` margin over rotated control, `MIN_OWN = 50`, and ambiguity refusal).

### Stage 3: TU Layout & Wave-Frozen Lean Header Snapshot (`dp.py onboard --until headers`)
- Solves TU boundaries, COMDAT sharing (`mark-shared-comdats`), `.rdata$r` ranges, `.bss` `COMMON` reference ordering, and `padding.txt` alignment tables.
- Builds immutable wave `.pch` snapshots per `(build_id, compiler_profile)` in `state/snapshots/<wave_id>/`.
- Generates per-unit projected lean headers (`lean_select.py`) verified by `lean_proof.py` (size, every field with its type, offset and access, bit fields, enumerator values, and the exact order of virtual functions, against the full header tree). What cannot be shown counts as a failure.
- The command freezes the next `wave-NNN` only when the headers, flags, compilers or stage 1 inputs change, and writes `.work/onboard/headers.json`. A build whose compiler cannot run on this machine gets no PCH and is listed under `skipped`. A wave on that snapshot compiles with that PCH.
- Every folder that `base_cflags` includes is frozen with `header_roots`, the compiler's own too, and is part of the wave's key. Frozen compiles read only the copies; a header or source that leads out of them is refused, however the `#include` is spelled. So are an `#include` of a macro, `#import`, `#pragma include_alias` and a `CL6_MAP` that shows an outside path.
- `compile_against_snapshot` hashes the whole snapshot before and after the compile and raises `SnapshotError` on any difference, so that a swapped `.pch` never gives a verdict.

### Stage 4: Twin Clustering, Starter Synthesis & Unit Dossiers (`dp.py prepare`)
- Clusters every function across `target` builds into equivalence classes:
  - **Class I (Byte-Identical Twins):** identical masked bytes + isomorphic relocations across builds.
  - **Class II (Compiler-Variant Twins):** identical source compiled under two known period compilers (e.g., `BW1W100` MSVC 6.4 vs `BW1W120` MSVC 6.5).
  - **Class III (Patch Deltas):** real control-flow/constant diff requiring `#ifdef` version guards.
- Synthesizes starter C/C++ by fusing **Zword `0.2.7`** (fast Rust pseudocode, demangling, class layout) + **warm served Ghidra slot** (`~1 s`) + **aligned reference build pseudocode** (`-O0` debug ELF or PowerPC Mac PEF).
- The head of a starter is the function's real prototype, not the decompiler's `uint32_t f(uint32_t value)` (`starter_signature.py`). First comes the declaration in the frozen headers, read uncut, with their spelling (`bool32_t`, `Town* town`) and without what only stands in a class (`virtual`, `static`, `extern`, default values). The mangled name picks the overload, as `overloads.py` reads it. If the headers have none, or more than one that may be meant, an MSVC name gives the types; if that can't say it either, the draft's head stays. The headers are read as the compiler sees them, without comments and macro definitions. The calling convention is part of the head, and an operator stands as C++ writes it (`operator new[]`, `Hut::operator int()`), in heads and in calls, with a prototype or without. A conversion whose type nobody can name has a plain name made of its symbol. A declaration is read by its parentheses up to its end (`starter_declarator.py`), so `void (**Handlers(int which))(int)` is whole; one that has anything else in it is no prototype. A macro ahead of a declaration is replaced by its text if a header defines it as plain words, and a declaration with a word that nobody defines is not used. A member that is `__cdecl` or `__stdcall` has `this` as its first stack slot, so the draft's first parameter is the object and not the first declared one; the address of a returned object comes after `this`. Each parameter of the draft gets its place from the convention and the register or slot that it names, not from its number (`starter_places.py`): a `__fastcall` that never reads `edx` and a `static` that Ghidra calls `__thiscall` move nothing. The body takes over the declared names, and where the draft used another type it has a cast (`starter_body.py`). Comments and literals are never edited.

The `prepare`, `wave`, `onboard` and `verify` commands accept either a project file or its directory. A missing `project.json` in a directory gives exit 2.

`dp.py prepare --project <path> [--unit <unit or class>] [--wave <wave_id>] [--no-ghidra]` writes `.work/prepare/clusters.json` and `index.json` on full runs. Scoped runs write `units/<unit>.json` and leave the full index and clusters alone. Both write per-function dossiers, starters and available reference disassembly. The first usable reference with an exact or unambiguous neutral name supplies the listing and decompiler input. SDK filenames and content hashes govern reuse of `symbols.json`. Types come from the asked wave, else the wave of `headers.json`, else the live headers. Without Zword the drafts come from the disassembly. For a function without a class only its own declarations are taken from the headers, at most 64 lines and 16 KiB, and only a few functions ahead of the one that is being written are held in memory. `dp.py prepare --plant` runs the Phase 3 planted faults and those of the idiom index. Where Zword will run, the RAM brake is waited for (up to 60 s) before any program is read: a host that stays above it ends the command with exit code 4 within about a minute, and not after minutes of loading.

`dp.py gate --starter-rate --starters <folder>` compiles each `starter.cpp` in a private directory using the host C++ compiler. The gate requires a nonempty sample and at least 95% successful object builds. It does not link or execute the objects. With no folder it synthesizes 20 small self-contained starters. The planted run checks 20, 19 and 18 successes out of 20.

`dp.py gate --replay --repo <checkout>` runs BW1 Mode A lint on the latest three first-parent PR commits and their first parents. Use `--limit N` or repeat `--ref COMMIT` to select the sample. It reads Git objects, ignores working edits and never runs project scripts. A ban fails the gate. Missing revisions and empty checks give no verdict. `dp.py gate --plant` runs the synthetic replay, starter threshold and Xenon switch suites. Add `--replay` or `--starter-rate` to select one of the first two.

**Command:** `dp.py verify --target <object or linked program> --compiled <object> --symbol <name>` compares one function; exit code 0 is a match, 1 a mismatch, 2 unusable input.
- `--symbols <map | symbols.txt | symbols.json>` gives a linked target its names, addresses and sizes, so that `--va` and `--size` are not needed. `--project <project.json> --build <id>` takes the build's first program (unless `--target` is given) and that binary's `symbols_path`, falling back to the primary program's `symbols_hint` for that program alone, else what `dp.py onboard` wrote last to `symbols.json`, which has no sizes. For a `symbols.json` of several programs `--build` is a build or a key such as `BW1W120/game.exe`.
- A loop's end is `Infos+0x2ee0` in a compiled object and the next variable in a split one. The two are one address only if the list has exactly one address for each name, the sums are equal, and each offset is within 0 and the known size of its variable. Variables in different kinds of memory match only where one ends and the other starts. A name with several addresses, such as a `static` constant of a header, is refused with "ambiguous target symbol": an object does not say which is meant, but the linked program does.

### Stage 5 & 6: `< 50 ms` Fast Verifier & 4-Subtier Matching Loop (`dp.py wave`)
For each claimed function/unit (working inside `C:\tmp\dp-<8hex>` against read-only wave `.pch`):
1. **Subtier 6A (`0` tokens, `< 1.5 s`):** Compile starter C/C++ (or sibling twin port) across all active versions in parallel via `multi_ver.py` + `fast_verify.py`. If 100%, auto-close all twin versions. The best source of an earlier wave (§4.5) is compiled too, and the closer of the two goes on. If `>= 92%` byte similarity with matching CFG, jump straight to **Subtier 6D**, unless 6D had that source before (§4.5).
2. **Subtier 6B (`0` tokens, `1–5 s`):** Deterministic compiler pre-probes (inline-budget/pragma sweep, calling-convention flip `__stdcall` ↔ member `__thiscall`, float-contract flag check). If 6A was `>= 75%`, one round of the Doctor comes before any model tokens are spent.
3. **Subtier 6C (`15–90 s`, strict token & 2-stall cap):** Locked-down worker agent in `core/worker/sandbox.py` (read-only hashed `check.py`, `dossier.md`, `lean_context.h`, and `target.asm` with the whole disassembly; only `work.cpp` writable; lean constant system prompt; hard output-token cap). Stops immediately on `100%` match, `>= 85%` near-miss plateau (a session that begins there goes on until a gain of its own is followed by a stall), **2 consecutive attempts that gain less than 1 point**, 5 attempts, 12,000 output tokens, or a `HeaderChangeRequest`. The first turn is already told what the host's check said of `work.cpp`. `dp.py wave --local-provider {ollama,lmstudio,llama-server} --local-model <model> [--local-url <url>]` gives the turns to a model on this machine (`core/worker/local.py`); without them no worker is asked.
4. **Subtier 6D (`0` tokens, `5–45 s`):**
   - `matching/doctor/doctor.py` classifies the exact instruction/register/frame diff (`bool-result`, `exit-order`, `store-run`, `ftol`, `hoisted-load`, `reg-swap`, `const-fold`, `setcc`, `r_self_this`, `r_store_via_ref`, `minmax`, PPC `cror`/`fmadds`/`lwzu`/const-slab) and applies targeted AST rewrites first.
   - `matching/doctor/permuter.py` runs `compile_many` (`8–16` variants per single compiler startup) guided by the Doctor's top candidates.
   - `matching/doctor/tiebreak_solver.py` solves multi-version compiler tie-breaks mathematically (e.g., intersecting valid `mod 64` symbol-numbering windows across all 5 `bw1-decomp` versions or cumulative-IL brace padding before x87 inlined calls). If only dummy declarations close the function, it is no match: the outcome is `HEADER_REQUEST` with the number that is missing.

Before any wave writes, the host recompiles up to eight matches and four same-scope near misses without consulting the verdict memo. A discrepancy gives exit 2. `--skip-calibrate` omits the control compiles. A completed nonempty wave with zero matches gives exit 1.

Rules for a match, in every subtier:
- The source keeps to `core/worker/policy.py` as written and as preprocessed. It has no control bytes but tabs, line ends, form feeds and vertical tabs, as compilers differ in which others they skip around a `#`, and no carriage return without a line feed, which ends a line and a `//` for CodeWarrior; not even one that the unit had before, which MSVC may have read as part of a comment. It gives no `#line`, and `__LINE__` and `__FILE__` no other meaning. That is read after trigraphs, joined lines and comments, and `expansion_refusal` asks it too: a `#line` could make worker text pass for a header's. In a whole unit with a baseline, a `#line` that was there may stay as it was, unless it names a header or takes its file from a macro. `--allow-asm <function>`, `--allow-tuning-pragmas` and `--allow-tu-local-inline` (helpers of the source's own that leave nothing in the object) loosen this, and such a PASS has a key of its own.
- A source may not include itself or another file of the compile's folder, under any name that Windows knows it by. After `/E` (or `-E` and `-M`) all text counts as the source's own unless it comes from a sealed or hashed header. A file that nobody hashed is refused.
- Every folder and file that the flags include is frozen or hashed (`core/wave/headers.py`), in `header_roots` or not, with or without `--wave`. Relative ones get their full path first. The hashes are part of the verdict's key and are taken again before a match counts; a difference is `TAMPER`.
- `lean_context.h` is written from the host's sealed bytes for each compile and checked after it; a difference is `TAMPER`. A worker is never told a path of the host's `.work`.
- The object defines the function and nothing else that others can see (`core/worker/object_audit.py`). An inline function, a template instance or a static member in it must come from a header, not from the source (`core/cxx/source_definitions.py`): its qualified name is defined in the expanded text of a hashed header, and nowhere in the source's own but for the function itself. `selectany`, explicit instances and variables of each thread are refused. What the object of an empty source also holds, because a header that the flags force on every source (`/FI`) defines it, is not the source's own.
- In a whole unit with a baseline, every declaration of the source's own but the function's definition stands in the expanded text word for word as in the baseline, literals and pragmas included (`core/wave/unit_lock.py`): functions, helpers, variables, enums and classes. Only blanks, comments and pragmas without effect on code may differ. Every header stands where it stood and expands to the same text, and none is new, in the function's body neither. The baseline is read with the line numbers that the same text has in the new source (`core/cxx/unit_lines.py`), so that `__LINE__` behind a longer or shorter body, other blank lines or comments is no difference. Its object gets the numbers of the file's lines, and its expanded text those of the preprocessor, which MSVC counts otherwise where a `\` joins lines. The preprocessor is asked for these with a probe whose name is random each time; an answer that is there twice, out of order or missing (unless an `#if` skips the whole branch) refuses the source. Within parentheses, which may be a macro's, a number can't be moved. A `static` that the baseline's source or a header of it defines and its object lacks, because nothing referred to it, may appear in the new object, unless the source adds an overload of its name. Of several overloads the parameters say which is the function (`core/cxx/overloads.py`): those of its symbol, against those that the text writes with every typedef followed, a `const` behind them, the arguments of templates, and the classes and namespaces around it, by the names that a typedef, a `using` or a renamed namespace stands for. A template and a member of one may be the function too, as the symbol may be that of an instance: such a one always leaves something open, so that a function whose types are all told goes ahead of it. If the symbol says that it is that of an instance, no plain function is meant, nor the other way round. Each name is looked up from the scope that it stands in, and from ahead of the place where it does (`core/cxx/written_scopes.py`). A member of an instance has the arguments for the parameters of its template (`core/cxx/written_names.py`). If the text has another template of that name for some of them, something is told of its members, a class too, only if all of these surely are other arguments (`core/cxx/open_types.py`). These are read under the qualified name that the other template is written with, so that `N::Byte<257>` is judged by what the `Byte` of `N` takes. The qualifiers of an array are those of what it holds, so that the `T[4]` of a `const int` is a `const int[4]`. What a function takes is read with each parameter of a template as the symbol has it: those of the class around from the arguments of its instance, each at its own place, and those of a template of functions only if the symbol says them. CodeWarrior always does; MSVC 6.5 writes none into its name, nor has it an order between such templates, so of `f(T (&)[4])` and `f(const T (&)[4])` none goes ahead there. MSVC 6.5 drops the qualifiers of a function or reference type. CodeWarrior keeps those of a function, so that the `const Fn a` of an `int(int)` is `PCFi_i`, and those of a reference if its name depends on a parameter of a template there: the `X<const T>` of an `int&` is `X<CRi>`, which is not `X<Ri>`. The `const` and the `volatile` behind a member function both count for both compilers. A class has as a member each declarator of a statement, and what is declared by the name of a function type. CodeWarrior takes `template<> int X<int>::f(int a)` for an instance of a template `f` in `X`, if no other `f` of `X` takes the same; if that can't be told, both stay possible. A parameter of a template hides every meaning of its name in the head that it stands in, ahead of a `::` too, while one of a function is an object, which hides no type and nothing ahead of a `::`. One of a class template is hidden by what a base of the class has. Behind the braces of that class, as in `template<> int R<float>::f(P a)`, MSVC 6.5 still sees it and CodeWarrior sees what is around, so it is told only if both have the same. A comma between the `<` and `>` of a template parts no declarators. An enumerator, a function or a variable hides a type of its name where a template may take a number, and a `struct V*` of which no class is seen declares one of the namespace around, wherever it stands: in a parameter, a cast, an enumerator's value, a default of a template or behind a `using V2 =`. Which numbers a template takes is told for each template by its scope, not by its name alone. A number is only told from another if the type of its parameter holds it as it is written: the 2 of a `bool` or the 257 of an `unsigned char` is a number, but not which. So is `K*J` of a value, which is never a pointer. A `<` that compares and a `>>` that shifts close no list of a template: which sign does what is told by what can stand at its place in the whole head, at any depth (`core/cxx/head_angles.py`), and where both readings of a `>>` are possible, it is a shift, as in C++98. Where the names ahead of a `<` have to tell, one opens a list if all that its name may mean are templates, of functions too, and compares if none may be one; else the type stays open. Every part of the check reads a head alike. The name of a parameter is that of no function, nor is the type that a function gives, as the `S` of `S (*f(int a))(int)` (`core/cxx/declarators.py`). A number hides a class of its name from further out if the text declares it ahead of the function. A friend that a template defines is a function like any other, and what it takes is looked up in its class. What a text declares is filed by name and scope, so that the time to read a header grows with its length only. Two types that stay open are never taken for the same. What else its head names, such as the type it gives, tells nothing. A type that the text does not declare rules nothing out. Where two are left, a public function is none that a declaration says is `inline` or `constexpr`, in its class or ahead of it, or `static`, which in a class says nothing of that; if it still can't be told, no change of either passes.
- A map lists no `static` variables. Their addresses come from other functions of the unit (`projects/msvc/witness.py`), never from the text that is compared: a function that took it in, as `/Ob0` tells, is no witness, nor is one with another reference that is wrong. No byte of a `static` is one that the map gives to a name, or lies within another object. One that no function vouches for is only known behind another one of its section, with no other object's name between them: ahead of the first may be the end of a public variable, whose size no map tells. A reference by such a name counts only from its first byte to its end, and not where the map names another variable, whatever else the function refers to: the end pointer of a loop over an array that nothing else vouches for stays unproven. Nobody is believed of two variables that share a byte, at any address that somebody gives for them, nor of a section that would be longer than the compiled one, unless the map names both of its ends, or have another object's name in it. No caller silences a witness: one that it takes in vouches for nothing, but still contradicts. An object without a name of its own between those of two others is only there if it was linked between them. Where a `symbols.txt` names no objects, a public variable is the unit's own if the unit defines it, else another's. No reference may leave the bytes of a variable that the unit defines, `static` or public, vouched for or not (`projects/msvc/bounds.py`). Two shapes are left, and what the registers hold has to prove them, followed from the function's start through its branches (`projects/msvc/flow.py`). A distance ahead of the array (`array[i - 1]`) needs a register that brings it back: the least index that comparisons, a `switch` or the rounds of a loop leave has to be within the array (`projects/msvc/spans.py`), or, where nothing at all is known of the index, the distance is no longer than one element (one of each kind for a table of rows), as indexes may count from one; the array has two elements or more. A number that was added to an unknown index before ways met brings nothing back: that the sum is not below 0 is no proof, as the index may be any other variable's. A least index with an unknown part proves nothing, but for a table of rows of which the column is known to lie in its row. A comparison also tells which numbers an unknown is not, in whatever order the comparisons stand, and with or without a sign: `v <= 1` and `v != 1` leave no index that counts from one. What is subtracted needs a known most, and a loop that goes down a comparison that stops it in the array. Where the distance only makes a pointer, all that is done with an address in that variable is asked for the same (`projects/msvc/uses.py`): what is read by it, given to a function, given back or stored. One that is lost, as in a sum with another unknown, refuses the reference. What an address was subtracted from still counts as one, as the address can be made from it again; only the distance between two of the same variable does not. The end of a walk is a number in a `cmp` whose other side starts in the same variable and is only moved up by a loop (`projects/msvc/loops.py`), which goes on where that comparison says `<`, or `!=` if no step can pass the end; between the two stand only instructions that are known to leave the flags alone, as a shift by a number that may be 0 is not (`projects/msvc/jumps.py`). All that is read or written by that pointer, or by one made from it, has to be in the variable, in the loop and behind it, with the whole length of a `rep`, and so has the element at an address that a function is given. Any part of it that is unknown or has no known most refuses the walk, so that one which reads before it asks needs a known start; one that is known to start ahead of the variable is refused too. A place that every round moves by the same step is told by the loop's count (`projects/msvc/counts.py`), so that a counter bounds the pointer that moves with it. No reading of the next element in the last round is let through, whatever the present one says. A reference within its variable is asked for as well: all bytes that are read or written there have to be the variable's, but for those of a wide load that nobody uses (`projects/msvc/width.py`), and no address made from it may be told to leave, by a register beside the field, on one of the ways into a meet, or by the index that a search leaves behind when it found nothing (`projects/msvc/led.py`). A load that takes part in an address is used with all of its bytes, and a register of which one part is written still holds what the rest was made of, unless nobody uses that rest again, as the name of a function tells of what it takes and gives back. A mask, a shift, a load of fewer bytes into an empty register or the answer of a comparison tells the most of an index as a comparison does, on each way into a meet as well, and proves its ends as well. A mask with a sign, as `sbb` of a register with itself or a shift by 31 makes it, is -1 or 0. What a shift with a sign, `movsx`, `cwde`, `cbw`, a mask over few bits, a division by a number, or by one whose ends are known to be above 0, a product, a sum with a carry (`adc`, `sbb`) or a shift by `cl` leaves of numbers whose ends are known has both of its ends told, below 0 as well (`projects/msvc/parts.py`); only a shift by 4 or less of a wholly unknown number tells nothing, as both ends are then further from the variable than a program is long. The low bytes of a value are a number of their own: what `cmp ax, 5` asks still holds for the `short` that is read back from the stack later on, and is moved with it by `inc`, `add` and the like as long as that does not wrap. So are the other bytes, wherever in their four they stand, as two `short`s in a struct do. A write above the lower bytes leaves all that was told of these, on each way and in each row of numbers that the whole was in (`projects/msvc/rows.py`), and an `or` that only sets bits which were 0 is a sum. What is told of some bytes tells nothing exact of the whole: an index of which only some were compared, or of which the upper ones were read or some were written on the stack, is no unknown one either, and refuses the reference. It counts only if the instruction had made no more bits whenever it was gone through. A field or a type with room for more than the array has elements, a `char` with a sign among them, or a masked index of which one is subtracted, thus refuses a right function too: nothing in the code tells the two apart. That an index is the same as some low bits, as `v == (w & 15)` asks, does not tell that it gets to 15: where it stands in the array as it is, only its least counts. It does if its array has elements just as long as the index is multiplied by, as the type of the variable says (`projects/msvc/types.py`, from the same compile with `/Z7`; the members of a union that share bytes have to agree, a pointer to a member is as long as its class makes it, and a record that is cut short tells nothing of any variable), and if less is taken off it than its first element has. All that is made of it, added to it or counted from it still has both ends, and so has all of it where that type is not known. Of an index that neither tells anything of nothing is said. A least or a most only proves something if the exact sum it is of can't leave the numbers of 32 bits, for which its other end has to be known on the same way, and a column only if both of its ends are, on each way into a meet, where a number that a way sets counts as told, and one that a loop moves has to be in its row where it starts and where it is told to end, with all bytes that are used there. A loop whose end nobody tells leaves the column open. Where what is told is no column of the row that is unknown, it still has to fit into the variable, and so does the whole way that the rounds of a loop move a pointer from an unknown start, whatever else is told of a part of it, also where that pointer is chosen anew in each round by a meet within the loop. An index that is brought back by a number has to have a known most on each of these ways, too. A reference ahead of its variable is held against all that is told of its index on any way, as one within it is; what comparisons tell of one that may is still held against it. What is compared with a place in a variable may be any number: a jump with a sign and one without tell different things of it, and only a pointer that starts in the variable and never steps past that place is known to be on one side. A place more than 64 KB from its variable tells nothing, as it may be past either end of the program's 2 GB. An address that was put in memory is no longer the same behind a call, and neither is a place on the stack once anybody was given an address there: any function behind that may have put there what it was given. What a function does with an address that it is given is not looked into, but what it gives back may be any address: it may not be read by, handed on or given back in turn, in `eax` or, by a function whose result has more than 4 bytes or whose name does not tell, in `edx`. What is read as a float is one only where a variable is read whose own name says so, and only if the function neither makes the address of that variable nor writes anything else there: from the stack, by a pointer, or behind a call that was given a pointer to floats, or one that leads on to a place nobody knows (`projects/msvc/given.py`), it may be an address that was put there. A function whose own name says that it gives back a number may pass on a number that another one gave it. In a sum that it gives back each term counts for itself, however many there are and whatever they are multiplied by: one that is not known to be a number may be the address. What a function wrote into a local or into an element of the very array of numbers is taken for a number there, as nothing in the code tells it from one. A jump to another function is a call of it and a return. The same end may also be asked for ahead of that loop, with the value that it starts with, if only one of the two answers leads into the loop, and of its very pointer in it and behind it, not of another one that started or moves apart. What an address stands for where ways meet is asked of each way: it counts as one if it is one on any of them, however many meets deep, and an address that is in a number twice is none that is known. A way that contradicts what is known is never taken, by a comparison, by the count of a loop or by what a sum or a multiple can be, and what its end holds is left out; what is known behind a meet is also asked of each way into it, and one that contradicts it is left out too. Where the stack ends behind a call is told by how the function takes its arguments and how many bytes of them its own name gives, not by what was put there (`projects/msvc/names.py`, `projects/msvc/steps.py`). Behind a function without a name, or one whose name leaves the bytes open, as `@f@8` does (it counts what is given in registers as well) and a class given back does, nobody knows where it ends, and all that is held there is lost unless `ebp` still tells where it is; the helpers for 64 bits (`__alldiv` and its like) take 16 bytes. A register is only saved, and no argument, the first time that `ebx`, `esi`, `edi` or `ebp` is put there as the caller left it. An address on the stack that is written over or read in part, or that only one way into a meet has put there, is lost as well; `__chkstk` and `__alloca_probe` move it by the bytes in `eax`, and nobody knows where to if that is no plain number or the end is aligned as well. What the stack holds is known until its place may be written: once the address of any place on it was taken (`projects/msvc/state.py`), every call and every write by an unknown address may do so. Only a variable that no instruction makes the address of keeps its value, as the listing of the same code names the variable of each instruction (`projects/msvc/locals.py`); every proof is made with it, as an index that a local holds would else pass for one that nothing is known of. The listing also gives the place of each variable, so that an argument that is built below them, or `esp` itself in a register, is none of them, and `ebp` is only a frame where the function or `__EH_prolog` sets it as one, but for its handlers of exceptions, which always have it. A variable whose address only another way takes keeps its value as well. A function that is not understood is not one without variables: an unknown that it reads from the stack then proves nothing, and neither does one that is read, whole or in part, from where the stack was known to hold something that nobody knows any more: that is no unknown index, but one of which the code may tell more, and refuses the reference. A place that was only lost because a call or a write may have changed it still speaks against the reference with what it held before, on each way that led there, but for what later comparisons contradict, and proves nothing by that. An end further on is that of a walk over a field, and as far behind the array as the field stands in its element. An end that is loaded and walked down from is refused. Sizes in `.bss` come from the listing of the `/Ob0` compile (`projects/msvc/listing.py`), as MSVC 6 leaves the place of an unused `static` there without its name. And a `static` whose address is not known hides any namesake of another file. `_$E<n>` stands for the program's only if all that it refers to is the same. A name in an unnamed namespace belongs to the unit whose path it holds, as the map gives folded functions the object of only one; that path may have spaces, in the map, a `symbols.txt` and the listing (`MSVC_NAME` in `symbols/readers/map.py`). Ahead of `PROC` and `ENDP` the listing of MSVC 6 spells it without the `%C`.
- Every target build was compiled. If one has no compiler here, the outcome is `MODE_B_CAPPED`.
- Only a compile that gives another result takes an earlier match away. If the compiler runs too long, crashes or can't be started, or the kept source can't be read, the outcome is `RETRY`: no token is spent, the ledger keeps the match, and `dp.py wave` ends with exit code 4.

### Stage 7: Wave Commit Gate & Out-of-Band Header Refresh
- Every `N` matched units (default `25–50`), `modes/mode_a/linked.py` runs the full project splitter + linker (`dtk` + `lld-link` / `mwldeppc`) across all target versions, verifying exact `build.sha1` hashes, `0` broken item matches, `0` placeholder names, `minmax-scan`, and `clang-format`.
- The lint refuses an `inline` definition of `HeaderClass::Method` in a source file: it belongs into the header. What stood there before the wave, and methods of a class that the source defines itself, pass.
- Queued `HeaderChangeRequest` items are batch-reviewed, tested on every build with all classes that depend on the changed ones (`<= 15 s` for the whole batch), and committed into a fresh wave `.pch` snapshot. A slot change is refused while a nested, template or twice-defined class that may override it can't be shown; a `decl_count_window` may add only forward declarations and plain `extern`s.

---

## 6. Distributed Execution Across Local + `Laptop2` + `MAGNUS`

`machines.local.json` allows `core/wave/orch.py` and `compilers/registry.py` to dispatch stateless `compile_many` + `fast_verify` batches and consult remote read-only corpora without copying 150+ GiB across machines:
- **Fields of a machine:** `host`, `machine_id`, `compilers` (id to path), `pdb_library_root` (the library's path on that machine), `pdb_library_mount` (the same folder as seen from here; without it `ssh` is used), `ssh` (alias, default the host's name) and `python` (default `py -3.12`; only `py`, `python`, `python3` or the full path of a `python.exe`, with an optional version flag). A `machines.local.json` beside `project.json` says which machines the project uses and where their library is (`pdb_library_root`, `pdb_library_mount`); `ssh`, `python`, `compilers` and `machine_id` always come from the repository's own file.
- **Main Machine (`D:\DecompilePipeline`):** Orchestrator, Zword `0.2.7`, `dp-x86-interp` (MIT `box64` i386/x87/MMX/SSE Mode C runner), warm Ghidra slots, local `C:\Projects\Phangrade` SDKs/maps & `External\` corpus.
- **`Laptop2` (`a0971f9c-744c-43ef-8c87-1d131c4f18bd`):** Hosts `D:\bw1-decomp` (Proving Ground A) and the **242-build / 147-engine / 151.8 GiB** PDB & Symbol Library (`D:\Workspaces\samuel_DevTools\Dev-Tools\PDBs`).
- **`MAGNUS` (`ac48de86-f5d1-4842-90e6-8a7e75ecc144`):** High-core parallel worker & ASan/oracle verification node.
