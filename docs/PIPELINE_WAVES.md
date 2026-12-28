# Readiness for indexed matching waves

Baseline d9d1329. The CLI already enters the orchestrator and seals the check
specification in memory. The following gaps occur before an exact verdict.

* Ingest has no input for a packed MWo3 overlay or a part-qualified worklist.
  Four overlays share 0x4d0c00. A single VA dictionary would conflate them.
  The pass 50 ledger supplies open status, unlike the original discovery TSV.
* The Win32 tables supply sizes and Mac-derived signature hypotheses, including
  contradictory stack cleanup. They are neither debug files nor MSVC linker
  maps. The generic MSVC adapter expects an existing source build. The readable
  v1.2 merged PE is the analysis input. Retail .text is protected.
* Mapping requires an x86 PE. Prepare only uses map order with runtime evidence.
  Neither path offers a bounded ranked selection by size and ledger status.
* The catalogue and local PS2 roots resolve all six requested builds. The VC71
  bin directory needs an explicit local mapping. The shell has no license
  variable. multi_ver preserves it when set and SandboxExec replaces only
  temporary paths. The wave treats mwps2 as a slash-option driver and its
  expansion audit recognises only the PPC CodeWarrior driver.
* The doctor has VC7 rules but no EE pack. The generic check cannot distinguish
  overlay ownership or apply ps2-verify's relocation checks. The VC6 declaration
  solver does not apply to either compiler. A draft that fails to compile cannot
  supply a diff for the batched search. A wave's per-function verdict is
  insufficient to prove a linked image, source types or Mode C behavior.

Baseline checks passed with Python 3.12, the five dependency pins and 943 modules.

## External inputs

The PS2 workspace is D:/PhangradeWork/ps2_slai. Its two SHA1-pinned inputs
are the ELF and packed overlays. All 6,759 historical source references in
the pass 50 worklist resolve. The discovery list is a separate earlier input.
The 1,529 open rows total 1,560,660 bytes.

The Windows workspace is D:/BW2/dp_workspace. The project uses the readable
image identified by the function-list analysis. LOCATIONS.md identifies the
separate protected retail image. The compiler registry resolves msvc7.1 from
the local VC71_3077 bin directory. The historical pass 52 inventory and
supporting evidence are in D:/BW2/Analysis/dp_prior. None of the historical
counts represent new verdicts.

## Pilot on 2026-12-28

The indexed path binds each PS2 range to its part, ranks direct calls across
the main program and overlays, and rechecks exact candidates against the
original pinned bytes and relocations. Main and three overlays supplied sure
ranges. Seven uncertain rows were excluded, leaving 8,281 mapped functions,
1,528 initially open and 24,944 calls. The three highest ranked open functions
in the 200–600 byte range totalled 808 bytes.

For VC71 the importer checked 27,274 signatures against starts and sizes,
excluded 92 cleanup conflicts or ambiguities, and filtered by function grade,
kind and inventory. Of 22,906 mapped functions, 10,925 were initially open.
The six selected functions totalled 237 bytes. Four reviewed member callee
bindings were checked against the signature and return instructions.

Commands below use the external project directory as P. For waves 003 and
004, N/L/H were 3/200/600 on PS2 and 6/8/48 on Windows. Wave 005 used 2
and 5 respectively, with the same size bounds. Ranking skips closed entries,
so repeating prepare after a match changes the selection.

```
python dp.py onboard --project P --until headers
python dp.py map-functions --project P
python dp.py prepare --project P --wave wave-NNN --limit N --min-size L --max-size H
python dp.py wave --project P --wave wave-NNN --json
```

Raw drafts yielded no usable object comparisons. For 004 I wrote individual
typed C++ candidates from the dossiers and supplied working labels externally.
Wave 005 rechecked the remaining candidates after the member binding fix.
Headers were frozen without a PCH. Maximum dossier sizes were 6,465 bytes
on PS2 and 1,721 on Windows. Time covers the wave command alone, excluding
preparation and manual edits. Compiled counts require a completed comparison.

| Target and wave | Compiled / prepared | New exact functions | Exact bytes | 6D closed | Wall s | s/function |
|---|---:|---:|---:|---:|---:|---:|
| PS2 003 raw | 0/3 | 0 | 0 | 0 | 1.250 | 0.417 |
| PS2 004 typed | 3/3 | 1 | 232 | 0 | 11.165 | 3.722 |
| PS2 005 retry | 2/2 | 0 | 0 | 0 | 9.691 | 4.845 |
| VC71 003 raw | 0/6 | 0 | 0 | 0 | 3.105 | 0.518 |
| VC71 004 typed | 6/6 | 1 | 27 | 0 | 3.018 | 0.503 |
| VC71 005 bindings | 5/5 | 4 | 167 | 0 | 13.723 | 2.745 |

Each workspace records initial_wave.json, typed_wave.json, retry_wave.json
(PS2) or binding_wave.json (VC71), and independent_verify.json. Zero-match
runs returned exit 1. All six unique closures occurred at 6A, including four
saved candidates recompiled with corrected bindings. No historical sources
or repeated attempts count toward the totals.

* PS2 **1/3, 232 bytes**. Independent ps2-verify returned MATCH_EXACT for
  InitializeSprite at main 0x1cc950 with b52, `-O3,p -Cpp_exceptions off`,
  ResolveTexture=0x1cb190, SetSpriteRectangle=0x1cca80 and SetSpriteTint=0x1cca40.
  No bindings were unproven. AllocateEntry (main 0x207400, 272 bytes) reached
  57.89% and InitializePanel (towndvd.bin 0x52a800, 304 bytes) reached 74.67%.
  Their objects were 336 and 296 bytes. Doctor and the batched permuter tried
  889 variants in 122 compiler runs per pass. The retry reproduced both misses.
* VC71 **5/6, 194 bytes**. Recompilation and independent verify confirmed
  bytes and relocations for IsCivicFull (27), EndPhysics (47),
  DeleteObjectAndTakeResource (47), GetPlayer (33) and IsAllied (40).
  No observed calling convention or cleanup discrepancies. Expected pops
  were 0, 4, 8, 0 and 4 bytes. GetPlayer uses tail jumps. Its direct fallback
  at 0x4f9840 returns with zero pop. Static analysis cannot identify every
  virtual destination or establish the original C++ types. Get2DRadius at
  0x4fb970 reached 74.42% after 107 variants in 26 compiler runs, with an
  x87/SSE difference on the zero return path.

These are per-function results against the PAL program and merged v1.2 PE.
Equality to the protected Windows retail text remains unproven. No target
was executed. There was no whole-image Mode A proof, Mode B holdout
certification or Mode C run. The VC6 tie-break solver does not apply here.
The primary scaling limit is generating compilable typed starters and
resolving callees before the search can use a meaningful diff.

## Verification

The six requested PS2 compilers and VC71 compiled sandbox fixtures.
Doctor and sizes passed with 946 files, maximum 400 lines. All 60 dependency
and size tests passed. The focused regression run passed 223 tests with
three deselected. Fault gates rejected 22/22 for map-functions, 42/42 for
ps2-verify and 45/45 for ps2-functions, accepting all 7, 9 and 20 controls.
