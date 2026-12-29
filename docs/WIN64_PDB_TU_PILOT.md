# Win64 PDB and whole-TU pilot

29 December 2026 · baseline `b3f7d04` · Python 3.12.10 · local static analysis only.
Neither target was executed.

## vkQuake 1.38.0 x64

The local corpus EXE matched the PDB from the [release archive](https://github.com/Novum/vkQuake/releases/download/1.38.0/vkQuake-1.38.0_windows_x64.zip).
The PE RSDS and MSF info stream both gave GUID `1cb73944-60c7-4da7-997d-88a6b2e21768`, age 1.
Image base was `0x140000000`. Timings below are one warm run.

| Stage | ms | Observations |
| --- | ---: | --- |
| `load_binary` | 45.36 | 5,242 runtime rows, 4,081 distinct unwind RVAs in merged storage, 3,224 chained rows |
| `parse_pdb` | 199.56 | 287 DBI modules, 3,927 types, 2,422 functions, 8,708 data symbols |
| `load_pdb_tus` | 396.36 | 123 function-bearing TUs, 2,422 functions and 6,037 data items |

Rich attributed 222/222 C/C++ objects to `msvc14.5x_x64` with linker 14.52.
The DBI contained 14,314 nonempty 28-byte SC entries across 186 modules.
101 modules had no surviving contribution, consistent with elimination but insufficient to prove
`/OPT:REF` for each. The loader excludes these and 63 data-only owners from returned TUs.
No duplicate module names or OMAP streams were present. SC2, duplicate library members,
discarded modules and OMAP refusal were exercised by synthetic controls.

The global stream held 928 S_GDATA32 and 8,332 S_PUB32 records.
After address deduplication, 21 GDATA addresses matched returned data items and two matched
guard dispatch procedures. Public addresses matched 937 functions and 6,027 data items.
These counts overlap. A public name can decorate a procedure or data record.

The loader now keeps 1,177 pooled data claims with `* CIL *` and two with `* Linker *`.
It accepts 32 folded procedure aliases only where the owning procedure and executable COMDAT
agree on start and length. It skips 170 unnamed, unsized inline data records in code after
checking module ownership. Pooled bytes cannot establish original source ownership.

## In-memory verification

109 named procedures matched exact runtime extents and had no slice relocations.
Sort by size then VA and take one COFF-representable span from each of 50 equal-count strata.
The sample covered nine TUs and 2–2,019 bytes. All 50 original COFF byte copies passed
`LinkedTarget` verification and all 50 first-byte low-bit flips failed.
This tests static byte agreement, not game source recovery.

| Operation (ms) | Median | p95 | Max |
| --- | ---: | ---: | ---: |
| `slice_va` | 0.69 | 3.17 | 4.10 |
| Slice + verify | 3.11 | 15.62 | 19.69 |
| Slice + reject mutation | 4.92 | 26.93 | 31.85 |

Both paths met the 50 ms p95 SLA. Each total includes the same timed slice and its
corresponding verifier call. File parsing, fixture construction and compilation are excluded.

## Local MSVC control

MSVC 14.44.35207 compiled a three-function C call chain with `/Od /Z7 /GS- /TC`.
The first function read an initialized int and the entry stored the result in an explicitly
zero-initialized int. LINK used `/DEBUG /INCREMENTAL:NO /NODEFAULTLIB /ENTRY:entry /SUBSYSTEM:CONSOLE`.
Two DBI modules and nine SC records yielded one TU, three functions, two S_GDATA32 globals,
five publics and two unwind rows. PE, PDB and TU loads took 7.09, 0.17 and 0.54 ms.
The direct object check took 2.74 ms. A fixture wave ledger seeded from the same C source
fed `dp.py stitch --pdb` with `msvc14.4x_x64`. Recompilation passed all five definitions,
with exact bytes and relocations and no extras.

DBI flags separated adjacent four-byte .data and .bss contributions in linked .data.
The verifier checked all six ADDR32NB sites against the runtime rows and all 16 .xdata
bytes in one .rdata span. It requires contiguous, relocation-free unwind payloads in this path.
Separate mutations in code, .data, .bss, .pdata and .xdata all failed.

The requested suite passed 193 tests, plus two new regression tests and seven project-name
checks. Stitch rejected all 85 plants and accepted 31 controls. Doctor and sizes passed.
