# WS-Sem4 · 200-function falsification benchmark

**0/200 passed M1.** Every emitted function retained its own `sub_<address>` placeholder. On SH-4, 62/100 never reached lint. On Win64, cold emission removed all 92 raw-register findings and reduced cast violations by 14 functions. The same five partial bodies compiled in both arms. No behavioral or exact-match claim follows from these checks.

## Measurement contract

Measured WS-Sem1–3 unchanged at `dbf9a30213fe4272036ba0432b4955c7e54cdbaa`. Python 3.12.10, Zword 0.2.7, MSVC 14.44.35207. Read-only input, no target execution or linking.

- Small 1–64 B, medium 65–256 B, large 257–1024 B, complex ≥1025 B. Select ranks `floor(i*(N-1)/24)` for i = 0…24 after sorting each population by (size, VA). No replacement, no shortfalls. Every stratum has 25 trials. Overall counts out of 100 are percentages. This equal-weight sample does not estimate corpus prevalence.
- **M1** requires default `check_semantic_cleanliness` and independent `msvc_strict_compiler` success with `/W4 /WX /TC /c`. Lint the function source without the cold header. Compile even on lint failure. Use the x86 sibling of `find_visual_cpp()` for 32-bit layouts and x64 for Win64. Raw C gets stdint, stddef and math headers. Cold C gets the shipped emitter includes and per-function unified header, including layout assertions. No injected names, prototypes from external sources or lint exemptions.
- **M2** counts distinct inferred structs / fields / clusters spanning multiple functions across the sampled graph, before emission. These are hypotheses without truth validation. Raw text has no recovery stage. The shipped APIs are `lift_sh4` and `emit_unified_header`. Each successful summary enters `unify_subgraph` once as a group. Pass recovered parameter and return types and field names to `emit_semantic_c`.
- **M3/M4** pairs are median / nearest-rank p95. Ratios use the gate's statement denominator and can exceed one. Timings in ms include lift or shared per-VA Zword decompile, summary, amortized unification, header, emission and lint as applicable. Raw uses decompile plus lint. Import and sampling are excluded. Compile is timed separately. Dashes mean no observations. Diagnostics count affected functions once per category and may overlap.

## Dreamcast SH-4 · 1GUTH.BIN

Group hex `entry low high` rows, sum owned half-open spans clipped at `game_end`, and preserve original addresses from entry to last high for reachable-code lifting. 50 selected entries have split bodies. Image reads supply literals. Exclude r15 stack traffic from object evidence. Six distinct direct edges connected successful lifts. None yielded a non-stack parameter flow with matching ABI argument count. The HIR loses omitted argument slots. No outside neighbors supplied types.

| Size | Pool | A machine | A agent | A untagged¹ | A absent | B lift | Emit | Clean | Compile | M1 | M2 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| small | 1198 | 0 | 0 | 25 | 0 | 20 | 17 | 0 | 14 | 0 | 7/17/0 |
| medium | 752 | 0 | 2 | 23 | 0 | 25 | 13 | 0 | 5 | 0 | 18/51/0 |
| large | 260 | 0 | 5 | 20 | 0 | 20 | 8 | 0 | 1 | 0 | 18/64/0 |
| complex | 37 | 0 | 6 | 18 | 1 | 16 | 0 | 0 | 0 | 0 | 8/54/0 |
| all | 2247 | 0 | 13 | 86 | 1 | 81 | 38 | 0 | 20 | 0 | 51/186/0 |

¹ Ledger lookup uses the eight-digit lowercase entry. Of 99 readable non-machine rows, 13 explicitly say `readable_by=agent` and 86 have model and attempts but no attribution. Two of those 86 have a final FAIL attempt. Agent history alone cannot establish necessity. `8c056e60` is absent. The full ledger has 16 explicit machine adoptions, none sampled. Pipeline A records adoption history and was not rerun through M1.

| Size | Lift refusals | Unstructured | Multi-exit | Placeholder | Cast fail | Cast ratio | All attempts ms | Through lint ms | Compile ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| small | 5 | 3 | 0 | 17 | 11 | 0.375/15 | 0.47/0.91 | 0.5/1.06 | 44.57/59.36 |
| medium | 0 | 10 | 2 | 13 | 11 | 0.91176/2.66667 | 1.35/4.47 | 2.07/4.47 | 51.99/59.38 |
| large | 5 | 10 | 2 | 8 | 8 | 1.79705/3.49275 | 2.54/31.72 | 10.33/36.48 | 49.31/63.15 |
| complex | 9 | 14 | 2 | 0 | 0 | — | 4.74/10.23 | — | — |
| all | 19 | 37 | 6 | 38 | 30 | 0.92463/3.49275 | 1.68/10.23 | 1.52/31.72 | 48.15/59.38 |

All emitted goto ratios were 0/0 (median/p95). No other lint categories fired. 27/38 also had another placeholder. Verbatim examples include `placeholder sub_8C04C1DC`, `cast ratio 4/2 exceeds 0.25`, `emit ValueError: unstructured control flow` and `emit ValueError: multiple loop exits`. Of 38 emitted, 38 failed lint and 18 failed compilation. Of 81 lifted, 43 failed emission.

### Ten SH-4 refusal families

20 reported words in 17 functions, grouped by mask. The lifter stops at block refusals, so these are observed events, not an exhaustive instruction census. Two more functions reported only `-1` at out-of-body PCs `8c052196` and `8c056268`. Neither is an opcode.

| Value / mask | Hits | PC · word | Sample |
|---|---|---|---|
| F06D / F0FF | 5 | 8c044fe0 · F06D | `fsqrt fr0` |
| 300E / F00F | 3 | 8c029aaa · 321E | `addc r1,r2` |
| F0FD / F1FF | 3 | 8c06475e · F0FD | `fsca fpul,dr0` |
| 0023 / F0FF | 2 | 8c025414 · 0023 | `braf r0` |
| 0083 / F0FF | 2 | 8c0583d2 · 0483 | `pref @r4` |
| 002A / F0FF | 1 | 8c0616ec · 042A | `sts pr,r4` |
| 400C / F00F | 1 | 8c02d39c · 432C | `shad r2,r3` (constant counts already supported) |
| 6006 / F00F | 1 | 8c03303c · 6026 | `mov.l @r2+,r0` |
| F07D / F0FF | 1 | 8c01781c · F37D | `fsrra fr3` |
| F0ED / F0FF | 1 | 8c0612aa · F0ED | `ED F0` (little-endian bytes) |

### SH-4 compiler diagnostics including ties at tenth place

| Functions | Verbatim example |
|---|---|
| 15 | `candidate.c(10): error C2143: syntax error: missing ')' before '('` |
| 15 | `candidate.c(10): error C2091: function returns function` |
| 15 | `candidate.c(10): error C2059: syntax error: 'sizeof'` |
| 9 | `candidate.c(33): warning C4047: 'return': 'int' differs in levels of indirection from 'Struct_8C033EB0 *'` |
| 6 | `candidate.c(63): warning C4024: 'sub_8C04F102': different types for formal and actual parameter 1` |
| 4 | `candidate.c(51): warning C4244: '=': conversion from 'uintptr_t' to 'float', possible loss of data` |
| 4 | `candidate.c(22): warning C4031: second formal parameter list longer than the first list` |
| 4 | `candidate.c(40): error C2198: 'int32_t sub_8C028528(int32_t,int32_t,int32_t,int32_t,float,float,float,float)': too few arguments for call` |
| 3 | `candidate.c(51): error C2220: the following warning is treated as an error` |
| 2 | `candidate.c(41): error C2296: '&': not valid as left operand has type 'Struct_8C0504FA *'` |
| 2 | `candidate.c(41): error C2297: '&': not valid as right operand has type 'Struct_8C0504FA *'` |
| 2 | `candidate.c(51): fatal error C1003: error count exceeds 100; stopping compilation` |

## Win64 · vkQuake.exe

`load_binary` supplied .pdata runtime extents, including fragments. ZwordPool imported once into a temporary store and ran `decompile --assume-entry --budget-ms 30000` per entry. Raw and cold share the exact returned text. Zword status was `complete` on 33 and `partial` on 67. No missing bodies, extraction refusals or emission refusals. `extract_from_pseudocode` used unique sampled signature names for calls. Nine argument flows yielded zero shared clusters.

| Size | Pool | Complete/partial | Raw/B bodies | Clean raw/B | Compile raw/B | M1 raw/B | M2 cold |
| --- | --- | --- | --- | --- | --- | --- | --- |
| small | 2079 | 8/17 | 25/25 | 0/0 | 5/5 | 0/0 | 27/36/0 |
| medium | 1739 | 9/16 | 25/25 | 0/0 | 0/0 | 0/0 | 49/118/0 |
| large | 1136 | 7/18 | 25/25 | 0/0 | 0/0 | 0/0 | 113/232/0 |
| complex | 288 | 9/16 | 25/25 | 0/0 | 0/0 | 0/0 | 233/516/0 |
| all | 5242 | 33/67 | 100/100 | 0/0 | 5/5 | 0/0 | 422/902/0 |

| Size | Cast raw | Cast cold | Goto both | Cast fail raw/B | Register raw/B | Placeholder raw/B | Opaque both | Goto fail both |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| small | 0.2562/1 | 0.24/1 | 0/0 | 13/9 | 17/0 | 25/25 | 0 | 0 |
| medium | 0.45355/1 | 0.36585/0.7 | 0/0.00592 | 20/18 | 25/0 | 25/25 | 3 | 0 |
| large | 0.39286/1 | 0.34091/1 | 0/0.04 | 23/19 | 25/0 | 25/25 | 4 | 3 |
| complex | 0.60839/0.81768 | 0.35968/0.80105 | 0/0.04682 | 21/17 | 25/0 | 25/25 | 2 | 2 |
| all | 0.42075/1 | 0.34091/0.87805 | 0/0.02801 | 77/63 | 92/0 | 100/100 | 9 | 5 |

Median cast ratio fell by 0.07984 and p95 by 0.12195. Register violations fell by 92, placeholder and compile passes changed by zero. Both arms had 100 lint failures, 95 compile failures, 76 functions with additional placeholders and zero bus helper findings. Examples include `raw register rcx`, `placeholder sub_14002d2be`, `cast ratio 19/31 exceeds 0.25`, `opaque intrinsic __opaque` and `goto ratio 3/75 exceeds 0.03`.

| Size | Raw through lint ms | Cold through lint ms | Raw compile ms | Cold compile ms |
| --- | --- | --- | --- | --- |
| small | 163.73/242.84 | 164.44/249.57 | 53.82/72.83 | 43.52/48.06 |
| medium | 205.07/299.83 | 205.92/301.05 | 46.37/77.86 | 39.23/41.99 |
| large | 230.98/288.69 | 240.62/295.1 | 48.94/72.33 | 38.49/42.02 |
| complex | 239.58/356.68 | 245.99/382.08 | 42.27/44.77 | 38.39/45.82 |
| all | 211.12/313.09 | 214.95/323 | 45.85/72.33 | 39.23/45.82 |

### Top ten Win64 compiler diagnostics by cold frequency

| Cold | Raw | Example from cold output |
| --- | --- | --- |
| 78 | 30 | `candidate.c(10): error C2059: syntax error: 'sizeof'` |
| 75 | 5 | `candidate.c(10): error C2143: syntax error: missing ')' before '('` |
| 75 | 2 | `candidate.c(10): error C2091: function returns function` |
| 57 | 83 | `candidate.c(72): warning C4013: 'sub_1400b77b0' undefined; assuming extern returning int` |
| 56 | 82 | `candidate.c(43): error C2065: 'obj': undeclared identifier` |
| 44 | 24 | `candidate.c(90): fatal error C1003: error count exceeds 100; stopping compilation` |
| 34 | 47 | `candidate.c(54): warning C4244: '=': conversion from 'uint64_t' to 'uint32_t', possible loss of data` |
| 31 | 0 | `candidate.c(43): error C2223: left of '->field_0x01' must point to struct/union` |
| 26 | 53 | `candidate.c(62): warning C4312: 'type cast': conversion from 'int' to 'uint8_t *' of greater size` |
| 18 | 43 | `candidate.c(21): error C2146: syntax error: missing ';' before identifier 'value2'` |

**Interpretation.** Default MSVC C mode rejected the cold header's `_Static_assert` in 15 SH-4 and 75 Win64 units. Related syntax errors cascade and C1003 truncates diagnostics. A separate compile of every unit adding only `/std:c11` yielded 21 SH-4 passes and 5 each on raw/cold Win64. It did not change M1. Cold Win64 C4013/C2065/C2223 then appeared in 87/85/61 functions. Lower default counts alone do not establish improvement.

## Priorities required to move M1

1. Resolve function and callee identity from evidence. Self-placeholders alone block every emitted function, and 103 cold outputs also have other placeholders.
2. Address SH-4 region construction first among coverage failures (43), then the 19 lift refusals. No complex function emitted.
3. Make the header compatible with the requested compiler mode while preserving layout checks. Recover declarations and consistent pointer types before claiming compile gains. The C11 control recovered only one additional pass across both cold arms.

## Reproduction

Run from the checkout in PowerShell. Each command prints JSON with selected VAs, sizes, diagnostics and timings. The original runs redirected stdout to temporary files.

```powershell
$d = 'C:\Projects\Phangrade\Integrations\DreamCast\ToyCommander'
$s = "$d\decomp\state"
$bin = "$d\artifacts\icon-source\1GUTH.BIN"
$pe = 'D:\PhangradeWork\win64-stress\demos\vkQuake138\vkQuake.exe'
$z = 'C:\Tools\zword\bin\zword-v0.2.7-x86_64-pc-windows-msvc\zword.exe'
python -m matching.semantic.benchmark pe --binary $pe --zword $z
python -m matching.semantic.benchmark sh4 --binary $bin --base 0x8C010000 --end 0x8C068000 --bodies "$s\function_bodies.txt" --ledger "$s\readable.json"
```

SHA-256 fingerprints. Sample hashes use ASCII lines of lowercase unprefixed hex VA, one space, decimal size and LF in selection order.

| Input | SHA-256 |
|---|---|
| 1GUTH.BIN | `cb9bdedd499c43d288a35fbd5d272e4ac05ff7d535172595d4eff47799d8f59b` |
| function_bodies.txt | `7630035bf526632bd51d1f2413e20ed2c2d61e7cba66b2edf9800aa9ea98b315` |
| readable.json | `894202f266a698419c054d357b3638b5951f14a90ce0e051ebe618f5bc6c33c4` |
| vkQuake.exe | `17e16bc88e32c612a7982e71394ccf29b0ab632e38f2933276c9622393157524` |
| SH-4 sample | `eee9a8c19cc20455e240b80f6b53620df56957c4ef011cb3e6df4668e95e5e3b` |
| Win64 sample | `73c700ddd2a3d2ecf23d72155f8d33bbfc8a4ad743cc2a919c44fa41fc0e932d` |
