# Live Hands-Off `dp.py campaign` Multi-Function TU Pilot

29 December 2026 · baseline `3cc39f1` -> `6892565`+ · Python 3.12.10 · local static analysis and
compiler verification only. No retail binary was executed.

## Scope & Setup

Ran three hands-off `dp.py campaign --trajectory-log` runs using a clean-room trusted command-worker
bridge (`claude -p --model claude-sonnet-4-6 --tools "" --no-session-persistence`) fed strictly
through `WorkerSandbox` (`dossier.md`, `lean_context.h`, `work.cpp`, and verifier diffs only):

1. **Pilot 1 — Retail Dreamcast SH-4 (`Crazy Taxi` `1ST_READ.BIN`):**
   Contiguous 8-function C cluster `0x8C15DD8C..0x8C15DEB6` (`298 B`, zero gap bytes, exact retail
   Katana R9 `shc.exe` 5.1 Release 04, `DREAMCAST_SHC_FLAGS`, `--review-lint`).
   `include/stream_handle.h` declared `struct StreamHandle` (`sizeof == 84`) with deliberate
   placeholders `pad_0x08[4]` and `pad_0x0c[4]` to exercise live `HeaderChangeRequest` -> `promote_wave`.
2. **Pilot 2 — Retail Win64 PDB (`vkQuake` 1.38.0 `vkQuake.exe` + `vkQuake.pdb`, `vorbis.obj`):**
   4-function PDB-proven TU (`609 B` code, 4 `.rdata` strings) compiled with `MSVC 14.52` on a host
   with `MSVC 14.44` (`msvc14.4x_x64`), testing compiler-gap gating.
3. **Pilot 3 — Exact-Compiler Win64 PE32+ PDB (`MSVC 14.44.35207 /O2 /GS- /TC`, `node_tu.obj`):**
   Opaque 4-function Win64 PE32+ + MSF7 PDB (`node_weight`, `node_score`, `node_reset`, `node_entry`)
   with `.data` (`scale_factor`), `.bss` (`score_bias`), and incomplete `struct Node` (`pad_0x08[4]`,
   `pad_0x0c[4]`) under `--review-lint`.

## Measured Results

| Pilot | Compiler | Fns | Elapsed | Matched (strict) | Byte-exact raw bodies | Header requests | Promoted | Trajectory rows (`dp-trajectory/1`) | Stop reason |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `vkQuake` `vorbis.obj` | `14.52` vs `14.44` | 4 | 8.84 s | 0/4 (`MODE_B_CAPPED`) | 0 | 0 | 0 | 0 | `no_progress` (0 tokens) |
| `win64_msvc144` `node_tu.obj` (pass 1, no lint) | `msvc14.4x_x64` | 4 | 965.35 s | 2/4 (`MATCHED_6C`) | 2/4 | 1 (`Canary` C-mode bug) | 0 | 3 | `no_progress` |
| `win64_msvc144` `node_tu.obj` (pass 2, `--review-lint`) | `msvc14.4x_x64` | 4 | 520.32 s | 0/4 (lint blocked casts) | 2/4 (`1.0000`) | 3 (`conflict` on `Node+0x8`) | 0 | 4 | `no_progress` |
| `Crazy Taxi` `stream_tu.c` (`--review-lint`) | `shc_5.1_r04` | 8 | 592.83 s | 0/8 (see defects below) | **6/8** (`exact_bytes=True`) | 2 (`rejected`: insn comment) | 0 | 6 | `no_progress` |

All **10/10** harvested `dp-trajectory/1` rows from the clean passes (`4` `x86_64` = `16,222 B`, `6`
`sh4_le` = `29,435 B`) passed `TrajectoryRecord.from_json` schema validation with non-empty unified
diffs and zero clean-room leaks.

## Pipeline Bugs Fixed During Bring-Up

1. **CLI worker & trajectory wiring (`6892565`):** Added `--local-provider`/`--local-model`/
   `--local-url`/`--n-candidates`/`--worker-command`/`--worker-arg`/`--worker-timeout` and
   `--trajectory-log` to `dp.py campaign` (and `--trajectory-log` to `dp.py wave`) with tamper-safe
   buffered per-turn transition recording in `core/wave/trajectory_hook.py` and `core/wave/orch_loop.py`.
2. **PDB basename unit matching (`core/onboard/prepare_inputs.py`):** `matches_unit` previously checked
   `unit` and `PureWindowsPath(unit).stem` (`vorbis`), rejecting `--unit vorbis.obj`. Added `.name`.
3. **Plain-C `lean_context.h` & starter `#include` (`core/onboard/prepare_types.py`, `core/onboard/prepare.py`):**
   `Types.of(name)` previously returned `()` for all non-C++ free functions. Free C functions declared
   in a project header now receive their referenced struct/type definitions in `lean_context.h` and an
   automatic `#include "<header>"` in prepared starters.
4. **Plain-C `Canary` probes (`core/headers/compile.py`, `core/headers/portable.py`):** `Canary`
   previously emitted C++ syntax (`sizeof(Node)`, `: public`, `extern "C"`) that failed on MSVC `/TC`
   and Katana `shc.exe`. Added `HeaderCompiler.c_mode` and ISO C89 `_c_probe_source` (`struct Name`,
   `DP_OFFSETOF`, `probe.c`), live-verified on both `cl.exe 14.44 /TC` (`sizeof(struct Node) == 16`)
   and Katana R9 `shc.exe` (`sizeof(struct StreamHandle) == 84`).
5. **SHC `HeaderCompiler` bridge (`compilers/sh2/multi_ver_bridge.py`):** Guarded `job.sealed_files`
   with `getattr(job, "sealed_files", ())` so `HeaderCompiler` probes run cleanly through `shc.exe`.

## Ranked Findings Uncovered for Follow-Up

1. **Multi-worker `HeaderChangeRequest` naming deadlock (`core/headers/requests.py` / `promote_wave.py`):**
   In Pilot 3, 3 isolated workers independently discovered the exact same field type (`int`) at
   `Node+0x8` with 3 different names (`score`, `value`, `base`). `promote_wave` quarantined all 3 as
   `status="conflict"`. Same-type/same-offset proposals across independent workers need canonical type
   reconciliation rather than name-string conflict deadlock. Also clarify in the dossier/prompt that
   `evidence[].build_id` is the bare build ID (e.g. `win64`), not `win64=0x...`.
2. **`evidence.insn` comment rejection (`core/headers/promotion.py`):**
   In Pilot 1, `access_decode.decode_access` decoded both SH-4 loads accurately (`mov.l @(12,r4),r3`
   at `0x8C15DDD4` and `mov.l @(8,r4),r3` at `0x8C15DE08`), but `promote_wave` rejected both because
   the worker appended inline comments (`; ...` / `// ...`) to `evidence[].insn`. Strip trailing
   assembly comments before mnemonic/operand comparison.
3. **SH-4 standalone 2-byte function alignment (`matching/fast_verify.py`):**
   Three of the 8 retail `Crazy Taxi` functions (`0x8C15DDDE`, `0x8C15DE12`, `0x8C15DE5E`) start on
   2-byte boundaries (`va % 4 == 2`), while standalone SHC objects emit `.P` alignment `4`.
   `stream_get_size` and `stream_tell` achieved `exact_bytes=True` yet failed standalone placement
   (`0x0000: placement violates section alignment 4`). Pool-free SH-4 functions only require 2-byte
   alignment; section alignment `4` should apply to the TU section origin or functions with 4-byte
   PC-relative literal pools.
4. **`review-lint` C status-return false positive (`core/wave/lint_gate.py`):**
   `stream_eof` and `stream_set_mode` (`int` functions returning `-10` on error and `0` on success)
   matched `100.00%` byte-for-byte with clean C code (zero casts/comments/placeholders) but were
   rejected by `return 0/1: return true/false for booleans or name the value`. That rule should not
   reject `return 0;` in C status-code functions returning `int`.

## Verification & Hygiene

- All scratch workspaces and downloaded binaries (`C:\tmp\dp-live-campaign`, `C:\tmp\vkq-pilot`)
  were removed after recording measurements.
- `dp.py sizes` (0 over 400 lines), `dp.py doctor` (5/5), `dp.py campaign --plant`, `dp.py stitch --plant`,
  regression pytest suites, and project-name independence tests all pass.
