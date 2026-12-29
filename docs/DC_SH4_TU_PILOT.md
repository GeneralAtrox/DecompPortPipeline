# Dreamcast SH-4 wave and TU pilot

Measured locally on 2026-12-29 from `b3f7d04`. All game bytes were read as data.
Katana R9 supplied SHC 5.1 Release 04 and R10.1 supplied Release 11. Both
passed compile and macro checks. The waves used R9, registered in the scratch
project under `build/compilers/shc-5.1-r04`, with `dreamcast_flags()`.

## Crazy Taxi

The input was the entire 1,468,208-byte
`C:\Projects\Phangrade\Integrations\DreamCast\CrazyTaxi\game-data\1ST_READ.BIN`
(SHA-256 `67daaabc743ad6da0515cc25363eaf5e6624fba9353cda4dabfe2ee5c610c044`).
The flat BinarySpec and `load_flat_image` agreed on the sections at base
`0x8C010000`, arch `sh4_le`, no gaps. The local `decomp/state/function_bodies.txt`
gave three consecutive four-byte extents at `8C16F0E8`, `8C16F0EC` and
`8C16F0F0`. Each returns with a longword load in the delay slot.

* Onboard ingested one image, three supplied symbols and zero compiler gaps.
  The compiler fingerprint was unknown. The project explicitly selected R9.
* Prepare with `--no-ghidra` emitted three packets. I supplied simple C getters
  for indices 10, 11 and 12 from the decoded displacements.
* A fresh wave matched 3/3 at 100% (MATCHED_6A). Stitch with `--project` and
  `--sh-manifest` loaded the ledger, recompiled in address order and verified
  all 12 bytes and relocations. Flipping bit 0 at `8C16F0EA` failed the first
  getter. The grouping is a pilot hypothesis. Original TU boundaries are unknown.
* An earlier group at `8C02D3FE` matched 0/3. Each standalone object required
  four-byte alignment. The placement checks remain intact.

## Literal pool and storage control

R9 emitted 16 text bytes for two functions. The second loads `0x12345678`
with a PC-relative longword load at +4, returns at +6, executes the NOP at +8
and reads the pool at +12. The pool remains part of the compared bytes.
Onboard and prepare produced two symbols and packets. Wave matched 2/2 with
function-only sources and the text manifest stitched successfully.

The full manifest also required four bytes each of `.rodata`, `.data` and
`.bss`. Stitch rejected the function-only ledger for all three missing
definitions, as expected under wave's single-function rule. Separately,
`load_sh_manifest_tus` and `verify_tu_object` accepted the complete R9 object
with all three definitions. A one-bit change at +12 failed the second function.

## Fixes and checks

Dreamcast wave now uses SHC's `-preprocessor` output for source audits,
recognizes the staged `work.c` path and checks macro expansions in whole TUs.
The bridge verifies SHC's CRLF copies before restoring the original sealed
bytes for wave's second check. Tests cover hidden assembler, modified seals,
delay slots, pool drift and storage extents.

Sizes and doctor passed (0 over). Both plant commands passed, including
85/85 stitch faults rejected. The four requested suites passed 200 tests
and the project-independence selection passed seven.
