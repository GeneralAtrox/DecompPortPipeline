# Carbon Step 5 — Xenon qualification

2026-12-28, base `85036be29755e49210e189920ec1d93acc14eb47`. All three
unpacked Xenon PE images were read statically from
`C:/Projects/Phangrade/Integrations/Xbox360/<target>/game/image.bin`.
No target was run. All resolved to base 0x82000000, including FullAuto,
whose PE header reports 0x400000. No encrypted container was needed.

| Target | File SHA-1 | .pdata records | 32-bit records scanned | Tables (1 / 2 / 4 byte entries) | Unresolved dispatches |
|---|---|---:|---:|---:|---:|
| FullAuto | `a222bb1f6a5eebbcd1ab1ec391ae2a3444524ee7` | 12089 | 12083 | 66 / 45 / 112 | 27 |
| TooHuman | `b6b88660721a114c6a153bf5a544efd5b54f20f6` | 72768 | 72762 | 106 / 59 / 187 | 10 |
| VivaPinata | `fb2b3713a20e1a5afaa424002c581b9f1708943b` | 15638 | 15632 | 12 / 15 / 996 | 114 |

These counts use `census_of(parse_xenon_pe(data), limit=1000000)`.
The smallest bounded address table had four cases in each image.
Unwind records omit some leaves. Table counts cover recognized patterns
in scanned functions only.

## Toolchains and fingerprints

`installed_compilers()` found cl.exe, both front ends, c2.dll and link.exe
under `C:/Tools/decomp/compilers-20251118-x/X360` for 14.00.2110 (kit
2417.4) and 16.00.11886.00 (kit 20764.6). Missing catalogue builds were
14.00.{1863,2909,5603,7032,7151}. Build 4404 also appears in the data
outside the catalogue. Local XDK-tools directories were 2099.11, 2417.4,
2638, 2920, 3215.1, 3424, 3529, 4025, 4314, 4929, 6534.4, 6995, 7645,
11164.3, 20353 and 20764.6.

| Target | Rich 14.00 build (ordinary / GL objects) | Probe sample | Save routine share | Fused float share |
|---|---|---:|---:|---:|
| FullAuto | 2110 (877 / 444) | 1511 | 0.5451 | 0.1609 |
| TooHuman | 7151 (320 / 1226), 7032 (811 / 0), 5603 (461 / 0), 2110 (24 / 0), 4404 (8 / 0), 2909 (1 / 0) | 1516 | 0.1959 | 0.1711 |
| VivaPinata | 2909 (680 / 2999) | 1564 | 0.4970 | 0.2422 |

`dp.py x360-probe --xex-or-pe <image> --out-dir <scratch>` completed
48 flag rows per image without errors. Each sample had four rows with
zero disagreements, all 2110 with /O2 /EHsc and either setting of
/fp:fast and /GL. No source anchors were supplied. These ties cannot
identify flags, especially with the original GL builds absent for
TooHuman and VivaPinata. Rich counts apply to the image as a whole.

## Real byte checks

Each direct branch with link below targets a two-instruction leaf
(`lwz r3,offset(r3)`, `blr`). The independent C candidate was
`int read_field(const int *p) { return p[K]; }` with K from the displacement.

| Target | Call VA | Leaf VA | K | Eight bytes |
|---|---|---|---:|---|
| FullAuto | 0x8211d670 | 0x820daca8 | 44 | 806300b04e800020 |
| TooHuman | 0x82c46358 | 0x8246b160 | 15 | 8063003c4e800020 |
| VivaPinata | 0x8253cbf0 | 0x82507630 | 18 | 806300484e800020 |

For both compiler IDs (`x360_1400_2110`, `x360_1600_11886`),
`dp.py x360-verify --pe <image> --va <leaf> --size 8 --source <file.c> --compiler <id>`
gave 6/6 MATCH_EXACT and adding `--ltcg` gave 6/6 MATCH_LTCG_HARNESS.
Separately compiled /O2 /Gy, parsed ordinary PPC COFF and used
`Stage.link_plain`, then compiled /O2 /Gy /GL, checked the LTCG marker
and used `link_reduced` with a single read_field root and ppc_xenon_be.
All 12 map-located bodies from `ReducedImage.bodies` equalled the eight
target bytes. This proves local code generation for these leaves only.
It cannot establish source types, cross-unit optimization, original
per-function /GL use or a complete game relink. No parser or verifier
defect surfaced.

As a negative control, using K=15 against FullAuto on 2110 returned
MISMATCH at offset zero in both modes (8063003c instead of 806300b0).

## Gates (28–29 December 2026)

- `python dp.py x360-verify --plant` rejected 69/69 fault classes and
  accepted 41/41 controls. All four X360 pytest files passed, 213 tests.
- H8/H9 passed 60 tests including the live two-unit Xenon link.
  Its plant-only run passed 56 cases. Three VC 7.1 native thunk tests
  skipped because that toolchain was unavailable.
- The combined sizes, H8/H9 and project-name filter passed 121 tests,
  with the same three skips and 28 deselections. Counts overlap.
- Doctor passed. Sizes checked 860 files, maximum 400 lines, zero over.
