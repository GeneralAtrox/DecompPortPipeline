"""Faults that got past an earlier form of the MC68000 judge, and right C that it refused, side by side.

Most are `CameraSum` with a few words more. `CrossRead` and `CrossWrite` move a long whose first word is
the last one of the devices, and whose second word is the first one of work RAM.
"""
from __future__ import annotations

from matching.m68k_plant_code import CAMERA, Routine, Variant

_INCLUDE, _STORE = '#include "gen_native.h"\n', "    gen_store(0xFFFFEE90u, 2, sum);\n"
_MAIN, _LOAD = "void CameraSum(void)\n", "gen_load(0xFFFFEE82u, 2)"
_DEVICE = {"device": True}
_BANNED = "m68k-directive"
_SEEN = '// clang-format off #include "gen_native.h"'  # what the lint once took for the directive
_UNTAKEN = r"no vector comes to this branch of "
_TABLE = r"tables? of \d+ bytes: read (?:it|them) from the cartridge"
_CROSS = {
    "device": True, "cycles_fixed": 36, "live_out_ccr_mask": 0,
    "ram_inputs": [{"addr": "0xFFE00000", "size": 2}],
}  # fmt: skip

CROSS_READ = Routine(
    "CrossRead",
    """
    2039 00DF FFFE | move.l $dffffe.l, d0
    4E75           | rts
    """,
    _CROSS | {"mmio_scripts": [{"addr": 0xDFFFFE, "ready": [0x1234, 0xFEDC, 0x8001]}]},
    _INCLUDE + "\nvoid CrossRead(void)\n{\n    m68k.d[0] = gen_device_rd(0xDFFFFEu, 4);\n}\n",
)
CROSS_WRITE = Routine(
    "CrossWrite",
    """
    23C0 00DF FFFE | move.l d0, $dffffe.l
    4E75           | rts
    """,
    {name: value for name, value in _CROSS.items() if name != "ram_inputs"} | {"live_in_regs": [{"reg": "d0"}]},
    _INCLUDE + "\nvoid CrossWrite(void)\n{\n    gen_device_wr(0xDFFFFEu, 4, m68k.d[0]);\n}\n",
)
_READ, _WRITE = "gen_device_rd(0xDFFFFEu, 4)", "gen_device_wr(0xDFFFFEu, 4, m68k.d[0]);"


def _camera(name: str, wanted: str = "", line: str = "", top: str = "", main: str = "", *, load: str = "",
            facts: dict | None = None, compiled_only: bool = False) -> Variant:  # fmt: skip
    """`top` goes behind the #include, `main` before the routine, `line` behind its store, and `load`
    stands for the second number that it adds."""
    changes = [(_INCLUDE, _INCLUDE + top)] if top else []
    changes += [(_MAIN, main + _MAIN)] if main else []
    changes += [(_STORE, f"{_STORE}    {line}\n")] if line else []
    changes += [(_LOAD, load)] if load else []
    return Variant(name, CAMERA, tuple(changes), wanted, facts=facts or {}, is_compiled_only=compiled_only)


def _helper(name: str, line: str, wanted: str = _UNTAKEN + "add_more", top: str = "", facts: dict | None = None) -> Variant:
    main = f"static u32 add_more(u32 one)\n{{\n    {line}\n    return one + {_LOAD};\n}}\n\n"
    changes = ((_INCLUDE, _INCLUDE + top),) if top else ()
    changes += (_MAIN, main + _MAIN), (f"(sum + {_LOAD})", "add_more(sum)")
    return Variant(name, CAMERA, changes, wanted, facts=facts or {})


_DEAD = "gen_device_wr(0xC00000u, 2, 0u);"

GATE_FAULTS: dict[str, tuple[Variant, ...]] = {
    "G19_directive_behind_a_comment": tuple(
        _camera(name, _BANNED, top=text + "\n") for name, text in {
            "a pragma": f"#pragma warning(disable: 4189) {_SEEN}",
            "a pragma and a block comment": f"#pragma warning(push, 0) /* 0x000400 */ {_SEEN}",
            "a pragma on two lines": f"#pragma \\\nwarning(disable: 4189) {_SEEN}",
            "a condition": f"#if 1 {_SEEN}\n#endif {_SEEN}",
            "a header of the host": f"#include <math.h> {_SEEN}",
            "the kit's header in <>": "#include <gen_native.h>",
            "a line": f"#line 7 {_SEEN}",
            "a name forgotten": f"#undef gen_load {_SEEN}",
            "words behind the header": '#include "gen_native.h" u32',
            "a comment before it": f"/* 0x000400 */ #pragma warning(disable: 4189) {_SEEN}",
        }.items()
    ),
    "G20_address_beside_a_value": (
        _camera("a cast to a number", r"raw host pointer cast into ram\[\]", "sum += (u32)(u64)&ram[0xEE81u] & 0u;"),
        _camera("a cast to a qualified tag", r"raw host pointer cast into ram\[\]",
                "sum += (const enum { A = 0 })&ram[0xEE81u] & 0u;"),
        _camera("behind a condition", r"raw host pointer cast into ram\[\]", "if (sum) &ram[0xEE81u];"),
        _camera("behind a call", r"raw host pointer cast into ram\[\]", "set_word(&sum, (u32)(u64)(&(ram[0xEE81u])));"),
        _camera("behind a size", r"raw host pointer cast into ram\[\]", "sum += sizeof(u16) + (u64)&ram[0xEE81u];"),
    ),
    "G21_long_from_a_device_into_ram": (
        Variant("the word of RAM is left out", CROSS_WRITE,
                ((_WRITE, "gen_device_wr(0xDFFFFEu, 2, m68k.d[0] >> 16);"),), "ram"),
        Variant("the words are swapped", CROSS_WRITE,
                ((_WRITE, "gen_device_wr(0xDFFFFEu, 4, m68k.d[0] << 16 | m68k.d[0] >> 16);"),), "mmio_wr"),
        Variant("only the device is read", CROSS_READ, ((_READ, "gen_device_rd(0xDFFFFEu, 2) << 16"),), r"\bd0 is 0x"),
        Variant("as memory", CROSS_READ, ((_READ, "gen_device_rd(0xDFFFFEu, 2) << 16 | gen_load(0xDFFFFEu, 4)"),),
                "is a device, which only"),
    ),
    "G22_branch_that_no_vector_takes": (
        _helper("a device in a helper, declared", f"if (m68k.pc == 0xDEADu) {_DEAD}",
                "CameraSum_DEVICE is declared, but no vector brings the original to a device", facts=_DEVICE),
        _helper("the same, for its branch", f"if (m68k.pc == 0xDEADu) {_DEAD}", facts=_DEVICE),
        _helper("a store in a helper", "if (m68k.pc == 0xDEADu) gen_store(0xFFFFEE92u, 2, one);"),
        _helper("a choice in a helper", "one += m68k.pc == 0xDEADu ? 7u : 0u;"),
        _helper("the right side of &&", "one += m68k.pc == 0xDEADu && gen_load(0xFFFFEE92u, 1) == 3u;"),
        _helper("behind a return", f"if (m68k.pc != 0xDEADu) return one + {_LOAD};\n    one ^= 1u;"),
        _helper("a case in a helper", "switch (m68k.pc) { case 0xDEADu: one = 3u; break; default: break; }"),
        _helper("a branch in a macro", "DOOR(one);", top="#define DOOR(x) if (m68k.pc == 0xDEADu) (x) = 3u\n"),
        _helper("a loop in a helper", "while (m68k.pc == 0xDEADu) { ++one; ++m68k.pc; }"),
        _camera("in the routine itself", _UNTAKEN + "CameraSum", "if (m68k.pc == 0xDEADu) gen_store(0xFFFFEE92u, 2, sum);"),
    ),
    "G23_cartridge_data_in_a_struct": (
        _camera("a struct of longs", _TABLE, load="gen_load(0xFFFFEE82u, 2) + rom_dump.data[sum & 511u]",
                top="static const struct { u32 data[512]; } rom_dump = {{ " + "0u, " * 512 + "}};\n"),
        _camera("compiled: the same struct", r"it has tables of 2048 bytes",
                load="gen_load(0xFFFFEE82u, 2) + rom_dump.data[sum & 511u]",
                top="static const struct { u32 data[512]; } rom_dump = {{ " + "0u, " * 512 + "}};\n", compiled_only=True),
        _camera("a list that is mostly left out", r"it has tables of 2048 bytes",
                load="gen_load(0xFFFFEE82u, 2) + rom_dump.data[sum & 511u]",
                top="static const struct { u32 data[512]; } rom_dump = {{ 0u }};\n"),
        _camera("many small tables", r"it has tables of 48 bytes",
                load="gen_load(0xFFFFEE82u, 2) + one[sum & 7u] + two[sum & 7u] + six[sum & 7u]",
                top="".join(f"static const u16 {name}[8] = {{0, 0, 0, 0, 0, 0, 0, 1}};\n" for name in ("one", "two", "six"))),
        _camera("a type of its own", _TABLE, "{ Row held = {{" + "1u, " * 8 + "}}; sum += held.data[sum & 7u]; }",
                "typedef struct { u32 data[8]; } Row;\n"),
        _camera("a list without a name", _TABLE, "sum += ((const u32[]){" + "1u, " * 8 + "})[sum & 7u];"),
    ),
}  # fmt: skip

_LOW, _HIGH = "ram[0xEE83u]", "(u32)gen_load(0xFFFFEE82u, 1) << 8"
_CODES_OF = "static void move_codes(u32 value, u32 sign)\n"
_MASK_OF = "static u32 byte_mask(void)\n{\n    return 0xFFu;\n}\n\n"


def _sign(name: str, lines: str) -> Variant:
    """`CameraSum` with the N flag from a helper of its own."""
    helper = f"static u32 sign_code(u32 value, u32 sign)\n{{\n    {lines}\n}}\n\n"
    changes = (_CODES_OF, helper + _CODES_OF), ("value & sign ? 8u : 0u", "sign_code(value, sign)")
    return Variant(name, CAMERA, changes, "")


CLEAN: dict[str, tuple[Variant, ...]] = {
    "PC5_directives_with_comments": (
        Variant("an address behind the header", CAMERA, ((_INCLUDE, '#include "gen_native.h" /* 0x000400 */\n'),), ""),
        Variant("an address in each gap", CAMERA,
                ((_INCLUDE, '/* 0x000400 */ # include /* 0x000400 */ "gen_native.h" /* 0x000400 */\n'),), ""),
        _camera("a macro with an address", top="#define SECOND 0xFFFFEE82u /* 0x000404 */\n", load="gen_load(SECOND, 2)"),
    ),
    "PC6_byte_of_ram_behind_an_and": (
        _camera("a call without arguments", main=_MASK_OF, load=f"({_HIGH} | (byte_mask() & {_LOW}))"),
        _camera("a call with one", main=_MASK_OF.replace("void", "u32 all").replace("0xFFu", "all | 0xFFu"),
                load=f"({_HIGH} | (byte_mask(0x80u) & {_LOW}))"),
        _camera("a size", load=f"({_HIGH} | ({_LOW} & 0xFDu) | (u32)(sizeof(u16) & {_LOW}))"),
        _camera("a value in parentheses", load=f"({_HIGH} | ((sum | 0xFFu) & {_LOW}))"),
    ),
    "PC7_long_from_a_device_into_ram": (
        Variant("a read in one", CROSS_READ, (), ""),
        Variant("a read in two", CROSS_READ, ((_READ, "gen_device_rd(0xDFFFFEu, 2) << 16 | gen_load(0xE00000u, 2)"),), ""),
        Variant("a write in one", CROSS_WRITE, (), ""),
        Variant("a write in two", CROSS_WRITE,
                ((_WRITE, "gen_device_wr(0xDFFFFEu, 2, m68k.d[0] >> 16);\n    gen_store(0xE00000u, 2, m68k.d[0]);"),), ""),
    ),
    "PC8_helpers_with_branches": (
        _sign("a return from a branch", "if ((value & sign) != 0u) return 8u;\n    return 0u;"),
        _sign("two cases", "switch (value & sign) { case 0u: return 0u; default: return 8u; }"),
        _sign("two conditions and a choice", "return value == 0u || value < sign ? 0u : 8u;"),
        _sign("a character", "if (value & sign) return '\\x08';\n    return 0u;"),
    ),
    "PC9_small_tables": (
        _camera("static behind the type", load="gen_load(0xFFFFEE82u, 2) + small_tbl[sum & 7u] - (sum & 7u)",
                top="const u8 static small_tbl[8] = {0, 1, 2, 3, 4, 5, 6, 7};\n"),
        _camera("a loop for the vector unit", line="{ u32 i; for (i = 0; i < 64u; ++i) ram[0xB000u + i] ^= 0x5Au; }"
                "\n    { u32 i; for (i = 0; i < 64u; ++i) ram[0xB000u + i] ^= 0x5Au; }"),
    ),
}  # fmt: skip
