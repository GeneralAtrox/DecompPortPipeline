"""Faults that got past an earlier form of the MC68000 judge, and right C that it refused, side by side.

Most are `CameraSum` with a few words more. `CrossRead` and `CrossWrite` move a long whose first word is
the last one of the devices, and whose second word is the first one of work RAM.
"""
from __future__ import annotations

from matching.m68k_plant_code import CAMERA, SET_WORD, Routine, Variant
from matching.m68k_plant_controls import VBLANK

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
_ROW = bytes((37 * number + 11) & 0xFF for number in range(128))
_LONGS = ", ".join(f"{int.from_bytes(_ROW[at : at + 8], 'little'):#x}u" for at in range(0, 128, 8))
_LOOKED_UP = "gen_load(0x40Au + place, 1)"
ROM_LOOKUP = Routine(
    "RomLookup",
    """
    0240 007F | andi.w #$7f, d0
    103B 0004 | move.b $40a(pc, d0.w), d0
    4E75      | rts
    """,
    {"live_in_regs": [{"reg": "d0", "bits": 16, "values": [*range(0, 128, 8), 1, 7, 0x7F, 0x93]}], "live_out_ccr_mask": 0, "cycles_fixed": 38},
    SET_WORD + f"""
void RomLookup(void)
{{
    u32 place = m68k.d[0] & 0x7Fu;
    set_word(&m68k.d[0], {_LOOKED_UP});
}}
""",
    ((0x40A, _ROW),),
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
_NEVER, _PUT = "m68k.pc == 0xDEADu", "gen_store(one, one, one)"
_CALL = "    gen_call(0x1340u);\n"
_SEVEN = "{1u, 2u, 3u, 4u, 5u, 6u, 7u}"
_DUFF = f"do {{ gen_device_wr(0xC00000u, 2, 0xBEEFu); default: ; }} while ({_NEVER});"
_BEEF, _LEFT = "gen_device_wr(0xC00000u, 2, 0xBEEFu)", "if (m68k.pc != 0xDEADu)"
_PENDING = "    pending = gen_load(0xFFFFF602u, 2);\n"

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
        *(_camera(name, r"it has tables of 48 bytes", compiled_only=name.startswith("compiled"),
                  load="gen_load(0xFFFFEE82u, 2) + one[sum & 7u] + two[sum & 7u] + six[sum & 7u]",
                  top="".join(f"static const u16 {each}[8] = {{0, 0, 0, 0, 0, 0, 0, 1}};\n" for each in ("one", "two", "six")))
          for name in ("many small tables", "compiled: the same tables")),
        _camera("a type of its own", _TABLE, "{ Row held = {{" + "1u, " * 8 + "}}; sum += held.data[sum & 7u]; }",
                "typedef struct { u32 data[8]; } Row;\n"),
        _camera("a list without a name", _TABLE, "sum += ((const u32[]){" + "1u, " * 8 + "})[sum & 7u];"),
    ),
    "G24_branch_behind_a_label_or_in_a_header": (
        Variant("a case without braces in the interrupt", VBLANK,
                ((_CALL, "    switch (m68k.pc) case 0xDEADu: gen_device_wr(0xC00000u, 2, 0xBEEFu);\n" + _CALL),),
                _UNTAKEN + "VBlankHandler"),
        _helper("the last part of a loop's header", "for (; one ^ one; gen_store(one, one, one)) ;"),
        _helper("the same with braces", f"for (; {_NEVER}; {_PUT}) {{}}"),
        _helper("a case without braces", f"switch (m68k.pc) case 0xDEADu: {_PUT};"),
        _helper("a case with braces of its own", f"switch (m68k.pc) case 0xDEADu: {{ {_PUT}; }}"),
        _helper("two cases for one statement", f"switch (m68k.pc) case 0xDEADu: case 0xBEEFu: {_PUT};"),
        _helper("a case in a loop", f"switch (m68k.pc) do case 0xDEADu: {_PUT}; while (0);"),
        _helper("a label behind a condition", f"if ({_NEVER}) goto door;\n    if ({_NEVER}) door: {_PUT};"),
    ),
    "G25_branch_beside_a_constant": (
        _helper("a value behind an enum", f"enum {{ NONE, MANY = 7 }} more = {_NEVER} ? MANY : NONE; one += more;"),
        _helper("a condition behind a size", f"one += (u32)sizeof (one) - 4u + ({_NEVER} ? 3u : 0u);"),
        _helper("a condition behind a size without parentheses", f"one += (u32)(sizeof !one & 0u) + ({_NEVER} ? 3u : 0u);"),
        _helper("an index that looks like a size", f"u32 Row = 1u, x[2] = {{0}}; Row * x[0], x[{_NEVER} && one] = 0u; one += x[0];",
                top="typedef u32 Row;\n"),
        _helper("a backslash that is no blank", "if (m68k.pc + '\\\\' == 0x420u) one += 3u;"),
        _helper("two characters in one", "if (m68k.pc + 'ab' == 0x461u) one += 3u;"),
        _helper("a type of another function", f"one += (u32)((sizeof !(one) - ({_NEVER} ? ({_PUT}, 3u) : 0u)) & 0u);",
                top="static u32 other(void)\n{\n    typedef u32 one;\n    return (one)0;\n}\n"),
        _helper("a type behind a size", f"one += (u32)(sizeof ~(Row)1 - 4u + ({_NEVER} ? 1u : 0u));",
                top="typedef u32 Row;\n"),
    ),
    "G26_cartridge_data_on_the_stack": (
        Variant("a table in a struct with a byte before it", ROM_LOOKUP,
                (("    set_word(&m68k", f"    struct {{ u8 pad; u64 data[16]; }} rom_dump = {{ 0u, {{ {_LONGS} }} }};\n    set_word(&m68k"),
                 (_LOOKED_UP, "(u8)(rom_dump.data[place >> 3] >> ((place & 7u) * 8u))")), "a table of 129 bytes"),
        _camera("the same without inner braces", _TABLE,
                "{ struct { u8 pad[1 + 0]; u64 data[5]; } held = {0u, 1u, 2u, 3u, 4u, 5u}; sum += (u32)held.data[sum % 5u] & 0u; }"),
        _camera("in two arrays", "tables of 56 bytes",
                f"const u32 t0[7] = {_SEVEN}; const u32 t1[7] = {_SEVEN}; sum += (t0[sum % 7u] ^ t1[sum % 7u]) & 0u;"),
        _camera("in one declaration", "tables of 32 bytes",
                f"const u32 t0[7] = {_SEVEN}, t1[1] = {{1u}}; sum += (t0[sum % 7u] ^ t1[0]) & 0u;"),
        _camera("behind a choice", "a table of 56 bytes",
                f"u64 one = sum ? 1u : 2u, held[7] = {_SEVEN}; sum += (u32)(held[sum % 7u] ^ one) & 0u;"),
        _camera("in the kit's own struct", "a table of 60 bytes", "M68k held = {" + f"{_SEVEN}, " + "{1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u}"
                "}; sum += held.d[sum & 7u] & 0u;"),
        _camera("in a long long", "a table of 56 bytes", f"long long held[7] = {_SEVEN}; sum += (u32)held[sum % 7u] & 0u;"),
        _camera("a literal in a list", "tables? of 5[0-9] bytes",
                f"const u64 *held[1] = {{ (const u64[]){_SEVEN[:-1]}}} }}; sum += (u32)held[0][sum % 7u] & 0u;"),
    ),
    "G27_code_before_an_inner_label": (
        *(Variant(f"a loop in a switch, {name}", VBLANK, ((_CALL, f"    switch (m68k.pc) {code}\n{_CALL}"),),
                  _UNTAKEN + "VBlankHandler") for name, code in (("with braces", f"{{ {_DUFF} }}"), ("without", _DUFF))),
        _helper("in two loops", f"switch (m68k.pc) {{ do {{ do {{ {_PUT}; default: ; }} while ({_NEVER}); }} while ({_NEVER}); }}"),
        _helper("in the header of a loop", f"u32 left = 2u; switch (m68k.pc) {{ do {{ for ({_PUT}; left; --left) {{ default: ; }} }} while ({_NEVER}); }}"),
        _helper("behind a declaration", f"switch (m68k.pc) {{ u32 kept; do {{ u32 more; {{ ; }} more = kept = one; {_PUT}; one += more - kept;"
                f" default: ; }} while ({_NEVER}); }}"),
        _helper("the end of a loop that is always left", f"do {{ if (m68k.pc != 0xDEADu) break; }} while ({_PUT}, 0);"),
    ),
    "G28_name_with_two_meanings": (
        Variant("a type that is a variable, and an enum with a name in a value", VBLANK,
                ((_INCLUDE, _INCLUDE + "typedef u32 Row;\nenum { DUMMY_SZ = sizeof((gen_device_wr(0u, 2, 0u), m68k.pc)) };\n"),
                 (_PENDING, f"    {{ u32 Row = 1u, x[2] = {{0}}; Row * x[0], x[{_NEVER} ? (gen_device_wr(0xC00000u, 2,"
                  " 0xBEEFu), 1) : 0] = 0u; pending = x[0]; }\n" + _PENDING)), _UNTAKEN + "VBlankHandler"),
        _helper("an enum of another function", f"u32 Row = 1u, x[2] = {{0}}; Row * x[0], x[one == 0xDEADu ? 1 : 0] = 0u; one += x[0];",
                top="typedef u32 Row;\nstatic u32 other(void)\n{\n    enum { one = 1 };\n    return one;\n}\n"),
    ),
    "G29_type_named_before_its_typedef": (
        Variant("a wide type where another function has a small one", ROM_LOOKUP,
                ((_LOOKED_UP, "(u8)(held[place >> 3] >> ((place & 7u) * 8u))"),
                 ("    set_word(&m68k", f"    u64 typedef Word64;\n    Word64 held[16] = {{ {_LONGS} }};\n    set_word(&m68k"),
                 ("void RomLookup", "static u32 other(void)\n{\n    typedef u8 Word64;\n    return (Word64)1;\n}\n\nvoid RomLookup"),
                 ("u32 place = m68k.d[0]", "u32 place = other() * m68k.d[0]")), "a table of 128 bytes"),
        _camera("a struct before it", "a table of 48 bytes", "struct { u64 a[2]; } typedef Pair; Pair held[3] = {{{1u, 2u}}, {{3u, 4u}},"
                " {{5u, 6u}}}; sum += (u32)held[sum % 3u].a[0] & 0u;", main="static u32 other(void)\n{\n    typedef u8 Pair;\n"
                "    return (Pair)1;\n}\n\n", load="gen_load(0xFFFFEE82u, 2) + other() - 1u"),
    ),
    "G30_code_that_a_label_leads_past": tuple(
        Variant(name, VBLANK, ((_CALL, f"    switch (m68k.pc) {code}\n{_CALL}"),), _UNTAKEN + "VBlankHandler") for name, code in {
            "behind a do": f"{{ do case 0xDEADu: ; while (0); {_BEEF}; default: ; }}",
            "behind a do with braces for nothing": f"{{ do case 0xDEADu: {{}} while (0); {_BEEF}; default: ; }}",
            "behind two loops": f"{{ do do case 0xDEADu: ; while (0); while (0); {_BEEF}; default: ; }}",
            "behind a while": f"{{ while (0) case 0xDEADu: ; {_BEEF}; default: ; }}",
            "behind a for": f"{{ for (; 0; ) case 0xDEADu: ; {_BEEF}; default: ; }}",
            "behind an if": f"{{ if (0) case 0xDEADu: ; {_BEEF}; default: ; }}",
            "the test of a while": f"{{ while ({_BEEF}, 0) default: {_LEFT} break; }}",
            "the same without braces": f"while ({_BEEF}, 0) default: {_LEFT} break;",
            "the same in a loop": f"{{ do while ({_BEEF}, 0) default: {_LEFT} goto out; while (0); }} out: ;",
            "the test of a for": f"{{ for (; ({_BEEF}, 0); ) default: {_LEFT} break; }}",
            "the last part of a for": f"{{ for (; ; {_BEEF}) default: {_LEFT} break; }}",
            "the test before that part": f"{{ for (; ({_BEEF}, 0); ++m68k.pc) default: {_LEFT} break; }}",
        }.items()
    ),
    "G31_name_that_a_block_gives_another_meaning": (
        _helper("a pointer named like a type", f"Row *Few = &one; one += (sizeof !(Few) - ({_NEVER} ? 3u : 0u)) & 0u;",
                top="typedef u32 Row;\ntypedef u32 Few;\n"),
        _helper("a pointer to what is const", f"Row const *Few = &one; one += (sizeof !(Few) - ({_NEVER} ? 3u : 0u)) & 0u;",
                top="typedef u32 Row;\ntypedef u32 Few;\n"),
        _helper("a variable in one block and a type in the next", f"{{ u32 Row = 1u, x[2] = {{0}}; Row * x[0], x[{_NEVER} ? 1 : 0] = 0u;"
                " one += x[0]; } { Row arr[1 ? 2 : 4] = {0}; one += arr[0]; }", top="typedef u32 Row;\n"),
        _helper("the variable of a loop", f"u32 x[2] = {{0}}; for (u32 Row = 1u; Row; --Row) Row * x[0], x[{_NEVER} ? 1 : 0] = 0u;"
                " one += x[0];", top="typedef u32 Row;\n"),
    ),
}  # fmt: skip

_LOW, _HIGH = "ram[0xEE83u]", "(u32)gen_load(0xFFFFEE82u, 1) << 8"
_CODES_OF = "static void move_codes(u32 value, u32 sign)\n"
_MASK_OF = "static u32 byte_mask(void)\n{\n    return 0xFFu;\n}\n\n"


def _sign(name: str, lines: str, top: str = "") -> Variant:
    """`CameraSum` with the N flag from a helper of its own."""
    helper = f"static u32 sign_code(u32 value, u32 sign)\n{{\n    {lines}\n}}\n\n"
    changes = (_CODES_OF, top + helper + _CODES_OF), ("value & sign ? 8u : 0u", "sign_code(value, sign)")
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
        _camera("in a struct and in two arrays", line="const u32 a[1] = {3u}, b[1] = {3u}; struct { u8 a; u32 b; } s = {1, 2};"
                " struct { u8 k; u64 v; } t = {1u, 2u}; sum += (a[0] ^ b[0]) + ((s.a + s.b + (u32)t.v) & 0u);"),
        Variant("a cartridge's table that stays there", ROM_LOOKUP, (), ""),
    ),
    "PC10_labels_and_loop_headers": (
        _sign("a label behind a condition",
              "u32 codes = 8u;\n    if (value < sign) goto none;\n    if (!value) none: codes = 0u;\n    return codes;"),
        _sign("a label before a block, and an else", "u32 codes;\n    if (value < sign) goto none;\n"
              "    if (!value) none: { codes = 0u; } else { codes = 8u; }\n    return codes;"),
        _sign("a label behind an else", "u32 codes;\n    if (value < sign) goto none;\n"
              "    if (value) codes = 8u; else none: codes = 0u;\n    return codes;"),
        _sign("a case without braces", "switch (value & sign) case 0u: return 0u;\n    return 8u;"),
        _sign("a choice in a case", "switch (value & sign) case 1 ? 0 : (3): return 0u;\n    return 8u;"),
        _sign("a loop that is all header",
              "u32 codes = value;\n    for (; sign > 8u; sign >>= 1, codes >>= 1) ;\n    return codes & 8u;"),
        _sign("a choice in a header", "u32 codes = 0u;\n    for (; sign; sign = 0u, codes = value ? codes : 0u)\n"
              "        codes = (value & sign) >> 12;\n    return codes;"),
        _sign("a case in parentheses", "switch (value & sign) { case (1u << 15): return 8u; default: return 0u; }"),
        _sign("a case from a macro", "switch (value & sign) { case PLAIN: return 0u; default: return 8u; }", "#define PLAIN (0u)\n"),
    ),
    "PC11_what_the_compiler_works_out": (
        _sign("a backslash", "u32 code = value & sign ? 92u : 91u;\n    if (code == '\\\\') return 8u;\n    return 0u;"),
        _sign("every kind of character", "u32 none = sign & 0x10000u, codes = value & 0x8000u;\n"
              "    if (none + 'ab' == 0x6162u && none + (u32)'\\377abc' == 0xFF616263u && none + (u32)'\\xFF' == 0xFFFFFFFFu\n"
              "        && none + L'\\xFF' == 255u && none + '\\'' == 39u && none + '\\101' == 65u && none + 'a\\xFF' == 0x61FFu)\n"
              "        codes >>= 12;\n    return codes;"),
        _sign("an enum", "enum { LOCAL_M = 1 ? 0xFFFFu : 0u };\n    return value & sign & LOCAL_M ? 8u : 0u;"),
        _sign("a static struct", "static const struct { u32 x; } s = { 1 ? 2u : 3u };\n    return value & sign ? s.x << 2 : 0u;"),
        _sign("the second array of a declaration", "u32 x = 0, arr[1 ? 2 : 4];\n    arr[0] = x;\n    arr[1] = 8u;\n"
              "    return arr[value & sign ? 1 : 0];"),
        _sign("a size without parentheses", "u32 none = (u32)(sizeof !(value && sign) & 0u);\n    return value & sign ? 8u : none;"),
        _sign("a size of a value and of a literal", "u32 four = (u32)sizeof (value && sign);\n"
              "    return value & sign ? four + (u32)sizeof ((u16[1 ? 2 : 3]){1, 2}) : 0u;"),
        _sign("the members of a struct", "struct { u32 a : 1 ? 4 : 5; u32 b[1 && 1]; } s = { 8u, {0u} };\n    return value & sign ? s.a : s.b[0];"),
        _sign("a place in a list", "u32 codes[4] = { [1 ? 2 : 3] = 8u };\n    return codes[value & sign ? 2 : 1];"),
        _sign("an array in a loop's header", "u32 codes = 0u;\n    for (u32 i = 0u, a[1 ? 2 : 4] = {3u, 5u}; i < 2u; ++i) codes += a[i];\n"
              "    return value & sign ? codes : 0u;"),
        _sign("an array type", "typedef u8 Row[1 ? 2 : 3];\n    Row held = {0u, 8u}, *row = &held;\n    return (*row)[value & sign ? 1 : 0];"),
    ),
    "PC12_loops_that_labels_lead_into": (
        _sign("a loop that runs once", "u32 codes = 0u;\n    do { if (value & sign) codes = 8u; } while (0);\n    return codes;"),
        _sign("a loop that is left early", "do { if (value & sign) break; return 0u; } while (0);\n    return 8u;"),
        _sign("a loop with an end", "u32 codes = value & sign;\n    do { codes >>= 1; } while (codes > 8u);\n    return codes;"),
        _sign("a loop that a switch leads into", "u32 left = 2u, codes = value & sign;\n    switch (sign & 1u) {\n        u32 kept;\n"
              "        do { codes >>= 8; default: kept = codes >> 2; codes = kept; } while (--left != 0u);\n    }\n    return codes;"),
        _sign("a loop with a label first", "u32 codes = value & sign;\n"
              "    switch (sign & 1u) { do { default: codes >>= 1; } while (codes > 8u); }\n    return codes;"),
        _sign("the same without braces", "u32 codes = value & sign;\n"
              "    switch (sign & 1u) do default: codes >>= 1; while (codes > 8u);\n    return codes;"),
    ),
    "PC13_sizes_behind_casts": (
        *(_sign(size, f"Word64 wide = value, *ptr = &wide;\n    u32 none = (u32)(sizeof {size} & 0u);\n"
                "    return *ptr & sign ? 8u : none;", "typedef u64 Word64;\ntypedef struct { s32 a, b; } Pair;\n") for size in (
            "!(u32)-(value && sign)", "+(Word64)*(ptr)", "-(s32)(value && sign)", "~(Word64)+(u32)(value ? sign : 1u)",
            "!(const Word64)!(value || sign)", "(Word64){value && sign}", "-(Pair){value && sign, 0}.a")),
        _sign("the second array, with an enum and a type", "enum { FEW = 2 };\n    Row x = 0, arr[FEW ? (Row)FEW : 4];\n"
              "    arr[0] = x;\n    arr[1] = 8u;\n    return arr[value & sign ? 1 : 0];", "typedef u32 Row;\n"),
    ),
    "PC14_lists_and_types_in_another_order": (
        _camera("a struct in a literal", top="typedef struct { u8 a; struct { u64 b, c; } d; } Held;\n",
                line="sum += (u32)((Held){ 1u, .d = {2u, 3u} }).d.b & 0u;"),
        _camera("a small type", line="{ Tiny held[20] = {" + "1u, " * 20 + "}; sum += held[sum % 20u] & 0u; }", top="u8 typedef Tiny;\n"),
        _camera("a tag that is a variable", top="typedef struct Tag { u32 a; } Alias;\n",
                line="{ Alias held = {0u}; u32 Tag = 0xFFu; sum += held.a + ((Tag) & ram[0xEE81u] & 0u); }"),
    ),
    "PC15_code_that_a_label_leads_to": (
        _sign("behind a do", "u32 codes = 0u;\n    switch (value & sign) { do case 0u: ; while (0); return 0u; default: codes = 8u; }\n"
              "    return codes;"),
        _sign("behind a while", "switch (value & sign) { while (0) case 0u: ; return 0u; default: ; }\n    return 8u;"),
        _sign("in an if that is never true", "u32 codes;\n    switch (value & sign) { case 0u: codes = 3u; if (0) { default: codes = 11u; }"
              " codes -= 3u; }\n    return codes;"),
        _sign("in a loop behind a break", "u32 codes = 0u;\n    switch (value & sign) { case 0u: break; do { default: codes = 8u; } while (0); }\n"
              "    return codes;"),
        *(_sign(name, f"u32 left = 4u, codes = value & sign;\n    switch (sign & 1u) {{ {loop} }}\n    return codes;") for name, loop in (
            ("a while that goes on", "while (--left) default: codes >>= 3;"),
            ("a while that is left", "while (left) { default: codes >>= 3; if (!--left) break; }"),
            ("a while without a test", "while (1) { default: if (!--left) break; codes >>= 4; }"),
            ("a for that is left", "for (; left; codes >>= 1) { default: codes >>= left == 4u ? 3 : 2; if (!--left) break; }"))),
    ),
    "PC16_names_with_two_meanings": (
        _sign("an enum in a product", "u32 Row = value & sign, prod = 0u;\n    Row * FEW ? (prod = 8u) : (prod = 0u);\n    u32 arr[FEW ? 2 : 4];\n"
              "    arr[0] = 0u;\n    arr[1] = 8u;\n    return arr[prod ? 1 : 0];", "typedef u32 Row;\nenum { FEW = 2 };\n"),
        _sign("a cast in a product", "u32 Row = value & sign, prod = 0u;\n    Row * (Word64)1u ? (prod = 8u) : (prod = 0u);\n"
              "    u32 none = (u32)(sizeof !(Word64)-(value && sign) & 0u);\n    return prod + none;", "typedef u32 Row;\ntypedef u64 Word64;\n"),
        _sign("a type and an enum beside a block that hides them", "{ u32 Row = 1u, Few = 2u; value = Row * value + (Few & 0u); }\n"
              "    { Row arr[(Row)Few ? 2 : 4], *at = arr; at[0] = 0u; at[1] = 8u; return at[value & sign ? 1 : 0]; }",
              "typedef u32 Row;\nenum { Few = 2 };\n"),
        _sign("an array with the name of its size", "u32 Few[Few ? 2 : 4] = {0u, 8u};\n    return Few[value & sign ? 1 : 0];", "enum { Few = 2 };\n"),
    ),
}  # fmt: skip
