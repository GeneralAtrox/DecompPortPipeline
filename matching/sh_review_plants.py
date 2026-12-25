"""Faults that a review of the SuperH checker found accepted, and correct files close to them.

They cover stand-ins that lend the game's bytes to a wrong function, ways to declare a name of
another file in a source, types and assembler that a pattern misses, switches whose size a call or
a case further up hides, damaged objects, and data that is shorter than the game's.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Callable, Iterator, Sequence

from arch.sh_code import sweep
from formats import FormatError, ObjectUnit
from formats.elf import parse_elf_object
from formats.flat_image import FlatSpec, parse_flat_image
from formats.sh_coff import parse_sh_coff_object
from formats.sysrof import parse_sysrof_object
from matching import sh_fixtures as fx
from matching.sh_fixtures import DATA, DATA_VA, TEXT_VA, Content, Reloc, words
from matching.sh_outcomes import ACTOR, STATE, Outcome, judged, lint, linted
from matching.sh_standin import verify_with_standins
from matching.sh_verify import LAYOUT, OPCODE, PADDING, POOL32, ShFunction, ShReport, ShTu
from projects.sh2_lint import (
    DUPLICATE_TYPE,
    INLINE_ASM,
    LOCAL_EXTERN,
    lint_externals,
    read_workspace,
)

# Stand-ins

ISLAND = "D101 D202 A004 0009 11111111 22222222 312C 000B 0009 0000"  # constants between the code
_TURNED = "D102 D201 A004 0009 22222222 11111111 312C 000B 0009 0000"  # both, and both loads
_VALUES = "D101 D202 A004 0009 22222222 11111111 312C 000B 0009 0000"  # only the constants


def _coff(code: bytes, relocs: tuple[Reloc, ...] = ()) -> ObjectUnit:
    marks = ((0, "CODE"),)
    return parse_sh_coff_object(fx.write_coff(Content(code, {"fn_1": 0}, relocs, marks=marks)))


def _first_alone(padding: str) -> ShReport:
    """`fn_1` of the pair without `fn_2`, and with this behind its delay slot."""
    pair, code = fx.coff_pair(), "D102 D203 341C 000B 2242" + padding + "13572468 00000000"
    unit = _coff(words(code), (Reloc(0x10, "g_first"),))
    return verify_with_standins(unit, pair.image, pair.tu, pair.symbols, ["fn_1"])


def _standin_padding() -> list[Outcome]:
    return [judged("nop for zero", _first_alone("0009"), PADDING, at=fx.PADDING_AT)]


def _beside(game: str, own: str, at: int, name: str) -> ShReport:
    """The function `name` at `at`, compiled alone as `own`, in a file of two functions."""
    retail, second = words(game), TEXT_VA + (at or len(words(ISLAND)))
    listed = (ShFunction("fn_1", TEXT_VA), ShFunction("fn_2", second))
    image = parse_flat_image(retail + bytes(0x100), FlatSpec(TEXT_VA))
    content = Content(words(own), {name: 0}, marks=((0, "CODE"),))
    unit = parse_sh_coff_object(fx.write_coff(content))
    return verify_with_standins(unit, image, ShTu(TEXT_VA, TEXT_VA + len(retail), listed), {}, [name])


def _island(own: str) -> ShReport:
    return _beside(ISLAND + "D101 000B 0009 0000 33333333", own, 0, "fn_1")


def _standin_island() -> list[Outcome]:
    return [
        judged("constants and loads", _island(_TURNED), OPCODE, POOL32, at=0),
        judged("constants alone", _island(_VALUES), POOL32, at=8),
        judged("code behind it", _island(ISLAND.replace("312C", "313C")), OPCODE, at=0x10),
    ]


# The C

_GAME = {"game.h": ACTOR + STATE + b"#define PACKED\nint work(int);\nextern int count;\n"}


def _of_c(texts: Sequence[str], code: str) -> list[Outcome]:
    include = b'#include "game.h"\n'
    return [linted(text, lint(_GAME, include + text.encode() + b"\n"), code) for text in texts]


def _foreign_names() -> list[Outcome]:
    space = read_workspace(_GAME, {"tu.c": b'#include "game.h"\n'})
    needed = _coff(words("000B 0009 00000000 00000000"), (Reloc(4, "work"), Reloc(8, "elsewhere")))
    codes = {finding.code for finding in lint_externals(needed, space, "tu.c")}
    return [
        *_of_c((
            "void *(foreign_pointer)(int);", "int foreign_second(int), dummy;",
            "int dummy = 1, foreign_after_value(int);",
            "int f(void) { int (inner)(int); return inner(1); }",
            "int f(void) { return never_declared(123); }",
            "int f(void) { return (never_declared)(123); }",
            "typedef int F(int);\nF behind_a_type;",
            "#define PROTO int from_macro(int)\nPROTO;",
            "#define PROTO(name) int name(int)\nPROTO(from_macro);",
        ), LOCAL_EXTERN),
        linted("only the object shows it", codes, LOCAL_EXTERN),
    ]  # fmt: skip


def _hidden_types() -> list[Outcome]:
    return _of_c((
        "struct PACKED Actor { int y; };", "struct __attribute__((packed)) Actor { int y; };",
        "typedef struct PACKED Actor { int y; } Other;",
    ), DUPLICATE_TYPE)  # fmt: skip


def _vendor_asm() -> list[Outcome]:
    return _of_c((
        "#pragma inl_asm(f)\nint f(void) { return 1; }", 'void f(void) { _builtin_asm("nop"); }',
        'void f(void) { __builtin_asm("nop"); }',
    ), INLINE_ASM)  # fmt: skip


# Switches

# GNU C 2.9 -O2 from C written for this: seven cases, of which `case 0` jumps back to the start.
_BACKWARD = (
    "2FE6 D207 6EF3 6122 315C 2212 E106 3416 8D40 75FF 6343 C703 333C 013D 0123 0009 0000 0000"
    "FFE6 0020 0030 0040 0050 0060 0070" + "0009" * 7 + "A027 E103" + "0009" * 6 + "6153 4108 A01D 315C"
    "0009 0009 0009 0009 6022 CA09 A016 2202 0009 0009 0009 0009 A012 E04D" + "0009" * 6
    + "3458 A007 2242" + "0009" * 5 + "9105 2212 6022 305C 6FE3 000B 6EF6 03E8"
)
_BACKWARD_TARGETS = (0x06, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90)
# `cmp/hi` with 5 belongs to what is before the call; the eight cases behind it have no comparison.
_BEHIND_CALL = (
    "E205 3826 8B02 0009 0009 0009 {call} 0009 6083 4000 6103 C702 001D 0023 0009 0000"
    "0012 001A 0022 002A 0032 003A 0042 004A" + "E001 000B 0009 0009" * 8
)
_BEHIND_TARGETS = tuple(range(0x30, 0x70, 8))


def _switch_errors(code: str, targets: Sequence[int]) -> tuple[str, ...]:
    found = [table.targets for table in sweep(words(code), TEXT_VA, ">").tables]
    wanted = [tuple(TEXT_VA + target for target in targets)]
    return () if [tuple(row) for row in found] == wanted else (f"{targets} and not {found}",)


def _switch_sizes() -> list[Outcome]:
    rows = [("a case further up", _BACKWARD, _BACKWARD_TARGETS)]
    for name, call in (("jsr", "410B"), ("bsrf", "0103"), ("bsr", "B030")):
        rows.append((f"behind {name}", _BEHIND_CALL.format(call=call), _BEHIND_TARGETS))
    return [Outcome(name, ("every case",), _switch_errors(code, targets)) for name, code, targets in rows]


# Damaged files

_DAMAGE = (b"\x00", b"\x7f", b"\xff", b"\0\0\0\0", b"\x80\0\0\0", b"\xff\xff\xff\xff")


def damaged(data: bytes) -> Iterator[bytes]:
    """`data` cut off at each byte, and with other values at each byte."""
    for at in range(len(data)):
        yield data[:at]
        for value in _DAMAGE:
            yield (data[:at] + value + data[at + len(value) :])[: len(data)]


def damaged_sysrof(data: bytes) -> Iterator[bytes]:
    """The same for each record of a SYSROF object, with a right checksum: that hides nothing."""
    yield from (data[:at] for at in range(len(data)))
    at = 0
    while at < len(data):
        end = at + data[at + 1]
        body = data[at + 2 : end - 1]
        for place in range(len(body) + 1):
            for value in (None, 0, 1, 3, 4, 5, 0x7F, 0xFF):
                changed = body[:place] + (b"" if value is None else bytes([value]) + body[place + 1 :])
                raw = bytes([data[at], len(changed) + 3]) + changed
                yield data[:at] + raw + bytes([0xFF - sum(raw) & 0xFF]) + data[end:]
        at = end


def _survivors(read: Callable[[bytes], object], files: Iterator[bytes]) -> Outcome:
    refused, others = 0, set()
    for data in files:
        try:
            read(data)
        except FormatError:
            refused += 1
        except Exception as error:  # noqa: BLE001 -- the fault is that anything else comes out
            others.add(f"{type(error).__name__} instead of FormatError")
    return Outcome("", ("FormatError",) if refused else (), tuple(sorted(others)))


def _damaged_files() -> list[Outcome]:
    pair, leaf, loop, switch = fx.coff_pair(), fx.shc_leaf(), fx.gnu_loop(), fx.shc_switch()
    spec = FlatSpec(TEXT_VA, ((TEXT_VA + 0x10, TEXT_VA + 0x20),))
    rows = {
        "COFF": (parse_sh_coff_object, damaged(fx.write_coff(pair.content))),
        "COFF with data": (parse_sh_coff_object, damaged(fx.write_coff(leaf.content))),
        "ELF": (parse_elf_object, damaged(fx.write_elf(loop.content))),
        "SYSROF": (parse_sysrof_object, damaged_sysrof(fx.write_sysrof(leaf.content))),
        "SYSROF switch": (parse_sysrof_object, damaged_sysrof(fx.write_sysrof(switch.content))),
        "flat image": (lambda data: parse_flat_image(data, spec), (bytes(size) for size in range(0x20))),
    }
    return [replace(_survivors(*row), variant=name) for name, row in rows.items()]


# Data


def _short_data() -> list[Outcome]:
    found, at = [], DATA_VA - TEXT_VA
    for name, fixture in (("SYSROF", fx.shc_leaf()), ("ELF", fx.gnu_loop())):
        content = fixture.content
        short = replace(fixture, content=replace(content, data=content.data[:-4] or b"")).unit
        found.append(judged(f"{name}, four bytes less", fixture.verify(short), LAYOUT))
        unsized = fixture.verify(tu=replace(fixture.tu, data_size=None))
        found.append(judged(f"{name}, size not given", unsized, LAYOUT, at=at))
        elsewhere = replace(fixture.tu, data_size=None, places={**fixture.tu.places})
        constants = _as_rodata(fixture.unit)
        elsewhere.places[".rodata"] = elsewhere.places.pop(DATA)
        for size in (None, len(content.data) + 4):
            report = fixture.verify(constants, replace(elsewhere, rodata_size=size))
            found.append(judged(f"{name} constants, size {size}", report, LAYOUT, at=at))
    return found


def _as_rodata(unit: ObjectUnit) -> ObjectUnit:
    """The same object with its data as constants."""

    def named(name: str) -> str:
        return ".rodata" if name == DATA else name

    return replace(
        unit,
        sections=tuple(replace(section, name=named(section.name)) for section in unit.sections),
        symbols=tuple(
            replace(s, name=named(s.name), section=s.section and named(s.section)) for s in unit.symbols
        ),
        relocs_by_section={
            index: tuple(replace(site, target_name=named(site.target_name)) for site in sites)
            for index, sites in unit.relocs_by_section.items()
        },
    )


REVIEW_FAULTS: dict[str, Callable[[], list[Outcome]]] = {
    "standin_padding_from_the_game": _standin_padding,
    "standin_swapped_island": _standin_island,
    "foreign_name_in_source": _foreign_names,
    "duplicate_type_behind_attribute": _hidden_types,
    "vendor_inline_asm": _vendor_asm,
    "switch_size_behind_call": _switch_sizes,
    "damaged_object_file": _damaged_files,
    "truncated_data_section": _short_data,
}


# What must be accepted


def _refused(report: ShReport, name: str) -> list[str]:
    found = [str(issue) for issue in report.issues]
    return found if found or report.function_verified(name) else [f"{name} is not verified"]


def _short_constant_errors() -> list[str]:
    """The game keeps a short constant of the missing `fn_1` where `fn_2` alone needs a nop."""
    game = "9105 000B 2411 0000 D101 000B 2412 03E8 12345678"
    report = _beside(game, "D101 000B 2412 0009 12345678", 8, "fn_2")
    return _refused(report, "fn_2") + ([] if report.notes else ["the padding is not mentioned"])


def _c_errors() -> list[str]:
    source = b"""#include "game.h"
#define PACKED_PAIR struct PACKED Pair
#define TWICE(x) ((x) + (x))
static int (*handler)(int), own(int);
PACKED_PAIR { int a; int b; };
typedef int F(int);
static F *table[2];
static int own(int a) { struct Pair p; p.a = TWICE(a); return handler(p.a) + (work)(count); }
int f(int a) { int (*local)(int) = own; if (a) (*local)(1); return local(a) + sizeof(struct Actor); }
"""
    space = read_workspace(_GAME, {"tu.c": source})
    known = _coff(words("000B 0009 00000000 00000000"), (Reloc(4, "work"), Reloc(8, "count")))
    return sorted(lint(_GAME, source)) + [str(f) for f in lint_externals(known, space, "tu.c")]


REVIEW_CONTROLS: dict[str, Callable[[], list[str]]] = {
    "standin_island": lambda: _refused(_island(ISLAND), "fn_1"),
    "standin_short_constant_for_padding": _short_constant_errors,
    "ordinary_declarations": _c_errors,
}
