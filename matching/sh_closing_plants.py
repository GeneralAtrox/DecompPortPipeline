"""Faults that the fifth gate of the SuperH checker found accepted, and correct files close to them.

They cover variables whose bytes another one takes over, or that a variable of another file hides;
functions that `0[p]`, or a name that is a type in another branch of `#if`, declares; and code
behind a function that is not the end that SHC writes there, as the start of the function shows.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Callable, Mapping

from core.schema import RelocSite
from formats import ObjectUnit
from formats.sysrof import parse_sysrof_object
from matching import sh_fixtures as fx
from matching.sh_fixtures import BSS, BSS_VA, CODE, DATA, DATA_VA, TEXT_VA, Content, Fixture, Reloc, words
from matching.sh_gate_plants import FIRST, FORMATS, storage
from matching.sh_outcomes import Outcome, judged, lint, linted
from matching.sh_review_plants import GAME, of_c
from matching.sh_verify import LAYOUT, UNMAPPED, ShFunction, ShReport, ShTu
from projects.sh2_lint import LOCAL_EXTERN, lint_object

# Variables. `Row` is the name of one, its place behind the first, and its size

Row = tuple[str, int, int]


def _variables(
    kind: str, static: tuple[Row, ...], common: tuple[Row, ...], room: int, game: Mapping[str, tuple[int, int]],
    alignment: int = 4,
) -> ShReport:  # fmt: skip
    """The verdict on a file with these variables. `game` has the place and the size, or 0 where that
    is not known, of those that the symbols of the game list."""
    code = words("D102 D203 000B 0009 0009 0009 00000000 00000000")
    names = BSS, common[0][0]
    places = {name: BSS_VA + at for name, at, _ in common}
    content = Content(
        code, {"fn": 0}, (Reloc(12, names[0]), Reloc(16, names[1])), bss=max(at + size for _, at, size in static),
        marks=((0, "CODE"), (12, "DATA")), commons={name: size for name, _, size in common}, alignment=alignment,
        statics={name: (at, size) for name, at, size in static},
    )  # fmt: skip
    retail = code[:12] + BSS_VA.to_bytes(4, "big") + places[names[1]].to_bytes(4, "big")
    tu = ShTu(
        TEXT_VA, TEXT_VA + 20, (ShFunction("fn", TEXT_VA),), {BSS: BSS_VA}, bss_size=room,
        symbol_sizes={name: size for name, (_, size) in game.items() if size},
    )  # fmt: skip
    symbols = {name: BSS_VA + at for name, (at, _) in game.items()}
    return Fixture(content, *FORMATS[kind], retail, tu, symbols).verify()


_LOCALS = {"local1": (0, 8), "local2": (8, 8), "shared": (16, 0)}


def _lacking_variables() -> list[Outcome]:
    one, both = (("local1", 0, 8),), (("local1", 0, 8), ("local2", 8, 8))
    rows = {
        "a static array is not there": (one, (("shared", 16, 16),), 24, _LOCALS),
        "nor has the game its size": (one, (("shared", 16, 16),), 24, {**_LOCALS, "local2": (8, 0)}),
        "the last of three": (both, (("shared", 24, 16),), 32, {**_LOCALS, "local3": (16, 8), "shared": (24, 0)}),
        "a common one, and `.bss` is longer": (
            (("local1", 0, 16),), (("shared", 16, 8),), 24, {"shared": (16, 8), "other": (8, 8)}
        ),
    }  # fmt: skip
    found = [judged(name, _variables("ELF", *row), LAYOUT) for name, row in rows.items()]
    for kind in FORMATS:  # `second` has the bytes of `first`, which the file only declares
        report = storage(kind, (24, 0), 24, {"second": 8}, FIRST + 16)
        found.append(judged(f"{kind}, a common array is not there", report, LAYOUT))
    return found


def _beside_foreign() -> list[Outcome]:
    """Two bytes of another file stand in front of the last array, and would pass as its own."""
    found = []
    for kind in FORMATS:
        for size, alignment in ((8, 2), (8, 4), (12, 2)):
            report = storage(kind, (14, size), 24, {"first": 14}, FIRST + 16, alignment=alignment)
            found.append(judged(f"{kind}, short[{size // 2}] for short[5]", report, LAYOUT))
    for name, row in {
        "behind a static array": ((("local", 0, 14),), (("shared", 16, 8),), 24, {"local": (0, 14), "shared": (16, 0)}),
        "twice": (
            (("first", 0, 6),), (("mid", 8, 8), ("last", 18, 8)), 24,
            {"first": (0, 6), "mid": (8, 8), "last": (18, 0)},
        ),
    }.items():  # fmt: skip
        found.append(judged(name, _variables("ELF", *row, 2), LAYOUT))
    return found


def _size_errors() -> list[str]:
    both, shared = (("local1", 0, 8), ("local2", 8, 8)), (("shared", 16, 8),)
    reports = [
        *(storage(kind, (14, 10), 24, {"first": 14}, FIRST + 16, alignment=2) for kind in FORMATS),
        _variables("ELF", both, shared, 24, _LOCALS),
        _variables("ELF", both, (("shared", 64, 8),), 24, {**_LOCALS, "shared": (64, 0), "other": (24, 8)}),
        _variables("ELF", (("local", 0, 14),), (("shared", 16, 10),), 24, {"local": (0, 14), "shared": (16, 0)}, 2),
        _variables(
            "ELF", (("first", 0, 6),), (("mid", 8, 8), ("last", 18, 10)), 24,
            {"first": (0, 6), "mid": (8, 8), "last": (18, 0)}, 2,
        ),
    ]  # fmt: skip
    found = [str(issue) for report in reports for issue in report.issues]
    return found if found or all(r.is_whole_file for r in reports) else ["a file is not verified"]


# The C

_TYPE = "typedef int F(int);\n"
_USE = "return a + (int)sizeof(hidden(1)); }"


def _reversed_subscripts() -> list[Outcome]:
    rows = ("0[p]", "(a - a)[p]", "0[0[q]]", "0[a ? p : p]", "a[p]", "0[(p)]", "0[s->list]")
    start = "F *p[1]; F *q[1][1]; struct Calls { F *list[1]; } *s = 0;"
    return of_c([
        f"{_TYPE}int f(int a) {{ {start} {{ __typeof__(*{row}) hidden; {_USE} }}" for row in rows
    ], LOCAL_EXTERN)  # fmt: skip


def _types_elsewhere() -> list[Outcome]:
    table, number = "static F *P[1];", "static int P;"
    rows = (
        (table, "(P)[0]"), (table, "0[(P)]"), (table, "(sizeof(P)[0] ? q : 0)"), (table, "((P)[0])"),
        (table, "*(P)"), (number, "(sizeof(P) + 1 ? q : 0)"), (number, "*((P) + &q)"), (number, "((P) ? q : 0)"),
    )  # fmt: skip
    return of_c([
        f"{_TYPE}#ifdef NEVER\ntypedef int P;\n#else\n{given}\n#endif\n"
        f"int f(int a) {{ F *q = 0; {{ __typeof__(*{value}) hidden; {_USE} }}"
        for given, value in rows
    ], LOCAL_EXTERN)  # fmt: skip


def _c_errors() -> list[str]:
    source = b"""#include "game.h"
struct Pair { int a; };
enum Kind { ONE, TWO };
struct Pair (pair_of)(int a) { struct Pair s; s.a = a; return s; }
struct Pair (pair_in(int a)) { return pair_of(a); }
struct Pair ((pair_too))(a) int a; { return pair_of(a); }
struct Pair (*choose(int a))(int) { return a ? pair_of : pair_in; }
enum Kind (kind_of)(int a) { return a ? ONE : TWO; }
#ifdef NEVER
typedef int P;
#else
static int P;
#endif
static int numbers[3] = { 1, 2, 3 };
int f(int a)
{
  int (*calls[2])(int);
  __typeof__(calls[a]) call = work;
  __typeof__(numbers[numbers[a]]) b = 1;
  __typeof__(0[numbers]) c = 2;
  __typeof__(calls[a](1)) d = call(b);
  __typeof__((P) + a) e = (int)sizeof(P) + a;
  return b + c + d + e + pair_too(a).a + choose(a)(a).a + kind_of(a);
}
"""
    return sorted(lint(GAME, source))


# Code that nothing reaches

_LEAF = "6352 3340 8B01 000B E001 AFF9 7504"  # it saves nothing, and ends with a jump
_FRAMED = "7FF8 6352 3340 8B02 7F08 000B E001 AFF8 7504"
_FOUND = "7FF8 1F41 2F52 E007 7F08 000B 0009"  # it returns at its end, as SHC leaves a loop by `goto`
_SAVES = "2FE6 2FD6 4F22 4F12 7FF8 E007 7F08 4F16 4F26 6DF6 000B 6EF6"
# 0x190 bytes, which a constant behind the function gives
_LARGE = "2F86 4F22 900D 3F08 E007 910A 3F1C 4F26 68F6 000B 0009 {} 3F1C 4F26 68F6 000B 0009 0190"


def _behind(code: str) -> tuple[ShReport, set[str]]:
    content = Content(words(code), {"fn": 0})
    tu = ShTu(TEXT_VA, TEXT_VA + len(content.code), (ShFunction("fn", TEXT_VA),))
    fixture = Fixture(content, fx.write_sysrof, parse_sysrof_object, content.code, tu)
    return fixture.verify(), {finding.code for finding in lint_object(fixture.unit, tu)}


def _wrong_ends() -> list[Outcome]:
    rows = {
        "r0 from the stack": f"{_LEAF} 60F6 000B 7F7F", "r8, which nothing saved": f"{_LEAF} 68F6 000B 0009",
        "pr, which nothing saved": f"{_LEAF} 4F26 000B 0009", "stack that is not its own": f"{_LEAF} 7F08 000B 0009",
        "less stack": f"{_FRAMED} 7F04 000B 0009", "no stack": f"{_FRAMED} 000B 0009",
        "behind a return, no stack": f"{_FOUND} 000B 0009", "behind a return, more stack": f"{_FOUND} 7F0C 000B 0009",
        "behind the return of a leaf": "000B 0009 7F08 000B 0009", "two ends": f"{_FOUND} {'7F08 000B 0009' * 2}",
        "registers in another order": f"{_SAVES} 7F08 4F16 4F26 6EF6 000B 6DF6",
        "a register too few": f"{_SAVES} 7F08 4F16 4F26 000B 6EF6", "r15": f"{_FOUND} 7F08 000B 6FF6",
        "48 bytes of nop": f"{_LEAF} 000B 0009 {'0009' * 24}", "32 bytes of zero": f"{_LEAF} 000B 0009 {'0000' * 16}",
        "behind the constant of a leaf": "D001 000B 0009 0009 12345678 000B 0009",
        "a large frame, other number": _LARGE.format("E17F"),
    }  # fmt: skip
    found = []
    for name, code in rows.items():
        report, codes = _behind(code)
        found += [judged(name, report, UNMAPPED), linted(f"{name}, by the linter", codes, UNMAPPED)]
    return found


def _named_in_data() -> list[Outcome]:
    """`fn` ends as it may, but data has the address of what is behind it: that is a function."""
    code = words(f"{_LEAF} 000B 0009")
    first = len(code) - 4
    content = Content(code, {"fn": 0}, data=(TEXT_VA + first).to_bytes(4, "big"))
    tu = ShTu(
        TEXT_VA, TEXT_VA + len(code), (ShFunction("fn", TEXT_VA),), {DATA: DATA_VA}, data_size=4
    )  # fmt: skip
    fixture, found = Fixture(content, *FORMATS["ELF"], code, tu), []
    unit = _with_pointer(fixture.unit, first)
    for name in (DATA, ".rodata"):
        named = _renamed(unit, name)
        placed = replace(tu, places={name: DATA_VA}, data_size=None, sizes={name: 4})
        found.append(judged(name, fixture.verify(named, placed), UNMAPPED))
        for place, some in (("", placed), (", at no place", replace(placed, places={}))):
            codes = {finding.code for finding in lint_object(named, some)}
            found.append(linted(f"{name}, by the linter{place}", codes, UNMAPPED))
    return found


def _with_pointer(unit: ObjectUnit, target: int) -> ObjectUnit:
    index = next(section.index for section in unit.sections if section.name == DATA)
    site = RelocSite(0, "R_SH_DIR32", "code", CODE, target)
    return replace(unit, relocs_by_section={**unit.relocs_by_section, index: (site,)})


def _renamed(unit: ObjectUnit, name: str) -> ObjectUnit:
    sections = [replace(s, name=name) if s.name == DATA else s for s in unit.sections]
    symbols = [replace(s, section=name) if s.section == DATA else s for s in unit.symbols]
    return replace(unit, sections=tuple(sections), symbols=tuple(symbols))


def _end_errors() -> list[str]:
    rows = (
        f"{_LEAF} 000B 0009", f"{_LEAF} 000B 0009 {'0009' * 15}", f"{_FRAMED} 7F08 000B 0009",
        f"{_FOUND} 7F08 000B 0009", f"{_FOUND} 7F08 000B 0009 0009", f"{_FOUND} 000B 7F08",
        f"{_FOUND} 7F04 7F04 000B 0009", f"{_SAVES} 7F08 4F16 4F26 6DF6 000B 6EF6",
        f"{_SAVES} 7F08 4F16 4F26 6DF6 6EF6 000B 0009",
        _LARGE.format("9104"), "7FF8 D002 E007 7F08 000B 0009 12345678 7F08 000B 0009",
    )  # fmt: skip
    found = []
    for code in rows:
        report, codes = _behind(code)
        found += [f"{code}: {text}" for text in (*report.issues, *sorted(codes))]
    return found


CLOSING_FAULTS: dict[str, Callable[[], list[Outcome]]] = {
    "variable_lacks_and_another_is_longer": _lacking_variables,
    "size_beside_foreign_variable": _beside_foreign,
    "reversed_subscript_declares_function": _reversed_subscripts,
    "type_in_another_branch": _types_elsewhere,
    "end_that_undoes_no_start": _wrong_ends,
    "function_named_in_data": _named_in_data,
}
CLOSING_CONTROLS: dict[str, Callable[[], list[str]]] = {
    "sizes_beside_foreign_variables": _size_errors,
    "functions_in_brackets": _c_errors,
    "unused_end_of_shc": _end_errors,
}
