"""Faults that the second gate of the SuperH checker found accepted, and correct files close to them.

They cover variables without initial values that no section shows, definitions in a branch of `#if`
that the compiler does not take, declarations inside a statement that GNU C takes as a value, and
switches whose size came from a comparison that has nothing to do with them.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Callable, Mapping

from arch import get_adapter
from arch.sh_code import sweep
from formats.elf import parse_elf_object
from formats.sh_coff import parse_sh_coff_object
from matching.sh import fixtures as fx
from matching.sh.fixtures import TEXT_VA, Content, Fixture, Reloc, words
from matching.sh.outcomes import Outcome, judged, lint, linted
from matching.sh.review_plants import GAME, of_c, switch_errors
from matching.sh.verify import LAYOUT, ShFunction, ShReport, ShTu
from projects.sh2.lint import LOCAL_EXTERN, UNREADABLE, lint_externals, read_workspace

# Common symbols

FIRST, SECOND = 0x06050000, 0x06050010
FORMATS = {
    "ELF": (fx.write_elf, parse_elf_object), "COFF": (fx.write_coff, parse_sh_coff_object),
}  # fmt: skip


def storage(
    kind: str, sizes: tuple[int, int], room: int | None, own: Mapping[str, int] | None = None,
    second: int | None = SECOND, *, first: int = FIRST, alignment: int = 4,
) -> ShReport:  # fmt: skip
    """The verdict on `int first[4], second[2];` of the game, with these sizes in the object."""
    code = words("D102 D203 000B 0009 0009 0009 00000000 00000000")
    relocs = (Reloc(12, "first"),) + ((Reloc(16, "second"),) if sizes[1] else ())
    commons = {name: size for name, size in zip(("first", "second"), sizes) if size}
    marks = ((0, "CODE"), (12, "DATA"))
    retail = code[:12] + first.to_bytes(4, "big") + ((second or 0) if sizes[1] else 0).to_bytes(4, "big")
    symbols = {"first": first} if second is None else {"first": first, "second": second}
    tu = ShTu(TEXT_VA, TEXT_VA + 20, (ShFunction("fn", TEXT_VA),), bss_size=room, symbol_sizes=own or {})
    content = Content(code, {"fn": 0}, relocs, marks=marks, commons=commons, alignment=alignment)
    return Fixture(content, *FORMATS[kind], retail, tu, symbols).verify()


def _common_storage() -> list[Outcome]:
    found = []
    for kind in FORMATS:
        for name, report in (
            ("too short", storage(kind, (8, 0), 16)), ("too long", storage(kind, (20, 0), 16)),
            ("too short, no size given", storage(kind, (8, 0), None)),
            ("too short, its own size given", storage(kind, (8, 0), None, {"first": 16})),
            ("a variable that is not the file's", storage(kind, (4, 0), 0)),
            ("one short, one long", storage(kind, (8, 16), 24)),
            ("only one of two sizes given", storage(kind, (16, 8), None, {"first": 16})),
            ("one inside the other", storage(kind, (24, 8), 32)),
            ("inside the code", storage(kind, (16, 8), 24, second=TEXT_VA + 4)),
            ("unknown to the game", storage(kind, (16, 8), 24, second=None)),
        ):  # fmt: skip
            found.append(judged(f"{kind}, {name}", report, LAYOUT))
    static = fx.gnu_loop()
    own = {"first": 16, "second": 8}
    odd = storage("ELF", (16, 8), 26, own, SECOND + 2)  # COFF does not say that this is wrong
    found.append(judged("ELF, not at a multiple of four", odd, LAYOUT))
    unsized = static.verify(tu=replace(static.tu, bss_size=None))
    return [*found, judged("`.bss` with no size given", unsized, LAYOUT)]


def _storage_errors() -> list[str]:
    reports = [
        storage(kind, *row) for kind in FORMATS for row in (
            ((16, 0), 16), ((16, 8), 24, {"first": 16}), ((16, 8), None, {"first": 16, "second": 8}),
            ((16, 8), 24, {"first": 16}, 0x06050100),
        )
    ]  # fmt: skip
    found = [str(issue) for report in reports for issue in report.issues]
    return found if found or all(r.is_whole_file for r in reports) else ["a file is not verified"]


def _undeclared_common() -> list[Outcome]:
    space, found = read_workspace(GAME, {"tu.c": b'#include "game.h"\n'}), []
    for kind, (write, read) in FORMATS.items():
        for name, wanted in (("foreign_counter", (LOCAL_EXTERN,)), ("count", ())):
            content = Content(words("000B 0009 00000000"), {"fn": 0}, (Reloc(4, name),), commons={name: 4})
            codes = {finding.code for finding in lint_externals(read(write(content)), space, "tu.c")}
            if wanted:
                found.append(linted(f"{kind} {name}", codes, *wanted))
            elif codes:
                found.append(Outcome(f"{kind} {name}", (), ("a declared variable is refused",)))
    return found


# The C

_BODY = "{ return x; }"
_USE = "int f(int a) { return a + (int)sizeof(hidden(1)); }"


def _other_branch() -> list[Outcome]:
    define, declare = f"int hidden(int x) {_BODY}", "int hidden(int);"
    return [
        *of_c((
            f"#ifdef NEVER\n{define}\n#else\n{declare}\n#endif\n{_USE}",
            f"#ifdef NEVER\n{define}\n#endif\n{declare}", f"#ifdef NEVER\n{define}\n#endif\n{_USE}",
            f"#if A == 1\n{define}\n#elif A == 2\n{declare}\n#endif",
            f"#ifdef A\n#ifdef B\n{define}\n#endif\n{declare}\n#endif",
            f"#ifdef A\n{define}\n#elif defined(B)\n{define}\n#endif\n{declare}",
            f"#ifdef A\n{define}\n#endif\n#define A\n#ifdef A\n{declare}\n#endif",
            f"#if 0\n{define}\n#endif\n{declare}", f"#if 1\n{declare}\n#else\n{define}\n#endif",
            f"#if 1\n#elif A\n{define}\n#endif\n{_USE}",
            f"int hidden(int x)\n#ifdef NEVER\n{_BODY}\n#else\n;\n#endif",
            f"#ifdef NEVER\ntypedef int hidden;\n#endif\n{_USE}",
            f"#ifdef NEVER\nint (*hidden)(int);\n#endif\n{_USE}",
            f"#ifdef NEVER\n#define hidden(x) 0\n#endif\n{declare}", f"{declare}\n#define hidden(x) 0",
            f"#define hidden(x) 0\n#undef hidden\n{_USE}",
            f"void f(void)\n{{\n#ifdef NEVER\n  int hidden;\n#else\n  {declare}\n#endif\n}}",
        ), LOCAL_EXTERN),
        *of_c((
            f"#ifdef NEVER\nint g(void) {{\n#endif\n{declare}",
            f"int g(int x) {{\n#ifdef NEVER\n}} int hidden(int x) {{\n#endif\nreturn x; }}\n{declare}",
            f"#define AT __LINE__\n#if AT < 4\n{define}\n#endif\n#if AT < 4\n{declare}\n#endif",
            f"#define A B\n#if A\n{define}\n#endif\n#define B 1\n#if A\n{declare}\n#endif",
        ), UNREADABLE),
    ]  # fmt: skip


def _statement_values() -> list[Outcome]:
    inside = (
        "F *p = ({ F hidden; &hidden; }); return p(a);", "return ({ F hidden; (int)sizeof(&hidden); });",
        "return a + (int)sizeof(({ F hidden; &hidden; }));", "return work(({ int hidden(int); 1; }));",
        "return ({ int b = ({ F hidden; 2; }); b; });", "a = ({ extern int hidden(int); 1; }); return a;",
        "int t[1] = { ({ F hidden; 1; }) }; return t[0];", "if (({ F *q, hidden; 1; })) return 2; return 3;",
        "struct { int b[sizeof(({ F hidden; 1; }))]; } s; return sizeof(s);",
        "int t[1] = { 1 }, hidden(int); return t[0];", "__typeof__(work) hidden; return sizeof(&hidden);",
        "__typeof__(({ F hidden; 1; })) b = 1; return b;",
    )  # fmt: skip
    return of_c([f"typedef int F(int);\nint f(int a) {{ {text} }}" for text in inside], LOCAL_EXTERN)


def _c_errors() -> list[str]:
    source = b"""#include "game.h"
int one(int), two(int), three(int);
#ifdef SATURN
int one(int x) { return x; }
#elif defined(ARCADE)
int one(int x) { return x + 1; }
#else
int one(int x) { return x + 2; }
#endif
#ifdef DEBUG
static int check(int);
#endif
#if VERSION >= 2
static int newer(int);
#endif
#ifndef TWICE
#define TWICE(x) ((x) + (x))
#endif
#if 1
int two(int x) { return TWICE(x); }
#endif
int three(int x)
{
#ifdef DEBUG
  int three(int), y = check(x);
  x += y;
#endif
#if VERSION >= 2
  x += newer(x);
#endif
  return one(x);
}
#ifdef DEBUG
static int check(int x) { return x; }
#endif
#if VERSION >= 2
static int newer(int x) { return x; }
#endif
typedef int F(int);
struct Table { F *entry; } table;
int f(int a)
{
  __typeof__(work) *p = work;
  __typeof__(a) b = ({ F *q = two; int c[2] = { 1, 2 }; q(a) + c[1] * work(a); });
  return p(b) + ({ int d = table.entry(b); d; });
}
"""
    return sorted(lint(GAME, source))


# Switches

_CASES = "6043 4000 6103 C702 001D 0023 0009 0009 0012 001A 0022 002A 0032 003A 0042 004A"
# It takes r4, and behind it is where a branch `OUT`, four instructions in front of it, goes.
EIGHT = _CASES + "E001 000B 0009 0009" * 8 + "0009 0009 0009 000B 0009"
OUT = "8930"
_TESTS = {
    "cmp/hi": "3496", "cmp/hs": "3492", "cmp/gt": "3497", "cmp/ge": "3493", "cmp/eq": "3490",
    "cmp/str": "249C", "cmp/pl": "4415", "cmp/pz": "4411", "cmp/eq #5": "8805", "tst": "2998",
    "tst #1": "C801", "dt": "4910", "clrt": "0008", "sett": "0018", "shll, not a branch": "4900",
}  # fmt: skip


def _foreign_bounds() -> list[Outcome]:
    rows = {f"behind {name}": f"E203 3426 {code} {OUT}" for name, code in _TESTS.items()}
    rows |= {f"cmp with -5, {code}": f"E2FB {code} {OUT} 0009" for code in ("3427", "3423", "3426", "3422")}
    rows["cmp/hs with 0"] = f"E200 3422 {OUT} 0009"
    rows["not asked"] = "E203 3426 0009 0009"
    found = []
    for name, before in rows.items():
        start = len(words(before)) + 0x20
        errors = switch_errors(before + EIGHT, tuple(range(start, start + 0x40, 8)))
        found.append(Outcome(name, ("every case",), errors))
    return found


def _bound_errors() -> list[str]:
    """A comparison that does belong to the switch holds behind its branch, whatever sets T then."""
    found, rows = [], [f"E203 3426 {OUT} 0009", "E203 3426 8D30 4900", "E204 3422 8B02 0009 000B 0009 0009 0009"]
    rows += [f"E203 3426 {OUT} {code}" for code in _TESTS.values()]
    for before in rows:
        sizes = [len(table.targets) for table in sweep(words(before + EIGHT), TEXT_VA, ">").tables]
        found += [] if sizes == [4] else [f"{before} gives {sizes} cases and not 4"]
    return found


def _padding_faults() -> list[Outcome]:
    found = []
    for arch, order in (("sh4_le", "little"), ("sh2_be", "big")):
        for label, insns in (("delay", (11, 9)), ("target", (0x8901, 11, 9, 9))):
            raw = b"".join(word.to_bytes(2, order) for word in insns)
            trimmed = get_adapter(arch).trailing_padding(raw, nops_only=True)
            found.append(Outcome(f"{arch} {label}", () if trimmed else ("live nop",)))
    return found


def _padding_controls() -> list[str]:
    return [arch for arch, raw in (("sh4_le", "4360 0B00 0170 0900"), ("sh2_be", "6043 000B 7001 0009"))
            if get_adapter(arch).trailing_padding(words(raw), nops_only=True) != 2]


GATE_FAULTS: dict[str, Callable[[], list[Outcome]]] = {
    "common_symbol_storage": _common_storage,
    "undeclared_common_symbol": _undeclared_common,
    "definition_in_another_branch": _other_branch,
    "declaration_in_statement_value": _statement_values,
    "branch_targets_and_switch_bounds": lambda: [*_foreign_bounds(), *_padding_faults()],
}
GATE_CONTROLS: dict[str, Callable[[], list[str]]] = {
    "common_symbol_storage": _storage_errors,
    "conditional_c": _c_errors,
    "branch_padding_and_switch_bounds": lambda: [*_bound_errors(), *_padding_controls()],
}
