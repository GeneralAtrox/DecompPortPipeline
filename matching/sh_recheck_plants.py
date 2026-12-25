"""Faults that the fourth gate of the SuperH checker found accepted, and correct files close to them.

They cover sizes that the room for all variables cannot settle, declarations and calls behind types,
casts and operators of two characters, and switches that were cut short: by a limit from before a
loop came back, by one that leaves negative numbers, or by that of an `if` around the switch. The
end that SHC writes behind a last `goto` is accepted, but no other function there.
"""
from __future__ import annotations

from typing import Callable, Mapping

from formats.sysrof import parse_sysrof_object
from matching import sh_fixtures as fx
from matching.sh_confirm_plants import sizes_of
from matching.sh_fixtures import BSS, BSS_VA, TEXT_VA, Content, Fixture, Reloc, words
from matching.sh_gate_plants import EIGHT, FIRST, FORMATS, OUT, storage
from matching.sh_outcomes import Outcome, judged, lint, linted
from matching.sh_review_plants import GAME, of_c
from matching.sh_verify import LAYOUT, UNMAPPED, ShFunction, ShReport, ShTu
from projects.sh2_lint import LOCAL_EXTERN, lint_object

# Variables: the size of `second`, which is `int second[2];` of the game, is given


def _sizes_in_front() -> list[Outcome]:
    found = []
    for kind in FORMATS:
        for name, sizes, room, distance, alignment in (
            ("short[3] for short[4]", (6, 8), 16, 8, 4), ("char[1] for char[4]", (1, 8), 12, 4, 4),
            ("short[4] for short[3]", (8, 8), 16, 8, 4), ("char[4] for char[1]", (4, 8), 12, 4, 4),
            ("char[1] for char[4], in front of char[8]", (1, 8), 12, 4, 1),
            ("char[8] for short[3], in front of char[8]", (8, 8), 16, 8, 1),
        ):  # fmt: skip
            report = storage(kind, sizes, room, {"second": 8}, FIRST + distance, alignment=alignment)
            found.append(judged(f"{kind}, {name}", report, LAYOUT))
    for size in (14, 16):  # the game has the other one
        found.append(judged(f"`.bss` of {size} bytes", _beside_bss(size, BSS_VA + 16, 4, 24), LAYOUT))
    return found


def _beside_bss(
    size: int, va: int, alignment: int, room: int, own: Mapping[str, int] | None = None
) -> ShReport:
    """The verdict on `.bss` with `size` bytes and `shared`, a common symbol of eight bytes at `va`."""
    code = words("D102 D203 000B 0009 0009 0009 00000000 00000000")
    relocs, marks = (Reloc(12, BSS), Reloc(16, "shared")), ((0, "CODE"), (12, "DATA"))
    content = Content(code, {"fn": 0}, relocs, bss=size, marks=marks, commons={"shared": 8}, alignment=alignment)
    retail = code[:12] + BSS_VA.to_bytes(4, "big") + va.to_bytes(4, "big")
    tu = ShTu(
        TEXT_VA, TEXT_VA + 20, (ShFunction("fn", TEXT_VA),), {BSS: BSS_VA}, bss_size=room,
        symbol_sizes={"shared": 8, **(own or {})},
    )  # fmt: skip
    return Fixture(content, *FORMATS["ELF"], retail, tu, {"shared": va}).verify()


def _size_errors() -> list[str]:
    own = {"second": 8}
    reports = [
        # Two bytes of another file in front of `short shared[4]`: no alignment needs them.
        _beside_bss(16, BSS_VA + 18, 2, 24), _beside_bss(14, BSS_VA + 16, 2, 22),
        _beside_bss(16, BSS_VA + 16, 4, 24, {BSS: 16}), _beside_bss(16, BSS_VA + 32, 4, 24),
        *(storage(kind, (6, 8), 14, own, FIRST + 10, alignment=2) for kind in FORMATS),
        *(storage(kind, (3, 2), 5, {"second": 2}, FIRST + 3, alignment=1) for kind in FORMATS),
        *(storage(kind, (1, 8), 9, {"first": 1, **own}, FIRST + 4) for kind in FORMATS),
    ]  # fmt: skip
    found = [str(issue) for report in reports for issue in report.issues]
    return found if found or all(r.is_whole_file for r in reports) else ["a file is not verified"]


# The C

_CALL = "(int)sizeof(hidden(1))"
_USE = f"int f(int a) {{ return a + {_CALL}; }}"
_TYPE = "typedef int F(int);\n"


def _behind_types() -> list[Outcome]:
    return of_c((
        f"int hidden(int), x = (int)sizeof(struct {{ int a; }});\n{_USE}",
        "int work(int), hidden(int), x = (int)sizeof(struct { int a; });",
        "int hidden(int), x[sizeof(union { int a; })];", "int hidden(int), x = (int)sizeof(enum { ONE });",
        "int hidden(int), g(int (*p)[sizeof(struct { int a; })]);",
        "int hidden(int), *x = &((struct { int a; } *)0)->a;", "int hidden(int), x[2] = { 1, 2 };",
    ), LOCAL_EXTERN)  # fmt: skip


def _behind_casts() -> list[Outcome]:
    calls = (
        "(int)(hidden)(1)", "(int)((hidden))(1)", "(int)(short)(hidden)(1)", "(void)(hidden)(1), 1",
        "(F *)(hidden)(1)", "(struct Actor *)(hidden)(1)", "(const int)(hidden)(1)", "a-->hidden(1)",
    )  # fmt: skip
    return of_c([f"{_TYPE}int f(int a) {{ return a + (int)sizeof({c}); }}" for c in calls], LOCAL_EXTERN)


def _behind_operators() -> list[Outcome]:
    conditions = [f"a {mark} 1" for mark in "== != <= >= && || << >> += -= <<= >>= < &".split()]
    conditions += ["a++", "a--", "--a", "a==0", "a == -1", "!a == 1", "sizeof(int) == 4", "sizeof(a) == 4"]
    values = [f"({condition}) ? p : 0" for condition in conditions]
    values += [f"{condition} ? p : 0" for condition in conditions if condition[2:4] not in ("+=", "-=")]
    values += ["a == 0 ? 0 : p", "a == 0 ? 0 : a == 1 ? p : 0", "p ? : 0", "a == 0 ? s->go : 0", "p++"]
    start = "F *p = 0; struct Calls { F *go; } *s = 0;"
    return of_c([
        f"{_TYPE}int f(int a) {{ {start} {{ __typeof__(*({v})) hidden; return sizeof(&hidden); }} }}"
        for v in values
    ], LOCAL_EXTERN)  # fmt: skip


def _behind_literals() -> list[Outcome]:
    divided = "{ 0 }\n#ifdef NEVER\n, *two;\n#else\n, hidden;\n#endif\n"
    return of_c((
        f"{_TYPE}F *one[1] = (F *[1]) {divided}",
        f"{_TYPE}int f(int a) {{ F **one = (F *[1]) {divided} return a + (int)sizeof(&hidden); }}",
    ), LOCAL_EXTERN)  # fmt: skip


def _c_errors() -> list[str]:
    many = "".join(f"\n#ifdef WITH_{index}\n  MORE_{index}," for index in range(10)).replace(",\n", ",\n#endif\n")
    source = f"""#include "game.h"
enum __attribute__((packed)) Kind {{ ONE,{many}
#endif
  LAST }};
static int own(int) __attribute__((const));
static int start = (int)(short)4;
#ifdef FLAG_A
static int more = 1;
#endif
#ifdef FLAG_B
static int most = 2;
#endif
struct Pair {{ int a, b; }};
struct Pair pair_of(int a) {{ struct Pair s; s.a = s.b = a; return s; }}
static int own(int a) {{ return a + start; }}
static int (*choose(int a))(int) {{ return a ? work : own; }}
int old(x) struct Old {{ int a; }} *x; {{ return x->a; }}
int f(int x)
{{
  int a = (int)(short)x, *p = &a;
#ifdef FLAG_A
  if (a == 1) {{ a += 1; }}
#endif
#ifdef FLAG_B
  if (a == 2) {{ a += 2; }}
#endif
  {{
    __typeof__(a == 0 ? work : 0) call = own;
    __typeof__(*(a == 0 ? p : 0)) b = (choose)(a)(1) + (a + 1) * (own)(2) + (int)(call)(3);
    if (a) (work)(b);
    return pair_of(b).a + (int)(short)a;
  }}
}}
"""
    return sorted(lint(GAME, source.encode()))


# Switches

# SHC 5.1 from C written for this. The first loop has `if (a <= 2)` in front of it and gives `a`
# other values; the others have `if (a <= 3)` with a signed `a` around `switch (a & 15)` and
# `switch ((unsigned char)a)`.
_LOOP = (
    "E30234368B01000BE0FF6043E1103012894540006103C702001D00230009000900220026002C00320038003E0044004A"
    "00500056005C00620068006E0074007AAFE364536053000B70046453AFDD74016053000B700A6053000B700D6053000B"
    "70106053000B70136053000B70166053000B70196053000B701C6053000B701F6053000B70226053000B70256053000B"
    "70286053000B702B6053000B702EAFB20009000B0009"
)
_MASKED = (
    "E30334378B01000BE0FFE00F2049E10F3012894140006103C701001D00230009001E0024002A00300036003C00420048"
    "004E0054005A00600066006C00726053000B70016053000B70046053000B70076053000B700A6053000B700D6053000B"
    "70106053000B70136053000B70166053000B70196053000B701C6053000B701F6053000B70226053000B70256053000B"
    "70286053000B702BAFB50009000B0009"
)
_EXTENDED = (
    "E30334378B01000BE0FF604CE1103012894640006103C702001D00230009000900220028002E0034003A00400046004C"
    "00520058005E0064006A00700076007C6053000B70016053000B70046053000B70076053000B700A6053000B700D6053"
    "000B70106053000B70136053000B70166053000B70196053000B701C6053000B701F6053000B70226053000B70256053"
    "000B70286053000B702B6053000B702EAFB10009000B0009"
)
_SIGNED = {"extu.b": "644C", "extu.w": "644D", "exts.b": "644E", "exts.w": "644F", "shll": "4400"}


def _short_switches() -> list[Outcome]:
    rows = {"a loop that comes back": (_LOOP, 16), "cmp/gt, and": (_MASKED, 15), "cmp/gt, byte": (_EXTENDED, 16)}
    for name, word in _SIGNED.items():
        rows |= {f"{test}, {name}": (f"{test_} {OUT} {word}{EIGHT}", 8) for test, test_ in (
            ("cmp/gt", "E203 3427"), ("cmp/ge", "E204 3423"),
        )}  # fmt: skip
    rows["cmp/gt, and with a register"] = f"E203 3427 {OUT} 2459{EIGHT}", 8
    rows["cmp/hi of an `if` around it"] = f"E203 3426 8934 0009 E207 3426 {OUT} 0009{EIGHT}", 8
    found = {name: (sizes_of(code), [[size], [size]]) for name, (code, size) in rows.items()}
    return [
        Outcome(name, ("every case",), () if sizes == wanted else (f"{wanted} and not {sizes}",))
        for name, (sizes, wanted) in found.items()
    ]


_LIMITED = {
    "cmp/hi, extu.b": f"E203 3426 {OUT} 644C", "cmp/hi, exts.b": f"E203 3426 {OUT} 644E",
    "cmp/gt of the entry's number": f"E203 3427 {OUT} 0009", "and #3": "E303 2439 0009",
    "a mask of a limit that leaves negative numbers": f"E205 3427 {OUT} E303 2439",
    "a product of the number": f"E203 3426 {OUT} 0437",
}  # fmt: skip
# The first loop is entered at its comparison, behind it; the second one compares in the delay slot
# of its jump back, which goes to the branch behind the first comparison.
_LOOPS = {
    "a loop behind a jump": f"E203 A036 0009 0009 {EIGHT} 3426 8BC8 000B 0009",
    "a comparison in a delay slot": f"E203 3426 {OUT} 0009 {EIGHT[:-10]} 6452 E203 AFC7 3426",
}


def _limited_errors() -> list[str]:
    codes = {name: before + EIGHT for name, before in _LIMITED.items()} | _LOOPS
    found = {name: sizes_of(code) for name, code in codes.items()}
    return [f"{name} gives {sizes} cases and not 4" for name, sizes in found.items() if sizes != [[4], [4]]]


# Code that nothing reaches: SHC ends a function with `rts` even behind its last `goto`

_ENDLESS, _RETURNS = "6242 AFFD 7504", "6352 3340 8B01 000B E001 AFF9 7504"
_UNUSED = "000B 0009"


def _behind_goto(code: str) -> tuple[ShReport, set[str]]:
    content = Content(words(code), {"fn": 0})
    tu = ShTu(TEXT_VA, TEXT_VA + len(content.code), (ShFunction("fn", TEXT_VA),))
    fixture = Fixture(content, fx.write_sysrof, parse_sysrof_object, content.code, tu)
    return fixture.verify(), {finding.code for finding in lint_object(fixture.unit, tu)}


def _extra_functions() -> list[Outcome]:
    rows = {
        "behind the end of `fn`": f"{_RETURNS} {_UNUSED} {_UNUSED}", "`fn` never returns": f"{_ENDLESS} {_UNUSED}",
        "behind a return": f"000B 0009 {_UNUSED}", "with a value": f"{_RETURNS} E001 {_UNUSED}",
    }  # fmt: skip
    found = []
    for name, code in rows.items():
        report, codes = _behind_goto(code)
        found += [judged(name, report, UNMAPPED), linted(f"{name}, by the linter", codes, UNMAPPED)]
    return found


def _dead_end_errors() -> list[str]:
    found = []
    saves = "2FE6 4F22 4F12 7FFC"
    rows = (_RETURNS, _UNUSED), (_RETURNS, f"{_UNUSED} 0009"), (f"{saves} {_RETURNS}", "7F04 4F16 4F26 000B 6EF6")
    for code, end in rows:
        report, codes = _behind_goto(f"{code} {end}")
        found += [str(issue) for issue in report.issues] + sorted(codes)
    return found


RECHECK_FAULTS: dict[str, Callable[[], list[Outcome]]] = {
    "size_in_front_of_a_known_one": _sizes_in_front,
    "undeclared_name_beside_type": _behind_types,
    "undeclared_call_behind_cast": _behind_casts,
    "typeof_behind_long_operator": _behind_operators,
    "statement_divided_behind_literal": _behind_literals,
    "switch_cut_short": _short_switches,
    "extra_function_behind_goto": _extra_functions,
}
RECHECK_CONTROLS: dict[str, Callable[[], list[str]]] = {
    "sizes_beside_another_file": _size_errors,
    "casts_and_attributes": _c_errors,
    "switch_size_behind_mask": _limited_errors,
    "end_behind_goto": _dead_end_errors,
}
