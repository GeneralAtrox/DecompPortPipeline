"""Faults that the third gate of the SuperH checker found accepted, and correct files close to them.

They cover arrays whose wrong size an alignment hides, calls and declarations that hide where C89
and GNU C allow them, and switches whose size came from another register or from the wrong way of a
branch.
"""
from __future__ import annotations

from typing import Callable, Mapping

from arch.sh_code import sweep
from matching.sh_fixtures import TEXT_VA, words
from matching.sh_gate_plants import EIGHT, FIRST, FORMATS, OUT, storage
from matching.sh_outcomes import Outcome, judged, lint
from matching.sh_pool import build_sh_code_map
from matching.sh_review_plants import GAME, of_c
from matching.sh_verify import LAYOUT
from projects.sh2_lint import LOCAL_EXTERN

# Common symbols: `second` is `int second[2];` at the next multiple of four behind `first`. The room
# counts no bytes between them, except where a fault is that it was measured from end to end.


def _hidden_sizes() -> list[Outcome]:
    found = []
    for kind in FORMATS:
        for name, sizes, room, own, distance, alignment in (
            ("short[3] for short[4]", (6, 8), 16, {}, 8, 4), ("char[1] for char[4]", (1, 8), 12, {}, 4, 4),
            ("short[4] for short[3]", (8, 8), 16, {}, 8, 4),
            ("char[8] for short[3], and for int[2]", (8, 8), 16, {}, 8, 1),
            ("short[3], its size given", (6, 8), 16, {"first": 8}, 8, 4),
            ("char[11] for int[2]", (1, 11), 9, {"first": 1}, 4, 1),
        ):  # fmt: skip
            report = storage(kind, sizes, room, own, FIRST + distance, alignment=alignment)
            found.append(judged(f"{kind}, {name}", report, LAYOUT))
    return found


def _size_errors() -> list[str]:
    rows: list[tuple[tuple[int, int], int | None, Mapping[str, int], int, int]] = [
        ((8, 8), 16, {"first": 8}, 8, 4), ((6, 8), 14, {"first": 6}, 8, 4), ((4, 8), 12, {"first": 4}, 4, 4),
        ((1, 8), 9, {"first": 1}, 4, 4),
        ((3, 2), 5, {"first": 3}, 3, 1), ((3, 2), None, {"first": 3, "second": 2}, 5, 1),
        ((3, 2), 5, {"first": 3, "second": 2}, 5, 1),
    ]  # fmt: skip
    reports = [
        storage(kind, sizes, room, own, FIRST + distance, alignment=alignment)
        for kind in FORMATS for sizes, room, own, distance, alignment in rows
    ]  # fmt: skip
    # COFF does not say that `char first[3]` may stand anywhere.
    reports += [storage(kind, (3, 0), 3, first=FIRST + 1, alignment=1) for kind in FORMATS]
    found = [str(issue) for report in reports for issue in report.issues]
    return found if found or all(r.is_whole_file for r in reports) else ["a file is not verified"]


# The C

_CALL = "(int)sizeof(hidden(1))"
_USE = f"int f(int a) {{ return a + {_CALL}; }}"
_TYPE = "typedef int F(int);\n"


def _file_level_calls() -> list[Outcome]:
    return of_c((
        f"enum {{ N = {_CALL} }};\nint f(int a) {{ return a + N; }}", f"static char room[{_CALL}];",
        f"static int size = {_CALL};", f"struct Bits {{ int a : {_CALL}; }};",
        f"struct Room {{ char a[{_CALL}]; }};", f"typedef char Room[{_CALL}];",
        f"int f(int a[{_CALL}]) {{ return a[0] + {_CALL}; }}", "static __typeof__(hidden(1)) size;",
        f"static int size __attribute__((aligned({_CALL})));",
    ), LOCAL_EXTERN)  # fmt: skip


def _divided_statements() -> list[Outcome]:
    return of_c([_TYPE + text for text in (
        f"F\n#ifdef NEVER\n*dummy;\n#else\nhidden;\n{_USE}\n#endif",
        "int f(int a)\n{\nF\n#ifdef NEVER\n*dummy;\n#else\nhidden;\n#endif\nreturn a + (int)sizeof(&hidden);\n}",
        "F\n#ifdef NEVER\n*\n#endif\nhidden;", "#ifdef NEVER\nstatic int a; F\n#endif\nhidden;",
        "F\n#if A == 1\n*one;\n#elif A == 2\n*two;\n#else\nhidden;\n#endif",
        "F\n#ifdef A\n*one;\n#else\n#ifdef B\n*two;\n#else\nhidden;\n#endif\n#endif",
        "static F *one,\n#ifdef NEVER\n*two;\n#else\nhidden;\n#endif",
        "#define END ;\nF\n#ifdef NEVER\n*dummy END\n#else\nhidden;\n#endif",
        "int f(int a) { return a + (int)sizeof(hidden\n#ifdef NEVER\n+ 1\n#else\n(1)\n#endif\n); }",
    )], LOCAL_EXTERN)  # fmt: skip


def _other_blocks() -> list[Outcome]:
    inside = (
        f"a += {_CALL}; if (0) {{ int hidden = 0; a += hidden; }} return a;",
        f"if (0) {{ int hidden = 0; a += hidden; }} a += {_CALL}; return a;",
        f"return a + ({{ int hidden = 1; hidden; }}) + {_CALL};",
        f"{{ int (*hidden)(int) = 0; }} {{ a += {_CALL}; }} return a;",
        f"a += {_CALL}; {{ typedef int hidden; }} return a;",
        f"int b = {_CALL}, hidden = 1; return a + b + hidden;",
        "int F = 1; return F * hidden(1);", "F: hidden(1); return a;", "hidden: return hidden(1);",
    )
    return of_c((
        *(f"{_TYPE}int f(int a) {{ {text} }}" for text in inside),
        f"static int g(int hidden) {{ return hidden; }}\n{_USE}", f"{_USE}\nint (*hidden)(int);",
        f"struct Calls {{ int (*hidden)(int); }};\n{_USE}",
    ), LOCAL_EXTERN)  # fmt: skip


def _typeof_functions() -> list[Outcome]:
    rows = (
        "__typeof__(int (int))", "__typeof__(F)", "__typeof__(*p)", "__typeof__(**&p)", "__typeof__(*(F *)0)",
        "__typeof__(*t[1])", "__typeof__(*s.go)",
        "__typeof__(*(a ? p : 0))", "__typeof__(__typeof__(work))", "typedef __typeof__(work) G; G",
    )  # fmt: skip
    start = "int (*p)(int) = 0; F *t[2]; struct Calls { F *go; } s;"
    return of_c((
        "typedef __typeof__(work) G;\nint f(int a) { G hidden; return a + (int)sizeof(&hidden); }",
        f"{_TYPE}static F *p;\n__typeof__(*p) hidden;",
        *(f"{_TYPE}int f(int a) {{ {start} {{ {row} hidden; return sizeof(&hidden); }} }}" for row in rows),
    ), LOCAL_EXTERN)  # fmt: skip


def _c_errors() -> list[str]:
    source = b"""#include "game.h"
typedef int F(int);
enum Kind { FIRST,
#ifdef MORE
  SECOND,
#endif
  LAST = sizeof(int (*)(int)) };
static int table[] = {
#ifdef MORE
  1,
#else
  2,
#endif
  3 };
#ifdef DEBUG
static
#endif
int two(x, cb, y)
int x;
int cb(int);
int *y;
{
  __typeof__(*y) z;
  z = cb(x);
  return z
#ifdef MORE
    + 1
#endif
    ;
}
static int (*choose(int a))(int) { return a ? work : 0; }
int f(int a)
{
  __typeof__(F *) p = work;
  __typeof__(work) *q = p;
  __typeof__(q) r = q;
  struct Local { int *at; F *go; } s, *t = &s;
  if (a)
#ifdef MORE
    a = p(a);
#else
    a = q(a);
#endif
  else { int (*work2)(int) = r; a = work2(a); }
  {
    __typeof__(*t->at) b;
    __typeof__(table[0]) c;
    b = c = choose(a)(LAST);
    a += t->go(b) + (*s.go)(c);
  }
  switch (a) { case FIRST: return p(a); case LAST ? 7 : 8: { F *p2 = p; return p2(1); } }
  return two(a, p, table);
}
"""
    return sorted(lint(GAME, source))


# Switches


def sizes_of(code: str) -> list[list[int]]:
    """How many cases both ways of reading some code find."""
    code_map = build_sh_code_map(words(code), TEXT_VA, ">", [TEXT_VA])
    tables = [table for reach in code_map.reaches.values() for table in reach.tables]
    return [[len(t.targets) for t in found] for found in (sweep(words(code), TEXT_VA, ">").tables, tables)]


_UNLIMITED = {
    "r8 asked, r4 used": f"E203 3826 {OUT} 0009",
    "cmp/ge and bf, where T is 1": "E203 3423 8B01 A001 0009 000B 0009 0009",
    "cmp/hi and bt, where T is 1": "E203 3426 8901 000B 0009 0009",
    "cmp/hs and bf.s, where T is 1": "E203 3422 8F01 0009 A001 0009 000B 0009",
    "both ways of a branch": "E203 3426 8900 0009", "r4 loaded again": f"E203 3426 {OUT} 6452",
    "a copy asked, r4 changed": f"E203 6143 3126 {OUT} 7401 0009",
    "another way from in front": "2558 8B04 E203 3426 8900 0009 0009 0009",
}  # fmt: skip
_LIMITED = {
    "bt": f"E203 3426 {OUT} 0009", "bt.s, T changed behind it": "E203 3426 8D30 4900",
    "bf, taken": "E204 3422 8B02 0009 000B 0009 0009 0009", "a copy": f"6143 E203 3126 {OUT}",
    "extended": f"E203 614C 3126 {OUT} 641C 0009", "another register asked behind it": f"E203 3426 {OUT} 3826",
    "r8 asked in front": f"E201 3826 {OUT} 0009 E203 3426 {OUT} 0009",
}  # fmt: skip


def _unlimited_switches() -> list[Outcome]:
    found = {name: sizes_of(before + EIGHT) for name, before in _UNLIMITED.items()}
    return [
        Outcome(name, ("every case",), () if sizes == [[8], [8]] else (f"8 cases and not {sizes}",))
        for name, sizes in found.items()
    ]


def _limited_errors() -> list[str]:
    found = {name: sizes_of(before + EIGHT) for name, before in _LIMITED.items()}
    return [f"{name} gives {sizes} cases and not 4" for name, sizes in found.items() if sizes != [[4], [4]]]


CONFIRM_FAULTS: dict[str, Callable[[], list[Outcome]]] = {
    "size_hidden_by_alignment": _hidden_sizes,
    "undeclared_call_at_file_level": _file_level_calls,
    "statement_divided_by_condition": _divided_statements,
    "name_of_another_block": _other_blocks,
    "typeof_declares_function": _typeof_functions,
    "switch_size_from_other_value": _unlimited_switches,
}
CONFIRM_CONTROLS: dict[str, Callable[[], list[str]]] = {
    "sizes_of_neighbours": _size_errors,
    "typeof_and_old_style_c": _c_errors,
    "switch_size_of_its_value": _limited_errors,
}
