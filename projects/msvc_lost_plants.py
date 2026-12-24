"""Wrong functions of which a proof forgets what they tell, and takes what it no longer knows for an unknown index: a
number that is read back from the stack in part, behind a struct that was handed on, or in the frame that `__EH_prolog`
makes. Others give an address back that has left its variable, in either register, or leave that to the function that
they jump to. Beside them right functions that come as close as they may.

The programs are linked as those of `msvc_alias_plants`. Nothing runs them.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import NamedTuple

from formats import FormatError
from matching.multi_ver import CompileError
from projects.msvc_alias_plants import LONG, Cases, changed, joined
from projects.msvc_compile import MsvcUnitCompiler
from projects.msvc_fixture import START, build_project
from projects.msvc_layout import read_layout

_RUN_TIME, _ENTRY, _ = START.partition('extern "C" int __cdecl start()')
_LONG_ONE = f"int long_one(int v) {LONG % (3, 5)}"
_AHEAD = "int g_ahead[16];\nint of_ahead(int v) { g_ahead[v & 7] = v; return g_ahead[1]; }\n"


class Case(NamedTuple):
    """`head` is how the function is declared, and `args` what it is given to keep it. Of its `body`, `far` is right in
    the program as it is linked, and `near` is the same address by a variable that this leaves."""

    what: str
    symbol: str
    head: str
    args: str
    body: str
    far: str = ""
    near: str = ""

    def text(self, reference: str) -> str:
        return f"{self.head} {{ {self.body.replace('@', reference)} }}\n"


def _verifies(units: MsvcUnitCompiler, symbol: str, source: str) -> bool:
    try:
        return units.verify("src/unit.cpp", symbol, source.encode()).verified
    except FormatError:
        return False
    except CompileError as error:
        raise ValueError(f"a plant does not compile: {error}") from error


def cases_beside(
    root: Path, helpers: str, declared: str, wrong: Mapping[str, Case], right: Mapping[str, Case], *flags: str,
    cut: Sequence[tuple[str, str]] = (),
) -> tuple[Cases, Cases]:  # fmt: skip
    """(faults that were taken, right functions that were taken). A case without `near` is wrong once the arrays are
    `cut`."""
    every = {**wrong, **right}
    text = declared + "".join(case.text(case.far) for case in every.values())
    calls = " + ".join(["of_ahead(1)", "put(1)", "get(1)", *(f"(int){case.args}" for case in every.values())])
    heads = "".join(f"{case.head};\n" for case in every.values())
    types = "".join(line for line in declared.splitlines(keepends=True) if line.startswith("struct"))
    start = f"{types}int of_ahead(int); int put(int); int get(int);\n{heads}{_RUN_TIME}{_ENTRY} {{ return {calls}; }}\n"
    build_project(root, {"ahead": helpers, "unit": text, "start": start}, *flags)
    units, faults, kept = MsvcUnitCompiler(read_layout(root)), {}, {}
    for name, case in wrong.items():
        own = case.text(case.far)
        made = text.replace(own, case.text(case.near)) if case.near else changed(text, *(cut or CUT))
        faults[f"{case.what}, `{name}`"] = _verifies(units, case.symbol, made)
    for name, case in every.items():
        kept[f"`{name}` of unit.cpp, lost"] = _verifies(units, case.symbol, text)
    return faults, kept


# --- what the stack held --------------------------------------------------------------------------

_BIG = "struct Big { int x, y, z; };\n"
HELPERS = (
    f"{_LONG_ONE}int leaf(int v) {LONG % (4, 9)}int seen(int* one) {{ return long_one((int)one); }}\n{_BIG}"
    "int __cdecl take_big_c(Big b) { return long_one(b.x + b.y + b.z); }\n"
    f"int __stdcall take_big_s(Big b) {{ return long_one(b.x * b.y + b.z); }}\n{_AHEAD}"
)
DECLARED = (
    f"{_BIG}int long_one(int v);\nint leaf(int v);\nint seen(int* one);\nint __cdecl take_big_c(Big b);\n"
    "int __stdcall take_big_s(Big b);\nextern int g_ahead[16];\nstatic int a_row[4];\nstatic int big_row[16];\n"
    "int put(int v) { a_row[0] = v; big_row[0] = v; big_row[12] = v * 3; return v * 5; }\n"
    "int get(int v) { return a_row[0] * 5 + big_row[0] * 3 + big_row[12] * 7 + v; }\n"
)
CUT = (
    ("static int big_row[16];", "static int big_row[8];\nstatic int z_rest[8];"),
    ("big_row[12]", "z_rest[4]"),
)
FIVE = "int a = leaf(%s), b = leaf(a), c = leaf(b), d = leaf(c), e = leaf(d); "
SUM = "a + b * 3 + c * 5 + d * 7 + e * 11"
FAR, NEAR = "g_ahead[v + 15]", "a_row[v - 1]"
AWAY, IN, OVER = "v >= -5 && v <= 0", "v >= 1 && v <= 4", "v >= 8 && v < 16"


def part_of(ends: str) -> str:
    """A `short` or a `char` that the stack keeps over five calls."""
    return f"if ({ends}) {{ {FIVE % 'a1'}return @ * 9 + {SUM} + a2; }} return a1;"


def _big(ends: str, how: str) -> str:
    """Beside a struct that is handed on, where another way gives the index's own address away."""
    return (f"if (v == 999) return seen(&v); Big bg = {{1, 2, 3}}; if ({ends}) {{ {FIVE % 'v'}a += take_big_{how}(bg); "
            f"return @ * 9 + {SUM}; }} return v;")  # fmt: skip


def _beside(ends: str, own: str) -> str:
    """Behind a function that was given another local's address, where another way gives the index's own away."""
    return (f"int dummy = a1; if (a1 == 99) return seen({own}); if ({ends}) {{ {FIVE % 'a1'}a += seen(&dummy); b += dummy; "
            f"return @ * 9 + {SUM}; }} return a1;")  # fmt: skip


def given(name: str, kind: str, letter: str) -> tuple[str, str, str]:
    return f"?{name}@@YIHHH{letter}@Z", f"int {name}(int a1, int a2, {kind} v)", f"{name}(1, 2, 0)"


def _alone(name: str) -> tuple[str, str, str]:
    return f"?{name}@@YAHH@Z", f"int __cdecl {name}(int v)", f"{name}(0)"


_STACK = {
    "short_param": Case("a `short` that is read back from the stack", *given("short_param", "short", "F"),
                         part_of(AWAY), FAR, NEAR),
    "char_param": Case("a `char` that is read back from the stack", *given("char_param", "signed char", "C"),
                        part_of(AWAY), FAR, NEAR),
    "short_over": Case("the same of a `short` behind its array", *given("short_over", "short", "F"),
                        part_of(OVER), "big_row[v]"),
    "cdecl_moved": Case("an index behind a struct that a C function was given", *_alone("cdecl_moved"),
                         _big(AWAY, "c"), FAR, NEAR),
    "beside_given": Case("an index beside another local that a function was given", *given("beside_given", "int", "H"),
                          _beside(AWAY, "&v"), FAR, NEAR),
    "beside_short": Case("the same of a `short`", *given("beside_short", "short", "F"),
                          _beside(OVER, "(int*)&v"), "big_row[v]"),
    "cdecl_over": Case("the same behind its array", *_alone("cdecl_over"), _big(OVER, "c"), "big_row[v]"),
}  # fmt: skip
_RIGHT_STACK = {
    "right_short": Case("", *given("right_short", "short", "F"), part_of(IN), NEAR),
    "right_char": Case("", *given("right_char", "signed char", "C"), part_of(IN), NEAR),
    "right_cdecl": Case("", *_alone("right_cdecl"), _big(IN, "c"), NEAR),
    "right_beside": Case("", *given("right_beside", "int", "H"), _beside(IN, "&v"), NEAR),
    "right_std": Case("", *_alone("right_std"), _big(IN, "s"), NEAR),
}

# --- the frame that `__EH_prolog` makes -------------------------------------------------------------

_GUARD = "struct Guard { int x; Guard(int v); ~Guard(); };\n"
_GUARDED = (
    'extern "C" void __cdecl _EH_prolog() {}\n'
    f"{_LONG_ONE}int leaf(int v) {LONG % (4, 9)}{_GUARD}Guard::Guard(int v) : x(v) {{ long_one(v); }}\n"
    f"Guard::~Guard() {{ long_one(x); }}\n{_AHEAD}"
)
_WITH_GUARD = (
    f"{_GUARD}int long_one(int v);\nint leaf(int v);\nextern int g_ahead[16];\nstatic int a_row[4];\n"
    "static int big_row[16];\n"
    "int put(int v) { a_row[0] = v; big_row[0] = v; big_row[12] = v * 3; return v * 5; }\n"
    "int get(int v) { return a_row[0] * 5 + big_row[0] * 3 + big_row[12] * 7 + v; }\n"
)


def _guarded(ends: str) -> str:
    return f"Guard g(a1); if ({ends}) {{ {FIVE % 'a1'}return @ * 9 + {SUM} + a2 + g.x; }} return a1;"


_FRAMES = {
    "eh_prolog": Case("an index in the frame that `__EH_prolog` makes", *given("eh_prolog", "int", "H"),
                       _guarded(AWAY), FAR, NEAR),
    "eh_short": Case("a `short` in that frame", *given("eh_short", "short", "F"), _guarded(AWAY), FAR, NEAR),
    "eh_over": Case("an index in that frame behind its array", *given("eh_over", "int", "H"),
                     _guarded(OVER), "big_row[v]"),
}  # fmt: skip
_RIGHT_FRAMES = {
    "right_eh": Case("", *given("right_eh", "int", "H"), _guarded(IN), NEAR),
    "right_eh_short": Case("", *given("right_eh_short", "short", "F"), _guarded(IN), NEAR),
}

# --- what is given back ----------------------------------------------------------------------------

_PAIR = "struct Pair { int tag; int* ptr; };\n"
WASHERS = (
    f"{_LONG_ONE}int* wash(int* p) {{ return p - 10; }}\nint g_dummy = 3;\nint* g_slot = &g_dummy;\n"
    f"int stash(int* p) {{ g_slot = p - 10; return long_one(3); }}\n{_AHEAD}"
)
WASHING = (
    f"{_PAIR}int long_one(int v);\nint* wash(int* p);\nextern int* g_slot;\nint stash(int* p);\n"
    "extern int g_ahead[16];\nint g_my_pub[16];\nint put(int v) { g_my_pub[0] = v; return v * 5; }\n"
    "int get(int v) { return g_my_pub[0] * 7 + v; }\n"
)
ON, MINE = "g_ahead[v]", "g_my_pub[v - 16]"


def _pointer(name: str) -> tuple[str, str, str]:
    return f"?{name}@@YIPAHH@Z", f"int* {name}(int v)", f"{name}(16)"


def _pair(name: str) -> tuple[str, str, str]:
    return f"?{name}@@YI?AUPair@@H@Z", f"Pair {name}(int v)", f"{name}(16).ptr"


def near(then: str, other: str = "return 0;") -> str:
    return f"if (v >= 16 && v < 26) {{ {then} }} {other}"


_PAIRED = "Pair res; res.tag = v; if (v >= %d && v < %d) {{ {} }} else res.ptr = 0; return res;"
_BACK = {
    "ret_edx_out": Case("an address ahead of its variable, given back in `edx`", *_pair("ret_edx_out"),
                         _PAIRED.format("res.ptr = &@;") % (-16, 0), "g_ahead[v + 16]", "g_my_pub[v]"),
    "ret_edx_washed": Case("an address that another function has moved, given back in `edx`", *_pair("ret_edx_washed"),
                            _PAIRED.format("res.ptr = wash(&@);") % (16, 26), ON, MINE),
    "ret_edx_stashed": Case("one that is found again, given back in `edx`", *_pair("ret_edx_stashed"),
                             _PAIRED.format("g_slot = &@; stash(g_slot); res.ptr = g_slot;") % (16, 26), ON, MINE),
    "ret_washed": Case("an address that another function has moved, given back", *_pointer("ret_washed"),
                        near("int* p = wash(&@); long_one(v); return p;"), ON, MINE),
    "ret_jumped": Case("the same by a jump to that function", *_pointer("ret_jumped"),
                        near("return wash(&@);"), ON, MINE),
    "ret_stashed": Case("an address that is found again, given back", *_pointer("ret_stashed"),
                         near("g_slot = &@; stash(g_slot); return g_slot;"), ON, MINE),
}  # fmt: skip
_RIGHT_BACK = {
    "right_edx": Case("", *_pair("right_edx"), _PAIRED.format("res.ptr = &@;") % (16, 32), MINE),
    "right_pointer": Case("", *_pointer("right_pointer"), near("long_one(v); return &@;"), MINE),
    "right_jumped": Case("", "?right_jumped@@YIHH@Z", "int right_jumped(int v)", "right_jumped(16)",
                          near("return stash(&@);"), MINE),
}  # fmt: skip


def lost_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    return joined([
        cases_beside(root / "stack", HELPERS, DECLARED, _STACK, _RIGHT_STACK),
        cases_beside(root / "frame", _GUARDED, _WITH_GUARD, _FRAMES, _RIGHT_FRAMES, "/O1"),
        cases_beside(root / "back", WASHERS, WASHING, _BACK, _RIGHT_BACK),
    ])  # fmt: skip
