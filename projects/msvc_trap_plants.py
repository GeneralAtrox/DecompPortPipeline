"""Wrong functions that something in the program or in their own unit seems to vouch for, and texts
that hide where they come from. The generic Visual C++ adapter once took each of them.

A second small program is linked here, with folded functions. Nothing runs it.
"""
from __future__ import annotations

from pathlib import Path

from formats import FormatError
from matching.multi_ver import CompileError
from projects.msvc_compile import MsvcUnitCompiler
from projects.msvc_fixture import START, build_project
from projects.msvc_layout import read_layout

_Cases = dict[str, bool]
# `bump`, `store`, `keep` and `ask` are small enough to be put into their callers.
# `gauge` alone tells where both
# variables of `store` are.
COUNTER = """int g_counter;
static int unused_local;
int bump(int k) { g_counter += k; return g_counter; }
int bumped(int k) { return bump(k) * 3; }
"""
STORE = """static int right;
static int other;
int store(int v) { right = v; return v * 3; }
int stored(int v) { return store(v) + 1; }
inline int through(int (*call)(int), int v) { return call(v); }
int relayed(int v) { return through(store, v) + 2; }
"""
GAUGED = """static int near_one;
static int far_one;
int keep(int v) { near_one = v; return v * 5; }
int kept(int v) { return keep(v) + 7; }
int gauge() { return near_one * 2 - far_one; }
"""
WIP = """int real_callee();
int fake_unproven_callee();
static int first_of_two;
static int second_of_two;
int put(int v) { first_of_two = v; return v * 13; }
int rest(int v) { first_of_two = v; return real_callee() + 13; }
"""
ORDER = """Node first;
Node second;
static Node inner;
static Node outer;
static Node lone;
static Node lonely;
int ordered() { return inner.v - outer.v * 2; }
"""
CALLS = """int real_callee();
int fake_unproven_callee();
int ask(int k) { return real_callee() + k; }
int asked(int k) { return ask(k) * 9; }
"""
CALLEES = """static int seen;
int real_callee() { return seen += 2; }
int fake_unproven_callee() { return seen -= 7; }
"""
# Too long to be put into a caller.
_LONG = "".join([
    "{ int n = %d; while (v > n) { v -= n; n += v & %d; } ",
    *(f"if (v & {1 << bit}) n = n * {bit + 3} + (v >> {bit}); else n ^= v + {bit}; " for bit in range(12)),
    "return n; }\n",
])  # fmt: skip
AI = "".join([
    "namespace { int helper(int v) ", _LONG % (3, 5), "}\nint public_twin(int v);\n",
    "int ai_entry(int k) { return public_twin(k) + 1; }\n",
    "int ai_own(int k) { return helper(k) + helper(k + 1); }\n",
])  # fmt: skip
UI = "".join([
    "namespace { int helper(int v) ", _LONG % (4, 9), "}\n",
    "int ui_entry(int k) { return helper(k) + helper(k + 2); }\n",
])  # fmt: skip
TWIN = "int public_twin(int v) " + _LONG % (4, 9)
WIDE = """#define WIDE_(x) L##x
#define WIDE(x) WIDE_(x)
const unsigned short* wide_place() { return WIDE(__FILE__); }
int beside(int k) { return k * 11; }
"""
_CALLED = (
    "bump bumped store stored relayed keep kept put rest ask asked ai_entry ai_own ui_entry beside"
).split()
_RUN_TIME, _ENTRY, _ = START.partition('extern "C" int __cdecl start()')
SOURCES = {
    "counter": COUNTER, "store": STORE, "gauged": GAUGED, "wip": WIP, "order": ORDER, "calls": CALLS,
    "callees": CALLEES, "ai/util": AI, "ui/util": UI, "twin": TWIN, "wide": WIDE,
    "start": "\n".join([
        *(f"int {name}(int);" for name in _CALLED),
        "int gauge(); int ordered(); int fake_unproven_callee(); const unsigned short* wide_place();",
        _RUN_TIME, f"{_ENTRY} {{ return (int)wide_place() + gauge() + ordered() + fake_unproven_callee()",
        *(f"+ {name}(1)" for name in _CALLED), "; }\n",
    ]),
    "begin": f"int ordered();\n{_RUN_TIME}{_ENTRY} {{ return ordered(); }}\n",
}  # fmt: skip
# A text that says it is of another file or line, as it stands before a function.
FORGED = {
    "`#line` behind a comment": '/**/#line 1 "other.cpp"',
    "`#line` on joined lines": '#\\\nline 1 "other.cpp"',
    "`#line` without a file": "#line 1",
    "`#line` behind a digraph": '%:line 1 "other.cpp"',
    "`#line` behind a trigraph": '??=line 1 "other.cpp"',
    "`#line` behind a comment of two lines": '/*\n*/ # /**/ line 1 "other.cpp"',
    "another `__FILE__`": '#define __FILE__ "other.cpp"',
    "another `__LINE__`": "#define __LINE__ 7",
    "no `__FILE__`": "#undef __FILE__",
    "no `__LINE__`": "#un\\\ndef __LINE__",
}


def _edited(text: str, *changes: tuple[str, str]) -> bytes:
    for old, new in changes:
        if text.count(old) != 1:
            raise ValueError(f"{old!r} is not once in the plant's source")
        text = text.replace(old, new)
    return text.encode()


def _verifies(units: MsvcUnitCompiler, unit: str, symbol: str, source: bytes) -> bool:
    try:
        return units.verify(unit, symbol, source).verified
    except (CompileError, FormatError):
        return False


def _witness_faults(units: MsvcUnitCompiler) -> _Cases:
    stored = _edited(STORE, ("right = v;", "other = v;"))
    wrong = {
        "a `static` for a public variable, with a caller that took it in": (
            "counter", "?bump@@YIHH@Z",
            _edited(COUNTER, ("g_counter += k; return g_counter;", "unused_local += k; return unused_local;")),
        ),
        "a `static` that only a caller that took the function in vouches for": (
            "store", "?store@@YIHH@Z", stored,
        ),
        "that caller itself": ("store", "?stored@@YIHH@Z", stored),
        "one that took it in by its address": ("store", "?relayed@@YIHH@Z", stored),
        "a `static` that an unfinished sibling vouches for": (
            "wip", "?put@@YIHH@Z",
            _edited(
                WIP, ("first_of_two = v; return v", "second_of_two = v; return v"),
                ("first_of_two = v; return real", "second_of_two = v; return fake_unproven"),
            ),
        ),
        "a function of an unnamed namespace for one that is folded with another file's": (
            "ai/util", "?ai_entry@@YIHH@Z", _edited(AI, ("return public_twin(k)", "return helper(k)")),
        ),
    }  # fmt: skip
    return {
        name: _verifies(units, f"src/{unit}.cpp", symbol, source)
        for name, (unit, symbol, source) in wrong.items()
    }


def _start_up(units: MsvcUnitCompiler, source: bytes) -> dict[str, bool]:
    names = units.linked_functions("src/order.cpp", source)
    return {name: _verifies(units, "src/order.cpp", name, source) for name in names if "$E" in name}


def _order_cases(units: MsvcUnitCompiler, how: str) -> tuple[_Cases, _Cases]:
    """Of the six variables, nothing says which of the last two is which."""
    right = _start_up(units, ORDER.encode())
    faults, least = {}, len(right) - len(right) // 3
    for one, other, kind in (
        ("Node first;", "Node second;", "public variables"),
        ("static Node inner;", "static Node outer;", "`static` variables"),
        ("static Node lone;", "static Node lonely;", "`static` variables that nothing else names"),
    ):
        swapped = _start_up(units, _edited(ORDER, (f"{one}\n{other}", f"{other}\n{one}")))
        faults[f"two {kind} built in the other order, {how}"] = sum(swapped.values()) > least
    return faults, {f"start-up functions, {how}": len(right) >= 12 and sum(right.values()) >= least}


def _refusal_cases(units: MsvcUnitCompiler) -> tuple[_Cases, _Cases]:
    def accepted(unit: str, symbol: str, source: bytes, before: bytes) -> bool:
        return units.refusals(f"src/{unit}.cpp", symbol, source, before) is None

    stub = _edited(CALLS, ("return real_callee() + k;", "return 0;"))
    wrong = _edited(CALLS, ("return real_callee() + k;", "return fake_unproven_callee() + k;"))
    faults = {
        "a caller that took in a wrong callee called `unproven`": accepted("calls", "?ask@@YIHH@Z", wrong, stub)
    }
    beside = _edited(WIDE, ("return k * 11;", "return 0;"))
    for name, text in FORGED.items():
        forged = _edited(WIDE, ("int beside", f"{text}\nint beside"))
        faults[f"{name}, that is new"] = accepted("wide", "?beside@@YIHH@Z", forged, beside)
    numbered = [
        _edited(one, ("int beside", "#line 40\nint beside")) for one in (WIDE, beside.decode())
    ]
    moved = _edited(numbered[0].decode(), ("#line 40", "#line 41"))
    is_taken = accepted("wide", "?beside@@YIHH@Z", moved, numbered[1])
    faults["another number in a `#line` that was there"] = is_taken
    return faults, {
        "a stub whose caller took it in": accepted("calls", "?ask@@YIHH@Z", CALLS.encode(), stub),
        "a stub in a unit with a wide __FILE__": accepted("wide", "?beside@@YIHH@Z", WIDE.encode(), beside),
        "a `#line` that was there": accepted("wide", "?beside@@YIHH@Z", *numbered),
    }


class _TwoFaced(MsvcUnitCompiler):
    """Its object is only right where the source has the project's name, and then holds more."""

    def _compile(self, unit: str, source: bytes, named: bool | None = None):
        text = source.replace(b"k * 11", b"k * 13")
        if named and text != source:
            text = source + b"int g_extra;\n"
        return super()._compile(unit, text, named)


def trap_cases(root: Path) -> tuple[_Cases, _Cases]:
    """(faults that were taken, right answers that were taken)"""
    build_project(root, {n: text for n, text in SOURCES.items() if n != "begin"}, "/Ob2", "/opt:icf")
    layout = read_layout(root)
    units = MsvcUnitCompiler(layout)
    controls = {}
    for name in "counter store gauged wip calls callees ai/util ui/util wide".split():
        source, unit = SOURCES[name].encode(), f"src/{name}.cpp"
        for symbol in units.linked_functions(unit, source):
            if name != "store":  # nothing but `store` tells where its variable is
                controls[f"{unit}: {symbol}"] = _verifies(units, unit, symbol, source)
    ordered, in_order = _order_cases(units, "in one function each")
    build_project(called := root.with_name("called"), {name: SOURCES[name] for name in ("order", "begin")})
    more, also = _order_cases(MsvcUnitCompiler(read_layout(called)), "in functions that call others")
    ordered, in_order = ordered | more, in_order | also
    refused, taken = _refusal_cases(units)
    faults = _witness_faults(units) | ordered | refused
    beside, plain = "?beside@@YIHH@Z", "int beside(int k) { return k * 11; }\n"
    two = _TwoFaced(layout)
    source, before = plain.encode(), plain.replace("k * 11", "0").encode()
    is_right = two.verify("src/wide.cpp", beside, source).verified
    is_taken = two.refusals("src/wide.cpp", beside, source, before) is None
    faults["what only the object holds that was compared"] = is_taken
    return faults, controls | in_order | taken | {"a function that needs the project's name": is_right}
