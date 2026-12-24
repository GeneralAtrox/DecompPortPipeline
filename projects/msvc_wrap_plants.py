"""Wrong functions of which a proof leaves out a way that is taken, by a number that wraps at 32 bits, or loses
where the stack ends behind a function that may take a hidden address off it. Beside them right functions
where ways meet within a loop, and what comparisons tell of numbers that wrap.

The programs are linked as those of `msvc_alias_plants`. Nothing runs them.
"""
from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from projects.msvc_alias_plants import LONG, Cases, cases_of, joined, started, swapped, verifies
from projects.msvc_compile import MsvcUnitCompiler
from projects.msvc_fixture import build_project
from projects.msvc_layout import read_layout
from projects.msvc_values import MEET, START, Range, Ranges, Value, narrowed, without

_AHEAD = (
    f"int long_one(int v) {LONG % (3, 5)}int seen(int* one) {{ return long_one((int)one); }}\n"
    "int g_ahead[16];\nint of_ahead(int v) { g_ahead[v & 7] = v; return g_ahead[1]; }\n"
)
_BIG = (
    "struct Big { int a, b, c; };\nBig g_big;\nBig __stdcall make_big_1arg(int x) { g_big.a = x; return g_big; }\n"
    "struct Two { int a, b; };\nTwo g_two;\nTwo __stdcall make_two(int x) { g_two.a = x; return g_two; }\n"
    "struct Made { int a, b; Made(int x); };\nMade::Made(int x) { a = x; b = x * 3; }\n"
)
_DECLARED = (
    "int long_one(int v);\nint seen(int* one);\nstruct Big { int a, b, c; };\nBig __stdcall make_big_1arg(int x);\n"
    "extern Big g_big;\nstruct Two { int a, b; };\nTwo __stdcall make_two(int x);\n"
    "struct Made { int a, b; Made(int x); };\nextern int g_ahead[16];\nint g_my_pub[16];\n"
    "int put(int v) { g_my_pub[0] = v; return v * 5; }\nint get(int v) { return g_my_pub[0] * 7 + v; }\n"
)
_BY_K, _BY_M = ((f"g_ahead[{one}]", f"g_my_pub[{one} - 16]") for one in "km")
_MADE = ("&g_ahead[v]", "&g_my_pub[v - 16]")
_HIDDEN = "int w = g_my_pub[2]; if (w < 16) return v; int k; __asm { mov eax, v } __asm { mov edx, w } "
_TAKEN = (
    "__asm { push offset g_big } __asm { call make_big_1arg } __asm { pop ecx } __asm { pop ecx } "
    "__asm { mov k, ecx } return g_ahead[k] * 9;"
)
_ASKED = "a += long_one(s); m = v; } } return g_ahead[m] * 9 + a;"
_OVER_16 = "int a = long_one(v); int m = 20; if (a & 1) { m = 21; a += long_one(a); } "

# {function: (what is wrong, its right body, old text, new text)}: `g_ahead` is said to be ahead of `g_my_pub`.
_WRONG = {
    "wrap_sum": (
        "an index on a way that is only taken once a sum wraps",
        f"{_OVER_16}if (v >= 6) {{ int s = (int)((unsigned)v + 0x7FFFFFFAu); if (s <= -1) {{ {_ASKED}", *_BY_M,
    ),
    "wrap_difference": (
        "the same once a difference does",
        f"{_OVER_16}if (v <= -6) {{ int s = (int)((unsigned)v - 0x7FFFFFFAu); if (s >= 0) {{ {_ASKED}", *_BY_M,
    ),
    "wrap_unsigned": (
        "the same for numbers without a sign",
        f"{_OVER_16}if (v >= 6) {{ unsigned s = (unsigned)v + 0x7FFFFFFAu; if (s > 0x80000005u) {{ {_ASKED}", *_BY_M,
    ),
    "wrap_negated": (
        "the same once a number is taken from a great one",
        f"{_OVER_16}if (v <= -6) {{ int s = (int)(0x7FFFFFFAu - (unsigned)v); if (s <= -1) {{ {_ASKED}", *_BY_M,
    ),
    "wrap_rounds": (
        "a pointer behind a loop whose number wraps in the eighth round",
        "if (v >= 16) { int* p = &g_ahead[v]; int a = long_one(v); int i = 0; "
        "do { i = (int)((unsigned)i + 0x10000000u); a += long_one(a + i); } while (i >= 0); "
        "a += seen(p); return a + p[-10] * 9; } return v;", *_MADE,
    ),
    "wrap_some_rounds": (
        "an index in the rounds of a loop in which a number has wrapped",
        "int a = long_one(v); int i = 0; for (int n = 0; n < 12; ++n) { int m = 20; "
        "if (a & 1) { m = 21; a += long_one(a); } "
        "if (n >= 1) { if (i <= 5) { a += long_one(i); m = v; } a += g_ahead[m] * 9; } "
        "a += long_one(a); i = (int)((unsigned)i + 0x10000000u); } return a;", *_BY_M,
    ),
    "hidden_unset": (
        "an index from the stack behind a function that took more off it, for which room was only made",
        f"{_HIDDEN}__asm {{ push eax }} __asm {{ push edx }} __asm {{ sub esp, 4 }} {_TAKEN}", *_BY_K,
    ),
    "hidden_half": (
        "the same where only a half of it was written",
        f"{_HIDDEN}__asm {{ push eax }} __asm {{ push edx }} __asm {{ sub esp, 4 }} "
        f"__asm {{ mov word ptr [esp], ax }} {_TAKEN}", *_BY_K,
    ),
    "hidden_lea": (
        "the same where the stack was moved by an address",
        f"{_HIDDEN}__asm {{ push eax }} __asm {{ push edx }} __asm {{ lea esp, [esp - 4] }} {_TAKEN}", *_BY_K,
    ),
}  # fmt: skip
_ROUNDS = "int sum = 0; for (int i = 0; i < 3; ++i) { int a = long_one(i); int m; "
_KNOWN = "int w = g_my_pub[2]; if (w < 16 || w > 31) return v; volatile int arr[2]; arr[0] = 0; arr[1] = w; "
# {function: its body}: each has a reference that is not within its variable, and stays in it.
_RIGHT = {
    "right_in_loop": f"{_ROUNDS}if (a & 1) {{ m = v; a += long_one(a); }} else {{ m = 20; }} "
    "if (v >= 16 && v < 32) sum += g_my_pub[m - 16] * 3 + a; } return sum;",
    "right_ne_in_loop": f"{_ROUNDS}if (a & 1) {{ m = 10; a += long_one(a); }} else {{ m = 20; }} "
    "a += long_one(m); if (m != 10) sum += g_my_pub[m - 16] * 3 + a; } return sum;",
    "right_ahead_of_loop": "int w = long_one(v); " + _ROUNDS
    + "if (a & 1) { m = w; a += long_one(a); } else { m = 20; } "
    "if (w >= 16 && w < 32) sum += g_my_pub[m - 16] * 3 + a; } return sum;",
    "right_wrap": "if (v >= 6 && v < 32) { int a = long_one(v); if (v + 10 >= 26) return g_my_pub[v - 16] * 3 + a; } "
    "return v;",
    "right_two": f"{_KNOWN}Two two = make_two(v); return two.a + two.b + g_my_pub[arr[1] - 16] * 3 + arr[0];",
    "right_made": f"{_KNOWN}Made one(v); return one.a + one.b + g_my_pub[arr[1] - 16] * 3 + arr[0];",
}  # fmt: skip


def _functions(bodies: dict[str, str]) -> str:
    return "".join(f"int {name}(int v) {{ {body} }}\n" for name, body in bodies.items())


_UNIT = _DECLARED + _functions({name: one[1] for name, one in _WRONG.items()} | _RIGHT)


def _program_cases(root: Path) -> tuple[Cases, Cases]:
    names = f"long_one of_ahead put get {' '.join([*_WRONG, *_RIGHT])}"
    sources = started({"ahead": _AHEAD, "unit": _UNIT, "big": _BIG}, names)
    build_project(root, sources)
    wrong = {
        f"{what}, `{name}`": ("unit", name, swapped(_UNIT, name, old, new))
        for name, (what, _, old, new) in _WRONG.items()
    }
    units = MsvcUnitCompiler(read_layout(root))
    found = {f"`{name}` of unit.cpp, wrapped": verifies(units, "unit", name, _UNIT) for name in _RIGHT}
    return joined([cases_of(root, sources, wrong, ", wrapped"), ({}, found)])


# --- what comparisons tell of numbers of 32 bits --------------------------------------------------

_LEAST, _MOST = -(1 << 31), (1 << 31) - 1
_V, _M, _ONE = ("in", 0, "ecx"), (MEET, 8, "esi"), (START, 0, "one")
_KEY = ((_V, 1),)


def _wrapped(number: int) -> int:
    return (number + (1 << 31)) % (1 << 32) - (1 << 31)


def _may_be(ranges: Ranges | None, number: int) -> bool:
    if ranges is None:
        return False
    known = ranges.get(_KEY, Range())
    return not known.is_none_of(number, number)


def _is_never_wrong(way: int, const: int, least: int | None, most: int | None, was: Range) -> bool:
    """Whether what is known of a number once a sum of it lies between two others, or once it does not, leaves
    out none that it can be: those at every end, and those beside them."""
    value, ranges = Value(_wrapped(const), ((_V, way),)), {_KEY: was} if was != Range() else {}
    ends = [least, most, was.least, was.most, _LEAST, _MOST, 0]
    numbers = {_wrapped(one * sign - by * const + near) for one in ends if one is not None
               for sign in (1, -1) for by in (-1, 0, 1) for near in (-1, 0, 1)}
    low, high = _LEAST if least is None else least, _MOST if most is None else most
    within, out = narrowed(ranges, value, least, most), without(ranges, value, low, high)
    could = [one for one in numbers if not was.is_none_of(one, one)]
    return all(_may_be(within if low <= _wrapped(way * one + const) <= high else out, one) for one in could)


def _sums() -> Iterator[bool]:
    for const in (0, 1, -1, 6, 0x7FFFFFFA, -0x7FFFFFFA, _LEAST):
        for least, most in ((None, -1), (0, None), (6, None), (None, 5), (0, 9), (-10, -1), (7, 7), (_LEAST, _LEAST)):
            for was in (Range(), Range(6, None), Range(None, -6), Range(0, 100), Range(-5, 5)):
                yield from (_is_never_wrong(way, const, least, most, was) for way in (1, -1))


def _told(terms: tuple, const: int = 0) -> Ranges | None:
    return narrowed({}, Value(const, terms), None, 64)


_RULES = {
    "no number that a sum may have is left out": lambda: all(_sums()),
    "a sum that can't wrap tells of its number": lambda: narrowed(
        {_KEY: Range(6, 100)}, Value(10, _KEY), 26, None) == {_KEY: Range(16, 100)},
    "a row of numbers without a sign is told as it is": lambda: narrowed(
        {}, Value(-16, _KEY), 0, 15) == {_KEY: Range(16, 31)},
    "an index less a variable's start tells nothing": lambda: _told(((_V, 4), (_ONE, -1))) == {},
    "a sum of two less a variable's start tells nothing": lambda: _told(((_V, 1), (_M, 1), (_ONE, -1))) == {},
    "a pointer less its variable's start does": lambda: _told(((_M, 1), (_ONE, -1))) != {},
}  # fmt: skip


def wrap_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    return joined([_program_cases(root), ({}, {what: is_so() for what, is_so in _RULES.items()})])
