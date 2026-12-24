"""Wrong functions that hide from a proof what an address or an index is: by an earlier round of a loop, by a sum
of too many unknowns, by a mask in the place of a jump, by a function that gives an address back as a number or
changes what it was given, and by a multiple that no longer fits into 32 bits. Beside them right functions that
come as close as they may.

The programs are linked as those of `msvc_alias_plants`. Nothing runs them.
"""
from __future__ import annotations

from pathlib import Path

from projects.msvc_alias_plants import LONG, PUBLIC_BEHIND, Cases, cases_of, joined, started, swapped, verifies
from projects.msvc_compile import MsvcUnitCompiler
from projects.msvc_fixture import build_project
from projects.msvc_layout import read_layout
from projects.msvc_names import CDECL, convention, stack_bytes
from projects.msvc_values import START, Range, Ranges, Value, narrowed, unknown, without

_LONG_ONE = f"int long_one(int v) {LONG % (3, 5)}"
_AHEAD = (
    f"{_LONG_ONE}int seen(int* one) {{ return long_one((int)one); }}\n"
    "int back40(int* one) { return (int)one - 40; }\n"
    "int clobber_var(int x, ...) { x = 0; return long_one(x); }\n"
    'extern "C" int __cdecl clobber_c(int x) { x = 0; return long_one(x); }\n'
    "int g_ahead[16];\nint of_ahead(int v) { g_ahead[v & 7] = v; return g_ahead[1]; }\n"
)
_BIG = "struct Big { int a, b, c; };\nBig g_big;\nBig __stdcall make_big() { return g_big; }\n"
_DECLARED = (
    "int long_one(int v);\nint seen(int* one);\nint back40(int* one);\nint clobber_var(int x, ...);\n"
    'extern "C" int __cdecl clobber_c(int x);\nstruct Big { int a, b, c; };\nBig __stdcall make_big();\n'
    "extern Big g_big;\nextern int g_ahead[16];\nint g_my_pub[16];\n"
    "int put(int v) { g_my_pub[0] = v; return v * 5; }\nint get(int v) { return g_my_pub[0] * 7 + v; }\n"
)
_MADE = ("&g_ahead[v]", "&g_my_pub[v - 16]")
_BY_K, _BY_M, _BY_V = ((f"g_ahead[{one}]", f"g_my_pub[{one} - 16]") for one in "kmv")
_FAR = "if (v >= 16 && v < 32) { int* p = &g_ahead[v]; int a = long_one(v); int u = back40(p); "

# {function: (what is wrong, its right body, old text, new text)}: `g_ahead` is said to be ahead of `g_my_pub`.
_WRONG = {
    "round_before": (
        "an index of a loop's first round, asked for in a later one",
        "int m = v; int i = 0; while (i < 3) { int a = long_one(i); if (i > 0) return g_ahead[m] * 9 + a; "
        "if (a == 999999) m = 20; i += (a & 1) ? 1 : 2; } return v;", *_BY_M,
    ),
    "round_by_goto": (
        "the same in a cycle that is entered in two places",
        "int a = long_one(v); int m = v; int i = 0; if (a & 1) { m = 20; goto mid; } "
        "top: a = long_one(i); if (i > 0) return g_ahead[m] * 9 + a; "
        "mid: if (a == 999999) m = 20; a += long_one(i); i += (a & 1) ? 1 : 2; if (i < 3) goto top; return v;", *_BY_M,
    ),
    "given_back": (
        "an address that a function gives back as a number, moved, beside sums of addresses that are compared",
        f"{_FAR}volatile int b = (int)p - (v << 2); {'b = b + b; ' * 10}int s = b; b = 0; "
        "if (s <= 0x08000000 && u >= 0x00020040) { int k = a | 1; int d = k ? 0 : (v - (int)p); int addr = u + d; "
        "if (k) return a + *(int*)addr * 9; return a; } } return v;", *_MADE,
    ),
    "given_plainly": (
        "the same without a comparison", f"{_FAR}return a + *(int*)u * 9; }} return v;", *_MADE,
    ),
    "any_number": (
        "an index on the stack behind a function that takes any number of arguments and changes its first one",
        "if (v >= 16) { int k; __asm { push v } __asm { call clobber_var } __asm { pop eax } __asm { mov k, eax } "
        "return g_ahead[k] * 9; } return v;", *_BY_K,
    ),
    "moved_there": (
        "the same behind a C function, for which it was not pushed but put there",
        "if (v >= 16) { int k; __asm { mov eax, v } __asm { sub esp, 4 } __asm { mov [esp], eax } "
        "__asm { call clobber_c } __asm { pop eax } __asm { mov k, eax } return g_ahead[k] * 9; } return v;", *_BY_K,
    ),
    "moved_hidden": (
        "an index from the stack behind a function that may take a hidden address off it, which was put there",
        "int w = g_my_pub[2]; if (w < 16) return v; int k; __asm { mov eax, v } __asm { mov edx, w } "
        "__asm { push eax } __asm { push edx } __asm { mov eax, offset g_big } __asm { sub esp, 4 } "
        "__asm { mov [esp], eax } __asm { call make_big } __asm { pop ecx } __asm { pop ecx } __asm { mov k, ecx } "
        "__asm { pop edx } return g_ahead[k] * 9;", *_BY_K,
    ),
    "wrapped": (
        "an index of which a multiple is compared that does not fit into 32 bits",
        "int a = long_one(v); int s = (int)(((unsigned)v << 27) - 0x60000000u); "
        "if (s >= 0x20000000) return g_ahead[v] * 9 + a; return a;", *_BY_V,
    ),
}  # fmt: skip
_NEAR = "if (v >= 16 && v < 31) { int* p = &g_my_pub[v - 16]; int a = seen(p); "
# {function: its body}: each has a reference that is not within its variable, and stays in it.
_RIGHT = {
    "right_rounds": "if (v < 16 || v > 31) return v; int prev = 20; int i = 0; while (i < 3) { int a = long_one(i); "
    "int t = (i <= 0) ? v : prev; if (i > 0) return g_my_pub[t - 16] * 3 + a; prev = t; i += (a & 1) ? 1 : 2; } "
    "return v;",
    "right_negated": f"{_NEAR}int b = (int)p - (v << 2); volatile int z = 0; "
    "if (z - b >= -0x00500000) { int* m = (a & 1) ? p : p + 1; return a + *m * 3; } } return v;",
    "right_given": f"{_NEAR}return a + g_my_pub[a & 15] * 3 + *p; }} return v;",
    "right_multiple": "int o = v * 4; if (o >= 64 && o < 128) return *(int*)((int)g_my_pub + o - 64) * 3; return o;",
}  # fmt: skip

_WALKED = (
    "extern int g_pub_target;\nint long_one(int v);\nint zero_fn(int v);\nstatic int z_local[2];\n"
    "int put(int v) { z_local[0] = v; return v * 5; }\nint get(int v) { return z_local[0] * 7 + v; }\n"
)
_SIX = (
    "int x1 = zero_fn(1), x2 = zero_fn(2), x3 = zero_fn(3); int y1 = zero_fn(4), y2 = zero_fn(5), y3 = zero_fn(6); "
)
_OVER = "for (int* p = z_local; p < &g_pub_target; ++p) { int a = long_one(v); int d = (int)p - (int)z_local"
_READ = "a += zero_fn(q); v += *(int*)q * 3 + a; } return v"
# {function: (what is wrong, its right body)}: the walk is said to end behind `z_local`, where `g_pub_target` is.
_WALKS = {
    "sum_by_mask": (
        "a walk's distance in a sum of too many unknowns, chosen by a mask",
        f"{_SIX}{_OVER} + x1 + x2 + x3; int m = (a & 1) ? d : 0; int q = (int)z_local + m + y1 + y2 + y3 + 4; "
        "v += *(int*)q * 3; } return v + x1 + x2 + x3 + y1 + y2 + y3;",
    ),
    "sum_by_jump": (
        "the same chosen by a jump",
        f"{_SIX}{_OVER} + x1 + x2 + x3; int m; if (a & 1) {{ m = d; a += zero_fn(a); }} else {{ m = 0; }} "
        f"int q = (int)z_local + m + y1 + y2 + y3 + 4; {_READ} + x1 + x2 + x3 + y1 + y2 + y3;",
    ),
    "one_by_mask": (
        "a walk's distance alone, chosen by a mask",
        f"{_OVER}; int m = (a & 1) ? d : 0; int q = (int)z_local + m + 4; {_READ};",
    ),
}  # fmt: skip
_END = ("&g_pub_target", "&z_local[2]")
_ONE_READ = "v += *(int*)q * 3; } return v;"
_RIGHT_WALK = f"{_OVER}; int m = (a & 1) ? d : 0; int q = (int)z_local + m; {_ONE_READ}".replace(*_END)


def _functions(bodies: dict[str, str]) -> str:
    return "".join(f"int {name}(int v) {{ {body} }}\n" for name, body in bodies.items())


_UNIT = _DECLARED + _functions({name: one[1] for name, one in _WRONG.items()} | _RIGHT)
_WALKER = _WALKED + _functions({name: body for name, (_, body) in _WALKS.items()} | {"right_mask": _RIGHT_WALK})


def _program_cases(root: Path) -> tuple[Cases, Cases]:
    names = f"long_one of_ahead put get {' '.join([*_WRONG, *_RIGHT])}"
    sources = started({"ahead": _AHEAD, "unit": _UNIT, "big": _BIG}, names)
    build_project(root, sources)
    wrong = {
        f"{what}, `{name}`": ("unit", name, swapped(_UNIT, name, old, new))
        for name, (what, _, old, new) in _WRONG.items()
    }
    units = MsvcUnitCompiler(read_layout(root))
    found = {f"`{name}` of unit.cpp, hidden": verifies(units, "unit", name, _UNIT) for name in _RIGHT}
    return joined([cases_of(root, sources, wrong, ", hidden"), ({}, found)])


def _walk_cases(root: Path) -> tuple[Cases, Cases]:
    helpers = f"{_LONG_ONE}int zero_fn(int v) {{ int a = long_one(v); return a - a; }}\n"
    sources = started(
        {"walks": _WALKER, "back": PUBLIC_BEHIND, "long": helpers},
        f"put get {' '.join(_WALKS)} right_mask of_back long_one",
    )
    build_project(root, sources)
    wrong = {
        f"{what}, `{name}`": ("walks", name, swapped(_WALKER, name, *_END)) for name, (what, _) in _WALKS.items()
    }
    units = MsvcUnitCompiler(read_layout(root))
    found = {"`right_mask` of walks.cpp, hidden": verifies(units, "walks", "right_mask", _WALKER)}
    return joined([cases_of(root, sources, wrong, ", hidden"), ({}, found)])


_V, _M = ("in", 0, "ecx"), ("meet", 8, "esi")
_ONE, _TWO = (START, 0, "one"), (START, 0, "two")


def _asked(*terms: tuple[tuple, int], const: int = 0) -> tuple[Ranges | None, Ranges | None]:
    """What is known of a sum that is 64 at most, and of one that is not 64."""
    value = Value(const, tuple(terms))
    return narrowed({}, value, None, 64), without({}, value, 64, 64)


_NOTHING: tuple[Ranges, Ranges] = ({}, {})
_BARRED = Range(barred=frozenset({(64, 64)}))
# {what is compared: (what that tells, what it has to tell)}
_COMPARED = {
    "an address": (lambda: _asked((_ONE, 1)), _NOTHING),
    "an address taken away": (lambda: _asked((_ONE, -1)), _NOTHING),
    "a multiple of an address": (lambda: _asked((_ONE, 1024), const=-65536), _NOTHING),
    "an address less another one": (lambda: _asked((_ONE, 1), (_TWO, -1)), _NOTHING),
    "a multiple of an address and an index": (lambda: _asked((_V, 4), (_ONE, 2)), _NOTHING),
    "how far a pointer is in a variable": (
        lambda: _asked((_M, 1), (_ONE, -1)),
        ({((_M, 1), (_ONE, -1)): Range(None, 64)}, {((_M, 1), (_ONE, -1)): _BARRED}),
    ),
    "four times an index": (
        lambda: _asked((_V, 4)),
        ({((_V, 4),): Range(None, 64)},
         {((_V, 1),): Range(barred=frozenset({(16, 16)})), ((_V, 4),): _BARRED}),
    ),
    "four times an index, taken away": (
        lambda: (narrowed({}, Value(8, ((_V, -4),)), -56, None), without({}, unknown(_V), 64, 64)),
        # What it is at least is only where the sum would wrap.
        ({((_V, 4),): Range(9 - (1 << 31), 64)}, {((_V, 1),): _BARRED}),
    ),
}  # fmt: skip
# Functions that take any number of arguments, of which their names do not tell how many bytes there are.
_ANY = ("?clobber_var@@YAHHZZ", "?f@@YAHZZ", "?printf@@YAHPBDZZ", "?f@@YA?AUBig@@ZZ", "?log@Shape@@QAAXPBDZZ")


def _rule_cases() -> tuple[Cases, Cases]:
    """What comparisons and names tell, where no compiler here writes each of them."""
    found = {f"what a comparison tells of {what}": make() == then for what, (make, then) in _COMPARED.items()}
    return {}, found | {
        f"what {name} takes off the stack": (convention(name), stack_bytes(name)) == (CDECL, ()) for name in _ANY
    }


def hidden_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    return joined([_program_cases(root / "one"), _walk_cases(root / "walks"), _rule_cases()])
