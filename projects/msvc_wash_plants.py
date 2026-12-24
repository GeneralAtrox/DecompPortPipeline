"""Wrong functions that wash an address through what a proof does not follow: how far a walk is through a mask, a
product, a shift, a function, memory or a float, and a pointer through a function that gives it back moved, as
whatever type. Beside them right functions that come as close as they may.

The programs are linked as those of `msvc_alias_plants`. Nothing runs them.
"""
from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from projects.msvc_alias_plants import LONG, PUBLIC_BEHIND, Cases, cases_of, joined, started, swapped, verifies
from projects.msvc_compile import MsvcUnitCompiler
from projects.msvc_fixture import build_project
from projects.msvc_layout import read_layout

_LONG_ONE = f"int long_one(int v) {LONG % (3, 5)}"
_HELPERS = (
    f"{_LONG_ONE}int zero_fn(int v) {{ int a = long_one(v); return a - a; }}\n"
    "int g_keep = 3;\nint seen(int* one) { return long_one((int)one); }\nint read_ptr(int* one) { return *one; }\n"
    "int read_num(int one) { return *(int*)one; }\nint back40(int* one) { return (int)one - 40; }\n"
    'extern "C" int c_back40(int* one) { return (int)one - 40; }\nint (*g_back40)(int*) = back40;\n'
    "int* ptr_back10(int* one) { return one - 10; }\n__int64 wide_back40(int* one) { return (int)one - 40; }\n"
    "enum Kind { NONE, SOME };\nKind kind_back40(int* one) { return (Kind)((int)one - 40); }\n"
    "void out_back40(int* one, int* to) { *to = (int)one - 40; }\nint same_fn(int v) { return v; }\n"
    "void same_to(int v, int* to) { *to = v; }\nstruct Three { int a, b, c; };\n"
    "Three three_back40(int* one) { Three to; to.a = 1; to.b = (int)one - 40; to.c = 2; return to; }\n"
    'extern "C" void __declspec(naked) __cdecl _ftol() { __asm { sub esp, 8 } __asm { fistp qword ptr [esp] } '
    "__asm { pop eax } __asm { pop edx } __asm { ret } }\n"
)
_DECLARED = (
    "int long_one(int v);\nint zero_fn(int v);\nextern int g_keep;\nint seen(int* one);\nint read_ptr(int* one);\n"
    'int read_num(int one);\nint back40(int* one);\nextern "C" int c_back40(int* one);\n'
    "extern int (*g_back40)(int*);\nint* ptr_back10(int* one);\n__int64 wide_back40(int* one);\n"
    "enum Kind { NONE, SOME };\nKind kind_back40(int* one);\nvoid out_back40(int* one, int* to);\nint same_fn(int v);\n"
    "void same_to(int v, int* to);\nstruct Three { int a, b, c; };\nThree three_back40(int* one);\n"
)

# --- a pointer that a function gives back --------------------------------------------------------

_NEAR = "if (v >= 16 && v < 32) { int* p = &g_ahead[v]; "
_MADE = ("&g_ahead[v]", "&g_my_pub[v - 16]")
_NUMBER = f"{_NEAR}int a = long_one(v); int u = back40(p); "
# {function: (what is wrong, its right body)}: `g_ahead` is said to be ahead of `g_my_pub`.
_BACK = {
    "back_and_more": (
        "an address that a function gives back, with a number added",
        f"{_NEAR}int z = zero_fn(v); int u = back40(p); return *(int*)(u + z) * 9; }} return v;",
    ),
    "back_indexed": (
        "the same as an array", f"{_NUMBER}int i = zero_fn(a); return ((int*)u)[i] * 9; }} return v;",
    ),
    "back_by_c": ("one that a C function gives back", f"{_NEAR}return *(int*)c_back40(p) * 9; }} return v;"),
    "back_by_any": (
        "one that a function without a name gives back", f"{_NEAR}return *(int*)g_back40(p) * 9; }} return v;",
    ),
    "back_as_pointer": ("one that is given back as a pointer", f"{_NEAR}return *ptr_back10(p) * 9; }} return v;"),
    "back_as_wide": (
        "one that is given back as a number of 64 bits", f"{_NEAR}return *(int*)(int)wide_back40(p) * 9; }} return v;",
    ),
    "back_as_enum": (
        "one that is given back as an `enum`", f"{_NEAR}return *(int*)(int)kind_back40(p) * 9; }} return v;",
    ),
    "back_by_place": (
        "one that is put where a function was told to",
        f"{_NEAR}int to; out_back40(p, &to); return *(int*)to * 9; }} return v;",
    ),
    "back_handed": ("one that is handed on", f"{_NEAR}return read_ptr((int*)back40(p)) * 9; }} return v;"),
    "back_as_number": ("the same as a number", f"{_NEAR}return read_num(back40(p)) * 9; }} return v;"),
    "back_stored": (
        "one that is stored", f"{_NUMBER}g_keep = u; return a + zero_fn(a); }} return v;",
    ),
    "back_masked": (
        "one that is read by behind a mask", f"{_NUMBER}return a + *(int*)(u & (a | -4)) * 9; }} return v;",
    ),
    "back_in_halves": (
        "one that is taken apart and put together again",
        f"{_NUMBER}int h = u & 0xFFFF; int k = (unsigned)u >> 16; a += zero_fn(a); "
        "return a + *(int*)((k << 16) + h) * 9; } return v;",
    ),
    "back_in_struct": (
        "one that is given back in a `struct`",
        f"{_NEAR}Three one = three_back40(p); return *(int*)one.b * 9; }} return v;",
    ),
    "back_by_local": (
        "one that is read again from a local that others may have changed",
        f"{_NUMBER}int one[2]; one[0] = u; one[1] = a; g_keep = (int)one; a += zero_fn(a); "
        "return a + *(int*)one[0] * 9; } return v;",
    ),
}  # fmt: skip
_RIGHT_BACK = {
    "right_scalar": "if (v >= 16 && v < 32) { int* p = &g_my_pub[v - 16]; int a = seen(p); "
    "if (a > 3) return a * 5 + *p; return (a ^ v) + p[0] * 3; } return v;",
    "right_small": "if (v >= 16 && v < 32) { int* p = &g_my_pub[v - 16]; int a = seen(p); g_keep = a > 7; "
    "return zero_fn(a > 3) + g_my_pub[a & 15] * 3 + *p; } return v;",
    "right_other": "if (v >= 16 && v < 32) { int* p = &g_my_pub[v - 16]; int a = seen(p); int b = long_one(v); "
    "return a + zero_fn(b) + *p * 3; } return v;",
}

# --- how far a walk is ---------------------------------------------------------------------------

_OVER = "for (int* p = z_local; p < &g_pub_target; ++p) { int a = long_one(v); int d = (int)p - (int)z_local; "
_READ = "int q = (int)z_local + m + 4; a += zero_fn(q); v += *(int*)q * 3 + a; } return v;"
_ROUNDS = "int i = 0; for (int* p = z_local; p < &g_pub_target; ++p, ++i) { int a = long_one(v + i); v += *p; "
_END = ("&g_pub_target", "&z_local[2]")
_WASHED = {
    "wash_negated": ("a mask of a bit", "int m = -(a & 1) & d; "),
    "wash_sign": ("a mask of a sign", "int m = (a >> 31) & d; "),
    "wash_product": ("a product", "int m = (a & 1) * d; "),
    "wash_all_bits": ("a mask that leaves it as it is", "int m = d & (a | -4); "),
    "wash_shifted": ("a shift and its undoing", "int m = (int)(((unsigned)d >> 1) * 2); "),
    "wash_xor": ("a number that is mixed in and out", "int x = d ^ a; a += zero_fn(a); int m = x ^ a; "),
    "wash_divided": ("a division", "int m = d / (a | 1); "),
    "wash_byte": ("its lowest byte", "volatile int e = d; int m = *(volatile unsigned char*)&e; "),
    "wash_call": ("a function", "int m = same_fn(d); "),
    "wash_place": ("a local that a function was told to put it in", "int m; same_to(d, &m); "),
    "wash_global": ("a variable that others may change", "g_keep = d; a += zero_fn(a); int m = g_keep; "),
    "wash_local": (
        "a local that others may change",
        "int one[2]; one[0] = d; one[1] = a; a += seen(one); int m = one[0]; ",
    ),
    "wash_float": ("a float", "volatile float f = (float)d; int m = (int)f; "),
}
# {function: (what is wrong, its right body)}: the walk is said to end behind `z_local`, where `g_pub_target` is.
_WALKS = {name: (f"how far a walk is, washed through {what}", f"{_OVER}{made}{_READ}")
          for name, (what, made) in _WASHED.items()} | {
    "wash_index": (
        "how far a walk is, washed through a mask to an index",
        f"{_OVER}int m = -(a & 1) & (d >> 2); v += z_local[m + 1] * 3 + a; }} return v;",
    ),
    "wash_rounds": (
        "how often a walk went round, washed through a mask", f"{_ROUNDS}int m = (i * 4) & (a | -4); {_READ}",
    ),
    "wash_start": (
        "the start of a walk, washed through a mask",
        f"{_OVER}int s = (int)z_local & (a | -4); int q = s + d + 4; a += zero_fn(q); v += *(int*)q * 3 + a; }} "
        "return v;",
    ),
    "wash_handed": (
        "how far a walk is, washed through a mask and handed on",
        f"{_OVER}int m = -(a & 1) & d; v += read_ptr((int*)((int)z_local + m + 4)); }} return v;",
    ),
}  # fmt: skip
_LOOP = "for (int* p = z_local; p < &z_local[2]; ++p) "
_RIGHT_WALKS = {
    "right_bit": f"int i = 0; {_LOOP}{{ v += *p * 3 + z_local[(i + v) & 1]; ++i; }} return v;",
    "right_sum": f"{_LOOP}v += *p * 3; return v + z_local[v & 1];",
    "right_loaded": f"{_LOOP}{{ v += *p * 3; g_keep = v; }} return z_local[long_one(v) & 1];",
    "right_named": f"{_LOOP}v += *p * 3; int w = seen(&g_keep); return z_local[w] + v;",
    "right_counted": "int s = 0; for (int i = 0; i < 2; ++i) { s = (s ^ i) * 5; z_local[i] = s; } "
    f"{_LOOP}v += *p * s; return v;",
}
_MASKED = {
    "right_mask_there": "int a = long_one(v); g_my_pub[0] &= (a & 1) ? -1 : 0; "
    "if (g_my_pub[0] >= 1) return g_my_pub[g_my_pub[0] - 1] * 3 + a; return a;",
}  # a mask over what memory holds, as one instruction: it was once taken for itself


def _functions(bodies: dict[str, str]) -> str:
    return "".join(f"int {name}(int v) {{ {body} }}\n" for name, body in bodies.items())


def _bodies(some: dict[str, tuple[str, str]]) -> dict[str, str]:
    return {name: body for name, (_, body) in some.items()}


_USERS = "int put(int v) {{ {0}[0] = v; return v * 5; }}\nint get(int v) {{ return {0}[0] * 7 + v; }}\n"
_UNIT = f"{_DECLARED}extern int g_ahead[16];\nint g_my_pub[16];\n{_USERS.format('g_my_pub')}" + _functions(
    _bodies(_BACK) | _RIGHT_BACK
)
_MASKS = (
    f"int long_one(int v);\nint g_my_pub[16];\n{_USERS.format('g_my_pub')}"
    f'#pragma optimize("s", on)\n{_functions(_MASKED)}'
)
_WALKER = f"{_DECLARED}extern int g_pub_target;\nstatic int z_local[2];\n{_USERS.format('z_local')}" + _functions(
    _bodies(_WALKS) | _RIGHT_WALKS
)
_AHEAD = f"{_HELPERS}int g_ahead[16];\nint of_ahead(int v) {{ g_ahead[v & 7] = v; return g_ahead[1]; }}\n"


def cases_in(root: Path, texts: dict[str, str], names: str, wrong: dict, right: Iterable[str], how: str) -> tuple:
    """Those of the functions in `unit`, beside others of these names in all of the `texts`. `wrong` are {function:
    (what is wrong, its right body, (what stands in it, what is wrong instead))}."""
    text, sources = texts["unit"], started(texts, f"put get long_one {names} {' '.join([*wrong, *right])}")
    build_project(root, sources)
    faults = {f"{what}, `{name}`": ("unit", name, swapped(text, name, *made))
              for name, (what, _, made) in wrong.items()}  # fmt: skip
    units = MsvcUnitCompiler(read_layout(root))
    found = {f"`{name}` of unit.cpp{how}": verifies(units, "unit", name, text) for name in right}
    return joined([cases_of(root, sources, faults, how), ({}, found)])


def wash_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    walks = {"unit": _WALKER, "back": PUBLIC_BEHIND, "long": _HELPERS}
    back, over = ({name: (*one, made) for name, one in some.items()} for some, made in ((_BACK, _MADE), (_WALKS, _END)))
    return joined([
        cases_in(root / "back", {"ahead": _AHEAD, "unit": _UNIT}, "of_ahead", back, _RIGHT_BACK, ", washed"),
        cases_in(root / "masks", {"ahead": _AHEAD, "unit": _MASKS}, "of_ahead", {}, _MASKED, ", washed"),
        cases_in(root / "walks", walks, "of_back", over, _RIGHT_WALKS, ", washed"),
    ])  # fmt: skip
