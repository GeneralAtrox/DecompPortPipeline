"""Wrong functions that get back an address, or a number, that a proof had given up: one that was put where nobody
follows it, that a function put on the stack or gave back in parts, that a field of another variable hides, that a
number wraps to at the far end of 32 bits, or that a mask or a second way back in a loop leaves. Beside them right
functions that come as close as they may.

The programs are linked as those of `msvc_alias_plants`. Nothing runs them.
"""
from __future__ import annotations

from pathlib import Path

from projects.msvc_alias_plants import LONG, PUBLIC_BEHIND, Cases, cases_of, changed, joined, started, verifies
from projects.msvc_compile import MsvcUnitCompiler
from projects.msvc_fixture import build_project
from projects.msvc_layout import read_layout
from projects.msvc_wash_plants import cases_in

_HELPERS = (
    f"int long_one(int v) {LONG % (3, 5)}int zero_fn(int v) {{ int a = long_one(v); return a - a; }}\n"
    "int g_keep = 3;\nint* g_place = &g_keep;\nint seen(int* one) { return long_one((int)one); }\n"
    "int read_ptr(int* one) { return *one; }\nint back40(int* one) { return (int)one - 40; }\n"
    "int kept(int v) { return g_keep + v; }\nvoid out_back40(int* one, int* to) { *to = (int)one - 40; }\n"
    "int read_halves(int high, int low) { return *(int*)((high << 16) | low); }\n"
    "int read_parts(int a, int b, int c) { return *(int*)((((a << 10) | b) << 10) | c); }\n"
)
_DECLARED = (
    "int long_one(int v);\nint zero_fn(int v);\nextern int g_keep;\nextern int* g_place;\nint seen(int* one);\n"
    "int read_ptr(int* one);\nint back40(int* one);\nint kept(int v);\nvoid out_back40(int* one, int* to);\n"
    "int read_halves(int high, int low);\nint read_parts(int a, int b, int c);\n"
)
_AHEAD = f"{_HELPERS}int g_ahead[16];\nint of_ahead(int v) {{ g_ahead[v & 7] = v; return g_ahead[1]; }}\n"
_NEAR = "if (v >= 16 && v < 32) { int* p = &g_ahead[v]; int a = long_one(v); "
_SEEN = _NEAR.replace("long_one(v)", "seen(p)")
_OUT = f"{_NEAR}int to; out_back40(p, &to); a += zero_fn(a); "
_BACK = f"{_NEAR}int u = back40(p); a += zero_fn(a); "
_PUT = f"{_NEAR}g_keep = (int)p; a += long_one(a); int u = g_keep; "
_AT_BACK40 = "return a + *(int*)(u - 40) * 9; } return v;"
_LOOP_M = "int m = 20; if (a & 1) { m = 21; a += long_one(a); } "

# --- faults: {function: (what is wrong, its right body)} -----------------------------------------
# Where the body names `g_ahead`, which is said to be ahead of `g_my_pub`, the wrong one names `g_my_pub`.

_MADE = ("&g_ahead[v]", "&g_my_pub[v - 16]")
_REGAINED = {
    "hidden_by_field": (
        "a distance from another variable, which that one's own field makes an address",
        f"{_SEEN}volatile int slot = (int)p - (int)&g_keep - 40; int d = slot; "
        "return a + *(int*)((char*)&g_keep + d) * 9; } return v;",
    ),
    "hidden_by_own": (
        "a distance from the variable, which its own field makes an address",
        f"{_SEEN}volatile int slot = (int)p - (int)g_my_pub - 40; int d = slot; "
        "return a + *(int*)((char*)g_my_pub + d) * 9; } return v;",
    ),
    "put_away": ("an address that a variable had for a while", f"{_PUT}{_AT_BACK40}"),
    "put_by_address": (
        "one that was put by an address",
        f"{_NEAR}*g_place = (int)p; a += long_one(a); int u = *g_place; {_AT_BACK40}",
    ),
    "put_by_either": (
        "one that was put in one of two locals",
        f"{_NEAR}int one[2]; one[0] = 0; one[1] = 0; int* q = (a & 1) ? &one[0] : &one[1]; *q = (int)p; "
        f"int u = (a & 2) ? one[0] : one[1]; if ((a & 1) == ((a >> 1) & 1)) {_AT_BACK40}",
    ),
    "put_and_masked": (
        "one that a variable had, behind a mask", f"{_PUT}int m = u & (a | -4); a += zero_fn(a); "
        "return a + *(int*)(m - 40) * 9; } return v;",
    ),
    "put_and_asked": (
        "one that a function gives back which was never given it",
        f"{_NEAR}g_keep = (int)p; int u = kept(-40); return a + *(int*)u * 9; }} return v;",
    ),
    "put_and_handed": (
        "one that a variable had, handed on", f"{_PUT}return a + read_ptr((int*)(u - 40)); }} return v;",
    ),
    "out_handed": (
        "one that a function put on the stack, handed on", f"{_OUT}return a + read_ptr((int*)to); }} return v;",
    ),
    "out_shifted": (
        "the same behind two shifts", f"{_OUT}return a + *(int*)((to >> 1) * 2) * 9; }} return v;",
    ),
    "out_stored": ("the same that is stored", f"{_OUT}g_keep = to; return a + zero_fn(a); }} return v;"),
    "in_halves": (
        "one that is given back and handed on in halves",
        f"{_BACK}return a + read_halves((unsigned)u >> 16, u & 0xFFFF) * 9; }} return v;",
    ),
    "in_parts": (
        "the same in three parts",
        f"{_BACK}return a + read_parts((unsigned)u >> 20, ((unsigned)u >> 10) & 1023, u & 1023) * 9; }} return v;",
    ),
    "in_half": (
        "the lower half of one, handed on with a half that is known",
        f"{_BACK}return a + read_halves(0x40, u & 0xFFFF) * 9; }} return v;",
    ),
}  # fmt: skip
_BY_M = ("g_ahead[m]", "g_my_pub[m - 16]")
_FAR = {
    "far_sum": (
        "a sum of two numbers that may both be far below 0",
        "int w = g_my_pub[2]; if ((int)((unsigned)v - 10u) >= 6 && (int)((unsigned)w - 10u) >= -10 && v + w < 32) "
        "return g_ahead[v + w] * 9; return v;", ("g_ahead[v + w]", "g_my_pub[v + w - 16]"),
    ),
    "far_loop": (
        "a loop that starts at a number that is far above 0",
        "int a = long_one(v); if ((int)((unsigned)v + 100u) <= 50) { "
        f"for (int i = 0, k = v; i < 2 && (int)((unsigned)k + 100u) <= 60; ++i, ++k) {{ {_LOOP_M}"
        "if (k > 100) { a += long_one(k); m = 5; } a += g_ahead[m] * 9; } } return a;", _BY_M,
    ),
    "far_index": (
        "an index that is moved by half of all numbers",
        "int a = long_one(v); int s = (int)((unsigned)v - 10u); if (s >= 6) { unsigned k = (unsigned)v + 0x80000000u; "
        "return g_ahead[k] * 9 + a; } return v;", ("g_ahead[k]", "(&g_my_pub[-16])[k]"),
    ),
    "two_ways_back": (
        "a loop with two ways back, each of which only one end stops",
        "int a = long_one(v); char* p = (a & 1) ? (char*)&g_my_pub[0] : (char*)&g_my_pub[1]; volatile int z = 0; "
        "char* limit = (char*)&g_my_pub[1] + z; if (p <= limit) { for (char* cur = p; ; ) { "
        "int b = long_one((int)cur); int m = 20; if (b & 2) { m = 21; a += long_one(a); } "
        "if (b & 4) { a += long_one(b); if (cur == (char*)&g_my_pub[10]) { a += long_one(a); m = 5; } } "
        "a += g_ahead[m] * 9; ++cur; if (b & 1) { if (cur != (char*)&g_my_pub[1] + 1) continue; break; } "
        "else { int d = (int)cur - (int)g_my_pub; if (d != 20) continue; break; } } } return a;", _BY_M,
    ),
}  # fmt: skip
_CLEARED = {
    "mask_clears": (
        "an index in memory that a mask makes 0",
        "int z = zero_fn(v); g_keep &= (z & 1) ? -1 : 0; return g_ahead[g_keep + 15] * 9 + z;",
        ("g_ahead[g_keep + 15]", "g_my_pub[g_keep - 1]"),
    ),
}
_END = ("&g_pub_target", "&z_local[2]")
_WALKS = {
    "walk_index_after": (
        "the index that a walk leaves behind",
        "int i = 0; for (int* p = z_local; p < &g_pub_target; ++p, ++i) { v += *p + long_one(i); } "
        "return v + z_local[i] * 3;",
    ),
}

# --- right functions -----------------------------------------------------------------------------

_BROUGHT = "if (v >= 16 && v < 32) { int* p = &g_my_pub[v - 16]; int a = long_one(v); "
_RIGHT = {
    "right_put_away": f"{_BROUGHT}g_keep = (int)p; int u = g_keep; a += long_one(a); return a + *(int*)u * 9; }} "
                      "return v;",
    "right_put_alone": f"{_BROUGHT}g_keep = (int)p; return a + *p * 9; }} return v;",
    "right_put_beside": f"{_BROUGHT}*g_place = a * 5; int u = *g_place; a += zero_fn(u - 40); return a + *p * 9; }} "
                        "return v;",
    "right_out": f"{_BROUGHT}int to; out_back40(&g_keep, &to); return a + zero_fn(to) + *p * 9; }} return v;",
    "right_far": "if ((int)((unsigned)v - 10u) >= 6 && (int)((unsigned)v - 10u) < 22) return g_my_pub[v - 16] * 9; "
                 "return v;",
    "right_unsigned": "if ((unsigned)v - 16u < 16u) return g_my_pub[v - 16] * 9; return v;",
    "right_wide": "return g_my_pub[v & 15] * 3 + g_flag * 5;",
    "right_by_field": f"{_BROUGHT}return a + g_my_pub[a & 15] * 3 + *p; }} return v;",
}  # fmt: skip
_RIGHT_WALKS = {
    "right_index_after": f"int i = 0; for (int* p = z_local; p < &z_local[2]; ++p, ++i) {{ v += *p + long_one(i); }} "
                         "return v + z_local[i - 1] * 3;",
    "right_index_in": "int i = 0; for (int* p = z_local; p < &z_local[2]; ++p, ++i) { int a = long_one(v + i); "
                      "int k = (a & 1) ? i : 0; v += *p + z_local[k] * 3 + a; } return v;",
    "right_search": "int i; for (i = 0; i < 2; ++i) if (z_local[i] == v) break; int a = long_one(v); "
                    "if (i < 2) return z_local[i] * 3 + a; return a;",
}  # fmt: skip


def _functions(bodies: dict[str, str]) -> str:
    return "".join(f"int {name}(int v) {{ {body} }}\n" for name, body in bodies.items())


_USERS = "int put(int v) {{ {0}[0] = v; return v * 5; }}\nint get(int v) {{ return {0}[0] * 7 + v; }}\n"
_BEHIND = (
    f"{_DECLARED}extern int g_ahead[16];\nint g_my_pub[16];\nunsigned char g_flag = 1;\n{_USERS.format('g_my_pub')}"
)
_WALKER = f"{_DECLARED}extern int g_pub_target;\nstatic int z_local[2];\n{_USERS.format('z_local')}"

# An array that is said to end sooner, with another one behind it: no field alone leads out of it then.
_SPLIT_BODIES = {
    "split_chosen": (
        "an index that a mask chooses, up to the end of an array",
        "int i = 0; for (int* p = table; p < table + 2; ++p, ++i) { int a = long_one(v + i); int k = (a & 1) ? i : 0; "
        "v += table[k + 1] * 3 + a; } return v;",
    ),
    "split_met": (
        "an index that two ways set",
        "int k = 1; if (long_one(v) & 1) { v += long_one(v); k = 2; } return table[k] * 3 + long_one(v);",
    ),
    "split_masked": (
        "an index that a comparison leaves in the array that was",
        "if (v >= 0 && v < 3) return table[v] * 3 + long_one(v); return v;",
    ),
}
_WHOLE = (
    f"int long_one(int v) {LONG % (3, 5)}static int table[3];\n{_USERS.format('table')}"
    + _functions({name: body for name, (_, body) in _SPLIT_BODIES.items()})
    + "int third(int v) { return table[2] * 11 + v; }\n"
)
_SPLIT = changed(_WHOLE, ("int table[3];", "int table[2];\nstatic int z_fake;"), ("table[2] * 11", "z_fake * 11"))


def _split_cases(root: Path) -> tuple[Cases, Cases]:
    sources = started({"unit": _WHOLE}, f"put get long_one third {' '.join(_SPLIT_BODIES)}")
    build_project(root, sources)
    units = MsvcUnitCompiler(read_layout(root))
    found = {f"`{name}` of unit.cpp, regained": verifies(units, "unit", name, _WHOLE) for name in _SPLIT_BODIES}
    faults = {f"{what}, `{name}`": ("unit", name, _SPLIT) for name, (what, _) in _SPLIT_BODIES.items()}
    return joined([cases_of(root, sources, faults, ", regained"), ({}, found)])


def regain_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    wrong = {name: (*one, _MADE) for name, one in _REGAINED.items()} | _FAR
    walks = {name: (*one, _END) for name, one in _WALKS.items()}
    unit = _BEHIND + _functions({name: one[1] for name, one in wrong.items()} | _RIGHT)
    small = f"{_BEHIND}#pragma optimize(\"s\", on)\n" + _functions({name: one[1] for name, one in _CLEARED.items()})
    walker = _WALKER + _functions({name: one[1] for name, one in walks.items()} | _RIGHT_WALKS)
    return joined([
        cases_in(root / "back", {"ahead": _AHEAD, "unit": unit}, "of_ahead", wrong, _RIGHT, ", regained"),
        cases_in(root / "small", {"ahead": _AHEAD, "unit": small}, "of_ahead", _CLEARED, {}, ", regained"),
        cases_in(root / "walks", {"unit": walker, "back": PUBLIC_BEHIND, "long": _HELPERS}, "of_back", walks,
                 _RIGHT_WALKS, ", regained"),
        _split_cases(root / "split"),
    ])  # fmt: skip
