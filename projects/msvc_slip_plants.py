"""Wrong functions that a proof lets slip if it takes what it does not know for harmless: an index with no
known most, a pointer that is handed on, a row that is known to be ahead of its table, an end that is asked
for where both answers go on, and a local that is changed by its address. Beside them right functions that
come as close as they may.

The programs are linked as those of `msvc_alias_plants`. Nothing runs them.
"""
from __future__ import annotations

from pathlib import Path

from projects.msvc_alias_plants import (
    LONG,
    PUBLIC_BEHIND,
    Cases,
    Sources,
    cases_of,
    changed,
    joined,
    started,
    swapped,
    verifies,
)
from projects.msvc_compile import MsvcUnitCompiler
from projects.msvc_fixture import build_project
from projects.msvc_layout import read_layout

_LONG_ONE = f"int long_one(int v) {LONG % (3, 5)}int seen(int* one) {{ return long_one((int)one); }}\n"
_CHECK = f'extern "C" int __cdecl c_check(int a, int b) {LONG % (3, 5)}'.replace("v", "a")
_WALK = "for (int* p = z_local; p < &g_pub_target; ++p) "
# {function: (what is wrong, its right body)}: the end of `z_local` is said to be the variable behind it.
_ENDS = {
    "idx_unknown_in_walk": (
        "a walk that reads an unknown index further on", f"int w = long_one(v); {_WALK}v += p[w] * 3; return v;",
    ),
    "idx_ge10_in_walk": (
        "the same with an index that is known to be far behind",
        f"int w = long_one(v); if (w >= 10) {{ {_WALK}v += p[w] * 3; }} return v;",
    ),
    "idx_le0_in_walk": (
        "the same with an index that may be far ahead",
        f"int w = long_one(v); if (w <= 0) {{ {_WALK}v += p[w] * 3; }} return v;",
    ),
    "start_neg_in_walk": (
        "a walk that is known to start ahead of its array",
        "if (v <= -10) { for (int* p = z_local + v; p < &g_pub_target; ++p) v += *p * 3; } return v;",
    ),
    "write_next": (
        "a walk that writes the next element",
        f"{_WALK}{{ if (*p == v) p[1] = v; }} return z_local[0];",
    ),
    "eq_next_forge": (
        "a walk that reads the next element if this one says so", f"{_WALK}{{ if (*p == v) v += p[1] * 3; }} return v;",
    ),
    "ne_next": ("the same if it says otherwise", f"{_WALK}{{ if (*p != v) v += p[1] * 3; }} return v;"),
    "call_asks_cdecl": (
        "the same if a function says so", f"{_WALK}{{ if (c_check(v, *p)) v += p[1] * 3; }} return v;",
    ),
    "give_next": ("a walk that hands on the next element's address", f"{_WALK}v += seen(p + 1); return v;"),
    "give_far": ("the same of one far behind", f"{_WALK}v += *p + seen(p + 5); return v;"),
    "both_into_loop": (
        "an end that is asked for ahead of a loop that starts either way",
        "int* p = z_local; do { if (p == &g_pub_target) v += long_one(v); v += *p * 3; ++p; } "
        "while (p < &g_pub_target); return v;",
    ),
    "past_into_loop": (
        "the same where only one of the ways is past the end",
        "int* p = z_local; do { if (p >= &g_pub_target) v += long_one(v); v += *p * 3; ++p; } "
        "while (p < &g_pub_target); return v;",
    ),
}  # fmt: skip
_SOME = "int w = g_my_pub[2]; if (w < 16) return v; "
# {function: (what is wrong, its right body, old text, new text)}: `g_ahead` is said to be ahead of `g_my_pub`.
_INDEXES = {
    "lea_shift2": (
        "a pointer that is read with its own index taken off",
        "if (v >= 8) { int* p = &g_ahead[v * 2]; int a = seen(p); return a + p[-v] * 9; } return v;",
        "&g_ahead[v * 2]", "&g_my_pub[v * 2 - 16]",
    ),
    "lea_callee2": (
        "a pointer that is handed on from ahead of the array",
        "if (v >= 16) { int* p = &g_ahead[v]; int a = seen(p); return a + seen(p - 10); } return v;",
        "&g_ahead[v]", "&g_my_pub[v - 16]",
    ),
    "lea_return": (
        "one that is given back from there",
        "if (v >= 16) { int* p = &g_ahead[v]; if (seen(p)) return (int)(p - 10); } return v;",
        "&g_ahead[v]", "&g_my_pub[v - 16]",
    ),
    "lea_stored": (
        "one that is stored from there",
        "if (v >= 16) { int* p = &g_ahead[v]; int a = seen(p); g_my_pub[3] = (int)(p - 10); return a; } return v;",
        "&g_ahead[v]", "&g_my_pub[v - 16]",
    ),
    "col_neg_row": (
        "a row that is known to be ahead of the table",
        "int y = g_my_pub[2]; if (y <= -1 && v >= 1) return g_ahead[y * 4 + v + 15] * 9; return v;",
        "g_ahead[y * 4 + v + 15]", "g_my_pub[y * 4 + v - 1]",
    ),
    "col_not_one": (
        "a column from one that is known to be none",
        "int y = g_my_pub[2]; if (v <= 0) return g_ahead[y * 4 + v + 15] * 9; return v;",
        "g_ahead[y * 4 + v + 15]", "g_my_pub[y * 4 + v - 1]",
    ),
    "stack_alias": (
        "an index that is changed by one of two addresses",
        f"{_SOME}int i = w, d = 0; int* q = (v & 1) ? &i : &d; *q = 0; return g_ahead[i] * 9 + d;",
        "g_ahead[i]", "g_my_pub[i - 16]",
    ),
    "stack_element": (
        "one that is changed as an element of its array",
        f"{_SOME}int a[2]; a[0] = w; a[1] = w; a[v & 1] = 0; return g_ahead[a[0]] * 9 + a[1];",
        "g_ahead[a[0]]", "g_my_pub[a[0] - 16]",
    ),
    "pair_call": (
        "one that a function changes, which is given the field beside it",
        f"{_SOME}Pair one; one.a = v; one.b = w; int n = seen(&one.a); return g_ahead[one.b] * 9 + n;",
        "g_ahead[one.b]", "g_my_pub[one.b - 16]",
    ),
    "pair_met": (
        "one that a function changes, which is given one of two addresses",
        f"{_SOME}int i = w, d = v; int n = seen((v & 1) ? &i : &d); return g_ahead[i] * 9 + d + n;",
        "g_ahead[i]", "g_my_pub[i - 16]",
    ),
    "slot_reused": (
        "one that a function writes where another variable was",
        f"{_SOME}{{ volatile int i = w; v += i; }} {{ int j; int n = seen(&j); return g_ahead[j] * 9 + n + v; }}",
        "g_ahead[j]", "g_my_pub[j - 16]",
    ),
    "float_slot": (
        "one that is changed as a number of another kind",
        f"{_SOME}union {{ int i; float f; }} one; one.i = w; if (v & 1) one.f = (float)v; "
        "return g_ahead[one.i] * 9 + v;",
        "g_ahead[one.i]", "g_my_pub[one.i - 16]",
    ),
    "xchg_slot": (
        "one that is exchanged for a number",
        f"{_SOME}int i = w; __asm {{ mov ecx, v }} __asm {{ xchg ecx, i }} return g_ahead[i] * 9;",
        "g_ahead[i]", "g_my_pub[i - 16]",
    ),
}  # fmt: skip
_USERS = "int put(int v) {{ {0} = v; return v * 5; }}\nint get(int v) {{ return {0} * 7 + v; }}\n"


def _functions(bodies: dict[str, str]) -> str:
    return "".join(f"int {name}(int v) {{ {body} }}\n" for name, body in bodies.items())


_WALKS = (
    "extern int g_pub_target;\nint long_one(int v);\nint seen(int* one);\n"
    'extern "C" int __cdecl c_check(int a, int b);\n'
    f"static int z_local[2];\n{_USERS.format('z_local[0]')}" + _functions({name: one[1] for name, one in _ENDS.items()})
)
_BACK = (
    "struct Pair { int a, b; };\nextern int g_ahead[16];\nint seen(int* one);\nint g_my_pub[16];\n"
    f"{_USERS.format('g_my_pub[0]')}" + _functions({name: one[1] for name, one in _INDEXES.items()})
)
_AHEAD = f"{_LONG_ONE}int g_ahead[16];\nint of_ahead(int v) {{ g_ahead[v & 7] = v; return g_ahead[1]; }}\n"
_WHOLE = f"""static int table[3];
{_USERS.format("table[0]")}int pair_scan(int v) {{ for (int* p = table; p < table + 2; ++p) \
{{ if (*p == v) v += p[1] * 3; }} return v; }}
int read_third(int v) {{ return table[2] * 11 + v; }}
"""
_SPLIT = changed(_WHOLE, ("int table[3];", "int table[2];\nstatic int z_fake;"), ("table[2] * 11", "z_fake * 11"))
_PROGRAMS: dict[str, tuple[Sources, dict[str, tuple[str, str, str]]]] = {
    "walks": (
        started({"unit": _WALKS, "back": PUBLIC_BEHIND, "long": _LONG_ONE + _CHECK},
                f"put get {' '.join(_ENDS)} of_back long_one"),
        {
            f"{what}, `{name}`": ("unit", name, swapped(_WALKS, name, "&g_pub_target", "&z_local[2]"))
            for name, (what, _) in _ENDS.items()
        },
    ),
    "backs": (
        started({"ahead": _AHEAD, "unit": _BACK}, f"long_one of_ahead put get {' '.join(_INDEXES)}"),
        {
            f"{what}, `{name}`": ("unit", name, swapped(_BACK, name, old, new))
            for name, (what, _, old, new) in _INDEXES.items()
        },
    ),
    "split": (
        started({"unit": _WHOLE}, "put get pair_scan read_third"),
        {"an array that is cut in two by a walk over its first part, `pair_scan`": ("unit", "pair_scan", _SPLIT)},
    ),
}  # fmt: skip

_TABLES = f"""struct Pair {{ int a, b; }};
int long_one(int v);
int seen(int* one);
static int row[4];
int g_tab[16];
int put(int v) {{ row[v & 3] = v; g_tab[v & 15] = v; return v * 5; }}
int get(int v) {{ return row[v & 1] * 7 + g_tab[v & 1]; }}
"""
# {function: its body}: each has a reference that is not within its variable, and stays in it.
_RIGHT = {
    "known_index": "int w = long_one(v) & 1; for (int* p = row; p < row + 3; ++p) v += p[w] * 3; return v;",
    "start_in_part": "if (v <= 2) { for (int* p = row + v; p < row + 4; ++p) v += *p * 3; } return v;",
    "handed_on": "for (int* p = row; p < row + 4; ++p) v += seen(p) * 3; return v;",
    "given_back": "int* p; for (p = row; p < row + 4; ++p) if (*p == v) break; return (int)p;",
    "read_and_handed": "int* p = &g_tab[v - 1]; int a = seen(p); return a + p[0] * 3;",
    "own_index_off": "if (v >= 4 && v < 12) { int* p = &g_tab[v - 4]; int a = seen(p); return a + p[4 - v] * 3; } "
    "return v;",
    "kept_cursor": "int n = v, a = v * 3, b = v * 5, c = v * 7, d = v * 9; for (int* p = row; p < row + 4; ++p) { "
    "for (int i = a; i < b; ++i) { a += seen(&n) * c; b ^= c + a * d; c -= b * i; d += c ^ v; v += d * a + n; } "
    "v += *p * a; } return v + a * b + c - d;",
    "own_local": "int n = v; int a = seen(&n); if (n >= 1 && n <= 16) return g_tab[n - 1] * 3 + a; return n;",
}


def _right_cases(root: Path) -> tuple[Cases, Cases]:
    text = _TABLES + _functions(_RIGHT)
    others = {"back": PUBLIC_BEHIND, "long": _LONG_ONE}
    build_project(root, started({"near": text, **others}, f"put get {' '.join(_RIGHT)} of_back long_one"))
    units = MsvcUnitCompiler(read_layout(root))
    return {}, {f"`{name}` of near.cpp, handed on": verifies(units, "near", name, text) for name in _RIGHT}


def slip_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    found = [_right_cases(root / "right")]
    for name, (sources, wrong) in _PROGRAMS.items():
        build_project(root / name, sources)
        found.append(cases_of(root / name, sources, wrong, f", in program {name}"))
    return joined(found)
