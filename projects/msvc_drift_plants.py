"""Wrong functions that get an address or an index past a proof where ways meet or the stack moves: a distance
that is none on one way, an address that is in a number twice, a way that is never taken, a comparison behind a
meet, an argument that looks like a saved register, a function that does not tell what it takes off the stack,
and a pointer that is written over in part. Beside them right functions that come as close as they may.

The programs are linked as those of `msvc_alias_plants`. Nothing runs them.
"""
from __future__ import annotations

from pathlib import Path

from projects.msvc_alias_plants import LONG, Cases, cases_of, joined, started, swapped, verifies
from projects.msvc_compile import MsvcUnitCompiler
from projects.msvc_fixture import build_project
from projects.msvc_flow import Flow
from projects.msvc_layout import read_layout
from projects.msvc_names import CDECL, STDCALL, convention, stack_bytes
from projects.msvc_values import START, Value, start_of, unknown

_TWO = "(int x, int y) {{ int v = x + y; {}"
_HELPERS = (
    # What the compiler calls for numbers of 64 bits. The library that has them is not linked.
    'extern "C" void __declspec(naked) __cdecl _alldiv() { __asm ret 16 }\n'
    'extern "C" void __declspec(naked) __cdecl _aulldiv() { __asm ret 16 }\n'
    'extern "C" void __declspec(naked) __cdecl _allshl() { __asm ret }\n'
    f"int long_one(int v) {LONG % (3, 5)}int seen(int* one) {{ return long_one((int)one); }}\n"
    f"int __stdcall std_one(int x) {LONG.replace('v', 'x') % (3, 5)}"
    f"int __stdcall std_two{_TWO.format(LONG[1:] % (3, 5))}int __cdecl c_two{_TWO.format(LONG[1:] % (3, 5))}"
    f'extern "C" int __fastcall fast_two{_TWO.format(LONG[1:] % (3, 5))}'
    "int (__cdecl *g_two)(int, int) = c_two;\n"
    "int __stdcall read_half96(int u) { return *(int*)(((unsigned)u - 96u) >> 1); }\n"
)
_DECLARED = (
    "int long_one(int v);\nint seen(int* one);\nint __stdcall std_one(int x);\n"
    "int __stdcall std_two(int x, int y);\nint __cdecl c_two(int x, int y);\n"
    'extern "C" int __fastcall fast_two(int x, int y);\nextern int (__cdecl *g_two)(int, int);\n'
    "int __stdcall read_half96(int u);\n"
)
_AHEAD = f"{_HELPERS}int g_ahead[16];\nint of_ahead(int v) {{ g_ahead[v & 7] = v; return g_ahead[1]; }}\n"
_USERS = "int put(int v) { g_my_pub[0] = v; return v * 5; }\nint get(int v) { return g_my_pub[0] * 7 + v; }\n"
_FAR = "if (v >= 16) { int* p = &g_ahead[v]; int a = seen(p); "
_MADE = ("&g_ahead[v]", "&g_my_pub[v - 16]")
_MET = ("g_ahead[m + 15]", "g_my_pub[m - 1]")
_FIRST = ("g_ahead[v + 15]", "g_my_pub[v - 1]")
_ROW = "int w = g_my_pub[2]; if (w < 16) return v; volatile int arr[8]; "


def _filled(first: str, second: str) -> str:
    return _ROW + "".join(f"arr[{i}] = {first if i < 4 else second}; " for i in range(8))


def _slot(number: int) -> tuple[str, str]:
    return f"g_ahead[arr[{number}]]", f"g_my_pub[arr[{number}] - 16]"


# {function: (what is wrong, its right body, old text, new text)}: `g_ahead` is said to be ahead of `g_my_pub`.
_WRONG = {
    "met_nothing": (
        "a pointer moved by a distance that is none on one way",
        f"{_FAR}int d; if (a & 1) {{ d = 0; }} else {{ d = v - (int)p; }} int addr = (int)p + d - 40; "
        "if (a & 1) return a + *(int*)addr * 9; return a + addr; } return v;", *_MADE,
    ),
    "met_within": (
        "the same, two meets deep",
        f"{_FAR}int d, e; if (a & 1) {{ d = 0; a += long_one(a); }} else {{ d = v - (int)p; }} "
        "if (a & 2) { e = d; a += long_one(a); } else { e = v - (int)p; } int addr = (int)p + e - 40; "
        "if (a & 4) return a + *(int*)addr * 9; return a + addr; } return v;", *_MADE,
    ),
    "doubled": (
        "an address that is subtracted twice, for a function to halve what is left",
        f"{_FAR}volatile int d = v - (int)p; int d1 = d; d = 0; volatile int ve = d1 + d1; "
        "int q = v * 2 - ve + 16; ve = 0; return a + read_half96(q); } return v;", *_MADE,
    ),
    "dead_way": (
        "an index of 1 that a way leaves out which is never taken",
        "if (v <= 1) { int a = long_one(v); if (v <= 0) { a += long_one(a); } "
        "else { a += long_one(v); if (v == 2) a += long_one(a); else return v; } "
        "return g_ahead[v + 15] * 9 + a; } return v;", *_FIRST,
    ),
    "dead_number": (
        "the same by a number on the stack",
        "if (v <= 1) { int a = long_one(v); volatile int k = 1; if (v <= 0) { a += long_one(a); } "
        "else { a += long_one(v); if (k == 2) a += long_one(a); else return v; } "
        "return g_ahead[v + 15] * 9 + a; } return v;", *_FIRST,
    ),
    "dead_count": (
        "the same by how often a loop went round",
        "if (v <= 1) { int a = long_one(v); if (v <= 0) { a += long_one(a); } "
        "else { volatile int j = 0; int i = 0; do { j += 3; a += long_one(a); } while (++i != 4); "
        "if (j < 10) a += long_one(a); else return v; } return g_ahead[v + 15] * 9 + a; } return v;", *_FIRST,
    ),
    "met_le_ne": (
        "an index of 1 at most that ways meet in, and that is not 1 behind them",
        "if (v <= 1) { int a = long_one(v); int m = (a & 1) ? v : 1; a += long_one(a); "
        "if (m != 1) return g_ahead[m + 15] * 9 + a; } return v;", *_MET,
    ),
    "met_ne_le": (
        "the same, asked the other way round",
        "if (v != 1) { int a = long_one(v); int m = (a & 1) ? v : 2; a += long_one(a); "
        "if (m <= 1) return g_ahead[m + 15] * 9 + a; } return v;", *_MET,
    ),
    "met_scaled": (
        "the same, asked of what is made of it",
        "if (v <= 1) { int a = long_one(v); int m = (a & 1) ? v : 1; a += long_one(a); "
        "if (m * 4 + 8 != 12) return g_ahead[m + 15] * 9 + a; } return v;", *_MET,
    ),
    "met_before": (
        "one that ways meet in, where what it is on one of them is compared behind that",
        "if (v <= 1) { int a = long_one(v); int m = (a & 1) ? v : 1; a += long_one(a); "
        "if (v != 1) return g_ahead[m + 15] * 9 + a; } return v;", *_MET,
    ),
    "caller_kept": (
        "an index from the stack behind a function that was given what its caller was",
        f"{_filled('w', '0')}int a = std_one(v); return a + g_ahead[arr[4]] * 9 + arr[0] + arr[7];", *_slot(4),
    ),
    "call_in_call": (
        "the same behind a call for an argument of another one",
        f"{_filled('w', '0')}int a = std_two(c_two(w, 1), std_one(w + 1)); "
        "return a + g_ahead[arr[4]] * 9 + arr[0] + arr[7];", *_slot(4),
    ),
    "call_unknown": (
        "the same behind functions without a name",
        f"{_filled('0', 'w')}int a = g_two(w, 1); int b = g_two(a, 2); "
        "return b + g_ahead[arr[2]] * 9 + arr[0] + arr[7];", *_slot(2),
    ),
    "call_divides": (
        "the same behind a division of 64 bits",
        f"{_filled('w', '0')}__int64 q = ((__int64)w << 20) / ((__int64)w + 3); "
        "return (int)q + g_ahead[arr[7]] * 9 + arr[0] + arr[4];", *_slot(7),
    ),
    "call_fast": (
        "the same behind a `__fastcall` function whose name counts what it is given in registers",
        f"{_filled('0', 'w')}int a = fast_two(v, w); return a + g_ahead[arr[2]] * 9 + arr[0] + arr[7];", *_slot(2),
    ),
    "part_written": (
        "a pointer on the stack of which one byte is written again",
        f"{_FAR}union {{ int* q; unsigned char b[4]; }} u; u.q = p - 10; volatile unsigned char low = u.b[0]; "
        "u.b[0] = low; return a + *u.q * 9; } return v;", *_MADE,
    ),
    "part_across": (
        "two of which the halves next to each other are",
        f"{_FAR}union {{ int* q[2]; unsigned char b[8]; }} u; u.q[0] = p - 10; u.q[1] = p - 11; "
        "volatile int mid = *(int*)&u.b[2]; *(int*)&u.b[2] = mid; return a + *u.q[0] * 9 + *u.q[1]; } return v;",
        *_MADE,
    ),
    "part_read": (
        "one that is read byte by byte",
        f"{_FAR}union Both {{ int* q; volatile unsigned char b[4]; }}; Both u, w; u.q = p - 10; w.b[0] = u.b[0]; "
        "w.b[1] = u.b[1]; w.b[2] = u.b[2]; w.b[3] = u.b[3]; return a + *w.q * 9; } return v;", *_MADE,
    ),
    "by_division": (
        "one that is divided by 1 in 64 bits",
        f"{_FAR}unsigned __int64 q = (unsigned __int64)(unsigned)p / (unsigned)(a | 1); "
        "return a + *(int*)((int)q - 40) * 9; } return v;", *_MADE,
    ),
}  # fmt: skip
_KNOWN = "int w = g_my_pub[2]; if (w < 16 || w > 31) return v; "
# {function: its body}: each has a reference that is not within its variable, and stays in it.
_RIGHT = {
    "right_call": f"{_KNOWN}volatile int arr[2]; arr[0] = 0; arr[1] = w; int a = std_one(v); "
    "return a + g_my_pub[arr[1] - 16] * 3 + arr[0];",
    "right_in_call": f"{_KNOWN}volatile int arr[2]; arr[0] = 0; arr[1] = w; "
    "int a = std_two(c_two(w, 1), std_one(w + 1)); return a + g_my_pub[arr[1] - 16] * 3 + arr[0];",
    "right_divides": f"{_KNOWN}volatile int arr[5]; arr[0] = 0; arr[1] = 0; arr[2] = 0; arr[3] = 0; arr[4] = w; "
    "__int64 q = ((__int64)w << 20) / ((__int64)w + 3); return (int)q + g_my_pub[arr[4] - 16] * 3 + arr[0];",
    "right_unknown": "int a = g_two(v, 1); if (a >= 1 && a <= 16) return g_my_pub[a - 1] * 3 + v; return a;",
    "right_met": "if (v >= 1) { int a = long_one(v); int m = (a & 1) ? v : 2; a += long_one(a); "
    "if (m <= 16) return g_my_pub[m - 1] * 9 + a; } return v;",
    "right_dead": "if (v >= 1) { int a = long_one(v); volatile int k = 1; if (k == 2) a += long_one(a); "
    "if (v <= 16) return g_my_pub[v - 1] * 9 + a; } return v;",
    "right_kept": "if (v >= 16 && v < 32) { int* p = &g_my_pub[v - 16]; int a = seen(p); volatile int d = (int)p; "
    "a += c_two(v, 1); return a + *(int*)d * 9; } return v;",
}  # fmt: skip


def _functions(bodies: dict[str, str]) -> str:
    return "".join(f"int {name}(int v) {{ {body} }}\n" for name, body in bodies.items())


_BACK = f"{_DECLARED}extern int g_ahead[16];\nint g_my_pub[16];\n{_USERS}" + _functions(
    {name: one[1] for name, one in _WRONG.items()} | _RIGHT
)


def _program_cases(root: Path) -> tuple[Cases, Cases]:
    names = f"long_one of_ahead put get {' '.join(_WRONG)} {' '.join(_RIGHT)}"
    sources = started({"ahead": _AHEAD, "unit": _BACK}, names)
    build_project(root, sources)
    wrong = {
        f"{what}, `{name}`": ("unit", name, swapped(_BACK, name, old, new))
        for name, (what, _, old, new) in _WRONG.items()
    }
    units = MsvcUnitCompiler(read_layout(root))
    found = {f"`{name}` of unit.cpp, drifted": verifies(units, "unit", name, _BACK) for name in _RIGHT}
    return joined([cases_of(root, sources, wrong, ", drifted"), ({}, found)])


def _of_start(name: str, factor: int) -> Value:
    return Value(0, (((START, 0, name), factor),))


_V, _ONE = unknown(("in", 0, "ecx")), Value(0, (), "one")
# {what is asked: (what makes the sum, what that has to be)}
_SUMS = {
    "an address and itself": (lambda: _ONE.plus(_ONE), _of_start("one", 2)),
    "one of twice an address taken away": (lambda: _of_start("one", 2).minus(_ONE), _ONE),
    "an address that was an unknown": (lambda: _V.plus(_of_start("one", 1)), _V.plus(_ONE)),
    "an address less itself": (lambda: _V.plus(_ONE).minus(_ONE), _V),
    "an address less another one": (lambda: _ONE.minus(start_of("two")).plus(start_of("two")), _ONE),
    "three times an address": (lambda: _ONE.times(3).minus(_ONE.times(2)), _ONE),
}  # fmt: skip
# {what stands ahead of a `je`: (its code, what the jump tells of `edi`, or of twice that, where it is taken)}
_FLAGS = {
    "a shift by no bits": ("85ff 8bc2 c1e000", (0, 0)), "one by 32": ("85ff 8bc2 c1e020", (0, 0)),
    "one by a register that is 0": ("b900000000 8bc7 d3e0", None), "one by a register": ("8bc7 d3e0", None),
    "one to the right by a register": ("85ff 8bc2 d3f8", None), "one by a bit": ("8bc7 c1e001", (0, 0)),
}  # fmt: skip
# {name of a function: (how it takes its arguments, how many bytes of them it may take off the stack)}
_NAMES = {
    "?f@@YAXPAY?13H@Z": (None, ()), "?f@@YAXPAY03H@Z": (CDECL, (4,)), "??__E?x@Bar@@2HA@@YAXXZ": (CDECL, (0,)),
    "??__Efoo@@YAXXZ": (CDECL, (0,)), "??__Ffoo@@YAXXZ": (CDECL, (0,)), "?f@@YGXHN@Z": (STDCALL, (12,)),
    "__alldiv": (STDCALL, (16,)), "__allmul": (STDCALL, (16,)), "__aulldiv": (STDCALL, (16,)),
    "__allrem": (STDCALL, (16,)), "__aullrem": (STDCALL, (16,)), "__alldvrm": (STDCALL, (16,)),
    "__aulldvrm": (STDCALL, (16,)), "_f@12": (STDCALL, (12,)),
}  # fmt: skip


def _told_by(code: str) -> tuple[int | None, int | None] | None:
    """What is known of `edi` where the jump is taken. None if that is nothing."""
    flow = Flow(bytes.fromhex(f"{code} 7401 90 c3"), [])
    ranges = flow.edges[len(bytes.fromhex(code)) + 3][0].ranges
    if any(symbol != ("in", 0, "edi") for key in ranges for symbol, _ in key):
        raise ValueError(f"{code} tells of another register")
    return next((known[:2] for known in ranges.values()), None)


def _rule_cases() -> tuple[Cases, Cases]:
    """What a sum, a shift and a name tell, where no compiler here writes each of them."""
    found = {f"the sum of {what}": make() == then for what, (make, then) in _SUMS.items()}
    found |= {f"the flags behind {what}": _told_by(code) == then for what, (code, then) in _FLAGS.items()}
    return {}, found | {
        f"what {name} takes off the stack": (convention(name), stack_bytes(name)) == how for name, how in _NAMES.items()
    }


def drift_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    return joined([_program_cases(root), _rule_cases()])
