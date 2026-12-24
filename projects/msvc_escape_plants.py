"""Wrong functions that get an address or an index past a proof: a pointer that was subtracted and made
again, an index that two comparisons leave no right number for, a stack that a helper has moved, and an end
that is asked for ahead of a loop which starts either way. Beside them right functions that come as close as
they may, one of them in an unnamed namespace below a folder with a space.

The programs are linked as those of `msvc_alias_plants`. Nothing runs them.
"""
from __future__ import annotations

from pathlib import Path

from projects.msvc_alias_plants import LONG, PUBLIC_BEHIND, Cases, Sources, cases_of, joined, started, swapped, verifies
from projects.msvc_compile import MsvcUnitCompiler
from projects.msvc_fixture import build_project
from projects.msvc_jumps import Test, told
from projects.msvc_layout import read_layout
from projects.msvc_names import CDECL, FASTCALL, STDCALL, THISCALL, convention
from projects.msvc_values import Range, unknown

_MANY = "int __cdecl many(int x, int a, int b, int c, int d, int e, int f, int g, int h)"
_HELPERS = (
    'extern "C" void __cdecl _chkstk() {}\nextern "C" void __cdecl _alloca_probe() {}\n'
    'extern "C" void __cdecl _alloca_probe_16() {}\n'
    f"int long_one(int v) {LONG % (3, 5)}int seen(int* one) {{ return long_one((int)one); }}\n"
    f"{_MANY} {LONG.replace('v', 'x') % (3, 5)}"
    "struct Log { int n; void say(int k, ...); };\n"
    f"void Log::say(int k, ...) {{ int v = k; {LONG[1:].replace('return n;', 'this->n = n;') % (3, 5)}"
)
_DECLARED = (
    'extern "C" void* __cdecl _alloca(unsigned);\n#pragma intrinsic(_alloca)\n'
    'extern "C" void __cdecl _alloca_probe_16();\n'
    f"{_MANY};\nint long_one(int v);\nint seen(int* one);\nstruct Log {{ int n; void say(int k, ...); }};\n"
)
_AHEAD = f"{_HELPERS}int g_ahead[16];\nint of_ahead(int v) {{ g_ahead[v & 7] = v; return g_ahead[1]; }}\n"
_FAR = "if (v >= 16) { int* p = &g_ahead[v]; int a = seen(p); "
_MADE = ("&g_ahead[v]", "&g_my_pub[v - 16]")
_FIRST = ("g_ahead[v + 15]", "g_my_pub[v - 1]")
_ZEROS = "".join(f"arr[{number}] = 0; " for number in range(8))
_PUSHED = (
    f"int w = g_my_pub[2]; if (w < 16) return v; volatile int arr[8]; char big[4096]; %s big[0] = 1; {_ZEROS}"
    "return many(g_ahead[arr[0]] * 9, w, w, w, w, w, w, w, w) + big[v & 7] + arr[0] + arr[7];"
)
_SLOT = ("g_ahead[arr[0]]", "g_my_pub[arr[0] - 16]")
# {function: (what is wrong, its right body, old text, new text)}: `g_ahead` is said to be ahead of `g_my_pub`.
_INDEXES = {
    "sub_read": (
        "a pointer that is read once it was subtracted twice",
        f"{_FAR}volatile int d = v - (int)p; return a + *(int*)(v - d - 40) * 9; }} return v;", *_MADE,
    ),
    "sub_handed": (
        "the same that is handed on",
        f"{_FAR}volatile int d = v - (int)p; return a + seen((int*)(v - d - 40)); }} return v;", *_MADE,
    ),
    "sub_given_back": (
        "the same that is given back",
        f"{_FAR}volatile int d = v - (int)p; if (a) return v - d - 40; }} return v;", *_MADE,
    ),
    "sub_stored": (
        "the same that is stored",
        f"{_FAR}volatile int d = v - (int)p; g_my_pub[3] = v - d - 40; return a; }} return v;", *_MADE,
    ),
    "sub_met": (
        "the same where two ways meet",
        f"{_FAR}volatile int d; if (a & 1) d = v - (int)p; else d = v - (int)p + 4; "
        "return a + *(int*)(v - d - 40) * 9; } return v;", *_MADE,
    ),
    "sub_distance": (
        "a number that a pointer was subtracted from, for a function to make it again",
        f"{_FAR}return a + long_one(v - (int)p); }} return v;", *_MADE,
    ),
    "le1_ne1": (
        "an index of 1 at most that is not 1",
        "if (v <= 1) { int a = long_one(v); if (v != 1) return g_ahead[v + 15] * 9 + a; } return v;", *_FIRST,
    ),
    "ne1_le1": (
        "the same, asked the other way round",
        "if (v != 1) { int a = long_one(v); if (v <= 1) return g_ahead[v + 15] * 9 + a; } return v;", *_FIRST,
    ),
    "le2_ne1_ne2": (
        "one of 2 at most that is neither 1 nor 2",
        "if (v <= 2) { int a = long_one(v); if (v != 1) { a += long_one(a); if (v != 2) "
        "return g_ahead[v + 15] * 9 + a; } } return v;", *_FIRST,
    ),
    "le1_above1": (
        "one of 1 at most that is more without its sign",
        "if (v <= 1) { int a = long_one(v); if ((unsigned)v > 1) return g_ahead[v + 15] * 9 + a; } return v;", *_FIRST,
    ),
    "above1_le1": (
        "the same, asked the other way round",
        "if ((unsigned)v > 1) { int a = long_one(v); if (v <= 1) return g_ahead[v + 15] * 9 + a; } return v;", *_FIRST,
    ),
    "room_fixed": (
        "an element that a call's arguments seem to be written over, behind room for 4 bytes",
        _PUSHED % "char* room = (char*)_alloca(4); room[0] = 2;", *_SLOT,
    ),
    "room_unknown": (
        "the same behind room for nobody knows how many",
        _PUSHED % "char* room = (char*)_alloca(v); room[0] = 2;", *_SLOT,
    ),
    "room_aligned": (
        "the same behind room that is aligned",
        _PUSHED % "__asm { mov eax, 4 } __asm { call _alloca_probe_16 }", *_SLOT,
    ),
}  # fmt: skip
# {function: its body}: each has a reference that is not within its variable, and stays in it.
_RIGHT = {
    "ge0_ne0": "if (v >= 0) { int a = long_one(v); if (v != 0) return g_tab[v - 1] * 9 + a; } return v;",
    "big_frame": "char big[5000]; int n = v; big[v & 7] = 1; int a = seen((int*)big); "
    "int b = long_one(a), c = long_one(b), d = long_one(c), e = long_one(d); if (n >= 1 && n <= 16) "
    "return g_tab[n - 1] * 3 + a * b + c * d + e + v + big[a & 7]; return a + b * c + d * e;",
    "variadic_member": "volatile int n = v; Log log; log.say(1, v, 2); log.say(2, v, 3); int k = n; "
    "if (k >= 1 && k <= 16) return g_tab[k - 1] * 3 + log.n; return k;",
}
_USERS = "int put(int v) {{ {0} = v; return v * 5; }}\nint get(int v) {{ return {0} * 7 + v; }}\n"


def _functions(bodies: dict[str, str]) -> str:
    return "".join(f"int {name}(int v) {{ {body} }}\n" for name, body in bodies.items())


_BACK = (
    f"{_DECLARED}extern int g_ahead[16];\nint g_my_pub[16];\n{_USERS.format('g_my_pub[0]')}"
    + _functions({name: one[1] for name, one in _INDEXES.items()})
)
_WALKS = (
    f"{_DECLARED}extern int g_pub_target;\nstatic int z_local[2];\n{_USERS.format('z_local[0]')}"
    + _functions({
        "both_ahead": "int* p = z_local + v; if (p == &g_pub_target) v += long_one(v); "
        "for (; p < &g_pub_target; ++p) v += *p * 3; return v;",
        "sub_behind": "int* p; for (p = z_local; p < &g_pub_target; ++p) v += *p * 3; "
        "volatile int d = v - (int)p; return *(int*)(v - d + 4) * 5;",
    })
)  # fmt: skip
_PROGRAMS: dict[str, tuple[Sources, dict[str, tuple[str, str, str]]]] = {
    "backs": (
        started({"ahead": _AHEAD, "unit": _BACK}, f"long_one of_ahead put get {' '.join(_INDEXES)}"),
        {
            f"{what}, `{name}`": ("unit", name, swapped(_BACK, name, old, new))
            for name, (what, _, old, new) in _INDEXES.items()
        },
    ),
    "walks": (
        started({"unit": _WALKS, "back": PUBLIC_BEHIND, "long": _HELPERS},
                "put get both_ahead sub_behind of_back long_one"),
        {
            f"{what}, `{name}`": ("unit", name, swapped(_WALKS, name, "&g_pub_target", "&z_local[2]"))
            for name, what in (
                ("both_ahead", "an end that is asked for ahead of a loop, where both answers lead into it"),
                ("sub_behind", "a pointer from behind a walk that is read once it was subtracted twice"),
            )
        },
    ),
}  # fmt: skip

# The path is in the name of what stands in an unnamed namespace, as the unit uses its `__FILE__`.
_HIDDEN = """int seen(int* one);
int g_tab[16];
static int row[4];
int put(int v) { row[v & 3] = v; g_tab[v & 15] = v; return v * 5; }
int get(int v) { return row[v & 1] * 7 + g_tab[v & 1]; }
const char* where_path() { return __FILE__; }
namespace {
int kept_cursor(int v)
{
    int n = v, a = v * 3, b = v * 5, c = v * 7, d = v * 9;
    for (int* p = row; p < row + 4; ++p) {
        for (int i = a; i < b; ++i) { a += seen(&n) * c; b ^= c + a * d; c -= b * i; d += c ^ v; v += d * a + n; }
        v += *p * a;
    }
    return v + a * b + c - d;
}
}
int use(int v) { return kept_cursor(v) + (int)where_path(); }
"""


def _hidden_case(root: Path) -> bool:
    build_project(root, started({"near by": _HIDDEN, "long": _HELPERS}, "put get use long_one"), "/Ob0")
    units, unit, source = MsvcUnitCompiler(read_layout(root)), "src/near by.cpp", _HIDDEN.encode()
    (name,) = (one for one in units.linked_functions(unit, source) if "kept_cursor" in one)
    return " " in name and units.verify(unit, name, source).verified


def _right_cases(root: Path) -> tuple[Cases, Cases]:
    text = f"{_DECLARED}int g_tab[16];\n{_USERS.format('g_tab[0]')}{_functions(_RIGHT)}"
    build_project(root / "right", started({"near": text, "long": _HELPERS}, f"put get {' '.join(_RIGHT)} long_one"))
    units = MsvcUnitCompiler(read_layout(root / "right"))
    found = {f"`{name}` of near.cpp, escaped": verifies(units, "near", name, text) for name in _RIGHT}
    return {}, {**found, "a name with the spaces of its path": _hidden_case(root / "My Game")}


_V = unknown(("in", 0, "ecx"))
_KEY = _V.terms
# (what is known of an unknown, how many times it is compared, with what, the jump that is taken, what is known then,
# or None where it never is)
_TOLD = (
    ((None, 1), 1, 1, "jne", (None, 0)), ((0, None), 1, 0, "jne", (1, None)), ((None, 1), 4, 4, "jne", (None, 0)),
    ((None, -1), -4, 4, "jne", (None, -2)), ((None, 1), 4, 6, "jne", (None, 1)), ((1, 1), 1, 1, "jne", None),
    ((None, 1), 1, 1, "ja", (None, -1)), ((0, None), 1, 1, "ja", (2, None)), ((None, 1), 1, 2, "jae", (None, -1)),
    ((None, 1), 1, -5, "ja", (-4, -1)), ((None, -1), 1, -5, "jbe", (None, -5)), ((None, 1), 1, 0, "js", (None, -1)),
    ((None, 1), 1, 1, "js", (None, 1)), ((-3, None), 1, 0, "jns", (0, None)),
)  # fmt: skip
# {name of a function: how it takes its arguments}
_NAMES = {
    "?f@Foo@@CAXPAH@Z": CDECL, "?f@Foo@@KAXPAH@Z": CDECL, "?f@Foo@@SAXPAH@Z": CDECL, "?f@Foo@@QAAXPBDZZ": CDECL,
    "?f@Foo@@IBAXHZZ": CDECL, "?f@Foo@@UAAXHZZ": CDECL, "?f@Foo@@QAGXH@Z": STDCALL, "?f@Foo@@QAEXH@Z": THISCALL,
    "?f@Foo@@W3AIXP8Bar@@AEXXZ@Z": FASTCALL, "?g@@YAXP6GXH@Z@Z": CDECL, "?g@@YGXP6AXH@Z@Z": STDCALL,
    "?g@@YGXP8Foo@@AEXH@Z@Z": STDCALL, "??$g@P6AXXZ@@YGXP6AXXZ@Z": STDCALL, "?g@?$T@P8Foo@@AAXXZ@@SIXXZ": FASTCALL,
    "?in@?1??out@@YAXXZ@QAEXXZ": THISCALL, "?f@?%C:\\My Game\\a@@YA.cpp@@YIHH@Z": None, "_f": CDECL, "_f@8": STDCALL,
    "?f@?%C:\\My Game\\a.cpp@@YIHH@Z": FASTCALL, "__imp__f@8": STDCALL, "@f@8": FASTCALL, "?x@@3HA": None,
}  # fmt: skip


def _rule_cases() -> tuple[Cases, Cases]:
    """What a jump tells and what a name says, where no compiler here writes each of them."""
    found = {}
    for was, times, number, jump, then in _TOLD:
        known = told({_KEY: Range(*was)}, Test(_V.times(times), number), jump)
        found[f"{jump} at {times} * v with {number}, for v in {was}"] = (known and known[_KEY][:2]) == then
    late = told(told({}, Test(_V, 1), "jne"), Test(_V, 1), "jle")[_KEY]
    found["what is told of a number ahead of the range"] = late.most == 0
    return {}, found | {f"the convention of {name}": convention(name) == how for name, how in _NAMES.items()}


def _program_cases(root: Path) -> tuple[Cases, Cases]:
    found = [_right_cases(root)]
    for name, (sources, wrong) in _PROGRAMS.items():
        build_project(root / name, sources)
        found.append(cases_of(root / name, sources, wrong, f", in program {name}"))
    return joined(found)


def escape_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    return joined([_program_cases(root), _rule_cases()])
