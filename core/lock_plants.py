"""Changes to a whole unit beside its one function that its object does not show, or not where one
would look: the literals of a helper that the compiler puts in, how long a variable is, an `enum`.
And what a compiler left out of the unit's object until the new function referred to it.

Each goes through the real MSVC 6.5 and CodeWarrior GC 2.6, with the unit's object from before and
from the texts alone.
"""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

Checks = dict[str, bool]
Refusal = Callable[..., "str | None"]  # `inline_plants.unit_refusal`
_HOLE = "int f(int a) { return 0; }\n"
_LOCKED = '#include "lean_context.h"\n' + r"""
#pragma pack(push, 4)
struct Pair { char c; int n; };
#pragma pack(pop)
enum { K = 1 };
typedef short Count;
char g_buf[100];
int g_tab[4] = {1};
Pair g_pair;
static char DebugText[100];
static int buf[16];
static int moved[4] = {1, 2, 3, 4};
static int zeros[4] = {0, 0, 0, 0};
static const int factors[2] = {3, 5};
namespace deep { static int kept[8]; }
static inline int lone(int x) { return x ^ 'A'; }
static inline int text(int x) { return "a"[x]; }
static inline int brace(int x) { return x == '{' ? 1 : 2; }
static inline int table(int x) { static const int t[2] = {1, 2}; return t[x & 1]; }
static inline int scaled(int x) { return x * K; }
static inline int apply(int (*one)(int), int (*two)(int), int x) { return (*one)(x) + two(1); }
static int helper(int x) { return x + 1; }
int second(int a) { g_buf[a] = (char)a; g_pair.n = a; return q(g_tab[a] + g_buf[1]); }
""" + f'{_HOLE}int third(int a) {{ return q("more"[a]); }}\nint g_last;\n'  # fmt: skip


def _filled(body: str, unit: str = _LOCKED) -> str:
    return unit.replace(_HOLE, f"int f(int a) {{ {body} }}\n")


def _edited(old: str, new: str, body: str = "return q(a) * 3;") -> str:
    if _LOCKED.count(old) != 1:
        raise ValueError(f"not in the unit once: {old}")
    return _filled(body).replace(old, new)


FAULTS = {
    "another character in a helper": _edited("x ^ 'A'", "x ^ 'abcd'", "return lone(a) * 3;"),
    "another string in a helper": _edited('"a"[x]', '"bb"[x]', "return text(a) * 3;"),
    "another brace in a helper": _edited("'{'", "'}'", "return brace(a) * 3;"),
    "another value in a helper's table": _edited("t[2] = {1, 2}", "t[2] = {1, 7}", "return table(a);"),
    "another callee in a helper": _edited("(*one)(x)", "(*two)(x)", "return apply(q, second, a);"),
    "a shorter variable without a value": _edited("g_buf[100]", "g_buf[4]"),
    "a longer variable without a value": _edited("g_buf[100]", "g_buf[104]"),
    "a shorter variable with zeros at its end": _edited("g_tab[4]", "g_tab[2]"),
    "a string with one more zero": _edited('"more"', r'"more\0"'),
    "another value of an `enum`": _edited("K = 1", "K = 2", "return scaled(a) * 3;"),
    "another member of a class": _edited("char c; int n;", "char c, d; int n;"),
    "another packing of a class": _edited("push, 4", "push, 1"),
    "another type behind a name": _edited("typedef short", "typedef int"),
    "a shorter `static` that it uses": _edited(
        "DebugText[100]", "DebugText[1]", "DebugText[a] = 1; return DebugText[q(a)];"
    ),
    "a `static` function that it uses and changes": _edited(
        "return x + 1", "return x + 2", "return helper(a) * helper(q(a));"
    ),
    "a `static` variable that is new": _LOCKED.replace(
        _HOLE, "static int fresh[4];\nint f(int a) { fresh[a] = 1; return fresh[q(a)]; }\n"
    ),
    "a `static` function that is new": _LOCKED.replace(
        _HOLE, "static int fresh(int x) { return x + 1; }\nint f(int a) { return fresh(fresh(a)); }\n"
    ),
    "a new declaration": _LOCKED.replace(_HOLE, f"enum {{ L = 5 }};\n{_filled('return L;', _HOLE)}"),
    "a packing that begins in the function": _filled("\n#pragma pack(1)\nreturn q(a) * 3;"),
}
CONTROLS = {
    "a function that uses a `static` function and variable for the first time": _filled(
        "buf[a] = q(a); return helper(a) + buf[1];"
    ),
    "one that uses every `static` for the first time": _filled(
        "DebugText[a] = 1; moved[a] = q(a); zeros[a] = 2; deep::kept[a] = 3;"
        " return DebugText[q(1)] + moved[q(2)] + zeros[q(3)] + factors[a] + deep::kept[q(4)];"
    ),
    "one that uses every helper": _filled(
        "return lone(a) + text(a) + brace(a) + table(a) + scaled(a) + apply(q, second, a);"
    ),
    "a function with literals, an `enum` and a table of its own": _filled(
        r"""enum { L = 7 }; static int t[3] = {1, 2, L}; t[a] = '}'; return "{\0\0"[a] + t[q(a)];"""
    ),
    "other blanks, comments and warnings": _filled("return q(a);").replace(
        "int g_tab[4] = {1};", "// a table\nint   g_tab[ 4 ] =\n\t{ 1 };\n#pragma warning(disable : 4244)"
    ),
}


def lock_check_plants(checked: Refusal, folder: Path, unit: str) -> tuple[Checks, Checks]:
    """The same through the check of a wave, `inline_plants._checked`, whose game holds only zeros.
    `unit` is a whole unit with the hole, to which this adds what its compiler leaves out."""
    before = unit.replace(
        _HOLE,
        "static int helper(int x) { return q(x) + 1; }\nstatic int buf[16];\n"
        f"static char DebugText[100];\n{_HOLE}",
    )
    faults: Checks = {}
    controls: Checks = {}
    for number, (what, body) in enumerate({
        "function": "return helper(a) * helper(a + 1);", "variable": "buf[a] = q(a); return buf[1];",
    }.items()):  # fmt: skip
        now = _filled(body, before)
        what = f"the check of a function that is the first to use a `static` {what}"
        controls[what] = checked(folder / f"c{number}", now, before) is None
        now = now.replace("DebugText[100]", "DebugText[1]")
        faults[f"{what}, beside a change"] = checked(folder / f"f{number}", now, before) is None
    return faults, controls


def lock_plants(refusal: Refusal, compilers: tuple[str, ...]) -> tuple[Checks, Checks]:
    faults: Checks = {}
    controls: Checks = {}
    for compiler in compilers:
        for has_object in (True, False):
            told = "" if has_object else ", from the texts"
            for units, checks in ((FAULTS, faults), (CONTROLS, controls)):
                for what, unit in units.items():
                    why = refusal(compiler, unit, _LOCKED, has_object=has_object)
                    if why and not why.startswith(("the source also defines", "the source changes")):
                        raise ValueError(f"{compiler}: {what}: refused for another reason: {why}")
                    checks[f"{compiler}: a unit with {what}{told}"] = why is None
    return faults, controls
