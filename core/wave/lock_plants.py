"""Changes to a whole unit beside its one function that its object does not show, or not where one
would look: the literals of a helper that the compiler puts in, how long a variable is, an `enum`.
And what a compiler left out of the unit's object until the new function referred to it.

Each goes through the real MSVC 6.5 and CodeWarrior GC 2.6, with the unit's object from before and
from the texts alone.
"""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from core.cxx.definition_scan import OWN, definitions
from core.cxx.unit_lines import _answers, _read
from core.worker.policy import STRICT, SourcePolicy, policy_refusal

Checks = dict[str, bool]
Refusal = Callable[..., "str | None"]  # `inline_plants.unit_refusal`
_HOLE = "int f(int a) { return 0; }\n"
# What stands beside each unit, sealed.
HEADERS = {
    "pack1.h": "#pragma pack(push, 1)\n",
    "pop.h": "#pragma pack(pop)\n",
    "cfg.h": "#ifndef LEN\n#define LEN 100\n#endif\nstatic char g_cfg[LEN];\n"
    "static int of_cfg(int x) { return q(x) + 2; }\n"
    "#define NAMED_(a, b) a##b\n#define NAMED(a, b) NAMED_(a, b)\n"
    "#define STAMP typedef int NAMED(stamp_, __LINE__)\n",
}
_LOCKED = '#include "lean_context.h"\n' + r"""
#pragma pack(push, 4)
struct Pair { char c; int n; };
#pragma pack(pop)
struct Lone { char tag; int id; };
enum { K = 1 };
#include "cfg.h"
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
static int scale(int x, int y = 5) { return q(x) * y; }
int second(int a) { g_buf[a] = (char)a; g_pair.n = a; return q(g_tab[a] + g_buf[1]); }
""" + f'{_HOLE}int third(int a) {{ return q("more"[a]); }}\nint g_last;\n'  # fmt: skip
# The same with a declaration and a function behind the hole that have the numbers of their lines.
_NUMBERED = f"{_LOCKED}STAMP;\nint numbered(int a) {{ return q(a + __LINE__); }}\n"

_JOINED_BEHIND = _NUMBERED.replace("q(a + __LINE__)", "q(a + \\\n__LINE__) \\\n + __LINE__")
_SKIPPED = _JOINED_BEHIND.replace(_HOLE, f"{_HOLE}#if 0\nit's\nint a;\n#else\nint g_else;\n#endif\n")
_RENUMBERED = _NUMBERED.replace("a + __LINE__", "a + 1 + __LINE__")
_ON_JOINED_LINES = "\nint \\\nx = \\\nq(a) + \\\n1;\nreturn \\\nx;\n"  # MSVC does not count them
_OF_CHAR = (
    "static int of_cfg(char x) { return q(x) * 9; }\n"
    "int f(int a) { return of_cfg((char)a) + of_cfg((char)q(a)); }\n"
)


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
    "a packing behind a form feed in the function": _filled("\n\f#pragma pack(1)\nreturn q(a) * 3;"),
    "a packing behind a vertical tab in the function": _filled("\n\v#pragma pack(1)\nreturn q(a) * 3;"),
    "a header that packs in the function": _filled('\n#include "pack1.h"\nreturn q(a) * 3;'),
    "headers that pack around a class": _edited(
        "struct Pair { char c; int n; };",
        '#include "pack1.h"\nstruct Pair { char c; int n; };\n#include "pop.h"',
    ),
    "headers that pack around a class that only it uses": _edited(
        "struct Lone { char tag; int id; };",
        '#include "pack1.h"\nstruct Lone { char tag; int id; };\n#include "pop.h"',
        "return q(a) * sizeof(Lone);",
    ),
    "a macro that changes a header": _edited(
        '#include "cfg.h"', '#define LEN 4\n#include "cfg.h"'
    ),
    "a header that is no longer there": _edited('#include "cfg.h"\n', ""),
    "another number behind a longer function": _filled("\n\nreturn q(a);", _RENUMBERED),
    "another number behind joined lines": _filled(_ON_JOINED_LINES, _RENUMBERED),
    "another number between other blank lines": _filled("\n\nreturn q(a);", f"\n{_RENUMBERED}\n// end\n"),
    "a `static` variable with the name of a header's": _LOCKED.replace(
        _HOLE, "namespace deep { static char g_cfg[4]; }\n"
        "int f(int a) { deep::g_cfg[a] = 1; return deep::g_cfg[q(a)]; }\n"
    ),
    "a header's `static` that a macro makes shorter, and that it uses": _edited(
        '#include "cfg.h"', '#define LEN 4\n#include "cfg.h"', "g_cfg[a] = 1; return g_cfg[q(a)];"
    ),
    "an overload of a header's `static` function": _LOCKED.replace(_HOLE, _OF_CHAR),
}  # fmt: skip
CONTROLS = {
    "a function that uses a `static` function and variable for the first time": _filled(
        "buf[a] = q(a); return helper(a) + buf[1];"
    ),
    "a function that is the first to use a header's `static` variable": _filled(
        "g_cfg[a] = 1; return g_cfg[q(a)];"
    ),
    "a function that is the first to use a header's `static` function": _filled(
        "return of_cfg(a) * of_cfg(q(a));"
    ),
    "a function that is the first to use a `static` one with a default parameter": _filled(
        "return scale(a) * scale(q(a));"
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
    "a function that is longer than before": _filled(
        f"\nint b = q(a);\n{'b += q(b);' * 2}\n\n\n\n\nreturn b;\n", _NUMBERED
    ),
    "a function that is shorter than before": _filled("return q(a) * 3;", _NUMBERED),
    "lines that no compiler reads behind a longer function": _filled(
        "\nreturn q(a) * 3;\n", _NUMBERED.replace(_HOLE, f"{_HOLE}#ifdef NEVER\nint a;\nint b;\n#endif\n")
    ),
    "joined lines, and some that no compiler reads, behind a longer function": _filled(
        "\n\nreturn q(a);\n", _SKIPPED
    ),
    "a function on joined lines": _filled(_ON_JOINED_LINES, _NUMBERED),
    "joined lines behind a longer function": _filled("\n\nreturn q(a);\n", _JOINED_BEHIND),
    "a longer function in a unit that had carriage returns": _filled("\nreturn q(a);", _JOINED_BEHIND),
    "a longer function, and as many blank lines fewer behind a number": _filled(
        "\n\nreturn q(a);", _NUMBERED
    ),
    "a longer function, and as many blank lines fewer behind them all": _filled(
        "\n\nreturn q(a);", _NUMBERED + "int g_end;\n"
    ),
    "a longer function, and another comment behind a number": _filled(
        "\n\n\nreturn q(a);", _NUMBERED.replace("STAMP;\n", "STAMP; /* one\nmore */\n// line\n")
    ),
    "a longer function, and blank lines before and in what is behind it": _filled(
        "\nreturn q(a);",
        _NUMBERED.replace("STAMP;", "\n\nSTAMP;").replace("{ return q(a + _", "{\n\nreturn q(a + _"),
    ),
}
# The unit as it was, where that is not `_LOCKED`.
_BEFORE = {
    "another number behind a longer function": _NUMBERED,
    "a function that is longer than before": _NUMBERED,
    "another number behind joined lines": _NUMBERED,
    "another number between other blank lines": _NUMBERED,
    "a function on joined lines": _NUMBERED,
    "joined lines, and some that no compiler reads, behind a longer function": _SKIPPED,
    "joined lines behind a longer function": _JOINED_BEHIND,
    "a longer function in a unit that had carriage returns": _JOINED_BEHIND.replace("\n", "\r\n"),
    "a longer function, and as many blank lines fewer behind a number": _NUMBERED.replace(
        "STAMP;\n", "STAMP;\n\n\n"
    ),
    "a longer function, and as many blank lines fewer behind them all": f"{_NUMBERED}\n\nint g_end;\n",
    "a longer function, and another comment behind a number": _NUMBERED,
    "a longer function, and blank lines before and in what is behind it": _NUMBERED,
    "a function that is shorter than before": _filled("\n\n\n\n\n\n\n\n    return 0;\n", _NUMBERED),
    "lines that no compiler reads behind a longer function": _NUMBERED.replace(
        _HOLE, f"{_HOLE}#ifdef NEVER\nint a;\n#endif\n"
    ),
}
_BESIDE = "int g_beside;\n"


def _spoofed(body: str, before: str, stamp: int) -> tuple[str, str]:
    """A unit whose function gives the compiler's answers of `unit_lines` itself, that another number
    was then written for a `STAMP` to go with, and that unit `before`. `%d` in the body becomes the
    index of the line ahead of the `STAMP`, as `unit_lines` counts."""
    unit = _filled(f"\n{body}\nreturn \\\nq(a) * 3;\n", before)
    ahead = "" if "%d" not in unit else unit[: unit.index(_BESIDE)].replace("%d", "0")
    unit = unit.replace("%d", str(len(_read(ahead.encode()).keys)))
    return unit.replace("STAMP;", f"typedef int stamp_{stamp};") if stamp else unit, before


_AHEAD = _LOCKED.replace(_HOLE, f"{_BESIDE}STAMP;\n{_HOLE}")
_BEHIND = f"{_LOCKED}{_BESIDE}STAMP;\nint g_end;\n"
# (unit, what it was): each is taken if the numbers are read from what the source makes of a probe.
SPOOFS = {
    "another `__LINE__` from its function on": _spoofed(
        "#undef __LINE__\n#define __LINE__ 999", _BEHIND, 0
    ),
    "a macro with the name of a probe": _spoofed(
        "#define dp_line_%d_ dp_line_%d_ 999", _BEHIND, 1000
    ),
    "a string that looks like a probe's answer": _spoofed(
        'a += "dp_line_%d_ 999"[a];', _AHEAD, 1000
    ),
}  # fmt: skip
# As a source may write it so that `unit_lines` is told another number, or another file.
_PLACE_MACROS = (
    "#define __LINE__ 9", "#undef __LINE__", '#define __FILE__ "a"', "#undef __FILE__",
    "\f#\vundef\t__LINE__", "%:undef __LINE__", "??=define __LINE__ 9", "/**/#/**/undef/**/__LINE__",
    "#undef __LI\\\nNE__", "#und??/\nef __LINE__", "#define __LINE__(x) 9", "// a\r#undef __LINE__",
)  # fmt: skip
_ASKED = _read(b"int a;\nint b;\n#if 0\nint c;\n#else\nint d;\n#endif\n")
_WANTED = tuple(at for at, key in enumerate(_ASKED.keys) if key == b"int")
# What a compiler wrote of the probes ahead of `a` to `d`, each with its number.
_ANSWERS = {
    "that is there twice": "{0} 1 {1} 2 {1} 9 {3} 6", "out of order": "{1} 2 {0} 1 {3} 6",
    "that is missing": "{0} 1 {3} 6", "only in a string": '{0} 1 "{1} 2" {3} 6',
    "only in a character": "{0} 1 '{1} 2' {3} 6", "of another probe": "{0} 1 dp_line_0_1_ 2 {3} 6",
    "without its number": "{0} 1 {1} __LINE__ {3} 6",
}  # fmt: skip


def _told(written: str) -> dict[int, int] | None:
    probes = (f"dp_line_ab_{at}_" for at in _WANTED)
    return _answers(written.format(*probes).encode(), b"ab", _ASKED, _WANTED)


def _probe_plants() -> tuple[Checks, Checks]:
    """What a source may do to the questions of `unit_lines`, without a compiler."""
    faults = {
        f"a source with {text!r}": policy_refusal(f"int a;\n{text}\n".encode()) is None
        for text in _PLACE_MACROS
    }
    faults |= {f"an answer {what}": _told(text) is not None for what, text in _ANSWERS.items()}
    right = {_WANTED[0]: 1, _WANTED[1]: 2, _WANTED[3]: 6}
    return faults, {
        "answers without the branch that is skipped": _told("{0} 1 {1}\r\n2 '\"' {3} 6") == right,
        "the same beside a string": _told('{0} 1 "{1} 9" {1} 2 {3} 6') == right,
        "a source that uses `__LINE__` and `__FILE__`": policy_refusal(
            b"#define HERE __FILE__, __LINE__\n#define __LINE__X\nint a = __LINE__;\n"
        ) is None,
    }  # fmt: skip


# With helpers allowed that no other file can see, as long as none is left in the object.
_LOCAL = SourcePolicy(allow_tu_local_inline=True)


def _numbered_between(helper: str, function: str) -> str:
    ahead = "typedef short Count;\n"
    return _LOCKED.replace(ahead, f"{helper}{ahead}STAMP;\n").replace(_HOLE, function)


_USES = "int f(int a) { return helper(%s) + helper(%s); }\n"
LOCAL_FAULTS = {
    "a new overload of a `static` function that nothing used": _LOCKED.replace(
        _HOLE, "static int helper(char x) { return q(x) * 9; }\n" + _USES % ("(char)a", "(char)q(a)")
    ),
    "a new overload in a namespace, and one that nothing used": _LOCKED.replace(
        _HOLE, "namespace { int helper(char x) { return q(x) * 9; } }\n" + _USES % ("(char)a", "q(a)")
    ),
    "a new overload of a header's `static` function that nothing used": _LOCKED.replace(_HOLE, _OF_CHAR),
    "a new template's variable with values in braces": _LOCKED.replace(
        _HOLE, "template<class T> struct X { static int v[2]; };\n"
        "template<class T> int X<T>::v[2] = { 5, 6 };\nint f(int a) { return X<int>::v[q(a)]; }\n"
    ),
}
LOCAL_FAULTS |= {
    f"a new `{text}`": _LOCKED.replace(_HOLE, f"{text}\nint f(int a) {{ return v[q(a)]; }}\n")
    for text in ("static int v[] = {1, 2};", "static const int v[2] = {1, 2};")
}
_ENUM = 'extern "C" inline enum E { Z = 5 }'
_WITH_ENUM = _LOCKED.replace(_HOLE, f"namespace {{ {_ENUM}; }}\n{_HOLE}")
_ON_ENUM = "a new helper behind an `enum` that was there"
LOCAL_FAULTS[_ON_ENUM] = _WITH_ENUM.replace(f"{_ENUM};", f"{_ENUM} h(int x) {{ return (E)(x ^ Z); }};").replace(
    _HOLE, "int f(int a) { return h(a) + q(a); }\n"
)  # fmt: skip
_HELPER = "inline int my_helper(int x) { return x * 5; }"
_USES_HELPER = "int f(int a) {\nreturn my_helper(a) + q(a);\n}\n"
# Variables of which a linker takes any copy, in the forms that these compilers take or refuse.
VARIABLES = (
    "static inline int g_var = 1;", "static inline int g_two[2] = { 1, 2 };",
    "inline int g_one = 1, g_two = { 2 };", "inline int g_size(sizeof(struct { int a; }));",
    "inline int g_sum = (1 > 0) + f<1>(2), g_two = { 2 };",
    "__declspec(selectany) struct S { int a; } g_s = { 1 };",
    "template<class T> int X<T>::v = 5;", "template<class T> int (X<T>::v)[2] = { 1, 2 };",
)  # fmt: skip
LOCAL_CONTROLS = dict(list(CONTROLS.items())[:3]) | {  # the first uses of each `static`
    "a `static inline` helper that is put in": _LOCKED.replace(_HOLE, f"static {_HELPER}\n{_USES_HELPER}"),
    "an `inline` helper in a namespace that is put in": _LOCKED.replace(
        _HOLE, f"namespace {{ {_HELPER} }}\n{_USES_HELPER}"
    ),
    "a `static inline` helper with a default parameter": _LOCKED.replace(
        _HOLE, "static inline int h(int x, int y = 5) { return x * y; }\n"
        "int f(int a) { return h(a) + q(a); }\n"
    ),
    "a `static inline` operator": _LOCKED.replace(
        _HOLE, "static inline bool operator==(const Pair& a, const Pair& b) { return a.n == b.n; }\n"
        "int f(int a) { return (g_pair == g_pair) + q(a); }\n"
    ),
    "a helper far ahead of the function, and a number between": _numbered_between(
        f"static {_HELPER}\n", _USES_HELPER
    ),
}


def lock_check_plants(checked: Refusal, folder: Path, unit: str) -> tuple[Checks, Checks]:
    """The same through the check of a wave, `inline_plants._checked`, whose game holds only zeros.
    `unit` is a whole unit with the hole, to which this adds what its compiler leaves out."""
    before = unit.replace(
        _HOLE,
        "static int helper(int x) { return q(x) + 1; }\nstatic int buf[16];\n"
        f"static char DebugText[100];\n{_HOLE}int numbered(int a) {{ return q(a + __LINE__); }}\n",
    )
    faults: Checks = {}
    controls: Checks = {}
    for number, (what, body) in enumerate({
        "function": "return helper(a) * helper(a + 1);", "variable": "\nbuf[a] = q(a);\nreturn buf[1];\n",
        "variable, on joined lines": "\nbuf[a] = \\\nq(a);\nreturn buf[1];\n",
    }.items()):  # fmt: skip
        now = _filled(body, before)
        what = f"the check of a function that is the first to use a `static` {what}"
        controls[what] = checked(folder / f"c{number}", now, before) is None
        now = now.replace("DebugText[100]", "DebugText[1]")
        faults[f"{what}, beside a change"] = checked(folder / f"f{number}", now, before) is None
    return faults, controls


def _is_taken(compiler: str, what: str, why: str | None) -> bool:
    is_known = why and why.startswith(("the source also defines", "the source changes"))
    if "another `__LINE__`" in what and not is_known:  # stopped ahead of the comparison
        is_known = why and why.startswith("another meaning of `__LINE__`")
    if why and not is_known:
        raise ValueError(f"{compiler}: {what}: refused for another reason: {why}")
    return why is None


def lock_plants(refusal: Refusal, compilers: tuple[str, ...]) -> tuple[Checks, Checks]:
    faults: Checks = {
        f"a scan that does not see a variable in `{text}`": not any(
            one.is_variable or one.is_unclear for one in definitions(OWN + text)
        )
        for text in VARIABLES
    }
    more, controls = _probe_plants()
    faults |= more
    for compiler in compilers:
        for has_object in (True, False):
            told = "" if has_object else ", from the texts"
            for units, checks in ((FAULTS, faults), (CONTROLS, controls)):
                for what, unit in units.items():
                    before = _BEFORE.get(what, _LOCKED)
                    why = refusal(compiler, unit, before, has_object=has_object)
                    checks[f"{compiler}: a unit with {what}{told}"] = _is_taken(compiler, what, why)
            for what, (unit, before) in SPOOFS.items():
                why = refusal(compiler, unit, before, has_object=has_object)
                is_taken = _is_taken(compiler, what, why) and policy_refusal(unit.encode()) is None
                faults[f"{compiler}: a unit with {what}{told}"] = is_taken
        for units, checks in ((LOCAL_FAULTS, faults), (LOCAL_CONTROLS, controls)):
            for what, unit in units.items():
                before = _numbered_between("", _HOLE) if "number" in what else _LOCKED
                before = _WITH_ENUM if what == _ON_ENUM else before
                why = refusal(compiler, unit, before, policy=_LOCAL)
                told = f"{compiler}: a unit with {what}, where local ones are allowed"
                checks[told] = _is_taken(compiler, what, why)
    return faults, controls
