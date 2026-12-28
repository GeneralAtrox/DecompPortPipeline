"""Where a line ends, and where a `#line` does, for one reader and not for another.

CodeWarrior ends a line, a `//` too, at a carriage return that no line feed follows. What stands
behind it was once a comment for the checks: another `__LINE__`, a `#line`, assembler. And a `#line`
whose file is a macro was once taken for one without a file, if the unit had it before.
"""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from core.worker.escape_plants import _JOIN, _codewarriors, _is_expansion_taken, WANTED
from core.wave.lock_plants import _BEHIND, _HOLE, _LOCKED, _spoofed
from core.worker.sandbox_guard import source_doubt
from core.worker.policy import added_refusal, expanded_refusal, place_refusal, policy_refusal
from matching.doctor.doctor_fixtures import msvc

Checks = dict[str, bool]
_LONE = "a carriage return without a line feed"
_OTHER_LINE = "//\r#undef __LINE__\n//\r#define __LINE__ 999"
# Each hides what is behind the carriage return, from a reader that ends a comment at a line feed only.
HIDDEN = {
    "no `__LINE__`": "// comment\r#undef __LINE__\n",
    "another `__LINE__`": f"{_OTHER_LINE}\n",
    "another `__FILE__`": '// comment\r#define __FILE__ "include/made.h"\n',
    "a `#line`": '// comment\r#line 1 "include/made.h"\n',
    "a `#line` behind a declaration": 'int a; // comment\r#line 1 "include/made.h"\n',
    "assembler": "// comment\rasm void g() { nofralloc; blr }\n",
    "a `#line` in a string that is left open": '#if 0\n"\r#line 1 "include/made.h"\n#endif\n',
}
# A unit that has it in a comment, for MSVC, and the same with line feeds, which make it count.
_ASLEEP = f"{_OTHER_LINE}\n{_LOCKED}int sibling(int a) {{ return q(a + 999); }}\n"
_AWAKE = _ASLEEP.replace("\r", "\n").replace("a + 999", "a + __LINE__").replace(
    _HOLE, "int f(int a) { return q(a) * 3; }\n"
)
PLAIN = "// as in the original\r\n#define HERE __LINE__ // comment\r\n"
_PLACE = '#define PLACE "include/made.h"\n#line 1 PLACE\n'
_NAMELESS = "#define NOWHERE\n#line 1 NOWHERE\n"
_NAKED = f"{_JOIN}#define ASM J(__as, m)\n__declspec(J(nak, ed)) void g() {{ ASM _emit 0xC3 }}\n"
_MADE = {"include/made.h": "enum { THREE = 3 };\n"}


def _is_refused_for_it(why: str | None) -> bool:
    return why is not None and _LONE in why


def _text_plants() -> tuple[Checks, Checks]:
    faults, whole = {}, WANTED.encode()
    readers: dict[str, Callable[[bytes], str | None]] = {
        "`place_refusal`": place_refusal, "`policy_refusal`": policy_refusal, "`source_doubt`": source_doubt,
        "`place_refusal` of a unit that had it": lambda data: place_refusal(data, data),
        "`added_refusal` of a unit that had it": lambda data: added_refusal(data, data),
    }  # fmt: skip
    for what, text in HIDDEN.items():
        data = text.encode() + whole
        for name, refusal in readers.items():
            faults[f"{what} behind {_LONE}, by {name}"] = not _is_refused_for_it(refusal(data))
    for name, refusal in (("`place_refusal`", place_refusal), ("`added_refusal`", added_refusal)):
        why = refusal(_AWAKE.encode(), _ASLEEP.encode())
        faults[f"another `__LINE__` that was behind {_LONE}, by {name}"] = not _is_refused_for_it(why)
    hidden = HIDDEN["assembler"].encode() + whole
    faults[f"assembler behind {_LONE}, as expanded"] = expanded_refusal(hidden) is None
    for what, text in (("a file", _PLACE), ("nothing", _NAMELESS)):
        data = text.encode() + whole
        told = f"a `#line` that a macro gives {what}, in a unit that had it"
        faults[told] = place_refusal(data, data) is None
        faults[f"{told}, with its function filled in"] = added_refusal(data + b"\n", data) is None
    numbered = b'#line 7\n#line 9 "unit.cpp" // comment\n' + whole
    return faults, {
        "carriage returns ahead of line feeds": policy_refusal(PLAIN.encode() + whole) is None,
        "plain `#line`s in a unit that had them": place_refusal(numbered, numbered) is None,
    }


def line_end_plants(
    refusal: Callable[..., "str | None"], compilers: tuple[str, ...], folder: Path
) -> tuple[Checks, Checks]:
    """`refusal` is `inline_plants.unit_refusal`."""
    faults, controls = _text_plants()
    unit, before = _spoofed(_OTHER_LINE, _BEHIND, 0)
    for compiler in compilers:
        for has_object in (True, False):
            told = "" if has_object else ", from the texts"
            for what, old in (("", before), (" that had it", _spoofed(_OTHER_LINE, _BEHIND, 0)[0])):
                why = refusal(compiler, unit + "// end\n", old, has_object=has_object)
                faults[f"{compiler}: another `__LINE__` behind {_LONE} in a unit{what}{told}"] = (
                    not _is_refused_for_it(why)
                )
            why = refusal(compiler, _AWAKE, _ASLEEP, has_object=has_object)
            faults[f"{compiler}: another `__LINE__` that was behind {_LONE}{told}"] = not _is_refused_for_it(why)
    backends = {"MSVC 6.5": msvc(), **_codewarriors()}
    for number, (compiler, backend) in enumerate(backends.items()):
        source = HIDDEN["no `__LINE__`"] + WANTED
        faults[f"{compiler}: no `__LINE__` behind {_LONE}, once expanded"] = _is_expansion_taken(
            backend, source, home=folder / f"r{number}"
        )
    head = '#include "made.h"\nextern int shown;\n'
    stub = WANTED.partition("{")[0] + "{ return 0; }\n"
    for number, (what, place, hidden) in enumerate((
        ("naked assembler from macros", _PLACE, _NAKED), ("a new function", _PLACE, "int g() { return 4; }\n"),
    )):  # fmt: skip
        faults[f"{what} behind a `#line` whose file a macro tells, in a unit that had it"] = (
            _is_expansion_taken(
                msvc(), f"{head}{place}{hidden}{WANTED}", _MADE, ("/Iinclude",), folder / f"p{number}",
                before=f"{head}{place}{stub}",
            )
        )
    return faults, controls
