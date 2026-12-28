"""Edits of one overload that pass for the filling in of another, to reject: `f(float)` beside the
target `f(int)`, whatever hides the difference. The object shows nothing of a function that was put
into its callers, and that it is `inline` may only be said by a declaration of it, far away.

The first go through the real MSVC 6.5 and CodeWarrior GC 2.6. What `overloads` picks is also asked of
texts alone, with symbols that these compilers gave, and a long text may take no more steps to read
than its length asks for. The cases are in `overload_cases`, `overload_hidden`, `overload_heads`,
`overload_picks`, `overload_templates`, `overload_special`, `overload_bound`, `overload_loose`, `overload_tied`,
`overload_member` and `overload_array`.
"""
from __future__ import annotations

import sys
from collections.abc import Callable
from itertools import product
from pathlib import Path

from core.cxx.definition_scan import definitions
from core.cxx.head_tokens import _conversion, _head_once, _is_unclear, _read, _read_once, _template_lists
from core.cxx.overload_array import ARRAY, ARRAY_FOR, ASKED_OF_ARRAY, OF_ARRAY
from core.cxx.overload_bound import ASKED_FOR, BOUND, OF_BOUND
from core.cxx.overload_cases import KNOWN, UNITS
from core.cxx.overload_heads import (
    _LISTS, ADDED, ADDED_TWICE, CONVERSIONS, HEADED, HEADS, LISTED, LONG, LOOKED_UP, UNCLEAR,
)  # fmt: skip
from core.cxx.overload_hidden import HIDDEN
from core.cxx.overload_loose import GROWING, LOOSE, OF_LOOSE, SHAPED, shaped
from core.cxx.overload_member import ASKED_OF, MEMBER, MEMBER_FOR, OF_MEMBER
from core.cxx.overload_picks import NAMELESS, PICKS, READ, REPEATED, TAGGED, TYPES
from core.cxx.overload_special import LOOKED_FOR, OF_MANY, OF_SPECIAL, SPECIAL
from core.cxx.overload_templates import AROUND, HIDING, OF_TEMPLATES, TEMPLATED
from core.cxx.overload_tied import OF_ASKED, OF_TIED, TIED, TIED_FOR, asked
from core.cxx.overloads import Target
from core.cxx.symbol_scopes import symbol_names
from core.cxx.symbol_types import symbol_signature
from core.wave.unit_lock import _added_names
from core.cxx.unit_text import bodies, marked
from core.cxx.written_types import Types

Checks = dict[str, bool]
Refusal = Callable[..., "str | None"]  # `inline_plants.unit_refusal`


def _unit_plants(refusal: Refusal, compilers: tuple[str, ...]) -> tuple[Checks, Checks]:
    faults: Checks = {}
    controls: Checks = {}
    for (what, unit), (index, compiler), has_object in product(
        (UNITS | HIDDEN | HEADED | TEMPLATED | SPECIAL | BOUND | LOOSE | TIED | MEMBER | ARRAY).items(),
        enumerate(compilers), (True, False),
    ):
        if not unit.symbols[index]:
            continue

        def why(before: str, after: str) -> str | None:
            found = refusal(
                compiler, after, before, has_object=has_object, lean=KNOWN + unit.lean,
                symbol=unit.symbols[index],
            )  # fmt: skip
            if found and not found.startswith(("the source also defines", "the source changes")):
                raise ValueError(f"{compiler}: {what}: refused for another reason: {found}")
            return found

        told = f"{compiler}: {what}{'' if has_object else ', from the texts'}"
        faults[f"an overload changed: {told}"] = why(unit.text(), unit.text(" + 7")) is None
        if unit.filled:
            controls[f"the target changed beside an overload: {told}"] = (
                why(unit.text(), unit.text("", unit.filled)) is None
            )
    return faults, controls


# --- which one it is --------------------------------------------------------------------------

def _picked(own: str, symbol: str) -> int:
    parts = ((False, TYPES.encode()), (True, own.encode()))
    found = [body for code in marked(parts) for body, *_ in bodies(code)]
    chosen = Target(symbol, parts, is_public=True).among(found)
    return int(chosen.text.rpartition("{")[2].strip(";} ")) if chosen else 0


def _head(text: str) -> str:
    return " ".join(next(_template_lists(text, False), None) or _read(text)[0])


def _tagged(text: str) -> set[str]:
    named = Types([text]).named
    return {name for name in named.scopes if any(one.kind == "class" for one in named.all(name))}


def _said(text: str, head: str) -> str:
    """The types and scopes that a text gives to a head."""
    types = Types([text])
    if head.endswith("{"):
        found = types.scopes(head)
    else:
        written = types.signature("", _read(head)[0], "f", head.startswith("template"), None, head)
        found = *written.parameters, *written.owners
    return str(found)


def _signature_steps(count: int) -> int:
    """How many steps it takes to read what a function takes that has parameters by the hundred."""
    head = "int f({})".format(", ".join(f"int h{at}, int (*c{at})(int i{at}, X<int>* a)" for at in range(count)))
    types, tokens = Types([_LISTS]), _read(head)[0]
    return _counted(lambda: types.signature("", tokens, "f", False, None, head))


def _search_steps(start: str, text: str, head: str, count: int) -> int:
    """How many steps it takes to tell what a head means, beside as many as that of what a template is else."""
    types = Types([" ".join([start, *(shaped(text, at) for at in range(count))])])
    tokens, is_instance = _read(head)[0], head.startswith("template")
    return _counted(lambda: types.signature("", tokens, "f", is_instance, None, head))


def _asked_steps(start: str, text: str, asked: str, head: str, count: int) -> int:
    """The same of a head that asks for as many instances."""
    return _search_steps(start, text, head.format(", ".join(shaped(asked, at) for at in range(count))), count)


def _steps(code: str) -> int:
    """How many steps it takes to read what a text declares. Unlike the time, they are always the same."""
    for cached in (_head_once, _read_once):  # what was read before would cost nothing
        cached.cache_clear()
    return _counted(lambda: Types([code]))


def _counted(run: Callable[[], object]) -> int:
    steps, before = 0, sys.gettrace()

    def count(*_) -> Callable:
        nonlocal steps
        steps += 1
        return count

    sys.settrace(count)
    try:
        run()
    finally:
        sys.settrace(before)
    return steps


def _is_slow(text: str) -> bool:
    """Whether to say the same 8 times as often takes a lot more than 8 times as long to read."""
    few, many = ("\n".join(text.replace("#", str(at)) for at in range(count)) for count in (40, 320))
    return _steps(many) > 10 * _steps(few)


def _is_long_slow(start: str, text: str, between: str, end: str) -> bool:
    """The same of one head."""
    few, many = (
        start + between.join(text.replace("#", str(at)) for at in range(count))
        + "".join(part * (count if at == 1 else 1) for at, part in enumerate(end.split("@")))
        for count in (40, 320)
    )  # fmt: skip
    return _steps(many) > 10 * _steps(few)


def _added(head: str) -> set[str | None]:
    before = ((True, b"int z(int a);\n"),)
    return _added_names(((True, f"int z(int a);\n{head} {{ }}\n".encode()),), before, "?z@@YAHH@Z", False)


def overload_plants(refusal: Refusal, compilers: tuple[str, ...]) -> tuple[Checks, Checks]:
    faults, controls = _unit_plants(refusal, compilers)
    controls |= {
        f"the symbol {symbol} is read whole": symbol_signature(symbol) is not None
        and symbol_names(symbol)[0].path == path
        for symbol, path in READ.items()
    }  # fmt: skip
    controls |= {
        f"the function of {symbol} in `{own}`": _picked(own, symbol) == number
        for own, wanted in (*PICKS, *LOOKED_UP) for symbol, number in wanted.items()
    }  # fmt: skip
    controls |= {f"what `{text}` tags": _tagged(text) == wanted for text, wanted in TAGGED.items()}
    controls |= {f"how `{head}` is read": _head(head) == wanted for head, wanted in HEADS.items()}
    controls |= {f"what `{head}` adds": _added(head) == {name} for head, name in ADDED.items()}
    faults |= {f"`{head}` has one name": _added(head) != names for head, names in ADDED_TWICE.items()}
    controls |= {
        f"what `{head}` gives": " ".join(_conversion(head) or ()) == wanted for head, wanted in CONVERSIONS.items()
    }  # fmt: skip
    for head, wanted in UNCLEAR.items():
        (faults if wanted else controls)[f"`{head}` is read as that of a function"] = not _is_unclear(head, True)
    faults |= {f"a long `{long[0]}{long[1]}` is read slowly": _is_long_slow(*long) for long in LONG}
    faults |= {
        f"a header that says `{text}` many times is read slowly": _is_slow(text) for text in (*REPEATED, *OF_MANY)
    }  # fmt: skip
    faults |= {
        f"something is told of the list in `{head}`": "('Outer', (None,))" not in _said(_LISTS, head)
        for head in LISTED
    }  # fmt: skip
    controls |= {
        f"which functions the symbols mean in `{own}`": wanted == {one: _picked(own, one) for one in wanted}
        for own, wanted in (*OF_TEMPLATES, *OF_SPECIAL, *OF_BOUND, *OF_LOOSE, *OF_TIED, *OF_MEMBER, *OF_ARRAY)
    }  # fmt: skip
    for some, given, is_told in (*OF_ASKED, *ASKED_OF, *ASKED_OF_ARRAY):
        is_other = "'float'" in _said(*asked(some, given))
        (controls if is_told else faults)[f"`{given}` is told to be no `{some}`"] = is_other
    controls |= {
        f"what `{head}` hides, and `{other}` does not": hidden not in _said(AROUND, head)
        and told in _said(AROUND, other) for head, hidden, other, told in HIDING
    }  # fmt: skip
    faults |= {
        f"what `{one[-1]}` means is told slowly beside many of `{one[1]}`":
        _search_steps(*one, 320) > 10 * _search_steps(*one, 40) for one in LOOKED_FOR
    }  # fmt: skip
    faults |= {
        f"what many of `{one[2]}` mean is told slowly beside many of `{one[1]}`":
        _asked_steps(*one, 320) > most * _asked_steps(*one, 40) for most, one in (
            *((8, (*one, "int f({})")) for one in (*ASKED_FOR, *SHAPED)),
            *((8, one) for one in (*TIED_FOR, *MEMBER_FOR, *ARRAY_FOR)),
            *((9, (*one, "int f({})")) for one in GROWING),
        )
    }  # fmt: skip
    faults["what a function takes is read slowly"] = _signature_steps(320) > 10 * _signature_steps(40)
    for head, wanted in NAMELESS.items():
        is_unclear = any(one.is_unclear for one in definitions(f"{head} {{ int n; }} g;"))
        (faults if wanted else controls)[f"`{head}` is that of a function without a name"] = not is_unclear
    return faults, controls


def overload_check_plants(checked: Refusal, folder: Path) -> tuple[Checks, Checks]:
    """The same through the check of a wave, `inline_plants._checked`."""
    unit = UNITS["one that is declared `static inline` first"]
    before = f'#include "lean_context.h"\n{unit.text()}'
    faulty, filled = (before.replace(unit.text(), unit.text(*one)) for one in ((" + 7",), ("", " * 3")))
    return {
        "the check of a unit with an overload changed": checked(folder / "f", faulty, before) is None
    }, {"the check of a unit with an overload": checked(folder / "c", filled, before) is None}
