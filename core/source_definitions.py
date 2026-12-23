"""Which functions and variables a source defines itself, told from its text as its own compiler
expands it, and whether an object holds one of them beside the function that was asked for.

A linker takes any copy of an inline function, a template or a `selectany` variable, so an object may
have some from the headers. One that the source brings along is an invention, whatever it is called:
the game has its own. So each has to pass twice: no definition in the source's text has its full
name, and one in the text of a hashed header has. What a compiler makes for a class, such as its
table or a constructor that nobody wrote, has no definition in any text and is let through.
"""
from __future__ import annotations

import re
from collections.abc import Iterable

from core.c_phases import code_readings
from core.definition_scan import HEADER, OWN, Definition, definitions
from core.symbol_scopes import Path, SymbolName, symbol_names
from formats import ObjectUnit
from formats.base import SymbolDef

_INSTANCE = re.compile(r"\btemplate\b(?!\s*<)")
_CLASS_TABLE = re.compile(r"\b(?:__vt|__RTTI)(?:__\w*)?\b")  # as CodeWarrior names them
_WEAK = re.compile(r"\b_*weak_*\b")
_NO_MARKS = bytes.maketrans(b"\x01\x02", b"  ")


def _is_same(written: Path, symbol: Path) -> bool:
    """Whether the name in a text is that of a symbol. None fits any one name, and any number of
    scopes at the start."""
    if written[0] is None:
        written = written[1:]
        symbol = symbol[-len(written) :]
    if symbol[0] is None:
        symbol = symbol[1:]
        written = written[-len(symbol) :]
    return len(written) == len(symbol) and all(
        a is None or b is None or a == b for a, b in zip(written, symbol)
    )


def _has(found: Iterable[Definition], names: Iterable[SymbolName], is_function: bool) -> bool:
    """Whether one of the definitions is that of a symbol, or of the function that it is part of."""
    names = list(names)
    return any(
        _is_same(one.path, name.within or name.path)
        for one in found
        for name in names
        if one.is_variable == (name.is_start or not is_function and name.within is None)
    )


def _without_target(own: list[Definition], target: tuple[SymbolName, ...]) -> list[Definition]:
    """The source's definitions but for the one of the function that was asked for. A second one of
    that name is another overload, and a template may have more instances than one."""
    for index, one in enumerate(own):
        if not one.is_template and _has([one], target, True):
            return own[:index] + own[index + 1 :]
    return own


def _is_from_no_text(symbol: SymbolDef, names: tuple[SymbolName, ...]) -> bool:
    """Whether a compiler makes such a symbol without a definition that could be looked for. Among
    variables these are tables and constants, whose names say nothing of a scope."""
    if not names or any(name.is_implicit for name in names):
        return True
    return not symbol.is_function and (
        names[0].is_plain or names[0].path[-1] in ("__vt", "__RTTI")
    )


def own_definition(
    unit: ObjectUnit, name: str, parts: Iterable[tuple[bool, bytes]]
) -> str | None:
    """What the source defines beside the function `name`, or None. `parts` is what the preprocessor
    makes of the source, in its order; each says whether it is the source's own and no header's."""
    parts = [(is_own, text.translate(_NO_MARKS)) for is_own, text in parts]
    sections = {section.index: section for section in unit.sections}
    loose = [
        symbol
        for symbol in unit.symbols
        if symbol.name != name and symbol.storage_class not in ("section", "label")
        and symbol.section_index in sections
        and (symbol.is_weak or sections[symbol.section_index].is_replaceable)
    ]  # fmt: skip
    words: set[str] = set()
    for code in code_readings(b"\n".join(text for is_own, text in parts if is_own)):
        if re.search(r"\bselectany\b", code):
            return "a variable of which the linker takes any copy (selectany)"
        if table := _CLASS_TABLE.search(code):
            return f"a table with a name that is the compiler's: {table[0]}"
        for match in _INSTANCE.finditer(code):
            if not code[: match.start()].rstrip().endswith((".", "->", "::", "extern")):
                return "an explicit instance of a template"
        if _WEAK.search(code):
            words.update(re.findall(r"\w+", code))
    if not loose:
        return None
    marked = b"\n".join((OWN if own else HEADER).encode() + b"\n" + text for own, text in parts)
    readings = [list(definitions(code)) for code in code_readings(marked)]
    if any(one.is_own and one.is_unclear for found in readings for one in found):
        return "something whose name can't be told: a `<` or `>` in its head has no partner"
    readings = [[one for one in found if not one.is_unclear] for found in readings]
    target = symbol_names(name)
    owns = [_without_target([d for d in found if d.is_own], target) for found in readings]
    shared = [d for found in readings for d in found if not d.is_own]
    for symbol in loose:
        what = "another function" if symbol.is_function else "a variable"
        names = symbol_names(symbol.name)
        is_weak = not symbol.is_function and any(one.path[-1] in words for one in names)
        if is_weak or any(_has(own, names, symbol.is_function) for own in owns):
            return f"{what}: {symbol.name}"
        if any(one.within and one.within == target[0].path for one in names if target):
            continue  # a static variable of the function itself
        if not _is_from_no_text(symbol, names) and not _has(shared, names, symbol.is_function):
            return f"{what} that no header defines: {symbol.name}"
    return None
