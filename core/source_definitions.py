"""Which functions and variables a source defines itself, told from its text as its own compiler
expands it, and whether an object holds one of them beside the function that was asked for.

A linker takes any copy of an inline function, a template or a `selectany` variable, so an object may
have some from the headers. One that the source brings along is an invention, whatever it is called:
the game has its own. So each has to pass twice: no definition in the source's text has its full
name, and one in the text of a hashed header has. What a compiler makes for a class, such as its
table or a constructor that nobody wrote, has no definition in any text and is let through.

A helper that the compiler puts into the function leaves no symbol at all, so the object can't tell
of it. The text can: a source may define no function but the one that was asked for, whether or not
anything of another is left. Only the comparator that a header's template is given may stand there.
"""
from __future__ import annotations

import re
from collections.abc import Iterable

from core.c_phases import code_readings
from core.definition_scan import HEADER, OWN, Definition, definitions
from core.symbol_scopes import Path, SymbolName, operator_name, symbol_names
from formats import ObjectUnit
from formats.base import SymbolDef

_INSTANCE = re.compile(r"\btemplate\b(?!\s*<)")
_CLASS_TABLE = re.compile(r"\b(?:__vt|__RTTI)(?:__\w*)?\b")  # as CodeWarrior names them
_WEAK = re.compile(r"\b_*weak_*\b")
_VALUES = re.compile(r"=\s*(\{)")
# `(*done)(int)`, a parameter that points to a function. Its name is that of no function.
_POINTER = re.compile(r"(\(\s*(?:\w+\s+|\w+\s*::\s*)*[*&]\s*(?:const\b\s*)?)\w+(\s*\)\s*\()")
_CALLED = operator_name("()")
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


# --- helpers that leave nothing in the object -------------------------------------------------


def _plain_heads(code: str) -> str:
    """The text without what only looks like a function's head: `T(1), {` among the values of an
    array, and the names of parameters that point to functions. The marks in it stay."""
    kept, at = [], 0
    while found := _VALUES.search(code, at):
        depth, end = 0, found.start(1)
        for end in range(found.start(1), len(code)):
            depth += (code[end] == "{") - (code[end] == "}")
            if not depth or code[end] == ";":  # with a `;` these are no values
                break
        is_whole = not depth and code[end] == "}"
        values = "".join(re.findall(f"[{OWN}{HEADER}]", code[found.start(1) : end + 1]))
        kept += [code[at : found.start(1)], f"0{values}" if is_whole else "{"]
        at = end + 1 if is_whole else found.end()
    return _POINTER.sub(r"\1\2", "".join(kept) + code[at:])


def _own_text(code: str) -> str:
    return "\n".join(re.findall(f"{OWN}([^{OWN}{HEADER}]*)", code))


def _callee(code: str, at: int) -> str | None:
    """The function in whose argument list the place is."""
    depth = 0
    for index in range(at - 1, -1, -1):
        depth += (code[index] == ")") - (code[index] == "(")
        if depth < 0:
            found = re.search(r"(\w+)\s*(?:<[^;{}()]*>\s*)?$", code[:index])
            return found[1] if found else None
        if code[index] in ";{}":
            break
    return None


def _is_comparator(one: Definition, code: str, shared: list[Definition]) -> bool:
    """Whether this is the `operator()` of a class of which the source does nothing but hand
    `Cmp()` to a header's function template. A direct call of it would be a helper in disguise."""
    owner = one.path[-2] if len(one.path) > 1 else None
    if one.path[-1] != _CALLED or not owner:
        return False
    templates = {d.path[-1] for d in shared if d.is_template and not d.is_variable}
    code = re.sub(r"\s+", " ", code)
    uses = list(re.finditer(rf"(?<!struct )(?<!class )\b{owner}\b", code))
    return bool(uses) and all(
        re.match(r" ?\( ?\) ?[,)]", code[use.end() :])
        and code[: use.start()].rstrip().endswith((",", "("))
        and _callee(code, use.start()) in templates
        for use in uses
    )


def _is_local(one: Definition, code: str) -> bool:
    """Whether no other file can see the function: it is in a namespace without a name, in a class
    inside a function, or `static` and in no class. In doubt it is not."""
    *scopes, name = one.path
    if "" in scopes or len(scopes) > 1 and scopes[0] is None:
        return True
    is_in_class = any(
        scope is None or re.search(rf"\b(?:struct|class|union)\s+{scope}\b", code)
        for scope in scopes
    )
    heads = re.findall(rf"[^;{{}}]*\b{re.escape(name or '')}\s*\([^;{{}}]*\{{", code)
    return not is_in_class and bool(heads) and all(re.search(r"\bstatic\b", h) for h in heads)


def _shown(path: Path) -> str:
    """A path as a source writes it."""
    words = []
    for word in path:
        sign = re.fullmatch(r"operator@([0-9a-f]*)", word or "")
        words.append(f"operator{bytes.fromhex(sign[1]).decode()}" if sign else word or "(unnamed)")
    return "::".join(words[1:] if path[0] is None and len(path) > 1 else words)


def own_definition(
    unit: ObjectUnit, name: str, parts: Iterable[tuple[bool, bytes]], *,
    allow_tu_local_inline: bool = False,
) -> str | None:  # fmt: skip
    """What the source defines beside the function `name`, or None. `parts` is what the preprocessor
    makes of the source, in its order; each says whether it is the source's own and no header's.
    With `allow_tu_local_inline`, a helper that no other file can see may stand in the text if
    nothing of it is left in the object."""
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
    marked = b"\n".join((OWN if own else HEADER).encode() + b"\n" + text for own, text in parts)
    codes = [_plain_heads(code) for code in code_readings(marked)]
    readings = [list(definitions(code)) for code in codes]
    if any(one.is_own and one.is_unclear for found in readings for one in found):
        return "something whose name can't be told: a `<` or `>` in its head has no partner"
    readings = [[one for one in found if not one.is_unclear] for found in readings]
    target = symbol_names(name)
    shared = [d for found in readings for d in found if not d.is_own]
    owns, comparators = [], []
    for code, found in zip(map(_own_text, codes), readings):
        others = _without_target([d for d in found if d.is_own], target)
        passed = [one for one in others if _is_comparator(one, code, shared)]
        comparators += passed
        owns.append([one for one in others if one not in passed])
        for one in owns[-1]:
            if not one.is_variable and not (allow_tu_local_inline and _is_local(one, code)):
                return f"another function, inlined or not: {_shown(one.path)}"
    for symbol in loose:
        what = "another function" if symbol.is_function else "a variable"
        names = symbol_names(symbol.name)
        is_weak = not symbol.is_function and any(one.path[-1] in words for one in names)
        if is_weak or any(_has(own, names, symbol.is_function) for own in owns):
            return f"{what}: {symbol.name}"
        if any(one.within and one.within == target[0].path for one in names if target):
            continue  # a static variable of the function itself
        if symbol.is_function and _has(comparators, names, True):
            continue
        if not _is_from_no_text(symbol, names) and not _has(shared, names, symbol.is_function):
            return f"{what} that no header defines: {symbol.name}"
    return None
