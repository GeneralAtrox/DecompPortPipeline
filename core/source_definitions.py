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

A whole unit has other functions too. With its text from before the function was filled in, those
that stand there word for word as they did, in the same scopes and with the same literals, count as
known. That nothing else of it changed, functions or not, is the business of `unit_lock`.
"""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Iterator
from functools import lru_cache, reduce
from operator import and_
from typing import NamedTuple

from core.c_phases import code_readings
from core.definition_scan import _DIGRAPH, _DIRECTIVE, _MEANT, HEADER, OWN, Definition, definitions
from core.symbol_scopes import Path, SymbolName, operator_name, symbol_names
from core.unit_text import Body, blanked, bodies, marked, words
from formats import ObjectUnit
from formats.base import SymbolDef

_INSTANCE = re.compile(r"\btemplate\b(?!\s*<)")
_CLASS_TABLE = re.compile(r"\b(?:__vt|__RTTI)(?:__\w*)?\b")  # as CodeWarrior names them
_WEAK = re.compile(r"\b_*weak_*\b")
_CALLED = operator_name("()")
_CONDITION = re.compile(r"\b(?:if|while|for|switch)\s*(?=\()")
_NO_CONDITION = re.compile(f"[{{}}{OWN}{HEADER}]")
_NO_MARKS = bytes.maketrans(b"\x01\x02", b"  ")


def is_same(written: Path, symbol: Path) -> bool:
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


def has_name(found: Iterable[Definition], names: Iterable[SymbolName], is_function: bool) -> bool:
    """Whether one of the definitions is that of a symbol, or of the function that it is part of."""
    names = list(names)
    return any(
        is_same(one.path, name.within or name.path)
        for one in found
        for name in names
        if one.is_variable == (name.is_start or not is_function and name.within is None)
    )


def _without_target(own: list[Definition], target: tuple[SymbolName, ...]) -> list[Definition]:
    """The source's definitions but for the one of the function that was asked for. A second one of
    that name is another overload, and a template may have more instances than one."""
    for index, one in enumerate(own):
        if not one.is_template and has_name([one], target, True):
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


def _without_conditions(code: str) -> str:
    """The text without directives, and without what stands in the parentheses of an `if` or a loop:
    `if (Helper()) {` looks like the head of a function that is not `static`. A condition with a
    brace or another file's text in it stays, as a definition might hide there."""
    code = _DIGRAPH.sub(lambda match: _MEANT[match[0]], _DIRECTIVE.sub("", code))
    kept, last = [], 0
    for match in _CONDITION.finditer(code):
        depth, end = 0, match.end()
        for end in range(match.end(), len(code)):
            depth += (code[end] == "(") - (code[end] == ")")
            if not depth:
                break
        if match.start() >= last and not depth and not _NO_CONDITION.search(code, match.end(), end):
            kept += [code[last : match.end()], "()"]
            last = end + 1
    return "".join(kept) + code[last:]


def _is_local(one: Definition, code: str) -> bool:
    """Whether no other file can see the function: it is in a namespace without a name, in a class
    inside a function, or `static` and in no class. In doubt it is not. `code` is the source's own
    text `_without_conditions`."""
    *scopes, name = one.path
    if "" in scopes or len(scopes) > 1 and scopes[0] is None:
        return True
    is_in_class = any(
        scope is None or re.search(rf"\b(?:struct|class|union)\s+{scope}\b", code)
        for scope in scopes
    )
    spelled = re.sub(r"^operator(?=\W)", r"operator\\s*", re.escape(_shown((name,))))
    heads = re.findall(rf"[^;{{}}]*\b{spelled}\s*\([^;{{}}]*\{{", code)
    return not is_in_class and bool(heads) and all(re.search(r"\bstatic\b", h) for h in heads)


def _shown(path: Path) -> str:
    """A path as a source writes it."""
    words = []
    for word in path:
        sign = re.fullmatch(r"operator@([0-9a-f]*)", word or "")
        words.append(f"operator{bytes.fromhex(sign[1]).decode()}" if sign else word or "(unnamed)")
    return "::".join(words[1:] if path[0] is None and len(path) > 1 else words)


# --- what a unit had before -------------------------------------------------------------------

class _Known(NamedTuple):
    """What the source had before. Of several readings only what all of them have."""

    bodies: Counter[Body] = Counter()
    names: Counter[Definition] = Counter()
    special: Counter[tuple[str, str]] = Counter()
    weak: int = 0


def _without_known(code: str, known: Counter[Body]) -> tuple[str, list[Body]]:
    """The text without the functions that it had before, and those that are new or changed."""
    code = _DIRECTIVE.sub("", code)
    left, kept, new, last = Counter(known), [], [], 0
    for body, start, end in bodies(code):
        left[body] -= 1
        if left[body] < 0:
            new.append(body)
            continue
        kept += [code[last:start], *re.findall(f"[{OWN}{HEADER}]", code[start:end])]
        last = end
    return "".join(kept) + code[last:], new


def _special(code: str) -> Iterator[tuple[str, str]]:
    """What no source may have of its own, whatever it is called, each with its text."""
    for match in re.finditer(r"\bselectany\b", code):
        yield "a variable of which the linker takes any copy (selectany)", match[0]
    for table in _CLASS_TABLE.finditer(code):
        yield f"a table with a name that is the compiler's: {table[0]}", table[0]
    for match in _INSTANCE.finditer(code):
        if not code[: match.start()].rstrip().endswith((".", "->", "::", "extern")):
            yield "an explicit instance of a template", words(code[match.start() :].partition(";")[0])


@lru_cache(maxsize=16)
def _known_of(parts: tuple[tuple[bool, bytes], ...]) -> _Known:
    readings = marked(parts)
    own = code_readings(b"\n".join(text for is_own, text in parts if is_own))
    return _Known(
        reduce(and_, (
            Counter(body for body, *_ in bodies(_DIRECTIVE.sub("", code))) for code in readings
        )),
        reduce(and_, (
            Counter(one for one in definitions(blanked(code)) if one.is_own) for code in readings
        )),
        reduce(and_, (Counter(_special(code)) for code in own)),
        min(len(_WEAK.findall(code)) for code in own),
    )  # fmt: skip


def _new_definitions(
    code: str, owned: list[Definition], known: _Known, target: tuple[SymbolName, ...], is_public: bool
) -> list[Definition]:
    """What the source defines itself that it did not before, but for the target. A target that
    `is_public` is no `static` or inline function: such a one is an overload of it."""
    added = Counter(owned) - known.names
    overloads = [one for one in added if has_name([one], target, True)]
    if overloads and any(has_name([one], target, True) for one in known.names):
        return overloads
    rest, changed = _without_known(code, known.bodies)
    found = [
        one for one in definitions(blanked(rest))
        if one.is_own and not (one.is_variable or one.is_unclear)
    ]  # fmt: skip
    if not is_public or not all(body.is_hidden for body in changed):
        found = _without_target(found, target)
    return found + [one for one in added if one.is_variable]


# --- the audit --------------------------------------------------------------------------------


def _is_public(unit: ObjectUnit, name: str) -> bool:
    """Whether the function is one that other files call, and of which there is one copy."""
    symbol = unit.symbol(name)
    home = next((s for s in unit.sections if s.index == symbol.section_index), None)
    is_replaceable = symbol.is_weak or home is not None and home.is_replaceable
    return symbol.storage_class == "external" and not is_replaceable


def _clean(parts: Iterable[tuple[bool, bytes]]) -> tuple[tuple[bool, bytes], ...]:
    return tuple((is_own, text.translate(_NO_MARKS)) for is_own, text in parts)


def own_definition(
    unit: ObjectUnit, name: str, parts: Iterable[tuple[bool, bytes]], *,
    allow_tu_local_inline: bool = False,
    baseline_parts: Iterable[tuple[bool, bytes]] | None = None,
) -> str | None:  # fmt: skip
    """What the source defines beside the function `name`, or None. `parts` is what the preprocessor
    makes of the source, in its order; each says whether it is the source's own and no header's.
    With `allow_tu_local_inline`, a helper that no other file can see may stand in the text if
    nothing of it is left in the object. `baseline_parts` is the same of the source from before the
    function was filled in: what that defines may stay, word for word."""
    parts, known = _clean(parts), _Known()
    if baseline_parts is not None:
        known = _known_of(_clean(baseline_parts))
    sections = {section.index: section for section in unit.sections}
    loose = [
        symbol
        for symbol in unit.symbols
        if symbol.name != name and symbol.storage_class not in ("section", "label")
        and symbol.section_index in sections
        and (symbol.is_weak or sections[symbol.section_index].is_replaceable)
    ]  # fmt: skip
    of_weak: set[str] = set()
    for code in code_readings(b"\n".join(text for is_own, text in parts if is_own)):
        for what, _ in Counter(_special(code)) - known.special:
            return what
        if len(_WEAK.findall(code)) > known.weak:
            of_weak.update(re.findall(r"\w+", code))
    codes = marked(parts)
    readings = [list(definitions(blanked(code))) for code in codes]
    for found in readings:
        if Counter(one for one in found if one.is_own and one.is_unclear) - known.names:
            return "something whose name can't be told: a `<` or `>` in its head has no partner"
    readings = [[one for one in found if not one.is_unclear] for found in readings]
    target = symbol_names(name)
    shared = [d for found in readings for d in found if not d.is_own]
    owns, comparators = [], []
    for code, found in zip(codes, readings):
        others = [d for d in found if d.is_own]
        if baseline_parts is None:
            others = _without_target(others, target)
        else:
            others = _new_definitions(code, others, known, target, _is_public(unit, name))
        plain = _own_text(_without_conditions(blanked(code))) if allow_tu_local_inline else ""
        code = _own_text(blanked(code))
        passed = [one for one in others if _is_comparator(one, code, shared)]
        comparators += passed
        owns.append([one for one in others if one not in passed])
        for one in owns[-1]:
            if not one.is_variable and not (allow_tu_local_inline and _is_local(one, plain)):
                return f"another function, inlined or not: {_shown(one.path)}"
            if one.is_variable and baseline_parts is not None:
                return f"a variable of which the linker takes any copy: {_shown(one.path)}"
    shared += known.names
    for symbol in loose:
        what = "another function" if symbol.is_function else "a variable"
        names = symbol_names(symbol.name)
        is_weak = not symbol.is_function and any(one.path[-1] in of_weak for one in names)
        if is_weak or any(has_name(own, names, symbol.is_function) for own in owns):
            return f"{what}: {symbol.name}"
        if any(one.within and one.within == target[0].path for one in names if target):
            continue  # a static variable of the function itself
        if symbol.is_function and has_name(comparators, names, True):
            continue
        if not _is_from_no_text(symbol, names) and not has_name(shared, names, symbol.is_function):
            return f"{what} that no header defines: {symbol.name}"
    return None
