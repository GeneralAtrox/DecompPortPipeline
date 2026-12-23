"""Whether a whole unit is still what it was before one of its functions was filled in.

An object can't tell all of that. MSVC gives a helper that it puts into its callers no symbol, and an
uninitialised variable no size, and a macro or an `enum` leaves nothing anywhere. So the expanded
texts are compared: with the function that was asked for taken out of both, every declaration has to
stand there as it did, in the same order and with the same literals. Only blanks and comments may
differ. Every header has to be included where it was and to become the same text there: one can pack
the classes behind it, and a macro before it can change what it declares.

What stands there unchanged may also turn up in the object for the first time. A compiler leaves out
a `static` that nothing refers to, until the new function does.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Iterable, Iterator
from functools import lru_cache
from typing import NamedTuple

from core.c_phases import _BLANK, _SHARP, code_readings, shifted
from core.definition_scan import _DIRECTIVE, _functions, _is_body, _read, _variables, HEADER, OWN
from core.definition_scan import definitions
from core.source_definitions import has_name, is_same
from core.symbol_scopes import Path, SymbolName, symbol_names
from core.unit_text import Body, blanked, bodies, readable, words
from core.worker_policy import STRICT, TUNING_PRAGMAS, SourcePolicy
from formats.base import SymbolDef

Parts = tuple[tuple[bool, bytes], ...]
_NO_CODE = frozenset("warning message region endregion".split())  # these pragmas change none
_PRAGMA = re.compile(rf"{_BLANK}*{_SHARP}{_BLANK}*pragma{_BLANK}+(\w+)")
_OPERATOR = re.compile(r"\b(?:__pragma|_Pragma)\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)")
_PUT_ASIDE = re.compile("[\ue000-\ue0ff]+;")  # a directive, by `_aside`; a literal has a quote there
_CUT = "\x03"  # stands where the function was
_EMPTY = re.compile(rf"\bnamespace\b\s*\w*\s*\{{[\s{OWN}]*\}}")
_STATEMENT = re.compile(r"[^;{}]*[;{}]?")
_INCLUDED = re.compile(f"{HEADER}([0-9a-f]{{64}})")
_SHOWN = re.compile(r"(#include <[0-9a-f]{8})[0-9a-f]{56}>")


class _Reading(NamedTuple):
    """One reading of a unit: its whole text, and the text without each function that may be the one
    that was asked for."""

    whole: str
    cuts: tuple[str, ...]


def _unit_text(parts: Iterable[tuple[bool, bytes]]) -> bytes:
    """The source's own text. A header's is not read here: a hash of it stands in its place."""
    return b"\n".join(
        OWN.encode() + b"\n" + text if is_own
        else HEADER.encode() + hashlib.sha256(text).hexdigest().encode() + b"\n"
        for is_own, text in parts
    )  # fmt: skip


def _with_headers(code: str) -> str:
    """The text with every header as a statement of its own, which says what became of it."""
    return _INCLUDED.sub(lambda match: f"{shifted(f'#include <{match[1]}>')};", code)


def _aside(line: str, policy: SourcePolicy) -> str:
    """A directive as a statement of its own, or nothing if it can't change any code."""
    found = _PRAGMA.match(line.strip())
    if found and (found[1] in _NO_CODE or policy.allow_tuning and found[1] in TUNING_PRAGMAS):
        return ""
    return f"{shifted(words(readable(line)))};"


def _is_target(body: Body, target: tuple[SymbolName, ...]) -> bool:
    head = blanked(body.text.partition("{")[0])
    scopes = f"{blanked(body.scopes)} {{ " if body.scopes else ""
    text = f"{scopes}{head}{{}}{'}' * scopes.count('{')}"
    return has_name([one for one in definitions(text) if not one.is_variable], target, True)


def _names_class(body: Body, target: tuple[SymbolName, ...]) -> bool:
    """Whether the text names the class of the function. A name behind one that is not known, such
    as `W::m`, may be that of any class."""
    text = f"{body.scopes} {body.text.partition('{')[0]}"
    owners = [name.path[-2] for name in target if len(name.path) > 1 and name.path[-2]]
    return any(re.search(rf"\b{re.escape(owner)}\b", text) for owner in owners)


def _inner_directives(text: str) -> str:
    """The pragmas and headers in the function's own text, which count for all that follows it."""
    kept = [*_PUT_ASIDE.findall(text)]
    for match in _OPERATOR.finditer(text):
        if _NO_CODE.isdisjoint(re.findall(r"\w+", readable(match[0]))[1:2]):
            kept.append(match[0])
    return "".join(kept)


def _reading(code: str, target: tuple[SymbolName, ...]) -> _Reading:
    found = [one for one in bodies(code) if _is_target(one[0], target)]
    found = [one for one in found if _names_class(one[0], target)] or found
    cuts = (
        words(f"{code[:start]} {_CUT}{_inner_directives(code[start:end])} {code[end:]}")
        for _, start, end in found
    )
    return _Reading(words(code), tuple(cuts))


def _codes(parts: Iterable[tuple[bool, bytes]], policy: SourcePolicy = STRICT) -> list[str]:
    readings = code_readings(_unit_text(parts), keeps_literals=True)
    aside = lambda match: _aside(match[0], policy)  # noqa: E731
    return [OWN + _with_headers(_DIRECTIVE.sub(aside, code)) for code in readings]


@lru_cache(maxsize=16)
def _readings_before(parts: Parts, name: str, policy: SourcePolicy) -> tuple[_Reading, ...]:
    codes = _codes(parts, policy)
    if policy.allow_tu_local_inline:
        codes = list(map(_without_empty, codes))
    return tuple(_reading(code, symbol_names(name)) for code in codes)


def _known_bodies(before: Parts, policy: SourcePolicy) -> set[Body]:
    return {body for code in _codes(before, policy) for body, *_ in bodies(code)}


def _new_functions(
    code: str, known: set[Body], target: tuple[SymbolName, ...]
) -> Iterator[tuple[Body, int, int]]:
    """The functions that the text did not have before, but for the target."""
    for body, start, end in bodies(code):
        is_function = _is_body(blanked(body.text.partition("{")[0]), 0)
        if is_function and body not in known and not _is_target(body, target):
            yield body, start, end


def _without_new(code: str, known: set[Body], target: tuple[SymbolName, ...]) -> str:
    kept, last = [], 0
    for _, start, end in _new_functions(code, known, target):
        kept.append(code[last:start])
        last = end
    return _without_empty("".join(kept) + code[last:])


def _without_empty(code: str) -> str:
    """The text without the namespaces that hold nothing, as one whose only function was taken out."""
    count = 1
    while count:
        code, count = _EMPTY.subn(" ", code)
    return code


def _is_kept(now: _Reading, before: _Reading) -> bool:
    if now.whole == before.whole:
        return True
    if not before.cuts:  # the function was not there at all
        return any(words(cut.replace(_CUT, " ")) == before.whole for cut in now.cuts)
    return not set(now.cuts).isdisjoint(before.cuts)


def _difference(now: _Reading, before: _Reading) -> str:
    """The first statement that is another one, as the source writes it."""
    new, old = (
        [one.strip() for one in _STATEMENT.findall((reading.cuts or (reading.whole,))[0])]
        for reading in (now, before)
    )
    at = next((i for i, (a, b) in enumerate(zip(new, old)) if a != b), min(len(new), len(old)))
    whole = (readable(one[at] if at < len(one) else "") for one in (new, old))
    shown = (_SHOWN.sub(r"\1...>", one)[:80].strip(f" {_CUT}") for one in whole)
    return "{!r}, where it had {!r}".format(*shown)


def changed_unit(
    parts: Iterable[tuple[bool, bytes]], before: Parts, name: str, policy: SourcePolicy = STRICT
) -> str | None:
    """What a unit has otherwise than `before` outside of its function `name`, or None. Both are
    what the preprocessor makes of the texts, and each part says whether it is the source's own."""
    target, codes = symbol_names(name), _codes(parts, policy)
    old = _readings_before(before, name, policy)
    if policy.allow_tu_local_inline:  # `source_definitions` tells which of the new ones may stay
        known = _known_bodies(before, policy)
        codes = [_without_new(code, known, target) for code in codes]
    new = [_reading(code, target) for code in codes]
    for now in new:
        if not any(_is_kept(now, was) for was in old):
            return _difference(now, old[0])
    for was in old:
        if not any(_is_kept(now, was) for now in new):
            return _difference(new[0], was)
    return None


# --- what a compiler left out ---------------------------------------------------------------------


@lru_cache(maxsize=16)
def _declared(parts: Parts, has_headers: bool) -> tuple[frozenset[Path], frozenset[Path]]:
    """The full names of the functions that the source defines, and of its variables. With
    `has_headers`, also of those that its headers define."""
    functions, variables = set(), set()
    if has_headers:
        parts = tuple((True, text) for _, text in parts)
    for code in _codes(parts):
        for body, *_ in bodies(code, has_statements=True):
            scopes = _namespaces(blanked(body.scopes))
            if scopes is None:  # what is in a class is no `static` of the file
                continue
            head, brace, _ = blanked(body.text).partition("{")
            tokens, _ = _read(head.rstrip(";"))
            if "typedef" in tokens or "extern" in tokens:
                continue
            is_function = bool(brace) and _is_body(head, 0)
            names = _functions(tokens) if is_function else _variables(tokens)
            (functions if is_function else variables).update((*scopes, *path) for path in names)
    return frozenset(functions), frozenset(variables)


def _namespaces(scopes: str) -> Path | None:
    """The names of the namespaces around a statement, or None if there is a class among them."""
    found: list[str] = []
    for head in filter(None, scopes.split("{")):
        tokens = head.split()
        if "namespace" in tokens:
            found.append(tokens[-1] if tokens[-1] != "namespace" else "")
        elif tokens[0] != "extern":
            return None
    return tuple(found)


def _added_names(parts: Parts, before: Parts, target: str) -> set[str | None]:
    """The last names of the functions that the source did not have `before`. None is among them if
    that of one can't be told."""
    known, names = _known_bodies(before, STRICT), set()
    for code in _codes(parts):
        for body, *_ in _new_functions(code, known, symbol_names(target)):
            head = blanked(body.text.partition("{")[0])
            paths = [p for has_shifts in (False, True) for p in _functions(_read(head, has_shifts)[0])]
            names.update(path[-1] for path in paths or [(None,)])
    return names


def was_left_out(
    before: Callable[[], Parts], now: Parts | None = None, target: str = ""
) -> Callable[[SymbolDef], bool]:
    """Tells of a symbol whether it is a variable or a function of the file alone that the source or
    a header of it had `before`. That it is still the same there is told by `changed_unit`. A name
    does not tell one overload from another, so with the source as it is `now` none counts of which
    that has a new one beside its function `target`."""
    added: list[set[str | None]] = []

    def is_known(symbol: SymbolDef) -> bool:
        if symbol.storage_class != "static" or symbol.is_weak:
            return False
        names, index = symbol_names(symbol.name), 0 if symbol.is_function else 1
        if not any(
            is_same(path, name.path)
            for has_headers in (False, True)  # the headers are long, and seldom asked for
            for path in _declared(before(), has_headers)[index] for name in names
        ):  # fmt: skip
            return False
        if now is not None and not added:
            added.append(_added_names(now, before(), target))
        return not added or added[0].isdisjoint({None, *(name.path[-1] for name in names)})

    return is_known
