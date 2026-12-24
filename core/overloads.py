"""Which of the functions of a text is that of a symbol, where several have its name. A source may
have `f(float)` beside `f(int)`: an edit of the one may not pass for the other being filled in.

The parameters decide, as the symbol has them (`symbol_types`) and as the text writes them
(`written_types`). Only what can't be the same rules a function out. What the text leaves open, such
as a type of which it has no declaration, does not, but it counts for less than a type that is the
same. If still more than one may be meant, none is: then no change of either is let through.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from functools import cached_property, lru_cache

from core.c_phases import code_readings
from core.definition_scan import _DIRECTIVE, Definition, _read, definitions
from core.head_tokens import _TOKEN, _behind_templates
from core.symbol_scopes import Path, SymbolName, symbol_names
from core.symbol_types import MEMBER, Signature, Type, as_parameter, symbol_signature
from core.unit_text import _NOT_PUBLIC, Body, blanked, bodies, marked
from core.written_types import Types

Parts = tuple[tuple[bool, bytes], ...]
_CONVERSION = re.compile(r"\boperator\b\s*(\w[^()]*)\(")
_IN_C = re.compile(r'\bextern\s*""')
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


# --- how much is open -------------------------------------------------------------------------


def _is_open(one: Type) -> bool:
    return one[0] == "?" or one[0] == "Q" and one[2][0] == "?"


def _open_types(written: Type, meant: Type) -> int | None:
    """How much is left open of whether two types are the same; None if they are not."""
    if written is None or meant is None:
        return 1
    if _is_open(written) or _is_open(meant):
        return int(written != meant)
    if isinstance(written, str) or isinstance(meant, str) or written[0] != meant[0]:
        return 0 if written == meant else None
    if written == MEMBER:  # of which class, and which type it has, is not read
        return 1
    if written[0] == "C":
        return _open_names(written[1], meant[1])
    if written[0] == "F":
        return _sum([_open_types(written[1], meant[1]), _open_lists(written[2], meant[2])])
    if written[0] == "A" and None in (written[1], meant[1]):
        return _sum([1, _open_types(written[2], meant[2])])
    if written[1] != meant[1] and written[0] in ("A", "N", "Q"):
        return None
    return 0 if written[0] == "N" else _open_types(written[-1], meant[-1])


def _sum(counts: list[int | None]) -> int | None:
    return None if None in counts else sum(counts)


def _open_lists(written: tuple[Type, ...] | None, meant: tuple[Type, ...] | None) -> int | None:
    if written is None or meant is None:
        return 1
    if len(written) != len(meant):
        return None
    return _sum([_open_types(as_parameter(a), as_parameter(b)) for a, b in zip(written, meant)])


def _open_names(written: tuple, meant: tuple) -> int | None:
    """Of two classes. The scopes may be left out, or go by another name; a default argument of a
    template is only in the symbol."""
    if written[-1][0] != meant[-1][0]:
        return None
    is_other = [one[0] for one in written] != [one[0] for one in meant]
    return _sum([int(is_other), *(_open_arguments(a[1], b[1]) for a, b in zip(written[::-1], meant[::-1]))])


def _open_arguments(written: tuple[Type, ...] | None, meant: tuple[Type, ...] | None) -> int | None:
    if written is None or meant is None:
        return int(written != meant)
    return _sum([int(len(written) != len(meant)), *map(_open_types, written, meant)])


def open_signature(written: Signature, meant: Signature) -> int | None:
    """The same of two functions of one name."""
    if written.is_const != meant.is_const:
        return None
    result = 0
    if written.names[-1][0] == "operator@":  # conversions differ in what they give alone
        result = _open_types(written.result, meant.result)
    # An instance may leave its arguments out, and MSVC 6 does not name them.
    names = [_open_arguments(a[1], b[1]) for a, b in zip(written.names[-2::-1], meant.names[-2::-1])]
    names.append(int(written.is_instance != meant.is_instance))
    names.append(sum(a[0] != b[0] for a, b in zip(written.names[-2::-1], meant.names[-2::-1])))
    if written.names[-1][1] is not None and meant.names[-1][1] is not None:
        names.append(_open_arguments(written.names[-1][1], meant.names[-1][1]))
    return _sum([result, *names, _open_lists(written.parameters, meant.parameters)])


# --- the functions of a text ------------------------------------------------------------------


class _Text:
    """What a source and its headers declare, read once it is asked for."""

    def __init__(self, parts: Parts) -> None:
        self.parts = parts

    @cached_property
    def types(self) -> Types:
        codes = code_readings(b"\n".join(text for _, text in self.parts))
        return Types({_DIRECTIVE.sub("", code) for code in codes})

    @cached_property
    def declarations(self) -> dict[Body, None]:
        """Those that keep a function from the other files, or give it a name of C."""
        return {
            body: None
            for code in marked((True, text) for _, text in self.parts)
            for body, *_ in bodies(_DIRECTIVE.sub("", code), has_statements=True)
            if "(" in body.text and any(_says(body, sign) for sign in (_NOT_PUBLIC, _IN_C))
        }


@lru_cache(maxsize=8)
def _text_of(parts: Parts) -> _Text:
    return _Text(parts)


class Target:
    """The function of a symbol, to be told from its overloads. `parts` is the text that declares its
    types. `is_public` says that other files call it: then it is no `static` or inline one."""

    def __init__(self, symbol: str, parts: Parts, is_public: bool = False) -> None:
        self.names, self.is_public = symbol_names(symbol), is_public
        self.meant = symbol_signature(symbol)
        self.text = _text_of(tuple((own, text.translate(_NO_MARKS)) for own, text in parts))

    def among(self, found: Iterable[Body]) -> Body | None:
        """The one that is the function, or None if none is or it can't be told which."""
        named = [body for body in dict.fromkeys(found) if self._is_named(body)]
        named = [body for body in named if self._names_class(body)] or named
        counts = {body: self._open(body) for body in named}
        fits = [body for body in named if counts[body] is not None]
        fits = [body for body in fits if not counts[body]] or fits
        if len(fits) > 1 and self.is_public:
            fits = [body for body in fits if not (body.is_hidden or self._is_said(body, _NOT_PUBLIC))]
        return fits[0] if len(fits) == 1 else None

    def _is_named(self, body: Body) -> bool:
        head = _head(body)
        scopes = f"{blanked(body.scopes)} {{ " if body.scopes else ""
        text = f"{scopes}{head}{{}}{'}' * scopes.count('{')}"
        found = [one for one in definitions(text) if not (one.is_variable or one.is_template)]
        return has_name(found, self.names, True)

    def _names_class(self, body: Body) -> bool:
        """Whether the text names the class of the function. A name behind one that is not known, such
        as `W::m`, may be that of any class."""
        text = f"{body.scopes} {body.text.partition('{')[0]}"
        owners = [name.path[-2] for name in self.names if len(name.path) > 1 and name.path[-2]]
        return any(re.search(rf"\b{re.escape(owner)}\b", text) for owner in owners)

    def _open(self, body: Body) -> int | None:
        written = self._signature(body)
        if written is None:  # that of another name, if the symbol's can be read
            return None if any(self._last_names()) else 1
        if self._is_of_another(written):
            return None
        if self.meant is None:  # a name of C, which has no overloads but those of C++
            return int(not (all(one.is_plain for one in self.names) and self._is_said(body, _IN_C)))
        return open_signature(written, self.meant)

    def _is_of_another(self, written: Signature) -> bool:
        """Whether the text names a class ahead of the function, and one that is not the symbol's."""
        if self.meant is None and not all(one.is_plain for one in self.names):
            return False  # it can't be read
        meant = [name for name, _ in self.meant.names[:-1]] if self.meant else []
        for name, _ in written.names[-2::-1]:
            owner = self.text.types.of(name)
            if owner[0] == "C" and meant[-1:] != [owner[1][-1][0]]:
                return True
            del meant[-1:]
        return False

    def _signature(self, body: Body) -> Signature | None:
        head = _head(body)
        tokens, is_template = _read(head)
        found = _CONVERSION.search(head)
        result = _TOKEN.findall(found[1]) if found else None
        is_instance = not is_template and any(True for _ in _behind_templates(head))
        for name in self._last_names():
            if written := self.text.types.signature((), tokens, name, is_instance, result):
                return written
        return None

    def _last_names(self) -> Iterator[str]:
        return (name for name in dict.fromkeys(one.path[-1] for one in self.names) if name)

    def _is_said(self, body: Body, sign: re.Pattern[str]) -> bool:
        """Whether the head of the function has the sign, or a declaration of it: what one of them
        says stands for all, wherever it is."""
        if _says(body, sign):
            return True
        written, words = self._signature(body), [name.strip("~") for name in self._last_names()]
        return written is not None and any(
            _says(one, sign) and self._is_named(one)
            and (other := self._signature(one)) is not None and open_signature(other, written) == 0
            for one in self.text.declarations
            if "operator" in one.text or any(word in one.text for word in words)
        )  # fmt: skip


def _head(body: Body) -> str:
    return blanked(body.text.partition("{")[0]).rstrip("; ")


def _says(body: Body, sign: re.Pattern[str]) -> bool:
    scopes = blanked(body.scopes) if sign is _IN_C else ""
    return sign.search(f"{scopes} {_head(body)}") is not None
