"""Which of the functions of a text is that of a symbol, where several have its name. A source may
have `f(float)` beside `f(int)`: an edit of the one may not pass for the other being filled in.

The parameters decide, as the symbol has them (`symbol_types`) and as the text writes them
(`written_types`). Only what can't be the same rules a function out. What the text leaves open, such
as a type of which it has no declaration, does not, but it counts for less than a type that is the
same. If still more than one may be meant, none is: then no change of either is let through.
"""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from functools import cached_property, lru_cache
from itertools import product, zip_longest

from core.c_phases import code_readings
from core.definition_scan import _DIRECTIVE, Definition, definitions
from core.head_tokens import _behind_templates, _conversion, _read
from core.open_types import _words, held_apart, open_arguments, open_lists, open_types, total
from core.symbol_scopes import Path, SymbolName, symbol_names
from core.symbol_types import Signature, symbol_signature
from core.unit_text import Body, blanked, bodies, marked
from core.written_types import Owner, Types

Parts = tuple[tuple[bool, bytes], ...]
_IN_C = re.compile(r'\bextern\s*""')
_IN_CLASS = re.compile(r"\b(?:class|struct|union)\b")
_INLINE = re.compile(r"\b(?:constexpr|_*(?:force)?inline_*)\b")
_SIGNS = re.compile(rf'{_INLINE.pattern}|\bstatic\b|{_IN_C.pattern}')
_NO_MARKS = bytes.maketrans(b"\x01\x02", b"  ")


def is_same(written: Path, symbol: Path) -> bool:
    """Whether the name in a text is that of a symbol. None fits any one name, and any number of
    scopes at the start. An empty one, of a head that is unclear, fits none."""
    if not written or not symbol:
        return False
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

def _open_owners(written: tuple[Owner, ...], meant: tuple[Owner, ...]) -> int | None:
    """The same of what stands around two functions. A name that is not known may be any, and at the
    start of a symbol's it stands for any number of them."""
    if meant and meant[0][0] is None:
        return total([1, _open_owners(written[max(len(written) - len(meant) + 1, 0) :], meant[1:])])
    counts = []
    for a, b in zip_longest(written[::-1], meant[::-1]):
        if a is None or b is None:  # the text may leave some out, but has none too many
            counts.append(None if a and a[2] else 1)
        elif a[0] == b[0]:  # an instance may leave its arguments out, and MSVC 6 does not name them
            counts.append(open_arguments(a[1], b[1]))
        else:
            counts.append(None if a[2] and b[2] else 1)
    return total(counts)


def open_signature(written: Signature, meant: Signature) -> int | None:
    """The same of two functions of one name, without what stands around them. An instance of a template is
    no other function, unless the symbol does not say whether it is one."""
    if written.is_const != meant.is_const:
        return None
    if None not in (written.is_instance, meant.is_instance) and written.is_instance != meant.is_instance:
        return None
    result = 0
    if written.names[-1][0] == "operator@":  # conversions differ in what they give alone
        result = open_types(written.result, meant.result)
    names = [int(written.is_instance is None)]
    if written.names[-1][1] is not None and meant.names[-1][1] is not None:
        names.append(open_arguments(written.names[-1][1], meant.names[-1][1]))
    return total([result, *names, open_lists(written.parameters, meant.parameters)])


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
            if _SIGNS.search(f"{blanked(body.scopes)} {_head(body)}")
        }


@lru_cache(maxsize=8)
def _text_of(parts: Parts) -> _Text:
    return _Text(parts)


class Target:
    """The function of a symbol, to be told from its overloads. `parts` is the text that declares its
    types. `is_public` says that other files call it: then it is no `static` or inline one."""

    def __init__(self, symbol: str, parts: Parts, is_public: bool = False) -> None:
        self.names, self.is_public, self.is_msvc = symbol_names(symbol), is_public, symbol.startswith("?")
        self.meant = symbol_signature(symbol)
        self.text = _text_of(tuple((own, text.translate(_NO_MARKS)) for own, text in parts))

    def among(self, found: Iterable[Body]) -> Body | None:
        """The one that is the function, or None if none is or it can't be told which."""
        named = [body for body in dict.fromkeys(found) if self._is_named(body)]
        counts = {body: self._open(body) for body in named}
        fits = [body for body in named if counts[body] is not None]
        fits = self._nearest(fits)
        if len(fits) > 1 and self.is_public:
            fits = [body for body in fits if not self._is_replaceable(body)]
        fits = [body for body in fits if not counts[body]] or fits
        return fits[0] if len(fits) == 1 and not _is_unread(fits[0]) else None

    def _nearest(self, fits: list[Body]) -> list[Body]:
        """Those that no other goes ahead of. Beside `f(const T (&a)[4])` the same with a `T` is not meant for a
        `const int[4]`, unless an argument in the symbol has that `const`: CodeWarrior takes either then."""
        names = self.meant.names if self.meant else ()
        brought = {word for _, arguments in names for one in arguments or () for word in _words(one)}
        found: defaultdict[tuple, list[tuple[Body, list[set[str]]]]] = defaultdict(list)
        for body in fits if len(fits) > 1 else ():
            if not _is_unread(body) and (written := self._signature(body)):
                bare = held_apart(written.parameters, held := [])
                found[written._replace(parameters=bare, result=None), _is_of_template(body)].append((body, held))
        behind = {
            body for alike in found.values() for (body, held), (_, other) in product(alike, alike)
            if any(not b - a <= brought for a, b in zip(held, other)) and all(map(set.issubset, held, other))
        }  # fmt: skip
        return [body for body in fits if body not in behind]

    def _is_replaceable(self, body: Body) -> bool:
        """Whether the function is none that every file can call, and of which there is one copy. Of what a
        template gives MSVC lets the linker take any copy, and CodeWarrior not if that is written out."""
        is_any = self.is_msvc and _is_of_template(body)
        return is_any or bool(_IN_CLASS.search(body.scopes)) or self._is_said(body, _is_hidden)

    def _is_named(self, body: Body) -> bool:
        """Whether a function has the name, or has one that can't be read and may be it. A template has it
        too: the symbol may be that of an instance."""
        found = [one for one in _defined(body) if not one.is_variable]
        return has_name(found, self.names, True) or _is_unread(body) and self._is_in(body)

    def _is_in(self, body: Body) -> bool:
        """Whether the last name, or a word for it, is somewhere in the text."""
        words = [name.strip("~") for name in self._last_names()]
        return not words or "operator" in body.text or any(word in body.text for word in words)

    def _open(self, body: Body) -> int | None:
        if _is_unread(body):
            return 1
        written = self._signature(body)
        if written is None:  # that of another name, if the symbol's can be read
            return None if any(self._last_names()) else 1
        if self.meant:
            owner = tuple((*one, True) for one in self.meant.names[:-1])
            is_any = int(_is_of_template(body))  # for which arguments it is there is not told
            return total([is_any, self._open_scopes(written, {owner}), open_signature(written, self.meant)])
        # What the symbol says of the scopes, though the rest of it can't be read.
        owners = {
            tuple((one, None, one is not None) for one in name.path[:-1])
            for name in self.names if not name.is_plain
        }  # fmt: skip
        if owners:
            return total([1, self._open_scopes(written, owners)])
        # A name of C, which has no overloads but those of C++. It is that of no template and no class's member.
        types = self.text.types
        if written.is_instance is not False:
            return None
        if all(any(a[2] and types.is_class(a[0]) for a in one) for one in written.owners):
            return None
        return int(not self._is_said(body, _is_in_c))

    def _open_scopes(self, written: Signature, meant: set[tuple[Owner, ...]]) -> int | None:
        """How much is open of whether the function belongs where the symbol says."""
        counts = [_open_owners(a, b) for a, b in product(written.owners, meant)]
        fits = [one for one in counts if one is not None]
        return min(fits) + int(len(written.owners) > 1) if fits else None

    def _signature(self, body: Body) -> Signature | None:
        head = _head(body)
        tokens, is_instance = _read(head)[0], any(True for _ in _behind_templates(head))
        for name in self._last_names():
            if written := self.text.types.signature(
                blanked(body.scopes), tokens, name, is_instance, _conversion(head), head, "{" in body.text
            ):
                return written
        return None

    def _last_names(self) -> Iterator[str]:
        return (name for name in dict.fromkeys(one.path[-1] for one in self.names) if name)

    def _is_said(self, body: Body, says: Callable[[Body], bool]) -> bool:
        """Whether the head of the function says something, or a declaration of it: what one of them
        says stands for all, wherever it is."""
        if says(body):
            return True
        written = None if _is_unread(body) else self._signature(body)
        return written is not None and any(
            says(one) and not _is_unread(one) and (other := self._signature(one)) is not None
            and (other.is_typed or self._is_named(one)) and not _is_of_template(one)
            and open_signature(other, written) == 0 and _is_beside(written, other)
            for one in self.text.declarations if self._is_in(one)
        )  # fmt: skip


def _is_beside(written: Signature, declared: Signature) -> bool:
    """Whether a function surely stands in the scope of a declaration. If any name ahead of either is
    not known, or may be left out, it may be another: `AliasA::f` is not known to be `Unrelated::f`."""
    return all(
        all(one[2] for one in (*a, *b)) and _open_owners(a, b) == 0
        for a, b in product(written.owners, declared.owners)
    )


def _head(body: Body) -> str:
    return blanked(body.text.partition("{")[0]).rstrip("; ")


@lru_cache(maxsize=4096)
def _defined(body: Body) -> tuple[Definition, ...]:
    """What `definition_scan` finds in the function alone, or in a declaration of it."""
    scopes = f"{blanked(body.scopes)} {{ " if body.scopes else ""
    return tuple(definitions(f"{scopes}{_head(body)}{{}}{'}' * scopes.count('{')}"))


def _is_unread(body: Body) -> bool:
    """Whether the name in its head can't be told, as that of `X<1<2>::f`."""
    return any(one.is_unclear for one in _defined(body))


def _is_of_template(body: Body) -> bool:
    """Whether the text is that of a template, or of a member of one, and of no single function."""
    return any(one.is_template for one in _defined(body))


def _is_in_c(body: Body) -> bool:
    return _IN_C.search(f"{blanked(body.scopes)} {_head(body)}") is not None


def _is_hidden(body: Body) -> bool:
    """Whether the head keeps the function from being one that every file can call, and of which there
    is one copy. A `static` in a class does not, nor does that of `static int V::f()`."""
    head = _head(body)
    if _INLINE.search(head):
        return True
    is_static = re.search(r"\bstatic\b", head) and not _IN_CLASS.search(body.scopes)
    return bool(is_static) and all(one.is_local for one in _defined(body))
