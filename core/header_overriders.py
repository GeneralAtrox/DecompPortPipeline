"""Find the classes whose virtual tables a change can reach, but that no compile here shows.

The canary compares the tables of the classes that it can name and define in one file. A class
inside another one, a template, and the second class of a name that two headers define are none of
those. For these the text decides: a class whose body never mentions the old or the new name of the
function has the same table order as before. Any other is reason enough to refuse.
"""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from core.header_index import HeaderTree
from core.header_parse import closing_brace, declarator_names

_HEAD = re.compile(r"\b(?:class|struct)\b([^;{}]*)\{")
_COLON = re.compile(r"(?<!:):(?!:)")
_CLASS_NAME = re.compile(r"(\w+)\s*(?:<.*>)?\s*(?:\bfinal\s*)?$", re.DOTALL)
_PARAMETER = re.compile(r"\b(?:class|typename|struct)\s+(\w+)\s*[,=>]")
_TYPEDEF = re.compile(r"\btypedef\b([^;{}]*);")
_USING = re.compile(r"\busing\s+(\w+)\s*=([^;{}]*);")
_WORD = re.compile(r"[A-Za-z_]\w*")


@dataclass(frozen=True)
class _Derived:
    """A class with bases, wherever it stands. Its body begins at `start`."""

    name: str
    aliases: tuple[str, ...]
    bases: frozenset[str]  # every name in the list of bases
    is_open: bool  # derives from a parameter of a template, so from anything
    code: str
    start: int
    file: str  # or the macro that writes it

    @property
    def body(self) -> str:
        return self.code[self.start : closing_brace(self.code, self.start - 1)]

    @property
    def is_whole(self) -> bool:
        return closing_brace(self.code, self.start - 1) < len(self.code)


def _derived(code: str, file: str) -> Iterator[_Derived]:
    for match in _HEAD.finditer(code):
        if not (colon := _COLON.search(match[1])):
            continue
        before, bases = match[1][: colon.start()], frozenset(_WORD.findall(match[1][colon.end() :]))
        name = _CLASS_NAME.search(before.rstrip())
        close = closing_brace(code, match.end() - 1)
        tail = code[close + 1 : max(code.find(";", close), close + 1)]
        parameters = set(_PARAMETER.findall(f"class{before}"))
        yield _Derived(
            name[1] if name else "", tuple(_WORD.findall(tail[:200])), bases,
            bool(parameters & bases), code, match.end(), file,
        )  # fmt: skip


@lru_cache(maxsize=8192)  # the trees of all builds share most files
def _scan(code: str, file: str) -> tuple[tuple[_Derived, ...], tuple[tuple[str, tuple[str, ...]], ...]]:
    """The classes with bases, and other names for types, each with the words that it stands for."""
    aliases = [(match[1], _WORD.findall(match[2])) for match in _USING.finditer(code)]
    for match in _TYPEDEF.finditer(code):
        names, words = declarator_names(match[1]), _WORD.findall(match[1])
        aliases += [(name, [word for word in words if word not in names]) for name in names]
    return tuple(_derived(code, file)), tuple((name, tuple(words)) for name, words in aliases)


@lru_cache(maxsize=65536)
def _words(text: str) -> tuple[str, ...]:
    return tuple(_WORD.findall(text))


def _macro_words(tree: HeaderTree, words: Iterable[str]) -> set[str]:
    """The words, and all that the macros among them stand for."""
    found, pending = set(), list(words)
    while pending:
        word = pending.pop()
        if word not in found:
            found.add(word)
            for _, macro in tree.macros.get(word, ()):
                pending += _words(macro.body)
    return found


def unproven_overriders(
    tree: HeaderTree, target: str, names: Collection[str], shown: Collection[tuple[str, int]]
) -> list[str]:
    """The classes that may derive from `target`, over any number of steps, and that mention one of
    `names`. `shown` are those that the compilers are asked about: file and start of the body."""
    users: dict[str, list[_Derived | str]] = defaultdict(list)
    open_ones: list[_Derived] = []

    def note(code: str, file: str, extra: str = "") -> None:
        derived, aliases = _scan(code, file)
        for one in derived:
            for word in one.bases:
                users[word].append(one)
            if one.is_open:
                open_ones.append(one)
            if extra:
                users[one.name].append(extra)
        for alias, words in aliases:
            for word in words:
                users[word].append(alias)

    for path, source in tree.files.items():
        note(source.code, str(path))
    for name, found in tree.macros.items():
        for _, macro in found:
            if "class" in macro.body or "struct" in macro.body or "typedef" in macro.body:
                note(macro.body, f"macro {name}", name)
            for word in _words(macro.body):
                users[word].append(name)

    pending: list[_Derived | str] = [target, *open_ones]
    seen_names: set[str] = set()
    seen: dict[tuple[str, int], _Derived] = {}
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            if item not in seen_names:
                seen_names.add(item)
                pending += users[item]
        elif (item.file, item.start) not in seen:
            seen[item.file, item.start] = item
            pending += [item.name, *item.aliases]
    return sorted(
        f"{one.name or 'a class'} in {Path(one.file).name}"
        for place, one in seen.items()
        if place not in shown
        and (not one.is_whole or not _macro_words(tree, _WORD.findall(one.body)).isdisjoint(names))
    )
