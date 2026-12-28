"""Find the classes whose virtual tables a change can reach, but that no compile here shows.

The canary compares the tables of the classes that it can name and define in one file. A class
inside another one, a template, one that macros write, and the second class of a name that two
headers define are none of those. For these the text decides, as it stands and with its macros
expanded: a class whose body never mentions the old or the new name of the function has the same
table order as before. Any other is reason enough to refuse, and so is a body that can't be read
whole: it includes a file, or puts names together with `##`.
"""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Collection, Iterator
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path

from core.cxx.c_phases import joined_text
from core.headers.index import HeaderTree
from core.headers.macros import (
    WORD,
    MacroTable,
    expansions,
    without_strings,
    words_of,
)
from core.headers.parse import UNREAD, closing_brace, declarator_names

_KEYWORD = r"\b(?:class|struct|__interface)\b"
_HEAD = re.compile(rf"{_KEYWORD}([^;{{}}{UNREAD}]*)(\{{|{UNREAD}|\Z)")
_COLON = re.compile(r"(?<!:):(?!:)")
_CLASS_NAME = re.compile(r"(\w+)\s*(?:<.*>)?\s*(?:\bfinal\s*)?$", re.DOTALL)
_PARAMETER = re.compile(r"\b(?:class|typename|struct)\s+(\w+)\s*[,=>]")
_TYPEDEF = re.compile(r"\btypedef\b([^;{}]*);")
_USING = re.compile(r"\busing\s+(\w+)\s*=([^;{}]*);")
_ODD = re.compile(rf"{UNREAD}|#|%:|\?\?")  # a directive, or one that `header_parse` does not know
# In code that gets expanded, the place of every class body is noted behind its brace.
_NOTED = re.compile("\x1e(\\d+)\x1e")
_Place = tuple[str, int]


@dataclass(frozen=True)
class _Derived:
    """A class with bases, wherever it stands. Its body begins at `start`."""

    name: str
    aliases: tuple[str, ...]
    bases: frozenset[str]  # every name in the list of bases
    is_open: bool  # derives from a parameter of a template, or from what is not known
    code: str
    start: int
    file: str  # or the macro that writes it
    place: _Place | None  # of the body in the file; None if only a macro makes this a class
    is_cut: bool = False  # another file goes on with it before the body

    @property
    def body(self) -> str:
        return self.code[self.start : closing_brace(self.code, self.start - 1)]

    @property
    def is_whole(self) -> bool:
        return not self.is_cut and closing_brace(self.code, self.start - 1) < len(self.code)


def _derived(code: str, file: str, is_expanded: bool, is_file: bool) -> Iterator[_Derived]:
    for match in _HEAD.finditer(code):
        colon, is_cut = _COLON.search(match[1]), match[2] != "{"
        if not colon and match[2] != UNREAD or is_cut and not is_file:
            continue
        split = colon.start() if colon else len(match[1])
        before, bases = match[1][:split], frozenset(WORD.findall(match[1][split:]))
        name = _CLASS_NAME.search(before.rstrip())
        close = len(code) if is_cut else closing_brace(code, match.end() - 1)
        tail = code[close + 1 : max(code.find(";", close), close + 1)]
        parameters = set(_PARAMETER.findall(f"class{before}"))
        place = (file, match.end())
        if is_expanded:
            noted = _NOTED.match(code, match.end())
            place = (file, int(noted[1])) if noted else None
        yield _Derived(
            name[1] if name else "", tuple(WORD.findall(tail[:200])), bases,
            bool(parameters & bases) or is_cut and not bases, code, match.end(), file, place, is_cut,
        )  # fmt: skip


_Scan = tuple[tuple[_Derived, ...], tuple[tuple[str, tuple[str, ...]], ...]]


@lru_cache(maxsize=8192)  # the trees of all builds share most files
def _scan(code: str, file: str, is_expanded: bool = False, is_file: bool = True) -> _Scan:
    """The classes with bases, and other names for types, each with the words that it stands for."""
    aliases = [(match[1], WORD.findall(match[2])) for match in _USING.finditer(code)]
    for match in _TYPEDEF.finditer(code):
        names, words = declarator_names(match[1]), WORD.findall(match[1])
        aliases += [(name, [word for word in words if word not in names]) for name in names]
    derived = tuple(_derived(code, file, is_expanded, is_file))
    return derived, tuple((name, tuple(words)) for name, words in aliases)


@lru_cache(maxsize=8192)
def _noted(code: str) -> str:
    """The code with the place of every class body in it."""
    return _HEAD.sub(lambda m: f"{m[0]}\x1e{m.end()}\x1e" if m[2] == "{" else m[0], code)


def _only_joined(code: str, file: str) -> _Scan:
    """What shows only when trigraphs and joined lines are read, as a name split over two lines
    does. No compiler is asked about such a class: its place in the file is not known."""
    joined = joined_text(code)
    if joined == code:
        return (), ()
    derived, aliases = _scan(joined, file)
    known = {(one.name, one.bases) for one in _scan(code, file)[0]}
    new = (one for one in derived if (one.name, one.bases) not in known)
    return tuple(replace(one, place=None) for one in new), aliases


def unproven_overriders(
    tree: HeaderTree, target: str, names: Collection[str], shown: Collection[_Place],
    system: tuple[Path, ...] = (),
) -> list[str]:  # fmt: skip
    """The classes that may derive from `target`, over any number of steps, and that mention one of
    `names` or can't be read. `shown` are those that the compilers are asked about: file and start
    of the body. `system` are the folders of headers that are not in the tree."""
    macros = MacroTable.of(tree, system)
    users: dict[str, list[_Derived | str]] = defaultdict(list)
    open_ones: list[_Derived] = []

    def note(scan: _Scan, extra: str = "") -> None:
        derived, aliases = scan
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
        note(_scan(source.code, str(path)))
        note(_only_joined(source.code, str(path)))
        whole = macros.code(tree, path)
        if whole != source.code:
            note(_scan(whole, str(path)))
            note(_only_joined(whole, str(path)))
        if used := macros.shaping(whole):
            for text in expansions(_noted(whole), used):
                note(_scan(text, str(path), True))
    for macro in macros.own:
        if "class" in macro.body or "struct" in macro.body or "typedef" in macro.body:
            note(_scan(macro.body, f"macro {macro.name}", True, False), macro.name)
        for word in words_of(macro.body):
            users[word].append(macro.name)

    pending: list[_Derived | str] = [target, *open_ones]
    seen_names: set[str] = set()
    seen: dict[_Derived, None] = {}
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            if item not in seen_names:
                seen_names.add(item)
                pending += users[item]
        elif item not in seen:
            seen[item] = None
            pending += [item.name, *item.aliases]
    found = {
        f"{one.name or 'a class'} in {Path(one.file).name}"
        for one in seen
        if _is_unproven(one, macros, names, one.place in shown)
    }
    return sorted(found)


def _is_unproven(one: _Derived, macros: MacroTable, names: Collection[str], is_shown: bool) -> bool:
    if not one.is_whole:
        return True
    body = without_strings(one.body)
    words = macros.reach(WORD.findall(body) + WORD.findall(without_strings(joined_text(one.body))))
    if _ODD.search(body) or macros.pastes(words):  # not even its members are known
        return True
    return not is_shown and not words.isdisjoint(names)
