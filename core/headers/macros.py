"""Macros of headers, and code with them expanded: a class may only be one after that.

`header_parse` reads code as it is written. Here every definition of a macro counts, also one that a
condition leaves out, that another one replaces, or that a system header makes, such as `interface`.
"""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from itertools import chain
from pathlib import Path

from core.headers.index import HeaderTree
from core.headers.parse import Macro, preprocess, squeeze, without_comments
from core.headers.sources import frozen_files, read_text

QUOTED = r'"(?:\\.|[^"\\\n])*"' + r"|'(?:\\.|[^'\\\n])*'"
WORD = re.compile(r"[A-Za-z_]\w*")
_STRING = re.compile(QUOTED)
_DEFINE = re.compile(r"#[ \t]*define[ \t]+(\w+)(\([^)]*\))?((?:\\\n|[^\n])*)")
_CONDITION = re.compile(
    r"^[ \t]*#[ \t]*(if|ifdef|ifndef|elif|else|endif)\b((?:\\\n|[^\n])*)"
    r"(\s*\n[ \t]*#[ \t]*define[ \t]+(\w+))?",
    re.MULTILINE,
)
_PART = re.compile(rf"{QUOTED}|[(),]")
# What a macro must hold to make a class, a base, or a name that is nowhere in the text.
_SHAPES = re.compile(r"\b(?:class|struct|__interface|typedef)\b|##|(?<!:):(?!:)|[{}]")
_PASSES = 6  # each finds the macros that the one before put together with what follows them
_MAX_VARIANTS = 16
_MAX_GROWTH = 4_000_000
_Raw = tuple[str, str]  # parameters and body, as written


def without_strings(text: str) -> str:
    return _STRING.sub('""', text)


@lru_cache(maxsize=65536)
def words_of(text: str) -> frozenset[str]:
    return frozenset(WORD.findall(text))


@lru_cache(maxsize=16384)
def _defines(text: str) -> tuple[tuple[str, _Raw], ...]:
    return tuple((name, (params, body)) for name, params, body in _DEFINE.findall(text))


@lru_cache(maxsize=2)  # the folders of a snapshot never change
def system_macros(folders: tuple[Path, ...]) -> Mapping[str, tuple[_Raw, ...]]:
    """The macros that the headers in these folders define."""
    paths = [path for folder in folders for path in frozen_files(folder)]
    found: dict[str, dict[_Raw, None]] = defaultdict(dict)
    with ThreadPoolExecutor(8) as pool:
        for text in pool.map(read_text, paths):
            for name, raw in _defines(text):
                found[name][raw] = None
    return {name: tuple(raws) for name, raws in found.items()}


@lru_cache(maxsize=65536)
def _macro(name: str, raw: _Raw) -> Macro:
    params = tuple(p.strip() for p in raw[0][1:-1].split(",") if p.strip()) if raw[0] else None
    return Macro(name, params, squeeze(without_comments(raw[1].replace("\\\n", " "))))


@lru_cache(maxsize=16384)
def _conditions(text: str) -> frozenset[str]:
    """The names in the conditions of a header, but for guards: a name that is defined only where
    it was not yet hides nothing, unless there is an `#else` to that."""
    found: set[str] = set()
    guards: list[str | None] = []  # of the conditions that are open
    for match in _CONDITION.finditer(without_comments(text)):
        key, names = match[1], WORD.findall(match[2])
        if key.startswith("if"):
            is_guard = key == "ifndef" and names[:1] == [match[4]]
            guards.append(names[0] if is_guard else None)
            found |= set() if is_guard else set(names)
        elif key == "endif":
            guards[-1:] = []
        else:
            found |= {*names, *filter(None, guards[-1:])}
    return frozenset(found)


@lru_cache(maxsize=4096)
def _code_in_doubt(text: str, given: tuple[Macro, ...], doubt: frozenset[str]) -> str:
    """The code with every branch that hangs on such a name."""
    defines = {macro.name: macro for macro in given}
    return preprocess(text, defines, lambda _: None, doubt.__contains__).code


class MacroTable:
    """All that a name may stand for in the headers of a project, and by flags."""

    def __init__(self, texts: Iterable[str], flags: Iterable[Macro], system: tuple[Path, ...]) -> None:
        self._system, self._flags = system_macros(system), {macro.name: macro for macro in flags}
        self._own: dict[str, dict[Macro, None]] = defaultdict(dict)
        for text in texts:
            if "define" in text:
                for name, raw in _defines(without_comments(text)):
                    self._own[name][_macro(name, raw)] = None
        self._known: dict[str, tuple[Macro, ...]] = {}
        self._shaped: dict[str, bool] = {}
        self._used: dict[str, tuple[tuple[Macro, ...], ...]] = {}

    @classmethod
    def of(cls, tree: HeaderTree, system: tuple[Path, ...]) -> MacroTable:
        """Builds whose flags define no more than numbers share theirs."""
        flags = (m for m in tree.defines.values() if words_of(without_strings(m.body)))
        return _table(tuple(tree.sources.texts.values()), tuple(flags), system)

    @property
    def own(self) -> Iterable[Macro]:
        """Those of the project."""
        return chain.from_iterable(self._own.values())

    def get(self, name: str) -> tuple[Macro, ...]:
        if name not in self._known:
            found = dict(self._own.get(name, ()))
            found |= {_macro(name, raw): None for raw in self._system.get(name, ())}
            if by_flag := self._flags.get(name):
                found[by_flag] = None
            self._known[name] = tuple(found)
        return self._known[name]

    def code(self, tree: HeaderTree, path: Path) -> str:
        """The code of a file. Whether another header was read before it is not known, so where a
        condition asks for a macro that a header defines, every branch counts."""
        text, given = tree.sources.texts[path], tree.defines
        asked = (name for name in _conditions(text) if name not in given)
        if doubt := frozenset(name for name in asked if name in self._own or name in self._system):
            named = words_of(text)
            return _code_in_doubt(text, tuple(m for m in given.values() if m.name in named), doubt)
        return tree.files[path].code

    def reach(self, words: Iterable[str]) -> set[str]:
        """The words, and all that the macros among them stand for."""
        found, pending = set(), list(words)
        while pending:
            word = pending.pop()
            if word not in found:
                found.add(word)
                for macro in self.get(word):
                    pending += words_of(without_strings(macro.body))
        return found

    def pastes(self, words: Iterable[str]) -> bool:
        """Whether one of these macros puts names together."""
        return any("##" in without_strings(m.body) for word in words for m in self.get(word))

    def shaping(self, code: str) -> tuple[tuple[Macro, ...], ...]:
        """The macros behind the names in `code`, if any of them can make a class or a name."""
        if code not in self._used:
            self._used[code] = self._find_shaping(code)
        return self._used[code]

    def _find_shaping(self, code: str) -> tuple[tuple[Macro, ...], ...]:
        used = [word for word in words_of(without_strings(code)) if self.get(word)]
        if not any(self._shapes(word) for word in used):
            return ()
        some = (word for word in sorted(self.reach(used)) if self.get(word))
        # A plain word for another one is followed by `reach` and by the search for users.
        return tuple(self.get(word) for word in some if self._calls(word) or self._shapes(word))

    def _calls(self, name: str) -> bool:
        return any(macro.params is not None for macro in self._own.get(name, ()))

    def _shapes(self, name: str) -> bool:
        if name not in self._shaped:
            macros = (macro for word in self.reach([name]) for macro in self.get(word))
            self._shaped[name] = any(_SHAPES.search(without_strings(m.body)) for m in macros)
        return self._shaped[name]


_table = lru_cache(maxsize=4)(MacroTable)


@lru_cache(maxsize=8192)
def expansions(code: str, macros: tuple[tuple[Macro, ...], ...]) -> tuple[str, ...]:
    """The code with its macros expanded: once with the first definition of each, once with the
    second, and so on."""
    # Other numbers in their place, such as `((line) + 4)`, make no other class.
    varied = (some for some in macros if not all(m.body.startswith("(") for m in some))
    count = min(max(map(len, varied), default=1 if macros else 0), _MAX_VARIANTS)
    found = {}
    for index in range(count):
        chosen = {some[0].name: some[min(index, len(some) - 1)] for some in macros}
        text, token = code, re.compile(rf"{QUOTED}|\b(?:{'|'.join(chosen)})\b")
        for _ in range(_PASSES):
            before, text = text, _expanded(text, chosen, token, frozenset())
            if text == before or len(text) > _MAX_GROWTH:
                break
        found[text] = None
    return tuple(found)


def _expanded(
    text: str, macros: Mapping[str, Macro], token: re.Pattern[str], hidden: frozenset[str]
) -> str:
    pieces, at = [], 0
    for match in token.finditer(text):
        macro = macros.get(match[0])
        if macro is None or match.start() < at or match[0] in hidden:
            continue
        end, arguments = match.end(), []
        if macro.params is not None:
            if (call := _arguments(text, end)) is None:
                continue
            end, arguments = call
            if macro.params and macro.params[-1].endswith("..."):
                fixed, rest = macro.params[:-1], macro.params[-1][:-3].strip() or "__VA_ARGS__"
                macro = Macro(macro.name, (*fixed, rest), macro.body)
                arguments[len(fixed) :] = [",".join(arguments[len(fixed) :])]
        body = _expanded(macro.expand(arguments), macros, token, hidden | {macro.name})
        pieces += (text[at : match.start()], body)
        at = end
    return "".join([*pieces, text[at:]])


def _arguments(text: str, start: int) -> tuple[int, list[str]] | None:
    """The end of a call whose name ends at `start`, and its arguments."""
    opening = re.compile(r"\s*\(").match(text, start)
    if not opening:
        return None
    depth, at, found = 1, opening.end(), []
    for match in _PART.finditer(text, at):
        depth += {"(": 1, ")": -1}.get(match[0], 0)
        if not depth or match[0] == "," and depth == 1:
            found.append(text[at : match.start()].strip())
            at = match.end()
        if not depth:
            return at, found
    return None
