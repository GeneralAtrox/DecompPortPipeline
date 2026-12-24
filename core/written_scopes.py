"""What a text of C++ declares, each with the namespace or class that it stands in and its place, for
`written_types`: classes, namespaces, and every other name of a type or a namespace, by a `typedef`,
a `using` or a `namespace A = B;`. One name may be another thing in each scope, and ahead of a place
only what was declared before it counts. What a function has inside is no other's, and left out.
"""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from typing import NamedTuple

from core.definition_scan import _SPECIFIERS, _TAGS, _is_name, _is_type, _last_name, _scope_of, _to_member
from core.head_tokens import Tokens, _close, _cut, _outside, _read_clear, _template_lists
from core.symbol_scopes import Path

BASIC = frozenset(
    "void bool char short int long float double signed unsigned wchar_t __int8 __int16 __int32 "
    "__int64".split()
)
CV = ("const", "volatile")
SKIPPED = (_SPECIFIERS - {*CV}) | {"template", '"', "typedef"}
_WIDTHS = {"__int8": "char", "__int16": "short", "__int32": "int", "__int64": "long long"}
_LATE = ("bool", "wchar_t")  # these were no words of the language yet
_TYPEDEF = re.compile(r"\btypedef\b")
_BRACKETS = re.compile(r"[;{}]")
_BRACE = re.compile(r"[{}]")
_OPENS = re.compile(r'\b(?:namespace|class|struct|union|enum)\b|\bextern\s*"')
_SAYS = re.compile(r"\b(?:using|namespace|class|struct|union|enum)\b")
_NUMBER = re.compile(r"(0[xX][\da-fA-F]+|0[0-7]*|[1-9][0-9]*)[uUlL]*", re.ASCII)
_MOST_INT = 0x7FFFFFFF
_ACCESS = frozenset("public private protected virtual".split())
Place = tuple[int, int]  # the number of the reading, and where in that


class Declared(NamedTuple):
    """`kind` is "class", for an enumeration too, "space", "open" for a parameter of a template, or
    "other" for another name: then `base` is the type ahead of the declarator `tail`. A class that
    another is made from is one of these without a name. `index` is which argument of a template a
    parameter stands for, if that can be told."""

    kind: str
    scope: Path
    place: Place
    base: tuple[str, ...] = ()
    tail: tuple[str, ...] = ()
    index: int | None = None


def split(tokens: Tokens) -> list[Tokens]:
    """What stands between the commas."""
    commas = [at for at in _outside(tokens) if tokens[at] == ","]
    return [tokens[start + 1 : end] for start, end in zip([-1, *commas], [*commas, len(tokens)])]


def basic(words: list[str]) -> str:
    """`unsigned short int` as `unsigned short`."""
    kept = [_WIDTHS.get(word, word) for word in words]
    longs = " ".join(kept).split().count("long")
    base = next((one for one in ("void", "bool", "wchar_t", "float", "char", "short") if one in kept), "")
    if "double" in kept:
        return "long double" if longs else "double"
    base = base or " ".join(["long"] * longs) or "int"
    if "unsigned" in kept or base == "char" and "signed" in kept:
        return f"{'unsigned' if 'unsigned' in kept else 'signed'} {base}"
    return base


def number(tokens: Tokens) -> int | None:
    """The value of a whole number, or of one that is shifted; None for all else, and for what is no
    `int` any more, or was none."""
    while tokens[:1] == ["("] and _close(tokens, 0) == len(tokens) - 1:
        tokens = tokens[1:-1]
    if shifts := [at for at in _outside(tokens) if tokens[at] in ("<<", ">>")]:
        value, places = number(tokens[: shifts[-1]]), number(tokens[shifts[-1] + 1 :])
        if value is None or places is None or not (0 <= value <= _MOST_INT and 0 <= places < 32):
            return None
        value = value << places if tokens[shifts[-1]] == "<<" else value >> places
        return value if value <= _MOST_INT else None
    sign = -1 if tokens[:1] == ["-"] else 1
    found = _NUMBER.fullmatch("".join(tokens[sign < 0 :]))
    if not found:
        return None
    value = int(found[1], 16 if "x" in found[1].lower() else 8 if found[1][0] == "0" else 10)
    return sign * value if value <= _MOST_INT else None


def name_end(tokens: Tokens, at: int) -> int:
    """What stands behind the name with its scopes that begins at a place."""
    while at < len(tokens) and _is_name(tokens[at]):
        at += 1
        if tokens[at : at + 1] == ["<"] and (end := _close(tokens, at)):
            at = end + 1
        if tokens[at : at + 1] != ["::"] or tokens[at + 1 : at + 2] == ["*"]:
            break
        at += 1 + (tokens[at + 1 : at + 2] == ["template"])
    return at


def base_end(tokens: Tokens) -> int:
    """Where the declarator behind a type begins."""
    at, has_type, has_words = 0, False, False
    while at < len(tokens):
        token = tokens[at]
        if token in BASIC and not has_type:
            has_words = True
        elif _is_name(token) and not has_type and not has_words:
            at, has_type = name_end(tokens, at), True
            continue
        elif token not in CV and token not in _TAGS and token not in SKIPPED and token != "::":
            break
        at += 1
    return at


class Declarations:
    """All that the readings of a text declare. `bases` are those of each class, and `opened` what
    `using namespace` says in each scope, with the place. `templates` are the classes that take
    arguments, and `varied` the names of those that are something else for some of them."""

    def __init__(self, codes: Iterable[str]) -> None:
        self.named: defaultdict[str, dict[Declared, None]] = defaultdict(dict)
        self.spaces: set[Path] = {()}
        self.bases: defaultdict[Path, list[Declared]] = defaultdict(list)
        self.templates: set[Path] = set()
        self.varied: set[str | None] = set()
        self.opened: defaultdict[Path, list[tuple[Place, tuple[str, ...]]]] = defaultdict(list)
        self.late: set[str] = set()
        for index, code in enumerate(sorted(codes)):
            self._walk(index, code)

    def _walk(self, index: int, code: str) -> None:
        scopes: list[Path] = [()]
        at = start = 0
        while stop := _BRACKETS.search(code, at):
            head, place, at = code[start : stop.start()], (index, stop.start()), stop.end()
            scope, own = scopes[-1], None
            if found := _TYPEDEF.search(head):
                own = self._typedef(code, start + found.end(), scope, index)
            if stop[0] == "}":
                del scopes[max(len(scopes) - 1, 1) :]
            elif stop[0] == ";":
                if not found and _SAYS.search(head):
                    self._statement(head, scope, place)
            elif _OPENS.search(head) and (inside := self._opened(head, scope, place, own)) is not None:
                scopes.append(inside)
            else:
                depth = 1
                while depth and (brace := _BRACE.search(code, at)):
                    depth, at = depth + (1 if brace[0] == "{" else -1), brace.end()
                if depth:
                    return
            start = at

    def _add(self, name: str, one: Declared) -> None:
        self.named[name][one] = None

    def _opened(self, head: str, scope: Path, place: Place, own: str | None) -> Path | None:
        """The scope that a `{` opens, or None if that is no namespace and no class. `own` is what a
        `typedef` calls a class without a name."""
        tokens, is_template = _read_clear(head)
        found, ahead = _scope_of(tokens, is_template), _cut(tokens, ":")
        if found is None:
            if _is_type(ahead, _TAGS) and (name := _last_name(ahead)) and len(name[0]) == 1:
                self._add(name[0][0], Declared("class", scope, place))
            return None
        if found.is_c:
            return scope
        if not found.is_class:
            for name in found.names:
                self._add(name, Declared("space", scope, place))
                if name == "":
                    self.opened[scope].append((place, ("",)))
                scope = (*scope, name)
                self.spaces.add(scope)
            return scope
        names = (own,) if found.names == (None,) else found.names
        if "<" in ahead:  # `struct X<int> {`
            self.varied.add(names[-1])
        if len(names) > 1:  # `struct N::V {`: that of an outer scope, if it is no other name
            fits = (scope[:end] for end in range(len(scope), -1, -1))
            scope = next((one for one in fits if self._is_class((*one, *names))), (*scope, None))
            names = names if None not in scope else (None,)
        elif names != (None,):
            self._add(names[0], Declared("class", scope, place))
        inside = (*scope, *names)
        for one in split(tokens[len(ahead) + 1 :]):
            if base := tuple(token for token in one if token not in _ACCESS):
                self.bases[inside].append(Declared("other", inside, place, base))
        if is_template:
            self.templates.add(inside)
        for name, index in _parameters(head):
            self._add(name, Declared("open", inside, (place[0], -1), index=index))
        return inside

    def _is_class(self, path: Path) -> bool:
        return any(one[:2] == ("class", path[:-1]) for one in self.named.get(path[-1], ()))

    def _statement(self, head: str, scope: Path, place: Place) -> None:
        """What a statement without braces declares, if it is no function or variable."""
        tokens, is_template = _read_clear(head)
        if tokens[:2] == ["using", "namespace"]:
            self.opened[scope].append((place, tuple(tokens[2:])))
        elif len(tokens) > 3 and tokens[0] in ("using", "namespace") and tokens[2] == "=":
            base, tail = tokens[3 : 3 + base_end(tokens[3:])], tokens[3 + base_end(tokens[3:]) :]
            one = Declared("other", scope, place, tuple(base), tuple(tail))
            self._add(tokens[1], Declared("open", scope, place) if is_template else one)
        elif tokens[:1] == ["using"] and len(tokens) > 1:
            self._add(tokens[-1], Declared("other", scope, place, tuple(tokens[1:])))
        elif tokens and tokens[0] in _TAGS and (found := _last_name(_cut(tokens, ":"))):
            if len(found[0]) == 1 and all(one in _TAGS for one in tokens[: found[1]]):
                self._add(found[0][0], Declared("class", scope, place))
                if is_template:
                    self.templates.add((*scope, *found[0]))

    def _typedef(self, code: str, start: int, scope: Path, index: int) -> str | None:
        """What the `typedef` that ends at a place declares, and the name that it gives a class
        without one, which is the first."""
        text = _typedef(code, start)
        if text is None:
            return None
        head, tail, place = _read_clear(text[0])[0], text[1], (index, text[2])
        own = None
        if tail is None:
            at = base_end(head)
            base, tokens = head[:at], head[at:]
            if not tokens and base[-1:] and base[-1] in _LATE:
                self.late.add(base[-1])
        else:
            tokens, ahead = _read_clear(tail)[0], _cut(head, ":")
            if found := _last_name(ahead):
                base = ["struct", *ahead[found[1] :]]
            else:
                own = next((one[0] for one in split(tokens) if len(one) == 1 and _is_name(one[0])), None)
                base = ["struct", own] if own else []
                if own:
                    self._add(own, Declared("class", scope, (index, start)))
        for one in split(tokens):
            if (name := _own_name(one)) and one != [own]:
                self._add(name, Declared("other", scope, place, tuple(base), tuple(one)))
        return own


def _own_name(tokens: Tokens) -> str | None:
    """The name that a declarator gives, which `Box<char>` is not in `(Box<char>::*PM)(int)`."""
    at = 0
    while at < len(tokens):
        if (member := _to_member(tokens, at)) is not None:
            at = member
        elif _is_name(tokens[at]) and tokens[at + 1 : at + 2] != ["::"]:
            return tokens[at]
        at += 1
    return None


def _parameters(head: str) -> set[tuple[str, int | None]]:
    """The parameters that a head names behind a `template`, each with the number of its argument. Of
    two such lists, or of a number that is no `int`, it is not told which value a name has. What
    stands behind a `=` is no parameter."""
    lists, found = list(_template_lists(head)), set()
    for index, one in ((at, _cut(one, "=")) for tokens in lists for at, one in enumerate(split(tokens))):
        names = [token for token in one if _is_name(token)]
        is_told = len(lists) == 1 and one[:1] in (["class"], ["typename"], ["int"]) and len(one) == 2
        # `int (*F)(X x)`: which of the names it is, is not told.
        found |= {(name, index if is_told else None) for name in (names if "(" in one else names[-1:])}
    return found


def _typedef(code: str, start: int) -> tuple[str, str | None, int] | None:
    """The text of the `typedef` that ends at a place: up to its `;`, or to the braces of the type
    in it and from behind them. Then where it ends."""
    depth, opened, closed = 0, None, start
    for found in _BRACKETS.finditer(code, start):
        if found[0] == ";" and not depth:
            head = code[start : found.start()] if opened is None else code[start:opened]
            return head, None if opened is None else code[closed : found.start()], found.start()
        depth += (found[0] == "{") - (found[0] == "}")
        if depth < 0:
            return None
        if found[0] == "{" and opened is None:
            opened = found.start()
        closed = found.end()
    return None
