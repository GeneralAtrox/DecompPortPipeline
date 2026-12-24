"""The types that a text of C++ writes, in the form of `symbol_types`, so that they can be compared
with those in a symbol. A name that a `typedef` declares is what that says; one that two of them
declare in different ways, or that the text does not declare at all, is an open ("?", name).

Ahead of a `::` a name can only be a class or a namespace, so there a `typedef int V` elsewhere says
nothing of it. What may be meant there `Types.owners` tells.
"""
from __future__ import annotations

import re
import threading
from collections import defaultdict
from collections.abc import Iterable, Iterator

from core.definition_scan import _SPECIFIERS, _TAGS, _is_name, _last_name, _scope_of, _to_member
from core.head_tokens import Tokens, _close, _cut, _outside, _read
from core.symbol_types import MEMBER, Signature, Type, array, as_parameter, qualified

_BASIC = frozenset(
    "void bool char short int long float double signed unsigned wchar_t __int8 __int16 __int32 "
    "__int64".split()
)
_WIDTHS = {"__int8": "char", "__int16": "short", "__int32": "int", "__int64": "long long"}
_CV = ("const", "volatile")
_SKIPPED = (_SPECIFIERS - {*_CV}) | {"template", '"', "typedef"}
_TYPEDEF = re.compile(r"\btypedef\b")
_BRACKETS = re.compile(r"[;{}]")
_GROUP = r"\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)"
# Not `<class T, class U>`: these are no classes of that name.
_TAGGED = re.compile(
    r"([<,]\s*)?\b(?:class|struct|union|enum)\b\s*(?:(?:_*declspec|__attribute(?:__)?|alignas)\s*"
    rf"{_GROUP}\s*|__(?:single|multiple|virtual)_inheritance\b\s*)*((?:::\s*)?\w+(?:\s*::\s*\w+)*)"
)
_NAMESPACE = re.compile(r"\bnamespace\s+(\w[\w\s:]*)(?:\{|=\s*([\w\s:]+);)")
# A name ahead of a `::`, the arguments of its template, and whether it is known to be this one.
Owner = tuple[str, tuple | None, bool]


def split(tokens: Tokens) -> Iterator[Tokens]:
    """What stands between the commas."""
    commas = [at for at in _outside(tokens) if tokens[at] == ","]
    for start, end in zip([-1, *commas], [*commas, len(tokens)]):
        yield tokens[start + 1 : end]


def _basic(words: list[str]) -> Type:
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


class Types:
    """The types that a text declares, and reads."""

    def __init__(self, codes: Iterable[str]) -> None:
        """`codes` are the readings of the text, without comments, its literals empty."""
        # Of a `typedef`, the type and what stands around the name.
        self.meant: defaultdict[str, set[tuple[tuple[str, ...], tuple[str, ...]]]] = defaultdict(set)
        self.tagged: set[str] = set()
        self.namespaces: set[str] = {""}  # one without a name has this
        self.renamed: defaultdict[str, set[tuple[str, ...]]] = defaultdict(set)  # `namespace A = B::C;`
        self.known: dict[str, Type] = {}
        self.lock = threading.RLock()
        written: set[tuple[str, str | None]] = set()
        for code in codes:
            for ahead, names in _TAGGED.findall(code):
                self.tagged.update([] if ahead else re.findall(r"\w+", names)[-1:])
            for names, meant in _NAMESPACE.findall(code):
                names = re.findall(r"\w+", names)
                if meant:
                    self.renamed[names[-1]].add(tuple(re.findall(r"\w+", meant)))
                else:
                    self.namespaces.update(names)
            written.update(filter(None, (_typedef(code, one.end()) for one in _TYPEDEF.finditer(code))))
        for head, tail in written:
            self._declare(_read(head)[0], None if tail is None else _read(tail)[0])
        self.known.clear()  # what was read before all were there

    def _declare(self, head: Tokens, tail: Tokens | None) -> None:
        """What `typedef head;` or, of a type with braces, `typedef head {...} tail;` declares."""
        if tail is None:
            at = self._base(head)[1]
            head, tail = head[:at], head[at:]
            if not tail and head[-1:] and head[-1] in ("bool", "wchar_t"):  # there was none yet
                self.meant[head[-1]].add((tuple(head[:-1]), ()))
        else:
            own = [one for one in _cut(head, ":") if _is_name(one)][-1:]  # without a tag, its first name
            own = own or [one[0] for one in split(tail) if len(one) == 1 and _is_name(one[0])][:1]
            head = ["struct", *own] if own else []
        for one in split(tail):
            names = (a for a, b in zip(one, [*one[1:], ""]) if _is_name(a) and b != "::")
            if name := next(names, None):
                self.meant[name].add((tuple(head), tuple(one)))

    def of(self, name: str) -> Type:
        """What a name without its scopes is."""
        with self.lock:
            if name not in self.known:
                self.known[name] = "?", name  # if it leads back here
                found = self._told(name)
                found |= {("C", ((name, None),))} if name in self.tagged else set()
                if len(found) == 1 and (one := found.pop()) is not None:
                    self.known[name] = one
            return self.known[name]

    def _told(self, name: str) -> set[Type]:
        """What each `typedef` of a name says."""
        return {
            self.declared(self._base(list(base))[0], list(one)) for base, one in self.meant.get(name, ())
        }

    def _owner(self, name: str, arguments: tuple | None) -> set[tuple[tuple[Owner, ...], bool]]:
        """What a name ahead of a `::` may stand for, and whether a `typedef` says so."""
        is_known = name in self.tagged or name in self.namespaces
        found = {(((name, arguments, True),), False)} if is_known else set()
        found |= {(tuple((one, None, True) for one in path), True) for path in self.renamed.get(name, ())}
        for one in self._told(name) if arguments is None else ():
            one = one[2] if one is not None and one[0] == "Q" else one
            if one is None or one[0] == "?":
                found.add((((name, None, False),), True))
            elif one == ("C", ((name, None),)):  # `typedef struct V V;`
                found.add((((name, None, True),), False))
            elif one[0] == "C":
                found.add((tuple((*part, True) for part in one[1]), True))
        return found or {(((name, arguments, False),), False)}

    def is_class(self, name: str) -> bool:
        """Whether a name ahead of a `::` is that of a class, and of no namespace."""
        return name in self.tagged and name not in self.namespaces

    def owners(self, names: Iterable[tuple[str | None, tuple | None]]) -> set[tuple[Owner, ...]]:
        """What the scopes ahead of a name may be. Those ahead of another name of a class only say where
        that is declared, so they are not known to be the class's own."""
        paths: set[tuple[Owner, ...]] = {()}
        with self.lock:
            for name, arguments in names:
                told = {(((None, None, False),), False)} if name is None else self._owner(name, arguments)
                paths = {
                    (*((a, b, c and not is_other) for a, b, c in path), *found)
                    for path in paths for found, is_other in told
                }  # fmt: skip
        return paths

    def scopes(self, text: str) -> tuple[tuple[str | None, tuple | None, bool], ...]:
        """The names in the heads around a function, as in `namespace N { struct X<int>`, and of each
        whether it is that of a class. None is a class without a name."""
        found: list[tuple[str | None, tuple | None, bool]] = []
        for head in filter(str.strip, text.split("{")):
            tokens, is_template = _read(head)
            scope = _scope_of(tokens, is_template)
            if scope is None or scope.is_c:
                continue
            tokens = _cut(tokens, ":")
            while tokens[-1] in ("final", "sealed", "abstract"):
                tokens = tokens[:-1]
            if None in scope.names or not (last := _last_name(tokens)):
                found += ((name, None, scope.is_class) for name in scope.names)
                continue
            names, _ = self._names(tokens, last[1] + (tokens[last[1]] == "::"))
            found += ((*one, scope.is_class) for one in names)
        return tuple(found)

    def _base(self, tokens: Tokens) -> tuple[Type, int]:
        """The type ahead of a declarator, and where that begins."""
        words, qualifiers, base, at, is_tagged = [], [], None, 0, False
        while at < len(tokens):
            token = tokens[at]
            if token in _CV:
                qualifiers.append(token)
            elif token in _TAGS:
                is_tagged = True
            elif token in _BASIC and not base:
                words.append(token)
            elif _is_name(token) and not base and not words:
                names, at = self._names(tokens, at)
                base = "C", names
                if names[-1][1] is None and not is_tagged:
                    found = self.of(names[-1][0])
                    base = base if found == ("C", names[-1:]) else found
                continue
            elif token not in _SKIPPED and token != "::":
                break
            at += 1
        if words:
            base = _basic(words)
            if (word := next((one for one in words if one in self.meant), None)):
                base = "?", word  # a `bool` from before there was one
        return qualified(tuple(qualifiers), base), at

    def _names(self, tokens: Tokens, at: int) -> tuple[tuple[tuple[str, tuple | None], ...], int]:
        """The name with its scopes at a place, and what stands behind it."""
        found = []
        while at < len(tokens) and _is_name(tokens[at]):
            name, arguments, at = tokens[at], None, at + 1
            if tokens[at : at + 1] == ["<"] and (end := _close(tokens, at)):
                arguments, at = self.arguments(tokens[at + 1 : end]), end + 1
            found.append((name, arguments))
            if tokens[at : at + 1] != ["::"] or tokens[at + 1 : at + 2] == ["*"]:
                break
            at += 1
        return tuple(found), at

    def arguments(self, tokens: Tokens) -> tuple[Type, ...]:
        """Those of a template."""
        return tuple(
            ("N", int(one[-1]) * (-1 if len(one) > 1 else 1))
            if one and one[-1].isdigit() and one[:-1] in ([], ["-"]) else self.type(one)
            for one in split(tokens) if one
        )  # fmt: skip

    def type(self, tokens: Tokens) -> Type:
        base, at = self._base(tokens)
        return self.declared(base, tokens[at:])

    def declared(self, base: Type, tokens: Tokens) -> Type:
        """What a declarator makes of the type ahead of it; None if this can't be read."""
        at = 0
        while base is not None and at < len(tokens):
            if (member := _to_member(tokens, at)) is not None:
                base, at = MEMBER, member
            elif tokens[at] in ("*", "&"):
                base = "P" if tokens[at] == "*" else "R", base
            elif tokens[at] in _CV:
                base = qualified((tokens[at],), base)
            elif tokens[at] not in _SPECIFIERS:
                break
            at += 1
        rest, inner = tokens[at:], None
        if rest and _is_name(rest[0]):
            rest = rest[1:]
        elif rest[:1] == ["("] and (end := _close(rest, 0)):
            inside = rest[1:end]
            is_declarator = inside and (inside[0] in ("*", "&", "(") or inside[0] in _SPECIFIERS - {*_CV})
            if is_declarator or _to_member(inside, 0) is not None:
                rest, inner = rest[end + 1 :], inside
            elif len(inside) == 1 and _is_name(inside[0]):  # `(h)`: a name or a type
                return None
        behind: list[tuple] = []
        while rest:
            end = _close(rest, 0) if rest[0] in ("(", "[") else None
            if end is None:
                return None
            length = int(rest[1]) if end == 2 and rest[1].isdigit() else None
            behind.append(("A", length) if rest[0] == "[" else ("F", self.parameters(rest[1:end])))
            rest = rest[end + 1 :]
        for kind, told in reversed(behind):
            base = array(told, base) if kind == "A" else ("F", base, told)
        return base if inner is None else self.declared(base, inner)

    def parameters(self, tokens: Tokens) -> tuple[Type, ...]:
        """Those between the parentheses of a function."""
        found = []
        while tokens[-3:] == [".", ".", "."]:
            tokens, found = tokens[:-3], ["..."]
        tokens = tokens[:-1] if tokens[-1:] == [","] else tokens
        ahead = [as_parameter(self.type(_cut(one, "="))) for one in split(tokens)] if tokens else []
        return (*(() if ahead == ["void"] else ahead), *found)

    def signature(self, scopes: str, tokens: Tokens, name: str, is_instance: bool,
                  result: Tokens | None) -> Signature | None:  # fmt: skip
        """That of the function `name` with this head, or None if it is not found there. `scopes`
        are the heads around it, and `result` is what a conversion gives. A friend is of no class."""
        word = name.removeprefix("~")
        for at, token in enumerate(_cut(tokens, ":")):
            if token == "=":  # what follows is the value of a parameter
                break
            if token != word or (name != word) != (tokens[max(at - 1, 0)] == "~"):
                continue
            arguments, end = None, at + 1
            if tokens[end : end + 1] == ["<"] and (close := _close(tokens, end)):
                arguments, end = self.arguments(tokens[end + 1 : close]), close + 1
            while tokens[end : end + 1] == [")"]:
                end += 1
            if tokens[end : end + 1] != ["("] or not (close := _close(tokens, end)):
                continue
            ahead = (one[:2] for one in self.scopes(scopes) if not (one[2] and "friend" in tokens))
            names = self._around(tokens[: at - (name != word)])
            return Signature(
                (*ahead, *names, (name, arguments)),
                self.parameters(tokens[end + 1 : close]), "const" in tokens[close + 1 : close + 3],
                is_instance or arguments is not None, result and self.type(result),
            )  # fmt: skip
        return None

    def _around(self, tokens: Tokens) -> tuple[tuple[str, tuple | None], ...]:
        """The scopes that are written ahead of a name, `X<int>::` and the like."""
        if tokens[-1:] != ["::"]:
            return ()
        for start in range(len(tokens)):
            found, end = self._names(tokens, start)
            if found and end == len(tokens):  # the first has the most of them
                return found
        return ()


def _typedef(code: str, start: int) -> tuple[str, str | None] | None:
    """The text of the `typedef` that ends at a place: up to its `;`, or to the braces of the type
    in it and from behind them."""
    depth, opened, closed = 0, None, start
    for found in _BRACKETS.finditer(code, start):
        if found[0] == ";" and not depth:
            head = code[start : found.start()] if opened is None else code[start:opened]
            return head, None if opened is None else code[closed : found.start()]
        depth += (found[0] == "{") - (found[0] == "}")
        if depth < 0:
            return None
        if found[0] == "{" and opened is None:
            opened = found.start()
        closed = found.end()
    return None
