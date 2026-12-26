"""The qualified name in the source that a decorated name stands for, and one that a project wrote.

Both are read into their parts, from the outside in, so that `Weapon::operator==` is compared with
`??8Weapon@@QBA_NABU0@@Z` as a class and an operator. What is in angle brackets is left out, as are
unnamed namespaces: a project seldom writes them, and never in one way.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

from matching.x360_signature import Reader, Unreadable

_SIGNS = {
    "2": " new", "3": " delete", "4": "=", "5": ">>", "6": "<<", "7": "!", "8": "==", "9": "!=", "A": "[]",
    "C": "->", "D": "*", "E": "++", "F": "--", "G": "-", "H": "+", "I": "&", "J": "->*", "K": "/", "L": "%",
    "M": "<", "N": "<=", "O": ">", "P": ">=", "Q": ",", "R": "()", "S": "~", "T": "^", "U": "|", "V": "&&",
    "W": "||", "X": "*=", "Y": "+=", "Z": "-=", "_0": "/=", "_1": "%=", "_2": ">>=", "_3": "<<=", "_4": "&=",
    "_5": "|=", "_6": "^=", "_U": " new[]", "_V": " delete[]",
}  # fmt: skip
# Either of the first two can stand for the other: the linker takes the one for the other.
_MADE = {
    "_E": "deleting destructor", "_G": "deleting destructor", "_9": "vcall", "_D": "vbase destructor",
    "_F": "default constructor closure", "_H": "vector constructor iterator", "_I": "vector destructor iterator",
    "_J": "vector vbase constructor iterator", "_L": "eh vector constructor iterator",
    "_M": "eh vector destructor iterator", "_N": "eh vector vbase constructor iterator", "_O": "copy constructor closure",
}  # fmt: skip
_CONSTRUCTOR, _DESTRUCTOR, _CONVERSION = "0", "1", "B"
_FOR_VARIABLES = {"_E": "dynamic initializer", "_F": "dynamic atexit destructor"}
_ANY = "?"  # a conversion to a type that is not read here
_PLAIN_TYPES = {
    "C": "signed char", "D": "char", "E": "unsigned char", "F": "short", "G": "unsigned short", "H": "int",
    "I": "unsigned int", "J": "long", "K": "unsigned long", "M": "float", "N": "double", "_J": "__int64",
    "_K": "unsigned __int64", "_N": "bool", "_W": "wchar_t",
}  # fmt: skip
_CONVERTED = re.compile(r"[ABEFIJMNQRUV][EFI]*[A-D][A-M](_?[A-Z])")
_OPERATOR = re.compile(
    r"operator\s*(?:(new|delete)\b\s*(\[\s*\])?|(\(\s*\)|\[\s*\]|->\*|<<=|>>=|->|\+\+|--|<<|>>|&&|\|\||[-+*/%&|^=!<>]=|[-+*/%&|^=!<>~,])"
    r"|(?<=\s)([A-Za-z_][^()]*))"
)
_UNNAMED = re.compile(r"\(anonymous(?: namespace)?\)|`anonymous(?: namespace)?'|<unnamed>|\?A0x[0-9A-Fa-f]+|_anonymous_namespace_")
_WORD = re.compile(r"~?\s*[\w$]+")
_QUOTED = re.compile(r"`([^']*)'")


@dataclass(frozen=True)
class SourceName:
    parts: tuple[str, ...]
    is_template: bool = False  # so that several functions can have it

    @property
    def text(self) -> str:
        return "::".join(self.parts)

    def is_named(self, label: SourceName) -> bool:
        """Whether a project that calls a function `label` can mean this one."""
        if self.parts == label.parts:
            return True
        own, theirs = self.parts[-1], label.parts[-1]
        is_open = own == f"operator {_ANY}" and theirs.startswith("operator ") and theirs[9:] not in _PLAIN_TYPES.values()
        return is_open and self.parts[:-1] == label.parts[:-1] and not re.match(r"operator (?:new|delete)\b", theirs)


class _Names(Reader):
    """Also keeps the names, which a digit can repeat."""

    def __init__(self, text: str) -> None:
        super().__init__(text)
        self._names: list[str] = []
        self.is_template = False

    def _keep(self, name: str) -> str:
        if len(self._names) < 10:
            self._names.append(name)
        return name

    def _word(self) -> str:
        start = self.at
        self.until_mark()
        return self.text[start : self.at - 1]

    def fragment(self) -> str:
        """One part of a qualified name; "" for an unnamed namespace."""
        if self.accept("?$"):
            return self._keep(self._instance()[1])
        if self.accept("?A"):
            self.until_mark()
            return self._keep("")
        following = self.text[self.at : self.at + 1]
        if following == "?":  # something inside a function
            raise Unreadable
        if not following.isdigit():
            return self._keep(self._word())
        self.take()
        if int(following) >= len(self._names):
            raise Unreadable
        return self._names[int(following)]

    def _instance(self) -> tuple[str, str]:
        """(code of an operator or "", name) of a template, whose arguments have names of their own."""
        outer, self._names, self.is_template = self._names, [], True
        code = self._code() if self.accept("?") else ""
        name = "" if code else self._keep(self._word())
        self.template_arguments()
        self._names = outer
        return code, name

    def _code(self) -> str:
        first = self.take()
        return first + self.take() if first == "_" else first

    def scope(self) -> list[str]:
        """The scopes from the outside in."""
        found = []
        while not self.accept("@"):
            found.append(self.fragment())
        return [name for name in reversed(found) if name]

    def qualified(self) -> list[str]:
        name = self.fragment()
        return [*self.scope(), name]

    def whole(self) -> list[str]:
        if not self.accept("?"):
            raise Unreadable
        if not self.accept("?"):
            return self.qualified()
        if not self.accept("$"):
            return self._special(self._code())
        code, name = self._instance()
        if code:
            return self._special(code)
        self._keep(name)
        return [*self.scope(), name]

    def _special(self, code: str) -> list[str]:
        if code == "__":
            kind = _FOR_VARIABLES.get("_" + self.take())
            if kind is None:
                raise Unreadable
            self.accept("?")
            return [*self.qualified(), kind]
        scopes = self.scope()
        if code in (_CONSTRUCTOR, _DESTRUCTOR):
            if not scopes:
                raise Unreadable
            return [*scopes, "~" * (code == _DESTRUCTOR) + scopes[-1]]
        if code == _CONVERSION:
            found = _CONVERTED.match(self.text, self.at)
            return [*scopes, f"operator {_PLAIN_TYPES.get(found[1], _ANY) if found else _ANY}"]
        if code in _MADE:
            return [*scopes, _MADE[code]]
        if code not in _SIGNS:
            raise Unreadable
        return [*scopes, "operator" + _SIGNS[code]]


@lru_cache(maxsize=4096)
def decorated_name(name: str) -> SourceName | None:
    """None for a decorated name that is not read here. A name of C is all that there is of it."""
    if not name.startswith("?"):
        return SourceName((name,))
    reader = _Names(name)
    try:
        return SourceName(tuple(reader.whole()), reader.is_template)
    except Unreadable:
        return None


def _behind(text: str, at: int) -> int:
    """Where the angle bracket at `at` closes."""
    depth = 0
    for place in range(at, len(text)):
        depth += (text[place] == "<") - (text[place] == ">")
        if not depth:
            return place + 1
    raise Unreadable


def _operator(found: re.Match[str]) -> str:
    if found[1]:
        return f"operator {found[1]}{'[]' if found[2] else ''}"
    return "operator" + "".join(found[3].split()) if found[3] else "operator " + " ".join(found[4].split())


def _part(text: str, at: int) -> tuple[str, int]:
    """(part, where it ends) of a name as a project writes it."""
    if found := _UNNAMED.match(text, at):
        return "", found.end()
    if (found := _OPERATOR.match(text, at)) and not re.match(r"operator[\w$]", text[at:]):
        return _operator(found), found.end()
    if found := _QUOTED.match(text, at):
        return found[1], found.end()
    if found := _WORD.match(text, at):
        return "".join(found[0].split()), found.end()
    raise Unreadable


def _made(part: str) -> str:
    """What the compiler makes, in one spelling."""
    plain = " ".join(part.replace("_", " ").split())
    plain = re.sub(r"^(?:scalar|vector) (?=deleting destructor$)", "", plain)
    return plain if plain in {*_MADE.values(), *_FOR_VARIABLES.values()} else part


@lru_cache(maxsize=4096)
def labelled_name(label: str) -> SourceName | None:
    """What a project calls a function, with or without its parameters. None if that is no name."""
    if label.startswith("?") and not _UNNAMED.match(label):
        return decorated_name(label)
    parts, at, is_template = [], 0, False
    text = label.strip()
    try:
        while True:
            part, at = _part(text, at)
            if part:
                parts.append(_made(part))
            if text.startswith("<", at):
                at, is_template = _behind(text, at), True
            if not text.startswith("::", at):
                break
            at += 2
    except Unreadable:
        return None
    if not parts or not re.fullmatch(r"\s*(?:\(.*\)\s*(?:const)?\s*)?", text[at:]):
        return None
    return SourceName(tuple(parts), is_template)


def is_same_function(name: str, label: str) -> bool:
    """Whether a project that calls a function `label` can mean the one with this decorated name."""
    if label.startswith("?") and not _UNNAMED.match(label):  # it says the parameters too
        return _unhashed(name) == _unhashed(label)
    own, theirs = decorated_name(name), labelled_name(label)
    return name == label or None not in (own, theirs) and own.is_named(theirs)


def _unhashed(name: str) -> str:
    return re.sub(r"\?A0x[0-9a-fA-F]+", "?A0x", name)
