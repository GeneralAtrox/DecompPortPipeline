"""One function declarator, read from the outside in: `void (*(*Get(int a))(int))(char);` is `Get`, which
takes an `int a`, with `void (*(*` ahead of it and `)(int))(char)` behind it.

Every sign of the text has to have its place. What is left over, such as a macro that nobody expanded,
means that the text is no declaration that can be read here, and None is said, not a part of it.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import NamedTuple

from core.headers.members import KEYWORDS
from core.headers.parse import split_commas, squeeze
from core.cxx.symbol_types import Type

NOT_OUTSIDE = re.compile(  # what a definition outside of its class or header does not repeat
    r"\bextern\s*\"[^\"]*\"\s*|\b(?:virtual|static|explicit|friend|extern|inline|__inline|__forceinline)\b\s*"
    r"|\b__declspec\s*\((?:[^()]|\([^()]*\))*\)\s*|\b__attribute__\s*\(\((?:[^()]|\([^()]*\))*\)\)\s*"
    r"|\bDP_V\w*\s*\([^()]*\)\s*|\b(?:public|protected|private)\s*:(?!:)"
)
_HOW = r"__?(?:cdecl|stdcall|fastcall|thiscall)|WINAPI|CALLBACK|APIENTRY"
CALLING = re.compile(rf"\b(?:{_HOW})\b\s*")
_CV = r"(?:const|volatile)\b"
_POINTER = re.compile(  # what is ahead of a name in parentheses: `*`, `**const`, `__stdcall *`, `Hut::*`
    rf"\s*(?:(?:{_HOW})\b\s*|\w+\s*::\s*)*(?:[*&]\s*(?:(?:{_CV}|(?:{_HOW})\b)\s*)*)+"
)
_NAME = re.compile(r"\s*((?:\w+\s*::\s*)*(?:operator\b(?:\s*\(\s*\)|[^(]*)|(?:~\s*)?[A-Za-z_]\w*))\s*(?=\()")
_OWN_NAME = re.compile(r"((?:\w+\s*::\s*)*(?:operator\b.*|(?:~\s*)?\b[A-Za-z_]\w*))\s*$")
_BEHIND = re.compile(r"\s*((?:\b(?:const|volatile)\b\s*|\bthrow\s*\([^()]*\)\s*)*)")
_END = re.compile(r"\s*(?:\b(?:override|final)\b\s*)*(?:=\s*0\s*)?;?\s*")
_ARRAY = re.compile(r"(?:\s*\[[^\]]*\])+\s*$")
_WORD = re.compile(r"[A-Za-z_]\w*(?:\s*::\s*\w+)*|\S")
_KEYS = frozenset("const volatile struct class union enum typename".split())
_BUILT_IN = frozenset(
    "void bool char short int long float double signed unsigned wchar_t __int8 __int16 __int32 __int64".split()
)
_IGNORED = _KEYS | {"near", "far", "__unaligned"}


@dataclass(frozen=True)
class Parameter:
    """`before` and `after` its name; `kind` is its type in the symbol, None where that says nothing."""

    before: str
    name: str = ""
    after: str = ""
    kind: Type = None

    @property
    def text(self) -> str:
        sign = "" if not self.name or self.before.endswith(("*", "&", "(", " ")) else " "
        sign = " " if self.name and re.search(r"[\w>][*&]+$", self.before) and "(" not in self.before else sign
        return f"{self.before}{sign}{self.name}{self.after}"


class Head(NamedTuple):
    """`before` + `after` is the type of what the function gives, `calling` how it is called itself."""

    before: str
    calling: str
    name: str
    parameters: str
    behind: str
    after: str


def _closing(text: str, opening: int) -> int:
    """The `)` or `]` of what opens there, or -1."""
    depth = 0
    for at in range(opening, len(text)):
        depth += (text[at] in "([") - (text[at] in ")]")
        if not depth:
            return at
    return -1


def _parentheses(text: str) -> Iterator[int]:
    """Every `(` that is in no other one, and in no arguments of a template."""
    depth = angles = 0
    for at, letter in enumerate(text):
        if letter == "(" and not depth and not angles:
            yield at
        depth += (letter == "(") - (letter == ")")
        if letter == "<" and not depth:
            angles += 1
        elif letter == ">" and angles and not depth:
            angles -= 1


def _is_plain_type(text: str) -> bool:
    """Whether that is one type, with one name or built-in words. In `MY_API int` are two names."""
    while text != (text := re.sub(r"<[^<>]*>", "", text)):
        pass
    if re.search(r"[^\w\s:*&(]", text):
        return False
    core = re.match(r"[^*&(]*", text)[0]
    words = [word for word in _WORD.findall(core) if word not in _IGNORED]
    named = [word for word in words if word not in _BUILT_IN]
    return len(named) == 1 == len(words) or bool(words) and not named


def read_head(text: str, owner: str = "") -> Head | None:
    """The declaration of a function, without what a definition elsewhere leaves out; `owner` is its class.
    It ends with its `;` or with the text. None for all else, and for one of which any part is not
    understood."""
    text = squeeze(NOT_OUTSIDE.sub("", text))
    if text.startswith("template"):
        return None
    start = re.search(r"\boperator\b", text)  # its own signs are no declarator's
    opening = next(_parentheses(text[: start.start()] if start else text), -1)
    before, at = "", 0
    pointer = _POINTER.match(text, opening + 1) if opening >= 0 else None
    if not pointer:
        found = _direct(text)
    else:  # `type (*`, as often as there is a parenthesis more
        while pointer:
            at = pointer.end()
            inner = re.compile(r"\s*\(").match(text, at)
            pointer = _POINTER.match(text, inner.end()) if inner else None
        name = _NAME.match(text, at)
        found = (text[:at], name[1], name.end()) if name else None
    if found is None:
        return None
    before, name, opening = found
    closing = _closing(text, opening)
    if closing < 0:
        return None
    behind = _BEHIND.match(text, closing + 1)
    after = _suffix(text, behind.end(), before.count("(") if at else 0)
    if after is None or not _END.fullmatch(text, after):
        return None
    before, calling = _own_calling(before.strip(), bool(at))
    if bool(before) == _is_special(name, owner) or before and not _is_plain_type(before):
        return None
    name = re.sub(r"\s*::\s*|~\s+", lambda one: one[0].strip(), name.strip())
    suffix = squeeze(text[behind.end() : after])
    return Head(before, calling, name, text[opening + 1 : closing], squeeze(behind[1]), suffix)


def _direct(text: str) -> tuple[str, str, int] | None:
    """`type name(`: what is ahead of the name, the name, and where its parameters open."""
    start = re.search(r"(?:\w+\s*::\s*)*\boperator\b", text)
    if start:
        name = _NAME.match(text, start.start())
        return (text[: start.start()], name[1], name.end()) if name else None
    opening = next(_parentheses(text), -1)
    name = _OWN_NAME.search(text[:opening]) if opening > 0 else None
    return (text[: name.start()], name[1], opening) if name else None


def is_conversion(name: str) -> bool:
    """Whether a name is one such as `operator int`."""
    sign = re.search(r"\boperator\b\s*(.*)$", name)
    return bool(sign) and re.match(r"(?!(?:new|delete)\b)[A-Za-z_]", sign[1]) is not None


def _is_special(name: str, owner: str) -> bool:
    """A constructor, a destructor or a conversion, ahead of which stands no type."""
    return is_conversion(name) or "operator" not in name and ("~" in name or name.split(":")[-1].strip() == owner)


def _suffix(text: str, at: int, depth: int) -> int | None:
    """Where the declarator ends that is open `depth` times: each `)` may have parameters or lengths behind it."""
    for _ in range(depth):
        closed = re.compile(r"\s*\)\s*").match(text, at)
        if not closed:
            return None
        at = closed.end()
        if text[at : at + 1] not in ("(", "["):
            return None
        while text[at : at + 1] in ("(", "["):
            if (end := _closing(text, at)) < 0:
                return None
            at = re.compile(r"\s*").match(text, end + 1).end()
    return at


def _own_calling(before: str, is_around: bool) -> tuple[str, str]:
    """How the function is called, and what is ahead of it without that. Behind the last `*` it is the
    function's own in `void (__stdcall *__cdecl Get())()`."""
    start = max(before.rfind("*"), before.rfind("&")) + 1 if is_around else 0
    own = before[start:]
    calling = "" if not (called := CALLING.search(own)) or "thiscall" in called[0] else called[0].strip()
    return squeeze(before[:start] + CALLING.sub("", own)), calling


def read_parameter(text: str, kind: Type = None) -> Parameter:
    """One of a list, without its default value."""
    text = squeeze(re.sub(r"=.*$", "", text, flags=re.DOTALL))
    if text == "...":
        return Parameter(text)
    opening = next(_parentheses(text), -1)
    if opening >= 0:
        at, pointer = opening, _POINTER.match(text, opening + 1)
        while pointer:
            at = pointer.end()
            inner = re.compile(r"\s*\(").match(text, at)
            pointer = _POINTER.match(text, inner.end()) if inner else None
        if at > opening:  # `(*const name)(int)`, or `(*(*name)(int))(int)`
            named = re.compile(r"\s*([A-Za-z_]\w*)").match(text, at)
            name = named[1] if named and named[1] not in KEYWORDS else ""
            end = named.end() if name else at
            return Parameter(text[: named.start(1) if name else at], name, text[end:], kind)
        named = re.compile(r"(.*[\w\s*&>])\b([A-Za-z_]\w*)\s*").fullmatch(text, 0, opening)  # `int name(int)`
        if named and named[2] not in KEYWORDS and not set(_WORD.findall(named[1])) <= _KEYS:
            return Parameter(named[1].rstrip(), named[2], text[opening:], kind)
        return Parameter(text, "", "", kind)
    lengths = _ARRAY.search(text)
    after = lengths[0].strip() if lengths else ""
    core = text[: lengths.start()] if lengths else text
    parts = _WORD.findall(core)
    is_named = len(parts) > 1 and re.fullmatch(r"\w+", parts[-1]) and parts[-1] not in KEYWORDS
    if is_named and not set(parts[:-1]) <= _KEYS:
        return Parameter(core[: core.rindex(parts[-1])].rstrip(), parts[-1], after, kind)
    return Parameter(core.rstrip(), "", after, kind)


def parameter_list(text: str) -> list[Parameter]:
    """What stands between the parentheses of a function's head."""
    parts = split_commas(text)
    return [] if [part.strip() for part in parts] == ["void"] else [read_parameter(part) for part in parts]
