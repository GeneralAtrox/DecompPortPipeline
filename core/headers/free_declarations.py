"""The declarations of one function without a class, out of headers that may hold thousands of others.

Only the statements at file level that declare the name are taken, with no type, no body and no other
function beside them, and no more of them than a prototype can be chosen from. Macros that stand for
words such as `__declspec(dllexport)` or `extern "C"` are put in place first; those that stand for a type
stay, as their name is what the project writes.
"""
from __future__ import annotations

import re
from collections import OrderedDict
from collections.abc import Callable, Iterable, Iterator, Mapping

from core.headers.parse import _STOP, Decl, closing_brace, squeeze

MAX_LINES, MAX_BYTES = 64, 16 * 1024  # of what is found for one name
MAX_STATEMENT = 4096  # characters of one declaration
MAX_TYPEDEF = 200
MAX_CACHED_BYTES = 8 * 1024 * 1024
_DEFINE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)\b(?!\()((?:\\\n|[^\n])*)", re.MULTILINE)
_WORDS = re.compile(r"\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|(?<![\w#])[A-Za-z_]\w*")
_SPECIFIER = re.compile(  # what no type is part of
    r"\b(?:__declspec|__attribute__|extern|static|inline|__inline|__forceinline"
    r"|__?(?:cdecl|stdcall|fastcall|thiscall))\b|[{}]\s*$"
)
_LINKAGE = re.compile(r"\s*extern\s*\"C(\+\+)?\"\s*")
_ATTRIBUTE = re.compile(r"\b(?:__declspec|__attribute__)\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)")
_NO_FUNCTION = re.compile(r"\s*(?:typedef|using|friend|template|namespace)\b")
_KIND = re.compile(r"(?:class|struct|union|enum)\b")
_DEEPEST = 8  # macros in macros


def specifier_macros(text: str) -> dict[str, str]:
    """Those that the `#define` lines of a text give to words which are no type."""
    return specifiers_among({name: squeeze(body) for name, body in _DEFINE.findall(text)})


def specifiers_among(bodies: Mapping[str, str]) -> dict[str, str]:
    """Of macros without parameters those that stand for nothing or for specifiers, fully expanded."""

    def whole(name: str, around: tuple[str, ...]) -> str:
        def expanded(match: re.Match) -> str:
            inner = match[0]
            is_other = inner in bodies and inner not in around and len(around) < _DEEPEST
            return whole(inner, (*around, inner)) if is_other else inner

        return _WORDS.sub(expanded, bodies[name])

    found = {name: whole(name, (name,)) for name in bodies}
    return {name: body for name, body in found.items() if not body.strip() or _SPECIFIER.search(body)}


def expanded_specifiers(code: str, macros: Mapping[str, str]) -> str:
    return _WORDS.sub(lambda match: macros.get(match[0], match[0]), code) if macros else code


def declarations_of(code: str, named: re.Pattern[str]) -> Iterator[str]:
    """The statements at file level, or in an `extern "C"`, that declare a function of the name, each on
    one line. Of a definition that is its head."""
    around: list[str] = []
    start = at = 0
    has_body = False  # a type or values in braces are part of the statement
    while stop := _STOP.search(code, at):
        at, sign = stop.end(), stop[0]
        if sign[0] in "\"'":
            continue
        head, found = code[start : stop.start()], None
        if sign == "}":
            around, start, has_body = around[:-1], at, False
        elif sign == ";":
            found = None if has_body else head
            start, has_body = at, False
        elif linkage := _LINKAGE.fullmatch(head):
            around.append("" if linkage[1] else 'extern "C" ')
            start = at
        else:
            at = closing_brace(code, stop.start()) + 1
            is_function = "(" in _ATTRIBUTE.sub("", head) and "=" not in head
            if is_function or re.match(r"\s*namespace\b", head):
                found, start, has_body = head, at, False
            else:
                has_body = True
        if found and len(found) <= MAX_STATEMENT and _declares(found, named):
            yield f"{around[-1] if around else ''}{squeeze(found)};"


def _declares(statement: str, named: re.Pattern[str]) -> bool:
    match = named.search(statement)
    before = statement[: match.start()] if match else ""
    return bool(before.strip()) and "=" not in before and not _NO_FUNCTION.match(before)


def named_types(find: Callable[[str], Decl | None], lines: Iterable[str]) -> tuple[str, ...]:
    """What the types in some declarations are, where overloads differ in them: a typedef as it is, and of
    a class or an enumeration only that it is one."""
    found, asked = {}, list(dict.fromkeys(_WORDS.findall(" ".join(lines))))
    for name in asked:
        decl = find(name)
        text = squeeze(decl.source) if decl else ""
        if decl and decl.kind == "typedef" and len(text) <= MAX_TYPEDEF:
            asked += [word for word in _WORDS.findall(text) if word not in asked]
        elif key := _KIND.match(text):
            text = f"{key[0]} {name};"
        else:
            continue
        found[name] = text
    return capped(reversed(found.values()), max_bytes=MAX_BYTES // 4)


def capped(lines: Iterable[str], max_lines: int = MAX_LINES, max_bytes: int = MAX_BYTES) -> tuple[str, ...]:
    """The first lines, each once, for which there is room. None is cut in two."""
    found: dict[str, None] = {}
    for line in lines:
        if line in found:
            continue
        max_bytes -= len(line.encode("utf-8")) + 1
        if max_bytes < 0 or len(found) >= max_lines:
            break
        found[line] = None
    return tuple(found)


class TextCache:
    """What was found last, up to so many bytes of text; what was not asked for the longest goes first."""

    def __init__(self, max_bytes: int = MAX_CACHED_BYTES) -> None:
        self.max_bytes, self.size = max_bytes, 0
        self._known: OrderedDict[str, tuple[tuple[str, ...], int]] = OrderedDict()

    def __len__(self) -> int:
        return len(self._known)

    def get(self, key: str) -> tuple[str, ...] | None:
        if key not in self._known:
            return None
        self._known.move_to_end(key)
        return self._known[key][0]

    def put(self, key: str, lines: tuple[str, ...]) -> tuple[str, ...]:
        """Keeps the lines, unless they are more than all that there is room for, and gives them back."""
        size = len(key) + sum(map(len, lines)) + 64 * (len(lines) + 1)
        self.size -= self._known.pop(key, ((), 0))[1]
        if size <= self.max_bytes:
            self._known[key] = lines, size
            self.size += size
        while self.size > self.max_bytes:
            self.size -= self._known.popitem(last=False)[1][1]
        return lines
