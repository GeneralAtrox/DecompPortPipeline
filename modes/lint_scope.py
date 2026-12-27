"""What a source has at file scope: helpers of its own that the compiler puts into their callers, and variables that
stand for nothing but the place that they take."""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from typing import Generic, TypeVar

from modes.lint_text import CONTROL, HEADERS, Finding, Function, Word, closing, declarators, line_of, statement_end

_BRACE = re.compile(r"[{}]")
_OPEN_SCOPE = re.compile(r"\bnamespace\b[^()=]*$|\bextern\s*(?:\"[^\"]*\")?\s*$")
_DUMMY = re.compile(r"\b(?:g_|s_|_)*(?:[Uu]nused\w*|[Dd]ummy\d*|[Uu]nreferenced\w*|[Bb]ss_?[Pp]adding\w*)(?!\w)")
# What stands before the name of a variable, and after it. `(` opens arguments only before a value.
_TYPE = re.compile(r"[\w\s:<>*&,\[\]]*[\w>*&]\s*(?<![\w])", re.ASCII)
_GOES_ON = re.compile(r"\s*(?:[\[=,;]|\(\s*[-\d\"'&.])")
_NO_VARIABLE = re.compile(r"\s*(?:extern|typedef|using|friend|return|goto|template)\b|\s*(?:class|struct|union|enum)\s+\w+\s*$")
# `// BW1W120 null BW1M119 00c4f1a0 (Release)`: an address without `0x` stands alone, or in a comment of nothing but
# versions, each with what it has there. So no date and no size is one, nor a word of hex letters.
_BARE = r"(?=[a-fA-F]*\d)[0-9a-fA-F]{8}\b"
_VERSION, _MODULE = r"(?:[A-Za-z]+\d[\w.]*|mac):?\s+", r"(?:\s*\([^()]*\))?"
_NOWHERE = rf"{_VERSION}(?:null|inlined|purecall)\b{_MODULE}"
_PLACE = rf"{_VERSION}{_BARE}{_MODULE}"
_ADDRESS_COMMENT = re.compile(
    rf"\s*//(?:.*\b0x[0-9a-fA-F]{{6,}}\b|\s*(?:{_BARE}|(?:{_NOWHERE}\s+)*{_PLACE}(?:\s+(?:{_PLACE}|{_NOWHERE}))*)\s*$)"
)
_ABOVE = re.compile(r"\s*(?://|/\*(?:(?!\*/).)*\*/\s*$|#\s*(?:if|ifdef|ifndef|elif|else|endif)\b)")


def file_scope(view: str) -> str:
    """The code without all that stands inside braces, in its place. A namespace and `extern "C"` are no braces."""
    out, stack, at = [], [], 0
    for brace in _BRACE.finditer(view):
        text = view[at : brace.start()]
        out.append(text if all(stack) else re.sub(r"[^\n]", " ", text))
        at = brace.end()
        if brace[0] == "{":
            out.append("{" if all(stack) else " ")
            head = view[max(view.rfind(mark, 0, brace.start()) for mark in ";{}") + 1 : brace.start()]
            stack.append(bool(_OPEN_SCOPE.search(head)))
        else:
            if stack:
                stack.pop()
            out.append("}" if all(stack) else " ")
    rest = view[at:]
    return "".join(out) + (rest if all(stack) else re.sub(r"[^\n]", " ", rest))


_T = TypeVar("_T")


class Bindings(Generic[_T]):
    """Visible names and the declarations owned by each open scope.

    Snapshots remain usable for lookups at earlier source positions. Named scopes
    export only their own declarations. Reopening one imports its qualified names.
    """

    def __init__(self, initial: dict[str, _T]):
        self.visible = initial
        self.owned: dict[str, _T] = {}
        self.parents: list[tuple[str | None, dict[str, _T], dict[str, _T]]] = []

    def define(self, name: str, value: _T) -> None:
        self._publish({name: value})

    def _publish(self, additions: dict[str, _T]) -> None:
        self.owned.update(additions)
        self.visible = {**self.visible, **additions}
        # A name may already be qualified inside its own namespace or record.
        for owner, _, _ in reversed(self.parents):
            if owner is None:
                break
            if owner:
                additions = {owner + "::" + k: v for k, v in additions.items()}
                self.visible.update(additions)

    def enter(self, name: str | None, method: str = "") -> None:
        self.parents.append((name, self.visible, self.owned))
        self.owned = {}
        if owner := name or method:
            for part in owner.split("::"):
                prefix = part + "::"
                imported = {k[len(prefix):]: v for k, v in self.visible.items() if k.startswith(prefix)}
                self.visible = {**self.visible, **imported}

    def leave(self) -> None:
        if not self.parents:
            return
        exported = self.owned
        name, self.visible, self.owned = self.parents.pop()
        if name is not None and exported:
            prefix = name + "::" if name else ""
            self._publish({prefix + k: v for k, v in exported.items()})


SPECIFIERS = frozenset(
    "static extern const volatile mutable register thread_local inline constexpr constinit typedef typename".split()
)


def qualified(tokens: list[str]) -> list[str]:
    """Coalesce qualified names while preserving declarators and expression operators."""
    result = []
    for token in tokens:
        if token == "::":
            if result and result[-1] not in SPECIFIERS and (result[-1].isidentifier() or "::" in result[-1]):
                result[-1] += token
            else:
                result.append(token)
        elif result and result[-1].endswith("::"):
            result[-1] += token
        else:
            result.append(token)
    return result


class FileNames(Bindings[str]):
    """Types, volatile storage aliases and values visible at a declaration."""

    def __init__(self, types: Iterable[str]):
        super().__init__(dict.fromkeys(types, "type"))
        self.statement_ends: list[int] = []
        self.headers: dict[int, int] = {}
        self.initializers: dict[int, int] = {}

    def track(self, words: list[Word], begin: int, i: int, heads: dict[int, str], bodies: dict[int, Function]) -> int:
        """Update visible bindings and return the start of the current declaration."""
        token, at = words[i]
        if token in HEADERS and i + 1 < len(words) and words[i + 1].text == "(":
            self.enter(None)
            self.statement_ends.append(statement_end(words, i))
            self.headers[closing(words, i + 1)] = i
        elif i in self.headers:
            header = self.headers.pop(i)
            if words[header].text != "for" and any(w.text in ("=", "{") for w in words[header + 2:i]):
                self.declare(words, header + 2, i)
            return i + 1
        elif token in ("struct", "class", "enum", "union") and i + 1 < len(words):
            if words[i + 1].text.isidentifier():
                self.define(words[i + 1].text, "type")
        elif token == "{":
            fn = bodies.get(at)
            if words[begin].text == "enum":
                self._enumerators(words, begin, i)
            elif not fn and at not in heads and i > begin and (
                words[i - 1].text.isidentifier() or words[i - 1].text in ("=", "]")
            ):
                # Resume the same declaration after a braced initializer, including later names.
                self.initializers[closing(words, i)] = begin
            self.enter(heads.get(at), fn.name.rpartition("::")[0] if fn else "")
            if fn:
                for name in fn.declarations:
                    if fn.binding(name, at):
                        self.define(name, "value")
        elif token == "}":
            self.leave()
        elif token == ";":
            self.declare(words, begin, i)
        while self.statement_ends and self.statement_ends[-1] == i:
            self.statement_ends.pop()
            self.leave()
        if token == "}":
            return self.initializers.pop(i, i + 1)
        if token in (";", "{", "else") or token == ":" and words[i - 1].text in ("private", "public", "protected"):
            return i + 1
        return begin

    def _enumerators(self, words: list[Word], begin: int, brace: int) -> None:
        scoped = words[begin + 1].text in ("class", "struct")
        tag = words[begin + 1 + scoped].text
        for lo, hi in declarators(words, brace + 1):
            if lo < hi and (name := words[lo].text).isidentifier():
                if not scoped:
                    self.define(name, "value")
                if tag.isidentifier():
                    self.define(tag + "::" + name, "value")

    def declare(self, words: list[Word], begin: int, end: int) -> None:
        if begin < end and words[begin].text == "for":
            begin += 2
        while begin + 1 < end:
            if words[begin].text in ("alignas", "_Alignas", "__declspec", "__attribute__") and words[begin + 1].text == "(":
                begin = closing(words, begin + 1) + 1
            elif words[begin].text == words[begin + 1].text == "[":
                begin = closing(words, begin) + 1
            else:
                break
        if begin >= end:
            return
        first = words[begin].text
        if first in CONTROL or not first.isidentifier() or self.visible.get(first) == "value":
            return
        if first == "using":
            if begin + 2 < end and words[begin + 2].text == "=":
                self._alias(words[begin + 1].text, [w.text for w in words[begin + 3:end]])
            return
        if first in ("struct", "class", "enum", "union") and end == begin + 2:
            return  # a forward declaration introduces no variable
        base = []
        for lo, hi in declarators(words, begin, end):
            part = [w.text for w in words[lo:hi]]
            stop = next((i for i, t in enumerate(part) if t in ("(", "[", "{", "=")), len(part))
            # A callback's name, including an array of callbacks, is inside (*name ...).
            group = part[stop:stop + 1] == ["("] and "*" in part[stop + 1:stop + 3]
            if group and closing(words, lo + stop) + 1 < hi:
                pos = part.index("*", stop) + 1
                while pos < len(part) and part[pos] in ("*", "const", "volatile", "("):
                    pos += 1
            else:
                pos = stop - 1
            if not 0 <= pos < len(part) or not part[pos].isidentifier() or lo == begin and pos == 0:
                continue
            name, prefix = part[pos], part[:pos]
            if first == "typedef":
                if lo == begin:
                    split = next((i for i, t in enumerate(prefix) if t in ("*", "&", "(")), pos)
                    base, prefix = prefix[:split], prefix[split:]
                self._alias(name, base + prefix + part[pos + 1:])
            else:
                self.define(name, "value")

    def _alias(self, name: str, specifiers: list[str]) -> None:
        """Keep pointee qualifiers on ordinary pointers, excluding function signatures."""
        spec = qualified(specifiers)
        stop = next((i for i, t in enumerate(spec) if t in ("(", "[")), len(spec))
        if spec[stop:stop + 1] == ["("]:
            # The return type and parameters do not qualify a callback pointer.
            end = closing([Word(t, 0) for t in spec], stop)
            group = spec[stop + 1:end]
            suffix = spec[end + 1:end + 2]
            if "*" in group[:2] and suffix == ["("]:
                spec = group
            elif "*" in group[:2] and suffix == ["["]:
                spec = spec[:stop] + group  # pointer to an array
            else:
                spec = []
        else:
            spec = spec[:stop]
        volatile = any(t == "volatile" or self.visible.get(t.lstrip(":")) == "volatile" for t in spec)
        self.define(name, "volatile" if volatile else "type")


def _prototypes(outer: str) -> Iterator[tuple[str, list[str]]]:
    """(name, words before it) of each function that is declared at file scope without a body."""
    for statement in re.split(r"[{}]", outer):
        for one in statement.split(";")[:-1]:
            before = re.findall(r"\w+", one.partition("(")[0]) if "(" in one else []
            if before:
                yield before[-1], before[:-1]


def free_inlines(view: str, defined: Iterable[Function], words: set[str]) -> Iterator[Finding]:
    """`static inline int Clamp(int k) {...}` in a source. The original's helpers stand in a header, which other files
    see too; one that only this source has was made to get the bytes of its caller."""
    outer = file_scope(view)
    declared = {name for name, said in _prototypes(outer) if not words.isdisjoint(said)}
    for function in defined:
        if "::" in function.name or outer[function.offset].isspace():
            continue
        start = max(outer.rfind(mark, 0, function.offset) for mark in ";{}") + 1
        said = set(re.findall(r"\w+", outer[start : function.offset]))
        if function.name in declared or not said.isdisjoint(words):
            text = f"{function.name}: an inline function that no other file sees; the original's are in headers"
            yield Finding("foreign-inline", line_of(view, function.offset), text)


def has_address(lines: Sequence[str], first: int) -> bool:
    """Whether a comment above line `first` says the address of what is declared there. Between the two may stand other
    comments, one for each version, and the guards of a version; a blank line or code ends the search."""
    for line in reversed(lines[: first - 1]):
        if not _ABOVE.match(line):
            return False
        if _ADDRESS_COMMENT.match(line):
            return True
    return False


def dummies(whole: str, view: str) -> Iterator[Finding]:
    """`static int UnusedStatic;`. One with the address that the original has it at is no dummy."""
    lines, outer = whole.split("\n"), file_scope(view)
    for found in _DUMMY.finditer(outer):
        start = max(outer.rfind(mark, 0, found.start()) for mark in ";{}") + 1
        before = outer[start : found.start()]
        if not _TYPE.fullmatch(before) or not _GOES_ON.match(outer, found.end()):
            continue  # a use of it, a part of another name, or a function
        if _NO_VARIABLE.match(before + (found[0] if outer[found.end() :].lstrip()[:1] == ";" else " x x")):
            continue
        first = line_of(view, start + len(before) - len(before.lstrip()))
        if not has_address(lines, first):
            text = f"{found[0]}: a variable that stands for nothing"
            yield Finding("dummy-declaration", line_of(view, found.start()), text)
