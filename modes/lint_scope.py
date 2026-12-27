"""What a source has at file scope: helpers of its own that the compiler puts into their callers, and variables that
stand for nothing but the place that they take."""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field

from modes.lint_text import Finding, Function, Word, closing, line_of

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


def declarators(words: list[Word], begin: int) -> Iterator[tuple[int, int]]:
    """Commas in parameter lists, attributes, array bounds and initializers are nested."""
    pos = begin
    while pos < len(words):
        token = words[pos].text
        if token in (";", "{", "}"):
            break
        if token in ("(", "["):
            pos = closing(words, pos)
        elif token == ",":
            yield begin, pos
            begin = pos + 1
        pos += 1
    yield begin, min(pos, len(words))


@dataclass
class FileNames:
    """Names introduced by completed file-scope declarations, in source order."""

    types: set[str]
    values: set[str] = field(default_factory=set)
    volatile: set[str] = field(default_factory=set)

    def nested(self) -> FileNames:
        return FileNames(self.types.copy(), self.values.copy(), self.volatile.copy())

    def declare(self, words: list[Word], begin: int, end: int) -> None:
        if begin >= end:
            return
        first = words[begin].text
        if first == "using":
            if begin + 2 < end and words[begin + 2].text == "=":
                self._alias(words[begin + 1].text, [w.text for w in words[begin + 3:end]])
            return
        if first in ("struct", "class", "enum", "union") and end == begin + 2:
            return  # a forward declaration introduces no variable
        base = []
        for lo, hi in declarators(words, begin):
            part = [w.text for w in words[lo:hi]]
            stop = next((i for i, t in enumerate(part) if t in ("(", "[", "=")), len(part))
            # A callback's name, including an array of callbacks, is inside (*name ...).
            if part[stop:stop + 1] == ["("] and "*" in part[stop + 1:stop + 3]:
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
                self._alias(name, base + prefix)
            else:
                self.values.add(name)

    def _alias(self, name: str, specifiers: list[str]) -> None:
        self.types.add(name)
        self.values.discard(name)
        if "volatile" in specifiers or self.volatile.intersection(specifiers):
            self.volatile.add(name)
        else:
            self.volatile.discard(name)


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
