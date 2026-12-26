"""What a source has at file scope: helpers of its own that the compiler puts into their callers, and variables that
stand for nothing but the place that they take."""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

from modes.lint_text import Finding, Function, line_of

_BRACE = re.compile(r"[{}]")
_OPEN_SCOPE = re.compile(r"\bnamespace\b[^()=]*$|\bextern\s*(?:\"[^\"]*\")?\s*$")
_DUMMY = re.compile(r"\b(?:g_|s_|_)*(?:[Uu]nused\w*|[Dd]ummy\d*|[Uu]nreferenced\w*|[Bb]ss_?[Pp]adding\w*)(?!\w)")
# What stands before the name of a variable, and after it. `(` opens arguments only before a value.
_TYPE = re.compile(r"[\w\s:<>*&,\[\]]*[\w>*&]\s*(?<![\w])", re.ASCII)
_GOES_ON = re.compile(r"\s*(?:[\[=,;]|\(\s*[-\d\"'&.])")
_NO_VARIABLE = re.compile(r"\s*(?:extern|typedef|using|friend|return|goto|template)\b|\s*(?:class|struct|union|enum)\s+\w+\s*$")
_ADDRESS_COMMENT = re.compile(r"\s*//.*\b0x[0-9a-fA-F]{6,}\b")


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
        if first < 2 or not _ADDRESS_COMMENT.match(lines[first - 2]):
            text = f"{found[0]}: a variable that stands for nothing"
            yield Finding("dummy-declaration", line_of(view, found.start()), text)
