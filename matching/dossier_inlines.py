"""What a dossier shows of code that is there already: functions with their bodies in a header,
macros with parameters, and matched functions near the one that is asked for."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Collection, Iterator, Sequence

from core.headers.parse import closing_brace, squeeze, without_comments
from matching.cxx_source import FunctionSource, SourceError

MAX_NEIGHBOR_BYTES = 700
MAX_HINT_BYTES = 150
MAX_NEIGHBORS = 2
MAX_NEIGHBORS_READ = 24
MAX_ACCESSORS = 6


def clip(text: str, limit: int) -> str:
    data = text.encode("utf-8", "replace")
    if len(data) <= limit:
        return data.decode("utf-8")
    return data[: limit - 3].decode("utf-8", "ignore") + "…"


_STOP = re.compile(r"""[;{}]|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'""")
_DIRECTIVE = re.compile(r"^[ \t]*#(?:\\\n|[^\n])*", re.MULTILINE)
_MACRO = re.compile(r"^[ \t]*#[ \t]*define[ \t]+(\w+\([^)\n]*\))((?:\\\n|[^\n])*)", re.MULTILINE)
_LABEL = re.compile(r"^(?:\s*(?:public|protected|private)\s*:(?!:))+")
_SCOPE = re.compile(r"\b(?:class|struct|union|namespace)\b\s*(?:[A-Z][A-Z0-9_]+\s+(?=\w))?(\w*)[^()=]*$")
_CALLED = re.compile(r"(?:(\w+)\s*::\s*)?(operator\s*(?:\(\s*\)|[^\s(]+(?:\s*\*)?)|~\s*\w+|\w+)\s*(?=\()")
_SPECIFIERS = re.compile(r"\b(?:inline|virtual|__inline|__forceinline)\s+")
_INITIALIZERS = re.compile(r"(\)\s*(?:const\s*)?):(?!:).*", re.DOTALL)


@dataclass(frozen=True)
class InlineFunction:
    """A function that has its body in a header. `signature` names its class."""

    scope: str
    signature: str
    body: str


def inline_functions(code: str) -> Iterator[InlineFunction]:
    """Every function with a body in declarations without comments, over however many lines."""
    code = _DIRECTIVE.sub(lambda found: " " * len(found[0]), code)
    start = at = 0
    around: list[str] = []
    while stop := _STOP.search(code, at):
        at = stop.end()
        if stop[0][0] in "\"'":
            continue
        head = _LABEL.sub("", code[start : stop.start()])
        if stop[0] == "{" and (scope := _SCOPE.search(head) or re.search(r'extern\s*"C"\s*()$', head)):
            around.append(scope[1])
        elif stop[0] == "{":
            close = closing_brace(code, stop.start())
            at, name = close + 1, _CALLED.search(head)
            if close == len(code):  # the text was cut
                return
            if not name or "=" in head[: name.start()] or re.search(r"\benum\b", head):
                continue  # the values of an enum or a variable, which end with a `;`
            scope = name[1] or next(filter(None, reversed(around)), "")
            head = _INITIALIZERS.sub(r"\1", head)
            if scope and not name[1]:
                head = f"{head[: name.start(2)]}{scope}::{head[name.start(2) :]}"
            yield InlineFunction(scope, _SPECIFIERS.sub("", squeeze(head)), squeeze(code[stop.end() : close]))
        elif stop[0] == "}":
            around = around[:-1]
        start = at


def inline_hint(one: InlineFunction, limit: int = MAX_HINT_BYTES) -> str:
    """The signature and how the body begins, on one line of up to `limit` bytes."""
    lead = clip(one.signature, limit - 50)
    return f"{lead} {{ {clip(one.body, limit - len(lead.encode()) - 5)} }}" if one.body else f"{lead} {{}}"


def macro_hint(call: str, body: str) -> str:
    """`call` is the macro with its parameters."""
    return clip(f"#define {call} {squeeze(body)}", MAX_HINT_BYTES)


def accessors(types: Sequence[str]) -> list[str]:
    """The inline functions and the macros with parameters that the lines on types hold."""
    text = without_comments("\n".join(types))
    found = [inline_hint(one) for one in inline_functions(text)]
    found += [macro_hint(*macro) for macro in _MACRO.findall(text)]
    return list(dict.fromkeys(found))[:MAX_ACCESSORS]


def golden_neighbors(
    source: str, target: str, matched: Collection[str], limit: int = MAX_NEIGHBOR_BYTES
) -> tuple[str, ...]:
    """Up to two short functions of a source file as examples for `target`. Only functions that
    are `matched` are taken; those of the same class first, then the longest that are not cut."""
    scope, found = target.rpartition("::")[0], []
    names = sorted(set(matched) - {target}, key=lambda name: (name.rpartition("::")[0] != scope, name))
    for name in names[:MAX_NEIGHBORS_READ]:
        try:
            function = FunctionSource(source, name)
        except (SourceError, StopIteration):
            continue
        code = function.span(function.first, function.end_at)
        if len(code.encode("utf-8")) <= limit:
            found.append((name.rpartition("::")[0] != scope, -len(code), code))
    return tuple(code for *_, code in sorted(found)[:MAX_NEIGHBORS])
