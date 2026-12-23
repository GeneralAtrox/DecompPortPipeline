"""The function that a decorated symbol names, as the source writes it."""
from __future__ import annotations

import re

from matching.cxx_source import SourceError
from matching.cxx_types import TypedFunction

_MWCC = re.compile(r"(?P<name>\w+?)__(?:Q\d(?P<many>(?:\d+[A-Za-z_]\w*)+?)|(?P<one>\d+\w+?))?C?F\w*$")


def function_name(symbol: str) -> str:
    """`T::f` for `?f@T@@QAEXXZ`, `f__1TFv` and `T::f`; `f` for `_f`, `_f@8` and `f__Fi`."""
    if symbol.startswith("??") or symbol.startswith("__") and "@" not in symbol:
        raise SourceError(f"{symbol} is not an ordinary function")
    if symbol.startswith("?"):
        name, _, _ = symbol[1:].partition("@@")
        return "::".join(reversed(name.split("@")))
    if found := _MWCC.fullmatch(symbol):
        scopes, rest = [], found["many"] or found["one"] or ""
        while size := re.match(r"\d+", rest):
            end = size.end() + int(size[0])
            scopes.append(rest[size.end() : end])
            rest = rest[end:]
        return "::".join([*scopes, found["name"]])
    if "::" in symbol:
        return symbol
    return re.sub(r"@\d+$", "", symbol[1:] if symbol[0] in "_@" else symbol)


def find_function(text: str, symbol: str) -> TypedFunction:
    """The definition of a symbol. Enclosing namespaces may be left out, as the source does."""
    scopes = function_name(symbol).split("::")
    failure = None
    for start in range(len(scopes)):
        try:
            return TypedFunction(text, "::".join(scopes[start:]))
        except SourceError as error:
            failure = failure or error
    raise failure
