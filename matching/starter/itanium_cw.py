"""Small non-template starter signatures. Ordinary mangling omits the return type."""
from __future__ import annotations

import re
from typing import NamedTuple

from matching.starter.declarator import read_parameter

_BUILTINS = {
    "v": "void", "b": "bool", "c": "char", "a": "signed char", "h": "unsigned char",
    "s": "short", "t": "unsigned short", "i": "int", "j": "unsigned int", "l": "long",
    "m": "unsigned long", "x": "long long", "y": "unsigned long long", "f": "float",
    "d": "double", "e": "long double", "w": "wchar_t", "z": "...",
}


class Decoded(NamedTuple):
    name: str
    params: tuple[str, ...]
    const: bool


def _identifier(text: str) -> tuple[str, str]:
    size = re.match(r"[1-9][0-9]{0,4}", text)
    if not size:
        raise ValueError
    end = size.end() + int(size[0])
    name = text[size.end():end]
    if end > len(text) or not name.isidentifier():
        raise ValueError
    return name, text[end:]


def _type(text: str) -> tuple[str, str]:
    if text[0].isdigit():
        return _identifier(text)
    code, rest = text[0], text[1:]
    if code in "PRKV":
        inner, rest = _type(rest)
        return inner + {"P": "*", "R": "&", "K": " const", "V": " volatile"}[code], rest
    return _BUILTINS[code], rest


def itanium(symbol: str) -> Decoded | None:
    if not symbol.startswith("_Z"):
        return None
    text, names, params = symbol[2:], [], []
    const = text.startswith("NK")
    try:
        if text.startswith("N"):
            text = text[1 + const:]
            while not text.startswith("E"):
                name, text = _identifier(text)
                names.append(name)
            text = text[1:]
        else:
            name, text = _identifier(text)
            names.append(name)
        if not text or not names:
            return None
        if text != "v":
            while text:
                kind, text = _type(text)
                if kind == "void" or kind == "..." and text:
                    return None
                params.append(kind)
    except (ValueError, IndexError, KeyError, RecursionError):
        return None
    return Decoded("::".join(names), tuple(params), const)


def inferred_prototype(symbol: str, display: str):
    from matching.starter.names import codewarrior_parameters
    from matching.starter.signature import Prototype

    if decoded := itanium(symbol):
        display, types, const = decoded
    else:
        types = codewarrior_parameters(symbol)
        if types is None or any("(" in t for t in types):
            return None
        if not all(part.isidentifier() for part in display.split("::")):
            return None
        const = "CF" in symbol.rpartition("__")[2]
    # As with the decompiler draft, the result and implicit receiver are hypotheses.
    return Prototype("int", display, tuple(read_parameter(t) for t in types),
                     "const" if const else "", "::" in display, origin="the symbol (return type assumed int)")
