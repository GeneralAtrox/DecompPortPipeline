"""What a whole number in a text of C++ is, for `written_types`: one that is written, that an enumerator
stands for, or that is reckoned from these. All else is not told, nor is what is no `int` any more.
"""
from __future__ import annotations

import re
from collections.abc import Callable

from core.cxx.head_tokens import LESS, MORE, Tokens, _close

_NUMBER = re.compile(r"(0[xX][\da-fA-F]+|0[0-7]*|[1-9][0-9]*)([uUlL]*)", re.ASCII)
_MOST_INT = 0x7FFFFFFF
_DEEPEST = 32  # parentheses in each other
# The greatest number that each kind of a template's parameter surely keeps as it is. An `int` keeps one
# below 0 too. What has another type may be a `bool`, or a pointer, whose 0 MSVC 6.5 writes otherwise.
KEEPS = {"int": _MOST_INT, "wide": _MOST_INT, "short": 0x7FFF, "char": 0x7F, "bool": 1, "value": -1}
_BINDS = (("||",), ("&&",), ("|",), ("^",), ("&",), ("==", "!="), (LESS, MORE, "<=", ">="), ("<<", ">>"),
          ("+", "-"), ("*", "/", "%"))  # fmt: skip
_LEVELS = {sign: level for level, signs in enumerate(_BINDS) for sign in signs}
# The value of the name that begins at a place, or None, and what stands behind it.
Named = Callable[[Tokens, int], "tuple[int | None, int]"]


class _Untold(Exception):
    pass


def number(tokens: Tokens, named: Named | None = None) -> int | None:
    """The value of a whole number. `named` tells that of a name."""
    if len(tokens) == 1 and (found := _NUMBER.fullmatch(tokens[0])):  # alone it may be a `10ul`
        value = _literal(found)
        return value if value <= _MOST_INT else None
    try:
        value, at = _reckoned(tokens, 0, 0, named, 0)
    except _Untold:
        return None
    return value if at == len(tokens) else None


def _literal(found: re.Match[str]) -> int:
    return int(found[1], 16 if "x" in found[1].lower() else 8 if found[1][0] == "0" else 10)


def _checked(value: int | None) -> int:
    if value is None or not -_MOST_INT <= value <= _MOST_INT:
        raise _Untold
    return value


def _operand(tokens: Tokens, at: int, named: Named | None, depth: int) -> tuple[int, int]:
    signs = []
    while tokens[at : at + 1] and tokens[at] in ("-", "+", "~", "!"):
        signs.append(tokens[at])
        at += 1
    token = tokens[at] if at < len(tokens) else ""
    if token == "(" and depth < _DEEPEST and (end := _close(tokens, at)):
        value, last = _reckoned(tokens[at + 1 : end], 0, 0, named, depth + 1)
        if last != end - at - 1:
            raise _Untold
        at = end + 1
    elif found := _NUMBER.fullmatch(token):
        value, at = None if found[2] else _literal(found), at + 1  # an unsigned one is reckoned otherwise
    elif named:
        value, at = named(tokens, at)
    else:
        raise _Untold
    for sign in reversed(signs):
        value = _checked(value)
        value = {"-": -value, "+": value, "~": ~value, "!": int(not value)}[sign]
    return _checked(value), at


def _sign(tokens: Tokens, at: int) -> str:
    """The operator at a place. `&&` and `||` are two tokens each."""
    token = tokens[at] if at < len(tokens) else ""
    return token * 2 if token in ("&", "|") and tokens[at + 1 : at + 2] == [token] else token


def _reckoned(tokens: Tokens, at: int, level: int, named: Named | None, depth: int) -> tuple[int, int]:
    """The value of what begins at a place, with all operators that bind no looser than those of a level."""
    value, at = _operand(tokens, at, named, depth)
    while (found := _LEVELS.get(sign := _sign(tokens, at), -1)) >= level:
        other, at = _reckoned(tokens, at + (2 if sign in ("&&", "||") else 1), found + 1, named, depth)
        value = _checked(_result(sign, value, other))
    return value, at


def _result(sign: str, a: int, b: int) -> int | None:
    """None for what C++98 leaves to the compiler."""
    if sign in ("<<", ">>"):
        return None if a < 0 or not 0 <= b < 32 else a << b if sign == "<<" else a >> b
    if sign in ("/", "%"):
        return None if a < 0 or b <= 0 else a // b if sign == "/" else a % b
    return int({
        "||": bool(a or b), "&&": bool(a and b), "|": a | b, "^": a ^ b, "&": a & b, "==": a == b, "!=": a != b,
        LESS: a < b, MORE: a > b, "<=": a <= b, ">=": a >= b, "+": a + b, "-": a - b, "*": a * b,
    }[sign])  # fmt: skip


def keeps(kinds: set[str], value: int | None) -> bool:
    """Whether a number stays what it is as the argument of a parameter that is one of these kinds."""
    if value is None or "" in kinds or not (most := [KEEPS[kind] for kind in kinds if kind in KEEPS]):
        return False
    return value <= min(most) and (value >= 0 or kinds & KEEPS.keys() == {"int"})
