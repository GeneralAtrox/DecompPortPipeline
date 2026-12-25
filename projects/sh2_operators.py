"""Brackets, operators and lists in the tokens of C, as `sh2_reader.py` walks through them."""
from __future__ import annotations

from typing import Iterator, Sequence

from projects.sh2_c_text import Token
from projects.sh2_declared import OPEN, behind, text_at

_LONG_OPERATORS = {"==", "!=", "<=", ">=", "&&", "||", "<<", ">>", "->", "++", "--", "+=", "-=", "*=",
                   "/=", "%=", "&=", "|=", "^=", "<<=", ">>="}  # fmt: skip
# What these give is a number, also of two pointers
NUMBER_OPERATORS = {"-", "==", "!=", "<", "<=", ">", ">=", "&&", "||"}
_BEFORE_OPERAND = ("(", "*", "&", "+", "-", "!", "~")


def inside(tokens: Sequence[Token], at: int) -> Sequence[Token]:
    """What the bracket that opens at `at` holds."""
    end = behind(tokens, at)
    is_closed = end - at > 1 and tokens[end - 1].text == {"(": ")", "[": "]", "{": "}"}[tokens[at].text]
    return tokens[at + 1 : end - is_closed]


def pieces(tokens: Sequence[Token], mark: str) -> Iterator[Sequence[Token]]:
    """`tokens` between each `mark` that is in no bracket."""
    start = at = 0
    while at < len(tokens):
        if tokens[at].text == mark:
            yield tokens[start:at]
            start = at + 1
        at = behind(tokens, at) if tokens[at].text in OPEN else at + 1
    if start < len(tokens):
        yield tokens[start:]


def text_kind(tokens: Sequence[Token], at: int) -> str:
    return tokens[at].kind if at < len(tokens) else ""


def colon(tokens: Sequence[Token], at: int) -> int:
    """Where the `:` of the `case` at `at` is, behind any that belong to a `?`."""
    asked = 0
    while at < len(tokens):
        if tokens[at].text == ":" and not asked:
            break
        asked += (tokens[at].text == "?") - (tokens[at].text == ":")
        at = behind(tokens, at) if tokens[at].text in OPEN else at + 1
    return at


def is_member(tokens: Sequence[Token], at: int) -> bool:
    """Whether `.` or `->` stands in front of `at`. `a-->b` is `a-- > b`."""
    at -= 1
    if at < 1 or tokens[at].text != ">" or not tokens[at].is_joined:
        return at >= 0 and tokens[at].text == "."
    first = at
    while first > 0 and tokens[first - 1].text == "-" and tokens[first].is_joined:
        first -= 1
    return (at - first) % 2 == 1


def operator_at(tokens: Sequence[Token], at: int) -> str:
    """The longest operator that begins at `at`. Each of its marks is a token here."""
    text = text_at(tokens, at)
    for token in tokens[at + 1 : at + 3]:
        if not token.is_joined or text + token.text not in _LONG_OPERATORS:
            break
        text += token.text
    return text


def behind_operator(tokens: Sequence[Token], at: int) -> int:
    """Where the operand behind the operator at `at` begins."""
    if text_kind(tokens, at) == "mark":
        at += len(operator_at(tokens, at)) // len(tokens[at].text)
    while text_kind(tokens, at) == "mark" and tokens[at].text not in _BEFORE_OPERAND:
        at += 1  # `a ? : b`, or something that is no C
    return at
