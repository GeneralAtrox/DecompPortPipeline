"""Which `<` and `>` in the head of a declaration in C++ are brackets, and which compare, for
`head_tokens`. No name is looked up: a sign is what it can be where it stands. Ahead of a list of
arguments there is a name; a number that is compared stands between two operands; and in a list a `>`
that is in no parentheses always closes it. What a declaration says ahead of a `=` compares nothing.

Each place is read once, from the last bracket back, so that the time grows with the length of a head.
"""
from __future__ import annotations

import re
from collections.abc import Iterator

_TYPE_OF = frozenset("decltype typeof __typeof __typeof__".split())  # these give a type
_WITH_GROUP = frozenset(
    "__declspec _declspec __attribute__ __attribute throw noexcept alignas __pragma".split()
) | _TYPE_OF
_CLASS = frozenset("class struct union".split())
_TAGS = _CLASS | {"enum"}
_CONTROL = frozenset("if for while switch catch return else do try case default goto".split())
_SPECIFIERS = frozenset(
    "inline __inline _inline __inline__ __forceinline static extern virtual explicit friend typename "
    "const volatile mutable register constexpr auto __cdecl _cdecl __stdcall _stdcall __fastcall "
    "_fastcall __thiscall asm __asm".split()
)
_BASIC = frozenset(
    "void bool char short int long float double signed unsigned wchar_t __int8 __int16 __int32 "
    "__int64 _Bool".split()
)
_KEYWORDS = _CONTROL | _SPECIFIERS | _WITH_GROUP | _BASIC | frozenset(
    "class struct union enum template using namespace typedef sizeof new delete "
    "__except __finally __try final override".split()
)  # fmt: skip
Tokens = list[str]

# A place, what is known there, what closes the bracket around, and whether that has parameters.
_Step = tuple[int, str, str, bool]
_CLOSERS = {"(": ")", "[": "]", "<": ">"}
_WORD = re.compile(r"[^\W\d]")
_OF_VALUES = frozenset("+ - / % | ^ ! ~ ? == != <= >= <<".split())  # no type has one of these
_OF_TYPES = _SPECIFIERS | _TAGS
_NONE = frozenset()
# What the part of a list or of a declaration that a sign stands in is: a type or a declarator, a
# parameter of a template that stands for a type, its default, which declares nothing, a value, or as
# yet either.
_TYPE, _NAMED, _ALONE, _VALUE, _EITHER = "type", "named", "alone", "value", "either"


def _is_name(token: str) -> bool:
    return token not in _KEYWORDS and _WORD.match(token) is not None


class Angles:
    """The brackets of a head. A `>>` in the tokens is a shift: two that close are two tokens.
    `ends` has every place where each bracket may close, and `listed` the same of a `(` as the one that
    the parameters of a function stand in."""

    def __init__(self, tokens: Tokens) -> None:
        self.tokens = [*tokens, ""]  # nothing is behind the last
        self.types = {
            name for key, name, sign in zip(tokens, tokens[1:], tokens[2:])
            if key in ("class", "typename") and sign in (",", ">", "=") and _is_name(name)
        }  # fmt: skip
        self.ends: dict[int, tuple[int, ...]] = {}
        self.listed: dict[int, tuple[int, ...]] = {}
        self.told: dict[_Step, tuple[int, ...]] = {}
        for at in range(len(tokens) - 1, -1, -1):
            if tokens[at] in _CLOSERS:
                self.ends[at] = self._walk(at + 1, _CLOSERS[tokens[at]], self._is_template(at))
            if tokens[at] == "(":
                self.listed[at] = self._walk(at + 1, ")", True)

    def is_whole(self, start: int = 0) -> bool:
        """Whether all from a place on can be read as declarations with no `>>` that closes."""
        return bool(self._walk(start, "", False))

    def template_end(self, at: int) -> int | None:
        """Where the `<` behind a `template` closes, if a declaration follows: in doubt where that can be read
        to its end, and rather not ahead of a `::`, which mostly goes on with a name in the list."""
        ends = [end for end in self.ends.get(at, ()) if self._begins_declaration(end + 1)]
        ends.sort(key=lambda end: self.tokens[end + 1] == "::")
        return next((end for end in ends if len(ends) > 1 and self.is_whole(end + 1)), ends[0] if ends else None)

    def _begins_declaration(self, at: int) -> bool:
        """Whether the declaration of a template may begin there. `S::*` has no type ahead of it."""
        behind = at
        while _is_name(self.tokens[behind]):
            behind += 1
            if self.tokens[behind] == "<" and self.ends.get(behind):
                behind = self.ends[behind][0] + 1
            if self.tokens[behind] != "::":
                break
            behind += 1
            if self.tokens[behind] == "*":
                return False
        return _WORD.match(self.tokens[at]) is not None or self.tokens[at] in ("::", "~", "")

    def _is_template(self, at: int) -> bool:
        """Whether the `<` at a place has parameters behind it, and not arguments."""
        return self.tokens[at] == "<" and self.tokens[max(at - 1, 0)] == "template"

    # --- one bracket --------------------------------------------------------------------------

    def _walk(self, start: int, closer: str, has_parameters: bool) -> tuple[int, ...]:
        """The places where what begins at a place may end: at its `closer`, or if there is none at the
        end of all. What is in brackets of its own is passed over at once. Two brackets that lead to the same
        place in the same state go on alike, so that is read only once."""
        first = start, self._begun(start, closer, has_parameters), closer, has_parameters
        pending: list[tuple[_Step, list[_Step]]] = [] if first in self.told else [(first, self._behind(first))]
        while pending:
            step, behind = pending[-1]
            if later := next((one for one in behind if one not in self.told), None):
                pending.append((later, self._behind(later)))
                continue
            self.told[pending.pop()[0]] = self.told.get(step, ()) or tuple(
                sorted({end for one in behind for end in self.told[one]})
            )
        return self.told[first]

    def _behind(self, step: _Step) -> list[_Step]:
        """With what the reading goes on. Where the bracket closes, that is all there is to tell."""
        at, state, closer, has_parameters = step
        if self.tokens[at] == closer and (closer != ">" or self._may_close(at, state)):
            self.told[step] = (at,)
            return []
        if at == len(self.tokens) - 1:
            return []
        steps = dict.fromkeys(self._steps(at, state, closer, has_parameters))
        return [(end, later, closer, has_parameters) for end, later in steps]

    def _begun(self, at: int, closer: str, has_parameters: bool) -> str:
        """What is known of a part of a list that begins at a place."""
        if has_parameters and closer == ")":
            return _TYPE
        if has_parameters:
            words = self.tokens[at : at + 3]
            is_type = words[0] in ("class", "typename") and (
                words[1] in (",", ">", "=", ".") or words[2:] in ([","], [">"], ["="])
            )
            return _NAMED if is_type or words[0] == "template" else _TYPE
        return {"": _TYPE, "]": _VALUE}.get(closer, _EITHER)

    def _may_close(self, at: int, state: str) -> bool:
        before = self.tokens[at - 1]
        return self._is_operand(at - 1) if state == _VALUE else before not in _OF_VALUES | {",", "="}

    def _is_operand(self, at: int) -> bool:
        """Whether a value may end with the token at a place."""
        token = self.tokens[at] if at >= 0 else ""
        return token in (")", "]", '"', "'") or token[:1].isdigit() or _is_name(token) and token not in self.types

    def _begins_operand(self, at: int, closer: str) -> bool:
        """Whether a value may begin there. In a list of a template nothing is read through a pointer."""
        token, behind = self.tokens[at], self.tokens[min(at + 1, len(self.tokens) - 1)]
        if token in _BASIC or token in self.types:
            return behind in ("(", "::")
        if token in ("*", "&"):
            return closer != ">"
        return token in ("(", "-", "+", "~", "!", "::", '"', "'", "sizeof") or token[:1].isdigit() or _is_name(token)

    def _steps(self, at: int, state: str, closer: str, has_parameters: bool) -> Iterator[tuple[int, str]]:
        """Where to go on behind the token at a place, and what is known there."""
        token = self.tokens[at]
        if token == "<":
            yield from self._opened(at, state)
        if token in ("<", ">", ">>"):  # as a sign between two values
            is_free = token != ">" or closer != ">"
            if is_free and state in (_VALUE, _EITHER) and self._is_operand(at - 1):
                if self._begins_operand(at + 1, closer):
                    yield at + 1, _VALUE
        elif token in ("(", "["):  # behind a type or a declarator are no values, but in a `throw(...)`
            is_list = token == "(" and state not in (_VALUE, _EITHER) and self.tokens[at - 1] not in _WITH_GROUP
            yield from ((end + 1, state) for end in (self.listed if is_list else self.ends)[at])
        elif token in (")", "]"):
            return
        elif token == ",":
            if state != _VALUE or self._is_operand(at - 1):
                yield at + 1, self._begun(at + 1, closer, has_parameters)
        elif token == "=":
            if closer in (")", "") or has_parameters and state != _VALUE:
                is_type = not closer and self.tokens[0] in ("using", "namespace")
                yield at + 1, _ALONE if state == _NAMED else _TYPE if is_type else _VALUE
        elif token == ":" and not closer or token == ";":  # bases, or the width of a member
            yield at + 1, _EITHER
        elif (later := self._after(at, state, closer == ">" and (not has_parameters or state == _ALONE))) is not None:
            yield at + 1, later

    def _opened(self, at: int, state: str) -> Iterator[tuple[int, str]]:
        """Behind the list that a `<` opens, if it does."""
        is_template = self._is_template(at)
        if not is_template and not _is_name(self.tokens[at - 1] if at else ""):
            return
        for end in self.ends[at]:
            behind = self.tokens[end + 1]
            if is_template:  # a declaration follows
                if self._begins_declaration(end + 1):
                    yield end + 1, _TYPE if state == _EITHER else state
            elif behind in ("::", "("):
                yield end + 1, state
            elif state != _VALUE and behind not in _OF_VALUES and not behind[:1].isdigit() and behind != "<":
                yield end + 1, _TYPE if state == _EITHER else state

    def _after(self, at: int, state: str, is_argument: bool) -> str | None:
        """What is known behind a word, a number or an operator, or None if it can't stand there."""
        token, behind = self.tokens[at], self.tokens[at + 1]
        is_second = self._is_operand(at - 1) and self.tokens[at - 1] != ")"
        if _is_name(token):
            ahead = _BASIC | {">"} | self.types | ({"*", "&"} if state in (_TYPE, _ALONE) else _NONE)
            is_second |= is_argument and at > 0 and self.tokens[at - 1] in ahead
            if not is_second or token[0] == "_" or state != _VALUE and behind in ("::", "<"):
                return state
            return None if state == _VALUE or is_argument else _TYPE if state == _EITHER else state
        if token[:1].isdigit() or token == "sizeof" or token in _BASIC - {"void"} and behind == "(" and state != _TYPE:
            if state in (_VALUE, _EITHER):
                return None if is_second else _EITHER if token in _BASIC and state == _EITHER else _VALUE
            return None if is_argument and token not in _BASIC else state
        if token in _BASIC or token in _OF_TYPES:
            if state == _VALUE or token in _TAGS and is_argument and not _WORD.match(behind):
                return None
            return _TYPE if state == _EITHER else state
        if token in _OF_VALUES:
            if state in (_VALUE, _EITHER):
                return _VALUE
            return None if is_argument else state
        return state
