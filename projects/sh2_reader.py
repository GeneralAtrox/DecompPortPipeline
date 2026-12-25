"""Reads the declarations, statements and values of an SH-2 source file in their order, and finds
the functions that it declares or calls although neither it nor a shared header gives them.

This is no compiler: text that does not parse is read as values, so that no call in it is missed.
"""
from __future__ import annotations

from typing import Iterator, Sequence

from projects.sh2_branches import Given
from projects.sh2_c_text import Token
from projects.sh2_compiler_names import is_built_in
from projects.sh2_declared import (
    BASE_TYPES,
    KEYWORDS,
    OPEN,
    QUALIFIERS,
    TYPE_WORDS,
    TYPEOF,
    behind,
    opened,
    text_at,
)
from projects.sh2_scopes import PLAIN, SOME_VALUE, UNKNOWN, Scope, Shapes, as_value, pointed, result

FILE, BLOCK, PARAMETER = "declared here, but defined in another file", "declared inside a function", ""
_WITH_CONDITION = ("if", "while", "switch", "for")
_SIZES = ("sizeof", "__alignof__", "__alignof")
_LONG_OPERATORS = {"==", "!=", "<=", ">=", "&&", "||", "<<", ">>", "->", "++", "--", "+=", "-=", "*=",
                   "/=", "%=", "&=", "|=", "^=", "<<=", ">>="}  # fmt: skip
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


class Reader:
    """`members` has the shapes of the members of all structs, by name. `own` are the functions that
    the file defines; without it nothing is reported."""

    def __init__(self, members: dict[str, set[str]], own: Given | None = None) -> None:
        self._members, self._own = members, own
        self.found: list[tuple[Token, str]] = []

    # Names

    def _is_type(self, tokens: Sequence[Token], at: int, scope: Scope) -> tuple[bool, bool]:
        """Whether a type may begin at `at`, and whether it may as well be something else."""
        if at >= len(tokens) or tokens[at].kind != "name":
            return False, True
        text = tokens[at].text
        if text in BASE_TYPES or text in QUALIFIERS or text in TYPE_WORDS or text in TYPEOF:
            return True, False
        meanings = scope.find(text, tokens[at].branch)
        return any(m and m.is_type for m in meanings), any(m is None or not m.is_type for m in meanings)

    def _call(self, token: Token, scope: Scope) -> None:
        if self._own is None or token.text in KEYWORDS or is_built_in(token.text):
            return
        if None in scope.find(token.text, token.branch):
            self.found.append((token, f"{token.text} is called, but no shared header declares it"))

    # Values

    def expression(self, tokens: Sequence[Token], scope: Scope) -> None:
        at = 0
        while at < len(tokens):
            if tokens[at].text == "(" and text_at(tokens, at + 1) == "{":
                self.block(inside(tokens, at + 1), Scope(scope))
                at = behind(tokens, at + 1)
                continue
            if tokens[at].text == "(":
                is_type, is_other = self._is_type(tokens, at + 1, scope)
                if is_type:
                    self._type_name(inside(tokens, at), scope)
                    at = at + 1 if is_other else behind(tokens, at)
                    continue
            elif tokens[at].kind == "name" and self._is_called(tokens, at, scope):
                self._call(tokens[at], scope)
            at += 1

    def _is_called(self, tokens: Sequence[Token], at: int, scope: Scope) -> bool:
        """Whether the name at `at` is called, as `name(1)` or as `(name)(1)`, and is no member."""
        before, after = at - 1, at + 1
        if _is_member(tokens, at):
            return False
        while before >= 0 and tokens[before].text == "(" and text_at(tokens, after) == ")":
            before, after = before - 1, after + 1
        if text_at(tokens, after) != "(" or after == at + 1 or before < 0:
            return text_at(tokens, after) == "("
        first = tokens[before]
        if first.kind == "name":  # `if (name) (...)` is no call
            return first.text in KEYWORDS and first.text not in _WITH_CONDITION
        return self._is_cast(tokens, before, scope) if first.text == ")" else first.text != "]"

    def _is_cast(self, tokens: Sequence[Token], end: int, scope: Scope) -> bool:
        """Whether the bracket that closes at `end` has a type: `(int)(name)(1)` calls `name`, but
        `(call)(name)(1)` calls `call`. A name that nothing declares can only be a type there."""
        start, depth = end, 1
        while start > 0 and depth:
            start -= 1
            depth += (tokens[start].text == ")") - (tokens[start].text == "(")
        if depth or text_kind(tokens, start + 1) != "name":
            return False
        if self._is_type(tokens, start + 1, scope)[0]:
            return True
        name = tokens[start + 1]
        return name.text not in KEYWORDS and None in scope.find(name.text, name.branch)

    def _shape(self, tokens: Sequence[Token], scope: Scope) -> Shapes:
        """What a value is. With an operator in it, it is what one of its parts is."""
        found, at, is_one = PLAIN, 0, True
        while at < len(tokens):
            shapes, end = self._operand(tokens, at, scope)
            found, is_one = (shapes if at == 0 else found | shapes), end >= len(tokens) and at == 0
            at = _behind_operator(tokens, end)
        return found if is_one else as_value(found)

    def _operand(self, tokens: Sequence[Token], at: int, scope: Scope) -> tuple[Shapes, int]:
        """The shape of the part at `at` that no operator divides, and where it ends."""
        text, after = text_at(tokens, at), text_at(tokens, at + 1)
        if text in ("*", "&", "+", "-", "!", "~"):
            shapes, end = self._operand(tokens, at + 1, scope)
            if text == "*":
                return pointed(shapes), end
            return Shapes(f"*{s}" for s in shapes) if text == "&" else as_value(shapes | PLAIN), end
        if text in _SIZES:
            is_type = after == "(" and self._is_type(tokens, at + 2, scope)[0]
            return PLAIN, behind(tokens, at + 1) if is_type else self._operand(tokens, at + 1, scope)[1]
        if at >= len(tokens) or tokens[at].kind == "mark" and text != "(":
            return PLAIN, at + 1
        end = at + 1
        if text == "(" and after == "{":
            shapes, end = SOME_VALUE, behind(tokens, at)
        elif text == "(" and self._is_type(tokens, at + 1, scope)[0]:
            shapes, end = self._type_name(inside(tokens, at), scope), behind(tokens, at)
            if text_at(tokens, end) != "{":  # what is cast does not matter
                return shapes, self._operand(tokens, end, scope)[1]
            end = behind(tokens, end)
        elif text == "(":
            shapes, end = self._shape(inside(tokens, at), scope), behind(tokens, at)
        elif tokens[at].kind == "name":
            meanings = scope.find(text, tokens[at].branch)
            shapes = Shapes().union(*(m.shapes if m else UNKNOWN for m in meanings))
        else:
            shapes = Shapes({"["}) if tokens[at].kind == "text" else PLAIN
        while end < len(tokens):
            text, is_arrow = tokens[end].text, _operator(tokens, end) == "->"
            if text == "[" or text == "(":
                shapes, end = pointed(shapes) if text == "[" else result(shapes), behind(tokens, end)
            elif text == "." or is_arrow:
                end += 2 + is_arrow
                shapes = Shapes(self._members.get(text_at(tokens, end - 1), SOME_VALUE))
            elif _operator(tokens, end) in ("++", "--"):
                shapes, end = as_value(shapes), end + 2
            else:
                break
        return shapes, end

    # Types

    def _type_name(self, tokens: Sequence[Token], scope: Scope) -> Shapes:
        at, base, _ = self._specifiers(tokens, scope)
        _, shapes, _, rest = self._declarator(tokens[at:], base, scope)
        self.expression(rest, scope)
        return shapes

    def _typeof(self, tokens: Sequence[Token], scope: Scope) -> Shapes:
        is_type, is_other = self._is_type(tokens, 0, scope)
        shapes = self._type_name(tokens, scope) if is_type else Shapes()
        if is_other:
            self.expression(tokens, scope)
            shapes |= self._shape(tokens, scope)
        return shapes

    def _specifiers(self, tokens: Sequence[Token], scope: Scope) -> tuple[int, Shapes, bool]:
        """Where the first declarator starts, the shape of the type before it, and whether that
        begins with `typedef`."""
        at, shapes, is_typedef = 0, None, False
        while at < len(tokens):
            token, after = tokens[at], text_at(tokens, at + 1)
            if token.text in QUALIFIERS:
                at, is_typedef = at + 1, is_typedef or token.text == "typedef"
            elif token.text in TYPEOF and after == "(":
                shapes, at = self._typeof(inside(tokens, at + 1), scope), behind(tokens, at + 1)
            elif token.text in TYPE_WORDS:
                shapes, at = PLAIN, self._tagged(tokens, at, scope)
            elif token.text in BASE_TYPES:
                shapes, at = shapes or PLAIN, at + 1
            elif token.kind != "name":
                break
            elif shapes is None and self._is_type(tokens, at, scope)[0]:
                types = [m for m in scope.find(token.text, token.branch) if m and m.is_type]
                shapes, at = Shapes().union(*(m.shapes for m in types)), at + 1
            elif at + 1 < len(tokens) and tokens[at + 1].kind == "name":
                at += 1  # a macro, or a type that nothing defines
            elif shapes is None and (
                after == "*" or after == "(" and text_at(tokens, behind(tokens, at + 1)) in ("(", "[")
            ):
                shapes, at = PLAIN, at + 1
            else:
                break  # C89 takes `name(...)` alone as a function that returns int
        return at, shapes or PLAIN, is_typedef

    def _tagged(self, tokens: Sequence[Token], at: int, scope: Scope) -> int:
        """Read the struct, union or enum at `at` with what it holds, and give where it ends."""
        if opened(tokens, at) is None:
            return at + 2
        is_enum = tokens[at].text == "enum"
        while tokens[at].text != "{":
            at = behind(tokens, at) if tokens[at].text == "(" else at + 1
        for part in pieces(inside(tokens, at), "," if is_enum else ";"):
            if is_enum and part:
                self.expression(part[1:], scope)
                scope.add(part[0].text, part[0].branch, PLAIN)
            elif part:
                start, base, _ = self._specifiers(part, scope)
                for member in pieces(part[start:], ","):
                    name, shapes, _, rest = self._declarator(member, base, scope)
                    self.expression(rest, scope)
                    if name:
                        known = self._members.get(name.text, ())
                        self._members[name.text] = {*known, *shapes}
        return behind(tokens, at)

    def _declarator(
        self, tokens: Sequence[Token], base: Shapes, scope: Scope
    ) -> tuple[Token | None, Shapes, Sequence[Token] | None, Sequence[Token]]:
        """The name in `*(name)(int)`, what it is if the type before it is `base`, its parameters
        if it is a function, and the tokens behind it all."""
        at, name, group, parameters = 0, None, None, None
        while at < len(tokens) and (
            tokens[at].text == "*" or tokens[at].text in QUALIFIERS
            or tokens[at].kind == "name" == text_kind(tokens, at + 1)
        ):  # fmt: skip
            base = Shapes(f"*{s}" for s in base) if tokens[at].text == "*" else base
            at += 1
        if text_at(tokens, at) == "(" and text_at(tokens, at + 1) != ")":
            if text_kind(tokens, at + 1) == "mark" or not self._is_type(tokens, at + 1, scope)[0]:
                group, at = inside(tokens, at), behind(tokens, at)
        elif at < len(tokens) and tokens[at].kind == "name" and tokens[at].text not in KEYWORDS:
            name, at = tokens[at], at + 1
        around = ""
        while text_at(tokens, at) in ("(", "["):
            held = inside(tokens, at)
            if tokens[at].text == "[":
                self.expression(held, scope)
            else:
                parameters = held if parameters is None else parameters
                self._parameters(held, Scope(scope))
            around, at = around + tokens[at].text, behind(tokens, at)
        shapes = Shapes(around + s for s in base)
        if group is not None:
            name, shapes, own, rest = self._declarator(group, shapes, scope)
            self.expression(rest, scope)
            parameters = parameters if own is None else own
        return name, shapes, parameters, tokens[at:]

    def _parameters(self, tokens: Sequence[Token], scope: Scope) -> None:
        for part in pieces(tokens, ","):
            if len(part) == 1 and part[0].kind == "name" and not self._is_type(part, 0, scope)[0]:
                scope.add(part[0].text, part[0].branch, PLAIN)
            else:
                self.declaration(part, scope, PARAMETER)

    # Declarations and statements

    def declaration(self, tokens: Sequence[Token], scope: Scope, where: str) -> None:
        """All that a statement without its `;` declares, and the values in it. A name holds from
        behind its declarator on, so also in its own initial value."""
        at, base, is_typedef = self._specifiers(tokens, scope)
        for part in pieces(tokens[at:], ","):
            cut = len(next(pieces(part, "="), ()))
            name, shapes, _, rest = self._declarator(part[:cut], base, scope)
            if name:
                self._declare(name, shapes, scope, where, is_typedef, cut < len(part))
            self.expression(rest, scope)
            self.expression(part[cut + 1 :], scope)

    def _declare(
        self, name: Token, shapes: Shapes, scope: Scope, where: str, is_typedef: bool, has_value: bool
    ) -> None:
        if where == PARAMETER:
            shapes = as_value(shapes)
        scope.add(name.text, name.branch, shapes, is_typedef)
        if is_typedef or self._own is None or self._own.covers(name.text, name.branch):
            return
        if where and any(s[:1] == "(" or s[:1] == "?" and not has_value for s in shapes):
            self.found.append((name, f"{name.text} is {where}"))

    def function(self, head: Sequence[Token], body: Sequence[Token], scope: Scope) -> None:
        """A definition. In the old style the types of the parameters stand in front of the body."""
        at, base, _ = self._specifiers(head, scope)
        name, shapes, parameters, rest = self._declarator(head[at:], base, scope)
        if name:
            scope.add(name.text, name.branch, shapes)
        inner = Scope(scope)
        self._parameters(parameters or (), inner)
        for part in pieces(rest, ";"):
            self.declaration(part, inner, PARAMETER)
        self.block(inside(body, 0), inner)

    def block(self, tokens: Sequence[Token], scope: Scope) -> None:
        at = 0
        while at < len(tokens):
            text, after = tokens[at].text, text_at(tokens, at + 1)
            if text == "{":
                self.block(inside(tokens, at), Scope(scope))
                at = behind(tokens, at)
            elif text in _WITH_CONDITION and after == "(":
                self.expression(inside(tokens, at + 1), scope)
                at = behind(tokens, at + 1)
            elif text == "case":
                end = _colon(tokens, at)
                self.expression(tokens[at:end], scope)
                at = end + 1
            elif tokens[at].kind == "name" and after == ":":
                at += 2  # a label
            elif text in (";", "}", "else", "do"):
                at += 1
            else:
                statement = next(pieces(tokens[at:], ";"))
                self._statement(statement, scope)
                at += len(statement) + 1

    def _statement(self, tokens: Sequence[Token], scope: Scope) -> None:
        is_type, is_other = self._is_type(tokens, 0, scope)
        is_named = text_kind(tokens, 0) == "name" == text_kind(tokens, 1)
        if is_type or is_named and tokens[0].text not in KEYWORDS:
            self.declaration(tokens, scope, BLOCK)
            if not is_other:
                return
        self.expression(tokens, scope)


def text_kind(tokens: Sequence[Token], at: int) -> str:
    return tokens[at].kind if at < len(tokens) else ""


def _colon(tokens: Sequence[Token], at: int) -> int:
    """Where the `:` of the `case` at `at` is, behind any that belong to a `?`."""
    asked = 0
    while at < len(tokens):
        if tokens[at].text == ":" and not asked:
            break
        asked += (tokens[at].text == "?") - (tokens[at].text == ":")
        at = behind(tokens, at) if tokens[at].text in OPEN else at + 1
    return at


def _is_member(tokens: Sequence[Token], at: int) -> bool:
    """Whether `.` or `->` stands in front of `at`. `a-->b` is `a-- > b`."""
    at -= 1
    if at < 1 or tokens[at].text != ">" or not tokens[at].is_joined:
        return at >= 0 and tokens[at].text == "."
    first = at
    while first > 0 and tokens[first - 1].text == "-" and tokens[first].is_joined:
        first -= 1
    return (at - first) % 2 == 1


def _operator(tokens: Sequence[Token], at: int) -> str:
    """The longest operator that begins at `at`. Each of its marks is a token here."""
    text = text_at(tokens, at)
    for token in tokens[at + 1 : at + 3]:
        if not token.is_joined or text + token.text not in _LONG_OPERATORS:
            break
        text += token.text
    return text


def _behind_operator(tokens: Sequence[Token], at: int) -> int:
    """Where the operand behind the operator at `at` begins."""
    if text_kind(tokens, at) == "mark":
        at += len(_operator(tokens, at)) // len(tokens[at].text)
    while text_kind(tokens, at) == "mark" and tokens[at].text not in _BEFORE_OPERAND:
        at += 1  # `a ? : b`, or something that is no C
    return at
