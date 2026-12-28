"""Whether a use of `__lvx` or `__stvx` of 14.00 is a load or a store of a vector.

The macros of that kit give an lvalue in memory, and not a value as the functions of 16.00 do. A cast to
a reference, an address, a member or a function that takes a reference reads any part of an object
through it. Such a use is as good as the casts themselves, so a load counts only where its value surely
goes into a whole vector: as an argument of the kit's own functions, as what a function gives that returns
a vector, or into a variable or a member that is one. Everything else is refused, also what is right but
not plain. The names in the text are those that the compiler reads, with every other macro replaced.
"""
from __future__ import annotations

from collections.abc import Sequence

from modes.mode_a.lint_text import Word
from projects.x360.used import NAME
from projects.x360.vector_names import Names
from projects.x360.vector_statements import CALLS, CONTROL

_ENDS = frozenset({",", ";"})  # behind the value of a variable, or of an assignment


class Values:
    """`words` are those of the project, and `more` those that it puts into the kit's headers."""

    def __init__(self, words: Sequence[Word], more: Sequence[Word] = ()) -> None:
        self._names = Names([*words, *more])
        self._text, self._partner = self._names.text, self._names.partner

    def is_store(self, first: int) -> bool:
        """Whether `__stvx(...)`, which gives `*(...) = (v);`, is a statement of its own."""
        before = self._text(first - 1)
        is_behind = before == ")" and self._text(self._partner.get(first - 1, 0) - 1) in CONTROL
        return self._names.is_open and (before in ("", ";", "{", "}", "else", "do", ":") or is_behind)

    def is_load(self, first: int, last: int) -> bool:
        """Whether the value of `__lvx(...)`, from `first` to `last`, goes where a vector goes."""
        names, before, behind = self._names, first - 1, last + 1
        if not names.is_open:
            return False
        while self._text(before) == "(" and self._text(behind) == ")" and self._is_only_grouped(before):
            before, behind = before - 1, behind + 1
        sign, end = self._text(before), self._text(behind)
        if before < 0 or not end:
            return False
        around = before if sign in ("(", "{") else names.outer[before]
        bracket = self._text(around)
        if sign == "return":
            return end == ";" and self._gives_vector(around)
        if sign in ("(", ",") and bracket == "(" and end in (",", ")") and names.is_kit_call(around - 1):
            return True
        if sign == "=":
            is_last = end == ")" and self._partner.get(around) == behind  # of `for (...; ...; v = ...)`
            return (end in _ENDS or is_last) and self._is_in_statement(around) and self._goes_to_vector(before, 0)
        if sign == "(" and end == ")":
            return self._is_first_value(before, self._text(behind + 1))
        if sign in ("{", ",") and bracket == "{" and end in (",", "}") and self._text(around - 1) == "=":  # of an array
            is_whole = self._text(self._partner.get(around, -1) + 1) in _ENDS
            return is_whole and self._is_in_statement(names.outer[around]) and self._goes_to_vector(around - 1, 1)
        return False

    def _is_only_grouped(self, opening: int) -> bool:
        """Whether these parentheses belong to no call, no cast and no `if`."""
        before = self._text(opening - 1)
        return before == "return" or not self._names.is_name(opening - 1) and before not in (")", "]", ">", "}")

    def _is_in_statement(self, around: int) -> bool:
        """Whether what is directly in this bracket is a statement, or the head of a `for`."""
        return around < 0 or self._text(around) == "{" or self._text(around) == "(" and self._text(around - 1) == "for"

    # --- variables ------------------------------------------------------------------------------------

    def _goes_to_vector(self, end: int, least: int) -> bool:
        """Whether what is left of the `=` at `end` is a new vector, or with `least` 1 a new array of them, or
        a vector that is assigned to, also in `a = b = ...`."""
        names = self._names
        start = names.start(end)
        if names.is_behind_class(start):
            return False
        pieces = names.pieces(names.unlabelled(names.top(start, end)), ",")
        parts, first = names.pieces(pieces[-1], "="), names.unspecified(pieces[0])
        if first and self._text(first[0]) in names.types:
            if len(pieces) == 1:
                parts[0] = names.unspecified(names.pieces(first, "=")[0][1:])
            if not self._is_plain(parts[0], least):
                return False
            parts = parts[1:]
        elif least or len(pieces) > 1 and not names.is_expression(pieces[0]):
            return False
        return all(self._is_target(part) for part in parts)

    def _is_plain(self, own: list[int], least: int) -> bool:
        """Whether a declarator is only a name, also one with its class before it, or an array."""
        size = len(own)
        while size and self._text(own[size - 1]) == "[":
            size -= 1
        path = own[:size]
        is_path = size % 2 == 1 and all(
            self._text(one) == "::" if at % 2 else self._names.is_name(one) for at, one in enumerate(path)
        )
        return is_path and (len(own) > size) == bool(least)

    def _is_target(self, own: list[int]) -> bool:
        """Whether `v`, `(v)`, `v[i]`, `Own::v`, `one.v` or `one->v[i]` is a vector, and no reference to one."""
        names = self._names
        while len(own) == 1 and self._text(own[0]) == "(":
            own = names.top(own[0] + 1, self._partner.get(own[0], own[0]))
        size = len(own)
        while size and self._text(own[size - 1]) == "[":
            size -= 1
        if not size or not names.is_name(own[size - 1]):
            return False
        name, before = self._text(own[size - 1]), self._text(own[size - 2]) if size > 1 else ""
        is_member = before in (".", "->")
        if before and not (is_member or before == "::") or not self._is_path(own[: max(size - 2, 0)]):
            return False
        return names.is_vector(name) or is_member and size < len(own) and names.is_member_of_kit(name)

    def _is_path(self, own: list[int]) -> bool:
        """Whether this is `one`, `one.two`, `one[i]->two(n)` or the like, and only that."""
        is_open = True  # whether a name has to follow
        for at in own:
            text = self._text(at)
            if text in (".", "->", "::"):
                if is_open:
                    return False
                is_open = True
            elif self._names.is_name(at) or text == "(" and is_open:
                if not is_open:
                    return False
                is_open = False
            elif text not in ("(", "["):
                return False
        return not own or not is_open

    def _is_first_value(self, opening: int, behind: str) -> bool:
        """Whether `(...)` holds the first value of a vector: `__vector4 v(...)`, or `v(...)` of a constructor."""
        names, at = self._names, opening - 1
        if not names.is_name(at):
            return False
        if names.is_initializer(at):
            return names.is_vector_member(at)
        start = names.start(at)
        pieces = names.pieces(names.unlabelled(names.top(start, opening)), ",")
        first = names.unspecified(pieces[0])
        if behind not in _ENDS or not self._is_in_statement(names.outer[opening]) or names.is_behind_class(start):
            return False
        if not first or self._text(first[0]) not in names.types:
            return False
        return self._is_plain(names.unspecified(first[1:]) if len(pieces) == 1 else pieces[-1], 0)

    # --- functions ------------------------------------------------------------------------------------

    def _gives_vector(self, around: int) -> bool:
        """Whether the function around this `{` returns a vector, and no reference to one."""
        names = self._names
        while around >= 0 and self._text(around) == "{":
            before = self._text(around - 1)
            is_control = before == ")" and self._text(self._partner.get(around - 1, 0) - 1) in CONTROL
            if not is_control and before not in ("else", "do", "try", "__try", ";", "{", "}", ":"):
                return self._returns_vector(names.unspecified(names.unlabelled(names.top(names.start(around), around))))
            around = names.outer[around]
        return False

    def _returns_vector(self, head: list[int]) -> bool:
        """Whether the words of a function's head up to its `(` are a vector type and a name."""
        names = self._names
        head = names.without_directions(head)
        texts = [self._text(at) for at in head]
        if "(" not in texts:
            return False
        opening = head[texts.index("(")]
        if self._text(opening + 1) in {"*", "&", "("} | CALLS:  # `__vector4 (&own(...))`, where these are no parameters
            return False
        texts = texts[: texts.index("(")]
        if "operator" in texts:  # `operator __vector4()`, or `__vector4 operator*(...)`
            at = texts.index("operator")
            kind = [text for text in texts[at + 1 :] if text not in ("const", "volatile")]
            if len(kind) == 1 and kind[0] in names.types and not names.types & set(texts[:at]):
                return not {"*", "&"} & set(texts[:at])
            texts = [*texts[:at], "operator"]
        while texts[1:] and texts[1] in ("const", "volatile"):
            del texts[1]
        is_path = all(text == "::" if at % 2 else NAME.fullmatch(text) for at, text in enumerate(texts[1:]))
        return len(texts) % 2 == 0 and texts[0] in names.types and is_path
