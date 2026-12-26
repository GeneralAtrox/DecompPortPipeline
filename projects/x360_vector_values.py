"""Whether a use of `__lvx` or `__stvx` of 14.00 is a load or a store of a vector.

The macros of that kit give an lvalue in memory, and not a value as the functions of 16.00 do. A cast to
a reference, an address, a member or a function that takes a reference reads any part of an object
through it. Such a use is as good as the casts themselves, so only what plainly has a vector's value
counts. The names in the text are those that the compiler reads, with every other macro replaced.
"""
from __future__ import annotations

import re
from collections.abc import Sequence

from modes.lint_text import Word, closing
from projects.x360_used import NAME

VECTORS = frozenset({"__vector4", "XMVECTOR", "FXMVECTOR", "CXMVECTOR", "D3DVECTOR4"})  # each by value on this console
# Of the kit's own, those that work on whole vectors. `XMVectorGetX` and `XMStoreFloat` take a part of one.
_KIT_FUNCTION = re.compile(r"__(?:v|st)\w+|XM(?!VectorGet|Store)[A-Z]\w+")
_CONTROL = frozenset({"if", "while", "for", "switch"})
_NO_TYPE = frozenset("return else case goto throw new delete sizeof do typedef using operator if while for switch".split())
_QUALIFIERS = frozenset(
    "const volatile static register extern inline __inline __forceinline virtual explicit friend public private protected :".split()
)
_CLASS = frozenset({"class", "struct", "union", "enum", "typename"})
_CASTS = frozenset({"static_cast", "reinterpret_cast", "const_cast", "dynamic_cast"})
_BOUNDS, _PAIRS = frozenset(";{}"), {")": "(", "]": "[", "}": "{"}


class Values:
    """`words` are those of the project, and `more` those that it puts into the kit's headers."""

    def __init__(self, words: Sequence[Word], more: Sequence[Word] = ()) -> None:
        self._words = [*words, *more]
        self._texts = [word.text for word in self._words]
        self._types = set(VECTORS)
        self._takes: set[str] = set()  # the functions and variables that are, or take, a reference to a vector
        self._is_open = True  # whether the vector types are the kit's
        self._converts = False  # whether a class can be made of a reference to a vector
        self._read_types()
        self._read_references()

    # --- what the project declares ------------------------------------------------------------------

    def _read_types(self) -> None:
        texts = self._texts
        for at, text in enumerate(texts):
            if text in ("typedef", "using"):
                own = [one for one in texts[at + 1 : self._statement_end(at)] if one not in ("const", "volatile")]
                if self._types.isdisjoint(own):
                    continue
                if text == "typedef" and len(own) == 2 and own[0] in self._types:
                    self._types.add(own[1])
                elif text == "using" or own[0] not in self._types or "&" in own or self._types & set(own[1:]):
                    self._is_open = False
            elif text in VECTORS and at and texts[at - 1] in _CLASS:
                self._is_open = False

    def _read_references(self) -> None:
        texts, parameters, classes = self._texts, set(), set()
        for at, text in enumerate(texts[:-1]):
            if text in _CLASS:
                (parameters if at and texts[at - 1] in ("<", ",") else classes).add(texts[at + 1])
        for at, text in enumerate(texts):
            if text != "&":
                continue
            kind = at - 1
            while kind > 0 and texts[kind] in ("const", "volatile"):
                kind -= 1
            if texts[kind] not in self._types | parameters:
                continue
            opening, before = self._around(at), kind - 1
            while before > 0 and texts[before] in ("const", "volatile"):
                before -= 1
            if texts[before] in ("<", ",") and (opening is None or before > opening and texts[before] == "<"):
                self._converts |= texts[before - 1] not in _CASTS
            elif opening is None or texts[opening] != "(":
                name = next((own for own in texts[at + 1 : at + 8] if NAME.fullmatch(own)), "")
                self._takes.add(name)
                self._converts |= texts[at + 2 : at + 3] == [";"]  # a member, which `{ ... }` can set
            elif (owner := texts[opening - 1] if opening else "") == ")" or owner in classes or "operator" in texts[max(0, opening - 4) : opening]:
                self._converts = True
            elif NAME.fullmatch(owner) and owner not in _NO_TYPE:
                self._takes.add(owner)

    def _statement_end(self, at: int) -> int:
        texts = self._texts
        while at < len(texts) and texts[at] != ";":
            at = closing(self._words, at) + 1 if texts[at] in "([{" else at + 1
        return at

    # --- where a use stands -------------------------------------------------------------------------

    def _opening(self, at: int) -> int:
        """The bracket that the one at `at` closes, or -1."""
        end, begin, depth = self._texts[at], _PAIRS[self._texts[at]], 0
        while at >= 0:
            depth += (self._texts[at] == end) - (self._texts[at] == begin)
            if not depth:
                break
            at -= 1
        return at

    def _around(self, at: int) -> int | None:
        """The innermost bracket that is open at `at`."""
        at -= 1
        while at >= 0:
            if self._texts[at] in ("(", "[", "{"):
                return at
            at = self._opening(at) - 1 if self._texts[at] in _PAIRS else at - 1
        return None

    def _word(self, at: int) -> str:
        return self._texts[at] if 0 <= at < len(self._texts) else ""

    def is_store(self, first: int) -> bool:
        """Whether `__stvx(...)`, which gives `*(...) = (v);`, is a statement of its own."""
        before = self._word(first - 1)
        is_behind = before == ")" and self._word(self._opening(first - 1) - 1) in _CONTROL
        return self._is_open and (before in ("", ";", "{", "}", "else", "do", ":") or is_behind)

    def is_load(self, first: int, last: int) -> bool:
        """Whether the value of `__lvx(...)`, from `first` to `last`, goes where a vector goes."""
        if not self._is_open:
            return False
        before, behind = first - 1, last + 1
        while True:
            if self._word(before) == "(" and self._word(behind) == ")":
                owner = self._word(before - 1)
                if owner == ">":
                    begin = self._angle(before - 1)
                    if self._word(begin - 1) not in _CASTS:
                        break
                    if not self._is_vector_type(begin + 1, before - 1):
                        return False
                    before = begin - 1
                elif owner in self._types:  # `XMVECTOR(...)`
                    before -= 1
                elif NAME.fullmatch(owner) and owner != "return" or owner in (")", "]"):
                    break  # the arguments of a call
                before, behind = before - 1, behind + 1
            elif self._word(before) == ")":
                begin = self._opening(before)
                if self._word(begin - 1) in _CONTROL:
                    break
                if not self._is_vector_type(begin + 1, before):
                    return False
                before = begin - 1  # to this compiler a cast to the same type is still the same object
            else:
                break
        if self._word(before) in ("&", "?") or self._word(behind) in (".", "->", "[", "=", ":", "?", "++", "--"):
            return False
        return self._goes_to_vector(before)

    def _angle(self, at: int) -> int:
        """The `<` of the `>` at `at`."""
        while at >= 0 and self._texts[at] != "<":
            at -= 1
        return at

    def _is_vector_type(self, begin: int, end: int) -> bool:
        own = [text for text in self._texts[begin:end] if text not in ("const", "volatile")]
        return len(own) == 1 and own[0] in self._types

    def _goes_to_vector(self, before: int) -> bool:
        """What takes the value that begins behind `before`."""
        texts, opening, callee = self._texts, self._around(before + 1), ""
        if opening is not None and texts[opening] == "(":
            callee = self._word(opening - 1)
            if callee == ">":
                callee = self._word(self._angle(opening - 1) - 1)
            if not NAME.fullmatch(callee) or callee == "return":
                if self._word(before) in (",", ":") or callee == ")":  # `(0, __lvx(...))` is still the object
                    return False
                callee = ""
        if _KIT_FUNCTION.fullmatch(callee) and not self._is_declared(callee):
            return True
        start = before + 1
        while start and texts[start - 1] not in _BOUNDS:
            start -= 1
        while self._word(start) in _QUALIFIERS:
            start += 1
        statement = texts[start : before + 1]
        if callee:  # 14.00 expands a function of the project, and then only loads the part that this one uses
            is_new = len(statement) > 2 and statement[0] in self._types and statement[1] == callee
            return callee not in self._takes and (is_new or self._is_vector(opening - 1))
        if any(
            text == "&" and at and statement[at - 1] in self._types | {"const", "volatile"} for at, text in enumerate(statement)
        ):  # fmt: skip
            return False
        if statement[:1] == ["return"]:
            return self._gives_vector(start)
        is_new = len(statement) > 2 and statement[0] in self._types and bool(NAME.fullmatch(statement[1]))
        return is_new or not self._converts or self._word(before) == "=" and self._is_vector(before - 1)

    def _is_declared(self, name: str) -> bool:
        """Whether the project has a function of this name, which need not do what the kit's does."""
        texts = self._texts
        return any(
            text == name and at and (texts[at - 1] in ("*", "&", ">", "::") or NAME.fullmatch(texts[at - 1]) and texts[at - 1] not in _NO_TYPE)
            for at, text in enumerate(texts)
        )  # fmt: skip

    def _is_vector(self, at: int) -> bool:
        """Whether every variable of the name that is assigned to is a vector."""
        while self._word(at) == "]":
            at = self._opening(at) - 1
        name, texts, kinds = self._word(at), self._texts, set()
        for own, text in enumerate(texts):
            if text != name or not own:
                continue
            kind = own - 1
            while kind and texts[kind] in ("*", "&", "const"):
                kind -= 1
            if texts[own - 1] == "," and ((around := self._around(own)) is None or texts[around] == "{"):
                kind = own  # `__vector4 one, name;`
                while kind and texts[kind - 1] not in _BOUNDS:
                    kind -= 1
                while texts[kind] in _QUALIFIERS:
                    kind += 1
            if NAME.fullmatch(texts[kind]) and texts[kind] not in _NO_TYPE:
                kinds.add(texts[kind])
        return bool(kinds) and kinds <= self._types

    def _gives_vector(self, at: int) -> bool:
        """Whether the function around `at` returns a vector, and no reference to one."""
        texts = self._texts
        while (at := self._around(at)) is not None:
            start = at
            while start and texts[start - 1] not in _BOUNDS:
                start -= 1
            while start < at and texts[start] in _QUALIFIERS:
                start += 1
            if start < at and texts[start] not in _CONTROL | {"else", "do", "case", "default"}:
                return texts[start] in self._types and bool(NAME.fullmatch(texts[start + 1]))
        return False
