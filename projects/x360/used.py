"""What a piece of C++ text uses: names, members, operators, and types with how far each is used."""
from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field

from modes.mode_a.lint_text import Word, closing

NAME = re.compile(r"[A-Za-z_$][\w$]*")
SCOPE, POINTER, OBJECT, VALUE = 1, 1, 2, 3  # how far a type is used where it is named
CLASS = frozenset({"class", "struct", "union", "enum", "__interface"})
_NO_TYPE = frozenset(
    "return else case goto throw new delete sizeof do typedef using operator typename friend if while".split()
)


@dataclass(eq=False)
class Used:
    names: set[str] = field(default_factory=set)  # not those behind `.` and `->`
    members: set[str] = field(default_factory=set)
    signs: set[str] = field(default_factory=set)
    types: dict[str, int] = field(default_factory=dict)  # {name: how far it would be used as a type}
    is_followed: bool = False  # something that a pointer leads to is used
    declared: set[tuple[str, str, int]] = field(default_factory=set)  # (variable, its type, how many `*` and `[]`)
    assigned: set[tuple[str, int]] = field(default_factory=set)  # (variable, how many pointers are followed)

    def add(self, words: Sequence[Word], at: int, span: range, is_member: bool) -> None:
        text = words[at].text
        if not NAME.fullmatch(text):
            self.signs.add(text)
            if text == "=":
                self._assign(words, at, span)
            before = words[at - 1].text if at > span.start else ""
            is_operand = NAME.fullmatch(before) and before != "return" or before in (")", "]")
            if text == "*" and not is_operand and (cast := _cast(words, at + 1, span.stop)):
                self.types[cast] = max(OBJECT, self.types.get(cast, 0))
            else:
                self.is_followed |= text == "[" or text == "*" and not is_operand
            return
        (self.members if is_member else self.names).add(text)
        if text == "each":  # `for each (int one in all)` calls what it does not name
            self.names |= {"begin", "end"}
            self.signs |= {"*", "++", "!=", "=="}
        after = at + 1
        if after < span.stop and words[after].text == "<":
            after = angle(words, after, span.stop)
        while after < span.stop and words[after].text in ("const", "volatile", "__restrict"):
            after += 1
        sign = words[after].text if after < span.stop else ""
        # A reference can be to an object that is made for it, a pointer cannot.
        level = {"*": POINTER, "::": SCOPE}.get(sign, VALUE)
        self.declared |= _declared(words, text, after, span.stop)
        self.types[text] = max(level, self.types.get(text, 0))

    def _assign(self, words: Sequence[Word], at: int, span: range) -> None:
        """What is assigned to is made of the value first, by a constructor if it is no such object."""
        first = _statement_start(words, at, span.start)
        stars = first
        while words[stars].text == "*":
            stars += 1
        count, last = stars - first, at - 1
        while last >= first and words[last].text in (")", "]"):
            opening = _opening(words, last, first)
            count += words[last].text == "]"
            if opening <= first or not (NAME.fullmatch(words[opening - 1].text) or words[opening - 1].text in (")", "]")):
                break
            last = opening - 1
        inside = [words[last]] if last >= first and NAME.fullmatch(words[last].text) else words[first:at]
        if len(inside) == 1 and count == 0 and _type_start(words, last) == first:
            return  # `Abode abode = ...` names the type itself
        if len(inside) > 1:
            count += sum(word.text == "*" for word in inside)
        if any(word.text == "*" for word in words[first:stars]) or len(inside) > 1:
            for index in range(first, at - 1):
                if words[index + 1].text == "*" and words[min(index + 2, at)].text in ("*", ")", ">"):
                    self.types[words[index].text] = VALUE  # `*(Abode*)place = ...`
        self.assigned |= {(word.text, count) for word in inside if NAME.fullmatch(word.text)}


def _cast(words: Sequence[Word], at: int, end: int) -> str:
    """`Abode` of `(Abode*)`, "" for anything else."""
    close = closing(words, at) if at < end and words[at].text == "(" else end
    if close < end and words[close - 1].text == "*":
        inside = [word.text for word in words[at + 1 : close - 1] if word.text not in ("const", "volatile", "::")]
        if inside and all(NAME.fullmatch(text) for text in inside):
            return inside[-1]
    return ""


def angle(words: Sequence[Word], at: int, end: int) -> int:
    """What follows the `<...>` that begins at `at`; the next word if it does not close."""
    depth, index = 0, at
    while index < end:
        text = words[index].text
        if text in "([":
            index = closing(words, index)
        elif text in ("{", "}", ";"):
            break
        depth += (text == "<") - (text == ">") - 2 * (text == ">>")
        index += 1
        if depth <= 0:
            return index
    return at + 1


def hidden_names(words: Sequence[Word], head: range, end: int) -> dict[str, list[range]]:
    """Where a name is that of a parameter or a local variable, from its declaration on."""
    found: dict[str, list[range]] = {}
    blocks, loops = [end], {}
    for at in range(head.start, end):
        text = words[at].text
        while len(blocks) > 1 and at >= blocks[-1]:
            blocks.pop()
        if at >= head.stop and text == "{":
            blocks.append(closing(words, at))
        if text == "for" and words[at + 1].text == "(":
            close = closing(words, at + 1)
            loops[at + 2] = statement_end(words, close + 1, end)
        if not NAME.fullmatch(text) or not head.start < at < end - 1:
            continue
        if words[at + 1].text not in ("=", ";", ",", ")", "["):
            continue
        start = _type_start(words, at)
        if start is None:
            continue
        before = words[start - 1].text if start else ""
        if at in head:
            if before in ("(", ","):
                found.setdefault(text, []).append(range(at, end))
        elif start in loops:
            found.setdefault(text, []).append(range(at, loops[start]))
        elif before in (";", "{", "}"):
            found.setdefault(text, []).append(range(at, blocks[-1]))
    return found


def _type_start(words: Sequence[Word], at: int) -> int | None:
    """Where the type in `type name` or `type* name` begins."""
    index, count = at - 1, 0
    while index >= 0 and words[index].text in ("*", "&", "const"):
        index -= 1
    while index >= 0 and NAME.fullmatch(words[index].text):
        if words[index].text in _NO_TYPE:
            return None
        index, count = index - 1, count + 1
    return index + 1 if count else None


def statement_end(words: Sequence[Word], at: int, end: int) -> int:
    while at < end:
        text = words[at].text
        if text == "{":
            return closing(words, at)
        if text == ";":
            return at
        at = closing(words, at) + 1 if text in "([" else at + 1
    return end


def _declared(words: Sequence[Word], kind: str, at: int, end: int) -> set[tuple[str, str, int]]:
    """The variables and functions in `Abode* one, two[3];`, where `at` is what follows the type."""
    found: set[tuple[str, str, int]] = set()
    while at < end:
        count = 0
        while at < end and words[at].text in ("*", "&", "const", "volatile"):
            count, at = count + (words[at].text == "*"), at + 1
        if at + 1 >= end or not NAME.fullmatch(words[at].text) or words[at + 1].text not in ("=", ";", ",", ")", "[", "("):
            break
        name, at = words[at].text, at + 1
        while at < end and words[at].text == "[":
            count, at = count + 1, closing(words, at) + 1
        found.add((name, kind, count))
        if at >= end or words[at].text != ",":
            break
        at += 1
    if at + 1 == end and NAME.fullmatch(words[at].text):  # the end of what is looked at is that of a statement
        found.add((words[at].text, kind, sum(word.text == "*" for word in words[max(at - 2, 0) : at])))
    return found


def _opening(words: Sequence[Word], at: int, start: int) -> int:
    """Where the bracket opens that closes at `at`, or `start`."""
    depth = 0
    for index in range(at, start - 1, -1):
        depth += (words[index].text in (")", "]")) - (words[index].text in ("(", "["))
        if not depth:
            return index
    return start


def _statement_start(words: Sequence[Word], at: int, start: int) -> int:
    """Where what is left of the `=` at `at` begins."""
    index = at - 1
    while index >= start and words[index].text not in (";", "{", "}", "(", "[", ",", "=", ":", "?", "return", "else"):
        index = (_opening(words, index, start) if words[index].text in (")", "]") else index) - 1
    return index + 1
