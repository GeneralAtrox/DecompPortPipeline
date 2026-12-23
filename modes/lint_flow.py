"""Places in an object that are written as numbers, and jumps, as the Mode A lint judges them."""
from __future__ import annotations

import re
from typing import Iterator, Mapping

from modes.lint_code import RAW, is_integer, is_raw, known_type
from modes.lint_text import Finding, Function, Word, closing, line_of

_NAME = re.compile(r"[A-Za-z_]\w*")
_NUMBER = re.compile(r"\.?\d[\w.]*")
_MADE_LABEL = re.compile(r"(?:LAB|loc|addr|joined_r0x|code_r0x|label|switchD|caseD)_?[0-9a-fA-F_]*\d[0-9a-fA-F_]*|L\d+")
_GOOD_LABEL = re.compile(
    r"_*(?:fail\w*|err\w*|fatal\w*|clean_?up\w*|done\w*|found\w*|next\w*|out(?:OfRange)?|exit\w*|end\w*|quit)",
    re.IGNORECASE,
)
MAX_LABELS = 2


class _Casts:
    """Every cast to a byte, a number or a pointer to one, and what is added to it."""

    def __init__(self, view: str, function: Function, members: Mapping[str, str]) -> None:
        self.view, self.function, self.members = view, function, members
        self.words = function.words
        self.aliases: set[str] = set()

    def word(self, at: int) -> str:
        return self.words[at].text if 0 <= at < len(self.words) else ""

    def _cast(self, at: int) -> tuple[int, list[str], int] | None:
        """(end, words of the type, number of `*`) of a cast that opens at `at`."""
        if self.word(at) != "(" or _NAME.fullmatch(self.word(at - 1)) and self.word(at - 1) != "return":
            return None
        end = closing(self.words, at)
        inside = [word.text for word in self.words[at + 1 : end]]
        names = [text for text in inside if text not in ("*", "&", "::", "const", "volatile")]
        if not names or not all(map(_NAME.fullmatch, names)) or "this" in names:
            return None
        stars = inside.count("*")
        follows = self.word(end + 1)
        if not stars and not all(name in RAW for name in names) or not re.match(r"[\w(&*]", follows):
            return None
        return end + 1, names, stars

    def _operand(self, at: int) -> tuple[list[str], int]:
        """The names of the chain that is cast, and where it ends. Other casts and parentheses
        around it are passed over; an expression gives no names."""
        if cast := self._cast(at):
            return self._operand(cast[0])
        if self.word(at) == "(":
            end = closing(self.words, at)
            chain, inner = self._operand(at + 1)
            return (chain if inner == end else []), end + 1
        if not _NAME.fullmatch(self.word(at)):
            return [], at + 1
        chain, at = [self.word(at)], at + 1
        while self.word(at) in ("->", ".", "::", "[", "("):
            if self.word(at) in ("[", "("):
                chain.append(self.word(at))  # an element, or a result
                at = closing(self.words, at) + 1
            else:
                chain.append(self.word(at + 1))
                at += 2
        return chain, at

    def _terms(self, at: int) -> tuple[bool, bool]:
        """Whether the sum from `at` on has a term of numbers alone, and one with a name."""
        numbers = names = False
        term: list[str] = []
        while True:
            text = self.word(at)
            if text in ("+", "-", ")", "]", ",", ";", "", "=", "?", ":", "==", "!=", "<", ">", "&&", "||", "}"):
                if term:
                    is_number = any(map(_NUMBER.fullmatch, term)) and not any(map(_NAME.fullmatch, term))
                    numbers, names = numbers or is_number, names or not is_number
                if text not in ("+", "-"):
                    return numbers, names
                term, at = [], at + 1
            elif text == "(":
                end = closing(self.words, at)
                term += [word.text for word in self.words[at : end + 1]]
                at = end + 1
            else:
                term.append(text)
                at += 1

    def _offset(self, start: int, end: int) -> str | None:
        """What is added to, or indexes, the value from `start` to `end`: "number", "mixed", None."""
        is_read = self.word(start - 1) == "*" and not re.match(r"[\w)\]]", self.word(start - 2))
        is_wrapped = False
        while self.word(end) == ")" and self.word(start - 1) == "(" and not is_read:
            start, end, is_wrapped = start - 1, end + 1, True
            if _NAME.fullmatch(self.word(start - 1)) and self.word(start - 1) != "return":
                break
            is_read = self.word(start - 1) == "*" and not re.match(r"[\w)\]]", self.word(start - 2))
        after = self.word(end)
        if after == "[" and is_wrapped or after in ("+", "-") and not is_read:
            numbers, names = self._terms(end + 1)
            return None if not numbers else "mixed" if names else "number"
        before, number = self.word(start - 1), self.word(start - 2)
        if before == "+" and _NUMBER.fullmatch(number) and self.word(start - 3) in ("(", ",", "=", "return"):
            return "number"
        return None

    def findings(self) -> Iterator[Finding]:
        for at in range(len(self.words)):
            if (cast := self._cast(at)) and all(name in RAW for name in cast[1]):
                yield from self._judge(at, *cast)
        for at, word in enumerate(self.words):
            is_alias = word.text in self.aliases and self.word(at - 1) not in (".", "->")
            if is_alias and self.word(at + 1) in ("+", "-", "[", "+=", "-="):
                if self._terms(at + 2) == (True, False):  # `dst += 1` may be a loop that copies
                    severity = "review" if self.word(at + 1).endswith("=") else "ban"
                    text = f"{word.text} is an object as bytes, with a number added"
                    yield self._finding(word, text, severity)
            if word.text == "this" and self.word(at + 1) == "-":
                chain, _ = self._operand(at + 2)
                if len(chain) > 1 and chain[-1] == "(":
                    yield self._finding(word, "this - a call")

    def _judge(self, at: int, inner: int, _: list[str], stars: int) -> Iterator[Finding]:
        chain, end = self._operand(inner)
        if not chain:
            yield from self._address_in_a_number(at, inner, stars)
            return
        kind = known_type(self.function, chain, self.members) if chain[-1] not in ("[", "(") else None
        is_object = kind is not None and kind[1] == 1 and not is_raw(kind[0])
        shown = "->".join(name for name in chain if name not in ("[", "("))
        if is_object and stars and self.word(at - 1) == "=" and self.word(end) in (";", ","):
            self.aliases.add(self.word(at - 2))
        added = self._offset(at, end)
        if added == "number" and is_object:
            yield self._finding(self.words[at], f"{shown} is cast and a number added: name the member")
        elif added and stars and (kind is None or is_object):
            text = f"{shown} is cast and a number added; its type is not known here"
            yield self._finding(self.words[at], text, "review")

    def _address_in_a_number(self, at: int, inner: int, stars: int) -> Iterator[Finding]:
        """`*(int*)(p + 0x24)`, where `p` is an integer."""
        if not stars or self.word(inner) != "(" or not _NAME.fullmatch(self.word(inner + 1)):
            return
        name = self.word(inner + 1)
        kind = known_type(self.function, [name], self.members)
        if self.word(inner + 2) in ("+", "-") and self._terms(inner + 3) == (True, False):
            if kind and not kind[1] and is_integer(kind[0]):
                yield self._finding(self.words[at], f"the number {name} is used as an address")
            elif kind and kind[1] == 1 and not is_raw(kind[0]):
                yield self._finding(self.words[at], f"a place after {name} is read as another type", "review")

    def _finding(self, word: Word, text: str, severity: str = "ban") -> Finding:
        return Finding("offset-cast", line_of(self.view, word.start), text, severity)


def casts(view: str, function: Function, members: Mapping[str, str]) -> Iterator[Finding]:
    return _Casts(view, function, members).findings()


def jumps(view: str, function: Function) -> Iterator[Finding]:
    """Forward jumps to an exit are of the time. All others are how a decompiler writes a loop."""
    words, labels, gotos, blocks = function.words, {}, [], []
    for at, word in enumerate(words):
        if word.text == "{":
            blocks.append(at)
        elif word.text == "}" and blocks:
            blocks.pop()
        elif word.text == "goto" and at + 1 < len(words):
            gotos.append((at, words[at + 1].text, tuple(blocks)))
        elif (
            word.text == ":" and at and _NAME.fullmatch(words[at - 1].text)
            and words[at - 1].text not in ("default", "public", "private", "protected")
            and (at < 2 or words[at - 2].text in (";", "{", "}", ":", ")", "else"))
        ):  # fmt: skip
            labels[words[at - 1].text] = at, tuple(blocks)
    used = {name for _, name, _ in gotos}

    def finding(at: int, text: str, severity: str = "ban") -> Finding:
        return Finding("goto", line_of(view, words[at].start), text, severity)

    for name in sorted(used | labels.keys()):
        if _MADE_LABEL.fullmatch(name) and (name in used or name in labels):
            yield finding(labels.get(name, (0,))[0], f"the label {name} is a decompiler's")
    if len(used) > MAX_LABELS:
        yield finding(gotos[0][0], f"{len(used)} labels in {function.name}, more than {MAX_LABELS}")
    backward = {name for at, name, _ in gotos if name in labels and labels[name][0] < at}
    for name in sorted(backward):
        yield finding(labels[name][0], f"a jump back to {name}: write the loop")
    for at, name, inside in gotos:
        if name in labels and labels[name][1] != inside[: len(labels[name][1])]:
            yield finding(at, f"a jump into another block, to {name}")
    for name in sorted(used - backward):
        if not _GOOD_LABEL.fullmatch(name) and not _MADE_LABEL.fullmatch(name):
            yield finding(gotos[0][0], f"the label {name} does not say what it is for", "review")
