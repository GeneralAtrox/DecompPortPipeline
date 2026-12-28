"""Places in an object that are written as numbers, and jumps, as the Mode A lint judges them."""
from __future__ import annotations

import re
from typing import Iterator, Mapping

from modes.mode_a.lint_code import RAW, is_integer, is_raw, known_type
from modes.mode_a.lint_facts import AliasScopes, address_base, constant_terms, expanded, fixed_locals, with_plain_casts
from modes.mode_a.lint_text import Finding, Function, Word, closing, line_of

_NAME = re.compile(r"[A-Za-z_]\w*")
_NUMBER = re.compile(r"\.?\d[\w.]*")
_MADE_LABEL = re.compile(r"(?:LAB|loc|addr|joined_r0x|code_r0x|label|switchD|caseD)_?[0-9a-fA-F_]*\d[0-9a-fA-F_]*|L\d+")
_GOOD_LABEL = re.compile(
    r"_*(?:fail\w*|err\w*|fatal\w*|clean_?up\w*|done\w*|found\w*|next\w*|out(?:OfRange)?|exit\w*|end\w*|quit)",
    re.IGNORECASE,
)
MAX_LABELS = 2
_ENDS = frozenset((")", "]", ",", ";", "", "=", "?", ":", "==", "!=", "<", ">", "&&", "||", "}"))
_STARTS = frozenset(("(", "[", ",", ";", "{", "}", "=", "?", ":", "return", "&&", "||"))
_STEP = 16  # what a loop over an object's bytes may add at a time


class _Casts:
    """Every cast to a byte, a number or a pointer to one, and what is added to it."""

    def __init__(self, view: str, function: Function, members: Mapping[str, str], scopes: AliasScopes) -> None:
        self.scopes = scopes
        facts = scopes.at(function.body_start)
        self.view, self.function, self.members, self.facts = view, function, members, facts
        self.position = function.body_start
        self.aliases: set[tuple[str, int]] = set()
        self.constants = facts.constants | fixed_locals(function.body, facts)
        self.words = with_plain_casts(function.words)
        self.selves = frozenset()
        self.words = expanded(self.words, facts, frozenset(name for name, _ in self._selves()))
        self.selves = self._selves()
        for name, start in self.selves:
            self.position = start
            base, depth = self._type([name]) or ("", -1)
            if depth == 1 and is_raw(base) or depth == 0 and is_integer(base):
                self.aliases.add((name, start))

    def _key(self, name: str) -> tuple[str, int]:
        decl = self.function.binding(name, self.position)
        return name, decl.start if decl else self.function.body_start

    def _selves(self) -> frozenset[tuple[str, int]]:
        """Aliases of this, and object pointers stored in a raw pointer or integer."""
        found: set[tuple[str, int]] = set()
        while True:
            before = len(found)
            self.selves = frozenset(found)
            for at, word in enumerate(self.words):
                if word.text not in ("=", "(", "{"):
                    continue
                star = at - 2
                while self.word(star) in ("const", "volatile"):
                    star -= 1
                name = self.word(at - 1)
                if not _NAME.fullmatch(name):
                    continue
                self.position = word.start
                dst = self._type([name])
                decl = self.function.binding(name, self.position)
                base = decl.base if decl and decl.depth < 0 else ""
                direct = base and self.word(star) == base.split()[-1] and dst and not dst[1] and is_integer(dst[0])
                if word.text == "=" or self.word(star) == "*" or direct:
                    chain, end = self._operand(at + 1)
                    if not chain or self.word(end) not in (";", ",", ")", "}"):
                        continue
                    if self._is_self(chain) or dst and is_raw(dst[0]) and self._object(chain):
                        found.add(self._key(name))
            if len(found) == before:
                return frozenset(found)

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
        names, stars = self.scopes.at(self.position).plain(["::".join(names)] if "::" in inside else names, inside.count("*"))
        follows = self.word(end + 1)
        if not stars and not all(name in RAW for name in names) or not re.match(r"[\w(&*]", follows):
            return None
        return end + 1, names, stars

    def _operand(self, at: int) -> tuple[list[str], int]:
        """The names of the chain that is cast, and where it ends. Other casts and parentheses
        around it are passed over. Keep the origin of an address expression."""
        if cast := self._cast(at):
            return self._operand(cast[0])
        if (self.word(at), self.word(at + 1)) == ("&", "*"):
            return self._operand(at + 2)
        if self.word(at) == "(":
            end = closing(self.words, at)
            return self._expression(at + 1, end), end + 1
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

    def _type(self, chain: list[str]) -> tuple[str, int] | None:
        decl = self.function.binding(chain[0], self.position)
        if kind := known_type(self.function, chain, self.members, decl):
            base, stars, owner = kind
            facts = self.scopes.at(decl.start) if len(chain) == 1 and decl else self.facts
            while owner:
                if (qualified := owner + "::" + base) in facts.types:
                    base = qualified
                    break
                owner = owner.rpartition("::")[0]
            names, stars = facts.plain(base.split(), stars)
            return " ".join(names), stars
        return None

    def _object(self, chain: list[str]) -> bool:
        if not chain or chain[-1] in ("[", "("):
            return False
        kind = self._type(chain)
        if kind is None and chain[-1].startswith("m_"):
            method = "::" in self.function.name or self.function.members is not None
            return len(chain) == 1 and method or len(chain) == 2 and chain[0] == "this"
        return self._is_self(chain) or kind is not None and kind[1] == 1 and not is_raw(kind[0])

    def _expression(self, lo: int, hi: int) -> list[str]:
        """Propagate addresses through arithmetic and result arms only. A predicate,
        a call's arguments, an array index and a pointer difference are not addresses."""
        if lo >= hi:
            return []
        at, question, depth = lo, lo, 0
        arithmetic = ("+", "-", "|", "^", "&", "*", "/", "%", "<<", ">>")
        parts = []
        while at < hi:
            token = self.word(at)
            if token in ("(", "[", "{"):
                at = closing(self.words, at) + 1
                continue
            if token == "?":
                if not depth:
                    question = at
                depth += 1
            elif token == ":" and depth:
                depth -= 1
                if not depth:
                    arms = (self._expression(question + 1, at), self._expression(at + 1, hi))
                    return next((chain for chain in arms if self._object(chain)), [])
            elif token in (*arithmetic, "==", "!=", "<", ">", "<=", ">=", "&&", "||", ","):
                parts.append((at, token))
            at += 1
        if not parts:
            chain, end = self._operand(lo)
            return chain if end == hi else []
        if any(op not in arithmetic for _, op in parts):
            return []
        origin = []
        for end, _ in [*parts, (hi, "")]:
            chain, stop = self._operand(lo)
            if stop == end and self._object(chain):
                if origin and self.word(lo - 1) == "-":
                    return []
                origin = chain
            lo = end + 1
        return origin

    def _sum(self, at: int) -> list[list[str]]:
        """The terms of the sum from `at` on."""
        found: list[list[str]] = [[]]
        while True:
            text = self.word(at)
            if text in _ENDS:
                return [term for term in found if term]
            if text in ("+", "-"):
                found.append([])
                at += 1
            elif text == "(":
                end = closing(self.words, at)
                found[-1] += [word.text for word in self.words[at : end + 1]]
                at = end + 1
            else:
                found[-1].append(text)
                at += 1

    @staticmethod
    def _offset(terms: list[list[str]]) -> str | None:
        """Whether all or only some terms are numeric."""
        numbers = [any(map(_NUMBER.fullmatch, term)) and not any(map(_NAME.fullmatch, term)) for term in terms]
        return None if not any(numbers) else "number" if all(numbers) else "mixed"

    def _fixed(self, terms: list[list[str]]) -> list[str]:
        declared = {n for n in self.function.declarations if self.function.binding(n, self.position)} - self.constants
        return constant_terms(terms, self.constants, declared)

    def _around(self, start: int, end: int) -> tuple[int, int, bool, bool]:
        """The value from `start` to `end` with its parentheses: (start, end, whether it has any,
        whether it is read through)."""
        is_read = self.word(start - 1) == "*" and not re.match(r"[\w)\]]", self.word(start - 2))
        is_wrapped = False
        while self.word(end) == ")" and self.word(start - 1) == "(" and not is_read:
            if _NAME.fullmatch(self.word(start - 2)) and self.word(start - 2) != "return":
                break
            start, end, is_wrapped = start - 1, end + 1, True
            is_read = self.word(start - 1) == "*" and not re.match(r"[\w)\]]", self.word(start - 2))
        return start, end, is_wrapped, is_read

    def _left(self, end: int, subscript: bool) -> list[str]:
        """The sum before +, or just the postfix operand before [ in e.g. &9[p]."""
        if subscript and self.word(end - 1) == "]":
            return []  # a lookup, not a fixed index
        at, depth = end, 0
        while at:
            text = self.word(at - 1)
            if not depth and text in _STARTS:
                break
            at -= 1
            depth += (text in (")", "]")) - (text in ("(", "["))
            if subscript and not depth:
                if text == "(" and _NAME.fullmatch(self.word(at - 1)) and self.word(at - 1) != "return":
                    return []  # a call, not a parenthesized offset
                break
        return [w.text for w in self.words[at:end]] if not depth else []

    def _offset_terms(self, start: int, end: int) -> list[list[str]]:
        """Offsets on either side of the cast or stored address, including reversed subscripts."""
        start, end, wrapped, read = self._around(start, end)
        before, after = self.word(start - 1), self.word(end)
        right = after == "[" and wrapped or after in ("+", "-") and not read
        terms = self._sum(end + 1) if right else []
        subscript = before == "[" and after == "]"
        if read or not (before == "+" or subscript) or self._offset(terms) == "number":
            return terms
        if left := self._left(start - 1, subscript):
            terms.append(left)
        return terms

    def findings(self) -> Iterator[Finding]:
        for at, word in enumerate(self.words):
            self.position = word.start
            if cast := self._cast(at):
                if all(name in RAW for name in cast[1]):
                    yield from self._judge(at, *cast)
                else:
                    yield from self._other_type(at, *cast)
            yield from self._overlay(at)
        for at, word in enumerate(self.words):
            self.position = word.start
            if self.aliases and self._key(word.text) in self.aliases and self.word(at - 1) not in (".", "->"):
                yield from self._alias_offset(at, word)
            if word.text == "this" and self.word(at + 1) == "-":
                chain, _ = self._operand(at + 2)
                if len(chain) > 1 and chain[-1] == "(":
                    yield self._finding(word, "this - a call")

    def _alias_offset(self, at: int, word: Word) -> Iterator[Finding]:
        """Treat a stored address like a cast, including reversed sums and wrapped aliases."""
        _, end, _, read = self._around(at, at + 1)
        op = self.word(end)
        terms = self._sum(end + 1) if op in ("[", "+=", "-=") and not read else self._offset_terms(at, at + 1)
        if self._offset(terms) == "number":
            decl = self.function.binding(word.text, self.position)
            step = op in ("+=", "-=") and (not decl or decl.depth >= 0)
            severity = "review" if step and not self._is_far(word.text, end + 1) else "ban"
            yield self._finding(word, f"{word.text} is an object address with a number added", severity)
        elif self._key(word.text) in self.selves and (fixed := self._fixed(terms)):
            yield self._finding(word, f"{word.text} is `this` as bytes, and {fixed[0]} is added")

    def _is_far(self, name: str, at: int) -> bool:
        """Whether the number at `at` takes a pointer to `this` further than a loop's step."""
        text = self.word(at).rstrip("uUlL")
        return self._key(name) in self.selves and (not re.fullmatch(r"0[xX][0-9a-fA-F]+|\d+", text) or _value(text) > _STEP)

    def _is_self(self, chain: list[str]) -> bool:
        return len(chain) == 1 and (chain[0] == "this" or self._key(chain[0]) in self.selves)

    def _other_type(self, at: int, inner: int, names: list[str], stars: int) -> Iterator[Finding]:
        """`(T*)this + 69`. One `T` further may be what lies behind the object."""
        chain, end = self._operand(inner)
        if stars and self._is_self(chain):
            fixed = [text for text in self._fixed(self._offset_terms(at, end)) if text not in ("0", "1")]
            if fixed:
                text = f"{chain[0]} is cast to {' '.join(names)} and {fixed[0]} added: name the member"
                yield self._finding(self.words[at], text)

    def _overlay(self, at: int) -> Iterator[Finding]:
        """A cast of `this` to a struct of this very change that is mostly room."""
        if self.word(at) != "(":
            return
        end = closing(self.words, at)
        inside = [word.text for word in self.words[at + 1 : end]]
        names = [text for text in inside if _NAME.fullmatch(text) and text not in ("const", "volatile", "struct")]
        names, stars = self.scopes.at(self.position).plain(["::".join(names)] if "::" in inside else names, inside.count("*"))
        if len(names) != 1 or names[0] not in self.facts.overlays or not (stars or "&" in inside):
            return
        inner = end + 1
        while self.word(inner) == "*" or (self.word(inner), self.word(inner + 1)) == ("(", "*"):
            inner += 1 if self.word(inner) == "*" else 2
        if self._is_self(self._operand(inner)[0]):
            yield self._finding(self.words[at], f"{names[0]} lays an array of bytes over `this`: name the member")

    def _judge(self, at: int, inner: int, _: list[str], stars: int) -> Iterator[Finding]:
        chain, end = self._operand(inner)
        if not chain or self.word(inner) == "(" and self.word(end) not in ("+", "-", "[", ")"):
            yield from self._address_in_a_number(at, inner, stars)
        if not chain:
            return
        kind = self._type(chain) if chain[-1] not in ("[", "(") else None
        is_self = self._is_self(chain)
        is_object = self._object(chain)
        shown = "->".join(name for name in chain if name not in ("[", "("))
        if is_object and stars and self.word(at - 1) == "=" and self.word(end) in (";", ","):
            self.aliases.add(self._key(self.word(at - 2)))
        terms = self._offset_terms(at, end)
        added = self._offset(terms)
        if added == "number" and is_object:
            yield self._finding(self.words[at], f"{shown} is cast and a number added: name the member")
        elif is_self and (fixed := self._fixed(terms)):
            yield self._finding(self.words[at], f"{shown} is cast and {fixed[0]} added: name the member")
        elif added and stars and (kind is None or is_object):
            text = f"{shown} is cast and a number added; its type is not known here"
            yield self._finding(self.words[at], text, "review")

    def _address_in_a_number(self, at: int, inner: int, stars: int) -> Iterator[Finding]:
        """`*(int*)(p + 0x24)`, where `p` is an integer."""
        if not stars or self.word(inner) != "(":
            return
        facts = self.scopes.at(self.words[at].start)
        chain = address_base(self.words[inner + 1 : closing(self.words, inner)], facts)
        if not chain or len(chain) == 1 and self._key(chain[0]) in self.aliases:
            return
        name = ".".join(chain)
        kind = self._type(chain)
        if kind and not kind[1] and is_integer(kind[0]):
            yield self._finding(self.words[at], f"the number {name} is used as an address")
        elif kind and kind[1] == 1 and not is_raw(kind[0]):
            yield self._finding(self.words[at], f"a place after {name} is read as another type", "review")

    def _finding(self, word: Word, text: str, severity: str = "ban") -> Finding:
        return Finding("offset-cast", line_of(self.view, word.start), text, severity)


def _value(text: str) -> int:
    return int(text, 16 if text[:2] in ("0x", "0X") else 10)


def casts(
    view: str, function: Function, members: Mapping[str, str], scopes: AliasScopes
) -> Iterator[Finding]:
    return _Casts(view, function, members, scopes).findings()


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
