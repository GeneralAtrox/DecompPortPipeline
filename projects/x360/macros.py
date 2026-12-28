"""The macros of a source, as the compiler has them at each place of it.

`#define` and `#undef` count from where they are on. Which arm of an `#if` counts is not known, so
behind it a macro can have several definitions. Each use of a macro is then replaced in every way
that the arms allow, where all macros agree on the arm.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field

from modes.mode_a.lint_text import Word, words_of

_DIRECTIVE = re.compile(
    r"^[ \t]*#[ \t]*(define|undef|if|ifdef|ifndef|elif|else|endif)\b[ \t]*(?:([A-Za-z_$][\w$]*)(.*))?|\b(pop_macro)\b", re.M
)
_FLAG = re.compile(r"[-/]([DU])[ \t]*([A-Za-z_$][\w$]*)(?:[=#](.*))?", re.S)
_MOST_WAYS, _MOST_WORDS = 256, 2_000_000
_REST = "__VA_ARGS__"


class TextTooLarge(ValueError):
    """Headers or macros that grow without end."""


@dataclass(frozen=True)
class Macro:
    parameters: tuple[str, ...] | None  # None for a macro without parentheses
    body: tuple[str, ...]


Arms = frozenset[tuple[int, int]]  # (an `#if`, which of its arms)
Values = tuple[tuple[Macro | None, Arms], ...]  # None for where it is not defined
_ABSENT: Values = ((None, frozenset()),)


def _macro(rest: str) -> Macro:
    """The macro of what follows its name."""
    words, parameters = [word.text for word in words_of(rest)], None
    if rest.startswith("("):
        end = words.index(")") if ")" in words else len(words)
        given = "".join(words[1:end]).replace("...", f",{_REST}").split(",")
        parameters, words = tuple(name for name in given if name), words[end + 1 :]
    body: list[str] = []
    for word in words:
        if word == "#" and body and body[-1] == "#":
            body[-1] = "##"
        else:
            body.append(word)
    return Macro(parameters, tuple(body))


def definitions(code: str) -> Iterator[tuple[int, str, Macro]]:
    """(offset, name, macro) of each `#define`."""
    for found in _DIRECTIVE.finditer(code):
        if found[1] == "define" and found[2]:
            yield found.start(), found[2], _macro(found[3])


def flag_macros(flags: Iterable[str]) -> dict[str, list[Macro | None]]:
    """What `/DNAME=VALUE` and `/UNAME` say, with either sign and with the name in the next flag."""
    found: dict[str, list[Macro | None]] = {}
    waiting = ""
    for flag in flags:
        flag, waiting = waiting + flag.strip(), ""
        if flag[:2] in ("/D", "-D", "/U", "-U") and not flag[2:]:
            waiting = flag
        elif match := _FLAG.fullmatch(flag.replace('"', "")):
            value = "1" if match[3] is None else match[3]
            found.setdefault(match[2], []).append(_macro(" " + value) if match[1] == "D" else None)
    return found


class Macros:
    """`given` are those that the compiler gets with its flags. A name that `kept` matches is none,
    whatever it is defined as."""

    def __init__(self, code: str, kept: re.Pattern[str], given: Mapping[str, Sequence[Macro | None]]) -> None:
        self._now: dict[str, Values] = {}
        self._ever: dict[str, list[Macro | None]] = {}
        self._changes: dict[str, tuple[list[int], list[Values]]] = {}
        self._count = 0
        for name, macros in given.items():
            if not kept.fullmatch(name):
                self._ever[name] = list(macros)
                self._set(-1, name, self._any(macros))
        self._read(code, kept)

    def _any(self, macros: Sequence[Macro | None]) -> Values:
        """One of several, of which nothing tells which one."""
        self._count += 1
        different = list(dict.fromkeys(macros))
        return tuple((macro, frozenset({(self._count, at)} if at or different[1:] else ())) for at, macro in enumerate(different))

    def _set(self, at: int, name: str, values: Values) -> None:
        if len(values) > _MOST_WAYS:
            raise TextTooLarge(f"{name} has more than {_MOST_WAYS} definitions")
        self._now[name] = values
        places, found = self._changes.setdefault(name, ([], []))
        places.append(at)
        found.append(values)

    def _become(self, at: int, state: Mapping[str, Values]) -> None:
        for name in self._now.keys() | state.keys():
            if (values := state.get(name, _ABSENT)) != self._now.get(name, _ABSENT):
                self._set(at, name, values)

    def _read(self, code: str, kept: re.Pattern[str]) -> None:
        open_ifs: list[tuple[dict[str, Values], list[dict[str, Values]]]] = []
        has_else: list[bool] = []
        for found in _DIRECTIVE.finditer(code):
            at, kind, name = found.start(), found[1], found[2]
            if found[4]:  # the name is in a string: any of them is what it was at some time
                for own, macros in self._ever.items():
                    self._set(at, own, self._any([None, *macros]))
            elif kind in ("define", "undef"):
                if name and not kept.fullmatch(name):
                    if "pop_macro" in found[3]:
                        raise TextTooLarge(f"{name} can bring back any macro")
                    macro = _macro(found[3]) if kind == "define" else None
                    self._ever.setdefault(name, []).append(macro)
                    self._set(at, name, ((macro, frozenset()),))
            elif kind.startswith("if"):
                open_ifs.append((dict(self._now), []))
                has_else.append(False)
            elif open_ifs:
                before, ends = open_ifs[-1]
                ends.append(dict(self._now))
                has_else[-1] |= kind == "else"
                if kind != "endif":
                    self._become(at, before)
                    continue
                self._become(at, self._merged(ends if has_else.pop() else [*ends, before]))
                open_ifs.pop()

    def _merged(self, ends: Sequence[Mapping[str, Values]]) -> dict[str, Values]:
        self._count += 1
        merged = {}
        for name in set().union(*ends):
            ways = [end.get(name, _ABSENT) for end in ends]
            merged[name] = ways[0] if all(way == ways[0] for way in ways) else tuple(
                (macro, arms | {(self._count, arm)}) for arm, way in enumerate(ways) for macro, arms in way
            )  # fmt: skip
        return merged

    def at(self, name: str, offset: int) -> Values:
        if name not in self._changes:
            return _ABSENT
        places, found = self._changes[name]
        index = bisect_right(places, offset) - 1
        return found[index] if index >= 0 else _ABSENT

    def knows(self, name: str) -> bool:
        return name in self._changes


@dataclass
class _Choice:
    """One way to choose among the arms. `plan` says how to choose first; `counts` is out of how
    many it was chosen."""

    plan: tuple[int, ...] = ()
    counts: list[int] = field(default_factory=list)
    arms: dict[int, int] = field(default_factory=dict)

    def of(self, values: Values) -> Macro | None:
        if len(values) > 1:
            values = tuple(row for row in values if all(self.arms.get(own, arm) == arm for own, arm in row[1])) or values
        taken = 0
        if len(values) > 1:
            taken = self.plan[len(self.counts)] if len(self.counts) < len(self.plan) else 0
            self.counts.append(len(values))
        macro, arms = values[taken]
        self.arms |= dict(arms)
        return macro

    def others(self) -> Iterator[tuple[int, ...]]:
        """The plans that are like this one at first and then choose something else."""
        for at in range(len(self.plan), len(self.counts)):
            for other in range(1, self.counts[at]):
                yield (*self.plan, *(0,) * (at - len(self.plan)), other)


Way = tuple[Word, ...]


class Expander:
    """Replaces the macros of a text, as C says it: none is replaced again inside its own text."""

    def __init__(self, macros: Macros) -> None:
        self._macros, self._steps = macros, 0

    def ways(self, words: Sequence[Word]) -> list[list[Way]]:
        """The text in parts, and each part in every way that it can be."""
        found, at = [], 0
        while at < len(words):
            if not self._macros.knows(words[at].text):
                found.append([(words[at],)])
                at += 1
                continue
            own, end = self._ways_of(words, at)
            found.append(own)
            at = end
        return found

    def _ways_of(self, words: Sequence[Word], at: int) -> tuple[list[Way], int]:
        """Every way of one use. They can take in more or less of what follows, so all of them go on
        until they are equally far."""
        until = at + 1
        while True:
            found: dict[tuple[str, ...], Way] = {}
            plans, furthest, count = [()], until, 0
            while plans:
                choice = _Choice(plans.pop())
                way, end = self._replaced(words, at, until, choice.of)
                plans += choice.others()
                furthest, count = max(furthest, end), count + 1
                if count > _MOST_WAYS:
                    raise TextTooLarge(f"a macro can be replaced in more than {_MOST_WAYS} ways")
                found.setdefault(tuple(word.text for word in way), tuple(way))
            if furthest == until:
                return list(found.values()), until
            until = furthest

    def _replaced(
        self, words: Sequence[Word], at: int, until: int, choose: Callable[[Values], Macro | None]
    ) -> tuple[list[Word], int]:
        """The words up to `until`, or as far as the arguments of the last macro go."""
        waiting: deque[tuple[Word, frozenset[str]]] = deque()
        found: list[Word] = []
        while waiting or at < until:
            self._steps += 1
            if self._steps > _MOST_WORDS:
                raise TextTooLarge("the macros come to too much text")
            if waiting:
                word, hidden = waiting.popleft()
            else:
                word, hidden, at = words[at], frozenset(), at + 1
            text, start = word
            macro = None
            if text not in hidden and self._macros.knows(text):
                macro = choose(self._macros.at(text, start))
            if macro is None:
                found.append(word)
                continue
            given: dict[str, list[str]] = {}
            if macro.parameters is not None:
                taken = _arguments(waiting, words, at)
                if taken is None:
                    found.append(word)
                    continue
                arguments, at = taken
                given = _named(macro.parameters, arguments)
            filled = self._filled(macro.body, given, start, choose)
            inner = hidden | {text}
            waiting.extendleft((Word(own, start), inner) for own in reversed(filled))
        return found, at

    def _filled(
        self, body: Sequence[str], given: Mapping[str, list[str]], start: int, choose: Callable[[Values], Macro | None]
    ) -> list[str]:
        """The text of a macro with its arguments. Beside `##` they go in as they are."""
        found: list[str] = []
        at, is_pasted = 0, False
        while at < len(body):
            text = body[at]
            if text == "##":
                at, is_pasted = at + 1, True
                continue
            if text == "#" and at + 1 < len(body) and body[at + 1] in given:
                part, at = ['"', '"'], at + 1
            elif text not in given:
                part = [text]
            elif is_pasted or body[at + 1 : at + 2] == ("##",):
                part = list(given[text])
            else:
                own = [Word(word, start) for word in given[text]]
                part = [word.text for word in self._replaced(own, 0, len(own), choose)[0]]
            if is_pasted and part and found:
                found[-1] += part.pop(0)
            found += part
            at, is_pasted = at + 1, is_pasted and not part and not found
        return [word.text for text in found for word in words_of(text)] if "##" in body else found


def _arguments(waiting: deque, words: Sequence[Word], at: int) -> tuple[list[list[str]], int] | None:
    """The arguments of a call that begins with what is waiting and goes on at `at`, and where it
    ends. What was waiting is taken out."""
    count, depth, parts = 0, 0, [[]]
    while count < len(waiting) + len(words) - at:
        text = (waiting[count][0] if count < len(waiting) else words[at + count - len(waiting)]).text
        if not count and text != "(":
            return None
        count, depth = count + 1, depth + (text == "(")
        if depth == 1 and text == ",":
            parts.append([])
        elif depth > 1 or text not in "()":
            parts[-1].append(text)
        depth -= text == ")"
        if not depth:
            own = min(count, len(waiting))
            for _ in range(own):
                waiting.popleft()
            return parts, at + count - own
    return None


def _named(parameters: Sequence[str], arguments: list[list[str]]) -> dict[str, list[str]]:
    """What is left over goes to the last parameter: no word may be lost."""
    given = {name: list(own) for name, own in zip(parameters, arguments)}
    if parameters:
        for more in arguments[len(parameters) :]:
            given[parameters[-1]] += [",", *more]
    return given | {name: [] for name in parameters[len(arguments) :]}
