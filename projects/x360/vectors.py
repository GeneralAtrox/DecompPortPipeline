"""The vector loads and stores of 14.00, whose kit has `__lvx` and `__stvx` as macros of casts. Once they
are replaced they look like a place in an object that is written as a number.

Nothing in that text tells a use of the kit's macro from the same casts written by a project. So the
compiler is asked for the text a second time, with the two names left as they are. Where both texts are
the same but for exactly what the kit's macro makes of such a use, the use is real. All other casts stay.

A real use is still no load where its lvalue is read as something else: through a reference, an address
or a member. There the casts stay as well. 16.00 has functions in place of the macros, so there is none.
"""
from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, replace

from modes.mode_a.lint_text import Word, closing, words_of
from projects.x360.preprocessed import Preprocessed
from projects.x360.text import Whole
from projects.x360.vector_values import Values

LOAD, STORE = "__lvx", "__stvx"
MACRO_FORM = re.compile(rf"^[ \t]*#[ \t]*define[ \t]+{LOAD}\(", re.M)  # in the kit's own header
# Goes before a source. The kit's header is guarded, so the two names stay without a macro behind it.
UNNAMED = f"#include <vectorintrinsics.h>\n#undef {LOAD}\n#undef {STORE}\n"
_PLACE = "reinterpret_cast<{0}__vector4*>(reinterpret_cast<{0}char*>(BASE) + (OFFSET))"
_PLACE_OF_C = "(__vector4*)((char*)(BASE) + (OFFSET))"
_FORMS = {
    LOAD: [f"(*({place}))" for place in (_PLACE.format("const "), _PLACE_OF_C)],
    STORE: [f"*({place}) = (VALUE);" for place in (_PLACE.format(""), _PLACE_OF_C)],
}
_WORDS = {name: [[word.text for word in words_of(form)] for form in forms] for name, forms in _FORMS.items()}
_PARAMETERS = {LOAD: ("BASE", "OFFSET"), STORE: ("VALUE", "BASE", "OFFSET")}


class _Different(Exception):
    """The two texts differ in something else."""


@dataclass(frozen=True)
class _Use:
    """One use: its words with the name in place are `first` to `last`, those of the casts begin at
    `start` and end before `end`, and `places` has where each argument begins and ends in them."""

    name: str
    first: int
    last: int
    start: int
    end: int
    places: dict[str, tuple[int, int]]


class _Aligned:
    """`named` is the text with the two names in it, and `made` that with the casts."""

    def __init__(self, named: Sequence[Word], made: Sequence[Word]) -> None:
        self._named, self._made, self.uses = named, made, []
        if self._go(0, len(named), 0) != len(made):
            raise _Different

    def _expect(self, at: int, text: str) -> int:
        if at >= len(self._made) or self._made[at].text != text:
            raise _Different
        return at + 1

    def _go(self, at: int, end: int, to: int) -> int:
        while at < end:
            text = self._named[at].text
            if text in _FORMS and to < len(self._made) and self._made[to].text != text:
                at, to = self._use(at, end, to)
            else:
                at, to = at + 1, self._expect(to, text)
        return to

    def _use(self, first: int, end: int, start: int) -> tuple[int, int]:
        name = self._named[first].text
        last = closing(self._named, first + 1) if first + 1 < end and self._named[first + 1].text == "(" else end
        given = self._arguments(first + 2, last) if last < end else []
        if len(given) != len(_PARAMETERS[name]):
            raise _Different
        arguments = dict(zip(_PARAMETERS[name], given))
        texts = [word.text for word in self._made[start : start + 24]]
        form = next((own for own in _WORDS[name] if own[: own.index("BASE")] == texts[: own.index("BASE")]), None)
        if form is None:
            raise _Different
        places, to = {}, start
        for text in form:
            if text in arguments:
                begin, to = to, self._go(*arguments[text], to)
                places[text] = begin, to
            else:
                to = self._expect(to, text)
        self.uses.append(_Use(name, first, last, start, to, places))
        return last + 1, to

    def _arguments(self, at: int, end: int) -> list[tuple[int, int]]:
        found, begin = [], at
        while at < end:
            text = self._named[at].text
            if text == ",":
                found.append((begin, at))
                begin = at + 1
            at = closing(self._named, at) + 1 if text == "(" else at + 1
        return [*found, (begin, end)]


def with_vectors(read: Preprocessed, named: Preprocessed) -> Preprocessed:
    """`read` with its real loads and stores by their names. `named` is the same source behind
    `UNNAMED`. In `whole` those are left as casts that do not give a vector; `with_loads` has all of
    them, so that one that the original cannot have is found wherever it is."""
    size, own = _own_size(read), named.whole.code[: _own_size(named)]
    if not (LOAD in own or STORE in own):
        return read
    made, words = words_of(read.whole.code, 0, size), words_of(own)
    try:
        uses = _Aligned(words, made).uses
    except _Different:
        return read
    values = Values(words, words_of(read.whole.code, size))
    real = [use for use in uses if (values.is_store(use.first) if use.name == STORE else values.is_load(use.first, use.last))]
    return replace(read, whole=_renamed(read.whole, made, real), with_loads=_renamed(read.whole, made, uses))


def _own_size(read: Preprocessed) -> int:
    """How much of the text is the project's."""
    return read.whole.parts[read.own_parts][0] if read.own_parts < len(read.whole.parts) else len(read.whole.code)


def _renamed(whole: Whole, made: Sequence[Word], uses: Sequence[_Use]) -> Whole:
    """The text with these uses by their names. Every line keeps its number and every part its size."""
    pieces, at, code = [], 0, whole.code
    edits = []
    for use in uses:
        (base, base_end), (offset, offset_end) = use.places["BASE"], use.places["OFFSET"]
        last = use.places["VALUE"][0] - 3 if use.name == STORE else use.end - 1  # what closes the place
        edits += [(made[use.start].start, made[base - 1].start, use.name + "("),
                  (made[base_end].start + 1, made[offset - 1].start, ","),
                  (made[offset_end].start + 1, made[last].start + 1, ")")]  # fmt: skip
    for start, end, text in sorted(edits):
        lines = code.count("\n", start, end)
        pieces += [code[at:start], text, "\n" * lines, " " * (end - start - len(text) - lines)]
        at = end
    new = "".join((*pieces, code[at:]))
    ends = [part[0] for part in whole.parts[1:]] + [len(new)]
    parts = [(start, file, old[:begin] + new[start:end], begin) for (start, file, old, begin), end in zip(whole.parts, ends)]
    return Whole(new, parts)
