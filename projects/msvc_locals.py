"""Which variables of a function on the stack nobody has the address of, as the compiler's listing tells.

The code only gives distances on the stack. The same place is one variable's here and another one's there,
and nothing tells where a variable ends. The listing names the variable of each instruction. One whose
address no instruction makes, and that none reaches by an index, is only changed where it is named.

A function of which anything is not understood is told apart from one without such variables: what it reads from the
stack is then forgotten, but not unknown.
"""
from __future__ import annotations

import re
from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field

from core.schema import RelocSite

# The name of a function in an unnamed namespace holds the path of its file, which may have spaces. MSVC 6
# writes it through `printf` here, so that `?%C:\` becomes `?:\`. Later compilers leave out the `NEAR`.
# Ahead of it stand the places of its variables, counted from where the stack was at first or from the frame.
_FUNCTION = re.compile(
    r"((?:^[^\s;]\S* = -?\d+[^\n]*\n)*)"
    r"^[^\s;][^\r\n]*?[ \t]PROC(?:[ \t]+NEAR)?[ \t]*(?:;[^\n]*)?\r?\n(.*?)^[^\s;][^\r\n]*?[ \t]ENDP\b",
    re.MULTILINE | re.DOTALL,
)
_LINE = re.compile(r"^  ([0-9a-f]{5})\t((?:[0-9a-f]{2} ?)+)(?:\t+ ?(.*))?$")
_MORE = re.compile(r"^\t((?:[0-9a-f]{2} ?)+)(?:\t+ ?(.*))?$")  # of an instruction that needs two lines
_PLACE = re.compile(r"^(\S+) = (-?\d+)", re.MULTILINE)
_TOP, _FRAME = re.compile(r"\besp\b"), re.compile(r"\b(?:ebp|esp)\b")
_SETS_FRAME = re.compile(r"mov\t ebp, esp|call\t __EH_prolog|.*\d\+\[ebp")  # else `ebp` is a register like all others
_BY_FRAME = re.compile(r"([A-Za-z_$?@][\w$?@]*)\[ebp")
# `_name$[ebp+4]`, `$T123[esp+eax*4+8]`, or `-4+[ebp]` for a register that had to be kept.
_VARIABLE = re.compile(
    r"(?<![\w$?@])(?:([A-Za-z_$?@][\w$?@]*)|-?\d+\+?)\[(?:esp|ebp)((?:\+e\w\w(?:\*\d)?)?)(?:[+-]\d+)*\]"
)
# All else that may be done with the registers of the stack.
_KEPT = re.compile(
    r"(?:push|pop)\t ebp|mov\t (?:ebp, esp|esp, ebp)|(?:sub|add)\t esp, \S+|mov\t DWORD PTR fs:\S+, esp"
    r"|mov\t esp, DWORD PTR __\$SEHRec\$\[ebp(?:[+-]\d+)?\]|f\w+\t \w+ PTR \[esp\]"
)
# The lower end of the stack is an argument that is built there, if it is below all variables: see `_Room`.
_BUILT = re.compile(r"mov\t [^,]+, esp")
_IN_BUILT = re.compile(r"\b(BYTE|WORD|DWORD|QWORD|TBYTE) PTR \[esp(?:\+(\d+))?\]")
_BYTES = {"BYTE": 1, "WORD": 2, "DWORD": 4, "QWORD": 8, "TBYTE": 10}
_MOVES = re.compile(r"(add|sub)\t esp, (-?\d+)")


@dataclass(frozen=True, slots=True)
class Locals:
    """The offsets of the instructions that use a variable on the stack: `private` those of one whose address nobody
    has, `names` {instruction: variable} those of all others."""

    private: frozenset[int] = frozenset()
    names: Mapping[int, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class _Line:
    at: int
    data: bytes
    text: str


def _parts(body: str) -> Iterator[list[_Line]]:
    """The instructions of a function, and those of each of its handlers for exceptions, which are apart."""
    part: list[_Line] = []
    for line in _lines(body):
        if part and line.at <= part[-1].at:
            yield part
            part = []
        part.append(line)
    yield part


def _lines(body: str) -> Iterator[_Line]:
    at, data, texts = -1, b"", []
    for row in body.split("\n"):
        row = row.partition(";")[0].rstrip()
        if first := _LINE.match(row):
            if texts:
                yield _Line(at, data, texts[0])
            at, data, texts = int(first[1], 16), bytes.fromhex(first[2]), [first[3]] if first[3] else []
        elif data and (more := _MORE.match(row)):
            data, texts = data + bytes.fromhex(more[1]), texts + ([more[2]] if more[2] else [])
    if texts:
        yield _Line(at, data, texts[0])


class _Room:
    """How many bytes the stack has at least below all variables of a function, as its instructions stand. A call may
    take its arguments off, and what stands behind a jump is reached from elsewhere: only the variables are then
    known to be there. How far the stack reaches is the same on every way to an instruction."""

    def __init__(self, places: Collection[int], *, is_framed: bool) -> None:
        self._floor = 4 * is_framed - min(places, default=0)
        self._depth = 0

    def __bool__(self) -> bool:
        return self._depth > self._floor

    def holds(self, text: str) -> bool:
        """Whether an instruction only uses what is there, by its distance from the stack's end."""
        found = _IN_BUILT.search(text)
        if not found or _FRAME.search(text.replace(found[0], "", 1)):
            return False
        return int(found[2] or 0) + _BYTES[found[1]] <= self._depth - self._floor

    def pass_by(self, text: str) -> None:
        name, was = text.partition("\t")[0], self._depth
        if name == "call" and "__EH_prolog" in text:  # which makes no room for variables
            return
        if name in ("call", "jmp") or name.startswith("ret"):
            self._depth = self._floor
        elif name in ("push", "pop"):
            self._depth += 4 if name == "push" else -4
        elif moved := _MOVES.fullmatch(text):
            self._depth += int(moved[2]) * (1 if moved[1] == "sub" else -1)
        if was >= self._floor:  # the variables are there up to the function's end
            self._depth = max(self._depth, self._floor)


def _is_framed(lines: Sequence[_Line], places: Mapping[str, int]) -> bool:
    """Whether `ebp` tells where the variables are, whatever the handlers find them by."""
    return any(
        _SETS_FRAME.match(line.text) or (found := _BY_FRAME.search(line.text)) and found[1] in places for line in lines
    )


def _private(lines: Sequence[_Line], handlers: Sequence[_Line], places: Mapping[str, int]) -> Locals | None:
    """The instructions of variables with an address and without one. None if anything is not understood. What a handler
    uses may change wherever an exception is thrown. It finds the variables by `ebp`, though the function may not."""
    named: dict[int, str] = {}
    taken: set[str] = set()
    is_framed = _is_framed(lines, places)
    room = _Room(places.values(), is_framed=is_framed)
    for number, line in enumerate((*lines, *handlers)):
        is_handler = number >= len(lines)
        stack, is_built = _FRAME if is_framed or is_handler else _TOP, is_framed or is_handler or bool(room)
        is_in_room = not is_handler and room.holds(line.text)
        room.pass_by(line.text)
        if not stack.search(line.text):
            continue
        found = _VARIABLE.search(line.text)
        rest = line.text.replace(found[0], "", 1) if found else line.text
        if not found or stack.search(rest):
            if is_in_room or _KEPT.fullmatch(line.text) or is_built and _BUILT.fullmatch(line.text):
                continue
            return None
        name = found[1] or ""  # a register that is kept has no name, and no address either
        if line.text.startswith("lea") or found[2]:
            if not name:
                return None
            taken.add(name)
        if is_handler:
            taken.add(name)
        else:
            named[line.at] = name
    return Locals(
        frozenset(at for at, name in named.items() if name not in taken),
        {at: name for at, name in named.items() if name in taken},
    )  # fmt: skip


def locals_in(listing: str, code: bytes, sites: Sequence[RelocSite]) -> Locals | None:
    """What the instructions in the `code` of a function use on the stack. Only what holds for every function of this
    code in the listing. None if there is none, or if one is not understood."""
    fields = {site.offset + number for site in sites for number in range(4)}
    found: list[Locals | None] = []
    for places, body in _FUNCTION.findall(listing):
        lines, *handlers = _parts(body)
        if lines and _is_same(lines, code, fields):
            known = {name: int(place) for name, place in _PLACE.findall(places)}
            found.append(_private(lines, [line for part in handlers for line in part], known))
    if not found or None in found:
        return None
    first, *others = found
    names = {at: name for at, name in first.names.items() if all(one.names.get(at) == name for one in others)}
    return Locals(first.private.intersection(*(one.private for one in others)), names)


def _is_same(lines: Sequence[_Line], code: bytes, fields: set[int]) -> bool:
    """Whether a listed function has these bytes, but for the relocated fields and what fills up its end."""
    end = 0
    for line in lines:
        there = code[line.at : line.at + len(line.data)]
        if line.at != end or len(there) != len(line.data):
            return False
        if any(one != other and end + at not in fields for at, (one, other) in enumerate(zip(line.data, there))):
            return False
        end += len(line.data)
    return not code[end:].strip(b"\x90\xcc\x00")
