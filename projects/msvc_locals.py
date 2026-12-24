"""Which variables of a function on the stack nobody has the address of, as the compiler's listing tells.

The code only gives distances on the stack. The same place is one variable's here and another one's there,
and nothing tells where a variable ends. The listing names the variable of each instruction. One whose
address no instruction makes, and that none reaches by an index, is only changed where it is named.
"""
from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass

from core.schema import RelocSite

# The name of a function in an unnamed namespace holds the path of its file, which may have spaces. MSVC 6
# writes it through `printf` here, so that `?%C:\` becomes `?:\`. Later compilers leave out the `NEAR`.
_FUNCTION = re.compile(
    r"^[^\s;][^\r\n]*?[ \t]PROC(?:[ \t]+NEAR)?[ \t]*(?:;[^\n]*)?\r?\n(.*?)^[^\s;][^\r\n]*?[ \t]ENDP\b",
    re.MULTILINE | re.DOTALL,
)
_LINE = re.compile(r"^  ([0-9a-f]{5})\t((?:[0-9a-f]{2} ?)+)(?:\t+ ?(.*))?$")
_MORE = re.compile(r"^\t((?:[0-9a-f]{2} ?)+)(?:\t+ ?(.*))?$")  # of an instruction that needs two lines
_TOP, _FRAME = re.compile(r"\besp\b"), re.compile(r"\b(?:ebp|esp)\b")
_HAS_FRAME = re.compile(r"mov\t ebp, esp|.*[$+]\w*\[ebp")  # else `ebp` is a register like all others
# `_name$[ebp+4]`, `$T123[esp+eax*4+8]`, or `-4+[ebp]` for a register that had to be kept.
_VARIABLE = re.compile(
    r"(?<![\w$?@])(?:([A-Za-z_$?@][\w$?@]*)|-?\d+\+?)\[(?:esp|ebp)((?:\+e\w\w(?:\*\d)?)?)(?:[+-]\d+)*\]"
)
# All else that may be done with the registers of the stack.
_KEPT = re.compile(
    r"(?:push|pop)\t ebp|mov\t (?:ebp, esp|esp, ebp)|(?:sub|add)\t esp, \S+|mov\t DWORD PTR fs:\S+, esp"
    r"|mov\t esp, DWORD PTR __\$SEHRec\$\[ebp(?:[+-]\d+)?\]|f\w+\t \w+ PTR \[esp\]"
)
# Behind a frame the lower end of the stack is an argument that is built there, never a variable.
_BUILT = re.compile(r"mov\t [^,]+, esp")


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


def _private(lines: Sequence[_Line], handlers: Sequence[_Line]) -> set[int]:
    """The instructions of variables without an address. None if anything is not understood. What a handler
    uses may change wherever an exception is thrown."""
    named: dict[int, str] = {}
    taken: set[str] = set()
    stack = _FRAME if handlers or any(_HAS_FRAME.match(line.text) for line in lines) else _TOP
    for number, line in enumerate((*lines, *handlers)):
        if not stack.search(line.text):
            continue
        found = _VARIABLE.search(line.text)
        rest = line.text.replace(found[0], "", 1) if found else line.text
        if not found or stack.search(rest):
            if _KEPT.fullmatch(line.text) or stack is _FRAME and _BUILT.fullmatch(line.text):
                continue
            return set()
        name = found[1] or ""  # a register that is kept has no name, and no address either
        if line.text.startswith("lea") or found[2]:
            if not name:
                return set()
            taken.add(name)
        if number >= len(lines):
            taken.add(name)
        else:
            named[line.at] = name
    return {at for at, name in named.items() if name not in taken}


def private_uses(listing: str, code: bytes, sites: Sequence[RelocSite]) -> frozenset[int]:
    """The offsets in the `code` of a function of all instructions that use a variable on the stack whose
    address nobody has. Only those that hold for every function of this code in the listing."""
    fields = {site.offset + number for site in sites for number in range(4)}
    found: list[set[int]] = []
    for body in _FUNCTION.findall(listing):
        lines, *handlers = _parts(body)
        if lines and _is_same(lines, code, fields):
            found.append(_private(lines, [line for part in handlers for line in part]))
    return frozenset(set.intersection(*found)) if found else frozenset()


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
