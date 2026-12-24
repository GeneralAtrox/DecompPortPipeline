"""x86-32 functions of a stripped program, decoded into basic blocks for `cold_flow`.

Only the program's own bytes are read, and nothing is ever run.
"""
from __future__ import annotations

import bisect
import re
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import cached_property, lru_cache
from typing import NamedTuple

import capstone

from formats.base import BinaryImage, FormatError
from symbols.code_xrefs import function_starts
from symbols.function_starts import find_starts
from symbols.rtti import Memory

_SIZES = {"byte": 1, "word": 2, "dword": 4, "qword": 8, "xword": 10, "fword": 6, "xmmword": 16}
_FULL = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")
REGISTERS: dict[str, tuple[str, int]] = {name: (name, 4) for name in _FULL}  # name: (whole, width)
REGISTERS |= {name[1:]: (name, 2) for name in _FULL}
REGISTERS |= {f"{name[1]}{half}": (name, 1) for name in _FULL[:4] for half in "lh"}
_TERM = re.compile(r"([+-]?)\s*([a-z]+|0x[0-9a-f]+|\d+)(?:\*(\d))?")
_ENDS = frozenset({"ret", "retf", "jmp", "int3", "hlt", "ud2", "iretd"})
_MAX_TABLE = 1024
_WINDOW = 128  # bytes to decode at once: most of them are never reached from one branch
_LONGEST = 15  # bytes of an x86 instruction
_IMPORT_JUMP = b"\xff\x25"  # these stand one behind the other, without padding


class Mem(NamedTuple):
    size: int
    base: str | None
    index: str | None
    scale: int
    disp: int


class Insn(NamedTuple):
    va: int
    size: int
    name: str
    ops: tuple  # `Mem`, a register's name, or an int


@dataclass
class Block:
    va: int
    insns: list[Insn]
    after: tuple[int, ...] = ()  # blocks that control can go on to, the next one first


@dataclass
class ColdCode:
    """One function. `tails` are the functions that it jumps to, `pops` what its `ret` takes."""

    va: int
    end: int = 0
    blocks: dict[int, Block] = field(default_factory=dict)
    tails: tuple[int, ...] = ()
    pops: int | None = None


def _number(text: str) -> int:
    return int(text, 0)


@lru_cache(maxsize=1 << 18)
def parse_operands(text: str) -> tuple:
    """`dword ptr [esi + 0x10], eax` as (Mem, "eax"). Segment overrides give an absolute Mem with
    base `fs`, which is no register that anything is known of."""
    if not text:
        return ()
    found = []
    for part in text.split(", "):
        if "[" not in part:
            is_number = part[0] in "-0123456789" and ":" not in part  # `0x8f:0x10` is a far jump
            found.append(_number(part) & 0xFFFFFFFF if is_number else part)
            continue
        head, _, body = part.partition("[")
        words = head.split()
        size = _SIZES.get(words[0], 0) if words else 0
        base = "fs" if head[-3:] in ("fs:", "gs:") else None
        index, scale, disp = None, 1, 0
        for sign, term, times in _TERM.findall(body.rstrip("]")):
            if term[0].isdigit():
                disp += -_number(term) if sign == "-" else _number(term)
            elif times or base:
                index, scale = term, int(times or 1)
            else:
                base = term
        found.append(Mem(size, base, index, scale, disp))
    return tuple(found)


def is_string(insn: Insn) -> bool:
    """`movsd`, `stosb` and the like, also with `rep`, that move `esi` and `edi` on."""
    return insn.name != "movsx" and insn.name.split()[-1][:4] in ("movs", "stos", "scas", "cmps", "lods")


class ColdImage:
    """The functions of a program, found from calls, tables and padding, and decoded when asked."""

    def __init__(self, image: BinaryImage) -> None:
        if image.arch != "x86_32":
            raise FormatError(f"cold synthesis reads x86_32 programs, not {image.arch}")
        self.image, self.memory = image, Memory(image)
        self._decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        self.code_size = sum(len(s.data) for s in image.sections if s.executable)

    def _called(self) -> set[int]:
        """Functions that a call, a frame prologue or a pointer in the data leads to. `find_starts`
        misses those off a 16-byte boundary that follow `ret N` or a jump."""
        found = {va for va in function_starts(self.image) if self.memory.is_code(va)}
        for section in self.memory.code:
            data, at = section.data, section.data.find(0xE8)
            while 0 <= at <= len(data) - 5:
                target = section.va + at + 5 + struct.unpack_from("<i", data, at + 1)[0]
                if target not in found and self.is_plausible(target):
                    found.add(target)
                at = data.find(0xE8, at + 1)
        for _, value in self.memory.words():
            if value not in found and value % 16 == 0 and self.is_plausible(value):
                found.add(value)
        return found

    def _find_functions(self) -> dict[int, ColdCode]:
        """What follows padding may begin a function, or be the middle of one whose bytes look like
        padding. So it counts only where the function before it has no code."""
        sure = self._called()
        self._maybe = {va for va in find_starts(self.image) if self.memory.is_code(va)} - sure
        self._sure = sorted(sure)
        found, end = {}, 0
        for va in sorted(sure | self._maybe):
            if va in sure or va >= end:
                found[va] = self._walk(va)
                end = found[va].end
        return dict(sorted(self._add_tails(found).items()))

    def _add_tails(self, found: dict[int, ColdCode]) -> dict[int, ColdCode]:
        """Functions that others only jump to, as `if (one) one->Run()` at the end does. Without padding
        nothing else shows them. What lies in a function that is known is a part of it."""
        starts, work = sorted(found), [target for one in found.values() for target in one.tails]
        while work:
            va = work.pop()
            at = bisect.bisect_right(starts, va)
            if va in found or at and va < found[starts[at - 1]].end or not self.is_plausible(va):
                continue
            starts.insert(at, va)
            bisect.insort(self._sure, va)
            found[va] = self._walk(va)
            work += found[va].tails
        return found

    @cached_property
    def functions(self) -> dict[int, ColdCode]:
        return self._find_functions()

    def is_start(self, va: int) -> bool:
        return va in self.functions

    def is_plausible(self, va: int) -> bool:
        """Whether a function can begin here: on a boundary, or behind something that ends one."""
        for section in self.memory.code:
            at = va - section.va
            if 0 <= at < len(section.data):
                if at == 0 or section.data[at : at + 2] == _IMPORT_JUMP:
                    return True
                before = section.data[max(at - 6, 0) : at]
                return section.data[at] not in (0xCC, 0x00) and (
                    before[-1] in (0x90, 0xCC, 0xC3)
                    or before[-3:-2] == b"\xc2" and before[-1] == 0
                    or before[-5:-4] == b"\xe9" or before[-6:-4] == _IMPORT_JUMP
                    or before[-2:-1] == b"\xeb"
                )
        return False

    def _limit(self, va: int) -> int:
        """Where the next function starts for sure, or the section ends."""
        at = bisect.bisect_right(self._sure, va)
        section = self.image.section_at(va)
        end = section.va + len(section.data)
        return min(self._sure[at], end) if at < len(self._sure) else end

    # --- decoding -----------------------------------------------------------------------------

    def _table(self, start: int, low: int, high: int) -> list[int]:
        """Targets of a jump table. MSVC may index it from a value above 0, so it can begin some
        words behind the address that the jump holds."""
        found: list[int] = []
        while len(found) < _MAX_TABLE:
            target = self.memory.number(start + 4 * len(found))
            if target is None or not low <= target < high:
                break
            found.append(target)
        return found

    def _decode(self, data: bytes, base: int, at: int, limit: int) -> Iterator[tuple]:
        """Instructions from `at` on. Capstone decodes all that it is given before it returns the
        first one, so it gets a window at a time, and what the window's end may cut is left to the
        next one."""
        while at < limit:
            end = min(at + _WINDOW, limit)
            whole = end if end == limit else end - _LONGEST
            before = at
            for found in self._decoder.disasm_lite(data[at - base : end - base], at):
                if found[0] > whole:
                    break
                yield found
                at = found[0] + found[1]
            if at == before or at <= whole and at < limit:
                return  # these bytes are no instruction

    def _walk(self, start: int) -> ColdCode:
        limit = self._limit(start)
        section = self.image.section_at(start)
        data, base = section.data, section.va
        seen: dict[int, Insn] = {}
        leaders, tails, pops = {start}, {}, None
        jumps: dict[int, list[int]] = {}  # the instruction, and where in the function it leads
        work = [start]
        while work:
            at = work.pop()
            if at in seen or not start <= at < limit:
                continue
            for va, size, name, text in self._decode(data, base, at, limit):
                if va in seen:
                    leaders.add(va)
                    break
                ops = parse_operands(text)
                seen[va] = Insn(va, size, name, ops)
                if name[0] == "j" or name.startswith("loop"):
                    targets = list(ops[:1]) if ops and isinstance(ops[0], int) else []
                    if ops and isinstance(ops[0], Mem) and ops[0].index and ops[0].scale == 4:
                        targets = self._table(ops[0].disp, start, limit)
                    jumps[va] = targets
                    for target in targets:
                        inside = start < target < limit or target == start and name != "jmp"
                        if inside and not (name == "jmp" and target in self._maybe):
                            leaders.add(target)
                            work.append(target)
                        elif name == "jmp" and self.memory.is_code(target):
                            tails[target] = None
                    if name != "jmp":
                        leaders.add(va + size)
                if name in _ENDS:
                    if name == "ret":
                        pops = max(pops or 0, ops[0] if ops else 0)
                    break
        code = ColdCode(start, start, tails=tuple(tails), pops=pops)
        self._split(code, seen, leaders, jumps)
        return code

    @staticmethod
    def _split(
        code: ColdCode, seen: dict[int, Insn], leaders: set[int], jumps: dict[int, list[int]]
    ) -> None:
        block, expected = None, None
        for va in sorted(seen):
            insn = seen[va]
            if block is None or va in leaders or va != expected:
                block = code.blocks[va] = Block(va, [])
            block.insns.append(insn)
            expected = code.end = va + insn.size
            if va in jumps or insn.name in _ENDS:
                block = None
        for block in code.blocks.values():
            last = block.insns[-1]
            after = [] if last.name in _ENDS else [last.va + last.size]
            block.after = tuple(
                dict.fromkeys(at for at in after + jumps.get(last.va, []) if at in code.blocks)
            )
