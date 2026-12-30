"""What the three SuperH object formats share: an object that also says which bytes are data, and
names as C spells them."""
from __future__ import annotations

import functools
import struct
from dataclasses import dataclass, field, replace
from typing import Callable, Iterable, Literal, Mapping, NamedTuple, TypeVar

from arch import get_adapter
from arch.sh import KINDS
from arch.sh_code import CodeText, PoolRef, Reach, follow
from arch.sh_insns import branch_of
from arch.sh_values import written
from core.schema import RelocSite, SliceRecord
from formats.base import FormatError, SectionView, SymbolDef
from formats.object_unit import ObjectUnit

MarkKind = Literal["code", "data", "switch8", "switch16", "switch32"]
SWITCH_WIDTHS = {"switch8": 1, "switch16": 2, "switch32": 4}


_IN_INSTRUCTIONS = ("branch12", "branch8", "pool")


def holds_data(kind: str) -> bool:
    """Whether a relocation changes a constant, so that no instruction can be there."""
    return KINDS[kind][0] not in _IN_INSTRUCTIONS


class Mark(NamedTuple):
    """`code` and `data` say what the bytes from `offset` on are, up to the next such mark. The
    others say that one entry of a PC-relative switch table is there."""

    offset: int
    kind: MarkKind


@dataclass(frozen=True, eq=False)
class ShObjectUnit(ObjectUnit):
    """`marks` and `holes` map a section's index to what the file says beyond its bytes. A hole is
    a range that the file reserves without giving a value: the linker fills it."""

    marks: Mapping[int, tuple[Mark, ...]] = field(default_factory=dict)
    holes: Mapping[int, tuple[tuple[int, int], ...]] = field(default_factory=dict)
    text_data: Mapping[int, tuple[tuple[int, int], ...]] = field(default_factory=dict)

    def _describe(self, offset, kind, section, address, symbol, walk, depth):
        for first, stop in self.text_data.get(section.index, ()):
            if first <= address < stop and kind in KINDS and holds_data(kind):
                name = next((s.name for s in self.symbols if s.section_index == section.index
                             and s.offset == first and s.storage_class == "static"), f"{section.name}+{first:#x}")
                symbol = SymbolDef(name, section.name, section.index, first, first, stop - first, "static")
                section = replace(section, executable=False, readonly=True)
                break
        return super()._describe(offset, kind, section, address, symbol, walk, depth)

    def _slice(self, symbol: SymbolDef, section: SectionView, size: int) -> SliceRecord:
        if (symbol.offset, symbol.offset + size) in self.text_data.get(section.index, ()):
            section = replace(section, executable=False, readonly=True)
        record = super()._slice(symbol, section, size)
        if not section.executable or section.index not in self.holes:
            return record
        adapter = get_adapter(self.arch)
        missing = []
        for f in adapter.pcrel_fields(record.raw_bytes, symbol.offset, record.relocs):
            if f.read_width and not owns_literal(self, section, f.target, f.read_width):
                missing.append(RelocSite(f.offset, f.kind, "invalid", "unowned literal"))
        sites = sorted((*record.relocs, *missing), key=lambda site: site.offset)
        return replace(record, relocs=tuple(sites)) if missing else record


def _pointer_uses(text: CodeText, reach: Reach, ref: PoolRef):
    """Follow one loaded address and copies of it. A long load through it can fetch a callback.
    A delay slot has the successors of its branch, even if it also has a normal way in."""
    jumps = {table.jump: table.targets for table in reach.tables}
    pending = [(ref.insn + 2, None, text.words[ref.insn // 2] >> 8 & 15, False)]
    seen = set()
    while pending:
        state = pending.pop()
        pc, slot_of, reg, indirect = state
        if pc not in reach.code or state in seen:
            continue
        seen.add(state)
        word = text.words[pc // 2]
        branch = branch_of(word, pc)
        if branch and branch.register == reg:
            yield "callback" if indirect else "call"
        if branch and branch.delayed:
            pending.append((pc + 2, pc, reg, indirect))
            continue

        out = set()
        if written(word) != reg:
            out.add((reg, indirect))
        src, dst, op = word >> 4 & 15, word >> 8 & 15, word & 0xF00F
        if op == 0x6003 and src == reg:  # mov Rm,Rn
            out.add((dst, indirect))
        # An array index can be added to the base or receive the base itself.
        # Doubling a register or subtracting it from itself loses the pointer.
        if not indirect and (
            op == 0x300C and src != dst and reg in (src, dst)
            or op == 0x3008 and dst == reg and src != dst
            or word >> 12 == 7 and dst == reg
        ):
            out.add((dst, False))
        indexed = op in (0x000C, 0x000D, 0x000E) and reg in (0, src)
        direct = op in (0x6000, 0x6001, 0x6002, 0x6004, 0x6005, 0x6006)
        disp = word >> 12 == 5 or word >> 8 in (0x84, 0x85)
        if not indirect and (indexed or src == reg and (direct or disp)):
            yield "read"
            if word >> 12 == 5 or op in (0x6002, 0x6006, 0x000E):
                out.add((dst, True))

        at = pc if slot_of is None else slot_of
        edge = branch_of(text.words[at // 2], at)
        targets = set(jumps.get(at, ()))
        if not edge or edge.falls_through:
            targets.add(pc + 2)
        if edge and edge.target is not None and not edge.is_call:
            targets.add(edge.target)
        for dest in targets:
            for number, via_table in out:
                if not edge or not edge.is_call or number > 7:
                    pending.append((dest, None, number, via_table))


def pool_targets(
    section: SectionView, endian: str, entries: Iterable[int], pointers: Mapping[int, int],
    callbacks: Mapping[int, set[int]] | None = None,
):
    """Only evidence from reachable instructions can turn a static symbol into a data table."""
    text = CodeText(section.data, 0, endian)
    if callbacks is None:
        callbacks = {at: {target} for at, target in pointers.items()}
    loaded, called, data_read, code_ptrs = set(), set(), set(), set()
    occupied, visited, waiting = set(), set(), set(entries)
    while waiting:
        entry = waiting.pop()
        if entry in visited or not 0 <= entry < text.end or entry % 2:
            continue
        visited.add(entry)
        reach = follow(text, entry)
        called.update(reach.calls)
        waiting.update(reach.calls - visited)
        occupied.update(reach.code)
        for table in reach.tables:
            occupied.update(range(table.address, table.end, 2))
        for ref in reach.refs:
            occupied.update(range(ref.address, ref.address + ref.width, 2))
            if ref.width != 4 or ref.address not in pointers:
                continue
            target = pointers[ref.address]
            loaded.add(target)
            uses = set(_pointer_uses(text, reach, ref))
            if "read" in uses:
                data_read.add(target)
            if "call" in uses:
                called.add(target)
                waiting.add(target)
            if "callback" in uses:
                targets = callbacks.get(target, set())
                code_ptrs.update(targets)
                waiting.update(targets - visited)
    code = called | code_ptrs
    return loaded - code, code, data_read - code, occupied


def owns_literal(unit: ObjectUnit, section: SectionView, offset: int, width: int) -> bool:
    """Alignment fill and zero extension never prove an initialized pool cell."""
    end = offset + width
    if section.bss or offset < 0 or end > min(section.size, len(section.data)):
        return False
    holes = unit.holes.get(section.index, ()) if isinstance(unit, ShObjectUnit) else ()
    return not any(first < end and offset < stop for first, stop in holes)


T = TypeVar("T")
_DAMAGE = (struct.error, IndexError, KeyError, ValueError, OverflowError, MemoryError)


def damage_is_format_error(what: str) -> Callable[[Callable[..., T]], Callable[..., T]]:
    """Whatever else a damaged file makes a reader raise, callers see FormatError."""

    def decorate(parse: Callable[..., T]) -> Callable[..., T]:
        @functools.wraps(parse)
        def wrapper(*args, **kwargs) -> T:
            try:
                return parse(*args, **kwargs)
            except FormatError:
                raise
            except _DAMAGE as error:
                raise FormatError(f"damaged {what} file: {error!r}") from error

        return wrapper

    return decorate


def signed(value: int, bits: int) -> int:
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def c_names(names: Iterable[str]) -> dict[str, str]:
    """How C spells each name: without the one underscore that the compiler puts before it. A name
    keeps the underscore where another symbol of the object already has the name without it."""
    names = list(names)
    taken = set(names)
    return {
        name: name[1:] if len(name) > 1 and name[0] == "_" and name[1:] not in taken else name
        for name in names
    }
