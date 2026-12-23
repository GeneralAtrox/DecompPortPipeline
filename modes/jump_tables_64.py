"""Where the indirect jumps of x86-64 and AArch64 code lead: the jump tables of its `switch`es.

As for PowerPC, a table is only taken as read where the code shows all of it. Compilers write its
entries as addresses, as distances from the image or from the table, or as small steps from a place
in the code, and MSVC may reach them through a second table of bytes.
"""
from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, replace

import capstone

from core.schema import RelocSite
from modes.jump_tables import Read, Targets, entries, within

_X86 = {
    **{name: f"r{name[-2:]}" for name in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp")},
    **{f"{one}{half}": f"r{one}x" for one in "abcd" for half in "lhx"},
    **{f"r{number}{end}": f"r{number}" for number in range(8, 16) for end in "bwd"},
    **{f"{one}{end}": f"r{one}" for one in ("si", "di", "bp", "sp") for end in ("", "l")},
}
_LOST_BY_CALL = ("rax", "rcx", "rdx", *(f"r{n}" for n in range(8, 12)), *(f"x{n}" for n in range(19)), "x30")
_ABOVE = {"ja": 1, "jbe": 1, "jae": 0, "jb": 0, "b.hi": 1, "b.ls": 1, "b.hs": 0, "b.lo": 0}
_SIZES = {"ldrb": 1, "ldrsb": 1, "ldrh": 2, "ldrsh": 2, "ldrsw": 4}
_JUMPS = frozenset({"jmp", "notrack jmp", "bnd jmp", "br", "braa", "brab", "braaz", "brabz"})
_POOL_STEP = 0x100000
_LONG = (1 << 64) - 1


@dataclass(frozen=True)
class _Value:
    """What a register holds: the address `at`; or an entry, `size` bytes long, of the table at
    `table`, turned left by `shift` and added to `at`. `through` is the byte table that the index
    comes from."""

    at: int = 0
    table: int | None = None
    size: int = 0
    is_signed: bool = False
    shift: int = 0
    through: int | None = None


def _whole(name: str | None) -> str:
    name = name or ""
    return _X86.get(name, re.sub(r"^w(?=\d)", "x", name))


class _Walk:
    def __init__(self, read: Read) -> None:
        self.read = read
        self.r: dict[str, _Value] = {}
        self.compared: int | None = None
        self.count: int | None = None

    def known(self, name: str | None) -> int | None:
        value = self.r.get(_whole(name))
        return value.at if value and value.table is None else None

    # --- values ---

    def _place(self, row: capstone.CsInsn, operand: object) -> tuple[int, str, int] | None:
        """(address, register of the index, its scale) of a memory operand with a known address."""
        memory = operand.mem
        base, index = row.reg_name(memory.base) or "", row.reg_name(memory.index) or ""
        if base == "rip":
            return (row.address + row.size + memory.disp, index, memory.scale) if not index else None
        scale = getattr(memory, "scale", 0) or 1 << getattr(operand, "shift").value
        parts = [(base, 1), (index, scale)]
        held = [(self.known(name) if by == 1 else None) if name else 0 for name, by in parts]
        if held[0] is not None and held[1] is None:
            return held[0] + memory.disp & _LONG, index, scale
        if held[1] is not None and held[0] is None and index:
            return held[1] + memory.disp & _LONG, base, 1
        return (memory.disp, index, scale) if not base and index else None

    def load(self, row: capstone.CsInsn, operand: object, size: int, is_signed: bool) -> _Value | None:
        place = self._place(row, operand)
        if place is None or not place[1] or place[2] != size:
            return None
        inner = self.r.get(_whole(place[1]))
        is_byte_table = inner and inner.size == 1 and not inner.at and not inner.shift
        return _Value(0, place[0], size, is_signed, 0, inner.table if is_byte_table else None)

    def total(self, one: str | None, two: str | None, shift: int = 0, width: int = 0) -> _Value | None:
        """The sum of two registers, the second turned left by `shift` and read with a sign from
        `width` bytes."""
        for first, second in ((one, two), (two, one)) if not shift else ((one, two),):
            at, value = self.known(first), self.r.get(_whole(second))
            if at is not None and value and value.table is not None and not value.at:
                is_signed = value.is_signed or width == value.size
                return replace(value, at=at, shift=shift, is_signed=is_signed)
        return None

    # --- one instruction ---

    def step(self, row: capstone.CsInsn) -> None:
        name, found = row.mnemonic, None
        if row.group(capstone.CS_GRP_CALL) or name in ("bl", "blr"):
            self.r = {key: value for key, value in self.r.items() if key not in _LOST_BY_CALL}
            self.compared = None
            return
        operands = row.operands
        if name in ("cmp", "subs") and len(operands) >= 2:
            last = operands[-1]
            self.compared = last.imm if last.type == capstone.CS_OP_IMM and last.imm >= 0 else None
        elif row.group(capstone.CS_GRP_JUMP) and name not in _JUMPS:
            if name not in ("b", "jmp"):
                more = _ABOVE.get(name)
                self.count = None if self.compared is None or more is None else self.compared + more
        elif {"rflags", "eflags", "nzcv"} & {row.reg_name(number) for number in row.regs_access()[1]}:
            self.compared = None
        if len(operands) >= 2 and operands[0].type == capstone.CS_OP_REG:
            found = self._x86(row, operands) if hasattr(row, "rex") else self._arm(row, operands)
        for number in row.regs_access()[1]:
            self.r.pop(_whole(row.reg_name(number)), None)
        if found:
            self.r[_whole(row.reg_name(operands[0].reg))] = found

    def _x86(self, row: capstone.CsInsn, operands: Sequence) -> _Value | None:
        name, source = row.mnemonic, operands[1]
        is_memory = source.type == capstone.CS_OP_MEM
        other = row.reg_name(source.reg) if source.type == capstone.CS_OP_REG else None
        if name == "lea":
            place = self._place(row, source)
            if place and not place[1]:
                return _Value(place[0])
            memory = source.mem
            is_sum = memory.scale == 1 and not memory.disp and memory.base and memory.index
            return self.total(row.reg_name(memory.base), row.reg_name(memory.index)) if is_sum else None
        if name in ("mov", "movabs", "movzx", "movsx", "movsxd"):
            if is_memory:
                return self.load(row, source, source.size, name.startswith("movs"))
            if source.type == capstone.CS_OP_IMM:
                return _Value(source.imm & _LONG)
            return self.r.get(_whole(other))
        if name == "add" and other:
            return self.total(row.reg_name(operands[0].reg), other)
        return None

    def _arm(self, row: capstone.CsInsn, operands: Sequence) -> _Value | None:
        name, source = row.mnemonic, operands[1]
        if name in ("adr", "adrp"):
            return _Value(source.imm & _LONG)
        if name == "mov" and source.type == capstone.CS_OP_REG:
            return self.r.get(_whole(row.reg_name(source.reg)))
        if name.startswith("ldr") and source.type == capstone.CS_OP_MEM:
            wide = 8 if row.reg_name(operands[0].reg).startswith("x") else 4
            return self.load(row, source, _SIZES.get(name, wide), name.startswith("ldrs"))
        if name == "add" and len(operands) == 3 and source.type == capstone.CS_OP_REG:
            base, last = row.reg_name(source.reg), operands[2]
            if last.type == capstone.CS_OP_IMM:
                at = self.known(base)
                return None if at is None else _Value(at + (last.imm << last.shift.value) & _LONG)
            width = re.search(r"sxt([bhw])", row.op_str)
            size = {"b": 1, "h": 2, "w": 4}[width[1]] if width else 0
            return self.total(base, row.reg_name(last.reg), last.shift.value, size)
        return None

    # --- jumps ---

    def jump(self, row: capstone.CsInsn, places: frozenset[int]) -> Targets:
        """Where an indirect jump leads. A jump through a fixed slot leaves the function, as one to
        an import does, unless the slot is seen to lead back into it."""
        operand = row.operands[0]
        if operand.type == capstone.CS_OP_MEM:
            place = self._place(row, operand)
            if place and not place[1]:
                slot = self.read(place[0], 8)
                target = int.from_bytes(slot, "little") if slot else 0
                return (target,) if target in places else ()
            value = self.load(row, operand, operand.size, False)
        else:
            value = self.r.get(_whole(row.reg_name(operand.reg)))
        if value is None or value.table is None or value.size == 8 and value.at:
            return None
        count = self.count
        if value.through is not None:
            steps = entries(self.read, value.through, count, 1, "little", False)
            count = max(steps) + 1 if steps else None
        listed = entries(self.read, value.table, count, value.size, "little", value.is_signed)
        return within([value.at + (one << value.shift) & _LONG for one in listed or ()], places)


def jumps_64(rows: Sequence[capstone.CsInsn], read: Read) -> dict[int, Targets]:
    """Where each indirect jump of a function leads. `rows` are its instructions, with details."""
    walk, found = _Walk(read), {}
    places = frozenset(row.address for row in rows)
    for row in rows:
        is_direct = bool(row.operands) and row.operands[0].type == capstone.CS_OP_IMM
        if row.mnemonic in _JUMPS and not is_direct:
            found[row.address] = walk.jump(row, places) if row.operands else None
        walk.step(row)
    return found


# --- an object that nobody linked ---------------------------------------------------------------


def _put(data: bytearray, at: int, size: int, value: int) -> None:
    data[at : at + size] = (value & (1 << 8 * size) - 1).to_bytes(size, "little")


def linked_x64(code: bytes, va: int, relocs: Sequence[RelocSite]) -> tuple[bytes, Read]:
    """The code of a COFF object's function as it reads once it lies at `va` in an image at 0, and
    what is then in memory: the function itself, and the constants that belong to it."""
    pools: list[tuple[int, bytearray]] = []

    def patched(data: bytes, base: int, sites: Sequence[RelocSite]) -> bytearray:
        made = bytearray(data)
        pools.append((base, made))
        for site in sites:
            if (place := target_of(site)) is None:
                continue
            kind, field = site.kind.removeprefix("IMAGE_REL_AMD64_"), base + site.offset
            if kind == "ADDR64":
                _put(made, site.offset, 8, place)
            elif kind in ("ADDR32", "ADDR32NB"):
                _put(made, site.offset, 4, place)
            elif found := re.fullmatch(r"REL32(?:_([1-5]))?", kind):
                _put(made, site.offset, 4, place - field - 4 - int(found[1] or 0))
        return made

    def target_of(site: RelocSite) -> int | None:
        if site.target_name == "__ImageBase":
            return site.addend
        if site.target_kind == "self":
            return va + site.addend
        if site.target_kind in ("const", "data") and (data := site.target_const_bytes) is not None:
            base = va + _POOL_STEP * len(pools)
            patched(data, base, site.target_relocs)
            return base + site.addend
        return None

    text = bytes(patched(code, va, relocs))

    def read(place: int, size: int) -> bytes | None:
        for base, data in pools:
            if base <= place and place + size <= base + len(data):
                return bytes(data[place - base : place - base + size])
        return None

    return text, read


def disassembled(arch: tuple[int, int], code: bytes, va: int) -> list[capstone.CsInsn]:
    reader = capstone.Cs(*arch)
    reader.detail = True
    return list(reader.disasm(code, va))
