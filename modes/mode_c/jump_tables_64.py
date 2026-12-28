"""Where the indirect jumps of x86-64 and AArch64 code lead: the jump tables of its `switch`es.

As for PowerPC, a table is only taken as read where the code shows all of it, and what bounds the
register that it is read with. Compilers write its entries as addresses, as distances from the image
or from the table, or as small steps from a place in the code, and MSVC may reach them through a
second table of bytes.
"""
from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, replace

import capstone

from modes.mode_c.jump_ranges import Span, State, Step, Targets, follow, number, whole
from modes.mode_c.jump_tables import Read, entries, within

_X86 = {
    **{name: f"r{name[-2:]}" for name in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp")},
    **{f"{one}{half}": f"r{one}x" for one in "abcd" for half in "lhx"},
    **{f"r{number}{end}": f"r{number}" for number in range(8, 16) for end in "bwd"},
    **{f"{one}{end}": f"r{one}" for one in ("si", "di", "bp", "sp") for end in ("", "l")},
}
_LOST_BY_CALL = ("rax", "rcx", "rdx", *(f"r{n}" for n in range(8, 12)), *(f"x{n}" for n in range(19)), "x30")
# What a branch shows of a compare where it is taken, and where it is not.
_SHOWS = {
    "ja": ("above", "upto"), "jbe": ("upto", "above"), "jae": ("from", "below"), "jb": ("below", "from"),
    "je": ("equal", ""), "jne": ("", "equal"),
    "b.hi": ("above", "upto"), "b.ls": ("upto", "above"), "b.hs": ("from", "below"), "b.lo": ("below", "from"),
    "b.eq": ("equal", ""), "b.ne": ("", "equal"),
}  # fmt: skip
_SIZES = {"ldrb": 1, "ldrsb": 1, "ldrh": 2, "ldrsh": 2, "ldrsw": 4}
_JUMPS = frozenset({"jmp", "notrack jmp", "bnd jmp", "br", "braa", "brab", "braaz", "brabz"})
_ENDS = frozenset({"int3", "ud2", "hlt", "udf", "brk"})
_FLAGS = frozenset({"rflags", "eflags", "nzcv"})
_TESTS = frozenset({"cmp", "cmn", "tst", "ccmp", "ccmn", "test"})
# All of x86's that are trusted to leave the flags alone. Capstone's lists leave out that `cmpxchg`,
# `xadd` and some forms of `test` write them, so any other instruction, or prefix, ends a compare.
_CONDITIONS = ("a", "ae", "b", "be", "e", "ne", "g", "ge", "l", "le", "o", "no", "p", "np", "s", "ns")
_KEEPS_FLAGS = frozenset({
    "mov", "movabs", "movzx", "movsx", "movsxd", "lea", "push", "pop", "xchg", "nop", "fnop", "endbr64",
    "cbw", "cwde", "cdqe", "cwd", "cdq", "cqo", *(f"{does}{when}" for does in ("set", "cmov") for when in _CONDITIONS),
})  # fmt: skip
_WRITE_RAX = ("cmpxchg", "xlatb")
_SYSTEM_CALLS = frozenset({"syscall", "sysenter", "int", "svc", "hvc", "smc"})
# These leave the upper half of a register alone at times, although they name its lower one.
_KEEP_UPPER = frozenset({"bsf", "bsr", "cmpxchg", "xchg", "xadd"})
_LONG = (1 << 64) - 1


@dataclass(frozen=True)
class _Value:
    """What a register holds: the address `at`; or an entry, `size` bytes long, of the table at
    `table`, turned left by `shift` and added to `at`. `index` are the places of the table that it
    may come from. `through` is the byte table that this index comes from, and its own index."""

    at: int = 0
    table: int | None = None
    size: int = 0
    is_signed: bool = False
    shift: int = 0
    index: Span | None = None
    through: tuple[int, Span] | None = None


def _whole(name: str | None) -> str:
    name = name or ""
    return _X86.get(name, re.sub(r"^w(?=\d)", "x", name))


def _low(row: capstone.CsInsn, operand: object) -> tuple[str, int] | None:
    """A register and how many of its low bytes an operand means. None for `ah` and the like."""
    if operand.type != capstone.CS_OP_REG:
        return None
    name = row.reg_name(operand.reg)
    if name in ("ah", "bh", "ch", "dh"):
        return None
    if hasattr(row, "rex"):
        return (_whole(name), operand.size) if operand.size in (1, 2, 4, 8) else None
    return (_whole(name), 4 if name.startswith("w") else 8) if name[0] in "wx" else None


def _copied(value: _Value | None, width: int, sign_to: int) -> _Value | None:
    """The value of a register that takes the low `width` bytes of another, as `State.copied` does."""
    if value is None or width == 8:
        return value
    if value.table is None:
        low = value.at & (1 << 8 * width) - 1
        return None if sign_to and low >> 8 * width - 1 else _Value(low)
    if value.at or value.shift or sign_to == 4 or value.size > width:
        return None
    if value.size == width:
        return replace(value, is_signed=bool(sign_to))
    return None if value.is_signed else value


class _Machine:
    def __init__(self, rows: Sequence[capstone.CsInsn], read: Read) -> None:
        self.read = read
        self.rows = {row.address: row for row in rows}
        self.places = frozenset(self.rows)

    # --- values ---

    @staticmethod
    def _known(state: State, name: str | None) -> int | None:
        value = state.values.get(_whole(name))
        return value.at if value and value.table is None else None

    def _place(self, state: State, row: capstone.CsInsn, operand: object) -> tuple[int, str, int] | None:
        """(address, register of the index, its scale) of a memory operand with a known address."""
        memory = operand.mem
        base, index = row.reg_name(memory.base) or "", row.reg_name(memory.index) or ""
        if base == "rip":
            return (row.address + row.size + memory.disp, index, memory.scale) if not index else None
        scale = getattr(memory, "scale", 0) or 1 << getattr(operand, "shift").value
        parts = [(base, 1), (index, scale)]
        held = [(self._known(state, name) if by == 1 else None) if name else 0 for name, by in parts]
        if held[0] is not None and held[1] is None:
            return held[0] + memory.disp & _LONG, index, scale
        if held[1] is not None and held[0] is None and index:
            return held[1] + memory.disp & _LONG, base, 1
        return (memory.disp, index, scale) if not base and index else None

    def _load(
        self, state: State, row: capstone.CsInsn, operand: object, size: int, is_signed: bool
    ) -> _Value | None:
        place = self._place(state, row, operand)
        if place is None or not place[1] or place[2] != size:
            return None
        width = 4 if re.match(r"w\d|e|r\d+d", place[1]) else 8
        index = state.span(_whole(place[1]), width)
        if getattr(operand, "ext", 0) == capstone.arm64.ARM64_EXT_SXTW and index.most >> 31:
            return None
        inner = state.values.get(_whole(place[1]))
        is_byte_table = inner and inner.size == 1 and not inner.at and not inner.shift
        through = (inner.table, inner.index) if is_byte_table and not inner.is_signed else None
        return _Value(0, place[0], size, is_signed, 0, index, through)

    def _total(
        self, state: State, one: str | None, two: str | None, shift: int = 0, width: int = 0
    ) -> _Value | None:
        """The sum of two registers, the second turned left by `shift` and read with a sign from
        `width` bytes."""
        for first, second in ((one, two), (two, one)) if not shift else ((one, two),):
            at, value = self._known(state, first), state.values.get(_whole(second))
            if at is not None and value and value.table is not None and not value.at:
                is_signed = value.is_signed or width == value.size
                return replace(value, at=at, shift=shift, is_signed=is_signed)
        return None

    # --- one instruction ---

    def step(self, at: int, state: State) -> Step | None:
        row, name = self.rows[at], self.rows[at].mnemonic
        after = at + row.size
        if row.group(capstone.CS_GRP_CALL) or name in ("bl", "blr") or name in _SYSTEM_CALLS:
            for register in _LOST_BY_CALL:
                state.write(register)
            state.compared.clear()
            return Step(((after, state),))
        if row.group(capstone.CS_GRP_RET) or name in _ENDS:
            return Step()
        if name in _JUMPS or row.group(capstone.CS_GRP_JUMP):
            return self._branch(row, state, after)
        operands = row.operands
        target = _low(row, operands[0]) if operands else None
        written = {_whole(row.reg_name(one)) for one in row.regs_access()[1]}
        if name in _TESTS:  # Capstone says of AArch64's that they write what they look at
            written &= _FLAGS
        elif name.endswith(_WRITE_RAX):  # and leaves this out
            written.add("rax")
        if target and target[0] not in written:
            target = None
        compared = self._compared(row) if name in ("cmp", "subs") else None
        if not self._copies(row, state, target):
            value, span = self._made(row, state, target) if target else (None, None)
            line = self._line(row, target)
            register, width = target or ("", 0)
            upper = state.span(register, 8) if width in (1, 2) else None
            if line:
                state.lined(register, *line, span, width)
            for lost in written - ({register} if line else set()):
                state.write(lost)
            if span:
                state.spans[register, width] = span
            if width == 4 and name not in _KEEP_UPPER:
                state.spans[register, 8] = whole(4)
            elif upper and upper.most < 1 << 8 * width:  # the bytes above were 0, and still are
                state.spans[register, 8] = whole(width)
            if value:
                state.values[register] = value
        is_trusted = name in _KEEPS_FLAGS and not row.group(capstone.CS_GRP_PRIVILEGE)  # as `mov cr0` is
        if _FLAGS & written or hasattr(row, "rex") and not is_trusted:
            state.compared.clear()
        if compared and (name == "cmp" or compared[0] not in written):
            state.compare(0, *compared)
        return None

    @staticmethod
    def _compared(row: capstone.CsInsn) -> tuple[str, int, int] | None:
        """(register, how many of its bytes, number) of a compare with a number."""
        first, last = row.operands[-2:]
        held = _low(row, first)
        if held is None or last.type != capstone.CS_OP_IMM:
            return None
        limit = last.imm << last.shift.value if hasattr(last, "shift") else last.imm
        return (*held, limit) if 0 <= limit < 1 << 8 * held[1] - 1 else None

    @staticmethod
    def _copies(row: capstone.CsInsn, state: State, target: tuple[str, int] | None) -> bool:
        """Do an instruction that only takes a register's low bytes into another one."""
        name, operands = row.mnemonic, row.operands
        if name == "cdqe":
            source, width, sign_to, target = "rax", 4, 8, ("rax", 8)
        else:
            held = _low(row, operands[1]) if target and target[1] >= 4 and len(operands) == 2 else None
            if held is None or name not in _COPIES:
                return False
            source, width = held[0], min(held[1], _COPIES[name] or held[1])
            sign_to = target[1] if "s" in name else 0
        value = _copied(state.values.get(source), width, sign_to)
        state.copied(target[0], source, width, sign_to)
        if value:
            state.values[target[0]] = value
        return True

    @staticmethod
    def _line(row: capstone.CsInsn, target: tuple[str, int] | None) -> tuple[str, int, int] | None:
        """The register, factor and number of an instruction that makes no more than these of it."""
        found = _sum_of(row, target)
        return (found[0], 1, found[1]) if found else None

    def _made(
        self, row: capstone.CsInsn, state: State, target: tuple[str, int]
    ) -> tuple[_Value | None, Span | None]:
        """What an instruction puts into the register and the bytes that are its `target`: a value
        that is known here, and the numbers that these bytes can be."""
        name, operands, (register, width) = row.mnemonic, row.operands, target
        if len(operands) < 2:
            return None, None
        value = (self._x86 if hasattr(row, "rex") else self._arm)(row, state, operands)
        source, last = operands[1], operands[-1]
        if (found := _sum_of(row, target)) is not None:
            return value, state.span(found[0], width).plus(found[1], width)
        if name in ("mov", "movz", "movabs") and source.type == capstone.CS_OP_IMM:
            is_plain = len(operands) == 2 and not (hasattr(source, "shift") and source.shift.value)
            return value, number(source.imm & (1 << 8 * width) - 1) if is_plain else None
        if name in ("xor", "sub") and len(operands) == 2 and _low(row, source) == target:
            return value, number(0)
        if source.type == capstone.CS_OP_MEM:
            size = _SIZES.get(name, 0) if name.startswith("ldr") and "s" not in name else 0
            size = source.size if name == "movzx" else size
            return value, whole(size) if size else None
        held = target if len(operands) == 2 else _low(row, source)
        if held is None or held[1] != width or last.type != capstone.CS_OP_IMM:
            return value, None
        known, by = state.span(*held), last.imm & (1 << 8 * width) - 1
        if name in ("and", "ands"):
            return value, known.masked(by)
        if name in ("shr", "lsr") and by < 8 * width:
            return value, known.right(by)
        if name in ("shl", "sal", "lsl") and by < 8 * width:
            return value, known.left(by, width)
        if name == "ubfx" and len(operands) == 4:
            return value, known.right(operands[2].imm).masked((1 << by) - 1)
        return value, None

    def _x86(self, row: capstone.CsInsn, state: State, operands: Sequence) -> _Value | None:
        name, source = row.mnemonic, operands[1]
        if operands[0].size < (8 if name in ("lea", "add") else 4):
            return None
        if name == "lea":
            place = self._place(state, row, source)
            if place and not place[1]:
                return _Value(place[0])
            memory = source.mem
            is_sum = memory.scale == 1 and not memory.disp and memory.base and memory.index
            return self._total(state, row.reg_name(memory.base), row.reg_name(memory.index)) if is_sum else None
        if name in ("mov", "movabs", "movzx", "movsx", "movsxd"):
            if source.type == capstone.CS_OP_MEM:
                is_signed = name.startswith("movs")
                if is_signed and operands[0].size < 8:
                    return None
                return self._load(state, row, source, source.size, is_signed)
            return _Value(source.imm & (1 << 8 * operands[0].size) - 1) if source.type == capstone.CS_OP_IMM else None
        if name == "add" and source.type == capstone.CS_OP_REG:
            return self._total(state, row.reg_name(operands[0].reg), row.reg_name(source.reg))
        return None

    def _arm(self, row: capstone.CsInsn, state: State, operands: Sequence) -> _Value | None:
        name, source = row.mnemonic, operands[1]
        if name in ("adr", "adrp"):
            return _Value(source.imm & _LONG)
        if name.startswith("ldr") and source.type == capstone.CS_OP_MEM:
            wide = 8 if row.reg_name(operands[0].reg).startswith("x") else 4
            return self._load(state, row, source, _SIZES.get(name, wide), name.startswith("ldrs"))
        if name == "add" and len(operands) == 3 and source.type == capstone.CS_OP_REG:
            base, last = row.reg_name(source.reg), operands[2]
            if last.type == capstone.CS_OP_IMM:
                at = self._known(state, base)
                return None if at is None else _Value(at + (last.imm << last.shift.value) & _LONG)
            width = re.search(r"sxt([bhw])", row.op_str)
            size = {"b": 1, "h": 2, "w": 4}[width[1]] if width else 0
            return self._total(state, base, row.reg_name(last.reg), last.shift.value, size)
        return None

    # --- jumps ---

    def _branch(self, row: capstone.CsInsn, state: State, after: int) -> Step:
        """A jump. What it shows of a compare holds where it is taken, or where it is not."""
        operands, name = row.operands, row.mnemonic
        if operands and operands[-1].type == capstone.CS_OP_IMM:
            target = operands[-1].imm
            if name in _JUMPS or name == "b":
                return Step(((target, state),))
            for register in row.regs_access()[1]:  # `loop` counts one down
                state.write(_whole(row.reg_name(register)))
            taken, (one, other) = state.copy(), _SHOWS.get(name, ("", ""))
            ways = ((target, taken),) if taken.learn(0, one) else ()
            return Step((*ways, (after, state)) if state.learn(0, other) else ways)
        return Step((), True, self._leads(row, state) if operands else None)

    def _leads(self, row: capstone.CsInsn, state: State) -> Targets:
        """Where an indirect jump leads. A jump through a fixed slot leaves the function, as one to
        an import does, unless the slot is seen to lead back into it."""
        operand = row.operands[0]
        if operand.type == capstone.CS_OP_MEM:
            place = self._place(state, row, operand)
            if place and not place[1]:
                slot = self.read(place[0], 8)
                target = int.from_bytes(slot, "little") if slot else 0
                return (target,) if target in self.places else ()
            value = self._load(state, row, operand, operand.size, False)
        else:
            value = state.values.get(_whole(row.reg_name(operand.reg)))
        if value is None or value.table is None or value.size == 8 and value.at:
            return None
        index = value.index
        if value.through is not None:
            steps = entries(self.read, *value.through, 1, "little", False)
            index = Span(min(steps), max(steps)) if steps else None
        listed = entries(self.read, value.table, index, value.size, "little", value.is_signed)
        return within([value.at + (one << value.shift) & _LONG for one in listed or ()], self.places)


# Instructions that take the low bytes of a register, and how many where their operands do not say.
_COPIES = {
    "mov": 0, "movzx": 0, "movsx": 0, "movsxd": 0, "uxtb": 1, "uxth": 2, "uxtw": 4, "sxtb": 1, "sxth": 2, "sxtw": 4,
}  # fmt: skip


def _sum_of(row: capstone.CsInsn, target: tuple[str, int] | None) -> tuple[str, int] | None:
    """The register and the number whose sum an instruction puts into its `target`."""
    name, operands = row.mnemonic, row.operands
    if target is None or target[1] < 4:
        return None
    if name in ("inc", "dec"):
        return target[0], 1 if name == "inc" else -1
    if name == "lea":
        memory = operands[1].mem
        is_plain = memory.base and not memory.index and row.reg_name(memory.base) != "rip"
        return (_whole(row.reg_name(memory.base)), memory.disp) if is_plain else None
    if name not in ("add", "sub", "adds", "subs") or operands[-1].type != capstone.CS_OP_IMM:
        return None
    held, last = _low(row, operands[-2]), operands[-1]
    if held is None or held[1] != target[1]:
        return None
    more = last.imm << last.shift.value if hasattr(last, "shift") else last.imm
    return held[0], more if name.startswith("add") else -more


def jumps_64(rows: Sequence[capstone.CsInsn], read: Read) -> dict[int, Targets]:
    """Where each indirect jump of a function leads. `rows` are its instructions, with details."""
    found = follow([row.address for row in rows], State(), _Machine(rows, read).step)
    # One that no way leads to is not read either.
    return {row.address: None for row in rows if row.mnemonic in _JUMPS and _is_indirect(row)} | found


def _is_indirect(row: capstone.CsInsn) -> bool:
    return not row.operands or row.operands[-1].type != capstone.CS_OP_IMM


def disassembled(arch: tuple[int, int], code: bytes, va: int) -> list[capstone.CsInsn]:
    reader = capstone.Cs(*arch)
    reader.detail = True
    return list(reader.disasm(code, va))
