"""What the registers and stack slots of an x86-32 function hold, and what is read and written
through them: see `cold_facts` for the values. `cold_flow` runs the instructions over this."""
from __future__ import annotations

from collections.abc import Callable, Mapping

from symbols.cold_code import REGISTERS, Mem
from symbols.cold_facts import State, Summary, is_float_like

MAX_OFFSET = 0x10000
_MAX_READS = 3  # one after the other from where a value points to: object, vtable, slot
_BITWISE = frozenset({"test", "and", "or", "xor", "bt", "not"})


class Places:
    """`pops` tells how many bytes a callee takes off the stack, None where that is not known.
    `is_table` tells whether an address can be a vtable, `is_data` whether it lies in the image."""

    def __init__(
        self, pops: Mapping[int, int | None], is_table: Callable[[int], bool],
        is_data: Callable[[int], bool], fp_change: Mapping[int, int],
    ) -> None:  # fmt: skip
        self.pops, self.is_table, self.is_data, self.fp_change = pops, is_table, is_data, fp_change
        self.helpers: Mapping[int, str] = {}  # `frame_helpers`
        self.returns_this: set[int] = set()  # constructors, as an earlier run found them
        self.argument_bytes: Mapping[int, int] = {}  # of functions, also from an earlier run
        self.is_unoptimised = False  # `cold_sigs.is_unoptimised`, from an earlier run as well
        self.state, self.out = State(), Summary(0)

    def _read(self, register: str, address: bool = False) -> tuple | None:
        whole, width = REGISTERS.get(register, (register, 4))
        state = self.state
        value = state.regs.get(whole)
        if whole == "esp":
            return None if state.sp is None else ("S", state.sp)
        self._note_entry(value, address)
        state.fresh.discard(whole)
        if whole == "eax" and state.eax[0] != "junk":
            if state.eax[0] == "call":
                self.out.results.add((state.eax[1], "al" if width == 1 else "eax"))
            state.eax = ("junk",)
        return value if width == 4 else None

    def _note_entry(self, value: tuple | None, address: bool = False) -> None:
        if value and value[0] == "P" and value[1] in ("T", "D"):
            name = "ecx" if value[1] == "T" else "edx"
            self.out.reads.add(name)
            if address:
                self.out.derefs.add(name)

    def _write(self, register: str, value: tuple | None = None, on_purpose: bool = True) -> None:
        whole, width = REGISTERS.get(register, (register, 4))
        state = self.state
        if whole == "esp":
            state.sp = value[1] if value and value[0] == "S" else None
            return
        state.regs[whole] = value if width == 4 else None
        if whole in ("ecx", "edx"):
            (state.fresh.add if on_purpose else state.fresh.discard)(whole)
        elif whole == "eax" and not (width < 4 and state.eax == ("w", 4)):
            state.eax = ("w", width) if on_purpose else ("junk",)

    def _address(self, place: Mem, is_access: bool = True) -> tuple | None:
        """Where an operand lies: ("P" | "S", ..) or ("K", number); None if that is not known. `lea`
        makes no access, and it often does plain arithmetic."""
        base = self._read(place.base, True) if place.base else None
        index = self._read(place.index) if place.index else None
        if place.base is None and place.index is None:
            return ("K", place.disp & 0xFFFFFFFF)
        if index and index[0] == "P" and place.scale == 1 and not (base and base[0] == "P"):
            base, index = index, base
            self._note_entry(base, True)
        if base is None:
            return None
        if is_access and base[0] == "F" and -0x100 < place.disp < MAX_OFFSET:
            if place.index is None or place.scale > 1:
                self.out.pointers.add(base[1:])
        if base[0] == "P":
            at = base[2] + place.disp
            if abs(at) >= MAX_OFFSET:
                return None
            if place.index:
                self.out.indexed.add((base[1], at))
            return ("P", base[1], at)
        if base[0] == "S" and place.index is None:
            return ("S", base[1] + place.disp)
        if base[0] == "K" and place.index is None:
            return ("K", base[1] + place.disp & 0xFFFFFFFF)
        return None

    def _touch(self, at: tuple | None, kind: str) -> None:
        if at and at[0] == "P":
            self.out.accesses[at[1], at[2], kind] += 1
        elif at and at[0] == "S" and 4 <= at[1] < 0x400:
            size = {"f8": 8, "i8": 8}.get(kind, 4)
            self.out.argument_bytes = max(self.out.argument_bytes, (at[1] - 4 & ~3) + size)

    def _load(self, place: Mem, kind: str) -> tuple | None:
        pointer = self.state.regs.get(place.base) if place.base and place.index is None else None
        at = self._address(place)
        slot = self.state.stack.get(at[1]) if at and at[0] == "S" else None
        if slot is not None:
            self._note_entry(slot)
            if kind == "f4" and slot[0] == "F":  # a float that was moved as an integer
                self.out.accesses[slot[1], slot[2], "f4"] += 1
            return slot if place.size == 4 else None
        if at and at[0] == "S" and at[1] in self.state.stack:
            return None
        self._touch(at, kind)
        if at and at[0] == "S" and at[1] >= 4 and kind == "f4":
            self.out.float_arguments.add(at[1])
        if place.size != 4:
            return None
        if not at:
            return _read_from(pointer, place.disp)
        if at[0] == "S":
            return ("A", at[1]) if at[1] >= 4 else None
        if at[0] == "K":
            return ("F", at, 0) if self.is_data(at[1]) else None
        return ("F", at[1], at[2]) if at[0] == "P" else None

    def _store(self, place: Mem, value: tuple | None, kind: str) -> None:
        pointer = self.state.regs.get(place.base) if place.base and place.index is None else None
        at = self._address(place)
        if pointer and pointer[0] == "A" and 0 <= place.disp < MAX_OFFSET:
            self.out.fills.add((pointer[1], place.disp + place.size))
        if pointer and pointer[0] == "A" and not place.disp and value and value[0] == "P":
            if isinstance(value[1], tuple) and value[2] == 0:
                self.out.gives.add((pointer[1], value[1][1]))
        if at and at[0] == "S":
            is_float = value is None and kind == "f4"
            self.state.stack[at[1]] = ("X",) if is_float else value if place.size == 4 else None
            if place.size == 8:
                self.state.stack[at[1] + 4] = None
            self._written(range(at[1], at[1] + max(place.size, 4), 4))
            return
        if place.size == 4 and value and value[0] == "K":
            number = value[1]
            if self.is_table(number):
                root, offset = at[1:] if at and at[0] == "P" else (at, 0) if at else (None, place.disp)
                self.out.events.setdefault(("store", root, offset, number))
                if at and at[0] == "P":
                    return
            if at and at[0] == "K" and self.is_data(number):
                self.out.points.add((at, value))
            kind = "p4" if self.is_data(number) else "w4" if is_float_like(number) else kind
        elif place.size == 4 and value and value[0] == "A" and at and at[0] == "P":
            self.out.stored_arguments.add((at[1], at[2], value[1]))
        elif place.size == 4 and value and value[0] in "PS":
            kind = "p4"
            if at and value[0] == "P" and value[1] not in ("T", "D") and value[2] == 0:
                cell = at[1:] if at[0] == "P" else (at, 0)
                self.out.holds.add((*cell, value[1][1]))
        elif at and at[0] == "K" and value and value[0] == "E":
            self.out.is_dump = True
        self._touch(at, kind)

    def _written(self, places: range) -> None:
        """These dwords of the stack got a new value: `cold_stack` knows whether they are arguments."""

    @staticmethod
    def _kind(name: str, size: int) -> str:
        if name[0] == "f" and name[1] != "i" and size in (4, 8):
            return f"f{size}"
        return "t1" if size == 1 and name in _BITWISE else f"i{size}"

    def _value(self, operand: object, name: str = "mov") -> tuple | None:
        if isinstance(operand, int):
            return ("K", operand)
        if isinstance(operand, Mem):
            return self._load(operand, self._kind(name, operand.size))
        return self._read(operand)


def _read_from(pointer: tuple | None, offset: int) -> tuple | None:
    """The dword at `offset` from where a value points to, a value that is no known object."""
    depth, inner = 1, pointer
    while inner and inner[0] == "W":
        depth, inner = depth + 1, inner[1]
    is_known = inner and inner[0] in "FA" and depth <= _MAX_READS and 0 <= offset < MAX_OFFSET
    return ("W", pointer, offset) if is_known else None


def object_of(vtable: tuple | None) -> tuple | None:
    """The object whose first dword a value is, if it is one that was read from somewhere."""
    if vtable and vtable[0] == "F":
        root = vtable[1]
        return root if isinstance(root, tuple) and root[0] == "K" else ("P", *vtable[1:])
    return vtable[1] if vtable and vtable[0] == "W" and not vtable[2] else None
