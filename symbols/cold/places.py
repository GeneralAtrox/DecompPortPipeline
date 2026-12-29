"""What the registers and stack slots of an x86-32 function hold, and what is read and written
through them: see `cold_facts` for the values. `cold_flow` runs the instructions over this."""
from __future__ import annotations

from collections.abc import Callable, Mapping

from symbols.cold.code import REGISTERS, Mem
from symbols.cold.facts import LEFT, State, Summary, is_float_like, plain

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
        self._locals: frozenset[int] = frozenset()  # each `push ecx` that makes room for a local
        self._used: set[int] = set()  # those that are read or written where they lie
        self._addressed: set[int] = set()  # those above a place that `lea` has the address of
        self._followed: set[int] = set()  # those of which what they stored is used as an object

    def _read(self, register: str, address: bool = False) -> tuple | None:
        whole, width = REGISTERS.get(register, (register, 4))
        state = self.state
        value = state.regs.get(whole)
        if whole == "esp":
            return None if state.sp is None else ("S", state.sp)
        if value and value[0] == "R" and address:
            self._followed.add(value[3])
            value = state.regs[whole] = value[1]  # nobody follows a pointer that is not there
        if value and value[0] == "R":
            self.out.may_read = True
        else:
            self._note_entry(value, address)
        state.fresh.discard(whole)
        state.is_followed |= whole == "ecx"
        if whole == "eax" and state.eax[0] != "junk":
            if state.eax[0] == "call":
                self.out.results.add((state.eax[1], "al" if width == 1 else "eax"))
            state.eax = ("junk",)
        return value if width == 4 else None

    def _note_entry(self, value: tuple | None, address: bool = False) -> None:
        if value and value[0] == "R":
            if value[2]:
                self.out.may_read = True
                return
            value = value[1]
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
        if whole == "ecx":
            state.is_followed = state.is_checked = False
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
        if is_access and base[0] == "A":
            self.out.addressed.add(base[1])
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
            key = at[1], at[2], kind
            self.out.accesses[key] += 1
            # Flow sets _after to the instruction immediately following this one.
            block, following = self._after
            if not hasattr(self.out, "witnesses"):
                self.out.witnesses = {}
            seen = self.out.witnesses.setdefault(key, {})
            if len(seen) < 4:
                seen.setdefault((self.out.va, block.insns[following - 1].va))
        elif at and at[0] == "S" and 4 <= at[1] < 0x400:
            size = {"f8": 8, "i8": 8}.get(kind, 4)
            self.out.argument_bytes = max(self.out.argument_bytes, (at[1] - 4 & ~3) + size)

    def _load(self, place: Mem, kind: str) -> tuple | None:
        pointer = self.state.regs.get(place.base) if place.base and place.index is None else None
        at = self._address(place)
        slot = self.state.stack.get(at[1]) if at and at[0] == "S" else None
        if slot is not None and slot[0] == "R":  # or of a local that has no value on this path
            self.out.may_read = True
            self._note_local(at[1])
            return slot if place.size == 4 else None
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
            return ("A", at[1]) if at[1] >= 4 else ("W", at, 0)  # maybe the vtable of an object there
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
            for place_of_4 in range(at[1] - at[1] % 4, at[1] + place.size, 4):
                self._note_local(place_of_4)
            if value and value[0] == "K" and self.is_table(value[1]):
                self.out.locals.add((at[1], value[1]))
                self.out.frame_tables.add((at[1], value[1]))
            is_float = value is None and kind == "f4"
            self.state.stack[at[1]] = ("X",) if is_float else value if place.size == 4 else None
            if place.size == 8:
                self.state.stack[at[1] + 4] = None
            self._written(range(at[1], at[1] + max(place.size, 4), 4))
            return
        if at and place.index is None:
            self._keep_same(("F", *at[1:]) if at[0] == "P" else ("F", at, 0), value if place.size == 4 else None)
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
        elif at and at[0] == "K" and value and value[0] == "C":
            self.out.keeps.add((at, value[1]))
        elif at and at[0] == "K" and value and value[0] == "E":
            self.out.is_dump = True
        self._touch(at, kind)

    def _keep_same(self, place: tuple, value: tuple | None) -> None:
        """`(it = new It)->Run(Count())` has the object in `eax` first, and reads `it` again for the call."""
        if value and value[0] in "PFAWC":
            self.state.same[place] = self._first(value)
        else:
            self.state.same.pop(place, None)

    def _first(self, value: tuple | None) -> tuple | None:
        """What a value was before it was stored to where it was read from now."""
        return self.state.same.get(plain(value), plain(value))

    def _held(self) -> str | tuple:
        """What `ecx` has at a call: see `CallSite`. An object that `ecx` was used for before can be there for
        that alone, as in `if (one != other) f()`."""
        state = self.state
        value = state.regs.get("ecx")
        if value == LEFT:
            return "left"
        if state.is_followed or value and value[:2] in (("P", "T"), ("P", "D")):
            return ""
        if value and value[0] == "P":
            return "object"
        if not state.is_checked and "ecx" not in state.fresh:
            return ""
        return value if value and value[0] in "FAWC" else "checked" if state.is_checked else ""

    def _note_local(self, at: int) -> None:
        """The code reads or writes a place itself. Visual C++ never keeps `this` with the `push ecx` alone,
        it stores it with a `mov` too. So if one made that place it is a local, also where a way that is
        never taken seems to read what the `push` left. An argument is only used by the callee."""
        value, state = self.state.stack.get(at), self.state
        if value and value[0] == "R" and not value[2] and at not in self._passed():
            self._used.add(value[3])

    def _passed(self) -> set[int]:
        state = self.state
        return {*state.pushes, *(one[0] for one in state.open + state.spent)}

    def _take_address(self, at: int, is_local: bool) -> None:
        """What has an address is no register that was kept: a `push ecx` made room there. A local can be
        larger than that, up to the return address."""
        state = self.state
        own, passed = at - at % 4, self._passed()
        for place in [one for one, value in state.stack.items() if value and value[0] == "R"]:
            if place == own or is_local and place > own and passed.isdisjoint((own, place)):
                push = state.stack.pop(place)[3]
                (self._used if place == own else self._addressed).add(push)

    def _note_virtual(self, operand: object) -> None:
        """How a call through a vtable passes the object that the vtable was read from. One that has it
        in `ecx` and as the first argument says nothing: either can be what the callee takes."""
        state, slot = self.state, None
        if isinstance(operand, Mem) and operand.base and operand.index is None:
            slot = state.regs.get(operand.base), operand.disp
        elif isinstance(operand, str) and (value := state.regs.get(operand)) and value[0] == "W":
            slot = value[1:]
        if not slot or not slot[0]:
            return
        top = state.stack.get(state.sp) if state.pushes and state.pushes[-1] == state.sp else None
        given, pushed = self._first(state.regs.get("ecx")), self._first(top)
        if slot[0][0] == "K":  # the table that was just stored to an object in the frame
            in_frame = [it for it in (given, pushed) if it and it[0] == "S"]
            one = next((it for it in in_frame if state.stack.get(it[1]) == slot[0]), None)
        else:
            one = self._first(object_of(slot[0]))
        if one is None:
            return
        in_register, on_stack = given == one, pushed == one
        if in_register != on_stack:
            self.out.virtual_calls.add((one, slot[1], "ecx" if in_register else "stack"))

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
    is_known = inner and inner[0] in "FAC" and depth <= _MAX_READS and 0 <= offset < MAX_OFFSET
    return ("W", pointer, offset) if is_known else None


def object_of(vtable: tuple | None) -> tuple | None:
    """The object whose first dword a value is, if it is one that was read from somewhere."""
    if vtable and vtable[0] == "F":
        root = vtable[1]
        return root if isinstance(root, tuple) and root[0] == "K" else ("P", *vtable[1:])
    return vtable[1] if vtable and vtable[0] == "W" and not vtable[2] else None
