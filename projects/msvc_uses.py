"""What a function does with the values that it holds: what it reads and writes by them, whom it gives them
to, and where nobody can tell any more what became of them.
"""
from __future__ import annotations

from collections.abc import Collection, Iterator
from dataclasses import dataclass

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

from projects.msvc_loops import Loops
from projects.msvc_names import convention, is_long_maths, is_long_shift, registers_given, stack_bytes
from projects.msvc_state import REGISTERS, WHOLE, State, is_stack, whole, writes
from projects.msvc_values import Value, unknown

ENDLESS = 1 << 30  # bytes, where nobody knows how many
_ASKS = ("cmp", "test", "nop")
_FOLLOWED = ("mov", "lea", "add", "sub", "inc", "dec")
_CLEARS = {"xor": None, "sub": None, "sbb": None, "or": -1, "and": 0}  # {instruction: number that does it}


@dataclass(frozen=True, slots=True)
class Use:
    """`width` bytes are read or written at an address, or may be by who is given it. It is 0 for one that is
    only put somewhere or given back, and None for one that is lost: it may become any other address.
    `is_named` if the instruction's own field gives the address's variable, `is_read` if that is an address in memory
    which the instruction itself uses."""

    one: capstone.CsInsn
    state: State
    value: Value
    width: int | None
    is_named: bool = False
    is_read: bool = False


def uses_of(flow: Loops) -> Iterator[Use]:
    """Those of all values that may be addresses of variables, or be made of some, and all that is read by."""
    for head in sorted(flow.entry):
        for state in flow.edges[head].values():  # what only the stack held on one way, and nobody finds behind it
            for place, value in state.held.items():
                if isinstance(place, int) and place not in flow.entry[head].held and _is_asked(value):
                    yield Use(next(flow.block(head)), state, value, None)
        for one, state in flow.states(head):
            read = [*_at_addresses(flow, one, state)]
            found = [*_handed(flow, one, state), *_forgotten(flow, one, state), *_read_apart(flow, one, state)]
            found = [each for each in found if _is_asked(each[0])]
            kept = state.copy() if read or found else state
            for value, width, is_named in read:
                yield Use(one, kept, value, width, is_named, is_read=True)
            for value, width, is_named in found:
                yield Use(one, kept, value, width, is_named)


def _is_asked(value: Value) -> bool:
    return value.may_be_address() or any(symbol[0] == "made" for symbol, _ in value.terms)


def given_to(flow: Loops, one: capstone.CsInsn, state: State) -> list[Value]:
    """All that a function may be given by a call: in registers, on the stack, and in what is on the stack
    where others may read it. What another one left in `ecx` and `edx` is nothing that a function was given whose
    name does not tell."""
    top, sizes = state.held["esp"], stack_bytes(flow.callee(one))
    slots = {*state.pushed}
    if is_stack(top):  # ahead of them is where a function returns to, once it is jumped to
        first = top.const + 4 * (one.mnemonic != "call")
        slots |= {*range(first, first + max(sizes, default=0), 4)}
        if one.mnemonic != "call" and not sizes:
            slots |= {place for place in state.held if isinstance(place, int)}
    if state.is_taken:
        slots |= {place for place in state.held if isinstance(place, int) and place not in state.private}
    name = flow.callee(one)
    names = ("eax", "edx") if is_long_shift(name) else _in_registers(flow, one)
    is_told = convention(name) is not None
    found = [state.held[each] for each in names if is_told or not _is_left(state.held[each], each)]
    return found + [state.held[place] for place in sorted(slots) if place in state.held]


def _in_registers(flow: Loops, one: capstone.CsInsn) -> tuple[str, ...]:
    return ("ecx", "edx")[:registers_given(flow.callee(one))]


def _is_left(value: Value, name: str) -> bool:
    return len(value.terms) == 1 and value == unknown(("made", value.terms[0][0][1], name))


_Found = Iterator[tuple[Value, "int | None", bool]]


def _registers(one: capstone.CsInsn, op: capstone.x86.X86Op) -> list[str]:
    return [one.reg_name(each) for each in (op.mem.base, op.mem.index) if each]


def _at_addresses(flow: Loops, one: capstone.CsInsn, state: State) -> _Found:
    for op in one.operands if one.mnemonic not in ("lea", "nop") else ():
        if op.type != X86_OP_MEM or op.mem.segment and not one.mnemonic.split()[-1].startswith(("movs", "stos")):
            continue
        value = flow.address(one, op, state)
        if value is None and op.mem.segment:  # the row that a string instruction writes
            value = state.held["edi"]
        if value is None:
            yield from ((state.held[name], None, False) for name in _registers(one, op))
        else:
            width = flow.width(one, op, state)
            yield value, ENDLESS if width is None else width, flow.is_named(one, value)


def _handed(flow: Loops, one: capstone.CsInsn, state: State) -> _Found:
    name, ops = one.mnemonic, one.operands
    if flow.is_tail(one):
        yield from ((value, 4, False) for value in given_to(flow, one, state))
    if name in _ASKS or name[0] == "j" or name == "pop":
        return
    if name == "call" and is_long_shift(flow.callee(one)):
        yield from ((state.held[each], None, False) for each in ("eax", "edx"))
    elif name == "call":
        yield from ((state.held[each], 4, False) for each in _in_registers(flow, one))
    elif name.startswith("ret"):
        yield from ((state.held[each], 0, False) for each in ("eax", "edx")[: 1 + (flow.returned.size > 4)])
    elif name == "push":
        value = state.held.get(flow.place(one, ops[0], state))
        yield from [(value, 4, False)] if value else ()
    elif not is_cleared(flow, one):
        width = _width_behind(flow, one, state)
        if width != ENDLESS:
            yield from ((value, width, False) for value in data_of(flow, one, state))


def is_cleared(flow: Loops, one: capstone.CsInsn) -> bool:
    """Whether what an instruction seems to read makes no difference."""
    if one.mnemonic not in _CLEARS or len(one.operands) != 2 or one.operands[0].size != 4:  # the rest of it is left
        return False
    first, second = one.operands
    if flow.is_number(one, second):
        return _CLEARS[one.mnemonic] is not None and second.imm == _CLEARS[one.mnemonic]
    is_same = first.type == second.type == X86_OP_REG and first.reg == second.reg
    return is_same and _CLEARS[one.mnemonic] is None


def data_of(flow: Loops, one: capstone.CsInsn, state: State) -> list[Value]:
    """The values that go into what an instruction makes. A part of a register is only written into what it held."""
    if one.mnemonic == "lea":
        return [state.held[name] for name in _registers(one, one.operands[1])]
    names, found = [one.reg_name(each) for each in one.regs_read], []
    written = map(one.reg_name, one.regs_access()[1])
    names += [name for name in written if name in WHOLE and flow.is_rest_used(one, name)]
    if one.mnemonic.split()[-1].startswith(("movs", "stos")):
        names = [each for each in names if each not in ("esi", "edi")]  # which are addresses there
    for op in one.operands:
        if op.type == X86_OP_IMM and (value := flow.named_number(one)) is not None:
            found.append(value)
        elif op.type == X86_OP_REG and op.access & capstone.CS_AC_READ:
            names.append(one.reg_name(op.reg))
        elif op.type == X86_OP_MEM and op.access & capstone.CS_AC_READ:
            found.append(state.held.get(flow.place(one, op, state)))
    found += [state.held[whole(each)] for each in names if whole(each) in REGISTERS and each != "esp"]
    return [each for each in found if each]


def _width_behind(flow: Loops, one: capstone.CsInsn, state: State) -> int | None:
    """What the data of an instruction is used for, as in `Use`. Endless if it is still known behind it."""
    if one.mnemonic not in _FOLLOWED or one.operands[0].size != 4:
        return None
    place = flow.place(one, one.operands[0], state)
    if isinstance(place, str | int):
        held = flow.after(one, state).held.get(place)
        return None if held is None or held == unknown(("made", one.address, place)) else ENDLESS
    return 0 if one.mnemonic == "mov" else None


def _read_apart(flow: Loops, one: capstone.CsInsn, state: State) -> _Found:
    """What the stack holds that is read in parts, together with others, or by an address of which nobody knows
    what is there."""
    name = one.mnemonic.split()[-1]
    is_row = name in ("movsb", "movsw", "movsd") and one.operands[0].type == X86_OP_MEM
    for op in one.operands if name not in ("lea", "nop", "call") else ():
        if op.type != X86_OP_MEM or not op.access & capstone.CS_AC_READ or op.mem.segment and not is_row:
            continue
        start = state.held["esi"] if is_row else flow.address(one, op, state)
        size = flow.width(one, op, state)
        places = state.reached(start, ENDLESS if size is None else size, is_frames=flow.is_frames(one, op, state))
        is_whole = op.size == 4 and size == 4 and start is not None and is_stack(start)
        yield from ((state.held[each], None, False) for each in places if not (is_whole and each == start.const))


def _forgotten(flow: Loops, one: capstone.CsInsn, state: State) -> _Found:
    """What the stack held that may be changed now, or that nobody finds any more, and which is only an unknown
    number if it is read again. What a function was given is no longer the caller's, unless it is only made to
    another number."""
    is_moved = bool(one.operands) and one.operands[0].type == X86_OP_REG and one.reg_name(one.operands[0].reg) == "esp"
    kept: Collection[int] = ()
    if one.mnemonic == "call":
        kept = () if is_long_maths(flow.callee(one)) else state.pushed
    elif not (is_moved or one.mnemonic.startswith("rep") or one.mnemonic == "leave" or any(writes(one))):
        return
    places = [each for each in state.held if isinstance(each, int) and _is_asked(state.held[each])]
    if not places:
        return
    after = flow.after(one, state)
    end = after.held["esp"]
    for place in places:
        is_behind = one.mnemonic != "call" and is_stack(end) and place < end.const
        if place in kept or is_behind or after.held.get(place) == state.held[place]:
            continue
        if place in after.held and not any(op.size < 4 for _, op in writes(one)):
            continue
        if not _is_replaced(flow, one, state, place):
            yield state.held[place], None, False


def _is_replaced(flow: Loops, one: capstone.CsInsn, state: State, place: int) -> bool:
    """Whether an instruction puts something else over all of a place on the stack."""
    for _, op in writes(one):
        start, size = flow.address(one, op, state), flow.width(one, op, state)
        if size and start is not None and is_stack(start) and start.const <= place <= start.const + size - 4:
            return True
    return False
