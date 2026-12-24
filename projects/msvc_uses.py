"""What a function does with the values that it holds: what it reads and writes by them, whom it gives them
to, and where nobody can tell any more what became of them.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

from projects.msvc_flow import MEET
from projects.msvc_loops import Loops
from projects.msvc_state import REGISTERS, State, is_stack, whole, writes
from projects.msvc_values import Value, unknown

_ENDLESS = 1 << 30  # bytes, where nobody knows how many
_ASKS = ("cmp", "test", "nop")
_FOLLOWED = ("mov", "lea", "add", "sub", "inc", "dec")
# How a function takes its arguments, by its name: `A` `__cdecl`, `E` as a member, `G` `__stdcall`, `I` `__fastcall`.
_KINDS = re.compile(r"(?=@(?:[YCKS]|[A-X][A-D])([A-J]))")
_CLEARS = {"xor": None, "sub": None, "sbb": None, "or": -1, "and": 0}  # {instruction: number that does it}


@dataclass(frozen=True, slots=True)
class Use:
    """`width` bytes are read or written at an address, or may be by who is given it. It is 0 for one that is
    only put somewhere or given back, and None for one that is lost: it may become any other address.
    `is_named` if the instruction's own field gives the variable."""

    one: capstone.CsInsn
    state: State
    value: Value
    width: int | None
    is_named: bool = False


def uses_of(flow: Loops) -> Iterator[Use]:
    """Those of all values that may be addresses of variables."""
    for head in sorted(flow.entry):
        for one, state in flow.states(head):
            found = [*_at_addresses(flow, one, state), *_handed(flow, one, state), *_forgotten(flow, one, state)]
            found = [each for each in found if _is_address(each[0])]
            kept = state.copy() if found else state
            for value, width, is_named in found:
                yield Use(one, kept, value, width, is_named)


def _is_address(value: Value) -> bool:
    return bool(value.base) or any(symbol[0] == MEET for symbol, _ in value.terms)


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
            yield value, _ENDLESS if width is None else width, flow.is_named(one)


def _handed(flow: Loops, one: capstone.CsInsn, state: State) -> _Found:
    name, ops = one.mnemonic, one.operands
    if name in _ASKS or name[0] == "j" or name == "pop":
        return
    if name == "call":
        yield from ((state.held[each], 4, False) for each in _arguments(flow.callee(one)))
    elif name.startswith("ret"):
        yield state.held["eax"], 0, False
    elif name == "push":
        value = state.held.get(flow.place(one, ops[0], state))
        yield from [(value, 4, False)] if value else ()
    elif not _is_cleared(one):
        width = _width_behind(flow, one, state)
        if width != _ENDLESS:
            yield from ((value, width, False) for value in _data(flow, one, state))


def _arguments(callee: str) -> tuple[str, ...]:
    """The registers that a function may be given anything in."""
    name = callee.removeprefix("__imp_")
    if name.startswith("_"):  # C, with or without the size of its arguments
        return ()
    kinds = set(_KINDS.findall(name)) if name.startswith("?") else set()
    if not kinds or kinds - set("ABEFGH"):
        return "ecx", "edx"
    return ("ecx",) if kinds & set("EF") else ()


def _is_cleared(one: capstone.CsInsn) -> bool:
    """Whether what an instruction seems to read makes no difference."""
    if one.mnemonic not in _CLEARS or len(one.operands) != 2:
        return False
    first, second = one.operands
    if second.type == X86_OP_IMM:
        return _CLEARS[one.mnemonic] is not None and second.imm == _CLEARS[one.mnemonic]
    is_same = first.type == second.type == X86_OP_REG and first.reg == second.reg
    return is_same and _CLEARS[one.mnemonic] is None


def _data(flow: Loops, one: capstone.CsInsn, state: State) -> list[Value]:
    """The values that go into what an instruction makes."""
    if one.mnemonic == "lea":
        return [state.held[name] for name in _registers(one, one.operands[1])]
    names, found = [one.reg_name(each) for each in one.regs_read], []
    if one.mnemonic.split()[-1].startswith(("movs", "stos")):
        names = [each for each in names if each not in ("esi", "edi")]  # which are addresses there
    for op in one.operands:
        if op.type == X86_OP_REG and op.access & capstone.CS_AC_READ:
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
        return None if held is None or held == unknown(("made", one.address, place)) else _ENDLESS
    return 0 if one.mnemonic == "mov" else None


def _forgotten(flow: Loops, one: capstone.CsInsn, state: State) -> _Found:
    """What the stack held that may be changed now, and which is only an unknown number if it is read again.
    What a function was given is no longer the caller's."""
    if one.mnemonic == "call":
        top = state.held["esp"]
        end = top.const + state.pushed if is_stack(top) else 0
    elif one.mnemonic != "pop" and any(True for _ in writes(one)) or one.mnemonic.startswith("rep"):
        starts = [flow.address(one, op, state) for _, op in writes(one)]
        if all(start and is_stack(start) for start in starts) and starts:
            return
        end = None
    else:
        return
    places = [each for each in state.held if isinstance(each, int) and (end is None or each >= end)]
    if places:
        held = flow.after(one, state).held
        yield from ((state.held[place], None, False) for place in places if place not in held)
