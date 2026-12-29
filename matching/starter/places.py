"""Which parameter each value is that a decompiler takes for one.

A draft tells where a value comes from: Zword names the register or the stack slot, IDA the slot, and
Ghidra lists its `param_N` in the order of the calling convention that it guessed. The function's name
tells how it is really called. On x86-32 both sides are laid out over `ecx`, `edx` and the words of the stack, and
what stands in one place is one value. A register that is read though nothing is given in it is no
parameter. On register ABIs the register identifies its slot even when earlier ones are absent.
"""
from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Protocol

from core.cxx.symbol_types import Type
from matching.starter.declarator import CALLING, Parameter

THIS, RESULT, NOTHING = -2, -1, None  # `this`, the address of an object that is given back, no parameter
Place = tuple[int | None, int]  # which parameter, and which word of it
ECX, EDX = -2, -1  # what is ahead of the words of the stack
_STACK = re.compile(r"(?:stack_|(arg)_?)([0-9a-f]+)", re.IGNORECASE)
_NUMBERED = re.compile(r"param_(\d+)")
_TWO_WORDS = frozenset({"double", "long double", "long long", "unsigned long long"})
_WIDE = re.compile(r"\b(?:double|undefined8|u?longlong|u?int64_t|(?:unsigned\s+)?__int64|long\s+long)\b(?!.*[*&(\[])")
_FLOATS = frozenset({"float", "double", "long double"})


class Laid(Protocol):
    """What has to be known of a function: `Prototype` has it."""

    parameters: tuple[Parameter, ...]
    is_member: bool
    gives_object: bool
    calling: str
    code: str
    enums: frozenset[Type]


def plain(kind: Type) -> Type:
    return kind[2] if isinstance(kind, tuple) and kind[0] == "Q" else kind


def _is_object(kind: Type) -> bool:
    return isinstance(kind, tuple) and kind[0] == "C"


def _size(one: Parameter) -> int:
    kind = plain(one.kind)
    is_wide = kind in _TWO_WORDS if kind is not None else bool(_WIDE.search(one.before + one.after))
    return 2 if is_wide else 1


def _code_of(laid: Laid) -> str:
    """How it is called: `A` __cdecl, `E` __thiscall, `G` __stdcall, `I` __fastcall."""
    if laid.code:
        return "E" if laid.code == "C" else laid.code
    if "fastcall" in laid.calling:
        return "I"
    if laid.calling and "cdecl" not in laid.calling:
        return "G"
    return "E" if laid.is_member and not laid.calling else "A"


class Draft:
    """The parameters that a draft lists, and where its convention has each of them."""

    def __init__(self, head: str, listed: Sequence[Parameter]) -> None:
        self.names = [one.name for one in listed]
        self.has_this = "this" in self.names
        self.sizes = [2 if _WIDE.search(one.before + one.after) else 1 for one in listed]
        self.is_float = [bool(re.search(r"\b(?:float|double)\b(?!.*[*&])", one.before)) for one in listed]
        called = CALLING.search(head.partition("(")[0])
        self.calling = called[0].strip().strip("_") if called else "thiscall" if self.has_this else ""
        self.is_placed = any(self._by_name(name) is not None for name in self.names)
        self.has_order = not self.is_placed and not self.calling

    @staticmethod
    def _by_name(name: str) -> int | None:
        name = name.lower()
        if name in ("ecx", "edx"):
            return ECX if name == "ecx" else EDX
        found = _STACK.fullmatch(name)
        return None if not found else int(found[2], 16) // 4 - (not found[1])

    def places(self) -> list[int | None]:
        """For each parameter `ECX`, `EDX` or which word of the stack it is."""
        if self.is_placed:
            return [self._by_name(name) for name in self.names]
        registers = {"thiscall": [ECX], "fastcall": [ECX, EDX]}.get(self.calling, [])
        found, at = [], 0
        for size, is_float in zip(self.sizes, self.is_float):
            if registers and size == 1 and not is_float:
                found.append(registers.pop(0))
                continue
            found.append(at)
            at += size
        return found

    def of_unlisted(self, name: str) -> int | None:
        """The index in the list that a `param_N` would have which only the body names."""
        number = int(_NUMBERED.fullmatch(name)[1])
        listed = [(int(found[1]), at) for at, one in enumerate(self.names) if (found := _NUMBERED.fullmatch(one))]
        first, at = min(listed, default=(1, int(self.has_this)))
        return at + number - first


def _shared_out(laid: Laid, items: list[int], count: int, has_words: bool = True) -> list[Place]:
    """The `items` over `count` words: a `double` has two of them, the address of a result is there only if
    there is a word for it, and an object by value has as many as are left over."""
    ahead: list[Place] = [(THIS, 0)] if THIS in items else []
    kinds = {at: plain(laid.parameters[at].kind) for at in items if at >= 0}
    sizes = {at: _size(laid.parameters[at]) if has_words else 1 for at in kinds}
    over = count - len(ahead) - sum(sizes.values())
    if RESULT in items and over > 0:
        ahead.append((RESULT, 0))
        over -= 1
    objects = [at for at, kind in kinds.items() if _is_object(kind) and kind not in laid.enums]
    if over > 0 and objects:
        share, rest = divmod(over, len(objects))
        if rest or len({repr(kinds[at]) for at in objects}) > 1:  # which has how many is not known
            sizes = {at: size for at, size in sizes.items() if at <= objects[0]}
        else:
            sizes |= {at: sizes[at] + share for at in objects}
    return ahead + [(at, word) for at, size in sizes.items() for word in range(size)]


def _layout(laid: Laid, count: int) -> dict[int, Place]:
    """What the function is given in `ecx`, in `edx` and in each word of the stack, of which the draft
    knows `count`."""
    items = [THIS] * laid.is_member + [RESULT] * laid.gives_object
    items += [at for at, one in enumerate(laid.parameters) if one.before != "..."]
    code = _code_of(laid)
    if code != "I":
        registers = [THIS] if code == "E" and laid.is_member else []
        stack = items[len(registers) :]
    else:
        registers, stack = _in_registers(laid, items)
        if RESULT in registers and count < sum(_size(laid.parameters[at]) for at in stack):
            # Small objects are given back in `eax`: then no address is passed, and all move up by one.
            others = _in_registers(laid, [item for item in items if item != RESULT])
            if count <= sum(_size(laid.parameters[at]) for at in others[1]):
                registers, stack = others
    found = {ECX + at: (item, 0) for at, item in enumerate(registers)}
    return found | dict(enumerate(_shared_out(laid, stack, count)))


def _in_registers(laid: Laid, items: list[int]) -> tuple[list[int], list[int]]:
    """What `__fastcall` has in `ecx` and `edx`: the first two that are one word, no float and no object."""

    def fits(item: int) -> bool:
        if item < 0:
            return True
        one = laid.parameters[item]
        kind = plain(one.kind)
        is_float = kind in _FLOATS or kind is None and re.fullmatch(r"(?:const\s+)?float\s*", one.before + one.after)
        return _size(one) == 1 and not is_float and (not _is_object(kind) or kind in laid.enums)

    registers = [item for item in items if fits(item)][:2]
    return registers, [item for item in items if item not in registers]


def _slots(prefixes: str, *columns: Sequence[str]) -> dict[str, int]:
    """Each column spells the same sequence of integer argument registers."""
    return {
        prefix + name: slot
        for prefix in ("", *prefixes.split())
        for column in columns
        for slot, name in enumerate(column)
    }


def _regs(letter: str, start: int, count: int) -> list[str]:
    return [f"{letter}{i}" for i in range(start, start + count)]


_ARM = _slots("arm_", _regs("r", 0, 4))
_ARM64 = _slots("aarch64_ arm64_", _regs("x", 0, 8), _regs("w", 0, 8))
_PPC = _slots("ppc_ ppc32_ ppc64_ ppu_", _regs("r", 3, 8))
_SH = _slots("sh_ sh2_ sh4_", _regs("r", 4, 4))
_MIPS = _slots("mips_ mips32_ mips64_ r5900_", _regs("r", 4, 4), _regs("a", 0, 4))
_MIPS64 = _slots("mips_ mips32_ mips64_ r5900_", _regs("r", 4, 8), _regs("a", 0, 8))
_WIN64 = _slots("x86_64_ amd64_ x64_", "rcx rdx r8 r9".split())
_FP_PPC = _slots("ppc_ ppc32_ ppc64_ ppu_", _regs("f", 1, 13))
_FP_SH = _slots("sh_ sh4_", _regs("fr", 4, 8))
_FP_WIN = _slots("x86_64_ amd64_ x64_", _regs("xmm", 0, 4))
_PPC |= _FP_PPC
_SH4 = _SH | _FP_SH
_WIN64 |= _FP_WIN
_SYSV = _slots("x86_64_ amd64_ x64_", "rdi rsi rdx rcx r8 r9".split())


def argument_slots(arch: str, names: Sequence[str]) -> dict[str, int]:
    """Choose one ABI for the whole draft. Only SysV uses rdi or rsi for arguments."""
    arch = arch.lower()
    if arch.startswith(("ppc", "powerpc", "ppu", "cell_ppu", "xenon")):
        return _PPC
    if arch.startswith(("sh2", "sh4")) or arch == "sh":
        return _SH4 if arch.startswith("sh4") else _SH
    if arch.startswith(("arm_64", "arm64", "aarch64")):
        return _ARM64
    if arch.startswith("arm"):
        return _ARM
    if arch.startswith(("mips", "r5900", "n64")):
        wide = arch.startswith(("mips64", "mips_64", "n64")) or "n64" in arch or "o64" in arch
        return _MIPS64 if wide else _MIPS
    if arch.startswith(("x86_64", "amd64", "x64")):
        if any(tag in arch for tag in ("sysv", "linux", "darwin")):
            return _SYSV
        if any(tag in arch for tag in ("win", "msvc")):
            return _WIN64
        return _SYSV if any(_SYSV.get(name.lower()) in (0, 1) for name in names) else _WIN64
    return {}


def _register_places(names: Sequence[str], laid: Laid, slots: dict[str, int]) -> list[Place]:
    """Missing registers leave holes. Stack arguments follow the entire register bank."""
    items = [THIS] * laid.is_member + [at for at, one in enumerate(laid.parameters) if one.before != "..."]
    fp = _FP_WIN if slots is _WIN64 else _FP_PPC if slots is _PPC else _FP_SH if slots is _SH4 else {}
    if slots is _WIN64 and laid.gives_object:
        items.insert(int(laid.is_member), RESULT)
    floats = [at for at in items if at >= 0 and (
        plain(laid.parameters[at].kind) in _FLOATS or laid.parameters[at].before.strip() in _FLOATS
    )]
    ints = [at for at in items if at not in floats] if fp and slots is not _WIN64 else items
    spill = max(slot for name, slot in slots.items() if name not in fp) + 1
    found = []
    for name in names:
        bank = ints
        slot = slots.get(name.lower())
        if name.lower() in fp:
            bank = floats if slots is not _WIN64 else items
            if slots is _WIN64 and (slot >= len(items) or items[slot] not in floats):
                slot = None
        elif slots is _WIN64 and slot is not None and slot < len(items) and items[slot] in floats:
            slot = None
        if name == "this":
            slot = 0
        elif match := _NUMBERED.fullmatch(name):
            bank = items
            slot = int(match[1]) - 1
        elif _STACK.fullmatch(name):
            slot = spill
            spill += 1
        at = bank[slot] if slot is not None and 0 <= slot < len(bank) else NOTHING
        found.append((at, 0))
    return found


def _in_order(draft: Draft, laid: Laid, arch: str, has_more: bool) -> list[Place]:
    """Keep positional layout for drafts that only list numbered parameters."""
    names, found = draft.names or ["param_1"] * has_more, []
    slots = argument_slots(arch, names)
    if slots and any(name != "this" and not _NUMBERED.fullmatch(name) for name in names):
        return _register_places(names, laid, slots)
    if laid.is_member and names:
        first = names[0]
        on_stack = arch == "x86_32" and _code_of(laid) in ("A", "G")
        if first in ("this", "param_1") or (on_stack and not _NUMBERED.fullmatch(first)):
            found.append((THIS, 0))
    items = [RESULT] * laid.gives_object
    items += [at for at, one in enumerate(laid.parameters) if one.before != "..."]
    return found + _shared_out(laid, items, len(names) - len(found), False)


def places(draft: Draft, laid: Laid, unlisted: Sequence[str] = (), arch: str = "x86_32") -> list[Place]:
    """For each parameter of the draft, and then for each `param_N` that only its body has, which one of
    the function it is."""
    arch = arch.lower()
    if arch != "x86_32" or draft.has_order:
        found = _in_order(draft, laid, arch, bool(unlisted))
        at_of = {name: draft.of_unlisted(name) for name in unlisted}
        indexes = [*range(len(draft.names)), *at_of.values()]
        if indexes and (more := max(indexes) + 1 - len(found)) > 0 and unlisted:  # they are parameters too
            has = {place for place, _ in found}
            rest = [(at, 0) for at in range(len(laid.parameters)) if at not in has]
            found += rest[:more]
        return [found[at] if 0 <= at < len(found) else (NOTHING, 0) for at in indexes]
    where = draft.places()
    for name in unlisted:
        over = draft.of_unlisted(name) - len(draft.names)
        last = max([at for at in where if at is not None and at >= 0], default=-1)
        where.append(last + 1 + max(over, 0) if draft.names or draft.calling else over)
    layout = _layout(laid, max([at + 1 for at in where if at is not None], default=0))
    return [layout.get(at, (NOTHING, 0)) for at in where]
