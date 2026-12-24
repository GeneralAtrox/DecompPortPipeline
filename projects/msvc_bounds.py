"""Which references of a unit lead out of the variable that they name, and which variables would share
a byte.

The linker only adds a reference's distance to its variable's address. `z_local[1]` of an array of one
element is then the same code as the variable behind it, and a wrong function that says so fits the
program. Where a variable ends is known from the compiled unit, whoever vouches for its address.

Compilers do write such distances for right code, in two shapes that the instruction tells:
- `array[i - 1]` is a distance ahead of the array, with a register that brings it back into it;
- a loop over an array compares its pointer with the end of the array, where nothing is read.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Collection, Mapping, Sequence

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

from arch.base import DecoderPool
from core.schema import RelocSite
from formats import ObjectUnit
from formats.base import SymbolDef
from matching.reloc_compare import without_local_index

ADDRESS = "IMAGE_REL_I386_DIR32"
_FIELD_BYTES = 4
_DECODERS = DecoderPool(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
_ORDERING = frozenset("jl jle jg jge jb jbe ja jae".split())


class VariableBounds:
    """The size of every variable that a unit defines, `static` or not.

    In an object a variable without a value seems to hold the place of an unused one behind it. `listed`
    gives the true sizes, and is only asked where they matter: see `msvc_listing`."""

    def __init__(self, unit: ObjectUnit, listed: Callable[[], Mapping[str, int]]) -> None:
        self._listed, empty = listed, {section.index for section in unit.sections if section.bss}
        self._empty = {symbol.name for symbol in unit.symbols if symbol.section_index in empty}
        code = {section.index for section in unit.sections if section.executable}
        self._sizes = {
            symbol.name: symbol.size for symbol in unit.symbols
            if symbol.size > 0 and not symbol.is_function and not symbol.name.startswith(".")
            and symbol.section_index not in code
            and (symbol.section_index is not None or symbol.storage_class == "common")
        }  # fmt: skip

    def _size(self, name: str) -> int:
        size = self._sizes[name]
        return min(size, self._listed().get(without_local_index(name), size)) if name in self._empty else size

    def _is_inside(self, site: RelocSite) -> bool:
        size = self._sizes[site.target_name]
        return 0 <= site.addend < size and (not site.addend or site.addend < self._size(site.target_name))

    def outside(
        self, code: bytes, sites: Sequence[RelocSite], is_code: bool = True
    ) -> dict[int, str]:
        """{offset of a site: its variable} of each that leads out of its variable, unless its instruction
        shows one of the two shapes. The `code` starts with an instruction, or is data."""
        sites = [one for one in sites if one.kind == ADDRESS and one.target_name in self._sizes]
        odd = [one for one in sites if not self._is_inside(one)]
        if not odd:
            return {}
        shapes = _Instructions(code) if is_code else None
        return {
            one.offset: one.target_name for one in odd
            if shapes is None or not self._is_usual(one, sites, shapes)
        }  # fmt: skip

    def _is_usual(self, site: RelocSite, sites: Sequence[RelocSite], shapes: _Instructions) -> bool:
        if site.addend < 0:
            return shapes.is_indexed(site.offset)
        # A walk over a field of each element starts and ends that field's distance further on.
        beyond = site.addend - self._size(site.target_name)
        inside = [one for one in sites if one.target_name == site.target_name and self._is_inside(one)]
        return (
            shapes.is_walk_end(site.offset)
            and any(shapes.is_loaded(one.offset) for one in inside)
            and (not beyond or any(one.addend == beyond for one in inside))
        )


class _Instructions:
    """What the instructions do with the relocated fields in them."""

    def __init__(self, code: bytes) -> None:
        self._all = list(_DECODERS.get(detail=True).disasm(code, 0))
        self._at = {
            offset: index for index, one in enumerate(self._all)
            for offset in range(one.address, one.address + one.size)
        }  # fmt: skip

    def _holder(self, offset: int) -> capstone.CsInsn | None:
        """The instruction around a field. One with id 0 stands for bytes that are none."""
        index = self._at.get(offset)
        return self._all[index] if index is not None and self._all[index].id else None

    def is_indexed(self, offset: int) -> bool:
        """Whether a register is added to the field to give an address."""
        one = self._holder(offset)
        if one is None or not one.disp_offset or one.address + one.disp_offset != offset:
            return False
        return any(op.type == X86_OP_MEM and (op.mem.base or op.mem.index) for op in one.operands)

    def _takes_address(self, one: capstone.CsInsn | None, offset: int, mnemonic: str) -> bool:
        """Whether the field is the last operand itself, and not where that is read."""
        return (
            one is not None and one.mnemonic == mnemonic and one.operands[-1].type == X86_OP_IMM
            and offset == one.address + one.size - _FIELD_BYTES
        )  # fmt: skip

    def is_loaded(self, offset: int) -> bool:
        return self._takes_address(self._holder(offset), offset, "mov")

    def is_walk_end(self, offset: int) -> bool:
        """Whether a pointer is compared with the field to go on with a loop. A test for that one
        address, which may be another variable's, is none."""
        one = self._holder(offset)
        if not self._takes_address(one, offset, "cmp"):
            return False
        behind = self._all[self._at[offset] + 1 :]
        jump = next((x for x in behind if x.id and (x.mnemonic[0] == "j" or x.mnemonic[:3] == "set")), None)
        if jump is None or jump.mnemonic[0] != "j" or jump.operands[0].type != X86_OP_IMM:
            return False
        return jump.mnemonic in _ORDERING or jump.mnemonic == "jne" and jump.operands[0].imm <= one.address


def sharing(variables: Mapping[str, SymbolDef], places: Collection[tuple[str, int]]) -> set[str]:
    """The variables that share a byte with another one, if they are at these addresses. One that is
    said to be at several still takes up the bytes at each of them."""
    found: set[str] = set()
    open_: list[tuple[int, str]] = []  # (end, name) of those that reach the address
    for name, start in sorted(places, key=lambda one: one[1]):
        open_ = [one for one in open_ if one[0] > start]
        if others := {other for _, other in open_ if other != name}:
            found |= {name, *others}
        open_.append((start + max(variables[name].size, 1), name))
    return found


def addresses_of(places: Collection[tuple[SymbolDef, int]]) -> dict[int | str, set[int]]:
    """{section, or name of a variable: where it is, by each of the places}"""
    found: dict[int | str, set[int]] = defaultdict(set)
    for variable, address in places:
        found[variable.section_index].add(address - variable.offset)
        found[variable.name].add(address)
    return found
