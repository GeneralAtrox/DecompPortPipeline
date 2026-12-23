"""The names of the functions that a piece of 32-bit x86 code calls.

An object file names them in its relocations. A linked program does not, but its import table
names what it gets from DLLs, and a symbol map may name the rest. Optimised code often keeps an
import's address in a register, `mov ebp, [slot]` and then `call ebp`, so registers are followed.
"""
from __future__ import annotations

import re
from typing import Mapping

import pefile

from arch.base import InsnView
from core.schema import SliceRecord

VARIADIC = re.compile(
    r"(?:__imp_)?(?:\?.*ZZ|_(?:printf|sprintf|fprintf|sscanf|scanf|fscanf|_snprintf|wsprintfA))$"
)
_SLOT = re.compile(r"dword ptr \[(0x[0-9a-f]+)\]$")
_REGISTER = re.compile(r"e(?:[abcd]x|[sd]i|bp)$")
_VOLATILE = ("eax", "ecx", "edx")
_READ_ONLY = ("cmp", "test", "push")  # their first operand is not written
_IMPORTS = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]


def variadic_imports(data: bytes) -> tuple[int, ...]:
    """Where a 32-bit PE program keeps the addresses of variadic functions of DLLs."""
    try:
        with pefile.PE(data=data, fast_load=True) as pe:
            if pe.OPTIONAL_HEADER.Magic != pefile.OPTIONAL_HEADER_MAGIC_PE:
                return ()
            pe.parse_data_directories(directories=[_IMPORTS])
            entries = getattr(pe, "DIRECTORY_ENTRY_IMPORT", ())
            found = [item for entry in entries for item in entry.imports if item.name]
            named = [(item.address, item.name.decode("latin-1")) for item in found]
    except (pefile.PEFormatError, AttributeError, IndexError):
        return ()  # damaged: then nothing is known
    return tuple(sorted(at for at, name in named if VARIADIC.match(_decorated(name))))


def _decorated(name: str) -> str:
    """C names are imported without the underscore that the compiler puts in front."""
    return name if name.startswith("?") else f"_{name}"


class CalleeNames:
    """Give it every instruction of a function in order; it names the target of each call."""

    def __init__(
        self, record: SliceRecord, names: Mapping[int, str], variadic_slots: frozenset[int]
    ) -> None:
        self._sites = {site.offset: site.target_name for site in record.relocs}
        self._names, self._slots = names, variadic_slots
        self._held: dict[str, int] = {}  # register: the slot whose content it has

    def follow(self, insn: InsnView) -> str:
        """The name of what `insn` calls, or nothing if it calls nothing or that is unknown."""
        if insn.mnemonic == "call":
            name = self._called(insn)
            for register in _VOLATILE:
                self._held.pop(register, None)
            return name
        register, _, source = insn.op_str.partition(", ")
        if _REGISTER.match(register) and insn.mnemonic not in _READ_ONLY:
            self._held.pop(register, None)
            if insn.mnemonic == "mov" and (slot := _SLOT.match(source)):
                self._held[register] = int(slot[1], 16)
        return ""

    def _called(self, insn: InsnView) -> str:
        places = range(insn.offset, insn.offset + insn.size)
        name = next((self._sites[at] for at in places if at in self._sites), "")
        if name and not name.startswith("0x"):
            return name
        if slot := _SLOT.match(insn.op_str):
            return self._imported(int(slot[1], 16))
        if insn.op_str in self._held:
            return self._imported(self._held[insn.op_str])
        return self._names.get(int(name, 16), "") if name else ""

    def _imported(self, slot: int) -> str:
        return "__imp_?ZZ" if slot in self._slots else ""
