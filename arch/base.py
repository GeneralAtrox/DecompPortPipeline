"""What every architecture adapter provides to the loaders and the verifier."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Sequence

from core.schema import RelocSite


class ArchError(ValueError):
    """Code or a relocation that the adapter cannot handle."""


@dataclass(frozen=True, slots=True)
class InsnView:
    offset: int  # from the start of the disassembled bytes
    size: int
    mnemonic: str
    op_str: str
    raw_bytes: bytes


@dataclass(frozen=True, slots=True)
class FrameInfo:
    stack_size: int = 0
    saved_regs: tuple[str, ...] = ()  # in the order the prologue saves them
    uses_frame_ptr: bool = False


@dataclass(frozen=True, slots=True)
class PcRelField:
    """A PC-relative field found by decoding an instruction."""

    offset: int
    width: int
    kind: str  # relocation kind that masks exactly this field
    target: int
    insn_end: int  # offset just past the instruction

    @property
    def byte_range(self) -> range:
        return range(self.offset, self.offset + self.width)


class ArchAdapter(ABC):
    name: str

    @abstractmethod
    def disasm(self, code: bytes, base_va: int = 0) -> list[InsnView]:
        """Every instruction; bytes that do not decode become data rows, never a silent stop."""

    @abstractmethod
    def reloc_field(self, kind: str, offset: int) -> tuple[int, bytes]:
        """Where the relocated field starts, and a mask with a 1 for each bit the linker writes."""

    @abstractmethod
    def pcrel_fields(
        self, code: bytes, base_va: int, relocs: Sequence[RelocSite] = ()
    ) -> list[PcRelField]:
        """Every PC-relative field, whether its target is inside the code or not.

        `relocs` are the code's resolved relocations, used to tell inline tables from code.
        """

    @abstractmethod
    def analyze_frame(self, code: bytes, relocs: Sequence[RelocSite] = ()) -> FrameInfo:
        """Stack allocation and saved registers of the prologue at the start of `code`."""

    def mask_relocs(self, code: bytes, relocs: Sequence[RelocSite]) -> bytes:
        """Zero exactly the bits that each relocation rewrites. An unknown kind is an error."""
        masked = bytearray(code)
        for reloc in relocs:
            start, mask = self.reloc_field(reloc.kind, reloc.offset)
            if start + len(mask) > len(code):
                raise ArchError(f"{reloc.kind} at {reloc.offset:#x} runs past the end of the code")
            for index, bits in enumerate(mask, start):
                masked[index] &= ~bits & 0xFF
        return bytes(masked)

    def extract_outgoing_refs(self, code: bytes, base_va: int) -> list[int]:
        """Target address of every PC-relative reference that leaves `code`, in code order."""
        end = base_va + len(code)
        return [
            field.target
            for field in self.pcrel_fields(code, base_va)
            if not base_va <= field.target < end
        ]
