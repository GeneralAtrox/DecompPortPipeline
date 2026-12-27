"""What every architecture adapter provides to the loaders and the verifier."""
from __future__ import annotations

import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Sequence

import capstone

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
    read_width: int = 0  # literal bytes needed in addition to the instruction

    def inside(self, base: int, size: int) -> bool:
        return base <= self.target <= base + size - max(1, self.read_width)

    @property
    def byte_range(self) -> range:
        return range(self.offset, self.offset + self.width)


class DecoderPool:
    """Capstone decoders, one per thread and level of detail: making one takes longer than
    decoding a typical function, and one may not be shared between threads."""

    def __init__(self, arch: int, mode: int) -> None:
        self._arch, self._mode, self._local = arch, mode, threading.local()

    def get(self, detail: bool = False) -> capstone.Cs:
        name = "detailed" if detail else "plain"
        decoder = getattr(self._local, name, None)
        if decoder is None:
            decoder = capstone.Cs(self._arch, self._mode)
            decoder.skipdata = True
            decoder.detail = detail
            setattr(self._local, name, decoder)
        return decoder


class ArchAdapter(ABC):
    name: str

    def checked_sites(
        self, code: bytes, sites: Sequence[RelocSite], *, linked: bool, base_va: int = 0
    ) -> Sequence[RelocSite]:
        """Mark incompatible instruction fields before the verifier masks their bytes."""
        return sites

    @abstractmethod
    def disasm(self, code: bytes, base_va: int = 0) -> list[InsnView]:
        """Every instruction; bytes that do not decode become data rows, never a silent stop."""

    @abstractmethod
    def reloc_field(self, kind: str, offset: int) -> tuple[int, bytes]:
        """Where the relocated field starts, and a mask with a 1 for each bit the linker writes."""

    @abstractmethod
    def pcrel_fields(
        self,
        code: bytes,
        base_va: int,
        relocs: Sequence[RelocSite] = (),
        *,
        linked: bool = False,
    ) -> list[PcRelField]:
        """Every PC-relative field, whether its target is inside the code or not.

        `relocs` are the code's resolved relocations, used to tell inline tables from code.
        `linked` says that `base_va` is a real address, so that the code may hold addresses for
        which there is no relocation. In an object file it is only a place in a section.
        """

    @abstractmethod
    def analyze_frame(self, code: bytes, relocs: Sequence[RelocSite] = ()) -> FrameInfo:
        """Stack allocation and saved registers of the prologue at the start of `code`."""

    def trailing_padding(
        self, code: bytes, relocated: Sequence[int] = (), *, nops_only: bool = False
    ) -> int:
        """How many bytes at the end of `code` are whole padding instructions that never run.

        `relocated` lists the offsets of relocated fields. Where the end may be reached, or is not
        understood, the answer is 0.
        """
        return 0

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
