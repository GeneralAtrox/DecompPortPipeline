"""What each name in compiled Xbox 360 code stands for in the original program.

The program has no symbols, only addresses. A name is tied to the address where the original refers
to it, and that has to hold at every other place too. What a project already knows about an address
comes first; variables and constants must also have the same contents.
"""
from __future__ import annotations

import re
import struct
from collections import deque
from dataclasses import dataclass, field
from functools import cached_property
from typing import Mapping

from formats.base import FormatError
from formats.xenon_pe import SymbolOverlay, XenonImage
from matching.x360_unit import POOL, CompiledCode, CompiledFunction, Target, is_same_code

INSTRUCTION, DS_FORM = "insn_mismatch", "ds_subopcode_mismatch"
BRANCH, CALLEE = "rel24_target_mismatch", "callee_va_mismatch"
ADDRESS, WORD, CASE = "ea_binding_mismatch", "addr32_addend_mismatch", "jumptable_entry_mismatch"
CONTENT, UNWIND = "literal_content_mismatch", "pdata_mismatch"

_BY_CONTENT = re.compile(rf"__(?:real|xmm|vmx)@|\?\?_C@|{POOL}")
_ALIGNED = re.compile(r"__(?:xmm|vmx)@")
_STATED = re.compile(r"(?:lbl|fn|sub|FUN|DAT|PTR|dword|unk|loc|data|off|flt|byte)_(?:0x)?(8[0-9A-Fa-f]{7})(?![0-9A-Fa-f])")
_MADE_UP = re.compile(r"\$|\?A0x")  # names that say nothing about the original


@dataclass(frozen=True, slots=True)
class Problem:
    kind: str
    offset: int  # in the function, from its entry
    message: str


@dataclass(frozen=True)
class KnownNames:
    """The project's names, and the register save routines, which the program itself shows."""

    image: XenonImage
    overlay: SymbolOverlay = field(default_factory=SymbolOverlay)

    @cached_property
    def addresses(self) -> Mapping[str, int]:
        return {**self.overlay.names, **self.image.millicode}

    @cached_property
    def names(self) -> Mapping[int, frozenset[str]]:
        found: dict[int, set[str]] = {}
        for name, va in self.addresses.items():
            found.setdefault(va, set()).add(name)
        return {va: frozenset(names) for va, names in found.items()}

    def address(self, name: str) -> int | None:
        """Where a name is; a placeholder such as `fn_82123456` says it itself."""
        if name in self.addresses:
            return self.addresses[name]
        stated = _STATED.search(name)
        return int(stated[1], 16) if stated else None

    def others(self, name: str, va: int) -> frozenset[str]:
        """The names at an address that contradict `name`: those written in the same way."""
        if _MADE_UP.match(name) or _STATED.search(name):
            return frozenset()
        return frozenset(
            own for own in self.names.get(va, ())
            if own != name and own.startswith("?") == name.startswith("?") and not _STATED.search(own)
        )  # fmt: skip


class Binder:
    """Ties the names of one compiled function to addresses."""

    def __init__(
        self, known: KnownNames, code: CompiledCode, function: CompiledFunction, start: int
    ) -> None:
        self.known, self.image = known, known.image
        self._code, self._function, self._start = code, function, start
        self.problems: list[Problem] = []
        self.unproven: dict[str, int] = {}  # names that only their place speaks for
        self._bound: dict[str, int] = {function.name: start + function.entry}
        self._holder: dict[int, str] = {start + function.entry: function.name}
        self._fallbacks: dict[str, str] = {}
        self._contents: deque[tuple[Target, int, int, int]] = deque()

    def report(self, kind: str, offset: int, message: str) -> None:
        self.problems.append(Problem(kind, offset - self._function.entry, message))

    def address(self, target: Target) -> int | None:
        """Where a target is, as far as that is settled."""
        if target.kind == "self":
            return self._start + target.offset
        base = self._bound.get(target.name, self.known.address(target.name))
        return None if base is None else base + target.offset

    def lead(self, kind: str, target: Target, address: int, offset: int, used: int = 0) -> None:
        """The original leads to `address` where the compiled code leads to `target`. `kind` is
        what to report otherwise, and `used` how many bytes an instruction reads there."""
        if target.kind == "self":
            wanted = self._start + target.offset
            if address != wanted:
                kind = BRANCH if kind == CALLEE else kind
                self.report(kind, offset, f"leads to {address:#x}, and compiled code to {wanted:#x}")
            return
        name, base = target.name, address - target.offset
        known = self.known.address(name)
        settled = self._bound.get(name) if known is None else known
        if settled is not None and base != settled:
            kind = BRANCH if kind == CALLEE and target.offset else kind
            there = ", ".join(sorted(self.known.names.get(address, ()))) or f"{address:#x}"
            self.report(
                kind, offset, f"the original has {there}, not {target.label} ({settled + target.offset:#x})"
            )
            return
        if name in self._bound:
            if used and target.kind == "data":
                self._contents.append((target, base, offset, used))
            return
        if target.fallback:
            self._fallbacks[name] = target.fallback
        fault = self._fault(target, base, kind == CALLEE, known is not None)
        if fault:
            self.report(kind, offset, f"{target.label} cannot be at {address:#x}: {fault}")
            return
        self._bound[name] = base
        self._holder.setdefault(base, name)
        if known is None and not _BY_CONTENT.match(name):
            self.unproven[name] = base
        if target.kind == "data":
            self._contents.append((target, base, offset, used))

    def _fault(self, target: Target, base: int, is_called: bool, is_known: bool) -> str | None:
        """Why a name cannot stand for what is at an address."""
        name = target.name
        try:
            section = self.image.section_at(base)
        except FormatError:
            return "the program has nothing there"
        if is_called or target.kind == "function":
            if not section.executable:
                return f"{section.name} holds no code"
            around = self.image.pdata.covering(base)
            if around and around.begin_va != base and not is_known:
                return f"that is inside the function at {around.begin_va:#x}"
        elif target.kind == "data" and section.executable:
            return "that is code"
        if is_known or _BY_CONTENT.match(name):
            return None
        holder, others = self._holder.get(base), self.known.others(name, base)
        if holder is not None and not self._may_share(holder, name):
            return f"{holder} is there"
        return f"{', '.join(sorted(others))} is there" if others else None

    def _may_share(self, holder: str, name: str) -> bool:
        """Whether the linker gives two names one address: a weak name and what it falls back to,
        or two functions with the same code."""
        if self._fallbacks.get(name) == holder or self._fallbacks.get(holder) == name:
            return True
        return is_same_code(self._code, holder, name)

    def compare_contents(self) -> None:
        """Compare the data behind the names, and what that data leads to in turn."""
        while self._contents:
            target, base, offset, used = self._contents.popleft()
            block = self._code.block(target, self._function, used)
            size, name = len(block.data), target.name
            if name.startswith(POOL) and not used:
                self.report(CONTENT, offset, f"{name}: how much of it is read is not known")
                continue
            try:
                section = self.image.section_at(base, max(size, 1))
            except FormatError:
                self.report(CONTENT, offset, f"{name} does not fit at {base:#x}")
                continue
            if section.readonly == block.writable:
                kind = "writable" if block.writable else "read-only"
                self.report(CONTENT, offset, f"{name} is {kind}, and {section.name} is not")
                continue
            if _ALIGNED.match(name) and base % 16:
                self.report(CONTENT, offset, f"{name} is not on a 16-byte boundary at {base:#x}")
                continue
            self._compare(target, block, base, offset)

    def _compare(self, target: Target, block, base: int, offset: int) -> None:
        original = self.image.read_va(base, len(block.data))
        own, theirs = bytearray(block.data), bytearray(original)
        for place in block.fields:
            own[place.offset : place.offset + 4] = theirs[place.offset : place.offset + 4] = bytes(4)
        if own != theirs:
            at = next(i for i, pair in enumerate(zip(own, theirs)) if pair[0] != pair[1])
            first = at & ~3
            self.report(
                CONTENT,
                offset,
                f"{target.name}+{first:#x} is {block.data[first : first + 4].hex()}, "
                f"and {base + first:#x} has {original[first : first + 4].hex()}",
            )
            return
        for place in block.fields:
            (address,) = struct.unpack_from(">I", original, place.offset)
            before = len(self.problems)
            self.lead(WORD, place.target, address, offset)
            if len(self.problems) > before:
                last = self.problems[-1]
                message = f"{target.name}+{place.offset:#x}: {last.message}"
                self.problems[-1] = Problem(last.kind, last.offset, message)
