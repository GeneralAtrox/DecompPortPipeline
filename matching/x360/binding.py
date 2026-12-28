"""What each name in compiled Xbox 360 code stands for in the original program.

The program has no symbols, only addresses. A name is tied to the address where the original refers
to it, and that has to hold at every other place too. What a project already knows about an address
comes first; variables and constants must also have the same contents.
"""
from __future__ import annotations

import bisect
import re
import struct
from collections import deque
from dataclasses import dataclass, field
from functools import cached_property
from typing import Mapping

from formats.base import FormatError
from formats.xenon_names import STATED
from formats.xenon_pe import SymbolOverlay, XenonImage
from matching.x360.code import POOL, CompiledFunction, Target, is_anonymous, is_literal
from matching.x360.names import SourceName, labelled_name
from matching.x360.unit import CompiledCode, is_same_code

INSTRUCTION, DS_FORM = "insn_mismatch", "ds_subopcode_mismatch"
BRANCH, CALLEE = "rel24_target_mismatch", "callee_va_mismatch"
ADDRESS, WORD, CASE = "ea_binding_mismatch", "addr32_addend_mismatch", "jumptable_entry_mismatch"
CONTENT, UNWIND = "literal_content_mismatch", "pdata_mismatch"
UNPROVEN, OVERLAP = "unproven_static_address", "overlapping_data"
ANCHOR = "anchor_offset_mismatch"

_ALIGNED = re.compile(r"__(?:xmm|vmx)@")
HASH = re.compile(r"\?A0x[0-9a-fA-F]+")  # of an unnamed namespace: made from the path of the file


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

    def names_at(self, va: int) -> frozenset[str]:
        """The program's own evidence comes before what the project says of a routine."""
        said = (name for name in self.overlay.names_at.get(va, ()) if name not in self.image.millicode)
        routine = self.image.millicode_names.get(va)
        return frozenset((*said, routine) if routine else said)

    @cached_property
    def _unhashed(self) -> Mapping[str, set[int]]:
        """Addresses of what is in unnamed namespaces, by the name without the file's hash."""
        found: dict[str, set[int]] = {}
        for name, va in self.overlay.names.items():
            if "?A0x" in name:
                found.setdefault(HASH.sub("?A0x", name), set()).add(va)
        return found

    @cached_property
    def labelled(self) -> Mapping[str | SourceName, tuple[int, ...]]:
        """Addresses by the name in the source, for functions of which that is all that is known: as
        the project writes it, and as it is read."""
        found: dict[str | SourceName, tuple[int, ...]] = {}
        for va, label in self.overlay.labels.items():
            for name in {label, labelled_name(label)} - {None}:
                found[name] = (*found.get(name, ()), va)
        return found

    def mapped(self, name: str) -> int | None:
        """Where the project says that a name is. A pool of constants has the same name in every
        function, so its name says nothing."""
        if name.startswith(POOL):
            return None
        va = self.image.millicode.get(name, self.overlay.names.get(name))
        if va is None and "?A0x" in name:
            places = self._unhashed.get(HASH.sub("?A0x", name), ())
            return next(iter(places)) if len(places) == 1 else None
        return va

    def address(self, name: str) -> int | None:
        """Where a name is; a placeholder such as `fn_82123456` says it itself."""
        va = self.mapped(name)
        stated = STATED.search(name) if va is None else None
        return int(stated[1], 16) if stated else va

    def others(self, name: str, va: int) -> frozenset[str]:
        """The names at an address that contradict `name`: all but its own, placeholders, and, for
        something without a name in the source, what the compiler called such a thing."""
        plain, is_nameless = HASH.sub("?A0x", name), is_anonymous(name)
        return frozenset(
            own for own in self.names_at(va)
            if HASH.sub("?A0x", own) != plain and not STATED.search(own)
            and not (is_nameless and is_anonymous(own))
        )  # fmt: skip

    def proves(self, target: Target, address: int) -> bool:
        """Whether the project says that this is where a target is. A constant without a name of its
        own is what its contents are, and those are compared."""
        va = self.mapped(target.name)
        return is_literal(target.name) if va is None else va + target.offset == address

    def inside(self, name: str, start: int, end: int) -> tuple[int, frozenset[str]] | None:
        """The first address between two others where something else than `name` starts."""
        places = self.overlay.places
        named = places[bisect.bisect_right(places, start) : bisect.bisect_left(places, end)]
        for va in sorted({*named, *(va for va in self.image.millicode_names if start < va < end)}):
            if others := self.others(name, va):
                return va, others
        return None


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
        self._spans: dict[str, tuple[int, int, int]] = {}  # (start, end, offset of the first use)
        self._sizes: dict[str, int] = {}

    def report(self, kind: str, offset: int, message: str) -> None:
        self.problems.append(Problem(kind, offset - self._function.entry, message))

    def address(self, target: Target) -> int | None:
        """Where a target is, as far as that is settled."""
        if target.kind == "self":
            return self._start + target.offset
        base = self._bound.get(target.name, self.known.address(target.name))
        return None if base is None else base + target.offset

    def size_of(self, target: Target) -> int | None:
        """How long a variable of the unit is; None for what the unit only knows by name, and for a
        pool of constants, which has no end."""
        if target.kind != "data" or target.name.startswith(POOL):
            return None
        if target.name not in self._sizes:
            self._sizes[target.name] = len(self._code.block(target, self._function).data)
        return self._sizes[target.name]

    def beside(self, target: Target, distance: int = 0) -> Target | None:
        """What the unit has at a distance from a variable, if that is in another one of its own."""
        other = self._code.beside(target, distance, self._function)
        size = self.size_of(other) if other else None
        return other if size is None or 0 <= other.offset < size else None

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
            there = ", ".join(sorted(self.known.names_at(address))) or f"{address:#x}"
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
        fault = self._fault(target, base, kind == CALLEE)
        if fault:
            self.report(kind, offset, f"{target.label} cannot be at {address:#x}: {fault}")
            return
        self._bound[name] = base
        self._holder.setdefault(base, name)
        if known is None and not is_literal(name):
            self.unproven[name] = base
            if target.is_private:
                self.report(
                    UNPROVEN, offset,
                    f"nothing but its use shows that {name} is at {base:#x}: another static variable "
                    "could be there, so the project's names have to say it",
                )  # fmt: skip
        if target.kind == "data":
            self._contents.append((target, base, offset, used))

    def _fault(self, target: Target, base: int, is_called: bool) -> str | None:
        """Why a name cannot stand for what is at an address."""
        name = target.name
        is_known = self.known.address(name) is not None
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
        if self.known.mapped(name) is not None:
            return None
        if others := self.known.others(name, base):
            return f"{', '.join(sorted(others))} is there"
        holder = self._holder.get(base)
        if holder is None or is_literal(name) or self._may_share(holder, name):
            return None
        return f"{holder} is there"

    def _may_share(self, holder: str, name: str) -> bool:
        """Whether the linker gives two names one address: a weak name and what it falls back to,
        or two functions with the same code."""
        if self._fallbacks.get(name) == holder or self._fallbacks.get(holder) == name:
            return True
        return is_same_code(self._code, holder, name)

    def compare_contents(self) -> None:
        """Compare the data behind the names, and what that data leads to in turn. In the end no
        two of them may be in the same place."""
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
            start, end, first = self._spans.get(name, (base, base + size, offset))
            self._spans[name] = start, max(end, base + size), first  # a pool entry can be read at two widths
            if section.readonly == block.writable:
                kind = "writable" if block.writable else "read-only"
                self.report(CONTENT, offset, f"{name} is {kind}, and {section.name} is not")
                continue
            if _ALIGNED.match(name) and base % 16:
                self.report(CONTENT, offset, f"{name} is not on a 16-byte boundary at {base:#x}")
                continue
            self._compare(target, block, base, offset)
        self._check_overlaps()

    def _check_overlaps(self) -> None:
        for name, (start, end, offset) in self._spans.items():
            if found := self.known.inside(name, start, end):
                va, others = found
                message = f"{name} at {start:#x} has {end - start:#x} bytes, but {min(others)} is at {va:#x}"
                self.report(OVERLAP, offset, message)
        rows = [(base, name) for name, base in self._bound.items()]
        before: list[tuple[int, int, str]] = []  # what has not ended yet, in the order of addresses
        for start, name in sorted(rows):
            _, end, offset = self._spans.get(name, (start, start + 1, self._function.entry))
            before = [row for row in before if row[1] > start]
            for other_start, _, other in before:
                if other_start == start and self._are_aliases(other, name):
                    continue
                if not (is_anonymous(other) and is_anonymous(name)):
                    self.report(OVERLAP, offset, f"{name} at {start:#x} is inside {other} at {other_start:#x}")
            before.append((start, max(end, start + 1), name))

    def _are_aliases(self, one: str, other: str) -> bool:
        """Whether two names may have one address: the project says so, or the linker does it."""
        is_said = None not in (self.known.mapped(one), self.known.mapped(other))
        return is_said or self._may_share(one, other)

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
            before, own = len(self.problems), place.target
            size = self.size_of(own)
            if size is not None and not 0 <= own.offset < size:  # an address in data is one of something
                self.lead(WORD, own, address, offset)
                beside = self.beside(own)
                if beside is None:
                    self.report(WORD, offset, f"{own.label} is outside {own.name}, and the source has nothing there")
                own = beside or own
            self.lead(WORD, own, address, offset)
            if len(self.problems) > before:
                last = self.problems[-1]
                message = f"{target.name}+{place.offset:#x}: {last.message}"
                self.problems[-1] = Problem(last.kind, last.offset, message)
