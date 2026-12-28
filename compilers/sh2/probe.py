"""Which kind of compiler made each part of an SH-2 program: Hitachi's SHC, GNU C, or a person.

A console program links the game, the maker's libraries and hand-written assembler into one image.
So nothing is said about the whole: every band of 64 KiB is judged by its own functions. SHC pushes
registers from r14 down and saves MACH and MACL; GNU C pushes from r8 up and keeps a frame pointer.
"""
from __future__ import annotations

import re
from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

from arch import get_adapter
from arch.sh_code import Table, sweep
from arch.sh_insns import NOP, SH2_ONLY, branch_of, halfwords, pool_load
from core.cleanroom import assert_clean_room_path
from formats import BinaryImage, FormatError, SectionView

BAND = 0x10000
_CLEAR_MAJORITY = 4  # so many times more functions one way than the other
_ENOUGH = 5  # functions, for a verdict about a band
_LONGEST_FUNCTION = 0x8000
_TEXT = re.compile(rb"[\x20-\x7e]{6,96}")
_BANNER = re.compile(r"Ver(?:sion)?[ .]?\d|(?:19|20)\d\d-\d\d-\d\d|\b9\d/\d\d/\d\d")
_DATE = re.compile(r"\b((?:19|20)\d\d)-(\d\d)-(\d\d)\b")
_SLOTS = {
    0x6EF6: "pop_r14", 0x68F6: "pop_r8", 0x4F16: "pop_macl", 0x4F06: "pop_mach",
    0x4F26: "pop_pr", NOP: "nop",
}  # fmt: skip
_MACS = {"mach", "macl"}
_ROTCL, _DIV1 = (0xF0FF, 0x4024), (0xF00F, 0x3004)


@dataclass(frozen=True)
class FunctionFacts:
    va: int
    size: int
    order: str = ""  # "descending" or "ascending", for two pushed registers or more
    frame_pointer: bool = False
    saves_mac: bool = False
    epilogue_slot: str = ""
    inner_pools: int = 0  # constants with code of the same function behind them
    switches: tuple[str, ...] = ()
    divide: str = ""  # the family whose helper for division this is
    paddings: tuple[int, ...] = ()
    isa: tuple[str, ...] = ()


@dataclass
class Band:
    first: int
    end: int
    functions: int = 0
    counts: Counter[str] = field(default_factory=Counter)
    slots: Counter[str] = field(default_factory=Counter)
    isa: Counter[str] = field(default_factory=Counter)
    library_functions: int = 0

    @property
    def family(self) -> str:
        down, up = self.counts["descending"], self.counts["ascending"]
        if max(down, up) < _ENOUGH:
            return "unknown"
        if down >= _CLEAR_MAJORITY * max(up, 1):
            return "shc"
        return "gnu_sh" if up >= _CLEAR_MAJORITY * max(down, 1) else "mixed"

    @property
    def role(self) -> str:
        if not self.functions:
            return "data"
        if self.family == "unknown" or 2 * self.library_functions >= self.functions:
            return "sdk_library" if self.library_functions else "undecided"
        return "game"

    def as_json(self) -> dict:
        return {
            "va_range": f"0x{self.first:08x}-0x{self.end - 1:08x}",
            "family": self.family,
            "role": self.role,
            "functions": self.functions,
            "library_functions": self.library_functions,
            "fp_rate": round(self.counts["frame_pointer"] / max(self.functions, 1), 3),
            **{name: self.counts[name] for name in _COUNTED},
            "epilogue_slots": dict(sorted(self.slots.items())),
            "sh2_instructions": dict(sorted(self.isa.items())),
        }


_COUNTED = (
    "descending", "ascending", "frame_pointer", "saves_mac", "inner_pool_functions",
    "switch_braf8", "switch_braf16", "switch_braf32", "switch_table8", "switch_table16",
    "switch_pointers",
    "divide_shc", "divide_gnu_sh", "padding_nop", "padding_zero",
)  # fmt: skip


@dataclass(frozen=True)
class StageA:
    arch: str
    bands: tuple[Band, ...]
    banners: tuple[tuple[int, str], ...]
    functions: tuple[FunctionFacts, ...]
    discovered: bool  # whether the functions were found here instead of given

    @property
    def latest_banner_date(self) -> str | None:
        return max((m[0] for _, text in self.banners for m in _DATE.finditer(text)), default=None)

    def total(self, name: str) -> int:
        return sum(band.counts[name] for band in self.bands)

    def family_at(self, va: int) -> str:
        return next((band.family for band in self.bands if band.first <= va < band.end), "unknown")

    def as_json(self) -> dict:
        return {
            "arch": self.arch,
            "functions": len(self.functions),
            "functions_discovered_here": self.discovered,
            "totals": {name: self.total(name) for name in _COUNTED},
            "band_attribution": [band.as_json() for band in self.bands],
            "banners": [{"va": f"0x{va:08x}", "text": text} for va, text in self.banners],
            "latest_banner_date": self.latest_banner_date,
        }


def read_addresses(path: str | Path) -> list[int]:
    """The addresses that start the lines of a list; comments and a table's heading are left out."""
    found = []
    for line in assert_clean_room_path(path).read_text("utf-8").splitlines():
        first = line.split("\t")[0].split()[:1]
        if first and re.fullmatch(r"(?:0x)?[0-9A-Fa-f]{4,8}", first[0]):
            found.append(int(first[0], 16))
    if not found:
        raise FormatError(f"{path} has no addresses")
    return sorted(set(found))


def _is(word: int, pattern: tuple[int, int]) -> bool:
    return word & pattern[0] == pattern[1]


def function_facts(code: bytes, va: int, arch: str) -> FunctionFacts:
    adapter = get_adapter(arch)
    endian = ">" if arch == "sh2_be" else "<"
    found, words = sweep(code, va, endian), halfwords(code, endian)
    frame = adapter.analyze_frame(code)
    pushed = [int(r[1:]) for r in frame.saved_regs if r[0] == "r" and int(r[1:]) >= 8]
    order = ""
    if len(pushed) > 1:
        order = {tuple(sorted(pushed)): "ascending", tuple(sorted(pushed)[::-1]): "descending"}.get(
            tuple(pushed), ""
        )
    slot, paddings, last = "", [], 0
    for offset, word in found.insns:
        branch = branch_of(word, offset)
        if branch and branch.delayed and not branch.falls_through:
            if branch.kind == "rts" and offset + 4 <= len(code):
                slot = _SLOTS.get(words[offset // 2 + 1], "other")
            gap = offset + 4
            before_data = gap + 2 in found.data or gap + 2 == len(code)
            if gap + 2 <= len(code) and (va + gap) % 4 == 2 and gap not in found.data:
                if before_data and words[gap // 2] in (0, NOP):
                    paddings.append(words[gap // 2])
                    continue
        if word not in (0, NOP):
            last = offset
    inner = sorted(offset for offset in found.data if offset < last)
    return FunctionFacts(
        va, len(code), order, frame.uses_frame_ptr, bool(_MACS & set(frame.saved_regs)), slot,
        sum(1 for a, b in zip(inner, [*inner[1:], -1]) if b != a + 2),
        tuple(_switch_kind(table, words, va) for table in found.tables),
        _divide_helper([word for _, word in found.insns]), tuple(paddings),
        tuple(n for n, pattern in SH2_ONLY.items() if any(_is(w, pattern) for _, w in found.insns)),
    )  # fmt: skip


def _switch_kind(table: Table, words: Sequence[int], va: int) -> str:
    """What the entries are, and what they count from."""
    if table.is_pointers:
        return "pointers"
    is_braf = words[(table.jump - va) // 2] & 0xF0FF == 0x0023
    return f"{'braf' if is_braf else 'table'}{8 * table.width}"


def _divide_helper(words: Sequence[int]) -> str:
    """A helper for division has a long run of `rotcl` and `div1`. SHC passes it the dividend in r1
    and the divisor in r0; that of GCC first moves them there from r4 and r5."""
    steps = sum(_is(a, _ROTCL) and _is(b, _DIV1) for a, b in zip(words, words[1:]))
    if steps < 8:
        return ""
    head = words[:8]
    if 0x6143 in head and 0x6053 in head:
        return "gnu_sh"
    return "shc" if any(word in (0x2008, 0x2108) for word in head) else ""


def discover_functions(image: BinaryImage) -> list[int]:
    """Where functions are likely to start: what calls lead to, and pushes behind a return."""
    endian = ">" if image.endianness == "big" else "<"
    found, excluded = set(), set()
    for section in image.sections:
        if not section.executable:
            continue
        # Loads only reach forward. Skip both halves of each longword on this same pass.
        words = halfwords(section.data, endian)
        held: dict[int, int] = {}
        after_return = None
        for index, word in enumerate(words):
            pc = section.va + 2 * index
            if pc in excluded:
                continue
            load, branch = pool_load(word, pc), branch_of(word, pc)
            if load and load.width:
                excluded.update(range(load.address, load.address + load.width, 2))
            if load and load.kind == "mov.l":
                at = load.address - section.va
                if at + 4 <= len(section.data):
                    order = "big" if endian == ">" else "little"
                    held[load.register] = int.from_bytes(section.data[at : at + 4], order)
            elif branch and branch.kind == "bsr":
                found.add(branch.target or 0)
            elif branch and branch.kind == "jsr":
                found.add(held.get(branch.register or 0, 0))
            elif branch and not branch.falls_through:
                after_return, held = index, {}
            if after_return is not None and (word & 0xFF0F == 0x2F06 or word == 0x4F22):
                if 1 < index - after_return < 64 and (pc - 2 in excluded or words[index - 1] & 0xFF0F != 0x2F06):
                    found.add(pc)
                after_return = None
    return sorted(va for va in found - excluded
                  if not va % 2 and (section := _section_of(image, va)) and section.executable)


def _section_of(image: BinaryImage, va: int) -> SectionView | None:
    return next((s for s in image.sections if s.va <= va < s.va + s.size), None)


def probe_image(
    image: BinaryImage, functions: Iterable[int] = (), library: Iterable[int] = ()
) -> StageA:
    """`library` are the starts of functions known to come from the maker's libraries."""
    given = sorted(set(functions))
    starts, known = given or discover_functions(image), set(library)
    bands = [
        Band(max(first, section.va), min(first + BAND, section.va + section.size))
        for section in image.sections
        for first in range(section.va & -BAND, section.va + section.size, BAND)
    ]
    facts = []
    for va in starts:
        section = _section_of(image, va)
        if section is None or va % 2:
            raise FormatError(f"function {va:#x} is not in the image")
        after = starts[bisect_left(starts, va + 1) :][:1] or [section.va + section.size]
        end = min(after[0], section.va + section.size, va + _LONGEST_FUNCTION)
        fact = function_facts(section.read(va - section.va, end - va), va, image.arch)
        facts.append(fact)
        band = next(band for band in bands if band.first <= va < band.end)
        _count(band, fact, va in known)
    return StageA(image.arch, tuple(bands), tuple(_banners(image)), tuple(facts), not given)


def _count(band: Band, fact: FunctionFacts, is_library: bool) -> None:
    band.functions += 1
    band.library_functions += is_library
    names = [fact.order, *(f"switch_{kind}" for kind in fact.switches)]
    names += ["padding_nop" if word else "padding_zero" for word in fact.paddings]
    for name, is_set in (
        ("frame_pointer", fact.frame_pointer), ("saves_mac", fact.saves_mac),
        ("inner_pool_functions", fact.inner_pools), (f"divide_{fact.divide}", fact.divide),
    ):  # fmt: skip
        names += [name] if is_set else []
    band.counts.update(name for name in names if name)
    band.slots.update([fact.epilogue_slot] if fact.epilogue_slot else [])
    band.isa.update(fact.isa)


def _banners(image: BinaryImage) -> Iterable[tuple[int, str]]:
    for section in image.sections:
        for match in _TEXT.finditer(section.data):
            text = match[0].decode("ascii").strip()
            if _BANNER.search(text):
                yield section.va + match.start(), text
