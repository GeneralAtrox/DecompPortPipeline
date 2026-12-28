"""Visual C++ 6: telling RTM/SP3 from SP4 and SP5 by the code itself.

A caller removes its arguments after a `cdecl` call. Every build may put that off and remove the
arguments of several calls at once, but SP4 and SP5 do it before they push arguments for a call
to a variadic function. RTM and SP3 leave them on the stack there too, and so does 7.0. In Black &
White's LHDLL, for example, the arguments of an `LHSPrintf` constructor stay under those of the
logging call that follows, and one `add esp,20h` removes both.

SP4 and SP5 differ in too little to be told apart this way. That takes a build record.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Collection, Iterable, Iterator, Mapping

from arch import ArchError, get_adapter
from compilers.callees import VARIADIC, CalleeNames
from compilers.clues import Clue
from core.schema import SliceRecord
from formats.base import FormatError
from formats.object_unit import ObjectUnit

RTM_SP3 = "msvc6.0_rtm_sp3"
_VC7 = "msvc7.0"
GAP_REASON = (
    "the Visual C++ 6.0 RTM/SP3 compiler (cl 12.00.8168 or 8447) is not in the registry; SP4 and "
    "SP5 remove cdecl arguments before a variadic call, so they cannot reproduce this unit"
)
MIN_MERGED, MIN_MERGED_SHARE = 5, 0.25

_CDECL = re.compile(r"(?:__imp_)?(?:\?.*@@[YS]A|_[A-Za-z_]\w*$)")
_NO_ARGUMENTS = re.compile(r"(?:__imp_)?\?.*XZ$")
# Names of string literals: 6.0 writes a hash of up to five letters, 7.0 and later eight.
_LITERAL = re.compile(r"\?\?_C@_[01](?:\d|[A-P]+@)([A-P]+)@")


@dataclass(frozen=True, slots=True)
class PopCount:
    """Calls to variadic functions: made on a clean stack, or over an earlier call's arguments."""

    clean: int = 0
    merged: int = 0

    def __add__(self, other: PopCount) -> PopCount:
        return PopCount(self.clean + other.clean, self.merged + other.merged)

    @property
    def is_rtm_sp3(self) -> bool:
        total = self.clean + self.merged
        return self.merged >= MIN_MERGED and self.merged >= MIN_MERGED_SHARE * total


def count_pops(
    record: SliceRecord,
    names: Mapping[int, str] = MappingProxyType({}),
    variadic_slots: frozenset[int] = frozenset(),
) -> PopCount:
    """Follow the stack through one function, and look at the `add esp` after each variadic call:
    it is merged if that removes more than the call's own arguments while others are waiting.

    A branch or a call to an unnamed target ends what is known about the stack. In a linked
    program `names` has the functions by address, and `variadic_slots` is where the program
    keeps the addresses of variadic functions of DLLs.
    """
    callees = CalleeNames(record, names, variadic_slots)
    clean = merged = pushed = pending = 0
    own = None  # bytes of arguments of a variadic call made while others were waiting
    for insn in get_adapter(record.arch).disasm(record.raw_bytes):
        name = callees.follow(insn)
        if insn.mnemonic == "push":
            pushed += 4
        elif insn.op_str == "qword ptr [esp]" and pushed < 8:
            # A double takes over the place of an earlier argument, which is then not waiting.
            pending, pushed = max(0, pending + pushed - 8), 8
        elif insn.mnemonic == "call":
            if _NO_ARGUMENTS.match(name):
                continue  # what is on the stack is for a later call
            if VARIADIC.match(name):
                if pending:
                    own = pushed
                else:
                    clean += 1
                pending += pushed
            elif _CDECL.match(name):
                pending += pushed
            elif not name:
                pending = 0
            pushed = 0
        elif insn.mnemonic == "add" and insn.op_str.startswith("esp, "):
            if own is not None:
                is_merged = int(insn.op_str[5:], 0) > own
                clean, merged = clean + (not is_merged), merged + is_merged
            pending, own = 0, None
        elif insn.mnemonic == "pop":
            pending = max(0, pending - 4)
        elif insn.mnemonic[0] == "j" or insn.mnemonic == "ret":
            pending, pushed, own = 0, 0, None
    return PopCount(clean, merged)


def functions_of(unit: ObjectUnit, smallest: int = 16) -> Iterator[SliceRecord]:
    """Every function of an object that can be read, for evidence that no single one decides."""
    for symbol in unit.symbols:
        if symbol.is_function and symbol.section_index is not None and symbol.size > smallest:
            try:
                yield unit.slice_symbol(symbol.name)
            except (FormatError, ArchError):
                continue


def pop_clues(
    records: Iterable[SliceRecord],
    is_vc6: bool,
    linked: Collection[str],
    names: Mapping[int, str] = MappingProxyType({}),
    variadic_slots: frozenset[int] = frozenset(),
) -> list[Clue]:
    """What the pops say. RTM, SP3 and 7.0 leave the arguments alike, so 6.0 needs a proof of its
    own: `is_vc6`, the unit's literals say so, or of these compilers the program was `linked`
    from RTM or SP3 only. The compiler of most of the program proves nothing about the unit."""
    old, new = is_vc6 or RTM_SP3 in linked, _VC7 in linked and not is_vc6
    if not (old or new or not linked or any(name.startswith("msvc6.") for name in linked)):
        return []
    total = sum((count_pops(record, names, variadic_slots) for record in records), PopCount())
    if not total.is_rtm_sp3:
        return []
    text = (
        f"{total.merged} of {total.clean + total.merged} variadic calls are made over the "
        "arguments of an earlier cdecl call, which 6.0 SP4 and SP5 remove first"
    )
    if old != new:
        return [Clue(RTM_SP3 if old else _VC7, "msvc", 0.95, text)]
    open_question = f"{text}; nothing tells 6.0 RTM or SP3 from 7.0"
    return [Clue(name, "msvc", 0.5, open_question) for name in (RTM_SP3, _VC7)]


def literal_clues(names: Iterable[str]) -> list[Clue]:
    """The names of string literals changed with 7.0."""
    lengths = [len(match[1]) for match in map(_LITERAL.match, names) if match]
    if not lengths:
        return []
    is_new = min(lengths) == 8
    if not is_new and max(lengths) > 5:
        return []
    version = "7.0 and later" if is_new else "6.0"
    text = f"{len(lengths)} string literals are named the way {version} does"
    return [Clue("msvc7.0+" if is_new else "msvc6.x", "msvc", 0.7 if is_new else 0.4, text)]
