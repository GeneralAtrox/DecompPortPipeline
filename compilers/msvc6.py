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
from typing import Iterable, Iterator

from arch import ArchError, get_adapter
from compilers.clues import Clue
from core.schema import SliceRecord
from formats.base import FormatError
from formats.object_unit import ObjectUnit

RTM_SP3 = "msvc6.0_rtm_sp3"
GAP_REASON = (
    "the Visual C++ 6.0 RTM/SP3 compiler (cl 12.00.8168 or 8447) is not in the registry; SP4 and "
    "SP5 remove cdecl arguments before a variadic call, so they cannot reproduce this unit"
)
MIN_MERGED, MIN_MERGED_SHARE = 5, 0.25

_VARIADIC = re.compile(
    r"(?:__imp_)?(?:\?.*ZZ|_(?:printf|sprintf|fprintf|sscanf|scanf|fscanf|_snprintf|wsprintfA))$"
)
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


def count_pops(record: SliceRecord) -> PopCount:
    """Follow the stack through one function, and look at the `add esp` after each variadic call:
    it is merged if that removes more than the call's own arguments while others are waiting.

    A branch or a call to an unnamed target ends what is known about the stack.
    """
    names = {site.offset: site.target_name for site in record.relocs}
    clean = merged = pushed = pending = 0
    own = None  # bytes of arguments of a variadic call made while others were waiting
    for insn in get_adapter(record.arch).disasm(record.raw_bytes):
        if insn.mnemonic == "push":
            pushed += 4
        elif insn.op_str == "qword ptr [esp]" and pushed < 8:
            # A double takes over the place of an earlier argument, which is then not waiting.
            pending, pushed = max(0, pending + pushed - 8), 8
        elif insn.mnemonic == "call":
            places = range(insn.offset, insn.offset + insn.size)
            name = next((names[at] for at in places if at in names), "")
            if _NO_ARGUMENTS.match(name):
                continue  # what is on the stack is for a later call
            if _VARIADIC.match(name):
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


def pop_clues(records: Iterable[SliceRecord]) -> list[Clue]:
    """The clue for RTM/SP3, for code that is known to be from 6.0: 7.0 does the same."""
    total = sum(map(count_pops, records), PopCount())
    if not total.is_rtm_sp3:
        return []
    text = (
        f"{total.merged} of {total.clean + total.merged} variadic calls are made over the "
        "arguments of an earlier cdecl call, which SP4 and SP5 remove first"
    )
    return [Clue(RTM_SP3, "msvc", 0.95, text)]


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
